//! One microVM for one request.

use crate::wire::{self, Job, Report};
use anyhow::{Context, bail};
use execspec::{ExecutionRequest, ExecutionResult, Failure, FailureReason, Isolation, OutputDigest, RequestIds, State};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const GUEST_CID: u32 = 3;
const DEFAULT_MIB: u64 = 512;
/// The guest kernel and this init need this much before a workload does.
const MIN_MIB: u64 = 128;
/// Boot to the first word from the guest.
const BOOT: Duration = Duration::from_secs(20);

struct Args {
    request: PathBuf,
    result: PathBuf,
    policy: PathBuf,
    egress: Option<PathBuf>,
}

fn args() -> anyhow::Result<Args> {
    let mut v = std::collections::BTreeMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        if !["--request", "--result", "--policy", "--egress-sock"].contains(&k.as_str()) {
            bail!("unknown argument {k}");
        }
        v.insert(k.clone(), PathBuf::from(it.next().with_context(|| format!("{k} needs a value"))?));
    }
    let mut need = |k: &str| v.remove(k).with_context(|| format!("{k} is required"));
    Ok(Args {
        request: need("--request")?,
        result: need("--result")?,
        policy: need("--policy")?,
        egress: v.remove("--egress-sock"),
    })
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Refuse what `broker exec` would, and whatever only brokerd can honour.
fn admit(req: &ExecutionRequest, policy: &Path, at: i64) -> Result<(), (FailureReason, String)> {
    execspec::validate(req, at).map_err(|e| (e.reason, e.message))?;
    if req.isolation != Isolation::Microvm {
        let m = format!("this runs microvm isolation only, not {}; no other tier stands in", req.isolation.as_str());
        return Err((FailureReason::IsolationUnavailable, m));
    }
    let digest = execspec::policy_digest(&std::fs::read(policy).unwrap_or_default());
    if digest != req.policy_digest {
        return Err((FailureReason::PolicyMismatch, format!("this host's policy is {digest}")));
    }
    let l = &req.limits;
    if l.gpus > 0 {
        return Err((FailureReason::GpuIsolationUnsupported, "no GPU is exposed".into()));
    }
    if l.processes.is_some() || l.cpu_millicores.is_some() {
        return Err((FailureReason::LimitUnsupported, "processes and cpu_millicores are not enforced".into()));
    }
    if l.session_memory_bytes.is_some_and(|b| b >> 20 < MIN_MIB) {
        return Err((FailureReason::LimitUnsupported, format!("a guest needs at least {MIN_MIB} MiB")));
    }
    let brokered = !(req.network.is_empty() && req.mcp_servers.is_empty() && req.credentials.is_empty());
    let governed = req.capability.is_some()
        || req.restrictions.is_some()
        || req.restrictions_digest.is_some()
        || req.effective_policy_digest.is_some()
        || req.data_policy.is_some()
        || req.challenge.is_some()
        || req.fence.is_some();
    if brokered || governed {
        return Err((FailureReason::LaunchRefused, "the prototype has no broker: it honours no such field".into()));
    }
    for i in &req.inputs {
        let b = std::fs::read(Path::new(&req.workspace).join(&i.path))
            .map_err(|e| (FailureReason::InputMissing, format!("{}: {e}", i.path)))?;
        if hex::encode(Sha256::digest(b)) != i.sha256 {
            return Err((FailureReason::InputMismatch, i.path.clone()));
        }
    }
    Ok(())
}

/// The session's files; removed when it ends, however it ends.
struct Dir(PathBuf);

impl Dir {
    fn new() -> anyhow::Result<Dir> {
        let mut r = [0u8; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut r)?;
        // Short: a Unix socket path holds about 108 bytes.
        let p = std::env::temp_dir().join(format!("mvm.{}", hex::encode(r)));
        std::fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(Dir(p))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The VMM; killed when it goes out of scope.
struct Vm(Child);

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn tree_bytes(p: &Path) -> std::io::Result<u64> {
    let mut n = 0;
    for e in std::fs::read_dir(p)? {
        let e = e?;
        let m = e.metadata()?;
        // Every entry costs an inode and part of a directory block.
        n += 4096 + if m.is_dir() { tree_bytes(&e.path())? } else { m.len().next_multiple_of(4096) };
    }
    Ok(n)
}

/// Firecracker shares no directory, so the workspace goes in as a copy.
fn workspace_image(ws: &Path, img: &Path) -> anyhow::Result<()> {
    let free: u64 = std::env::var("MICROVM_FREE_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(512);
    let size = tree_bytes(ws)? * 5 / 4 + (free << 20);
    std::fs::File::create_new(img)?.set_len(size)?;
    let m = std::fs::metadata(ws)?;
    // `-d` copies what is in the directory, not who owns it.
    let ext = format!("lazy_itable_init=1,root_owner={}:{}", m.uid(), m.gid());
    let out = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-m", "0", "-O", "^has_journal", "-E", &ext, "-d"])
        .args([ws, img])
        .output()
        .context("mkfs.ext4")?;
    if !out.status.success() {
        bail!("mkfs.ext4: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

fn env_path(k: &str) -> anyhow::Result<String> {
    let v = std::env::var(k).with_context(|| format!("{k} is not set"))?;
    if !Path::new(&v).exists() {
        bail!("{k}: {v} does not exist");
    }
    Ok(v)
}

fn start(dir: &Path, req: &ExecutionRequest, egress: bool) -> anyhow::Result<Vm> {
    let ws = Path::new(&req.workspace);
    workspace_image(ws, &dir.join("ws.ext4"))?;
    let m = std::fs::metadata(ws)?;
    let l = &req.limits;
    let rlimits = [
        (libc::RLIMIT_CPU as i32, l.cpu_secs),
        (libc::RLIMIT_FSIZE as i32, l.file_size_bytes),
        (libc::RLIMIT_NOFILE as i32, l.open_files),
        (libc::RLIMIT_AS as i32, l.memory_bytes),
    ];
    let job = Job {
        argv: req.argv.clone(),
        env: req.env.clone(),
        workspace: req.workspace.clone(),
        outputs: req.outputs.iter().map(|o| o.path.clone()).collect(),
        uid: m.uid(),
        gid: m.gid(),
        rlimits: rlimits.into_iter().filter_map(|(r, v)| v.map(|v| (r, v))).collect(),
        egress,
    };
    std::fs::write(dir.join("job"), job.to_block())?;
    let mib = l.session_memory_bytes.map_or(DEFAULT_MIB, |b| b >> 20);
    let drive = |id: &str, path: String, ro: bool| serde_json::json!({"drive_id": id, "path_on_host": path, "is_root_device": false, "is_read_only": ro});
    let at = |n: &str| dir.join(n).display().to_string();
    let config = serde_json::json!({
        "boot-source": {
            "kernel_image_path": env_path("FC_KERNEL")?,
            "initrd_path": env_path("FC_INITRD")?,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off quiet loglevel=1 rdinit=/init",
        },
        "drives": [drive("base", env_path("FC_ROOTFS")?, true), drive("ws", at("ws.ext4"), false), drive("job", at("job"), true)],
        "machine-config": {"vcpu_count": 2, "mem_size_mib": mib},
        "vsock": {"guest_cid": GUEST_CID, "uds_path": at("v")},
    });
    std::fs::write(dir.join("vm.json"), serde_json::to_vec(&config)?)?;
    let console = std::fs::File::create(dir.join("console"))?;
    let mut c = Command::new(env_path("FC_BIN")?);
    c.args(["--no-api", "--config-file"]).arg(dir.join("vm.json")).env_clear();
    c.stdin(Stdio::null()).stderr(console.try_clone()?).stdout(console);
    let parent = std::process::id();
    // SAFETY: async-signal-safe calls. The VMM dies with this process, also
    // if it was gone before the request to be told took effect.
    unsafe {
        c.pre_exec(move || {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() as u32 != parent {
                libc::_exit(1);
            }
            Ok(())
        })
    };
    Ok(Vm(c.spawn().context("firecracker")?))
}

fn listen(dir: &Path, port: u32) -> std::io::Result<UnixListener> {
    UnixListener::bind(dir.join(format!("v_{port}")))
}

/// Copy the workload's stdout or stderr to ours.
fn relay(l: UnixListener, mut to: impl Write + Send + 'static) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = std::io::copy(&mut s, &mut to);
        }
    })
}

/// Guest port [`wire::EGRESS`] to one host socket; a backend's would be
/// brokerd's.
fn egress(l: UnixListener, to: PathBuf) {
    std::thread::spawn(move || {
        for g in l.incoming().flatten() {
            let Ok(h) = UnixStream::connect(&to) else { continue };
            std::thread::spawn(move || {
                let (Ok(gr), Ok(hr)) = (g.try_clone(), h.try_clone()) else { return };
                let up = std::thread::spawn(move || {
                    let _ = std::io::copy(&mut &gr, &mut &h);
                    let _ = h.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut &hr, &mut &g);
                let _ = g.shutdown(std::net::Shutdown::Write);
                let _ = up.join();
            });
        }
    });
}

/// Wait for the guest's control connection, its deadline or the VMM's end.
fn accept(l: &UnixListener, vm: &mut Vm, until: Instant) -> anyhow::Result<Option<UnixStream>> {
    l.set_nonblocking(true)?;
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false)?;
                return Ok(Some(s));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        if let Some(st) = vm.0.try_wait()? {
            bail!("the VMM ended before the guest spoke ({st})");
        }
        if Instant::now() >= until {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

struct Hashing<W>(W, Sha256);

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.0.write(b)?;
        self.1.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// One output into the workspace: beside its place, then renamed over it,
/// in a directory reached without a symbolic link.
fn fetch(s: &UnixStream, ws: &Path, rel: &str, max: u64) -> anyhow::Result<Option<OutputDigest>> {
    let ws = ws.canonicalize()?;
    let to = ws.join(rel);
    let parent = to.parent().context("no parent")?;
    if parent.canonicalize().ok().as_deref() != Some(parent) {
        // Still read it: the next output follows it on the stream.
        wire::read_output(s, std::io::sink(), max)?;
        return Ok(None);
    }
    let part = parent.join(format!(".microvm-part-{}", std::process::id()));
    let mut w = Hashing(std::fs::File::create_new(&part)?, Sha256::new());
    let got = wire::read_output(s, &mut w, max);
    if !matches!(got, Ok(Some(_))) || std::fs::rename(&part, &to).is_err() {
        let _ = std::fs::remove_file(&part);
        return got.map(|_| None).map_err(Into::into);
    }
    Ok(got?.map(|size| OutputDigest { path: rel.into(), sha256: hex::encode(w.1.finalize()), size }))
}

fn execute(req: &ExecutionRequest, egress_to: Option<PathBuf>, r: &mut ExecutionResult) -> anyhow::Result<()> {
    let dir = Dir::new()?;
    let t0 = Instant::now();
    let (control, out, err) =
        (listen(&dir.0, wire::CONTROL)?, listen(&dir.0, wire::STDOUT)?, listen(&dir.0, wire::STDERR)?);
    if let Some(to) = egress_to.clone() {
        egress(listen(&dir.0, wire::EGRESS)?, to);
    }
    let mut vm = start(&dir.0, req, egress_to.is_some())?;
    let started = Instant::now();
    let (out, err) = (relay(out, std::io::stdout()), relay(err, std::io::stderr()));
    let left = Duration::from_secs((req.not_after - now()).max(0) as u64);
    let wall = req.limits.wall_secs.map(Duration::from_secs);
    let (limit, state) = match wall {
        Some(w) if w < left => (w, State::TimedOut),
        _ => (left, State::Expired),
    };
    let deadline = started + limit;
    let ended = |r: &mut ExecutionResult| {
        r.state = state;
        r.failure = Some(Failure { reason: FailureReason::Deadline, message: "the deadline ended the machine".into() });
    };
    let Some(s) = accept(&control, &mut vm, deadline.min(started + BOOT))? else {
        if Instant::now() < deadline {
            bail!("the guest did not start: {}", console(&dir.0));
        }
        ended(r);
        return Ok(());
    };
    let booted = started.elapsed();
    // A guest may stall anywhere below, so every read ends at the deadline.
    let bound = |s: &UnixStream| {
        s.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))))
    };
    bound(&s)?;
    let report: Report = match wire::read_json(&s) {
        Ok(v) => v,
        Err(_) if Instant::now() >= deadline => {
            ended(r);
            return Ok(());
        }
        Err(e) => {
            // The guest kernel's OOM killer spares init, so this is a guest
            // that died: out of memory, or a panic it may have caused.
            r.state = State::Failed;
            r.failure = Some(Failure { reason: FailureReason::Signalled, message: format!("the guest died: {e}") });
            return Ok(());
        }
    };
    if let Some(e) = report.error {
        bail!("guest: {e}");
    }
    if report.kernel == crate::guest::kernel_release()? {
        bail!("the guest reports the host's kernel");
    }
    r.exit_code = report.exit_code;
    r.signal = report.signal;
    let max = std::fs::metadata(dir.0.join("ws.ext4"))?.len();
    let mut missing = None;
    for o in &req.outputs {
        bound(&s)?;
        match fetch(&s, Path::new(&req.workspace), &o.path, max)? {
            Some(d) => r.outputs.push(d),
            None => missing = Some(o.path.clone()),
        }
    }
    let _ = (&s).write_all(&[1]);
    let _ = (out.join(), err.join());
    let fail = |reason, message| Some(Failure { reason, message });
    (r.state, r.failure) = match (report.exit_code, report.signal) {
        (Some(0), _) if missing.is_some() => {
            (State::Failed, fail(FailureReason::OutputInvalid, missing.unwrap_or_default()))
        }
        (Some(0), _) => (State::Succeeded, None),
        (Some(c), _) => (State::Failed, fail(FailureReason::NonzeroExit, format!("exit code {c}"))),
        (_, s) => (State::Failed, fail(FailureReason::Signalled, format!("signal {}", s.unwrap_or(0)))),
    };
    drop(vm);
    let line = serde_json::json!({"prepare_ms": (started - t0).as_millis() as u64, "guest_ready_ms": booted.as_millis() as u64,
        "total_ms": t0.elapsed().as_millis() as u64, "guest_kernel": report.kernel});
    if let Some(p) = std::env::var_os("MICROVM_TIMINGS") {
        writeln!(std::fs::OpenOptions::new().append(true).create(true).open(p)?, "{line}")?;
    }
    Ok(())
}

fn console(dir: &Path) -> String {
    let b = std::fs::read(dir.join("console")).unwrap_or_default();
    String::from_utf8_lossy(&b[b.len().saturating_sub(1500)..]).into_owned()
}

pub fn main() -> anyhow::Result<i32> {
    let a = args()?;
    let at = now();
    let bytes = std::fs::read(&a.request)?;
    let (ids, admitted) = match ExecutionRequest::parse(&bytes) {
        Err(e) => (RequestIds::default(), Err((e.reason, e.message))),
        Ok(r) => (RequestIds::from(&r), admit(&r, &a.policy, at).map(|()| r)),
    };
    let result = match admitted {
        Err((reason, message)) => ExecutionResult::refused(&ids, reason, message, at),
        Ok(req) => {
            // Until the guest says otherwise, nothing succeeded.
            let mut r = ExecutionResult::refused(&ids, FailureReason::LaunchRefused, "", at);
            r.state = State::Error;
            if let Err(e) = execute(&req, a.egress, &mut r) {
                r.state = State::Error;
                r.failure = Some(Failure { reason: FailureReason::LaunchRefused, message: format!("{e:#}") });
            }
            r.ended_at = now();
            r
        }
    };
    std::fs::write(&a.result, serde_json::to_vec_pretty(&result)?)?;
    if let Some(f) = &result.failure {
        eprintln!("microvm prototype: {}: {}", result.state.as_str(), f.message);
    }
    Ok(match result.state {
        State::Succeeded => 0,
        State::Failed => result.exit_code.unwrap_or(1),
        _ => 125,
    })
}
