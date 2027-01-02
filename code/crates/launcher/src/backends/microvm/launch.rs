//! Linux-only: probe the host, take the workspace in, start the supervisor.

use super::supervise::{Finish, Plan};
use super::{DIR, layer};
use crate::backends::spawn::spawn_with_status;
use crate::guest::{Copied, CopyIn, End, Refused};
use crate::shim::RlimitResource;
use crate::{BackendReport, EgressEndpoint, LaunchError, LayerStatus, SandboxHandle, SandboxSpec};
use anyhow::Context;
use microvm::copy::{TooLarge, digest, stage, write_new};
use microvm::jail::{DEFAULT_MIB, DEFAULT_VCPUS, HELPER, MAX_VCPUS, MIN_MIB, Request};
use microvm::wire::{Job, Started};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MKFS: &[&str] = &["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"];
/// How long a killed machine may take to be gone.
const GONE: Duration = Duration::from_secs(15);

/// `sudo -n` never asks: without a rule for the helper there is no tier.
pub(super) fn helper(verb: &str) -> Command {
    let mut c = Command::new("/usr/bin/sudo");
    c.args(["-n", HELPER, verb]).env_clear().current_dir("/");
    c
}

pub fn probe() -> BackendReport {
    let mut layers = vec![];
    match helper("probe").stdin(Stdio::null()).output() {
        Ok(o) if o.status.success() => match serde_json::from_slice::<Vec<LayerStatus>>(&o.stdout) {
            Ok(l) => layers.extend(l),
            Err(e) => layers.push(layer("vm-helper", false, format!("{HELPER}: {e}"))),
        },
        Ok(o) => {
            let e = String::from_utf8_lossy(&o.stderr);
            layers.push(layer("vm-helper", false, format!("{HELPER} through sudo -n: {}", e.trim())));
        }
        Err(e) => layers.push(layer("vm-helper", false, format!("sudo: {e}"))),
    }
    let mkfs = MKFS.iter().find(|p| Path::new(p).is_file());
    layers.push(layer("mkfs.ext4", mkfs.is_some(), mkfs.map_or("e2fsprogs is not installed", |p| p)));
    let mut r = BackendReport { backend: "linux-microvm-prototype".into(), layers, ..Default::default() };
    crate::apply_faults(&mut r);
    r
}

fn refuse(refused: Option<Refused>, layers: Vec<LayerStatus>, message: impl Into<String>) -> anyhow::Error {
    LaunchError { message: message.into(), layers, refused }.into()
}

/// The machine's size: guest memory is the session's memory bound, so the
/// guest kernel enforces it and the host's cgroup holds the machine to it.
fn size(spec: &SandboxSpec) -> anyhow::Result<Request> {
    let a = &spec.aggregate;
    let mem_mib = a.memory_bytes.map_or(DEFAULT_MIB.into(), |b| b >> 20);
    if mem_mib < MIN_MIB.into() {
        let m = format!("session_memory_bytes: a virtual machine needs at least {MIN_MIB} MiB");
        return Err(refuse(Some(Refused::LimitUnsupported), vec![], m));
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u32).min(MAX_VCPUS);
    // Out of the helper's range stays out of it, and is refused below.
    let cpu_millicores = a.cpu_millicores.map(|m| u32::try_from(m).unwrap_or(u32::MAX));
    let vcpus = cpu_millicores.map_or(DEFAULT_VCPUS, |m| m.div_ceil(1000)).clamp(1, cpus);
    let r = Request { v: 1, mem_mib: mem_mib.try_into()?, vcpus, cpu_millicores };
    // The helper's own rules, so that a refusal here names the limit.
    Request::parse(&serde_json::to_vec(&r)?).map_err(|e| refuse(Some(Refused::LimitUnsupported), vec![], e))
}

pub fn launch(spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
    spec.refuse_inbound()?;
    let report = probe();
    let missing: Vec<_> = report.missing_required().iter().map(|l| format!("{} ({})", l.name, l.detail)).collect();
    if !missing.is_empty() {
        let m = format!("the microvm tier is not available: {}; no other tier stands in", missing.join(", "));
        return Err(refuse(Some(Refused::Unavailable), report.layers, m));
    }
    let Some(copy) = &spec.copy else {
        return Err(refuse(None, report.layers, "the microvm prototype runs `broker exec` requests only"));
    };
    let EgressEndpoint::Uds { path: data_sock, .. } = &spec.egress else {
        anyhow::bail!("the microvm tier needs brokerd's own socket");
    };
    let machine = size(&spec)?;
    for o in &copy.outputs {
        // Written by this side, so the policy is asked here.
        if !spec.fs.is_writable(&spec.cwd.join(o)) {
            return Err(refuse(None, report.layers, format!("output {o}: the policy denies writing there")));
        }
    }
    let vm = spec.session_dir.join(DIR);
    std::fs::DirBuilder::new().mode(0o700).create(&vm)?;
    let copied = take_in(&spec, copy, &vm, &report)?;
    let plan = Plan {
        machine,
        data_sock: data_sock.clone(),
        parent: std::process::id(),
        host_kernel: microvm::guest::kernel_release()?,
        outputs: copy.outputs.len(),
        max_output: copy.max_bytes.saturating_add(copy.scratch_bytes),
        faults: crate::injected_faults(),
    };
    write_new(&vm.join("plan.json"), &serde_json::to_vec(&plan)?)?;
    let mut cmd = Command::new(spec.shim.with_file_name("broker-vm-run"));
    cmd.arg(&vm).env_clear().current_dir("/");
    let started = spawn_with_status(cmd, spec.stdio, vec![], None, Duration::from_secs(60));
    let (child, status) = started.map_err(|e| {
        // Killed or refused, its machine is gone before anyone retries.
        sweep(&spec.session_dir);
        let ran_nothing =
            read::<Started>(&vm.join("started.json")).is_some_and(|s| s.executable.is_none() && s.error.is_none());
        match e.downcast::<LaunchError>() {
            Ok(e) if ran_nothing => LaunchError { refused: Some(Refused::ExecutableMissing), ..e }.into(),
            Ok(e) => e.into(),
            Err(e) => e,
        }
    })?;
    let mut verified = report.layers;
    verified.extend(status.layers);
    Ok(SandboxHandle {
        pid: child.id(),
        child,
        verified,
        placeholders: vec![],
        seccomp: None,
        cgroup: None,
        copied: Some(copied),
    })
}

/// The workspace and the session's temporary directory, as one ext4 image;
/// the job, as another.
fn take_in(spec: &SandboxSpec, copy: &CopyIn, vm: &Path, report: &BackendReport) -> anyhow::Result<Copied> {
    let tmp = PathBuf::from(spec.env.get("TMPDIR").context("no TMPDIR")?);
    let (disk, ws) = (vm.join("disk"), vm.join("disk/ws"));
    std::fs::DirBuilder::new().mode(0o700).create(&disk)?;
    let n = stage(&spec.cwd, &ws, &spec.fs.deny_read, copy.max_bytes).map_err(|e| match e.downcast::<TooLarge>() {
        Ok(e) => refuse(Some(Refused::WorkspaceTooLarge), report.layers.clone(), e.to_string()),
        Err(e) => e.context("copying the workspace"),
    })?;
    // On the copy: what was checked is what runs.
    for (path, want) in &copy.inputs {
        let have = digest(&ws, path);
        if have.as_ref().ok() != Some(want) {
            let m = format!("{path}: {}", have.map_or_else(|e| format!("{e:#}"), |h| format!("digest {h}")));
            return Err(refuse(Some(Refused::InputMismatch), report.layers.clone(), m));
        }
    }
    let t = stage(&tmp, &disk.join("tmp"), &[], 64 << 20).context("copying the session's temporary directory")?;
    image(&disk, &vm.join("disk.img"), n.bytes + t.bytes, n.files + t.files, copy.scratch_bytes)?;
    std::fs::remove_dir_all(&disk)?;
    let m = std::fs::metadata(&spec.cwd)?;
    let mut rlimits: Vec<(i32, u64)> = spec
        .rlimits
        .iter()
        .map(|l| {
            let r = match l.resource {
                RlimitResource::Cpu => libc::RLIMIT_CPU,
                RlimitResource::FileSize => libc::RLIMIT_FSIZE,
                RlimitResource::OpenFiles => libc::RLIMIT_NOFILE,
                RlimitResource::AddressSpace => libc::RLIMIT_AS,
            };
            (r as i32, l.value)
        })
        .collect();
    if let Some(p) = spec.aggregate.processes {
        anyhow::ensure!(m.uid() != 0, "processes: not enforced for root");
        // Nothing else in the guest runs as this user, so its count of
        // processes and threads is the session's.
        rlimits.push((libc::RLIMIT_NPROC as i32, p));
    }
    let text = |p: &Path| p.to_str().map(str::to_owned).context("a path is not UTF-8");
    let argv = spec.argv.iter().map(|a| a.to_str().map(str::to_owned).context("argv is not UTF-8"));
    let job = Job {
        argv: argv.collect::<Result<_, _>>()?,
        env: spec.env.clone(),
        workspace: text(&spec.cwd)?,
        tmp: text(&tmp)?,
        home: spec.env.get("HOME").context("no HOME")?.clone(),
        outputs: copy.outputs.clone(),
        uid: m.uid(),
        gid: m.gid(),
        rlimits,
    };
    write_new(&vm.join("job"), &job.to_block()?)?;
    Ok(Copied { files: n.files, bytes: n.bytes, withheld: n.withheld })
}

fn image(from: &Path, to: &Path, bytes: u64, files: u64, scratch: u64) -> anyhow::Result<()> {
    let mkfs = MKFS.iter().find(|p| Path::new(p).is_file()).context("mkfs.ext4")?;
    // Every entry rounds up to a block and costs an inode; the rest is ext4's.
    let size = bytes.saturating_add(files.saturating_mul(8192)).saturating_mul(5) / 4 + scratch + (48 << 20);
    write_new(to, b"")?;
    std::fs::File::options().write(true).open(to)?.set_len(size)?;
    let inodes = (files * 2 + 65_536).to_string();
    let out = Command::new(mkfs)
        .args(["-q", "-F", "-m", "0", "-O", "^has_journal", "-E", "lazy_itable_init=1", "-N", &inodes, "-d"])
        .args([from, to])
        .env_clear()
        .stdin(Stdio::null())
        .output()?;
    anyhow::ensure!(out.status.success(), "mkfs.ext4: {}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(())
}

fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

pub fn executable(session_dir: &Path) -> Option<String> {
    let s: Started = read(&session_dir.join(DIR).join("started.json"))?;
    serde_json::to_string(&s.executable?).ok()
}

pub fn end(session_dir: &Path) -> Option<End> {
    let f: Finish = read(&session_dir.join(DIR).join("end.json"))?;
    Some(End {
        usage: crate::cgroup::Usage {
            memory_peak_bytes: f.machine.memory_peak_bytes,
            oom_kills: f.report.oom_kills + u64::from(f.machine.host_oom),
            cpu_usec: Some(f.machine.cpu_usec),
            ..Default::default()
        },
    })
}

/// The supervisor passes it to the workload.
pub fn signal(session_dir: &Path, sig: i32) {
    if let Ok(s) = std::os::unix::net::UnixDatagram::unbound() {
        let _ = s.send_to(&[sig as u8], session_dir.join(DIR).join("signal"));
    }
}

/// Wait until the session's machine is gone: its helper holds this lock
/// until it has removed it. True if it is.
fn gone(session_dir: &Path) -> bool {
    let vm = session_dir.join(DIR);
    let Ok(f) = std::fs::File::open(vm.join("lock")) else { return true };
    let end = Instant::now() + GONE;
    while f.try_lock_shared().is_err() {
        if Instant::now() > end {
            eprintln!("brokerd: the virtual machine of {} is still there", session_dir.display());
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // It ended before its time, and perhaps its helper with it: a killed
    // helper's machine dies, but its files stay until a sweep, which also
    // waits for the last of its processes.
    if !vm.join("end.json").exists() && !vm.join("swept").exists() {
        let swept = helper("sweep").stdin(Stdio::null()).stdout(Stdio::null()).status().is_ok_and(|s| s.success());
        if swept {
            let _ = std::fs::write(vm.join("swept"), "");
        } else {
            eprintln!("brokerd: could not sweep after {}", session_dir.display());
        }
        return swept;
    }
    true
}

/// Kill a session's supervisor, wherever it is, and wait for its machine:
/// the supervisor's end is the machine's (see [`super::supervise`]).
pub fn sweep(session_dir: &Path) -> Vec<i32> {
    let killed = kill(session_dir);
    gone(session_dir);
    killed
}

/// Kill it without waiting for its machine (ADR-081).
pub fn kill(session_dir: &Path) -> Vec<i32> {
    let vm = session_dir.join(DIR);
    let mut killed = vec![];
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        if supervises(&std::fs::read(e.path().join("cmdline")).unwrap_or_default(), &vm) {
            // SAFETY: plain kill(2).
            unsafe { libc::kill(pid, libc::SIGKILL) };
            killed.push(pid);
        }
    }
    killed
}

fn supervises(cmdline: &[u8], vm: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut a = cmdline.split(|b| *b == 0);
    let name = a.next().and_then(|p| p.rsplit(|b| *b == b'/').next());
    name == Some(b"broker-vm-run") && a.next() == Some(vm.as_os_str().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_sessions_supervisor_is_swept() {
        let vm = Path::new("/r/s/A/vm");
        assert!(supervises(b"/x/broker-vm-run\0/r/s/A/vm\0", vm));
        for no in [&b"/x/broker-vm-run\0/r/s/AB/vm\0"[..], b"vi\0/r/s/A/vm\0", b"/x/broker-vm-run\0", b""] {
            assert!(!supervises(no, vm), "{}", String::from_utf8_lossy(no));
        }
    }

    /// Without the helper the tier is missing, with a reason, and that is
    /// an ordinary user's machine: no layer is quietly taken as present.
    #[test]
    fn a_host_without_the_helper_has_no_tier() {
        if Path::new(HELPER).exists() {
            return;
        }
        let r = probe();
        assert!(!r.ok() && r.missing_required().iter().any(|l| l.name == "vm-helper"), "{:?}", r.layers);
    }
}
