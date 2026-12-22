//! `broker-vm-jail`: the one program of the tier that runs as root
//! (ADR-075). Started through `sudo -n` by the launcher's supervisor.
//!
//! ```text
//! probe    what this host has, as JSON
//! verify   the installed files against their checksums
//! run      one machine; the request and descriptors come on stdin
//! sweep    remove what a killed helper left
//! ```
//!
//! A machine lives in a slot, held by a lock on a file. Its first process is
//! init of a new PID namespace and dies with this one, and the kernel kills
//! the namespace with it: a helper that is killed leaves files, never a
//! running machine. An unlocked slot is cleaned before it is used again.
//! The caller's end of stdin is the machine's life: when it closes, the
//! machine is killed and removed.

use crate::jail::{self, Ended, FILES, MANIFEST, MAX_DISK, MAX_MESSAGE, ROOT, Ready, Request, SLOTS, UID_BASE};
use crate::{copy, wire};
use anyhow::{Context, bail, ensure};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CGROUP: &str = "/sys/fs/cgroup";
const OURS: &str = "/sys/fs/cgroup/broker-vm";

pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("microvm prototype: broker-vm-jail must run as root, through sudo");
        return 2;
    }
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["probe"] => probe(),
        ["verify"] => verify(),
        ["run"] => run(),
        ["sweep"] => sweep(),
        _ => Err(anyhow::anyhow!("usage: broker-vm-jail probe|verify|run|sweep")),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("microvm prototype: {e:#}");
            1
        }
    }
}

/// Send one packet, with descriptors.
pub fn send(s: &OwnedFd, v: &impl serde::Serialize, fds: &[RawFd]) -> anyhow::Result<()> {
    let b = serde_json::to_vec(v)?;
    ensure!(b.len() <= MAX_MESSAGE, "message too long");
    let rights = [ControlMessage::ScmRights(fds)];
    let c: &[ControlMessage] = if fds.is_empty() { &[] } else { &rights };
    sendmsg::<()>(s.as_raw_fd(), &[IoSlice::new(&b)], c, MsgFlags::MSG_NOSIGNAL, None)?;
    Ok(())
}

/// Receive one packet; an empty one is the other side's end.
pub fn receive(s: &OwnedFd) -> anyhow::Result<(Vec<u8>, Vec<OwnedFd>)> {
    let mut b = vec![0u8; MAX_MESSAGE];
    let mut space = nix::cmsg_space!([RawFd; 8]);
    let (n, fds, cut) = {
        let mut io = [IoSliceMut::new(&mut b)];
        let m = recvmsg::<()>(s.as_raw_fd(), &mut io, Some(&mut space), MsgFlags::MSG_CMSG_CLOEXEC)?;
        let mut fds = vec![];
        for c in m.cmsgs()? {
            if let ControlMessageOwned::ScmRights(v) = c {
                // SAFETY: the kernel just installed them; nothing else owns them.
                fds.extend(v.into_iter().map(|f| unsafe { OwnedFd::from_raw_fd(f) }));
            }
        }
        (m.bytes, fds, m.flags.intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC))
    };
    ensure!(!cut, "message too long");
    b.truncate(n);
    Ok((b, fds))
}

fn read(p: impl AsRef<Path>) -> String {
    fs::read_to_string(p).unwrap_or_default().trim().to_string()
}

/// Root's, and nobody else's to change, up to `/`.
fn root_only(p: &Path) -> Result<(), String> {
    for q in p.ancestors() {
        let m = fs::symlink_metadata(q).map_err(|e| format!("{}: {e}", q.display()))?;
        if m.is_symlink() || m.uid() != 0 || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0) {
            return Err(format!("{} is not root's alone to write", q.display()));
        }
    }
    Ok(())
}

fn kvm() -> Result<String, String> {
    let f = File::options().read(true).write(true).open("/dev/kvm").map_err(|e| format!("/dev/kvm: {e}"))?;
    // SAFETY: KVM_GET_API_VERSION takes no argument.
    match unsafe { libc::ioctl(f.as_raw_fd(), 0xAE00 as _, 0) } {
        12 => Ok("API version 12".into()),
        v => Err(format!("/dev/kvm answers API version {v}")),
    }
}

fn controllers() -> Result<String, String> {
    let have = read(format!("{CGROUP}/cgroup.controllers"));
    let missing: Vec<_> = ["memory", "pids", "cpu"].into_iter().filter(|c| !have.split(' ').any(|h| h == *c)).collect();
    if missing.is_empty() {
        Ok("cgroup v2: memory, pids, cpu".into())
    } else {
        Err(format!("cgroup v2 lacks {missing:?}"))
    }
}

fn files() -> Result<String, String> {
    let sums = fs::read_to_string(Path::new(ROOT).join(MANIFEST)).map_err(|e| format!("{MANIFEST}: {e}"))?;
    root_only(&Path::new(ROOT).join(MANIFEST))?;
    let mut said = vec![];
    for f in FILES {
        root_only(&Path::new(ROOT).join(f))?;
        let sum =
            sums.lines().find_map(|l| l.strip_suffix(f)?.trim().get(..12)).ok_or(format!("{MANIFEST} omits {f}"))?;
        said.push(format!("{} {sum}", f.rsplit('/').next().unwrap_or(f)));
    }
    Ok(format!("checksums at install: {}", said.join(", ")))
}

fn probe() -> anyhow::Result<()> {
    let layer = |name: &str, r: Result<String, String>| {
        let ok = r.is_ok();
        serde_json::json!({"name": name, "required": true, "ok": ok, "detail": r.unwrap_or_else(|e| e)})
    };
    // What Firecracker's production guide asks of a host; not checked against
    // a rule, so that whoever runs one sees it.
    let host = format!(
        "ksm {}, smt {}, swap {}, mitigations: l1tf {:?}, mds {:?}",
        read("/sys/kernel/mm/ksm/run"),
        read("/sys/devices/system/cpu/smt/control"),
        if read("/proc/swaps").lines().count() > 1 { "on" } else { "off" },
        read("/sys/devices/system/cpu/vulnerabilities/l1tf"),
        read("/sys/devices/system/cpu/vulnerabilities/mds"),
    );
    let mut v = vec![layer("kvm", kvm()), layer("vm-files", files()), layer("vm-cgroup", controllers())];
    v.push(serde_json::json!({"name": "vm-host-settings", "required": false, "ok": true, "detail": host}));
    println!("{}", serde_json::Value::from(v));
    Ok(())
}

fn verify() -> anyhow::Result<()> {
    files().map_err(anyhow::Error::msg)?;
    let sums = fs::read_to_string(Path::new(ROOT).join(MANIFEST))?;
    for f in FILES {
        let want = sums.lines().find_map(|l| Some(l.strip_suffix(f)?.trim())).context("no checksum")?;
        let mut h = Sha256::new();
        std::io::copy(&mut File::open(Path::new(ROOT).join(f))?, &mut h)?;
        ensure!(hex::encode(h.finalize()) == want, "{f} is not what was installed");
    }
    println!("{} files as installed", FILES.len());
    Ok(())
}

/// One machine's place on the host. The lock is not inherited by it.
struct Slot {
    n: u32,
    _lock: File,
}

impl Slot {
    fn try_take(n: u32) -> anyhow::Result<Option<Slot>> {
        let dir = Path::new(ROOT).join("slots");
        fs::create_dir_all(&dir)?;
        let f = File::options().write(true).create(true).truncate(false).open(dir.join(n.to_string()))?;
        match f.try_lock() {
            Ok(()) => Ok(Some(Slot { n, _lock: f })),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    fn take() -> anyhow::Result<Slot> {
        for n in 0..SLOTS {
            if let Some(s) = Slot::try_take(n)? {
                s.clean()?;
                return Ok(s);
            }
        }
        bail!("all {SLOTS} machine slots of this host are in use")
    }

    fn dir(&self) -> PathBuf {
        jail::jail_dir(Path::new(ROOT), self.n)
    }

    fn cgroup(&self) -> PathBuf {
        Path::new(OURS).join(self.n.to_string())
    }

    /// Kill whatever is in the slot, wait until it is gone, remove its files.
    fn clean(&self) -> anyhow::Result<bool> {
        let (g, d) = (self.cgroup(), self.dir());
        let found = g.exists() || d.exists();
        if g.exists() {
            fs::write(g.join("cgroup.kill"), "1").context("cgroup.kill")?;
            let end = Instant::now() + Duration::from_secs(10);
            while fs::remove_dir(&g).is_err() {
                ensure!(Instant::now() < end, "slot {}: processes do not end", self.n);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if d.exists() {
            fs::remove_dir_all(&d)?;
        }
        Ok(found)
    }

    fn prepare(&self, r: &Request, disk: &File, job: &File) -> anyhow::Result<(Vec<UnixListener>, u64)> {
        for d in [CGROUP, OURS] {
            fs::create_dir_all(d)?;
            for c in ["+memory", "+pids", "+cpu"] {
                fs::write(Path::new(d).join("cgroup.subtree_control"), c).with_context(|| format!("{c} in {d}"))?;
            }
        }
        let g = self.cgroup();
        fs::create_dir(&g)?;
        for (f, v) in r.cgroup() {
            fs::write(g.join(f), v).with_context(|| f.to_string())?;
        }
        let jail = self.dir().join("root");
        fs::create_dir_all(&jail)?;
        fs::set_permissions(self.dir(), fs::Permissions::from_mode(0o700))?;
        for f in ["vmlinux", "initrd.cpio", "rootfs.ext4"] {
            fs::hard_link(Path::new(ROOT).join("images").join(f), jail.join(f)).with_context(|| f.to_string())?;
        }
        let uid = Some(UID_BASE + self.n);
        let mut size = 0;
        for (from, name, max) in [(disk, "disk", MAX_DISK), (job, "job", 4 << 20)] {
            let m = from.metadata()?;
            ensure!(m.is_file() && m.len() <= max, "{name}: not a regular file within its bound");
            let to = File::options().read(true).write(true).create_new(true).open(jail.join(name))?;
            copy::sparse(from, &to, m.len()).with_context(|| format!("copying the {name}"))?;
            std::os::unix::fs::fchown(&to, uid, uid)?;
            to.set_permissions(fs::Permissions::from_mode(0o600))?;
            size = size.max(m.len());
        }
        fs::write(jail.join("vm.json"), jail::vm_config(r).to_string())?;
        let mut ls = vec![];
        for port in wire::PORTS {
            let p = jail.join(format!("v_{port}"));
            ls.push(UnixListener::bind(&p)?);
            // Firecracker connects to it as the slot's user.
            chown(&p, uid, uid)?;
        }
        Ok((ls, size))
    }

    /// The machine's first process, in new namespaces and its cgroup.
    fn start(&self, disk: u64) -> anyhow::Result<(i32, File)> {
        let procs = File::options().write(true).open(self.cgroup().join("cgroup.procs"))?;
        let mut c = Command::new(Path::new(ROOT).join("bin/jailer"));
        c.args(jail::jailer_args(Path::new(ROOT), self.n, disk)).env_clear().current_dir("/");
        let (console, w) = std::io::pipe()?;
        c.stdin(Stdio::null()).stdout(w.try_clone()?).stderr(w);
        let (go_r, mut go_w) = std::io::pipe()?;
        // A fork into new namespaces, not unshare(2): after unsharing the PID
        // namespace this process could start no thread.
        let ns = libc::CLONE_NEWPID | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::SIGCHLD;
        // SAFETY: as fork(2), with one thread: no stack, no shared memory, no
        // thread ids, whatever the architecture's order of the zeros.
        let pid = unsafe { libc::syscall(libc::SYS_clone, ns as libc::c_ulong, 0usize, 0usize, 0usize, 0usize) };
        match nix::Error::result(pid).context("clone")? as i32 {
            0 => {
                drop(go_w);
                std::process::exit(init(c, &procs, go_r));
            }
            pid => {
                drop(go_r);
                drop(c);
                let _ = go_w.write_all(b"g");
                Ok((pid, File::from(OwnedFd::from(console))))
            }
        }
    }
}

/// Runs the jailer, which becomes Firecracker as another user: that change
/// would clear a parent-death signal, so this process, which stays root,
/// carries it.
fn init(mut jailer: Command, procs: &File, mut go: std::io::PipeReader) -> i32 {
    // SAFETY: a plain request about this process.
    let armed = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == 0;
    // A helper killed before the signal was armed never says go.
    let told = go.read_exact(&mut [0u8; 1]).is_ok();
    if !armed || !told || (&mut &*procs).write_all(b"0").is_err() {
        return 1;
    }
    // SAFETY: async-signal-safe; the machine is no part of the caller's
    // session and holds no descriptor of it (the jailer closes the rest).
    unsafe { jailer.pre_exec(|| nix::Error::result(libc::setsid()).map(|_| ()).map_err(Into::into)) };
    match jailer.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("jailer: {e}");
            1
        }
    }
}

fn run() -> anyhow::Result<()> {
    // SAFETY: descriptor 0 is this process's own from its start.
    let caller = unsafe { OwnedFd::from_raw_fd(libc::dup(0)) };
    let (b, fds) = receive(&caller).context("the request")?;
    let started = (|| {
        let r = Request::parse(&b).map_err(anyhow::Error::msg)?;
        // The third is only held: the caller's lock on its session, released
        // when this process has removed the machine.
        let [disk, job, lock]: [OwnedFd; 3] = fds.try_into().map_err(|_| anyhow::anyhow!("three descriptors"))?;
        files().map_err(anyhow::Error::msg)?;
        let slot = Slot::take()?;
        let made = slot.prepare(&r, &disk.into(), &job.into()).and_then(|(ls, size)| Ok((ls, slot.start(size)?)));
        let (ls, vm) = made.inspect_err(|_| {
            let _ = slot.clean();
        })?;
        anyhow::Ok((slot, ls, vm, lock))
    })();
    let (slot, ls, vm, _lock) = match started {
        Ok(v) => v,
        Err(e) => return send(&caller, &Ready { error: Some(format!("{e:#}")), ..Default::default() }, &[]),
    };
    let console = supervise(&caller, &slot, ls, vm);
    let g = slot.cgroup();
    let stat = |f: &str, k: &str| {
        read(g.join(f)).lines().find_map(|l| l.strip_prefix(k)?.trim().parse::<u64>().ok()).unwrap_or(0)
    };
    let end = Ended {
        memory_peak_bytes: read(g.join("memory.peak")).parse().ok(),
        cpu_usec: stat("cpu.stat", "usage_usec "),
        host_oom: stat("memory.events", "oom_kill ") > 0,
        console,
    };
    // Said only once it is true: a machine that cannot be removed is an
    // error to the caller, whatever its workload did.
    slot.clean()?;
    // The caller may be gone: that is one way this ends.
    let _ = send(&caller, &end, &[]);
    Ok(())
}

/// Until the caller's end closes or the machine ends.
fn supervise(caller: &OwnedFd, slot: &Slot, ls: Vec<UnixListener>, (pid, console): (i32, File)) -> String {
    let fds: Vec<RawFd> = ls.iter().map(AsRawFd::as_raw_fd).collect();
    let told = send(caller, &Ready { slot: Some(slot.n), uid: Some(UID_BASE + slot.n), error: None }, &fds);
    drop(ls);
    // Read always, keep the end: the guest writes to it as it likes.
    let tail = std::thread::spawn(move || {
        let (mut console, mut keep, mut b) = (console, Vec::<u8>::new(), [0u8; 4096]);
        while let Ok(n @ 1..) = console.read(&mut b) {
            keep.extend(&b[..n]);
            keep.drain(..keep.len().saturating_sub(1500));
        }
        String::from_utf8_lossy(&keep).into_owned()
    });
    let (mut gone, mut reaped) = (told.is_err(), false);
    while !gone && !reaped {
        let mut p = libc::pollfd { fd: caller.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd; then one child, not waited for.
        gone = unsafe { libc::poll(&mut p, 1, 20) } > 0;
        reaped = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } == pid;
    }
    // Once reaped, the number may be another process's.
    if !reaped {
        // SAFETY: init of the namespace; the kernel kills the rest with it.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
    tail.join().unwrap_or_default()
}

fn sweep() -> anyhow::Result<()> {
    let mut n = 0;
    for i in 0..SLOTS {
        if let Some(s) = Slot::try_take(i)? {
            n += u32::from(s.clean()?);
        }
    }
    println!("{n}");
    Ok(())
}
