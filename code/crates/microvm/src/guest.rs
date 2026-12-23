//! PID 1 of the guest (ADR-075). It builds the workload's root, checks as
//! the workload's user that it holds, tells the host what will run, and
//! starts it only when the host says so.

use crate::wire::{self, Check, Executable, HashedFile, Job, Report, Started};
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Shown to the workload from the root drive, read-only; nothing else is.
const SYSTEM: &[&str] = &["usr", "bin", "sbin", "lib", "lib32", "lib64", "etc", "opt"];
const NEW_ROOT: &str = "/n";
/// The host's `PATH` names directories this root does not have.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const DEVICES: &[&str] = &["null", "zero", "full", "random", "urandom"];

fn cvt(r: libc::c_int) -> std::io::Result<libc::c_int> {
    if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(r) }
}

pub fn kernel_release() -> std::io::Result<String> {
    // SAFETY: utsname is plain data; uname fills and NUL-terminates it.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    cvt(unsafe { libc::uname(&mut u) })?;
    Ok(unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned())
}

fn mount(src: &str, dst: &str, kind: &str, flags: libc::c_ulong) -> anyhow::Result<()> {
    let c = |s: &str| CString::new(s);
    let (s, d, k) = (c(src)?, c(dst)?, c(kind)?);
    // SAFETY: three NUL-terminated strings; no data argument.
    cvt(unsafe { libc::mount(s.as_ptr(), d.as_ptr(), k.as_ptr(), flags, std::ptr::null()) })
        .with_context(|| format!("mount {src} on {dst}"))?;
    Ok(())
}

/// A stream to the host (CID 2) on `port`, usable as a file.
fn vsock(port: u32) -> std::io::Result<std::fs::File> {
    // SAFETY: a new descriptor, owned below.
    let fd =
        unsafe { OwnedFd::from_raw_fd(cvt(libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0))?) };
    // SAFETY: sockaddr_vm is plain data.
    let mut a: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    a.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    a.svm_cid = libc::VMADDR_CID_HOST;
    a.svm_port = port;
    let len = std::mem::size_of_val(&a) as libc::socklen_t;
    // SAFETY: a valid address of the stated length.
    cvt(unsafe { libc::connect(fd.as_raw_fd(), (&raw const a).cast(), len) })?;
    Ok(fd.into())
}

fn loopback_up() -> std::io::Result<()> {
    // SAFETY: a throwaway socket and a zeroed ifreq naming `lo`.
    unsafe {
        let s = OwnedFd::from_raw_fd(cvt(libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0))?);
        let mut r: libc::ifreq = std::mem::zeroed();
        r.ifr_name[0] = b'l' as libc::c_char;
        r.ifr_name[1] = b'o' as libc::c_char;
        r.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        cvt(libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS as _, &r))?;
    }
    Ok(())
}

/// Guest loopback to the host's egress socket, over vsock. Firecracker does
/// not tell the host that a guest finished sending while it still receives:
/// a protocol that waits for that end of file hangs. HTTP and TLS do not.
fn bridge() -> std::io::Result<()> {
    let l = TcpListener::bind(("127.0.0.1", wire::EGRESS as u16))?;
    std::thread::spawn(move || {
        for tcp in l.incoming().flatten() {
            let _ = tcp.set_nodelay(true);
            std::thread::spawn(move || {
                let Ok(v) = vsock(wire::EGRESS) else { return };
                let (Ok(mut tr), Ok(mut vr)) = (tcp.try_clone(), v.try_clone()) else { return };
                let up = std::thread::spawn(move || {
                    let mut v = v;
                    let _ = std::io::copy(&mut tr, &mut v);
                    // SAFETY: half-close, so the host sees the end.
                    unsafe { libc::shutdown(v.as_raw_fd(), libc::SHUT_WR) };
                });
                let mut t = &tcp;
                let _ = std::io::copy(&mut vr, &mut t);
                let _ = tcp.shutdown(Shutdown::Write);
                let _ = up.join();
            });
        }
    });
    Ok(())
}

fn at_root(p: &str) -> String {
    format!("{NEW_ROOT}{p}")
}

/// The workload's root: an allowlist on a tmpfs, a few devices, the copied
/// workspace and temporary directory at their own paths, an empty home.
fn build_root(job: &Job) -> anyhow::Result<()> {
    let plain = |p: &str| p.starts_with('/') && !p.split('/').any(|c| c == ".." || c == ".");
    anyhow::ensure!([&job.workspace, &job.tmp, &job.home].iter().all(|p| plain(p)), "a path is not absolute");
    for d in ["/base", "/disk", NEW_ROOT] {
        std::fs::create_dir_all(d)?;
    }
    let safe = libc::MS_NOSUID | libc::MS_NODEV;
    mount("/dev/vda", "/base", "ext4", libc::MS_RDONLY | safe)?;
    mount("/dev/vdb", "/disk", "ext4", safe)?;
    mount("tmpfs", NEW_ROOT, "tmpfs", safe)?;
    std::fs::set_permissions(NEW_ROOT, std::fs::Permissions::from_mode(0o755))?;
    for n in SYSTEM {
        let (from, to) = (Path::new("/base").join(n), Path::new(NEW_ROOT).join(n));
        match std::fs::symlink_metadata(&from) {
            Ok(m) if m.is_symlink() => symlink(std::fs::read_link(&from)?, &to)?,
            Ok(m) if m.is_dir() => {
                std::fs::create_dir(&to)?;
                mount(&from.to_string_lossy(), &to.to_string_lossy(), "none", libc::MS_BIND)?;
            }
            _ => {}
        }
    }
    for (kind, d) in [("proc", "/proc"), ("tmpfs", "/tmp"), ("tmpfs", "/dev"), ("tmpfs", "/dev/shm")] {
        std::fs::create_dir(at_root(d))?;
        mount(kind, &at_root(d), kind, if d == "/dev" { libc::MS_NOSUID } else { safe })?;
    }
    std::fs::set_permissions(at_root("/dev"), std::fs::Permissions::from_mode(0o755))?;
    for n in DEVICES {
        let to = at_root(&format!("/dev/{n}"));
        std::fs::File::create(&to)?;
        mount(&format!("/dev/{n}"), &to, "none", libc::MS_BIND)?;
    }
    for (n, to) in [("fd", ""), ("stdin", "/0"), ("stdout", "/1"), ("stderr", "/2")] {
        symlink(format!("/proc/self/fd{to}"), at_root(&format!("/dev/{n}")))?;
    }
    std::fs::create_dir_all(at_root(&job.home))?;
    for (from, to) in [("/disk/ws", &job.workspace), ("/disk/tmp", &job.tmp)] {
        std::fs::create_dir_all(at_root(to))?;
        mount(from, &at_root(to), "none", libc::MS_BIND)?;
    }
    // The mounts on them stay as they are; the root and /dev are done.
    for d in ["", "/dev"] {
        let f = libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID;
        mount("none", &at_root(d), "none", f)?;
    }
    Ok(())
}

/// Give up root in the workload's root, for good. Async-signal-safe.
fn drop_to(uid: u32, gid: u32, root: &std::ffi::CStr, cwd: &std::ffi::CStr) -> std::io::Result<()> {
    // SAFETY: plain system calls on NUL-terminated strings.
    unsafe {
        cvt(libc::chroot(root.as_ptr()))?;
        cvt(libc::chdir(cwd.as_ptr()))?;
        cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        cvt(libc::setgroups(0, std::ptr::null()))?;
        cvt(libc::setgid(gid))?;
        cvt(libc::setuid(uid))?;
    }
    Ok(())
}

fn hash(p: &Path) -> std::io::Result<HashedFile> {
    let mut h = Sha256::new();
    std::io::copy(&mut std::fs::File::open(p)?, &mut h)?;
    Ok(HashedFile { path: p.display().to_string(), sha256: hex::encode(h.finalize()) })
}

/// `argv[0]` as the workload's `execvp` will find it, and the interpreter
/// its `#!` line names.
fn executable(argv0: &str) -> Option<Executable> {
    let runs = |p: &PathBuf| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
    let found = match argv0.contains('/') {
        true => Some(PathBuf::from(argv0)).filter(runs),
        false => PATH.split(':').map(|d| Path::new(d).join(argv0)).find(runs),
    };
    let real = found?.canonicalize().ok()?;
    let mut head = Vec::new();
    std::fs::File::open(&real).ok()?.take(256).read_to_end(&mut head).ok()?;
    let line = head.strip_prefix(b"#!").and_then(|l| l.split(|b| *b == b'\n').next());
    let interpreter = match line.and_then(|l| std::str::from_utf8(l).ok()?.split_whitespace().next()) {
        Some(i) => Some(hash(&Path::new(i).canonicalize().ok()?).ok()?),
        None => None,
    };
    let f = hash(&real).ok()?;
    Some(Executable { path: f.path, sha256: f.sha256, interpreter })
}

fn checks(job: &Job) -> Vec<Check> {
    let mut v = vec![];
    let mut say = |name: &str, ok: bool, detail: String| v.push(Check { name: name.into(), ok, detail });
    let wrote: Vec<_> = ["/", "/usr", "/etc", "/dev", &job.home]
        .into_iter()
        .filter(|d| std::fs::File::create_new(Path::new(d).join(".broker-probe")).is_ok())
        .collect();
    say("guest-read-only-root", wrote.is_empty(), format!("writable: {wrote:?}"));
    // SAFETY: plain queries.
    let (uid, nnp) = unsafe { (libc::getuid(), libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)) };
    let root_again = unsafe { libc::setuid(0) } == 0;
    say("guest-unprivileged", uid == job.uid && nnp == 1 && !root_again, format!("uid {uid}, no_new_privs {nnp}"));
    let nics: Vec<_> = std::fs::read_to_string("/proc/net/dev")
        .unwrap_or_else(|_| "unreadable:".into())
        .lines()
        .filter_map(|l| Some(l.split_once(':')?.0.trim().to_string()))
        .filter(|n| n != "lo")
        .collect();
    let outside = std::net::TcpStream::connect_timeout(&([1, 1, 1, 1], 443).into(), std::time::Duration::from_secs(2));
    say("guest-no-network", nics.is_empty() && outside.is_err(), format!("interfaces besides lo: {nics:?}"));
    let raw: Vec<_> = ["vda", "vdb", "vdc", "kmsg", "mem", "vsock"]
        .into_iter()
        .filter(|n| Path::new("/dev").join(n).exists())
        .collect();
    say("guest-devices", raw.is_empty(), format!("beyond the allowlist: {raw:?}"));
    v
}

/// Look from where the workload will stand. Before any thread exists.
fn look(job: &Job, kernel: &str) -> anyhow::Result<Started> {
    let (root, cwd) = (CString::new(NEW_ROOT)?, CString::new(job.workspace.as_str())?);
    let (r, w) = std::io::pipe()?;
    // SAFETY: this process has one thread, so the child may use everything.
    match cvt(unsafe { libc::fork() })? {
        0 => {
            drop(r);
            let s = match drop_to(job.uid, job.gid, &root, &cwd) {
                Ok(()) => Started {
                    kernel: kernel.into(),
                    checks: checks(job),
                    executable: job.argv.first().and_then(|a| executable(a)),
                    error: None,
                },
                Err(e) => Started { error: Some(format!("giving up root: {e}")), ..Default::default() },
            };
            let ok = wire::write_json(w, &s).is_ok();
            // SAFETY: ends the child without running the parent's cleanup.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) }
        }
        pid => {
            drop(w);
            let s = wire::read_json(r);
            // SAFETY: reaps the child just forked.
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            Ok(s?)
        }
    }
}

fn spawn(job: &Job) -> anyhow::Result<std::process::Child> {
    let (uid, gid, limits) = (job.uid, job.gid, job.rlimits.clone());
    let (root, cwd) = (CString::new(NEW_ROOT)?, CString::new(job.workspace.as_str())?);
    let mut c = Command::new(&job.argv[0]);
    c.args(&job.argv[1..]).env_clear();
    c.envs(&job.env).env("PATH", PATH).env("HOME", &job.home).env("TMPDIR", &job.tmp);
    c.stdin(Stdio::null()).stdout(Stdio::from(vsock(wire::STDOUT)?)).stderr(Stdio::from(vsock(wire::STDERR)?));
    // SAFETY: only async-signal-safe calls on data prepared above. Root is
    // given up last, after chroot; no_new_privs keeps it given up.
    unsafe {
        c.pre_exec(move || {
            cvt(libc::setsid())?;
            for &(res, v) in &limits {
                let l = libc::rlimit { rlim_cur: v as libc::rlim_t, rlim_max: v as libc::rlim_t };
                cvt(libc::setrlimit(res as _, &l))?;
            }
            drop_to(uid, gid, &root, &cwd)
        })
    };
    c.spawn().with_context(|| format!("cannot run {}", job.argv[0]))
}

/// A regular file below the workspace, reached without a symbolic link.
fn output(rel: &str) -> Option<(u64, bool, std::fs::File)> {
    let ws = Path::new("/disk/ws");
    let p = ws.join(rel);
    if p.canonicalize().ok()? != p {
        return None;
    }
    let f = std::fs::File::open(&p).ok()?;
    let m = f.metadata().ok()?;
    m.is_file().then_some((m.len(), m.mode() & 0o100 != 0, f))
}

fn oom_kills() -> u64 {
    let v = std::fs::read_to_string("/proc/vmstat").unwrap_or_default();
    v.lines().find_map(|l| l.strip_prefix("oom_kill ")?.trim().parse().ok()).unwrap_or(0)
}

/// Wait for the workload, reaping whatever else ends.
fn wait(pid: i32) -> std::io::Result<(Option<i32>, Option<i32>)> {
    loop {
        let mut st = 0;
        // SAFETY: one status word.
        match cvt(unsafe { libc::waitpid(-1, &mut st, 0) }) {
            Ok(p) if p == pid && libc::WIFEXITED(st) => return Ok((Some(libc::WEXITSTATUS(st)), None)),
            Ok(p) if p == pid => return Ok((None, Some(libc::WTERMSIG(st)))),
            Err(e) if e.kind() != std::io::ErrorKind::Interrupted => return Err(e),
            _ => {}
        }
    }
}

fn setup() -> anyhow::Result<Job> {
    std::fs::create_dir_all("/proc")?;
    mount("proc", "/proc", "proc", libc::MS_NOSUID)?;
    // As on a host with far more memory than one session: a large allocation
    // succeeds, and using it ends the workload, which is then reported as
    // `memory_limit`. The kernel's default refuses one larger than the guest.
    std::fs::write("/proc/sys/vm/overcommit_memory", "1").context("overcommit")?;
    let job: Job = wire::read_json(std::fs::File::open("/dev/vdc")?)?;
    loopback_up()?;
    build_root(&job)?;
    Ok(job)
}

fn run() -> anyhow::Result<()> {
    std::fs::create_dir_all("/dev")?;
    // The kernel may have mounted it already.
    let _ = mount("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID);
    let mut control = vsock(wire::CONTROL).context("control")?;
    let kernel = kernel_release()?;
    let (job, started) = match setup().and_then(|j| look(&j, &kernel).map(|s| (j, s))) {
        Ok(v) => v,
        Err(e) => (Job::default(), Started { kernel, error: Some(format!("{e:#}")), ..Default::default() }),
    };
    wire::write_json(&mut control, &started)?;
    let mut b = [0u8; 1];
    control.read_exact(&mut b)?;
    anyhow::ensure!(b[0] == wire::GO, "not told to start");
    bridge()?;
    let child = spawn(&job);
    let pid = child.as_ref().map(|c| c.id() as i32).unwrap_or(0);
    // Signals for the workload; the machine ends when the host has
    // everything, or is gone.
    let mut from_host = control.try_clone()?;
    std::thread::spawn(move || {
        loop {
            match from_host.read(&mut b) {
                Ok(1) if b[0] != wire::DONE => {
                    if pid > 0 && b[0] < 64 {
                        // SAFETY: the workload leads its own process group.
                        unsafe { libc::kill(-pid, b[0].into()) };
                    }
                }
                _ => off(),
            }
        }
    });
    let ended = child.and_then(|_| Ok(wait(pid)?));
    // SAFETY: everything but this process; nothing outlives the workload.
    unsafe { libc::kill(-1, libc::SIGKILL) };
    let report = match ended {
        Ok((exit_code, signal)) => Report { exit_code, signal, oom_kills: oom_kills(), error: None },
        Err(e) => Report { error: Some(format!("{e:#}")), ..Default::default() },
    };
    wire::write_json(&mut control, &report)?;
    for o in &job.outputs {
        match output(o) {
            Some((n, x, mut f)) => wire::write_output(&mut control, Some((n, x, &mut f as &mut dyn Read)))?,
            None => wire::write_output(&mut control, None)?,
        }
    }
    control.flush()?;
    // The thread above ends the machine.
    loop {
        std::thread::park();
    }
}

fn off() -> ! {
    // SAFETY: ends the guest; with reboot=k Firecracker exits.
    unsafe {
        libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        libc::_exit(1)
    }
}

pub fn init() -> ! {
    if let Err(e) = run() {
        println!("microvm prototype guest: {e:#}");
        // The serial line drains slowly, and the host shows its end.
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    off()
}
