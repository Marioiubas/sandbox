//! PID 1 of the guest.

use crate::wire::{self, Job, Report};
use anyhow::Context;
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Shown to the workload from the root drive, read-only; nothing else is.
const SYSTEM: &[&str] = &["usr", "bin", "sbin", "lib", "lib32", "lib64", "etc", "opt"];
const NEW_ROOT: &str = "/n";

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

/// The workload's root: an allowlist on a tmpfs, the workspace at its own
/// path, a private /tmp.
fn build_root(job: &Job) -> anyhow::Result<()> {
    for d in ["/base", NEW_ROOT] {
        std::fs::create_dir_all(d)?;
    }
    mount("/dev/vda", "/base", "ext4", libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV)?;
    mount("tmpfs", NEW_ROOT, "tmpfs", libc::MS_NOSUID)?;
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
    for (kind, d) in [("proc", "proc"), ("devtmpfs", "dev"), ("tmpfs", "tmp")] {
        let to = format!("{NEW_ROOT}/{d}");
        std::fs::create_dir(&to)?;
        mount(kind, &to, kind, libc::MS_NOSUID)?;
    }
    let ws = format!("{NEW_ROOT}{}", job.workspace);
    std::fs::create_dir_all(&ws)?;
    mount("/dev/vdb", &ws, "ext4", libc::MS_NOSUID | libc::MS_NODEV)?;
    // The mounts on it stay as they are; the root itself is done.
    mount("none", NEW_ROOT, "none", libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID)
}

fn spawn(job: &Job) -> anyhow::Result<std::process::Child> {
    let (uid, gid, limits) = (job.uid, job.gid, job.rlimits.clone());
    let (root, cwd) = (CString::new(NEW_ROOT)?, CString::new(job.workspace.as_str())?);
    let mut c = Command::new(&job.argv[0]);
    c.args(&job.argv[1..]).env_clear();
    c.envs([
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("HOME", "/tmp"),
        ("TMPDIR", "/tmp"),
    ]);
    c.envs(&job.env);
    c.stdin(Stdio::null()).stdout(Stdio::from(vsock(wire::STDOUT)?)).stderr(Stdio::from(vsock(wire::STDERR)?));
    // SAFETY: only async-signal-safe calls on data prepared above. Root is
    // given up last, after chroot; no_new_privs keeps it given up.
    unsafe {
        c.pre_exec(move || {
            cvt(libc::setsid())?;
            cvt(libc::chroot(root.as_ptr()))?;
            cvt(libc::chdir(cwd.as_ptr()))?;
            cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            for &(res, v) in &limits {
                let l = libc::rlimit { rlim_cur: v as libc::rlim_t, rlim_max: v as libc::rlim_t };
                cvt(libc::setrlimit(res as _, &l))?;
            }
            cvt(libc::setgroups(0, std::ptr::null()))?;
            cvt(libc::setgid(gid))?;
            cvt(libc::setuid(uid))?;
            Ok(())
        })
    };
    c.spawn().with_context(|| format!("cannot run {}", job.argv[0]))
}

/// A regular file below the workspace, reached without a symbolic link.
fn output(job: &Job, rel: &str) -> Option<(u64, std::fs::File)> {
    let ws = PathBuf::from(format!("{NEW_ROOT}{}", job.workspace));
    let p = ws.join(rel);
    if p.canonicalize().ok()? != p {
        return None;
    }
    let f = std::fs::File::open(&p).ok()?;
    let m = f.metadata().ok()?;
    (m.is_file() && m.mode() & libc::S_IFMT == libc::S_IFREG).then_some((m.len(), f))
}

fn run() -> anyhow::Result<()> {
    std::fs::create_dir_all("/dev")?;
    let _ = mount("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID);
    let mut control = vsock(wire::CONTROL).context("control")?;
    let kernel = kernel_release()?;
    let result = (|| {
        let job = Job::read(std::fs::File::open("/dev/vdc")?)?;
        build_root(&job)?;
        loopback_up()?;
        if job.egress {
            bridge()?;
        }
        let status = spawn(&job)?.wait()?;
        // SAFETY: everything but this process; nothing outlives the workload.
        unsafe { libc::kill(-1, libc::SIGKILL) };
        anyhow::Ok((job, status))
    })();
    match result {
        Err(e) => {
            let r = Report { kernel, error: Some(format!("{e:#}")), ..Default::default() };
            wire::write_json(&mut control, &r)?;
        }
        Ok((job, status)) => {
            let r = Report { kernel, exit_code: status.code(), signal: status.signal(), error: None };
            wire::write_json(&mut control, &r)?;
            for o in &job.outputs {
                match output(&job, o) {
                    Some((n, mut f)) => wire::write_output(&mut control, Some((n, &mut f as &mut dyn Read)))?,
                    None => wire::write_output(&mut control, None)?,
                }
            }
        }
    }
    control.flush()?;
    // The host answers once it has everything; then the machine may go.
    let _ = control.read(&mut [0u8; 1]);
    Ok(())
}

pub fn init() -> ! {
    if let Err(e) = run() {
        println!("microvm prototype guest: {e:#}");
    }
    // SAFETY: ends the guest; with reboot=k Firecracker exits.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        libc::_exit(1)
    }
}
