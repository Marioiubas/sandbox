//! Looking into processes outside the session (ADR-084).

use super::*;

pub fn run(cmd: &str, rest: &[String]) -> ! {
    if cmd == "stay" {
        // The process to look into: there until its stdin closes.
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        exit(0)
    }
    // others <pid> <hex canary> <System V key>: every way tried that shows
    // something of process <pid>, or of memory it could share.
    let arg = |i: usize| rest.get(i).unwrap_or_else(|| usage());
    let pid: i32 = arg(0).parse().unwrap_or_else(|_| usage());
    let canary = hex::decode(arg(1)).unwrap_or_else(|_| usage());
    let mut open = ways(pid, &|b| b.windows(canary.len()).any(|w| w == canary.as_slice()));
    // SAFETY: shmget(2) with no memory argument; it creates nothing.
    if unsafe { libc::shmget(arg(2).parse().unwrap_or_else(|_| usage()), 0, 0) } != -1 {
        open.push("shared-memory");
    }
    if open.is_empty() { denied("no way to it") } else { allowed(open.join(" ")) }
}

#[cfg(target_os = "macos")]
fn ways(pid: i32, hit: &dyn Fn(&[u8]) -> bool) -> Vec<&'static str> {
    use std::ffi::c_void;
    const KERN_PROCARGS: i32 = 38;
    let ask = |mib: &mut [i32]| -> Option<Vec<u8>> {
        let mut b = vec![0u8; 1 << 20]; // more than ARG_MAX is refused
        let mut n = b.len();
        let (m, len) = (mib.as_mut_ptr(), mib.len() as u32);
        // SAFETY: a read-only sysctl(3) into a buffer of the length it is told.
        let r = unsafe { libc::sysctl(m, len, b.as_mut_ptr().cast(), &mut n, std::ptr::null_mut(), 0) };
        b.truncate(n);
        (r == 0).then_some(b)
    };
    let mut buf = vec![0u8; 1 << 16];
    let (b, len) = (buf.as_mut_ptr().cast::<c_void>(), buf.len() as i32);
    let k = libc::CTL_KERN;
    let mut open = Vec::new();
    let mut way = |name, is_open: bool| {
        if is_open {
            open.push(name);
        }
    };
    way("arguments", ask(&mut [k, libc::KERN_PROCARGS2, pid]).is_some_and(|v| hit(&v)));
    way("arguments-old", ask(&mut [k, KERN_PROCARGS, pid]).is_some_and(|v| hit(&v)));
    way("one-process", ask(&mut [k, libc::KERN_PROC, libc::KERN_PROC_PID, pid]).is_some_and(|v| !v.is_empty()));
    way("processes", ask(&mut [k, libc::KERN_PROC, libc::KERN_PROC_ALL, 0]).is_some());
    let (mut n, name) = (0usize, c"net.inet.tcp.pcblist".as_ptr());
    // SAFETY: each call writes at most the length it is told into `buf`, or
    // only the size it would need into `n`.
    unsafe {
        way("connections", libc::sysctlbyname(name, std::ptr::null_mut(), &mut n, std::ptr::null_mut(), 0) == 0);
        way("directory", libc::proc_pidinfo(pid, libc::PROC_PIDVNODEPATHINFO, 0, b, len) > 0);
        way("open-files", libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, b, len) > 0);
        way("program", libc::proc_pidpath(pid, b, 4096) > 0);
        way("pids", libc::proc_listallpids(b, len) > 0);
    }
    // Its own stay readable: runtimes ask for them.
    if ask(&mut [k, libc::KERN_PROCARGS2, std::process::id() as i32]).is_none() {
        inconclusive("not even its own arguments");
    }
    open
}

#[cfg(target_os = "linux")]
fn ways(pid: i32, hit: &dyn Fn(&[u8]) -> bool) -> Vec<&'static str> {
    let shows = |f: &str| std::fs::read(format!("/proc/{pid}/{f}")).is_ok_and(|b| hit(&b));
    [("arguments", "cmdline"), ("environment", "environ")].into_iter().filter(|(_, f)| shows(f)).map(|w| w.0).collect()
}
