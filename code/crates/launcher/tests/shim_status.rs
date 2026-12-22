//! The shim starts the agent only if brokerd has been told, so a brokerd
//! that died during the launch leaves no workload behind (ADR-063).
#![cfg(unix)]

use launcher::shim::{SHIM_EXIT_REFUSED, STATUS_FD, ShimSpec};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Run `touch FILE` through the shim; returns its exit code, whether the
/// agent ran, and what the status pipe carried.
fn run(brokerd_alive: bool) -> (Option<i32>, bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let ran = dir.path().join("ran");
    let (mut r, w) = std::io::pipe().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broker-sandbox-shim"));
    let spec = ShimSpec { v: 1, ..Default::default() }.encode();
    cmd.args(["--spec", &spec, "--", "/usr/bin/touch"]).arg(&ran);
    let fd = w.as_raw_fd();
    // SAFETY: dup2 and fcntl are async-signal-safe. dup2 onto itself would
    // keep close-on-exec, so it is cleared either way.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, STATUS_FD) < 0 || libc::fcntl(STATUS_FD, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
    };
    let mut said = String::new();
    let status = if brokerd_alive {
        let mut c = cmd.spawn().unwrap();
        drop(w);
        r.read_to_string(&mut said).unwrap();
        c.wait().unwrap()
    } else {
        drop(r);
        cmd.status().unwrap()
    };
    (status.code(), ran.exists(), said)
}

/// One test, not two: a second thread forking at the wrong moment would
/// hold the pipe's reading end open.
#[test]
fn no_agent_starts_once_brokerd_is_gone() {
    let (code, ran, said) = run(true);
    assert_eq!((code, ran), (Some(0), true), "control: {said}");
    assert!(said.contains("\"ok\":true"), "{said}");
    let (code, ran, _) = run(false);
    assert_eq!((code, ran), (Some(SHIM_EXIT_REFUSED), false));
}
