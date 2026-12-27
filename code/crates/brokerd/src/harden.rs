//! Process hardening for the daemon, which holds minted credentials and the
//! keys that mint them: no core dumps, and on Linux not dumpable, so no other
//! process of the same user can read its memory through `/proc` or ptrace
//! (Risk Register R4). Sandboxes cannot reach brokerd at all (TB1); this
//! keeps a crash, or another process on the host, from copying its secrets.
//! Applied before anything is loaded; if it fails, the daemon does not start.

/// Programs the daemon runs come from here, never from the `PATH` of the
/// shell that started it (which may hold a directory a sandbox can write).
pub const SAFE_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Drop the inherited `PATH` and working directory, then disable core dumps
/// and (Linux) make the process non-dumpable. Call before any thread starts.
pub fn process() -> std::io::Result<()> {
    environment()?;
    descriptors();
    limits()
}

/// `PATH` becomes [`SAFE_PATH`] and the working directory `/`.
pub fn environment() -> std::io::Result<()> {
    // SAFETY: called first thing in `main` (and alone in its own test
    // binary), before any other thread exists to read the environment.
    unsafe { std::env::set_var("PATH", SAFE_PATH) };
    std::env::set_current_dir("/")
}

/// As many descriptors as the hard limit allows, within reason: a shell's
/// soft limit (256 on macOS) is for one program, and this one serves every
/// session. It works with fewer, so a refusal is no error (ADR-092).
pub fn descriptors() {
    const ENOUGH: libc::rlim_t = if cfg!(target_os = "macos") { 10_240 } else { 16_384 };
    let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain syscalls with a valid pointer to a local.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < ENOUGH.min(r.rlim_max) {
            r.rlim_cur = ENOUGH.min(r.rlim_max);
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
}

/// No core dumps; on Linux, not dumpable.
pub fn limits() -> std::io::Result<()> {
    let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain syscall with a valid pointer to a local.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_daemon_has_descriptors_for_more_than_one_session() {
        let get = || {
            let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            // SAFETY: valid pointer to a local.
            assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) }, 0);
            r
        };
        let low = libc::rlimit { rlim_cur: 256, rlim_max: get().rlim_max };
        // SAFETY: valid pointer to a local.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &low) }, 0);
        super::descriptors();
        assert!(get().rlim_cur >= low.rlim_max.min(4096), "{}", get().rlim_cur);
    }

    #[test]
    fn no_core_dumps_and_not_dumpable() {
        super::limits().unwrap();
        let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        // SAFETY: valid pointer to a local.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
        assert_eq!((r.rlim_cur, r.rlim_max), (0, 0), "hard limit too, so it cannot be raised again");
        #[cfg(target_os = "linux")]
        // SAFETY: plain prctl.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
    }
}
