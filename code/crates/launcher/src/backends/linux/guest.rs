//! What the shim does differently as the first process of a guest with its
//! own kernel (the gVisor prototype, ADR-074).

use super::layer;
use crate::LayerStatus;
use std::sync::atomic::{AtomicI32, Ordering};

/// Refuse to go on unless this kernel is not the host's: the whole tier is
/// that claim. Two independent signs, because one is only a name: the
/// release differs, and Landlock, which the host kernel offers to every
/// process, is absent. A host without Landlock is left with the first.
pub fn own_kernel(host: &str, layers: &mut Vec<LayerStatus>) -> anyhow::Result<()> {
    let here = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .or_else(|_| std::fs::read_to_string("/proc/version"))
        .unwrap_or_default();
    let here = release_of(&here);
    let abi = super::inner::landlock_abi();
    let ok = !here.is_empty() && here != host && abi == 0;
    layers.push(layer("guest_kernel", true, ok, format!("inside {here}, host {host}, Landlock ABI inside {abi}")));
    if !ok {
        anyhow::bail!("this is the host's kernel ({here}), not a guest's");
    }
    Ok(())
}

/// The release in `osrelease` (the whole line) or `version` (third word).
fn release_of(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix("Linux version ").unwrap_or(s).split_whitespace().next().unwrap_or("")
}

static AGENT: AtomicI32 = AtomicI32::new(0);

extern "C" fn pass_on(sig: libc::c_int) {
    let agent = AGENT.load(Ordering::SeqCst);
    if agent > 0 {
        // SAFETY: async-signal-safe; the agent is reaped only by the exit.
        unsafe { libc::kill(agent, sig) };
    }
}

/// Stay as the guest's init and let a child go on to become the agent.
/// Without this the agent is PID 1: it would adopt the bridge and every
/// orphan (a bare `wait` would never return), and the kernel would drop the
/// signals it does not handle. Returns in the child only.
///
/// Signals sent to the session (cancellation, ctrl-c) arrive at the guest's
/// init, so they are passed on to the agent.
pub fn run_as_init() {
    // SAFETY: single-threaded; the child goes straight on to exec.
    let agent = unsafe { libc::fork() };
    match agent {
        0 => return,
        -1 => {
            eprintln!("broker: cannot start the agent: {}", std::io::Error::last_os_error());
            std::process::exit(crate::shim::SHIM_EXIT_REFUSED);
        }
        _ => {}
    }
    AGENT.store(agent, Ordering::SeqCst);
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGWINCH] {
        // SAFETY: the handler only loads an atomic and calls kill(2).
        unsafe { libc::signal(sig, pass_on as *const () as libc::sighandler_t) };
    }
    // The agent's stdio is the agent's: init holding it would keep a pipe
    // open that the agent closed.
    for fd in 0..3 {
        // SAFETY: descriptors this process no longer uses.
        unsafe { libc::close(fd) };
    }
    loop {
        let mut st = 0;
        // SAFETY: reaps any child, the agent or an orphan.
        let p = unsafe { libc::waitpid(-1, &mut st, 0) };
        if p == agent {
            let code = if libc::WIFSIGNALED(st) { 128 + libc::WTERMSIG(st) } else { libc::WEXITSTATUS(st) };
            // SAFETY: ends the guest, and with it everything still in it.
            unsafe { libc::_exit(code) };
        }
        if p < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            // SAFETY: no agent left to wait for.
            unsafe { libc::_exit(crate::shim::SHIM_EXIT_REFUSED) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_own_kernel_is_never_taken_for_a_guest() {
        let mut layers = vec![];
        let host = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        let e = own_kernel(host.trim(), &mut layers).unwrap_err().to_string();
        assert!(e.contains("host's kernel"), "{e}");
        assert!(!layers[0].ok && layers[0].required);
        // A different name alone does not pass where the kernel has Landlock.
        if super::super::inner::landlock_abi() > 0 {
            assert!(own_kernel("9.9.9-other", &mut layers).is_err());
        }
    }

    #[test]
    fn release_is_read_from_either_file() {
        assert_eq!(release_of("6.8.0-60-generic\n"), "6.8.0-60-generic");
        assert_eq!(release_of("Linux version 4.19.0-gvisor #1 SMP Sun Jan 10"), "4.19.0-gvisor");
        assert_eq!(release_of(""), "");
    }
}
