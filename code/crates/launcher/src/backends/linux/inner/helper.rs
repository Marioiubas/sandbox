//! The processes the shim leaves beside the agent: the bridge out and, when
//! the request names a port, the way in (ADR-095). Each is forked before
//! Landlock and seccomp, belongs to the namespace's init, and ends with it.

use std::io::{PipeWriter, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Mutex;

/// The shim's ends of the pipes the helpers watch, until [`agent_starts`].
static SHIM: Mutex<Vec<PipeWriter>> = Mutex::new(Vec::new());

/// The helpers outlive the shim from here on. If the shim ends in any way
/// without this, they end too: left behind, they would keep the namespace's
/// init waiting for them. A pipe, because Landlock's signal scope already
/// forbids the shim to kill a process from before its ruleset.
pub fn agent_starts() {
    if let Ok(mut g) = SHIM.lock() {
        for mut w in g.drain(..) {
            let _ = w.write_all(&[1]);
        }
    }
}

/// Run `serve` in a process of its own: double-forked, so it is reparented to
/// the namespace's init and never shows up in the agent's wait(). Of the
/// launch's descriptors it keeps only `keep`. Returns once it runs: one that
/// could not get that far is an error, and the launch is refused.
pub fn start(name: &str, keep: RawFd, serve: impl FnOnce()) -> anyhow::Result<()> {
    // Close-on-exec, so the agent never holds either end.
    let (mut shim_r, shim_w) = std::io::pipe()?;
    let (mut ready_r, mut ready_w) = std::io::pipe()?;
    // SAFETY: single-threaded at this point (the shim has not started threads).
    match unsafe { libc::fork() } {
        -1 => anyhow::bail!("fork failed: {}", std::io::Error::last_os_error()),
        0 => {
            // SAFETY: fork in the intermediate child.
            match unsafe { libc::fork() } {
                0 => {
                    // Non-dumpable: the agent (same uid) cannot read our memory via /proc.
                    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
                    drop(shim_w);
                    // Another helper's pipe: held here, it would hide from
                    // that one that the shim is gone.
                    if let Ok(mut g) = SHIM.lock() {
                        g.clear();
                    }
                    // Nothing of the launch's: the status pipe, the seccomp
                    // channel to brokerd (ADR-043) and the way in are the shim's.
                    for fd in [crate::shim::STATUS_FD, crate::shim::NOTIFY_FD, crate::shim::INBOUND_FD] {
                        if ![keep, shim_r.as_raw_fd()].contains(&fd) {
                            // SAFETY: a descriptor this process does not use.
                            unsafe { libc::close(fd) };
                        }
                    }
                    let watch = std::thread::Builder::new().spawn(move || {
                        if shim_r.read_exact(&mut [0]).is_err() {
                            // The shim is gone and there is no agent.
                            unsafe { libc::_exit(0) };
                        }
                    });
                    if watch.is_err() {
                        // No helper rather than one nothing would end.
                        unsafe { libc::_exit(1) };
                    }
                    if ready_w.write_all(&[1]).is_err() {
                        unsafe { libc::_exit(1) };
                    }
                    drop((ready_r, ready_w));
                    serve();
                    unsafe { libc::_exit(0) };
                }
                -1 => unsafe { libc::_exit(1) },
                _ => unsafe { libc::_exit(0) },
            }
        }
        pid => {
            let mut st = 0;
            // SAFETY: reap the intermediate child.
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if st != 0 {
                anyhow::bail!("the {name} could not be forked");
            }
            // Ours closed, so that the helper's end is what we hear.
            drop(ready_w);
            if ready_r.read_exact(&mut [0]).is_err() {
                anyhow::bail!("the {name} ended before it was ready");
            }
            if let Ok(mut g) = SHIM.lock() {
                g.push(shim_w);
            }
            Ok(())
        }
    }
}
