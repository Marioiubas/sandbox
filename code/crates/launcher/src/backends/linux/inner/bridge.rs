//! The in-namespace bridge from the loopback proxy port to the broker's
//! data socket (the sandbox has no network interface of its own).

use std::io::{PipeWriter, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;

/// The shim's end of the pipe the bridge watches, until [`agent_starts`].
static SHIM: Mutex<Option<PipeWriter>> = Mutex::new(None);

/// The bridge outlives the shim from here on. If the shim ends in any way
/// without this, the bridge ends too: left behind, it would keep the
/// namespace's init waiting for it. A pipe, because Landlock's signal scope
/// already forbids the shim to kill a process from before its ruleset.
pub fn agent_starts() {
    if let Some(mut w) = SHIM.lock().ok().and_then(|mut g| g.take()) {
        let _ = w.write_all(&[1]);
    }
}

/// Bind in this process (so the port is ready before the agent starts),
/// then double-fork so the bridge is reparented to the namespace's init
/// and never shows up in the agent's wait().
pub fn start(port: u16, sock: &Path) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    // Close-on-exec, so the agent never holds either end.
    let (mut shim_r, shim_w) = std::io::pipe()?;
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
                    // Nothing of the launch's: the status pipe and the
                    // seccomp channel to brokerd are the shim's (ADR-043).
                    for fd in [crate::shim::STATUS_FD, crate::shim::NOTIFY_FD] {
                        if ![listener.as_raw_fd(), shim_r.as_raw_fd()].contains(&fd) {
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
                        // No bridge rather than one nothing would end.
                        unsafe { libc::_exit(1) };
                    }
                    serve(listener, sock);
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
                anyhow::bail!("the bridge could not be forked");
            }
            drop(listener);
            if let Ok(mut g) = SHIM.lock() {
                *g = Some(shim_w);
            }
            Ok(())
        }
    }
}

fn copy(mut from: impl Read, mut to: impl Write) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
}

fn serve(listener: TcpListener, sock: &Path) {
    for conn in listener.incoming() {
        let Ok(tcp) = conn else { continue };
        // Relay writes at once: with Nagle, a small write after another
        // (the CONNECT reply, then the TLS handshake) waits for the client's
        // delayed ACK, adding tens of milliseconds to every new connection.
        let _ = tcp.set_nodelay(true);
        let sock = sock.to_path_buf();
        std::thread::spawn(move || {
            let Ok(uds) = UnixStream::connect(&sock) else { return };
            let (Ok(tcp_r), Ok(uds_r)) = (tcp.try_clone(), uds.try_clone()) else { return };
            let up = std::thread::spawn(move || {
                copy(tcp_r, &uds);
                let _ = uds.shutdown(Shutdown::Write);
            });
            copy(uds_r, &tcp);
            let _ = tcp.shutdown(Shutdown::Write);
            let _ = up.join();
        });
    }
    unsafe { libc::_exit(0) }
}
