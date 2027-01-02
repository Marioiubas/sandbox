//! The in-namespace bridge from the loopback proxy port to the broker's
//! data socket (the sandbox has no network interface of its own).

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::Builder;

/// Bind in this process (so the port is ready before the agent starts), then
/// serve in a helper of its own.
pub fn start(port: u16, sock: &Path) -> anyhow::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    super::helper::start("bridge", listener.as_raw_fd(), || serve(&listener, sock))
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

fn serve(listener: &TcpListener, sock: &Path) {
    for conn in listener.incoming() {
        let Ok(tcp) = conn else { continue };
        // Relay writes at once: with Nagle, a small write after another
        // (the CONNECT reply, then the TLS handshake) waits for the client's
        // delayed ACK, adding tens of milliseconds to every new connection.
        let _ = tcp.set_nodelay(true);
        let sock = sock.to_path_buf();
        // At the session's limit on processes there is no thread for it: the
        // connection closes, and the next one may fare better.
        let _ = Builder::new().spawn(move || {
            let Ok(uds) = UnixStream::connect(&sock) else { return };
            let (Ok(tcp_r), Ok(uds_r)) = (tcp.try_clone(), uds.try_clone()) else { return };
            let up = Builder::new().spawn(move || {
                copy(tcp_r, &uds);
                let _ = uds.shutdown(Shutdown::Write);
            });
            let Ok(up) = up else { return };
            copy(uds_r, &tcp);
            let _ = tcp.shutdown(Shutdown::Write);
            let _ = up.join();
        });
    }
}
