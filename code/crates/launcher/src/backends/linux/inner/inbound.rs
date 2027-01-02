//! The way in (ADR-095): passes each connection on the scheduler's Unix
//! socket to one loopback port of the sandbox's own network. It works for
//! whoever connects, and gives the workload nothing it could open itself.
//!
//! The first byte a connection gets says whether anything listens at the port
//! ([`TAKEN`], [`NOBODY`]); everything after is the workload's. Connecting to
//! the socket succeeds either way, so without it a health check would pass
//! for a workload that never listened.
//!
//! One thread for all of them: a thread each would count towards the
//! session's limit on processes, and whoever connects could use that up.

use crate::shim::INBOUND_FD;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

/// As `execspec::inbound` has them.
pub const TAKEN: u8 = b'1';
pub const NOBODY: u8 = b'0';

/// Connections passed on at once, where the limit on open files allows it.
/// Further ones wait in the socket's queue.
const MOST: usize = 512;
/// How long a connection to the workload may take.
const CONNECT: Duration = Duration::from_secs(5);
/// How long to leave the socket alone when it gives no connection.
const PAUSE: Duration = Duration::from_millis(50);

/// Start passing connections on, and close the shim's copy of the socket:
/// the agent never holds it.
pub fn start(port: u16) -> anyhow::Result<()> {
    super::helper::start("way in", INBOUND_FD, || {
        // SAFETY: the launcher put the listener there, and only this process
        // uses it from here on.
        serve(unsafe { UnixListener::from_raw_fd(INBOUND_FD) }, port, most());
    })?;
    // SAFETY: the shim's own copy.
    if unsafe { libc::close(INBOUND_FD) } != 0 {
        anyhow::bail!("the inbound socket is not open: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Each connection takes two descriptors; a few are the process's own.
fn most() -> usize {
    let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes one rlimit struct.
    let files = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) } == 0 { l.rlim_cur } else { 0 };
    usize::try_from(files.saturating_sub(32) / 2).unwrap_or(MOST).clamp(1, MOST)
}

fn serve(listener: UnixListener, port: u16, most: usize) {
    let _ = listener.set_nonblocking(true);
    let mut open: Vec<Conn> = Vec::new();
    let mut buf = vec![0; 64 * 1024];
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut paused: Option<Instant> = None;
    loop {
        let now = Instant::now();
        paused = paused.filter(|t| *t > now);
        fds.clear();
        fds.extend(open.iter().flat_map(Conn::awaits));
        if open.len() < most && paused.is_none() {
            fds.push(libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        }
        // A millisecond more than is left, so as not to wake just before.
        let wake = open.iter().filter_map(|c| c.connecting).chain(paused).min();
        let wait = wake.map_or(-1, |t| t.saturating_duration_since(now).as_millis() as i32 + 1);
        // SAFETY: `fds` holds that many entries; negative descriptors are
        // skipped by poll(2).
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) } < 0 {
            // Interrupted, or the kernel is out of memory.
            std::thread::sleep(PAUSE);
            continue;
        }
        let mut said = fds.iter().map(|f| f.revents);
        open.retain_mut(|c| {
            let (caller, workload) = (said.next().unwrap_or(0), said.next().unwrap_or(0));
            c.go_on(caller, workload, &mut buf)
        });
        if said.next().unwrap_or(0) == 0 {
            continue;
        }
        while open.len() < most {
            match listener.accept() {
                Ok((caller, _)) => open.extend(Conn::new(caller, port)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                // Out of descriptors, or a caller that closed the socket:
                // wait rather than spin.
                Err(_) => {
                    paused = Some(Instant::now() + PAUSE);
                    break;
                }
            }
        }
    }
}

/// One connection being passed on.
struct Conn {
    caller: UnixStream,
    workload: TcpStream,
    /// Until when the connection to the workload may take.
    connecting: Option<Instant>,
    /// The caller has closed: it hears nothing any more.
    gone: bool,
    up: Flow,
    down: Flow,
}

impl Conn {
    /// None when nothing listens; the caller has been told.
    fn new(mut caller: UnixStream, port: u16) -> Option<Conn> {
        caller.set_nonblocking(true).ok()?;
        let Ok(workload) = dial(port) else {
            let _ = caller.write(&[NOBODY]);
            return None;
        };
        let connecting = Some(Instant::now() + CONNECT);
        Some(Conn { caller, workload, connecting, gone: false, up: Flow::default(), down: Flow::default() })
    }

    /// What to wait for: the caller's side, then the workload's.
    fn awaits(&self) -> [libc::pollfd; 2] {
        let (caller, workload) = match self.connecting {
            Some(_) => (0, libc::POLLOUT),
            None => (self.up.reads() | self.down.writes(), self.down.reads() | self.up.writes()),
        };
        // A side that has closed is reported even when nothing is asked of
        // it. Of the caller that is news, once.
        let entry = |fd, events, skip| libc::pollfd { fd: if skip { -1 } else { fd }, events, revents: 0 };
        [
            entry(self.caller.as_raw_fd(), caller, caller == 0 && self.gone),
            entry(self.workload.as_raw_fd(), workload, workload == 0),
        ]
    }

    /// False once the connection has ended.
    fn go_on(&mut self, caller: i16, workload: i16, buf: &mut [u8]) -> bool {
        // Not when it has only said everything: then it may still listen.
        self.gone |= caller & (libc::POLLHUP | libc::POLLERR) != 0;
        if let Some(until) = self.connecting {
            if self.gone {
                return false;
            }
            if workload == 0 && Instant::now() < until {
                return true;
            }
            if workload == 0 || !matches!(self.workload.take_error(), Ok(None)) {
                let _ = self.caller.write(&[NOBODY]);
                return false;
            }
            self.connecting = None;
            self.down.rest.push(TAKEN);
        } else if caller == 0 && workload == 0 {
            return true;
        }
        let whole = self.up.pass(&self.caller, &self.workload, buf).is_ok()
            && self.down.pass(&self.workload, &self.caller, buf).is_ok();
        // What a caller sent before it closed has been passed on by then.
        whole && !(self.up.ended && (self.down.ended || self.gone))
    }
}

/// A connection to the workload, begun. It comes from 127.0.0.2: from
/// 127.0.0.1 the kernel can give it the very port it goes to, and where
/// nothing listens it then reaches itself.
fn dial(port: u16) -> io::Result<TcpStream> {
    let ok = |r: i32| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) };
    let addr = |last: u8, port: u16| libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes([127, 0, 0, last]) },
        sin_zero: [0; 8],
    };
    let (from, to) = (addr(2, 0), addr(1, port));
    let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    // SAFETY: socket(2) with constants; the result is a new descriptor.
    let s = TcpStream::from(unsafe { OwnedFd::from_raw_fd(ok(libc::socket(libc::AF_INET, kind, 0))?) });
    // SAFETY: an address of `len` bytes, read during the call only.
    ok(unsafe { libc::bind(s.as_raw_fd(), (&raw const from).cast(), len) })?;
    // Small writes at once, as in the bridge.
    s.set_nodelay(true)?;
    // SAFETY: as above.
    match ok(unsafe { libc::connect(s.as_raw_fd(), (&raw const to).cast(), len) }) {
        Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => Err(e),
        _ => Ok(s),
    }
}

/// Both kinds of socket, as a [`Flow`] needs them.
trait Side {
    fn no_more(&self);
}

impl Side for UnixStream {
    fn no_more(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Side for TcpStream {
    fn no_more(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

/// One direction of a connection.
#[derive(Default)]
struct Flow {
    /// Read, and not yet taken by the other side. Nothing more is read
    /// until it is.
    rest: Vec<u8>,
    /// The side it comes from has said everything, and the other knows.
    ended: bool,
}

impl Flow {
    fn reads(&self) -> i16 {
        if !self.ended && self.rest.is_empty() { libc::POLLIN } else { 0 }
    }

    fn writes(&self) -> i16 {
        if self.rest.is_empty() { 0 } else { libc::POLLOUT }
    }

    /// Pass on what there is, at most one buffer. An error when a side broke
    /// off: then the connection ends.
    fn pass<'a, A, B: Side>(&mut self, mut from: &'a A, mut to: &'a B, buf: &mut [u8]) -> io::Result<()>
    where
        &'a A: Read,
        &'a B: Write,
    {
        if !self.rest.is_empty() {
            let n = now(to.write(&self.rest))?.unwrap_or(0);
            self.rest.drain(..n);
        }
        if self.reads() == 0 {
            return Ok(());
        }
        match now(from.read(buf))? {
            None => {}
            Some(0) => {
                self.ended = true;
                to.no_more();
            }
            Some(n) => {
                let k = now(to.write(&buf[..n]))?.unwrap_or(0);
                self.rest.extend_from_slice(&buf[k..n]);
            }
        }
        Ok(())
    }
}

/// None where it would have to wait.
fn now(r: io::Result<usize>) -> io::Result<Option<usize>> {
    match r {
        Ok(n) => Ok(Some(n)),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[path = "inbound_tests.rs"]
mod tests;
