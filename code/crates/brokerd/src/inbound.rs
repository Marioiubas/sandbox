//! The way in to a `broker exec` workload (ADR-095): who may have one, and
//! the listening Unix socket its scheduler hands over.
//!
//! What the workload answers leaves the sandbox past every `[[egress]]`
//! rule, to whoever connected. So a request has a way in only where the
//! host's policy says so, and never together with rules that name the only
//! places its data may go.

use crate::refusal::Refusal;
use execspec::{ExecutionRequest, FailureReason, Isolation};
use policy::PolicyFile;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;

/// The descriptors a session starts with.
pub struct Handed {
    pub stdio: [OwnedFd; 3],
    pub inbound: Option<launcher::Inbound>,
}

impl From<[OwnedFd; 3]> for Handed {
    fn from(stdio: [OwnedFd; 3]) -> Self {
        Handed { stdio, inbound: None }
    }
}

/// Whether this host lets connections in at `tier`, by what it can do and by
/// its own policy. `restricted`: a restriction overlay applies.
pub fn admit(p: &PolicyFile, tier: Option<Isolation>, restricted: bool) -> Result<(), Refusal> {
    let denied = |m: &str| Err(Refusal::new(FailureReason::InboundDenied, m));
    if !launcher::INBOUND || tier != Some(Isolation::Broker) {
        return Err(Refusal::new(FailureReason::InboundUnsupported, "this host lets no connections in to a workload"));
    }
    if !p.inbound.allow {
        return denied("this host's policy lets no connections in to a workload ([inbound] allow)");
    }
    if restricted {
        return denied("restrictions name the only places this workload may reach; whoever connects is not among them");
    }
    Ok(())
}

/// [`admit`], for this request.
pub fn admit_request(
    p: &PolicyFile,
    req: &ExecutionRequest,
    tier: Option<Isolation>,
    restricted: bool,
) -> Result<(), Refusal> {
    let Some(i) = &req.inbound else { return Ok(()) };
    admit(p, tier, restricted)?;
    if i.port == launcher::BRIDGE_PORT {
        return Err(Refusal::new(FailureReason::InvalidRequest, format!("port {} is the broker's own", i.port)));
    }
    if req.data_policy.as_ref().is_some_and(|d| !d.decisions.is_empty()) {
        return Err(Refusal::new(
            FailureReason::InboundDenied,
            "data-policy decisions name this workload's destination; whoever connects is another",
        ));
    }
    Ok(())
}

/// The first three descriptors, and a fourth if one came.
pub fn split(mut fds: Vec<OwnedFd>) -> Result<([OwnedFd; 3], Option<OwnedFd>), &'static str> {
    let fourth = if fds.len() == 4 { fds.pop() } else { None };
    let stdio = fds.try_into().map_err(|_| "session.start needs exactly 3 file descriptors, or 4 with inbound")?;
    Ok((stdio, fourth))
}

/// The socket and the request belong together: one without the other is
/// refused, and so is anything that is not a listening Unix stream socket.
pub fn claim(req: Option<&ExecutionRequest>, fd: Option<OwnedFd>) -> Result<Option<launcher::Inbound>, Refusal> {
    let refuse = |m: &str| Err(Refusal::new(FailureReason::InvalidRequest, m));
    match (req.and_then(|r| r.inbound), fd) {
        (None, None) => Ok(None),
        (None, Some(_)) => refuse("a socket was handed over and the request has no inbound"),
        (Some(_), None) => refuse("the request has inbound and no socket was handed over (--inbound-fd)"),
        (Some(i), Some(fd)) => match listens(fd) {
            Some(listener) => Ok(Some(launcher::Inbound { port: i.port, listener })),
            None => refuse("the inbound descriptor is not a listening Unix stream socket"),
        },
    }
}

fn listens(fd: OwnedFd) -> Option<OwnedFd> {
    use nix::sys::socket::{SockType, getsockopt, sockopt};
    // macOS does not tell, and lets nothing in anyway ([`admit`]).
    let listening = !cfg!(target_os = "linux") || getsockopt(&fd, sockopt::AcceptConn).ok()?;
    let stream = getsockopt(&fd, sockopt::SockType).ok()? == SockType::Stream;
    let l = UnixListener::from(fd);
    // Fails for a socket of any other family.
    let unix = l.local_addr().is_ok();
    (listening && stream && unix).then(|| l.into())
}

/// Descriptor `n` as this process inherited it, and no longer handed on to
/// what it starts: a daemon that kept it would keep the socket open.
pub fn inherited(n: RawFd) -> std::io::Result<OwnedFd> {
    if n < 3 {
        return Err(std::io::Error::other("descriptors 0 to 2 are the workload's own"));
    }
    // SAFETY: fcntl on a number; a descriptor that is not open is an error.
    if unsafe { libc::fcntl(n, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: open, and the caller's to give.
    Ok(unsafe { OwnedFd::from_raw_fd(n) })
}

#[cfg(test)]
mod tests;
