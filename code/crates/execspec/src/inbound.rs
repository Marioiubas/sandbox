//! `inbound` on a request (ADR-095, feature `inbound/v1`): the one port a
//! workload may be reached at from outside its sandbox.
//!
//! The port is one of the sandbox's own network. The scheduler hands over a
//! listening Unix socket (`broker exec --inbound-fd`), and whoever connects
//! to it is passed on to `127.0.0.1:<port>` inside. The workload gains no
//! connection it could open itself.

use crate::Invalid;
use serde::{Deserialize, Serialize};

/// The lowest port a workload may be reached at.
pub const MIN_PORT: u16 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    /// The TCP port the workload listens on, at `127.0.0.1` or `0.0.0.0`.
    pub port: u16,
}

impl Inbound {
    pub fn check(&self) -> Result<(), Invalid> {
        if self.port < MIN_PORT {
            return Err(Invalid::new(format!("inbound.port is {MIN_PORT} to 65535")));
        }
        Ok(())
    }
}

/// The first byte a connection gets: something listens at the port. Whether
/// it also answers, only the workload's own protocol can tell.
pub const TAKEN: u8 = b'1';
/// The first and only byte a connection gets: nothing listens at the
/// port (yet).
pub const NOBODY: u8 = b'0';
