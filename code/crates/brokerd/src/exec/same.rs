//! What runs is what the request names (ADR-083). A start carries a command
//! and an environment beside its `broker.exec/v1` request. The session runs
//! the first; the executable's digest, the evidence and the receipt speak of
//! the second. A client that sends two different ones is refused.

use super::Refusal;
use crate::proto::StartParams;
use execspec::{ExecutionRequest, FailureReason};

/// `PATH` is the one variable a client may add: it finds the command, whose
/// path and digest the evidence then names.
pub fn check(p: &StartParams, req: &ExecutionRequest) -> Result<(), Refusal> {
    let refuse = |m: String| Err(Refusal::new(FailureReason::InvalidRequest, m));
    if p.argv != req.argv {
        return refuse("the command to run is not the one the request names".into());
    }
    let changed = |(k, v): &(&String, &String)| p.env.get(*k) != Some(*v);
    let added = |k: &&String| !req.env.contains_key(*k) && *k != "PATH";
    // The name only: a value may be anything, and this goes on the record.
    match req.env.iter().find(changed).map(|(k, _)| k).or_else(|| p.env.keys().find(added)) {
        Some(k) => refuse(format!("the environment is not the one the request names: {k}")),
        None => Ok(()),
    }
}
