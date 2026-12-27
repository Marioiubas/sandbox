//! Attempt fencing (ADR-068). A scheduler that leases a workload gives each
//! lease a fencing token, higher for each newer lease, and sends it as the
//! request's `fence`. The broker keeps, per workload, the highest fence a
//! start has consumed:
//!
//! - a start must carry a fence above it, or it is refused `superseded`
//!   (a stale lease's retry, or the older of two attempts sent at once);
//! - once a workload has a fence, a start without one is refused too;
//! - a running attempt whose fence is below it is ended, reported
//!   `superseded`, and the newer one launches only once the older one has
//!   been torn down ([`slots`]): the two never run at once.
//!
//! A fence is held for [`execspec::bounds::FENCE_HORIZON_SECS`] after the
//! start that consumed it, and a fenced request may not start later than
//! that from when it is admitted. With a scheduler that issues each fenced
//! request at most that long before its `not_after`, every stale request
//! has expired before its workload's fence is dropped. The record lives in
//! the state directory (I5); an unreadable record refuses every start and
//! ends every running `broker exec` attempt: fail closed.

use crate::dirs::BrokerDirs;
use crate::refusal::Refusal;
use crate::revocation::Made;
use execspec::{ExecutionRequest, FailureReason, bounds::FENCE_HORIZON_SECS};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

/// Workloads with a fence held at once; a start that would add another is
/// refused (the record never grows without bound).
pub const MAX_WORKLOADS: usize = 65_536;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    workspace_id: String,
    workload_id: String,
    fence: u64,
    attempt_id: String,
    at: i64,
    keep_until: i64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    marks: Vec<Mark>,
}

impl Book {
    fn held(&self, ws: &str, wl: &str, now: i64) -> Option<&Mark> {
        self.marks.iter().find(|m| m.keep_until > now && m.workspace_id == ws && m.workload_id == wl)
    }
}

fn path(dirs: &BrokerDirs) -> PathBuf {
    dirs.state_dir.join("fences.json")
}

fn load(dirs: &BrokerDirs) -> Result<Book, String> {
    crate::state_file::load(&path(dirs))
}

fn unreadable(e: String) -> Refusal {
    Refusal::new(FailureReason::BrokerUnavailable, format!("fence record: {e}"))
}

/// Whether `req` may start against `book`'s fence for its workload.
fn admissible(book: &Book, req: &ExecutionRequest, now: i64) -> Result<(), Refusal> {
    let Some(m) = book.held(&req.workspace_id, &req.workload_id, now) else { return Ok(()) };
    match req.fence {
        Some(f) if f > m.fence => Ok(()),
        Some(f) => Err(Refusal::new(
            FailureReason::Superseded,
            format!("fence {f} is not above {} (attempt {}): a newer lease holds this workload", m.fence, m.attempt_id),
        )),
        None => Err(Refusal::new(
            FailureReason::Superseded,
            format!("this workload is fenced at {}; a start must carry a higher fence", m.fence),
        )),
    }
}

/// Admission's read-only check (also `broker exec --plan`).
pub fn check(dirs: &BrokerDirs, req: &ExecutionRequest, now: i64) -> Result<(), Refusal> {
    admissible(&load(dirs).map_err(unreadable)?, req, now)
}

/// Check and consume `req`'s fence in one step, before the session starts:
/// the fence is spent whether or not the launch then succeeds (a retry
/// carries a higher one). Returns whether a fence was taken, so running
/// attempts it supersedes can be told.
pub fn claim(dirs: &BrokerDirs, req: &ExecutionRequest, now: i64) -> Result<bool, Refusal> {
    // Without a fence it takes nothing, so it waits for nobody's file
    // (ADR-088). A fence taken right after this look ends it: it watches and
    // has its place in [`slots`] already.
    let Some(fence) = req.fence else { return check(dirs, req, now).map(|()| false) };
    let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut book = load(dirs).map_err(unreadable)?;
    admissible(&book, req, now)?;
    book.marks.retain(|m| m.keep_until > now);
    book.marks.retain(|m| !(m.workspace_id == req.workspace_id && m.workload_id == req.workload_id));
    if book.marks.len() >= MAX_WORKLOADS {
        return Err(Refusal::new(
            FailureReason::BrokerUnavailable,
            format!("fences are held for {MAX_WORKLOADS} workloads already"),
        ));
    }
    book.marks.push(Mark {
        workspace_id: req.workspace_id.clone(),
        workload_id: req.workload_id.clone(),
        fence,
        attempt_id: req.attempt_id.clone(),
        at: now,
        keep_until: now.saturating_add(FENCE_HORIZON_SECS),
    });
    #[cfg(test)]
    crate::revocation::before_file();
    crate::state_file::store(&path(dirs), &book).map_err(unreadable)?;
    let taken = Made::Fence(req.workspace_id.clone(), req.workload_id.clone(), fence);
    // An older attempt's result is on record before this, or superseded. Only
    // now: nothing that ends waits for the file (ADR-088).
    let _revoking = crate::revocation::revoking();
    crate::revocation::note(dirs, taken);
    Ok(true)
}

/// Whether a running attempt of `(ws, wl)` that started with `fence` has
/// been superseded: a higher fence was consumed since, or (for an attempt
/// without one) the workload became fenced. Unreadable: yes.
pub fn superseded(dirs: &BrokerDirs, ws: &str, wl: &str, fence: Option<u64>, now: i64) -> bool {
    match load(dirs) {
        Ok(b) => b.held(ws, wl, now).is_some_and(|m| fence.is_none_or(|f| m.fence > f)),
        Err(_) => true,
    }
}

/// For `broker doctor`: workloads with a fence held, or why the record
/// cannot be read.
pub fn status(dirs: &BrokerDirs, now: i64) -> Result<usize, String> {
    load(dirs).map(|b| b.marks.iter().filter(|m| m.keep_until > now).count())
}

pub mod slots;

#[cfg(test)]
mod tests;
