//! The wall clock, and when a request has to end by it.

use execspec::{ExecutionRequest, State};
use std::time::{Duration, Instant};

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// When the session must end: the wall-clock limit or `not_after`,
/// whichever comes first, as unix seconds, with the state it ends in.
pub fn deadline(req: &ExecutionRequest, started: i64) -> (i64, State) {
    match req.limits.wall_secs.map(|w| started.saturating_add(w as i64)) {
        Some(w) if w < req.not_after => (w, State::TimedOut),
        _ => (req.not_after, State::Expired),
    }
}

/// The state its deadline ends it in, if that had passed `at` a moment: its
/// time limit is measured from the moment it `began` and not by whole
/// seconds, which would end it up to one too early.
pub fn past_deadline(req: &ExecutionRequest, began: (Instant, i64), at: Instant) -> Option<State> {
    let ran = at.saturating_duration_since(began.0);
    if req.limits.wall_secs.is_some_and(|w| ran >= Duration::from_secs(w)) {
        return Some(deadline(req, began.1).1);
    }
    (now() >= req.not_after).then_some(State::Expired)
}
