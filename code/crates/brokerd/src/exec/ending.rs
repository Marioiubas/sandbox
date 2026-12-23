//! How a `broker exec` session's end becomes its [`ExecutionResult`]
//! (ADR-050, ADR-063, ADR-068).

use super::*;

/// How a `broker exec` session ended, once its loop is done (ADR-063): a
/// revocation on record when the result is written decides it, even when the
/// workload exited first or its exit won the loop's unbiased `select!`. A
/// revoked attempt is never reported `succeeded` (the Chronos lifecycle
/// model's L2). `revoked_now` is asked only when the loop saw no revocation.
pub fn settle(ended_by: Option<State>, revoked: bool, revoked_now: impl FnOnce() -> bool) -> (Option<State>, bool) {
    if !revoked && revoked_now() { (Some(State::Cancelled), true) } else { (ended_by, revoked) }
}

/// How the session ended, as the daemon saw it.
pub struct Ending {
    pub session_id: String,
    pub started_at: i64,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    /// Set when the broker ended it (deadline, expiry, cancellation).
    pub ended_by: Option<State>,
    /// Its capability (or an ancestor) was revoked while it ran (ADR-057).
    pub revoked: bool,
    /// What ended it was a newer attempt's fence (ADR-068).
    pub superseded: bool,
    /// Its scheduler's lease lapsed without renewal (ADR-071).
    pub lease_lapsed: bool,
    /// What its cgroup recorded, when it had aggregate limits (ADR-056).
    pub usage: Option<launcher::cgroup::Usage>,
    /// It ran on a copy of the workspace: what went in, and the session
    /// directory its outputs are in (ADR-075).
    pub copy: Option<(execspec::workspace_copy::CopyReport, PathBuf)>,
}

/// The result: state from how it ended, and the declared outputs' digests
/// (a missing, linked or non-regular output fails a run that exited 0).
pub fn result(
    req: &ExecutionRequest,
    end: &Ending,
    effective: Option<&EffectivePolicy>,
    executable: Option<&execspec::evidence::Executable>,
) -> ExecutionResult {
    let failure = |reason, message: String| Some(Failure { reason, message });
    let (mut state, mut fail) = match end.ended_by {
        Some(State::Cancelled) if end.revoked && end.superseded => (
            State::Cancelled,
            failure(FailureReason::Superseded, "superseded: a newer attempt of this workload holds its fence".into()),
        ),
        Some(State::Cancelled) if end.revoked => (
            State::Cancelled,
            failure(FailureReason::Revoked, "revoked: its capability, session, workload or attempt".into()),
        ),
        Some(State::Cancelled) => (State::Cancelled, failure(FailureReason::Cancelled, "cancelled".into())),
        Some(State::Expired) if end.lease_lapsed => (
            State::Expired,
            failure(FailureReason::LeaseExpired, "the scheduler's lease lapsed without renewal".into()),
        ),
        Some(s @ (State::TimedOut | State::Expired)) => {
            (s, failure(FailureReason::Deadline, "the deadline passed".into()))
        }
        _ => match (end.code, end.signal) {
            (Some(0), _) => (State::Succeeded, None),
            (Some(c), _) => (State::Failed, failure(FailureReason::NonzeroExit, format!("exited {c}"))),
            (None, Some(s)) => (State::Failed, failure(FailureReason::Signalled, format!("killed by signal {s}"))),
            (None, None) => (State::Error, failure(FailureReason::BrokerUnavailable, "no exit status".into())),
        },
    };
    // The kernel killed the session at its memory limit (memory.oom.group).
    if state == State::Failed && end.usage.as_ref().is_some_and(|u| u.oom_kills > 0) {
        fail = failure(FailureReason::MemoryLimit, "the session reached session_memory_bytes".into());
    }
    let mut outputs = Vec::new();
    if state == State::Succeeded {
        let ws = Path::new(&req.workspace).canonicalize().unwrap_or_else(|_| PathBuf::from(&req.workspace));
        // From the copy into the workspace now that the run has succeeded,
        // and only now: a failed, cancelled or revoked one leaves no trace.
        let published = match &end.copy {
            Some((_, dir)) => {
                let paths: Vec<String> = req.outputs.iter().map(|o| o.path.clone()).collect();
                launcher::guest::publish(dir, &ws, &paths)
            }
            None => Ok(()),
        };
        if let Err(e) = &published {
            state = State::Failed;
            fail = failure(FailureReason::OutputInvalid, e.clone());
        }
        for o in req.outputs.iter().filter(|_| published.is_ok()) {
            match regular_file_in(&ws, &o.path).and_then(|p| sha256_file(&p).map_err(|e| e.to_string())) {
                Ok((sha256, size)) => outputs.push(OutputDigest { path: o.path.clone(), sha256, size }),
                Err(e) => {
                    state = State::Failed;
                    fail = failure(FailureReason::OutputInvalid, e);
                    outputs.clear();
                    break;
                }
            }
        }
    }
    let mut res = ExecutionResult {
        version: VERSION.into(),
        workspace_id: req.workspace_id.clone(),
        workload_id: req.workload_id.clone(),
        attempt_id: req.attempt_id.clone(),
        session_id: Some(end.session_id.clone()),
        state,
        failure: fail,
        exit_code: end.code,
        signal: end.signal,
        outputs,
        started_at: end.started_at,
        ended_at: now(),
        effective_policy_digest: effective.map(EffectivePolicy::digest),
        effective_policy: effective.cloned(),
        usage: end.usage.as_ref().map(|u| execspec::ResourceUsage {
            memory_peak_bytes: u.memory_peak_bytes,
            oom_kills: u.oom_kills,
            pids_max_hits: u.pids_max_hits,
            cpu_usec: u.cpu_usec,
            cpu_throttled_periods: u.cpu_throttled_periods,
        }),
        executable: executable.cloned(),
        evidence_digest: None,
        workspace_copy: end.copy.as_ref().map(|(c, _)| *c),
    };
    // Bound to what ran (ADR-060); on the stop row too.
    res.evidence_digest = Some(execspec::evidence::digest(req, &res));
    res
}
