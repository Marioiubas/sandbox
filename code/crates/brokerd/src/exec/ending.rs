//! How a `broker exec` session's end becomes its [`ExecutionResult`]
//! (ADR-050, ADR-063, ADR-068).

use super::*;
use crate::enforcer::Cause;

/// How a `broker exec` session ended, once its loop is done (ADR-063): a
/// revocation on record when the result is written decides it, even when the
/// workload exited first or its exit won the loop's unbiased `select!`. A
/// revoked attempt is never reported `succeeded` (the Chronos lifecycle
/// model's L2). `revoked_now` is asked only when the loop saw no revocation.
pub fn settle(ended_by: Option<State>, revoked: bool, revoked_now: impl FnOnce() -> bool) -> (Option<State>, bool) {
    if !revoked && revoked_now() { (Some(State::Cancelled), true) } else { (ended_by, revoked) }
}

/// What can still decide a result before it is on record.
pub struct Looks<'a> {
    /// Revoked, or superseded by a newer attempt.
    pub revoked: &'a dyn Fn() -> bool,
    pub superseded: &'a dyn Fn() -> bool,
    /// Revoked by the fleet's list (ADR-086).
    pub fleet: &'a dyn Fn() -> bool,
    /// A revocation of it could not be recorded (ADR-077).
    pub stopped: &'a dyn Fn() -> bool,
    /// Its scheduler's lease lapsed.
    pub lapsed: &'a dyn Fn() -> bool,
}

impl Ending {
    /// By SIGKILL, and not at its memory limit.
    fn killed(&self) -> bool {
        self.signal == Some(libc::SIGKILL) && self.usage.as_ref().is_none_or(|u| u.oom_kills == 0)
    }

    /// Ended by the broker, for this cause.
    pub fn by(&mut self, c: Cause) {
        self.ended_by = Some(match c {
            Cause::Deadline(state) => state,
            Cause::LeaseLapsed => State::Expired,
            _ => State::Cancelled,
        });
        self.revoked |= matches!(c, Cause::Revoked | Cause::Fleet | Cause::Superseded);
        self.superseded |= c == Cause::Superseded;
        self.fleet |= c == Cause::Fleet;
        self.stopped |= c == Cause::Stopped;
        self.lease_lapsed |= c == Cause::LeaseLapsed;
    }

    /// Look once more; `late` says which deadline passed. Returns whether that changed how the attempt ended.
    fn look(&mut self, l: &Looks, late: Option<State>) -> bool {
        let before = (self.ended_by, self.revoked);
        (self.ended_by, self.revoked) = settle(self.ended_by, self.revoked, l.revoked);
        self.superseded = self.revoked && (self.superseded || (l.superseded)());
        self.fleet = self.revoked && (self.fleet || (l.fleet)());
        if self.ended_by.is_none() && (l.stopped)() {
            (self.ended_by, self.stopped) = (Some(State::Cancelled), true);
        }
        // Nor succeeded once its lease has lapsed (ADR-071).
        if self.ended_by.is_none() && (l.lapsed)() {
            (self.ended_by, self.lease_lapsed) = (Some(State::Expired), true);
        }
        // Nor succeeded past its deadline (ADR-082).
        if self.ended_by.is_none() && self.code == Some(0) {
            self.ended_by = late;
        }
        before != (self.ended_by, self.revoked)
    }
}

/// End a `broker exec` session and `answer` its caller with what its
/// `session.stop` row says (ADR-076). Nothing of the session runs any more
/// (ADR-049) when its outputs are read. That may take long, so it goes on
/// only while the attempt could still succeed and the daemon is not stopping
/// (ADR-082), and the last look for a revocation comes after it; as far as
/// revocations are concerned it is one step with the row and the answer:
/// whichever is on record first decides, and `answer` must not wait for the
/// caller. What still waits for a process comes after that step, or it would
/// keep every revocation waiting (ADR-081).
pub fn conclude(
    req: &ExecutionRequest,
    mut end: Ending,
    looks: &Looks,
    mut running: crate::session::Running,
    daemon: &crate::session::Daemon,
    exited: &crate::proto::Exited,
    answer: impl FnOnce(&ExecutionResult),
) {
    running.kill_and_wait();
    (end.code, end.signal, end.usage) = running.ending(exited);
    end.copy = running.copy();
    end.workspace = Some(running.root().to_path_buf());
    let session = running.guard.session();
    end.look(looks, session.late(Instant::now()));
    let go_on = || session.spent().is_none() && !daemon.stopping();
    let (effective, executable) = (running.effective.clone(), running.executable.clone());
    let judge = |end: &mut Ending| {
        // Not read to the end: nor does it succeed, and nothing is read then.
        let read = judge(req, end, effective.as_ref(), executable.as_ref(), &go_on);
        read.unwrap_or_else(|| {
            match session.spent() {
                Some(c) => end.by(c),
                None => end.unread = true,
            }
            judge(req, end, effective.as_ref(), executable.as_ref(), &|| true).expect("nothing stops it")
        })
    };
    let (mut res, mut staged) = judge(&mut end);
    // Its time limit is for the outputs too, not for the rest of the teardown.
    let ready = Instant::now();
    let (recorded, one_step) = running.finish(daemon, exited, || {
        let one_step = crate::revocation::deciding();
        if end.look(looks, session.late(ready)) {
            (res, staged) = judge(&mut end);
        }
        publish(req, &mut res, staged.take());
        let row = serde_json::json!({
            "state": res.state, "failure": res.failure, "outputs": res.outputs,
            "effective_policy": res.effective_policy_digest, "usage": res.usage,
            "executable": res.executable, "evidence_digest": res.evidence_digest, "workspace_copy": res.workspace_copy,
            "started_at": res.started_at, "ended_at": res.ended_at,
        });
        (one_step, Some(("execution", row)))
    });
    if !recorded {
        not_on_record(&mut res);
    }
    answer(&res);
    drop(one_step);
    running.let_go();
}

/// No row says how it ended, so it did not succeed, nothing of it is to be
/// committed, and no evidence digest can be checked against the record
/// (I9, ADR-060, ADR-076).
fn not_on_record(res: &mut ExecutionResult) {
    const WHY: &str = "its end could not be written to the audit record";
    res.evidence_digest = None;
    res.outputs.clear();
    match &mut res.failure {
        Some(f) if res.state != State::Succeeded => f.message = format!("{}; {WHY}", f.message),
        f => *f = Some(Failure { reason: FailureReason::BrokerUnavailable, message: WHY.into() }),
    }
    if res.state == State::Succeeded {
        res.state = State::Error;
    }
}

/// How the session ended, as the daemon saw it.
#[derive(Default)]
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
    /// Revoked by the fleet's list (ADR-086).
    pub fleet: bool,
    /// Stopped by a revocation that could not be recorded (ADR-077).
    pub stopped: bool,
    /// Its scheduler's lease lapsed without renewal (ADR-071).
    pub lease_lapsed: bool,
    /// The daemon stopped before it had read the outputs (ADR-082).
    pub unread: bool,
    /// The daemon was stopping when its process ended: it kills what runs.
    pub stopping: bool,
    /// Its caller was gone, for which the broker kills it.
    pub deserted: bool,
    /// What its cgroup recorded, when it had aggregate limits (ADR-056).
    pub usage: Option<launcher::cgroup::Usage>,
    /// It ran on a copy of the workspace: what went in, and the session
    /// directory its outputs are in (ADR-075).
    pub copy: Option<(execspec::workspace_copy::CopyReport, PathBuf)>,
    /// The workspace that was admitted. No output is read or written where
    /// the request's path leads now, if that is another one (ADR-085).
    pub workspace: Option<PathBuf>,
}

/// From the copy into the workspace, once the run has succeeded and only
/// then: a failed, cancelled or revoked one leaves no trace.
fn publish(req: &ExecutionRequest, res: &mut ExecutionResult, staged: Option<launcher::guest::Staged>) {
    if let Some(Err(message)) = staged.map(|s| s.commit()) {
        res.state = State::Failed;
        res.failure = Some(Failure { reason: FailureReason::OutputInvalid, message });
        res.outputs.clear();
        res.evidence_digest = Some(execspec::evidence::digest(req, res));
    }
}

/// The result, with a succeeded run's outputs in the workspace.
pub fn result(
    req: &ExecutionRequest,
    end: &Ending,
    effective: Option<&EffectivePolicy>,
    executable: Option<&execspec::evidence::Executable>,
) -> ExecutionResult {
    let (mut res, staged) = judge(req, end, effective, executable, &|| true).expect("nothing stops it");
    publish(req, &mut res, staged);
    res
}

/// The result: state from how it ended, and the declared outputs' digests
/// (a missing, linked or non-regular output fails a run that exited 0). A
/// succeeded run's outputs from a copy are staged, and not yet in place.
/// `None` if `go_on` said no before they were read.
fn judge(
    req: &ExecutionRequest,
    end: &Ending,
    effective: Option<&EffectivePolicy>,
    executable: Option<&execspec::evidence::Executable>,
    go_on: &dyn Fn() -> bool,
) -> Option<(ExecutionResult, Option<launcher::guest::Staged>)> {
    let failure = |reason, message: String| Some(Failure { reason, message });
    let (mut state, mut fail) = match end.ended_by {
        Some(State::Cancelled) if end.revoked && end.superseded => (
            State::Cancelled,
            failure(FailureReason::Superseded, "superseded: a newer attempt of this workload holds its fence".into()),
        ),
        Some(State::Cancelled) if end.revoked && end.fleet => {
            (State::Cancelled, failure(FailureReason::Revoked, Cause::Fleet.why().into()))
        }
        Some(State::Cancelled) if end.revoked => (
            State::Cancelled,
            failure(FailureReason::Revoked, "revoked: its capability, session, workload or attempt".into()),
        ),
        Some(State::Cancelled) if end.stopped => {
            (State::Cancelled, failure(FailureReason::Cancelled, crate::revocation::STOPPED.into()))
        }
        Some(State::Cancelled) => (State::Cancelled, failure(FailureReason::Cancelled, "cancelled".into())),
        Some(State::Expired) if end.lease_lapsed => (
            State::Expired,
            failure(FailureReason::LeaseExpired, "the scheduler's lease lapsed without renewal".into()),
        ),
        Some(s @ (State::TimedOut | State::Expired)) => {
            (s, failure(FailureReason::Deadline, "the deadline passed".into()))
        }
        _ if end.unread => (
            State::Error,
            failure(FailureReason::BrokerUnavailable, "brokerd stopped before it had read the outputs".into()),
        ),
        // The broker killed it, for no fault of its own: no verdict about the
        // workload (ADR-060, ADR-093). A limit it had reached is one.
        _ if end.stopping && end.killed() => (
            State::Error,
            failure(FailureReason::BrokerUnavailable, "brokerd stopped while it ran, and killed it".into()),
        ),
        _ if end.deserted && end.killed() => {
            (State::Cancelled, failure(FailureReason::Cancelled, "cancelled: its caller was gone".into()))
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
    let mut staged = None;
    if state == State::Succeeded {
        let ws = Path::new(&req.workspace).canonicalize().unwrap_or_else(|_| PathBuf::from(&req.workspace));
        let replaced = end.workspace.as_ref().is_some_and(|w| *w != ws);
        let all = match &end.copy {
            _ if replaced => Err("the workspace is no longer the directory that was admitted".to_string()),
            Some((_, dir)) => {
                let paths: Vec<String> = req.outputs.iter().map(|o| o.path.clone()).collect();
                launcher::guest::stage(dir, &ws, &paths, go_on).and_then(|s| {
                    let digests = s
                        .returned
                        .iter()
                        .map(|p| {
                            sha256_file(&p.canonicalize().unwrap_or_else(|_| p.clone()), go_on)
                                .map_err(|e| e.to_string())
                        })
                        .collect();
                    staged = Some(s);
                    digests
                })
            }
            None => (req.outputs.iter())
                .map(|o| regular_file_in(&ws, &o.path).and_then(|p| sha256_file(&p, go_on).map_err(|e| e.to_string())))
                .collect::<Result<Vec<_>, String>>(),
        };
        match all {
            Ok(digests) => {
                let of = |(o, (sha256, size)): (&execspec::OutputSpec, _)| OutputDigest {
                    path: o.path.clone(),
                    sha256,
                    size,
                };
                outputs = req.outputs.iter().zip(digests).map(of).collect();
            }
            Err(_) if !go_on() => return None,
            Err(e) => {
                (state, staged) = (State::Failed, None);
                fail = failure(FailureReason::OutputInvalid, e);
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
    Some((res, staged))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// ADR-082: a deadline counts until the result is on record, for an
    /// attempt that would otherwise have succeeded.
    #[test]
    fn nothing_succeeds_past_its_deadline() {
        let looked = |not_after: i64, wall: Option<u64>, code: i32| {
            let mut req: ExecutionRequest = serde_json::from_value(serde_json::json!({
                "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1",
                "argv": ["true"], "workspace": "/", "isolation": "broker", "outputs": [],
                "policy_digest": execspec::policy_digest(b""), "not_after": not_after,
            }))
            .unwrap();
            req.limits.wall_secs = wall;
            let mut end = Ending { code: Some(code), ..Default::default() };
            let began = (Instant::now() - Duration::from_secs(10), now() - 10);
            let no = || false;
            let looks = Looks { revoked: &no, superseded: &no, stopped: &no, lapsed: &no, fleet: &no };
            let changed = end.look(&looks, crate::clock::past_deadline(&req, began, Instant::now()));
            assert_eq!(changed, end.ended_by.is_some());
            end.ended_by
        };
        let later = now() + 600;
        assert_eq!(looked(later, None, 0), None);
        assert_eq!(looked(later, Some(300), 0), None);
        assert_eq!(looked(now() - 1, None, 0), Some(State::Expired));
        assert_eq!(looked(later, Some(5), 0), Some(State::TimedOut));
        assert_eq!(looked(now() - 1, Some(5), 7), None, "it failed by itself");
    }

    /// ADR-093: what the broker itself killed did not fail by itself.
    #[test]
    fn a_process_the_broker_killed_is_said_to_be_that() {
        let req: ExecutionRequest = serde_json::from_value(serde_json::json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1",
            "argv": ["true"], "workspace": "/", "isolation": "broker", "outputs": [],
            "policy_digest": execspec::policy_digest(b""), "not_after": now() + 600,
        }))
        .unwrap();
        let judged = |code: Option<i32>, signal: Option<i32>, stopping: bool, deserted: bool| {
            let end = Ending { code, signal, stopping, deserted, ..Default::default() };
            let (r, _) = judge(&req, &end, None, None, &|| true).unwrap();
            (r.state, r.failure.map(|f| f.reason))
        };
        let kill = Some(9);
        assert_eq!(judged(None, kill, true, false), (State::Error, Some(FailureReason::BrokerUnavailable)));
        assert_eq!(judged(None, kill, false, true), (State::Cancelled, Some(FailureReason::Cancelled)));
        for (stopping, deserted) in [(true, false), (false, true)] {
            assert_eq!(judged(Some(0), None, stopping, deserted).0, State::Succeeded, "it was done before");
            assert_eq!(judged(Some(3), None, stopping, deserted).0, State::Failed, "by itself");
            assert_eq!(judged(None, Some(11), stopping, deserted).0, State::Failed, "by itself");
        }
        assert_eq!(judged(None, kill, false, false).0, State::Failed);
    }

    /// T16: it began in the last tenth of a second, which the clock's whole
    /// seconds do not show.
    #[test]
    fn a_time_limit_is_measured_from_the_moment_it_began() {
        let req: ExecutionRequest = serde_json::from_value(serde_json::json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1",
            "argv": ["true"], "workspace": "/", "isolation": "broker", "outputs": [], "limits": {"wall_secs": 3},
            "policy_digest": execspec::policy_digest(b""), "not_after": now() + 600,
        }))
        .unwrap();
        let began = (Instant::now(), now() - 1);
        let after = |ms| crate::clock::past_deadline(&req, began, began.0 + Duration::from_millis(ms));
        assert_eq!((after(0), after(2999)), (None, None));
        assert_eq!((after(3000), after(9000)), (Some(State::TimedOut), Some(State::TimedOut)));
    }
}
