//! The audit record and what the broker does agree (ADR-076), end to end
//! with the real `broker`, `brokerd` and sandbox. brokerd's own tests
//! (`server::agreement_tests`) force each order of events; these run the
//! reported cases as a user would.

use audit::EventKind;
use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::json;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Lab {
    h: Harness,
    _ws_dir: tempfile::TempDir,
    ws: PathBuf,
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Lab {
    fn new() -> Self {
        let h = Harness::new("version = 1\n");
        let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        Lab { h, _ws_dir: ws_dir, ws }
    }

    fn start(&self, attempt: &str, script: &str) -> (Child, PathBuf) {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let req = json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt,
            "argv": ["sh", "-c", script], "workspace": self.ws, "isolation": conformance::tier(),
            "outputs": [{"path": "out"}], "policy_digest": execspec::policy_digest(&policy), "not_after": now + 600,
        });
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join("request.json"), dir.join(format!("{}.json", audit::SessionId::new())));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let mut c = Command::new(&self.h.bins.broker);
        c.args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
            .current_dir(self.h.repo.path())
            .env("BROKER_HOME", self.h.home.path())
            .envs(self.h.daemon_env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        (c.spawn().unwrap(), rs)
    }

    fn revoke(&self, attempt: &str) -> i32 {
        self.h.broker(&["revoke", "--workspace", "ws", "--workload", "wl", "--attempt", attempt]).code
    }
}

fn result((mut cli, path): (Child, PathBuf)) -> ExecutionResult {
    until("the CLI ends", || cli.try_wait().unwrap().is_some());
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// T6: the command has ended, its large output is being hashed, and it is
/// revoked. No fault is injected, so a machine that hashes faster than the
/// CLI revokes gets a few tries to show the order this is about.
#[test]
fn an_attempt_revoked_while_its_outputs_are_hashed_did_not_succeed() {
    let shown = (0..5).any(|_| {
        let lab = Lab::new();
        let run = lab.start("a1", "truncate -s 150M out 2>/dev/null || mkfile -n 150m out; : > ended");
        until("the command ends", || lab.ws.join("ended").exists());
        assert_eq!(lab.revoke("a1"), 0);
        let res = result(run);
        let kinds: Vec<_> = lab.h.events().iter().map(|e| e.kind).collect();
        let at = |k| kinds.iter().position(|x| *x == k).unwrap();
        lab.h.verify_audit().unwrap();
        if at(EventKind::SessionRevoked) > at(EventKind::SessionStop) {
            assert_eq!(res.state, State::Succeeded, "on record before the revocation: {res:?}");
            return false;
        }
        assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Revoked), "{res:?}");
        assert_eq!(lab.h.ends(), ["revoked"], "the record says the same");
        assert!(res.outputs.is_empty());
        true
    });
    assert!(shown, "every attempt was on record before its revocation: use a larger output");
}

/// T2: brokerd is killed after a revocation's row and before its file. The
/// file cannot be written because a directory stands where its temporary
/// copy goes.
#[test]
fn a_revocation_on_record_survives_brokerd_killed_before_it_is_stored() {
    let lab = Lab::new();
    let state = lab.h.audit_db().parent().unwrap().to_path_buf();
    let run = lab.start("a1", ": > started; while :; do sleep 0.1; done");
    until("the workload starts", || lab.ws.join("started").exists());
    let blocked = state.join("session-revocations.json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    assert_eq!(lab.revoke("a1"), 0, "it is on record and in force");
    let doctor = lab.h.broker(&["doctor"]).stdout;
    assert!(doctor.contains("revocations: 1 in force"), "{doctor}");
    assert_eq!(result(run).failure.map(|f| f.reason), Some(FailureReason::Revoked));
    let pid = std::fs::read_to_string(lab.h.home.path().join("run/brokerd.pid")).unwrap();
    let pid = pid.trim().parse().unwrap();
    // SAFETY: plain kill(2) of this test's own daemon.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    // SAFETY: signal 0 only asks whether it exists.
    until("brokerd is gone", || unsafe { libc::kill(pid, 0) } != 0);
    let doctor = lab.h.broker(&["doctor"]).stdout;
    assert!(doctor.contains("revocations: at least 0 in force"), "without brokerd it cannot know: {doctor}");
    std::fs::remove_dir(&blocked).unwrap();
    assert!(!state.join("session-revocations.json").exists(), "only the audit record has it");
    let res = result(lab.start("a1", "echo again > out"));
    assert_eq!(res.failure.map(|f| f.reason), Some(FailureReason::Revoked), "the revoked attempt ran again");
    assert_eq!(result(lab.start("a2", "echo other > out")).state, State::Succeeded);
}

/// A daemon that is ending has given up its socket and still writes the
/// audit log. The next one waits for it (ADR-079). The test holds the lock
/// as such a daemon would.
#[test]
fn a_daemon_does_not_start_beside_one_that_is_ending() {
    let lab = Lab::new();
    let state = lab.h.audit_db().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&state).unwrap();
    let ending = std::fs::File::create(state.join("brokerd.lock")).unwrap();
    ending.lock().unwrap();
    let run = lab.start("a1", "echo done > out");
    let log = state.join("brokerd.log");
    until("the next daemon waits", || {
        std::fs::read_to_string(&log).is_ok_and(|l| l.contains("waiting for another brokerd to end"))
    });
    assert!(!lab.h.audit_db().exists(), "a second writer opened the audit log");
    drop(ending);
    assert_eq!(result(run).state, State::Succeeded, "it starts when the other is gone");
}

/// An output of 8 TB takes no disk space and hours to read. A daemon told to
/// stop does not read on, so the next one starts (ADR-082).
#[test]
fn a_daemon_told_to_stop_leaves_an_endless_output_and_the_next_one_starts() {
    let lab = Lab::new();
    std::fs::File::create(lab.ws.join("out")).unwrap().set_len(8 << 40).unwrap();
    let run = lab.start("a1", ": > ended");
    until("the command ends", || lab.ws.join("ended").exists());
    std::thread::sleep(Duration::from_secs(1));
    let pid = std::fs::read_to_string(lab.h.home.path().join("run/brokerd.pid")).unwrap();
    // SAFETY: plain kill(2) of this test's own daemon.
    unsafe { libc::kill(pid.trim().parse().unwrap(), libc::SIGTERM) };
    let told = Instant::now();
    let res = result(run);
    assert_eq!(res.state, State::Error, "{res:?}");
    assert_eq!(res.failure.map(|f| f.reason), Some(FailureReason::BrokerUnavailable));
    std::fs::remove_file(lab.ws.join("out")).unwrap();
    assert_eq!(result(lab.start("a2", "echo done > out")).state, State::Succeeded);
    assert_eq!(lab.h.ends(), ["broker_unavailable", "succeeded"], "on the record");
    assert!(told.elapsed() < Duration::from_secs(30), "{:?}", told.elapsed());
    lab.h.verify_audit().unwrap();
}
