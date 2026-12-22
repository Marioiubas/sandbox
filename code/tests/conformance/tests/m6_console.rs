//! Console integration end to end (ADR-061): an operator revokes a running
//! `broker exec` attempt by scope, a stale lease retrying it is refused,
//! and the console event stream carries both, chain-linked and resumable,
//! without a credential value or raw workload content.

use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CANARY: &str = "canary-console-7d41e0";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn scratch(h: &Harness) -> PathBuf {
    let d = h.config_dir().parent().unwrap().join("console");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn request(h: &Harness, ws: &Path, attempt: &str, script: &str) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    json!({
        "version": "broker.exec/v1", "workspace_id": "ws-1", "workload_id": "train", "attempt_id": attempt,
        "argv": ["sh", "-c", script], "env": {"RUN_NOTE": CANARY}, "workspace": ws.display().to_string(),
        "isolation": conformance::tier(), "network": [], "limits": {"wall_secs": 120},
        "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
    })
}

fn exec(h: &Harness, tag: &str, req: &Value) -> ExecutionResult {
    let d = scratch(h);
    let (rq, rs) = (d.join(format!("{tag}.req.json")), d.join(format!("{tag}.res.json")));
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
    serde_json::from_str(&std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"))).unwrap()
}

fn events(h: &Harness, args: &[&str]) -> Vec<Value> {
    let mut a = vec!["events"];
    a.extend_from_slice(args);
    let out = h.broker(&a);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(!out.stdout.contains(CANARY), "no raw workload content in the stream");
    out.stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[test]
fn an_operator_revokes_an_attempt_and_the_console_sees_it() {
    let h = Harness::new("version = 1\n");
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let script = format!("echo {CANARY} > out.txt; touch started; sleep 60");

    // A scope must name a session, or a workspace and workload.
    assert_ne!(h.broker(&["revoke", "--operator", "alice"]).code, 0);

    // Revoking the workload ends the running attempt.
    let started = Instant::now();
    std::thread::scope(|s| {
        let running = s.spawn(|| exec(&h, "a1", &request(&h, &ws, "a1", &script)));
        while !ws.join("started").exists() && started.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let out = h.broker(&["revoke", "--workspace", "ws-1", "--workload", "train", "--operator", "alice@console"]);
        assert_eq!(out.code, 0, "{out:?}");
        let r = running.join().unwrap();
        assert_eq!((r.state, r.failure.unwrap().reason), (State::Cancelled, FailureReason::Revoked));
    });
    assert!(started.elapsed() < Duration::from_secs(45), "ended by the revocation, not the sleep");

    // A stale lease retrying any attempt of the workload is refused, and
    // runs nothing; another workload is unaffected.
    std::fs::remove_file(ws.join("started")).unwrap();
    let retry = exec(&h, "a2", &request(&h, &ws, "a2", "touch started"));
    assert_eq!((retry.state, retry.failure.unwrap().reason), (State::Refused, FailureReason::Revoked));
    assert!(!ws.join("started").exists(), "a refused attempt runs nothing");
    let mut other = request(&h, &ws, "b1", "true");
    other["workload_id"] = "eval".into();
    assert_eq!(exec(&h, "b1", &other).state, State::Succeeded);

    // The lifecycle stream: start, revocation (with the asserted operator),
    // the revoked stop, the refused retry; then a checkpoint.
    let all = events(&h, &["--lifecycle"]);
    let rows: Vec<&Value> = all.iter().filter(|v| v.get("seq").is_some()).collect();
    let cp = &all.last().unwrap()["checkpoint"];
    assert!(cp["seq"].as_i64().unwrap() >= rows.last().unwrap()["seq"].as_i64().unwrap());
    assert!(rows.iter().all(|r| r["version"] == "broker.events/v1"));
    let kinds: Vec<&str> = rows.iter().map(|r| r["kind"].as_str().unwrap()).collect();
    let revoked = rows.iter().find(|r| r["kind"] == "session.revoked").expect("session.revoked");
    assert_eq!(revoked["detail"]["operator"], "alice@console");
    assert_eq!(revoked["detail"]["operator_asserted"], true);
    assert_eq!(
        revoked["detail"]["scope"],
        json!({"kind": "workload", "workspace_id": "ws-1", "workload_id": "train", "attempt_id": null})
    );
    let refused = rows.iter().find(|r| r["kind"] == "launch_refused").expect("launch_refused");
    assert_eq!(refused["detail"]["execution"]["failure_reason"], "revoked");
    assert_eq!(refused["detail"]["execution"]["attempt_id"], "a2");
    assert!(kinds.contains(&"session.start") && kinds.contains(&"session.stop"), "{kinds:?}");
    assert!(!kinds.contains(&"request.decision"), "lifecycle only");

    // Resuming from a checkpoint yields only what came after it; a cursor
    // naming another hash is refused.
    let (seq, hash) = (cp["seq"].as_i64().unwrap(), cp["hash"].as_str().unwrap().to_string());
    assert_eq!(h.broker(&["revoke", "--session", "01JZZZZZZZZZZZZZZZZZZZZZZZ"]).code, 0);
    let after = events(&h, &["--after", &seq.to_string(), "--expect", &hash]);
    let new: Vec<&Value> = after.iter().filter(|v| v.get("seq").is_some()).collect();
    assert!(new.iter().all(|r| r["seq"].as_i64().unwrap() > seq), "{after:?}");
    // Kernel denials are reported asynchronously (ADR-041; on macOS from the
    // unified log), so the earlier session's may land after the checkpoint.
    let new: Vec<&&Value> = new.iter().filter(|r| r["kind"] != "kernel.denied").collect();
    assert_eq!(new.len(), 1, "{after:?}");
    assert_eq!(new[0]["kind"].as_str(), Some("session.revoked"));
    let wrong = h.broker(&["events", "--after", &seq.to_string(), "--expect", &"00".repeat(32)]);
    assert_ne!(wrong.code, 0, "a cursor that is not this chain's is refused");

    // Capability reporting names the console interfaces.
    let caps = h.broker(&["capabilities", "--json"]);
    assert!(caps.stdout.contains("console/v1"), "{caps:?}");
    h.verify_audit().unwrap();
}
