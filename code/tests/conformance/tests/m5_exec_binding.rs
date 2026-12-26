//! Effective-policy binding end to end (ADR-055): `broker exec --plan`
//! reports the identity a request would run under without running it; a
//! launch bound to that identity runs and reports it, and is refused once
//! the restriction overlay changes in between (planned against one
//! policy, never run under another).

use conformance::Harness;
use execspec::{ExecutionPlan, ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn request(h: &Harness, ws: &Path, marker: &str) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    json!({
        "version": "broker.exec/v1",
        "workspace_id": "ws-bind",
        "workload_id": "job-1.task-0",
        "attempt_id": "lease-1",
        "argv": ["sh", "-c", format!("echo ran > {marker}")],
        "workspace": ws.display().to_string(),
        "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy),
        "not_after": now() + 600,
        "limits": {"wall_secs": 60},
    })
}

fn files(h: &Harness, tag: &str) -> (PathBuf, PathBuf) {
    let dir = h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    (dir.join(format!("{tag}.request.json")), dir.join(format!("{tag}.out.json")))
}

fn call(h: &Harness, tag: &str, req: &Value, plan: bool) -> (String, i32) {
    let (rq, rs) = files(h, tag);
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let (rq, rs) = (rq.display().to_string(), rs.display().to_string());
    let mut args = vec!["exec", "--request", &rq, "--result", &rs];
    if plan {
        args.push("--plan");
    }
    let out = h.broker(&args);
    let text = std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no output ({e}): {out:?}"));
    (text, out.code)
}

fn overlay(h: &Harness, hosts: &[&str]) -> String {
    let allow: Vec<_> = hosts.iter().map(|h| json!({ "host": h })).collect();
    let bytes = serde_json::to_vec(&json!({
        "version": "broker.restrictions/v1", "issuer": "aegisq", "id": "bind-test",
        "source_digest": format!("sha256:{}", "b".repeat(64)), "allow": allow,
    }))
    .unwrap();
    std::fs::write(h.config_dir().join("restrictions.json"), &bytes).unwrap();
    execspec::policy_digest(&bytes)
}

#[test]
fn a_plan_binds_the_launch_to_the_effective_policy() {
    let h = Harness::new("version = 1\n");
    let od = overlay(&h, &["pypi.org"]);
    let (_d, ws) = workspace();

    // Plan: admitted, the identity named, nothing run.
    let req = request(&h, &ws, "planned.txt");
    let (text, code) = call(&h, "plan", &req, true);
    assert_eq!(code, 0, "{text}");
    let plan: ExecutionPlan = serde_json::from_str(&text).unwrap();
    assert!(plan.admitted, "{plan:?}");
    assert_eq!(plan.version, execspec::PLAN_VERSION);
    let eff = plan.effective_policy.clone().unwrap();
    assert_eq!(eff.restrictions_digest.as_deref(), Some(od.as_str()));
    assert_eq!(plan.effective_policy_digest, Some(eff.digest()));
    assert!(!ws.join("planned.txt").exists(), "a plan runs nothing");

    // Launch bound to the plan: runs, and the result names the identity.
    let mut bound = request(&h, &ws, "ran.txt");
    bound["restrictions_digest"] = json!(od);
    bound["effective_policy_digest"] = json!(eff.digest());
    let (text, code) = call(&h, "run", &bound, false);
    let res: ExecutionResult = serde_json::from_str(&text).unwrap();
    assert_eq!((res.state, code), (State::Succeeded, 0), "{res:?}");
    assert_eq!(res.effective_policy_digest, Some(eff.digest()));
    assert!(ws.join("ran.txt").exists());

    // The overlay changes after planning: the bound launch is refused and
    // runs nothing.
    overlay(&h, &["pypi.org", "files.pythonhosted.org"]);
    let mut stale = bound.clone();
    stale["argv"] = json!(["sh", "-c", "echo ran > stale.txt"]);
    let (text, code) = call(&h, "stale", &stale, false);
    let res: ExecutionResult = serde_json::from_str(&text).unwrap();
    assert_eq!(res.state, State::Refused, "{res:?}");
    assert_eq!(res.failure.unwrap().reason, FailureReason::RestrictionsMismatch);
    assert_ne!(code, 0);
    assert!(!ws.join("stale.txt").exists(), "a refused launch runs nothing");

    // Bound to the identity only: refused as an identity mismatch.
    stale.as_object_mut().unwrap().remove("restrictions_digest");
    let (text, _) = call(&h, "stale2", &stale, false);
    let res: ExecutionResult = serde_json::from_str(&text).unwrap();
    assert_eq!(res.failure.unwrap().reason, FailureReason::EffectivePolicyMismatch);
    assert_eq!(h.refusals(), ["restrictions_mismatch", "effective_policy_mismatch"], "both on the record");

    // A plan that would be refused says why, and exits non-zero.
    let mut bad = request(&h, &ws, "x.txt");
    bad["network"] = json!(["nope"]);
    let (text, code) = call(&h, "badplan", &bad, true);
    let plan: ExecutionPlan = serde_json::from_str(&text).unwrap();
    assert!(!plan.admitted);
    assert_eq!(plan.failure.unwrap().reason, FailureReason::UnknownNetworkGrant);
    assert_ne!(code, 0);
}

#[test]
fn capabilities_advertise_the_binding() {
    let h = Harness::new("version = 1\n");
    let out = h.broker(&["capabilities", "--json"]);
    assert_eq!(out.code, 0, "{out:?}");
    let c: execspec::Capabilities = serde_json::from_str(out.stdout.trim()).unwrap();
    assert!(c.features.iter().any(|f| f == execspec::features::EFFECTIVE_POLICY), "{c:?}");
}
