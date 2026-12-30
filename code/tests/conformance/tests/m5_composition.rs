//! Restrictive composition end to end (ADR-058, `broker.restrictions/v2`):
//! a host overlay is enforced only once its exact digest is approved (until
//! then every session is refused); persistent restrictions bind every
//! destination, a reroute target included; restrictions a `broker exec`
//! request carries are enforced on a host with no overlay of its own
//! (relocation); an isolation floor refuses a weaker tier instead of
//! falling back; a data-policy route must be complete and accepted, and
//! every request-specific data obligation is refused until its fulfilment
//! can be verified. The shared contract fixtures in
//! `docs/contracts/restrictions-v2/fixtures` run here, each on a fresh host.

use conformance::{Harness, Upstream, config_with_upstream};
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

fn v2(allow: &[&str], min_isolation: Option<&str>) -> Value {
    let allow: Vec<_> = allow.iter().map(|h| json!({ "host": h })).collect();
    let mut persistent = json!({ "allow": allow });
    if let Some(t) = min_isolation {
        persistent["min_isolation"] = t.into();
    }
    json!({
        "version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-composition",
        "source_digest": format!("sha256:{}", "c".repeat(64)), "stage": "static", "data": "synthetic",
        "persistent": persistent,
    })
}

fn upstream(name: &str, port: u16) -> String {
    format!(
        "[[egress]]\nid = \"{name}\"\nhost = \"{name}.test\"\nports = [{port}]\naddrs = [\"127.0.0.1\"]\nallow_addr_classes = [\"loopback\"]\n"
    )
}

#[test]
fn an_approved_v2_overlay_composes_by_intersection() {
    let (up, other) = (Upstream::start(), Upstream::start());
    let h = Harness::new(&config_with_upstream(up.port, &upstream("other", other.port)));
    let file = h.config_dir().join("restrictions.json");
    std::fs::write(&file, v2(&["allowed.test"], None).to_string()).unwrap();
    let connect = |host: &str, port: u16| h.probe(&["proxy", "connect", host, &port.to_string(), host]);

    // Not yet approved: refused, not ignored.
    let r = connect("allowed.test", up.port);
    assert_eq!(r.code, 125, "an unapproved v2 overlay must refuse the launch: {r:?}");
    assert!(r.stderr.contains("not approved"), "{r:?}");
    let shown = h.broker(&["restrictions", "show"]);
    assert!(shown.stdout.contains("NOT APPROVED") && shown.stdout.contains("allowed.test"), "{shown:?}");
    assert_ne!(h.broker(&["restrictions", "approve", "--sha", &format!("sha256:{}", "0".repeat(64))]).code, 0);
    assert_eq!(h.broker(&["restrictions", "approve"]).code, 0);

    assert!(connect("allowed.test", up.port).allowed(), "allowed by every layer");
    assert!(connect("other.test", other.port).denied(), "outside the persistent restrictions, as a reroute target");
    assert_eq!(other.accepts.load(Ordering::SeqCst), 0);
    assert!(h.deny_reasons().contains(&audit::Reason::ExternalRestriction));

    // Any change to the file needs a new approval.
    std::fs::write(&file, v2(&["allowed.test", "other.test"], None).to_string()).unwrap();
    assert_eq!(connect("allowed.test", up.port).code, 125, "a changed overlay is not the approved one");
    let why = h.refusals();
    assert!(why.len() == 2 && why.iter().all(|w| w.contains("not approved")), "both on the record: {why:?}");
    h.verify_audit().unwrap();
}

/// `[restrictions] required = true`: a host whose overlay was never
/// delivered refuses every session rather than running unrestricted (C-1).
#[test]
fn a_required_overlay_that_is_missing_refuses_every_session() {
    let up = Upstream::start();
    let mut cfg = config_with_upstream(up.port, "");
    cfg.push_str("\n[restrictions]\nrequired = true\n");
    let h = Harness::new(&cfg);
    let r = h.probe(&["proxy", "connect", "allowed.test", &up.port.to_string(), "allowed.test"]);
    assert_eq!(r.code, 125, "{r:?}");
    assert!(r.stderr.contains("requires a restriction overlay"), "{r:?}");
    let why = h.refusals();
    assert!(why.len() == 1 && why[0].contains("requires a restriction overlay"), "on the record: {why:?}");
    std::fs::write(h.config_dir().join("restrictions.json"), v2(&["allowed.test"], None).to_string()).unwrap();
    assert_eq!(h.broker(&["restrictions", "approve"]).code, 0);
    assert!(h.probe(&["proxy", "connect", "allowed.test", &up.port.to_string(), "allowed.test"]).allowed());
}

/// Every `session.start` says which overlay it ran under, and "none" when
/// there was none: one that was meant to be there and never came is seen in
/// the log (issue 2).
#[test]
fn every_start_says_which_overlay_it_ran_under() {
    let h = Harness::new("version = 1\n");
    assert_eq!(h.sh("true").code, 0);
    let overlay = v2(&["allowed.test"], None).to_string();
    std::fs::write(h.config_dir().join("restrictions.json"), overlay).unwrap();
    assert_eq!(h.broker(&["restrictions", "approve"]).code, 0);
    assert_eq!(h.sh("true").code, 0);
    let ran: Vec<Value> = h
        .events()
        .into_iter()
        .filter(|e| e.kind == audit::EventKind::SessionStart)
        .map(|e| e.detail["policy_layers"].clone())
        .collect();
    let approved = h.audit_db().with_file_name("restrictions.approved");
    let digest = std::fs::read_to_string(approved).unwrap().trim().to_string();
    assert!(digest.starts_with("sha256:"), "{digest}");
    let layers = |restrictions: &str| json!({"restrictions": restrictions, "repository": "none", "governance": "none"});
    assert_eq!(ran, [layers("none"), layers(&digest)]);
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn exec(h: &Harness, tag: &str, req: &Value) -> ExecutionResult {
    let d = h.config_dir().parent().unwrap().join("compose");
    std::fs::create_dir_all(&d).unwrap();
    let (rq, rs) = (d.join(format!("{tag}.req.json")), d.join(format!("{tag}.res.json")));
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
    serde_json::from_str(&std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"))).unwrap()
}

/// A workload's restrictions travel with its request: a host with no
/// overlay still enforces them, and an isolation floor is never met by
/// falling back to a weaker tier.
#[test]
fn restrictions_carried_by_a_request_survive_relocation() {
    let h = Harness::new(
        "version = 1\n[[egress]]\nid = \"a\"\nhost = \"a.example\"\n[[egress]]\nid = \"b\"\nhost = \"b.example\"\n",
    );
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let request = |restrictions: Value| {
        json!({
            "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "j", "attempt_id": "relocated-2",
            "argv": ["sh", "-c", "touch ran"], "workspace": ws.display().to_string(), "isolation": conformance::tier(),
            "network": ["a", "b"], "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
            "restrictions": restrictions,
        })
    };
    let ok = exec(&h, "carried", &request(v2(&["a.example"], None)));
    assert_eq!(ok.state, State::Succeeded, "{ok:?}");
    let eff = ok.effective_policy.unwrap();
    assert!(eff.task_restrictions_digest.is_some() && eff.restrictions_digest.is_none(), "{eff:?}");
    let start = h.events().into_iter().find(|e| e.kind == audit::EventKind::SessionStart).unwrap();
    assert!(
        start.detail["grants"].to_string().contains("task restrictions: aegisq/synthetic-composition"),
        "{start:?}"
    );
    std::fs::remove_file(ws.join("ran")).unwrap();

    let floor = exec(&h, "floor", &request(v2(&["a.example"], Some("microvm"))));
    assert_eq!((floor.state, floor.failure.unwrap().reason), (State::Refused, FailureReason::IsolationUnavailable));
    let mut gated = v2(&["a.example"], None);
    gated["data"] = "production".into();
    assert_eq!(exec(&h, "gated", &request(gated)).failure.unwrap().reason, FailureReason::InvalidRequest);
    let v1 = json!({"version": "broker.restrictions/v1", "issuer": "x", "id": "y",
        "source_digest": format!("sha256:{}", "c".repeat(64)), "allow": []});
    assert_eq!(exec(&h, "v1", &request(v1)).failure.unwrap().reason, FailureReason::InvalidRequest);
    assert!(!ws.join("ran").exists(), "a refused request runs nothing");
}

/// The shared contract fixtures (ADR-058): every negative case is refused
/// with its reason and runs nothing; the positive case runs.
#[test]
fn the_shared_contract_fixtures_hold() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/restrictions-v2/fixtures");
    let mut seen = 0;
    for kind in ["negative", "positive"] {
        let mut files: Vec<_> = std::fs::read_dir(root.join(kind)).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        for f in files {
            let fx: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
            run_fixture(&fx);
            seen += 1;
        }
    }
    assert!(seen >= 45, "only {seen} fixtures");
}

fn run_fixture(fx: &Value) {
    let name = fx["name"].as_str().unwrap();
    let host = &fx["host"];
    let mut cfg =
        "version = 1\n[[egress]]\nid = \"a\"\nhost = \"a.example\"\n[[egress]]\nid = \"b\"\nhost = \"b.example\"\n"
            .to_string();
    if host["required"] == true {
        cfg.push_str("[restrictions]\nrequired = true\n");
    }
    let dp = &host["data_policy"];
    if dp.is_object() {
        let list = |k: &str| serde_json::to_string(&dp[k]).unwrap();
        cfg.push_str(&format!(
            "[data_policy]\nrequired = {}\nauthorities = {}\nformats = {}\n",
            dp["required"] == true,
            list("authorities"),
            list("formats")
        ));
    }
    let h = Harness::new(&cfg);
    if !host["overlay"].is_null() {
        std::fs::write(h.config_dir().join("restrictions.json"), host["overlay"].to_string()).unwrap();
        if host["approve"] == true {
            let a = h.broker(&["restrictions", "approve"]);
            assert_eq!(a.code, 0, "{name}: {a:?}");
        }
    }
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let mut req = json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "job-1", "attempt_id": "attempt-1",
        "argv": ["sh", "-c", "touch ran"], "workspace": ws.display().to_string(), "isolation": conformance::tier(),
        "network": ["a"], "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
    });
    for (k, v) in fx["request"].as_object().unwrap() {
        req[k] = v.clone();
    }
    let res = exec(&h, name, &req);
    let want = &fx["expect"];
    if want["state"] == "succeeded" {
        assert_eq!(res.state, State::Succeeded, "{name}: {res:?}");
        assert!(ws.join("ran").exists(), "{name}");
        return;
    }
    let failure = res.failure.as_ref().unwrap_or_else(|| panic!("{name}: {res:?}"));
    assert_eq!(res.state, State::Refused, "{name}: {res:?}");
    assert_eq!(serde_json::to_value(failure.reason).unwrap(), want["reason"], "{name}: {failure:?}");
    if let Some(c) = want["message_contains"].as_str() {
        assert!(failure.message.contains(c), "{name}: {:?} lacks {c:?}", failure.message);
    }
    assert!(!ws.join("ran").exists(), "{name}: a refused request runs nothing");
}
