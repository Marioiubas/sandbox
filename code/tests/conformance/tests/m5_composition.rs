//! Restrictive composition end to end (ADR-058, `broker.restrictions/v2`):
//! a host overlay is enforced only once its exact digest is approved (until
//! then every session is refused); persistent restrictions bind every
//! destination; a destination with data-policy obligations is closed
//! (`transform_required`); restrictions a `broker exec` request carries are
//! enforced on a host with no overlay of its own (relocation); and an
//! isolation floor refuses a weaker tier instead of falling back.

use audit::Reason;
use conformance::{Harness, Upstream, config_with_upstream};
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

fn v2(allow: &[&str], destinations: Value, min_isolation: Option<&str>) -> Value {
    let allow: Vec<_> = allow.iter().map(|h| json!({ "host": h })).collect();
    let mut persistent = json!({ "allow": allow });
    if let Some(t) = min_isolation {
        persistent["min_isolation"] = t.into();
    }
    json!({
        "version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-composition",
        "source_digest": format!("sha256:{}", "c".repeat(64)), "stage": "static", "data": "synthetic",
        "persistent": persistent, "destinations": destinations,
    })
}

fn upstream(name: &str, port: u16) -> String {
    format!(
        "[[egress]]\nid = \"{name}\"\nhost = \"{name}.test\"\nports = [{port}]\naddrs = [\"127.0.0.1\"]\nallow_addr_classes = [\"loopback\"]\n"
    )
}

#[test]
fn an_approved_v2_overlay_composes_by_intersection() {
    let (up, other, closed) = (Upstream::start(), Upstream::start(), Upstream::start());
    let extra = format!("{}{}", upstream("other", other.port), upstream("closed", closed.port));
    let h = Harness::new(&config_with_upstream(up.port, &extra));
    let file = h.config_dir().join("restrictions.json");
    let obligations =
        json!([{ "host": "closed.test", "obligations": [{ "kind": "redact", "categories": ["pii.email"] }] }]);
    std::fs::write(&file, v2(&["allowed.test", "closed.test"], obligations, None).to_string()).unwrap();
    let connect = |host: &str, port: u16| h.probe(&["proxy", "connect", host, &port.to_string(), host]);

    // Not yet approved: refused, not ignored.
    let r = connect("allowed.test", up.port);
    assert_eq!(r.code, 125, "an unapproved v2 overlay must refuse the launch: {r:?}");
    assert!(r.stderr.contains("not approved"), "{r:?}");
    let shown = h.broker(&["restrictions", "show"]);
    assert!(shown.stdout.contains("NOT APPROVED") && shown.stdout.contains("closed: closed.test"), "{shown:?}");
    assert_ne!(h.broker(&["restrictions", "approve", "--sha", &format!("sha256:{}", "0".repeat(64))]).code, 0);
    assert_eq!(h.broker(&["restrictions", "approve"]).code, 0);

    assert!(connect("allowed.test", up.port).allowed(), "allowed by every layer");
    assert!(connect("other.test", other.port).denied(), "outside the persistent restrictions");
    assert!(connect("closed.test", closed.port).denied(), "an obligation the broker cannot discharge");
    assert_eq!(other.accepts.load(Ordering::SeqCst) + closed.accepts.load(Ordering::SeqCst), 0);
    let reasons = h.deny_reasons();
    assert!(
        reasons.contains(&Reason::ExternalRestriction) && reasons.contains(&Reason::TransformRequired),
        "{reasons:?}"
    );

    // Any change to the file needs a new approval.
    std::fs::write(&file, v2(&["allowed.test", "other.test"], json!([]), None).to_string()).unwrap();
    assert_eq!(connect("allowed.test", up.port).code, 125, "a changed overlay is not the approved one");
    h.verify_audit().unwrap();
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
            "argv": ["sh", "-c", "touch ran"], "workspace": ws.display().to_string(), "isolation": "broker",
            "network": ["a", "b"], "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
            "restrictions": restrictions,
        })
    };
    let ok = exec(&h, "carried", &request(v2(&["a.example"], json!([]), None)));
    assert_eq!(ok.state, State::Succeeded, "{ok:?}");
    let eff = ok.effective_policy.unwrap();
    assert!(eff.task_restrictions_digest.is_some() && eff.restrictions_digest.is_none(), "{eff:?}");
    let start = h.events().into_iter().find(|e| e.kind == audit::EventKind::SessionStart).unwrap();
    assert!(
        start.detail["grants"].to_string().contains("task restrictions: aegisq/synthetic-composition"),
        "{start:?}"
    );
    std::fs::remove_file(ws.join("ran")).unwrap();

    let floor = exec(&h, "floor", &request(v2(&["a.example"], json!([]), Some("microvm"))));
    assert_eq!((floor.state, floor.failure.unwrap().reason), (State::Refused, FailureReason::IsolationUnavailable));
    let mut gated = v2(&["a.example"], json!([]), None);
    gated["data"] = "production".into();
    assert_eq!(exec(&h, "gated", &request(gated)).failure.unwrap().reason, FailureReason::InvalidRequest);
    let v1 = json!({"version": "broker.restrictions/v1", "issuer": "x", "id": "y",
        "source_digest": format!("sha256:{}", "c".repeat(64)), "allow": []});
    assert_eq!(exec(&h, "v1", &request(v1)).failure.unwrap().reason, FailureReason::InvalidRequest);
    assert!(!ws.join("ran").exists(), "a refused request runs nothing");
}

/// Negative fixture "relocation": a rerouted request relocated to a host
/// with no overlay of its own keeps its original destination's protections,
/// which it carries in its own restrictions; and a host overlay may not hold
/// request obligations, which belong to one request, not to the host.
#[test]
fn a_rerouted_request_keeps_its_protections_on_any_host() {
    let h = Harness::new("version = 1\n[[egress]]\nid = \"a\"\nhost = \"a.example\"\n");
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let mut carried = v2(
        &["a.example", "b.example"],
        json!([{ "host": "b.example", "obligations": [{ "kind": "redact", "categories": ["pii.email"] }] }]),
        None,
    );
    carried["request"] = json!({ "rerouted_from": ["b.example"] });
    let req = json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "j", "attempt_id": "relocated-3",
        "argv": ["sh", "-c", "true"], "workspace": ws.display().to_string(), "isolation": "broker",
        "network": ["a"], "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
        "restrictions": carried,
    });
    let r = exec(&h, "rerouted", &req);
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    let start = h.events().into_iter().find(|e| e.kind == audit::EventKind::SessionStart).unwrap();
    assert!(start.detail["grants"].to_string().contains("rerouted from b.example: its protections stay"), "{start:?}");

    let mut on_host = v2(&["a.example"], json!([]), None);
    on_host["request"] = json!({ "obligations": [{ "kind": "redact" }] });
    std::fs::write(h.config_dir().join("restrictions.json"), on_host.to_string()).unwrap();
    let shown = h.broker(&["restrictions", "show"]);
    assert_ne!(shown.code, 0, "a host overlay with request obligations is refused: {shown:?}");
    assert!(shown.stderr.contains("request obligations"), "{shown:?}");
}
