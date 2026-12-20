use super::*;
use serde_json::{Value, json};

const D: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const IN: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const OUT: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

fn set(dest: &str, route: &str, from: Option<&str>, obligations: Value) -> ObligationSet {
    let mut v = json!({
        "version": OBLIGATIONS_VERSION, "authority": "aegisq", "decision_format": "aegisq-data-decision/experimental",
        "policy_digest": D, "destination": dest, "route": route, "obligations": obligations,
    });
    if let Some(f) = from {
        v["from"] = f.into();
    }
    serde_json::from_value(v).unwrap()
}

fn req(sets: Vec<ObligationSet>) -> ExecutionRequest {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../../docs/contracts/execution-v1/request.json")).unwrap();
    v["obligations"] = serde_json::to_value(&sets).unwrap();
    serde_json::from_value(v).unwrap()
}

fn redact(part: u32, cats: &[&str], flow: &str) -> Value {
    json!({"part": part, "kind": "redact", "categories": cats, "flows": [flow]})
}

fn reason(r: &ExecutionRequest) -> Option<String> {
    admit(r).err().map(|(why, m)| {
        assert_eq!(why, FailureReason::ObligationUnverified);
        m
    })
}

#[test]
fn no_obligations_admit_and_any_obligation_refuses() {
    assert_eq!(reason(&req(vec![])), None);
    assert_eq!(reason(&req(vec![set("api.a.example", "direct", None, json!([]))])), None);
    let m = reason(&req(vec![set("api.a.example", "direct", None, json!([redact(0, &["pii.email"], "f1")]))])).unwrap();
    assert!(m.contains("no fulfilment evidence"), "{m}");
}

/// I-24: the original destination's obligations survive a reroute and a
/// kill-switch fallback; a reroute set alone, without the decision it left,
/// is refused, since its protections would be lost.
#[test]
fn reroutes_and_fallbacks_keep_the_original_obligations() {
    for route in ["reroute", "kill-switch-fallback"] {
        let original = set("api.a.example", "direct", None, json!([redact(0, &["pii.email"], "f1")]));
        let target = set("api.b.example", route, Some("api.a.example"), json!([]));
        let r = req(vec![original.clone(), target.clone()]);
        assert!(reason(&r).unwrap().contains("1 obligation"), "{route}");
        let alone = reason(&req(vec![target])).unwrap();
        assert!(alone.contains("would be lost"), "{alone}");
    }
}

#[test]
fn obligations_accumulate_by_union() {
    let a = set("api.a.example", "direct", None, json!([redact(0, &["pii.email"], "f1")]));
    let b = set(
        "api.b.example",
        "reroute",
        Some("api.a.example"),
        json!([redact(0, &["pci.pan"], "f2"), {"part": 1, "kind": "drop-field", "flows": ["f3"]}]),
    );
    let m = merged(&[a.clone(), b.clone()]);
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].categories, Some(vec!["pci.pan".to_string(), "pii.email".to_string()]));
    assert_eq!(m[0].flows, vec!["f1".to_string(), "f2".to_string()]);
    assert_eq!(merged(&[b, a]), m, "order does not matter");
    // An all-of-part obligation absorbs a category list.
    let all = set("api.a.example", "direct", None, json!([{"part": 0, "kind": "redact", "flows": ["f9"]}]));
    let narrow = set("api.a.example", "direct", None, json!([redact(0, &["pii.email"], "f1")]));
    assert_eq!(merged(&[narrow, all])[0].categories, None);
}

/// Evidence must bind the exact request, parts, destination, policy and
/// obligations; even then it is not authenticated, so the request is refused.
#[test]
fn evidence_that_does_not_bind_or_is_not_authenticated_refuses() {
    let base = set("api.a.example", "direct", None, json!([redact(0, &["pii.email"], "f1")]));
    let good = || {
        json!({
            "request": "job-1/attempt-1", "parts": [{"part": 0, "input_digest": IN, "output_digest": OUT}],
            "policy_digest": D, "final_destination": "api.a.example",
            "obligations_digest": obligations_digest(&merged(std::slice::from_ref(&base))), "issuer": "aegisq",
        })
    };
    let with = |e: Value| {
        let mut s = base.clone();
        s.evidence = vec![serde_json::from_value(e).unwrap()];
        let mut r = req(vec![s]);
        r.workload_id = "job-1".into();
        r.attempt_id = "attempt-1".into();
        reason(&r).unwrap()
    };
    for (field, value, what) in [
        ("request", json!("job-1/attempt-2"), "the request"),
        ("parts", json!([{"part": 1, "input_digest": IN, "output_digest": OUT}]), "every obligated part"),
        ("final_destination", json!("api.b.example"), "the final destination"),
        ("policy_digest", json!(format!("sha256:{}", "4".repeat(64))), "the policy"),
        ("obligations_digest", json!(format!("sha256:{}", "5".repeat(64))), "the merged obligations"),
    ] {
        let mut e = good();
        e[field] = value;
        assert!(with(e).contains(&format!("does not bind {what}")), "{field}");
    }
    let mut signed = good();
    signed["signature"] = "anything".into();
    assert!(with(signed).contains("not authenticated"));
    assert!(with(good()).contains("not authenticated"));
}

#[test]
fn malformed_and_incompatible_sets_are_refused() {
    let ok = set("api.a.example", "direct", None, json!([]));
    assert!(validate(std::slice::from_ref(&ok)).is_ok());
    let bad = |f: &dyn Fn(&mut ObligationSet)| {
        let mut s = ok.clone();
        f(&mut s);
        validate(&[s]).is_err()
    };
    assert!(bad(&|s| s.version = "broker.obligations/v2".into()));
    assert!(bad(&|s| s.route = "reroute".into()), "a reroute names where it came from");
    assert!(bad(&|s| s.from = Some("api.z.example".into())), "a direct decision names no origin");
    assert!(bad(&|s| s.policy_digest = "sha256:x".into()));
    let item = |o: Value| move |s: &mut ObligationSet| s.obligations = vec![serde_json::from_value(o.clone()).unwrap()];
    assert!(bad(&item(json!({"part": 0, "kind": "encrypt", "flows": ["f"]}))));
    assert!(bad(&item(json!({"part": 0, "kind": "redact", "flows": []}))));
    assert!(bad(&item(json!({"part": 0, "kind": "redact", "categories": [], "flows": ["f"]}))));
    // Two final destinations: incompatible.
    let a = set("api.a.example", "direct", None, json!([]));
    let b = set("api.b.example", "direct", None, json!([]));
    assert!(reason(&req(vec![a, b])).unwrap().contains("more than one final destination"));
}
