use super::*;
use serde_json::{Value, json};

const D: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn h(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn rules() -> HostRules {
    HostRules {
        required: false,
        authorities: vec!["aegisq".into()],
        formats: vec![AEGISQ_FORMAT.into()],
        destinations: vec!["a.example".into(), "b.example".into(), "c.example".into()],
    }
}

fn decision(id: &str, dest: &str, from: Option<&str>, obligations: Value) -> Value {
    let mut v = json!({
        "id": id, "authority": "aegisq", "decision_format": AEGISQ_FORMAT, "policy_digest": D,
        "destination": dest, "route": if from.is_some() { "reroute" } else { "direct" }, "obligations": obligations,
    });
    if let Some(f) = from {
        v["from"] = f.into();
    }
    v
}

fn red(part: u32, cat: &str, flow: &str) -> Value {
    json!({"part": part, "kind": "redact", "categories": [cat], "flows": [flow]})
}

fn parts() -> Value {
    json!([{"id": "part-a", "digest": h('2')}, {"id": "part-b", "digest": h('3')}])
}

fn req(decisions: Value) -> ExecutionRequest {
    let mut v: Value =
        serde_json::from_str(include_str!("../../../../docs/contracts/execution-v1/request.json")).unwrap();
    v["data_policy"] = json!({"version": VERSION, "parts": parts(), "decisions": decisions});
    serde_json::from_value(v).unwrap()
}

fn outcome(r: &ExecutionRequest, rules: &HostRules) -> Result<(), (FailureReason, String)> {
    if let Some(dp) = &r.data_policy {
        validate(dp).map_err(|m| (FailureReason::InvalidRequest, m))?;
    }
    admit(r, rules)
}

fn refused(r: &ExecutionRequest, why: FailureReason, contains: &str) {
    let (got, m) = outcome(r, &rules()).expect_err(contains);
    assert_eq!(got, why, "{m}");
    assert!(m.contains(contains), "{m:?} lacks {contains:?}");
}

#[test]
fn the_digest_encoding_matches_the_cross_language_vectors() {
    let file: Value =
        serde_json::from_str(include_str!("../../../../docs/contracts/restrictions-v2/reference/digest-vectors.json"))
            .unwrap();
    assert_eq!(file["scheme"], digest::SCHEME);
    let vectors = file["vectors"].as_array().unwrap();
    assert!(vectors.len() >= 12);
    for v in vectors {
        let got = match v["kind"].as_str().unwrap() {
            "manifest" => digest::manifest(&serde_json::from_value::<Vec<Part>>(v["input"].clone()).unwrap()),
            "obligations" => {
                digest::obligations(&serde_json::from_value::<Vec<Obligation>>(v["input"].clone()).unwrap())
            }
            "history" => {
                let ds: Vec<Decision> = serde_json::from_value(v["input"].clone()).unwrap();
                digest::history(&ds.iter().collect::<Vec<_>>())
            }
            // ADR-060: the same encoding, domain `exec-evidence`.
            "exec-evidence" => {
                let mut r: Value =
                    serde_json::from_str(include_str!("../../../../docs/contracts/execution-v1/request.json")).unwrap();
                r["argv"] = v["input"]["request"]["argv"].clone();
                r["inputs"] = v["input"]["request"]["inputs"].clone();
                let req: ExecutionRequest = serde_json::from_value(r).unwrap();
                let mut res = v["input"]["result"].clone();
                res["version"] = crate::VERSION.into();
                res["started_at"] = 0.into();
                res["ended_at"] = 0.into();
                if res["signal"].is_null() {
                    res.as_object_mut().unwrap().remove("signal");
                }
                let res: crate::ExecutionResult = serde_json::from_value(res).unwrap();
                crate::evidence::digest(&req, &res)
            }
            // ADR-064: the same encoding, domain `exec-receipt`.
            "exec-receipt" => {
                let r: crate::receipt::Receipt = serde_json::from_value(v["input"].clone()).unwrap();
                crate::receipt::digest(&r)
            }
            k => panic!("unknown vector kind {k}"),
        };
        assert_eq!(got, v["digest"].as_str().unwrap(), "{}", v["name"]);
    }
}

/// Omission is not an authoritative empty decision (review item 9).
#[test]
fn omission_denies_where_required_and_an_authoritative_empty_set_admits() {
    let mut strict = rules();
    strict.required = true;
    let mut none = req(json!([]));
    assert_eq!(outcome(&none, &strict).unwrap_err().0, FailureReason::DataPolicyMissing);
    none.data_policy = None;
    assert_eq!(outcome(&none, &strict).unwrap_err().0, FailureReason::DataPolicyMissing);
    assert_eq!(outcome(&none, &rules()), Ok(()), "not required: nothing to check");
    let empty = req(json!([decision("d0", "a.example", None, json!([]))]));
    assert_eq!(outcome(&empty, &strict), Ok(()), "an authoritative decision with no obligation");
}

/// SB-01 and its neighbours: one chain, one origin, one final destination.
#[test]
fn routes_must_be_one_complete_chain() {
    use FailureReason::DataPolicyRejected as R;
    let ok = decision("d0", "a.example", None, json!([]));
    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "cycle (zero finals, SB-01)",
            json!([
                decision("d0", "a.example", Some("d1"), json!([])),
                decision("d1", "b.example", Some("d0"), json!([]))
            ]),
            "no direct decision",
        ),
        (
            "disconnected cycle",
            json!([
                ok,
                decision("d1", "b.example", Some("d2"), json!([])),
                decision("d2", "c.example", Some("d1"), json!([]))
            ]),
            "not on the route",
        ),
        ("missing origin", json!([ok, decision("d1", "b.example", Some("dx"), json!([]))]), "does not carry"),
        ("only a reroute", json!([decision("d1", "b.example", Some("d0"), json!([]))]), "does not carry"),
        ("two origins", json!([ok, decision("d1", "b.example", None, json!([]))]), "2 direct decisions"),
        (
            "branching",
            json!([
                ok,
                decision("d1", "b.example", Some("d0"), json!([])),
                decision("d2", "c.example", Some("d0"), json!([]))
            ]),
            "rerouted twice",
        ),
        ("duplicate id", json!([ok, ok]), "duplicate decision id"),
        (
            "destination twice",
            json!([
                ok,
                decision("d1", "b.example", Some("d0"), json!([])),
                decision("d2", "a.example", Some("d1"), json!([]))
            ]),
            "decided twice",
        ),
        (
            "final not reachable",
            json!([ok, decision("d1", "z.example", Some("d0"), json!([]))]),
            "not one this request may reach",
        ),
        (
            "part outside manifest",
            json!([decision("d0", "a.example", None, json!([red(2, "pii.email", "f")]))]),
            "no entry in the payload manifest",
        ),
    ];
    for (name, ds, why) in cases {
        let (got, m) = outcome(&req(ds), &rules()).expect_err(name);
        assert_eq!(got, R, "{name}: {m}");
        assert!(m.contains(why), "{name}: {m:?} lacks {why:?}");
    }
    let mut contradict = decision("d1", "b.example", Some("d0"), json!([]));
    contradict["policy_digest"] = h('9').into();
    refused(&req(json!([ok, contradict])), R, "different policy digests");
    let mut other = decision("d1", "b.example", Some("d0"), json!([]));
    other["authority"] = "intelligenceos".into();
    refused(&req(json!([ok, other])), R, "not configured");
    let mut rules2 = rules();
    rules2.authorities.push("intelligenceos".into());
    let mut other = decision("d1", "b.example", Some("d0"), json!([]));
    other["authority"] = "intelligenceos".into();
    let (got, m) = outcome(&req(json!([ok, other])), &rules2).unwrap_err();
    assert!(got == R && m.contains("bound to authority"), "{m}");
    let mut fmt = ok.clone();
    fmt["decision_format"] = "aegisq.data-decision/2".into();
    refused(&req(json!([fmt])), R, "unknown decision format");
}

/// I-24: the original destination's obligations survive a reroute or
/// kill-switch fallback and accumulate by union; any obligation refuses.
#[test]
fn reroutes_keep_and_union_the_original_obligations() {
    for route in ["reroute", "kill-switch-fallback"] {
        let mut target = decision("d1", "b.example", Some("d0"), json!([red(0, "pci.pan", "flow.pan")]));
        target["route"] = route.into();
        let r = req(json!([decision("d0", "a.example", None, json!([red(0, "pii.email", "flow.email")])), target]));
        refused(&r, FailureReason::ObligationUnverified, "no fulfilment evidence");
        let m = merged(r.data_policy.as_ref().unwrap().decisions.iter().flat_map(|d| &d.obligations));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].categories, Some(vec!["pci.pan".into(), "pii.email".into()]));
        assert_eq!(m[0].flows, vec!["flow.email".to_string(), "flow.pan".to_string()]);
    }
    let a = Obligation { part: 0, kind: "redact".into(), categories: Some(vec!["x".into()]), flows: vec!["f".into()] };
    let all = Obligation { categories: None, flows: vec!["g".into()], ..a.clone() };
    assert_eq!(merged([a.clone(), all.clone()].iter()), merged([all, a].iter()), "order-free");
}

/// SB-02: evidence must bind the attempt, manifest, part identities and
/// input digests, the complete decision history, the final destination and
/// the effective obligations; matching bindings still do not authenticate.
#[test]
fn evidence_is_checked_binding_by_binding_and_never_authenticated() {
    let ds = json!([
        decision("d0", "a.example", None, json!([red(0, "pii.email", "flow.email")])),
        decision("d1", "b.example", Some("d0"), json!([red(1, "pii.email", "flow.email")])),
    ]);
    let base = req(ds);
    let dp = base.data_policy.clone().unwrap();
    let chain: Vec<&Decision> = dp.decisions.iter().collect();
    let all = merged(dp.decisions.iter().flat_map(|d| &d.obligations));
    let good = json!({
        "workspace_id": base.workspace_id, "workload_id": base.workload_id, "attempt_id": base.attempt_id,
        "manifest_digest": digest::manifest(&dp.parts),
        "parts": [{"id": "part-a", "input_digest": h('2'), "output_digest": h('7')}, {"id": "part-b", "input_digest": h('3'), "output_digest": h('8')}],
        "decision_history_digest": digest::history(&chain), "final_destination": "b.example",
        "obligations_digest": digest::obligations(&all), "issuer": "aegisq", "signature": "unverifiable",
    });
    let with = |e: Value| {
        let mut r = base.clone();
        r.data_policy.as_mut().unwrap().evidence = vec![serde_json::from_value(e).unwrap()];
        r
    };
    refused(&with(good.clone()), FailureReason::ObligationUnverified, "not authenticated");
    let cases: Vec<(&str, Value, &str)> = vec![
        ("attempt_id", json!("attempt-2"), "this attempt"),
        ("workload_id", json!("other"), "this workload"),
        ("issuer", json!("intelligenceos"), "issuer"),
        ("manifest_digest", json!(h('5')), "payload manifest"),
        (
            "parts",
            json!([{"id": "part-a", "input_digest": h('2'), "output_digest": h('7')}]),
            "identity and input digest",
        ),
        (
            "parts",
            json!([{"id": "part-a", "input_digest": h('6'), "output_digest": h('7')}, {"id": "part-b", "input_digest": h('3'), "output_digest": h('8')}]),
            "input digest",
        ),
        ("decision_history_digest", json!(h('5')), "complete decision history"),
        ("final_destination", json!("a.example"), "final destination"),
        ("obligations_digest", json!(h('5')), "effective obligations"),
    ];
    for (field, value, what) in cases {
        let mut e = good.clone();
        e[field] = value;
        refused(&with(e), FailureReason::ObligationUnverified, what);
    }
    // A reordered manifest no longer matches evidence for the original order.
    let mut reordered = with(good);
    reordered.data_policy.as_mut().unwrap().parts.reverse();
    refused(&reordered, FailureReason::ObligationUnverified, "payload manifest");
}

#[test]
fn malformed_data_policy_is_invalid() {
    let bad = |f: &dyn Fn(&mut DataPolicy)| {
        let mut dp = req(json!([decision("d0", "a.example", None, json!([]))])).data_policy.unwrap();
        f(&mut dp);
        validate(&dp).is_err()
    };
    assert!(bad(&|d| d.version = "broker.data-policy/v2".into()));
    assert!(bad(&|d| d.parts.push(d.parts[0].clone())), "duplicate part identity");
    assert!(bad(&|d| d.parts[0].digest = "sha256:x".into()));
    assert!(bad(&|d| d.decisions[0].route = "reroute".into()), "a reroute names its origin");
    assert!(bad(&|d| d.decisions[0].from = Some("d9".into())), "a direct decision names none");
    assert!(bad(&|d| d.decisions[0].obligations =
        vec![Obligation { part: 0, kind: "encrypt".into(), categories: None, flows: vec!["f".into()] }]));
    assert!(bad(&|d| d.decisions[0].obligations =
        vec![Obligation { part: 0, kind: "redact".into(), categories: None, flows: vec![] }]));
}

/// ADR-060: every failure reason has a class, and only the workload class
/// (with success) is a verdict about the workload.
#[test]
fn every_failure_reason_is_classified() {
    use crate::evidence::FailureClass;
    let all: Vec<FailureReason> = serde_json::from_value(json!([
        "unsupported_version",
        "invalid_request",
        "expired",
        "policy_mismatch",
        "isolation_unavailable",
        "gpu_isolation_unsupported",
        "limit_unsupported",
        "unknown_network_grant",
        "unknown_mcp_server",
        "unknown_credential",
        "credential_not_referenced",
        "secret_environment",
        "workspace_invalid",
        "workspace_in_repository",
        "input_missing",
        "input_mismatch",
        "output_invalid",
        "launch_refused",
        "restrictions_mismatch",
        "effective_policy_mismatch",
        "memory_limit",
        "capability_invalid",
        "capability_exceeded",
        "obligation_unverified",
        "data_policy_missing",
        "data_policy_rejected",
        "executable_missing",
        "revoked",
        "nonzero_exit",
        "signalled",
        "deadline",
        "cancelled",
        "broker_unavailable"
    ]))
    .unwrap();
    let verdicts: Vec<FailureReason> = all.iter().copied().filter(|r| r.class() == FailureClass::Workload).collect();
    assert_eq!(verdicts, [FailureReason::OutputInvalid, FailureReason::NonzeroExit, FailureReason::Signalled]);
    assert_eq!(FailureReason::ExecutableMissing.class(), FailureClass::Request, "not found is never a failing test");
    assert_eq!(FailureReason::MemoryLimit.class(), FailureClass::Limit);
    assert_eq!(FailureReason::BrokerUnavailable.class(), FailureClass::Host);
}
