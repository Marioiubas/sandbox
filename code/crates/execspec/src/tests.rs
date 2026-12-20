use super::*;

type Case = (Box<dyn FnOnce(&mut serde_json::Value)>, FailureReason);

const REQUEST: &str = include_str!("../../../docs/contracts/execution-v1/request.json");
const OK: &str = include_str!("../../../docs/contracts/execution-v1/result-succeeded.json");
const REFUSED: &str = include_str!("../../../docs/contracts/execution-v1/result-refused.json");
const CAPS: &str = include_str!("../../../docs/contracts/execution-v1/capabilities.json");
const NOW: i64 = 1_797_260_000;

fn req() -> ExecutionRequest {
    ExecutionRequest::parse(REQUEST.as_bytes()).unwrap()
}

fn with(f: impl FnOnce(&mut serde_json::Value)) -> Result<ExecutionRequest, Invalid> {
    let mut v: serde_json::Value = serde_json::from_str(REQUEST).unwrap();
    f(&mut v);
    let r = ExecutionRequest::parse(v.to_string().as_bytes())?;
    validate(&r, NOW).map(|()| r)
}

/// The published fixtures are the contract: each parses, validates and
/// round-trips (ComputeMesh checks its own encoder against the same files).
#[test]
fn fixtures_parse_and_round_trip() {
    let r = req();
    validate(&r, NOW).unwrap();
    assert_eq!(r.isolation, Isolation::Broker);
    assert_eq!(ExecutionRequest::parse(serde_json::to_vec(&r).unwrap().as_slice()).unwrap(), r);
    for (src, state) in [(OK, State::Succeeded), (REFUSED, State::Refused)] {
        let res: ExecutionResult = serde_json::from_str(src).unwrap();
        assert_eq!(res.state, state);
        assert_eq!(serde_json::from_value::<ExecutionResult>(serde_json::to_value(&res).unwrap()).unwrap(), res);
    }
    let caps: Capabilities = serde_json::from_str(CAPS).unwrap();
    assert_eq!(caps.contract_versions, vec![VERSION.to_string()]);
    assert_eq!(policy_digest(b""), caps.policy_digest, "the fixture names the digest of an empty policy");
}

/// Strict parsing: an unknown field, a duplicate field or env key, a float
/// for an integer, an unknown isolation tier, or an oversized body is not a
/// request.
#[test]
fn parsing_is_strict() {
    let bad = [
        REQUEST.replacen("\"version\"", "\"surprise\": 1, \"version\"", 1),
        REQUEST.replacen(
            "\"workspace_id\": \"ws-acme\",",
            "\"workspace_id\": \"ws-acme\", \"workspace_id\": \"ws-b\",",
            1,
        ),
        REQUEST.replacen("{\"LANG\": \"C.UTF-8\"}", "{\"LANG\": \"C\", \"LANG\": \"C.UTF-8\"}", 1),
        REQUEST.replacen("4102444800", "4102444800.5", 1),
        REQUEST.replacen("\"wall_secs\": 600", "\"wall_secs\": -1", 1),
        REQUEST.replacen("\"isolation\": \"broker\"", "\"isolation\": \"none\"", 1),
        REQUEST.replacen("\"isolation\": \"broker\"", "\"isolation\": \"Broker\"", 1),
        REQUEST.replacen("\"limits\": {", "\"limits\": {\"gpu_memory\": 1, ", 1),
        format!("{REQUEST}{}", " ".repeat(bounds::REQUEST_BYTES)),
    ];
    for b in &bad {
        assert!(ExecutionRequest::parse(b.as_bytes()).is_err(), "accepted: {}", &b[..b.len().min(300)]);
    }
}

#[test]
fn semantic_checks_refuse_with_a_reason() {
    use serde_json::json;
    let cases: Vec<Case> = vec![
        (Box::new(|v| v["version"] = json!("broker.exec/v2")), FailureReason::UnsupportedVersion),
        (Box::new(|v| v["not_after"] = json!(NOW)), FailureReason::Expired),
        (Box::new(|v| v["workspace"] = json!("relative/ws")), FailureReason::WorkspaceInvalid),
        (Box::new(|v| v["workspace"] = json!("/var/ws/../etc")), FailureReason::WorkspaceInvalid),
        (Box::new(|v| v["workspace"] = json!("/")), FailureReason::WorkspaceInvalid),
        (Box::new(|v| v["inputs"][0]["path"] = json!("../secret")), FailureReason::InvalidRequest),
        (Box::new(|v| v["inputs"][0]["path"] = json!("/etc/passwd")), FailureReason::InvalidRequest),
        (Box::new(|v| v["inputs"][0]["path"] = json!("a/./b")), FailureReason::InvalidRequest),
        (Box::new(|v| v["inputs"][0]["sha256"] = json!("9F86D0")), FailureReason::InvalidRequest),
        (Box::new(|v| v["outputs"][0]["path"] = json!("out/")), FailureReason::InvalidRequest),
        (Box::new(|v| v["network"] = json!(["pypi", "pypi"])), FailureReason::InvalidRequest),
        (Box::new(|v| v["credentials"] = json!(["has space"])), FailureReason::InvalidRequest),
        (Box::new(|v| v["limits"]["cpu_secs"] = json!(0)), FailureReason::InvalidRequest),
        (Box::new(|v| v["policy_digest"] = json!("e3b0c442")), FailureReason::InvalidRequest),
        (Box::new(|v| v["argv"] = json!([])), FailureReason::InvalidRequest),
        (Box::new(|v| v["argv"] = json!(["sh", "a\u{0}b"])), FailureReason::InvalidRequest),
        (Box::new(|v| v["env"] = json!({"BAD-NAME": "x"})), FailureReason::InvalidRequest),
        (Box::new(|v| v["attempt_id"] = json!("")), FailureReason::InvalidRequest),
        (Box::new(|v| v["cancellation"]["grace_secs"] = json!(301)), FailureReason::InvalidRequest),
    ];
    for (i, (f, reason)) in cases.into_iter().enumerate() {
        match with(f) {
            Err(e) => assert_eq!(e.reason, reason, "case {i}: {}", e.message),
            Ok(_) => panic!("case {i} accepted"),
        }
    }
}

/// A limit the host cannot enforce is named, so the request is refused
/// rather than run without it; GPUs and process counts are never enforced.
#[test]
fn unsupported_limits_are_named() {
    let s = LimitSupport::this_host();
    assert_eq!(s.first_unsupported(&Limits::default()), None);
    assert_eq!(s.first_unsupported(&req().limits), None);
    assert_eq!(s.first_unsupported(&Limits { gpus: 1, ..Default::default() }), Some("gpus"));
    assert_eq!(s.first_unsupported(&Limits { processes: Some(64), ..Default::default() }), Some("processes"));
    let mem = s.first_unsupported(&Limits { memory_bytes: Some(1 << 30), ..Default::default() });
    assert_eq!(mem.is_some(), !cfg!(target_os = "linux"));
}

proptest::proptest! {
    /// Any bytes: parse never panics, and anything accepted re-validates.
    #[test]
    fn parse_is_total(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        if let Ok(r) = ExecutionRequest::parse(&b) {
            let _ = validate(&r, NOW);
        }
    }

    /// Relative paths: whatever is accepted stays inside the workspace.
    #[test]
    fn accepted_paths_stay_inside(p in "[a-z./]{1,24}") {
        if validate::relative_path_ok(&p) {
            let joined = std::path::Path::new("/ws").join(&p);
            proptest::prop_assert!(joined.starts_with("/ws") && !p.split('/').any(|s| s == ".." || s == "." || s.is_empty()));
        }
    }
}

const BOUND: &str = include_str!("../../../docs/contracts/execution-v1/request-bound.json");
const EFFECTIVE: &str = include_str!("../../../docs/contracts/execution-v1/effective-policy.json");
const PLAN: &str = include_str!("../../../docs/contracts/execution-v1/plan.json");

/// ADR-055 fixtures: the identity of `request.json` on a host with no
/// overlay and no repository layer is `effective-policy.json`, its digest
/// is the one `plan.json` and `request-bound.json` name, and the digest is
/// over compact JSON in field order (consumers may recompute it).
#[test]
fn effective_policy_fixtures_agree() {
    let r = req();
    let layers = Layers { policy_digest: &r.policy_digest, restrictions_digest: None, repository_policy: None };
    let mine = EffectivePolicy::of(&r, &layers, &LimitSupport::this_host());
    let fixture: EffectivePolicy = serde_json::from_str(EFFECTIVE).unwrap();
    assert_eq!(mine, fixture);
    let plan: ExecutionPlan = serde_json::from_str(PLAN).unwrap();
    assert!(plan.admitted);
    assert_eq!(plan.effective_policy.as_ref(), Some(&fixture));
    assert_eq!(plan.effective_policy_digest, Some(fixture.digest()));
    assert_eq!(fixture.digest(), "sha256:1634eacee10f27d7e3e72e4b5592af1b7455330d9cdf271879edc02f3832b47c");
    // The fixture's strings hold no whitespace, so dropping it gives the
    // compact form in the fixture's (field) order.
    let compact: String = EFFECTIVE.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(fixture.canonical_bytes(), compact.as_bytes(), "canonical bytes are the fixture's compact JSON");
    let bound = ExecutionRequest::parse(BOUND.as_bytes()).unwrap();
    validate(&bound, NOW).unwrap();
    assert_eq!(bound.restrictions_digest.as_deref(), Some(NO_RESTRICTIONS));
    assert_eq!(bound.effective_policy_digest, Some(fixture.digest()));
    // A v1 request without the new fields is unchanged (compatible addition).
    assert_eq!(serde_json::to_value(&r).unwrap().get("effective_policy_digest"), None);
}
