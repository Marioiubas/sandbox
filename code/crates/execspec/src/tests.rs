use super::*;

type Case = (Box<dyn FnOnce(&mut serde_json::Value)>, FailureReason);

const REQUEST: &str = include_str!("../../../docs/contracts/execution-v1/request.json");
const OK: &str = include_str!("../../../docs/contracts/execution-v1/result-succeeded.json");
const REFUSED: &str = include_str!("../../../docs/contracts/execution-v1/result-refused.json");
const CAPS: &str = include_str!("../../../docs/contracts/execution-v1/capabilities.json");
const CAPS_LINUX: &str = include_str!("../../../docs/contracts/execution-v1/capabilities-linux.json");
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

const MICROVM: &str = include_str!("../../../docs/contracts/execution-v1/request-microvm.json");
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
    let layers = Layers {
        policy_digest: &r.policy_digest,
        restrictions_digest: None,
        repository_policy: None,
        capability: None,
        task_restrictions_digest: None,
        governance_digest: None,
    };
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

/// ADR-056: per-process and aggregate limits are told apart; a capabilities
/// report from before ADR-056 still parses, with aggregate limits unsupported.
#[test]
fn aggregate_limits_in_capabilities_and_requests() {
    let linux: Capabilities = serde_json::from_str(CAPS_LINUX).unwrap();
    // Each tier's entry agrees with `isolation`, which alone decides.
    assert_eq!(linux.tiers.len(), tiers::TIERS.len());
    for t in &linux.tiers {
        assert_eq!((t.available, t.reason.is_none()), (linux.isolation.contains(&t.tier), t.available));
    }
    let vm = ExecutionRequest::parse(MICROVM.as_bytes()).unwrap();
    assert!(validate(&vm, vm.not_after - 1).is_ok() && workspace_copy::check_tier(&vm).is_ok());
    assert_eq!(linux.limits.memory_bytes, Enforcement::PerProcess);
    assert_eq!(linux.limits.session_memory_bytes, Enforcement::Aggregate);
    assert_eq!(linux.limits.processes, Enforcement::Aggregate);
    assert_eq!(linux.limits.cpu_millicores, Enforcement::Unsupported, "Ubuntu 22.04 delegates no cpu to users");
    let old = CAPS.replace(r#", "session_memory_bytes": "unsupported", "cpu_millicores": "unsupported""#, "");
    assert_ne!(old, CAPS);
    let old: Capabilities = serde_json::from_str(&old).unwrap();
    assert_eq!(old.limits.session_memory_bytes, Enforcement::Unsupported);
    assert_eq!(
        linux.limits.first_unsupported(&Limits { cpu_millicores: Some(500), ..Default::default() }),
        Some("cpu_millicores")
    );
    // Grammar: aggregate limits cover the sandbox's own processes.
    for (f, v) in
        [("processes", 4u64), ("session_memory_bytes", 1 << 20), ("cpu_millicores", 5), ("cpu_millicores", 1 << 21)]
    {
        let r = with(|r| r["limits"][f] = serde_json::json!(v));
        assert_eq!(r.unwrap_err().reason, FailureReason::InvalidRequest, "{f}={v}");
    }
    assert!(
        with(|r| r["limits"] =
            serde_json::json!({"processes": 8, "session_memory_bytes": 16 << 20, "cpu_millicores": 10}))
        .is_ok()
    );
    // The identity names how each limit is enforced.
    let req = with(|r| r["limits"]["session_memory_bytes"] = serde_json::json!(64 << 20)).unwrap();
    let layers = Layers {
        policy_digest: &req.policy_digest,
        restrictions_digest: None,
        repository_policy: None,
        capability: None,
        task_restrictions_digest: None,
        governance_digest: None,
    };
    let eff = EffectivePolicy::of(&req, &layers, &linux.limits);
    let l = eff.limits.iter().find(|l| l.name == "session_memory_bytes").unwrap();
    assert_eq!((l.value, l.enforcement), (64 << 20, Enforcement::Aggregate));
}

/// ADR-068: a fence is 1 to 2^53, and a fenced request starts within 7 days.
#[test]
fn fences_are_bounded() {
    let fenced = |f: serde_json::Value, ahead: i64| {
        with(|v| {
            v["fence"] = f;
            v["not_after"] = (NOW + ahead).into();
        })
    };
    assert_eq!(fenced(1.into(), 60).unwrap().fence, Some(1));
    fenced((1u64 << 53).into(), bounds::FENCE_HORIZON_SECS).unwrap();
    for bad in
        [fenced(0.into(), 60), fenced(((1u64 << 53) + 1).into(), 60), fenced(2.into(), bounds::FENCE_HORIZON_SECS + 1)]
    {
        assert_eq!(bad.unwrap_err().reason, FailureReason::InvalidRequest);
    }
    assert!(fenced((-1).into(), 60).is_err() && fenced("7".into(), 60).is_err(), "not a token");
    // Unfenced requests keep any horizon.
    with(|v| v["not_after"] = (NOW + 10 * bounds::FENCE_HORIZON_SECS).into()).unwrap();
}

/// ADR-071: a lease needs a fence, is in the future, at most 300 s ahead,
/// and not after `not_after`.
#[test]
fn leases_are_bounded() {
    let leased = |fence: Option<u64>, lease: serde_json::Value| {
        with(|v| {
            if let Some(f) = fence {
                v["fence"] = f.into();
            }
            v["lease_expires_at"] = lease;
            v["not_after"] = (NOW + 3600).into();
        })
    };
    assert_eq!(leased(Some(3), (NOW + 30).into()).unwrap().lease_expires_at, Some(NOW + 30));
    leased(Some(3), (NOW + bounds::MAX_LEASE_SECS).into()).unwrap();
    assert_eq!(leased(None, (NOW + 30).into()).unwrap_err().reason, FailureReason::InvalidRequest);
    for at in [NOW, NOW - 1, NOW + bounds::MAX_LEASE_SECS + 1] {
        assert_eq!(leased(Some(3), at.into()).unwrap_err().reason, FailureReason::Expired, "{at}");
    }
    let past_not_after = with(|v| {
        v["fence"] = 3.into();
        v["not_after"] = (NOW + 20).into();
        v["lease_expires_at"] = (NOW + 21).into();
    });
    assert_eq!(past_not_after.unwrap_err().reason, FailureReason::Expired);
    assert!(leased(Some(3), "30".into()).is_err(), "not a time");
}

/// Found by the `exec_request` fuzz target (2026-12-22): without serde_json's
/// `float_roundtrip`, this integer (too large for u64, so kept as a float)
/// changed by one step each time an opaque `restrictions` object was written
/// and read again.
#[test]
fn opaque_floats_survive_a_round_trip() {
    let n = format!("{}2{}", "3".repeat(11), "3".repeat(95));
    let text = serde_json::to_string(&req()).unwrap();
    let text = format!(r#"{},"restrictions":{{"n":{n}}}}}"#, text.strip_suffix('}').unwrap());
    let first = ExecutionRequest::parse(text.as_bytes()).unwrap();
    let again = ExecutionRequest::parse(&serde_json::to_vec(&first).unwrap()).unwrap();
    assert_eq!(again, first);
    let want: f64 = n.parse().unwrap();
    assert_eq!(first.restrictions.unwrap()["n"].as_f64(), Some(want), "read as the nearest float");
}

/// ADR-075: a request and its tier agree on where writes go.
#[test]
fn a_copied_workspace_is_asked_for_exactly_where_it_is_used() {
    use crate::workspace_copy::{WorkspaceCopy, check_tier};
    let with = |isolation, workspace_copy| ExecutionRequest { isolation, workspace_copy, ..req() };
    let copy = Some(WorkspaceCopy::default());
    assert!(check_tier(&with(Isolation::Microvm, copy)).is_ok());
    let r = check_tier(&with(Isolation::Microvm, None)).unwrap_err();
    assert_eq!(r.reason, FailureReason::WorkspaceCopyRequired);
    for t in [Isolation::Broker, Isolation::Container] {
        assert!(check_tier(&with(t, None)).is_ok());
        assert_eq!(check_tier(&with(t, copy)).unwrap_err().reason, FailureReason::WorkspaceCopyUnsupported);
    }
    let sized = |s, m| with(Isolation::Microvm, Some(WorkspaceCopy { scratch_bytes: s, max_bytes: m }));
    for (s, m, ok) in [
        (None, None, true),
        (Some(16 << 20), Some(1), true),
        (Some((16 << 20) - 1), None, false),
        (Some((64 << 30) + 1), None, false),
        (None, Some(0), false),
        (None, Some(u64::MAX), false),
    ] {
        assert_eq!(validate(&sized(s, m), 0).is_ok(), ok, "{s:?} {m:?}");
    }
    assert!(serde_json::from_str::<WorkspaceCopy>(r#"{"scratch": 1}"#).is_err(), "unknown fields are refused");
}

/// The bounds are part of the identity a request is planned against; a
/// request without a copy keeps the identity it had.
#[test]
fn the_copy_bounds_are_in_the_effective_policy() {
    use crate::workspace_copy::WorkspaceCopy;
    let layers = Layers {
        policy_digest: "sha256:0",
        restrictions_digest: None,
        repository_policy: None,
        capability: None,
        task_restrictions_digest: None,
        governance_digest: None,
    };
    let of = |r: &ExecutionRequest| EffectivePolicy::of(r, &layers, &LimitSupport::this_host());
    let live = req();
    assert!(!of(&live).limits.iter().any(|l| l.name.starts_with("workspace_")));
    let small = ExecutionRequest { workspace_copy: Some(WorkspaceCopy::default()), ..req() };
    let large = ExecutionRequest {
        workspace_copy: Some(WorkspaceCopy { max_bytes: Some(2 << 30), scratch_bytes: None }),
        ..req()
    };
    assert_ne!(of(&small).digest(), of(&live).digest());
    assert_ne!(of(&small).digest(), of(&large).digest());
}

#[test]
fn a_tier_report_repeats_isolation_and_explains_the_rest() {
    let t = crate::tiers::report(&[Isolation::Broker], |t| format!("no {}", t.as_str()));
    let v = serde_json::to_value(&t).unwrap();
    assert_eq!(v[0], serde_json::json!({"tier": "broker", "available": true, "workspace": "live"}));
    assert_eq!(
        v[2],
        serde_json::json!({"tier": "microvm", "available": false, "workspace": "copied", "reason": "no microvm"})
    );
    assert_eq!(v.as_array().unwrap().len(), 3);
}

/// A port is in the identity a request is planned against; a request without
/// one keeps the identity, and the bytes, it had.
#[test]
fn a_way_in_is_bounded_and_in_the_effective_policy() {
    use crate::inbound::Inbound;
    let layers = Layers {
        policy_digest: "sha256:0",
        restrictions_digest: None,
        repository_policy: None,
        capability: None,
        task_restrictions_digest: None,
        governance_digest: None,
    };
    let of = |r: &ExecutionRequest| EffectivePolicy::of(r, &layers, &LimitSupport::this_host());
    let with = |port| ExecutionRequest { inbound: Some(Inbound { port }), ..req() };
    assert!(!serde_json::to_string(&req()).unwrap().contains("inbound"));
    assert!(!serde_json::to_string(&of(&req())).unwrap().contains("inbound"));
    assert_ne!(of(&with(8080)).digest(), of(&req()).digest());
    assert_ne!(of(&with(8080)).digest(), of(&with(8081)).digest());
    for (port, ok) in [(0, false), (80, false), (1023, false), (1024, true), (65535, true)] {
        let i = Inbound { port };
        assert_eq!(i.check().is_ok(), ok, "{port}");
        let r = crate::validate(&with(port), NOW).map_err(|e| e.reason);
        assert_eq!(r, if ok { Ok(()) } else { Err(FailureReason::InvalidRequest) }, "{port}");
    }
    for bad in [r#"{}"#, r#"{"port": 65536}"#, r#"{"port": -1}"#, r#"{"port": "80"}"#, r#"{"port": 8080, "bind": "0"}"#]
    {
        assert!(serde_json::from_str::<Inbound>(bad).is_err(), "{bad}");
    }
}
