use super::*;
use proptest::prelude::*;

const NOW: i64 = 1_800_000_000;

type Case = (&'static str, fn(&mut ExecutionRequest), FailureReason);
const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn att(principal: &str) -> Attenuation {
    Attenuation {
        principal: principal.into(),
        network: names(&["github", "npm"]),
        mcp_servers: names(&["issues"]),
        credentials: names(&["gh-app"]),
        limits: Limits { wall_secs: Some(600), session_memory_bytes: Some(1 << 30), ..Default::default() },
        ttl_secs: 3600,
        delegable: 2,
        ..Default::default()
    }
}

fn root() -> Capability {
    Capability::root("cap-root".into(), "local:alice", &att("agent:planner"), DIGEST, NOW).unwrap()
}

fn request(c: &Capability) -> ExecutionRequest {
    ExecutionRequest {
        version: crate::VERSION.into(),
        workspace_id: "w".into(),
        workload_id: "j".into(),
        attempt_id: "a".into(),
        argv: names(&["true"]),
        env: Default::default(),
        workspace: "/tmp/w".into(),
        inputs: vec![],
        outputs: vec![],
        network: names(&["github"]),
        mcp_servers: vec![],
        credentials: names(&["gh-app"]),
        limits: Limits { wall_secs: Some(60), session_memory_bytes: Some(1 << 28), ..Default::default() },
        isolation: Isolation::Broker,
        policy_digest: DIGEST.into(),
        not_after: NOW + 60,
        cancellation: Default::default(),
        restrictions_digest: None,
        effective_policy_digest: None,
        capability: Some(c.id.clone()),
        restrictions: None,
        data_policy: None,
        challenge: None,
        fence: None,
        lease_expires_at: None,
        workspace_copy: None,
        inbound: None,
    }
}

#[test]
fn a_root_is_bounded_in_time_and_depth() {
    let mut a = att("agent:planner");
    a.ttl_secs = MAX_ROOT_SECS + 1;
    assert!(Capability::root("cap-x".into(), "local:alice", &a, DIGEST, NOW).is_err());
    a.ttl_secs = 60;
    a.delegable = MAX_DELEGATION + 1;
    assert!(Capability::root("cap-x".into(), "local:alice", &a, DIGEST, NOW).is_err());
    a.delegable = 0;
    a.principal = "agent planner".into();
    assert!(Capability::root("cap-x".into(), "local:alice", &a, DIGEST, NOW).is_err(), "principal grammar");
}

#[test]
fn a_child_never_holds_more_than_its_parent() {
    let p = root();
    let mut a = att("agent:coder");
    a.delegable = 1;
    a.network = names(&["github"]);
    a.ttl_secs = 10 * 3600;
    let c = p.delegate("cap-child".into(), &a, NOW + 10).unwrap();
    assert_eq!((c.issuer.as_str(), c.chain.clone()), ("agent:planner", names(&["cap-root"])));
    assert_eq!(c.not_after, p.not_after, "validity is cut to the parent's");
    for (what, change) in [
        ("network", Box::new(|a: &mut Attenuation| a.network.push("pypi".into())) as Box<dyn Fn(&mut Attenuation)>),
        ("mcp", Box::new(|a: &mut Attenuation| a.mcp_servers = names(&["shell"]))),
        ("credential", Box::new(|a: &mut Attenuation| a.credentials = names(&["aws"]))),
        ("tier", Box::new(|a: &mut Attenuation| a.isolation = vec![Isolation::Native])),
        ("ceiling raised", Box::new(|a: &mut Attenuation| a.limits.wall_secs = Some(601))),
        ("ceiling dropped", Box::new(|a: &mut Attenuation| a.limits.session_memory_bytes = None)),
        ("depth", Box::new(|a: &mut Attenuation| a.delegable = 2)),
    ] {
        let mut a = att("agent:coder");
        a.delegable = 1;
        change(&mut a);
        assert!(p.delegate("cap-x".into(), &a, NOW).is_err(), "{what}");
    }
    // The last step cannot be delegated again; expiry ends delegation.
    let mut leaf = att("agent:leaf");
    leaf.delegable = 0;
    leaf.network = names(&["github"]);
    let l = c.delegate("cap-leaf".into(), &leaf, NOW + 20).unwrap();
    assert!(l.delegate("cap-y".into(), &leaf, NOW + 30).is_err());
    assert!(p.delegate("cap-z".into(), &a, p.not_after).is_err(), "an expired parent delegates nothing");
}

#[test]
fn requests_are_admitted_only_within_the_capability() {
    let c = root();
    assert_eq!(c.covers(&request(&c), NOW), Ok(()));
    let cases: [Case; 10] = [
        ("network", |r| r.network.push("pypi".into()), FailureReason::CapabilityExceeded),
        ("credential", |r| r.credentials.push("aws".into()), FailureReason::CapabilityExceeded),
        ("mcp", |r| r.mcp_servers.push("shell".into()), FailureReason::CapabilityExceeded),
        ("tier", |r| r.isolation = Isolation::Microvm, FailureReason::CapabilityExceeded),
        ("ceiling", |r| r.limits.wall_secs = Some(601), FailureReason::CapabilityExceeded),
        ("unset ceiling", |r| r.limits.session_memory_bytes = None, FailureReason::CapabilityExceeded),
        ("outlives", |r| r.not_after = NOW + 3601, FailureReason::CapabilityExceeded),
        ("a way in", |r| r.inbound = Some(crate::inbound::Inbound { port: 8080 }), FailureReason::CapabilityExceeded),
        ("gpus", |r| r.limits.gpus = 1, FailureReason::CapabilityExceeded),
        ("policy", |r| r.policy_digest = format!("sha256:{}", "0".repeat(64)), FailureReason::CapabilityInvalid),
    ];
    for (what, change, reason) in cases {
        let mut r = request(&c);
        change(&mut r);
        assert_eq!(c.covers(&r, NOW).map_err(|e| e.0), Err(reason), "{what}");
    }
    assert_eq!(c.covers(&request(&c), NOW + 3600).map_err(|e| e.0), Err(FailureReason::CapabilityInvalid), "expired");
}

fn subset_of(v: &[&'static str]) -> impl Strategy<Value = Vec<String>> {
    let v: Vec<String> = names(v);
    proptest::sample::subsequence(v.clone(), 0..=v.len())
}

fn any_names() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(prop_oneof![Just("github"), Just("npm"), Just("pypi"), Just("aws"), Just("issues")], 0..4)
        .prop_map(|v| v.into_iter().map(String::from).collect())
}

proptest! {
    /// Whatever a delegation asks for, a child that exists holds a subset
    /// of every grant, ceilings at most the parent's, a shorter or equal
    /// validity and fewer delegation steps; and so on down a chain.
    #[test]
    fn delegation_only_narrows(
        steps in proptest::collection::vec(
            (any_names(), any_names(), proptest::option::of(1u64..2000), 1i64..100_000, 0u8..5, 0i64..600),
            1..5,
        )
    ) {
        let mut cur = root();
        let mut t = NOW;
        for (i, (network, creds, wall, ttl, delegable, dt)) in steps.into_iter().enumerate() {
            t += dt;
            let a = Attenuation {
                principal: format!("agent:{i}"),
                network,
                credentials: creds,
                limits: Limits { wall_secs: wall, session_memory_bytes: Some(1 << 20), ..Default::default() },
                ttl_secs: ttl,
                delegable,
                ..Default::default()
            };
            let Ok(c) = cur.delegate(format!("cap-{i}"), &a, t) else { break };
            prop_assert!(c.network.iter().all(|x| cur.network.contains(x)));
            prop_assert!(c.credentials.iter().all(|x| cur.credentials.contains(x)));
            prop_assert!(c.mcp_servers.iter().all(|x| cur.mcp_servers.contains(x)));
            prop_assert!(c.isolation.iter().all(|x| cur.isolation.contains(x)));
            prop_assert!(c.not_after <= cur.not_after && c.delegable < cur.delegable);
            for ((_, outer), (_, inner)) in limit_values(&cur.limits).into_iter().zip(limit_values(&c.limits)) {
                if let Some(o) = outer {
                    prop_assert!(inner.is_some_and(|v| v <= o));
                }
            }
            prop_assert_eq!(c.chain.last(), Some(&cur.id));
            cur = c;
        }
    }

    /// A request a capability covers is covered by every ancestor too.
    #[test]
    fn what_a_child_covers_its_parent_covers(network in subset_of(&["github", "npm"]), wall in 1u64..700) {
        let p = root();
        let mut a = att("agent:coder");
        a.delegable = 0;
        a.network = names(&["github"]);
        a.limits.wall_secs = Some(300);
        let c = p.delegate("cap-child".into(), &a, NOW).unwrap();
        let mut r = request(&c);
        r.network = network;
        r.limits.wall_secs = Some(wall);
        if c.covers(&r, NOW).is_ok() {
            prop_assert!(p.covers(&r, NOW).is_ok());
        }
    }
}
