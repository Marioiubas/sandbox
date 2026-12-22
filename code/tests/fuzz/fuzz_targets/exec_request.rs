//! `broker.exec/v1` requests (ADR-050): parsing never panics; whatever
//! parses re-serialises to an equal request; whatever validates names only
//! paths inside its workspace; the effective-policy identity of a valid
//! request does not depend on the order of its grants (ADR-055); a valid
//! fence is 1 to 2^53 on a request that starts within the horizon (ADR-068);
//! a valid lease has a fence, is ahead of now by at most 300 s and is not
//! after `not_after` (ADR-071); a valid workspace copy is bounded, and only a
//! microVM request has one once its tier is checked (ADR-075).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(r) = execspec::ExecutionRequest::parse(data) else { return };
    let again = execspec::ExecutionRequest::parse(&serde_json::to_vec(&r).unwrap()).unwrap();
    assert_eq!(again, r);
    if execspec::validate(&r, 0).is_ok() {
        for p in r.inputs.iter().map(|a| &a.path).chain(r.outputs.iter().map(|o| &o.path)) {
            assert!(!p.starts_with('/') && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".."), "{p}");
        }
        assert!(r.fence.is_none_or(|f| {
            (1..=execspec::bounds::MAX_FENCE).contains(&f) && r.not_after <= execspec::bounds::FENCE_HORIZON_SECS
        }));
        assert!(r.lease_expires_at.is_none_or(|at| {
            r.fence.is_some() && at > 0 && at <= execspec::bounds::MAX_LEASE_SECS && at <= r.not_after
        }));
        assert!(r.workspace_copy.is_none_or(|c| {
            (execspec::workspace_copy::MIN_SCRATCH..=execspec::workspace_copy::LIMIT).contains(&c.scratch())
                && (1..=execspec::workspace_copy::LIMIT).contains(&c.max())
        }));
        assert_eq!(
            execspec::workspace_copy::check_tier(&r).is_ok(),
            r.workspace_copy.is_some() == (r.isolation == execspec::Isolation::Microvm)
        );
        // ADR-055 bindings, when present, are digests (or `none`), and the
        // identity of a valid request is deterministic and order-free.
        let digest = |d: &str| d.len() == 71 && d.starts_with("sha256:");
        assert!(r.restrictions_digest.as_deref().is_none_or(|d| d == execspec::NO_RESTRICTIONS || digest(d)));
        assert!(r.effective_policy_digest.as_deref().is_none_or(digest));
        let layers = execspec::Layers {
            policy_digest: &r.policy_digest,
            restrictions_digest: None,
            repository_policy: None,
            capability: None,
            task_restrictions_digest: None,
            governance_digest: None,
        };
        let support = execspec::LimitSupport::this_host();
        let mut shuffled = r.clone();
        shuffled.network.reverse();
        shuffled.credentials.reverse();
        shuffled.mcp_servers.reverse();
        assert_eq!(
            execspec::EffectivePolicy::of(&r, &layers, &support).digest(),
            execspec::EffectivePolicy::of(&shuffled, &layers, &support).digest()
        );
    }
});
