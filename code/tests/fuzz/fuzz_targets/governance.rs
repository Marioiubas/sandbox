//! Managed governance files (`broker.governance/v1`, ADR-066): parsing
//! never panics; an accepted file names only governed actions, never one
//! both required and forbidden, keeps its TTL cap in range, and its floors
//! only ever switch protections on.
#![no_main]
use libfuzzer_sys::fuzz_target;
use policy::config::PolicyFile;
use policy::governance::{GOVERNED_ACTIONS, Governance, MAX_GRANT_SECS};

fuzz_target!(|data: &[u8]| {
    let Ok(g) = Governance::parse(data) else { return };
    let a = &g.file.approvals;
    assert!(a.require.iter().chain(&a.forbid).all(|x| GOVERNED_ACTIONS.contains(&x.as_str())));
    assert!(!a.require.iter().any(|x| a.forbid.contains(x)));
    assert!(a.max_ttl_secs.is_none_or(|t| (1..=MAX_GRANT_SECS).contains(&t)));
    let mut on = PolicyFile { version: 1, ..Default::default() };
    on.restrictions.required = true;
    on.data_policy.required = true;
    on.trifecta.deny_public_sinks_after_untrusted_input = true;
    g.apply_floors(&mut on);
    assert!(on.restrictions.required && on.data_policy.required && on.trifecta.deny_public_sinks_after_untrusted_input);
    assert!(g.digest.starts_with("sha256:") && g.digest.len() == 71);
});
