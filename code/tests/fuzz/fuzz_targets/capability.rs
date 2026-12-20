//! Delegated capabilities (ADR-057): attenuations and capability records
//! from arbitrary JSON never panic; a delegation that succeeds never holds
//! more than its parent (every grant a subset, every ceiling at most the
//! parent's, validity inside the parent's, fewer delegation steps); and a
//! request a child covers, its parent covers.
#![no_main]
use execspec::{Attenuation, Capability, ExecutionRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Three JSON documents separated by NUL: parent, attenuation, request.
    let mut parts = data.splitn(3, |b| *b == 0);
    let (Some(p), Some(a)) = (parts.next(), parts.next()) else { return };
    let r = parts.next();
    let Ok(parent) = serde_json::from_slice::<Capability>(p) else {
        let _ = serde_json::from_slice::<Attenuation>(p);
        return;
    };
    let Ok(att) = serde_json::from_slice::<Attenuation>(a) else { return };
    let now = parent.not_before;
    let Ok(child) = parent.delegate("cap-child".into(), &att, now) else { return };
    assert!(child.network.iter().all(|x| parent.network.contains(x)));
    assert!(child.mcp_servers.iter().all(|x| parent.mcp_servers.contains(x)));
    assert!(child.credentials.iter().all(|x| parent.credentials.contains(x)));
    assert!(child.isolation.iter().all(|x| parent.isolation.contains(x)));
    assert!(child.not_after <= parent.not_after && child.delegable < parent.delegable);
    let (pl, cl) =
        (execspec::capability_limit_values(&parent.limits), execspec::capability_limit_values(&child.limits));
    for ((_, outer), (_, inner)) in pl.into_iter().zip(cl) {
        if let Some(o) = outer {
            assert!(inner.is_some_and(|v| v <= o));
        }
    }
    if let Some(Ok(req)) = r.map(ExecutionRequest::parse)
        && child.covers(&req, now).is_ok()
    {
        assert!(parent.covers(&req, now).is_ok());
    }
});
