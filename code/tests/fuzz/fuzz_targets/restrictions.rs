//! External restriction overlay (ADR-052): the parser never panics; an
//! accepted overlay's digest names its exact bytes, it lists at most 1024
//! destinations, and every port list is non-empty without port 0. The
//! overlay only narrows (a forbid), which `policy::restrictions::tests`
//! asserts against compiled policy; this target covers the parsing surface.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    let Ok(o) = policy::restrictions::Overlay::parse(data) else { return };
    assert_eq!(o.digest, format!("sha256:{}", hex::encode(Sha256::digest(data))));
    assert!(o.restrictions.allow.len() <= 1024);
    for e in &o.restrictions.allow {
        if let Some(p) = &e.ports {
            assert!(!p.is_empty() && !p.contains(&0), "{:?}", e.ports);
        }
    }
});
