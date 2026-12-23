//! External restriction overlays (ADR-052, v2 ADR-058): the parser never
//! panics; an accepted overlay's digest names its exact bytes, it lists at
//! most 1024 destinations, and every port list is non-empty without port 0.
//! A v2 overlay is accepted only at stage "static" over "synthetic" data,
//! carries only workload-persistent restrictions (no destination-bound
//! obligations), and its isolation floor never admits a tier below itself. The overlay only
//! narrows (forbids), which `policy::restrictions` tests assert against
//! compiled policy; this target covers the parsing surface. `allows_host`
//! (ADR-072) never panics, allows every listed host, never a catch-all, and
//! nothing at all for an empty list.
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
    for e in &o.restrictions.allow {
        assert!(o.allows_host(&e.host), "{:?}", e.host);
    }
    for h in ["", "*", "*.", "example"] {
        assert!(!o.allows_host(h) || o.restrictions.allow.iter().any(|e| e.host == h), "{h:?}");
    }
    let probe = String::from_utf8_lossy(&data[..data.len().min(64)]);
    assert!(!o.allows_host(&probe) || !o.restrictions.allow.is_empty());
    if let Some(c) = &o.composition {
        assert_eq!((c.stage.as_str(), c.data.as_str()), ("static", "synthetic"));
        if let Some(min) = &c.min_isolation {
            assert!(c.admits_tier(min) && !c.admits_tier("native"));
            if min != "broker" {
                assert!(!c.admits_tier("broker"));
            }
        }
        let _ = o.clone().in_layer("task");
    }
});
