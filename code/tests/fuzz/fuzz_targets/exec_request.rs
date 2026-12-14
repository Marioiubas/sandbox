//! `broker.exec/v1` requests (ADR-050): parsing never panics; whatever
//! parses re-serialises to an equal request; whatever validates names only
//! paths inside its workspace.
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
    }
});
