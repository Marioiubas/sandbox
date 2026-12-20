//! Request-specific data obligations (`broker.obligations/v1`, ADR-058):
//! parsing and admission never panic; no request that carries an
//! obligation is ever admitted, whatever evidence it brings; the merge is a
//! union that is order-free and keeps every input obligation, so a reroute
//! or fallback can never shed the original destination's protections.
#![no_main]
use execspec::obligations::{DataObligation, ObligationSet, admit, merged, validate};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(sets) = serde_json::from_slice::<Vec<ObligationSet>>(data) else { return };
    let all = merged(&sets);
    let mut reversed = sets.clone();
    reversed.reverse();
    assert_eq!(merged(&reversed), all, "the union does not depend on order");
    let holds = |h: &DataObligation, o: &DataObligation| {
        h.part == o.part
            && h.kind == o.kind
            && match (&h.categories, &o.categories) {
                (None, _) => true,
                (Some(_), None) => false,
                (Some(a), Some(b)) => b.iter().all(|c| a.contains(c)),
            }
            && o.flows.iter().all(|f| h.flows.contains(f))
    };
    for o in sets.iter().flat_map(|s| &s.obligations) {
        assert!(all.iter().any(|h| holds(h, o)), "{o:?} was dropped");
    }
    if validate(&sets).is_err() {
        return;
    }
    let mut req: execspec::ExecutionRequest =
        serde_json::from_str(include_str!("../../../docs/contracts/execution-v1/request.json")).unwrap();
    req.obligations = sets;
    if admit(&req).is_ok() {
        assert!(all.is_empty(), "an obligated request was admitted");
    }
});
