//! Request-specific data-policy decisions (`broker.data-policy/v1`,
//! ADR-058): parsing, validation and admission never panic; no request
//! whose route carries an obligation is ever admitted, whatever evidence it
//! brings; an admitted request's route is one chain; the merge is an
//! order-free union that keeps every input obligation (a reroute or
//! fallback cannot shed the original destination's protections); digests
//! are deterministic.
#![no_main]
use execspec::data_policy::{DataPolicy, HostRules, Obligation, admit, digest, merged, validate};
use libfuzzer_sys::fuzz_target;

fn holds(h: &Obligation, o: &Obligation) -> bool {
    h.part == o.part
        && h.kind == o.kind
        && match (&h.categories, &o.categories) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(a), Some(b)) => b.iter().all(|c| a.contains(c)),
        }
        && o.flows.iter().all(|f| h.flows.contains(f))
}

fuzz_target!(|data: &[u8]| {
    let Ok(dp) = serde_json::from_slice::<DataPolicy>(data) else { return };
    let input: Vec<&Obligation> = dp.decisions.iter().flat_map(|d| &d.obligations).collect();
    let all = merged(input.iter().copied());
    assert_eq!(merged(input.iter().rev().copied()), all, "the union does not depend on order");
    for o in &input {
        assert!(all.iter().any(|h| holds(h, o)), "{o:?} was dropped");
    }
    assert_eq!(digest::obligations(&all), digest::obligations(&merged(all.iter())));
    assert_eq!(digest::manifest(&dp.parts), digest::manifest(&dp.parts.clone()));
    if validate(&dp).is_err() {
        return;
    }
    let mut req: execspec::ExecutionRequest =
        serde_json::from_str(include_str!("../../../docs/contracts/execution-v1/request.json")).unwrap();
    req.data_policy = Some(dp.clone());
    let rules = HostRules {
        required: data.first().is_some_and(|b| b & 1 == 1),
        authorities: vec!["aegisq".into()],
        formats: vec![execspec::data_policy::AEGISQ_FORMAT.into()],
        destinations: dp.decisions.iter().map(|d| d.destination.clone()).collect(),
    };
    if admit(&req, &rules).is_ok() {
        assert!(all.is_empty(), "an obligated request was admitted");
        assert!(dp.decisions.is_empty() || dp.decisions.iter().filter(|d| d.from.is_none()).count() == 1);
        assert!(!rules.required || !dp.decisions.is_empty(), "omission admitted where required");
    }
});
