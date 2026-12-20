//! Route integrity: the decisions a request carries must form one chain,
//! from exactly one direct decision through each reroute or kill-switch
//! fallback to exactly one final decision, each decided by a configured
//! authority in a known format (ADR-058; review finding SB-01).

use super::{Decision, HostRules};
use std::collections::{BTreeMap, BTreeSet};

/// The chain, direct decision first and final decision last.
pub fn resolve<'a>(decisions: &'a [Decision], rules: &HostRules) -> Result<Vec<&'a Decision>, String> {
    let mut by_id: BTreeMap<&str, &Decision> = BTreeMap::new();
    for d in decisions {
        if by_id.insert(d.id.as_str(), d).is_some() {
            return Err(format!("duplicate decision id {:?}", d.id));
        }
        if !rules.authorities.contains(&d.authority) {
            return Err(format!("decision {:?}: authority {:?} is not configured on this host", d.id, d.authority));
        }
        if !rules.formats.contains(&d.decision_format) {
            return Err(format!("decision {:?}: unknown decision format {:?}", d.id, d.decision_format));
        }
    }
    if let Some(d) = decisions.iter().find(|d| d.from.as_deref().is_some_and(|f| !by_id.contains_key(f))) {
        return Err(format!(
            "decision {:?} reroutes from {:?}, which the request does not carry: its protections would be lost",
            d.id,
            d.from.as_deref().unwrap_or_default()
        ));
    }
    let roots: Vec<&Decision> = decisions.iter().filter(|d| d.from.is_none()).collect();
    let root = match roots.as_slice() {
        [r] => *r,
        [] => return Err("no direct decision: the route has no origin (a cycle, or only reroutes)".into()),
        _ => return Err(format!("{} direct decisions: a route has exactly one origin", roots.len())),
    };
    let mut next: BTreeMap<&str, &Decision> = BTreeMap::new();
    for d in decisions.iter().filter(|d| d.from.is_some()) {
        let from = d.from.as_deref().unwrap_or_default();
        let origin = by_id[from];
        if origin.authority != d.authority {
            return Err(format!(
                "decision {:?} is bound to authority {:?}, but the decision it reroutes was made by {:?}",
                d.id, d.authority, origin.authority
            ));
        }
        if origin.policy_digest != d.policy_digest {
            return Err(format!("decisions {from:?} and {:?} contradict: different policy digests", d.id));
        }
        if next.insert(from, d).is_some() {
            return Err(format!("decision {from:?} is rerouted twice: more than one final destination"));
        }
    }
    let mut chain = vec![root];
    let mut destinations = BTreeSet::from([root.destination.as_str()]);
    while let Some(d) = next.get(chain[chain.len() - 1].id.as_str()) {
        if !destinations.insert(d.destination.as_str()) {
            return Err(format!(
                "destination {:?} is decided twice on one route (contradictory or cyclic)",
                d.destination
            ));
        }
        chain.push(d);
    }
    if chain.len() != decisions.len() {
        return Err(format!(
            "{} of {} decisions are not on the route from the direct decision (disconnected or cyclic)",
            decisions.len() - chain.len(),
            decisions.len()
        ));
    }
    Ok(chain)
}
