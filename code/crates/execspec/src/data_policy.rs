//! Request-specific data obligations (`broker.data-policy/v1`, ADR-058).
//!
//! A data-policy authority (AegisQ) decides, per request, which transforms
//! each data part needs before it may reach a destination (Option B: part,
//! kind, categories, flows). Those obligations belong to the request: when
//! the request is rerouted or sent to a kill-switch fallback, the original
//! destination's obligations go with it and are merged with the target's
//! (AegisQ I-24). IntelligenceOS assembles the route; the broker checks it.
//!
//! A request's `data_policy` carries:
//! - `parts`: the ordered payload manifest, one immutable request-scoped
//!   identity and digest per part; AegisQ's part index `i` is `parts[i]`;
//! - `decisions`: one entry per authoritative decision on the route;
//! - `evidence`: claimed fulfilment of the obligations.
//!
//! Admission (`admit`) fails closed:
//! - no `data_policy` where the host requires one: `data_policy_missing`;
//! - a route that is not one chain from one direct decision to one final
//!   destination the request may reach, an unconfigured authority, an
//!   unknown format, or a part index outside the manifest:
//!   `data_policy_rejected`;
//! - any effective obligation: `obligation_unverified`. The broker applies
//!   no transforms, and nothing can authenticate fulfilment evidence yet
//!   (AegisQ P0a, P0b, G-SEC, G-CRYPTO), so even evidence whose bindings
//!   all match is refused. Matching bindings are not verification.
//!
//! The decisions themselves are not authenticated either: their format is
//! experimental and only synthetic fixtures use it. An authoritative empty
//! obligation set admits a request only because no data reaches anything
//! the decision did not already allow.

pub mod digest;
mod route;

use crate::{ExecutionRequest, FailureReason};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: &str = "broker.data-policy/v1";
/// Proposed identifier of AegisQ's experimental decision format, pending
/// AegisQ's confirmation.
pub const AEGISQ_FORMAT: &str = "aegisq.data-decision/1-experimental";
const KINDS: [&str; 4] = ["drop-field", "pseudonymize", "redact", "tokenize"];
const ROUTES: [&str; 3] = ["direct", "kill-switch-fallback", "reroute"];
const MAX_ITEMS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPolicy {
    pub version: String,
    /// The ordered payload manifest.
    #[serde(default)]
    pub parts: Vec<Part>,
    /// Authoritative decisions on the request's route. An empty list is an
    /// omission, not an authoritative empty decision.
    #[serde(default)]
    pub decisions: Vec<Decision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
}

/// An immutable, request-scoped part identity and the digest of its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Part {
    pub id: String,
    pub digest: String,
}

/// One authority's decision on one destination of the route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Unique within the request; `from` refers to it.
    pub id: String,
    pub authority: String,
    pub decision_format: String,
    pub policy_digest: String,
    pub destination: String,
    /// `direct`, `reroute` or `kill-switch-fallback`.
    pub route: String,
    /// For a reroute or fallback: the id of the decision it reroutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Possibly empty: an authoritative decision with no obligation.
    pub obligations: Vec<Obligation>,
}

/// Apply `kind` to manifest part `part` for `categories` (absent: all of
/// the part); `flows` are the rules that require it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub part: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    pub flows: Vec<String>,
}

/// What fulfilment evidence must bind before it could ever count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// The exact attempt: evidence is reissued for a retry or relocation.
    pub workspace_id: String,
    pub workload_id: String,
    pub attempt_id: String,
    /// [`digest::manifest`] of the request's parts.
    pub manifest_digest: String,
    /// The obligated parts: their identities, the digest each had before
    /// the transform (its manifest digest) and after.
    pub parts: Vec<PartTransform>,
    /// [`digest::history`] of the complete decision route.
    pub decision_history_digest: String,
    pub final_destination: String,
    /// [`digest::obligations`] of the effective obligations.
    pub obligations_digest: String,
    /// The authority that attests it; never the orchestrator.
    pub issuer: String,
    /// No scheme is approved before G-CRYPTO; a value here proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartTransform {
    pub id: String,
    pub input_digest: String,
    pub output_digest: String,
}

/// What the host requires and accepts (`[data_policy]` in `broker.toml`),
/// and the destinations this request may reach.
#[derive(Clone, Debug, Default)]
pub struct HostRules {
    pub required: bool,
    pub authorities: Vec<String>,
    pub formats: Vec<String>,
    pub destinations: Vec<String>,
}

fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
}

fn digest_ok(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Structural checks (an `invalid_request` when they fail).
pub fn validate(dp: &DataPolicy) -> Result<(), String> {
    if dp.version != VERSION {
        return Err(format!("data_policy version {:?} is not {VERSION}", dp.version));
    }
    if dp.parts.len() > MAX_ITEMS || dp.decisions.len() > MAX_ITEMS || dp.evidence.len() > MAX_ITEMS {
        return Err("data_policy too large".into());
    }
    let mut ids = BTreeSet::new();
    for p in &dp.parts {
        if !word_ok(&p.id) || !digest_ok(&p.digest) || !ids.insert(&p.id) {
            return Err(format!("payload manifest: malformed or duplicate part {:?}", p.id));
        }
    }
    for d in &dp.decisions {
        let words = [&d.id, &d.authority, &d.decision_format, &d.destination];
        if !words.iter().all(|w| word_ok(w)) || !digest_ok(&d.policy_digest) || d.obligations.len() > MAX_ITEMS {
            return Err(format!("decision {:?}: malformed", d.id));
        }
        match (d.route.as_str(), &d.from) {
            ("direct", None) => {}
            ("reroute" | "kill-switch-fallback", Some(f)) if word_ok(f) && *f != d.id => {}
            _ => {
                return Err(format!(
                    "decision {:?}: route must be one of {ROUTES:?}, with `from` exactly when rerouted",
                    d.id
                ));
            }
        }
        for o in &d.obligations {
            let cats = o.categories.as_deref().unwrap_or_default();
            if !KINDS.contains(&o.kind.as_str())
                || o.categories.as_ref().is_some_and(Vec::is_empty)
                || !cats.iter().all(|c| word_ok(c))
                || o.flows.is_empty()
                || !o.flows.iter().all(|f| word_ok(f))
            {
                return Err(format!("decision {:?}: malformed obligation on part {}", d.id, o.part));
            }
        }
    }
    for e in &dp.evidence {
        let words = [&e.workspace_id, &e.workload_id, &e.attempt_id, &e.final_destination, &e.issuer];
        let digests = [&e.manifest_digest, &e.decision_history_digest, &e.obligations_digest];
        let parts = e.parts.iter().all(|p| word_ok(&p.id) && digest_ok(&p.input_digest) && digest_ok(&p.output_digest));
        if !words.iter().all(|w| word_ok(w)) || !digests.iter().all(|d| digest_ok(d)) || !parts {
            return Err("malformed fulfilment evidence".into());
        }
    }
    Ok(())
}

/// The union of obligations: one per part and kind, with the union of
/// categories (absent, all of the part, absorbs any list) and of flows;
/// sorted by part, then kind. The same merge AegisQ applies.
pub fn merged<'a>(obligations: impl Iterator<Item = &'a Obligation>) -> Vec<Obligation> {
    let mut by: BTreeMap<(u32, String), Obligation> = BTreeMap::new();
    for o in obligations.cloned() {
        match by.get_mut(&(o.part, o.kind.clone())) {
            None => {
                by.insert((o.part, o.kind.clone()), o);
            }
            Some(e) => {
                e.categories = match (e.categories.take(), o.categories) {
                    (Some(a), Some(b)) => Some(a.into_iter().chain(b).collect()),
                    _ => None,
                };
                e.flows.extend(o.flows);
            }
        }
    }
    by.into_values()
        .map(|mut o| {
            o.categories = o.categories.map(|c| c.into_iter().collect::<BTreeSet<_>>().into_iter().collect());
            o.flows = o.flows.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
            o
        })
        .collect()
}

/// Whether `req` may run as far as data policy is concerned.
pub fn admit(req: &ExecutionRequest, rules: &HostRules) -> Result<(), (FailureReason, String)> {
    let rejected = |m: String| Err((FailureReason::DataPolicyRejected, m));
    let unverified = |m: String| Err((FailureReason::ObligationUnverified, m));
    let dp = match &req.data_policy {
        Some(dp) if !dp.decisions.is_empty() => dp,
        omitted => {
            if rules.required {
                return Err((
                    FailureReason::DataPolicyMissing,
                    "this host requires an authoritative data-policy decision and the request carries none".into(),
                ));
            }
            if omitted.as_ref().is_some_and(|d| !d.evidence.is_empty()) {
                return rejected("fulfilment evidence without any decision".into());
            }
            return Ok(());
        }
    };
    let chain = route::resolve(&dp.decisions, rules).map_err(|m| (FailureReason::DataPolicyRejected, m))?;
    let fin = chain[chain.len() - 1].destination.as_str();
    if !rules.destinations.iter().any(|d| d == fin) {
        return rejected(format!("the final destination {fin:?} is not one this request may reach"));
    }
    let all = merged(chain.iter().flat_map(|d| &d.obligations));
    if let Some(o) = all.iter().find(|o| o.part as usize >= dp.parts.len()) {
        return rejected(format!("part {} has no entry in the payload manifest ({} parts)", o.part, dp.parts.len()));
    }
    if all.is_empty() {
        return Ok(());
    }
    let obligated: BTreeSet<&str> = all.iter().map(|o| dp.parts[o.part as usize].id.as_str()).collect();
    let summary = format!("{} obligation(s) on part(s) {obligated:?}", all.len());
    if dp.evidence.is_empty() {
        return unverified(format!("{summary} and no fulfilment evidence: the broker applies no transforms"));
    }
    let (manifest, history, effective) =
        (digest::manifest(&dp.parts), digest::history(&chain), digest::obligations(&all));
    for e in &dp.evidence {
        let claimed: BTreeMap<&str, &PartTransform> = e.parts.iter().map(|p| (p.id.as_str(), p)).collect();
        let input_ok = dp
            .parts
            .iter()
            .filter(|p| obligated.contains(p.id.as_str()))
            .all(|p| claimed.get(p.id.as_str()).is_some_and(|c| c.input_digest == p.digest));
        let mismatch = if (&e.workspace_id, &e.workload_id) != (&req.workspace_id, &req.workload_id) {
            Some("this workload")
        } else if e.attempt_id != req.attempt_id {
            Some("this attempt (attempt-bound evidence is reissued for a retry or relocation)")
        } else if !rules.authorities.contains(&e.issuer) {
            Some("an authority configured on this host as its issuer")
        } else if e.manifest_digest != manifest {
            Some("the payload manifest (a part was reordered, replaced or changed)")
        } else if !input_ok {
            Some("every obligated part's identity and input digest")
        } else if e.decision_history_digest != history {
            Some("the complete decision history")
        } else if e.final_destination != fin {
            Some("the final destination")
        } else if e.obligations_digest != effective {
            Some("the effective obligations")
        } else {
            None
        };
        if let Some(what) = mismatch {
            return unverified(format!("{summary}: fulfilment evidence from {} does not bind {what}", e.issuer));
        }
    }
    unverified(format!(
        "{summary}: the evidence's bindings match but it is not authenticated; no transformation enforcement or evidence verifier is approved"
    ))
}

#[cfg(test)]
mod tests;
