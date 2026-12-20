//! Request-specific data obligations (`broker.obligations/v1`, ADR-058).
//!
//! A data-policy authority (AegisQ) decides, per request, which transforms
//! each data part needs before it may reach a destination (AegisQ's Option
//! B: part, kind, categories, flows). Those obligations belong to the
//! request, not to a destination: when the request is rerouted, or sent to
//! a kill-switch fallback, the original destination's obligations go with
//! it and are merged with the target's (AegisQ I-24). So a request carries
//! every obligation set that applies to it, one per decision on its route,
//! and the broker takes their union.
//!
//! The broker applies no transforms, and no authenticated form of
//! fulfilment evidence exists yet (AegisQ's transformation enforcement and
//! signing are gated: P0a, G-SEC, G-CRYPTO). So a request with any
//! obligation is refused (`obligation_unverified`), with the reason the
//! evidence falls short: missing, not bound to this exact request, or not
//! authenticated. Malformed, incompatible or incomplete obligation sets
//! are refused too. Nothing here can let an obligated request run.

use crate::{ExecutionRequest, FailureReason};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const OBLIGATIONS_VERSION: &str = "broker.obligations/v1";
const KINDS: [&str; 4] = ["drop-field", "redact", "pseudonymize", "tokenize"];
const ROUTES: [&str; 3] = ["direct", "reroute", "kill-switch-fallback"];
const MAX_SETS: usize = 16;
const MAX_ITEMS: usize = 1024;

/// One authority's decision on one destination of the request's route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationSet {
    pub version: String,
    /// Who decided, e.g. `aegisq`.
    pub authority: String,
    /// The authority's decision format and version, as it names it.
    pub decision_format: String,
    /// `sha256:` of the authority's effective policy.
    pub policy_digest: String,
    /// The destination this decision was made for.
    pub destination: String,
    /// `direct`, or how the request came here from `from`.
    pub route: String,
    /// For a `reroute` or `kill-switch-fallback`: the destination rerouted from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub obligations: Vec<DataObligation>,
    /// Evidence that the obligations were carried out (none verifiable yet).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<FulfilmentEvidence>,
}

/// Apply `kind` to part `part` of the request's data, for `categories`
/// (absent: all of the part); `flows` are the rules that require it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataObligation {
    pub part: u32,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<String>>,
    pub flows: Vec<String>,
}

/// What fulfilment evidence must bind before it could ever count: the
/// exact request, each obligated part's input and output digests, the
/// policy, the final destination and the obligations it fulfils.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FulfilmentEvidence {
    /// `<workload_id>/<attempt_id>` of the request.
    pub request: String,
    pub parts: Vec<PartDigests>,
    pub policy_digest: String,
    pub final_destination: String,
    /// `sha256:` of [`obligations_digest`] over the merged obligations.
    pub obligations_digest: String,
    pub issuer: String,
    /// No signature scheme is approved (G-CRYPTO); one here proves nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartDigests {
    pub part: u32,
    pub input_digest: String,
    pub output_digest: String,
}

fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
}

fn digest_ok(d: &str) -> bool {
    d.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Structural checks (an `invalid_request` when they fail).
pub fn validate(sets: &[ObligationSet]) -> Result<(), String> {
    if sets.len() > MAX_SETS {
        return Err(format!("at most {MAX_SETS} obligation sets"));
    }
    for s in sets {
        if s.version != OBLIGATIONS_VERSION {
            return Err(format!("obligation set version {:?} is not {OBLIGATIONS_VERSION}", s.version));
        }
        if ![&s.authority, &s.decision_format, &s.destination].iter().all(|w| word_ok(w))
            || !digest_ok(&s.policy_digest)
        {
            return Err("obligation set: malformed authority, format, destination or policy digest".into());
        }
        match (s.route.as_str(), &s.from) {
            ("direct", None) => {}
            ("reroute" | "kill-switch-fallback", Some(f)) if word_ok(f) && *f != s.destination => {}
            _ => {
                return Err(format!(
                    "obligation set route {:?} must be one of {ROUTES:?}, with `from` exactly when rerouted",
                    s.route
                ));
            }
        }
        if s.obligations.len() > MAX_ITEMS || s.evidence.len() > MAX_ITEMS {
            return Err("obligation set too large".into());
        }
        for o in &s.obligations {
            let cats = o.categories.as_deref().unwrap_or_default();
            if !KINDS.contains(&o.kind.as_str())
                || o.categories.as_ref().is_some_and(Vec::is_empty)
                || !cats.iter().all(|c| word_ok(c))
                || o.flows.is_empty()
                || !o.flows.iter().all(|f| word_ok(f))
            {
                return Err(format!("malformed obligation on part {}", o.part));
            }
        }
        for e in &s.evidence {
            let digests = e.parts.iter().flat_map(|p| [&p.input_digest, &p.output_digest]);
            if !word_ok(&e.request) || !word_ok(&e.issuer) || !digests.into_iter().all(|d| digest_ok(d)) {
                return Err("malformed fulfilment evidence".into());
            }
        }
    }
    Ok(())
}

/// The union of every set's obligations: one per part and kind, with the
/// union of categories (absent, all of the part, absorbs any list) and of
/// flows. The same merge AegisQ applies across a reroute.
pub fn merged(sets: &[ObligationSet]) -> Vec<DataObligation> {
    let mut by: BTreeMap<(u32, String), DataObligation> = BTreeMap::new();
    for o in sets.iter().flat_map(|s| s.obligations.iter().cloned()) {
        match by.get_mut(&(o.part, o.kind.clone())) {
            None => {
                by.insert((o.part, o.kind.clone()), o);
            }
            Some(e) => {
                e.categories = match (e.categories.take(), o.categories) {
                    (Some(a), Some(b)) => Some(a.into_iter().chain(b).collect::<BTreeSet<_>>().into_iter().collect()),
                    _ => None,
                };
                e.flows = e.flows.drain(..).chain(o.flows).collect::<BTreeSet<_>>().into_iter().collect();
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

/// `sha256:` of the merged obligations' compact JSON.
pub fn obligations_digest(merged: &[DataObligation]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(serde_json::to_vec(merged).unwrap_or_default())))
}

/// Whether `req` may run as far as its obligations are concerned: only
/// when it carries none. Every obligated request is refused, with why.
pub fn admit(req: &ExecutionRequest) -> Result<(), (FailureReason, String)> {
    let sets = &req.obligations;
    let refuse = |m: String| Err((FailureReason::ObligationUnverified, m));
    // Every decision on the route must be present: a reroute or fallback
    // set without the set of the destination it left would shed that
    // destination's protections.
    for s in sets.iter().filter(|s| s.route != "direct") {
        let from = s.from.as_deref().unwrap_or_default();
        if !sets.iter().any(|o| o.destination == from && o.authority == s.authority) {
            return refuse(format!(
                "the {} to {} names no decision for {from}, the destination it left: its obligations would be lost",
                s.route, s.destination
            ));
        }
    }
    // One final destination: every set rerouted from is left behind.
    let finals: BTreeSet<&str> = sets
        .iter()
        .map(|s| s.destination.as_str())
        .filter(|d| !sets.iter().any(|o| o.from.as_deref() == Some(*d)))
        .collect();
    if finals.len() > 1 {
        return refuse(format!("the obligation sets name more than one final destination: {finals:?}"));
    }
    let all = merged(sets);
    if all.is_empty() {
        return Ok(());
    }
    let digest = obligations_digest(&all);
    let parts: BTreeSet<u32> = all.iter().map(|o| o.part).collect();
    let request = format!("{}/{}", req.workload_id, req.attempt_id);
    let fin = finals.into_iter().next().unwrap_or_default();
    let summary = format!("{} obligation(s) on part(s) {parts:?}", all.len());
    let evidence: Vec<&FulfilmentEvidence> = sets.iter().flat_map(|s| &s.evidence).collect();
    if evidence.is_empty() {
        return refuse(format!("{summary} and no fulfilment evidence: the broker applies no transforms"));
    }
    for e in evidence {
        let covered: BTreeSet<u32> = e.parts.iter().map(|p| p.part).collect();
        let mismatch = if e.request != request {
            Some("the request")
        } else if !parts.is_subset(&covered) {
            Some("every obligated part")
        } else if e.final_destination != fin {
            Some("the final destination")
        } else if !sets.iter().any(|s| s.policy_digest == e.policy_digest) {
            Some("the policy")
        } else if e.obligations_digest != digest {
            Some("the merged obligations")
        } else {
            None
        };
        if let Some(what) = mismatch {
            return refuse(format!("{summary}: fulfilment evidence from {} does not bind {what}", e.issuer));
        }
    }
    refuse(format!(
        "{summary}: fulfilment evidence is bound but not authenticated (no verifier exists until the issuer's transformation and signing reviews pass)"
    ))
}

#[cfg(test)]
mod tests;
