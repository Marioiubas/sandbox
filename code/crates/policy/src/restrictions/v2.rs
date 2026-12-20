//! `broker.restrictions/v2` (ADR-058): the versioned successor of the v1
//! overlay, for composing another authority's data policy (AegisQ) with the
//! broker's own policy. Permissions compose by intersection; mandatory
//! obligations accumulate by union; whatever the broker cannot verify denies.
//! v1 keeps its meaning; v2 adds:
//!
//! - **Workload-persistent restrictions** bind every request of every
//!   session and every attempt of a workload, whichever destination it
//!   reaches, and so survive a reroute, a fallback or a relocation:
//!   `persistent.allow` (as v1's `allow`) and `persistent.min_isolation`
//!   (the weakest tier any workload may run at; never a fallback below it).
//! - **Destination-bound obligations** (`destinations`): the data must be
//!   transformed (`redact`, `drop-field`, …) or classification or
//!   transformation evidence shown before it may go to the destination
//!   named. The broker applies no transforms and verifies no evidence
//!   (AegisQ's transforms are G-CRYPTO gated, and no evidence format is
//!   approved), so every such destination is denied with
//!   `transform_required`.
//! - **Request-specific data obligations** (`request`, only in restrictions
//!   a `broker exec` request carries): they bind that request's data at
//!   every destination. `request.obligations` and `request.evidence` deny
//!   every destination (`transform_required`). `request.rerouted_from`
//!   names the destinations a rerouted or fallen-back request was first
//!   bound for: a reroute never removes the original destination's
//!   protections, so if any composed overlay binds obligations or evidence
//!   to one of them, the request is obligated and every destination is
//!   denied ([`Overlay::carry_reroutes`]).
//!
//! Gate: only `stage = "static"` (hand-written, explicitly approved
//! restrictions) and `data = "synthetic"` are accepted until AegisQ's
//! review gates (P0a, P0b) authorize live decisions on real data. No field
//! presents fulfilment evidence: an overlay that tries is refused.

use super::{MAX_ENTRIES, Overlay, RestrictionEntry, Restrictions, allow_forbid, alternatives, check_header};
use crate::cedar::Compiled;
use crate::cedar::compile::lit;
use netguard::{HostPattern, canon_host};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION_V2: &str = "broker.restrictions/v2";
const TIERS: [&str; 3] = ["broker", "container", "microvm"];
const TRANSFORMS: [&str; 4] = ["redact", "drop-field", "pseudonymize", "tokenize"];
const EVIDENCE: [&str; 2] = ["classification", "transformation"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: String,
    issuer: String,
    id: String,
    source_digest: String,
    stage: String,
    data: String,
    persistent: Persistent,
    #[serde(default)]
    destinations: Vec<Destination>,
    #[serde(default)]
    request: Option<RequestScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Persistent {
    allow: Vec<RestrictionEntry>,
    #[serde(default)]
    min_isolation: Option<String>,
}

/// A destination the data may reach only once its obligations are met.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub obligations: Vec<Obligation>,
    /// Evidence the destination requires: `classification`, `transformation`.
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// One transform the data must undergo for one destination, per category
/// and optionally per part (AegisQ decides coverage per part).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub kind: String,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub parts: Vec<u32>,
}

/// Request-specific data obligations: they bind one request's data at
/// every destination it reaches, unlike destination-bound obligations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestScope {
    #[serde(default)]
    pub obligations: Vec<Obligation>,
    #[serde(default)]
    pub evidence: Vec<String>,
    /// The destinations (exact hosts) this request was bound for before a
    /// reroute or a fallback: their protections stay with it.
    #[serde(default)]
    pub rerouted_from: Vec<String>,
}

/// What a v2 overlay adds to the v1 shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Composition {
    pub stage: String,
    pub data: String,
    /// The weakest isolation tier any workload may run at.
    pub min_isolation: Option<String>,
    /// Destinations closed until their obligations can be met.
    pub destinations: Vec<Destination>,
    /// Request-specific obligations (restrictions a request carries only).
    pub request: Option<RequestScope>,
    /// Original destinations whose protections a reroute carried here
    /// ([`Overlay::carry_reroutes`]); every destination is then denied.
    pub carried_from: Vec<String>,
}

impl Composition {
    /// Whether a workload at `tier` (an isolation name) meets the minimum.
    pub fn admits_tier(&self, tier: &str) -> bool {
        let rank = |t: &str| TIERS.iter().position(|x| *x == t);
        match &self.min_isolation {
            None => true,
            Some(min) => matches!((rank(tier), rank(min)), (Some(have), Some(need)) if have >= need),
        }
    }
}

fn word_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

pub(super) fn parse(bytes: &[u8]) -> Result<Overlay, String> {
    let f: File = serde_json::from_slice(bytes).map_err(|e| format!("not a {VERSION_V2} overlay: {e}"))?;
    if f.stage != "static" {
        return Err(format!(
            "overlay stage {:?} is not authorized: only \"static\" (explicitly approved) restrictions are accepted until the issuer's review gates authorize live decisions",
            f.stage
        ));
    }
    if f.data != "synthetic" {
        return Err(format!(
            "overlay data {:?} is not authorized: only \"synthetic\" until the issuer's review gates pass",
            f.data
        ));
    }
    if let Some(t) = &f.persistent.min_isolation
        && !TIERS.contains(&t.as_str())
    {
        return Err(format!("min_isolation {t:?} is not one of {TIERS:?}"));
    }
    if f.destinations.len() > MAX_ENTRIES {
        return Err(format!("overlay binds obligations to at most {MAX_ENTRIES} destinations"));
    }
    for d in &f.destinations {
        if d.obligations.is_empty() && d.evidence.is_empty() {
            return Err(format!("destination {:?} names no obligation and no evidence", d.host));
        }
        check_obligations(&format!("destination {:?}", d.host), &d.obligations, &d.evidence)?;
    }
    if let Some(q) = &f.request {
        if q.obligations.is_empty() && q.evidence.is_empty() && q.rerouted_from.is_empty() {
            return Err("request names no obligation, no evidence and no original destination".into());
        }
        check_obligations("request", &q.obligations, &q.evidence)?;
        if q.rerouted_from.len() > 64 {
            return Err("request names at most 64 original destinations".into());
        }
        for h in &q.rerouted_from {
            match HostPattern::parse(h) {
                Ok(HostPattern::Exact(_)) => {}
                _ => return Err(format!("request rerouted_from {h:?} must be one exact host")),
            }
        }
    }
    let r = Restrictions {
        version: f.version,
        issuer: f.issuer,
        id: f.id,
        source_digest: f.source_digest,
        allow: f.persistent.allow,
    };
    check_header(&r)?;
    let mut policies = vec![allow_forbid(&r)?];
    if !f.destinations.is_empty() {
        let entries: Vec<RestrictionEntry> =
            f.destinations.iter().map(|d| RestrictionEntry { host: d.host.clone(), ports: d.ports.clone() }).collect();
        let when = alternatives(&entries)?.join("\n       || ");
        let id = format!("restriction:{}#obligations", r.id);
        policies.push(Compiled {
            id: id.clone(),
            grant: None,
            src: format!(
                "@id({})\n@reason(\"transform_required\")\nforbid (principal, action in [Broker::Action::\"net.resolve\", Broker::Action::\"net.connect\"], resource)\nwhen {{ {when} }};",
                lit(&id)
            ),
        });
    }
    if f.request.as_ref().is_some_and(|q| !q.obligations.is_empty() || !q.evidence.is_empty()) {
        policies.push(deny_all(&format!("restriction:{}#request", r.id)));
    }
    let composition = Composition {
        stage: f.stage,
        data: f.data,
        min_isolation: f.persistent.min_isolation,
        destinations: f.destinations,
        request: f.request,
        carried_from: Vec::new(),
    };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    Ok(Overlay { restrictions: r, digest, composition: Some(composition), policies })
}

fn check_obligations(what: &str, obligations: &[Obligation], evidence: &[String]) -> Result<(), String> {
    if obligations.len() > 64 || evidence.len() > EVIDENCE.len() {
        return Err(format!("{what}: too many obligations"));
    }
    for o in obligations {
        if !TRANSFORMS.contains(&o.kind.as_str()) {
            return Err(format!("{what}: unknown transform {:?}", o.kind));
        }
        if o.categories.len() > 64 || o.parts.len() > 1024 || !o.categories.iter().all(|c| word_ok(c)) {
            return Err(format!("{what}: malformed obligation"));
        }
    }
    if let Some(e) = evidence.iter().find(|e| !EVIDENCE.contains(&e.as_str())) {
        return Err(format!("{what}: unknown evidence {e:?}"));
    }
    Ok(())
}

/// A forbid on every destination: the request carries obligations the
/// broker cannot discharge.
fn deny_all(id: &str) -> Compiled {
    Compiled {
        id: id.to_string(),
        grant: None,
        src: format!(
            "@id({})\n@reason(\"transform_required\")\nforbid (principal, action in [Broker::Action::\"net.resolve\", Broker::Action::\"net.connect\"], resource);",
            lit(id)
        ),
    }
}

impl Overlay {
    /// Carry the protections of a rerouted request's original destinations
    /// (ADR-058): obligations accumulate by union, so if this overlay or any
    /// of `layers` binds obligations or evidence to a host in
    /// `request.rerouted_from`, the request is obligated wherever it goes
    /// and every destination is denied. Matching ignores ports, so a
    /// protection is never dropped for a port difference.
    pub fn carry_reroutes<'a>(mut self, layers: impl IntoIterator<Item = &'a Overlay>) -> Overlay {
        let from = match self.composition.as_ref().and_then(|c| c.request.as_ref()) {
            Some(q) if !q.rerouted_from.is_empty() => q.rerouted_from.clone(),
            _ => return self,
        };
        let bound: Vec<HostPattern> = self
            .composition
            .iter()
            .chain(layers.into_iter().filter_map(|o| o.composition.as_ref()))
            .flat_map(|c| c.destinations.iter())
            .filter_map(|d| HostPattern::parse(&d.host).ok())
            .collect();
        let carried: Vec<String> = from
            .into_iter()
            .filter(|h| canon_host(h.as_bytes()).is_ok_and(|c| bound.iter().any(|p| p.matches(&c))))
            .collect();
        if carried.is_empty() {
            return self;
        }
        let base =
            self.policies.first().map_or_else(|| format!("restriction:{}", self.restrictions.id), |p| p.id.clone());
        self.policies.push(deny_all(&format!("{base}#rerouted")));
        if let Some(c) = self.composition.as_mut() {
            c.carried_from = carried;
        }
        self
    }
}

#[cfg(test)]
mod tests;
