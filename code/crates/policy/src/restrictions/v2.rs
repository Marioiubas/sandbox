//! `broker.restrictions/v2` (ADR-058): the versioned successor of the v1
//! overlay, for composing another authority's data policy (AegisQ) with the
//! broker's own policy by intersection. v1 keeps its meaning; v2 adds:
//!
//! - **Persistent restrictions** bind every request of every session and
//!   every attempt of a workload, whichever destination it reaches, and so
//!   survive a reroute, a fallback or a relocation: `persistent.allow` (as
//!   v1's `allow`) and `persistent.min_isolation` (the weakest tier any
//!   workload may run at; never a fallback below it).
//! - **Destination-bound obligations** (`destinations`) apply only when the
//!   destination is the one named: the data must be transformed (`redact`,
//!   `drop-field`, …) or classification or transformation evidence shown
//!   before it may go there. The broker applies no transforms and verifies
//!   no evidence yet (AegisQ's transforms are G-CRYPTO gated, its evidence
//!   has no format), so every such destination is denied with
//!   `transform_required`. A reroute to another destination is decided
//!   afresh: that destination's own obligations apply, never the first's.
//!
//! Gate: only `stage = "static"` (hand-written, explicitly approved
//! restrictions) and `data = "synthetic"` are accepted until AegisQ's
//! review gates (P0a, P0b) authorize live decisions on real data.

use super::{MAX_ENTRIES, Overlay, RestrictionEntry, Restrictions, allow_forbid, alternatives, check_header};
use crate::cedar::Compiled;
use crate::cedar::compile::lit;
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

/// What a v2 overlay adds to the v1 shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Composition {
    pub stage: String,
    pub data: String,
    /// The weakest isolation tier any workload may run at.
    pub min_isolation: Option<String>,
    /// Destinations closed until their obligations can be met.
    pub destinations: Vec<Destination>,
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
        if d.obligations.len() > 64 || d.evidence.len() > EVIDENCE.len() {
            return Err(format!("destination {:?}: too many obligations", d.host));
        }
        for o in &d.obligations {
            if !TRANSFORMS.contains(&o.kind.as_str()) {
                return Err(format!("destination {:?}: unknown transform {:?}", d.host, o.kind));
            }
            if o.categories.len() > 64 || o.parts.len() > 1024 || !o.categories.iter().all(|c| word_ok(c)) {
                return Err(format!("destination {:?}: malformed obligation", d.host));
            }
        }
        if let Some(e) = d.evidence.iter().find(|e| !EVIDENCE.contains(&e.as_str())) {
            return Err(format!("destination {:?}: unknown evidence {e:?}", d.host));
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
    let composition = Composition {
        stage: f.stage,
        data: f.data,
        min_isolation: f.persistent.min_isolation,
        destinations: f.destinations,
    };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    Ok(Overlay { restrictions: r, digest, composition: Some(composition), policies })
}

#[cfg(test)]
mod tests;
