//! `broker.restrictions/v2` (ADR-058): the versioned successor of the v1
//! overlay, carrying only **workload-persistent** restrictions, which bind
//! every request of every session and every attempt of a workload,
//! whichever destination it reaches, and so survive a reroute, a fallback
//! or a relocation:
//!
//! - `persistent.allow`: the only destinations any request may reach (as
//!   v1's `allow`);
//! - `persistent.min_isolation`: the weakest tier any workload may run at
//!   (never a fallback below it).
//!
//! Request-specific data obligations (AegisQ's per-part transform
//! obligations) are not part of an overlay: they belong to one request and
//! travel with it, through any reroute or fallback (AegisQ I-24), as
//! `broker.obligations/v1` on the request (`execspec::obligations`). A
//! destination-bound obligation in a static overlay would be shed by a
//! reroute, so the format has no place for one.
//!
//! Gate: only `stage = "static"` (hand-written, explicitly approved
//! restrictions) and `data = "synthetic"` are accepted until AegisQ's
//! review gates (P0a, P0b) authorize live decisions on real data.

use super::{Overlay, RestrictionEntry, Restrictions, allow_forbid, check_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION_V2: &str = "broker.restrictions/v2";
pub(crate) const TIERS: [&str; 3] = ["broker", "container", "microvm"];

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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Persistent {
    allow: Vec<RestrictionEntry>,
    #[serde(default)]
    min_isolation: Option<String>,
}

/// What a v2 overlay adds to the v1 shape.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Composition {
    pub stage: String,
    pub data: String,
    /// The weakest isolation tier any workload may run at.
    pub min_isolation: Option<String>,
}

/// `tier` is `min` or stronger; an unknown name never is.
pub(crate) fn at_least(tier: &str, min: &str) -> bool {
    let rank = |t: &str| TIERS.iter().position(|x| *x == t);
    matches!((rank(tier), rank(min)), (Some(have), Some(need)) if have >= need)
}

impl Composition {
    /// Whether a workload at `tier` (an isolation name) meets the minimum.
    pub fn admits_tier(&self, tier: &str) -> bool {
        self.min_isolation.as_deref().is_none_or(|min| at_least(tier, min))
    }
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
    let r = Restrictions {
        version: f.version,
        issuer: f.issuer,
        id: f.id,
        source_digest: f.source_digest,
        allow: f.persistent.allow,
    };
    check_header(&r)?;
    let policies = vec![allow_forbid(&r)?];
    let composition = Composition { stage: f.stage, data: f.data, min_isolation: f.persistent.min_isolation };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    Ok(Overlay { restrictions: r, digest, composition: Some(composition), policies })
}

#[cfg(test)]
mod tests;
