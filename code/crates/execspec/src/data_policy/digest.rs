//! The digest encoding of `broker.data-policy/v1` (`noetform.digest/v1`):
//! an explicit, length-prefixed byte encoding with domain separation, so
//! that any implementation can reproduce it without Rust's `serde`. The
//! reference implementation and cross-language test vectors are in
//! `docs/contracts/restrictions-v2/reference/`.
//!
//! - `S(x)`: the UTF-8 bytes of `x`, prefixed by their length as a 4-byte
//!   big-endian integer;
//! - `N(n)`: `S` of the decimal digits of `n`;
//! - `L(items)`: the item count as a 4-byte big-endian integer, then the
//!   items;
//! - `O(x)`: `0x00` when absent, else `0x01` followed by `x`;
//! - `digest(domain, body) = "sha256:" + hex(SHA-256(S("noetform.digest/v1") || S(domain) || body))`.
//!
//! Obligations are encoded in canonical form: merged (one per part and
//! kind), sorted by part then kind, categories and flows sorted and
//! deduplicated.

use super::{Decision, Obligation, Part, merged};
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "noetform.digest/v1";
pub const PART_MANIFEST: &str = "part-manifest";
pub const OBLIGATIONS: &str = "obligations";
pub const DECISION_HISTORY: &str = "decision-history";

pub(crate) fn s(out: &mut Vec<u8>, x: &str) {
    out.extend_from_slice(&(x.len() as u32).to_be_bytes());
    out.extend_from_slice(x.as_bytes());
}

pub(crate) fn count(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}

pub(crate) fn digest(domain: &str, body: &[u8]) -> String {
    let mut pre = Vec::new();
    s(&mut pre, SCHEME);
    s(&mut pre, domain);
    let mut h = Sha256::new();
    h.update(&pre);
    h.update(body);
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn obligation(out: &mut Vec<u8>, o: &Obligation) {
    s(out, &o.part.to_string());
    s(out, &o.kind);
    match &o.categories {
        None => out.push(0),
        Some(c) => {
            out.push(1);
            count(out, c.len());
            c.iter().for_each(|x| s(out, x));
        }
    }
    count(out, o.flows.len());
    o.flows.iter().for_each(|x| s(out, x));
}

fn obligations_body(out: &mut Vec<u8>, canonical: &[Obligation]) {
    count(out, canonical.len());
    canonical.iter().for_each(|o| obligation(out, o));
}

/// The ordered payload manifest: reordering, replacing or changing a part
/// changes it.
pub fn manifest(parts: &[Part]) -> String {
    let mut b = Vec::new();
    count(&mut b, parts.len());
    for p in parts {
        s(&mut b, &p.id);
        s(&mut b, &p.digest);
    }
    digest(PART_MANIFEST, &b)
}

/// Effective obligations, in canonical form.
pub fn obligations(effective: &[Obligation]) -> String {
    let mut b = Vec::new();
    obligations_body(&mut b, &merged(effective.iter()));
    digest(OBLIGATIONS, &b)
}

/// The complete decision history, from the direct decision to the final one.
pub fn history(chain: &[&Decision]) -> String {
    let mut b = Vec::new();
    count(&mut b, chain.len());
    for d in chain {
        for x in [&d.id, &d.authority, &d.decision_format, &d.policy_digest, &d.destination, &d.route] {
            s(&mut b, x);
        }
        match &d.from {
            None => b.push(0),
            Some(f) => {
                b.push(1);
                s(&mut b, f);
            }
        }
        obligations_body(&mut b, &merged(d.obligations.iter()));
    }
    digest(DECISION_HISTORY, &b)
}
