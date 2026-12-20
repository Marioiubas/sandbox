//! Execution receipts and witnessed checkpoints (ADR-064, feature
//! `exec_receipt/v1`).
//!
//! A [`Receipt`] (`broker.receipt/v1`) is one execution's result, bound to
//! three things:
//!
//! - the verifier's `challenge`, if the request carried one. This gives
//!   replay resistance: a receipt answers one request and no other.
//! - the position of the session's hash-chained `session.stop` row (the
//!   `anchor`). That row carries the same `evidence_digest`.
//! - the log the row is in (its genesis).
//!
//! The `receipt_digest` (`noetform.digest/v1`, domain `exec-receipt`)
//! covers all of it. The reference is `exec_receipt` in
//! `docs/contracts/restrictions-v2/reference/digest.py`.
//!
//! A receipt is **not authenticated**. Its `authentication` field says so,
//! and the field is the slot a G-CRYPTO-approved signature will fill.
//! Anyone who can write a receipt file can make an internally consistent
//! one. Its claims hold only for a verifier who checks the anchor against
//! the host's audit log, or against a log whose position at or after the
//! anchor was witnessed ([`Checkpoint`]).
//!
//! A [`Checkpoint`] (`broker.checkpoint/v1`) is a log's genesis plus one
//! position in it, as handed to a witness outside the host.

use crate::data_policy::digest::{count, digest as domain_digest, s};
use crate::{ExecutionResult, Invalid};
use serde::{Deserialize, Serialize};

pub const RECEIPT_VERSION: &str = "broker.receipt/v1";
pub const CHECKPOINT_VERSION: &str = "broker.checkpoint/v1";
pub const EXEC_RECEIPT: &str = "exec-receipt";
/// The only `authentication.status` before G-CRYPTO.
pub const UNAUTHENTICATED: &str = "unauthenticated";
pub const DEFERRED_TO: &str = "G-CRYPTO";
/// Receipts and checkpoint files are refused beyond this.
pub const MAX_BYTES: usize = 1 << 20;

/// A row of a particular audit log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// The log's genesis, 64 lowercase hex.
    pub genesis: String,
    pub seq: i64,
    /// The row's chain hash, 64 lowercase hex.
    pub hash: String,
}

/// Who vouches for the receipt: before G-CRYPTO, nobody.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authentication {
    pub status: String,
    pub deferred_to: String,
}

impl Authentication {
    pub fn none() -> Self {
        Authentication { status: UNAUTHENTICATED.into(), deferred_to: DEFERRED_TO.into() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: String,
    pub result: ExecutionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// The session's `session.stop` row.
    pub anchor: Anchor,
    pub broker_version: String,
    pub receipt_digest: String,
    pub authentication: Authentication,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub version: String,
    pub genesis: String,
    pub seq: i64,
    pub hash: String,
    /// When it was taken (Unix seconds), as the host's clock said.
    pub at: i64,
}

fn hex64(x: &str) -> bool {
    x.len() == 64 && x.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn opt(out: &mut Vec<u8>, x: Option<&str>) {
    match x {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            s(out, v);
        }
    }
}

/// The receipt digest over everything a receipt claims except the digest
/// itself and the (empty) authentication.
pub fn digest(r: &Receipt) -> String {
    let res = &r.result;
    let mut b = Vec::new();
    s(&mut b, &r.version);
    for x in [&res.workspace_id, &res.workload_id, &res.attempt_id] {
        s(&mut b, x);
    }
    opt(&mut b, res.session_id.as_deref());
    s(&mut b, res.state.as_str());
    let reason = res.failure.as_ref().map(|f| serde_json::to_value(f.reason).ok());
    opt(&mut b, reason.flatten().as_ref().and_then(|v| v.as_str()));
    opt(&mut b, res.evidence_digest.as_deref());
    opt(&mut b, r.challenge.as_deref());
    s(&mut b, &r.anchor.genesis);
    s(&mut b, &r.anchor.seq.to_string());
    s(&mut b, &r.anchor.hash);
    s(&mut b, &r.broker_version);
    count(&mut b, 0); // reserved: extensions, none in v1
    domain_digest(EXEC_RECEIPT, &b)
}

impl Receipt {
    /// Parse strictly (JSON, bounded, no unknown fields) and check that it
    /// is internally consistent. That is all a receipt file alone can show.
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() > MAX_BYTES {
            return Err(Invalid::new("receipt larger than 1 MiB"));
        }
        let r: Receipt =
            serde_json::from_slice(bytes).map_err(|e| Invalid::new(format!("not a {RECEIPT_VERSION}: {e}")))?;
        r.check()?;
        Ok(r)
    }

    pub fn check(&self) -> Result<(), Invalid> {
        if self.version != RECEIPT_VERSION {
            return Err(Invalid::new(format!("version must be {RECEIPT_VERSION}")));
        }
        if self.authentication != Authentication::none() {
            // A claimed signature cannot be checked before G-CRYPTO: refuse
            // it rather than let it read as verified.
            return Err(Invalid::new("authentication must be unauthenticated (signing waits for G-CRYPTO)"));
        }
        if !(hex64(&self.anchor.genesis) && hex64(&self.anchor.hash) && self.anchor.seq > 0) {
            return Err(Invalid::new("anchor needs a 64-hex genesis and hash and a positive seq"));
        }
        if self.result.session_id.is_none() || self.result.evidence_digest.is_none() {
            return Err(Invalid::new("a receipt is for a result with a session and an evidence digest"));
        }
        if let Some(c) = &self.challenge
            && !((32..=128).contains(&c.len()) && c.len() % 2 == 0 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Invalid::new("challenge must be 32 to 128 hex digits"));
        }
        if self.broker_version.is_empty() || self.broker_version.len() > 64 {
            return Err(Invalid::new("broker_version must be 1 to 64 bytes"));
        }
        if digest(self) != self.receipt_digest {
            return Err(Invalid::new("receipt_digest does not match the receipt"));
        }
        Ok(())
    }
}

impl Checkpoint {
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() > MAX_BYTES {
            return Err(Invalid::new("checkpoint larger than 1 MiB"));
        }
        let c: Checkpoint =
            serde_json::from_slice(bytes).map_err(|e| Invalid::new(format!("not a {CHECKPOINT_VERSION}: {e}")))?;
        if c.version != CHECKPOINT_VERSION || !hex64(&c.genesis) || !hex64(&c.hash) || c.seq < 0 {
            return Err(Invalid::new("a checkpoint needs its version, a 64-hex genesis and hash, and seq >= 0"));
        }
        Ok(c)
    }

    /// One checkpoint per line (a witness's file); blank lines are skipped.
    pub fn parse_lines(bytes: &[u8]) -> Result<Vec<Self>, Invalid> {
        if bytes.len() > 64 * MAX_BYTES {
            return Err(Invalid::new("checkpoint file larger than 64 MiB"));
        }
        let mut out = Vec::new();
        for (i, line) in bytes.split(|&b| b == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            out.push(Self::parse(line).map_err(|e| Invalid::new(format!("line {}: {}", i + 1, e.message)))?);
        }
        if out.is_empty() {
            // Fail closed: an empty witness file verifies nothing.
            return Err(Invalid::new("no checkpoints"));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
