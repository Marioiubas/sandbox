//! Tree heads and Merkle proofs over the audit log (ADR-067, feature
//! `audit_proofs/v1`).
//!
//! - A [`TreeHead`] (`broker.tree-head/v1`) is a log's genesis, a size `n`
//!   and the Merkle root over rows `1..=n` ([`crate::merkle`]). A witness
//!   keeps them, one per line, off the host.
//! - An [`Inclusion`] (`broker.inclusion/v1`) carries rows of the log, each
//!   with the previous chain hash and its exact chained body, and an audit
//!   path to one tree head. Whoever holds a witnessed head with the same
//!   size and root can check the rows without the log or the host.
//! - A [`Consistency`] (`broker.consistency/v1`) proves that one head
//!   extends another: the log was appended to, not rewritten, in between.
//!
//! None of this is signed: a head says which rows a log held when the
//! witness saw it, not who wrote them (G-CRYPTO). [`Inclusion::verify`]
//! checks the proof only; whether the head was witnessed, and what the rows
//! must say, is the caller's question.

use crate::Invalid;
use crate::merkle::{self, Hash, MAX_PATH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TREE_HEAD_VERSION: &str = "broker.tree-head/v1";
pub const INCLUSION_VERSION: &str = "broker.inclusion/v1";
pub const CONSISTENCY_VERSION: &str = "broker.consistency/v1";
/// Documents are refused beyond this; a witness file beyond 64 times this.
pub const MAX_BYTES: usize = 1 << 20;
/// At most this many rows in one inclusion proof.
pub const MAX_ENTRIES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeHead {
    pub version: String,
    /// The log's genesis, 64 lowercase hex.
    pub genesis: String,
    /// Rows `1..=size` are the tree's leaves.
    pub size: u64,
    /// The Merkle root, 64 lowercase hex.
    pub root: String,
    /// When it was taken (Unix seconds), as the host's clock said.
    pub at: i64,
}

/// One audit row: enough to recompute its chain hash, which is its leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub seq: u64,
    /// The previous row's chain hash (the genesis for seq 1).
    pub prev: String,
    /// The row's chained body, byte for byte (canonical JSON).
    pub body: String,
    /// The audit path from this row's leaf to the head's root.
    pub path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inclusion {
    pub version: String,
    pub genesis: String,
    pub size: u64,
    pub root: String,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consistency {
    pub version: String,
    pub genesis: String,
    pub old_size: u64,
    pub old_root: String,
    pub new_size: u64,
    pub new_root: String,
    pub path: Vec<String>,
}

pub fn to_hex(h: &Hash) -> String {
    hex::encode(h)
}

/// 64 lowercase hex digits, as a hash.
pub fn from_hex(x: &str) -> Option<Hash> {
    if x.len() != 64 || !x.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    hex::decode(x).ok()?.try_into().ok()
}

fn need(x: &str, what: &str) -> Result<Hash, Invalid> {
    from_hex(x).ok_or_else(|| Invalid::new(format!("{what} must be 64 lowercase hex digits")))
}

fn path(p: &[String]) -> Result<Vec<Hash>, Invalid> {
    if p.len() > MAX_PATH {
        return Err(Invalid::new("proof path too long"));
    }
    p.iter().map(|x| need(x, "a path hash")).collect()
}

fn parse<T: for<'de> Deserialize<'de>>(bytes: &[u8], version: &str) -> Result<T, Invalid> {
    if bytes.len() > MAX_BYTES {
        return Err(Invalid::new(format!("{version} larger than 1 MiB")));
    }
    serde_json::from_slice(bytes).map_err(|e| Invalid::new(format!("not a {version}: {e}")))
}

/// The chain hash of a row: SHA-256(prev || body), as the audit store
/// computes it.
pub fn chain_hash(prev: &Hash, body: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(body);
    h.finalize().into()
}

impl TreeHead {
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        let t: TreeHead = parse(bytes, TREE_HEAD_VERSION)?;
        t.check()?;
        Ok(t)
    }

    pub fn check(&self) -> Result<(), Invalid> {
        if self.version != TREE_HEAD_VERSION {
            return Err(Invalid::new(format!("version must be {TREE_HEAD_VERSION}")));
        }
        need(&self.genesis, "genesis")?;
        need(&self.root, "root")?;
        if self.size > i64::MAX as u64 {
            return Err(Invalid::new("size out of range"));
        }
        Ok(())
    }

    /// One tree head per line (a witness's file); blank lines are skipped.
    /// Fails closed on an empty file.
    pub fn parse_lines(bytes: &[u8]) -> Result<Vec<Self>, Invalid> {
        if bytes.len() > 64 * MAX_BYTES {
            return Err(Invalid::new("tree-head file larger than 64 MiB"));
        }
        let mut out = Vec::new();
        for (i, line) in bytes.split(|&b| b == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            out.push(Self::parse(line).map_err(|e| Invalid::new(format!("line {}: {}", i + 1, e.message)))?);
        }
        if out.is_empty() {
            return Err(Invalid::new("no tree heads"));
        }
        Ok(out)
    }

    /// Whether `other` names the same log, size and root.
    pub fn same(&self, genesis: &str, size: u64, root: &str) -> bool {
        self.genesis == genesis && self.size == size && self.root == root
    }
}

/// A row an [`Inclusion`] proved: its seq, chain hash and body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proved {
    pub seq: u64,
    pub hash: Hash,
    pub body: String,
}

impl Inclusion {
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        parse(bytes, INCLUSION_VERSION)
    }

    /// Check every entry against the proof's own head. The head must then
    /// be found among the witnessed ones by the caller.
    pub fn verify(&self) -> Result<Vec<Proved>, Invalid> {
        if self.version != INCLUSION_VERSION {
            return Err(Invalid::new(format!("version must be {INCLUSION_VERSION}")));
        }
        let genesis = need(&self.genesis, "genesis")?;
        let root = need(&self.root, "root")?;
        if self.entries.is_empty() || self.entries.len() > MAX_ENTRIES {
            return Err(Invalid::new(format!("an inclusion proof carries 1 to {MAX_ENTRIES} rows")));
        }
        let mut out = Vec::new();
        for e in &self.entries {
            if e.seq == 0 || e.seq > self.size {
                return Err(Invalid::new(format!("row {} is outside the tree of size {}", e.seq, self.size)));
            }
            let prev = need(&e.prev, "prev")?;
            if e.seq == 1 && prev != genesis {
                return Err(Invalid::new("row 1 must follow the genesis"));
            }
            let hash = chain_hash(&prev, e.body.as_bytes());
            let leaf = merkle::leaf_hash(&hash);
            if !merkle::verify_inclusion(&leaf, e.seq - 1, self.size, &path(&e.path)?, &root) {
                return Err(Invalid::new(format!("row {} is not in the tree the proof names", e.seq)));
            }
            out.push(Proved { seq: e.seq, hash, body: e.body.clone() });
        }
        Ok(out)
    }
}

impl Consistency {
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        parse(bytes, CONSISTENCY_VERSION)
    }

    /// Whether it is a proof at all, right or wrong.
    pub fn check(&self) -> Result<(), Invalid> {
        self.parts().map(|_| ())
    }

    fn parts(&self) -> Result<(Hash, Hash, Vec<Hash>), Invalid> {
        if self.version != CONSISTENCY_VERSION {
            return Err(Invalid::new(format!("version must be {CONSISTENCY_VERSION}")));
        }
        need(&self.genesis, "genesis")?;
        Ok((need(&self.old_root, "old_root")?, need(&self.new_root, "new_root")?, path(&self.path)?))
    }

    /// Check that the new head extends the old one.
    pub fn verify(&self) -> Result<(), Invalid> {
        let (r1, r2, path) = self.parts()?;
        if !merkle::verify_consistency(self.old_size, self.new_size, &r1, &r2, &path) {
            return Err(Invalid::new(format!(
                "the tree of size {} does not extend the tree of size {}",
                self.new_size, self.old_size
            )));
        }
        Ok(())
    }

    /// The new head, for a witness to keep once [`Self::verify`] passed.
    pub fn new_head(&self, at: i64) -> TreeHead {
        TreeHead {
            version: TREE_HEAD_VERSION.into(),
            genesis: self.genesis.clone(),
            size: self.new_size,
            root: self.new_root.clone(),
            at,
        }
    }
}

#[cfg(test)]
mod tests;
