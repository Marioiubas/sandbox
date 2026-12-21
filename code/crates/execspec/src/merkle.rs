//! Merkle tree heads and proofs over the audit log (ADR-067).
//!
//! The tree is RFC 9162's (Certificate Transparency v2, section 2.1). Leaf
//! `i` is the chain hash of audit row `seq = i + 1`. The tree of size `n`
//! therefore covers rows `1..=n`. Hashes are SHA-256 with the RFC's domain
//! separation: `0x00` before a leaf, `0x01` before two children.
//!
//! Nothing here is signed. A root says which rows a log held. It does not
//! say who wrote them (G-CRYPTO).

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// The longest audit path or consistency proof accepted: a tree of 2^63
/// leaves needs 63 hashes, a consistency proof at most 2 * 63.
pub const MAX_PATH: usize = 128;

pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    h.finalize().into()
}

pub fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// The empty tree's root: SHA-256 of nothing.
pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// The largest power of two strictly below `n` (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// The root over leaf hashes (already `leaf_hash`ed).
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// The audit path for leaf `m` (RFC 9162 2.1.3.1). `None` if `m` is out
/// of range.
pub fn inclusion_path(leaves: &[Hash], m: usize) -> Option<Vec<Hash>> {
    if m >= leaves.len() {
        return None;
    }
    let mut out = Vec::new();
    path(leaves, m, &mut out);
    Some(out)
}

fn path(d: &[Hash], m: usize, out: &mut Vec<Hash>) {
    if d.len() <= 1 {
        return;
    }
    let k = split(d.len());
    if m < k {
        path(&d[..k], m, out);
        out.push(root(&d[k..]));
    } else {
        path(&d[k..], m - k, out);
        out.push(root(&d[..k]));
    }
}

/// Check that `leaf` (a leaf hash) is leaf `index` of the tree of `size`
/// with `root` (RFC 9162 2.1.3.2).
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, path: &[Hash], root: &Hash) -> bool {
    if index >= size || path.len() > MAX_PATH {
        return false;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = *leaf;
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node_hash(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

/// The consistency proof from the tree of size `m` to the tree over all
/// `leaves` (RFC 9162 2.1.4.1). `None` unless `0 < m <= leaves.len()`.
pub fn consistency_path(leaves: &[Hash], m: usize) -> Option<Vec<Hash>> {
    if m == 0 || m > leaves.len() {
        return None;
    }
    let mut out = Vec::new();
    subproof(leaves, m, true, &mut out);
    Some(out)
}

fn subproof(d: &[Hash], m: usize, whole: bool, out: &mut Vec<Hash>) {
    let n = d.len();
    if m == n {
        if !whole {
            out.push(root(d));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(&d[..k], m, whole, out);
        out.push(root(&d[k..]));
    } else {
        subproof(&d[k..], m - k, false, out);
        out.push(root(&d[..k]));
    }
}

/// Check that the tree of `size2` with `root2` extends the tree of `size1`
/// with `root1`: every leaf of the first is the same leaf of the second
/// (RFC 9162 2.1.4.2). Requires `0 < size1 <= size2`.
pub fn verify_consistency(size1: u64, size2: u64, root1: &Hash, root2: &Hash, proof: &[Hash]) -> bool {
    if size1 == 0 || size1 > size2 || proof.len() > MAX_PATH {
        return false;
    }
    if size1 == size2 {
        return proof.is_empty() && root1 == root2;
    }
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if size1.is_power_of_two() {
        path.push(*root1);
    }
    path.extend_from_slice(proof);
    let Some(first) = path.first() else { return false };
    let (mut f, mut s) = (size1 - 1, size2 - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (*first, *first);
    for c in &path[1..] {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    fr == *root1 && sr == *root2 && s == 0
}

#[cfg(test)]
mod tests;
