//! Merkle tree heads and proofs over the audit log (ADR-067):
//! - `broker audit tree-head`, `broker audit verify --tree-heads`;
//! - `broker audit consistency` and `broker audit verify-consistency`;
//! - `broker receipt prove` and `broker receipt verify --proof`.
//!
//! A witness keeps tree heads off the host. With one, a receipt is checked
//! without the host's log, and a newer head is accepted only with a proof
//! that the log was appended to, not rewritten. Nothing is signed: a head
//! says which rows a log held, not who wrote them (G-CRYPTO).

use super::receipt::{compare, session_rows};
use audit::{AuditEvent, EventKind, Leaves};
use execspec::merkle::{self, Hash};
use execspec::proofs::{
    CONSISTENCY_VERSION, Consistency, Entry, INCLUSION_VERSION, Inclusion, Proved, TREE_HEAD_VERSION, TreeHead, to_hex,
};
use execspec::receipt::Receipt;
use std::path::{Path, PathBuf};

const NOTE: &str = "unauthenticated: tree heads and proofs are not signed; signing waits for G-CRYPTO";

fn invalid(e: execspec::Invalid) -> anyhow::Error {
    anyhow::anyhow!("{}", e.message)
}

fn audit_path(audit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match audit {
        Some(p) => Ok(p),
        None => Ok(super::ctl::dirs()?.audit_db()),
    }
}

fn leaf_hashes(l: &Leaves) -> Vec<Hash> {
    l.hashes.iter().map(|h| merkle::leaf_hash(h)).collect()
}

/// A size within the log: `None` means all of it.
fn size_in(leaves: &[Hash], size: Option<u64>) -> anyhow::Result<usize> {
    let n = leaves.len();
    match size {
        None => Ok(n),
        Some(s) if s as usize <= n && s > 0 => Ok(s as usize),
        Some(s) => anyhow::bail!("the log has {n} rows; there is no tree of size {s}"),
    }
}

fn heads(file: &Path) -> anyhow::Result<Vec<TreeHead>> {
    TreeHead::parse_lines(&std::fs::read(file)?).map_err(invalid)
}

fn print_json<T: serde::Serialize>(v: &T) -> i32 {
    match serde_json::to_string(v) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("broker: {e}");
            1
        }
    }
}

fn report<T>(r: anyhow::Result<T>, what: &str, ok: impl FnOnce(T) -> i32) -> i32 {
    match r {
        Ok(v) => ok(v),
        Err(e) => {
            eprintln!("broker: {what}: {e:#}");
            1
        }
    }
}

/// `broker audit tree-head`: verify the chain, then print its tree head.
pub fn tree_head(audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<TreeHead> {
        let l = audit::verify_leaves(&audit_path(audit)?, &[])?;
        Ok(TreeHead {
            version: TREE_HEAD_VERSION.into(),
            genesis: l.genesis.to_hex(),
            size: l.hashes.len() as u64,
            root: to_hex(&merkle::root(&leaf_hashes(&l))),
            at: brokerd::clock::now(),
        })
    };
    report(run(), "no tree head", |h| print_json(&h))
}

/// `broker audit verify --tree-heads FILE`: the host's log still holds,
/// at every witnessed size, the tree witnessed there.
pub fn verify_heads(file: PathBuf, audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<(usize, usize)> {
        let witnessed = heads(&file)?;
        let l = audit::verify_leaves(&audit_path(audit)?, &[])?;
        let leaves = leaf_hashes(&l);
        for h in &witnessed {
            if h.genesis != l.genesis.to_hex() {
                anyhow::bail!("the tree head of size {} is from another audit log", h.size);
            }
            if h.size as usize > leaves.len() {
                anyhow::bail!("the log has {} rows, fewer than the witnessed {} (rolled back)", leaves.len(), h.size);
            }
            if to_hex(&merkle::root(&leaves[..h.size as usize])) != h.root {
                anyhow::bail!("the first {} rows are not the ones witnessed (the log was rewritten)", h.size);
            }
        }
        Ok((witnessed.len(), leaves.len()))
    };
    match run() {
        Ok((n, size)) => {
            println!("audit log OK and matches {n} witnessed tree head(s); {size} rows");
            0
        }
        Err(e) => {
            println!("audit log does NOT match the witness: {e:#}");
            1
        }
    }
}

/// `broker audit consistency --from N [--to M]`.
pub fn consistency(from: u64, to: Option<u64>, audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<Consistency> {
        let l = audit::verify_leaves(&audit_path(audit)?, &[])?;
        let leaves = leaf_hashes(&l);
        let new = size_in(&leaves, to)?;
        let old = size_in(&leaves[..new], Some(from))?;
        let path = merkle::consistency_path(&leaves[..new], old).unwrap_or_default();
        Ok(Consistency {
            version: CONSISTENCY_VERSION.into(),
            genesis: l.genesis.to_hex(),
            old_size: old as u64,
            old_root: to_hex(&merkle::root(&leaves[..old])),
            new_size: new as u64,
            new_root: to_hex(&merkle::root(&leaves[..new])),
            path: path.iter().map(to_hex).collect(),
        })
    };
    report(run(), "no consistency proof", |c| print_json(&c))
}

/// `broker audit verify-consistency PROOF --tree-heads FILE`: offline. The
/// proof's old head must be witnessed, no witnessed head may contradict its
/// new one, and the proof must hold. Prints the new head for the witness to
/// append.
pub fn verify_consistency(proof: PathBuf, file: PathBuf) -> i32 {
    let run = || -> anyhow::Result<TreeHead> {
        let c = Consistency::parse(&std::fs::read(&proof)?).map_err(invalid)?;
        let witnessed = heads(&file)?;
        if !witnessed.iter().any(|h| h.same(&c.genesis, c.old_size, &c.old_root)) {
            anyhow::bail!("the proof starts from a tree head of size {} that is not in the witness file", c.old_size);
        }
        if let Some(h) =
            witnessed.iter().find(|h| h.genesis == c.genesis && h.size == c.new_size && h.root != c.new_root)
        {
            anyhow::bail!("the witness holds another tree of size {} (the log forked)", h.size);
        }
        c.verify().map_err(invalid)?;
        Ok(c.new_head(brokerd::clock::now()))
    };
    match run() {
        Ok(h) => {
            eprintln!("consistent: the tree of size {} extends the witnessed one; {NOTE}", h.size);
            print_json(&h)
        }
        Err(e) => {
            eprintln!("broker: NOT consistent: {e:#}");
            1
        }
    }
}

/// `broker receipt prove FILE [--size N]`: the receipt's session start and
/// stop rows with their audit paths to the tree of size N.
pub fn prove(file: PathBuf, size: Option<u64>, audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<Inclusion> {
        let r = Receipt::parse(&std::fs::read(&file)?).map_err(invalid)?;
        let db = audit_path(audit)?;
        let sid = r.result.session_id.as_deref().unwrap_or_default();
        let (start, stop) = session_rows(&db, sid)?;
        if stop.seq != r.anchor.seq || stop.hash.to_hex() != r.anchor.hash {
            anyhow::bail!("the receipt's anchor is not session {sid}'s stop row in this log");
        }
        let l = audit::verify_leaves(&db, &[start.seq, stop.seq])?;
        if l.genesis.to_hex() != r.anchor.genesis {
            anyhow::bail!("the receipt is anchored in another audit log");
        }
        let leaves = leaf_hashes(&l);
        let n = size_in(&leaves, size)?;
        if stop.seq as usize > n {
            anyhow::bail!("the tree of size {n} does not reach the anchor at seq {}", stop.seq);
        }
        let mut entries = Vec::new();
        for seq in [start.seq, stop.seq] {
            let (prev, body) = &l.rows[&seq];
            let path = merkle::inclusion_path(&leaves[..n], (seq - 1) as usize).unwrap_or_default();
            entries.push(Entry {
                seq: seq as u64,
                prev: to_hex(prev),
                body: String::from_utf8(body.clone())?,
                path: path.iter().map(to_hex).collect(),
            });
        }
        Ok(Inclusion {
            version: INCLUSION_VERSION.into(),
            genesis: l.genesis.to_hex(),
            size: n as u64,
            root: to_hex(&merkle::root(&leaves[..n])),
            entries,
        })
    };
    report(run(), "no proof", |p| print_json(&p))
}

fn event(p: &Proved) -> anyhow::Result<AuditEvent> {
    let v: serde_json::Value = serde_json::from_str(&p.body)?;
    if v.get("seq").and_then(|s| s.as_u64()) != Some(p.seq) {
        anyhow::bail!("row {} does not carry its own seq", p.seq);
    }
    Ok(serde_json::from_value(v)?)
}

/// Whether the witness file has the head `p` proves its rows against.
pub fn in_heads(file: &Path, p: &Inclusion) -> anyhow::Result<()> {
    if !heads(file)?.iter().any(|h| h.same(&p.genesis, p.size, &p.root)) {
        anyhow::bail!("the proof's tree head (size {}) is not in the witness file", p.size);
    }
    Ok(())
}

/// `broker receipt verify FILE --proof P`: without the log. `witnessed` says
/// whether the proof's tree head was. Returns the receipt and that head's
/// size.
pub fn verify_offline(
    file: &Path,
    challenge: Option<&str>,
    proof: &Path,
    witnessed: impl FnOnce(&Inclusion) -> anyhow::Result<()>,
) -> anyhow::Result<(Receipt, u64)> {
    let r = Receipt::parse(&std::fs::read(file)?).map_err(invalid)?;
    if let Some(c) = challenge
        && r.challenge.as_deref() != Some(c)
    {
        anyhow::bail!("the receipt does not answer your challenge");
    }
    let p = Inclusion::parse(&std::fs::read(proof)?).map_err(invalid)?;
    if p.genesis != r.anchor.genesis {
        anyhow::bail!("the proof is for another audit log");
    }
    witnessed(&p)?;
    let rows = p.verify().map_err(invalid)?;
    let sid = r.result.session_id.as_deref().unwrap_or_default();
    let anchor = u64::try_from(r.anchor.seq)?;
    let stop = rows
        .iter()
        .find(|x| x.seq == anchor && to_hex(&x.hash) == r.anchor.hash)
        .ok_or_else(|| anyhow::anyhow!("the proof does not carry the anchor row {anchor}"))?;
    let stop_ev = event(stop)?;
    if stop_ev.kind != EventKind::SessionStop || stop_ev.session.as_ref().map(|s| s.as_str()) != Some(sid) {
        anyhow::bail!("the anchor is not session {sid}'s stop row");
    }
    let mut start_ev = None;
    for x in rows.iter().filter(|x| x.seq < anchor) {
        let ev = event(x)?;
        if ev.kind == EventKind::SessionStart && ev.session.as_ref().map(|s| s.as_str()) == Some(sid) {
            start_ev = Some(ev);
        }
    }
    let start_ev = start_ev.ok_or_else(|| anyhow::anyhow!("the proof does not carry session {sid}'s start row"))?;
    compare(&r, &start_ev, &stop_ev)?;
    Ok((r, p.size))
}
