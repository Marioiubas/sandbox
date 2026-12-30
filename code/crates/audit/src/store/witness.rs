//! Witnessed checkpoints and receipt anchors (ADR-064).
//!
//! A checkpoint is a [`Cursor`] that someone outside the host recorded: a
//! console, a scheduler, a transparency log, or a file in another system.
//! The chain alone detects an edited row. A host user who rewrites history
//! and re-chains everything after it passes [`super::SqliteRecorder::verify`].
//! The same applies to truncating the tail. A witnessed checkpoint
//! does not pass: the row it names is no longer the one witnessed
//! ([`VerifyError::CursorMismatch`]), or no longer exists
//! ([`VerifyError::CursorBeyondEnd`]).
//!
//! This detects a rewrite only of what was witnessed, and only to someone
//! holding the witness's copy. It proves nothing about origin: the chain is
//! not signed (G-CRYPTO).

use super::follow::walk;
use super::{FORMAT_VERSION, VerifyError};
use crate::{ChainHash, Cursor};
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;

/// The chain as one verified pass found it.
#[derive(Clone, Debug)]
pub struct Checked {
    /// Names the log: a checkpoint from another log never matches.
    pub genesis: ChainHash,
    /// The last row (seq 0 for an empty log).
    pub head: Cursor,
    /// The rows asked for, by seq: hash and parsed body.
    pub rows: BTreeMap<i64, (ChainHash, serde_json::Value)>,
}

/// What the first row of the log follows.
pub(super) fn genesis(conn: &Connection) -> Result<ChainHash, VerifyError> {
    let (version, genesis): (i64, Vec<u8>) = conn
        .query_row("SELECT format_version, genesis FROM meta", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .map_err(|e| VerifyError::Db(e.to_string()))?
        .ok_or(VerifyError::MissingMeta)?;
    if version != FORMAT_VERSION {
        return Err(VerifyError::UnsupportedVersion(version));
    }
    Ok(ChainHash(genesis.try_into().map_err(|_| VerifyError::MissingMeta)?))
}

/// Verify the whole chain at `path`, require every `witnessed` position to
/// still hold the hash witnessed there, and return the rows at `want`.
pub fn verify_witnessed(path: &Path, witnessed: &[Cursor], want: &[i64]) -> Result<Checked, VerifyError> {
    let db = |e: rusqlite::Error| VerifyError::Db(e.to_string());
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db)?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(db)?;
    conn.execute_batch("BEGIN").map_err(db)?;
    let genesis = genesis(&conn)?;
    let mut seen: BTreeMap<i64, ChainHash> = BTreeMap::new();
    let mut rows = BTreeMap::new();
    let head = walk(&conn, None, |seq, h, body| {
        if witnessed.iter().any(|c| c.seq == seq) {
            seen.insert(seq, ChainHash(*h));
        }
        if want.contains(&seq)
            && let Ok(v) = serde_json::from_slice(body)
        {
            rows.insert(seq, (ChainHash(*h), v));
        }
        true
    })?;
    for c in witnessed {
        match seen.get(&c.seq) {
            Some(h) if *h == c.hash => {}
            Some(_) => return Err(VerifyError::CursorMismatch(c.seq)),
            // Seq 0 is the genesis itself.
            None if c.seq == 0 && c.hash == genesis => {}
            None if c.seq == 0 => return Err(VerifyError::CursorMismatch(0)),
            None => return Err(VerifyError::CursorBeyondEnd(c.seq)),
        }
    }
    Ok(Checked { genesis, head, rows })
}

/// Every row's chain hash in order (the Merkle leaves, ADR-067), and for
/// each seq in `want` its previous hash and exact chained body.
#[derive(Clone, Debug)]
pub struct Leaves {
    pub genesis: ChainHash,
    /// `hashes[i]` is row `i + 1`'s chain hash.
    pub hashes: Vec<[u8; 32]>,
    pub rows: BTreeMap<i64, ([u8; 32], Vec<u8>)>,
}

/// Verify the whole chain at `path` (one read transaction) and return its
/// leaves and the rows at `want`.
pub fn verify_leaves(path: &Path, want: &[i64]) -> Result<Leaves, VerifyError> {
    let db = |e: rusqlite::Error| VerifyError::Db(e.to_string());
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db)?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(db)?;
    conn.execute_batch("BEGIN").map_err(db)?;
    let genesis: Vec<u8> = conn
        .query_row("SELECT genesis FROM meta", [], |r| r.get(0))
        .optional()
        .map_err(db)?
        .ok_or(VerifyError::MissingMeta)?;
    let genesis: [u8; 32] = genesis.try_into().map_err(|_| VerifyError::MissingMeta)?;
    let mut hashes = Vec::new();
    let mut rows = BTreeMap::new();
    walk(&conn, None, |seq, h, body| {
        if want.contains(&seq) {
            rows.insert(seq, (hashes.last().copied().unwrap_or(genesis), body.to_vec()));
        }
        hashes.push(*h);
        true
    })?;
    let _ = conn.execute_batch("COMMIT");
    Ok(Leaves { genesis: ChainHash(genesis), hashes, rows })
}
