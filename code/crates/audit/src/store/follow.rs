//! Walking the chain, from its genesis or from a verified cursor, for
//! `broker audit verify` and the console event stream (ADR-061).
//!
//! A [`Cursor`] is a row's sequence number and chain hash. A consumer that
//! resumes from one learns, before any new row is handed to it, that the
//! row there is still the one it saw (otherwise
//! [`VerifyError::CursorMismatch`]); every row after it is checked against
//! its predecessor exactly as `verify` checks the whole chain.

use super::{FORMAT_VERSION, StoredEvent, VerifyError, hash_link};
use crate::{AuditEvent, ChainHash};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;

/// A position in the chain: the row `seq` and its hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub seq: i64,
    pub hash: ChainHash,
}

/// Visit every verified row after `from` (from genesis when `None`), oldest
/// first: `visit(seq, hash, body)` returns false to stop. Returns the last
/// verified position (`from` itself, or the genesis at seq 0).
pub(super) fn walk(
    conn: &Connection,
    from: Option<Cursor>,
    mut visit: impl FnMut(i64, &[u8; 32], &[u8]) -> bool,
) -> Result<Cursor, VerifyError> {
    let db = |e: rusqlite::Error| VerifyError::Db(e.to_string());
    let (version, genesis): (i64, Vec<u8>) = conn
        .query_row("SELECT format_version, genesis FROM meta", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()
        .map_err(db)?
        .ok_or(VerifyError::MissingMeta)?;
    if version != FORMAT_VERSION {
        return Err(VerifyError::UnsupportedVersion(version));
    }
    let (mut expected, mut prev) = match from {
        None => (1i64, genesis.try_into().map_err(|_| VerifyError::MissingMeta)?),
        Some(c) => {
            // The row the cursor names must still be there, unchanged.
            let h: Option<Vec<u8>> = conn
                .query_row("SELECT hash FROM events WHERE seq = ?1", params![c.seq], |r| r.get(0))
                .optional()
                .map_err(db)?;
            match h {
                None if c.seq > 0 => return Err(VerifyError::CursorBeyondEnd(c.seq)),
                Some(h) if h.as_slice() != c.hash.0.as_slice() => return Err(VerifyError::CursorMismatch(c.seq)),
                _ => {}
            }
            (c.seq + 1, c.hash.0)
        }
    };
    let mut stmt = conn
        .prepare("SELECT seq, body, prev, hash, ts, kind, session, request_id FROM events WHERE seq >= ?1 ORDER BY seq")
        .map_err(db)?;
    let mut rows = stmt.query(params![expected]).map_err(db)?;
    while let Some(row) = rows.next().map_err(db)? {
        let seq: i64 = row.get(0).map_err(db)?;
        let body: Vec<u8> = row.get(1).map_err(db)?;
        let row_prev: Vec<u8> = row.get(2).map_err(db)?;
        let hash: Vec<u8> = row.get(3).map_err(db)?;
        if seq != expected {
            return Err(VerifyError::SequenceGap { expected, found: seq });
        }
        if row_prev.as_slice() != prev.as_slice() {
            return Err(VerifyError::BrokenLink(seq));
        }
        let recomputed = hash_link(&prev, &body);
        if hash.as_slice() != recomputed.as_slice() {
            return Err(VerifyError::HashMismatch(seq));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|_| VerifyError::BadBody(seq))?;
        if parsed.get("seq").and_then(|s| s.as_i64()) != Some(seq)
            || parsed.get("v").and_then(|v| v.as_u64()) != Some(1)
        {
            return Err(VerifyError::BadBody(seq));
        }
        // The columns lookups select on (`broker why`, `audit.query`, label
        // provenance) are not hashed themselves: they must equal the body.
        let col = |i: usize| -> Result<Option<String>, VerifyError> { row.get(i).map_err(db) };
        let field = |k: &str| parsed.get(k).and_then(|v| v.as_str()).map(str::to_string);
        if col(4)? != field("ts")
            || col(5)? != field("kind")
            || col(6)? != field("session")
            || col(7)? != field("request_id")
        {
            return Err(VerifyError::ColumnMismatch(seq));
        }
        prev = recomputed;
        expected += 1;
        if !visit(seq, &recomputed, &body) {
            break;
        }
    }
    Ok(Cursor { seq: expected - 1, hash: ChainHash(prev) })
}

/// Up to `limit` verified rows after `after`, oldest first, and the cursor
/// to resume from. With `after.hash` unknown (`None`), the chain is
/// verified from its genesis up to `after.seq` first, and `expect`, if
/// given, must be the hash found there. One read transaction, so a
/// concurrent writer cannot produce a torn view.
pub fn read_verified(
    path: &Path,
    after: i64,
    known: Option<ChainHash>,
    expect: Option<ChainHash>,
    limit: usize,
) -> Result<(Vec<StoredEvent>, Cursor), VerifyError> {
    let db = |e: rusqlite::Error| VerifyError::Db(e.to_string());
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(db)?;
    conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(db)?;
    conn.execute_batch("BEGIN").map_err(db)?;
    let start = match known {
        Some(hash) => Some(Cursor { seq: after, hash }),
        // Before the first row there is what it follows.
        None if after == 0 => {
            if let Some(e) = expect
                && e != super::witness::genesis(&conn)?
            {
                return Err(VerifyError::CursorMismatch(0));
            }
            None
        }
        None => {
            // Verify the prefix, stopping at `after`.
            let mut at = None;
            walk(&conn, None, |seq, h, _| {
                if seq == after {
                    at = Some(ChainHash(*h));
                }
                seq < after
            })?;
            let Some(hash) = at else { return Err(VerifyError::CursorBeyondEnd(after)) };
            if expect.is_some_and(|e| e != hash) {
                return Err(VerifyError::CursorMismatch(after));
            }
            Some(Cursor { seq: after, hash })
        }
    };
    let mut out = Vec::new();
    let mut err = None;
    let end = walk(&conn, start, |seq, h, body| {
        match serde_json::from_slice::<AuditEvent>(body) {
            Ok(event) => out.push(StoredEvent { seq, event, hash: ChainHash(*h) }),
            Err(_) => {
                err = Some(VerifyError::BadBody(seq));
                return false;
            }
        }
        out.len() < limit
    })?;
    let _ = conn.execute_batch("COMMIT");
    if let Some(e) = err {
        return Err(e);
    }
    Ok((out, end))
}
