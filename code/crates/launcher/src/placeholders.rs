//! Linux placeholders for missing protected names, shared by every session
//! of this process (ADR-069).
//!
//! Two sessions in one workspace need the same placeholders (`.mcp.json/`,
//! `.envrc/`, ...). Each placeholder is reference-counted here and removed
//! only when the last session holding it is torn down. Removing it earlier
//! would fail a session launching at that moment (its bind target is gone),
//! and, because removing a directory detaches the mounts on it in other
//! mount namespaces, would expose the protected name to a session still
//! running.
//!
//! The daemon journals the placeholders it holds ([`journal_at`]), so one
//! that starts after a crash removes those an earlier daemon left
//! ([`sweep_journal`]).

use crate::fs_compile::{ROOT_DENY_ENTRY, ROOT_DENY_WRITE, placeholder_file};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static HELD: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());
static JOURNAL: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Journal the placeholders held from now on at `p` (outside every
/// writable mount: the broker's state directory). Call [`sweep_journal`]
/// on `p` first.
pub fn journal_at(p: PathBuf) {
    *JOURNAL.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
}

/// Best effort, under the `HELD` lock: a placeholder protects whether or not
/// its journal entry was written; only the cleanup after a crash depends on
/// it. Written to a temporary file (0600) and renamed into place.
fn write_journal(m: &BTreeMap<PathBuf, usize>) {
    let Some(j) = JOURNAL.lock().unwrap_or_else(|e| e.into_inner()).clone() else { return };
    let Ok(body) = serde_json::to_vec(&m.keys().collect::<Vec<_>>()) else { return };
    let tmp = j.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let written = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(&body).and_then(|()| f.sync_all()))
    };
    if written.is_ok() {
        let _ = std::fs::rename(&tmp, &j);
    }
}

/// A path that names a protected entry: the only kind ever made here, and
/// the only kind [`sweep_journal`] removes.
fn protected_name(p: &Path) -> bool {
    p.is_absolute() && ROOT_DENY_ENTRY.iter().chain(ROOT_DENY_WRITE).any(|n| p.ends_with(n))
}

/// Remove `p` if it is still exactly a placeholder: an empty directory, or
/// a file holding exactly the placeholder content. Anything else is left.
fn remove(p: &Path) -> bool {
    match placeholder_file(p) {
        Some(c) => {
            let is_link = std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
            !is_link && std::fs::read_to_string(p).is_ok_and(|s| s == c) && std::fs::remove_file(p).is_ok()
        }
        None => std::fs::remove_dir(p).is_ok(),
    }
}

/// At daemon start, before any session: remove the placeholders an earlier
/// daemon journaled at `j` and never released (it crashed), then the
/// journal. Only paths naming a protected entry are considered, and only
/// one still exactly a placeholder is removed. Returns how many were.
pub fn sweep_journal(j: &Path) -> usize {
    let listed: Vec<PathBuf> = std::fs::read(j).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let removed = listed.iter().filter(|p| protected_name(p) && !held(p) && remove(p)).count();
    let _ = std::fs::remove_file(j);
    removed
}

fn held_map() -> MutexGuard<'static, BTreeMap<PathBuf, usize>> {
    HELD.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether `p` is a placeholder a live session of this process holds:
/// compiled as missing, so the next session takes a reference too.
pub fn held(p: &Path) -> bool {
    held_map().contains_key(p)
}

fn make(p: &Path) -> bool {
    match placeholder_file(p) {
        Some(content) => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
            .is_ok(),
        None => std::fs::create_dir(p).is_ok(),
    }
}

/// Take a reference to the placeholder for `p`, creating it if no session
/// holds one. False if it could not be created (something else is there
/// now): the caller then does not hold it and must not release it.
pub fn acquire(p: &Path) -> bool {
    let mut m = held_map();
    if let Some(n) = m.get_mut(p) {
        // Removed from outside meanwhile: made again, or the launch's bind
        // fails (fail closed).
        if std::fs::symlink_metadata(p).is_err() {
            make(p);
        }
        *n += 1;
        return true;
    }
    if make(p) {
        m.insert(p.to_path_buf(), 1);
        write_journal(&m);
        return true;
    }
    false
}

/// Drop a reference taken by [`acquire`]; the last one removes the
/// placeholder: an empty directory, or a file that still holds exactly the
/// placeholder content. The lock is held while removing, so no session can
/// take a reference to a placeholder that is being removed.
pub fn release(p: &Path) {
    let mut m = held_map();
    let Some(n) = m.get_mut(p) else { return };
    *n -= 1;
    if *n > 0 {
        return;
    }
    m.remove(p);
    remove(p);
    write_journal(&m);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_session_removes_a_shared_placeholder() {
        let d = tempfile::tempdir().unwrap();
        let (mcp, commondir) = (d.path().join(".mcp.json"), d.path().join(".git/commondir"));
        std::fs::create_dir(d.path().join(".git")).unwrap();
        // Session A makes both; B shares them.
        assert!(acquire(&mcp) && acquire(&commondir));
        assert!(held(&mcp) && mcp.is_dir());
        assert_eq!(std::fs::read_to_string(&commondir).unwrap(), ".\n");
        assert!(acquire(&mcp) && acquire(&commondir));
        // A ends: both stay for B.
        release(&mcp);
        release(&commondir);
        assert!(mcp.is_dir() && commondir.is_file() && held(&mcp));
        // B ends: both go.
        release(&mcp);
        release(&commondir);
        assert!(!mcp.exists() && !commondir.exists() && !held(&mcp));
        // Not held: never removed.
        std::fs::create_dir(&mcp).unwrap();
        release(&mcp);
        assert!(mcp.is_dir());
        // Something else is there: not acquired.
        assert!(!acquire(&mcp));
        assert!(!held(&mcp));
    }

    #[test]
    fn a_crashed_daemons_placeholders_are_swept() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().join("ws");
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        let (envrc, commondir, vscode) = (ws.join(".envrc"), ws.join(".git/commondir"), ws.join(".vscode"));
        let (user_file, unprotected) = (ws.join(".idea"), ws.join("src"));
        std::fs::write(&user_file, b"the user's").unwrap();
        std::fs::create_dir(&unprotected).unwrap();
        std::fs::create_dir(&vscode).unwrap();
        std::fs::write(vscode.join("settings.json"), b"{}").unwrap();
        // What a crashed daemon left: two placeholders, a non-empty
        // directory and a file the user made since, and a path that names no
        // protected entry.
        std::fs::create_dir(&envrc).unwrap();
        std::fs::write(&commondir, b".\n").unwrap();
        let j = d.path().join("placeholders.json");
        let listed = [&envrc, &commondir, &vscode, &user_file, &unprotected];
        std::fs::write(&j, serde_json::to_vec(&listed).unwrap()).unwrap();
        assert_eq!(sweep_journal(&j), 2);
        assert!(!envrc.exists() && !commondir.exists() && !j.exists());
        assert!(vscode.join("settings.json").exists() && user_file.is_file() && unprotected.is_dir());
        // A missing or unreadable journal sweeps nothing.
        assert_eq!(sweep_journal(&j), 0);
        std::fs::write(&j, b"not json").unwrap();
        assert_eq!(sweep_journal(&j), 0);
    }
}
