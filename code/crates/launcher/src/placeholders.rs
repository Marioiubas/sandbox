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

use crate::fs_compile::placeholder_file;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

static HELD: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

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
    match placeholder_file(p) {
        Some(c) if std::fs::read_to_string(p).is_ok_and(|s| s == c) => {
            let _ = std::fs::remove_file(p);
        }
        Some(_) => {}
        None => {
            let _ = std::fs::remove_dir(p);
        }
    }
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
}
