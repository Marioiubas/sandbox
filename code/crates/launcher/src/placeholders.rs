//! Linux placeholders for missing protected names, shared by every session
//! of this process (ADR-069), and their recovery after a crash (ADR-070).
//!
//! Two sessions in one workspace need the same placeholders (`.mcp.json/`,
//! `.envrc/`, ...). Each placeholder is reference-counted here and removed
//! only when the last session holding it is torn down. Removing it earlier
//! would fail a session launching at that moment (its bind target is gone),
//! and, because removing a directory detaches the mounts on it in other
//! mount namespaces, would expose the protected name to a session still
//! running.
//!
//! The daemon journals each placeholder it holds with its filesystem
//! identity, so that one starting after a crash removes those an earlier
//! daemon left ([`recover`]). A placeholder is removed, at teardown or in
//! recovery, only if it is still the very object that was created
//! ([`recovery`]): recovery must never remove what a user made, follow a
//! symlink, or uncover a sandbox that still runs.

mod recovery;
#[cfg(test)]
mod tests;

use crate::fs_compile::placeholder_file;
pub use recovery::Recovered;
use recovery::{Entry, Kind};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

#[derive(Default)]
struct State {
    held: BTreeMap<PathBuf, (usize, Entry)>,
    /// Where to journal; `None` until [`recover`] ran (tests, CLI tools).
    journal: Option<PathBuf>,
    /// Entries an earlier daemon left that could not be removed yet.
    inherited: Vec<Entry>,
    /// This broker's sessions directory (see [`recovery::sandboxes_alive`]).
    sessions: Option<PathBuf>,
}

/// The placeholders of one daemon. Tests use their own.
#[derive(Default)]
pub(crate) struct Registry(Mutex<State>);

static GLOBAL: Registry =
    Registry(Mutex::new(State { held: BTreeMap::new(), journal: None, inherited: Vec::new(), sessions: None }));

impl Registry {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn held(&self, p: &Path) -> bool {
        self.lock().held.contains_key(p)
    }

    pub(crate) fn acquire(&self, p: &Path) -> bool {
        let mut s = self.lock();
        if let Some((n, e)) = s.held.get_mut(p) {
            // Removed from outside meanwhile: made again (a new object), or
            // the launch's bind fails (fail closed).
            if std::fs::symlink_metadata(p).is_err()
                && let Some(made) = make(p)
            {
                *e = made;
            }
            *n += 1;
            write_journal(&s);
            return true;
        }
        let Some(e) = make(p) else { return false };
        s.held.insert(p.to_path_buf(), (1, e));
        write_journal(&s);
        true
    }

    /// The lock is held while removing, so no session can take a reference
    /// to a placeholder that is being removed.
    pub(crate) fn release(&self, p: &Path) {
        let mut s = self.lock();
        let Some((n, _)) = s.held.get_mut(p) else { return };
        *n -= 1;
        if *n > 0 {
            return;
        }
        if let Some((_, e)) = s.held.remove(p) {
            recovery::remove_if_ours(&e);
        }
        write_journal(&s);
    }

    /// Whether placeholders an earlier daemon left are still waiting.
    pub(crate) fn has_kept(&self) -> bool {
        !self.lock().inherited.is_empty()
    }

    /// Try again the placeholders recovery left in place.
    pub(crate) fn retry_kept(&self, mounts: Option<&recovery::Mounts>) -> Recovered {
        let mut s = self.lock();
        let r = recovery::sweep(&s.inherited, mounts);
        s.inherited = r.kept_entries.clone();
        write_journal(&s);
        r
    }

    pub(crate) fn recover(&self, journal: &Path, mounts: Option<&recovery::Mounts>) -> Recovered {
        let r = recovery::sweep(&recovery::read_journal(journal), mounts);
        let mut s = self.lock();
        s.journal = Some(journal.to_path_buf());
        s.inherited = r.kept_entries.clone();
        write_journal(&s);
        r
    }
}

/// Create the placeholder for `p` and record what was created. `None` if
/// something is already there (it is then not ours).
fn make(p: &Path) -> Option<Entry> {
    let kind = match placeholder_file(p) {
        Some(content) => {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(p)
                .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
                .ok()?;
            Kind::File
        }
        None => {
            std::fs::create_dir(p).ok()?;
            Kind::Dir
        }
    };
    // Before launch, so no sandbox can have swapped it yet. Without an
    // identity it is never removed (left behind, never someone else's).
    Entry::of(p, kind)
}

/// Best effort, under the lock: a placeholder protects whether or not its
/// journal entry was written; only the cleanup after a crash depends on it.
fn write_journal(s: &State) {
    let Some(j) = &s.journal else { return };
    let entries: Vec<&Entry> = s.held.values().map(|(_, e)| e).chain(&s.inherited).collect();
    recovery::write_journal(j, &entries);
}

/// Whether `p` is a placeholder a live session of this process holds:
/// compiled as missing, so the next session takes a reference too.
pub fn held(p: &Path) -> bool {
    GLOBAL.held(p)
}

/// Take a reference to the placeholder for `p`, creating it if no session
/// holds one. False if it could not be created (something else is there
/// now): the caller then does not hold it and must not release it.
pub fn acquire(p: &Path) -> bool {
    GLOBAL.acquire(p)
}

/// Drop a reference taken by [`acquire`]; the last one removes the
/// placeholder if it is still the object that was created.
pub fn release(p: &Path) {
    GLOBAL.release(p)
}

/// At daemon start, once the sessions an earlier daemon left are stopped
/// and before any session launches: remove the placeholders the journal at
/// `journal` lists that are still exactly what was created, unless a
/// sandbox of this broker (one with an argument under `sessions`) may still
/// run or a process visibly has a mount on one; keep the rest journaled for
/// later; and journal this daemon's placeholders there from now on.
pub fn recover(journal: &Path, sessions: &Path) -> Recovered {
    let evidence = recovery::evidence(sessions);
    GLOBAL.lock().sessions = Some(sessions.to_path_buf());
    GLOBAL.recover(journal, evidence.as_ref())
}

pub use recovery::sandboxes_alive;

/// While the daemon runs and as it exits: try again the placeholders
/// [`recover`] left in place (a sandbox of the crashed daemon was still
/// ending). Reads mounts only when some are waiting.
pub fn retry_kept() -> Recovered {
    let sessions = GLOBAL.lock().sessions.clone();
    let Some(sessions) = sessions.filter(|_| GLOBAL.has_kept()) else {
        return Recovered::default();
    };
    let evidence = recovery::evidence(&sessions);
    GLOBAL.retry_kept(evidence.as_ref())
}
