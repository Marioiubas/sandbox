//! What a session leaves in the workspace, put right once all its processes
//! are dead: the placeholders of protected names go, and a repository it
//! made is renamed aside (ADR-046, ADR-092). That holds for every way a
//! session ends: at its teardown, when its start fails after it ran, and at
//! the next daemon's start when this one died.

use audit::AuditEvent;
use launcher::fs_compile::{Quarantined, Snapshot};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Paths a row names; a session may make very many, and a row too large to
/// write would leave its end off the record.
const NAMED: usize = 32;

/// In the session's directory, which no sandbox can write.
const FILE: &str = "workspace.json";
/// What it is called once a later daemon has begun to clean up by it.
const BEGUN: &str = "workspace.begun.json";

/// Keep what was there for a daemon that has to clean up after this one.
pub(crate) fn remember(session_dir: &Path, s: &Snapshot) -> anyhow::Result<()> {
    Ok(std::fs::write(session_dir.join(FILE), serde_json::to_vec(s)?)?)
}

/// For a session whose daemon died. It was over at `over`, if that is known:
/// what is younger is the user's. Tried once: if this daemon dies of it too,
/// the next one says so and starts.
pub(crate) fn recover(session_dir: &Path, id: &str, over: Option<SystemTime>) {
    let read =
        |f: &str| std::fs::read(session_dir.join(f)).ok().and_then(|b| serde_json::from_slice::<Snapshot>(&b).ok());
    if let Some(s) = read(BEGUN) {
        eprintln!(
            "brokerd: cleaning up after session {id} was not finished: it may have left a repository below {}",
            s.root.display()
        );
        return;
    }
    if let Some(s) = read(FILE)
        && std::fs::rename(session_dir.join(FILE), session_dir.join(BEGUN)).is_ok()
    {
        quarantine(id, &s, over);
    }
}

pub(crate) fn restore(id: &str, placeholders: &[PathBuf], s: &Snapshot) -> Quarantined {
    for p in placeholders {
        launcher::placeholders::release(p);
    }
    quarantine(id, s, None)
}

fn quarantine(id: &str, s: &Snapshot, over: Option<SystemTime>) -> Quarantined {
    if cfg!(target_os = "macos") {
        // The sandbox refuses every `.git` below the root, so a new one is
        // somebody else's: the user cloned something meanwhile.
        return Quarantined::default();
    }
    let q = s.quarantine(&id[id.len().saturating_sub(8)..], over);
    for g in q.moved.iter().take(NAMED) {
        eprintln!(
            "brokerd: a repository appeared at {} while session {id} ran: renamed to .git.broker-quarantine-* there \
             (ADR-046). If you made it, rename it back",
            g.display()
        );
    }
    for (p, why) in q.left.iter().take(NAMED) {
        eprintln!("brokerd: session {id} may have left a repository at {}: {why}", p.display());
    }
    q
}

/// On the session's stop row.
pub(crate) fn note(ev: AuditEvent, q: &Quarantined) -> AuditEvent {
    let mut ev = ev;
    if !q.moved.is_empty() {
        let named: Vec<_> = q.moved.iter().take(NAMED).map(|p| p.display().to_string()).collect();
        ev = ev.detail("quarantined_git", named).detail("quarantined_git_total", q.moved_total);
    }
    if !q.left.is_empty() {
        let named: Vec<_> = q.left.iter().take(NAMED).map(|(p, why)| format!("{}: {why}", p.display())).collect();
        ev = ev.detail("unquarantined_git", named).detail("unquarantined_git_total", q.left_total);
    }
    ev
}
