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
    let q = s.quarantine(&id[id.len().saturating_sub(8)..], over);
    for line in said(&q, NAMED) {
        eprintln!("brokerd: session {id}: {line}");
    }
    q
}

/// What the user has to know of it, at most `most` lines of each kind. The
/// session chose the names in it, so nothing in them acts on a terminal.
pub(crate) fn said(q: &Quarantined, most: usize) -> Vec<String> {
    let name = |p: &Path| p.display().to_string().escape_debug().to_string();
    let more = |total: usize| total.checked_sub(most).filter(|n| *n > 0).map(|n| format!("and {n} more like it"));
    // First what the user has to act on.
    let left = q.left.iter().take(most).map(|(p, why)| {
        format!("it may have left a repository at {}: {why}. Look at it before you run git there", name(p))
    });
    let moved = q.moved.iter().take(most).map(|g| {
        format!(
            "a repository appeared at {} meanwhile: renamed to *.broker-quarantine-* there. If you made it, rename it back",
            name(g)
        )
    });
    left.chain(more(q.left_total)).chain(moved).chain(more(q.moved_total)).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_is_short_and_acts_on_no_terminal() {
        let odd = PathBuf::from("/w/a\u{1b}[2J\n\u{202e}b/.git");
        let q =
            Quarantined { moved: vec![odd.clone(); 9], moved_total: 9, left: vec![(odd, "why".into())], left_total: 1 };
        let lines = said(&q, 3);
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines[0].contains("why") && lines[4].starts_with("and 6 more"), "{lines:?}");
        assert!(!lines.concat().contains(|c: char| c.is_control() || c == '\u{202e}'), "{lines:?}");
        assert_eq!(said(&Quarantined::default(), 3), Vec::<String>::new());
    }
}
