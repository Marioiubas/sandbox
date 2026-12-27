//! What a brokerd that died left running (ADR-063).
//!
//! A session's sandbox normally ends at teardown, which the daemon runs. If
//! the daemon is killed, nothing runs teardown. On Linux the sandbox's init
//! dies with its parent (`--die-with-parent`), taking the PID namespace with
//! it, except for one that bubblewrap had not woken yet when it was killed:
//! that one runs nothing and waits forever. On macOS nothing does, and the workload would keep running and writing
//! to its workspace after its result was reported (found by the Chronos
//! lifecycle model, ADR-0055 there; reproduced by `m8_lifecycle`). Two sweeps
//! close it:
//! - the CLI, when it loses the daemon, stops what is left of its session
//!   before it reports ([`sweep_session`], [`lost_connection`]);
//! - a starting daemon stops what earlier instances left of every session
//!   ([`sweep_all`]). This also covers a CLI killed with its daemon.
//!
//! Both find a session's processes by its directory alone (no root pid is
//! known): through the session's own Seatbelt profile on macOS, and as the
//! `bwrap` processes that name it on Linux
//! ([`launcher::reap::sweep_session_dir`]).
//!
//! The proxy and the credential paths die with the daemon either way. An
//! orphan never had a secret, and after the daemon dies it has no network.
//! The sweeps are about the workspace: two writers, and a result that is
//! no longer the last word.

use crate::dirs::BrokerDirs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// The session's private temporary directory, as `Daemon::start_assembled`
/// creates it.
fn session_tmp(session_id: &str) -> PathBuf {
    #[cfg(target_os = "macos")]
    let base = crate::session_util::darwin_user_temp_dir().unwrap_or_else(std::env::temp_dir);
    #[cfg(not(target_os = "macos"))]
    let base = std::env::temp_dir();
    base.join(format!("broker-{session_id}"))
}

/// Stop every process left of `session_id` and return how many were killed.
/// Refuses (returns `None`) a name that is not a session ID, so it can never
/// reach outside the sessions directory.
pub fn sweep_session(dirs: &BrokerDirs, session_id: &str) -> Option<usize> {
    let id = audit::SessionId::try_from(session_id.to_string()).ok()?;
    let dir = dirs.sessions_dir().join(id.as_str());
    if !dir.is_dir() {
        return Some(0);
    }
    Some(launcher::reap::sweep_session_dir(&dir).len())
}

/// What a CLI says, after sweeping, when it lost the daemon during a session.
/// It never claims the session stopped unless the sweep says so.
pub fn lost_connection(dirs: &BrokerDirs, session_id: Option<&str>) -> String {
    let Some(id) = session_id else {
        return "lost the connection to brokerd before the session started; the next brokerd stops anything it left"
            .into();
    };
    match sweep_session(dirs, id) {
        Some(0) => format!("lost the connection to brokerd; nothing of session {id} was left running"),
        Some(n) => format!("lost the connection to brokerd; stopped {n} process(es) left of session {id}"),
        None => format!("lost the connection to brokerd; session {id} could not be swept"),
    }
}

/// What a sweep at daemon start found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub sessions: usize,
    pub processes: usize,
    /// Placeholders for missing protected names an earlier daemon left in
    /// workspaces, removed (ADR-069, ADR-070).
    pub placeholders: usize,
    /// Left in place for now: a process still has a mount on them, or
    /// mounts could not be read. Retried at the next start.
    pub placeholders_kept: usize,
}

/// Where this daemon journals the placeholders it holds.
pub fn placeholder_journal(dirs: &BrokerDirs) -> std::path::PathBuf {
    dirs.state_dir.join("placeholders.json")
}

/// How often a daemon says that it is alive, and how long after its last word
/// what is made in a workspace may still be a session's: the file is not on
/// disk at once, and its sessions do not end with it to the second.
const ALIVE_EVERY: Duration = Duration::from_secs(5);
const ALIVE_GRACE: Duration = Duration::from_secs(60);

fn alive_file(dirs: &BrokerDirs) -> PathBuf {
    dirs.state_dir.join("alive")
}

/// For as long as this daemon runs.
pub async fn stay_alive(dirs: BrokerDirs) {
    loop {
        let _ = std::fs::write(alive_file(&dirs), b"");
        tokio::time::sleep(ALIVE_EVERY).await;
    }
}

/// When the last daemon's sessions were over, by its last word.
fn over_since(dirs: &BrokerDirs) -> Option<SystemTime> {
    Some(std::fs::metadata(alive_file(dirs)).ok()?.modified().ok()? + ALIVE_GRACE)
}

/// Stop and remove every session an earlier daemon left. Call it only once
/// this daemon owns the control socket: then no other daemon supervises any
/// session in the directory. Clean teardowns remove their directories, so
/// every directory found here is a session whose daemon died.
pub fn sweep_all(dirs: &BrokerDirs) -> Swept {
    let mut swept = Swept::default();
    let over = over_since(dirs);
    // After the sessions below are stopped. Recovery still leaves any
    // placeholder a process has a mount on (ADR-070).
    let Ok(entries) = std::fs::read_dir(dirs.sessions_dir()) else {
        recover_placeholders(dirs, &mut swept);
        return swept;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(killed) = sweep_session(dirs, &name) else {
            continue;
        };
        swept.sessions += 1;
        swept.processes += killed;
        // One that still ran was not over.
        crate::workspace::recover(&e.path(), &name, over.filter(|_| killed == 0));
        let _ = std::fs::remove_dir_all(e.path());
        let _ = std::fs::remove_dir_all(session_tmp(&name));
    }
    recover_placeholders(dirs, &mut swept);
    swept
}

/// Also starts journaling this daemon's placeholders.
fn recover_placeholders(dirs: &BrokerDirs, swept: &mut Swept) {
    let r = launcher::placeholders::recover(&placeholder_journal(dirs), &dirs.sessions_dir());
    swept.placeholders = r.removed;
    swept.placeholders_kept = r.kept;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> (tempfile::TempDir, BrokerDirs) {
        let t = tempfile::tempdir().unwrap();
        let d = BrokerDirs::rooted(t.path());
        d.ensure().unwrap();
        (t, d)
    }

    #[test]
    fn a_name_that_is_not_a_session_id_is_never_swept() {
        let (_t, d) = dirs();
        assert_eq!(sweep_session(&d, "../x"), None);
        assert_eq!(sweep_session(&d, ""), None);
    }

    #[test]
    fn a_start_sweep_removes_what_an_earlier_daemon_left() {
        let (_t, d) = dirs();
        let id = audit::SessionId::new();
        std::fs::create_dir(d.sessions_dir().join(id.as_str())).unwrap();
        std::fs::create_dir(d.sessions_dir().join("not-a-session")).unwrap();
        assert_eq!(sweep_all(&d), Swept { sessions: 1, processes: 0, placeholders: 0, placeholders_kept: 0 });
        assert!(!d.sessions_dir().join(id.as_str()).exists());
        // Not a session: left alone.
        assert!(d.sessions_dir().join("not-a-session").exists());
        assert_eq!(sweep_all(&d), Swept::default());
    }

    /// ADR-092: on Linux a session can make a repository, and the daemon may
    /// die before it renames it.
    #[test]
    fn a_start_sweep_renames_the_repositories_a_dead_daemons_session_made() {
        let (t, d) = dirs();
        let (id, work) = (audit::SessionId::new(), t.path().canonicalize().unwrap().join("work"));
        std::fs::create_dir_all(work.join("old/.git")).unwrap();
        let dir = d.sessions_dir().join(id.as_str());
        std::fs::create_dir(&dir).unwrap();
        crate::workspace::remember(&dir, &launcher::fs_compile::Snapshot::take(&work)).unwrap();
        std::fs::create_dir_all(work.join("new/.git/hooks")).unwrap();
        assert_eq!(sweep_all(&d).sessions, 1);
        assert!(work.join("old/.git").exists());
        // macOS refuses the creation itself, so there it is the user's.
        assert_eq!(work.join("new/.git").exists(), cfg!(target_os = "macos"));
    }

    #[test]
    fn the_message_never_claims_more_than_the_sweep_found() {
        let (_t, d) = dirs();
        let m = lost_connection(&d, Some(audit::SessionId::new().as_str()));
        assert!(!m.contains("the session was stopped"), "{m}");
        assert!(lost_connection(&d, None).contains("before the session started"));
    }
}
