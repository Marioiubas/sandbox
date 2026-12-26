//! Scoped session revocation (ADR-061): an operator (through a console
//! such as IntelligenceOS, which decides who may) ends one session, or
//! every session of a scheduler workload or attempt, and keeps that
//! attempt from starting again until the revocation expires. A stale
//! scheduler lease that retries a revoked attempt is refused.
//!
//! The record lives in the broker's state directory (outside every
//! sandbox, I5) and changes only through the control socket, which admits
//! only the host user. Each revocation is on the audit record before it
//! takes effect (I9), and what is on the audit record is in force (ADR-076):
//! the file only saves reading the log each time. Until it is replaced, and
//! if it cannot be, the revocation is held in memory, and a daemon that
//! starts adds what its log holds and the file does not ([`recover`]). An
//! unreadable file revokes everything it could have named: fail closed.

use crate::dirs::BrokerDirs;
use crate::state_file::Unfiled;
use audit::{AuditEvent, EventKind, Recorder, SqliteRecorder};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Instant;

mod gate;
mod watch;
#[cfg(test)]
pub(crate) use gate::AFTER_GATE;
pub use gate::{deciding, revoking};
use watch::Term;
pub(crate) use watch::{Made, note};
pub use watch::{Watch, watch};

static UNFILED: Unfiled<Entry> = Unfiled::new();

/// Expired revocations kept in the file, newest first. They are dropped by
/// number and not by age, so a clock that ran ahead for a while has not
/// lifted a revocation once it is set right (ADR-076). Past that number the
/// oldest are only on the audit record, until the next start reads it.
const KEEP_EXPIRED: usize = 1024;

/// How long a revocation keeps its scope from starting again by default,
/// and at most.
pub const DEFAULT_SECS: i64 = 24 * 3600;
pub const MAX_SECS: i64 = 30 * 24 * 3600;

/// What a revocation names. A workload scope names its workspace too, so
/// two tenants' workload ids never collide.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "kind")]
pub enum Scope {
    Session { session_id: String },
    Workload { workspace_id: String, workload_id: String, attempt_id: Option<String> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    scope: Scope,
    at: i64,
    not_after: i64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    revoked: Vec<Entry>,
}

/// What a running or starting session is, for matching.
#[derive(Clone, Debug, Default)]
pub struct Subject<'a> {
    pub session_id: &'a str,
    /// `(workspace_id, workload_id, attempt_id)` of a `broker exec`.
    pub exec: Option<(&'a str, &'a str, &'a str)>,
}

impl Scope {
    pub fn matches(&self, s: &Subject) -> bool {
        match self {
            Scope::Session { session_id } => session_id == s.session_id,
            Scope::Workload { workspace_id, workload_id, attempt_id } => s.exec.is_some_and(|(ws, wl, at)| {
                ws == workspace_id && wl == workload_id && attempt_id.as_deref().is_none_or(|a| a == at)
            }),
        }
    }

    /// From control-socket parameters: exactly one of `session_id`, or
    /// `workspace_id` with `workload_id` (and optionally `attempt_id`).
    pub fn from_params(p: &serde_json::Value) -> Result<Scope, String> {
        let get = |k: &str| -> Result<Option<String>, String> {
            match p.get(k) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::String(v)) if valid_id(v) => Ok(Some(v.clone())),
                Some(_) => Err(format!("{k} must be 1 to 128 characters of [A-Za-z0-9._:-]")),
            }
        };
        match (get("session_id")?, get("workspace_id")?, get("workload_id")?, get("attempt_id")?) {
            (Some(session_id), None, None, None) => Ok(Scope::Session { session_id }),
            (None, Some(workspace_id), Some(workload_id), attempt_id) => {
                Ok(Scope::Workload { workspace_id, workload_id, attempt_id })
            }
            _ => Err("name a session_id, or a workspace_id and workload_id (and optionally attempt_id)".into()),
        }
    }
}

fn valid_id(v: &str) -> bool {
    !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn path(dirs: &BrokerDirs) -> PathBuf {
    dirs.state_dir.join("session-revocations.json")
}

fn load(dirs: &BrokerDirs) -> Result<Book, String> {
    // Before the file: an entry on its way from here to there is in one of them.
    let unfiled = UNFILED.of(&path(dirs));
    with(dirs, unfiled)
}

fn with(dirs: &BrokerDirs, unfiled: Vec<Entry>) -> Result<Book, String> {
    let mut book: Book = crate::state_file::load(&path(dirs))?;
    for e in unfiled {
        if !book.revoked.contains(&e) {
            book.revoked.push(e);
        }
    }
    Ok(book)
}

/// Put what [`UNFILED`] holds into the file: it is on the audit record, and
/// so in force whether or not this works. This may take as long as the disk
/// does, so nobody who holds the gate may do it or wait for it (ADR-088).
fn file(dirs: &BrokerDirs, now: i64) {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let unfiled = UNFILED.of(&path(dirs));
    let n = unfiled.len();
    if n > 0 {
        let stored = with(dirs, unfiled).and_then(|book| store(dirs, book, now));
        UNFILED.settle(&path(dirs), stored, n);
    }
}

fn store(dirs: &BrokerDirs, mut book: Book, now: i64) -> Result<(), String> {
    let expired = book.revoked.iter().filter(|e| e.not_after <= now).count();
    let mut drop = expired.saturating_sub(KEEP_EXPIRED);
    book.revoked.retain(|e| {
        let oldest = e.not_after <= now && drop > 0;
        drop -= usize::from(oldest);
        !oldest
    });
    #[cfg(test)]
    before_file();
    crate::state_file::store(&path(dirs), &book)
}

/// Every row of `kind` on the audit record, oldest first.
pub(crate) fn on_record(rec: &SqliteRecorder, kind: EventKind) -> Result<Vec<audit::StoredEvent>, String> {
    rec.all_of(kind).map_err(|e| format!("audit log: {e:#}"))
}

/// At start, before anything is admitted: whatever this host's audit record
/// revoked is in force, though a daemon died before it was in the file or
/// the file was lost. Returns how many revocations in force the file did
/// not have. What is only in the file stays revoked too.
pub fn recover(dirs: &BrokerDirs, rec: &SqliteRecorder, now: i64) -> Result<usize, String> {
    let _revoking = revoking();
    let file = load(dirs);
    let mut rest = file.as_ref().map(|b| b.revoked.clone()).unwrap_or_default();
    // In the log's order, so that the oldest are dropped first.
    let (mut book, mut missing) = (Book::default(), Vec::new());
    for row in on_record(rec, EventKind::SessionRevoked)? {
        let d = &row.event.detail;
        let scope = d.get("scope").cloned().and_then(|s| serde_json::from_value::<Scope>(s).ok());
        let not_after = d.get("not_after").and_then(|n| n.as_i64());
        let (Some(scope), Some(not_after)) = (scope, not_after) else {
            return Err(format!("audit row {} is a revocation this version cannot read", row.seq));
        };
        match rest.iter().position(|e| e.scope == scope && e.not_after == not_after) {
            Some(i) => book.revoked.push(rest.remove(i)),
            None => {
                let e = Entry { scope, at: now, not_after };
                book.revoked.push(e.clone());
                missing.push(e);
            }
        }
    }
    book.revoked.append(&mut rest);
    let n = missing.iter().filter(|e| e.not_after > now).count();
    let (p, held) = (path(dirs), missing.len());
    UNFILED.hold(&p, missing);
    match file {
        Ok(_) if held == 0 => {}
        Ok(_) => UNFILED.settle(&p, store(dirs, book, now), UNFILED.of(&p).len()),
        // Everything is revoked while the file is unreadable; the log's
        // revocations hold once someone has removed it, too.
        Err(e) => UNFILED.settle(&p, Err(e), 0),
    }
    Ok(n)
}

/// For `broker doctor`: how many revocations are in force, or why the
/// record cannot be read (every `broker exec` is then refused).
pub fn status(dirs: &BrokerDirs, now: i64) -> Result<usize, String> {
    load(dirs).map(|b| b.revoked.iter().filter(|e| e.not_after > now).count())
}

/// Whether `s` is revoked now. An unreadable record cannot vouch for
/// anything: fail closed.
pub fn is_revoked(dirs: &BrokerDirs, s: &Subject, now: i64) -> bool {
    match load(dirs) {
        Ok(b) => b.revoked.iter().any(|e| e.not_after > now && e.scope.matches(s)),
        Err(_) => true,
    }
}

/// Record a revocation and put it in force. An error means that it is not on
/// record and no later start is refused; once on record it holds. If the
/// audit log cannot be written, what runs in the scope is stopped all the
/// same (ADR-077). `operator` is the console's name for the person who asked:
/// recorded as asserted, never checked here (the console authorises its
/// users; the socket admits only the host user).
pub fn revoke(
    dirs: &BrokerDirs,
    rec: &dyn Recorder,
    scope: Scope,
    operator: Option<&str>,
    by: &str,
    secs: i64,
    now: i64,
) -> Result<serde_json::Value, String> {
    if !(1..=MAX_SECS).contains(&secs) {
        return Err(format!("ttl_secs is 1 to {MAX_SECS}"));
    }
    let asked = Instant::now();
    let gate = revoking();
    load(dirs)?;
    let entry = Entry { scope, at: now, not_after: now + secs };
    let mut ev = AuditEvent::new(EventKind::SessionRevoked)
        .detail("scope", serde_json::to_value(&entry.scope).expect("serialises"))
        .detail("not_after", entry.not_after)
        .detail("by", by);
    if let Some(o) = operator {
        ev = ev.detail("operator", o).detail("operator_asserted", true);
    }
    if let Scope::Session { session_id } = &entry.scope
        && let Ok(id) = audit::SessionId::try_from(session_id.clone())
    {
        ev = ev.session(&id);
    }
    if let Err(e) = rec.append(&ev) {
        eprintln!("brokerd: a revocation could not be recorded ({e}); stopping what runs in its scope");
        note(dirs, Made::Stopped(entry.scope));
        return Err(format!("audit: {e}; {NOT_RECORDED}"));
    }
    #[cfg(test)]
    if let Some(hook) = BETWEEN_ROW_AND_FILE.take() {
        hook();
    }
    let out = serde_json::json!({ "scope": entry.scope, "not_after": entry.not_after });
    let made = || Made::Scope(entry.scope.clone(), Term { asked, not_after: entry.not_after });
    // It is in force from its row on, and the file may take a while (ADR-088):
    // what is admitted from here on reads it there, and what runs ends now.
    UNFILED.hold(&path(dirs), vec![entry.clone()]);
    note(dirs, made());
    drop(gate);
    file(dirs, now);
    // Again, for who began to watch meanwhile. Admission refuses them already,
    // unless it ran out between the two.
    note(dirs, made());
    Ok(out)
}

#[cfg(test)]
thread_local! {
    /// Tests only: runs in a revocation on this thread, between its row and
    /// its file.
    pub(crate) static BETWEEN_ROW_AND_FILE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    /// Tests only: right before the file is replaced.
    pub(crate) static BEFORE_FILE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn before_file() {
    if let Some(hook) = BEFORE_FILE.take() {
        hook();
    }
}

/// Why such a session ended, on its result and its `session.stop` row.
pub const STOPPED: &str = "stopped by a revocation that could not be recorded";

/// What a caller is told when a revocation could not be recorded.
pub const NOT_RECORDED: &str = "nothing is on record, nothing is revoked and later starts are not refused; \
     what is running in this scope on this host is being stopped";

/// Tests only: what this process holds for `dirs` is gone, as after a crash.
#[cfg(test)]
pub(crate) fn forget(dirs: &BrokerDirs) {
    UNFILED.forget(&path(dirs));
}

/// Operator names: printable, short, no control characters.
pub fn operator(p: &serde_json::Value) -> Result<Option<String>, String> {
    match p.get("operator") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(o))
            if !o.is_empty() && o.chars().count() <= 128 && !o.chars().any(char::is_control) =>
        {
            Ok(Some(o.clone()))
        }
        Some(_) => Err("operator must be 1 to 128 printable characters".into()),
    }
}

/// `session.revoke {session_id | workspace_id, workload_id[, attempt_id],
/// operator?, ttl_secs?}`. Running sessions in scope end at once.
pub fn rpc(d: &crate::session::Daemon, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let scope = Scope::from_params(params)?;
    let op = operator(params)?;
    let secs = params.get("ttl_secs").map(|v| v.as_i64().ok_or("ttl_secs must be an integer")).transpose()?;
    let user = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    let out = revoke(
        &d.dirs,
        d.recorder.as_ref(),
        scope,
        op.as_deref(),
        &user,
        secs.unwrap_or(DEFAULT_SECS),
        crate::exec::now(),
    );
    tell(d, &out);
    out
}

/// Sessions look now whether this revocation is theirs. Not after an error
/// that stopped nothing: with an unreadable file every session that looks
/// counts as revoked, and one request would end them all.
pub(crate) fn tell<T>(d: &crate::session::Daemon, out: &Result<T, String>) {
    if out.as_ref().map_or_else(|e| e.ends_with(NOT_RECORDED), |_| true) {
        d.enforcer.wake();
        d.revocations.send_modify(|n| *n += 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scopes_parse_strictly_and_match_exactly() {
        let w = Scope::from_params(&json!({"workspace_id": "ws", "workload_id": "job"})).unwrap();
        let a = Scope::from_params(&json!({"workspace_id": "ws", "workload_id": "job", "attempt_id": "a2"})).unwrap();
        let s = Scope::from_params(&json!({"session_id": "01ABC"})).unwrap();
        let exec = |ws, wl, at| Subject { session_id: "01XYZ", exec: Some((ws, wl, at)) };
        assert!(w.matches(&exec("ws", "job", "a1")) && w.matches(&exec("ws", "job", "a2")));
        assert!(!w.matches(&exec("other", "job", "a1")), "another tenant's workload of the same name");
        assert!(a.matches(&exec("ws", "job", "a2")) && !a.matches(&exec("ws", "job", "a1")));
        assert!(!w.matches(&Subject { session_id: "01XYZ", exec: None }), "an agent session has no workload");
        assert!(s.matches(&Subject { session_id: "01ABC", exec: None }) && !s.matches(&exec("ws", "job", "a1")));
        for bad in [
            json!({}),
            json!({"session_id": "01ABC", "workload_id": "job", "workspace_id": "ws"}),
            json!({"workload_id": "job"}),
            json!({"workspace_id": "ws", "attempt_id": "a"}),
            json!({"session_id": ""}),
            json!({"session_id": "a b"}),
            json!({"session_id": "x".repeat(129)}),
            json!({"session_id": 7}),
        ] {
            assert!(Scope::from_params(&bad).is_err(), "{bad}");
        }
        assert!(operator(&json!({"operator": "alice@example"})).unwrap().is_some());
        for bad in [json!({"operator": ""}), json!({"operator": "a\nb"}), json!({"operator": 3})] {
            assert!(operator(&bad).is_err(), "{bad}");
        }
    }

    /// The host's clock jumps ahead, another revocation is stored, and the
    /// clock is set right: the first is still in force (ADR-076).
    #[test]
    fn a_clock_that_ran_ahead_lifts_no_revocation() {
        let d = tempfile::tempdir().unwrap();
        let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        let rec = audit::SqliteRecorder::open(&dirs.audit_db()).unwrap();
        let of = |a: &str| Scope::Workload {
            workspace_id: "ws".into(),
            workload_id: "job".into(),
            attempt_id: Some(a.into()),
        };
        revoke(&dirs, &rec, of("a1"), None, "local:u", 50, 100).unwrap();
        revoke(&dirs, &rec, of("a2"), None, "local:u", 50, 1_000_000).unwrap();
        let a1 = Subject { session_id: "01S", exec: Some(("ws", "job", "a1")) };
        assert!(is_revoked(&dirs, &a1, 120), "dropped while the clock was ahead");
        assert!(!is_revoked(&dirs, &a1, 150), "and it still expires");
    }

    /// Who starts to watch before the file is replaced sees it, however long
    /// that takes: admission's look at the record, and the watch.
    #[test]
    fn a_watch_taken_before_the_file_is_replaced_sees_the_revocation() {
        let d = tempfile::tempdir().unwrap();
        let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        let rec = audit::SqliteRecorder::open(&dirs.audit_db()).unwrap();
        let _earlier = watch(&dirs);
        let (d2, seen) = (dirs.clone(), std::sync::Arc::new(std::sync::Mutex::new(None)));
        let s2 = seen.clone();
        BEFORE_FILE.set(Some(Box::new(move || *s2.lock().unwrap() = Some(watch(&d2)))));
        let scope = Scope::Workload { workspace_id: "ws".into(), workload_id: "job".into(), attempt_id: None };
        revoke(&dirs, &rec, scope, None, "local:u", 60, crate::exec::now()).unwrap();
        let w = seen.lock().unwrap().take().unwrap();
        assert!(w.saw(&Subject { session_id: "01S", exec: Some(("ws", "job", "a1")) }, &[]));
    }

    /// Its file may take longer than it lasts. Who began before it was asked
    /// for is ended all the same; who begins after it has run out is neither
    /// refused nor ended.
    #[test]
    fn a_revocation_that_ran_out_before_its_file_was_there_ends_nobody_later() {
        let d = tempfile::tempdir().unwrap();
        let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        let rec = audit::SqliteRecorder::open(&dirs.audit_db()).unwrap();
        let earlier = watch(&dirs);
        const JOB: Subject = Subject { session_id: "01S", exec: Some(("ws", "job", "a1")) };
        let (d2, later) = (dirs.clone(), std::sync::Arc::new(std::sync::Mutex::new(None)));
        let l2 = later.clone();
        BEFORE_FILE.set(Some(Box::new(move || {
            assert!(is_revoked(&d2, &JOB, 0), "it is on record and admits its attempt");
            std::thread::sleep(std::time::Duration::from_millis(1100));
            assert!(!is_revoked(&d2, &JOB, crate::exec::now()));
            *l2.lock().unwrap() = Some(watch(&d2));
        })));
        let scope = Scope::Workload { workspace_id: "ws".into(), workload_id: "job".into(), attempt_id: None };
        revoke(&dirs, &rec, scope, None, "local:u", 1, crate::exec::now()).unwrap();
        assert!(earlier.saw(&JOB, &[]));
        assert!(!later.lock().unwrap().take().unwrap().saw(&JOB, &[]), "it had run out");
    }

    #[test]
    fn revocations_persist_expire_and_fail_closed() {
        let d = tempfile::tempdir().unwrap();
        let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
        dirs.ensure().unwrap();
        let rec = audit::SqliteRecorder::open(&dirs.audit_db()).unwrap();
        let job = Subject { session_id: "01S", exec: Some(("ws", "job", "a1")) };
        assert!(!is_revoked(&dirs, &job, 100));
        let scope = Scope::Workload { workspace_id: "ws".into(), workload_id: "job".into(), attempt_id: None };
        let earlier = watch(&dirs);
        revoke(&dirs, &rec, scope.clone(), Some("alice"), "local:u", 50, 100).unwrap();
        assert!(earlier.saw(&job, &[]), "it began before, though the clock was set back since");
        assert!(is_revoked(&dirs, &job, 120), "until it expires");
        assert!(!is_revoked(&dirs, &job, 150), "and not after");
        assert!(revoke(&dirs, &rec, scope, None, "local:u", 0, 100).is_err());
        let evs: Vec<AuditEvent> = rec.tail(10).unwrap().into_iter().map(|r| r.event).collect();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, EventKind::SessionRevoked);
        assert_eq!(evs[0].detail["operator_asserted"], true);
        // A record anyone else could have written revokes everything.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path(&dirs), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(is_revoked(&dirs, &Subject { session_id: "01OTHER", exec: None }, 120));
    }
}
