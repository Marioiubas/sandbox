//! The fleet's revocation list on this host (`broker.revocations/v1`,
//! ADR-086), and which editions of it and of managed governance the host has
//! had.
//!
//! Device management writes `revocations.json` beside `governance.json`, and
//! it is trusted for the same reason (ADR-066): only root can write it. Every
//! session start reads it, and while anything runs it is read once a second.
//! A new list is on the audit record before it is in force (I9), and from
//! then on it ends what it names. The audit record is also what remembers the
//! editions, so an older file is refused after a restart too.
//!
//! A list that cannot be used (not trusted, not readable, older than one the
//! host has had, or no longer valid) starts nothing and grants no approval.
//! It ends nothing either: what runs is bound by the last list that was in
//! force, or one half-written file would stop a whole fleet's work.

use crate::exec::Refusal;
use crate::governance::{dir, expected_owner, read_managed};
use crate::revocation::{Made, note, on_record, revoking};
use crate::session::Daemon;
use audit::{AuditEvent, EventKind, Recorder, SqliteRecorder};
use execspec::FailureReason;
use policy::fleet::{List, MAX_BYTES, Target, current, follows};
use policy::governance::Governance;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const FILE: &str = "revocations.json";

/// How often the list is read while anything runs.
pub const POLL: Duration = Duration::from_secs(1);

/// By file and issuer: the newest edition's serial and digest.
type Editions = BTreeMap<(String, String), (u64, String)>;

#[derive(Default)]
struct Known {
    /// As the audit record has them; read from there once.
    newest: Option<Editions>,
    /// The list in force.
    list: Option<Arc<List>>,
    /// The digest of a list that could not be recorded.
    unrecorded: Option<String>,
}

/// What a daemon knows of the fleet's files. Its lock is taken before that of
/// [`crate::revocation`], never by who holds that one.
#[derive(Default)]
pub struct Fleet(Mutex<Known>);

impl Fleet {
    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// The list as it is on disk, trusted for where it is.
pub fn read() -> Result<Option<List>, String> {
    read_from(&dir(), expected_owner())
}

fn read_from(dir: &std::path::Path, uid: u32) -> Result<Option<List>, String> {
    let bytes = read_managed(dir, uid, FILE, MAX_BYTES).map_err(|e| format!("not trusted: {e}"))?;
    bytes.map(|b| List::parse(&b)).transpose()
}

impl Known {
    fn newest(&mut self, rec: &SqliteRecorder) -> Result<&mut Editions, String> {
        if self.newest.is_none() {
            let mut all = Editions::new();
            for row in on_record(rec, EventKind::FleetEdition)? {
                let d = &row.event.detail;
                let text = |k: &str| d.get(k).and_then(|v| v.as_str()).map(str::to_string);
                let (Some(file), Some(issuer), Some(digest), Some(serial)) =
                    (text("file"), text("issuer"), text("digest"), d.get("serial").and_then(|v| v.as_u64()))
                else {
                    return Err(format!("audit row {} is an edition this version cannot read", row.seq));
                };
                all.insert((file, issuer), (serial, digest));
            }
            self.newest = Some(all);
        }
        Ok(self.newest.as_mut().expect("just read"))
    }

    /// Whether this edition of `file` is one the host has not had. One that
    /// is older, or another with the same serial, is an error.
    fn is_new(&mut self, rec: &SqliteRecorder, file: &str, l: &Edition) -> Result<bool, String> {
        let key = (file.to_string(), l.issuer.to_string());
        let seen = self.newest(rec)?.get(&key).map(|(s, d)| (*s, d.as_str()));
        follows(seen, l.serial, l.digest)
    }

    /// Put it on the audit record, and so in what is known.
    fn record(&mut self, rec: &SqliteRecorder, file: &str, l: &Edition) -> Result<(), String> {
        let ev = AuditEvent::new(EventKind::FleetEdition)
            .detail("file", file)
            .detail("issuer", l.issuer)
            .detail("serial", l.serial)
            .detail("digest", l.digest)
            .detail("valid_until", l.valid_until)
            .detail("entries", l.entries);
        rec.append(&ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
        self.newest(rec)?.insert((file.into(), l.issuer.into()), (l.serial, l.digest.into()));
        Ok(())
    }
}

struct Edition<'a> {
    issuer: &'a str,
    serial: u64,
    digest: &'a str,
    valid_until: Option<i64>,
    /// Of a list.
    entries: Option<usize>,
}

/// Read the list and put it in force if it is a new one: from here on it ends
/// what it names, whatever becomes of the file.
pub fn refresh(d: &Daemon) -> Result<Option<Arc<List>>, String> {
    refresh_with(d, read)
}

pub(crate) fn refresh_with(
    d: &Daemon,
    read: impl FnOnce() -> Result<Option<List>, String>,
) -> Result<Option<Arc<List>>, String> {
    let mut known = d.fleet.known();
    // Under the lock: two that read at the same time see the same order.
    let Some(l) = read()? else {
        known.list = None;
        return Ok(None);
    };
    let edition = Edition {
        issuer: &l.file.issuer,
        serial: l.file.serial,
        digest: &l.digest,
        valid_until: l.file.valid_until,
        entries: Some(l.file.revoked.len()),
    };
    let new = known.is_new(&d.recorder, "revocations", &edition)?;
    if let Some(same) = known.list.as_ref().filter(|k| k.digest == l.digest) {
        return Ok(Some(same.clone()));
    }
    // One step to whoever decides a result or a grant (ADR-076).
    let gate = revoking();
    let recorded = if new { known.record(&d.recorder, "revocations", &edition) } else { Ok(()) };
    let l = Arc::new(l);
    let told = match &recorded {
        Ok(()) => {
            note(&d.dirs, Made::Fleet(l.clone()));
            (known.list, known.unrecorded) = (Some(l.clone()), None);
            true
        }
        // What it names ends all the same (ADR-077), once.
        Err(_) if known.unrecorded.as_ref() != Some(&l.digest) => {
            note(&d.dirs, Made::FleetStopped(l.clone()));
            known.unrecorded = Some(l.digest.clone());
            true
        }
        Err(_) => false,
    };
    drop(gate);
    if told {
        d.enforcer.wake();
        d.revocations.send_modify(|n| *n += 1);
    }
    recorded.map(|()| Some(l))
}

/// Managed governance with a serial: not older than what the host has had of
/// this issuer, and on the audit record the first time.
pub fn governance(d: &Daemon, g: &Governance) -> Result<(), String> {
    let Some(serial) = g.file.serial else { return Ok(()) };
    let e =
        Edition { issuer: &g.file.issuer, serial, digest: &g.digest, valid_until: g.file.valid_until, entries: None };
    let mut known = d.fleet.known();
    if known.is_new(&d.recorder, "governance", &e)? {
        known.record(&d.recorder, "governance", &e)?;
    }
    Ok(())
}

/// Whether `t` may start now. `required`: governance asks for a list. Returns
/// the list it was held against.
pub fn admit(d: &Daemon, required: bool, t: &Target) -> Result<Option<Arc<List>>, Refusal> {
    judge(refresh(d), required, t, crate::exec::now())
}

fn judge(
    list: Result<Option<Arc<List>>, String>,
    required: bool,
    t: &Target,
    now: i64,
) -> Result<Option<Arc<List>>, Refusal> {
    let refused = |m: String| Refusal::new(FailureReason::LaunchRefused, format!("the fleet's revocation list: {m}"));
    let Some(l) = list.map_err(refused)? else {
        return match required {
            true => Err(refused(format!("managed governance requires one and {FILE} is missing"))),
            false => Ok(None),
        };
    };
    if l.covers(t) {
        let m = format!("revoked by the fleet's revocation list {}", l.name());
        return Err(Refusal::new(FailureReason::Revoked, m));
    }
    current(l.file.valid_until, now).map_err(refused)?;
    Ok(Some(l))
}

/// The same for a `broker exec` request, as far as it says who it is.
pub fn admit_exec(d: &Daemon, r: &execspec::ExecutionRequest) -> Result<(), Refusal> {
    let exec = Some((r.workspace_id.as_str(), r.workload_id.as_str(), r.attempt_id.as_str()));
    admit(d, false, &Target { exec, ..Default::default() }).map(|_| ())
}

/// The list on disk, for a console: whether it is there, can be trusted and
/// is still valid. Not whether the host has had a newer one: its daemon knows.
pub fn show_json() -> serde_json::Value {
    let path = dir().join(FILE);
    let usable = |l: List| current(l.file.valid_until, crate::exec::now()).map(|()| l);
    match read().and_then(|l| l.map(usable).transpose()) {
        Ok(None) => serde_json::json!({ "path": path, "present": false }),
        Ok(Some(l)) => serde_json::json!({
            "path": path, "present": true, "trusted": true, "digest": l.digest, "issuer": l.file.issuer,
            "serial": l.file.serial, "valid_until": l.file.valid_until, "entries": l.file.revoked.len(),
        }),
        Err(e) => serde_json::json!({ "path": path, "present": true, "trusted": false, "error": e }),
    }
}

/// The same as this daemon sees it, which knows what the host has had.
pub fn status_json(d: &Daemon) -> serde_json::Value {
    let mut v = show_json();
    let is = |k: &str| v[k].as_str().map(str::to_string);
    if let (Some(issuer), Some(digest), Some(serial)) = (is("issuer"), is("digest"), v["serial"].as_u64()) {
        let e = Edition { issuer: &issuer, serial, digest: &digest, valid_until: None, entries: None };
        if let Err(e) = d.fleet.known().is_new(&d.recorder, "revocations", &e) {
            (v["trusted"], v["error"]) = (false.into(), e.into());
        }
    }
    v
}

/// The list as `broker capabilities` reports it: none if it cannot be used.
pub fn report() -> Option<execspec::FleetRevocations> {
    let l = read().ok().flatten()?;
    current(l.file.valid_until, crate::exec::now()).ok()?;
    Some(execspec::FleetRevocations {
        issuer: l.file.issuer,
        serial: l.file.serial,
        digest: l.digest,
        valid_until: l.file.valid_until,
    })
}

/// Read the list every [`POLL`] while anything runs or starts, on a thread
/// that does nothing else, for as long as the daemon is there.
pub fn follow(d: &Arc<Daemon>) -> std::io::Result<()> {
    let d = Arc::downgrade(d);
    std::thread::Builder::new().name("brokerd-fleet".into()).spawn(move || {
        let mut said = None;
        while let Some(d) = d.upgrade() {
            if d.busy_sessions() > 0 {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| refresh(&d)));
                let wrong = r.unwrap_or_else(|_| Err("reading it panicked".into())).err();
                if let Some(e) = wrong.as_ref().filter(|_| wrong != said) {
                    eprintln!("brokerd: the fleet's revocation list: {e}; what runs is bound by the last one in force");
                }
                said = wrong;
            }
            drop(d);
            std::thread::sleep(POLL);
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests;
