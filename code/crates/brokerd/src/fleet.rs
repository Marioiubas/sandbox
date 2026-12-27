//! The fleet's revocation list on this host (`broker.revocations/v1`,
//! ADR-086), and which editions of it and of managed governance the host has
//! had.
//!
//! Device management writes `revocations.json` beside `governance.json`, and
//! it is trusted for the same reason (ADR-066): only root can write it. Every
//! session start reads it, and the daemon reads it once a second.
//! A new list is on the audit record before it is in force (I9), and from
//! then on it ends what it names. The audit record is also what remembers the
//! editions, so an older file is refused after a restart too.
//!
//! A list that cannot be used (not trusted, not readable, older than one the
//! host has had, or no longer valid) starts nothing and grants no approval.
//! It ends nothing either: what runs is bound by the last list that was in
//! force, or one half-written file would stop a whole fleet's work.

use crate::governance::{dir, expected_owner, read_managed};
use crate::refusal::Refusal;
use crate::revocation::{Made, note, on_record, revoking};
use crate::session::Daemon;
use audit::{AuditEvent, EventKind, Recorder, SqliteRecorder};
use execspec::FailureReason;
use policy::fleet::{List, MAX_BYTES, Target, current, follows};
use policy::governance::Governance;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

pub const FILE: &str = "revocations.json";

/// How often the managed files are read.
pub const POLL: Duration = Duration::from_secs(1);

/// The newest editions this host has had, from the audit record.
#[derive(Clone, Default)]
struct Editions {
    /// By file and issuer: serial and digest.
    newest: BTreeMap<(String, String), (u64, String)>,
    /// The issuer of the list that is there, as the last row about it says.
    listed: Option<String>,
}

/// The list this daemon has in force.
#[derive(Default)]
struct InForce {
    list: Option<Arc<List>>,
    /// The digest of one that could not be recorded.
    unrecorded: Option<String>,
}

/// What came of the last look at the list.
#[derive(Clone, Default)]
struct Seen {
    list: Option<Arc<List>>,
    error: Option<String>,
}

/// What a daemon knows of the fleet's files.
#[derive(Default)]
pub struct Fleet {
    /// Held while a file is read and its edition recorded, so all see the
    /// same order. Taken before the lock of [`crate::revocation`], never by
    /// who holds that one.
    turn: Mutex<InForce>,
    /// These two are never held across a write, so a status need not wait
    /// for the audit log. `editions` is read from there once.
    editions: Mutex<Option<Editions>>,
    seen: Mutex<Seen>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The list as it is on disk, trusted for where it is.
pub fn read() -> Result<Option<List>, String> {
    read_from(&dir(), expected_owner())
}

fn read_from(dir: &std::path::Path, uid: u32) -> Result<Option<List>, String> {
    let bytes = read_managed(dir, uid, FILE, MAX_BYTES).map_err(|e| format!("not trusted: {e}"))?;
    bytes.map(|b| List::parse(&b)).transpose()
}

/// The rows about editions, oldest first.
fn recorded(rec: &SqliteRecorder) -> Result<Editions, String> {
    let mut all = Editions::default();
    for row in on_record(rec, EventKind::FleetEdition)? {
        let d = &row.event.detail;
        let text = |k: &str| d.get(k).and_then(|v| v.as_str()).map(str::to_string);
        let (Some(file), Some(issuer), Some(digest), Some(serial), Some(installed)) = (
            text("file"),
            text("issuer"),
            text("digest"),
            d.get("serial").and_then(|v| v.as_u64()),
            d.get("installed").and_then(|v| v.as_bool()),
        ) else {
            return Err(format!("audit row {} is an edition this version cannot read", row.seq));
        };
        if file == LIST {
            all.listed = installed.then(|| issuer.clone());
        }
        all.newest.insert((file, issuer), (serial, digest));
    }
    Ok(all)
}

impl Fleet {
    fn editions(&self, rec: &SqliteRecorder) -> Result<Editions, String> {
        let mut e = lock(&self.editions);
        if e.is_none() {
            *e = Some(recorded(rec)?);
        }
        Ok(e.clone().expect("just read"))
    }

    /// Put it on the audit record, and so in what is known.
    fn record(&self, rec: &SqliteRecorder, l: &Edition, installed: bool) -> Result<(), String> {
        let ev = AuditEvent::new(EventKind::FleetEdition)
            .detail("file", l.file)
            .detail("installed", installed)
            .detail("issuer", l.issuer)
            .detail("serial", l.serial)
            .detail("digest", l.digest)
            .detail("valid_until", l.valid_until)
            .detail("entries", l.entries);
        rec.append(&ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
        if let Some(e) = lock(&self.editions).as_mut() {
            e.newest.insert((l.file.into(), l.issuer.into()), (l.serial, l.digest.into()));
            if l.file == LIST {
                e.listed = installed.then(|| l.issuer.to_string());
            }
        }
        Ok(())
    }
}

impl Editions {
    /// Whether this edition is one the host has not had. One that is older,
    /// or another with the same serial, is an error.
    fn is_new(&self, l: &Edition) -> Result<bool, String> {
        let seen = self.newest.get(&(l.file.to_string(), l.issuer.to_string()));
        follows(seen.map(|(s, d)| (*s, d.as_str())), l.serial, l.digest)
    }
}

const LIST: &str = "revocations";
const GOVERNANCE: &str = "governance";

struct Edition<'a> {
    /// [`LIST`] or [`GOVERNANCE`].
    file: &'a str,
    issuer: &'a str,
    serial: u64,
    digest: &'a str,
    valid_until: Option<i64>,
    /// Of a list.
    entries: Option<usize>,
}

impl<'a> Edition<'a> {
    fn of(l: &'a List) -> Self {
        Edition {
            file: LIST,
            issuer: &l.file.issuer,
            serial: l.file.serial,
            digest: &l.digest,
            valid_until: l.file.valid_until,
            entries: Some(l.file.revoked.len()),
        }
    }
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
    let mut turn = lock(&d.fleet.turn);
    let r = read().and_then(|l| put_in_force(d, &mut turn, l));
    let list = r.as_ref().ok().cloned().flatten();
    *lock(&d.fleet.seen) = Seen { list, error: r.as_ref().err().cloned() };
    r
}

fn put_in_force(d: &Daemon, now: &mut InForce, l: Option<List>) -> Result<Option<Arc<List>>, String> {
    let known = d.fleet.editions(&d.recorder)?;
    let Some(l) = l else {
        // That it is gone allows what it named, so it is on record first (I9).
        if let Some(issuer) = &known.listed
            && let Some((serial, digest)) = known.newest.get(&(LIST.to_string(), issuer.clone()))
        {
            let e = Edition { file: LIST, issuer, serial: *serial, digest, valid_until: None, entries: None };
            d.fleet.record(&d.recorder, &e, false)?;
        }
        (now.list, now.unrecorded) = (None, None);
        return Ok(None);
    };
    let edition = Edition::of(&l);
    let new = known.is_new(&edition)?;
    // One that came too late is like none: it ends nothing.
    current(l.file.valid_until, crate::clock::now())?;
    if let Some(same) = now.list.clone().filter(|k| k.digest == l.digest) {
        now.unrecorded = None;
        return Ok(Some(same));
    }
    let added = l.added(now.list.as_deref());
    let names_more = !added.is_empty();
    // One step to whoever decides a result or a grant (ADR-076).
    let gate = revoking();
    let recorded = if new || known.listed.as_ref() != Some(&l.file.issuer) {
        d.fleet.record(&d.recorder, &edition, true)
    } else {
        Ok(())
    };
    let l = Arc::new(l);
    let told = match &recorded {
        Ok(()) => {
            (now.list, now.unrecorded) = (Some(l.clone()), None);
            Some(Made::Fleet(added))
        }
        // What it names ends all the same (ADR-077), once.
        Err(_) if now.unrecorded.as_ref() != Some(&l.digest) => {
            now.unrecorded = Some(l.digest.clone());
            Some(Made::FleetStopped(added))
        }
        Err(_) => None,
    };
    // An edition that names nothing more ends nothing.
    let told = told.filter(|_| names_more);
    let tell = told.is_some();
    if let Some(m) = told {
        note(&d.dirs, m);
    }
    drop(gate);
    if tell {
        d.enforcer.wake();
        d.revocations.send_modify(|n| *n += 1);
    }
    recorded.map(|()| Some(l))
}

/// Managed governance as it may be used now: trusted, valid, not older than
/// what this host has had of its issuer, and on the audit record the first
/// time. Whoever starts something or grants something asks here.
pub fn governance(d: &Daemon) -> Result<Option<Governance>, String> {
    governance_with(d, crate::governance::load)
}

fn governance_with(
    d: &Daemon,
    load: impl FnOnce() -> Result<Option<Governance>, String>,
) -> Result<Option<Governance>, String> {
    let _turn = lock(&d.fleet.turn);
    let Some(g) = load()? else { return Ok(None) };
    if check_governance(&d.fleet.editions(&d.recorder)?, &g)? {
        let serial = g.file.serial.expect("a new edition has one");
        let (issuer, digest, valid_until) = (&g.file.issuer, &g.digest, g.file.valid_until);
        let e = Edition { file: GOVERNANCE, issuer, serial, digest, valid_until, entries: None };
        d.fleet.record(&d.recorder, &e, true)?;
    }
    Ok(Some(g))
}

/// Whether `g` is an edition the host has not had.
fn check_governance(known: &Editions, g: &Governance) -> Result<bool, String> {
    let issuer = &g.file.issuer;
    let Some(serial) = g.file.serial else {
        // From before its issuer counted them, so older.
        return match known.newest.get(&(GOVERNANCE.to_string(), issuer.clone())) {
            Some((s, _)) => Err(format!("it has no serial, and this host has already had serial {s} of {issuer}")),
            None => Ok(false),
        };
    };
    known.is_new(&Edition { file: GOVERNANCE, issuer, serial, digest: &g.digest, valid_until: None, entries: None })
}

/// The digest of the governance in force: none if a start would refuse it.
/// Records nothing.
fn governance_digest(d: &Daemon) -> Option<String> {
    let g = crate::governance::load().ok()??;
    let known = lock(&d.fleet.editions).clone().unwrap_or_default();
    check_governance(&known, &g).ok().map(|_| g.digest)
}

/// Whether `t` may start now. `required`: governance asks for a list. Returns
/// the list it was held against.
pub fn admit(d: &Daemon, required: bool, t: &Target) -> Result<Option<Arc<List>>, Refusal> {
    judge(refresh(d), required, t)
}

fn judge(list: Result<Option<Arc<List>>, String>, required: bool, t: &Target) -> Result<Option<Arc<List>>, Refusal> {
    let refused = |m: String| Refusal::new(FailureReason::LaunchRefused, format!("the fleet's revocation list: {m}"));
    match list.map_err(refused)? {
        None if required => Err(refused(format!("managed governance requires one and {FILE} is missing"))),
        Some(l) if l.covers(t) => {
            let m = format!("revoked by the fleet's revocation list {}", l.name());
            Err(Refusal::new(FailureReason::Revoked, m))
        }
        l => Ok(l),
    }
}

/// What a session is held to when it starts: governance and the fleet's list,
/// for this request of `broker exec` and this verified user.
pub struct Start {
    pub governance: Option<Governance>,
    pub list: Option<Arc<List>>,
}

pub fn start(
    d: &Daemon,
    req: Option<&execspec::ExecutionRequest>,
    who: Option<&grant::oidc::Identity>,
) -> Result<Start, Refusal> {
    let governance =
        governance(d).map_err(|e| Refusal::new(FailureReason::LaunchRefused, format!("governance: {e}")))?;
    let target = Target {
        exec: req.map(|r| (r.workspace_id.as_str(), r.workload_id.as_str(), r.attempt_id.as_str())),
        principal: who.map(|i| (i.issuer.as_str(), i.subject.as_str())),
        governance: governance.as_ref().map(|g| g.digest.as_str()),
    };
    let required = governance.as_ref().is_some_and(|g| g.file.require.revocations);
    let list = admit(d, required, &target)?;
    Ok(Start { governance, list })
}

/// The list on disk, for a console: whether it is there, can be trusted and
/// is still valid. Not whether the host has had a newer one: its daemon knows.
pub fn show_json() -> serde_json::Value {
    let path = dir().join(FILE);
    let usable = |l: List| current(l.file.valid_until, crate::clock::now()).map(|()| l);
    match read().and_then(|l| l.map(usable).transpose()) {
        Ok(None) => serde_json::json!({ "path": path, "present": false }),
        Ok(Some(l)) => describe(&path, &l),
        Err(e) => serde_json::json!({ "path": path, "present": true, "trusted": false, "error": e }),
    }
}

fn describe(path: &std::path::Path, l: &List) -> serde_json::Value {
    serde_json::json!({
        "path": path, "present": true, "trusted": true, "digest": l.digest, "issuer": l.file.issuer,
        "serial": l.file.serial, "valid_until": l.file.valid_until, "entries": l.file.revoked.len(),
    })
}

/// The same as this daemon last saw it, which knows what the host has had.
/// From its memory: it waits for nothing.
pub fn status_json(d: &Daemon) -> serde_json::Value {
    let (seen, path) = (lock(&d.fleet.seen).clone(), dir().join(FILE));
    match (seen.error, seen.list) {
        (Some(e), _) => serde_json::json!({ "path": path, "present": true, "trusted": false, "error": e }),
        (None, None) => serde_json::json!({ "path": path, "present": false }),
        (None, Some(l)) => describe(&path, &l),
    }
}

/// What `broker capabilities` says of this host, with its managed files.
pub fn capabilities(d: &Daemon) -> execspec::Capabilities {
    execspec::Capabilities {
        governance_digest: governance_digest(d),
        fleet_revocations: report(d),
        ..crate::exec::capabilities(&d.dirs, d.backend.as_ref())
    }
}

/// The list in force as `broker capabilities` reports it: none if it cannot
/// be used.
fn report(d: &Daemon) -> Option<execspec::FleetRevocations> {
    let l = lock(&d.fleet.seen).list.clone()?;
    current(l.file.valid_until, crate::clock::now()).ok()?;
    Some(execspec::FleetRevocations {
        issuer: l.file.issuer.clone(),
        serial: l.file.serial,
        digest: l.digest.clone(),
        valid_until: l.file.valid_until,
    })
}

/// Read the list now and then every [`POLL`], on a thread that does nothing
/// else, for as long as the daemon is there.
pub fn follow(d: &Arc<Daemon>) -> std::io::Result<()> {
    let _ = refresh(d);
    let d = Arc::downgrade(d);
    std::thread::Builder::new().name("brokerd-fleet".into()).spawn(move || {
        let mut said = None;
        while let Some(d) = d.upgrade() {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| refresh(&d)));
            let wrong = r.unwrap_or_else(|_| Err("reading it panicked".into())).err();
            if let Some(e) = wrong.as_ref().filter(|_| wrong != said) {
                eprintln!("brokerd: the fleet's revocation list: {e}; what runs is bound by the last one in force");
            }
            said = wrong;
            drop(d);
            std::thread::sleep(POLL);
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests;
