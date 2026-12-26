//! Delegated capabilities (ADR-057): the record of every capability the
//! host user issued and every narrower one handed on from it, and which
//! were revoked. It lives in the broker's state directory (outside every
//! sandbox, I5) and changes only through the control socket, so no
//! workload can issue, delegate or revoke a capability. Every change is on
//! the audit record before it takes effect (I9). A revocation on record is
//! in force though the file could not be replaced, and a capability on
//! record as issued that is not stored cannot be used and is recorded as
//! revoked (ADR-076; [`recover`] does both after a crash).

use crate::dirs::BrokerDirs;
use crate::revocation::{Made, note, on_record};
use crate::state_file::Unfiled;
use audit::{AuditEvent, EventKind, Recorder, SqliteRecorder};
use execspec::{Attenuation, Capability};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

/// One writer of the file at a time within the daemon. Taken before the gate of
/// [`crate::revocation`], never while holding it.
static LOCK: Mutex<()> = Mutex::new(());

/// Revoked IDs on the audit record that the file does not have yet.
static UNFILED: Unfiled<String> = Unfiled::new();

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    capabilities: Vec<Capability>,
    /// Revoked IDs still within their validity (expired ones are dropped).
    revoked: Vec<String>,
}

fn path(dirs: &BrokerDirs) -> PathBuf {
    dirs.state_dir.join("capabilities.json")
}

fn load(dirs: &BrokerDirs) -> Result<Book, String> {
    // Before the file: an ID on its way from here to there is in one of them.
    let unfiled = UNFILED.of(&path(dirs));
    let mut book = read(dirs)?;
    for id in unfiled {
        if !book.revoked.contains(&id) {
            book.revoked.push(id);
        }
    }
    Ok(book)
}

fn read(dirs: &BrokerDirs) -> Result<Book, String> {
    use std::os::unix::fs::MetadataExt;
    let p = path(dirs);
    let m = match std::fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Book::default()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    // Fail closed on a record anyone else could have written.
    if !m.is_file() || m.uid() != nix::unistd::getuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private file of this user", p.display()));
    }
    let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))
}

fn store(dirs: &BrokerDirs, mut book: Book, now: i64) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let live: Vec<String> = book.capabilities.iter().filter(|c| c.not_after > now).map(|c| c.id.clone()).collect();
    book.capabilities.retain(|c| c.not_after > now);
    book.revoked.retain(|id| live.contains(id));
    let p = path(dirs);
    let tmp = p.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(&serde_json::to_vec_pretty(&book).expect("serialises")).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

fn new_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 26];
    getrandom::fill(&mut b).expect("the OS random source");
    format!("cap-{}", b.iter().map(|x| ALPHABET[(*x as usize) % ALPHABET.len()] as char).collect::<String>())
}

impl Book {
    /// Revoked itself, or delegated from a revoked one.
    fn is_revoked(&self, c: &Capability) -> bool {
        self.revoked.contains(&c.id) || c.chain.iter().any(|a| self.revoked.contains(a))
    }
}

/// A capability usable now: known, not revoked (nor any ancestor), valid.
pub fn lookup(dirs: &BrokerDirs, id: &str, now: i64) -> Result<Capability, String> {
    let book = load(dirs)?;
    let c = book.capabilities.iter().find(|c| c.id == id).ok_or_else(|| format!("no capability {id}"))?;
    if book.is_revoked(c) {
        return Err(format!("{id} was revoked"));
    }
    c.valid_at(now)?;
    Ok(c.clone())
}

/// Whether any of `ids` (a session's capability and its ancestors) was
/// revoked.
pub fn any_revoked(dirs: &BrokerDirs, ids: &[String]) -> bool {
    match load(dirs) {
        Ok(b) => ids.iter().any(|id| b.revoked.contains(id)),
        // An unreadable record cannot vouch for a capability: fail closed.
        Err(_) => true,
    }
}

/// The grants an attenuation names must exist in the host policy.
fn check_against_policy(policy: &policy::PolicyFile, a: &Attenuation) -> Result<(), String> {
    for id in &a.network {
        if !policy.egress.iter().any(|e| e.id.as_deref() == Some(id.as_str())) {
            return Err(format!("no egress entry with id {id:?} in broker.toml"));
        }
    }
    for m in &a.mcp_servers {
        if !policy.mcp.contains_key(m) {
            return Err(format!("no pinned MCP server {m:?}"));
        }
    }
    for c in &a.credentials {
        let used = policy
            .egress
            .iter()
            .any(|e| e.credential.as_ref().is_some_and(|cr| cr.id.as_deref().or(e.id.as_deref()) == Some(c.as_str())));
        if !used {
            return Err(format!("credential {c:?} is not used by any egress entry"));
        }
    }
    Ok(())
}

fn record(rec: &dyn Recorder, kind: EventKind, c: &Capability, extra: serde_json::Value) -> Result<(), String> {
    let mut ev = AuditEvent::new(kind)
        .detail("capability", c.id.as_str())
        .detail("principal", c.principal.as_str())
        .detail("issuer", c.issuer.as_str())
        .detail("chain", c.chain.clone())
        .detail("network", c.network.clone())
        .detail("mcp_servers", c.mcp_servers.clone())
        .detail("credentials", c.credentials.clone())
        .detail("limits", serde_json::to_value(&c.limits).unwrap_or_default())
        .detail("delegable", c.delegable)
        .detail("not_after", c.not_after)
        .detail("policy_digest", c.policy_digest.as_str());
    if let serde_json::Value::Object(m) = extra {
        for (k, v) in m {
            ev = ev.detail(&k, v);
        }
    }
    rec.append(&ev).map(|_| ()).map_err(|e| format!("audit log unavailable: {e:#}"))
}

const NOT_STORED: &str = "it is not in the broker's store, so it cannot be used";

/// Store `book`, which has the new capability `c`. If that fails, no one can
/// use `c`, and the audit record, which has it as issued, says so.
fn keep(dirs: &BrokerDirs, rec: &dyn Recorder, book: Book, c: Capability, now: i64) -> Result<Capability, String> {
    match store(dirs, book, now) {
        Ok(()) => Ok(c),
        Err(e) => {
            let why = serde_json::json!({ "revoked": [c.id], "by": "brokerd", "cause": NOT_STORED });
            record(rec, EventKind::CapabilityRevoked, &c, why)?;
            Err(e)
        }
    }
}

/// At start, before anything is admitted: what the audit record says of
/// capabilities holds, though a daemon died before it was in the file.
/// Returns how many revocations the file did not have.
pub fn recover(dirs: &BrokerDirs, rec: &SqliteRecorder, now: i64) -> Result<usize, String> {
    let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let _revoking = crate::revocation::revoking();
    let text = |e: &AuditEvent| e.detail.get("capability").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let mut revoked: Vec<String> = Vec::new();
    for row in on_record(rec, EventKind::CapabilityRevoked)? {
        let ids = row.event.detail.get("revoked").cloned();
        let ids: Vec<String> = ids
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| format!("audit row {} is a revocation this version cannot read", row.seq))?;
        revoked.extend(ids);
    }
    let mut book = match load(dirs) {
        Ok(b) => b,
        // While the file is unreadable no capability is usable, and what is
        // on record as revoked stays so once it can be read.
        Err(e) => {
            UNFILED.hold(&path(dirs), revoked);
            UNFILED.settle(&path(dirs), Err(e), 0);
            return Ok(0);
        }
    };
    for kind in [EventKind::CapabilityIssued, EventKind::CapabilityDelegated] {
        for row in on_record(rec, kind)? {
            let id = text(&row.event);
            let live = row.event.detail.get("not_after").and_then(|n| n.as_i64()).is_some_and(|n| n > now);
            if live && !revoked.contains(&id) && !book.capabilities.iter().any(|c| c.id == id) {
                let mut ev = AuditEvent::new(EventKind::CapabilityRevoked);
                ev.detail = row.event.detail.clone();
                let ev = ev.detail("revoked", vec![id]).detail("by", "brokerd").detail("cause", NOT_STORED);
                rec.append(&ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
            }
        }
    }
    revoked.retain(|id| !book.revoked.contains(id) && book.capabilities.iter().any(|c| c.id == *id));
    if !revoked.is_empty() {
        book.revoked.extend(revoked.iter().cloned());
        UNFILED.hold(&path(dirs), revoked.clone());
        UNFILED.settle(&path(dirs), store(dirs, book, now), UNFILED.of(&path(dirs)).len());
    }
    Ok(revoked.len())
}

/// The host user issues a root capability, bounded by the host policy in
/// force now.
pub fn issue(
    dirs: &BrokerDirs,
    rec: &dyn Recorder,
    issuer: &str,
    a: &Attenuation,
    now: i64,
) -> Result<Capability, String> {
    let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (bytes, policy) = crate::exec::host_policy(dirs).map_err(|r| r.message)?;
    check_against_policy(&policy, a)?;
    let c = Capability::root(new_id(), issuer, a, &execspec::policy_digest(&bytes), now)?;
    let mut book = load(dirs)?;
    record(rec, EventKind::CapabilityIssued, &c, serde_json::json!({}))?;
    book.capabilities.push(c.clone());
    keep(dirs, rec, book, c, now)
}

/// A holder hands on a narrower capability (never a wider one).
pub fn delegate(
    dirs: &BrokerDirs,
    rec: &dyn Recorder,
    parent: &str,
    a: &Attenuation,
    now: i64,
) -> Result<Capability, String> {
    let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // Its parent is not revoked between the check and the row. A revocation
    // after it covers the new one too: its chain names its ancestors.
    let gate = crate::revocation::deciding();
    let p = lookup(dirs, parent, now)?;
    let c = p.delegate(new_id(), a, now)?;
    let mut book = load(dirs)?;
    record(rec, EventKind::CapabilityDelegated, &c, serde_json::json!({ "parent": p.id }))?;
    drop(gate);
    book.capabilities.push(c.clone());
    keep(dirs, rec, book, c, now)
}

/// Revoke a capability and everything delegated from it; returns the IDs
/// revoked. An error means that it is not on record and no later start is
/// refused; once on record it holds. If the audit log cannot be written, what
/// runs under any of them is stopped all the same (ADR-077).
pub fn revoke(dirs: &BrokerDirs, rec: &dyn Recorder, id: &str, by: &str, now: i64) -> Result<Vec<String>, String> {
    // Not `LOCK`: whoever has it may be waiting for the disk (ADR-088).
    let gate = crate::revocation::revoking();
    let book = load(dirs)?;
    let c = book.capabilities.iter().find(|c| c.id == id).cloned().ok_or_else(|| format!("no capability {id}"))?;
    let ids: Vec<String> =
        book.capabilities.iter().filter(|x| x.id == id || x.chain.contains(&c.id)).map(|x| x.id.clone()).collect();
    if let Err(e) = record(rec, EventKind::CapabilityRevoked, &c, serde_json::json!({ "revoked": ids, "by": by })) {
        eprintln!("brokerd: a capability's revocation could not be recorded ({e}); stopping what runs under it");
        note(dirs, Made::StoppedCapabilities(ids));
        return Err(format!("{e}; {}", crate::revocation::NOT_RECORDED));
    }
    // In force from its row on, as in `revocation::revoke` (ADR-088).
    UNFILED.hold(&path(dirs), ids.clone());
    note(dirs, Made::Capabilities(ids.clone()));
    drop(gate);
    {
        let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(test)]
        crate::revocation::before_file();
        let n = UNFILED.of(&path(dirs)).len();
        UNFILED.settle(&path(dirs), load(dirs).and_then(|book| store(dirs, book, now)), n);
    }
    Ok(ids)
}

/// Tests only: what this process holds for `dirs` is gone, as after a crash.
#[cfg(test)]
pub(crate) fn forget(dirs: &BrokerDirs) {
    UNFILED.forget(&path(dirs));
}

/// Every capability on record, with whether it is revoked.
pub fn list(dirs: &BrokerDirs, now: i64) -> Result<serde_json::Value, String> {
    let book = load(dirs)?;
    Ok(book
        .capabilities
        .iter()
        .filter(|c| c.not_after > now)
        .map(|c| {
            let mut v = serde_json::to_value(c).expect("serialises");
            v["revoked"] = book.is_revoked(c).into();
            v
        })
        .collect())
}

/// The control-socket methods. The caller is the host user (the socket
/// admits no one else and no sandbox reaches it): it is the authenticated
/// issuer of every root, and it delegates and revokes on holders' behalf.
pub fn rpc(d: &crate::session::Daemon, method: &str, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let now = crate::exec::now();
    let rec = d.recorder.as_ref();
    let att = || -> Result<Attenuation, String> {
        serde_json::from_value(params.get("attenuation").cloned().unwrap_or_default())
            .map_err(|e| format!("attenuation: {e}"))
    };
    let id = |k: &str| params.get(k).and_then(|v| v.as_str()).map(str::to_string).ok_or(format!("{k} is required"));
    let user = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    match method {
        "capability.issue" => Ok(serde_json::to_value(issue(&d.dirs, rec, &user, &att()?, now)?).expect("serialises")),
        "capability.delegate" => {
            Ok(serde_json::to_value(delegate(&d.dirs, rec, &id("parent")?, &att()?, now)?).expect("serialises"))
        }
        "capability.revoke" => {
            let ids = revoke(&d.dirs, rec, &id("capability")?, &user, now);
            crate::revocation::tell(d, &ids);
            Ok(serde_json::json!({ "revoked": ids? }))
        }
        _ => list(&d.dirs, now),
    }
}

#[cfg(test)]
mod tests;
