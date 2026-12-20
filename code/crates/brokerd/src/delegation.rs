//! Delegated capabilities (ADR-057): the record of every capability the
//! host user issued and every narrower one handed on from it, and which
//! were revoked. It lives in the broker's state directory (outside every
//! sandbox, I5) and changes only through the control socket, so no
//! workload can issue, delegate or revoke a capability. Every change is on
//! the audit record before it takes effect (I9).

use crate::dirs::BrokerDirs;
use audit::{AuditEvent, EventKind, Recorder};
use execspec::{Attenuation, Capability};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

/// One writer at a time within the daemon.
static LOCK: Mutex<()> = Mutex::new(());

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
    store(dirs, book, now)?;
    Ok(c)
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
    let p = lookup(dirs, parent, now)?;
    let c = p.delegate(new_id(), a, now)?;
    let mut book = load(dirs)?;
    record(rec, EventKind::CapabilityDelegated, &c, serde_json::json!({ "parent": p.id }))?;
    book.capabilities.push(c.clone());
    store(dirs, book, now)?;
    Ok(c)
}

/// Revoke a capability and everything delegated from it; returns the IDs
/// revoked. Sessions running under any of them are ended by their owners.
pub fn revoke(dirs: &BrokerDirs, rec: &dyn Recorder, id: &str, by: &str, now: i64) -> Result<Vec<String>, String> {
    let _one = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let mut book = load(dirs)?;
    let c = book.capabilities.iter().find(|c| c.id == id).cloned().ok_or_else(|| format!("no capability {id}"))?;
    let ids: Vec<String> =
        book.capabilities.iter().filter(|x| x.id == id || x.chain.contains(&c.id)).map(|x| x.id.clone()).collect();
    record(rec, EventKind::CapabilityRevoked, &c, serde_json::json!({ "revoked": ids, "by": by }))?;
    for i in &ids {
        if !book.revoked.contains(i) {
            book.revoked.push(i.clone());
        }
    }
    store(dirs, book, now)?;
    Ok(ids)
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
            let ids = revoke(&d.dirs, rec, &id("capability")?, &user, now)?;
            // Sessions under any of them end now (they check on this signal).
            d.revocations.send_modify(|n| *n += 1);
            Ok(serde_json::json!({ "revoked": ids }))
        }
        _ => list(&d.dirs, now),
    }
}

#[cfg(test)]
mod tests;
