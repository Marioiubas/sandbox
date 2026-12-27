//! Managed governance on this machine (`broker.governance/v1`, ADR-066).
//!
//! The file lives in a system path the organisation's device management
//! writes and the user cannot: `/Library/Application Support/Broker/` on
//! macOS, `/etc/broker/` on Linux. It is trusted for what its location
//! proves, nothing more: the file and its directory must be owned by root
//! and writable by nobody else, and it must be a regular file, not a link.
//! Absent: no governance. Present but untrustworthy or unparseable: every
//! session is refused and every approval declined (fail closed), since a
//! policy was intended.
//!
//! Honest limit: an administrator of this machine can replace or remove the
//! file. Governance binds agents and the user's own configuration, not the
//! machine's administrators; signed governance waits for G-CRYPTO.

use policy::governance::Governance;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const FILE: &str = "governance.json";

/// The managed directory. Debug builds (the test suites) may point it
/// elsewhere with `BROKER_GOVERNANCE_DIR`, owned by the test user; release
/// builds ignore the variable, so it cannot be used to step around
/// governance.
pub fn dir() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(d) = std::env::var_os("BROKER_GOVERNANCE_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Broker")
    } else {
        PathBuf::from("/etc/broker")
    }
}

/// The owner a managed path must have: root, or in a debug build pointed
/// elsewhere, the user running the tests.
pub(crate) fn expected_owner() -> u32 {
    #[cfg(debug_assertions)]
    if std::env::var_os("BROKER_GOVERNANCE_DIR").is_some_and(|d| !d.is_empty()) {
        return nix::unistd::geteuid().as_raw();
    }
    0
}

/// Why `path` may not be trusted as written by the owner `uid` only.
pub fn untrusted(path: &Path, uid: u32, want_dir: bool) -> Option<String> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return Some(format!("{}: {e}", path.display())),
    };
    let kind_ok = if want_dir { m.is_dir() } else { m.file_type().is_file() };
    if !kind_ok {
        let want = if want_dir { "a directory" } else { "a regular file (not a link)" };
        return Some(format!("{} is not {want}", path.display()));
    }
    if m.uid() != uid {
        return Some(format!("{} is owned by uid {}, not {uid}", path.display(), m.uid()));
    }
    if m.mode() & 0o022 != 0 {
        return Some(format!("{} is writable by group or others", path.display()));
    }
    None
}

/// What the managed location holds.
#[derive(Debug)]
pub enum State {
    Absent,
    Present(Box<Governance>),
}

/// The bytes of a managed file, `None` when there is none, or why it cannot
/// be trusted. At most one byte more than `max` is read, for the parser to
/// refuse.
pub(crate) fn read_managed(dir: &Path, uid: u32, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let file = dir.join(name);
    match std::fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", file.display())),
        Ok(_) => {}
    }
    if let Some(why) = untrusted(dir, uid, true).or_else(|| untrusted(&file, uid, false)) {
        return Err(why);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&file)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(Some(bytes))
}

/// Read the governance file, or why it cannot be trusted.
pub fn read_from(dir: &Path, uid: u32) -> Result<State, String> {
    let bytes = read_managed(dir, uid, FILE, policy::governance::MAX_BYTES)
        .map_err(|why| format!("governance is not trusted: {why}"))?;
    match bytes {
        None => Ok(State::Absent),
        Some(b) => Governance::parse(&b).map(|g| State::Present(Box::new(g))),
    }
}

/// The governance this machine enforces, if any. One that is no longer valid
/// refuses like one that cannot be trusted (ADR-086).
pub fn load() -> Result<Option<Governance>, String> {
    match read_from(&dir(), expected_owner())? {
        State::Absent => Ok(None),
        State::Present(g) => {
            policy::fleet::current(g.file.valid_until, crate::clock::now())?;
            Ok(Some(*g))
        }
    }
}

/// Whether governance's isolation floor admits `tier` (never a fallback
/// below it).
pub fn check_tier(g: Option<&Governance>, tier: &str) -> Result<(), String> {
    match g.filter(|g| !g.admits_tier(tier)) {
        None => Ok(()),
        Some(g) => Err(format!(
            "governance {}/{} requires isolation {} or stronger; {tier} does not qualify",
            g.file.issuer,
            g.file.id,
            g.file.min_isolation.as_deref().unwrap_or("?")
        )),
    }
}

/// Governance for a `broker exec` admission: refused `launch_refused` when
/// untrusted or unparseable, `isolation_unavailable` below its floor.
pub fn admit(tier: &str) -> Result<Option<Governance>, (execspec::FailureReason, String)> {
    let g = load().map_err(|e| (execspec::FailureReason::LaunchRefused, format!("governance: {e}")))?;
    check_tier(g.as_ref(), tier).map_err(|e| (execspec::FailureReason::IsolationUnavailable, e))?;
    Ok(g)
}

/// `governance.show`: where it is read from, whether it is trusted, and
/// what it says.
pub fn show_json() -> serde_json::Value {
    let path = dir().join(FILE);
    match load() {
        Ok(None) => serde_json::json!({ "path": path, "present": false }),
        Ok(Some(g)) => serde_json::json!({
            "path": path, "present": true, "trusted": true, "digest": g.digest, "governance": g.file,
        }),
        Err(e) => serde_json::json!({ "path": path, "present": true, "trusted": false, "error": e }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn write(dir: &Path, body: &str) {
        std::fs::write(dir.join(FILE), body).unwrap();
        std::fs::set_permissions(dir.join(FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    const OK: &str = r#"{"version":"broker.governance/v1","issuer":"acme-it","id":"g1"}"#;

    #[test]
    fn absent_is_no_governance() {
        let t = tempfile::tempdir().unwrap();
        assert!(matches!(read_from(t.path(), me()), Ok(State::Absent)));
    }

    #[test]
    fn only_a_file_its_owner_alone_can_write_is_trusted() {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), OK);
        assert!(matches!(read_from(t.path(), me()), Ok(State::Present(_))));
        // Owned by someone else (root, in production, is not this user).
        assert!(read_from(t.path(), me().wrapping_add(1)).unwrap_err().contains("owned by"));
        // Group- or world-writable file or directory.
        std::fs::set_permissions(t.path().join(FILE), std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(read_from(t.path(), me()).unwrap_err().contains("writable"));
        write(t.path(), OK);
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_from(t.path(), me()).unwrap_err().contains("writable"));
    }

    #[test]
    fn a_link_or_a_bad_file_fails_closed() {
        let t = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        write(elsewhere.path(), OK);
        std::fs::set_permissions(t.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join(FILE), t.path().join(FILE)).unwrap();
        assert!(read_from(t.path(), me()).unwrap_err().contains("not a regular file"));
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "{\"version\":\"broker.governance/v1\"}");
        assert!(read_from(t.path(), me()).is_err());
    }
}
