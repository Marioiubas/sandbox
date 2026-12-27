use super::*;
use audit::SqliteRecorder;
use execspec::Limits;

const POLICY: &str = r#"version = 1

[[egress]]
id = "pypi"
host = "pypi.org"

[[egress]]
id = "gh"
host = "api.github.com"
credential = { kind = "static", id = "gh-token", ref = "env:BROKER_TEST_GH" }
"#;

fn fx() -> (tempfile::TempDir, BrokerDirs, SqliteRecorder) {
    let d = tempfile::tempdir().unwrap();
    let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    std::fs::write(dirs.config_file(), POLICY).unwrap();
    let rec = SqliteRecorder::open(&dirs.audit_db()).unwrap();
    (d, dirs, rec)
}

fn att(p: &str, network: &[&str], delegable: u8) -> Attenuation {
    Attenuation {
        principal: p.into(),
        network: network.iter().map(|s| s.to_string()).collect(),
        credentials: if network.contains(&"gh") { vec!["gh-token".into()] } else { vec![] },
        limits: Limits { wall_secs: Some(600), ..Default::default() },
        ttl_secs: 600,
        delegable,
        ..Default::default()
    }
}

fn kinds(rec: &SqliteRecorder) -> Vec<EventKind> {
    rec.tail(50).unwrap().into_iter().map(|r| r.event.kind).collect()
}

#[test]
fn issue_is_bounded_by_the_host_policy_and_on_record() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let c = issue(&dirs, &rec, "local:alice", &att("agent:planner", &["pypi", "gh"], 2), now).unwrap();
    assert!(c.id.starts_with("cap-") && c.id.len() == 30);
    assert_eq!(c.policy_digest, execspec::policy_digest(POLICY.as_bytes()));
    assert_eq!(kinds(&rec), vec![EventKind::CapabilityIssued]);
    for bad in [att("a", &["nope"], 0), Attenuation { mcp_servers: vec!["x".into()], ..att("a", &[], 0) }] {
        assert!(issue(&dirs, &rec, "local:alice", &bad, now).is_err(), "not in broker.toml");
    }
    // No row, no capability (I9).
    assert!(issue(&dirs, &audit::FailingRecorder, "local:alice", &att("a", &["pypi"], 0), now).is_err());
    assert_eq!(list(&dirs, now).unwrap().as_array().unwrap().len(), 1);
}

#[test]
fn revocation_takes_everything_delegated_from_it() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let root = issue(&dirs, &rec, "local:alice", &att("agent:planner", &["pypi", "gh"], 2), now).unwrap();
    let child = delegate(&dirs, &rec, &root.id, &att("agent:coder", &["pypi"], 1), now).unwrap();
    let grandchild = delegate(&dirs, &rec, &child.id, &att("agent:tester", &["pypi"], 0), now).unwrap();
    let sibling = issue(&dirs, &rec, "local:alice", &att("agent:other", &["pypi"], 0), now).unwrap();
    assert!(delegate(&dirs, &rec, &child.id, &att("agent:x", &["gh"], 0), now).is_err(), "wider than the parent");
    assert!(delegate(&dirs, &rec, &grandchild.id, &att("agent:x", &["pypi"], 0), now).is_err(), "no steps left");

    let ids = revoke(&dirs, &rec, &child.id, "local:alice", now).unwrap();
    assert_eq!(ids.len(), 2);
    for c in [&child, &grandchild] {
        assert!(lookup(&dirs, &c.id, now).is_err(), "{} revoked", c.principal);
        assert!(any_revoked(&dirs, std::slice::from_ref(&c.id)));
    }
    assert!(lookup(&dirs, &root.id, now).is_ok() && lookup(&dirs, &sibling.id, now).is_ok());
    assert!(delegate(&dirs, &rec, &child.id, &att("agent:y", &["pypi"], 0), now).is_err(), "revoked delegates nothing");
    assert_eq!(kinds(&rec).iter().filter(|k| **k == EventKind::CapabilityRevoked).count(), 1);
    assert!(lookup(&dirs, &root.id, now + 601).is_err(), "expired");
}

/// A record another user (or a group) could have written vouches for
/// nothing: every lookup fails and every session counts as revoked.
#[test]
fn a_record_others_can_write_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let c = issue(&dirs, &rec, "local:alice", &att("agent:planner", &["pypi"], 0), now).unwrap();
    std::fs::set_permissions(path(&dirs), std::fs::Permissions::from_mode(0o620)).unwrap();
    assert!(lookup(&dirs, &c.id, now).is_err());
    assert!(any_revoked(&dirs, std::slice::from_ref(&c.id)));
}

/// Admission (ADR-057): a request naming a capability runs only within it;
/// an unknown or revoked one refuses; the identity names the holder.
#[test]
fn exec_admission_stays_within_the_capability() {
    let (_d, dirs, rec) = fx();
    let ws = dirs.state_dir.parent().unwrap().join("ws");
    std::fs::create_dir(&ws).unwrap();
    std::fs::set_permissions(&ws, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let now = crate::clock::now();
    let c = issue(&dirs, &rec, "local:alice", &att("agent:planner", &["pypi"], 0), now).unwrap();
    let mut r: execspec::ExecutionRequest = serde_json::from_value(serde_json::json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "j", "attempt_id": "a",
        "argv": ["true"], "workspace": ws.display().to_string(), "isolation": "broker",
        "network": ["pypi"], "limits": {"wall_secs": 60},
        "policy_digest": execspec::policy_digest(POLICY.as_bytes()), "not_after": now + 60,
        "capability": c.id,
    }))
    .unwrap();
    let a = crate::exec::admit(&dirs, &r, &ws, now).unwrap();
    let held = a.effective.capability.clone().unwrap();
    assert_eq!((held.id, held.principal), (c.id.clone(), "agent:planner".into()));
    let refusal = |r: &execspec::ExecutionRequest| crate::exec::admit(&dirs, r, &ws, now).unwrap_err().reason;
    r.network.push("gh".into());
    r.credentials.push("gh-token".into());
    assert_eq!(refusal(&r), execspec::FailureReason::CapabilityExceeded);
    r.network.pop();
    r.credentials.clear();
    r.limits.wall_secs = None;
    assert_eq!(refusal(&r), execspec::FailureReason::CapabilityExceeded, "the ceiling must be set");
    r.limits.wall_secs = Some(60);
    revoke(&dirs, &rec, &c.id, "local:alice", now).unwrap();
    assert_eq!(refusal(&r), execspec::FailureReason::CapabilityInvalid);
    r.capability = Some(format!("cap-{}", "a".repeat(26)));
    assert_eq!(refusal(&r), execspec::FailureReason::CapabilityInvalid);
}

/// Where the temporary copy of the record goes: the file cannot be replaced
/// while a directory stands there (as a failed rename would leave it).
fn block_file(dirs: &BrokerDirs) -> std::path::PathBuf {
    let p = path(dirs).with_extension("json.tmp");
    std::fs::create_dir(&p).unwrap();
    p
}

/// ADR-076, as for scoped revocations: on record is in force, though the
/// file could not be replaced, and after a daemon that died there.
#[test]
fn a_capability_revocation_on_record_holds_though_its_file_was_not_written() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let a = issue(&dirs, &rec, "local:alice", &att("agent:planner", &["pypi"], 2), now).unwrap();
    let b = delegate(&dirs, &rec, &a.id, &att("agent:coder", &["pypi"], 0), now).unwrap();
    let blocked = block_file(&dirs);
    revoke(&dirs, &rec, &a.id, "local:alice", now).expect("it is on record and in force");
    assert_eq!(kinds(&rec).last(), Some(&EventKind::CapabilityRevoked), "it is on record");
    assert!(any_revoked(&dirs, std::slice::from_ref(&b.id)), "a session under it goes on");
    assert!(lookup(&dirs, &a.id, now).is_err() && lookup(&dirs, &b.id, now).is_err(), "it still starts sessions");
    // The daemon dies there, and the next one starts.
    forget(&dirs);
    std::fs::remove_dir(blocked).unwrap();
    assert!(lookup(&dirs, &a.id, now).is_ok(), "the file does not know");
    assert_eq!(recover(&dirs, &rec, now), Ok(2));
    assert!(lookup(&dirs, &a.id, now).is_err() && lookup(&dirs, &b.id, now).is_err());
}

/// After a daemon that died between a row and the file (ADR-076): what is on
/// record as revoked is revoked, what is on record as issued and is not
/// stored is recorded as revoked, and a second start changes nothing.
#[test]
fn a_daemon_starts_with_what_its_audit_record_says_of_capabilities() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let a = issue(&dirs, &rec, "local:alice", &att("agent:a", &["pypi"], 1), now).unwrap();
    let b = issue(&dirs, &rec, "local:alice", &att("agent:b", &["pypi"], 0), now).unwrap();
    let c = delegate(&dirs, &rec, &a.id, &att("agent:c", &["pypi"], 0), now).unwrap();
    let before = std::fs::read(path(&dirs)).unwrap();
    revoke(&dirs, &rec, &a.id, "local:alice", now).unwrap();
    let lost = issue(&dirs, &rec, "local:alice", &att("agent:d", &["pypi"], 0), now).unwrap();
    std::fs::write(path(&dirs), before).unwrap();
    assert!(lookup(&dirs, &c.id, now).is_ok(), "the file of before the revocation");
    assert_eq!(recover(&dirs, &rec, now), Ok(2));
    assert!(lookup(&dirs, &a.id, now).is_err() && lookup(&dirs, &c.id, now).is_err());
    assert!(any_revoked(&dirs, &[c.id]) && lookup(&dirs, &b.id, now).is_ok());
    let last = rec.tail(1).unwrap().remove(0).event;
    assert_eq!((last.kind, &last.detail["revoked"]), (EventKind::CapabilityRevoked, &serde_json::json!([lost.id])));
    let rows = rec.tail(50).unwrap().len();
    assert_eq!(recover(&dirs, &rec, now), Ok(0));
    assert_eq!(rec.tail(50).unwrap().len(), rows, "nothing left to say");
}

/// A capability that could not be stored is an error to its issuer, and the
/// record does not go on calling it issued.
#[test]
fn a_capability_that_could_not_be_stored_is_on_record_as_revoked() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    block_file(&dirs);
    assert!(issue(&dirs, &rec, "local:alice", &att("agent:a", &["pypi"], 0), now).is_err());
    assert_eq!(kinds(&rec), [EventKind::CapabilityIssued, EventKind::CapabilityRevoked]);
}

/// While the file cannot be read no capability is usable, and one that is on
/// record as revoked is not usable once it can be read again either.
#[test]
fn a_file_that_was_unreadable_at_start_lifts_no_revocation() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let a = issue(&dirs, &rec, "local:alice", &att("agent:a", &["pypi"], 0), now).unwrap();
    let before = std::fs::read(path(&dirs)).unwrap();
    revoke(&dirs, &rec, &a.id, "local:alice", now).unwrap();
    std::fs::write(path(&dirs), before).unwrap();
    let mode = |m| std::fs::set_permissions(path(&dirs), std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o644); // read by others: refused
    assert_eq!(recover(&dirs, &rec, now), Ok(0));
    assert!(lookup(&dirs, &a.id, now).is_err());
    mode(0o600);
    assert!(lookup(&dirs, &a.id, now).is_err(), "revoked on record, and usable again");
}

/// A revocation under way is over before a capability is delegated: no
/// `capability.delegated` row follows the row that revoked its parent.
#[test]
fn nothing_is_delegated_inside_a_revocation() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let root = issue(&dirs, &rec, "local:u", &att("agent:planner", &["pypi"], 2), now).unwrap();
    // Another test may hold `LOCK` and wait for this revocation. Then the
    // delegation waits for that test, and the round shows nothing.
    let shown = (0..200).filter(|_| {
        let revocation = crate::revocation::revoking();
        if LOCK.try_lock().is_err() {
            drop(revocation);
            std::thread::sleep(std::time::Duration::from_millis(20));
            return false;
        }
        let before = kinds(&rec).len();
        std::thread::scope(|s| {
            let child = s.spawn(|| delegate(&dirs, &rec, &root.id, &att("agent:coder", &["pypi"], 1), now));
            std::thread::sleep(std::time::Duration::from_millis(300));
            let early = kinds(&rec).len() > before;
            drop(revocation);
            assert!(!early, "delegated in the middle of it");
            child.join().unwrap().unwrap();
        });
        true
    });
    assert_eq!(shown.take(3).count(), 3, "never without another test: this shows nothing");
}

/// Like a revocation's: whoever was waiting for the gate finds it revoked.
#[test]
fn a_capability_is_revoked_when_the_gate_is_released() {
    let (_d, dirs, rec) = fx();
    let now = crate::clock::now();
    let c = issue(&dirs, &rec, "local:u", &att("agent:planner", &["pypi"], 2), now).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (d2, id) = (dirs.clone(), c.id.clone());
    crate::revocation::AFTER_GATE.set(Some(Box::new(move || tx.send(lookup(&d2, &id, now).is_err()).unwrap())));
    revoke(&dirs, &rec, &c.id, "local:u", now).unwrap();
    assert!(rx.try_recv().unwrap(), "the gate was released before it was in force");
}
