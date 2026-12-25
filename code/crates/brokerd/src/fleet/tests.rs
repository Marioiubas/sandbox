use super::*;
use crate::dirs::BrokerDirs;
use std::os::unix::fs::PermissionsExt;

struct NoBackend;
impl launcher::SandboxBackend for NoBackend {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, _: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        anyhow::bail!("no backend in this test")
    }
}

fn dirs(d: &tempfile::TempDir) -> BrokerDirs {
    let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    dirs
}

fn daemon(dirs: &BrokerDirs) -> Daemon {
    let rec = Arc::new(SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    Daemon::new(dirs.clone(), rec, Arc::new(NoBackend), resolver, "/nonexistent/broker-sandbox-shim".into())
}

/// `entry` makes two lists of one serial differ.
fn list(issuer: &str, serial: u64, entry: &str) -> List {
    let f = serde_json::json!({
        "version": policy::fleet::VERSION, "issuer": issuer, "serial": serial,
        "revoked": [{"kind": "workspace", "workspace_id": entry}],
    });
    List::parse(&serde_json::to_vec(&f).unwrap()).unwrap()
}

fn give(d: &Daemon, l: List) -> Result<Option<Arc<List>>, String> {
    refresh_with(d, || Ok(Some(l)))
}

fn rows(d: &Daemon) -> Vec<(String, u64)> {
    let all = d.recorder.all_of(EventKind::FleetEdition).unwrap();
    let of = |e: &audit::StoredEvent| {
        (e.event.detail["file"].as_str().unwrap().to_string(), e.event.detail["serial"].as_u64().unwrap())
    };
    all.iter().map(of).collect()
}

/// I9 and anti-rollback: an edition is recorded once, and neither a restart
/// nor a list that was away for a while makes an older one acceptable.
#[test]
fn an_older_list_is_refused_after_a_restart_too() {
    let t = tempfile::tempdir().unwrap();
    let dirs = dirs(&t);
    let d = daemon(&dirs);
    let _runs = crate::revocation::watch(&dirs);
    give(&d, list("acme", 4, "a")).unwrap();
    give(&d, list("acme", 4, "a")).unwrap();
    assert!(give(&d, list("acme", 3, "a")).unwrap_err().contains("older"));
    assert!(give(&d, list("acme", 4, "b")).unwrap_err().contains("same serial"));
    drop(d);

    let d = daemon(&dirs);
    assert!(give(&d, list("acme", 3, "a")).unwrap_err().contains("older"));
    assert!(refresh_with(&d, || Ok(None)).unwrap().is_none());
    assert!(give(&d, list("acme", 3, "a")).unwrap_err().contains("older"), "it was away, and is back older");
    give(&d, list("acme", 4, "a")).unwrap();
    give(&d, list("acme", 6, "b")).unwrap();
    give(&d, list("other", 1, "a")).expect("another issuer counts for itself");
    let of = |s| ("revocations".to_string(), s);
    assert_eq!(rows(&d), [of(4), of(6), of(1)]);
}

/// What has once been in force ends what it names, even if the file is
/// replaced by one that does not, or by nonsense, before anyone looked.
#[test]
fn a_list_that_was_in_force_is_seen_by_who_ran_then() {
    let t = tempfile::tempdir().unwrap();
    let dirs = dirs(&t);
    let d = daemon(&dirs);
    let before = crate::revocation::watch(&dirs);
    give(&d, list("acme", 1, "a")).unwrap();
    give(&d, list("acme", 2, "b")).unwrap();
    refresh_with(&d, || Err("half-written".into())).unwrap_err();
    let after = crate::revocation::watch(&dirs);
    let of = |ws: &'static str| Target { exec: Some((ws, "wl", "a1")), ..Default::default() };
    assert!(before.fleet(&of("a")) && before.fleet(&of("b")) && !before.fleet(&of("c")));
    assert!(!after.fleet(&of("a")) && !after.fleet(&of("b")), "who starts now is asked about the file instead");
}

/// Governance that has a serial does not go back either; without one nothing
/// is known of its order, as before.
#[test]
fn older_governance_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = daemon(&dirs(&t));
    let gov = |serial: Option<u64>, id: &str| {
        let mut f = serde_json::json!({"version": policy::governance::VERSION, "issuer": "acme", "id": id});
        if let Some(s) = serial {
            f["serial"] = s.into();
        }
        Governance::parse(&serde_json::to_vec(&f).unwrap()).unwrap()
    };
    governance(&d, &gov(None, "x")).unwrap();
    governance(&d, &gov(None, "y")).unwrap();
    governance(&d, &gov(Some(2), "y")).unwrap();
    governance(&d, &gov(Some(2), "y")).unwrap();
    assert!(governance(&d, &gov(Some(1), "x")).unwrap_err().contains("older"));
    assert!(governance(&d, &gov(Some(2), "z")).unwrap_err().contains("same serial"));
    give(&d, list("acme", 1, "a")).expect("a list and governance count for themselves");
    assert_eq!(rows(&d), [("governance".into(), 2), ("revocations".into(), 1)]);
}

/// An edition on record that this version cannot read says nothing about
/// what is older: nothing is accepted.
#[test]
fn an_unreadable_record_of_editions_accepts_none() {
    let t = tempfile::tempdir().unwrap();
    let d = daemon(&dirs(&t));
    d.recorder.append(&AuditEvent::new(EventKind::FleetEdition).detail("file", "revocations")).unwrap();
    assert!(give(&d, list("acme", 1, "a")).unwrap_err().contains("cannot read"));
}

#[test]
fn many_that_start_at_once_record_an_edition_once() {
    let t = tempfile::tempdir().unwrap();
    let d = daemon(&dirs(&t));
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| give(&d, list("acme", 9, "a")).unwrap());
        }
    });
    assert_eq!(rows(&d).len(), 1);
}

/// I2: whatever keeps the list from being used refuses the start.
#[test]
fn a_start_needs_a_list_that_can_be_used() {
    let mut l = list("acme", 1, "a");
    l.file.valid_until = Some(100);
    let (l, nobody) = (Arc::new(l), Target::default());
    let of = |ws: &'static str| Target { exec: Some((ws, "wl", "a1")), ..Default::default() };
    let why = |r: Result<Option<Arc<List>>, Refusal>| r.map(|l| l.is_some()).map_err(|r| r.reason);
    use FailureReason::{LaunchRefused, Revoked};
    assert_eq!(why(judge(Ok(None), false, &nobody, 50)), Ok(false));
    assert_eq!(why(judge(Ok(None), true, &nobody, 50)), Err(LaunchRefused), "governance requires a list");
    assert_eq!(why(judge(Err("x".into()), false, &nobody, 50)), Err(LaunchRefused));
    assert_eq!(why(judge(Ok(Some(l.clone())), true, &of("b"), 99)), Ok(true));
    assert_eq!(why(judge(Ok(Some(l.clone())), true, &of("a"), 99)), Err(Revoked));
    assert_eq!(why(judge(Ok(Some(l)), false, &of("b"), 100)), Err(LaunchRefused), "no longer valid");
}

#[test]
fn only_a_list_its_owner_alone_can_write_is_read() {
    let t = tempfile::tempdir().unwrap();
    let me = nix::unistd::geteuid().as_raw();
    let mode = |p: &std::path::Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(t.path(), 0o755);
    assert_eq!(read_from(t.path(), me).unwrap(), None);
    let (f, l) = (t.path().join(FILE), list("acme", 1, "a"));
    std::fs::write(&f, serde_json::to_vec(&l.file).unwrap()).unwrap();
    mode(&f, 0o644);
    assert_eq!(read_from(t.path(), me).unwrap().unwrap().file, l.file);
    assert!(read_from(t.path(), me.wrapping_add(1)).unwrap_err().contains("owned by"));
    mode(&f, 0o666);
    assert!(read_from(t.path(), me).unwrap_err().contains("writable"));
    mode(&f, 0o644);
    std::fs::write(&f, vec![b' '; MAX_BYTES + 1]).unwrap();
    assert!(read_from(t.path(), me).unwrap_err().contains("larger"));
    std::fs::remove_file(&f).unwrap();
    std::os::unix::fs::symlink("/dev/null", &f).unwrap();
    assert!(read_from(t.path(), me).unwrap_err().contains("not a regular file"));
}
