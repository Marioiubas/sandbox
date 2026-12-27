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

/// `file #serial`, and `gone` for the row that says so.
fn rows(d: &Daemon) -> Vec<String> {
    let of = |e: &audit::StoredEvent| {
        let d = &e.event.detail;
        let gone = if d["installed"] == false { " gone" } else { "" };
        format!("{} #{}{gone}", d["file"].as_str().unwrap(), d["serial"])
    };
    d.recorder.all_of(EventKind::FleetEdition).unwrap().iter().map(of).collect()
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
    let l = |n: &str| format!("revocations #{n}");
    assert_eq!(rows(&d), [l("4"), l("4 gone"), l("4"), l("6"), l("1")]);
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
    let have = |g: Governance| governance_with(&d, || Ok(Some(g))).map(|g| g.unwrap().file.id);
    have(gov(None, "x")).unwrap();
    have(gov(None, "y")).unwrap();
    have(gov(Some(2), "y")).unwrap();
    assert_eq!(have(gov(Some(2), "y")).unwrap(), "y");
    assert!(have(gov(Some(1), "x")).unwrap_err().contains("older"));
    assert!(have(gov(Some(2), "z")).unwrap_err().contains("same serial"));
    assert!(have(gov(None, "x")).unwrap_err().contains("no serial"), "from before there were any");
    give(&d, list("acme", 1, "a")).expect("a list and governance count for themselves");
    assert_eq!(rows(&d), ["governance #2", "revocations #1"]);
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
    let (l, nobody) = (Arc::new(list("acme", 1, "a")), Target::default());
    let of = |ws: &'static str| Target { exec: Some((ws, "wl", "a1")), ..Default::default() };
    let why = |r: Result<Option<Arc<List>>, Refusal>| r.map(|l| l.is_some()).map_err(|r| r.reason);
    use FailureReason::{LaunchRefused, Revoked};
    assert_eq!(why(judge(Ok(None), false, &nobody)), Ok(false));
    assert_eq!(why(judge(Ok(None), true, &nobody)), Err(LaunchRefused), "governance requires a list");
    assert_eq!(why(judge(Err("x".into()), false, &nobody)), Err(LaunchRefused));
    assert_eq!(why(judge(Ok(Some(l.clone())), true, &of("b"))), Ok(true));
    assert_eq!(why(judge(Ok(Some(l)), true, &of("a"))), Err(Revoked));
}

/// One past its time is like one that cannot be read: nobody is held to what
/// it says, and it is not on record as if it had been in force.
#[test]
fn a_list_past_its_time_refuses_starts_and_ends_nothing() {
    let t = tempfile::tempdir().unwrap();
    let dirs = dirs(&t);
    let d = daemon(&dirs);
    let runs = crate::revocation::watch(&dirs);
    let until = |serial, ws, at| {
        let mut l = list("acme", serial, ws);
        l.file.valid_until = Some(crate::clock::now() + at);
        l
    };
    let of = |ws: &'static str| Target { exec: Some((ws, "wl", "a1")), ..Default::default() };
    assert!(give(&d, until(1, "a", 0)).unwrap_err().contains("valid until"));
    assert!(!runs.fleet(&of("a")) && !runs.fleet_stopped(&of("a")) && rows(&d).is_empty());
    assert!(report(&d).is_none() && status_json(&d)["trusted"] == false);
    // In force, and then its time comes.
    let l = until(2, "b", 3);
    give(&d, l.clone()).unwrap();
    assert_eq!((report(&d).unwrap().serial, runs.fleet(&of("b"))), (2, true));
    while crate::clock::now() < l.file.valid_until.unwrap() {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(give(&d, l).unwrap_err().contains("valid until"));
    assert!(report(&d).is_none() && runs.fleet(&of("b")), "what it revoked stays revoked");
}

/// Reissuing a list, as `valid_until` makes one do, leaves nothing behind for
/// the sessions that run: they are told only what is new in it.
#[test]
fn an_edition_that_names_nothing_new_is_told_to_nobody() {
    let t = tempfile::tempdir().unwrap();
    let dirs = dirs(&t);
    let d = daemon(&dirs);
    give(&d, list("acme", 1, "a")).unwrap();
    let told = d.revocations.subscribe();
    let before = *told.borrow();
    for serial in 2..20 {
        give(&d, list("acme", serial, "a")).unwrap();
    }
    assert_eq!((*told.borrow(), rows(&d).len()), (before, 19), "on record all the same");
    give(&d, list("acme", 20, "b")).unwrap();
    assert_eq!(*told.borrow(), before + 1);
}

/// What the daemon says of the list waits for nobody who writes.
#[test]
fn a_status_waits_for_no_write() {
    let t = tempfile::tempdir().unwrap();
    let d = daemon(&dirs(&t));
    give(&d, list("acme", 3, "a")).unwrap();
    let _reading_or_recording = d.fleet.turn.lock().unwrap();
    assert_eq!(status_json(&d)["serial"], 3);
    assert_eq!(report(&d).unwrap().serial, 3);
    assert_eq!(governance_digest(&d), None);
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
