//! What a session can put in the way of its repositories being renamed
//! (ADR-092). The agent wrote the tree, and it knows its own tag.

use super::*;
use std::fs::{Permissions, create_dir_all, set_permissions, write};
use std::os::unix::fs::{PermissionsExt, symlink};

fn tree() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    (d, root)
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_taken_name_does_not_keep_a_repository_in_place() {
    let (_d, root) = tree();
    let s = Snapshot::take(&root);
    create_dir_all(root.join("sub/.git/hooks")).unwrap();
    create_dir_all(root.join("sub/.git.broker-quarantine-t/full")).unwrap();
    let q = s.quarantine("t", None);
    assert_eq!((q.moved, q.left), (vec![root.join("sub/.git")], vec![]));
    assert!(!root.join("sub/.git").exists());
    assert!(root.join("sub/.git.broker-quarantine-t/full").is_dir(), "what had the name is left alone");
}

#[test]
fn closed_directories_do_not_hide_a_repository() {
    let (_d, root) = tree();
    let s = Snapshot::take(&root);
    for (dir, m) in [("read-only", 0o555), ("closed", 0o000)] {
        create_dir_all(root.join(dir).join(".git/hooks")).unwrap();
        set_permissions(root.join(dir), Permissions::from_mode(m)).unwrap();
    }
    let mut q = s.quarantine("t", None);
    q.moved.sort();
    assert_eq!((q.moved, q.left), (vec![root.join("closed/.git"), root.join("read-only/.git")], vec![]));
    assert_eq!((mode(&root.join("read-only")), mode(&root.join("closed"))), (0o555, 0o000), "as they were");
    for dir in ["read-only", "closed"] {
        set_permissions(root.join(dir), Permissions::from_mode(0o755)).unwrap();
        assert!(!root.join(dir).join(".git").exists());
    }
}

/// Where the walk before the session did not get, only what is younger than
/// the session is moved: the rest may be the user's.
#[test]
fn a_repository_that_may_be_the_users_is_reported_and_stays() {
    let (_d, root) = tree();
    create_dir_all(root.join("closed/.git")).unwrap();
    set_permissions(root.join("closed"), Permissions::from_mode(0o000)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let s = Snapshot::take(&root);
    std::thread::sleep(std::time::Duration::from_millis(50));
    set_permissions(root.join("closed"), Permissions::from_mode(0o755)).unwrap();
    create_dir_all(root.join("closed/made/.git")).unwrap();
    set_permissions(root.join("closed"), Permissions::from_mode(0o000)).unwrap();
    let q = s.quarantine("t", None);
    set_permissions(root.join("closed"), Permissions::from_mode(0o755)).unwrap();
    assert_eq!(q.moved, vec![root.join("closed/made/.git")]);
    assert_eq!(q.left.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(), vec![root.join("closed/.git")]);
    assert!(root.join("closed/.git").is_dir());

    let (_d, root) = tree();
    for i in 0..20 {
        write(root.join(format!("f{i}")), "").unwrap();
    }
    create_dir_all(root.join("a/.git")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let s = Snapshot::take_up_to(&root, 5);
    std::thread::sleep(std::time::Duration::from_millis(50));
    create_dir_all(root.join("b/.git")).unwrap();
    let q = s.quarantine("t", None);
    assert!(root.join("a/.git").is_dir() && q.moved == vec![root.join("b/.git")], "{q:?}");
}

/// Where the walk before the session did get, an old directory made into a
/// repository is a new one.
#[test]
fn an_old_directory_renamed_to_a_repository_is_moved() {
    let (_d, root) = tree();
    create_dir_all(root.join("a/old/hooks")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut s = Snapshot::take(&root);
    s.unseen = vec![root.join("elsewhere")];
    std::fs::rename(root.join("a/old"), root.join("a/.git")).unwrap();
    assert_eq!(s.quarantine("t", None).moved, vec![root.join("a/.git")]);
}

/// A directory is swapped for a link to one of the user's while the walk is
/// in it: the user's keeps its mode, and so does the one that was opened.
#[test]
fn a_swapped_directory_does_not_lead_outside() {
    let (_d, root) = tree();
    let (_o, outside) = tree();
    create_dir_all(outside.join("in/.git")).unwrap();
    set_permissions(&outside, Permissions::from_mode(0o750)).unwrap();
    create_dir_all(root.join("d")).unwrap();
    set_permissions(root.join("d"), Permissions::from_mode(0o000)).unwrap();
    let top = Dir::root(&root).unwrap();
    let inner = top.enter(OsStr::new("d")).unwrap();
    assert_eq!(mode(&root.join("d")), 0o700, "opened up");
    std::fs::rename(root.join("d"), root.join("moved")).unwrap();
    symlink(&outside, root.join("d")).unwrap();
    drop(inner);
    assert_eq!((mode(&outside), mode(&root.join("moved"))), (0o750, 0o000));
    assert!(top.enter(OsStr::new("d")).is_err(), "nor is the link entered");
    let q = Snapshot { root: root.clone(), ..Snapshot::take(&outside.join("in/.git")) }.quarantine("t", None);
    assert_eq!((q.moved_total, mode(&outside)), (0, 0o750));
    assert!(outside.join("in/.git").is_dir());
}

/// What the user made once the session was over is theirs.
#[test]
fn what_is_younger_than_the_end_of_the_session_stays() {
    let (_d, root) = tree();
    let s = Snapshot::take(&root);
    create_dir_all(root.join("session/.git")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let over = SystemTime::now();
    std::thread::sleep(std::time::Duration::from_millis(50));
    create_dir_all(root.join("user/.git")).unwrap();
    let q = s.quarantine("t", Some(over));
    assert_eq!(q.moved, vec![root.join("session/.git")]);
    assert_eq!((q.left_total, &q.left[0].0), (1, &root.join("user/.git")));
}

/// Deeper than the walk goes, and more than are named: said and counted.
#[test]
fn what_is_too_deep_or_too_much_is_said() {
    let (_d, root) = tree();
    let s = Snapshot::take(&root);
    let deep = (0..DEPTH + 2).fold(root.clone(), |p, _| p.join("d"));
    create_dir_all(deep.join(".git")).unwrap();
    for i in 0..NAMED + 3 {
        create_dir_all(root.join(format!("r{i}/.git"))).unwrap();
    }
    let q = s.quarantine("t", None);
    assert_eq!((q.moved.len(), q.moved_total, q.left_total), (NAMED, NAMED + 3, 1), "{:?}", q.left);
}

/// A name need not be UTF-8 (macOS refuses to make one that is not).
#[test]
fn a_name_that_is_not_text_is_kept() {
    let odd = Path::new("/r").join(OsStr::from_bytes(b"x\xff"));
    let s = Snapshot { unread: vec![odd.clone()], unseen: vec![odd], ..Snapshot::take(Path::new("/nonexistent")) };
    let back: Snapshot = serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
    assert_eq!(back, s);
}

#[test]
fn a_snapshot_survives_the_daemon() {
    let (_d, root) = tree();
    create_dir_all(root.join("old/.git")).unwrap();
    let s: Snapshot = serde_json::from_slice(&serde_json::to_vec(&Snapshot::take(&root)).unwrap()).unwrap();
    create_dir_all(root.join("new/.git")).unwrap();
    assert_eq!(s.quarantine("t", None).moved, vec![root.join("new/.git")]);
}
