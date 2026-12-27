//! What a session can put in the way of its repositories being renamed
//! (ADR-092). The agent wrote the tree, and it knows its own tag.

use super::*;
use std::fs::{Permissions, create_dir_all, set_permissions, write};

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
    let q = s.quarantine("t");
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
    let mut q = s.quarantine("t");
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
    let q = s.quarantine("t");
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
    let q = s.quarantine("t");
    assert!(root.join("a/.git").is_dir() && q.moved == vec![root.join("b/.git")], "{q:?}");
}

#[test]
fn a_snapshot_survives_the_daemon() {
    let (_d, root) = tree();
    create_dir_all(root.join("old/.git")).unwrap();
    let s: Snapshot = serde_json::from_slice(&serde_json::to_vec(&Snapshot::take(&root)).unwrap()).unwrap();
    create_dir_all(root.join("new/.git")).unwrap();
    assert_eq!(s.quarantine("t").moved, vec![root.join("new/.git")]);
}
