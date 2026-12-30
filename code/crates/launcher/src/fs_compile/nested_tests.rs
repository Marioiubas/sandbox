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

/// ADR-093: `.GIT` is a repository to git where the file system does not
/// tell the cases apart. One that was there before stays.
#[test]
fn a_repository_is_one_in_any_case() {
    let (_d, root) = tree();
    create_dir_all(root.join("mine/.GIT")).unwrap();
    let s = Snapshot::take(&root);
    create_dir_all(root.join("sub/.Git/hooks")).unwrap();
    let q = s.quarantine("t", None);
    assert_eq!((q.moved.len(), q.left), (1, vec![]));
    assert!(!root.join("sub/.Git").exists() && root.join("mine/.GIT").is_dir());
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

/// A repository need have no `.git` (ADR-093): git takes a directory laid
/// out like one for one, wherever it is, or says it is elsewhere.
#[test]
fn a_directory_laid_out_like_a_repository_is_one() {
    let (_d, root) = tree();
    let bare = |at: &str, parts: &[&str]| {
        create_dir_all(root.join(at)).unwrap();
        write(root.join(at).join("HEAD"), "ref: refs/heads/main\n").unwrap();
        parts.iter().for_each(|p| create_dir_all(root.join(at).join(p)).unwrap());
    };
    bare("mine.git", &["objects", "refs"]);
    let s = Snapshot::take(&root);
    assert_eq!(s.found, vec![root.join("mine.git/HEAD")]);
    bare("", &["objects", "refs"]);
    bare("a/vendor", &["objects", "refs"]);
    bare("b", &[]);
    write(root.join("b/commondir"), "../elsewhere").unwrap();
    bare("notes", &["objects"]);
    let mut q = s.quarantine("t", None);
    q.moved.sort();
    assert_eq!((q.moved, q.left), (vec![root.join("HEAD"), root.join("a/vendor/HEAD"), root.join("b/HEAD")], vec![]));
    assert!(root.join("a/vendor/HEAD.broker-quarantine-t").is_file(), "never deleted");
    assert!(root.join("mine.git/HEAD").is_file() && root.join("notes/HEAD").is_file());
    // What was set aside is not looked into, and is not found again.
    bare("c/.git", &["objects", "refs"]);
    assert_eq!(s.quarantine("t", None).moved, vec![root.join("c/.git")]);
    assert!(root.join("c/.git.broker-quarantine-t/HEAD").is_file());
}

/// Its owner can lock an entry on macOS, and a session is that (ADR-093).
#[cfg(target_os = "macos")]
#[test]
fn a_locked_directory_does_not_keep_a_repository_in_place() {
    let run = |cmd: &str, args: &[&str], p: &Path| {
        let o = std::process::Command::new(cmd).args(args).arg(p).output().unwrap();
        assert!(o.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let all = "everyone deny list,search,add_file,add_subdirectory,delete_child,delete,readattr,writeattr,\
               readextattr,writeextattr,readsecurity,writesecurity,chown";
    for (what, on, args, put_back) in [
        ("immutable", "", vec!["chflags", "uchg"], true),
        ("append-only", "", vec!["chflags", "uappnd"], true),
        ("nothing may go", "", vec!["chmod", "+a", "everyone deny delete_child,add_file,add_subdirectory"], true),
        ("not to be listed", "", vec!["chmod", "+a", "everyone deny list"], true),
        ("not to be entered", "", vec!["chmod", "+a", "everyone deny search"], true),
        ("a list that hides itself", "", vec!["chmod", "+a", all], false),
        ("the entry itself", ".git", vec!["chflags", "uchg"], true),
        ("the entry's own list", ".git", vec!["chmod", "+a", "everyone deny delete"], true),
    ] {
        let (_d, root) = tree();
        let s = Snapshot::take(&root);
        let dir = root.join("vendor");
        create_dir_all(dir.join(".git/hooks")).unwrap();
        run(args[0], &args[1..], &dir.join(on));
        let q = s.quarantine("t", None);
        let at = if on.is_empty() { dir.clone() } else { dir.join(".git.broker-quarantine-t") };
        let shown = run("/bin/ls", &["-lOde"], &at);
        run("chflags", &["nouchg,nouappnd"], &at);
        run("chmod", &["-N"], &at);
        assert_eq!((q.moved, q.left), (vec![dir.join(".git")], vec![]), "{what}");
        assert!(!dir.join(".git").exists() && dir.join(".git.broker-quarantine-t").exists(), "{what}");
        let locked = ["uchg", "uappnd", " deny "].iter().any(|l| shown.contains(l));
        assert_eq!(locked, put_back, "{what}: as it was: {shown}");
    }
}

/// A session can give what it made any date of birth on macOS (ADR-093).
#[cfg(target_os = "macos")]
#[test]
fn a_date_that_was_set_does_not_make_it_the_users() {
    let (_d, root) = tree();
    let s = Snapshot::take(&root);
    let g = root.join("vendor/.git");
    create_dir_all(&g).unwrap();
    let born = |secs: i64| {
        let mut l = libc::attrlist {
            bitmapcount: libc::ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: libc::ATTR_CMN_CRTIME,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        };
        let mut t = libc::timespec { tv_sec: secs, tv_nsec: 0 };
        let p = std::ffi::CString::new(g.as_os_str().as_bytes()).unwrap();
        // SAFETY: both are only read, and as long as said.
        let r = unsafe {
            libc::setattrlist(p.as_ptr(), (&raw mut l).cast(), (&raw mut t).cast(), size_of::<libc::timespec>(), 0)
        };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
    };
    born(1_900_000_000);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(s.quarantine("t", Some(SystemTime::now())).moved, vec![g]);
}
