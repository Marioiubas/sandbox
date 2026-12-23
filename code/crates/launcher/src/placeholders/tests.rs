//! ADR-069 and ADR-070. Each test has its own registry; a "crash" is a
//! registry dropped without releasing what it holds.

use super::recovery::{self, Mounts};
use super::*;
use std::time::Duration;

struct Ws {
    _d: tempfile::TempDir,
    root: PathBuf,
    ws: PathBuf,
    journal: PathBuf,
}

fn ws() -> Ws {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join(".git")).unwrap();
    let journal = root.join("state-placeholders.json");
    Ws { _d: d, root, ws, journal }
}

fn none() -> Mounts {
    Mounts::new()
}

/// A daemon that journals at `w.journal`, made `paths`, and crashed.
fn crashed_with(w: &Ws, paths: &[&Path]) {
    let r = Registry::default();
    r.recover(&w.journal, Some(&none()));
    for p in paths {
        assert!(r.acquire(p), "{}", p.display());
    }
    assert!(w.journal.is_file());
}

/// Coarse kernel timestamps: let the change time move on before a test
/// recreates an object at the same path.
fn tick() {
    std::thread::sleep(Duration::from_millis(30));
}

#[test]
fn the_last_session_removes_a_shared_placeholder() {
    let w = ws();
    let r = Registry::default();
    let (mcp, commondir) = (w.ws.join(".mcp.json"), w.ws.join(".git/commondir"));
    // Session A makes both; B shares them.
    assert!(r.acquire(&mcp) && r.acquire(&commondir));
    assert!(r.held(&mcp) && mcp.is_dir());
    assert_eq!(std::fs::read_to_string(&commondir).unwrap(), ".\n");
    assert!(r.acquire(&mcp) && r.acquire(&commondir));
    // A ends: both stay for B.
    r.release(&mcp);
    r.release(&commondir);
    assert!(mcp.is_dir() && commondir.is_file() && r.held(&mcp));
    // B ends: both go.
    r.release(&mcp);
    r.release(&commondir);
    assert!(!mcp.exists() && !commondir.exists() && !r.held(&mcp));
    // Not held: never removed. Something else is there: not acquired.
    std::fs::create_dir(&mcp).unwrap();
    r.release(&mcp);
    assert!(mcp.is_dir());
    assert!(!r.acquire(&mcp) && !r.held(&mcp));
}

#[test]
fn teardown_leaves_an_object_that_replaced_the_placeholder() {
    let w = ws();
    let r = Registry::default();
    let envrc = w.ws.join(".envrc");
    assert!(r.acquire(&envrc));
    std::fs::remove_dir(&envrc).unwrap();
    tick();
    std::fs::create_dir(&envrc).unwrap();
    r.release(&envrc);
    assert!(envrc.is_dir(), "the user's directory stays");
}

#[test]
fn a_crashed_daemons_placeholders_are_removed() {
    let w = ws();
    let (envrc, commondir) = (w.ws.join(".envrc"), w.ws.join(".git/commondir"));
    crashed_with(&w, &[&envrc, &commondir]);
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept, r.dropped), (2, 0, 0));
    assert!(!envrc.exists() && !commondir.exists() && !w.journal.exists());
    // Recovery again: nothing left to do.
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept, r.dropped), (0, 0, 0));
}

#[test]
fn what_a_user_made_at_the_same_path_after_a_crash_is_kept() {
    let w = ws();
    let (envrc, commondir, vscode) = (w.ws.join(".envrc"), w.ws.join(".git/commondir"), w.ws.join(".vscode"));
    crashed_with(&w, &[&envrc, &commondir, &vscode]);
    // An empty directory and a file of the very placeholder content, made
    // anew at the same paths; a placeholder the user filled.
    std::fs::remove_dir(&envrc).unwrap();
    std::fs::remove_file(&commondir).unwrap();
    tick();
    std::fs::create_dir(&envrc).unwrap();
    std::fs::write(&commondir, ".\n").unwrap();
    std::fs::write(vscode.join("settings.json"), b"{}").unwrap();
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept, r.dropped), (0, 0, 3));
    assert!(envrc.is_dir() && commondir.is_file() && vscode.join("settings.json").is_file());
}

#[test]
fn symlinks_are_never_followed() {
    let w = ws();
    let (envrc, mcp) = (w.ws.join(".envrc"), w.ws.join(".mcp.json"));
    crashed_with(&w, &[&envrc, &mcp]);
    // The placeholder itself replaced by a symlink to an empty directory.
    let elsewhere = w.root.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join(".mcp.json")).unwrap();
    std::fs::remove_dir(&mcp).unwrap();
    std::os::unix::fs::symlink(elsewhere.join(".mcp.json"), &mcp).unwrap();
    // The workspace moved aside and its path made a symlink: once to the
    // same tree, which holds the very placeholder.
    let moved = w.root.join("ws.old");
    std::fs::rename(&w.ws, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &w.ws).unwrap();
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept, r.dropped), (0, 0, 2));
    assert!(moved.join(".envrc").is_dir() && elsewhere.join(".mcp.json").is_dir());
}

#[test]
fn a_symlinked_ancestor_to_another_tree_is_never_followed() {
    let w = ws();
    let envrc = w.ws.join(".envrc");
    crashed_with(&w, &[&envrc]);
    // The workspace's parent swapped for a symlink to a tree that has an
    // empty `.envrc` directory at the same relative path.
    let real = w.root.join("real");
    std::fs::create_dir_all(real.join("ws/.envrc")).unwrap();
    let parent_moved = w.root.join("parent.old");
    std::fs::create_dir(&parent_moved).unwrap();
    std::fs::rename(&w.ws, parent_moved.join("ws")).unwrap();
    // `root/ws` is now a symlink into the other tree.
    std::os::unix::fs::symlink(real.join("ws"), &w.ws).unwrap();
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!(r.removed, 0);
    assert!(real.join("ws/.envrc").is_dir() && parent_moved.join("ws/.envrc").is_dir());
}

#[test]
fn a_placeholder_still_mounted_on_is_kept_and_retried() {
    let w = ws();
    let (envrc, mcp) = (w.ws.join(".envrc"), w.ws.join(".mcp.json"));
    crashed_with(&w, &[&envrc, &mcp]);
    // A sandbox of the crashed daemon still has a mount on `.envrc`.
    let mounted: Mounts = [envrc.clone()].into();
    let r = Registry::default().recover(&w.journal, Some(&mounted));
    assert_eq!((r.removed, r.kept, r.dropped), (1, 1, 0));
    assert!(envrc.is_dir() && !mcp.exists());
    assert_eq!(recovery::read_journal(&w.journal).len(), 1, "kept journaled for the next start");
    // Mounts that cannot be read: nothing is removed.
    let r = Registry::default().recover(&w.journal, None);
    assert_eq!((r.removed, r.kept), (0, 1));
    assert!(envrc.is_dir());
    // Retried while the daemon runs: still mounted, then gone.
    let r2 = Registry::default();
    r2.recover(&w.journal, Some(&mounted));
    assert!(r2.has_kept());
    assert_eq!(r2.retry_kept(Some(&mounted)).kept, 1);
    assert_eq!(r2.retry_kept(None).kept, 1);
    assert_eq!(r2.retry_kept(Some(&none())).removed, 1);
    assert!(!r2.has_kept() && !envrc.exists() && !w.journal.exists());
    // Crashed again, with a sandbox on it at first.
    crashed_with(&w, &[&envrc]);
    assert_eq!(Registry::default().recover(&w.journal, Some(&mounted)).kept, 1);
    // The sandbox is gone at the next start.
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept), (1, 0));
    assert!(!envrc.exists() && !w.journal.exists());
}

#[test]
fn a_kept_entry_stays_journaled_with_the_new_daemons_placeholders() {
    let w = ws();
    let (envrc, mcp) = (w.ws.join(".envrc"), w.ws.join(".mcp.json"));
    crashed_with(&w, &[&envrc]);
    let r = Registry::default();
    r.recover(&w.journal, Some(&[envrc.clone()].into()));
    assert!(r.acquire(&mcp));
    r.release(&mcp);
    let left = recovery::read_journal(&w.journal);
    assert_eq!(left.iter().map(|e| e.path.clone()).collect::<Vec<_>>(), vec![envrc]);
}

#[test]
fn a_failed_or_damaged_journal_never_removes_anything() {
    let w = ws();
    let envrc = w.ws.join(".envrc");
    // The journal cannot be written: placeholders still work.
    let r = Registry::default();
    r.recover(&w.root.join("missing-dir/placeholders.json"), Some(&none()));
    assert!(r.acquire(&envrc) && envrc.is_dir());
    r.release(&envrc);
    assert!(!envrc.exists());
    // Crashed mid-write: a temporary file and a truncated journal.
    std::fs::create_dir(&envrc).unwrap();
    std::fs::write(w.journal.with_extension("tmp"), b"{\"v\":1,\"entr").unwrap();
    std::fs::write(&w.journal, b"{\"v\":1,\"entries\":[{\"path\":").unwrap();
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.kept, r.dropped), (0, 0, 0));
    assert!(envrc.is_dir());
    // An unknown version is not read.
    std::fs::write(&w.journal, b"{\"v\":2,\"entries\":[]}").unwrap();
    assert!(recovery::read_journal(&w.journal).is_empty());
}

#[test]
fn a_journaled_path_that_names_no_protected_entry_is_never_removed() {
    let w = ws();
    let src = w.ws.join("src");
    std::fs::create_dir(&src).unwrap();
    // A journal written by hand (same user) for an ordinary empty directory,
    // with its true identity.
    let e = recovery::Entry::of(&src, Kind::Dir).unwrap();
    recovery::write_journal(&w.journal, &[&e]);
    let r = Registry::default().recover(&w.journal, Some(&none()));
    assert_eq!((r.removed, r.dropped), (0, 1));
    assert!(src.is_dir());
}

#[test]
fn mountinfo_mount_points_are_decoded() {
    let line = "36 35 98:0 /mnt1 /home/a\\040b/.envrc rw,noatime master:1 - ext3 /dev/root rw";
    assert_eq!(recovery::mount_points(line).collect::<Vec<_>>(), vec![PathBuf::from("/home/a b/.envrc")]);
    assert_eq!(recovery::unescape("/a\\134b\\011"), PathBuf::from("/a\\b\t"));
}

/// Positive and negative control for the supplementary mount scan.
#[cfg(target_os = "linux")]
#[test]
fn the_mount_scan_sees_this_processs_mounts() {
    let m = recovery::mounts();
    assert!(m.contains(Path::new("/proc")));
    let d = tempfile::tempdir().unwrap();
    assert!(!m.contains(d.path()));
}

/// Positive and negative control for the evidence recovery relies on: a
/// process of this user with an argument under the sessions directory.
#[cfg(target_os = "linux")]
#[test]
fn a_process_with_an_argument_under_the_sessions_directory_counts_as_a_sandbox() {
    let d = tempfile::tempdir().unwrap();
    let sessions = d.path().join("run/s");
    assert_eq!(sandboxes_alive(&sessions), Some(false));
    // `sh -c 'sleep 30' sh <path>`: the path is in argv, sh ignores it.
    let sock = sessions.join("abc/data.sock");
    let mut child = std::process::Command::new("sh").args(["-c", "sleep 30", "sh"]).arg(&sock).spawn().unwrap();
    let seen = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        sandboxes_alive(&sessions) == Some(true)
    });
    let _ = child.kill();
    let _ = child.wait();
    assert!(seen, "a process whose argv names the sessions directory is seen");
    assert_eq!(sandboxes_alive(&sessions), Some(false));
}
