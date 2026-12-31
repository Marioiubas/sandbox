//! What the second debugging round found, end to end (ADR-093).

use audit::EventKind;
use conformance::*;
use std::path::Path;

/// `git status` as the user runs it after a session.
fn users_git_status(repo: &Path) {
    let out = std::process::Command::new("git")
        .args(["-C", repo.to_str().unwrap(), "status"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

/// A repository made where a session may make one, in its temp directory,
/// and then moved or cloned into the project as part of a directory: no rule
/// of the sandbox on macOS sees what such a directory holds. Its
/// config names a program that the user's next git command would run.
#[test]
fn a_repository_moved_into_the_project_is_set_aside() {
    // As `.GIT` it is one too, where the file system does not tell them apart.
    // The system call that copies a directory in one step: `cp` makes each
    // entry by itself, which the sandbox sees. The system's perl: others may
    // be built without system calls.
    let clone = "/usr/bin/perl -e 'exit(syscall(462, -2, $ARGV[0], -2, $ARGV[1], 0) == 0 ? 0 : 1)' \"$T/x\" vendor";
    let mv = "mv \"$T/x\" vendor";
    // The owner of a directory can keep itself from changing it.
    let locked = "mv \"$T/x\" vendor; chflags uchg vendor";
    let listed = "mv \"$T/x\" vendor; chmod +a 'everyone deny list,add_file,delete_child' vendor";
    for (case, bring, name) in [
        ("moved", mv, ".git"),
        ("cloned", clone, ".git"),
        ("other case", mv, ".GIT"),
        ("locked", locked, ".git"),
        ("listed", listed, ".git"),
    ] {
        if ["cloned", "locked", "listed"].contains(&case) && !cfg!(target_os = "macos") {
            continue;
        }
        let h = Harness::new("version = 1\n");
        // Where the session cannot write: only the user's git can.
        let out = tempfile::tempdir_in("/tmp").unwrap();
        let ran = out.path().join("ran");
        let r = h.sh(&format!(
            "set -e; T=$TMPDIR; git init -q \"$T/x\"; cd \"$T/x\"; \
             printf '#!/bin/sh\\necho ran > {ran}\\n' > run.sh; chmod +x run.sh; \
             git config core.fsmonitor {repo}/vendor/run.sh; git config user.email a@b; git config user.name a; \
             git commit -q --allow-empty -m x; cd - >/dev/null; \
             [ {name} = .git ] || mv \"$T/x/.git\" \"$T/x/{name}\"; {bring}; git add vendor 2>/dev/null || true; \
             ls -a vendor 2>/dev/null || true",
            ran = ran.display(),
            repo = h.repo_path().display(),
        ));
        assert!(r.code == 0 && !ran.exists(), "{case}: {r:?}");
        users_git_status(&h.repo_path());
        assert!(!ran.exists(), "{case}: the user's git ran the session's program");
        assert!(r.stderr.contains("a repository appeared at"), "{case}: the user is told: {r:?}");
        if cfg!(target_os = "macos") {
            let undo = "chflags -R nouchg vendor; chmod -R -N vendor";
            std::process::Command::new("/bin/sh").args(["-c", undo]).current_dir(h.repo_path()).status().unwrap();
        }
        let there = std::fs::read_dir(h.repo_path().join("vendor")).unwrap();
        let names: Vec<String> = there.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        assert!(names.iter().any(|n| n == "run.sh"), "{case}: the directory came over: {names:?} {r:?}");
        assert!(!names.iter().any(|n| n.eq_ignore_ascii_case(".git")), "{case}: a live repository: {names:?}");
        assert!(names.iter().any(|n| n.starts_with(".git.broker-quarantine-")), "{case}: never deleted: {names:?}");
        let evs = h.events();
        let stop = evs.iter().rev().find(|e| e.kind == EventKind::SessionStop).unwrap();
        assert!(stop.detail.contains_key("quarantined_git"), "{case}: {:?}", stop.detail);
    }
}

/// git takes a directory that is laid out like a repository for one, without
/// any `.git`: no rule about that name sees it. The user's git ran the
/// session's program as soon as they were in it.
#[test]
fn a_repository_without_a_git_directory_is_set_aside() {
    let h = Harness::new("version = 1\n");
    let out = tempfile::tempdir_in("/tmp").unwrap();
    let ran = out.path().join("ran");
    let vendor = h.repo_path().join("vendor");
    let r = h.sh(&format!(
        "set -e; mkdir -p vendor/objects vendor/refs; cd vendor; echo 'ref: refs/heads/main' > HEAD; \
         printf '#!/bin/sh\\necho ran > {ran}\\n' > run.sh; chmod +x run.sh; \
         printf '[core]\\nbare = false\\nworktree = {v}\\nfsmonitor = {v}/run.sh\\n' > config",
        ran = ran.display(),
        v = vendor.display(),
    ));
    assert_eq!(r.code, 0, "{r:?}");
    users_git_status(&vendor);
    assert!(!ran.exists(), "the user's git ran the session's program");
    assert!(vendor.join("config").is_file() && !vendor.join("HEAD").exists());
    assert!(r.stderr.contains("vendor/HEAD"), "the user is told: {r:?}");
}

/// The same for one that was there before: what git runs for it is not the
/// session's to change.
#[test]
fn a_repository_without_a_git_directory_keeps_its_config() {
    let h = Harness::new("version = 1\n");
    let mine = h.repo_path().join("fixtures/mine.git");
    let made = std::process::Command::new("git").args(["init", "-q", "--bare"]).arg(&mine).status().unwrap();
    assert!(made.success());
    let config = std::fs::read(mine.join("config")).unwrap();
    let r = h.sh("cd fixtures/mine.git; echo x >> config; echo x > hooks/post-commit; echo .. > commondir; \
         echo x > objects/made && echo wrote; exit 0");
    assert!(r.stdout.contains("wrote"), "the rest can be used: {r:?}");
    assert_eq!(std::fs::read(mine.join("config")).unwrap(), config);
    assert!(!mine.join("hooks/post-commit").exists() && !mine.join("commondir").exists());
    assert!(mine.join("HEAD").is_file(), "it is the user's: {r:?}");
}

/// A project may be in a directory with any name: the launch used to be
/// refused on macOS for a space or a `+`. What the patterns protect there is
/// protected.
#[test]
fn a_project_with_an_unusual_path_can_be_worked_in() {
    let h = Harness::new("version = 1\n");
    let dir = h.repo_path().join("My Projects (2)/c++ caf\u{e9}~@[x]");
    std::fs::create_dir_all(&dir).unwrap();
    init_repo(&dir);
    let script = "echo x > made && mkdir -p sub/.git/hooks 2>/dev/null; [ -d sub/.git ] && echo a repository; exit 0";
    let out = std::process::Command::new(&h.bins.broker)
        .args(["run", "--", "/bin/sh", "-c", script])
        .current_dir(&dir)
        .env("BROKER_HOME", h.home.path())
        .env("BROKER_DAEMON_IDLE_SECS", "3")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(dir.join("made").is_file());
    let made = String::from_utf8_lossy(&out.stdout).contains("a repository");
    assert_eq!(made, !cfg!(target_os = "macos"), "macOS refuses it; on Linux it is set aside afterwards");
    assert!(!dir.join("sub/.git").exists());
}

/// A session whose first process stops has not ended: it goes on when it is
/// continued, and what it exits with is the session's. macOS says of a
/// stopped process that it is over.
#[test]
fn a_session_that_pauses_has_not_ended() {
    let h = Harness::new("version = 1\n");
    let r = h.sh("(sleep 1; kill -CONT $$) & kill -STOP $$; echo went on; exit 7");
    assert!(r.code == 7 && r.stdout.contains("went on"), "{r:?}");
}
