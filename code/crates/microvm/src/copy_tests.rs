use super::*;
use std::os::unix::fs::symlink;

fn tree() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let ws = root.join("ws");
    std::fs::create_dir_all(ws.join("a/b")).unwrap();
    std::fs::write(ws.join("a/b/f"), "deep").unwrap();
    std::fs::write(ws.join("run.sh"), "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(ws.join("run.sh"), std::fs::Permissions::from_mode(0o4755)).unwrap();
    std::fs::write(root.join("outside"), "SECRET").unwrap();
    let out = root.join("copy");
    (d, ws, out)
}

#[test]
fn a_copy_keeps_the_tree_and_leaves_out_what_is_denied() {
    let (_d, ws, to) = tree();
    std::fs::write(ws.join("secret"), "s").unwrap();
    std::fs::create_dir(ws.join("keys")).unwrap();
    std::fs::write(ws.join("keys/k"), "s").unwrap();
    symlink("../outside", ws.join("link")).unwrap();
    symlink("/", ws.join("root")).unwrap();
    std::fs::set_permissions(ws.join("a/b/f"), std::fs::Permissions::from_mode(0o444)).unwrap();
    let _sock = std::os::unix::net::UnixListener::bind(ws.join("sock")).unwrap();
    nix::unistd::mkfifo(&ws.join("pipe"), Mode::from_bits_truncate(0o600)).unwrap();
    let n = stage(&ws, &to, &[ws.join("secret"), ws.join("keys")], 1 << 20).unwrap();
    assert_eq!(n, Copied { files: 4, bytes: 14, withheld: 4 });
    assert_eq!(std::fs::read_to_string(to.join("a/b/f")).unwrap(), "deep");
    // Links stay links: nothing outside is ever read.
    assert_eq!(std::fs::read_link(to.join("link")).unwrap(), Path::new("../outside"));
    assert_eq!(std::fs::read_link(to.join("root")).unwrap(), Path::new("/"));
    let m = |p: &Path| std::fs::metadata(p.join("run.sh")).unwrap();
    assert_eq!(m(&to).mode() & 0o7777, 0o755, "setuid does not travel");
    assert_eq!(std::fs::metadata(to.join("a/b/f")).unwrap().mode() & 0o7777, 0o444, "read-only stays so");
    assert_eq!(m(&to).modified().unwrap(), m(&ws).modified().unwrap());
    for gone in ["secret", "keys", "sock", "pipe"] {
        assert!(std::fs::symlink_metadata(to.join(gone)).is_err(), "{gone}");
    }
}

#[test]
fn a_workspace_over_its_bound_is_refused_not_cut() {
    let (_d, ws, to) = tree();
    assert_eq!(stage(&ws, &to, &[], 14).unwrap().bytes, 14);
    let e = stage(&ws, &to.with_extension("2"), &[], 13).unwrap_err();
    assert_eq!(e.downcast_ref::<TooLarge>(), Some(&TooLarge(13)));
}

#[test]
fn digests_are_of_regular_files_reached_without_a_link() {
    let (_d, ws, _) = tree();
    assert_eq!(digest(&ws, "a/b/f").unwrap(), hex::encode(Sha256::digest(b"deep")));
    symlink("a", ws.join("l")).unwrap();
    symlink("a/b/f", ws.join("lf")).unwrap();
    for bad in ["l/b/f", "lf", "a", "../outside", "/etc/passwd", "", "a/./b/f/", "nope"] {
        // `a/./b/f/` normalises to plain names, which is the same file.
        assert_eq!(digest(&ws, bad).is_ok(), bad == "a/./b/f/", "{bad}");
    }
}

fn outs(root: &Path, files: &[&str]) -> PathBuf {
    let from = root.join("out");
    std::fs::create_dir(&from).unwrap();
    for (i, f) in files.iter().enumerate() {
        write_new(&from.join(i.to_string()), f.as_bytes()).unwrap();
    }
    from
}

fn names(p: &Path) -> Vec<String> {
    let mut v: Vec<_> =
        std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[test]
fn outputs_replace_files_and_make_directories() {
    let (d, ws, _) = tree();
    let from = outs(d.path(), &["new", "deeper"]);
    std::fs::set_permissions(from.join("0"), std::fs::Permissions::from_mode(0o700)).unwrap();
    publish(&from, &ws, &["a/b/f".into(), "dist/x/y".into()]).unwrap();
    assert_eq!(std::fs::read_to_string(ws.join("a/b/f")).unwrap(), "new");
    assert_eq!(std::fs::metadata(ws.join("a/b/f")).unwrap().mode() & 0o100, 0o100);
    assert_eq!(std::fs::read_to_string(ws.join("dist/x/y")).unwrap(), "deeper");
    assert_eq!(names(&ws.join("a/b")), ["f"], "nothing is left beside it");
}

/// One output that cannot be put back leaves all the places as they were.
#[test]
fn a_bad_output_publishes_none_and_never_leaves_the_workspace() {
    let (d, ws, _) = tree();
    let from = outs(d.path(), &["new", "evil"]);
    symlink("..", ws.join("up")).unwrap();
    symlink("../outside", ws.join("l")).unwrap();
    for bad in ["up/outside", "l", "a", "../outside", "a/b/f/g"] {
        assert!(publish(&from, &ws, &["a/b/f".into(), bad.into()]).is_err(), "{bad}");
        assert_eq!(std::fs::read_to_string(ws.join("a/b/f")).unwrap(), "deep", "{bad}");
        assert_eq!(names(&ws.join("a/b")), ["f"], "{bad}");
    }
    // One the guest did not return.
    assert!(publish(&from, &ws, &["a/b/f".into(), "x".into(), "y".into()]).is_err());
    assert_eq!(std::fs::read_to_string(d.path().join("outside")).unwrap(), "SECRET");
    assert!(!ws.join("x").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_sparse_copy_is_equal_and_stays_sparse() {
    use std::os::unix::fs::FileExt;
    let d = tempfile::tempdir().unwrap();
    let open = |n| File::options().read(true).write(true).create_new(true).open(d.path().join(n)).unwrap();
    let (a, b) = (open("a"), open("b"));
    a.set_len(64 << 20).unwrap();
    a.write_all_at(b"start", 0).unwrap();
    a.write_all_at(b"middle", 33 << 20).unwrap();
    sparse(&a, &b, 64 << 20).unwrap();
    assert!(std::fs::read(d.path().join("a")).unwrap() == std::fs::read(d.path().join("b")).unwrap());
    assert!(b.metadata().unwrap().blocks() * 512 < 8 << 20);
}

/// Staged outputs are in their places only once committed (ADR-076): an
/// attempt that is revoked meanwhile leaves none, and two attempts may stage
/// in one workspace at once.
#[test]
fn staged_outputs_are_in_place_only_once_committed() {
    let d = tempfile::tempdir().unwrap();
    let (from, ws) = (d.path().join("from"), d.path().join("ws"));
    for p in [&from, &ws] {
        std::fs::create_dir(p).unwrap();
    }
    std::fs::write(from.join("0"), "new").unwrap();
    std::fs::write(ws.join("f"), "old").unwrap();
    let have = || (std::fs::read_to_string(ws.join("f")).unwrap(), std::fs::read_dir(&ws).unwrap().count());
    let one = stage_outputs(&from, &ws, &["f".into()], &|| true).unwrap();
    let two = stage_outputs(&from, &ws, &["f".into()], &|| true).unwrap();
    assert_eq!(have(), ("old".into(), 3));
    drop(one);
    assert_eq!(have(), ("old".into(), 2));
    two.commit().unwrap();
    assert_eq!(have(), ("new".into(), 1));
}

/// ADR-082: it is asked while a large file is copied, and leaves nothing.
#[test]
fn staging_stops_when_it_is_told_to() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let (from, ws) = (root.join("from"), root.join("ws"));
    for p in [&from, &ws] {
        std::fs::create_dir(p).unwrap();
    }
    File::create(from.join("0")).unwrap().set_len(3 * PART).unwrap();
    let asked = std::cell::Cell::new(0);
    let go_on = || asked.replace(asked.get() + 1) < 2;
    assert!(stage_outputs(&from, &ws, &["f".into()], &go_on).is_err());
    assert_eq!(asked.get(), 3, "asked as it goes on, and not after a no");
    assert_eq!(std::fs::read_dir(&ws).unwrap().count(), 0, "something was left");
}
