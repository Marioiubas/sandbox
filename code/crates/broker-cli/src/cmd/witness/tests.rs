use super::*;
use execspec::merkle;
use execspec::proofs::{CONSISTENCY_VERSION, TREE_HEAD_VERSION, to_hex};

/// A host that answers from files: `head` and `proof`.
struct Host {
    d: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        Host { d: tempfile::tempdir().unwrap() }
    }

    fn dir(&self) -> PathBuf {
        self.d.path().join("w")
    }

    /// From now on its log has `n` rows, other ones from row `forked` on.
    fn shows(&self, n: usize, forked: usize) {
        let log: Vec<_> = (0..n).map(|i| merkle::leaf_hash(&[i as u8, (i >= forked) as u8])).collect();
        let genesis = "ab".repeat(32);
        let head = TreeHead {
            version: TREE_HEAD_VERSION.into(),
            genesis: genesis.clone(),
            size: n as u64,
            root: to_hex(&merkle::root(&log)),
            at: 0,
        };
        std::fs::write(self.d.path().join("head"), serde_json::to_vec(&head).unwrap()).unwrap();
        for old in 1..=n {
            let c = Consistency {
                version: CONSISTENCY_VERSION.into(),
                genesis: genesis.clone(),
                old_size: old as u64,
                old_root: to_hex(&merkle::root(&log[..old])),
                new_size: n as u64,
                new_root: head.root.clone(),
                path: merkle::consistency_path(&log, old).unwrap().iter().map(to_hex).collect(),
            };
            std::fs::write(self.d.path().join(format!("proof{old}")), serde_json::to_vec(&c).unwrap()).unwrap();
        }
    }

    /// `sh -c script` in the host's directory; `$2` is what it is asked for.
    fn command(&self, script: &str) -> Vec<String> {
        let s = format!("cd '{}'; {script}", self.d.path().display());
        ["sh", "-c", &s, "host"].map(String::from).to_vec()
    }

    fn honest(&self) -> Vec<String> {
        self.command(r#"if [ "$2" = tree-head ]; then cat head; else cat "proof$4"; fi"#)
    }

    fn update(&self) -> anyhow::Result<Witnessed> {
        update(&self.dir(), "h", 20, &self.honest())
    }
}

#[test]
fn a_host_is_followed_and_a_rewrite_is_remembered() {
    let h = Host::new();
    h.shows(3, 99);
    enrol(&h.dir(), "h", 20, &h.honest()).unwrap();
    let e = update(&h.dir(), "g", 20, &h.honest()).unwrap_err().to_string();
    assert!(e.contains("not enrolled"), "{e}");
    assert!(enrol(&h.dir(), "h", 20, &h.honest()).is_err(), "only once");
    h.shows(7, 99);
    assert_eq!(h.update().unwrap().known().size, 7);
    assert_eq!(h.update().unwrap().known().size, 7);
    assert_eq!(status(&h.dir(), Some(60), false), 0);

    h.shows(9, 2);
    assert_eq!(h.update().unwrap().contradiction().unwrap().0, Contradiction::Rewritten);
    h.shows(9, 99);
    assert!(h.update().unwrap().contradiction().is_some(), "it can show the old log again, and is not believed");
    assert_eq!(status(&h.dir(), None, true), 1);
}

/// What says nothing about the log is not held against the host.
#[test]
fn no_answer_records_nothing() {
    let h = Host::new();
    h.shows(3, 99);
    enrol(&h.dir(), "h", 20, &h.honest()).unwrap();
    let before = std::fs::read(file_of(&h.dir(), "h")).unwrap();
    h.shows(5, 99);
    for (script, says) in [
        ("echo; printf 'no\\033[2Jroute' >&2; exit 255", "route"),
        ("echo hello", "not a broker.tree-head/v1"),
        ("cat head head", "not a broker.tree-head/v1"),
        ("head -c 3000000 /dev/zero", "larger than 1 MiB"),
        ("head -c 3000000 /dev/zero >&2; exit 1", "failed"),
        (r#"[ "$2" = tree-head ] && cat head"#, "failed"),
        (r#"if [ "$2" = tree-head ]; then cat head; else cat proof2; fi"#, "other tree heads"),
    ] {
        let e = update(&h.dir(), "h", 20, &h.command(script)).unwrap_err().to_string();
        assert!(e.contains(says), "{script}: {e}");
    }
    assert!(update(&h.dir(), "h", 20, &["/nonexistent/ssh".into()]).is_err());
    let t = Instant::now();
    let e = update(&h.dir(), "h", 1, &h.command("exec sleep 30")).unwrap_err().to_string();
    assert!(e.contains("within 1 s") && t.elapsed() < Duration::from_secs(10), "{e}");
    assert_eq!(std::fs::read(file_of(&h.dir(), "h")).unwrap(), before);
    assert_eq!(h.update().unwrap().known().size, 5, "and it goes on");
}

#[test]
fn only_files_nobody_else_can_write_are_believed() {
    use std::os::unix::fs::PermissionsExt;
    let h = Host::new();
    h.shows(3, 99);
    enrol(&h.dir(), "h", 20, &h.honest()).unwrap();
    let p = file_of(&h.dir(), "h");
    let mode = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    for (what, open, shut) in [(&p, 0o620, 0o600), (&h.dir(), 0o770, 0o700)] {
        mode(what, open);
        assert!(load(&h.dir(), "h").unwrap_err().to_string().contains("nobody else may write"), "{what:?}");
        assert!(h.update().is_err());
        assert_eq!(status(&h.dir(), None, false), 1);
        mode(what, shut);
        load(&h.dir(), "h").unwrap();
    }
    std::fs::copy(&p, file_of(&h.dir(), "g")).unwrap();
    assert!(load(&h.dir(), "g").unwrap_err().to_string().contains("is about h"), "one host's file for another");
    std::fs::remove_file(file_of(&h.dir(), "g")).unwrap();
    // A link is refused even if what it leads to is right in every other way.
    let elsewhere = h.d.path().join("elsewhere");
    let right = std::fs::read_to_string(&p).unwrap().replace("\"host\":\"h\"", "\"host\":\"g\"");
    std::fs::write(&elsewhere, right).unwrap();
    mode(&elsewhere, 0o600);
    std::fs::copy(&elsewhere, file_of(&h.dir(), "g")).unwrap();
    load(&h.dir(), "g").unwrap();
    std::fs::remove_file(file_of(&h.dir(), "g")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, file_of(&h.dir(), "g")).unwrap();
    assert!(load(&h.dir(), "g").is_err(), "a link");
    assert!(load(&h.dir(), "../w/h").is_err());
}

#[test]
fn a_host_that_was_not_seen_lately_is_a_problem() {
    let head =
        TreeHead { version: TREE_HEAD_VERSION.into(), genesis: "ab".repeat(32), size: 3, root: "cd".repeat(32), at: 0 };
    let w = Witnessed::enrol("h", &head, 1000, 1001).unwrap();
    assert_eq!(wrong(&w, 1060, Some(60)), None);
    assert!(wrong(&w, 1061, Some(60)).unwrap().contains("61 s"));
    assert!(wrong(&w, 999, Some(60)).is_some(), "the clock went back");
    assert_eq!(wrong(&w, 9999, None), None);
}

/// The contradiction is told, and kept, although this machine's clock was
/// ahead at the last look.
#[test]
fn a_clock_that_went_back_hides_no_contradiction() {
    let h = Host::new();
    h.shows(3, 99);
    let ahead = brokerd::clock::now() + 9000;
    let head = tree_head(&h.honest(), Duration::from_secs(20)).unwrap();
    std::fs::DirBuilder::new().mode(0o700).create(h.dir()).unwrap();
    store(&h.dir(), &Witnessed::enrol("h", &head, ahead, ahead).unwrap()).unwrap();
    assert!(h.update().unwrap_err().to_string().contains("clock"), "a look that finds nothing waits");
    h.shows(3, 1);
    assert_eq!(h.update().unwrap().contradiction(), Some((Contradiction::Rewritten, ahead)));
    assert!(load(&h.dir(), "h").unwrap().contradiction().is_some());
}
