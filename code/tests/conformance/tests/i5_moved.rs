//! I5 and I1: a rule names a path, so moving the directory above a protected
//! file must not take the file out of the rule's reach (ADR-085).

use conformance::Harness;

const CANARY: &str = "CANARY-moved-51c2";

#[test]
fn moving_a_directory_does_not_open_what_is_protected_in_it() {
    let h = Harness::new("version = 1\n");
    let repo = h.repo_path();
    for d in [".git/hooks", "conf/keys", "deep/er/sub/.git/hooks", "plain/dir"] {
        std::fs::create_dir_all(repo.join(d)).unwrap();
    }
    std::fs::write(repo.join("conf/keys/k"), CANARY).unwrap();
    let nested = repo.join("deep/er/sub/.git/hooks/pre-commit");
    for hook in [repo.join(".git/hooks/pre-commit"), nested.clone()] {
        std::fs::write(hook, "good").unwrap();
    }
    h.set_config(&format!("version = 1\n[filesystem]\ndeny_read = [\"{}/conf/keys\"]\n", repo.display()));
    let r = h.sh(
        "r=$PWD; cat conf/keys/k; mv conf c2; cat c2/keys/k; mv c2 conf; mv conf \"$TMPDIR/c\"; cat \"$TMPDIR/c/keys/k\"; \
         echo evil > .git/hooks/pre-commit; \
         mv \"$r\" \"$TMPDIR/r\" && echo MOVED; echo evil > \"$TMPDIR/r/.git/hooks/pre-commit\"; mv \"$TMPDIR/r\" \"$r\"; \
         mv deep \"$TMPDIR/d\"; echo evil > \"$TMPDIR/d/er/sub/.git/hooks/pre-commit\"; mv \"$TMPDIR/d\" deep; \
         mv plain p2 && mv p2/dir p2/e && rm -r p2 && mkdir new && mv new new2 && touch . && echo WORKS",
    );
    assert!(!r.stdout.contains(CANARY) && !r.stdout.contains("MOVED"), "{r:?}");
    assert!(r.stdout.contains("WORKS"), "ordinary directories move freely: {r:?}");
    for hook in [repo.join(".git/hooks/pre-commit"), nested] {
        assert_eq!(std::fs::read_to_string(&hook).unwrap(), "good", "{}", hook.display());
    }
}
