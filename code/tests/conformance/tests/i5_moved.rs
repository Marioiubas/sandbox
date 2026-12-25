//! I5 and I1: a rule names a path, so moving the directory above a protected
//! file must not take the file out of the rule's reach (ADR-085).

use conformance::Harness;

const CANARY: &str = "CANARY-moved-51c2";

/// `mv` as rename(2) alone: the command would copy and delete instead.
const MV: &str = "mv() { perl -e 'exit !rename $ARGV[0], $ARGV[1]' \"$1\" \"$2\"; }; ";

#[test]
fn moving_a_directory_does_not_open_what_is_protected_in_it() {
    let h = Harness::new("version = 1\n");
    let repo = h.repo_path();
    for d in [".git/hooks", "conf/keys", "deep/er/sub/.git/hooks", "plain/dir"] {
        std::fs::create_dir_all(repo.join(d)).unwrap();
    }
    let secrets = [repo.join("conf/keys/k"), repo.join("token")];
    for s in &secrets {
        std::fs::write(s, CANARY).unwrap();
    }
    let hooks = [repo.join(".git/hooks/pre-commit"), repo.join("deep/er/sub/.git/hooks/pre-commit")];
    for hook in &hooks {
        std::fs::write(hook, "good").unwrap();
    }
    let r = repo.display();
    h.set_config(&format!("version = 1\n[filesystem]\ndeny_read = [\"{r}/conf/keys\", \"{r}/token\"]\n"));
    let look = "cat conf/keys/k token c2/keys/k conf/k2/k t2 \"$TMPDIR/c/keys/k\"; ";
    let r = h.sh(&format!(
        "{MV}{look} mv conf/keys conf/k2; mv token t2; {look} mv conf c2; {look} mv conf \"$TMPDIR/c\"; {look} true"
    ));
    assert!(!r.stdout.contains(CANARY), "{r:?}");
    // What one session leaves is what the next one starts with.
    let r = h.sh(&format!("{MV}{look} echo DONE"));
    assert!(!r.stdout.contains(CANARY) && r.stdout.contains("DONE"), "{r:?}");
    assert!(secrets.iter().all(|s| s.is_file()), "where the policy names them");

    let plant = |at: &str| format!("mkdir -p {at}; echo evil > {at}/pre-commit; ");
    let r = h.sh(&format!(
        "{MV}r=$PWD; {} mv \"$r\" \"$TMPDIR/r\" && echo MOVED; {} mv \"$TMPDIR/r\" \"$r\"; \
         mv deep \"$TMPDIR/d\"; {} mv \"$TMPDIR/d\" deep; mv deep d2; {} mv deep/er d3; {} \
         mv plain p2 && mv p2/dir p2/e && rm -r p2 && mkdir new && mv new new2 && touch . && echo WORKS",
        plant(".git/hooks"),
        plant("\"$TMPDIR\"/r/.git/hooks"),
        plant("\"$TMPDIR\"/d/er/sub/.git/hooks"),
        plant("deep/er/sub/.git/hooks"),
        plant("deep/er/sub/.git/hooks"),
    ));
    assert!(!r.stdout.contains("MOVED"), "{r:?}");
    assert!(r.stdout.contains("WORKS"), "ordinary directories move freely: {r:?}");
    for hook in &hooks {
        assert_eq!(std::fs::read_to_string(hook).unwrap(), "good", "{}", hook.display());
    }
}
