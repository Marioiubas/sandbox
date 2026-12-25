//! Phase 21 (ADR-087): a witness on another machine follows a host's audit
//! log, end to end through the real CLI, daemon and sandbox.
//!
//! What is shown:
//! - a receipt is checked against what the witness knows of that host, and
//!   says when its log had it, by the witness's clock;
//! - a log that is rewritten, or deleted and begun again, contradicts what was
//!   witnessed, for good, and that host's receipts are then refused.
//!
//! What is not shown, because it is not claimed: that a host tells the truth
//! when it writes a row, or who answers on the channel the operator chose.

use conformance::{Harness, ProbeResult};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

struct Ws {
    _d: tempfile::TempDir,
    path: PathBuf,
}

fn workspace() -> Ws {
    let d = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let path = d.path().canonicalize().unwrap();
    Ws { _d: d, path }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn dir(h: &Harness) -> PathBuf {
    let d = h.config_dir().parent().unwrap().join("proofs");
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn p(x: &Path) -> &str {
    x.to_str().unwrap()
}

/// Run one workload with `--receipt`; the receipt's path.
fn exec(h: &Harness, ws: &Path, tag: &str, challenge: Option<&str>) -> PathBuf {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    let mut req = json!({
        "version": "broker.exec/v1",
        "workspace_id": "ws-p",
        "workload_id": "eval-1",
        "attempt_id": tag,
        "argv": ["sh", "-c", "echo ok > out.txt"],
        "workspace": ws.display().to_string(),
        "outputs": [{"path": "out.txt"}],
        "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy),
        "not_after": now() + 600,
    });
    if let Some(c) = challenge {
        req["challenge"] = c.into();
    }
    let d = dir(h);
    let (rq, rs, rc) = (d.join(format!("{tag}.req")), d.join(format!("{tag}.res")), d.join(format!("{tag}.receipt")));
    std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", p(&rq), "--result", p(&rs), "--receipt", p(&rc)]);
    assert!(rc.exists(), "no receipt: {out:?}");
    rc
}

fn ok(out: ProbeResult) -> String {
    assert_eq!(out.code, 0, "{out:?}");
    out.stdout
}

/// Edit row `seq` and re-chain everything after it, as a host user can.
fn rechain_after_editing(db: &Path, seq: i64) {
    let c = rusqlite::Connection::open(db).unwrap();
    let body: Vec<u8> = c.query_row("SELECT body FROM events WHERE seq = ?1", [seq], |r| r.get(0)).unwrap();
    let mut v: Value = serde_json::from_slice(&body).unwrap();
    v["detail"]["edited"] = true.into();
    c.execute("UPDATE events SET body = ?1 WHERE seq = ?2", rusqlite::params![serde_json::to_vec(&v).unwrap(), seq])
        .unwrap();
    let mut prev: Vec<u8> = if seq == 1 {
        c.query_row("SELECT genesis FROM meta", [], |r| r.get(0)).unwrap()
    } else {
        c.query_row("SELECT hash FROM events WHERE seq = ?1", [seq - 1], |r| r.get(0)).unwrap()
    };
    let rows: Vec<(i64, Vec<u8>)> = c
        .prepare("SELECT seq, body FROM events WHERE seq >= ?1 ORDER BY seq")
        .unwrap()
        .query_map([seq], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (s, body) in rows {
        let mut h = Sha256::new();
        h.update(&prev);
        h.update(&body);
        let hash = h.finalize().to_vec();
        c.execute("UPDATE events SET prev = ?1, hash = ?2 WHERE seq = ?3", rusqlite::params![prev, hash, s]).unwrap();
        prev = hash;
    }
}

/// The witness: the same program, with a home of its own. It reaches the host
/// through `env`, which gives `broker` there the host's home, as ssh would.
struct Witness<'a> {
    h: &'a Harness,
    d: tempfile::TempDir,
}

impl Witness<'_> {
    fn dir(&self) -> String {
        self.d.path().join("w").display().to_string()
    }

    fn broker(&self, args: &[&str]) -> ProbeResult {
        let mut c = std::process::Command::new(&self.h.bins.broker);
        c.args(args).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", self.d.path());
        ProbeResult::from(c.output().unwrap())
    }

    fn ask(&self, what: &str, host: &str) -> ProbeResult {
        let home = format!("BROKER_HOME={}", self.h.home.path().display());
        let broker = self.h.bins.broker.display().to_string();
        self.broker(&["witness", what, "--dir", &self.dir(), "--host", host, "--", "env", &home, &broker])
    }

    fn size(&self) -> String {
        let r = self.broker(&["witness", "status", "--dir", &self.dir(), "--json"]);
        let v: Value = serde_json::from_str(&r.stdout).unwrap();
        v[0]["size"].to_string()
    }

    fn check(&self, receipt: &Path, proof: &Path, host: &str, challenge: &str) -> ProbeResult {
        let d = self.dir();
        let of = ["receipt", "verify", p(receipt), "--proof", p(proof), "--witnessed", &d, "--host", host];
        self.broker(&[&of[..], &["--challenge", challenge]].concat())
    }
}

#[test]
fn a_witness_says_whose_receipt_it_is_until_that_log_is_changed() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let w = Witness { h: &h, d: tempfile::tempdir().unwrap() };
    exec(&h, &ws.path, "att-1", None);
    let enrolled = ok(w.ask("enrol", "build-1"));
    let shown: Value = serde_json::from_str(&ok(h.broker(&["audit", "tree-head"]))).unwrap();
    assert!(enrolled.contains(shown["genesis"].as_str().unwrap()), "{enrolled}");

    // A receipt from after that is checked once the witness looked again.
    let ch = "d4".repeat(16);
    let rc = exec(&h, &ws.path, "att-2", Some(&ch));
    let proof = dir(&h).join("proof");
    let prove = |size: &str| {
        let r = h.broker(&["receipt", "prove", p(&rc), "--size", size]);
        std::fs::write(&proof, &r.stdout).unwrap();
        r.code
    };
    assert_ne!(prove(&w.size()), 0, "the witnessed log does not have it yet");
    ok(w.ask("update", "build-1"));
    assert_eq!(prove(&w.size()), 0);
    let out = ok(w.check(&rc, &proof, "build-1", &ch));
    assert!(out.contains("build-1 showed a log with the anchor by") && out.contains("did not (this"), "{out}");
    assert!(out.contains("unauthenticated"), "never implies a signature: {out}");
    let another = w.check(&rc, &proof, "build-1", &"e5".repeat(16));
    assert!(another.code == 1 && another.stdout.contains("does not answer"), "{another:?}");

    // Another host's log does not have it, whatever the proof says.
    let h2 = Harness::new("version = 1\n");
    exec(&h2, &ws.path, "att-1", None);
    let w2 = Witness { h: &h2, d: tempfile::tempdir().unwrap() };
    ok(w2.ask("enrol", "build-2"));
    let r = w2.check(&rc, &proof, "build-2", &ch);
    assert!(r.code == 1 && r.stdout.contains("was witnessed on build-2"), "{r:?}");
    assert_eq!(w2.check(&rc, &proof, "build-1", &ch).code, 1, "nor one that is not enrolled");
    // Neither does this machine's own log stand in for the witness.
    let own = h.broker(&["receipt", "verify", p(&rc), "--proof", p(&proof)]);
    assert_ne!(own.code, 0, "{own:?}");

    // Half a request is refused, never answered with a lesser check: this
    // host's log alone would accept the receipt.
    ok(h.broker(&["receipt", "verify", p(&rc)]));
    let (d, db) = (w.dir(), h.audit_db());
    let (d, db, pr) = (d.as_str(), p(&db), p(&proof));
    for half in [
        &["--witnessed", d, "--host", "build-1", "--audit", db][..],
        &["--witnessed", d, "--host", "build-1", "--witness", db],
        &["--witnessed", d, "--host", "build-1"],
        &["--witnessed", d, "--proof", pr],
        &["--host", "build-1"],
        &["--host", "build-1", "--audit", db],
        &["--proof", pr, "--host", "build-1"],
        &["--proof", pr, "--tree-heads", db, "--host", "build-1"],
        &["--proof", pr, "--tree-heads", db, "--witnessed", d, "--host", "build-1"],
        &["--proof", pr, "--witnessed", d, "--host", "build-1", "--audit", db],
        &["--tree-heads", db, "--audit", db],
    ] {
        let r = h.broker(&[&["receipt", "verify", p(&rc)], half].concat());
        assert!(r.code != 0 && !r.stdout.contains("receipt OK"), "{half:?}: {r:?}");
    }

    // The host's user edits a row and chains the rest again. Its own check
    // finds nothing; the witness does, and remembers it.
    ok(h.broker(&["daemon", "stop"]));
    let db = h.audit_db();
    let good = std::fs::read(&db).unwrap();
    rechain_after_editing(&db, 2);
    ok(h.broker(&["audit", "verify"]));
    let r = w.ask("update", "build-1");
    assert!(r.code == 1 && r.stderr.contains("CONTRADICTS"), "{r:?}");
    std::fs::write(&db, good).unwrap();
    assert_eq!(w.ask("update", "build-1").code, 1, "the old log is no way back");
    let r = w.check(&rc, &proof, "build-1", &ch);
    assert!(r.code == 1 && r.stdout.contains("contradicted"), "{r:?}");
    assert_eq!(w.broker(&["witness", "status", "--dir", &w.dir()]).code, 1);
}

/// Deleting the log also deletes what it remembers, such as the editions of
/// managed files (ADR-086). A witness notices.
#[test]
fn a_log_that_is_deleted_and_begun_again_is_noticed() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let w = Witness { h: &h, d: tempfile::tempdir().unwrap() };
    assert_eq!(w.ask("enrol", "h").code, 2, "it has no log yet");
    exec(&h, &ws.path, "att-1", None);
    ok(w.ask("enrol", "h"));
    ok(h.broker(&["daemon", "stop"]));
    let db = h.audit_db();
    for f in [db.clone(), db.with_extension("db-wal"), db.with_extension("db-shm")] {
        let _ = std::fs::remove_file(f);
    }
    let r = w.ask("update", "h");
    assert!(r.code == 2 && r.stderr.contains("nothing recorded"), "no log is no answer: {r:?}");
    exec(&h, &ws.path, "att-2", None);
    let r = w.ask("update", "h");
    assert!(r.code == 1 && r.stderr.contains("another audit log"), "{r:?}");
}

/// What a host sends never reaches the witness's terminal as a command.
#[test]
fn a_host_cannot_write_to_the_witness_terminal() {
    let h = Harness::new("version = 1\n");
    let w = Witness { h: &h, d: tempfile::tempdir().unwrap() };
    let lie = "\\u001b[2K\\u202ebuild-1: enrolled\\n";
    let out = format!("printf '%s' '{{\"{lie}\":0}}'");
    let err = "printf '\\033[2K\\nbuild-1: enrolled' >&2; exit 1";
    for script in [out.as_str(), err] {
        let r = w.broker(&["witness", "enrol", "--dir", &w.dir(), "--host", "build-1", "--", "sh", "-c", script]);
        assert_eq!(r.code, 2, "{r:?}");
        assert!(r.stderr.contains("enrolled") && r.stdout.is_empty(), "{r:?}");
        let bad = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!r.stderr.contains(bad) && r.stderr.lines().count() == 1, "{r:?}");
    }
    let receipt = w.d.path().join("receipt");
    std::fs::write(&receipt, format!("{{\"{lie}\":0}}")).unwrap();
    let r = w.broker(&["receipt", "verify", p(&receipt), "--audit", "/nonexistent"]);
    assert!(r.code != 0 && !r.stdout.contains('\u{1b}'), "{r:?}");
}
