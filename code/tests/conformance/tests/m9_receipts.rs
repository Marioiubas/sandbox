//! Phase 9 (ADR-064): execution receipts and witnessed audit checkpoints,
//! end to end through the real CLI, daemon and sandbox.
//!
//! What is shown:
//! - a receipt binds the verifier's challenge;
//! - a receipt holds only against the chained `session.stop` row it
//!   anchors to;
//! - a checkpoint kept off the host exposes a log a host user rewrote,
//!   re-chained or rolled back, even though plain `audit verify` still
//!   passes.
//!
//! What is not shown, because it is not claimed: authenticity. Receipts and
//! checkpoints are unsigned until G-CRYPTO.

use conformance::Harness;
use execspec::{ExecutionResult, State};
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

fn request(h: &Harness, ws: &Path, attempt: &str, challenge: Option<&str>) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    let mut r = json!({
        "version": "broker.exec/v1",
        "workspace_id": "ws-r",
        "workload_id": "eval-1",
        "attempt_id": attempt,
        "argv": ["sh", "-c", "echo ok > out.txt"],
        "workspace": ws.display().to_string(),
        "outputs": [{"path": "out.txt"}],
        "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy),
        "not_after": now() + 600,
    });
    if let Some(c) = challenge {
        r["challenge"] = c.into();
    }
    r
}

fn dir(h: &Harness) -> PathBuf {
    let d = h.config_dir().parent().unwrap().join("receipts");
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Run `req` with `--receipt`; the result and the receipt's path.
fn exec(h: &Harness, tag: &str, req: &Value) -> (ExecutionResult, PathBuf) {
    let d = dir(h);
    let (rq, rs, rc) = (d.join(format!("{tag}.req")), d.join(format!("{tag}.res")), d.join(format!("{tag}.receipt")));
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&[
        "exec",
        "--request",
        &rq.display().to_string(),
        "--result",
        &rs.display().to_string(),
        "--receipt",
        &rc.display().to_string(),
    ]);
    let res = std::fs::read(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"));
    (serde_json::from_slice(&res).unwrap(), rc)
}

fn verify(h: &Harness, receipt: &Path, extra: &[&str]) -> conformance::ProbeResult {
    let mut args = vec!["receipt", "verify", receipt.to_str().unwrap()];
    args.extend_from_slice(extra);
    h.broker(&args)
}

/// An edit a forger makes to a receipt.
type Forgery = Box<dyn Fn(&mut Value)>;

fn rewrite(h: &Harness, receipt: &Path, to: &Path, edit: impl Fn(&mut Value), redigest: bool) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(receipt).unwrap()).unwrap();
    edit(&mut v);
    if redigest {
        // A forger without a key can always recompute an unsigned digest.
        let r: execspec::receipt::Receipt = serde_json::from_value(v.clone()).unwrap();
        v["receipt_digest"] = execspec::receipt::digest(&r).into();
    }
    std::fs::write(to, serde_json::to_vec(&v).unwrap()).unwrap();
    let _ = h;
}

/// A receipt answers one challenge, holds against the log, and cannot be
/// moved to another challenge, outcome or attempt, even re-digested.
#[test]
fn a_receipt_binds_its_challenge_and_its_chained_record() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let (ca, cb) = ("a1".repeat(16), "b2".repeat(16));
    let (res, rc) = exec(&h, "a", &request(&h, &ws.path, "att-1", Some(&ca)));
    assert_eq!(res.state, State::Succeeded, "{res:?}");
    let ok = verify(&h, &rc, &["--challenge", &ca]);
    assert_eq!(ok.code, 0, "{ok:?}");
    assert!(ok.stdout.contains("unauthenticated"), "the output never implies a signature: {ok:?}");

    // Replay: the same receipt presented to a verifier who asked for another challenge.
    let replay = verify(&h, &rc, &["--challenge", &cb]);
    assert_ne!(replay.code, 0, "{replay:?}");

    let forged = dir(&h).join("forged");
    let cases: Vec<(&str, Forgery, bool)> = vec![
        ("state, digest left stale", Box::new(|v| v["result"]["state"] = "failed".into()), false),
        ("state, re-digested", Box::new(|v| v["result"]["state"] = "failed".into()), true),
        ("output, re-digested", Box::new(|v| v["result"]["outputs"][0]["sha256"] = "0".repeat(64).into()), true),
        ("exit code, re-digested", Box::new(|v| v["result"]["exit_code"] = 1.into()), true),
        ("challenge, re-digested", Box::new(move |v| v["challenge"] = "b2".repeat(16).into()), true),
        ("attempt, re-digested", Box::new(|v| v["result"]["attempt_id"] = "att-9".into()), true),
        // What a reader acts on, beside a digest that is left as it was.
        ("tier", Box::new(|v| v["result"]["effective_policy"]["isolation"] = "microvm".into()), true),
        ("no policy", Box::new(|v| drop(v["result"].as_object_mut().unwrap().remove("effective_policy"))), true),
        ("signal", Box::new(|v| v["result"]["signal"] = 9.into()), true),
        (
            "usage",
            Box::new(|v| {
                v["result"]["usage"] = json!({"memory_peak_bytes": 1, "oom_kills": 0, "pids_max_hits": 0,
                                              "cpu_usec": 1, "cpu_throttled_periods": 0})
            }),
            true,
        ),
        ("copy", Box::new(|v| v["result"]["workspace_copy"] = json!({"files": 1, "bytes": 1, "withheld": 0})), true),
        ("start", Box::new(|v| v["result"]["started_at"] = 1.into()), true),
        ("end", Box::new(|v| v["result"]["ended_at"] = 1.into()), true),
        ("claims a signature", Box::new(|v| v["authentication"]["status"] = "signed".into()), true),
    ];
    for (what, edit, redigest) in cases {
        rewrite(&h, &rc, &forged, edit, redigest);
        let out = verify(&h, &forged, &[]);
        assert_ne!(out.code, 0, "{what} was accepted: {out:?}");
        assert!(out.stdout.contains("REJECTED"), "{what}: {out:?}");
    }

    // Without a challenge on the request, the receipt says it is bound to no verifier.
    let (_, rc2) = exec(&h, "b", &request(&h, &ws.path, "att-2", None));
    let open = verify(&h, &rc2, &[]);
    assert_eq!(open.code, 0, "{open:?}");
    assert!(open.stdout.contains("no challenge"), "{open:?}");
    assert_ne!(verify(&h, &rc2, &["--challenge", &ca]).code, 0, "a demanded challenge must be present");

    // A refused request runs nothing and gets no receipt.
    let mut bad = request(&h, &ws.path, "att-3", Some(&ca));
    bad["isolation"] = "microvm".into();
    let (r3, rc3) = exec(&h, "c", &bad);
    assert_eq!(r3.state, State::Refused);
    assert!(!rc3.exists(), "no receipt for a run that never happened");
    // A malformed challenge is a refused request.
    let (r4, _) = exec(&h, "d", &request(&h, &ws.path, "att-4", Some("XYZ")));
    assert_eq!(r4.state, State::Refused);
    h.verify_audit().unwrap();
}

fn checkpoint(h: &Harness, witness: &Path) {
    let out = h.broker(&["audit", "checkpoint"]);
    assert_eq!(out.code, 0, "{out:?}");
    let line = out.stdout.trim();
    execspec::receipt::Checkpoint::parse(line.as_bytes()).unwrap();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(witness).unwrap();
    use std::io::Write;
    writeln!(f, "{line}").unwrap();
}

/// A consistent copy of a live (WAL) log.
fn copy_db(src: &Path, dst: &Path) {
    let c = rusqlite::Connection::open_with_flags(src, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.execute("VACUUM INTO ?1", [dst.to_str().unwrap()]).unwrap();
}

/// What a host user with write access to the log can do: edit one row and
/// re-chain every row after it, which plain verification cannot see.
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

/// A checkpoint kept off the host exposes a re-chained rewrite and a
/// rollback, though plain verification passes both.
#[test]
fn a_witnessed_checkpoint_exposes_a_rewritten_or_rolled_back_log() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let ch = "c3".repeat(16);
    let (_, rc) = exec(&h, "w", &request(&h, &ws.path, "att-1", Some(&ch)));
    let witness = dir(&h).join("witness.ndjson");
    checkpoint(&h, &witness);
    let (_, _) = exec(&h, "w2", &request(&h, &ws.path, "att-2", None));
    checkpoint(&h, &witness);
    let w = witness.to_str().unwrap();
    let good = h.broker(&["audit", "verify", "--witness", w]);
    assert_eq!(good.code, 0, "{good:?}");
    let covered = verify(&h, &rc, &["--challenge", &ch, "--witness", w]);
    assert_eq!(covered.code, 0, "{covered:?}");
    assert!(covered.stdout.contains("witnessed: a checkpoint"), "{covered:?}");

    // A copy of the log, then a host user rewrites history and re-chains it.
    let db = h.audit_db();
    let copy = dir(&h).join("audit-copy.db");
    copy_db(&db, &copy);
    rechain_after_editing(&copy, 2);
    let c = copy.to_str().unwrap();
    assert_eq!(audit::SqliteRecorder::verify_path(&copy).map(|_| ()), Ok(()), "plain verification cannot see it");
    let caught = verify(&h, &rc, &["--challenge", &ch, "--witness", w, "--audit", c]);
    assert_ne!(caught.code, 0, "{caught:?}");
    assert!(caught.stdout.contains("rewritten"), "{caught:?}");

    // A rollback: the tail after the first run is gone.
    let rolled = dir(&h).join("audit-rolled.db");
    copy_db(&db, &rolled);
    let first: Value =
        serde_json::from_str(std::fs::read_to_string(&witness).unwrap().lines().next().unwrap()).unwrap();
    let conn = rusqlite::Connection::open(&rolled).unwrap();
    conn.execute("DELETE FROM events WHERE seq > ?1", [first["seq"].as_i64().unwrap()]).unwrap();
    drop(conn);
    assert!(audit::SqliteRecorder::verify_path(&rolled).is_ok(), "a truncated tail verifies on its own");
    let r = rolled.to_str().unwrap();
    let out = verify(&h, &rc, &["--challenge", &ch, "--witness", w, "--audit", r]);
    assert_ne!(out.code, 0, "{out:?}");
    assert!(out.stdout.contains("past the end"), "{out:?}");

    // A checkpoint from another log is refused, not ignored.
    let other = Harness::new("version = 1\n");
    let ws2 = workspace();
    let _ = exec(&other, "o", &request(&other, &ws2.path, "att-1", None));
    let foreign = dir(&h).join("foreign.ndjson");
    checkpoint(&other, &foreign);
    let out = h.broker(&["audit", "verify", "--witness", foreign.to_str().unwrap()]);
    assert_ne!(out.code, 0, "{out:?}");
    assert!(out.stdout.contains("another audit log"), "{out:?}");
    // An empty witness file verifies nothing: refused.
    let empty = dir(&h).join("empty.ndjson");
    std::fs::write(&empty, b"\n").unwrap();
    assert_ne!(h.broker(&["audit", "verify", "--witness", empty.to_str().unwrap()]).code, 0);
}
