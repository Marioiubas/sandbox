//! Phase 12 (ADR-067): Merkle tree heads, consistency and inclusion proofs
//! over the audit log, end to end through the real CLI, daemon and sandbox.
//!
//! What is shown:
//! - a receipt is checked without the host's log, against a tree head a
//!   witness kept, and forged receipts or proofs are refused;
//! - a witness accepts a newer head only with a proof that the log was
//!   appended to, and refuses a rewritten history, a rollback and a fork.
//!
//! What is not shown, because it is not claimed: authenticity. Heads and
//! proofs are unsigned until G-CRYPTO.

use conformance::{Harness, ProbeResult};
use execspec::merkle;
use execspec::proofs::{Consistency, Inclusion, TreeHead, to_hex};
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

/// Take a tree head and append it to the witness file.
fn witness_head(h: &Harness, witness: &Path) -> TreeHead {
    let line = ok(h.broker(&["audit", "tree-head"]));
    let head = TreeHead::parse(line.trim().as_bytes()).unwrap();
    append(witness, line.trim());
    head
}

fn append(file: &Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
    writeln!(f, "{line}").unwrap();
}

fn write_json<T: serde::Serialize>(path: &Path, v: &T) {
    std::fs::write(path, serde_json::to_vec(v).unwrap()).unwrap();
}

/// A receipt is checked against a witnessed tree head without the log, and
/// neither the receipt nor the proof can be forged past that check.
#[test]
fn a_receipt_is_checked_without_the_log() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let ch = "d4".repeat(16);
    let rc = exec(&h, &ws.path, "att-1", Some(&ch));
    let d = dir(&h);
    let witness = d.join("heads.ndjson");
    let head = witness_head(&h, &witness);

    let proof = d.join("att-1.proof");
    let size = head.size.to_string();
    std::fs::write(&proof, ok(h.broker(&["receipt", "prove", p(&rc), "--size", &size]))).unwrap();
    let inc = Inclusion::parse(&std::fs::read(&proof).unwrap()).unwrap();
    assert_eq!((inc.size, inc.root.as_str()), (head.size, head.root.as_str()));
    assert_eq!(inc.entries.len(), 2, "the session's start and stop rows");

    // The verifier holds the receipt, the proof and its own heads: no log.
    let db = h.audit_db();
    let away = db.with_extension("away");
    std::fs::rename(&db, &away).unwrap();
    let offline = |r: &Path, pf: &Path, w: &Path, extra: &[&str]| {
        let mut a = vec!["receipt", "verify", p(r), "--proof", p(pf), "--tree-heads", p(w)];
        a.extend_from_slice(extra);
        h.broker(&a)
    };
    let good = ok(offline(&rc, &proof, &witness, &["--challenge", &ch]));
    assert!(good.contains("checked without the log"), "{good}");
    assert!(good.contains("unauthenticated"), "never implies a signature: {good}");
    assert_ne!(offline(&rc, &proof, &witness, &["--challenge", &"e5".repeat(16)]).code, 0, "another challenge");

    // A forged receipt, re-digested: the proved rows disagree with it.
    let mut v: Value = serde_json::from_slice(&std::fs::read(&rc).unwrap()).unwrap();
    v["result"]["state"] = "failed".into();
    let r: execspec::receipt::Receipt = serde_json::from_value(v.clone()).unwrap();
    v["receipt_digest"] = execspec::receipt::digest(&r).into();
    let forged = d.join("forged.receipt");
    write_json(&forged, &v);
    let out = offline(&forged, &proof, &witness, &[]);
    assert_ne!(out.code, 0, "{out:?}");
    assert!(out.stdout.contains("REJECTED"), "{out:?}");

    // A forged proof: the stop row's body edited.
    let mut bad = inc.clone();
    bad.entries[1].body = bad.entries[1].body.replace("succeeded", "failed");
    let bad_proof = d.join("bad.proof");
    write_json(&bad_proof, &bad);
    assert_ne!(offline(&rc, &bad_proof, &witness, &[]).code, 0, "an edited row");
    // A proof against a head the witness never saw.
    let mut unseen = inc.clone();
    unseen.root = to_hex(&[7u8; 32]);
    write_json(&bad_proof, &unseen);
    let out = offline(&rc, &bad_proof, &witness, &[]);
    assert!(out.code != 0 && out.stdout.contains("not in the witness file"), "{out:?}");
    // A proof without the start row.
    let mut half = inc.clone();
    half.entries.remove(0);
    write_json(&bad_proof, &half);
    assert_ne!(offline(&rc, &bad_proof, &witness, &[]).code, 0, "no start row");
    // An empty witness file verifies nothing.
    let empty = d.join("empty.ndjson");
    std::fs::write(&empty, b"\n").unwrap();
    assert_ne!(offline(&rc, &proof, &empty, &[]).code, 0);
    // An offline check needs heads; a proof alone is refused by the CLI.
    assert_ne!(h.broker(&["receipt", "verify", p(&rc), "--proof", p(&proof)]).code, 0);
    std::fs::rename(&away, &db).unwrap();
    h.verify_audit().unwrap();
}

/// A consistent copy of a live (WAL) log.
fn copy_db(src: &Path, dst: &Path) {
    let c = rusqlite::Connection::open_with_flags(src, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    c.execute("VACUUM INTO ?1", [dst.to_str().unwrap()]).unwrap();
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

/// The leaves of the log at `db` (chain verified first).
fn leaves(db: &Path) -> Vec<merkle::Hash> {
    audit::verify_leaves(db, &[]).unwrap().hashes.iter().map(|x| merkle::leaf_hash(x)).collect()
}

/// A witness extends its heads only along an append-only log.
#[test]
fn a_witness_accepts_appends_and_refuses_rewrites_rollbacks_and_forks() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let d = dir(&h);
    let witness = d.join("heads.ndjson");
    exec(&h, &ws.path, "att-1", None);
    let old = witness_head(&h, &witness);
    exec(&h, &ws.path, "att-2", None);
    let consistency = |c: &Path| h.broker(&["audit", "verify-consistency", p(c), "--tree-heads", p(&witness)]);

    // The honest path: a proof from the witnessed size to now.
    let proof = d.join("c.proof");
    std::fs::write(&proof, ok(h.broker(&["audit", "consistency", "--from", &old.size.to_string()]))).unwrap();
    let line = ok(consistency(&proof));
    let new = TreeHead::parse(line.trim().as_bytes()).unwrap();
    assert!(new.size > old.size, "{new:?}");
    append(&witness, line.trim());
    let out = ok(h.broker(&["audit", "verify", "--tree-heads", p(&witness)]));
    assert!(out.contains("matches 2 witnessed tree head(s)"), "{out}");

    // A rewrite: the host edits row 2 of a copy and re-chains it. Plain
    // verification passes; no proof from the witnessed head can be built.
    let db = h.audit_db();
    let copy = d.join("rewritten.db");
    copy_db(&db, &copy);
    rechain_after_editing(&copy, 2);
    assert!(audit::SqliteRecorder::verify_path(&copy).is_ok(), "plain verification cannot see it");
    let forged = leaves(&copy);
    let n = forged.len();
    let lie = Consistency {
        version: execspec::proofs::CONSISTENCY_VERSION.into(),
        genesis: old.genesis.clone(),
        old_size: old.size,
        old_root: old.root.clone(),
        new_size: n as u64,
        new_root: to_hex(&merkle::root(&forged)),
        path: merkle::consistency_path(&forged, old.size as usize).unwrap().iter().map(to_hex).collect(),
    };
    write_json(&proof, &lie);
    let out = consistency(&proof);
    assert!(out.code != 0 && out.stderr.contains("NOT consistent"), "{out:?}");
    // Presenting the rewritten log's own old root instead: not witnessed.
    let mut own = lie.clone();
    own.old_root = to_hex(&merkle::root(&forged[..old.size as usize]));
    write_json(&proof, &own);
    let out = consistency(&proof);
    assert!(out.code != 0 && out.stderr.contains("not in the witness file"), "{out:?}");

    // A rollback: a "newer" head smaller than the witnessed one.
    let mut back = lie.clone();
    back.old_size = new.size;
    back.old_root = new.root.clone();
    back.new_size = old.size;
    back.new_root = old.root.clone();
    back.path = vec![];
    write_json(&proof, &back);
    assert_ne!(consistency(&proof).code, 0, "a rollback");

    // A fork: another tree at a size the witness already holds.
    let real = leaves(&db);
    let mut fork = lie.clone();
    fork.new_size = new.size;
    fork.new_root = to_hex(&[3u8; 32]);
    fork.path =
        merkle::consistency_path(&real[..new.size as usize], old.size as usize).unwrap().iter().map(to_hex).collect();
    write_json(&proof, &fork);
    let out = consistency(&proof);
    assert!(out.code != 0 && out.stderr.contains("forked"), "{out:?}");

    // Sizes the log does not have are refused.
    assert_ne!(h.broker(&["audit", "consistency", "--from", "0"]).code, 0);
    assert_ne!(h.broker(&["audit", "consistency", "--from", "1", "--to", "999999"]).code, 0);
    h.verify_audit().unwrap();
}

#[test]
fn capabilities_advertise_audit_proofs() {
    let h = Harness::new("version = 1\n");
    let caps: Value = serde_json::from_str(&ok(h.broker(&["capabilities", "--json"]))).unwrap();
    let features: Vec<&str> = caps["features"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(features.contains(&"audit_proofs/v1"), "{features:?}");
}
