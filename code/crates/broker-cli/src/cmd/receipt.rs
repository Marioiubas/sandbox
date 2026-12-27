//! Receipts and witnessed checkpoints (ADR-064):
//! - `broker exec --receipt`;
//! - `broker receipt verify`;
//! - `broker audit checkpoint`;
//! - `broker audit verify --witness`.
//!
//! Merkle proofs, checked without the log, are in [`super::proofs`].
//!
//! A receipt is checked against the audit log it anchors to. A witness
//! file holds checkpoints taken earlier and kept off the host. It shows
//! that the log was not rewritten or rolled back past them. None of this
//! is signed: authenticity waits for G-CRYPTO, and the output says so.

use super::ctl;
use super::term::one_line;
use audit::{ChainHash, Cursor, EventKind, SessionId, SqliteRecorder};
use execspec::ExecutionResult;
use execspec::receipt::{Anchor, Authentication, CHECKPOINT_VERSION, Checkpoint, RECEIPT_VERSION, Receipt};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// `broker receipt ...`.
#[derive(clap::Subcommand, Debug)]
pub enum ReceiptCmd {
    /// Check a receipt: digest, anchor row, evidence and challenge.
    Verify {
        file: PathBuf,
        /// The challenge you put on the request; required to match.
        #[arg(long)]
        challenge: Option<String>,
        /// Checkpoints kept off the host (`broker audit checkpoint` lines).
        #[arg(long)]
        witness: Option<PathBuf>,
        /// Another copy of the audit log (default: this host's).
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Check without the log: a `broker receipt prove` file (ADR-067).
        #[arg(long, requires = "heads", conflicts_with_all = ["witness", "audit"])]
        proof: Option<PathBuf>,
        /// Tree heads kept off the host (`broker audit tree-head` lines).
        #[arg(long, requires = "proof", group = "heads", conflicts_with_all = ["witness", "audit", "host"])]
        tree_heads: Option<PathBuf>,
        /// What this machine witnessed (the `--dir` of `broker witness`,
        /// ADR-087); then `--host` says whose log it must be in.
        #[arg(long, requires_all = ["proof", "host"], group = "heads", conflicts_with_all = ["witness", "audit"])]
        witnessed: Option<PathBuf>,
        #[arg(long, requires = "witnessed", conflicts_with_all = ["witness", "audit"])]
        host: Option<String>,
    },
    /// Prove a receipt's session rows against a tree head (ADR-067), for a
    /// verifier who holds the head but not the log.
    Prove {
        file: PathBuf,
        /// The tree size to prove against (default: the whole log).
        #[arg(long)]
        size: Option<u64>,
    },
}

pub fn run(cmd: ReceiptCmd) -> i32 {
    match cmd {
        // Every combination is named here: whoever asks for a check gets it
        // or a refusal, whatever the argument parser lets through.
        ReceiptCmd::Verify { file, challenge, witness, audit, proof, tree_heads, witnessed, host } => {
            let log = witness.is_some() || audit.is_some();
            let heads = match (tree_heads, witnessed, host) {
                (Some(t), None, None) => Heads::File(t),
                (None, Some(dir), Some(host)) => Heads::Of { dir, host },
                (None, None, None) if proof.is_none() => return verify(file, challenge, witness, audit),
                _ => return unclear(),
            };
            match proof {
                Some(p) if !log => verify_proved(&file, challenge.as_deref(), &p, heads),
                _ => unclear(),
            }
        }
        ReceiptCmd::Prove { file, size } => super::proofs::prove(file, size, None),
    }
}

/// Where the witnessed tree heads are.
enum Heads {
    File(PathBuf),
    Of { dir: PathBuf, host: String },
}

fn unclear() -> i32 {
    println!("receipt REJECTED: give --proof with either --tree-heads, or --witnessed and --host; or none of these");
    1
}

const NOTE: &str = "unauthenticated: binding and anchor only; signing waits for G-CRYPTO";

fn hash(h: &str) -> anyhow::Result<ChainHash> {
    let b = hex::decode(h)?;
    Ok(ChainHash(b.try_into().map_err(|_| anyhow::anyhow!("a chain hash is 32 bytes"))?))
}

fn execution(row: &audit::AuditEvent, key: &str) -> Option<Value> {
    row.detail.get("execution").and_then(|e| e.get(key)).cloned()
}

/// The `session.start` and `session.stop` rows of a session.
pub(super) fn session_rows(db: &Path, sid: &str) -> anyhow::Result<(audit::StoredEvent, audit::StoredEvent)> {
    let sid = SessionId::try_from(sid.to_string()).map_err(|_| anyhow::anyhow!("not a session id"))?;
    let rows = SqliteRecorder::open_read_only(db)?.by_session(&sid)?;
    let find = |k: EventKind| rows.iter().find(|r| r.event.kind == k).cloned();
    match (find(EventKind::SessionStart), find(EventKind::SessionStop)) {
        (Some(a), Some(b)) => Ok((a, b)),
        _ => anyhow::bail!("the audit log has no start and stop rows for session {}", sid.as_str()),
    }
}

/// The receipt for `res`, anchored to its `session.stop` row in `db`.
pub fn issue(res: &ExecutionResult, challenge: Option<&str>, db: &Path) -> anyhow::Result<Receipt> {
    let Some(sid) = res.session_id.as_deref() else {
        anyhow::bail!("nothing ran, so there is nothing to anchor a receipt to");
    };
    let Some(ev) = res.evidence_digest.as_deref() else {
        anyhow::bail!("its end is not on the audit record, so there is nothing to anchor a receipt to");
    };
    let (start, stop) = session_rows(db, sid)?;
    let checked = audit::verify_witnessed(db, &[], &[stop.seq])?;
    if execution(&stop.event, "evidence_digest").as_ref().and_then(Value::as_str) != Some(ev) {
        anyhow::bail!("the session's stop row does not record this result's evidence digest");
    }
    if execution(&start.event, "challenge").as_ref().and_then(Value::as_str) != challenge {
        anyhow::bail!("the session's start row does not record this request's challenge");
    }
    let mut r = Receipt {
        version: RECEIPT_VERSION.into(),
        result: res.clone(),
        challenge: challenge.map(str::to_string),
        anchor: Anchor { genesis: checked.genesis.to_hex(), seq: stop.seq, hash: stop.hash.to_hex() },
        broker_version: env!("CARGO_PKG_VERSION").into(),
        receipt_digest: String::new(),
        authentication: Authentication::none(),
    };
    r.receipt_digest = execspec::receipt::digest(&r);
    Ok(r)
}

fn witness_cursors(path: &Path, genesis: &ChainHash) -> anyhow::Result<Vec<Cursor>> {
    let cps = Checkpoint::parse_lines(&std::fs::read(path)?).map_err(|e| anyhow::anyhow!("{}", e.message))?;
    let mut out = Vec::new();
    for c in cps {
        if hash(&c.genesis)? != *genesis {
            anyhow::bail!("checkpoint at seq {} is from another audit log", c.seq);
        }
        out.push(Cursor { seq: c.seq, hash: hash(&c.hash)? });
    }
    Ok(out)
}

fn genesis_of(db: &Path) -> anyhow::Result<ChainHash> {
    Ok(audit::verify_witnessed(db, &[], &[])?.genesis)
}

fn audit_path(audit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match audit {
        Some(p) => Ok(p),
        None => Ok(ctl::dirs()?.audit_db()),
    }
}

fn check_receipt(
    file: &Path,
    challenge: Option<&str>,
    witness: Option<&Path>,
    db: &Path,
) -> anyhow::Result<(Receipt, Option<i64>)> {
    let r = Receipt::parse(&std::fs::read(file)?).map_err(|e| anyhow::anyhow!("{}", e.message))?;
    if let Some(c) = challenge
        && r.challenge.as_deref() != Some(c)
    {
        anyhow::bail!("the receipt does not answer your challenge");
    }
    let genesis = genesis_of(db)?;
    if r.anchor.genesis != genesis.to_hex() {
        anyhow::bail!("the receipt is anchored in another audit log");
    }
    let witnessed = match witness {
        Some(w) => witness_cursors(w, &genesis)?,
        None => Vec::new(),
    };
    let checked = audit::verify_witnessed(db, &witnessed, &[r.anchor.seq])?;
    let Some((h, _)) = checked.rows.get(&r.anchor.seq) else {
        anyhow::bail!("the anchor row {} is not in the audit log", r.anchor.seq);
    };
    if h.to_hex() != r.anchor.hash {
        anyhow::bail!("the anchor row {} is not the one the receipt names", r.anchor.seq);
    }
    let sid = r.result.session_id.as_deref().unwrap_or_default();
    let (start, stop) = session_rows(db, sid)?;
    if stop.seq != r.anchor.seq {
        anyhow::bail!("the anchor is not session {sid}'s stop row");
    }
    compare(&r, &start.event, &stop.event)?;
    // The highest witnessed position at or after the anchor, if any.
    let covered = witnessed.iter().map(|c| c.seq).filter(|s| *s >= r.anchor.seq).max();
    Ok((r, covered))
}

/// Every result field the start and stop rows chain must be the receipt's:
/// an unsigned receipt can be re-digested, the chained rows cannot.
pub(super) fn compare(r: &Receipt, start: &audit::AuditEvent, stop: &audit::AuditEvent) -> anyhow::Result<()> {
    let res = serde_json::to_value(&r.result)?;
    for (row_key, res_key) in [
        ("evidence_digest", "evidence_digest"),
        ("state", "state"),
        ("failure", "failure"),
        ("outputs", "outputs"),
        ("executable", "executable"),
        ("effective_policy", "effective_policy_digest"),
        ("usage", "usage"),
        ("workspace_copy", "workspace_copy"),
    ] {
        let recorded = execution(stop, row_key).unwrap_or(Value::Null);
        if recorded != res.get(res_key).cloned().unwrap_or(Value::Null) {
            anyhow::bail!("the stop row records another {res_key}");
        }
    }
    for (row_key, res_key) in [("exit_code", "exit_code"), ("exit_signal", "signal")] {
        let recorded = stop.detail.get(row_key).cloned().unwrap_or(Value::Null);
        if recorded != res.get(res_key).cloned().unwrap_or(Value::Null) {
            anyhow::bail!("the stop row records another {res_key}");
        }
    }
    // The row has the policy's digest, and the reader reads the policy.
    if r.result.effective_policy.as_ref().map(execspec::EffectivePolicy::digest) != r.result.effective_policy_digest {
        anyhow::bail!("effective_policy is not the one that effective_policy_digest names");
    }
    // Rows from before ADR-092 do not say when it ran.
    for k in ["started_at", "ended_at"] {
        if let Some(at) = execution(stop, k).filter(|at| Some(at) != res.get(k)) {
            anyhow::bail!("the stop row records another {k}: {at}");
        }
    }
    if execution(start, "challenge").as_ref().and_then(Value::as_str) != r.challenge.as_deref() {
        anyhow::bail!("the start row records another challenge");
    }
    for k in ["workspace_id", "workload_id", "attempt_id"] {
        if execution(start, k) != res.get(k).cloned() {
            anyhow::bail!("the start row records another {k}");
        }
    }
    Ok(())
}

/// `broker receipt verify`: 0 when the receipt holds against the log.
pub fn verify(file: PathBuf, challenge: Option<String>, witness: Option<PathBuf>, audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<(Receipt, Option<i64>)> {
        let db = audit_path(audit)?;
        check_receipt(&file, challenge.as_deref(), witness.as_deref(), &db)
    };
    match run() {
        Ok((r, covered)) => {
            println!("{}", summary(&r));
            match covered {
                Some(s) => println!("witnessed: a checkpoint at seq {s} covers the anchor"),
                None => println!("not witnessed: no checkpoint at or after the anchor"),
            }
            if r.challenge.is_none() {
                println!("no challenge: this receipt is not bound to any one verifier's request");
            }
            println!("{NOTE}");
            0
        }
        Err(e) => {
            println!("{}", one_line(&format!("receipt REJECTED: {e:#}")));
            1
        }
    }
}

fn summary(r: &Receipt) -> String {
    let res = &r.result;
    let names = [&res.workspace_id, &res.workload_id, &res.attempt_id].map(String::as_str);
    summary_line(names, res.session_id.as_deref().unwrap_or_default(), res.state.as_str(), r.anchor.seq)
}

/// The names in it are the host's words.
fn summary_line([workspace, workload, attempt]: [&str; 3], session: &str, state: &str, seq: i64) -> String {
    one_line(&format!(
        "receipt OK: {workspace} {workload} attempt {attempt} is {state} in session {session}, anchored at seq {seq}"
    ))
}

/// In the log this machine knows as `host`'s, and that log never
/// contradicted itself: when the anchor was seen there, in words.
fn seen_on(dir: &Path, host: &str, file: &Path, challenge: Option<&str>, proof: &Path) -> anyhow::Result<Seen> {
    use super::witness::{load, when};
    let w = load(dir, host)?;
    if let Some((c, at)) = w.contradiction() {
        anyhow::bail!("{host} contradicted what was witnessed: {} (seen {})", c.says(), when(at));
    }
    let (r, size) = super::proofs::verify_offline(file, challenge, proof, |p| {
        anyhow::ensure!(w.has(&p.genesis, p.size, &p.root), "no tree head of size {} was witnessed on {host}", p.size);
        Ok(())
    })?;
    let seen = w.window(u64::try_from(r.anchor.seq)?).ok_or_else(|| anyhow::anyhow!("nobody saw the anchor"))?;
    let before = seen.not_shown_at.map(|t| format!("; the log it showed at {} did not", when(t))).unwrap_or_default();
    let says = format!("{host} showed a log with the anchor by {}{before} (this machine's clock)", when(seen.shown_at));
    Ok((r, size, says))
}

type Seen = (Receipt, u64, String);

/// `broker receipt verify --proof`: without the log.
fn verify_proved(file: &Path, challenge: Option<&str>, proof: &Path, heads: Heads) -> i32 {
    let checked = match heads {
        Heads::Of { dir, host } => seen_on(&dir, &host, file, challenge, proof),
        Heads::File(heads) => {
            super::proofs::verify_offline(file, challenge, proof, |p| super::proofs::in_heads(&heads, p))
                .map(|(r, size)| (r, size, String::new()))
        }
    };
    match checked {
        Ok((r, size, seen)) => {
            println!("{}", summary(&r));
            println!("witnessed: the anchor is in the witnessed tree of size {size} (checked without the log)");
            if !seen.is_empty() {
                println!("{seen}");
            }
            if r.challenge.is_none() {
                println!("no challenge: this receipt is not bound to any one verifier's request");
            }
            println!("{NOTE}");
            0
        }
        Err(e) => {
            println!("{}", one_line(&format!("receipt REJECTED: {e:#}")));
            1
        }
    }
}

/// `broker audit checkpoint`: verify the chain, then print its head as a
/// `broker.checkpoint/v1` line for a witness to keep.
pub fn checkpoint(audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<Checkpoint> {
        let checked = audit::verify_witnessed(&audit_path(audit)?, &[], &[])?;
        Ok(Checkpoint {
            version: CHECKPOINT_VERSION.into(),
            genesis: checked.genesis.to_hex(),
            seq: checked.head.seq,
            hash: checked.head.hash.to_hex(),
            at: brokerd::clock::now(),
        })
    };
    match run() {
        Ok(c) => {
            println!("{}", serde_json::to_string(&c).unwrap_or_default());
            0
        }
        Err(e) => {
            eprintln!("broker: no checkpoint: {e:#}");
            1
        }
    }
}

/// `broker audit verify --witness FILE`.
pub fn verify_witness(witness: PathBuf, audit: Option<PathBuf>) -> i32 {
    let run = || -> anyhow::Result<(usize, Cursor)> {
        let db = audit_path(audit)?;
        let cursors = witness_cursors(&witness, &genesis_of(&db)?)?;
        let checked = audit::verify_witnessed(&db, &cursors, &[])?;
        Ok((cursors.len(), checked.head))
    };
    match run() {
        Ok((n, head)) => {
            println!("audit chain OK and matches {n} witnessed checkpoint(s); head seq {}", head.seq);
            0
        }
        Err(e) => {
            println!("audit chain does NOT match the witness: {e:#}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host can record a session under any name and make a receipt of it.
    #[test]
    fn the_names_in_a_receipt_cannot_write_lines_of_their_own() {
        let names = ["w", "l", "a\u{1b}[2K\nsigned by \u{202e}x"];
        let s = summary_line(names, "s\u{9b}1", "succeeded", 7);
        assert!(s.contains("signed by") && !s.contains(|c: char| c.is_control() || c == '\u{202e}'), "{s:?}");
    }
}
