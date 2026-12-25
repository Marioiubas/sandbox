//! `broker events`: the console event stream (`broker.events/v1`, ADR-061).
//!
//! One JSON object per line, oldest first: each audit row the console may
//! see, with its sequence number and chain hash, then a `checkpoint` naming
//! the last row verified. A console keeps the last checkpoint as its cursor
//! and resumes with `--after SEQ --expect HASH`: the broker first checks
//! that the row there is still the one the console saw (a rewritten or
//! rolled-back log stops the stream with an error), and every row after it
//! is verified against its predecessor before it is printed. Rows hidden
//! by `--lifecycle` are verified too, so a checkpoint covers them.
//!
//! What it is not: rows are bound by the hash chain, not signed (signing
//! waits for G-CRYPTO), and the stream is only as available as the host.
//! Fields are copied one by one from a fixed list per kind, as in
//! `broker evidence` (ADR-053): never a credential value, a body, tool
//! arguments, argv, environment or file contents.

use super::{EXIT_BROKER, ctl};
use audit::{AuditEvent, ChainHash, EventKind, StoredEvent};
use serde_json::{Map, Value, json};
use std::io::Write;

pub const VERSION: &str = "broker.events/v1";

/// Lifecycle kinds: sessions, refusals, approvals, revocations and
/// capabilities. The rest (per-request decisions, labels, kernel and file
/// denials) are left out by `--lifecycle`.
fn lifecycle(k: EventKind) -> bool {
    matches!(
        k,
        EventKind::SessionStart
            | EventKind::SessionReady
            | EventKind::SessionStop
            | EventKind::SessionAborted
            | EventKind::LaunchRefused
            | EventKind::ApprovalRequested
            | EventKind::ApprovalGranted
            | EventKind::ApprovalDenied
            | EventKind::SessionRevoked
            | EventKind::LeaseRenewed
            | EventKind::FleetEdition
            | EventKind::CapabilityIssued
            | EventKind::CapabilityDelegated
            | EventKind::CapabilityRevoked
    )
}

/// The detail keys a console may see, by kind. Anything else stays out.
fn detail_keys(k: EventKind) -> &'static [&'static str] {
    match k {
        EventKind::SessionStart => &["profile", "mode"],
        EventKind::SessionStop => &["exit_code", "exit_signal"],
        EventKind::LaunchRefused => &[],
        EventKind::ApprovalRequested => &["approval", "authority_diff"],
        EventKind::ApprovalGranted => &[
            "approval",
            "scope",
            "approver",
            "authority_diff",
            "principal",
            "capability",
            "policy_digest",
            "not_after",
            "operator",
            "operator_asserted",
        ],
        EventKind::ApprovalDenied => &["approval", "by", "authority_diff", "operator", "operator_asserted"],
        EventKind::SessionRevoked => &["scope", "not_after", "by", "operator", "operator_asserted"],
        EventKind::LeaseRenewed => &["workspace_id", "workload_id", "fence", "expires_at", "by"],
        EventKind::FleetEdition => &["file", "issuer", "serial", "digest", "valid_until", "entries"],
        EventKind::CapabilityIssued | EventKind::CapabilityDelegated | EventKind::CapabilityRevoked => {
            &["capability", "principal", "parent", "revoked", "by", "not_after"]
        }
        EventKind::RequestDecision => &["verb", "credential_id"],
        EventKind::SessionLabel => &["label", "cause"],
        _ => &[],
    }
}

fn pick(v: &Value, keys: &[&str]) -> Map<String, Value> {
    keys.iter().filter_map(|k| v.get(*k).filter(|x| !x.is_null()).map(|x| ((*k).to_string(), x.clone()))).collect()
}

/// One row as the console sees it.
pub fn record(s: &StoredEvent) -> Value {
    let e: &AuditEvent = &s.event;
    let mut out =
        json!({ "version": VERSION, "seq": s.seq, "hash": s.hash.to_hex(), "ts": e.ts, "kind": e.kind.as_str() });
    let o = out.as_object_mut().expect("object");
    let mut put = |k: &str, v: Option<Value>| {
        if let Some(v) = v.filter(|v| !v.is_null()) {
            o.insert(k.into(), v);
        }
    };
    put("session", e.session.as_ref().map(|x| x.to_string().into()));
    put("request_id", e.request_id.as_ref().map(|x| x.to_string().into()));
    put("enduser", e.enduser.clone().map(Into::into));
    put("agent", e.agent.clone().map(Into::into));
    put("agent_sha256", e.agent_sha256.clone().map(Into::into));
    put("task", e.task.clone().map(Into::into));
    put("sandbox", e.sandbox.clone().map(Into::into));
    put("decision", e.decision.as_ref().map(|d| serde_json::to_value(d).unwrap_or(Value::Null)));
    put("reason", e.reason.map(|r| r.as_str().into()));
    put("host", e.dest.as_ref().and_then(|d| d.host.clone()).map(Into::into));
    put("port", e.dest.as_ref().and_then(|d| d.port).map(Into::into));
    let detail = Value::Object(e.detail.clone());
    let mut d = pick(&detail, detail_keys(e.kind));
    // Which layers were up, never their free-text detail.
    if let Some(Value::Array(layers)) = e.detail.get("layers") {
        let l: Vec<Value> = layers.iter().map(|l| Value::Object(pick(l, &["name", "ok", "required"]))).collect();
        d.insert("layers".into(), Value::Array(l));
    }
    // `broker exec`: identifiers and outcome only (as `broker evidence`).
    if let Some(x) = e.detail.get("execution") {
        let keys: &[&str] = match e.kind {
            EventKind::SessionStart => &["workspace_id", "workload_id", "attempt_id", "policy_digest", "isolation"],
            EventKind::LaunchRefused => &["workspace_id", "workload_id", "attempt_id"],
            EventKind::SessionStop => &["state", "outputs", "effective_policy", "evidence_digest"],
            _ => &[],
        };
        let mut ex = pick(x, keys);
        if let Some(r) = x.pointer("/failure/reason") {
            ex.insert("failure_reason".into(), r.clone());
        }
        if let Some(exe) = x.get("executable") {
            ex.insert("executable".into(), Value::Object(pick(exe, &["path", "sha256"])));
        }
        if !ex.is_empty() {
            d.insert("execution".into(), Value::Object(ex));
        }
    }
    if !d.is_empty() {
        o.insert("detail".into(), Value::Object(d));
    }
    out
}

fn checkpoint(seq: i64, hash: &ChainHash) -> Value {
    json!({ "version": VERSION, "checkpoint": { "seq": seq, "hash": hash.to_hex() } })
}

fn parse_hash(h: &str) -> anyhow::Result<ChainHash> {
    let b = hex::decode(h).map_err(|_| anyhow::anyhow!("--expect is a 64-digit hex chain hash"))?;
    Ok(ChainHash(b.try_into().map_err(|_| anyhow::anyhow!("--expect is a 64-digit hex chain hash"))?))
}

/// Print a line; false when the reader went away.
fn emit(v: &Value) -> bool {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{v}").and_then(|_| out.flush()).is_ok()
}

pub fn events(after: i64, expect: Option<&str>, follow: bool, only_lifecycle: bool) -> i32 {
    let run = || -> anyhow::Result<i32> {
        if after < 0 {
            anyhow::bail!("--after is a sequence number, 0 or more");
        }
        let expect = expect.map(parse_hash).transpose()?;
        let db = ctl::dirs()?.audit_db();
        let (mut at, mut known) = (after, None::<ChainHash>);
        let mut idle = std::time::Instant::now();
        let mut first = true;
        loop {
            let (rows, end) = audit::read_verified(&db, at, known, if first { expect } else { None }, 500)
                .map_err(|e| anyhow::anyhow!("audit chain: {e}"))?;
            first = false;
            for r in &rows {
                if (!only_lifecycle || lifecycle(r.event.kind)) && !emit(&record(r)) {
                    return Ok(0);
                }
            }
            let advanced = end.seq != at || known.is_none();
            (at, known) = (end.seq, Some(end.hash));
            if rows.len() == 500 {
                continue;
            }
            if advanced || !follow || idle.elapsed() >= std::time::Duration::from_secs(10) {
                if !emit(&checkpoint(end.seq, &end.hash)) {
                    return Ok(0);
                }
                idle = std::time::Instant::now();
            }
            if !follow {
                return Ok(0);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    };
    run().unwrap_or_else(|e| {
        eprintln!("broker: {e:#}");
        EXIT_BROKER
    })
}

#[cfg(test)]
mod tests;
