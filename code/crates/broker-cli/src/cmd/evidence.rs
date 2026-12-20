//! `broker evidence [--limit N]`: the broker's evidence for a product
//! console such as IntelligenceOS Studio (`broker.evidence/v1`, ADR-053).
//! For each session: what ran, where, under which policy and overlay, and
//! what was allowed, denied, held for approval and recorded, with the
//! audit chain's verification. A fixed list of fields: identifiers,
//! digests, counts, reason codes, hosts, MCP tool names and credential ids.
//! Never a credential value, a request or response body, tool arguments
//! or file contents: every value below is copied field by field, none
//! passes through.

use super::{EXIT_BROKER, ctl};
use audit::{AuditEvent, EventKind, SqliteRecorder};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const VERSION: &str = "broker.evidence/v1";

#[derive(Default)]
struct Counts {
    allowed: u64,
    denied: u64,
}

#[derive(Default)]
struct Session {
    start: Option<AuditEvent>,
    stop: Option<AuditEvent>,
    allowed: u64,
    denied: BTreeMap<String, u64>,
    hosts: BTreeMap<String, Counts>,
    mcp_tools: BTreeMap<String, Counts>,
    credential_uses: BTreeMap<String, u64>,
    approvals_requested: u64,
    approvals_granted: u64,
    kernel_denials: u64,
    labels: Vec<String>,
    refused: Option<AuditEvent>,
}

fn str_at<'a>(e: &'a AuditEvent, k: &str) -> Option<&'a str> {
    e.detail.get(k).and_then(|v| v.as_str())
}

fn tally(evs: &[AuditEvent]) -> Vec<(String, Session)> {
    let mut out: BTreeMap<String, Session> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for e in evs {
        let Some(id) = e.session.as_ref().map(|s| s.to_string()) else { continue };
        if !out.contains_key(&id) {
            order.push(id.clone());
        }
        let s = out.entry(id).or_default();
        let deny = e.is_deny();
        match e.kind {
            EventKind::SessionStart => s.start = Some(e.clone()),
            EventKind::SessionStop => s.stop = Some(e.clone()),
            EventKind::LaunchRefused => s.refused = Some(e.clone()),
            EventKind::RequestDecision => {
                if deny {
                    let r = e.reason.map(|r| r.as_str()).unwrap_or("unknown");
                    *s.denied.entry(r.to_string()).or_default() += 1;
                } else {
                    s.allowed += 1;
                }
                let bump = |c: &mut Counts| if deny { c.denied += 1 } else { c.allowed += 1 };
                if let Some(h) = e.dest.as_ref().and_then(|d| d.host.as_ref()) {
                    bump(s.hosts.entry(h.clone()).or_default());
                }
                if let Some(v) = str_at(e, "verb").and_then(|v| v.strip_prefix("mcp.call_tool ")) {
                    bump(s.mcp_tools.entry(v.to_string()).or_default());
                }
                if let (false, Some(c)) = (deny, str_at(e, "credential_id")) {
                    *s.credential_uses.entry(c.to_string()).or_default() += 1;
                }
            }
            EventKind::ApprovalRequested => s.approvals_requested += 1,
            EventKind::ApprovalGranted => s.approvals_granted += 1,
            EventKind::KernelDenied => s.kernel_denials += 1,
            EventKind::SessionLabel => {
                if let Some(l) = str_at(e, "label") {
                    s.labels.push(l.to_string());
                }
            }
            _ => {}
        }
    }
    order.into_iter().filter_map(|id| out.remove(&id).map(|s| (id, s))).collect()
}

/// Only these keys of the `execution` details, never more.
fn execution(start: &AuditEvent, stop: Option<&AuditEvent>) -> Value {
    let Some(x) = start.detail.get("execution") else { return Value::Null };
    let pick = |v: &Value, keys: &[&str]| -> Value {
        Value::Object(keys.iter().filter_map(|k| v.get(*k).map(|x| ((*k).to_string(), x.clone()))).collect())
    };
    let mut out = pick(
        x,
        &[
            "workspace_id",
            "workload_id",
            "attempt_id",
            "policy_digest",
            "isolation",
            "network",
            "mcp_servers",
            "credentials",
            "limits",
        ],
    );
    if let Some(r) = stop.and_then(|s| s.detail.get("execution")) {
        out["state"] = r.get("state").cloned().unwrap_or(Value::Null);
        out["failure_reason"] = r.pointer("/failure/reason").cloned().unwrap_or(Value::Null);
        out["outputs"] = r.get("outputs").cloned().unwrap_or(Value::Null);
        // The effective-policy identity the session enforced (ADR-055).
        out["effective_policy"] = r.get("effective_policy").cloned().unwrap_or(Value::Null);
    }
    out
}

fn session_json(id: &str, s: &Session) -> Value {
    let counts = |m: &BTreeMap<String, Counts>| -> Value {
        m.iter().map(|(k, c)| (k.clone(), json!({"allowed": c.allowed, "denied": c.denied}))).collect()
    };
    let start = s.start.as_ref();
    let profile = start.and_then(|e| str_at(e, "profile")).unwrap_or("");
    let kind = if start.is_some_and(|e| e.detail.contains_key("execution")) {
        "exec"
    } else if profile.starts_with("mcp:") {
        "mcp_server"
    } else if start.is_none() && s.refused.is_some() {
        "refused"
    } else {
        "agent"
    };
    let strings = |k: &str| -> Value {
        start
            .and_then(|e| e.detail.get(k))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).map(|x| Value::from(x.to_string())).collect())
            .unwrap_or(Value::Array(vec![]))
    };
    let grants = strings("grants");
    let restrictions = grants
        .as_array()
        .and_then(|a| a.iter().filter_map(|g| g.as_str()).find(|g| g.starts_with("restrictions: ")))
        .map(|g| Value::from(g.to_string()))
        .unwrap_or(Value::Null);
    let src = start.or(s.refused.as_ref());
    json!({
        "session_id": id,
        "kind": kind,
        "task": src.and_then(|e| e.task.clone()),
        "agent": src.and_then(|e| e.agent.clone()),
        "agent_sha256": src.and_then(|e| e.agent_sha256.clone()),
        "enduser": src.and_then(|e| e.enduser.clone()),
        "sandbox": src.and_then(|e| e.sandbox.clone()),
        "profile": profile,
        "started": start.map(|e| e.ts.clone()),
        "ended": s.stop.as_ref().map(|e| e.ts.clone()),
        "refused": s.refused.as_ref().map(|e| json!({
            "ts": e.ts, "reason": e.reason.map(|r| r.as_str()),
        })),
        "exit": s.stop.as_ref().map(|e| json!({
            "code": e.detail.get("exit_code"), "signal": e.detail.get("exit_signal"),
        })),
        "execution": start.map(|e| execution(e, s.stop.as_ref())).unwrap_or(Value::Null),
        "grants": grants,
        "credentials": strings("credentials"),
        "restrictions": restrictions,
        "decisions": {
            "allowed": s.allowed,
            "denied": s.denied.values().sum::<u64>(),
            "denied_by_reason": s.denied,
        },
        "hosts": counts(&s.hosts),
        "mcp_tools": counts(&s.mcp_tools),
        "credential_uses": s.credential_uses,
        "approvals": { "requested": s.approvals_requested, "granted": s.approvals_granted },
        "kernel_denials": s.kernel_denials,
        "labels": s.labels,
    })
}

/// The export for `evs` (oldest first): the latest `limit` sessions.
pub fn export(evs: &[AuditEvent], verified: Result<u64, String>, limit: usize) -> Value {
    let sessions = tally(evs);
    let skip = sessions.len().saturating_sub(limit);
    let list: Vec<Value> = sessions[skip..].iter().rev().map(|(id, s)| session_json(id, s)).collect();
    json!({
        "version": VERSION,
        "audit": match verified {
            Ok(n) => json!({ "verified": true, "events": n }),
            Err(e) => json!({ "verified": false, "error": e }),
        },
        "sessions": list,
    })
}

pub fn evidence(limit: usize) -> i32 {
    let run = || -> anyhow::Result<i32> {
        let dirs = ctl::dirs()?;
        let db = dirs.audit_db();
        let verified = SqliteRecorder::verify_path(&db).map_err(|e| e.to_string());
        let evs: Vec<AuditEvent> =
            SqliteRecorder::open_read_only(&db)?.tail(u32::MAX)?.into_iter().map(|s| s.event).collect();
        println!("{}", serde_json::to_string_pretty(&export(&evs, verified, limit))?);
        Ok(0)
    };
    run().unwrap_or_else(|e| {
        eprintln!("broker: {e:#}");
        EXIT_BROKER
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use audit::{Reason, SessionId};

    /// Only allowlisted fields leave: a secret placed in any free-form
    /// detail never appears in the export, whatever its key.
    #[test]
    fn nothing_but_listed_fields_leaves() {
        const SECRET: &str = "canary-evidence-secret-91f3";
        let s = SessionId::new();
        let start = AuditEvent::new(EventKind::SessionStart)
            .session(&s)
            .detail("profile", "default")
            .detail("grants", vec!["pypi pypi.org:[443]".to_string()])
            .detail("credentials", vec!["gh-token (static)".to_string()])
            .detail("body", SECRET)
            .detail(
                "execution",
                json!({"workspace_id": "ws", "workload_id": "j", "attempt_id": "a", "argv": [SECRET], "env": {"K": SECRET}}),
            );
        let deny = AuditEvent::new(EventKind::RequestDecision)
            .session(&s)
            .deny(Reason::ExternalRestriction, vec![])
            .detail("verb", "mcp.call_tool ns set_lr")
            .detail("args", SECRET);
        let stop = AuditEvent::new(EventKind::SessionStop)
            .session(&s)
            .detail("exit_code", 0)
            .detail("execution", json!({"state": "succeeded", "outputs": [], "stdout": SECRET}));
        let v = export(&[start, deny, stop], Ok(3), 10);
        let text = v.to_string();
        assert!(!text.contains(SECRET), "{text}");
        let one = &v["sessions"][0];
        assert_eq!(one["kind"], "exec");
        assert_eq!(one["execution"]["attempt_id"], "a");
        assert_eq!(one["execution"]["state"], "succeeded");
        assert_eq!(one["decisions"]["denied_by_reason"]["external_restriction"], 1);
        assert_eq!(one["mcp_tools"]["ns set_lr"]["denied"], 1);
        assert_eq!(one["credentials"][0], "gh-token (static)");
        assert_eq!(v["version"], VERSION);
    }

    #[test]
    fn the_latest_sessions_come_first_within_the_limit() {
        let evs: Vec<_> = (0..5)
            .map(|i| {
                AuditEvent::new(EventKind::SessionStart).session(&SessionId::new()).detail("profile", format!("p{i}"))
            })
            .collect();
        let v = export(&evs, Err("broken".into()), 2);
        let s = v["sessions"].as_array().unwrap();
        assert_eq!((s.len(), s[0]["profile"].as_str()), (2, Some("p4")));
        assert_eq!(v["audit"]["verified"], false);
    }
}
