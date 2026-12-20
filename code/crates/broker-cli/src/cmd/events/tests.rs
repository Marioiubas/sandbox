use super::*;
use audit::{Reason, SessionId};

fn stored(seq: i64, event: AuditEvent) -> StoredEvent {
    StoredEvent { seq, event, hash: ChainHash([seq as u8; 32]) }
}

/// Only allowlisted fields leave, for every kind: a secret placed in any
/// free-form detail, in the execution's argv, environment or output, or in
/// an approval's tool arguments never appears in the stream.
#[test]
fn nothing_but_listed_fields_leaves_for_any_kind() {
    const SECRET: &str = "canary-events-secret-5c2e";
    let s = SessionId::new();
    let mut evs = vec![
        AuditEvent::new(EventKind::SessionStart).session(&s).detail("profile", "default").detail(
            "execution",
            json!({"workspace_id": "ws", "workload_id": "j", "attempt_id": "a", "argv": [SECRET], "env": {"K": SECRET}}),
        ),
        AuditEvent::new(EventKind::RequestDecision)
            .session(&s)
            .deny(Reason::ExternalRestriction, vec![])
            .detail("verb", "mcp.call_tool ns set_lr")
            .detail("args", SECRET)
            .detail("header", format!("Authorization: Bearer {SECRET}")),
        AuditEvent::new(EventKind::ApprovalRequested)
            .session(&s)
            .detail("approval", "apr-1")
            .detail("subject", json!({"tool_arguments": {"token": SECRET}})),
        AuditEvent::new(EventKind::ApprovalGranted)
            .session(&s)
            .detail("approval", "apr-1")
            .detail("operator", "alice")
            .detail("subject", json!({"tool_arguments_json": SECRET})),
        AuditEvent::new(EventKind::ApprovalDenied).session(&s).detail("approval", "apr-2").detail("why", SECRET),
        AuditEvent::new(EventKind::SessionRevoked).detail("scope", json!({"kind": "session", "session_id": "x"})),
        AuditEvent::new(EventKind::SessionStop).session(&s).detail("exit_code", 0).detail(
            "execution",
            json!({"state": "succeeded", "outputs": [], "stdout": SECRET, "evidence_digest": "sha256:ab",
                   "executable": {"path": "/usr/bin/python3", "sha256": "cd", "env": SECRET},
                   "failure": {"reason": "nonzero_exit", "message": SECRET}}),
        ),
        AuditEvent::new(EventKind::KernelDenied).session(&s).detail("path", SECRET),
        AuditEvent::new(EventKind::FsDenied).session(&s).detail("path", SECRET),
        AuditEvent::new(EventKind::LaunchRefused)
            .deny(Reason::LaunchRefused, vec![])
            .detail("message", SECRET)
            .detail("layers", json!([{"name": "seatbelt", "ok": false, "required": true, "detail": SECRET}]))
            .detail("execution", json!({"workspace_id": "ws", "workload_id": "j", "attempt_id": "a", "argv": [SECRET],
                                        "failure": {"reason": "revoked"}})),
    ];
    for k in [EventKind::SessionReady, EventKind::SessionAborted, EventKind::PolicyReload, EventKind::SessionLabel] {
        evs.push(AuditEvent::new(k).session(&s).detail("secret", SECRET).detail("label", "untrusted"));
    }
    let out: Vec<Value> = evs.into_iter().enumerate().map(|(i, e)| record(&stored(i as i64 + 1, e))).collect();
    let text = serde_json::to_string(&out).unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert!(out.iter().all(|v| v["version"] == VERSION && v["hash"].as_str().is_some_and(|h| h.len() == 64)));
    assert_eq!(out[0]["detail"]["execution"]["attempt_id"], "a");
    assert_eq!(out[1]["reason"], "external_restriction");
    assert_eq!(out[1]["detail"]["verb"], "mcp.call_tool ns set_lr");
    assert_eq!(out[3]["detail"]["operator"], "alice");
    assert_eq!(out[6]["detail"]["execution"]["failure_reason"], "nonzero_exit");
    assert_eq!(out[6]["detail"]["execution"]["executable"], json!({"path": "/usr/bin/python3", "sha256": "cd"}));
    assert_eq!(out[6]["detail"]["execution"]["evidence_digest"], "sha256:ab");
    assert_eq!(out[9]["detail"]["layers"][0], json!({"name": "seatbelt", "ok": false, "required": true}));
    assert_eq!(out[9]["detail"]["execution"]["failure_reason"], "revoked");
    assert_eq!(out[9]["detail"]["execution"]["attempt_id"], "a");
}

#[test]
fn lifecycle_is_sessions_refusals_approvals_revocations_and_capabilities() {
    assert!(lifecycle(EventKind::SessionRevoked) && lifecycle(EventKind::ApprovalDenied));
    assert!(lifecycle(EventKind::LaunchRefused) && lifecycle(EventKind::CapabilityRevoked));
    assert!(!lifecycle(EventKind::RequestDecision) && !lifecycle(EventKind::KernelDenied));
    let c = checkpoint(7, &ChainHash([1; 32]));
    assert_eq!(c["checkpoint"]["seq"], 7);
    assert!(parse_hash("zz").is_err() && parse_hash(&"ab".repeat(31)).is_err());
    assert_eq!(parse_hash(&"01".repeat(32)).unwrap(), ChainHash([1; 32]));
}
