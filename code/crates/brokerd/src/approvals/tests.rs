use super::*;

struct NoBackend;
impl launcher::SandboxBackend for NoBackend {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, _: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        anyhow::bail!("no backend in this test")
    }
}

/// Review note (I9): two concurrent grants of one approval wrote two
/// `approval.granted` rows with different scopes when one took effect.
#[test]
fn concurrent_grants_of_one_approval_write_one_row() {
    let d = tempfile::tempdir().unwrap();
    let dirs = crate::dirs::BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let daemon = Arc::new(crate::session::Daemon::new(
        dirs,
        rec.clone(),
        Arc::new(NoBackend),
        Arc::new(netguard::resolver::SystemResolver::new()),
        "/nonexistent/broker-sandbox-shim".into(),
    ));
    let s = audit::SessionId::new().to_string();
    let policy = Arc::new(EgressPolicy::default());
    daemon.approvals.register(&s, policy, audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("local:alice"));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::RuleOfTwo, k, None).unwrap();
    let start = Arc::new(std::sync::Barrier::new(8));
    let granted = (0..8)
        .map(|i| {
            let (d, start, a) = (daemon.clone(), start.clone(), a.clone());
            std::thread::spawn(move || {
                start.wait();
                let scope = if i % 2 == 0 { "once" } else { "session" };
                grant_json(&d, &serde_json::json!({"approval": a, "scope": scope})).is_ok()
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|ok| *ok)
        .count();
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalGranted), limit: 20, ..Default::default() };
    assert_eq!((granted, rec.query_filtered(&q).unwrap().len()), (1, 1), "one grant took effect, one row");
}

fn binding(principal: &str) -> Binding {
    Binding {
        principal: principal.into(),
        capability: None,
        policy_digest: format!("sha256:{}", "1".repeat(64)),
        not_after: None,
        governance_digest: None,
        exec: None,
    }
}

fn granted_rows(d: &crate::session::Daemon) -> usize {
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalGranted), limit: 100, ..Default::default() };
    d.recorder.query_filtered(&q).unwrap().len()
}

/// ADR-063, from the Chronos lifecycle model's A1: an approval asked for
/// before its attempt was revoked is not granted after the revocation (the
/// loop ends the session at once; nothing is granted into it meanwhile), and
/// the refusal writes no `approval.granted` row.
#[test]
fn an_approval_is_not_granted_once_its_attempt_is_revoked() {
    let (_d, daemon) = daemon();
    let s = audit::SessionId::new().to_string();
    let policy = Arc::new(EgressPolicy::default());
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    let mut b = binding("local:alice");
    b.exec = Some(("ws".into(), "wl".into(), "a1".into()));
    daemon.approvals.bind(&s, b);
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    let scope = crate::revocation::Scope::Workload {
        workspace_id: "ws".into(),
        workload_id: "wl".into(),
        attempt_id: Some("a1".into()),
    };
    crate::revocation::revoke(
        &daemon.dirs,
        daemon.recorder.as_ref(),
        scope,
        None,
        "local:test",
        60,
        crate::clock::now(),
    )
    .unwrap();
    let e = grant_json(&daemon, &serde_json::json!({"approval": a})).unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    assert_eq!(granted_rows(&daemon), 0);
    assert!(!policy.approvals().is_approved(&k[0]));
}

/// ADR-076: no `approval.granted` row follows a revocation that completed,
/// even one that arrives (forced here) between the grant's checks and its row.
#[test]
fn no_grant_is_recorded_after_a_revocation_that_completed() {
    let (_d, daemon) = daemon();
    let s = audit::SessionId::new().to_string();
    daemon.approvals.register(&s, Default::default(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("local:alice"));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::RuleOfTwo, k, None).unwrap();
    let (done, revoked) = std::sync::mpsc::channel();
    {
        let (d, s) = (daemon.clone(), s.clone());
        *daemon.approvals.before_grant_row.lock().unwrap() = Some(Box::new(move || {
            let (d, s, done) = (d.clone(), s.clone(), done.clone());
            let t = std::thread::spawn(move || {
                crate::server::operator::revoke(&d, &serde_json::json!({"session_id": s})).unwrap();
                done.send(()).unwrap();
            });
            // Every chance to complete before the row.
            let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while !t.is_finished() && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }));
    }
    let _ = grant_json(&daemon, &serde_json::json!({"approval": a}));
    revoked.recv_timeout(std::time::Duration::from_secs(10)).expect("the revocation completes");
    let kinds: Vec<_> = daemon.recorder.tail(10).unwrap().into_iter().map(|r| r.event.kind).collect();
    assert_eq!(kinds, [audit::EventKind::ApprovalGranted, audit::EventKind::SessionRevoked], "granted after revoked");
    assert!(grant_json(&daemon, &serde_json::json!({"approval": a})).is_err());
}

/// ADR-063, from the model's A2: a session that ends between a grant's
/// row and the grant (forced here by a hook at that point) never leaves an
/// `approval.granted` row whose grant did not take effect.
#[test]
fn a_grant_row_always_has_its_grant_even_as_the_session_ends() {
    let (_d, daemon) = daemon();
    let s = audit::SessionId::new().to_string();
    let policy = Arc::new(EgressPolicy::default());
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("local:alice"));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (d, s, ended) = (daemon.clone(), s.clone(), ended.clone());
        *daemon.approvals.after_grant_row.lock().unwrap() = Some(Box::new(move || {
            let (d, s, ended) = (d.clone(), s.clone(), ended.clone());
            let end = std::thread::spawn(move || {
                d.approvals.unregister(&s);
                ended.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            // Give the session's end every chance to land before the grant.
            std::thread::sleep(std::time::Duration::from_millis(200));
            std::mem::forget(end);
        }));
    }
    let ok = grant_json(&daemon, &serde_json::json!({"approval": a, "scope": "session"})).is_ok();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ended.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(ended.load(std::sync::atomic::Ordering::SeqCst), "the session never ended");
    assert_eq!(granted_rows(&daemon), 1);
    assert!(ok, "the row is written but the grant failed: the session ended between them");
    assert!(policy.approvals().is_approved(&k[0]));
}

fn daemon() -> (tempfile::TempDir, Arc<crate::session::Daemon>) {
    let d = tempfile::tempdir().unwrap();
    let dirs = crate::dirs::BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let daemon = crate::session::Daemon::new(
        dirs,
        rec,
        Arc::new(NoBackend),
        Arc::new(netguard::resolver::SystemResolver::new()),
        "/nonexistent/broker-sandbox-shim".into(),
    );
    (d, Arc::new(daemon))
}

/// An attempt runs, and may ask, before it is on record as ready and its
/// policy can be granted into. Until then nothing is granted, and no row says
/// that it was; the approval can be granted once the session is ready.
#[test]
fn nothing_is_on_record_as_granted_before_its_session_is_ready() {
    let (_d, daemon) = daemon();
    let s = audit::SessionId::new().to_string();
    let policy = Arc::new(EgressPolicy::default());
    daemon.approvals.bind(&s, binding("local:alice"));
    let k = vec!["mcp.call_tool work work args=sha256:x".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::NeedsApproval, k.clone(), None).unwrap();
    let e = grant_json(&daemon, &serde_json::json!({"approval": a})).unwrap_err();
    assert!(e.contains("not ready yet"), "{e}");
    assert_eq!(granted_rows(&daemon), 0, "on record, and not granted");
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    grant_json(&daemon, &serde_json::json!({"approval": a})).unwrap();
    assert_eq!(granted_rows(&daemon), 1);
    assert!(policy.approvals().is_approved(&k[0]));
}

/// Nor does it matter what becomes of the pending approval once its grant is
/// on record: it may run out while the row waits for the log.
#[test]
fn a_grant_on_record_takes_effect_though_its_approval_ran_out_meanwhile() {
    let (_d, daemon) = daemon();
    let s = audit::SessionId::new().to_string();
    let policy = Arc::new(EgressPolicy::default());
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("local:alice"));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "req-1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    let (d, id) = (daemon.clone(), a.clone());
    *daemon.approvals.after_grant_row.lock().unwrap() = Some(Box::new(move || d.approvals.cancel(&id)));
    let ok = grant_json(&daemon, &serde_json::json!({"approval": a})).is_ok();
    assert_eq!((granted_rows(&daemon), ok, policy.approvals().is_approved(&k[0])), (1, true, true));
}

/// ADR-057: an approval is bound to the principal, session and policy
/// identity it was asked under, and lasts only as long as granted.
#[test]
fn approvals_are_bound_and_expire() {
    let (_d, daemon) = daemon();
    let policy = Arc::new(EgressPolicy::default());
    let s = audit::SessionId::new().to_string();
    let k = vec!["git.push github.com/acme/web refs/heads/agent/x force=false".to_string()];
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    // Asked before the session was bound: never grantable.
    let unbound = daemon.approvals.request(&s, &s, "r0", Reason::NeedsApproval, vec!["x".into()], None).unwrap();
    daemon.approvals.bind(&s, binding("agent:coder"));
    assert!(grant_json(&daemon, &serde_json::json!({"approval": unbound})).is_err());
    let a = daemon.approvals.request(&s, &s, "r1", Reason::NeedsApproval, k.clone(), None).unwrap();
    // The session's binding changed since: refused.
    daemon.approvals.bind(&s, binding("agent:other"));
    assert!(grant_json(&daemon, &serde_json::json!({"approval": a})).is_err());
    daemon.approvals.bind(&s, binding("agent:coder"));
    for ttl in [0, MAX_GRANT_SECS + 1] {
        assert!(grant_json(&daemon, &serde_json::json!({"approval": a, "ttl_secs": ttl})).is_err());
    }
    let g = grant_json(&daemon, &serde_json::json!({"approval": a, "ttl_secs": 60, "scope": "session"})).unwrap();
    assert_eq!(g["principal"], "agent:coder");
    let until = g["not_after"].as_i64().unwrap();
    assert!((now() + 59..=now() + 60).contains(&until));
    assert!(policy.approvals().is_approved(&k[0]));
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalGranted), limit: 5, ..Default::default() };
    let row = &daemon.recorder.query_filtered(&q).unwrap()[0].event;
    assert_eq!(row.detail["principal"], "agent:coder");
    assert_eq!(row.detail["not_after"], until);
    // The session's own end caps an approval.
    let mut ending = binding("agent:coder");
    ending.not_after = Some(now() - 1);
    daemon.approvals.bind(&s, ending.clone());
    let b = daemon.approvals.request(&s, &s, "r2", Reason::NeedsApproval, vec!["y".into()], None).unwrap();
    grant_json(&daemon, &serde_json::json!({"approval": b})).unwrap();
    assert!(!policy.approvals().is_approved("y"), "expired with its session");
}

/// ADR-059: a tool call with a float argument (a learning rate) can be
/// approved; its audit row records the arguments as their JSON text.
#[test]
fn a_call_with_float_arguments_can_be_approved_and_is_recorded() {
    let (_d, daemon) = daemon();
    let policy = Arc::new(EgressPolicy::default());
    let s = audit::SessionId::new().to_string();
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("agent:coder"));
    let args = serde_json::json!({"run": "live", "op": "lr_scale", "args": {"value": 0.5}});
    let subject = serde_json::json!({ "tool_arguments": args });
    let k = vec!["mcp.call_tool ns surgery args=sha256:x".to_string()];
    let a = daemon.approvals.request(&s, &s, "r1", Reason::NeedsApproval, k.clone(), Some(subject)).unwrap();
    grant_json(&daemon, &serde_json::json!({"approval": a})).expect("granted");
    assert!(policy.approvals().is_approved(&k[0]));
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalGranted), limit: 5, ..Default::default() };
    let row = &daemon.recorder.query_filtered(&q).unwrap()[0].event;
    let text = row.detail["subject"]["tool_arguments_json"].as_str().unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(text).unwrap(), args, "the exact arguments, as text");
    // Without floats the arguments stay structured.
    let ints = serde_json::json!({ "tool_arguments": {"n": 1} });
    assert_eq!(audit_subject(&ints), ints);
}

#[test]
fn requests_are_deduplicated_bounded_and_granted_into_the_session() {
    let r = Registry::default();
    let policy = Arc::new(EgressPolicy::default());
    r.register("s1", policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = r.request("s1", "s1", "req-1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    assert!(a.starts_with("apr-") && a.len() == 14);
    assert_eq!(
        r.request("s1", "s1", "req-2", Reason::RuleOfTwo, k.clone(), None),
        Some(a.clone()),
        "same actions, same approval"
    );
    for n in 1..MAX_PENDING_PER_SESSION {
        assert!(r.request("s1", "s1", "req", Reason::RuleOfTwo, vec![format!("k{n}")], None).is_some());
    }
    assert_eq!(r.request("s1", "s1", "req", Reason::RuleOfTwo, vec!["one too many".into()], None), None);
    let p = r.grant(&a, Scope::Once).unwrap();
    assert_eq!(p.keys, k);
    assert!(policy.approvals().is_approved(&k[0]));
    assert!(r.grant(&a, Scope::Once).is_err(), "granted once, then gone");
    // A session that ended takes its pending approvals with it.
    let b = r.list()[0].id.clone();
    r.unregister("s1");
    assert!(r.list().is_empty());
    assert!(r.grant(&b, Scope::Session).is_err());
}

/// A write held in a pinned MCP server's session was judged with its
/// agent session's labels (ADR-038): the approval names that session
/// for provenance, and is granted into the server's session.
#[test]
fn a_held_server_request_names_the_session_whose_labels_held_it() {
    let r = Registry::default();
    let server = Arc::new(EgressPolicy::default());
    r.register("srv", server.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    let k = vec!["github issue.comment github.com/acme/web".to_string()];
    let a = r.request("srv", "agent", "req-1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    let p = r.get(&a).unwrap();
    assert_eq!((p.session.as_str(), p.labels_session.as_str()), ("srv", "agent"));
    r.grant(&a, Scope::Once).unwrap();
    assert!(server.approvals().is_approved(&k[0]));
}

/// ADR-061: an operator's denial drops the pending approval, grants
/// nothing, and is on record with who asked (as asserted by the console).
#[test]
fn an_operator_can_deny_and_both_decisions_name_the_operator() {
    let (_d, daemon) = daemon();
    let policy = Arc::new(EgressPolicy::default());
    let s = audit::SessionId::new().to_string();
    daemon.approvals.register(&s, policy.clone(), audit::AuditEvent::new(audit::EventKind::SessionStart));
    daemon.approvals.bind(&s, binding("agent:coder"));
    let k = vec!["github pr.create github.com/acme/web".to_string()];
    let a = daemon.approvals.request(&s, &s, "r1", Reason::RuleOfTwo, k.clone(), None).unwrap();
    assert!(deny_json(&daemon, &serde_json::json!({"approval": a, "operator": "a\nb"})).is_err());
    deny_json(&daemon, &serde_json::json!({"approval": a, "operator": "alice@console"})).expect("denied");
    assert!(!policy.approvals().is_approved(&k[0]), "a denial grants nothing");
    assert!(daemon.approvals.get(&a).is_none(), "and is no longer pending");
    assert!(grant_json(&daemon, &serde_json::json!({"approval": a})).is_err(), "nor can it be granted after");
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalDenied), limit: 5, ..Default::default() };
    let row = &daemon.recorder.query_filtered(&q).unwrap()[0].event;
    assert_eq!(
        (row.detail["operator"].as_str(), row.detail["operator_asserted"].as_bool()),
        (Some("alice@console"), Some(true))
    );
    assert_eq!(row.detail["authority_diff"][0], format!("+ {}", k[0]));
    // A grant names its operator the same way.
    let b = daemon.approvals.request(&s, &s, "r2", Reason::RuleOfTwo, vec!["k2".into()], None).unwrap();
    grant_json(&daemon, &serde_json::json!({"approval": b, "operator": "bob"})).expect("granted");
    let q = audit::Query { kind: Some(audit::EventKind::ApprovalGranted), limit: 5, ..Default::default() };
    assert_eq!(daemon.recorder.query_filtered(&q).unwrap()[0].event.detail["operator"], "bob");
}
