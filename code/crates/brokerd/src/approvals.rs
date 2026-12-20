//! Pending step-up approvals (ADR-037; Fatigue-Resistant Approval
//! Interfaces). A request denied only for want of a human approval leaves a
//! pending approval naming the exact actions (the authority diff); the user,
//! outside the sandbox, lists it with `broker approvals` and grants it with
//! `broker approve`. The control socket is not reachable from any sandbox,
//! so an agent cannot approve its own requests. Pending approvals expire
//! after 30 minutes and die with their session, as do granted ones.

use audit::Reason;
use policy::EgressPolicy;
use policy::approvals::Scope;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// How long a pending approval waits for the user.
pub const TTL_SECS: i64 = 30 * 60;
/// Most pending approvals per session (later ones deny without one).
pub const MAX_PENDING_PER_SESSION: usize = 32;
/// How long a granted approval lasts unless the approver says otherwise,
/// and the longest it may (ADR-057).
pub const DEFAULT_GRANT_SECS: i64 = 10 * 60;
pub const MAX_GRANT_SECS: i64 = 24 * 3600;

/// What an approval is bound to besides its exact action (ADR-057): who
/// holds the session, under which policy identity, until when at most.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Binding {
    /// The capability's principal, else the session's end user.
    pub principal: String,
    /// The capability ID, when the session runs under one.
    pub capability: Option<String>,
    /// The effective-policy digest (`broker exec`), else the host policy's.
    pub policy_digest: String,
    /// The session's own end (its capability's or request's `not_after`).
    pub not_after: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub id: String,
    pub session: String,
    /// The session whose labels the held request was judged with: the same
    /// session, or for a pinned MCP server's session the agent session it
    /// serves (ADR-038). Provenance is read from its `session.label` rows.
    pub labels_session: String,
    /// The denied request that asked for it.
    pub request_id: String,
    pub reason: Reason,
    /// The approval keys: exactly the actions that would be allowed.
    pub keys: Vec<String>,
    /// What the keys stand for when a key alone does not show it: an MCP
    /// tool call's arguments (the key names their digest).
    pub subject: Option<serde_json::Value>,
    pub created: i64,
    /// The session's binding when the approval was asked for.
    pub binding: Option<Binding>,
}

#[derive(Default)]
pub struct Registry {
    /// Running sessions: the policy approvals are granted into, and the
    /// attribution their `approval.granted` rows carry (I9).
    sessions: Mutex<HashMap<String, (Arc<EgressPolicy>, audit::AuditEvent)>>,
    bindings: Mutex<HashMap<String, Binding>>,
    pending: Mutex<HashMap<String, Pending>>,
    /// Held from the check to the grant in `grant_json`, so two concurrent
    /// grants of one approval write one `approval.granted` row, not two.
    granting: Mutex<()>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn new_id() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 10];
    getrandom::fill(&mut b).expect("the OS random source");
    let s: String = b.iter().map(|x| ALPHABET[(*x as usize) % ALPHABET.len()] as char).collect();
    format!("apr-{s}")
}

impl Registry {
    /// A running session whose policy approvals are granted into.
    pub fn register(&self, session: &str, policy: Arc<EgressPolicy>, attribution: audit::AuditEvent) {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).insert(session.to_string(), (policy, attribution));
    }

    /// The attribution of a running session's rows.
    pub fn attribution(&self, session: &str) -> Option<audit::AuditEvent> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).get(session).map(|(_, a)| a.clone())
    }

    /// What the session's approvals are bound to; set once it runs.
    pub fn bind(&self, session: &str, b: Binding) {
        self.bindings.lock().unwrap_or_else(|p| p.into_inner()).insert(session.to_string(), b);
    }

    pub fn binding(&self, session: &str) -> Option<Binding> {
        self.bindings.lock().unwrap_or_else(|p| p.into_inner()).get(session).cloned()
    }

    /// The session ended: its pending approvals go with it.
    pub fn unregister(&self, session: &str) {
        self.bindings.lock().unwrap_or_else(|p| p.into_inner()).remove(session);
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(session);
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).retain(|_, p| p.session != session);
    }

    /// Record a pending approval and return its ID. The same session and
    /// actions reuse one pending approval; `None` when the session already
    /// has too many (the request is then denied without one).
    pub fn request(
        &self,
        session: &str,
        labels_session: &str,
        request_id: &str,
        reason: Reason,
        keys: Vec<String>,
        subject: Option<serde_json::Value>,
    ) -> Option<String> {
        let t = now();
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.retain(|_, p| t - p.created < TTL_SECS);
        if let Some(p) = pending.values().find(|p| p.session == session && p.keys == keys) {
            return Some(p.id.clone());
        }
        if pending.values().filter(|p| p.session == session).count() >= MAX_PENDING_PER_SESSION {
            return None;
        }
        let id = new_id();
        let p = Pending {
            id: id.clone(),
            session: session.to_string(),
            labels_session: labels_session.to_string(),
            request_id: request_id.to_string(),
            reason,
            keys,
            subject,
            created: t,
            binding: self.binding(session),
        };
        pending.insert(id.clone(), p);
        Some(id)
    }

    /// Pending approvals, oldest first.
    pub fn list(&self) -> Vec<Pending> {
        let t = now();
        let mut pending = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        pending.retain(|_, p| t - p.created < TTL_SECS);
        let mut v: Vec<Pending> = pending.values().cloned().collect();
        v.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        v
    }

    /// Drop a pending approval (its request could not be logged).
    pub fn cancel(&self, id: &str) {
        self.pending.lock().unwrap_or_else(|p| p.into_inner()).remove(id);
    }

    pub fn get(&self, id: &str) -> Option<Pending> {
        self.list().into_iter().find(|p| p.id == id)
    }

    /// Grant a pending approval into its session's policy until `not_after`.
    pub fn grant(&self, id: &str, scope: Scope) -> Result<Pending, String> {
        self.grant_until(id, scope, None)
    }

    pub fn grant_until(&self, id: &str, scope: Scope, not_after: Option<i64>) -> Result<Pending, String> {
        let p =
            self.get(id).ok_or_else(|| format!("no pending approval {id} (expired, granted, or its session ended)"))?;
        let policy = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&p.session)
            .map(|(policy, _)| policy.clone())
            .ok_or_else(|| format!("the session of {id} is no longer running"))?;
        for k in &p.keys {
            policy.approvals().grant_until(k.clone(), scope, not_after);
        }
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        Ok(p)
    }
}

/// `approval.list`: each pending approval with its authority diff and the
/// provenance a decision needs: which requests raised the labels it was
/// judged with (ground truth from the audit log, never the agent's own
/// account), including those a pinned MCP server's session raised in its
/// agent session's labels (ADR-038).
pub fn list_json(d: &crate::session::Daemon) -> serde_json::Value {
    let t = now();
    let items: Vec<serde_json::Value> = d
        .approvals
        .list()
        .into_iter()
        .map(|p| {
            let q = audit::Query {
                after_seq: 0,
                session: Some(p.labels_session.clone()),
                kind: Some(audit::EventKind::SessionLabel),
                decision: None,
                reason: None,
                host: None,
                limit: 100,
            };
            let provenance: Vec<serde_json::Value> = d
                .recorder
                .query_filtered(&q)
                .unwrap_or_default()
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "label": e.event.detail.get("label"),
                        "cause": e.event.detail.get("cause"),
                        "request_id": e.event.request_id.map(|r| r.to_string()),
                        "raised_in_session": e.event.detail.get("raised_in_session"),
                    })
                })
                .collect();
            serde_json::json!({
                "id": p.id,
                "session": p.session,
                "labels_session": p.labels_session,
                "request_id": p.request_id,
                "reason": p.reason.as_str(),
                "why": p.reason.explain(),
                "authority_diff": p.keys.iter().map(|k| format!("+ {k}")).collect::<Vec<_>>(),
                "subject": p.subject,
                "binding": p.binding,
                "provenance": provenance,
                "age_secs": t - p.created,
                "expires_in_secs": TTL_SECS - (t - p.created),
            })
        })
        .collect();
    serde_json::Value::Array(items)
}

/// `approval.grant {approval, scope}`: grant it into the session and log
/// `approval.granted` (who approved what, for how long).
pub fn grant_json(d: &crate::session::Daemon, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let id = params.get("approval").and_then(|v| v.as_str()).ok_or("approval is required")?;
    let scope = match params.get("scope").and_then(|v| v.as_str()).unwrap_or("once") {
        "once" => Scope::Once,
        "session" => Scope::Session,
        other => return Err(format!("scope must be once or session, not {other:?}")),
    };
    let ttl = params.get("ttl_secs").and_then(|v| v.as_i64()).unwrap_or(DEFAULT_GRANT_SECS);
    if !(1..=MAX_GRANT_SECS).contains(&ttl) {
        return Err(format!("ttl_secs is 1 to {MAX_GRANT_SECS}"));
    }
    let _one_at_a_time = d.approvals.granting.lock().unwrap_or_else(|p| p.into_inner());
    let p = d
        .approvals
        .get(id)
        .ok_or_else(|| format!("no pending approval {id} (expired, granted, or its session ended)"))?;
    // Bound to the principal, session and policy identity it was asked
    // under (ADR-057): if any changed, it approves nothing.
    let binding = d.approvals.binding(&p.session).ok_or("the session is not running")?;
    if p.binding.as_ref() != Some(&binding) {
        return Err(format!("{id} was asked for under another principal or policy; it cannot be granted"));
    }
    if let Some(cap) = &binding.capability
        && crate::delegation::any_revoked(&d.dirs, std::slice::from_ref(cap))
    {
        return Err(format!("the session's capability {cap} was revoked"));
    }
    let not_after = binding.not_after.map_or(now() + ttl, |end| end.min(now() + ttl));
    let session = audit::SessionId::try_from(p.session.clone()).map_err(|e| e.to_string())?;
    let approver = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    // On record first (I9): no row, no approval.
    let mut ev = audit::AuditEvent::new(audit::EventKind::ApprovalGranted);
    ev = match d.approvals.attribution(session.as_str()) {
        Some(a) => ev.attributed_as(&a),
        None => ev.session(&session),
    };
    let mut ev = ev
        .detail("approval", p.id.as_str())
        .detail("scope", scope.as_str())
        .detail("approver", approver.as_str())
        .detail("authority_diff", p.keys.iter().map(|k| format!("+ {k}")).collect::<Vec<_>>())
        .detail("principal", binding.principal.as_str())
        .detail("capability", binding.capability.clone())
        .detail("policy_digest", binding.policy_digest.as_str())
        .detail("subject", p.subject.as_ref().map(audit_subject))
        .detail("not_after", not_after);
    if let Ok(r) = audit::RequestId::try_from(p.request_id.clone()) {
        ev = ev.request(&r);
    }
    audit::Recorder::append(d.recorder.as_ref(), &ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
    let p = d.approvals.grant_until(id, scope, Some(not_after))?;
    Ok(serde_json::json!({ "approval": p.id, "scope": scope.as_str(), "keys": p.keys, "not_after": not_after,
                           "principal": binding.principal, "policy_digest": binding.policy_digest }))
}

/// The approved subject as the audit row records it. Audit events carry no
/// floats (their canonical form must hash the same in every language), and
/// tool arguments often do (a learning rate): those rows record the
/// arguments as their exact JSON text instead (ADR-059). The approval key
/// already binds the arguments' digest.
fn audit_subject(subject: &serde_json::Value) -> serde_json::Value {
    fn has_float(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Number(n) => n.is_f64(),
            serde_json::Value::Array(a) => a.iter().any(has_float),
            serde_json::Value::Object(o) => o.values().any(has_float),
            _ => false,
        }
    }
    match subject.get("tool_arguments") {
        Some(args) if has_float(args) => {
            serde_json::json!({ "tool_arguments_json": serde_json::to_string(args).unwrap_or_default() })
        }
        _ => subject.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoBackend;
    impl launcher::SandboxBackend for NoBackend {
        fn name(&self) -> &'static str {
            "test"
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
        }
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
}
