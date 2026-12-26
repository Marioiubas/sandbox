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
    /// The managed governance the session enforces (ADR-066): a grant is
    /// checked against it, and refused if the machine's has changed.
    pub governance_digest: Option<String>,
    /// `(workspace_id, workload_id, attempt_id)` of a `broker exec`, for
    /// the scoped revocations a grant checks (ADR-061, ADR-063).
    pub exec: Option<(String, String, String)>,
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
    /// Held from the checks to the grant in `grant_json`, so two concurrent
    /// grants of one approval write one `approval.granted` row, not two;
    /// and by `unregister`, so a session cannot end between a grant's row
    /// and the grant itself (ADR-063).
    granting: Mutex<()>,
    /// Tests only: runs between a grant's row and the grant.
    #[cfg(test)]
    pub(crate) after_grant_row: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// Tests only: runs between a grant's checks and its row.
    #[cfg(test)]
    pub(crate) before_grant_row: Mutex<Option<Box<dyn Fn() + Send>>>,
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
        let _no_grant_in_flight = self.granting.lock().unwrap_or_else(|p| p.into_inner());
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
        let policy = self.policy(&p)?;
        self.settle(&p, &policy, scope, not_after);
        Ok(p)
    }

    /// The policy `p` would be granted into. There is none before its session
    /// is on record as ready, though it may ask for approvals by then.
    fn policy(&self, p: &Pending) -> Result<Arc<EgressPolicy>, String> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let (policy, _) = sessions
            .get(&p.session)
            .ok_or_else(|| format!("the session of {} is not ready yet, or no longer running", p.id))?;
        Ok(policy.clone())
    }

    /// The grant itself, which cannot fail: its row may be written before.
    fn settle(&self, p: &Pending, policy: &EgressPolicy, scope: Scope, not_after: Option<i64>) {
        for k in &p.keys {
            policy.approvals().grant_until(k.clone(), scope, not_after);
        }
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(&p.id);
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
    let requested_ttl = params.get("ttl_secs").and_then(|v| v.as_i64());
    let operator = crate::revocation::operator(params)?;
    if requested_ttl.is_some_and(|t| !(1..=MAX_GRANT_SECS).contains(&t)) {
        return Err(format!("ttl_secs is 1 to {MAX_GRANT_SECS}"));
    }
    let reason = match params.get("reason") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let r = v.as_str().ok_or("reason must be a string")?;
            policy::governance::check_reason(r)?;
            Some(r.to_string())
        }
    };
    // Managed governance (ADR-066) decides how approvals may be granted.
    // One that cannot be trusted grants nothing.
    let governance = crate::fleet::governance(d).map_err(|e| format!("governance: {e}; no approval is granted"))?;
    let ttl = match &governance {
        Some(g) => g.check_grant(scope, requested_ttl, DEFAULT_GRANT_SECS, reason.as_deref())?,
        None => requested_ttl.unwrap_or(DEFAULT_GRANT_SECS),
    };
    // Nor while the fleet's revocation list cannot be used (ADR-086). What it
    // names is over, and asked for below.
    let nobody = policy::fleet::Target::default();
    let listed = governance.as_ref().is_some_and(|g| g.file.require.revocations);
    crate::fleet::admit(d, listed, &nobody).map_err(|r| format!("{}; no approval is granted", r.message))?;
    // From the checks below to the grant, no revocation completes (ADR-076).
    let _deciding = crate::revocation::deciding();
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
    if governance.as_ref().map(|g| &g.digest) != binding.governance_digest.as_ref() {
        return Err(format!(
            "the managed governance changed since the session of {id} started; it cannot be granted (restart the session)"
        ));
    }
    if let Some(cap) = &binding.capability
        && crate::delegation::any_revoked(&d.dirs, std::slice::from_ref(cap))
    {
        return Err(format!("the session's capability {cap} was revoked"));
    }
    // Nor a session revoked by scope (ADR-061): its loop ends it at once, and
    // nothing is granted into it meanwhile (ADR-063; the Chronos lifecycle
    // model's A1).
    let subject = crate::revocation::Subject {
        session_id: p.session.as_str(),
        exec: binding.exec.as_ref().map(|(w, l, a)| (w.as_str(), l.as_str(), a.as_str())),
    };
    if crate::revocation::is_revoked(&d.dirs, &subject, now()) {
        return Err(format!("the session of {id} was revoked; it cannot be granted"));
    }
    // What the end of an attempt asks (ADR-076), as its enforcer sees it: a
    // revocation that has expired since, a newer attempt's fence, a lapsed
    // lease or a passed deadline leaves nothing to grant into.
    if let Some(c) = d.enforcer.over(p.session.as_str()) {
        return Err(format!("the session of {id} is over ({}); it cannot be granted", c.why()));
    }
    // Everything the grant needs, before its row: that says it was granted
    // (ADR-088).
    let policy = d.approvals.policy(&p)?;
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
        .detail("not_after", not_after)
        .detail("governance", binding.governance_digest.clone())
        .detail("approval_reason", reason.clone());
    // The console's name for the person who decided (ADR-061): asserted by
    // the console, which authorises its users; not checked here.
    if let Some(o) = &operator {
        ev = ev.detail("operator", o.as_str()).detail("operator_asserted", true);
    }
    if let Ok(r) = audit::RequestId::try_from(p.request_id.clone()) {
        ev = ev.request(&r);
    }
    #[cfg(test)]
    if let Some(hook) = d.approvals.before_grant_row.lock().unwrap_or_else(|p| p.into_inner()).take() {
        hook();
    }
    audit::Recorder::append(d.recorder.as_ref(), &ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
    #[cfg(test)]
    if let Some(hook) = d.approvals.after_grant_row.lock().unwrap_or_else(|p| p.into_inner()).take() {
        hook();
    }
    d.approvals.settle(&p, &policy, scope, Some(not_after));
    Ok(serde_json::json!({ "approval": p.id, "scope": scope.as_str(), "keys": p.keys, "not_after": not_after,
                           "principal": binding.principal, "policy_digest": binding.policy_digest }))
}

/// `approval.deny {approval, operator?}`: decline a pending approval. It is
/// dropped (the held request stays denied; a retry asks again) and the
/// decision is on record with the authority it would have granted.
pub fn deny_json(d: &crate::session::Daemon, params: &serde_json::Value) -> Result<serde_json::Value, String> {
    let id = params.get("approval").and_then(|v| v.as_str()).ok_or("approval is required")?;
    let operator = crate::revocation::operator(params)?;
    let _one_at_a_time = d.approvals.granting.lock().unwrap_or_else(|p| p.into_inner());
    let p = d
        .approvals
        .get(id)
        .ok_or_else(|| format!("no pending approval {id} (expired, granted, or its session ended)"))?;
    let session = audit::SessionId::try_from(p.session.clone()).map_err(|e| e.to_string())?;
    let by = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    let mut ev = audit::AuditEvent::new(audit::EventKind::ApprovalDenied);
    ev = match d.approvals.attribution(session.as_str()) {
        Some(a) => ev.attributed_as(&a),
        None => ev.session(&session),
    };
    let mut ev = ev
        .detail("approval", p.id.as_str())
        .detail("by", by.as_str())
        .detail("authority_diff", p.keys.iter().map(|k| format!("+ {k}")).collect::<Vec<_>>());
    if let Some(o) = &operator {
        ev = ev.detail("operator", o.as_str()).detail("operator_asserted", true);
    }
    if let Ok(r) = audit::RequestId::try_from(p.request_id.clone()) {
        ev = ev.request(&r);
    }
    audit::Recorder::append(d.recorder.as_ref(), &ev).map_err(|e| format!("audit log unavailable: {e:#}"))?;
    d.approvals.cancel(id);
    Ok(serde_json::json!({ "approval": p.id, "denied": true }))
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
mod tests;
