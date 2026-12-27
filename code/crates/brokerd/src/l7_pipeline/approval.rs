//! Step-up approvals on the L7 path (ADR-037): a request denied only for
//! want of a human approval leaves a pending approval naming the exact
//! actions; an allowed request uses up the single-use approvals it relied
//! on. The pending approval is logged before the agent hears of it (I9).

use super::Conn;
use audit::Reason;
use audit::{EventKind, RequestId};
use bytes::Bytes;
use hyper::body::Incoming;
use policy::{Action, L7Decision};

/// The most body an approval shows the user (and so the most it can bind):
/// a larger, binary or undecodable body is denied without an approval,
/// since the user would approve bytes they cannot see (ADR-037, ADR-057).
const SHOW_BODY: usize = 64 << 10;

/// What a held request would send, bound into its approval's keys (ADR-057,
/// ADR-092), and what the user is shown of it.
pub(super) struct Bound {
    content: String,
    body: Option<String>,
    query: Option<String>,
    bytes: usize,
}

impl Bound {
    fn new(headers: &http::HeaderMap, query: Option<&str>, raw: &Bytes) -> Self {
        let sha = |b: &[u8]| format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b)));
        // As it is sent on: without credentials.
        let query = query.and_then(creds::foreign::strip_query).filter(|q| !q.is_empty());
        let mut content = sha(raw);
        if let Some(q) = &query {
            content.push_str(&format!(" query={}", sha(q.as_bytes())));
        }
        let body = (raw.len() <= SHOW_BODY)
            .then(|| super::respond::decode_body(headers, raw, SHOW_BODY).ok())
            .flatten()
            .and_then(|d| String::from_utf8(d).ok());
        Bound { content, body, query, bytes: raw.len() }
    }

    pub(super) fn content(&self) -> &str {
        &self.content
    }

    /// `None` if the user would have to approve a plain HTTP write without
    /// seeing it. An upload or a GitHub or S3 write has a name that says what
    /// it does: there they are told that its content is not shown.
    fn subject(&self, keys: &[String]) -> Option<serde_json::Value> {
        let has = |verb: &str| keys.iter().any(|k| k.starts_with(verb));
        let mut s = match &self.body {
            Some(b) => serde_json::json!({ "http_body": b }),
            None if has("http ") && !has("pkg.publish ") => return None,
            None => serde_json::json!({ "http_body_not_shown": { "bytes": self.bytes } }),
        };
        if let Some(q) = &self.query {
            s["http_query"] = q.as_str().into();
        }
        Some(s)
    }
}

/// Its content has to be bound before it can be approved. A push names its
/// commit.
fn names_no_content(actions: &[Action]) -> bool {
    actions.iter().any(|a| matches!(a, Action::Http { .. }))
}

impl Conn {
    /// When approving the blocked actions would allow the request, record a
    /// pending approval and an `approval.requested` event, and return the
    /// deny-row detail that names it.
    pub(super) fn pending_approval(
        &self,
        rid: &RequestId,
        actions: &[Action],
        dec: &L7Decision,
        body: Option<&Bound>,
    ) -> Option<(&'static str, serde_json::Value)> {
        let reason = dec.result.as_ref().err().copied()?;
        if body.is_none() && names_no_content(actions) {
            return None; // It would cover every request like this one.
        }
        let keys = self.ctx.policy.approvable_body(&self.adm, actions, dec, body.map(Bound::content))?;
        let subject = match body {
            Some(b) if keys.iter().any(|k| k.contains(" body=")) => Some(b.subject(&keys)?),
            _ => None,
        };
        let id = self.ctx.approvals.request(
            self.ctx.session.as_str(),
            self.ctx.labels_session.as_str(),
            rid.as_str(),
            reason,
            keys.clone(),
            subject,
        )?;
        let ev = self
            .ctx
            .event(EventKind::ApprovalRequested, rid)
            .dest(self.dest.clone())
            .detail("approval", id.as_str())
            .detail("reason", reason.as_str())
            .detail("authority_diff", keys.iter().map(|k| format!("+ {k}")).collect::<Vec<_>>())
            .detail("labels", self.labels_detail());
        if let Err(e) = self.ctx.recorder.append(&ev) {
            eprintln!("brokerd: audit append failed for approval {id}: {e:#}");
            self.ctx.approvals.cancel(&id);
            return None;
        }
        Some(("approval", id.into()))
    }

    /// A request held only for want of an approval is decided again with its
    /// body read and bound into the keys with its query: an approval names
    /// exactly what it lets through (ADR-057). A push names its commit.
    /// Read bodies are left in `buffered` to be forwarded as read.
    pub(super) async fn bind_body(
        &self,
        headers: &http::HeaderMap,
        query: Option<&str>,
        actions: &[Action],
        dec: &mut L7Decision,
        body: &mut Option<Incoming>,
        buffered: &mut Option<Bytes>,
    ) -> Result<Option<Bound>, Reason> {
        let held = dec.result.is_err_and(policy::approvals::is_approval_reason);
        if !held || !names_no_content(actions) {
            return Ok(None);
        }
        if let Some(b) = body.take() {
            *buffered = Some(super::respond::collect(b, self.l7.max_body).await?);
        }
        let raw = buffered.clone().unwrap_or_default();
        let bound = Bound::new(headers, query, &raw);
        *dec = self.ctx.policy.authorize_l7_body(&self.adm, actions, Some(bound.content()));
        Ok(Some(bound))
    }
}
