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

/// Headers that say who asks and in what form they want the answer, or that
/// number the attempt. A client may change them when it asks again; they are
/// neither bound nor shown. Every other one may decide what the write does:
/// for whose account, to which destination.
const NEUTRAL: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "content-length",
    "date",
    "host",
    "idempotency-key",
    "traceparent",
    "tracestate",
    "user-agent",
    "x-request-id",
];

/// The headers it is sent on with, but for the neutral ones and those that
/// carry a credential, one line each. The time an S3 client signed at goes
/// with its signature: the broker signs anew.
fn bound_headers(headers: &http::HeaderMap, sentinels: &creds::Sentinels, s3: bool) -> Vec<String> {
    let mut h = headers.clone();
    if s3 {
        h.remove("x-amz-date");
    }
    creds::strip(&mut h, None);
    creds::foreign::strip_declared(&mut h, sentinels);
    l7::head::strip_hop_by_hop(&mut h);
    h.remove(http::header::EXPECT);
    let line = |(k, v): (&http::HeaderName, &http::HeaderValue)| format!("{k}: {}", v.as_bytes().escape_ascii());
    let mut lines: Vec<String> = h.iter().filter(|(k, _)| !NEUTRAL.contains(&k.as_str())).map(line).collect();
    lines.sort_by(|a, b| a.split(':').next().cmp(&b.split(':').next()));
    lines
}

/// What a held request would send, bound into its approval's keys (ADR-057,
/// ADR-092), and what the user is shown of it.
pub(super) struct Bound {
    content: String,
    body: Option<String>,
    query: Option<String>,
    headers: Vec<String>,
    bytes: usize,
}

impl Bound {
    fn new(
        headers: &http::HeaderMap,
        sentinels: &creds::Sentinels,
        query: Option<&str>,
        raw: &Bytes,
        s3: bool,
    ) -> Self {
        let sha = |b: &[u8]| format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b)));
        // As it is sent on: without credentials.
        let query = query.and_then(creds::foreign::strip_query).filter(|q| !q.is_empty());
        let mut content = sha(raw);
        if let Some(q) = &query {
            content.push_str(&format!(" query={}", sha(q.as_bytes())));
        }
        let body = (raw.len() <= SHOW_BODY)
            .then(|| super::Held::default().decode(headers, raw, SHOW_BODY).ok())
            .flatten()
            .and_then(|d| String::from_utf8(d.to_vec()).ok());
        let headers = bound_headers(headers, sentinels, s3);
        if !headers.is_empty() {
            content.push_str(&format!(" headers={}", sha(headers.join("\n").as_bytes())));
        }
        Bound { content, body, query, headers, bytes: raw.len() }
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
        if !self.headers.is_empty() {
            s["http_headers"] = self.headers.clone().into();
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
    /// body read and bound into the keys with its query and headers: an approval names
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
            *buffered = Some(self.l7.held.collect(b, self.l7.max_body).await?);
        }
        let raw = buffered.clone().unwrap_or_default();
        let s3 = actions.iter().any(|a| matches!(a, Action::S3 { .. }));
        let bound = Bound::new(headers, &self.l7.creds.sentinels, query, &raw, s3);
        *dec = self.ctx.policy.authorize_l7_body(&self.adm, actions, Some(bound.content()));
        Ok(Some(bound))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that asks again signs again and counts its attempts: the
    /// approval has to fit all the same (ADR-093). What decides about the
    /// write is bound.
    #[test]
    fn a_repeated_s3_write_is_the_same_write() {
        let write = |date: &str, attempt: &str, acl: &str| {
            let mut h = http::HeaderMap::new();
            for (k, v) in [
                ("x-amz-date", date),
                ("amz-sdk-invocation-id", date),
                ("amz-sdk-request", attempt),
                ("authorization", date),
                ("x-amz-acl", acl),
            ] {
                h.insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
            }
            let b = |s3| Bound::new(&h, &creds::Sentinels::issue(&[]), None, &Bytes::from_static(b"x"), s3).content;
            (b(true), b(false))
        };
        let (first, plain) = write("20261230T100000Z", "attempt=1", "private");
        let (again, other) = write("20261230T100001Z", "attempt=2", "private");
        assert_eq!(first, again);
        assert_ne!(plain, other, "elsewhere nobody signs it anew");
        assert_ne!(first, write("20261230T100000Z", "attempt=1", "public-read").0);
    }
}
