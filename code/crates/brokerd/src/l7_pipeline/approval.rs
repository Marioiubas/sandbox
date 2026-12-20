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

/// A held request's body, bound into its HTTP approval keys (ADR-057).
pub(super) struct BoundBody {
    digest: String,
    shown: Option<String>,
}

impl BoundBody {
    pub(super) fn digest(&self) -> &str {
        &self.digest
    }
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
        body: Option<&BoundBody>,
    ) -> Option<(&'static str, serde_json::Value)> {
        let reason = dec.result.as_ref().err().copied()?;
        let keys = self.ctx.policy.approvable_body(&self.adm, actions, dec, body.map(|b| b.digest.as_str()))?;
        let subject = match body {
            Some(b) if keys.iter().any(|k| k.ends_with(&format!(" body={}", b.digest))) => {
                Some(serde_json::json!({ "http_body": b.shown.as_ref()? }))
            }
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

    /// A request held only for want of an approval, with HTTP actions, is
    /// decided again with its body read and its digest bound into their
    /// keys: an approval names the exact body it lets through (ADR-057).
    /// Read bodies are left in `buffered` to be forwarded as read.
    pub(super) async fn bind_body(
        &self,
        headers: &http::HeaderMap,
        actions: &[Action],
        dec: &mut L7Decision,
        body: &mut Option<Incoming>,
        buffered: &mut Option<Bytes>,
    ) -> Result<Option<BoundBody>, Reason> {
        let held = dec.result.is_err_and(policy::approvals::is_approval_reason);
        if !held || !actions.iter().any(|a| matches!(a, Action::Http { .. })) {
            return Ok(None);
        }
        if let Some(b) = body.take() {
            *buffered = Some(super::respond::collect(b, self.l7.max_body).await?);
        }
        let raw = buffered.clone().unwrap_or_default();
        let digest = format!("sha256:{}", hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&raw)));
        let shown = (raw.len() <= SHOW_BODY)
            .then(|| super::respond::decode_body(headers, &raw, SHOW_BODY).ok())
            .flatten()
            .and_then(|d| String::from_utf8(d).ok());
        *dec = self.ctx.policy.authorize_l7_body(&self.adm, actions, Some(&digest));
        Ok(Some(BoundBody { digest, shown }))
    }
}
