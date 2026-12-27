//! Sending an allowed request on. Its head was decided on, and its body may
//! still be to come: what the session does meanwhile can take the ground
//! from under that decision. So with every part of the body, and at its end,
//! it is asked again if anything changed (ADR-092).

use super::{Conn, ReqBody, RespBody, upstream};
use audit::{EventKind, Reason, RequestId};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use l7::filter::BoxError;
use policy::Action;
use policy::github::Trifecta;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

/// Why the body was cut off, once it was; that is on record then.
pub(super) type Stopped = Arc<OnceLock<Reason>>;

/// A request body passed on as it comes in.
pub(super) struct Streamed {
    inner: Incoming,
    conn: Arc<Conn>,
    rid: RequestId,
    actions: Vec<Action>,
    /// The labels it was decided with, and those it raised itself.
    labels: Trifecta,
    stopped: Stopped,
}

impl Streamed {
    pub(super) fn new(
        inner: Incoming,
        conn: Arc<Conn>,
        rid: &RequestId,
        actions: &[Action],
        labels: Trifecta,
        stopped: Stopped,
    ) -> Self {
        Streamed { inner, conn, rid: rid.clone(), actions: actions.to_vec(), labels, stopped }
    }

    fn still_allowed(&mut self) -> Result<(), Reason> {
        if let Some(r) = self.stopped.get() {
            return Err(*r);
        }
        let ctx = &self.conn.ctx;
        let now = ctx.policy.labels().snapshot();
        let r = if ctx.live.over() {
            Err(Reason::SessionOver)
        } else if now == self.labels {
            Ok(())
        } else {
            self.labels = now;
            ctx.policy.authorize_l7(&self.conn.adm, &self.actions).result
        };
        if let Err(why) = r {
            let _ = self.stopped.set(why);
            ctx.stats.denied.fetch_add(1, Ordering::Relaxed);
            let verbs: Vec<String> = self.actions.iter().map(|a| a.verb()).collect();
            let ev = self.conn.base_event(EventKind::RequestDecision, &self.rid, &verbs).deny(why, vec![]);
            let ev = ev.detail("labels", self.conn.labels_detail()).detail("body", "cut off: not sent whole");
            if let Err(e) = ctx.recorder.append(&ev) {
                eprintln!("brokerd: audit append failed for deny {}: {e:#}", self.rid);
            }
        }
        r
    }
}

impl Body for Streamed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let part = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        if let Err(why) = self.still_allowed() {
            return Poll::Ready(Some(Err(why.as_str().into())));
        }
        Poll::Ready(part.map(|p| p.map_err(|e| Box::new(e) as BoxError)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Conn {
    /// The answer when a request did not get through.
    pub(super) fn not_sent(
        &self,
        rid: &RequestId,
        reason: Reason,
        verbs: &[String],
        stopped: &Stopped,
    ) -> Response<RespBody> {
        match stopped.get() {
            None => self.deny(rid, reason, vec![], verbs, None, None),
            Some(why) => {
                let text = format!("broker: denied ({}): {}; run `broker why {rid}`\n", why.as_str(), why.explain());
                self.local(StatusCode::FORBIDDEN, rid, *why, "text/plain; charset=utf-8", text.into_bytes())
            }
        }
    }

    pub(super) async fn send(&self, req: Request<ReqBody>) -> Result<Response<Incoming>, Reason> {
        let mut up = self.upstream.lock().await;
        if up.sender.as_ref().is_none_or(|s| s.is_closed()) {
            let tcp = match up.first.take() {
                Some(t) => t,
                None => upstream::connect_addrs(&self.addrs, self.port).await.ok_or(Reason::UpstreamConnectFailed)?,
            };
            let tls = upstream::tls_connect(&self.l7.upstream_tls, &self.host, tcp).await?;
            up.tls = Some(tls::session_ca::leg(tls.get_ref().1));
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|_| Reason::UpstreamConnectFailed)?;
            self.ctx.live.run(async move {
                let _ = conn.await;
            });
            up.sender = Some(sender);
        }
        let s = up.sender.as_mut().ok_or(Reason::UpstreamConnectFailed)?;
        s.ready().await.map_err(|_| Reason::UpstreamConnectFailed)?;
        s.send_request(req).await.map_err(|_| Reason::UpstreamConnectFailed)
    }
}
