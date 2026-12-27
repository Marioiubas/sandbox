//! A session's connections to the broker: accepted while it runs, so many at
//! once and no more, and all of them over before `session.stop` is written
//! (ADR-092).

use crate::pipeline::{self, Live, PipelineCtx};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};

/// How many a session has open at once; the next waits until one ends. Each
/// takes one or two of the daemon's descriptors, which every session and the
/// control socket share.
const AT_ONCE: usize = 256;
/// How long those left have to end once the session's processes are dead.
const PATIENCE: Duration = Duration::from_secs(1);

pub(super) enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

enum Client {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Listener {
    async fn accept(&self) -> std::io::Result<Option<Client>> {
        Ok(match self {
            Listener::Unix(u) => Some(Client::Unix(u.accept().await?.0)),
            Listener::Tcp(t) => {
                let (s, peer) = t.accept().await?;
                let _ = s.set_nodelay(true);
                // Loopback only; the sentinel authenticates the session.
                peer.ip().is_loopback().then_some(Client::Tcp(s))
            }
        })
    }
}

pub(super) struct Clients {
    task: JoinHandle<()>,
    stop: Arc<Notify>,
    live: Live,
}

#[cfg(test)]
impl Default for Clients {
    fn default() -> Self {
        Clients { task: tokio::spawn(async {}), stop: Arc::default(), live: Live::default() }
    }
}

impl Clients {
    pub(super) fn serve(l: Listener, ctx: Arc<PipelineCtx>) -> Self {
        let (stop, live) = (Arc::new(Notify::new()), ctx.live.clone());
        Clients { task: tokio::spawn(accept(l, ctx, stop.clone())), stop, live }
    }

    /// Nobody is let in any more, and nothing is granted to who is.
    pub(super) fn close(&self) {
        self.live.end();
        self.stop.notify_one();
    }

    /// Return once the last one is over: its peer is dead, so it ends by
    /// itself and says so in the log, or it is dropped.
    pub(super) fn wait(&self) {
        let until = Instant::now() + 2 * PATIENCE;
        while !self.task.is_finished() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.task.abort();
    }
}

/// A start that fails drops it, and with it whoever connected.
impl Drop for Clients {
    fn drop(&mut self) {
        self.live.end();
        self.task.abort();
    }
}

async fn accept(l: Listener, ctx: Arc<PipelineCtx>, stop: Arc<Notify>) {
    let mut open = JoinSet::new();
    loop {
        let client = tokio::select! {
            _ = stop.notified() => break,
            Some(_) = open.join_next() => continue,
            c = l.accept(), if open.len() < AT_ONCE => c,
        };
        let ctx = ctx.clone();
        match client {
            Ok(Some(Client::Unix(s))) => drop(open.spawn(async move { drop(pipeline::handle(&ctx, s).await) })),
            Ok(Some(Client::Tcp(s))) => drop(open.spawn(async move { drop(pipeline::handle(&ctx, s).await) })),
            Ok(None) => {}
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    drop(l);
    let _ = tokio::time::timeout(PATIENCE, async { while open.join_next().await.is_some() {} }).await;
    // What is left is stopped, and has stopped: it writes no row after this.
    open.shutdown().await;
    ctx.live.stopped().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Rec;

    impl audit::Recorder for Rec {
        fn append(&self, _: &audit::AuditEvent) -> anyhow::Result<audit::ChainHash> {
            Ok(audit::ChainHash([0; 32]))
        }
    }

    fn ctx() -> Arc<PipelineCtx> {
        let id = audit::SessionId::new();
        Arc::new(PipelineCtx {
            labels_session: id.clone(),
            labels_attribution: None,
            session: id,
            enduser: "local:test".into(),
            groups: vec![],
            agent: "probe".into(),
            agent_sha256: None,
            task: None,
            sandbox: "test".into(),
            policy: Arc::new(policy::EgressPolicy::compile([]).unwrap()),
            resolver: Arc::new(netguard::resolver::StaticResolver::default()),
            recorder: Arc::new(Rec),
            auth: netguard::ingress::ChannelAuth::Implicit,
            stats: Default::default(),
            connect_timeout: Duration::from_secs(1),
            sni_timeout: Duration::from_secs(1),
            l7: None,
            shadow: None,
            mcp: None,
            approvals: Default::default(),
            live: Default::default(),
        })
    }

    /// How long the broker leaves a request unanswered, up to `most`.
    async fn answered(s: &mut UnixStream, most: Duration) -> bool {
        let mut b = [0; 12];
        matches!(tokio::time::timeout(most, s.read_exact(&mut b)).await, Ok(Ok(_)))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_has_so_many_connections_and_none_after_its_end() {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("s");
        let ctx = ctx();
        let clients = Clients::serve(Listener::Unix(UnixListener::bind(&sock).unwrap()), ctx.clone());
        let ask = async || {
            let mut s = UnixStream::connect(&sock).await.unwrap();
            s.write_all(b"CONNECT nowhere.example:443 HTTP/1.1\r\nHost: nowhere.example:443\r\n\r\n").await.unwrap();
            s
        };
        assert!(answered(&mut ask().await, Duration::from_secs(5)).await, "control");
        let mut idle = vec![];
        for _ in 0..AT_ONCE {
            idle.push(UnixStream::connect(&sock).await.unwrap());
            tokio::task::yield_now().await;
        }
        let mut next = ask().await;
        assert!(!answered(&mut next, Duration::from_millis(300)).await, "one more than it may have waits");
        idle.pop();
        assert!(answered(&mut next, Duration::from_secs(5)).await, "until another ends");

        clients.close();
        assert!(ctx.live.over());
        let at = Instant::now();
        tokio::task::block_in_place(|| clients.wait());
        assert!(at.elapsed() < Duration::from_secs(3));
        let mut b = [0; 1];
        for s in &mut idle {
            assert!(!matches!(s.read(&mut b).await, Ok(n) if n > 0), "it is closed");
        }
        assert!(UnixStream::connect(&sock).await.is_err(), "nobody listens");
    }
}
