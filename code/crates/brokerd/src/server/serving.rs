//! Connections and their threads, and how sessions end with the daemon.

use super::Server;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UnixStream;

/// One more of something the server counts, until it is dropped.
pub(super) struct Counted(Arc<Server>, fn(&Server) -> &AtomicUsize);

impl Counted {
    pub(super) fn new(s: Arc<Server>, of: fn(&Server) -> &AtomicUsize) -> Self {
        of(&s).fetch_add(1, Ordering::SeqCst);
        Counted(s, of)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        (self.1)(&self.0).fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    /// Handle a connection on a thread of its own (ADR-078): what it asks for
    /// may hash large files or wait for the audit log for seconds, and the
    /// runtime's few workers carry every session's traffic. No pool either,
    /// where enough of them would keep others from being served at all.
    pub(super) fn serve(self: Arc<Self>, stream: UnixStream) {
        let open = Counted::new(self.clone(), |s| &s.open_conns);
        let rt = tokio::runtime::Handle::current();
        let spawned = std::thread::Builder::new().name("brokerd-ctl".into()).spawn(move || {
            if let Err(e) = rt.block_on(self.handle(stream)) {
                eprintln!("brokerd: ctl connection error: {e:#}");
            }
            drop(open);
        });
        if let Err(e) = spawned {
            eprintln!("brokerd: no thread for a ctl connection: {e}");
        }
    }

    /// Returns once the daemon is stopping.
    pub(super) async fn stops(&self) {
        while !self.daemon.stopping() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Kill every running session (again as starting ones register) until
    /// none is left; each session's task writes its `session.stop` as it tears
    /// down. A start gets `grace` to end. A session whose process does not go
    /// has no such limit: this process stays for as long as that one anyway,
    /// so the session's end is put on the record when it has one (I9, ADR-088).
    pub(super) async fn end_sessions(&self, grace: Duration) {
        self.daemon.stop();
        let deadline = Instant::now() + grace;
        while self.daemon.busy_sessions() > 0 && Instant::now() < deadline {
            self.daemon.kill_all_sessions();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut again = Instant::now();
        while self.daemon.supervised.load(Ordering::SeqCst) > 0 {
            // Seldom: each look goes through all processes of this host.
            if again <= Instant::now() {
                again = Instant::now() + Duration::from_secs(1);
                self.daemon.kill_all_sessions();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
