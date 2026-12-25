//! Slow work keeps no thread that others need (ADR-078). The runtime has one
//! worker thread per core; whatever waits for the audit log, a file or a
//! large hash there keeps every session's traffic waiting too.

use audit::{AuditEvent, ChainHash, Recorder, SqliteRecorder};
use std::sync::Arc;
use tokio::runtime::{Handle, RuntimeFlavor};

/// Run `f` here, after giving this worker's other work to another thread.
/// Anywhere but on a worker it just runs.
pub fn slowly<T>(f: impl FnOnce() -> T) -> T {
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// The audit log for the data plane: a row is durable before it returns
/// (I9), which takes as long as the disk or whoever holds the log takes.
pub struct Log(pub Arc<SqliteRecorder>);

impl Recorder for Log {
    fn append(&self, ev: &AuditEvent) -> anyhow::Result<ChainHash> {
        slowly(|| self.0.append(ev))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use audit::EventKind;
    use std::time::{Duration, Instant};

    /// More rows wait for a locked log than there are workers, and other
    /// traffic goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rows_that_wait_for_the_log_hold_up_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let log = Arc::new(Log(Arc::new(SqliteRecorder::open(&db).unwrap())));
        let other = rusqlite::Connection::open(&db).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let rows: Vec<_> = (0..4)
            .map(|_| {
                let log = log.clone();
                tokio::spawn(async move { log.append(&AuditEvent::new(EventKind::SessionStart)).map(|_| ()) })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300)); // they all wait now
        let asked = Instant::now();
        tokio::spawn(async { tokio::time::sleep(Duration::from_millis(10)).await }).await.unwrap();
        assert!(asked.elapsed() < Duration::from_millis(800), "it waited {:?}", asked.elapsed());
        assert!(rows.iter().all(|r| !r.is_finished()), "the log was not locked");
        other.execute_batch("ROLLBACK").unwrap();
        for r in rows {
            r.await.unwrap().unwrap();
        }
    }
}
