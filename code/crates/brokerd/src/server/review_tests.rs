use super::*;
use tokio::io::AsyncReadExt;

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

async fn send(server: &Arc<Server>, line: &str) -> String {
    let (mut client, conn) = UnixStream::pair().unwrap();
    client.write_all(line.as_bytes()).await.unwrap();
    server.clone().handle(conn).await.unwrap();
    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    out
}

/// Review (I9 "launch refusal", Broker CLI and Daemon: "any error in
/// Starting goes straight to Closed with a `launch_refused` audit
/// event"; I2): a `session.start` the daemon refuses is on the record
/// when its parameters parse (here: no stdio descriptors), but one
/// whose parameters do not parse is answered INVALID_PARAMS in
/// `Server::session` before `Daemon::start`, and no row records that a
/// launch was asked for and refused.
#[tokio::test]
async fn review_every_refused_session_start_is_logged() {
    let d = tempfile::tempdir().unwrap();
    let dirs = crate::dirs::BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let daemon = Arc::new(Daemon::new(
        dirs,
        rec.clone(),
        Arc::new(NoBackend),
        Arc::new(netguard::resolver::SystemResolver::new()),
        "/nonexistent/broker-sandbox-shim".into(),
    ));
    let server = Server::new(daemon, Duration::from_secs(60));
    let a = send(&server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session.start\",\"params\":{\"argv\":[\"claude\"],\"cwd\":\"/\"}}\n").await;
    let b = send(
        &server,
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session.start\",\"params\":{\"argv\":\"claude\",\"cwd\":\"/\"}}\n",
    )
    .await;
    assert!(a.contains("\"error\"") && b.contains("\"error\""), "both refused: {a} {b}");
    let q = audit::Query { kind: Some(audit::EventKind::LaunchRefused), limit: 10, ..Default::default() };
    let rows = rec.query_filtered(&q).unwrap();
    assert_eq!(
        rows.len(),
        2,
        "two session.start requests were refused, {} launch_refused row(s) on record; the unrecorded refusal \
         answered: {b}",
        rows.len()
    );
}

fn server() -> (tempfile::TempDir, Arc<Server>) {
    let d = tempfile::tempdir().unwrap();
    let dirs = crate::dirs::BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    let rec = Arc::new(audit::SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let daemon = Arc::new(Daemon::new(
        dirs,
        rec,
        Arc::new(NoBackend),
        Arc::new(netguard::resolver::SystemResolver::new()),
        "/nonexistent/broker-sandbox-shim".into(),
    ));
    (d, Server::new(daemon, Duration::from_secs(60)))
}

/// Review note: `daemon.shutdown` raced a session still starting (only
/// registered sessions were counted) and left its sandbox behind.
#[tokio::test]
async fn shutdown_waits_for_a_starting_session() {
    let (_d, server) = server();
    server.daemon.starting.fetch_add(1, Ordering::SeqCst);
    let r = send(&server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"daemon.shutdown\"}\n").await;
    assert!(r.contains("sessions are running"), "{r}");
    server.daemon.starting.fetch_sub(1, Ordering::SeqCst);
    let r = send(&server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"daemon.shutdown\"}\n").await;
    assert!(r.contains("stopping"), "{r}");
}

/// Review note: a daemon stopped by SIGTERM left running sandboxes
/// without a proxy. On the way out it kills every session.
#[tokio::test]
async fn the_daemon_ends_its_sessions_when_it_stops() {
    use std::os::unix::process::CommandExt;
    let (d, server) = server();
    let mut c = std::process::Command::new("/bin/sleep");
    c.arg("30");
    // SAFETY: setsid is async-signal-safe (as the launcher starts a sandbox).
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = c.spawn().unwrap();
    server.daemon.sessions.lock().unwrap().insert("s1".into(), (child.id(), d.path().to_path_buf()));
    server.end_sessions(Duration::from_millis(300)).await;
    let ended = child.try_wait().unwrap().is_some() || {
        std::thread::sleep(Duration::from_millis(200));
        child.try_wait().unwrap().is_some()
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(ended, "a session's sandbox outlived the daemon");
}

/// Review note: messages after `session.start` had no size limit.
#[tokio::test]
async fn control_messages_are_bounded() {
    let mut big = vec![b'x'; MAX_MESSAGE as usize + 10];
    big.push(b'\n');
    let input = [b"{\"a\":1}\n".as_slice(), &big, b"{\"b\":2}\n"].concat();
    let mut r = BufReader::new(std::io::Cursor::new(input));
    let mut partial = Vec::new();
    assert_eq!(next_message(&mut r, &mut partial).await.as_deref(), Some(b"{\"a\":1}\n".as_slice()));
    assert_eq!(next_message(&mut r, &mut partial).await, None, "an oversized message ends the conversation");
    assert!(partial.len() as u64 <= MAX_MESSAGE + 1, "and was never buffered whole");
}
