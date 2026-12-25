//! The audit log and what the broker does agree (ADR-076): attempts driven
//! through [`Server::handle`] while a step of a revocation, a renewal or the
//! attempt's end fails, or waits. The orders are forced, except where a test
//! says otherwise:
//!
//! - an audit row of one kind is made to fail by a trigger in `audit.db`
//!   (as a full disk or a held lock would make it fail);
//! - the revocation file cannot be replaced while a directory stands where
//!   its temporary copy goes (as a failed rename would leave it);
//! - teardown waits at the daemon's session table while the test holds it.

use super::*;
use crate::dirs::BrokerDirs;
use audit::{AuditEvent, EventKind, Recorder, SqliteRecorder};
use execspec::{ExecutionResult, FailureReason, State};
use std::path::PathBuf;
use std::process::Command;

const SCRIPT: &str = "while [ ! -e go ] && [ -e ../ws ]; do sleep 0.02; done; echo done > out";

/// Runs the command as it is: these tests are about the daemon's record.
struct Unconfined;

impl launcher::SandboxBackend for Unconfined {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, spec: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        use std::os::unix::process::CommandExt;
        let mut c = Command::new(&spec.argv[0]);
        c.args(&spec.argv[1..]).current_dir(&spec.cwd);
        // SAFETY: setsid is async-signal-safe (as the launcher starts a sandbox).
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let child = c.spawn()?;
        Ok(launcher::SandboxHandle {
            pid: child.id(),
            child,
            verified: vec![],
            placeholders: vec![],
            seccomp: None,
            cgroup: None,
            copied: None,
        })
    }
}

struct Lab {
    _d: tempfile::TempDir,
    dirs: BrokerDirs,
    ws: PathBuf,
    server: Arc<Server>,
}

/// What a client of `session.start` holds.
struct Client {
    lines: tokio::io::Lines<BufReader<UnixStream>>,
    session: String,
    socket: std::os::unix::net::UnixStream,
}

fn serve(dirs: &BrokerDirs) -> Arc<Server> {
    let rec = Arc::new(SqliteRecorder::open(&dirs.audit_db()).unwrap());
    let resolver = Arc::new(netguard::resolver::SystemResolver::new());
    let shim = "/nonexistent/broker-sandbox-shim".into();
    let d = Daemon::new(dirs.clone(), rec, Arc::new(Unconfined), resolver, shim);
    Server::new(Arc::new(d), Duration::from_secs(60))
}

impl Lab {
    fn new() -> Lab {
        use std::os::unix::fs::DirBuilderExt;
        // Not the user's temporary directory: on macOS the session may write
        // it, and broker state is never below a writable directory (I5).
        let d = tempfile::tempdir_in("/tmp").unwrap();
        let root = d.path().canonicalize().unwrap();
        let dirs = BrokerDirs::rooted(&root.join("b"));
        dirs.ensure().unwrap();
        let ws = root.join("ws");
        std::fs::DirBuilder::new().mode(0o700).create(&ws).unwrap();
        let server = serve(&dirs);
        Lab { _d: d, dirs, ws, server }
    }

    /// This daemon is gone and the next one starts.
    fn restart(&mut self) {
        self.server.daemon.kill_all_sessions();
        crate::revocation::forget(&self.dirs);
        self.server = serve(&self.dirs);
        drop(self.server.bind().unwrap());
    }

    fn request(&self, attempt: &str) -> Value {
        json!({
            "version": execspec::VERSION, "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt,
            "argv": ["sh", "-c", SCRIPT], "workspace": self.ws, "isolation": "broker", "outputs": [{"path": "out"}],
            "policy_digest": execspec::policy_digest(b""), "not_after": crate::exec::now() + 600,
        })
    }

    /// Start `attempt`: it writes `out` and exits 0 once [`Lab::go`] says so.
    async fn start(&self, attempt: &str, lease: Option<i64>) -> Result<Client, String> {
        let mut req = self.request(attempt);
        if let Some(secs) = lease {
            (req["fence"], req["lease_expires_at"]) = (json!(7), json!(crate::exec::now() + secs));
        }
        self.start_with(req).await
    }

    async fn start_with(&self, req: Value) -> Result<Client, String> {
        let (client, socket) = self.send_start(Some(req));
        let mut lines = BufReader::new(UnixStream::from_std(client).unwrap()).lines();
        let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match first["result"]["session_id"].as_str() {
            Some(s) => Ok(Client { lines, session: s.to_string(), socket }),
            None => Err(first["error"]["data"]["exec_reason"].as_str().unwrap_or_default().to_string()),
        }
    }

    /// Ask for a `broker exec` attempt, or for an agent session.
    fn send_start(&self, req: Option<Value>) -> (std::os::unix::net::UnixStream, std::os::unix::net::UnixStream) {
        let env = json!({"PATH": "/usr/bin:/bin"});
        let mut start = json!({"argv": ["sh", "-c", SCRIPT], "cwd": self.ws, "env": env});
        if let Some(r) = req {
            start["argv"] = r["argv"].clone(); // as the CLI does
            start["execution"] = r;
        }
        let (client, conn) = std::os::unix::net::UnixStream::pair().unwrap();
        let null = std::fs::File::options().read(true).write(true).open("/dev/null").unwrap();
        let line = proto::to_line(&Request::new(Some(1), "session.start", start));
        proto::send_with_fds(&client, &line, &[null.as_raw_fd(); 3]).unwrap();
        for s in [&client, &conn] {
            s.set_nonblocking(true).unwrap();
        }
        let (server, socket) = (self.server.clone(), client.try_clone().unwrap());
        let conn = UnixStream::from_std(conn).unwrap();
        server.serve(conn);
        (client, socket)
    }

    /// Its outputs are hashed by then, and the test holds the session table.
    fn wait_for_teardown(&self, c: &Client) {
        let dir = self.dirs.sessions_dir().join(&c.session);
        let deadline = Instant::now() + Duration::from_secs(30);
        while dir.exists() {
            assert!(Instant::now() < deadline, "teardown never started");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn go(&self) {
        std::fs::write(self.ws.join("go"), b"").unwrap();
    }

    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let r = serde_json::to_value(operator::rpc(&self.server.daemon, json!(1), method, &params)).unwrap();
        match r["error"]["message"].as_str() {
            Some(e) => Err(e.to_string()),
            None => Ok(r["result"].clone()),
        }
    }

    fn revoke(&self, attempt: &str) -> Result<Value, String> {
        self.rpc("session.revoke", json!({"workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt}))
    }

    fn sql(&self, sql: &str) {
        let c = rusqlite::Connection::open(self.dirs.audit_db()).unwrap();
        c.busy_timeout(Duration::from_secs(5)).unwrap();
        c.execute_batch(sql).unwrap();
    }

    /// From now on no row of `kind` can be written.
    fn fail_rows(&self, kind: EventKind) {
        self.sql(&format!(
            "CREATE TRIGGER \"{0}\" BEFORE INSERT ON events WHEN NEW.kind = '{0}' BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            kind.as_str()
        ));
    }

    fn heal_rows(&self, kind: EventKind) {
        self.sql(&format!("DROP TRIGGER \"{}\";", kind.as_str()));
    }

    /// The revocation file cannot be replaced until this is removed.
    fn block_file(&self, name: &str) -> PathBuf {
        let p = self.dirs.state_dir.join(format!("{name}.tmp"));
        std::fs::create_dir(&p).unwrap();
        p
    }

    fn rows(&self, kinds: &[EventKind]) -> Vec<AuditEvent> {
        let all = self.server.daemon.recorder.tail(200).unwrap();
        all.into_iter().map(|r| r.event).filter(|e| kinds.contains(&e.kind)).collect()
    }
}

/// A test that fails leaves no workload running (its runtime would wait).
impl Drop for Lab {
    fn drop(&mut self) {
        self.server.daemon.kill_all_sessions();
    }
}

impl Client {
    /// Something for the client is in its socket: the answer was given.
    fn answered(&self) -> bool {
        let mut b = [0u8; 1];
        // SAFETY: a one-byte buffer that outlives the call.
        let n = unsafe {
            libc::recv(self.socket.as_raw_fd(), b.as_mut_ptr().cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT)
        };
        n == 1
    }

    async fn result(mut self) -> ExecutionResult {
        loop {
            let l = tokio::time::timeout(Duration::from_secs(30), self.lines.next_line()).await.expect("an answer");
            let m: Value = serde_json::from_str(&l.unwrap().expect("a result before the end")).unwrap();
            if m["method"] == "execution.result" {
                return serde_json::from_value(m["params"].clone()).unwrap();
            }
        }
    }
}

/// T6: a revocation that completes after the outputs were hashed and before
/// the result is on record decides the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_while_the_attempt_ends_decides_its_result() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&c);
        lab.revoke("a1").expect("reported as done");
    }
    let res = c.result().await;
    let rows = lab.rows(&[EventKind::SessionRevoked, EventKind::SessionStop]);
    assert_eq!(rows.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::SessionRevoked, EventKind::SessionStop]);
    assert_eq!(res.state, State::Cancelled, "a revoked attempt was answered {res:?}");
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Revoked));
    assert!(res.outputs.is_empty(), "its outputs are withheld");
    let on_record = &rows[1].detail["execution"];
    assert_eq!(on_record["state"], "cancelled");
    assert_eq!(on_record["outputs"], json!([]));
    assert_eq!(on_record["evidence_digest"], json!(res.evidence_digest), "the row is about the answer given");
}

/// A revocation's time to live limits later starts, not which running
/// attempts it ends: one that expires before the attempt's result is on
/// record still decides it, by scope and by capability.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_expires_while_the_attempt_ends_still_decides_it() {
    let lab = Lab::new();
    // Longer than any request here, which it would otherwise not cover.
    let att = json!({"principal": "agent:a", "network": [], "ttl_secs": 3600});
    let cap = lab.rpc("capability.issue", json!({"attenuation": att})).unwrap()["id"].as_str().unwrap().to_string();
    let a = lab.start("a1", None).await.unwrap();
    let mut req = lab.request("a2");
    req["capability"] = json!(cap);
    let b = lab.start_with(req).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&a);
        lab.wait_for_teardown(&b);
        let short = json!({"workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1", "ttl_secs": 1});
        let not_after = lab.rpc("session.revoke", short).unwrap()["not_after"].as_i64().unwrap();
        lab.rpc("capability.revoke", json!({"capability": cap})).unwrap();
        // As if the capability had expired and a later one were stored.
        std::fs::remove_file(lab.dirs.state_dir.join("capabilities.json")).unwrap();
        while crate::exec::now() <= not_after {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    for c in [a, b] {
        let res = c.result().await;
        assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Revoked), "{res:?}");
    }
    lab.start("a1", None).await.map(|_| ()).expect("a later start is no longer refused");
}

/// The same with nothing arranged: attempts end while others revoke them.
/// Whatever the order, one that succeeded has its row before the revocation
/// and its answer before the revoker hears that it is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whichever_is_on_record_first_decides() {
    let lab = Lab::new();
    let mut clients = Vec::new();
    for i in 0..16 {
        clients.push((format!("a{i}"), lab.start(&format!("a{i}"), None).await.unwrap()));
    }
    lab.go();
    std::thread::scope(|s| {
        for (i, (attempt, c)) in clients.iter().enumerate() {
            let lab = &lab;
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(12 * i as u64));
                lab.revoke(attempt).unwrap();
                let stop = lab.rows(&[EventKind::SessionStop]);
                let done = |e: &AuditEvent| e.session.as_ref().map(|s| s.as_str()) == Some(c.session.as_str());
                if stop.iter().any(|e| done(e) && e.detail["execution"]["state"] == "succeeded") {
                    assert!(c.answered(), "{attempt} succeeds after its revocation was reported as done");
                }
            });
        }
    });
    let mut succeeded = 0;
    for (attempt, c) in clients {
        let session = c.session.clone();
        let res = c.result().await;
        let rows = lab.rows(&[EventKind::SessionRevoked, EventKind::SessionStop]);
        let revoked = rows.iter().position(|e| e.detail.get("scope").is_some_and(|s| s["attempt_id"] == *attempt));
        let stop = rows.iter().position(|e| e.session.as_ref().map(|s| s.as_str()) == Some(session.as_str())).unwrap();
        assert_eq!(rows[stop].detail["execution"]["state"], json!(res.state), "the answer is what the row says");
        assert_eq!(res.state == State::Succeeded, Some(stop) < revoked, "{attempt}: {res:?}");
        succeeded += usize::from(res.state == State::Succeeded);
    }
    eprintln!("{succeeded} of 16 succeeded before their revocation");
}

/// Nor is it `succeeded` once a newer attempt holds its workload's fence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_superseded_while_it_ends_did_not_succeed() {
    let lab = Lab::new();
    let c = lab.start("a1", Some(60)).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&c);
        let mut newer: execspec::ExecutionRequest = serde_json::from_value(lab.request("a2")).unwrap();
        newer.fence = Some(8);
        assert!(crate::fence::claim(&lab.dirs, &newer, crate::exec::now()).unwrap());
    }
    let res = c.result().await;
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Superseded), "{res:?}");
    assert!(res.outputs.is_empty());
}

/// ADR-071's half of T6: nor is it `succeeded` when its lease lapses there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lease_that_lapses_while_the_attempt_ends_decides_its_result() {
    let lab = Lab::new();
    let c = lab.start("a1", Some(60)).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&c);
        lab.server.daemon.leases.hold("ws", "wl", 7, crate::exec::now() - 1, crate::exec::now() + 60, &c.session);
    }
    let res = c.result().await;
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::LeaseExpired), "{res:?}");
    assert!(res.outputs.is_empty());
}

/// The attempt ends between a revocation's row and its file (no fault).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_that_ends_inside_a_revocation_is_revoked() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    let (go, rec) = (lab.ws.join("go"), lab.server.daemon.recorder.clone());
    crate::revocation::BETWEEN_ROW_AND_FILE.set(Some(Box::new(move || {
        std::fs::write(go, b"").unwrap();
        // Every chance to end before the file is written.
        let until = Instant::now() + Duration::from_secs(1);
        let ended = || rec.tail(9).unwrap().iter().any(|r| r.event.kind == EventKind::SessionStop);
        while !ended() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
    })));
    lab.revoke("a1").unwrap();
    let res = c.result().await;
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Revoked), "{res:?}");
}

/// T1: the revocation is on record and its file cannot be replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_on_record_holds_though_its_file_was_not_written() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    lab.block_file("session-revocations.json");
    let answer = lab.revoke("a1");
    assert_eq!(lab.rows(&[EventKind::SessionRevoked]).len(), 1, "it is on record");
    lab.go();
    let res = c.result().await;
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::Revoked), "{res:?}");
    assert!(answer.is_ok(), "it is on record and in force, so it is not an error: {answer:?}");
    let again = lab.start("a1", None).await.map(|_| ());
    assert_eq!(again, Err("revoked".into()), "nor does the attempt start again");
}

/// T2: brokerd dies between the row and the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_on_record_holds_after_a_crash_before_its_file() {
    let mut lab = Lab::new();
    let blocked = lab.block_file("session-revocations.json");
    let _ = lab.revoke("a1");
    assert_eq!(lab.rows(&[EventKind::SessionRevoked]).len(), 1, "it is on record");
    std::fs::remove_dir(blocked).unwrap();
    assert!(!lab.dirs.state_dir.join("session-revocations.json").exists(), "and nowhere else");
    lab.restart();
    let again = lab.start("a1", None).await.map(|_| ());
    assert_eq!(again, Err("revoked".into()), "the next daemon starts the revoked attempt");
    lab.start("a2", None).await.map(|_| ()).expect("another attempt still starts");
    lab.go();
}

/// T3: a renewal that cannot be recorded extends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_that_is_not_on_record_extends_nothing() {
    let lab = Lab::new();
    let c = lab.start("a1", Some(30)).await.unwrap();
    let renew =
        || lab.rpc("exec.renew", json!({"workspace_id": "ws", "workload_id": "wl", "fence": 7, "ttl_secs": 200}));
    let in_100 = crate::exec::now() + 100;
    lab.fail_rows(EventKind::LeaseRenewed);
    assert!(renew().is_err(), "the caller is told");
    assert!(lab.server.daemon.leases.lapsed("ws", "wl", 7, in_100), "yet the lease was extended");
    lab.heal_rows(EventKind::LeaseRenewed);
    assert!(renew().is_ok());
    assert!(!lab.server.daemon.leases.lapsed("ws", "wl", 7, in_100), "one that is on record extends it");
    assert_eq!(lab.rows(&[EventKind::LeaseRenewed]).len(), 1);
    lab.go();
    assert_eq!(c.result().await.state, State::Succeeded);
}

/// T4: an end that cannot be recorded is not a verdict on the workload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_whose_end_is_not_on_record_did_not_succeed() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    lab.fail_rows(EventKind::SessionStop);
    lab.go();
    let res = c.result().await;
    assert!(lab.rows(&[EventKind::SessionStop]).is_empty());
    assert_eq!(res.state, State::Error, "{res:?}");
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::BrokerUnavailable));
    assert!(res.outputs.is_empty(), "no outputs to commit");
    assert_eq!(res.evidence_digest, None, "no row carries a digest");
}

/// The audit record is what counts: a revocation is in force again after
/// its file was lost, once, and a daemon that cannot read one on record
/// does not serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_starts_with_what_its_audit_record_revoked() {
    let mut lab = Lab::new();
    lab.revoke("a1").unwrap();
    let file = lab.dirs.state_dir.join("session-revocations.json");
    std::fs::remove_file(&file).unwrap();
    lab.restart();
    let first = std::fs::read(&file).unwrap();
    assert_eq!(lab.start("a1", None).await.map(|_| ()), Err("revoked".into()));
    lab.restart();
    assert_eq!(std::fs::read(&file).unwrap(), first, "put back once");
    let unreadable = AuditEvent::new(EventKind::SessionRevoked).detail("scope", json!({"planet": "mars"}));
    lab.server.daemon.recorder.append(&unreadable).unwrap();
    lab.server = serve(&lab.dirs);
    let e = lab.server.bind().unwrap_err().to_string();
    assert!(e.contains("cannot be put in force"), "{e}");
}

/// While the revocation file is unreadable everything is revoked, and
/// repairing it by removing it lifts nothing that is on record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_an_unreadable_revocation_file_lifts_nothing_on_record() {
    let mut lab = Lab::new();
    lab.revoke("a1").unwrap();
    let file = lab.dirs.state_dir.join("session-revocations.json");
    std::fs::write(&file, b"{").unwrap();
    lab.restart();
    assert_eq!(lab.start("a2", None).await.map(|_| ()), Err("revoked".into()), "nothing can be vouched for");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(lab.start("a1", None).await.map(|_| ()), Err("revoked".into()));
    lab.start("a2", None).await.map(|_| ()).expect("and only what is on record");
}

mod fleet;
mod on_time;
mod over;
mod reaped;
mod slow_kills;
mod starts;
mod unread;
mod unrecorded;
mod whole_time;
