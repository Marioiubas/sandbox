//! ADR-079: who has to find a daemon that does not end finds it by
//! `brokerd.pid`. The file is there from the moment the daemon keeps others
//! from starting until it has ended by itself; one that is killed leaves it
//! behind. With the process itself and real sandboxes.

use audit::EventKind;
use conformance::Harness;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(Instant::now() < deadline, "not in time: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Lab {
    h: Harness,
    daemon: Child,
}

impl Lab {
    /// `brokerd`, or `brokerd-held`: there the process of a session whose
    /// command contains `hold` does not go before [`Lab::over`].
    fn new(config: &str, hold: Option<&str>) -> Lab {
        let lab = Lab::starting(Harness::new(config), hold);
        until("the daemon serves", || lab.serves());
        lab
    }

    fn starting(h: Harness, hold: Option<&str>) -> Lab {
        let bin = if hold.is_some() { "brokerd-held" } else { "brokerd" };
        let daemon = Command::new(h.bins.broker.with_file_name(bin))
            .env("BROKER_HOME", h.home.path())
            .env("BROKER_DAEMON_IDLE_SECS", "60")
            .env("BROKER_TEST_HOLD", hold.unwrap_or_default())
            .env("BROKER_TEST_OVER", h.home.path().join("over"))
            .spawn()
            .unwrap();
        Lab { h, daemon }
    }

    fn serves(&self) -> bool {
        // Not only its socket: before it answers, SIGTERM still kills it.
        let Ok(mut s) = std::os::unix::net::UnixStream::connect(self.run("ctl.sock")) else { return false };
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"daemon.status\"}\n").is_ok()
            && s.read(&mut [0; 1]).is_ok_and(|n| n == 1)
    }

    fn run(&self, file: &str) -> PathBuf {
        self.h.home.path().join("run").join(file)
    }

    /// An agent session that goes on until it is ended.
    fn agent(&self) -> Child {
        let up = self.h.repo.path().join("up");
        let cli = self.h.spawn_sh("echo > up; sleep 600");
        until("the session runs", || up.exists());
        cli
    }

    /// The same as an attempt of `broker exec`, and where its result goes.
    fn attempt(&self) -> (Child, PathBuf) {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let ws = self.h.repo.path().canonicalize().unwrap();
        let req = serde_json::json!({
            "version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1",
            "argv": ["sh", "-c", "echo > up2; sleep 600"], "workspace": ws, "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy), "not_after": now + 600,
        });
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join("request.json"), dir.join("result.json"));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let mut c = Command::new(&self.h.bins.broker);
        c.arg("exec").arg("--request").arg(&rq).arg("--result").arg(&rs).env("BROKER_HOME", self.h.home.path());
        let cli = c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        until("the attempt runs", || ws.join("up2").exists());
        (cli, rs)
    }

    /// SIGTERM, and it takes no more commands.
    fn stop(&self) {
        // SAFETY: plain kill(2) of our own child, which was not waited for.
        assert_eq!(unsafe { libc::kill(self.daemon.id() as i32, libc::SIGTERM) }, 0);
        until("it stops serving", || !self.run("ctl.sock").exists());
    }

    /// For `secs` from now the daemon is there, and so is its number.
    fn found_for(&mut self, secs: u64) {
        let from = Instant::now();
        while from.elapsed() < Duration::from_secs(secs) {
            let file = std::fs::read_to_string(self.run("brokerd.pid")).ok();
            let ended = self.daemon.try_wait().unwrap();
            assert_eq!(ended, None, "it ended after {:.1?}, so this shows nothing", from.elapsed());
            assert_eq!(file, Some(self.daemon.id().to_string()), "after {:.1?}", from.elapsed());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn over(&self) {
        std::fs::write(self.h.home.path().join("over"), "").unwrap();
    }

    /// It ends by itself now, and its file is gone with it.
    fn ends(&mut self) {
        until("the daemon ends", || self.daemon.try_wait().unwrap().is_some());
        assert!(self.daemon.wait().unwrap().success());
        assert!(!self.run("brokerd.pid").exists(), "the file is left behind");
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.over();
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
    }
}

/// `brokerd` itself, while the last row of a session waits for the log.
#[test]
fn a_daemon_that_is_ending_can_be_found() {
    let mut lab = Lab::new("version = 1\n", None);
    let mut cli = lab.agent();
    let log = rusqlite::Connection::open(lab.h.audit_db()).unwrap();
    log.busy_timeout(Duration::from_secs(5)).unwrap();
    log.execute_batch("BEGIN IMMEDIATE").unwrap();
    lab.stop();
    lab.found_for(2);
    log.execute_batch("ROLLBACK").unwrap();
    lab.ends();
    cli.wait().unwrap();
    lab.h.verify_audit().unwrap();
}

/// One that does not serve yet holds the lock already, and may hang there.
#[test]
fn a_daemon_that_does_not_serve_yet_can_be_found() {
    let h = Harness::new("version = 1\n");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(h.audit_db().parent().unwrap()).unwrap();
    let log = rusqlite::Connection::open(h.audit_db()).unwrap();
    log.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let mut lab = Lab::starting(h, None);
    until("it has its number written", || lab.run("brokerd.pid").exists());
    lab.found_for(1);
    assert!(!lab.serves(), "it serves although the log is locked: this shows nothing");
    log.execute_batch("ROLLBACK").unwrap();
    until("it serves", || lab.serves());
    lab.stop();
    lab.ends();
}

/// One whose sessions do not go within the 10 s stays because of them. When
/// they go after all, their ends are on record like any other (ADR-088).
#[test]
fn a_daemon_that_leaves_a_session_behind_can_still_be_found() {
    let mut lab = Lab::new("version = 1\n", Some("sleep 600"));
    let mut cli = lab.agent();
    let (mut exec, result) = lab.attempt();
    lab.stop();
    lab.found_for(13);
    let stops =
        |lab: &Lab| -> Vec<_> { lab.h.events().into_iter().filter(|e| e.kind == EventKind::SessionStop).collect() };
    assert_eq!(stops(&lab).len(), 0, "their processes are still there");
    lab.over();
    lab.ends();
    cli.wait().unwrap();
    exec.wait().unwrap();
    let rows = stops(&lab);
    assert_eq!(rows.len(), 2, "a session's end is not on record");
    assert!(rows.iter().all(|e| e.detail["exit_signal"] == 9), "they were killed: {rows:?}");
    let r: execspec::ExecutionResult = serde_json::from_slice(&std::fs::read(result).unwrap()).unwrap();
    assert_eq!((r.state, r.signal), (execspec::State::Failed, Some(9)));
    let said = rows.iter().find_map(|e| e.detail.get("execution")).expect("the attempt's row");
    assert_eq!((&said["state"], &said["evidence_digest"]), (&"failed".into(), &serde_json::json!(r.evidence_digest)));
    lab.h.verify_audit().unwrap();
}

/// One that stays because of an MCP server, whose session is over and on
/// record, so that nothing counts it any more.
#[test]
fn a_daemon_that_waits_for_an_mcp_server_can_still_be_found() {
    let bins = conformance::bins();
    let server = bins.broker.with_file_name("fake-mcp-server");
    let config = format!("version = 1\n[mcp.work]\ncommand = [\"{}\"]\n", server.display());
    let mut lab = Lab::new(&config, Some("fake-mcp-server"));
    lab.h.sh(&format!("{} mcp connect work < /dev/null", bins.broker.display()));
    until("both sessions are over", || lab.h.events().iter().filter(|e| e.kind == EventKind::SessionStop).count() == 2);
    lab.stop();
    lab.found_for(3);
    lab.over();
    lab.ends();
}
