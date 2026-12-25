//! ADR-079: who has to find a daemon that does not end finds it by
//! `brokerd.pid`, which is there for exactly as long as the daemon. With the
//! process itself and real sandboxes.

use audit::EventKind;
use conformance::Harness;
use std::path::PathBuf;
use std::process::{Child, Command};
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
        let h = Harness::new(config);
        let bin = if hold.is_some() { "brokerd-held" } else { "brokerd" };
        let daemon = Command::new(h.bins.broker.with_file_name(bin))
            .env("BROKER_HOME", h.home.path())
            .env("BROKER_DAEMON_IDLE_SECS", "60")
            .env("BROKER_TEST_HOLD", hold.unwrap_or_default())
            .env("BROKER_TEST_OVER", h.home.path().join("over"))
            .spawn()
            .unwrap();
        let lab = Lab { h, daemon };
        until("the daemon serves", || std::os::unix::net::UnixStream::connect(lab.run("ctl.sock")).is_ok());
        lab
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

/// One that gives up on a session after 10 s and stays because of it.
#[test]
fn a_daemon_that_leaves_a_session_behind_can_still_be_found() {
    let mut lab = Lab::new("version = 1\n", Some("sleep 600"));
    let mut cli = lab.agent();
    lab.stop();
    lab.found_for(13);
    lab.over();
    lab.ends();
    cli.wait().unwrap();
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
