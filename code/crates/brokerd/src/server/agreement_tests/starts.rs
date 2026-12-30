//! The same around an attempt's start and a daemon's (ADR-076).

use super::*;

/// The client is gone before it hears that its session started: the session
/// ends like any other. Nobody else could stop it, or say that it ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_client_left_during_the_start_ends_on_the_record() {
    let lab = Lab::new();
    drop(lab.send_start(Some(lab.request("a1"))));
    let deadline = Instant::now() + Duration::from_secs(10);
    while lab.rows(&[EventKind::SessionStop]).is_empty() {
        assert!(Instant::now() < deadline, "it started, and nothing supervises it");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(lab.rows(&[EventKind::SessionStart]).len(), 1, "it did start");
    // The broker killed it, for want of its caller: it did not fail (ADR-093).
    let end = &lab.rows(&[EventKind::SessionStop])[0].detail["execution"];
    assert_eq!((&end["state"], &end["failure"]["reason"]), (&json!("cancelled"), &json!("cancelled")), "{end}");
    assert_eq!(lab.server.daemon.busy_sessions(), 0);
}

/// An attempt that waits for the one it supersedes is asked again before it
/// launches: revoked meanwhile, or its lease lapsed, nothing of it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_launches_that_was_revoked_or_lost_its_lease_while_it_waited() {
    for revoked in [true, false] {
        let lab = Lab::new();
        let old = lab.start("a1", Some(60)).await.unwrap();
        let mut newer = lab.request("a2");
        let lease = if revoked { 60 } else { 2 };
        (newer["fence"], newer["lease_expires_at"]) = (json!(8), json!(crate::clock::now() + lease));
        let waits = {
            let teardown_waits = lab.server.daemon.sessions.lock().unwrap();
            let waits = lab.send_start(Some(newer));
            lab.wait_for_teardown(&old); // superseded, so the newer one is waiting now
            if revoked {
                lab.revoke("a2").unwrap();
            } else {
                std::thread::sleep(Duration::from_millis(3100));
            }
            drop(teardown_waits);
            waits
        };
        let mut lines = BufReader::new(UnixStream::from_std(waits.0).unwrap()).lines();
        let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let why = if revoked { "revoked" } else { "lease_expired" };
        assert_eq!(first["error"]["data"]["exec_reason"], why, "{first}");
        assert_eq!(lab.rows(&[EventKind::SessionStart]).len(), 1, "only the first one ran");
    }
}

/// Its first row may wait for the log. What is over by then is not launched
/// (ADR-088).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_launches_that_was_over_when_its_first_row_was_written() {
    let lab = Lab::new();
    let log = rusqlite::Connection::open(lab.dirs.audit_db()).unwrap();
    log.execute_batch("BEGIN IMMEDIATE").unwrap();
    let waits = lab.send_start(Some(lab.request("a1")));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let scope = json!({"workspace_id": "ws", "workload_id": "wl"});
    let scope = crate::revocation::Scope::from_params(&scope).unwrap();
    crate::revocation::note(&lab.dirs, crate::revocation::Made::Stopped(scope));
    log.execute_batch("ROLLBACK").unwrap();
    let mut lines = BufReader::new(UnixStream::from_std(waits.0).unwrap()).lines();
    let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(first["error"]["data"]["exec_reason"], "cancelled", "{first}");
    assert_eq!(lab.rows(&[EventKind::SessionStart]).len(), 1, "it was refused earlier: this shows nothing");
    assert!(lab.rows(&[EventKind::SessionReady]).is_empty(), "it ran");
}

/// A client that has stopped, and so does not read that its session started,
/// keeps neither the session nor the daemon (ADR-088).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_its_answer_keeps_no_daemon() {
    use std::io::Write;
    let lab = Lab::new();
    let (client, mut conn) = std::os::unix::net::UnixStream::pair().unwrap();
    conn.set_nonblocking(true).unwrap();
    for size in [4096, 1] {
        while conn.write(&vec![b' '; size]).is_ok() {}
    }
    let null = std::fs::File::options().read(true).write(true).open("/dev/null").unwrap();
    let start = json!({"argv": ["sh", "-c", SCRIPT], "cwd": lab.ws, "env": {"PATH": "/usr/bin:/bin"}});
    let line = proto::to_line(&Request::new(Some(1), "session.start", start));
    proto::send_with_fds(&client, &line, &[null.as_raw_fd(); 3]).unwrap();
    lab.server.clone().serve(UnixStream::from_std(conn).unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    while lab.rows(&[EventKind::SessionReady]).is_empty() {
        assert!(Instant::now() < deadline, "it never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ends = tokio::time::timeout(Duration::from_secs(20), lab.server.end_sessions(Duration::from_secs(10)));
    assert!(ends.await.is_ok(), "the daemon stays");
    assert_eq!(lab.rows(&[EventKind::SessionStop]).len(), 1, "its end is on the record");
}

/// Claiming a fence waits for an attempt that is putting its result on
/// record, so the older attempt's result is there first or it is superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fence_is_not_claimed_inside_an_attempts_last_step() {
    let lab = Lab::new();
    let mut newer: execspec::ExecutionRequest = serde_json::from_value(lab.request("a2")).unwrap();
    newer.fence = Some(8);
    let last_step = crate::revocation::deciding();
    std::thread::scope(|s| {
        let claim = s.spawn(|| crate::fence::claim(&lab.dirs, &newer, crate::clock::now()).unwrap());
        std::thread::sleep(Duration::from_millis(200));
        assert!(!claim.is_finished(), "claimed in the middle of it");
        drop(last_step);
        assert!(claim.join().unwrap());
    });
}

/// But whoever revokes, or puts a result on record, does not wait for the
/// file of a fence (ADR-088).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_waits_for_the_file_of_a_fence() {
    let lab = Lab::new();
    let mut newer: execspec::ExecutionRequest = serde_json::from_value(lab.request("a2")).unwrap();
    newer.fence = Some(8);
    let (tx, rx) = std::sync::mpsc::channel();
    crate::revocation::BEFORE_FILE.set(Some(Box::new(move || {
        let (passed, passes) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(crate::revocation::revoking());
            let _ = passed.send(());
        });
        // Tests that run beside this one share the gate.
        tx.send(passes.recv_timeout(Duration::from_secs(30)).is_ok()).unwrap();
    })));
    assert!(crate::fence::claim(&lab.dirs, &newer, crate::clock::now()).unwrap());
    assert!(rx.try_recv().unwrap(), "the gate is held");
}

/// A daemon that does not serve, because it cannot read a revocation, still
/// stops what an earlier one left running, and leaves no socket behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_does_not_serve_still_sweeps() {
    let mut lab = Lab::new();
    let left = lab.dirs.sessions_dir().join(audit::SessionId::new().as_str());
    std::fs::create_dir_all(&left).unwrap();
    let unreadable = AuditEvent::new(EventKind::SessionRevoked).detail("scope", json!({"planet": "mars"}));
    lab.server.daemon.recorder.append(&unreadable).unwrap();
    lab.server = serve(&lab.dirs);
    lab.server.bind().unwrap_err();
    assert!(!left.exists(), "the leftover session was not swept");
    assert!(!lab.dirs.ctl_sock().exists());
}

/// The evidence names the request's command and environment, so a start that
/// carries others runs nothing and spends no fence (ADR-083).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_runs_is_what_the_request_names() {
    let lab = Lab::new();
    let start = |argv: Value, env: Value| {
        let mut req = lab.request("a1");
        (req["env"], req["fence"]) = (json!({"SEED": "1"}), json!(9));
        let params = json!({"argv": argv, "cwd": lab.ws, "env": env, "execution": req});
        let null = || std::fs::File::options().read(true).write(true).open("/dev/null").unwrap().into();
        lab.server.daemon.start(serde_json::from_value(params).unwrap(), vec![null(), null(), null()])
    };
    let argv = json!(["sh", "-c", SCRIPT]);
    let path = "/usr/bin:/bin";
    for (argv, env, says) in [
        (json!(["sh", "-c", "exit 0"]), json!({"SEED": "1"}), "command"),
        (json!(["bash", "-c", SCRIPT]), json!({"SEED": "1"}), "command"),
        (argv.clone(), json!({"SEED": "2", "PATH": path}), "SEED"),
        (argv.clone(), json!({"PATH": path}), "SEED"),
        (argv.clone(), json!({"SEED": "1", "LANG": "C"}), "LANG"),
    ] {
        let Err(f) = start(argv, env).await else { panic!("it ran, and the evidence would name another ({says})") };
        assert_eq!(f.exec_reason, Some(execspec::FailureReason::InvalidRequest));
        assert!(f.message.contains(says), "{}", f.message);
    }
    assert!(lab.rows(&[EventKind::SessionStart]).is_empty(), "nothing ran");
    // The fence is still free, and the same pair as the CLI sends it runs.
    let ran = start(argv, json!({"SEED": "1", "PATH": path})).await;
    assert!(ran.is_ok(), "{:?}", ran.err().map(|f| f.message));
    assert_eq!(lab.rows(&[EventKind::SessionStart]).len(), 1);
}

impl Lab {
    /// Listen as the next daemon does. A process that another test is just
    /// starting holds a copy of the last daemon's socket until it executes its
    /// program, so this waits for that, with a limit.
    pub(super) fn bind(&self) -> anyhow::Result<tokio::net::UnixListener> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::os::unix::net::UnixStream::connect(self.dirs.ctl_sock()).is_ok() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.server.bind()
    }
}
