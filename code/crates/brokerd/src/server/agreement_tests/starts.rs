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
    assert_eq!(lab.rows(&[EventKind::SessionStop])[0].detail["execution"]["state"], "failed");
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
        (newer["fence"], newer["lease_expires_at"]) = (json!(8), json!(crate::exec::now() + lease));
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

/// Claiming a fence waits for an attempt that is putting its result on
/// record, so the older attempt's result is there first or it is superseded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fence_is_not_claimed_inside_an_attempts_last_step() {
    let lab = Lab::new();
    let mut newer: execspec::ExecutionRequest = serde_json::from_value(lab.request("a2")).unwrap();
    newer.fence = Some(8);
    let last_step = crate::revocation::deciding();
    std::thread::scope(|s| {
        let claim = s.spawn(|| crate::fence::claim(&lab.dirs, &newer, crate::exec::now()).unwrap());
        std::thread::sleep(Duration::from_millis(200));
        assert!(!claim.is_finished(), "claimed in the middle of it");
        drop(last_step);
        assert!(claim.join().unwrap());
    });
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
