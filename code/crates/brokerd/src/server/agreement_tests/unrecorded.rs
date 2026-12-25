//! Revocations that cannot be recorded (ADR-077).

use super::*;

/// T5 (ADR-077): a revocation that cannot be recorded is refused, and what
/// runs in its scope is stopped all the same. Nothing says it was revoked,
/// nothing later is refused, and nothing outside the scope is touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_cannot_be_recorded_stops_what_runs() {
    let lab = Lab::new();
    let (a, b) = (lab.start("a1", None).await.unwrap(), lab.start("a2", None).await.unwrap());
    lab.fail_rows(EventKind::SessionRevoked);
    let e = lab.revoke("a1").unwrap_err();
    assert!(e.contains(crate::revocation::NOT_RECORDED), "{e}");
    let res = a.result().await; // nobody lets it go on
    let failure = res.failure.unwrap();
    assert_eq!((res.state, failure.reason, res.outputs.len()), (State::Cancelled, FailureReason::Cancelled, 0));
    assert!(failure.message.contains("could not be recorded"), "{}", failure.message);
    assert!(lab.server.daemon.recorder.all_of(EventKind::SessionRevoked).unwrap().is_empty());
    lab.go();
    assert_eq!(b.result().await.state, State::Succeeded);
    assert_eq!(lab.start("a1", None).await.unwrap().result().await.state, State::Succeeded, "not revoked");
}

/// The same while the attempt ends and nothing at all can be recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_cannot_be_recorded_decides_an_attempt_that_is_ending() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&c);
        lab.fail_rows(EventKind::SessionRevoked);
        lab.fail_rows(EventKind::SessionStop);
        lab.revoke("a1").unwrap_err();
    }
    let res = c.result().await;
    assert_eq!((res.state, res.outputs.len(), res.evidence_digest), (State::Cancelled, 0, None));
    let message = res.failure.unwrap().message;
    assert!(message.ends_with("its end could not be written to the audit record"), "{message}");
}

/// An agent session (`broker run`) is stopped too, and its row says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_cannot_be_recorded_stops_an_agent_session() {
    let lab = Lab::new();
    let (client, _socket) = lab.send_start(None);
    let mut lines = BufReader::new(UnixStream::from_std(client).unwrap()).lines();
    let first: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    lab.fail_rows(EventKind::SessionRevoked);
    lab.rpc("session.revoke", json!({"session_id": first["result"]["session_id"]})).unwrap_err();
    let end = tokio::time::timeout(Duration::from_secs(30), async {
        while !lines.next_line().await.unwrap().is_some_and(|l| l.contains("session.exited")) {}
    });
    end.await.expect("it ends");
    let stop = lab.rows(&[EventKind::SessionStop]).remove(0);
    assert_eq!(stop.detail["ended"], crate::revocation::STOPPED);
}

/// A revocation refused for another reason tells nobody to look: with an
/// unreadable file everyone who looks counts as revoked, and one mistaken
/// request would end every session on the host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_refused_for_an_unreadable_file_ends_no_session() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    // Its first look, right after the start, would find the file unreadable.
    let deadline = Instant::now() + Duration::from_secs(30);
    while lab.server.looks.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "it never looked");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let file = lab.dirs.state_dir.join("session-revocations.json");
    let told = lab.server.daemon.revocations.subscribe();
    std::fs::write(&file, b"{").unwrap();
    lab.revoke("a2").unwrap_err();
    assert!(!told.has_changed().unwrap(), "every session looks, and ends");
    std::fs::remove_file(&file).unwrap();
    lab.go();
    assert_eq!(c.result().await.state, State::Succeeded);
}

/// The same for a capability: what runs under it, or under one delegated
/// from it, is stopped, and it is not revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capability_revocation_that_cannot_be_recorded_stops_what_runs_under_it() {
    let lab = Lab::new();
    let issue = |principal: &str| {
        let att = json!({"principal": principal, "ttl_secs": 3600, "delegable": 1});
        lab.rpc("capability.issue", json!({"attenuation": att})).unwrap()["id"].clone()
    };
    let (its, other) = (issue("agent:a"), issue("agent:b"));
    let start = |attempt: &str, cap: &Value| {
        let mut req = lab.request(attempt);
        req["capability"] = cap.clone();
        lab.start_with(req)
    };
    let (a, b) = (start("a1", &its).await.unwrap(), start("b1", &other).await.unwrap());
    lab.fail_rows(EventKind::CapabilityRevoked);
    let e = lab.rpc("capability.revoke", json!({"capability": its})).unwrap_err();
    assert!(e.ends_with(crate::revocation::NOT_RECORDED), "{e}");
    let res = a.result().await;
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Cancelled, FailureReason::Cancelled));
    assert!(res.outputs.is_empty() && lab.rows(&[EventKind::CapabilityRevoked]).is_empty());
    let again = start("a2", &its).await.expect("it is not revoked");
    lab.go();
    assert_eq!(b.result().await.state, State::Succeeded, "another capability");
    assert_eq!(again.result().await.state, State::Succeeded);
}
