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
    let file = lab.dirs.state_dir.join("session-revocations.json");
    let told = lab.server.daemon.revocations.subscribe();
    std::fs::write(&file, b"{").unwrap();
    lab.revoke("a2").unwrap_err();
    assert!(!told.has_changed().unwrap(), "every session looks, and ends");
    std::fs::remove_file(&file).unwrap();
    lab.go();
    assert_eq!(c.result().await.state, State::Succeeded);
}
