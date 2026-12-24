//! Revocations that cannot be recorded (ADR-077).

use super::*;

/// T5 (ADR-077): a revocation that cannot be recorded is refused, and what
/// runs in its scope is stopped all the same. Nothing says it was revoked,
/// nothing later is refused, and nothing outside the scope is touched.
#[tokio::test(flavor = "multi_thread")]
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
#[tokio::test(flavor = "multi_thread")]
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
}
