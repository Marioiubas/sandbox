use super::*;

const NOW: i64 = 1_800_000_000;

fn dirs() -> (tempfile::TempDir, BrokerDirs) {
    let d = tempfile::tempdir().unwrap();
    let dirs = BrokerDirs::rooted(&d.path().canonicalize().unwrap());
    dirs.ensure().unwrap();
    (d, dirs)
}

fn req(wl: &str, attempt: &str, fence: Option<u64>) -> ExecutionRequest {
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../../docs/contracts/execution-v1/request.json")).unwrap();
    v["workload_id"] = wl.into();
    v["attempt_id"] = attempt.into();
    if let Some(f) = fence {
        v["fence"] = f.into();
    }
    serde_json::from_value(v).unwrap()
}

fn refused(r: Result<impl std::fmt::Debug, Refusal>) -> FailureReason {
    r.expect_err("refused").reason
}

/// The model's H3: the older of two attempts is refused whichever arrives
/// second, and the newer one ends the older if it is already running.
#[test]
fn only_a_higher_fence_starts_and_it_supersedes_the_running_one() {
    let (_d, dirs) = dirs();
    assert!(claim(&dirs, &req("job", "a5", Some(5)), NOW).unwrap());
    assert!(!superseded(&dirs, "ws-acme", "job", Some(5), NOW), "its own fence");
    for (attempt, fence) in [("a5", Some(5)), ("a4", Some(4)), ("a0", None)] {
        let r = req("job", attempt, fence);
        assert_eq!(refused(check(&dirs, &r, NOW)), FailureReason::Superseded, "{attempt}");
        assert_eq!(refused(claim(&dirs, &r, NOW)), FailureReason::Superseded, "{attempt}");
    }
    assert!(claim(&dirs, &req("job", "a7", Some(7)), NOW + 1).unwrap());
    assert!(superseded(&dirs, "ws-acme", "job", Some(5), NOW + 1), "the older running attempt ends");
    assert!(!superseded(&dirs, "ws-acme", "job", Some(7), NOW + 1));
    assert!(!superseded(&dirs, "ws-acme", "other", None, NOW + 1), "another workload is untouched");
    assert!(!claim(&dirs, &req("other", "b", None), NOW).unwrap(), "an unfenced workload starts as before");
    assert!(!superseded(&dirs, "ws2", "job", Some(1), NOW), "another tenant's workload of the same name");
}

/// The model's H1: a stale retry is refused for as long as the fence is
/// held, however long ago any revocation expired; a fresh workload is not.
#[test]
fn a_fence_is_held_for_the_horizon_then_dropped() {
    let (_d, dirs) = dirs();
    claim(&dirs, &req("job", "a2", Some(2)), NOW).unwrap();
    let stale = req("job", "a1", Some(1));
    assert_eq!(refused(check(&dirs, &stale, NOW + FENCE_HORIZON_SECS - 1)), FailureReason::Superseded);
    check(&dirs, &stale, NOW + FENCE_HORIZON_SECS).unwrap();
    assert!(!superseded(&dirs, "ws-acme", "job", None, NOW + FENCE_HORIZON_SECS));
    assert_eq!(status(&dirs, NOW).unwrap(), 1);
    assert_eq!(status(&dirs, NOW + FENCE_HORIZON_SECS).unwrap(), 0);
}

/// A record anyone else could have written refuses every start and ends
/// every running attempt.
#[test]
fn an_unreadable_record_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, dirs) = dirs();
    claim(&dirs, &req("job", "a1", Some(1)), NOW).unwrap();
    std::fs::set_permissions(path(&dirs), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(refused(check(&dirs, &req("other", "b", None), NOW)), FailureReason::BrokerUnavailable);
    assert_eq!(refused(claim(&dirs, &req("job", "a9", Some(9)), NOW)), FailureReason::BrokerUnavailable);
    assert!(superseded(&dirs, "ws-acme", "other", None, NOW));
    assert!(status(&dirs, NOW).is_err());
}

/// A start without a fence takes nothing and waits for nobody's file. The
/// fence it could not see yet ends it (ADR-088).
#[test]
fn a_start_without_a_fence_does_not_wait_for_the_file_of_one() {
    let (_d, dirs) = dirs();
    let watch = crate::revocation::watch(&dirs);
    let (tx, rx) = std::sync::mpsc::channel();
    let d2 = dirs.clone();
    crate::revocation::BEFORE_FILE.set(Some(Box::new(move || {
        let (done, claims) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let took = ["other", "job"].map(|wl| claim(&d2, &req(wl, "a1", None), NOW));
            let _ = done.send(took);
        });
        tx.send(claims.recv_timeout(std::time::Duration::from_secs(10))).unwrap();
    })));
    assert!(claim(&dirs, &req("job", "a2", Some(2)), NOW).unwrap());
    let took = rx.try_recv().unwrap().expect("it waits for the file");
    assert!(took.iter().all(|t| matches!(t, Ok(false))), "{took:?}");
    assert!(watch.superseded("ws-acme", "job", None) && superseded(&dirs, "ws-acme", "job", None, NOW));
    assert!(!watch.superseded("ws-acme", "other", None));
    assert_eq!(refused(claim(&dirs, &req("job", "a3", None), NOW)), FailureReason::Superseded, "but not after it");
}
