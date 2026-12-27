//! Reading an attempt's outputs ends with its authority, and with the
//! daemon (ADR-082). An output of 8 TB takes no disk space and hours to
//! read.

use super::*;
use std::sync::Mutex;

/// Exits 0 at once; `out` is there already.
const DONE: &str = "exit 0";

struct Read {
    lab: Lab,
    c: Client,
}

/// An attempt that has succeeded, but for its output being read.
async fn reading(with: Value) -> Read {
    reading_in(Lab::new(), with).await
}

async fn reading_in(lab: Lab, with: Value) -> Read {
    sparse(&lab, "out");
    let mut req = lab.request("a1");
    req["argv"] = json!(["sh", "-c", DONE]);
    for (k, v) in with.as_object().unwrap() {
        req[k] = v.clone();
    }
    let c = lab.start_with(req).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while lab.server.concluding.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "it never ended");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(!c.answered(), "it was read too fast for this to show anything");
    Read { lab, c }
}

fn sparse(lab: &Lab, name: &str) {
    std::fs::File::create(lab.ws.join(name)).unwrap().set_len(8 << 40).unwrap();
}

impl Read {
    /// The result, which has to come within 5 s.
    async fn soon(self, state: State, reason: FailureReason) -> Lab {
        let session = self.c.session.clone();
        let res = tokio::time::timeout(Duration::from_secs(5), self.c.result()).await.expect("it is read on");
        assert_eq!((res.state, res.failure.as_ref().map(|f| f.reason)), (state, Some(reason)), "{res:?}");
        assert!(res.outputs.is_empty());
        let rows = self.lab.rows(&[EventKind::SessionStop]);
        let row = rows.iter().find(|e| e.session.as_ref().map(|s| s.as_str()) == Some(&session)).unwrap();
        assert_eq!(row.detail["execution"]["state"], json!(res.state), "the record says the same");
        self.lab
    }
}

/// T13, and the next attempt starts right after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_ends_the_reading_of_outputs() {
    let r = reading(json!({})).await;
    r.lab.revoke("a1").unwrap();
    let lab = r.soon(State::Cancelled, FailureReason::Revoked).await;
    std::fs::remove_file(lab.ws.join("out")).unwrap();
    lab.go();
    assert_eq!(lab.start("a2", None).await.unwrap().result().await.state, State::Succeeded);
}

/// The same while the revocation's file is still to be replaced, however long
/// that takes (ADR-088): by attempt, and by the capability it runs under.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_on_record_ends_the_reading_of_outputs_before_its_file_is_there() {
    for method in ["session.revoke", "capability.revoke"] {
        let lab = Lab::new();
        let att = json!({"principal": "agent:a", "network": [], "ttl_secs": 3600});
        let cap = lab.rpc("capability.issue", json!({ "attenuation": att })).unwrap()["id"].clone();
        let (params, with) = match method {
            "session.revoke" => (json!({"workspace_id": "ws", "workload_id": "wl"}), json!({})),
            _ => (json!({ "capability": cap }), json!({ "capability": cap })),
        };
        let r = reading_in(lab, with).await;
        let rec = r.lab.server.daemon.recorder.clone();
        let looked = Arc::new(Mutex::new(false));
        let l = looked.clone();
        crate::revocation::BEFORE_FILE.set(Some(Box::new(move || {
            // Tests that run beside this one share its gate, and may hold it
            // for the 5 s that a row waits. The output takes hours.
            let deadline = Instant::now() + Duration::from_secs(30);
            while rec.all_of(EventKind::SessionStop).unwrap().is_empty() {
                assert!(Instant::now() < deadline, "{method}: it is read on while the file waits");
                std::thread::sleep(Duration::from_millis(5));
            }
            *l.lock().unwrap() = true;
        })));
        r.lab.rpc(method, params).unwrap();
        assert!(*looked.lock().unwrap(), "{method}: this showed nothing");
        r.soon(State::Cancelled, FailureReason::Revoked).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_cannot_be_recorded_ends_the_reading_of_outputs() {
    let r = reading(json!({})).await;
    r.lab.fail_rows(EventKind::SessionRevoked);
    r.lab.revoke("a1").unwrap_err();
    r.soon(State::Cancelled, FailureReason::Cancelled).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_lease_ends_the_reading_of_outputs() {
    let at = crate::clock::now() + 6;
    let r = reading(json!({"fence": 7, "lease_expires_at": at})).await;
    std::thread::sleep(Duration::from_secs((at - crate::clock::now()).max(0) as u64));
    r.soon(State::Expired, FailureReason::LeaseExpired).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deadline_ends_the_reading_of_outputs() {
    let at = crate::clock::now() + 6;
    let r = reading(json!({"not_after": at})).await;
    std::thread::sleep(Duration::from_secs((at - crate::clock::now()).max(0) as u64));
    r.soon(State::Expired, FailureReason::Deadline).await;
}

/// The next attempt with a higher fence waits for the older one, which it
/// ends, and not for its outputs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_attempt_does_not_wait_for_an_older_ones_outputs() {
    let r = reading(json!({"fence": 7})).await;
    let mut next = r.lab.request("a2");
    (next["fence"], next["outputs"], next["argv"]) = (json!(8), json!([]), json!(["true"]));
    let next = tokio::time::timeout(Duration::from_secs(8), r.lab.start_with(next)).await.expect("it waits");
    assert_eq!(next.unwrap().result().await.state, State::Succeeded);
    r.soon(State::Cancelled, FailureReason::Superseded).await;
}

/// A daemon that stops ends as soon as the rest is on the record, and says
/// nothing about the workload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_stops_reads_no_outputs() {
    let r = reading(json!({})).await;
    let end = r.lab.server.end_sessions(Duration::from_secs(10));
    tokio::time::timeout(Duration::from_secs(5), end).await.expect("the daemon goes on reading");
    r.soon(State::Error, FailureReason::BrokerUnavailable).await;
}

/// What is read before the start is read under the same terms: an input, and
/// the program itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_read_on_for_a_start_that_is_refused_by_then() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    sparse(&lab, "big");
    std::fs::set_permissions(lab.ws.join("big"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let input = json!([{"path": "big", "sha256": "0".repeat(64)}]);
    for (attempt, what, with) in [("a1", "inputs", input), ("a2", "argv", json!(["./big"]))] {
        let mut req = lab.request(attempt);
        (req[what], req["outputs"]) = (with, json!([]));
        let revoke = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            lab.revoke(attempt).unwrap();
        };
        let started = async { tokio::time::timeout(Duration::from_secs(6), lab.start_with(req)).await };
        let (started, ()) = tokio::join!(started, revoke);
        assert_eq!(started.expect("it is read on").map(|_| ()), Err("revoked".into()), "{what}");
    }
}
