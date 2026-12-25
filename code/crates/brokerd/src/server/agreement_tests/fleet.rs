//! The fleet's revocation list and what the broker does agree (ADR-086).

use super::*;
use policy::fleet::List;

fn list(serial: u64, revoked: Value) -> List {
    let f = json!({"version": policy::fleet::VERSION, "issuer": "acme", "serial": serial, "revoked": revoked});
    List::parse(&serde_json::to_vec(&f).unwrap()).unwrap()
}

const FLEET: &str = "revoked by the fleet's revocation list";

fn job(attempt: &str) -> Value {
    json!([{"kind": "workload", "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt}])
}

impl Lab {
    /// Device management has written this list, and the daemon reads it.
    fn give(&self, l: List) -> Result<(), String> {
        crate::fleet::refresh_with(&self.server.daemon, || Ok(Some(l))).map(|_| ())
    }
}

/// A new list ends what it names, and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_list_ends_what_it_names() {
    let lab = Lab::new();
    let (a, b) = (lab.start("a1", None).await.unwrap(), lab.start("a2", None).await.unwrap());
    lab.give(list(1, job("a1"))).unwrap();
    let res = a.result().await; // nobody lets it go on
    let failure = res.failure.unwrap();
    assert_eq!((res.state, failure.reason, res.outputs.len()), (State::Cancelled, FailureReason::Revoked, 0));
    assert_eq!(failure.message, FLEET);
    lab.go();
    assert_eq!(b.result().await.state, State::Succeeded);
}

/// One that is on record after the outputs were hashed and before the result
/// is decides the result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_arrives_while_the_attempt_ends_decides_its_result() {
    let lab = Lab::new();
    let c = lab.start("a1", None).await.unwrap();
    {
        let _teardown_waits = lab.server.daemon.sessions.lock().unwrap();
        lab.go();
        lab.wait_for_teardown(&c);
        lab.give(list(1, job("a1"))).unwrap();
    }
    let res = c.result().await;
    assert_eq!((res.state, res.outputs.len()), (State::Cancelled, 0));
    let failure = res.failure.unwrap();
    assert_eq!((failure.reason, failure.message.as_str()), (FailureReason::Revoked, FLEET));
    let rows = lab.rows(&[EventKind::FleetEdition, EventKind::SessionStop]);
    assert_eq!(rows.iter().map(|e| e.kind).collect::<Vec<_>>(), [EventKind::FleetEdition, EventKind::SessionStop]);
}

/// ADR-077's rule for a list that cannot be recorded: what it names stops, and
/// nothing says that it was revoked. It is in force once it is on record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_cannot_be_recorded_stops_what_runs() {
    let lab = Lab::new();
    let (a, b) = (lab.start("a1", None).await.unwrap(), lab.start("a2", None).await.unwrap());
    lab.fail_rows(EventKind::FleetEdition);
    for _ in 0..3 {
        assert!(lab.give(list(1, job("a1"))).unwrap_err().contains("audit log"));
    }
    let res = a.result().await;
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Cancelled, FailureReason::Cancelled));
    assert!(lab.rows(&[EventKind::FleetEdition]).is_empty());
    lab.heal_rows(EventKind::FleetEdition);
    lab.give(list(1, job("a1"))).unwrap();
    assert_eq!(lab.rows(&[EventKind::FleetEdition]).len(), 1);
    lab.go();
    assert_eq!(b.result().await.state, State::Succeeded);
}

/// An agent session (`broker run`) ends too, and its row says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_names_everything_ends_an_agent_session() {
    let lab = Lab::new();
    let (client, _socket) = lab.send_start(None);
    let mut lines = BufReader::new(UnixStream::from_std(client).unwrap()).lines();
    lines.next_line().await.unwrap().unwrap();
    lab.give(list(1, json!([{"kind": "everything"}]))).unwrap();
    let end = tokio::time::timeout(Duration::from_secs(30), async {
        while !lines.next_line().await.unwrap().is_some_and(|l| l.contains("session.exited")) {}
    });
    end.await.expect("it ends");
    let stop = lab.rows(&[EventKind::SessionStop]).remove(0);
    assert_eq!(stop.detail["ended"], FLEET);
}

/// Two editions, neither of which can be recorded, and the one in force in
/// between: what starts there is stopped when the second comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_cannot_be_recorded_stops_again_when_it_is_back() {
    let lab = Lab::new();
    lab.fail_rows(EventKind::FleetEdition);
    lab.give(list(1, job("a1"))).unwrap_err();
    let a = lab.start("a1", None).await.expect("no list is there by then");
    lab.give(list(1, job("a1"))).unwrap_err();
    assert_eq!(a.result().await.failure.unwrap().reason, FailureReason::Cancelled);
}

/// A list that was gone and is back ends what started in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_is_back_ends_what_started_without_it() {
    let lab = Lab::new();
    lab.give(list(1, job("a1"))).unwrap();
    let a = lab.start("a1", None).await.expect("the list is gone by then");
    lab.give(list(1, job("a1"))).unwrap();
    assert_eq!(a.result().await.failure.unwrap().message, FLEET);
    let rows = lab.rows(&[EventKind::FleetEdition]);
    let there: Vec<_> = rows.iter().map(|e| e.detail["installed"].as_bool().unwrap()).collect();
    assert_eq!(there, [true, false, true]);
}

/// Who the user is, is known before the fence is taken: an attempt nobody may
/// start does not end the one that runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_without_its_user_takes_no_fence() {
    let lab = Lab::new();
    let a = lab.start("a1", Some(60)).await.unwrap(); // fence 7
    let policy =
        "version = 1\n[identity.login]\nissuer = \"https://idp.example.test\"\nclient_id = \"c\"\nrequired = true\n";
    std::fs::write(lab.dirs.config_dir.join("broker.toml"), policy).unwrap();
    let mut next = lab.request("a2");
    (next["fence"], next["policy_digest"]) = (json!(8), json!(execspec::policy_digest(policy.as_bytes())));
    lab.start_with(next).await.map(|_| ()).expect_err("nobody is logged in");
    let refused = lab.rows(&[EventKind::LaunchRefused]).remove(0);
    assert!(serde_json::to_string(&refused).unwrap().contains("broker login"), "{refused:?}");
    lab.go();
    assert_eq!(a.result().await.state, State::Succeeded);
}
