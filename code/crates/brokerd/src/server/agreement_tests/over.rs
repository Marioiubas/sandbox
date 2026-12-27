//! An attempt that is over is granted nothing more, and one whose caller
//! went away ends like any other (ADR-080).

use super::*;

/// An attempt whose command is done and whose teardown waits, as it does
/// while large outputs are hashed, with an approval still pending.
async fn granted_after(lease: Option<i64>, then: impl FnOnce(&Lab)) -> Result<Value, String> {
    let lab = Lab::new();
    let a = lab.start("a1", lease).await.unwrap();
    let approvals = &lab.server.daemon.approvals;
    let rid = audit::RequestId::new().to_string();
    let reason = audit::Reason::NeedsApproval;
    let id = approvals.request(&a.session, &a.session, &rid, reason, vec!["GET https://a.test/".into()], None);
    let teardown_waits = lab.server.daemon.sessions.lock().unwrap();
    lab.go();
    lab.wait_for_teardown(&a);
    then(&lab);
    let r = lab.rpc("approval.grant", json!({"approval": id.unwrap()}));
    let rows = lab.rows(&[EventKind::ApprovalGranted]).len();
    assert_eq!(rows, r.is_ok() as usize, "the record says the same");
    drop(teardown_waits);
    r
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_that_is_not_over_can_be_granted_an_approval() {
    granted_after(Some(60), |_| {}).await.unwrap();
}

/// The revocation has expired, and it counts for this attempt (ADR-076).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_approval_is_granted_after_a_revocation_that_has_expired() {
    let r = granted_after(None, |lab| {
        let scope = json!({"workspace_id": "ws", "workload_id": "wl", "attempt_id": "a1", "ttl_secs": 1});
        lab.rpc("session.revoke", scope).unwrap();
        std::thread::sleep(Duration::from_millis(2100));
    });
    r.await.unwrap_err();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_approval_is_granted_to_a_superseded_attempt() {
    let r = granted_after(Some(60), |lab| {
        let mut newer = lab.request("a2");
        newer["fence"] = json!(1000);
        let newer = serde_json::from_value(newer).unwrap();
        assert!(crate::fence::claim(&lab.dirs, &newer, crate::clock::now()).unwrap());
    });
    r.await.unwrap_err();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_approval_is_granted_after_the_lease() {
    let r = granted_after(Some(8), |_| std::thread::sleep(Duration::from_millis(8200)));
    r.await.unwrap_err();
}

/// The caller dies while the row after its workload's start waits for the
/// log: the session is supervised, ends on the record and is not counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_whose_caller_died_while_its_row_waited_ends() {
    let lab = Lab::new();
    let mut req = lab.request("a1");
    let script = "echo > up; while :; do sleep 0.05; done";
    (req["argv"], req["outputs"]) = (json!(["sh", "-c", script]), json!([]));
    let (client, conn) = std::os::unix::net::UnixStream::pair().unwrap();
    let env = json!({"PATH": "/usr/bin:/bin"});
    let p = json!({"argv": ["sh", "-c", script], "cwd": lab.ws, "env": env, "execution": req});
    let null = std::fs::File::options().read(true).write(true).open("/dev/null").unwrap();
    let line = proto::to_line(&Request::new(Some(1), "session.start", p));
    proto::send_with_fds(&client, &line, &[null.as_raw_fd(); 3]).unwrap();
    conn.set_nonblocking(true).unwrap();
    let (server, conn) = (lab.server.clone(), UnixStream::from_std(conn).unwrap());
    tokio::spawn(async move { server.handle(conn).await });
    let within = |secs, what: &str, ok: &dyn Fn() -> bool| {
        let limit = Instant::now() + Duration::from_secs(secs);
        while !ok() {
            assert!(Instant::now() < limit, "not in time: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    within(20, "the start is on record", &|| !lab.rows(&[EventKind::SessionStart]).is_empty());
    let c = rusqlite::Connection::open(lab.dirs.audit_db()).unwrap();
    c.execute_batch("BEGIN IMMEDIATE").unwrap();
    within(20, "the workload runs", &|| lab.ws.join("up").exists());
    drop(client);
    std::thread::sleep(Duration::from_millis(300));
    c.execute_batch("ROLLBACK").unwrap();
    within(10, "its end is on record", &|| !lab.rows(&[EventKind::SessionStop]).is_empty());
    within(5, "it is not counted", &|| lab.server.daemon.busy_sessions() == 0);
}
