//! A lease, a deadline and a revocation on record end their attempt on time
//! whatever else the daemon is doing (ADR-071, ADR-078). The runtime here
//! has two workers, and each test gives both something slow to do.

use super::*;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// The 250 ms check, the kill, and a busy test machine.
const LATENCY: f64 = 1.0;
/// Runs until its test is over, or the directory of the test is gone.
const BUSY: &str = "while [ ! -e over ] && [ -e ../ws ]; do sleep 0.1; done";
const UNTIL_GO: &str = "while [ ! -e go ]; do sleep 0.02; done";

/// Says which process it started, and may lock the audit log right then.
/// It starts nothing before `not_before`, by the wall clock.
#[derive(Default)]
struct Watched {
    pids: Mutex<Vec<u32>>,
    locks: Option<(PathBuf, Duration)>,
    not_before: Mutex<f64>,
}

/// Nobody else writes to the log at `db` until `held` has passed.
fn lock_log(db: PathBuf, held: Duration) -> std::thread::JoinHandle<()> {
    let (tx, locked) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        let c = rusqlite::Connection::open(db).unwrap();
        c.busy_timeout(Duration::from_secs(5)).unwrap();
        c.execute_batch("BEGIN IMMEDIATE").unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(held);
        c.execute_batch("ROLLBACK").unwrap();
    });
    locked.recv().unwrap();
    t
}

impl launcher::SandboxBackend for Watched {
    fn name(&self) -> &'static str {
        "test"
    }
    fn tier(&self) -> Option<launcher::Tier> {
        Some(launcher::Tier::Broker)
    }
    fn probe(&self) -> anyhow::Result<launcher::BackendReport> {
        Ok(Default::default())
    }
    fn launch(&self, spec: launcher::SandboxSpec) -> anyhow::Result<launcher::SandboxHandle> {
        let wait = *self.not_before.lock().unwrap() - wall();
        std::thread::sleep(Duration::from_secs_f64(wait.max(0.0)));
        let h = Unconfined.launch(spec)?;
        self.pids.lock().unwrap().push(h.pid);
        if let Some((db, held)) = &self.locks {
            lock_log(db.clone(), *held);
        }
        Ok(h)
    }
}

fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

type Started = (std::os::unix::net::UnixStream, u32);

struct Timed {
    lab: Lab,
    backend: Arc<Watched>,
}

impl Drop for Timed {
    fn drop(&mut self) {
        let _ = std::fs::write(self.lab.ws.join("over"), "");
    }
}

impl Timed {
    fn new(lock_for: Option<Duration>) -> Timed {
        let mut lab = Lab::new();
        let backend = Arc::new(Watched { locks: lock_for.map(|d| (lab.dirs.audit_db(), d)), ..Default::default() });
        let rec = Arc::new(SqliteRecorder::open(&lab.dirs.audit_db()).unwrap());
        let resolver = Arc::new(netguard::resolver::SystemResolver::new());
        let shim = "/nonexistent/broker-sandbox-shim".into();
        let d = Daemon::new(lab.dirs.clone(), rec, backend.clone(), resolver, shim);
        lab.server = Server::new(Arc::new(d), Duration::from_secs(60));
        Timed { lab, backend }
    }

    /// Send one request; the socket has to be kept for the session to go on.
    fn send(&self, method: &str, params: Value) -> std::os::unix::net::UnixStream {
        let (client, conn) = std::os::unix::net::UnixStream::pair().unwrap();
        let null = std::fs::File::options().read(true).write(true).open("/dev/null").unwrap();
        proto::send_with_fds(&client, &proto::to_line(&Request::new(Some(1), method, params)), &[null.as_raw_fd(); 3])
            .unwrap();
        conn.set_nonblocking(true).unwrap();
        let (server, conn) = (self.lab.server.clone(), UnixStream::from_std(conn).unwrap());
        tokio::spawn(async move { server.handle(conn).await });
        client
    }

    /// Start `script` as `attempt` with these changes to its request; its
    /// process once it runs, or what the broker answered.
    fn try_start(&self, attempt: &str, script: &str, with: Value) -> Result<Started, String> {
        let mut req = self.lab.request(attempt);
        (req["argv"], req["workload_id"], req["outputs"]) = (json!(["sh", "-c", script]), json!(attempt), json!([]));
        for (k, v) in with.as_object().unwrap() {
            req[k] = v.clone();
        }
        let before = self.backend.pids.lock().unwrap().len();
        let env = json!({"PATH": "/usr/bin:/bin"});
        let start = json!({"argv": ["sh", "-c", script], "cwd": self.lab.ws, "env": env, "execution": req});
        let c = self.send("session.start", start);
        c.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(pid) = self.backend.pids.lock().unwrap().get(before) {
                c.set_nonblocking(false).unwrap();
                return Ok((c, *pid));
            }
            let mut said = vec![0; 4096];
            match std::io::Read::read(&mut &c, &mut said) {
                Ok(n) => return Err(String::from_utf8_lossy(&said[..n]).into()),
                Err(_) => assert!(Instant::now() < deadline, "no answer to a start"),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn start(&self, attempt: &str, script: &str, with: Value) -> Started {
        self.try_start(attempt, script, with).unwrap_or_else(|e| panic!("it did not start: {e}"))
    }

    /// An attempt that has to end about `secs` from now, and when. A machine
    /// that starts it too slowly for that gets more time.
    fn start_due(&self, secs: i64, with: impl Fn(i64) -> Value) -> (Started, f64) {
        for n in 1..=5 {
            let at = crate::clock::now() + secs * n;
            match self.try_start(&format!("due{n}"), BUSY, with(at)) {
                Ok(started) if wall() + 1.5 < at as f64 => return (started, at as f64),
                Ok(_) => {}
                Err(e) => assert!(e.contains("lapsed before") || e.contains("is not after now"), "{e}"),
            }
        }
        panic!("this machine is too slow for the test");
    }

    /// Two attempts that end when told to, and whose teardown then keeps
    /// both workers for as long as the test holds the sessions' lock (as
    /// hashing large outputs would).
    fn two_that_will_end(&self) -> [Started; 2] {
        let two = ["b1", "b2"].map(|a| self.start(a, UNTIL_GO, json!({})));
        self.until_supervised(2);
        two
    }

    fn until_supervised(&self, n: usize) {
        while self.lab.server.daemon.active_sessions() < n {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Whether child `pid` still runs: one that ended and is not waited for yet
/// does not.
fn runs(pid: u32) -> bool {
    // SAFETY: waitid(2) writes one siginfo_t, for which zero is valid.
    unsafe {
        let mut i: libc::siginfo_t = std::mem::zeroed();
        let how = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        libc::waitid(libc::P_PID, pid as libc::id_t, &mut i, how) == 0 && i.si_pid() == 0
    }
}

/// When process `pid` had ended, by the wall clock; at most `secs` from now.
fn gone(pid: u32, secs: f64) -> f64 {
    let limit = wall() + secs;
    while runs(pid) && wall() < limit {
        std::thread::sleep(Duration::from_millis(5));
    }
    wall()
}

fn on_time(what: &str, due: f64, pid: u32) {
    let late = gone(pid, due - wall() + 3.0) - due;
    assert!(late < LATENCY, "{what}: ran {late:.1} s too long (or longer)");
}

fn leased(at: i64) -> Value {
    json!({"fence": 7, "lease_expires_at": at})
}

/// An attempt that is due ends on time though both workers are kept.
fn ends_while_every_worker_is_busy(what: &str, with: impl Fn(i64) -> Value) {
    let t = Timed::new(None);
    let ended = t.two_that_will_end();
    let ((_c, pid), at) = t.start_due(4, with);
    t.until_supervised(3);
    let held = t.lab.server.daemon.sessions.lock().unwrap();
    t.lab.go();
    on_time(what, at, pid);
    drop(held);
    drop(ended);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_ends_on_time_while_every_worker_is_busy() {
    ends_while_every_worker_is_busy("the lease", leased);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deadline_ends_on_time_while_every_worker_is_busy() {
    ends_while_every_worker_is_busy("the deadline", |at| json!({"not_after": at}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_on_record_ends_its_attempt_while_every_worker_is_busy() {
    let t = Timed::new(None);
    let ended = t.two_that_will_end();
    let (_c, pid) = t.start("a1", BUSY, json!({}));
    t.until_supervised(3);
    let held = t.lab.server.daemon.sessions.lock().unwrap();
    t.lab.go();
    for (_, p) in &ended {
        gone(*p, 30.0);
    }
    std::thread::sleep(Duration::from_millis(300));
    t.lab.rpc("session.revoke", json!({"workspace_id": "ws", "workload_id": "a1"})).unwrap();
    on_time("the revocation", wall(), pid);
    drop(held);
}

/// On record is in force: neither what runs nor what asks to start waits for
/// the file that is about to be replaced, however long that takes (ADR-088).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_on_record_ends_its_attempt_before_its_file_is_there() {
    let t = Timed::new(None);
    let att = json!({"principal": "agent:a", "network": [], "ttl_secs": 3600});
    let cap = t.lab.rpc("capability.issue", json!({ "attenuation": att })).unwrap()["id"].clone();
    let runs = [("a1", json!({})), ("a2", json!({ "capability": cap }))].map(|(a, with)| t.start(a, BUSY, with));
    t.until_supervised(2);
    let calls = [
        ("session.revoke", json!({"workspace_id": "ws", "workload_id": "a1"})),
        ("capability.revoke", json!({ "capability": cap })),
    ];
    for ((method, params), (_c, pid)) in calls.into_iter().zip(&runs) {
        let (dirs, pid, cap) = (t.lab.dirs.clone(), *pid, cap.as_str().unwrap().to_string());
        let looked = Arc::new(Mutex::new(false));
        let l = looked.clone();
        crate::revocation::BEFORE_FILE.set(Some(Box::new(move || {
            let subject = crate::revocation::Subject { session_id: "01S", exec: Some(("ws", "a1", "a1")) };
            let refused = match method {
                "session.revoke" => crate::revocation::is_revoked(&dirs, &subject, crate::clock::now()),
                _ => crate::delegation::lookup(&dirs, &cap, crate::clock::now()).is_err(),
            };
            assert!(refused, "{method}: it is on record and admits an attempt");
            on_time(method, wall(), pid);
            *l.lock().unwrap() = true;
        })));
        t.lab.rpc(method, params).unwrap();
        assert!(*looked.lock().unwrap(), "{method}: this showed nothing");
    }
}

/// Nor does a revocation wait for the file of another one or of a capability.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_waits_for_no_other_ones_file() {
    let t = Timed::new(None);
    let att = json!({"principal": "agent:a", "network": [], "ttl_secs": 3600});
    let [slow, c2, c3] = [(); 3].map(|_| {
        t.lab.rpc("capability.issue", json!({ "attenuation": att })).unwrap()["id"].as_str().unwrap().to_string()
    });
    let caps = [c2, c3];
    let runs = [
        ("a1", json!({})),
        ("a2", json!({})),
        ("a3", json!({"capability": caps[0]})),
        ("a4", json!({"capability": caps[1]})),
    ]
    .map(|(a, with)| t.start(a, BUSY, with));
    t.until_supervised(4);
    let calls = [
        ("session.revoke", json!({"workspace_id": "ws", "workload_id": "other"})),
        ("capability.revoke", json!({ "capability": slow })),
    ];
    for (k, (method, params)) in calls.into_iter().enumerate() {
        let (dirs, rec) = (t.lab.dirs.clone(), t.lab.server.daemon.recorder.clone());
        let pids = [runs[k].1, runs[k + 2].1];
        let (attempt, cap) = (format!("a{}", k + 1), caps[k].clone());
        let looked = Arc::new(Mutex::new(None));
        let l = looked.clone();
        crate::revocation::BEFORE_FILE.set(Some(Box::new(move || {
            let log = rec.clone();
            let rows = || {
                let of = |kind| log.all_of(kind).unwrap().len();
                [of(EventKind::SessionRevoked), of(EventKind::CapabilityRevoked)]
            };
            let before = rows();
            let others = std::thread::spawn(move || {
                let scope = json!({"workspace_id": "ws", "workload_id": attempt});
                let scope = crate::revocation::Scope::from_params(&scope).unwrap();
                let now = crate::clock::now();
                std::thread::scope(|s| {
                    s.spawn(|| crate::revocation::revoke(&dirs, &*rec, scope, None, "local:u", 60, now).unwrap());
                    s.spawn(|| crate::delegation::revoke(&dirs, &*rec, &cap, "local:u", now).unwrap());
                });
            });
            // Tests that run beside this one share its gate, and may hold it
            // for the 5 s that a row waits.
            let deadline = Instant::now() + Duration::from_secs(30);
            while rows() != before.map(|n| n + 1) {
                assert!(Instant::now() < deadline, "{method}: the others wait for its file");
                std::thread::sleep(Duration::from_millis(5));
            }
            pids.into_iter().for_each(|pid| on_time(method, wall(), pid));
            *l.lock().unwrap() = Some(others);
        })));
        t.lab.rpc(method, params).unwrap();
        looked.lock().unwrap().take().expect("this showed nothing").join().unwrap();
        // They were on record while the first file was written, and are filed.
        crate::revocation::forget(&t.lab.dirs);
        crate::delegation::forget(&t.lab.dirs);
        let (a, now) = (format!("a{}", k + 1), crate::clock::now());
        let subject = crate::revocation::Subject { session_id: "01S", exec: Some(("ws", &a, &a)) };
        assert!(crate::revocation::is_revoked(&t.lab.dirs, &subject, now), "{a}: lost");
        assert!(crate::delegation::lookup(&t.lab.dirs, &caps[k], now).is_err(), "its capability: lost");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_ends_on_time_while_operators_wait_for_the_log() {
    let t = Timed::new(None);
    let ((_c, pid), at) = t.start_due(3, leased);
    t.until_supervised(1);
    let locked = lock_log(t.lab.dirs.audit_db(), Duration::from_millis(4500));
    let _waiting =
        [1, 2, 3].map(|i| t.send("session.revoke", json!({"workspace_id": "ws", "workload_id": format!("other{i}")})));
    on_time("the lease", at, pid);
    locked.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_ends_on_time_while_the_attempts_own_row_waits_for_the_log() {
    // The log is locked for 4.5 s from the launch, and only a lease that ends
    // in that time shows anything. How long a start takes is not known, and
    // differs from one to the next: the launch waits for the right moment.
    for secs in [5, 10, 20, 40] {
        let t = Timed::new(Some(Duration::from_millis(4500)));
        let at = crate::clock::now() + secs;
        *t.backend.not_before.lock().unwrap() = at as f64 - 2.5;
        let started = t.try_start("a1", BUSY, leased(at));
        let left = at as f64 - wall();
        if let Ok((_c, pid)) = started
            && left >= 0.5
        {
            assert!(left < 3.5, "the log would be free by then: {left:.2} s");
            on_time("the lease", at as f64, pid);
            std::thread::sleep(Duration::from_secs(3)); // the log is free again
            return;
        }
    }
    panic!("this machine is too slow for the test");
}

/// The control socket answers while others wait for the log: each
/// connection has a thread of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_are_answered_while_others_wait_for_the_log() {
    use std::io::BufRead;
    let t = Timed::new(None);
    let locked = lock_log(t.lab.dirs.audit_db(), Duration::from_secs(3));
    let ask = |method: &str, params: Value| {
        let (client, conn) = std::os::unix::net::UnixStream::pair().unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let line = proto::to_line(&Request::new(Some(1), method, params));
        proto::send_with_fds(&client, &line, &[null.as_raw_fd()]).unwrap();
        conn.set_nonblocking(true).unwrap();
        t.lab.server.clone().serve(UnixStream::from_std(conn).unwrap());
        client
    };
    let _waiting: Vec<_> =
        (0..6).map(|i| ask("session.revoke", json!({"workspace_id": "ws", "workload_id": format!("w{i}")}))).collect();
    std::thread::sleep(Duration::from_millis(300));
    let asked = Instant::now();
    let mut answer = String::new();
    std::io::BufReader::new(ask("daemon.status", json!({}))).read_line(&mut answer).unwrap();
    assert!(answer.contains("sessions"), "{answer}");
    assert!(asked.elapsed() < Duration::from_secs(1), "it waited {:?}", asked.elapsed());
    assert!(!locked.is_finished(), "the log was free by then, so this showed nothing");
    locked.join().unwrap();
}

/// A time limit is counted from the start to the full, not by the seconds
/// of the wall clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_time_limit_is_neither_cut_short_nor_overrun() {
    let t = Timed::new(None);
    let begun = wall();
    let (c, pid) = t.start("a1", BUSY, json!({"limits": {"wall_secs": 2}}));
    let ran = gone(pid, 6.0) - begun;
    assert!((2.0..2.0 + LATENCY + 1.0).contains(&ran), "it ran {ran:.2} s");
    let mut lines = std::io::BufRead::lines(std::io::BufReader::new(c));
    let result = lines.find_map(|l| l.ok().filter(|l| l.contains("execution.result"))).unwrap();
    let result: Value = serde_json::from_str(&result).unwrap();
    assert_eq!(
        (&result["params"]["state"], &result["params"]["failure"]["reason"]),
        (&json!("timed_out"), &json!("deadline"))
    );
}

/// A daemon that is told to stop lets a session that has ended be concluded
/// on the record first (I9).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_ends_after_what_it_still_has_to_record() {
    let t = Timed::new(None);
    let (_c, pid) = t.start("a1", UNTIL_GO, json!({}));
    t.until_supervised(1);
    let locked = lock_log(t.lab.dirs.audit_db(), Duration::from_secs(2));
    t.lab.go();
    gone(pid, 30.0);
    std::thread::sleep(Duration::from_millis(500));
    t.lab.server.end_sessions(Duration::from_secs(10)).await;
    assert_eq!(t.lab.rows(&[EventKind::SessionStop]).len(), 1, "its end is on the record");
    locked.join().unwrap();
}
