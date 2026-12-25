//! What ends one session does not wait for another one's processes to die
//! (ADR-081). A killed process that waits for its disk stays for as long as
//! that takes, and its cgroup says so. Here such a cgroup is a directory with
//! the same files, which says so for ever.

use super::*;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const BUSY: &str = "while [ ! -e over ]; do sleep 0.1; done";

/// Gives an attempt with a CPU time limit a cgroup that never gets empty.
#[derive(Default)]
struct Slow {
    pids: Mutex<Vec<u32>>,
    cgroups: PathBuf,
}

impl launcher::SandboxBackend for Slow {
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
        let slow = !spec.rlimits.is_empty();
        let mut h = Unconfined.launch(spec)?;
        if slow {
            let dir = self.cgroups.join(h.pid.to_string());
            std::fs::create_dir_all(&dir)?;
            for (f, text) in [("cgroup.events", "populated 1\n"), ("cgroup.kill", ""), ("cgroup.procs", "")] {
                std::fs::write(dir.join(f), text)?;
            }
            h.cgroup = Some(launcher::cgroup::SessionCgroup::at(&dir)?);
        }
        self.pids.lock().unwrap().push(h.pid);
        Ok(h)
    }
}

fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

/// Whether child `pid` still runs: one that ended and is not waited for yet
/// does not.
/// Neither ended nor stopped: it can still do something.
fn runs(pid: u32) -> bool {
    // SAFETY: waitid(2) writes one siginfo_t, for which zero is valid.
    unsafe {
        let mut i: libc::siginfo_t = std::mem::zeroed();
        let how = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
        libc::waitid(libc::P_PID, pid as libc::id_t, &mut i, how) == 0 && i.si_pid() == 0
    }
}

/// How long after `due` process `pid` ran on, or 8 s.
fn late(pid: u32, due: f64) -> f64 {
    while runs(pid) && wall() < due + 8.0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    wall() - due
}

struct Slowed {
    lab: Lab,
    backend: Arc<Slow>,
}

impl Drop for Slowed {
    fn drop(&mut self) {
        let _ = std::fs::write(self.lab.ws.join("over"), "");
    }
}

impl Slowed {
    fn new() -> Slowed {
        let mut lab = Lab::new();
        let backend = Arc::new(Slow { cgroups: lab.dirs.state_dir.join("cgroups"), ..Default::default() });
        let rec = Arc::new(SqliteRecorder::open(&lab.dirs.audit_db()).unwrap());
        let resolver = Arc::new(netguard::resolver::SystemResolver::new());
        let shim = "/nonexistent/broker-sandbox-shim".into();
        let d = Daemon::new(lab.dirs.clone(), rec, backend.clone(), resolver, shim);
        lab.server = Server::new(Arc::new(d), Duration::from_secs(60));
        Slowed { lab, backend }
    }

    async fn start(&self, attempt: &str, script: &str, slow: bool, until: Option<i64>) -> (Client, u32) {
        let mut req = self.lab.request(attempt);
        (req["argv"], req["workload_id"], req["outputs"]) = (json!(["sh", "-c", script]), json!(attempt), json!([]));
        if slow {
            req["limits"] = json!({"cpu_secs": 600});
        }
        if let Some(at) = until {
            (req["fence"], req["lease_expires_at"]) = (json!(7), json!(at));
        }
        let c = self.lab.start_with(req).await.unwrap();
        (c, *self.backend.pids.lock().unwrap().last().unwrap())
    }
}

/// T12: the lease of a fourth attempt lapses while three others, whose kill
/// takes long, are being killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lease_ends_on_time_beside_attempts_whose_kill_takes_long() {
    let t = Slowed::new();
    let at = crate::exec::now() + 12;
    let mut all = Vec::new();
    for a in ["slow1", "slow2", "slow3"] {
        all.push(t.start(a, BUSY, true, Some(at)).await);
    }
    all.push(t.start("quick", BUSY, false, Some(at + 1)).await);
    assert!(wall() < at as f64 - 0.5, "this machine is too slow for the test");
    let late: Vec<f64> = all.iter().zip([at, at, at, at + 1]).map(|((_, pid), at)| late(*pid, at as f64)).collect();
    assert!(late.iter().all(|l| *l < 1.0), "they ran on for {late:.1?} s");
}

/// The same for the last kill of sessions that end by themselves: that one
/// must keep no lock the enforcing thread needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lease_ends_on_time_beside_attempts_that_ended_and_whose_kill_takes_long() {
    let t = Slowed::new();
    let at = crate::exec::now() + 12;
    let until = at as f64 - 0.4;
    let script = format!("exec perl -MTime::HiRes=time,sleep -e 'sleep(0.01) while time < {until}'");
    let mut all = Vec::new();
    for a in ["slow1", "slow2", "slow3"] {
        all.push(t.start(a, &script, true, None).await);
    }
    let (_c, pid) = t.start("quick", BUSY, false, Some(at)).await;
    assert!(wall() < at as f64 - 1.0, "this machine is too slow for the test");
    let late = late(pid, at as f64);
    assert!(late < 1.0, "it ran on for {late:.1} s");
    assert!(all.iter().all(|(_, pid)| !runs(*pid)), "they had not ended, so this showed nothing");
}

/// Whoever tears a session down does wait for its processes, and for no
/// longer than before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_teardown_waits_for_what_is_killed() {
    let t = Slowed::new();
    let (c, pid) = t.start("slow1", BUSY, true, None).await;
    let _ = t.lab.rpc("session.revoke", json!({"workspace_id": "ws", "workload_id": "slow1"})).unwrap();
    late(pid, wall());
    let killed = Instant::now();
    let res = c.result().await;
    assert_eq!(res.failure.map(|f| f.reason), Some(FailureReason::Revoked));
    assert!(killed.elapsed() > Duration::from_secs(1), "nobody waited: {:?}", killed.elapsed());
    assert!(killed.elapsed() < Duration::from_secs(12), "{:?}", killed.elapsed());
}

/// And before it reads the outputs: a killed process that is still there may
/// finish a write it had begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outputs_are_read_when_nothing_of_the_session_is_left() {
    let t = Slowed::new();
    let mut req = t.lab.request("slow1");
    req["argv"] = json!(["sh", "-c", "echo early > out"]);
    req["limits"] = json!({"cpu_secs": 600});
    let c = t.lab.start_with(req).await.unwrap();
    let pid = t.backend.pids.lock().unwrap()[0];
    while runs(pid) {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(400));
    std::fs::write(t.lab.ws.join("out"), "late\n").unwrap();
    std::fs::write(t.backend.cgroups.join(pid.to_string()).join("cgroup.events"), "populated 0\n").unwrap();
    let res = c.result().await;
    assert_eq!(res.state, State::Succeeded, "{res:?}");
    let late = execspec::policy_digest(b"late\n");
    assert_eq!(Some(res.outputs[0].sha256.as_str()), late.strip_prefix("sha256:"), "read too early");
}

/// T16: its outputs were read in time. That the rest of its teardown takes
/// until after its time limit (2 s are waited twice here) changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_result_that_was_ready_in_time_is_not_undone_by_a_slow_teardown() {
    let t = Slowed::new();
    let mut req = t.lab.request("slow1");
    (req["argv"], req["outputs"]) = (json!(["true"]), json!([]));
    req["limits"] = json!({"cpu_secs": 600, "wall_secs": 4});
    let started = Instant::now();
    let res = t.lab.start_with(req).await.unwrap().result().await;
    assert_eq!(res.state, State::Succeeded, "{:?}", res.failure);
    assert!(started.elapsed() > Duration::from_secs(4), "the teardown was too fast for this to show anything");
}

/// T18: an attempt's row and answer keep every revocation waiting, so nothing
/// waits for its processes meanwhile: another attempt is revoked at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_does_not_wait_for_another_attempts_processes() {
    let t = Slowed::new();
    let (_other, pid) = t.start("quick", BUSY, false, None).await;
    let (_slow, _) = t.start("slow1", "true", true, None).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while t.lab.rows(&[EventKind::SessionStop]).is_empty() {
        assert!(Instant::now() < deadline, "no row");
        std::thread::sleep(Duration::from_millis(5));
    }
    let asked = (Instant::now(), wall());
    t.lab.rpc("session.revoke", json!({"workspace_id": "ws", "workload_id": "quick"})).unwrap();
    let took = asked.0.elapsed();
    let late = late(pid, asked.1);
    assert!(took < Duration::from_secs(1) && late < 1.5, "it took {took:.1?}, and the attempt ran on for {late:.1} s");
}

/// ADR-079: who has to find a daemon that does not end finds it by its pid
/// file, for as long as it is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_is_ending_can_be_found() {
    let t = Slowed::new();
    let listener = t.lab.server.bind().unwrap();
    let file = t.lab.dirs.run_dir.join("brokerd.pid");
    let daemon = tokio::spawn(t.lab.server.clone().run(listener));
    let (_c, _) = t.start("slow1", BUSY, true, None).await;
    t.lab.server.shutdown.notify_one();
    while !t.lab.server.daemon.stopping() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(std::fs::read_to_string(&file).ok(), Some(std::process::id().to_string()));
    daemon.await.unwrap().unwrap();
    assert!(!file.exists());
}

/// The same for one that gives up on a session, and may stay because of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_that_leaves_a_session_behind_can_still_be_found() {
    let lab = Lab::new();
    let listener = lab.server.bind().unwrap();
    // Stands for a session whose killed process does not go: it is counted
    // and never gets as far as being concluded.
    lab.server.daemon.starting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    lab.server.shutdown.notify_one();
    lab.server.clone().run(listener).await.unwrap();
    let file = std::fs::read_to_string(lab.dirs.run_dir.join("brokerd.pid"));
    assert_eq!(file.ok(), Some(std::process::id().to_string()));
}
