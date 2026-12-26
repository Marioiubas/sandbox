//! Phase 15 (ADR-071): expiring leases on fenced attempts, end to end with
//! the real `broker`, `brokerd` and sandbox.
//!
//! A scheduler that may lose contact with a host gives each fenced attempt
//! a lease. The host ends the attempt when the lease lapses unless the
//! scheduler renewed it, so the scheduler can hand the workload to another
//! host once the lease (plus its clock-skew bound) has passed.

use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::json;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WORKSPACE: &str = "ws-lease";
const WORKLOAD: &str = "wl";
/// Beats until killed.
const WORKLOAD_SH: &str = "n=0; while :; do n=$((n+1)); echo $n > beat.t && mv beat.t beat; sleep 0.1; done";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

struct Lab {
    h: Harness,
    _ws_dir: tempfile::TempDir,
    ws: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let h = Harness::new("version = 1\n");
        let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        Lab { h, _ws_dir: ws_dir, ws }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.h.bins.broker);
        c.current_dir(self.h.repo.path()).env("BROKER_HOME", self.h.home.path()).stdin(Stdio::null());
        for (k, v) in &self.h.daemon_env {
            c.env(k, v);
        }
        c
    }

    /// Start a fenced attempt whose lease lapses `lease_secs` from now;
    /// return once it beats.
    fn start(&self, fence: u64, lease_secs: i64) -> (Child, PathBuf) {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap_or_default();
        let req = json!({
            "version": "broker.exec/v1",
            "workspace_id": WORKSPACE,
            "workload_id": WORKLOAD,
            "attempt_id": format!("a{fence}"),
            "argv": ["sh", "-c", WORKLOAD_SH],
            "workspace": self.ws.display().to_string(),
            "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy),
            "not_after": now() + 600,
            "fence": fence,
            "lease_expires_at": now() + lease_secs,
        });
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join(format!("{fence}.request.json")), dir.join(format!("{fence}.result.json")));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let mut cli = self
            .cmd()
            .args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.ws.join("beat").exists() {
            if cli.try_wait().unwrap().is_some() {
                panic!("attempt {fence} did not start: {}", std::fs::read_to_string(&rs).unwrap_or_default());
            }
            assert!(Instant::now() < deadline, "attempt {fence} never started");
            std::thread::sleep(Duration::from_millis(50));
        }
        (cli, rs)
    }

    fn ended(&self, cli: &mut Child) -> bool {
        cli.try_wait().unwrap().is_some()
    }

    fn result(&self, mut cli: Child, rs: &PathBuf, within: Duration) -> ExecutionResult {
        let deadline = Instant::now() + within;
        while !self.ended(&mut cli) {
            assert!(Instant::now() < deadline, "the attempt did not end within {within:?}");
            std::thread::sleep(Duration::from_millis(50));
        }
        serde_json::from_slice(&std::fs::read(rs).unwrap()).unwrap()
    }

    fn renew(&self, fence: u64, ttl: i64) -> bool {
        let args = ["renew", "--workspace", WORKSPACE, "--workload", WORKLOAD];
        let fence = fence.to_string();
        let ttl = ttl.to_string();
        self.cmd()
            .args(args)
            .args(["--fence", &fence, "--ttl", &ttl])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    fn beat(&self) -> String {
        std::fs::read_to_string(self.ws.join("beat")).unwrap_or_default()
    }
}

/// An attempt whose lease nobody renews ends when it lapses, reported
/// `expired`/`lease_expired`, and nothing of it runs afterwards. This is
/// the host's half of ADR-071 that the Chronos model's `rule+fences-only`
/// counterexamples break when the host does not end lapsed attempts
/// (regression mapping: ADR-073).
#[test]
fn an_unrenewed_lease_ends_the_attempt() {
    let lab = Lab::new();
    let started = Instant::now();
    let (cli, rs) = lab.start(1, 8);
    let res = lab.result(cli, &rs, Duration::from_secs(30));
    let took = started.elapsed();
    assert_eq!(res.state, State::Expired, "{res:?}");
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::LeaseExpired));
    assert_eq!(lab.h.ends(), ["lease_expired"], "on the record");
    assert!(took >= Duration::from_secs(1) && took < Duration::from_secs(20), "ended after {took:?}");
    let last = lab.beat();
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(lab.beat(), last, "the workload still runs after its result");
}

/// Renewals keep the attempt running past its first expiry; only the
/// attempt's own fence renews, within bounds; a lapsed lease is not revived;
/// every renewal is on the audit record.
#[test]
fn renewals_keep_the_attempt_running_and_only_its_fence_renews() {
    let lab = Lab::new();
    let (mut cli, rs) = lab.start(5, 8);
    let t0 = Instant::now();
    // Leases count whole seconds, so one of 2 s may lapse after little more
    // than 1 s, and a busy machine takes that long for one renewal.
    while t0.elapsed() < Duration::from_secs(9) {
        assert!(lab.renew(5, 4), "the running attempt's own fence renews");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(!lab.ended(&mut cli), "renewed past its first expiry, it still runs");
    let before = lab.beat();
    std::thread::sleep(Duration::from_millis(400));
    assert_ne!(lab.beat(), before, "and it is still beating");
    // Negative controls: refused, and they do not extend the lease.
    assert!(!lab.renew(4, 60), "an older fence");
    assert!(!lab.renew(6, 60), "a fence that has not started here");
    assert!(!lab.renew(5, 301), "more than 300 s");
    assert!(!lab.renew(5, 0), "zero");
    let res = lab.result(cli, &rs, Duration::from_secs(15));
    assert_eq!(res.failure.as_ref().map(|f| f.reason), Some(FailureReason::LeaseExpired), "{res:?}");
    assert!(!lab.renew(5, 60), "a lapsed lease is not revived");
    let out = lab.cmd().args(["events"]).stderr(Stdio::null()).output().unwrap();
    let rows = String::from_utf8_lossy(&out.stdout);
    let renewals = rows.lines().filter(|l| l.contains("lease.renewed")).count();
    assert!(renewals >= 5, "{renewals} renewals on record:\n{rows}");
}

/// ADR-078: a lease ends on time while brokerd hashes the large outputs of
/// more attempts than its runtime has threads.
#[test]
fn a_lease_ends_on_time_while_large_outputs_are_hashed() {
    let mut lab = Lab::new();
    lab.h.daemon_env.push(("TOKIO_WORKER_THREADS".into(), "2".into()));
    let dir = lab.h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    let policy = std::fs::read(lab.h.config_dir().join("broker.toml")).unwrap_or_default();
    let mut large: Vec<Child> = (0..3)
        .map(|i| {
            let script = format!(
                ": > up{i}; while [ ! -e go ]; do sleep 0.02; done; truncate -s 400M out{i} || \
                                  dd if=/dev/zero of=out{i} bs=1048576 count=0 seek=400"
            );
            let req = json!({
                "version": "broker.exec/v1", "workspace_id": WORKSPACE, "workload_id": format!("large{i}"),
                "attempt_id": "a1", "argv": ["sh", "-c", script], "workspace": lab.ws.display().to_string(),
                "isolation": conformance::tier(), "policy_digest": execspec::policy_digest(&policy),
                "not_after": now() + 600, "outputs": [{"path": format!("out{i}")}],
            });
            let rq = dir.join(format!("large{i}.json"));
            std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
            let mut cli = lab.cmd();
            let rs = dir.join(format!("large{i}.result.json"));
            cli.args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
            cli.stdout(Stdio::null()).stderr(Stdio::null());
            cli.spawn().unwrap()
        })
        .collect();
    let limit = Instant::now() + Duration::from_secs(60);
    while !(0..3).all(|i| lab.ws.join(format!("up{i}")).exists()) {
        if let Some(i) = large.iter_mut().position(|c| lab.ended(c)) {
            let rs = std::fs::read_to_string(dir.join(format!("large{i}.result.json")));
            panic!("an attempt with a large output ended before all had started: {rs:?}");
        }
        assert!(Instant::now() < limit, "the attempts with large outputs did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (cli, rs) = lab.start(1, 6);
    let req: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("1.request.json")).unwrap()).unwrap();
    let lease = req["lease_expires_at"].as_i64().unwrap() as f64;
    let wall = |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let until = |t: f64| {
        let left = t - wall(std::time::SystemTime::now());
        std::thread::sleep(Duration::from_secs_f64(left.max(0.0)));
    };
    until(lease - 1.0); // hashing starts just before the lease ends
    std::fs::write(lab.ws.join("go"), "").unwrap();
    until(lease + 1.0);
    let hashing = !large.iter_mut().any(|c| lab.ended(c));
    until(lease + 2.5);
    let last = wall(std::fs::metadata(lab.ws.join("beat")).unwrap().modified().unwrap());
    for c in &mut large {
        c.wait().unwrap();
    }
    let res = lab.result(cli, &rs, Duration::from_secs(60));
    assert_eq!(res.failure.map(|f| f.reason), Some(FailureReason::LeaseExpired));
    assert!(last < lease + 1.0, "it ran {:.1} s past its lease (or longer)", last - lease);
    assert!(hashing, "the outputs were hashed too fast for this to show anything");
}
