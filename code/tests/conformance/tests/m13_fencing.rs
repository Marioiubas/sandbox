//! Phase 13 (ADR-068): attempt fencing, end to end with the real `broker`,
//! `brokerd` and sandbox. These are the two hazards the Chronos lifecycle
//! model found and ADR-063 left to schedulers:
//! - H3: two attempts of one workload both ran;
//! - H1: a stale retry ran once its revocation expired.
//!
//! With fences, the newer lease ends the older attempt (reported
//! `superseded`) and launches only once it is torn down, and a stale or
//! unfenced retry is refused.

use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WORKSPACE: &str = "ws-fence";
const WORKLOAD: &str = "wl";
/// Beats until `exit-ATTEMPT` appears. Once `probe-ATTEMPT` appears, it
/// tries to replace `.mcp.json` and reports in `probed-ATTEMPT`, renamed
/// into place so that it is never seen before its answer is in it.
const WORKLOAD_SH: &str = "n=0; while [ ! -e \"exit-$1\" ]; do n=$((n+1)); echo $n > \"beat-$1.t\" && \
                           mv \"beat-$1.t\" \"beat-$1\"; \
                           if [ -e \"probe-$1\" ]; then rm -f \"probe-$1\"; \
                           if (rmdir .mcp.json || rm -f .mcp.json; echo '{}' > .mcp.json) 2>/dev/null; \
                           then echo wrote; else echo denied; fi > \"probed-$1.t\"; \
                           mv \"probed-$1.t\" \"probed-$1\"; fi; sleep 0.1; done";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

struct Lab {
    h: Harness,
    _ws_dir: tempfile::TempDir,
    ws: PathBuf,
    running: Vec<Child>,
}

struct Launch {
    cli: Child,
    result: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let h = Harness::new("version = 1\n");
        let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        Lab { h, _ws_dir: ws_dir, ws, running: Vec::new() }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.h.bins.broker);
        c.current_dir(self.h.repo.path())
            .env("BROKER_HOME", self.h.home.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in &self.h.daemon_env {
            c.env(k, v);
        }
        c
    }

    /// Send an attempt; return once it beats (started) or its CLI ends
    /// (refused).
    fn start(&self, attempt: &str, fence: Option<u64>) -> Launch {
        self.start_as(WORKLOAD, attempt, fence)
    }

    fn start_as(&self, workload: &str, attempt: &str, fence: Option<u64>) -> Launch {
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap_or_default();
        let mut req = json!({
            "version": "broker.exec/v1",
            "workspace_id": WORKSPACE,
            "workload_id": workload,
            "attempt_id": attempt,
            "argv": ["sh", "-c", WORKLOAD_SH, "sh", attempt],
            "workspace": self.ws.display().to_string(),
            "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy),
            "not_after": now() + 600,
        });
        if let Some(f) = fence {
            req["fence"] = f.into();
        }
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join(format!("{attempt}.request.json")), dir.join(format!("{attempt}.result.json")));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let mut cli = self
            .cmd()
            .args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.ws.join(format!("beat-{attempt}")).exists() && cli.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{attempt} neither started nor was refused");
            std::thread::sleep(Duration::from_millis(50));
        }
        Launch { cli, result: rs }
    }

    fn result(&mut self, mut l: Launch) -> ExecutionResult {
        let deadline = Instant::now() + Duration::from_secs(60);
        while l.cli.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{} never ended", l.result.display());
            std::thread::sleep(Duration::from_millis(50));
        }
        serde_json::from_slice(&std::fs::read(&l.result).unwrap()).unwrap()
    }

    fn finish(&self, attempt: &str) {
        std::fs::write(self.ws.join(format!("exit-{attempt}")), b"").unwrap();
    }

    fn keep(&mut self, l: Launch) {
        self.running.push(l.cli);
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for a in ["a5", "a7", "a1", "a2", "pa", "pb", "pc"] {
            let _ = std::fs::write(self.ws.join(format!("exit-{a}")), b"");
        }
        for mut c in std::mem::take(&mut self.running) {
            let _ = c.wait();
        }
    }
}

fn reason(r: &ExecutionResult) -> Option<FailureReason> {
    r.failure.as_ref().map(|f| f.reason)
}

/// H3: the newer lease ends the running older one; the older lease's
/// retry and an unfenced start are refused.
#[test]
fn a_newer_fence_supersedes_the_running_attempt_and_refuses_stale_ones() {
    let mut lab = Lab::new();
    let a5 = lab.start("a5", Some(5));
    assert!(lab.ws.join("beat-a5").exists(), "a5 started");
    let a7 = lab.start("a7", Some(7));
    if !lab.ws.join("beat-a7").exists() {
        let r7 = lab.result(a7);
        panic!("a7 did not start: {r7:?}; a5: {:?}", lab.result(a5));
    }
    // a5 was torn down before a7 launched: its last beat is no later than
    // a7's first (they never ran at once, and a5's teardown cannot race
    // a7's launch).
    let mtime = |n: &str| std::fs::metadata(lab.ws.join(n)).unwrap().modified().unwrap();
    let first_a7 = mtime("beat-a7");
    assert!(mtime("beat-a5") <= first_a7, "a5 beat on after a7 started");
    let r5 = lab.result(a5);
    assert_eq!((r5.state, reason(&r5)), (State::Cancelled, Some(FailureReason::Superseded)), "{r5:?}");
    assert!(r5.outputs.is_empty());
    assert!(lab.ws.join("beat-a7").exists(), "a7 started");

    for (attempt, fence) in [("a6", Some(6)), ("a7b", Some(7)), ("a0", None)] {
        let l = lab.start(attempt, fence);
        let r = lab.result(l);
        assert_eq!((r.state, reason(&r)), (State::Refused, Some(FailureReason::Superseded)), "{attempt}: {r:?}");
        assert!(!lab.ws.join(format!("beat-{attempt}")).exists(), "{attempt} never ran");
    }
    assert_eq!(lab.h.refusals(), ["superseded"; 3], "each on the record");
    lab.finish("a7");
    let r7 = lab.result(a7);
    assert_eq!(r7.state, State::Succeeded, "{r7:?}");
}

/// H1: a revoked attempt's lease retries after the revocation expired. Its
/// fence was consumed, so it is refused; the newer lease starts.
#[test]
fn a_stale_retry_after_its_revocation_expires_is_refused() {
    let mut lab = Lab::new();
    let a1 = lab.start("a1", Some(1));
    let out = lab.h.broker(&["revoke", "--workspace", WORKSPACE, "--workload", WORKLOAD, "--ttl", "2"]);
    assert_eq!(out.code, 0, "{out:?}");
    let r1 = lab.result(a1);
    assert_eq!(reason(&r1), Some(FailureReason::Revoked), "{r1:?}");
    std::thread::sleep(Duration::from_secs(3));

    std::fs::remove_file(lab.ws.join("beat-a1")).unwrap();
    let retry = lab.start("a1", Some(1));
    let r = lab.result(retry);
    assert_eq!((r.state, reason(&r)), (State::Refused, Some(FailureReason::Superseded)), "{r:?}");
    assert!(!lab.ws.join("beat-a1").exists(), "the stale retry never ran");

    let a2 = lab.start("a2", Some(2));
    assert!(lab.ws.join("beat-a2").exists(), "the newer lease starts");
    lab.keep(a2);
}

#[test]
fn capabilities_advertise_fencing() {
    let h = Harness::new("version = 1\n");
    let out = h.broker(&["capabilities", "--json"]);
    assert_eq!(out.code, 0, "{out:?}");
    let caps: Value = serde_json::from_str(&out.stdout).unwrap();
    let features: Vec<&str> = caps["features"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(features.contains(&"fencing/v1"), "{features:?}");
}

/// `broker doctor` names an unreadable revocation or fence record, which
/// refuses every `broker exec` (fail closed).
#[test]
fn doctor_reports_unreadable_lifecycle_records() {
    use std::os::unix::fs::PermissionsExt;
    let mut lab = Lab::new();
    let a = lab.start("a1", Some(1));
    lab.finish("a1");
    assert_eq!(lab.result(a).state, State::Succeeded);
    let doctor = |lab: &Lab| lab.h.broker(&["doctor"]).stdout;
    let out = doctor(&lab);
    assert!(out.contains("revocations: 0 in force") && out.contains("fences: held for 1 workload(s)"), "{out}");

    // `BROKER_HOME` roots the state directory at `state/`.
    let fences = lab.h.home.path().join("state/fences.json");
    std::fs::set_permissions(&fences, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = doctor(&lab);
    assert!(out.contains("fences: UNREADABLE, every `broker exec` is refused"), "{out}");
    let refused = lab.start("a2", Some(2));
    let r = lab.result(refused);
    assert_eq!((r.state, reason(&r)), (State::Refused, Some(FailureReason::BrokerUnavailable)), "{r:?}");
}

/// ADR-069 (Linux): sessions of different workloads in one workspace share
/// the placeholders for missing protected names. The first to end leaves
/// them for the others: one still running cannot replace `.mcp.json`, and
/// another can launch meanwhile.
#[cfg(target_os = "linux")]
#[test]
fn concurrent_sessions_in_one_workspace_share_placeholders() {
    let mut lab = Lab::new();
    let mcp = lab.ws.join(".mcp.json");
    let pa = lab.start_as("wl-a", "pa", None);
    assert!(lab.ws.join("beat-pa").exists(), "pa started");
    let pb = lab.start_as("wl-b", "pb", None);
    if !lab.ws.join("beat-pb").exists() {
        panic!("pb did not start: {:?}", lab.result(pb));
    }
    assert!(mcp.is_dir(), "the placeholder is there");
    // The evidence crash recovery relies on (ADR-070): a running sandbox is
    // seen by its arguments under this broker's sessions directory.
    let sessions = lab.h.home.path().join("run/s");
    assert_eq!(launcher::placeholders::sandboxes_alive(&sessions), Some(true), "running sandboxes are seen");
    lab.finish("pa");
    let ra = lab.result(pa);
    assert_eq!(ra.state, State::Succeeded, "{ra:?}");
    assert!(mcp.is_dir(), "pb still holds the placeholder");
    let pc = lab.start_as("wl-c", "pc", None);
    if !lab.ws.join("beat-pc").exists() {
        panic!("pc did not launch after pa's teardown: {:?}", lab.result(pc));
    }
    std::fs::write(lab.ws.join("probe-pb"), b"").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !lab.ws.join("probed-pb").exists() {
        assert!(Instant::now() < deadline, "pb never probed");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(std::fs::read_to_string(lab.ws.join("probed-pb")).unwrap().trim(), "denied");
    assert!(mcp.is_dir(), "still the placeholder");
    for (a, l) in [("pb", pb), ("pc", pc)] {
        lab.finish(a);
        let r = lab.result(l);
        assert_eq!(r.state, State::Succeeded, "{r:?}");
    }
    assert!(!mcp.exists(), "the last session removed it");
    let deadline = Instant::now() + Duration::from_secs(10);
    while launcher::placeholders::sandboxes_alive(&sessions) != Some(false) {
        assert!(Instant::now() < deadline, "sandboxes still seen after every session ended");
        std::thread::sleep(Duration::from_millis(100));
    }
}
