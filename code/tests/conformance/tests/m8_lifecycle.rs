//! Phase 8 (ADR-063): Chronos's lifecycle predictions compared with real
//! fault injection. Each replayable scenario in `chronos/` is replayed
//! against the real `broker`, `brokerd` and sandbox. Its external events
//! become real actions:
//! - start an attempt;
//! - revoke by scope;
//! - SIGTERM the CLI;
//! - SIGKILL the daemon, or the daemon and the CLI together;
//! - let a tick pass.
//!
//! What is observed is compared with the prediction for this platform:
//! - each attempt's outcome;
//! - whether a workload ran on after its result;
//! - how many workload processes were live.
//!
//! The predictions are modeled behavior. A disagreement is a finding to
//! triage, not a verdict on either side.
//!
//! `CHRONOS_CONFIG` names another prediction to compare with. For example,
//! `macos-pin` against a build from before ADR-063.

use conformance::Harness;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// One model tick. Revocations last 2 ticks and `not_after` is 3 ticks, as in
/// the model, so the timed scenarios keep the model's order.
const TICK: Duration = Duration::from_secs(5);
const WORKSPACE: &str = "ws-lab";
const WORKLOAD: &str = "wl";

/// Each launch writes its own heartbeat until `exit-ATTEMPT` appears.
const WORKLOAD_SH: &str = "n=0; while [ ! -e \"exit-$1\" ]; do n=$((n+1)); echo $n > \"beat-$1-$2.t\" && \
                           mv \"beat-$1-$2.t\" \"beat-$1-$2\"; sleep 0.1; done";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn platform() -> &'static str {
    if cfg!(target_os = "macos") { "macos" } else { "linux" }
}

fn outcome(r: &ExecutionResult) -> String {
    let reason = r.failure.as_ref().map(|f| f.reason);
    match (r.state, reason) {
        (State::Succeeded, _) => "succeeded".into(),
        (State::Cancelled, Some(FailureReason::Revoked)) => "cancelled/revoked".into(),
        (State::Cancelled, _) => "cancelled".into(),
        (State::Expired, _) => "expired".into(),
        (State::Error, Some(FailureReason::BrokerUnavailable)) => "error/broker_unavailable".into(),
        (State::Refused, Some(FailureReason::Revoked)) => "refused/revoked".into(),
        (State::Refused, Some(FailureReason::Expired)) => "refused/expired".into(),
        (s, r) => format!("{s:?}/{r:?}"),
    }
}

struct Attempt {
    cli: Child,
    /// `ATTEMPT-LAUNCH`, the name of its heartbeat.
    key: String,
    result: PathBuf,
}

struct Lab {
    h: Harness,
    _ws_dir: tempfile::TempDir,
    ws: PathBuf,
    not_after: i64,
    launches: u32,
    running: BTreeMap<String, Attempt>,
    results: Vec<(String, String)>,
    /// Launches whose result is written (or whose CLI is gone).
    reported: BTreeSet<String>,
    max_live: usize,
    ran_after_result: bool,
    /// Lost-connection messages claiming a stop nobody checked (F1).
    overclaimed: Vec<String>,
}

impl Lab {
    /// `untimed`: the scenario's events other than ticks. Each takes real
    /// time (a launch, a liveness sample), where in the model only ticks do,
    /// so `not_after` gets that much more: the order the model gives
    /// deadlines and admissions is kept (a first run without this slack had
    /// a stale retry refused as expired, a harness error).
    fn new(has_ticks: bool, untimed: usize) -> Self {
        let h = Harness::new("version = 1\n");
        let ws_dir = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
        let ws = ws_dir.path().canonicalize().unwrap();
        // Model time passes only by ticks: without them, no deadline is near.
        let slack = 2 * untimed as i64;
        let not_after = if has_ticks { now() + 3 * TICK.as_secs() as i64 + slack } else { now() + 600 };
        Lab {
            h,
            _ws_dir: ws_dir,
            ws,
            not_after,
            launches: 0,
            running: BTreeMap::new(),
            results: Vec::new(),
            reported: BTreeSet::new(),
            max_live: 0,
            ran_after_result: false,
            overclaimed: Vec::new(),
        }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(&self.h.bins.broker);
        c.current_dir(self.h.repo.path())
            .env("BROKER_HOME", self.h.home.path())
            .env("BROKER_DAEMON_IDLE_SECS", "3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in &self.h.daemon_env {
            c.env(k, v);
        }
        c
    }

    fn start(&mut self, attempt: &str) {
        self.launches += 1;
        let key = format!("{attempt}-{}", self.launches);
        let policy = std::fs::read(self.h.config_dir().join("broker.toml")).unwrap_or_default();
        let req = json!({
            "version": "broker.exec/v1",
            "workspace_id": WORKSPACE,
            "workload_id": WORKLOAD,
            "attempt_id": attempt,
            "argv": ["sh", "-c", WORKLOAD_SH, "sh", attempt, self.launches.to_string()],
            "workspace": self.ws.display().to_string(),
            "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy),
            "not_after": self.not_after,
        });
        let dir = self.h.config_dir().parent().unwrap().join("exec");
        std::fs::create_dir_all(&dir).unwrap();
        let (rq, rs) = (dir.join(format!("{key}.request.json")), dir.join(format!("{key}.result.json")));
        std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
        let cli = self
            .cmd()
            .args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
            .spawn()
            .unwrap();
        let mut a = Attempt { cli, key: key.clone(), result: rs };
        // Launched (its heartbeat appears) or refused (its CLI ends).
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if self.ws.join(format!("beat-{key}")).exists() {
                break;
            }
            if a.cli.try_wait().unwrap().is_some() {
                self.collect(attempt, &mut a);
                return;
            }
            assert!(Instant::now() < deadline, "{key} neither launched nor refused");
            std::thread::sleep(Duration::from_millis(50));
        }
        self.running.insert(attempt.to_string(), a);
    }

    /// Wait for the attempt's CLI and record its result.
    fn finish(&mut self, attempt: &str) {
        let mut a = self.running.remove(attempt).unwrap_or_else(|| panic!("{attempt} is not running"));
        self.collect(attempt, &mut a);
    }

    fn collect(&mut self, attempt: &str, a: &mut Attempt) {
        let deadline = Instant::now() + Duration::from_secs(90);
        while a.cli.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "{} never ended", a.key);
            std::thread::sleep(Duration::from_millis(50));
        }
        let text = std::fs::read_to_string(&a.result).unwrap_or_else(|e| panic!("{}: no result ({e})", a.key));
        let r: ExecutionResult = serde_json::from_str(&text).unwrap();
        if r.failure.as_ref().map(|f| f.reason) == Some(FailureReason::BrokerUnavailable) {
            // F1: the CLI must not claim more than its sweep found.
            let m = &r.failure.as_ref().unwrap().message;
            if m.contains("the session was stopped") {
                self.overclaimed.push(format!("{}: {m}", a.key));
            }
        }
        self.results.push((attempt.to_string(), outcome(&r)));
        self.reported.insert(a.key.clone());
    }

    fn signal(pid: u32, sig: i32) {
        // SAFETY: plain kill(2).
        unsafe { libc::kill(pid as i32, sig) };
    }

    fn brokerd_pid(&self) -> u32 {
        let p = self.h.home.path().join("run/brokerd.pid");
        std::fs::read_to_string(&p).unwrap().trim().parse().unwrap()
    }

    fn revoke(&self, attempt: Option<&str>) {
        let ttl = (2 * TICK.as_secs()).to_string();
        let mut args = vec!["revoke", "--workspace", WORKSPACE, "--workload", WORKLOAD, "--ttl", &ttl];
        if let Some(a) = attempt {
            args.extend(["--attempt", a]);
        }
        let out = self.h.broker(&args);
        assert_eq!(out.code, 0, "{out:?}");
    }

    /// Heartbeats that move within 0.7 s: the launches still running.
    fn live(&self) -> BTreeSet<String> {
        let read = || -> BTreeMap<String, String> {
            std::fs::read_dir(&self.ws)
                .unwrap()
                .flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    let key = n.strip_prefix("beat-")?.to_string();
                    (!key.ends_with(".t")).then(|| (key, std::fs::read_to_string(e.path()).unwrap_or_default()))
                })
                .collect()
        };
        let before = read();
        std::thread::sleep(Duration::from_millis(700));
        read().into_iter().filter(|(k, v)| before.get(k) != Some(v)).map(|(k, _)| k).collect()
    }

    fn observe(&mut self) {
        let live = self.live();
        self.max_live = self.max_live.max(live.len());
        if live.iter().any(|k| self.reported.contains(k)) {
            self.ran_after_result = true;
        }
    }

    fn event(&mut self, ev: &str) {
        let (kind, arg) = ev.split_once(':').unwrap_or((ev, ""));
        match (kind, arg) {
            ("start" | "retry", a) => self.start(a),
            ("launch" | "check" | "deadline", _) | ("daemon", "restart") => {}
            ("exit", a) => std::fs::write(self.ws.join(format!("exit-{a}")), b"").unwrap(),
            ("finish", a) => self.finish(a),
            ("stop", a) => Self::signal(self.running[a].cli.id(), libc::SIGTERM),
            ("tick", _) => std::thread::sleep(TICK),
            ("revoke", "workload") => self.revoke(None),
            ("revoke", scope) => self.revoke(Some(scope.strip_prefix("attempt:").expect("an attempt scope"))),
            ("daemon", "crash") => {
                Self::signal(self.brokerd_pid(), libc::SIGKILL);
                for a in self.running.keys().cloned().collect::<Vec<_>>() {
                    self.finish(&a);
                }
            }
            ("daemon+cli", "crash") => {
                // Stopped first, the CLIs cannot react to the daemon's death.
                for a in self.running.values() {
                    Self::signal(a.cli.id(), libc::SIGSTOP);
                }
                Self::signal(self.brokerd_pid(), libc::SIGKILL);
                for (_, mut a) in std::mem::take(&mut self.running) {
                    let _ = a.cli.kill();
                    let _ = a.cli.wait();
                    // No result: the scheduler's lease lapses.
                }
            }
            _ => panic!("no real action for {ev}"),
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // End every workload, the orphans of a build without ADR-063 too.
        for a in ["a1", "a2"] {
            let _ = std::fs::write(self.ws.join(format!("exit-{a}")), b"");
        }
        for (_, mut a) in std::mem::take(&mut self.running) {
            Self::signal(a.cli.id(), libc::SIGTERM);
            let _ = a.cli.wait();
        }
    }
}

fn config() -> String {
    std::env::var("CHRONOS_CONFIG").unwrap_or_else(|_| format!("{}-fixed", platform()))
}

fn prediction(scenario: &str) -> (Value, Value) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("chronos").join(format!("{scenario}.json"));
    let p: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(p["schema"], "chronos-sandbox-prediction/1");
    assert_eq!(p["replayable"], true);
    let config = config();
    let expected = p["predictions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["config"] == config.as_str())
        .unwrap_or_else(|| panic!("no prediction for {config}"))["prediction"]
        .clone();
    (p, expected)
}

fn replay(scenario: &str) -> Lab {
    let (p, expected) = prediction(scenario);
    let events: Vec<String> =
        p["events"].as_array().unwrap().iter().map(|e| e["event"].as_str().unwrap().into()).collect();
    let ticks = events.iter().filter(|e| *e == "tick").count();
    let mut lab = Lab::new(ticks > 0, events.len() - ticks);
    for ev in &events {
        lab.event(ev);
        lab.observe();
    }
    let live_at_end = lab.live().len();
    let observed = json!({
        "results": lab.results.iter().map(|(a, o)| json!({"attempt": a, "outcome": o})).collect::<Vec<_>>(),
        "ran_after_result": lab.ran_after_result,
        "max_live_processes": lab.max_live,
        "live_processes_at_end": live_at_end,
    });
    eprintln!("{scenario}: observed {observed}; overclaimed {:?}", lab.overclaimed);
    // The fixed build never overclaims; a pin run records it instead.
    if config().ends_with("-fixed") {
        assert!(lab.overclaimed.is_empty(), "{scenario}: {:?}", lab.overclaimed);
    }
    // Every attempt's outcome, in order.
    assert_eq!(observed["results"], expected["results"], "{scenario}: outcomes differ from the model");
    assert_eq!(observed["ran_after_result"], expected["ran_after_result"], "{scenario}");
    assert_eq!(observed["live_processes_at_end"], expected["live_processes_at_end"], "{scenario}");
    // Sampling can miss a short overlap, never invent one.
    let (seen, predicted) = (lab.max_live as i64, expected["max_live_processes"].as_i64().unwrap());
    assert!(seen <= predicted, "{scenario}: {seen} workload processes at once; the model allows {predicted}");
    lab.h.verify_audit().unwrap();
    lab
}

/// ADR-069 (Linux): the daemon that started after the crash removed the
/// placeholders the crashed one left, so once the next attempt ends no
/// placeholder is left in the workspace. Without the sweep the next daemon
/// takes a leftover for an ordinary path and never removes it.
fn no_placeholder_left_after(mut lab: Lab, attempt: &str) {
    std::fs::write(lab.ws.join(format!("exit-{attempt}")), b"").unwrap();
    lab.finish(attempt);
    if cfg!(target_os = "linux") {
        let mcp = lab.ws.join(".mcp.json");
        let deadline = Instant::now() + Duration::from_secs(10);
        while mcp.exists() {
            assert!(Instant::now() < deadline, "a placeholder was left: {}", mcp.display());
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// F1 (the model's L3): the daemon killed while an attempt runs. The CLI
/// sweeps before it reports, so nothing runs on after the result, and the
/// message says what the sweep found.
#[test]
fn chronos_daemon_crash_while_running() {
    replay("daemon-crash-while-running");
}

#[test]
fn chronos_daemon_crash_restart_next_attempt() {
    no_placeholder_left_after(replay("daemon-crash-restart-next-attempt"), "a2");
}

/// The model's L4: the daemon and its CLI killed together leave an orphan
/// on macOS until the next daemon starts and sweeps it, before it launches
/// the next attempt.
#[test]
fn chronos_daemon_and_cli_crash_then_next_attempt() {
    no_placeholder_left_after(replay("daemon-and-cli-crash-then-next-attempt"), "a2");
}

#[test]
fn chronos_revoke_attempt_while_running() {
    replay("revoke-attempt-while-running");
}

#[test]
fn chronos_revoke_workload_before_start() {
    replay("revoke-workload-before-start");
}

/// The model's H1, a documented limit: a revocation expires, and a stale
/// lease retrying the attempt after that runs.
#[test]
fn chronos_revocation_expires_then_stale_retry() {
    replay("revocation-expires-then-stale-retry");
}

#[test]
fn chronos_stop_running_attempt() {
    replay("stop-running-attempt");
}

#[test]
fn chronos_deadline_while_running() {
    replay("deadline-while-running");
}
