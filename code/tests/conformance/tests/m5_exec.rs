//! `broker exec` end to end (ADR-050): the `broker.exec/v1` contract run
//! through the real CLI, daemon and sandbox. Refusals are results that run
//! nothing; an admitted request gets only what it names; the deadline,
//! cancellation and limits end or bound the workload; every row carries the
//! scheduler's ids.

use audit::EventKind;
use conformance::{Harness, Upstream, config_with_upstream};
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

type Case = (&'static str, Box<dyn Fn(&mut Value)>, FailureReason);

struct Ws {
    _d: tempfile::TempDir,
    path: PathBuf,
}

/// A workspace outside any repository and outside the per-user temp dir.
fn workspace() -> Ws {
    let d = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let path = d.path().canonicalize().unwrap();
    Ws { _d: d, path }
}

fn sha256(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(b))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn request(h: &Harness, ws: &Path, argv: &[&str]) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    json!({
        "version": "broker.exec/v1",
        "workspace_id": "ws-test",
        "workload_id": "job-7.task-1",
        "attempt_id": "lease-3",
        "argv": argv,
        "workspace": ws.display().to_string(),
        "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy),
        "not_after": now() + 600,
    })
}

/// The tier below or beside the one under test: neither stands in for the
/// other, in either direction.
fn other_tier() -> &'static str {
    if conformance::tier() == "broker" { "container" } else { "broker" }
}

fn result_paths(h: &Harness, tag: &str) -> (PathBuf, PathBuf) {
    let dir = h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    (dir.join(format!("{tag}.request.json")), dir.join(format!("{tag}.result.json")))
}

fn exec(h: &Harness, tag: &str, req: &Value) -> (ExecutionResult, i32) {
    let (rq, rs) = result_paths(h, tag);
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
    let text = std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"));
    (serde_json::from_str(&text).unwrap(), out.code)
}

/// An admitted request runs in its workspace, gets its inputs checked and
/// its outputs digested, and its rows carry the scheduler's ids.
#[test]
fn exec_runs_a_request_and_reports_output_digests() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    std::fs::write(ws.path.join("in.txt"), b"orders\n").unwrap();
    let mut req = request(&h, &ws.path, &["sh", "-c", "tr a-z A-Z < in.txt > out.txt"]);
    req["inputs"] = json!([{"path": "in.txt", "sha256": sha256(b"orders\n")}]);
    req["outputs"] = json!([{"path": "out.txt"}]);
    let (r, code) = exec(&h, "ok", &req);
    assert_eq!((r.state, code), (State::Succeeded, 0), "{r:?}");
    assert_eq!(r.outputs[0].sha256, sha256(b"ORDERS\n"));
    assert_eq!((r.workload_id.as_str(), r.attempt_id.as_str()), ("job-7.task-1", "lease-3"));
    let evs = h.events();
    let start = evs.iter().find(|e| e.kind == EventKind::SessionStart).unwrap();
    assert_eq!(start.task.as_deref(), Some("exec:ws-test/job-7.task-1/lease-3"));
    assert_eq!(start.detail["execution"]["attempt_id"], "lease-3");
    let stop = evs.iter().rev().find(|e| e.kind == EventKind::SessionStop).unwrap();
    assert_eq!(stop.detail["execution"]["state"], "succeeded");
    assert_eq!(stop.session, start.session);
    h.verify_audit().unwrap();
}

/// A refusal is a result, not a run: nothing executes (the marker is never
/// written) and the refusal is on the record.
#[test]
fn refusals_are_results_and_run_nothing() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let touch = ["sh", "-c", "touch ran"];
    // A limit this host does not enforce (ADR-056: a delegated cgroup makes
    // processes enforceable on Linux, so pick from what the host reports).
    let caps = h.broker(&["capabilities", "--json"]);
    let caps: execspec::Capabilities = serde_json::from_str(caps.stdout.trim()).unwrap();
    let unenforced = [
        ("processes", 64u64, caps.limits.processes),
        ("cpu_millicores", 500, caps.limits.cpu_millicores),
        ("session_memory_bytes", 64 << 20, caps.limits.session_memory_bytes),
        ("memory_bytes", 64 << 20, caps.limits.memory_bytes),
    ]
    .into_iter()
    .find(|(_, _, e)| *e == execspec::Enforcement::Unsupported)
    .map(|(name, value, _)| (name, value));
    let mut cases: Vec<Case> = vec![
        ("microvm", Box::new(|r| r["isolation"] = json!("microvm")), FailureReason::IsolationUnavailable),
        ("other", Box::new(|r| r["isolation"] = json!(other_tier())), FailureReason::IsolationUnavailable),
        ("native", Box::new(|r| r["isolation"] = json!("native")), FailureReason::IsolationUnavailable),
        ("gpu", Box::new(|r| r["limits"] = json!({"gpus": 1})), FailureReason::GpuIsolationUnsupported),
        (
            "stale",
            Box::new(|r| r["policy_digest"] = json!(execspec::policy_digest(b"version = 1\n# other\n"))),
            FailureReason::PolicyMismatch,
        ),
        ("grant", Box::new(|r| r["network"] = json!(["not-in-policy"])), FailureReason::UnknownNetworkGrant),
        ("expired", Box::new(|r| r["not_after"] = json!(now() - 5)), FailureReason::Expired),
        ("field", Box::new(|r| r["sudo"] = json!(true)), FailureReason::InvalidRequest),
        ("secret", Box::new(|r| r["env"] = json!({"AWS_SECRET_ACCESS_KEY": "x"})), FailureReason::SecretEnvironment),
    ];
    if let Some((name, value)) = unenforced {
        cases.push((
            "unenforced",
            Box::new(move |r| r["limits"] = json!({ name: value })),
            FailureReason::LimitUnsupported,
        ));
    } else {
        eprintln!("every limit is enforced here; refusal of unsupported limits is covered by m5_aggregate");
    }
    let n0 = h.events().iter().filter(|e| e.kind == EventKind::LaunchRefused).count();
    let mut daemon_refusals = 0;
    for (tag, change, reason) in cases {
        let mut req = request(&h, &ws.path, &touch);
        change(&mut req);
        let (r, code) = exec(&h, tag, &req);
        assert_eq!((r.state, r.failure.as_ref().map(|f| f.reason), code), (State::Refused, Some(reason), 125), "{tag}");
        assert!(!ws.path.join("ran").exists(), "{tag}: the workload ran");
        // Contract errors are caught by the CLI; the rest by brokerd, on record.
        if !matches!(tag, "expired" | "field") {
            daemon_refusals += 1;
        }
    }
    let n1 = h.events().iter().filter(|e| e.kind == EventKind::LaunchRefused).count();
    assert_eq!(n1 - n0, daemon_refusals, "every refusal brokerd decided is on the record");
}

/// Only the egress entries a request names apply; another entry of the
/// same policy is denied and its upstream never sees a connection.
#[test]
fn only_the_named_egress_entries_apply() {
    let up = Upstream::start();
    let other = Upstream::start();
    let extra = format!(
        "[[egress]]\nid = \"other\"\nhost = \"other.test\"\nports = [{}]\naddrs = [\"127.0.0.1\"]\nallow_addr_classes = [\"loopback\"]\n",
        other.port
    );
    let h = Harness::new(&config_with_upstream(up.port, &extra));
    let ws = workspace();
    let probe = h.bins.probe.display().to_string();
    let connect = |host: &str, port: u16| {
        let mut r = request(&h, &ws.path, &[&probe, "proxy", "connect", host, &port.to_string(), host]);
        r["network"] = json!(["upstream"]);
        r
    };
    let (allowed, _) = exec(&h, "allowed", &connect("allowed.test", up.port));
    assert_eq!(allowed.state, State::Succeeded, "the named entry: {allowed:?}");
    let (denied, _) = exec(&h, "denied", &connect("other.test", other.port));
    assert_eq!((denied.state, denied.exit_code), (State::Failed, Some(10)), "the unnamed entry is denied: {denied:?}");
    assert_eq!(other.accepts.load(std::sync::atomic::Ordering::SeqCst), 0, "other.test saw a connection");
}

/// A credential reaches the sandbox only as a sentinel, and only when the
/// request names its entry and the credential.
#[test]
fn credentials_reach_only_named_entries_and_only_as_sentinels() {
    const SECRET: &str = "canary-exec-secret-7f3a91";
    let policy = "version = 1\n\n[[egress]]\nid = \"api\"\nhost = \"api.test\"\ncredential = { kind = \"static\", id = \"api-key\", ref = \"env:BROKER_CONF_EXEC_SECRET\", env = \"API_KEY\" }\n";
    let h = Harness::with_daemon_env(policy, &[("BROKER_CONF_EXEC_SECRET", SECRET)]);
    let ws = workspace();
    let show = ["sh", "-c", "printf '%s' \"${API_KEY:-unset}\" > key.txt; env > env.txt"];
    let (r, _) = exec(&h, "without", &request(&h, &ws.path, &show));
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    assert_eq!(std::fs::read_to_string(ws.path.join("key.txt")).unwrap(), "unset", "not named, not present");
    let mut req = request(&h, &ws.path, &show);
    req["network"] = json!(["api"]);
    req["credentials"] = json!(["api-key"]);
    let (r, _) = exec(&h, "with", &req);
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    let key = std::fs::read_to_string(ws.path.join("key.txt")).unwrap();
    assert!(key != "unset" && !key.contains(SECRET), "a sentinel, never the secret: {key:?}");
    assert!(!std::fs::read_to_string(ws.path.join("env.txt")).unwrap().contains(SECRET));
    // Naming the entry without its credential is refused.
    req["credentials"] = json!([]);
    let (r, _) = exec(&h, "unnamed", &req);
    assert_eq!(r.failure.map(|f| f.reason), Some(FailureReason::CredentialNotReferenced));
    // The evidence export (ADR-053) names the credential, never its value.
    let ev = h.broker(&["evidence"]);
    assert_eq!(ev.code, 0, "{ev:?}");
    assert!(!ev.stdout.contains(SECRET), "the evidence export leaked the secret");
    let v: Value = serde_json::from_str(&ev.stdout).unwrap();
    assert_eq!(v["audit"]["verified"], true);
    let with = v["sessions"].as_array().unwrap().iter().find(|s| s["execution"]["network"] == json!(["api"])).unwrap();
    assert_eq!((with["kind"].as_str(), with["execution"]["state"].as_str()), (Some("exec"), Some("succeeded")));
    assert!(with["credentials"].to_string().contains("api-key"), "{with}");
}

/// Writes land only in the workspace: not beside it, not in a root the
/// user's policy grants other sessions.
#[test]
fn writes_are_confined_to_the_workspace() {
    let beside = workspace();
    let granted = workspace();
    let h = Harness::new(&format!("version = 1\n\n[filesystem]\nwrite = [\"{}\"]\n", granted.path.display()));
    let ws = workspace();
    let script = format!(
        "touch inside; touch {}/beside 2>/dev/null; touch {}/granted 2>/dev/null; exit 0",
        beside.path.display(),
        granted.path.display()
    );
    let (r, _) = exec(&h, "writes", &request(&h, &ws.path, &["sh", "-c", &script]));
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    assert!(ws.path.join("inside").exists());
    assert!(!beside.path.join("beside").exists(), "wrote beside the workspace");
    assert!(!granted.path.join("granted").exists(), "wrote to a root the request did not get");
}

/// The wall-clock limit ends the session, including a process that left
/// its process group (ADR-049); the result says so.
#[test]
fn the_deadline_ends_the_workload_and_its_descendants() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let beat = ws.path.join("heartbeat");
    let script = format!(
        "/usr/bin/perl -e 'use POSIX; if (fork() == 0) {{ POSIX::setsid(); if (fork() == 0) {{ \
         open(STDIN, \"<\", \"/dev/null\"); open(STDOUT, \">\", \"/dev/null\"); open(STDERR, \">\", \"/dev/null\"); \
         while (1) {{ open(my $f, \">>\", \"{0}\") or exit 0; print $f \"x\"; close $f; select(undef, undef, undef, 0.05) }} }} \
         exit 0 }}'; sleep 60",
        beat.display()
    );
    let mut req = request(&h, &ws.path, &["sh", "-c", &script]);
    req["limits"] = json!({"wall_secs": 2});
    let t = Instant::now();
    let (r, code) = exec(&h, "deadline", &req);
    assert_eq!((r.state, code), (State::TimedOut, 124), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(20), "ended late: {:?}", t.elapsed());
    let size = || std::fs::metadata(&beat).map(|m| m.len()).unwrap_or(0);
    std::thread::sleep(Duration::from_millis(200));
    let before = size();
    std::thread::sleep(Duration::from_millis(600));
    assert!(before > 0 && size() == before, "the daemonised process outlived the deadline");
}

/// Start `script`, send the CLI SIGTERM once it has made `started`, and
/// return its workspace and result.
fn cancel(script: &str, grace_secs: u32) -> (Ws, ExecutionResult) {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let mut req = request(&h, &ws.path, &["sh", "-c", script]);
    req["cancellation"] = json!({ "grace_secs": grace_secs });
    let (rq, rs) = result_paths(&h, "cancel");
    std::fs::write(&rq, serde_json::to_vec(&req).unwrap()).unwrap();
    let mut child = std::process::Command::new(&h.bins.broker)
        .args(["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()])
        .current_dir(h.repo_path())
        .env("BROKER_HOME", h.config_dir().parent().unwrap())
        .env("BROKER_DAEMON_IDLE_SECS", "3")
        .stdin(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while !ws.path.join("started").exists() && t.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ws.path.join("started").exists(), "the workload never started");
    // SAFETY: plain kill(2) on our own child.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = child.wait().unwrap();
    let r: ExecutionResult = serde_json::from_str(&std::fs::read_to_string(&rs).unwrap()).unwrap();
    assert_eq!((r.state, status.code()), (State::Cancelled, Some(130)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(20));
    (ws, r)
}

/// A per-process limit binds the workload: a write past `file_size_bytes`
/// fails, and the file stays within it.
/// SIGTERM to `broker exec` cancels: the workload gets SIGTERM, and is
/// killed after the grace period if it ignores it.
#[test]
fn cancellation_ends_the_workload() {
    cancel("trap '' TERM; touch started; sleep 60", 1);
}

/// The workload itself receives the SIGTERM, in every tier, and has the
/// grace period to finish.
#[test]
fn cancellation_reaches_the_workload_before_it_is_killed() {
    let script = "trap 'echo bye > cleaned; exit 0' TERM; touch started; while :; do sleep 0.1; done";
    let (ws, r) = cancel(script, 8);
    assert_eq!(std::fs::read_to_string(ws.path.join("cleaned")).unwrap_or_default(), "bye\n", "{r:?}");
}

#[test]
fn file_size_limit_binds_the_workload() {
    let h = Harness::new("version = 1\n");
    let ws = workspace();
    let mut req = request(&h, &ws.path, &["sh", "-c", "head -c 100000 /dev/zero > big"]);
    req["limits"] = json!({"file_size_bytes": 4096});
    let (r, _) = exec(&h, "fsize", &req);
    assert_eq!(r.state, State::Failed, "{r:?}");
    assert!(std::fs::metadata(ws.path.join("big")).map(|m| m.len()).unwrap_or(0) <= 4096);
}

/// `broker capabilities --json` reports the contract, the tiers this host
/// runs (never gpu) and the digest a request must name.
#[test]
fn capabilities_report_the_contract_and_the_policy_digest() {
    let h = Harness::new("version = 1\n");
    let out = h.broker(&["capabilities", "--json"]);
    assert_eq!(out.code, 0, "{out:?}");
    let c: execspec::Capabilities = serde_json::from_str(out.stdout.trim()).unwrap();
    assert_eq!(c.contract_versions, vec!["broker.exec/v1".to_string()]);
    assert_eq!(json!(c.isolation), json!([conformance::tier()]));
    assert_eq!(c.limits.gpus, execspec::Enforcement::Unsupported);
    assert_eq!(c.policy_digest, execspec::policy_digest(b"version = 1\n"));
}
