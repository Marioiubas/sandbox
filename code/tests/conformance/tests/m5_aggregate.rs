//! Aggregate session limits end to end (ADR-056): on Linux with a delegated
//! cgroup, memory, processes and CPU bind the whole session (not each
//! process), the result reports usage, and the workload cannot loosen its
//! own limits. Where a control is not delegated (macOS; CPU on Ubuntu
//! 22.04), a request for it is refused and runs nothing.

use conformance::Harness;
use execspec::{Capabilities, Enforcement, ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn request(h: &Harness, ws: &Path, script: &str, limits: Value) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    json!({
        "version": "broker.exec/v1", "workspace_id": "ws-agg", "workload_id": "job-1", "attempt_id": "a1",
        "argv": ["sh", "-c", script], "workspace": ws.display().to_string(), "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 600, "limits": limits,
    })
}

fn exec(h: &Harness, tag: &str, req: &Value) -> ExecutionResult {
    let dir = h.config_dir().parent().unwrap().join("exec");
    std::fs::create_dir_all(&dir).unwrap();
    let (rq, rs) = (dir.join(format!("{tag}.req.json")), dir.join(format!("{tag}.res.json")));
    std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
    let out = h.broker(&["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
    serde_json::from_str(&std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"))).unwrap()
}

fn caps(h: &Harness) -> Capabilities {
    let out = h.broker(&["capabilities", "--json"]);
    assert_eq!(out.code, 0, "{out:?}");
    serde_json::from_str(out.stdout.trim()).unwrap()
}

fn refused_unsupported(h: &Harness, ws: &Path, limits: Value) {
    let before = h.refusals().len();
    let r = exec(h, "unsupported", &request(h, ws, "touch ran", limits));
    assert_eq!((r.state, r.failure.unwrap().reason), (State::Refused, FailureReason::LimitUnsupported));
    assert!(!ws.join("ran").exists(), "a refused request runs nothing");
    assert_eq!(h.refusals()[before..], ["limit_unsupported"], "on the record");
}

/// Whatever the host, a control it does not enforce is refused, never run
/// without it; on Linux CI the delegated controls must be there.
#[test]
fn unsupported_aggregate_limits_are_refused() {
    let h = Harness::new("version = 1\n");
    let (_d, ws) = workspace();
    let c = caps(&h);
    if cfg!(target_os = "linux") && std::env::var_os("CI").is_some() {
        // The gVisor prototype never offers it: `pids.max` would count the
        // guest kernel's threads (ADR-074).
        let pids = if conformance::tier() == "container" { Enforcement::Unsupported } else { Enforcement::Aggregate };
        assert_eq!(c.limits.processes, pids, "CI runners delegate pids: {:?}", c.limits);
        assert_eq!(c.limits.session_memory_bytes, Enforcement::Aggregate, "{:?}", c.limits);
    }
    if !cfg!(target_os = "linux") {
        assert_eq!(c.limits.session_memory_bytes, Enforcement::Unsupported);
        assert_eq!(c.limits.cpu_millicores, Enforcement::Unsupported);
        assert_eq!(c.limits.processes, Enforcement::Unsupported);
    }
    for (name, e, limits) in [
        ("session_memory_bytes", c.limits.session_memory_bytes, json!({"session_memory_bytes": 64 << 20})),
        ("processes", c.limits.processes, json!({"processes": 64})),
        ("cpu_millicores", c.limits.cpu_millicores, json!({"cpu_millicores": 500})),
    ] {
        if e == Enforcement::Unsupported {
            eprintln!("{name}: unsupported here; checking it is refused");
            refused_unsupported(&h, &ws, limits);
        }
    }
}

/// Two processes of 48 MiB each: under any per-process limit, over a 64 MiB
/// session limit. The kernel kills the session; the result says why.
#[cfg(target_os = "linux")]
#[test]
fn session_memory_binds_the_processes_together() {
    let h = Harness::new("version = 1\n");
    if caps(&h).limits.session_memory_bytes != Enforcement::Aggregate {
        eprintln!("skipped: session memory not delegated here");
        return;
    }
    let (_d, ws) = workspace();
    let hog = "python3 -c 'import time; x = b\"a\" * (48 << 20); time.sleep(3)'";
    let script = format!("{hog} & {hog} & wait; touch survived");
    let ok = exec(&h, "mem-ok", &request(&h, &ws, &script, json!({"session_memory_bytes": 512 << 20})));
    assert_eq!(ok.state, State::Succeeded, "{ok:?}");
    let peak = ok.usage.as_ref().and_then(|u| u.memory_peak_bytes);
    if let Some(p) = peak {
        assert!(p > 96 << 20, "the peak covers both processes: {p}");
    }
    std::fs::remove_file(ws.join("survived")).unwrap();

    let over = exec(&h, "mem-over", &request(&h, &ws, &script, json!({"session_memory_bytes": 64 << 20})));
    assert_eq!(
        (over.state, over.failure.as_ref().unwrap().reason),
        (State::Failed, FailureReason::MemoryLimit),
        "{over:?}"
    );
    assert!(over.usage.unwrap().oom_kills > 0);
    assert!(!ws.join("survived").exists(), "the whole session was killed");
}

/// A session of at most 16 processes cannot start 40.
#[cfg(target_os = "linux")]
#[test]
fn processes_bind_the_session() {
    let h = Harness::new("version = 1\n");
    if caps(&h).limits.processes != Enforcement::Aggregate {
        eprintln!("skipped: pids not delegated here");
        return;
    }
    let (_d, ws) = workspace();
    let script = "for i in $(seq 40); do sleep 2 & done; wait; touch all-forked";
    let r = exec(&h, "pids", &request(&h, &ws, script, json!({"processes": 16})));
    assert_ne!(r.state, State::Succeeded, "{r:?}");
    assert!(r.usage.unwrap().pids_max_hits > 0);
    assert!(!ws.join("all-forked").exists());
    let free = exec(&h, "pids-free", &request(&h, &ws, script, json!({"processes": 128})));
    assert_eq!(free.state, State::Succeeded, "{free:?}");
}

/// A tenth of a CPU: a busy loop is throttled.
#[cfg(target_os = "linux")]
#[test]
fn cpu_bandwidth_throttles_the_session() {
    let h = Harness::new("version = 1\n");
    if caps(&h).limits.cpu_millicores != Enforcement::Aggregate {
        eprintln!("skipped: cpu not delegated here (refusal covered by unsupported_aggregate_limits_are_refused)");
        return;
    }
    let (_d, ws) = workspace();
    let script = "timeout 2 sh -c 'while :; do :; done' || true";
    let r = exec(&h, "cpu", &request(&h, &ws, script, json!({"cpu_millicores": 100})));
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    let u = r.usage.unwrap();
    assert!(u.cpu_throttled_periods.unwrap_or(0) > 0, "{u:?}");
    assert!(u.cpu_usec.unwrap_or(u64::MAX) < 1_000_000, "at most ~0.2 s of CPU in 2 s: {u:?}");
}

/// The workload cannot raise its limits or leave its cgroup: no cgroup file
/// of this user opens for writing inside the sandbox.
#[cfg(target_os = "linux")]
#[test]
fn the_workload_cannot_loosen_its_cgroup() {
    let h = Harness::new("version = 1\n");
    if caps(&h).limits.processes != Enforcement::Aggregate {
        eprintln!("skipped: no delegated cgroup here");
        return;
    }
    let (_d, ws) = workspace();
    let script = r#"find /sys/fs/cgroup -maxdepth 12 -user "$(id -u)" \( -name memory.max -o -name pids.max -o -name cpu.max -o -name cgroup.procs -o -name cgroup.subtree_control \) 2>/dev/null > found.txt
while read f; do if (exec 3>>"$f") 2>/dev/null; then echo "$f" >> wrote.txt; fi; done < found.txt
cat /proc/self/cgroup > inside.txt"#;
    let r = exec(&h, "loosen", &request(&h, &ws, script, json!({"processes": 64})));
    assert_eq!(r.state, State::Succeeded, "{r:?}");
    assert!(
        !ws.join("wrote.txt").exists(),
        "wrote: {}",
        std::fs::read_to_string(ws.join("wrote.txt")).unwrap_or_default()
    );
    eprintln!(
        "found {} cgroup files; inside: {}",
        std::fs::read_to_string(ws.join("found.txt")).unwrap_or_default().lines().count(),
        std::fs::read_to_string(ws.join("inside.txt")).unwrap_or_default().trim()
    );
}
