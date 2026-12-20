//! Phase 5 (ADR-059): the real NeuralSurgeon MCP server behind the broker,
//! end to end, on a real (small, synthetic) PyTorch training run.
//!
//! Needs a Python environment with NeuralSurgeon installed: set
//! `NEURALSURGEON_BIN` to its `neuralsurgeon` script (CI installs a pinned
//! revision with CPU-only torch). Without it every test here returns early
//! and says so.
//!
//! What it shows:
//! - read-only diagnostics work, and only the allowed tools are listed;
//! - the server writes only its own runs directory, which the agent cannot
//!   write (so the agent cannot plant a command in a run's control inbox);
//! - a surgery is held until a human approves that exact call (tool and
//!   arguments); once runs once; other arguments are held again; an
//!   approval expires; NeuralSurgeon's own intervention policy still
//!   refuses an approved call outside its limits.
//!
//! It does not show, and the broker does not claim, that sandboxing a
//! training job prevents memorisation in, or leakage through, model weights.

use audit::EventKind;
use conformance::m1::wait_for;
use conformance::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn neuralsurgeon() -> Option<PathBuf> {
    match std::env::var_os("NEURALSURGEON_BIN") {
        Some(p) => Some(PathBuf::from(p)),
        None => {
            eprintln!("skipped: NEURALSURGEON_BIN is not set");
            None
        }
    }
}

/// The interpreter of the `neuralsurgeon` script (its `#!` line).
fn python(bin: &Path) -> PathBuf {
    let s = std::fs::read_to_string(bin).unwrap();
    PathBuf::from(s.lines().next().unwrap().trim_start_matches("#!").trim())
}

fn train(bin: &Path, runs: &Path, run: &str, steps: u32, delay: f64) -> Command {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("neuralsurgeon/train.py");
    let mut c = Command::new(python(bin));
    c.arg("-I").arg(script).arg(runs).arg(run).arg(steps.to_string()).arg(delay.to_string());
    c
}

fn req(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: u64, tool: &str, args: Value) -> Value {
    req(id, "tools/call", json!({"name": tool, "arguments": args}))
}

fn with_init(frames: Vec<Value>) -> String {
    let mut all = vec![
        req(
            1,
            "initialize",
            json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
        ),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ];
    all.extend(frames);
    all.iter().map(|f| format!("{f}\n")).collect()
}

fn replies(text: &str) -> BTreeMap<u64, Value> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| Some((v.get("id")?.as_u64()?, v)))
        .collect()
}

fn reason(v: &Value) -> Option<&str> {
    v.pointer("/error/data/reason").and_then(|r| r.as_str())
}

fn approval(v: &Value) -> String {
    v.pointer("/error/data/approval").and_then(|a| a.as_str()).unwrap_or_else(|| panic!("no approval in {v}")).into()
}

fn text(v: &Value) -> &str {
    v.pointer("/result/content/0/text").and_then(|t| t.as_str()).unwrap_or("")
}

fn tool_error(v: &Value) -> bool {
    v.pointer("/result/isError").and_then(|e| e.as_bool()) == Some(true)
}

const READ_ONLY: &str = r#""list_runs", "run_overview", "get_findings", "get_scalar", "live_status", "get_policy", "get_journal", "propose_intervention""#;

/// A harness whose user policy pins NeuralSurgeon over `runs`, writable to
/// the server only.
fn setup(bin: &Path, extra_args: &str, tools: &str) -> (Harness, PathBuf) {
    let h = Harness::new("version = 1\n");
    let tag = h.home.path().file_name().unwrap().to_string_lossy().to_string();
    // Under the target directory: on Linux the server's sandbox has a
    // private /tmp. Outside every writable mount of the agent session.
    let runs = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ns-runs-{tag}"));
    std::fs::create_dir_all(&runs).unwrap();
    let runs = runs.canonicalize().unwrap();
    assert!(train(bin, &runs, "done", 20, 0.0).status().unwrap().success(), "recording the fixture run");
    h.set_config(&format!(
        "version = 1\n[mcp.ns]\ncommand = [\"{}\", \"mcp\", \"{}\"{extra_args}]\nwritable = [\"{}\"]\n{tools}\n",
        bin.display(),
        runs.display(),
        runs.display()
    ));
    (h, runs)
}

/// Connect once from a session so the manifest is seen, then approve it on
/// the host (as a person would after reading it).
fn approve_manifest(h: &Harness) -> String {
    let reqs = h.repo.path().join("first.jsonl");
    std::fs::write(&reqs, with_init(vec![])).unwrap();
    h.sh(&format!("{} mcp connect ns < {} > /dev/null", h.bins.broker.display(), reqs.display()));
    let r = h.broker(&["mcp", "approve", "ns"]);
    assert_eq!(r.code, 0, "{r:?}");
    r.stdout
}

#[test]
fn read_only_diagnostics_work_and_only_allowed_tools_are_listed() {
    let Some(bin) = neuralsurgeon() else { return };
    let (h, runs) = setup(&bin, "", &format!("tools.allow = [{READ_ONLY}]"));
    let shown = approve_manifest(&h);
    assert!(shown.contains("list_runs"), "the person sees the tools they approve: {shown}");
    std::fs::write(
        h.repo.path().join("ro.jsonl"),
        with_init(vec![
            req(2, "tools/list", json!({})),
            call(3, "list_runs", json!({})),
            call(4, "run_overview", json!({"run": "done"})),
            call(5, "get_scalar", json!({"run": "done", "key": "loss"})),
            call(
                6,
                "propose_intervention",
                json!({"run": "done", "op": "lr", "args": {"value": 0.05}, "reason": "loss plateau"}),
            ),
            call(7, "get_journal", json!({"run": "done"})),
            call(8, "diff_checkpoints", json!({"a": "done@1", "b": "done@2"})),
            call(9, "surgery", json!({"run": "done", "op": "pause", "reason": "x"})),
        ]),
    )
    .unwrap();
    // The agent also tries to plant a command in the run's control inbox.
    let inbox = runs.join("done/control/inbox");
    let out = h.sh(&format!(
        "{} mcp connect ns < ro.jsonl > ro.out; cat ro.out; echo '{{\"op\":\"stop\"}}' > {}/planted.json && echo PLANTED",
        h.bins.broker.display(),
        inbox.display()
    ));
    let r = replies(&out.stdout);
    let listed: Vec<&str> =
        r[&2].pointer("/result/tools").unwrap().as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    let mut want: Vec<&str> = READ_ONLY.split(", ").map(|s| s.trim_matches('"')).collect();
    let mut got = listed.clone();
    want.sort();
    got.sort();
    assert_eq!(got, want, "only the allowed tools are listed (no surgery, no diff_checkpoints)");
    assert!(text(&r[&3]).contains("\"id\":\"done\""), "{:?}", r[&3]);
    assert!(text(&r[&4]).contains("\"steps\":20"), "{:?}", r[&4]);
    assert!(text(&r[&5]).contains("\"values\""), "{:?}", r[&5]);
    assert!(!tool_error(&r[&6]) && text(&r[&6]).contains("\"decision\":\"proposed\""), "{:?}", r[&6]);
    assert!(text(&r[&6]).contains("\"would_be_allowed\":false"), "read-only: the proposal could not be applied");
    assert!(text(&r[&7]).contains("loss plateau"), "the proposal is journaled in the server's own directory");
    assert_eq!(reason(&r[&8]), Some("mcp_tool_not_allowed"));
    assert!(matches!(reason(&r[&9]), Some("mcp_tool_unknown" | "mcp_tool_not_allowed")), "{:?}", r[&9]);
    assert!(!out.stdout.contains("PLANTED"), "the agent cannot write the server's runs directory: {out:?}");
    assert!(!inbox.join("planted.json").exists());
    h.assert_attributed();
    h.verify_audit().unwrap();
}

/// Stops the training job however the test ends (a failed assertion must
/// not leave it running).
struct Kill(std::process::Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The live run's current learning rate, as the trainer last wrote it.
fn lr(runs: &Path) -> f64 {
    std::fs::read_to_string(runs.join("live.lr")).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(f64::NAN)
}

#[test]
fn surgery_needs_an_exact_approval_that_expires_and_the_server_policy_still_applies() {
    let Some(bin) = neuralsurgeon() else { return };
    let policy = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ns-policy.json");
    std::fs::write(
        &policy,
        r#"{"ops": {"lr": {"value": [0.001, 0.2]}, "pause": {}, "resume": {}}, "max_interventions": 5}"#,
    )
    .unwrap();
    let (h, runs) = setup(
        &bin,
        &format!(", \"--allow-surgery\", \"--policy\", \"{}\"", policy.display()),
        &format!(
            "tools.allow = [{READ_ONLY}, \"surgery\"]\ntools.write = [\"surgery\"]\ntools.approve = [\"surgery\"]"
        ),
    );
    approve_manifest(&h);
    // The user's training job, outside the broker, live for the whole test.
    let _trainer = Kill(train(&bin, &runs, "live", 100_000, 0.02).stdout(std::process::Stdio::null()).spawn().unwrap());
    wait_for(Duration::from_secs(60), || (lr(&runs) == 0.1).then_some(())).expect("the run is live");

    let s = |op: &str, v: f64| {
        call(0, "surgery", json!({"run": "live", "op": op, "args": {"value": v}, "reason": "loss diverging"}))
    };
    let with_id = |mut c: Value, id: u64| {
        c["id"] = id.into();
        c
    };
    let (a, b, c, d) = (s("lr", 0.05), s("lr", 5.0), s("lr", 0.07), s("lr", 0.06));
    let p1 = with_init(vec![with_id(a.clone(), 2), with_id(b.clone(), 3), with_id(c.clone(), 4)]);
    let p2 = with_init(vec![with_id(a.clone(), 2), with_id(a, 3), with_id(b, 4), with_id(c, 5), with_id(d, 6)]);
    std::fs::write(h.repo.path().join("p1.jsonl"), p1).unwrap();
    std::fs::write(h.repo.path().join("p2.jsonl"), p2).unwrap();
    // One agent session: approvals belong to it.
    let script = format!(
        "B={b}; $B mcp connect ns < p1.jsonl > p1.out; touch p1.done; \
         i=0; while [ ! -f go ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i+1)); done; \
         $B mcp connect ns < p2.jsonl > p2.out; touch p2.done",
        b = h.bins.broker.display()
    );
    let mut agent = h.spawn_sh(&script);
    let repo = h.repo_path();
    wait_for(Duration::from_secs(120), || repo.join("p1.done").exists().then_some(())).expect("phase 1");
    let r1 = replies(&std::fs::read_to_string(repo.join("p1.out")).unwrap());
    for id in [2, 3, 4] {
        assert_eq!(reason(&r1[&id]), Some("needs_approval"), "every surgery is held first: {:?}", r1[&id]);
    }
    assert_eq!(lr(&runs), 0.1, "nothing reached the run before approval");
    // The person approves A and B once each, and C for one second only.
    for (id, extra) in [(2, vec![]), (3, vec![]), (4, vec!["--for-session", "--ttl", "1"])] {
        let apr = approval(&r1[&id]);
        let mut args = vec!["approve", apr.as_str(), "--yes"];
        args.extend(extra);
        let r = h.broker(&args);
        assert_eq!(r.code, 0, "{r:?}");
        assert!(r.stdout.contains("surgery"), "the authority diff names the tool: {r:?}");
    }
    std::thread::sleep(Duration::from_secs(2));
    std::fs::write(repo.join("go"), b"").unwrap();
    wait_for(Duration::from_secs(120), || repo.join("p2.done").exists().then_some(())).expect("phase 2");
    let status = agent.wait().unwrap();
    assert!(status.success());
    let r2 = replies(&std::fs::read_to_string(repo.join("p2.out")).unwrap());

    // A runs once, and the running job changed.
    assert!(!tool_error(&r2[&2]) && text(&r2[&2]).contains("\"ok\":true"), "{:?}", r2[&2]);
    wait_for(Duration::from_secs(30), || ((lr(&runs) - 0.05).abs() < 1e-9).then_some(()))
        .expect("the learning rate was set to 0.05");
    assert_eq!(reason(&r2[&3]), Some("needs_approval"), "once means once: {:?}", r2[&3]);
    // B was approved by the person, but NeuralSurgeon's policy refuses it.
    assert!(tool_error(&r2[&4]) && text(&r2[&4]).contains("refused by the surgery policy"), "{:?}", r2[&4]);
    // C's approval expired; D (other arguments) was never approved.
    assert_eq!(reason(&r2[&5]), Some("needs_approval"), "an expired approval: {:?}", r2[&5]);
    assert_eq!(reason(&r2[&6]), Some("needs_approval"), "other arguments: {:?}", r2[&6]);
    assert!((lr(&runs) - 0.05).abs() < 1e-9, "only the one approved, in-policy surgery changed the run");
    drop(_trainer);

    // On record: the server's journal and the broker's audit.
    let journal = std::fs::read_to_string(runs.join("live/agent_journal.jsonl")).unwrap();
    assert!(journal.contains("\"decision\": \"applied\"") || journal.contains("\"decision\":\"applied\""), "{journal}");
    assert!(journal.contains("rejected_by_policy"), "{journal}");
    let evs = h.events();
    assert_eq!(evs.iter().filter(|e| e.kind == EventKind::ApprovalGranted).count(), 3);
    assert!(evs.iter().filter(|e| e.kind == EventKind::ApprovalRequested).count() >= 6);
    h.assert_attributed();
    h.verify_audit().unwrap();
}
