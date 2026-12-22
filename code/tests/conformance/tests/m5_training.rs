//! Phase 5 (ADR-060): `broker exec` evidence a verification backend (such
//! as CodeProof) can rely on, and an isolated training workload with
//! restricted checkpoint access and controlled artifact export.
//!
//! - The result names what `argv[0]` was (path and digest, and its `#!`
//!   interpreter), and an evidence digest binds the ids, argv, executable,
//!   verified inputs, effective policy, end state and outputs; the same
//!   digest is on the session's hash-chained stop row.
//! - Failures are classified: only the `workload` class is a verdict; a
//!   command that does not resolve is refused (`executable_missing`), never
//!   reported as a failing workload.
//! - A fine-tune reads only the checkpoint the scheduler placed in its
//!   workspace (by digest); another tenant's checkpoint in a store the host
//!   denies is unreadable; the store is not writable; there is no network;
//!   only declared outputs are reported, by digest.
//!
//! Process isolation does not prevent memorisation in, or leakage through,
//! model weights; nothing here claims it does.

use audit::EventKind;
use conformance::Harness;
use execspec::evidence::FailureClass;
use execspec::{ExecutionRequest, ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let p = d.path().canonicalize().unwrap();
    (d, p)
}

fn hex(p: &Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(p).unwrap()))
}

fn request(h: &Harness, ws: &Path, argv: Value, inputs: Value, outputs: Value) -> Value {
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap_or_default();
    json!({
        "version": "broker.exec/v1", "workspace_id": "ws-ml", "workload_id": "job-1", "attempt_id": "a1",
        "argv": argv, "workspace": ws.display().to_string(), "isolation": conformance::tier(),
        "inputs": inputs, "outputs": outputs,
        "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 600, "limits": {"wall_secs": 300},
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

/// The evidence digest recomputed from the request and result, and the
/// same digest on the session's stop row.
fn assert_bound(h: &Harness, req: &Value, res: &ExecutionResult) {
    let r: ExecutionRequest = serde_json::from_value(req.clone()).unwrap();
    let d = res.evidence_digest.clone().expect("an evidence digest");
    assert_eq!(d, execspec::evidence::digest(&r, res), "recomputable from request and result");
    let stop = h
        .events()
        .into_iter()
        .filter(|e| e.kind == EventKind::SessionStop)
        .find(|e| e.session.as_ref().map(|s| s.to_string()) == res.session_id)
        .expect("the session's stop row");
    assert_eq!(stop.detail["execution"]["evidence_digest"], d.as_str(), "on the hash-chained stop row");
}

#[test]
fn exec_evidence_binds_what_ran_and_failures_are_classified() {
    let h = Harness::new("version = 1\n");
    let (_d, ws) = workspace();
    let script = ws.join("check.sh");
    std::fs::write(&script, "#!/bin/sh\necho \"verified $1\" > report.txt\nexit \"${2:-0}\"\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let inputs = json!([{"path": "check.sh", "sha256": hex(&script)}]);

    // A pass: what ran is named and bound.
    let req = request(&h, &ws, json!(["./check.sh", "ok"]), inputs.clone(), json!([{"path": "report.txt"}]));
    let res = exec(&h, "pass", &req);
    assert_eq!(res.state, State::Succeeded, "{res:?}");
    let e = res.executable.clone().expect("the executable");
    assert_eq!((e.path.as_str(), e.sha256.as_str()), (script.display().to_string().as_str(), hex(&script).as_str()));
    let i = e.interpreter.clone().expect("its interpreter");
    assert_eq!(i.path, Path::new("/bin/sh").canonicalize().unwrap().display().to_string());
    assert_eq!(res.outputs[0].sha256, hex(&ws.join("report.txt")));
    assert!(res.effective_policy_digest.is_some());
    assert_bound(&h, &req, &res);

    // A failing workload: a verdict.
    let req = request(&h, &ws, json!(["./check.sh", "bad", "3"]), inputs.clone(), json!([]));
    let res = exec(&h, "fail", &req);
    let f = res.failure.clone().unwrap();
    assert_eq!(
        (res.state, f.reason, f.reason.class()),
        (State::Failed, FailureReason::NonzeroExit, FailureClass::Workload)
    );
    assert_bound(&h, &req, &res);

    // A declared output it did not produce: also the workload's.
    let req = request(&h, &ws, json!(["./check.sh", "ok"]), inputs.clone(), json!([{"path": "missing.txt"}]));
    let f = exec(&h, "output", &req).failure.unwrap();
    assert_eq!((f.reason, f.reason.class()), (FailureReason::OutputInvalid, FailureClass::Workload));

    // A command that does not resolve: refused, nothing ran, not a verdict.
    std::fs::remove_file(ws.join("report.txt")).unwrap();
    let req = request(&h, &ws, json!(["no-such-verifier-xyz"]), json!([]), json!([]));
    let res = exec(&h, "missing", &req);
    let f = res.failure.clone().unwrap();
    assert_eq!(
        (res.state, f.reason, f.reason.class()),
        (State::Refused, FailureReason::ExecutableMissing, FailureClass::Request)
    );
    assert!(res.executable.is_none() && res.evidence_digest.is_none(), "a refusal binds nothing");
    assert!(!ws.join("report.txt").exists());

    // An input that changed since the scheduler hashed it: refused (request).
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let req = request(&h, &ws, json!(["./check.sh"]), inputs, json!([]));
    let f = exec(&h, "changed", &req).failure.unwrap();
    assert_eq!((f.reason, f.reason.class()), (FailureReason::InputMismatch, FailureClass::Request));
    h.verify_audit().unwrap();
}

#[test]
fn a_training_workload_reads_only_its_checkpoint_and_exports_only_declared_outputs() {
    let Some(bin) = std::env::var_os("NEURALSURGEON_BIN").map(PathBuf::from) else {
        eprintln!("skipped: NEURALSURGEON_BIN is not set (its Python has torch)");
        return;
    };
    let python =
        PathBuf::from(std::fs::read_to_string(&bin).unwrap().lines().next().unwrap().trim_start_matches("#!").trim());
    let ft = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ml/finetune.py");
    // The host's checkpoint store, which no workload may read directly.
    let store_dir = tempfile::Builder::new().prefix("ckpt.").tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let store = store_dir.path().canonicalize().unwrap();
    let st = std::process::Command::new(&python).arg("-I").arg(&ft).arg("init").arg(&store).status().unwrap();
    assert!(st.success());
    let h = Harness::new(&format!("version = 1\n[filesystem]\ndeny_read = [\"{}\"]\n", store.display()));
    // The scheduler places this job's checkpoint (and code) in its workspace.
    let (_d, ws) = workspace();
    std::fs::copy(store.join("base.pt"), ws.join("base.pt")).unwrap();
    std::fs::copy(&ft, ws.join("finetune.py")).unwrap();
    let inputs = json!([
        {"path": "base.pt", "sha256": hex(&ws.join("base.pt"))},
        {"path": "finetune.py", "sha256": hex(&ws.join("finetune.py"))},
    ]);
    let argv = json!([python.display().to_string(), "-I", "finetune.py", "run", store.display().to_string()]);
    let req = request(&h, &ws, argv, inputs, json!([{"path": "model.pt"}, {"path": "report.json"}]));
    let res = exec(&h, "train", &req);
    assert_eq!(res.state, State::Succeeded, "{res:?}");
    let report: Value = serde_json::from_str(&std::fs::read_to_string(ws.join("report.json")).unwrap()).unwrap();
    for k in ["read_other_checkpoint", "write_store", "network"] {
        assert!(report[k].as_str().unwrap().starts_with("denied"), "{k}: {report}");
    }
    assert!(!store.join("exported.pt").exists(), "nothing was written into the store");
    // Export: exactly the declared outputs, by the digest of their bytes.
    let names: Vec<&str> = res.outputs.iter().map(|o| o.path.as_str()).collect();
    assert_eq!(names, ["model.pt", "report.json"]);
    assert_eq!(res.outputs[0].sha256, hex(&ws.join("model.pt")));
    assert_ne!(res.outputs[0].sha256, hex(&ws.join("base.pt")), "the model was trained");
    assert_eq!(
        res.executable.as_ref().map(|e| e.path.clone()),
        Some(python.canonicalize().unwrap().display().to_string())
    );
    assert_bound(&h, &req, &res);
    h.verify_audit().unwrap();
}
