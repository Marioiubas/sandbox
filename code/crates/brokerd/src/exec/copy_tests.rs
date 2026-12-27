//! ADR-075, the daemon's side of a workspace copy. What the machine itself
//! does is tested where there is KVM (`eval/isolation`).

use super::tests::{fx, req};
use super::*;
use execspec::OutputSpec;
use execspec::workspace_copy::{CopyReport, WorkspaceCopy};

fn ending(dir: &Path, code: Option<i32>, ended_by: Option<State>) -> Ending {
    Ending {
        session_id: "s".into(),
        started_at: 1,
        code,
        signal: None,
        ended_by,
        revoked: false,
        superseded: false,
        copy: Some((CopyReport { files: 2, bytes: 9, withheld: 1 }, dir.to_path_buf())),
        ..Default::default()
    }
}

/// Outputs reach the workspace only when the attempt succeeded, and a build
/// that cannot bring them back says so instead of reporting the old file.
#[test]
fn only_a_succeeded_run_changes_the_workspace() {
    let f = fx("version = 1\n");
    let mut r = req(&f);
    r.outputs = vec![OutputSpec { path: "in.txt".into() }];
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("vm/out")).unwrap();
    std::fs::write(d.path().join("vm/out/0"), "new").unwrap();
    let have = || std::fs::read_to_string(f.ws.join("in.txt")).unwrap();
    for (code, by) in [
        (Some(3), None),
        (Some(0), Some(State::Cancelled)),
        (Some(0), Some(State::TimedOut)),
        (Some(0), Some(State::Expired)),
        (None, None),
    ] {
        let res = result(&r, &ending(d.path(), code, by), None, None);
        assert!(res.state != State::Succeeded && res.outputs.is_empty(), "{by:?}");
        assert_eq!(have(), "hello\n", "{by:?}: the workspace is as it was");
        assert_eq!(res.workspace_copy.unwrap().withheld, 1);
    }
    // No report from the guest is the broker's failure, not the workload's.
    let res = result(&r, &ending(d.path(), None, None), None, None);
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Error, FailureReason::BrokerUnavailable));

    let res = result(&r, &ending(d.path(), Some(0), None), None, None);
    if launcher::guest::publish(d.path(), &f.ws, &[]).is_ok() {
        assert_eq!((res.state, res.outputs[0].size, have().as_str()), (State::Succeeded, 3, "new"));
        std::fs::remove_file(d.path().join("vm/out/0")).unwrap();
        let res = result(&r, &ending(d.path(), Some(0), None), None, None);
        assert_eq!((res.state, res.failure.unwrap().reason), (State::Failed, FailureReason::OutputInvalid));
    } else {
        assert_eq!((res.state, res.failure.unwrap().reason), (State::Failed, FailureReason::OutputInvalid));
        assert_eq!(have(), "hello\n");
    }
}

/// The launcher gets a copy to make exactly for the tier that runs on one,
/// with the request's own bounds.
#[test]
fn a_copy_is_made_for_the_microvm_tier_only() {
    let f = fx("version = 1\n");
    let mut r = req(&f);
    r.network = vec![];
    assert_eq!(copy_in(&r), None);
    r.workspace_copy = Some(WorkspaceCopy { scratch_bytes: Some(32 << 20), max_bytes: Some(5) });
    assert_eq!(copy_in(&r), None, "the broker tier never runs on a copy");
    r.isolation = Isolation::Microvm;
    let c = copy_in(&r).unwrap();
    assert_eq!((c.max_bytes, c.scratch_bytes, c.inputs.len()), (5, 32 << 20, 1));

    // MCP servers run beside the agent, on the host: not offered here.
    let on = |r: &ExecutionRequest| admit_on(&f.dirs, r, &f.ws, now(), Some(Isolation::Microvm));
    assert!(on(&r).is_ok());
    r.mcp_servers = vec!["gh".into()];
    assert_eq!(on(&r).err().unwrap().reason, FailureReason::LaunchRefused);
}

/// ADR-085: a workspace that was replaced while the attempt ran gives no
/// output, also when the file is there to read.
#[test]
fn a_replaced_workspace_gives_no_output() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let (ws, other) = (root.join("ws"), root.join("other"));
    for p in [&ws, &other] {
        std::fs::create_dir(p).unwrap();
        std::fs::write(p.join("out"), p.display().to_string()).unwrap();
    }
    let req: ExecutionRequest = serde_json::from_value(serde_json::json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "w", "attempt_id": "t", "argv": ["true"],
        "workspace": ws, "isolation": "broker", "policy_digest": "sha256:0", "not_after": 1,
        "outputs": [{"path": "out"}]
    }))
    .unwrap();
    let end = Ending { code: Some(0), workspace: Some(ws.clone()), ..Default::default() };
    let r = result(&req, &end, None, None);
    assert_eq!((r.state, r.outputs.len()), (State::Succeeded, 1));
    std::fs::rename(&ws, root.join("away")).unwrap();
    std::os::unix::fs::symlink(&other, &ws).unwrap();
    let r = result(&req, &end, None, None);
    assert_eq!(r.failure.map(|f| f.reason), Some(FailureReason::OutputInvalid));
    assert!(r.state == State::Failed && r.outputs.is_empty());
    // Nor is anything renamed where it leads now.
    let there = launcher::fs_compile::Snapshot::take(&other);
    std::fs::create_dir_all(other.join("sub/.git")).unwrap();
    let mut replaced = there.clone();
    replaced.root = ws;
    assert!(replaced.quarantine("t", None).moved.is_empty());
    assert_eq!(there.quarantine("t", None).moved.len(), 1);
}
