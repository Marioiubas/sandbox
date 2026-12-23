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
        lease_lapsed: false,
        usage: None,
        copy: Some((CopyReport { files: 2, bytes: 9, withheld: 1 }, dir.to_path_buf())),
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
