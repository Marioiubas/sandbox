use super::*;
use execspec::{ArtifactRef, Limits, OutputSpec};

type Case = (Box<dyn Fn(&mut ExecutionRequest)>, FailureReason);

const POLICY: &str = r#"version = 1

[[egress]]
id = "pypi"
host = "pypi.org"

[[egress]]
id = "gh"
host = "api.github.com"
credential = { kind = "static", id = "gh-token", ref = "env:BROKER_TEST_GH" }

[[egress]]
id = "extra"
host = "example.com"

[filesystem]
write = ["/tmp"]
"#;

pub(super) struct Fx {
    _d: tempfile::TempDir,
    pub(super) dirs: BrokerDirs,
    pub(super) ws: PathBuf,
}

pub(super) fn fx(policy: &str) -> Fx {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let root = d.path().canonicalize().unwrap();
    let dirs = BrokerDirs::rooted(&root.join("broker"));
    dirs.ensure().unwrap();
    std::fs::write(dirs.config_file(), policy).unwrap();
    let ws = root.join("ws");
    std::fs::create_dir(&ws).unwrap();
    std::fs::set_permissions(&ws, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(ws.join("in.txt"), b"hello\n").unwrap();
    Fx { _d: d, dirs, ws }
}

const HELLO: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";

pub(super) fn req(f: &Fx) -> ExecutionRequest {
    ExecutionRequest {
        version: VERSION.into(),
        workspace_id: "ws1".into(),
        workload_id: "job-1.task-0".into(),
        attempt_id: "lease-1".into(),
        argv: vec!["true".into()],
        env: Default::default(),
        workspace: f.ws.display().to_string(),
        inputs: vec![ArtifactRef { path: "in.txt".into(), sha256: HELLO.into() }],
        outputs: vec![],
        network: vec!["pypi".into()],
        mcp_servers: vec![],
        credentials: vec![],
        limits: Limits::default(),
        isolation: Isolation::Broker,
        policy_digest: execspec::policy_digest(std::fs::read(f.dirs.config_file()).unwrap().as_slice()),
        not_after: now() + 600,
        cancellation: Default::default(),
        restrictions_digest: None,
        effective_policy_digest: None,
        capability: None,
        restrictions: None,
        data_policy: None,
        challenge: None,
        fence: None,
        lease_expires_at: None,
        workspace_copy: None,
    }
}

fn refused(f: &Fx, r: &ExecutionRequest) -> FailureReason {
    match admit(&f.dirs, r, &f.ws, now()) {
        Ok(_) => panic!("admitted: {r:?}"),
        Err(e) => e.reason,
    }
}

/// Admission narrows: only the named egress entries, no extra writable
/// roots, no MCP server that was not named; the rest of the policy stays.
#[test]
fn admitted_requests_only_narrow() {
    let f = fx(POLICY);
    let a = admit(&f.dirs, &req(&f), &f.ws, now()).unwrap();
    assert_eq!(a.full_policy.egress.len(), 3);
    let ids: Vec<_> = a.narrowed.egress.iter().map(|e| e.id.clone().unwrap()).collect();
    assert_eq!(ids, vec!["pypi"]);
    assert!(a.narrowed.filesystem.write.is_empty(), "no writable root beyond the workspace");
    assert!(!a.full_policy.filesystem.write.is_empty());
    // An entry with a credential, named together with its credential.
    let mut r = req(&f);
    r.network = vec!["pypi".into(), "gh".into()];
    r.credentials = vec!["gh-token".into()];
    let a = admit(&f.dirs, &r, &f.ws, now()).unwrap();
    assert_eq!(a.narrowed.egress.len(), 2);
}

/// Every refusal names its reason; none runs anything.
#[test]
fn refusals_name_their_reason() {
    let f = fx(POLICY);
    let mut cases: Vec<Case> = vec![
        (Box::new(|r| r.isolation = Isolation::Microvm), FailureReason::IsolationUnavailable),
        (Box::new(|r| r.isolation = Isolation::Native), FailureReason::IsolationUnavailable),
        (Box::new(|r| r.limits.gpus = 1), FailureReason::GpuIsolationUnsupported),
        (Box::new(|r| r.policy_digest = execspec::policy_digest(b"version = 1\n")), FailureReason::PolicyMismatch),
        (Box::new(|r| r.network = vec!["nope".into()]), FailureReason::UnknownNetworkGrant),
        (Box::new(|r| r.network = vec!["gh".into()]), FailureReason::CredentialNotReferenced),
        (Box::new(|r| r.credentials = vec!["gh-token".into()]), FailureReason::UnknownCredential),
        (Box::new(|r| r.mcp_servers = vec!["github".into()]), FailureReason::UnknownMcpServer),
        (Box::new(|r| r.env = [("GITHUB_TOKEN".into(), "x".into())].into()), FailureReason::SecretEnvironment),
        (Box::new(|r| r.inputs[0].sha256 = "0".repeat(64)), FailureReason::InputMismatch),
        (Box::new(|r| r.inputs[0].path = "missing.txt".into()), FailureReason::InputMissing),
        (Box::new(|r| r.not_after = now() - 1), FailureReason::Expired),
    ];
    // A limit this build and host can hold is not refused: a delegated
    // cgroup or the microVM prototype counts a session's processes.
    let processes = |r: &mut ExecutionRequest| r.limits.processes = Some(32);
    if limit_support().processes == execspec::Enforcement::Unsupported {
        cases.push((Box::new(processes), FailureReason::LimitUnsupported));
    } else {
        let mut r = req(&f);
        processes(&mut r);
        assert!(admit(&f.dirs, &r, &f.ws, now()).is_ok());
    }
    for (i, (change, reason)) in cases.into_iter().enumerate() {
        let mut r = req(&f);
        change(&mut r);
        assert_eq!(refused(&f, &r), reason, "case {i}");
    }
}

/// The workspace must be the session's own directory: this user's, not
/// group- or world-writable, and not inside a repository (whose root would
/// become the writable root).
#[test]
fn the_workspace_is_checked() {
    use std::os::unix::fs::PermissionsExt;
    let f = fx(POLICY);
    let other = f.ws.parent().unwrap().join("other");
    std::fs::create_dir(&other).unwrap();
    assert_eq!(
        admit(&f.dirs, &req(&f), &other.canonicalize().unwrap(), now()).unwrap_err().reason,
        FailureReason::WorkspaceInvalid
    );
    std::fs::set_permissions(&f.ws, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(refused(&f, &req(&f)), FailureReason::WorkspaceInvalid);
    std::fs::set_permissions(&f.ws, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(f.ws.parent().unwrap().join(".git")).unwrap();
    assert_eq!(refused(&f, &req(&f)), FailureReason::WorkspaceInRepository);
}

/// An input reached through a symbolic link (here: to a file outside the
/// workspace) is not the input the digest names.
#[test]
fn inputs_are_regular_files_inside_the_workspace() {
    let f = fx(POLICY);
    let outside = f.ws.parent().unwrap().join("secret.txt");
    std::fs::write(&outside, b"hello\n").unwrap();
    std::fs::remove_file(f.ws.join("in.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, f.ws.join("in.txt")).unwrap();
    assert_eq!(refused(&f, &req(&f)), FailureReason::InputMissing);
}

/// The result: state from how the session ended; outputs digested only on
/// success, and a linked or missing output fails the run.
#[test]
fn results_follow_the_ending() {
    let f = fx(POLICY);
    let mut r = req(&f);
    r.outputs = vec![OutputSpec { path: "in.txt".into() }];
    let end = |code, signal, ended_by| Ending {
        session_id: "s".into(),
        started_at: 1,
        code,
        signal,
        ended_by,
        revoked: false,
        superseded: false,
        ..Default::default()
    };
    let ok = result(&r, &end(Some(0), None, None), None, None);
    assert_eq!((ok.state, ok.outputs[0].sha256.as_str(), ok.outputs[0].size), (State::Succeeded, HELLO, 6));
    assert_eq!(result(&r, &end(Some(3), None, None), None, None).state, State::Failed);
    assert_eq!(result(&r, &end(None, Some(9), None), None, None).failure.unwrap().reason, FailureReason::Signalled);
    assert_eq!(result(&r, &end(None, Some(9), Some(State::Cancelled)), None, None).state, State::Cancelled);
    assert_eq!(result(&r, &end(None, Some(9), Some(State::TimedOut)), None, None).state, State::TimedOut);
    r.outputs = vec![OutputSpec { path: "absent".into() }];
    let missing = result(&r, &end(Some(0), None, None), None, None);
    assert_eq!((missing.state, missing.failure.unwrap().reason), (State::Failed, FailureReason::OutputInvalid));
}

/// ADR-063, from the Chronos lifecycle model's L2: a revocation on record
/// when the result is written decides it. A workload that exited 0 first,
/// or whose exit won the loop's race, is reported revoked, not succeeded.
#[test]
fn a_revocation_on_record_before_the_result_decides_it() {
    let f = fx(POLICY);
    let mut r = req(&f);
    r.outputs = vec![OutputSpec { path: "in.txt".into() }];
    let report_with = |ended_by, revoked, superseded, lease_lapsed| {
        let end = Ending {
            session_id: "s".into(),
            started_at: 1,
            code: Some(0),
            signal: None,
            ended_by,
            revoked,
            superseded,
            lease_lapsed,
            stopped: false,
            usage: None,
            copy: None,
            workspace: None,
            unread: false,
        };
        result(&r, &end, None, None)
    };
    let report_as = |ended_by, revoked, superseded| report_with(ended_by, revoked, superseded, false);
    let report = |ended_by, revoked| report_as(ended_by, revoked, false);
    // The loop saw only the exit; a revocation is on record now.
    let (ended_by, revoked) = settle(None, false, || true);
    let res = report(ended_by, revoked);
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Cancelled, FailureReason::Revoked));
    assert!(res.outputs.is_empty(), "a revoked attempt's outputs are not reported");
    // No revocation: the exit stands.
    assert_eq!(settle(None, false, || false), (None, false));
    assert_eq!(report(None, false).state, State::Succeeded);
    // Already decided by the loop: not asked again, unchanged.
    assert_eq!(settle(Some(State::Cancelled), true, || panic!("asked again")), (Some(State::Cancelled), true));
    assert_eq!(settle(Some(State::TimedOut), false, || false), (Some(State::TimedOut), false));
    // Ended by a newer attempt's fence (ADR-068): named, outputs withheld.
    let res = report_as(Some(State::Cancelled), true, true);
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Cancelled, FailureReason::Superseded));
    assert!(res.outputs.is_empty());
    // Ended when its scheduler's lease lapsed (ADR-071): named, outputs withheld.
    let res = report_with(Some(State::Expired), false, false, true);
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Expired, FailureReason::LeaseExpired));
    assert!(res.outputs.is_empty());
    let res = report_with(Some(State::Expired), false, false, false);
    assert_eq!(res.failure.unwrap().reason, FailureReason::Deadline, "not_after is still a deadline");
}

/// ADR-068: admission refuses an attempt whose workload a newer fence holds.
#[test]
fn admission_refuses_a_superseded_attempt() {
    let f = fx(POLICY);
    let mut r = req(&f);
    r.fence = Some(3);
    admit(&f.dirs, &r, &f.ws, now()).unwrap();
    crate::fence::claim(&f.dirs, &r, now()).unwrap();
    assert_eq!(refused(&f, &r), FailureReason::Superseded, "a fence is consumed once");
    r.fence = None;
    assert_eq!(refused(&f, &r), FailureReason::Superseded, "a fenced workload needs a fence");
    r.fence = Some(4);
    admit(&f.dirs, &r, &f.ws, now()).unwrap();
}

#[test]
fn the_deadline_is_the_earlier_of_wall_clock_and_expiry() {
    let f = fx(POLICY);
    let mut r = req(&f);
    r.not_after = 1000;
    r.limits.wall_secs = Some(10);
    assert_eq!(deadline(&r, 100), (110, State::TimedOut));
    assert_eq!(deadline(&r, 995), (1000, State::Expired));
    r.limits.wall_secs = None;
    assert_eq!(deadline(&r, 100), (1000, State::Expired));
}

fn overlay(f: &Fx, hosts: &[&str]) -> String {
    let allow: Vec<_> = hosts.iter().map(|h| serde_json::json!({ "host": h })).collect();
    let body = serde_json::json!({
        "version": "broker.restrictions/v1", "issuer": "aegisq", "id": "t1",
        "source_digest": format!("sha256:{}", "a".repeat(64)), "allow": allow,
    });
    let bytes = serde_json::to_vec(&body).unwrap();
    std::fs::write(f.dirs.config_dir.join(crate::restrictions::FILE), &bytes).unwrap();
    execspec::policy_digest(&bytes)
}

/// ADR-055: the identity names every layer, and a request bound to one is
/// refused when the host's differs; the overlay can be bound on its own.
#[test]
fn the_effective_policy_is_bound_at_admission() {
    let f = fx(POLICY);
    let plain = admit(&f.dirs, &req(&f), &f.ws, now()).unwrap().effective;
    assert_eq!(plain.restrictions_digest, None);
    assert_eq!(plain.repository_policy, None);
    assert_eq!(plain.network, vec!["pypi"]);
    assert_eq!(plain.policy_digest, req(&f).policy_digest);

    // Bound to "no overlay": admitted now, refused once one is in force.
    let mut r = req(&f);
    r.restrictions_digest = Some(execspec::NO_RESTRICTIONS.into());
    r.effective_policy_digest = Some(plain.digest());
    admit(&f.dirs, &r, &f.ws, now()).unwrap();
    let od = overlay(&f, &["pypi.org"]);
    assert_eq!(refused(&f, &r), FailureReason::RestrictionsMismatch);
    // Bound to the identity only: the overlay changes it.
    r.restrictions_digest = None;
    assert_eq!(refused(&f, &r), FailureReason::EffectivePolicyMismatch);
    // Re-planned against the overlay in force: admitted.
    let with = admit(&f.dirs, &req(&f), &f.ws, now()).unwrap().effective;
    assert_eq!(with.restrictions_digest.as_deref(), Some(od.as_str()));
    r.restrictions_digest = Some(od);
    r.effective_policy_digest = Some(with.digest());
    admit(&f.dirs, &r, &f.ws, now()).unwrap();
    // A different overlay, however small the change, refuses it.
    overlay(&f, &["pypi.org", "files.pythonhosted.org"]);
    assert_eq!(refused(&f, &r), FailureReason::RestrictionsMismatch);
}

/// The digest depends on authority only, in canonical order: the same
/// grants in another order give the same identity; another grant, limit
/// or tier changes it.
#[test]
fn the_identity_is_canonical() {
    let f = fx(POLICY);
    let mut a = req(&f);
    a.network = vec!["pypi".into(), "gh".into()];
    a.credentials = vec!["gh-token".into()];
    let mut b = a.clone();
    b.network.reverse();
    b.argv = vec!["other".into()];
    b.attempt_id = "lease-2".into();
    let ia = admit(&f.dirs, &a, &f.ws, now()).unwrap().effective;
    let ib = admit(&f.dirs, &b, &f.ws, now()).unwrap().effective;
    assert_eq!(ia.digest(), ib.digest(), "order, argv and attempt are not authority");
    let mut c = a.clone();
    c.limits.cpu_secs = Some(60);
    let ic = admit(&f.dirs, &c, &f.ws, now()).unwrap().effective;
    assert_ne!(ia.digest(), ic.digest(), "a limit is part of the identity");
    assert_eq!(ic.limits[0].name, "cpu_secs");
    assert_eq!(ic.limits[0].enforcement, execspec::Enforcement::PerProcess);
    let mut d = a.clone();
    d.network = vec!["gh".into()];
    let id = admit(&f.dirs, &d, &f.ws, now()).unwrap().effective;
    assert_ne!(ia.digest(), id.digest(), "fewer grants, another identity");
    // A malformed binding is an invalid request, not a mismatch.
    let mut e = req(&f);
    e.effective_policy_digest = Some("sha256:XYZ".into());
    assert_eq!(refused(&f, &e), FailureReason::InvalidRequest);
    e.effective_policy_digest = None;
    e.restrictions_digest = Some("nothing".into());
    assert_eq!(refused(&f, &e), FailureReason::InvalidRequest);
}

/// The result carries the identity the session enforced.
#[test]
fn the_result_names_the_identity() {
    let f = fx(POLICY);
    let r = req(&f);
    let eff = admit(&f.dirs, &r, &f.ws, now()).unwrap().effective;
    let end = Ending {
        session_id: "s".into(),
        started_at: 1,
        code: Some(0),
        signal: None,
        ended_by: None,
        revoked: false,
        superseded: false,
        ..Default::default()
    };
    let res = result(&r, &end, Some(&eff), None);
    assert_eq!(res.effective_policy_digest, Some(eff.digest()));
    assert_eq!(res.effective_policy.as_ref(), Some(&eff));
}

/// ADR-056: an aggregate limit the daemon cannot enforce is refused, never
/// dropped; a session killed at its memory limit says so; usage is reported.
#[test]
fn aggregate_limits_are_refused_without_delegation_and_reported_with_it() {
    let none = LimitSupport::this_host();
    let mut l = Limits { session_memory_bytes: Some(64 << 20), ..Default::default() };
    assert_eq!(none.first_unsupported(&l), Some("session_memory_bytes"));
    l = Limits { cpu_millicores: Some(500), ..Default::default() };
    assert_eq!(none.clone().with_aggregate(true, true, false).first_unsupported(&l), Some("cpu_millicores"));
    assert_eq!(none.with_aggregate(true, true, true).first_unsupported(&l), None);

    let f = fx(POLICY);
    let mut r = req(&f);
    r.outputs.clear();
    let usage = launcher::cgroup::Usage { oom_kills: 1, memory_peak_bytes: Some(64 << 20), ..Default::default() };
    let end = Ending {
        session_id: "s".into(),
        started_at: 1,
        code: None,
        signal: Some(9),
        ended_by: None,
        revoked: false,
        superseded: false,
        lease_lapsed: false,
        unread: false,
        stopped: false,
        usage: Some(usage),
        copy: None,
        workspace: None,
    };
    let res = result(&r, &end, None, None);
    assert_eq!((res.state, res.failure.unwrap().reason), (State::Failed, FailureReason::MemoryLimit));
    let u = res.usage.unwrap();
    assert_eq!((u.oom_kills, u.memory_peak_bytes), (1, Some(64 << 20)));
}

/// ADR-062: a request runs in exactly the tier it names, or is refused.
/// Nothing is downgraded (a microVM request on a broker host) or upgraded
/// (the evidence would then name a tier that did not run), `native` is never
/// run, and a host without a tier (an unsupported OS) runs nothing.
#[test]
fn a_request_runs_only_in_the_tier_it_names() {
    let f = fx(POLICY);
    let tiers = [Isolation::Native, Isolation::Broker, Isolation::Container, Isolation::Microvm];
    for host in [None, Some(Isolation::Broker), Some(Isolation::Container), Some(Isolation::Microvm)] {
        for asked in tiers {
            let mut r = req(&f);
            r.isolation = asked;
            r.workspace_copy = (asked == Isolation::Microvm).then(Default::default);
            let got = admit_on(&f.dirs, &r, &f.ws, now(), host);
            if host == Some(asked) {
                let a = got.unwrap_or_else(|e| panic!("{host:?} {asked:?}: {}", e.message));
                assert_eq!(a.effective.isolation, asked, "the identity names the tier that runs");
            } else {
                let e = got.err().unwrap_or_else(|| panic!("{asked:?} admitted on a {host:?} host"));
                assert_eq!(e.reason, FailureReason::IsolationUnavailable, "{host:?} {asked:?}");
            }
        }
    }
    let p = plan(
        &f.dirs,
        &{
            let mut r = req(&f);
            r.isolation = Isolation::Container;
            r
        },
        now(),
        Some(Isolation::Broker),
        Ok(()),
    );
    assert!(!p.admitted, "plan answers for the host's tier too");
}

/// ADR-075: a microVM request says it runs on a copy, and no other may. A
/// host without the tier answers that first: the tier is what is missing.
#[test]
fn where_writes_go_is_said_and_matches_the_tier() {
    let f = fx(POLICY);
    let on = |tier, copy: bool, host| {
        let mut r = req(&f);
        r.isolation = tier;
        r.workspace_copy = copy.then(Default::default);
        admit_on(&f.dirs, &r, &f.ws, now(), Some(host)).map(|_| ()).map_err(|e| e.reason)
    };
    use Isolation::{Broker, Container, Microvm};
    assert_eq!(on(Microvm, true, Microvm), Ok(()));
    assert_eq!(on(Microvm, false, Microvm), Err(FailureReason::WorkspaceCopyRequired));
    for t in [Broker, Container] {
        assert_eq!(on(t, false, t), Ok(()));
        assert_eq!(on(t, true, t), Err(FailureReason::WorkspaceCopyUnsupported));
    }
    for copy in [false, true] {
        assert_eq!(on(Microvm, copy, Broker), Err(FailureReason::IsolationUnavailable));
    }
}

/// The backend for an OS without one (Windows among them) offers no tier,
/// so capabilities list none and every request is refused.
#[test]
fn an_unsupported_host_offers_no_tier() {
    let f = fx(POLICY);
    let b = launcher::backends::unsupported::Unsupported;
    assert_eq!(tier_of(&b), None);
    let c = capabilities(&f.dirs, &b);
    assert!(c.isolation.is_empty() && c.tiers.iter().all(|t| !t.available && t.reason.is_some()));
    assert!(c.virtualization.is_some());
    for t in [Isolation::Broker, Isolation::Container, Isolation::Microvm] {
        let mut r = req(&f);
        r.isolation = t;
        assert_eq!(
            admit_on(&f.dirs, &r, &f.ws, now(), tier_of(&b)).err().unwrap().reason,
            FailureReason::IsolationUnavailable
        );
    }
    // The reserved container and microVM backends report their tier but no
    // usable layer, so a host with them offers nothing either.
    for b in [
        Box::new(launcher::backends::container::ContainerBackend) as Box<dyn launcher::SandboxBackend>,
        Box::new(launcher::backends::vm::VmBackend),
    ] {
        assert!(tier_of(b.as_ref()).is_some());
        assert!(capabilities(&f.dirs, b.as_ref()).isolation.is_empty(), "{}", b.name());
    }
}
