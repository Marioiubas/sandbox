//! Managed governance end to end (ADR-066), against a fake GitHub API.
//!
//! - A forbidden action is denied as `governance_forbidden`, and no
//!   approval is offered for it.
//! - An action governance requires approval for is held even though
//!   `broker.toml` grants it. It is granted only within governance's rules:
//!   a reason, single use, a TTL under the cap.
//! - The approval row records the reason and the governance digest.
//! - Governance the broker cannot trust (writable by others, or
//!   unparseable) refuses every session.
//! - Its isolation floor refuses `broker exec` below it, and capabilities
//!   and the effective-policy identity name its digest.
//!
//! The suites point the managed directory at a temp directory with
//! `BROKER_GOVERNANCE_DIR`, which only debug builds honour; production
//! reads a root-owned system path.

use audit::{EventKind, Reason};
use conformance::m1::*;
use conformance::*;
use execspec::{ExecutionResult, FailureReason, State};
use serde_json::{Value, json};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

const TOKEN: &str = "ghs_TEST-NOT-A-REAL-TOKEN-0000000001";

fn governance_dir(body: &Value) -> tempfile::TempDir {
    let d = tempfile::Builder::new().prefix("bkg.").tempdir_in("/tmp").unwrap();
    write_governance(d.path(), &body.to_string(), 0o644);
    d
}

fn write_governance(dir: &std::path::Path, body: &str, mode: u32) {
    let f = dir.join("governance.json");
    std::fs::write(&f, body).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn rules() -> Value {
    json!({
        "version": "broker.governance/v1", "issuer": "acme-it", "id": "baseline",
        "approvals": {
            "require": ["pr.create"], "forbid": ["issue.comment"],
            "max_ttl_secs": 300, "allow_session_scope": false, "require_reason": true,
        },
    })
}

fn setup(gov: &tempfile::TempDir) -> (Harness, HttpsServer, tempfile::TempDir) {
    let ca_dir = tempfile::Builder::new().prefix("bkca.").tempdir_in("/tmp").unwrap();
    let ca = TestCa::new(ca_dir.path());
    let fake: Handler = std::sync::Arc::new(|s: &Seen| match (s.method.as_str(), s.path.as_str()) {
        ("POST", "/repos/acme/web/pulls") => Reply::new(201, r#"{"number": 2}"#),
        ("POST", "/repos/acme/web/issues/1/comments") => Reply::new(201, r#"{"id": 3}"#),
        _ => Reply::new(404, r#"{"message": "Not Found"}"#),
    });
    let api = HttpsServer::start(&ca, "api.github.com", fake);
    let dir = gov.path().display().to_string();
    let h = Harness::with_daemon_env("version = 1\n", &[("BROKER_GOVERNANCE_DIR", dir.as_str())]);
    h.write_secret("gh-token", TOKEN.as_bytes());
    h.set_config(&format!(
        "version = 1\n[tls]\nextra_roots = [\"{}\"]\n\n{}",
        ca.pem_path.display(),
        loopback_grant(
            "gh",
            "api.github.com",
            api.port,
            "protocol = \"github\"\nverbs = [\"repo.read\", \"pr.create\", \"issue.comment\"]\nrepos = [\"github.com/acme/*\"]\n\
             credential = { kind = \"static\", ref = \"file:gh-token\", env = \"GH_TOKEN\" }"
        )
    ));
    (h, api, ca_dir)
}

#[test]
fn governance_holds_forbids_and_rules_every_approval() {
    let gov = governance_dir(&rules());
    let (h, api, _ca) = setup(&gov);
    let base = format!("https://api.github.com:{}", api.port);
    let post = |p: &str| {
        format!(
            "curl -sS -o /dev/null -w '%{{http_code}} ' -X POST -H \"Authorization: Bearer $GH_TOKEN\" -d '{{}}' {base}{p}; "
        )
    };
    // The agent: a forbidden comment, a held PR, then (once approved) the
    // PR twice: a single-use approval allows one.
    let script = format!(
        "{comment}\
         body=$(curl -sS -X POST -H \"Authorization: Bearer $GH_TOKEN\" -d '{{}}' {base}/repos/acme/web/pulls); \
         id=$(printf '%s' \"$body\" | grep -o 'apr-[a-z0-9]*' | head -1); echo \"HELD $id\"; \
         i=0; while [ ! -f approved ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; \
         {pr}{pr}",
        comment = post("/repos/acme/web/issues/1/comments"),
        pr = post("/repos/acme/web/pulls"),
    );
    let mut child = h.spawn_sh(&script);
    let req =
        wait_for(Duration::from_secs(60), || h.events().into_iter().find(|e| e.kind == EventKind::ApprovalRequested))
            .expect("the PR is held for approval");
    let id = req.detail["approval"].as_str().unwrap().to_string();
    assert_eq!(req.detail["reason"], "needs_approval");
    // Exactly this request: its path and its body, `{}` (ADR-092).
    let one = "+ github pr.create github.com/acme/web POST /repos/acme/web/pulls \
               body=sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a \
               headers=sha256:dadb54f2a084eda295a694c02703b1a7f9242e6265c6bb87614855fb89859f02";
    assert_eq!(req.detail["authority_diff"], json!([one]));

    // Governance decides how it may be granted.
    for (args, why) in [
        (vec!["approve", &id, "--yes"], "a reason is required"),
        (vec!["approve", &id, "--yes", "--reason", "CHG-7", "--for-session"], "single use only"),
        (vec!["approve", &id, "--yes", "--reason", "CHG-7", "--ttl", "301"], "over the cap"),
        (vec!["approve", &id, "--yes", "--reason", "two\nlines"], "a reason is one line"),
    ] {
        let r = h.broker(&args);
        assert_ne!(r.code, 0, "{why}: {r:?}");
    }
    assert!(!h.events().iter().any(|e| e.kind == EventKind::ApprovalGranted), "nothing was granted yet");
    // Nor while the fleet's revocation list cannot be used (ADR-086).
    let list = gov.path().join("revocations.json");
    std::fs::write(&list, "{").unwrap();
    let r = h.broker(&["approve", &id, "--yes", "--reason", "CHG-7"]);
    assert!(r.code != 0 && r.stderr.contains("revocation list"), "{r:?}");
    std::fs::remove_file(&list).unwrap();
    assert!(!h.events().iter().any(|e| e.kind == EventKind::ApprovalGranted), "still nothing was granted");
    let r = h.broker(&["approve", &id, "--yes", "--reason", "CHG-7 release review"]);
    assert_eq!(r.code, 0, "{r:?}");
    std::fs::write(h.repo_path().join("approved"), b"").unwrap();
    let status = child.wait().unwrap();
    let mut out = String::new();
    child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    assert!(status.success(), "{out}");
    assert!(out.starts_with("403 "), "the forbidden comment is refused: {out}");
    assert!(out.contains(&format!("HELD {id}")), "{out}");
    assert!(out.trim_end().ends_with("201 403"), "approved once, then held again: {out}");

    let evs = h.events();
    let comment = evs
        .iter()
        .find(|e| e.kind == EventKind::RequestDecision && e.reason == Some(Reason::GovernanceForbidden))
        .expect("the comment's denial names governance");
    assert!(comment.detail.get("approval").is_none(), "no approval is offered for a forbidden action: {comment:?}");
    assert_eq!(
        evs.iter().filter(|e| e.kind == EventKind::ApprovalRequested).count(),
        2,
        "the PR asked twice; the comment never"
    );
    let granted = evs.iter().find(|e| e.kind == EventKind::ApprovalGranted).expect("approval.granted");
    assert_eq!(granted.detail["approval_reason"], "CHG-7 release review");
    assert_eq!(granted.detail["scope"], "once");
    let show: Value = serde_json::from_str(&h.broker(&["governance", "show", "--json"]).stdout).unwrap();
    assert_eq!(show["trusted"], true, "{show}");
    assert_eq!(granted.detail["governance"], show["digest"]);
    let not_after = granted.detail["not_after"].as_i64().unwrap();
    assert!(not_after <= now() + 300, "the default validity (600 s) is cut to the cap (300 s): {not_after}");
    let start = evs.iter().find(|e| e.kind == EventKind::SessionStart).unwrap();
    assert!(start.detail["grants"].to_string().contains("governance: acme-it/baseline"), "{start:?}");
    assert_eq!(api.seen().iter().filter(|s| s.method == "POST").count(), 1, "only the approved PR reached GitHub");
}

#[test]
fn governance_that_cannot_be_trusted_refuses_every_session() {
    let gov = governance_dir(&rules());
    let h = Harness::with_daemon_env("version = 1\n", &[("BROKER_GOVERNANCE_DIR", &gov.path().display().to_string())]);
    let touch = |h: &Harness| h.probe(&["write", &h.repo_path().join("x").display().to_string()]);
    assert_eq!(touch(&h).code, 0, "trusted governance lets sessions run");
    for (body, mode, what) in [
        (rules().to_string(), 0o666, "writable by others"),
        ("{\"version\": \"broker.governance/v1\"".to_string(), 0o644, "unparseable"),
        (json!({"version": "broker.governance/v1", "issuer": "x", "id": "y", "approvals": {"forbid": ["net.connect"]}}).to_string(), 0o644, "an ungoverned action"),
    ] {
        write_governance(gov.path(), &body, mode);
        let before = h.refusals().len();
        let r = touch(&h);
        assert_eq!(r.code, 125, "{what} must refuse the launch: {r:?}");
        assert!(r.stderr.contains("governance"), "{what}: {r:?}");
        let new = h.refusals().split_off(before);
        assert!(new.len() == 1 && new[0].contains("governance"), "{what}, on the record: {new:?}");
        let show = h.broker(&["governance", "show"]);
        assert_eq!(show.code, 1, "{what}: {show:?}");
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

#[test]
fn the_isolation_floor_and_the_identity_name_governance() {
    let mut g = rules();
    g["min_isolation"] = if conformance::tier() == "broker" { "container" } else { "microvm" }.into();
    let gov = governance_dir(&g);
    let h = Harness::with_daemon_env("version = 1\n", &[("BROKER_GOVERNANCE_DIR", &gov.path().display().to_string())]);
    let caps: Value = serde_json::from_str(&h.broker(&["capabilities", "--json"]).stdout).unwrap();
    assert!(caps["features"].as_array().unwrap().contains(&json!("governance/v1")), "{caps}");
    assert!(caps["governance_digest"].as_str().is_some_and(|d| d.starts_with("sha256:")), "{caps}");
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let req = json!({
        "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "j", "attempt_id": "a1",
        "argv": ["sh", "-c", "touch ran"], "workspace": ws.display().to_string(), "isolation": conformance::tier(),
        "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 120,
    });
    let d = h.config_dir().parent().unwrap().join("gov");
    std::fs::create_dir_all(&d).unwrap();
    let run = |tag: &str, req: &Value| -> ExecutionResult {
        let (rq, rs) = (d.join(format!("{tag}.req.json")), d.join(format!("{tag}.res.json")));
        std::fs::write(&rq, serde_json::to_vec(req).unwrap()).unwrap();
        let out = h.broker(&["exec", "--request", &rq.display().to_string(), "--result", &rs.display().to_string()]);
        serde_json::from_str(&std::fs::read_to_string(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}")))
            .unwrap()
    };
    let floor = run("floor", &req);
    assert_eq!((floor.state, floor.failure.unwrap().reason), (State::Refused, FailureReason::IsolationUnavailable));
    assert!(!ws.join("ran").exists(), "a refused request runs nothing");

    // Without the floor the workload runs, and its identity names governance.
    write_governance(gov.path(), &rules().to_string(), 0o644);
    let ok = run("ok", &req);
    assert_eq!(ok.state, State::Succeeded, "{ok:?}");
    let caps: Value = serde_json::from_str(&h.broker(&["capabilities", "--json"]).stdout).unwrap();
    assert_eq!(ok.effective_policy.unwrap().governance_digest.as_deref(), caps["governance_digest"].as_str());
}
