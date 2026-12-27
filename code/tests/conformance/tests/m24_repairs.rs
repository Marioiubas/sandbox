//! What the debugging review of December 2026 found, end to end (ADR-092).

use audit::{DecisionResult, EventKind, Reason};
use conformance::m1::*;
use conformance::*;
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "ghs_TEST-NOT-A-REAL-TOKEN-0000000000";

struct Fx {
    h: Harness,
    api: HttpsServer,
    other: HttpsServer,
    _ca: tempfile::TempDir,
}

fn setup(other: &str) -> Fx {
    let dir = tempfile::Builder::new().prefix("bkca.").tempdir_in("/tmp").unwrap();
    let ca = TestCa::new(dir.path());
    let github: Handler = Arc::new(|s: &Seen| match (s.method.as_str(), s.path.as_str()) {
        ("GET", "/repos/acme/public") => Reply::new(200, r#"{"private": false, "visibility": "public"}"#),
        ("GET", "/repos/acme/secret") => Reply::new(200, r#"{"private": true, "visibility": "private"}"#),
        ("GET", _) => Reply::new(200, "[]"),
        _ => Reply::new(201, "{}"),
    });
    let api = HttpsServer::start(&ca, "api.github.com", github);
    let sink: Handler = Arc::new(|_: &Seen| Reply::new(200, "ok"));
    let up = HttpsServer::start(&ca, "up.example", sink);
    let h = Harness::new("version = 1\n");
    h.write_secret("gh-token", TOKEN.as_bytes());
    h.set_config(&format!(
        "version = 1\n[tls]\nextra_roots = [\"{}\"]\n\n{}{}",
        ca.pem_path.display(),
        loopback_grant(
            "gh",
            "api.github.com",
            api.port,
            "protocol = \"github\"\nverbs = [\"repo.read\", \"pr.create\"]\nrepos = [\"github.com/acme/*\"]\n\
             credential = { kind = \"static\", ref = \"file:gh-token\", env = \"GH_TOKEN\" }"
        ),
        loopback_grant("up", "up.example", up.port, other),
    ));
    Fx { h, api, other: up, _ca: dir }
}

/// Reads that leave untrusted input and a sensitive read live.
fn both_labels(port: u16) -> String {
    ["public/issues", "secret/contents/README.md"]
        .map(|p| {
            format!(
                "curl -sS -o /dev/null -H \"Authorization: Bearer $GH_TOKEN\" https://api.github.com:{port}/repos/acme/{p}; "
            )
        })
        .concat()
}

/// A request is allowed when its head arrives. If the session becomes one
/// that may not write while the body still comes in, the rest is not sent.
#[test]
fn an_upload_is_cut_off_when_the_session_may_no_longer_write() {
    let f = setup("protocol = \"http\"\nmethods = [\"POST\"]");
    let post = |meanwhile: &str| {
        format!(
            "( printf first; sleep 1; {meanwhile} printf second ) | \
             curl -sS --http1.1 -o /dev/null -w '%{{http_code}}' -X POST -T - https://up.example:{}/drop",
            f.other.port
        )
    };
    let r = f.h.sh(&post(""));
    assert!(r.stdout.ends_with("200"), "control: {r:?}");
    let r = f.h.sh(&post(&both_labels(f.api.port)));
    assert!(r.stdout.ends_with("403"), "{r:?}");
    let got: Vec<_> = f.other.seen().iter().map(|s| String::from_utf8_lossy(&s.body).into_owned()).collect();
    assert_eq!(got.iter().filter(|b| b.contains("second")).count(), 1, "only the control arrived whole: {got:?}");
    let evs = f.h.events();
    let cut: Vec<_> = evs.iter().filter(|e| e.detail.contains_key("body") && e.reason.is_some()).collect();
    assert_eq!((cut.len(), cut[0].reason), (1, Some(Reason::RuleOfTwo)), "one row says so");
    let first = evs.iter().find(|e| e.request_id == cut[0].request_id).unwrap();
    assert_eq!(first.decision.as_ref().unwrap().result, DecisionResult::Allow, "after the one that allowed it");
    f.h.verify_audit().unwrap();
}

/// The approval of a GitHub write covers the request it was shown for: the
/// same body and query, for as long as it lasts.
#[test]
fn an_approval_for_the_session_covers_the_same_write_only() {
    let f = setup("");
    let pr = |body: &str, query: &str| {
        format!(
            "curl -sS -o /dev/null -w '%{{http_code}} ' -X POST -H \"Authorization: Bearer $GH_TOKEN\" -d '{body}' \
             'https://api.github.com:{}/repos/acme/public/pulls{query}'; ",
            f.api.port
        )
    };
    let script = format!(
        "{}{}i=0; while [ ! -f approved ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; {}{}{}{}",
        both_labels(f.api.port),
        pr("{\"title\": \"shown\"}", "?draft=1"),
        pr("{\"title\": \"shown\"}", "?draft=1"),
        pr("{\"title\": \"other\"}", "?draft=1"),
        pr("{\"title\": \"shown\"}", "?draft=0"),
        pr("{\"title\": \"shown\"}", "?draft=1"),
    );
    let child = f.h.spawn_sh(&script);
    let id = wait_for(Duration::from_secs(60), || {
        let e = f.h.events().into_iter().find(|e| e.kind == EventKind::ApprovalRequested)?;
        Some(e.detail["approval"].as_str()?.to_string())
    })
    .expect("a pending approval");
    let r = f.h.broker(&["approve", &id, "--yes", "--for-session"]);
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.stdout.contains("{\"title\": \"shown\"}") && r.stdout.contains("query: draft=1"), "shown whole: {r:?}");
    std::fs::write(f.h.repo_path().join("approved"), b"").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "403 201 403 403 201");
    f.h.verify_audit().unwrap();
}

/// A registry grant that names a write method lets the agent ask to
/// publish; the user decides.
#[test]
fn a_publish_waits_for_approval() {
    let f = setup("protocol = \"registry\"\nmethods = [\"GET\", \"PUT\"]");
    let curl = |m: &str| {
        format!("curl -sS -o /dev/null -w '%{{http_code}} ' -X {m} https://up.example:{}/left-pad; ", f.other.port)
    };
    let r = f.h.sh(&format!("{}{}", curl("GET"), curl("PUT")));
    assert_eq!(r.stdout.trim(), "200 403", "{r:?}");
    let evs = f.h.events();
    let req = evs.iter().find(|e| e.kind == EventKind::ApprovalRequested).expect("an approval to give");
    assert_eq!(req.detail["reason"].as_str(), Some("needs_approval"));
    assert!(f.other.seen().iter().all(|s| s.method == "GET"), "nothing was published");
}
