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
        // Long enough for the session to change while the broker asks.
        ("GET", "/repos/acme/slow") => {
            std::thread::sleep(Duration::from_secs(3));
            Reply::new(200, r#"{"private": false, "visibility": "public"}"#)
        }
        ("GET", "/repos/acme/secret") => Reply::new(200, r#"{"private": true, "visibility": "private"}"#),
        ("GET", _) => Reply::new(200, "[]"),
        _ => Reply::new(201, "{}"),
    });
    let api = HttpsServer::start(&ca, "api.github.com", github);
    let sink: Handler = Arc::new(|s: &Seen| {
        if s.path == "/slow" {
            std::thread::sleep(Duration::from_secs(10));
        }
        Reply::new(200, "ok")
    });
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

/// ADR-093: also the same headers, which may say for whom it is done; those
/// that only describe the client or the attempt may differ. No credential is
/// shown or recorded.
#[test]
fn an_approval_covers_the_headers_it_was_shown_with() {
    let f = setup("");
    let pr = |headers: &str| {
        format!(
            "curl -sS -o /dev/null -w '%{{http_code}} ' -X POST -H \"Authorization: Bearer $GH_TOKEN\" {headers} \
             -d '{{}}' https://api.github.com:{}/repos/acme/public/pulls; ",
            f.api.port
        )
    };
    let script = format!(
        "{}{}i=0; while [ ! -f approved ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; {}{}{}{}",
        both_labels(f.api.port),
        pr("-H 'X-Account: a'"),
        pr("-H 'X-Account: b'"),
        pr(""),
        pr("-H 'X-Account: a' -H 'X-Extra: 1'"),
        pr("-H 'X-Account: a' -A other/1 -H 'X-Request-Id: 2' -H 'Accept: text/plain'"),
    );
    let child = f.h.spawn_sh(&script);
    let asked =
        wait_for(Duration::from_secs(60), || f.h.events().into_iter().find(|e| e.kind == EventKind::ApprovalRequested))
            .expect("a pending approval");
    let r = f.h.broker(&["approve", asked.detail["approval"].as_str().unwrap(), "--yes", "--for-session"]);
    assert!(r.code == 0 && r.stdout.contains("x-account: a"), "shown: {r:?}");
    assert!(!r.stdout.to_lowercase().contains("authorization"), "{r:?}");
    std::fs::write(f.h.repo_path().join("approved"), b"").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "403 403 403 403 201");
}

/// A write that was allowed at first and is held only once the broker knows
/// the repository: its approval, too, names the request.
#[test]
fn an_approval_names_its_request_however_late_it_is_held() {
    let f = setup("");
    let script = format!(
        "curl -sS -o /dev/null -w '%{{http_code}}' -X POST -H \"Authorization: Bearer $GH_TOKEN\" -d '{{\"title\": \"late\"}}' \
         https://api.github.com:{}/repos/acme/slow/pulls & sleep 1; {} wait",
        f.api.port,
        both_labels(f.api.port)
    );
    let r = f.h.sh(&script);
    assert_eq!(r.stdout.trim(), "403", "{r:?}");
    let evs = f.h.events();
    let req = evs.iter().find(|e| e.kind == EventKind::ApprovalRequested).expect("an approval to give");
    let held = evs.iter().find(|e| e.request_id == req.request_id && e.reason == Some(Reason::RuleOfTwo)).unwrap();
    assert!(held.detail.contains_key("approval"));
    for key in req.detail["authority_diff"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        assert!(key.contains("/repos/acme/slow/pulls") && key.contains(" body=sha256:"), "{key}");
    }
}

/// What the user allowed is published, and only that. A package nobody can
/// read is said to be one, also when the session may not write either.
#[test]
fn an_approved_package_is_published() {
    let f = setup("protocol = \"registry\"\nmethods = [\"GET\", \"PUT\"]");
    let put = |what: &str| {
        format!(
            "printf '{what}' | curl -sS -o /dev/null -w '%{{http_code}} ' -X PUT --data-binary @- https://up.example:{}/left-pad; ",
            f.other.port
        )
    };
    let script = format!(
        "{}{}i=0; while [ ! -f approved ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; {}{}",
        both_labels(f.api.port),
        put("\\377\\376one"),
        put("\\377\\376two"),
        put("\\377\\376one"),
    );
    let child = f.h.spawn_sh(&script);
    let id = wait_for(Duration::from_secs(60), || {
        let e = f.h.events().into_iter().find(|e| e.kind == EventKind::ApprovalRequested)?;
        Some(e.detail["approval"].as_str()?.to_string())
    })
    .expect("a pending approval");
    let r = f.h.broker(&["approve", &id, "--yes"]);
    assert!(r.code == 0 && r.stdout.contains("body of 5 bytes that is binary"), "{r:?}");
    std::fs::write(f.h.repo_path().join("approved"), b"").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "403 403 200");
    assert_eq!(f.other.seen().iter().map(|s| s.body.clone()).collect::<Vec<_>>(), [b"\xff\xfeone".to_vec()]);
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

/// The agent is gone and the server has not answered yet: what went through
/// a connection that is only passed on is on record before the end is.
#[test]
fn a_cut_off_connection_is_on_record_before_the_end() {
    let f = setup("");
    let r = f.h.sh(&format!("curl -skS -o /dev/null https://up.example:{}/slow & sleep 2", f.other.port));
    assert_eq!(r.code, 0, "{r:?}");
    let evs = f.h.events();
    let at = |k: EventKind| evs.iter().position(|e| e.kind == k);
    let (out, stop) = (at(EventKind::RequestOutcome).expect("the outcome"), at(EventKind::SessionStop).unwrap());
    assert!(out < stop, "{out} {stop}");
    assert!(evs[out].detail["bytes_out"].as_u64() > Some(100) && evs[out].detail["bytes_in"].as_u64() > Some(100));
}
