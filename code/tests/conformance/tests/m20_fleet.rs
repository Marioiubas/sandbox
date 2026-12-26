//! Fleet revocation and editions of managed files, end to end (ADR-086).
//!
//! - A new `revocations.json` ends the running sessions it names within
//!   seconds and refuses them from then on; others run on.
//! - A list that cannot be used refuses every session and ends none.
//! - Neither a list nor governance goes back to an older edition, also after
//!   the daemon was restarted.
//! - Governance can require a list, and stops being usable at its time.
//!
//! As in `m11_governance`, the managed directory is a temporary one, which
//! only debug builds honour.

use audit::EventKind;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use conformance::m1::*;
use conformance::*;
use execspec::{ExecutionResult, FailureReason, State};
use ring::signature::RsaKeyPair;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

const ISS: &str = "https://ci.example.test";

struct Managed(tempfile::TempDir);

impl Managed {
    fn new() -> Self {
        let d = tempfile::Builder::new().prefix("bkf.").tempdir_in("/tmp").unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        Managed(d)
    }

    /// As device management replaces a file: written beside it, then renamed.
    fn write(&self, name: &str, body: &str) {
        let tmp = self.0.path().join("new");
        std::fs::write(&tmp, body).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::rename(&tmp, self.0.path().join(name)).unwrap();
    }

    fn list(&self, serial: u64, revoked: Value) {
        self.write("revocations.json", &list(serial, revoked).to_string());
    }

    fn harness(&self) -> Harness {
        Harness::with_daemon_env("version = 1\n", &[("BROKER_GOVERNANCE_DIR", &self.0.path().display().to_string())])
    }
}

fn list(serial: u64, revoked: Value) -> Value {
    json!({"version": "broker.revocations/v1", "issuer": "acme-it", "serial": serial, "revoked": revoked})
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// A session that writes `<name>.up` and then runs until it is ended.
fn long(name: &str) -> String {
    format!("touch {name}.up; while [ ! -f {name}.go ]; do sleep 0.05; done")
}

fn wait_up(repo: &Path, name: &str) {
    let up = || repo.join(format!("{name}.up")).exists().then_some(());
    wait_for(Duration::from_secs(60), up).unwrap_or_else(|| panic!("{name} never ran"));
}

fn ended(c: &mut Child, within: Duration) -> Option<Duration> {
    let from = Instant::now();
    wait_for(within, || c.try_wait().unwrap()).map(|_| from.elapsed())
}

/// A throwaway key for this test run only, and a token of `sub` signed by it.
fn signer(h: &Harness) -> impl Fn(&str) -> String {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let out = std::process::Command::new("openssl").args(["genrsa", "2048"]).output().expect("openssl on PATH");
    let k = match PrivateKeyDer::from_pem_slice(&out.stdout).unwrap() {
        PrivateKeyDer::Pkcs1(k) => RsaKeyPair::from_der(k.secret_pkcs1_der()).unwrap(),
        PrivateKeyDer::Pkcs8(k) => RsaKeyPair::from_pkcs8(k.secret_pkcs8_der()).unwrap(),
        _ => panic!("unexpected key format"),
    };
    let p: ring::rsa::PublicKeyComponents<Vec<u8>> = k.public().into();
    let jwks = json!({"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
                                "n": URL_SAFE_NO_PAD.encode(&p.n), "e": URL_SAFE_NO_PAD.encode(&p.e)}]});
    h.write_secret("ci-jwks.json", jwks.to_string().as_bytes());
    h.set_config(&format!(
        "version = 1\n[[identity.oidc]]\nissuer = \"{ISS}\"\naudience = \"broker-test\"\njwks_file = \"ci-jwks.json\"\n"
    ));
    move |sub| {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let claims = json!({"iss": ISS, "aud": "broker-test", "sub": sub, "iat": now() - 5, "exp": now() + 600});
        let input = format!("{}.{}", enc(json!({"alg": "RS256", "kid": "k1", "typ": "JWT"})), enc(claims));
        let mut sig = vec![0u8; k.public().modulus_len()];
        let rng = ring::rand::SystemRandom::new();
        k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

#[test]
fn a_revoked_user_is_ended_and_refused_and_nobody_else() {
    let m = Managed::new();
    let h = m.harness();
    let token = signer(&h);
    let run_as = |sub: &str, script: String| {
        h.run_argv(None, &["/bin/sh".into(), "-c".into(), script], &[("BROKER_IDENTITY_TOKEN", &token(sub))])
    };
    std::thread::scope(|s| {
        let alice = s.spawn(|| (run_as("alice", long("alice")), Instant::now()));
        let bob = s.spawn(|| run_as("bob", long("bob")));
        let mut local = h.spawn_sh(&long("local"));
        for who in ["alice", "bob", "local"] {
            wait_up(&h.repo_path(), who);
        }
        let told = Instant::now();
        m.list(1, json!([{"kind": "principal", "issuer": ISS, "subject": "alice"}]));
        let (r, at) = alice.join().unwrap();
        println!("MEASURED fleet_revocation_ms={}", (at - told).as_millis());
        assert_ne!(r.code, 0, "ended, not finished: {r:?}");
        assert!(at - told < Duration::from_secs(20), "{:?}", at - told);
        // Twice the poll later, the others still run.
        std::thread::sleep(Duration::from_secs(2));
        assert!(!bob.is_finished() && local.try_wait().unwrap().is_none(), "nobody else is ended");
        for who in ["bob", "local"] {
            std::fs::write(h.repo_path().join(format!("{who}.go")), b"").unwrap();
        }
        assert_eq!(bob.join().unwrap().code, 0);
        assert!(local.wait().unwrap().success());
    });
    let r = run_as("alice", "true".into());
    assert!(r.code == 125 && r.stderr.contains("acme-it #1"), "{r:?}");
    assert_eq!(run_as("bob", "true".into()).code, 0);
    assert_eq!(h.sh("true").code, 0);

    let evs = h.events();
    let edition: Vec<_> = evs.iter().filter(|e| e.kind == EventKind::FleetEdition).collect();
    assert_eq!(edition.len(), 1, "on record once: {edition:?}");
    assert_eq!((&edition[0].detail["serial"], &edition[0].detail["entries"]), (&json!(1), &json!(1)));
    let stop: Vec<_> =
        evs.iter().filter(|e| e.kind == EventKind::SessionStop && e.detail.contains_key("ended")).collect();
    assert_eq!(stop.len(), 1, "{stop:?}");
    assert_eq!(stop[0].enduser.as_deref(), Some("alice"));
    assert_eq!(stop[0].detail["ended"], "revoked by the fleet's revocation list");
    h.verify_audit().unwrap();

    // It is listed no longer: the fleet has taken it back.
    m.list(2, json!([]));
    assert_eq!(run_as("alice", "true".into()).code, 0);
}

#[test]
fn a_list_that_cannot_be_used_starts_nothing_and_ends_nothing() {
    let m = Managed::new();
    let h = m.harness();
    let show = |h: &Harness| h.broker(&["governance", "show"]);
    assert_eq!((h.sh("true").code, show(&h).code), (0, 0), "no list, no difference");
    m.list(3, json!([]));
    let mut runs = h.spawn_sh(&long("runs"));
    wait_up(&h.repo_path(), "runs");
    let everything = json!([{"kind": "everything"}]);
    let mut stale = list(4, everything.clone());
    stale["valid_until"] = json!(now() - 1);
    let mut typo = list(4, json!([]));
    typo["valid_untill"] = json!(now() + 600);
    for (body, says, what) in [
        ("{".to_string(), "not a broker.revocations/v1", "half-written"),
        (typo.to_string(), "unknown field", "a misspelt field"),
        (list(2, everything.clone()).to_string(), "older", "an older edition"),
        (list(3, everything).to_string(), "same serial", "another file with the same serial"),
        (stale.to_string(), "valid until", "one that is no longer valid"),
    ] {
        m.write("revocations.json", &body);
        let r = h.sh("true");
        assert!(r.code == 125 && r.stderr.contains(says), "{what}: {r:?}");
        assert!(h.refusals().last().unwrap().contains(says), "{what}, on the record: {:?}", h.refusals());
        std::thread::sleep(Duration::from_millis(1200)); // read while it runs
        assert!(runs.try_wait().unwrap().is_none(), "{what} ended a session");
        let r = show(&h);
        assert!(r.code == 1 && r.stdout.contains("UNUSABLE") && r.stdout.contains(says), "{what}: {r:?}");
    }
    let file = m.0.path().join("revocations.json");
    std::fs::write(&file, list(5, json!([])).to_string()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("writable"), "{r:?}");
    m.list(5, json!([]));
    assert_eq!((h.sh("true").code, show(&h).code), (0, 0));
    m.list(6, json!([{"kind": "everything"}]));
    assert!(ended(&mut runs, Duration::from_secs(20)).is_some(), "and the next one in force does end it");
    assert_eq!(h.sh("true").code, 125);
    assert_eq!(h.refusals().len(), 7, "each refusal once: {:?}", h.refusals());
}

#[test]
fn no_edition_goes_back_after_a_restart() {
    let m = Managed::new();
    let h = m.harness();
    let gov = |serial: u64, extra: Value| {
        let mut g = json!({"version": "broker.governance/v1", "issuer": "acme-it", "id": "g", "serial": serial});
        g.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        m.write("governance.json", &g.to_string());
    };
    gov(7, json!({}));
    m.list(7, json!([]));
    assert_eq!(h.sh("true").code, 0);
    let r = h.broker(&["daemon", "stop"]);
    assert_eq!(r.code, 0, "{r:?}");
    gov(6, json!({}));
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("governance") && r.stderr.contains("older"), "{r:?}");
    gov(7, json!({}));
    m.list(6, json!([]));
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("revocation list") && r.stderr.contains("older"), "{r:?}");

    // Governance may require a list, and has a time of its own.
    m.list(7, json!([]));
    gov(8, json!({"require": {"revocations": true}}));
    assert_eq!(h.sh("true").code, 0);
    std::fs::remove_file(m.0.path().join("revocations.json")).unwrap();
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("requires one"), "{r:?}");
    gov(9, json!({"valid_until": now() - 1}));
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("valid until"), "{r:?}");
    assert_eq!(h.broker(&["governance", "show"]).code, 1);
    gov(10, json!({"valid_until": now() + 600}));
    assert_eq!(h.sh("true").code, 0);
    // One from before there were serials is older too.
    m.write("governance.json", &json!({"version": "broker.governance/v1", "issuer": "acme-it", "id": "g"}).to_string());
    let r = h.sh("true");
    assert!(r.code == 125 && r.stderr.contains("no serial"), "{r:?}");
}

/// An MCP server is a session of its own: revoking the governance it started
/// under ends it, and its agent, which started under another one, goes on.
#[test]
fn a_server_is_held_to_the_governance_it_started_under() {
    let m = Managed::new();
    let gov = |id: &str| json!({"version": "broker.governance/v1", "issuer": "acme-it", "id": id}).to_string();
    m.write("governance.json", &gov("first"));
    let h = m.harness();
    let server = h.bins.broker.parent().unwrap().join("fake-mcp-server");
    h.set_config(&format!("version = 1\n[mcp.work]\ncommand = [\"{}\"]\n", server.display()));
    let stub = format!("{} mcp connect work", h.bins.broker.display());
    // The stub's input stays open, so only the server's end can end it.
    let connect = format!("mkfifo in; {stub} < in > /dev/null & exec 3> in; wait $!; touch went-on");
    let mut agent = h.spawn_sh(&format!("{}; {connect}; sleep 1", long("agent")));
    wait_up(&h.repo_path(), "agent");
    m.write("governance.json", &gov("second"));
    std::fs::write(h.repo_path().join("agent.go"), b"").unwrap();
    let up = || h.events().iter().any(|e| e.reason == Some(audit::Reason::McpManifestUnapproved)).then_some(());
    wait_for(Duration::from_secs(60), up).expect("the server is up");
    m.list(1, json!([{"kind": "governance", "digest": execspec::policy_digest(gov("second").as_bytes())}]));
    let on = || h.repo_path().join("went-on").exists().then_some(());
    wait_for(Duration::from_secs(20), on).expect("the server ends and its agent goes on");
    assert!(agent.wait().unwrap().success(), "the agent ends by itself");
}

#[test]
fn a_brokered_attempt_is_revoked_by_the_fleet() {
    let m = Managed::new();
    let gov = json!({"version": "broker.governance/v1", "issuer": "acme-it", "id": "g"}).to_string();
    m.write("governance.json", &gov);
    let h = m.harness();
    let ws = tempfile::Builder::new().prefix("ws.").tempdir_in("/tmp").unwrap();
    let ws = ws.path().canonicalize().unwrap();
    let files = h.config_dir().parent().unwrap().join("fleet");
    std::fs::create_dir_all(&files).unwrap();
    let policy = std::fs::read(h.config_dir().join("broker.toml")).unwrap();
    let request = |attempt: &str, script: &str, with: Value| {
        let mut r = json!({
            "version": "broker.exec/v1", "workspace_id": "w", "workload_id": "j", "attempt_id": attempt,
            "argv": ["sh", "-c", script], "workspace": ws.display().to_string(), "isolation": conformance::tier(),
            "policy_digest": execspec::policy_digest(&policy), "not_after": now() + 300,
        });
        r.as_object_mut().unwrap().extend(with.as_object().unwrap().clone());
        let p = files.join(format!("{attempt}.json"));
        std::fs::write(&p, r.to_string()).unwrap();
        p.display().to_string()
    };
    let exec_with = |attempt: &str, script: &str, with: Value| -> ExecutionResult {
        let (rq, rs) = (request(attempt, script, with), files.join(format!("{attempt}.res.json")));
        let out = h.broker(&["exec", "--request", &rq, "--result", &rs.display().to_string()]);
        let res = std::fs::read(&rs).unwrap_or_else(|e| panic!("no result ({e}): {out:?}"));
        serde_json::from_slice(&res).unwrap()
    };
    let exec = |attempt: &str, script: &str| exec_with(attempt, script, json!({}));
    let caps = || -> Value { serde_json::from_str(&h.broker(&["capabilities", "--json"]).stdout).unwrap() };
    assert!(caps()["features"].as_array().unwrap().contains(&json!("fleet_revocations/v1")));
    assert!(caps().get("fleet_revocations").is_none());

    let of =
        |attempt: &str| json!({"kind": "workload", "workspace_id": "w", "workload_id": "j", "attempt_id": attempt});
    std::thread::scope(|s| {
        let a1 = s.spawn(|| exec("a1", &long("a1")));
        wait_up(&ws, "a1");
        m.list(1, json!([of("a1")]));
        let res = a1.join().unwrap();
        let failure = res.failure.clone().unwrap();
        assert_eq!((res.state, failure.reason), (State::Cancelled, FailureReason::Revoked), "{res:?}");
        assert_eq!(failure.message, "revoked by the fleet's revocation list");
    });
    assert_eq!(caps()["fleet_revocations"]["serial"], 1, "a scheduler sees that it has arrived");
    let again = exec("a1", "touch again");
    assert_eq!((again.state, again.failure.unwrap().reason), (State::Refused, FailureReason::Revoked));
    assert!(!ws.join("again").exists());
    let plan = h.broker(&["exec", "--request", &request("a1", "true", json!({})), "--plan"]);
    let plan: Value = serde_json::from_str(&plan.stdout).unwrap_or_else(|e| panic!("{e}: {plan:?}"));
    assert_eq!((&plan["admitted"], &plan["failure"]["reason"]), (&json!(false), &json!("revoked")));
    assert_eq!(exec("a2", "true").state, State::Succeeded);

    // What governance or the list refuses takes no fence, so the attempt that
    // runs goes on (I2: nothing starts, and nothing is ended by it).
    std::thread::scope(|s| {
        let f1 = s.spawn(|| exec_with("f1", &long("f1"), json!({"fence": 1, "workload_id": "k"})));
        wait_up(&ws, "f1");
        m.write("governance.json", &gov.replace('}', ", \"require\": {\"revocations\": true}}"));
        std::fs::remove_file(m.0.path().join("revocations.json")).unwrap();
        for (attempt, says) in [("f2", "requires one"), ("f3", "governance")] {
            let plan = h.broker(&[
                "exec",
                "--request",
                &request(attempt, "true", json!({"fence": 2, "workload_id": "k"})),
                "--plan",
            ]);
            let plan: Value = serde_json::from_str(&plan.stdout).unwrap_or_else(|e| panic!("{e}: {plan:?}"));
            assert_eq!(plan["admitted"], false, "{plan}");
            let r = exec_with(attempt, "true", json!({"fence": 2, "workload_id": "k"}));
            let failure = r.failure.unwrap();
            assert_eq!((r.state, failure.reason), (State::Refused, FailureReason::LaunchRefused));
            assert!(failure.message.contains(says), "{failure:?}");
            m.write("governance.json", "{");
        }
        assert!(!f1.is_finished(), "a refused start ended the attempt that ran");
        std::fs::write(ws.join("f1.go"), b"").unwrap();
        assert_eq!(f1.join().unwrap().state, State::Succeeded);
        m.write("governance.json", &gov);
        m.list(1, json!([of("a1")]));
    });

    // What runs under governance that is not to be used any more ends, and
    // starts again under what replaced it.
    std::thread::scope(|s| {
        let a3 = s.spawn(|| exec("a3", &long("a3")));
        wait_up(&ws, "a3");
        m.write("governance.json", &gov.replace("\"g\"", "\"h\""));
        m.list(2, json!([{"kind": "governance", "digest": execspec::policy_digest(gov.as_bytes())}]));
        assert_eq!(a3.join().unwrap().failure.unwrap().reason, FailureReason::Revoked);
    });
    assert_eq!(exec("a4", "true").state, State::Succeeded);
    m.write("revocations.json", "{");
    let r = exec("a5", "true");
    assert_eq!((r.state, r.failure.unwrap().reason), (State::Refused, FailureReason::LaunchRefused));
}
