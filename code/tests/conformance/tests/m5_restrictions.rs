//! External restriction overlays end to end (ADR-052): `restrictions.json`
//! in the broker's config directory narrows every session; a destination
//! the user policy allows but the overlay does not is denied and recorded
//! as `external_restriction`; an overlay that does not parse refuses the
//! session; the overlay cannot be changed from inside a session.

use audit::Reason;
use conformance::fs_fixture::{assert_denied_or, assert_read_denied};
use conformance::{Harness, Upstream, config_with_upstream};
use std::sync::atomic::Ordering;

fn overlay(hosts: &[&str]) -> String {
    let allow: Vec<_> = hosts.iter().map(|h| serde_json::json!({ "host": h })).collect();
    serde_json::json!({
        "version": "broker.restrictions/v1", "issuer": "aegisq", "id": "test-overlay",
        "source_digest": format!("sha256:{}", "b".repeat(64)), "allow": allow,
    })
    .to_string()
}

#[test]
fn an_overlay_narrows_every_session_and_cannot_be_edited_from_inside() {
    let up = Upstream::start();
    let other = Upstream::start();
    let extra = format!(
        "[[egress]]\nid = \"other\"\nhost = \"other.test\"\nports = [{}]\naddrs = [\"127.0.0.1\"]\nallow_addr_classes = [\"loopback\"]\n",
        other.port
    );
    let h = Harness::new(&config_with_upstream(up.port, &extra));
    let file = h.config_dir().join("restrictions.json");
    std::fs::write(&file, overlay(&["allowed.test"])).unwrap();
    let connect = |host: &str, port: u16| h.probe(&["proxy", "connect", host, &port.to_string(), host]);

    assert!(connect("allowed.test", up.port).allowed(), "allowed by both");
    assert!(connect("other.test", other.port).denied(), "allowed by policy, not by the overlay");
    assert_eq!(other.accepts.load(Ordering::SeqCst), 0, "other.test saw a connection");
    assert!(h.deny_reasons().contains(&Reason::ExternalRestriction), "{:?}", h.deny_reasons());
    let start = h.events().into_iter().find(|e| e.kind == audit::EventKind::SessionStart).unwrap();
    assert!(start.detail["grants"].to_string().contains("restrictions: aegisq/test-overlay"), "{start:?}");

    // From inside a session the overlay is neither readable nor writable
    // (on Linux the config directory is absent from the sandbox's view, so
    // the refusal is ENOENT for a file that exists on the host).
    let path = file.display().to_string();
    assert_read_denied(&h.probe(&["read", &path]), &file, "read the overlay");
    assert!(file.is_file());
    assert_denied_or(&h.probe(&["write", &path]), "write the overlay", &["ENOENT"]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), overlay(&["allowed.test"]));

    // An overlay that does not parse refuses the session (fail closed).
    std::fs::write(&file, "{\"version\": \"broker.restrictions/v1\"").unwrap();
    let r = h.probe(&["write", &h.repo_path().join("x").display().to_string()]);
    assert_eq!(r.code, 125, "a broken overlay must refuse the launch: {r:?}");
    assert!(r.stderr.contains("restriction overlay"), "{r:?}");
    let why = h.refusals();
    assert!(why.len() == 1 && why[0].contains("restriction overlay"), "on the record: {why:?}");
}
