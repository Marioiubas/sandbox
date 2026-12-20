use super::super::Overlay;
use crate::config::parse_policy_str;
use crate::egress::EgressPolicy;
use audit::Reason;
use netguard::canon_host;
use serde_json::{Value, json};

const POLICY: &str = r#"
version = 1
[[egress]]
host = "api.anthropic.com"
[[egress]]
host = "*.github.com"
[[egress]]
host = "pypi.org"
[[egress]]
host = "paste.example"
"#;

fn v2(persistent: Value) -> Value {
    json!({
        "version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-1",
        "source_digest": format!("sha256:{}", "a".repeat(64)), "stage": "static", "data": "synthetic",
        "persistent": persistent,
    })
}

fn parse(v: &Value) -> Result<Overlay, String> {
    Overlay::parse(v.to_string().as_bytes())
}

fn policy(overlays: &[&Overlay]) -> EgressPolicy {
    let p = parse_policy_str(POLICY).unwrap();
    overlays
        .iter()
        .fold(EgressPolicy::compile([("user", p.egress.as_slice())]).unwrap(), |e, o| e.with_restrictions(o).unwrap())
}

fn decide(p: &EgressPolicy, host: &str) -> Result<(), Reason> {
    p.admit_host(&canon_host(host.as_bytes()).unwrap(), 443).map(|_| ()).map_err(|(r, _)| r)
}

/// Persistent restrictions bind every destination, so a reroute or a
/// fallback to another host stays inside them; a v2 overlay has no place
/// for destination-bound obligations (they travel with the request).
#[test]
fn persistent_restrictions_bind_every_destination() {
    let o = parse(&v2(json!({"allow": [{"host": "api.anthropic.com"}, {"host": "*.github.com"}]}))).unwrap();
    let p = policy(&[&o]);
    assert_eq!(decide(&p, "api.anthropic.com"), Ok(()));
    assert_eq!(decide(&p, "api.github.com"), Ok(()));
    assert_eq!(decide(&p, "paste.example"), Err(Reason::ExternalRestriction), "a reroute target outside them");
    assert!(decide(&p, "evil.example").is_err());
    let mut with = v2(json!({"allow": []}));
    with["destinations"] = json!([{"host": "api.anthropic.com", "obligations": [{"kind": "redact"}]}]);
    assert!(parse(&with).is_err(), "obligations are request-specific, never destination-bound in an overlay");
}

/// Sandbox policy, the host's overlay and a task's restrictions compose by
/// intersection: each only removes destinations.
#[test]
fn overlays_compose_by_intersection() {
    let host = parse(&v2(json!({"allow": [{"host": "api.anthropic.com"}, {"host": "pypi.org"}]}))).unwrap();
    let task =
        parse(&v2(json!({"allow": [{"host": "pypi.org"}, {"host": "paste.example"}]}))).unwrap().in_layer("task");
    for order in [[&host, &task], [&task, &host]] {
        let p = policy(&order);
        assert_eq!(decide(&p, "pypi.org"), Ok(()));
        for h in ["api.anthropic.com", "paste.example", "api.github.com"] {
            assert!(decide(&p, h).is_err(), "{h} is outside the intersection");
        }
    }
}

/// Live decisions and real data stay gated; a v2 overlay is parsed strictly.
#[test]
fn only_static_synthetic_restrictions_are_accepted() {
    let ok = v2(json!({"allow": []}));
    assert!(parse(&ok).is_ok());
    let cases: [(&str, Value); 5] = [
        ("stage", json!("decisions")),
        ("data", json!("production")),
        ("extra", json!(1)),
        ("persistent", json!({"allow": [], "min_isolation": "native"})),
        ("persistent", json!({"allow": [], "fallback": "broker"})),
    ];
    for (k, v) in cases {
        let mut bad = ok.clone();
        bad[k] = v.clone();
        assert!(parse(&bad).is_err(), "{k} = {v} must be refused");
    }
}

/// The isolation floor is persistent: no tier below it, and no fallback.
#[test]
fn the_isolation_floor_admits_only_tiers_at_or_above_it() {
    let o = parse(&v2(json!({"allow": [], "min_isolation": "container"}))).unwrap();
    let c = o.composition.unwrap();
    assert!(!c.admits_tier("broker") && !c.admits_tier("native") && !c.admits_tier(""));
    assert!(c.admits_tier("container") && c.admits_tier("microvm"));
    let none = parse(&v2(json!({"allow": []}))).unwrap().composition.unwrap();
    assert!(none.admits_tier("broker"));
}
