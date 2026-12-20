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

fn v2(persistent: Value, destinations: Value) -> Value {
    json!({
        "version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-1",
        "source_digest": format!("sha256:{}", "a".repeat(64)), "stage": "static", "data": "synthetic",
        "persistent": persistent, "destinations": destinations,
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

/// Persistent restrictions bind every destination; obligations close the
/// destination they name, which the broker cannot serve (it applies no
/// transforms). A request never bound for it is not obliged by it; one that
/// was is (see the reroute tests below).
#[test]
fn persistent_restrictions_bind_everywhere_and_obligations_close_their_destination() {
    let o = parse(&v2(
        json!({"allow": [{"host": "api.anthropic.com"}, {"host": "*.github.com"}, {"host": "pypi.org"}]}),
        json!([{"host": "api.anthropic.com", "obligations": [{"kind": "redact", "categories": ["pii.email"], "parts": [0, 2]}]}]),
    ))
    .unwrap();
    let p = policy(&[&o]);
    assert_eq!(decide(&p, "api.anthropic.com"), Err(Reason::TransformRequired), "obligation not dischargeable");
    // A request that was never bound for the obligated destination.
    assert_eq!(decide(&p, "api.github.com"), Ok(()));
    // Anything outside the persistent set stays denied.
    assert_eq!(decide(&p, "paste.example"), Err(Reason::ExternalRestriction));
    // Nothing the policy lacks is ever granted.
    assert!(decide(&p, "evil.example").is_err());
}

fn host_overlay() -> Overlay {
    parse(&v2(
        json!({"allow": [{"host": "api.anthropic.com"}, {"host": "*.github.com"}, {"host": "pypi.org"}]}),
        json!([
            {"host": "api.anthropic.com", "ports": [443], "obligations": [{"kind": "redact", "categories": ["pii.email"]}]},
            {"host": "*.github.com", "evidence": ["classification"]},
        ]),
    ))
    .unwrap()
}

fn task(request: Value) -> Overlay {
    let mut t = v2(
        json!({"allow": [{"host": "api.anthropic.com"}, {"host": "*.github.com"}, {"host": "pypi.org"}]}),
        json!([]),
    );
    t["request"] = request;
    parse(&t).unwrap().in_layer("task")
}

const ALL: [&str; 4] = ["api.anthropic.com", "api.github.com", "pypi.org", "paste.example"];

/// Negative fixture "reroute": a request rerouted away from an obligated
/// destination keeps that destination's protections. Obligations
/// accumulate by union, the broker cannot discharge them, so every
/// destination is denied, the reroute target included.
#[test]
fn a_reroute_keeps_the_original_destinations_protections() {
    let host = host_overlay();
    let t = task(json!({"rerouted_from": ["api.anthropic.com"]})).carry_reroutes([&host]);
    assert_eq!(t.composition.as_ref().unwrap().carried_from, ["api.anthropic.com"]);
    for order in [[&host, &t], [&t, &host]] {
        let p = policy(&order);
        for h in ["api.anthropic.com", "api.github.com", "pypi.org"] {
            assert_eq!(decide(&p, h), Err(Reason::TransformRequired), "{h}: the reroute dropped a protection");
        }
        assert!(decide(&p, "paste.example").is_err());
    }
    // Before the carry, the reroute target would have been open: the carry
    // is what keeps the protection.
    let uncarried = task(json!({"rerouted_from": ["api.anthropic.com"]}));
    assert_eq!(decide(&policy(&[&host, &uncarried]), "pypi.org"), Ok(()));
}

/// Negative fixture "fallback": a fallback from a destination whose
/// protection is a wildcard entry, or one the request's own restrictions
/// bind, is carried the same way; a port difference never drops it.
#[test]
fn a_fallback_keeps_the_original_destinations_protections() {
    let host = host_overlay();
    let t = task(json!({"rerouted_from": ["api.github.com"]})).carry_reroutes([&host]);
    let p = policy(&[&host, &t]);
    assert!(ALL.iter().all(|h| decide(&p, h).is_err()));
    assert_eq!(decide(&p, "pypi.org"), Err(Reason::TransformRequired));
    // Bound by the task's own destinations, no host overlay at all.
    let mut own = v2(
        json!({"allow": [{"host": "pypi.org"}, {"host": "api.anthropic.com"}]}),
        json!([{"host": "api.anthropic.com", "ports": [8443], "obligations": [{"kind": "drop-field"}]}]),
    );
    own["request"] = json!({"rerouted_from": ["api.anthropic.com"]});
    let own = parse(&own).unwrap().in_layer("task").carry_reroutes([]);
    assert_eq!(decide(&policy(&[&own]), "pypi.org"), Err(Reason::TransformRequired));
    // A reroute from a destination nobody obliged carries nothing.
    let free = task(json!({"rerouted_from": ["pypi.org"]})).carry_reroutes([&host]);
    assert_eq!(decide(&policy(&[&host, &free]), "pypi.org"), Ok(()));
}

/// Request-specific obligations travel with the request: every destination
/// is denied, since the broker cannot verify them. "Missing evidence":
/// required evidence is never presumed.
#[test]
fn request_obligations_and_missing_evidence_deny_every_destination() {
    for request in [
        json!({"obligations": [{"kind": "pseudonymize", "categories": ["pii.name"], "parts": [1]}]}),
        json!({"evidence": ["transformation"]}),
        json!({"evidence": ["classification"], "rerouted_from": ["pypi.org"]}),
    ] {
        let p = policy(&[&task(request.clone()).carry_reroutes([])]);
        for h in ALL {
            assert!(decide(&p, h).is_err(), "{request}: {h} must be denied");
        }
        assert_eq!(decide(&p, "pypi.org"), Err(Reason::TransformRequired), "{request}");
    }
    // A destination that requires evidence stays closed: none is accepted.
    let p = policy(&[&host_overlay()]);
    assert_eq!(decide(&p, "api.github.com"), Err(Reason::TransformRequired));
}

/// "Mismatched payloads" and claimed fulfilment: no field presents
/// evidence, so an overlay claiming that obligations were met (with
/// digests that match or not) is refused, as are malformed requests.
#[test]
fn claimed_fulfilment_and_malformed_requests_are_refused() {
    let base = v2(json!({"allow": []}), json!([]));
    let fulfil = json!({
        "request_id": "req-1", "parts": ["p0"], "input_digest": format!("sha256:{}", "1".repeat(64)),
        "output_digest": format!("sha256:{}", "2".repeat(64)), "policy_digest": format!("sha256:{}", "3".repeat(64)),
        "destination": "api.anthropic.com", "obligations": ["redact"],
    });
    let cases = [
        json!({"obligations": [{"kind": "redact"}], "fulfilment": fulfil.clone()}),
        json!({"evidence": ["transformation"], "evidence_presented": fulfil.clone()}),
        json!({}),
        json!({"rerouted_from": ["*.github.com"]}),
        json!({"rerouted_from": ["not a host"]}),
        json!({"obligations": [{"kind": "encrypt"}]}),
        json!({"evidence": ["attested"]}),
    ];
    for request in cases {
        let mut bad = base.clone();
        bad["request"] = request.clone();
        assert!(parse(&bad).is_err(), "request = {request} must be refused");
    }
    let mut bad = base.clone();
    bad["destinations"] = json!([{"host": "pypi.org", "obligations": [{"kind": "redact"}], "fulfilment": fulfil}]);
    assert!(parse(&bad).is_err());
}

/// Sandbox policy, the host's overlay and a task's restrictions compose by
/// intersection: each only removes destinations.
#[test]
fn overlays_compose_by_intersection() {
    let host = parse(&v2(json!({"allow": [{"host": "api.anthropic.com"}, {"host": "pypi.org"}]}), json!([]))).unwrap();
    let task = parse(&v2(json!({"allow": [{"host": "pypi.org"}, {"host": "paste.example"}]}), json!([])))
        .unwrap()
        .in_layer("task");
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
    let ok = v2(json!({"allow": []}), json!([]));
    assert!(parse(&ok).is_ok());
    let cases: [(&str, Value); 8] = [
        ("stage", json!("decisions")),
        ("data", json!("production")),
        ("extra", json!(1)),
        ("persistent", json!({"allow": [], "min_isolation": "native"})),
        ("persistent", json!({"allow": [], "fallback": "broker"})),
        ("destinations", json!([{"host": "pypi.org"}])),
        ("destinations", json!([{"host": "pypi.org", "obligations": [{"kind": "encrypt"}]}])),
        ("destinations", json!([{"host": "pypi.org", "evidence": ["vibes"]}])),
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
    let o = parse(&v2(json!({"allow": [], "min_isolation": "container"}), json!([]))).unwrap();
    let c = o.composition.unwrap();
    assert!(!c.admits_tier("broker") && !c.admits_tier("native") && !c.admits_tier(""));
    assert!(c.admits_tier("container") && c.admits_tier("microvm"));
    let none = parse(&v2(json!({"allow": []}), json!([]))).unwrap().composition.unwrap();
    assert!(none.admits_tier("broker"));
}
