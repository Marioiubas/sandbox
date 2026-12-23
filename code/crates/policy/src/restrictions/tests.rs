use super::*;
use crate::config::parse_policy_str;
use crate::egress::EgressPolicy;
use audit::Reason;
use netguard::canon_host;

type Mutation = Box<dyn Fn(&mut serde_json::Value)>;

const POLICY: &str = r#"
version = 1
[[egress]]
host = "api.anthropic.com"
[[egress]]
host = "*.github.com"
ports = [443, 8443]
[[egress]]
host = "pypi.org"
"#;

fn digest() -> String {
    format!("sha256:{}", "a".repeat(64))
}

fn overlay(allow: serde_json::Value) -> Overlay {
    let v = serde_json::json!({
        "version": VERSION, "issuer": "aegisq", "id": "corp-prod-1",
        "source_digest": digest(), "allow": allow,
    });
    Overlay::parse(v.to_string().as_bytes()).unwrap()
}

fn policy(o: Option<&Overlay>) -> EgressPolicy {
    let p = parse_policy_str(POLICY).unwrap();
    let e = EgressPolicy::compile([("user", p.egress.as_slice())]).unwrap();
    match o {
        Some(o) => e.with_restrictions(o).unwrap(),
        None => e,
    }
}

fn decide(p: &EgressPolicy, host: &str, port: u16) -> Result<(), Reason> {
    p.admit_host(&canon_host(host.as_bytes()).unwrap(), port).map(|_| ()).map_err(|(r, _)| r)
}

/// The overlay narrows: a host the policy allows but the overlay does not
/// is denied as `external_restriction`; one both allow passes.
#[test]
fn an_overlay_only_narrows() {
    let o = overlay(serde_json::json!([{"host": "api.anthropic.com"}, {"host": "*.github.com", "ports": [443]}]));
    let p = policy(Some(&o));
    assert_eq!(decide(&p, "api.anthropic.com", 443), Ok(()));
    assert_eq!(decide(&p, "api.github.com", 443), Ok(()));
    assert_eq!(decide(&p, "api.github.com", 8443), Err(Reason::ExternalRestriction), "port outside the overlay");
    assert_eq!(decide(&p, "pypi.org", 443), Err(Reason::ExternalRestriction));
    // Without the overlay the same policy allows all three.
    let plain = policy(None);
    for (h, port) in [("pypi.org", 443), ("api.github.com", 8443)] {
        assert_eq!(decide(&plain, h, port), Ok(()), "{h}:{port}");
    }
}

/// The overlay never grants: a host it lists but the policy does not is
/// still denied, for the policy's reason.
#[test]
fn an_overlay_never_grants() {
    let o = overlay(serde_json::json!([{"host": "evil.test"}, {"host": "pypi.org"}]));
    let p = policy(Some(&o));
    assert_eq!(decide(&p, "evil.test", 443), Err(Reason::HostNotAllowed));
    assert_eq!(decide(&p, "pypi.org", 443), Ok(()));
}

/// An empty overlay allows nothing; it is a restriction, not an absence.
#[test]
fn an_empty_overlay_denies_everything() {
    let p = policy(Some(&overlay(serde_json::json!([]))));
    for h in ["api.anthropic.com", "api.github.com", "pypi.org"] {
        assert_eq!(decide(&p, h, 443), Err(Reason::ExternalRestriction), "{h}");
    }
}

/// Strict parsing: an unknown field, another version, a pattern the
/// canonicaliser refuses, port 0, a bad digest or empty ids are refused.
#[test]
fn overlays_are_parsed_strictly() {
    let good = serde_json::json!({
        "version": VERSION, "issuer": "aegisq", "id": "x", "source_digest": digest(), "allow": [],
    });
    assert!(Overlay::parse(good.to_string().as_bytes()).is_ok());
    let mutate = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = good.clone();
        f(&mut v);
        Overlay::parse(v.to_string().as_bytes())
    };
    let bad: Vec<Mutation> = vec![
        Box::new(|v| v["extra"] = true.into()),
        Box::new(|v| v["version"] = "broker.restrictions/v2".into()),
        Box::new(|v| v["allow"] = serde_json::json!([{"host": "ex\u{0}ample.com"}])),
        Box::new(|v| v["allow"] = serde_json::json!([{"host": "*"}])),
        Box::new(|v| v["allow"] = serde_json::json!([{"host": "a.test", "ports": [0]}])),
        Box::new(|v| v["allow"] = serde_json::json!([{"host": "a.test", "ports": []}])),
        Box::new(|v| v["allow"] = serde_json::json!([{"host": "a.test", "methods": ["GET"]}])),
        Box::new(|v| v["source_digest"] = "sha256:abc".into()),
        Box::new(|v| v["id"] = "".into()),
        Box::new(|v| v["issuer"] = "a\nb".into()),
    ];
    for (i, f) in bad.iter().enumerate() {
        assert!(mutate(f.as_ref()).is_err(), "case {i} accepted");
    }
    assert!(Overlay::parse(b"not json").is_err());
}

/// The digest names the exact bytes.
#[test]
fn the_digest_names_the_bytes() {
    let a = overlay(serde_json::json!([]));
    let b = overlay(serde_json::json!([{"host": "pypi.org"}]));
    assert!(a.digest.starts_with("sha256:") && a.digest != b.digest);
}

/// ADR-072: an overlay allows a destination only if an entry covers every
/// name it covers; anything unparseable is not allowed.
#[test]
fn an_overlay_allows_a_host_only_if_an_entry_covers_it() {
    let o = Overlay::parse(
        br#"{"version":"broker.restrictions/v1","issuer":"aegisq","id":"x",
            "source_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "allow":[{"host":"a.example"},{"host":"*.corp.example","ports":[443]}]}"#,
    )
    .unwrap();
    for ok in ["a.example", "A.Example", "x.corp.example", "*.x.corp.example", "*.corp.example"] {
        assert!(o.allows_host(ok), "{ok}");
    }
    for no in ["b.example", "corp.example", "*.example", "x.a.example", "*.a.example", "", "*", "a.example\0"] {
        assert!(!o.allows_host(no), "{no}");
    }
    let none = Overlay::parse(
        br#"{"version":"broker.restrictions/v1","issuer":"aegisq","id":"x",
            "source_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","allow":[]}"#,
    )
    .unwrap();
    assert!(!none.allows_host("a.example"), "an empty allow list allows nothing");
}
