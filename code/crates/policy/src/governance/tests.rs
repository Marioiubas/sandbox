//! Managed governance (ADR-066): parsed strictly, compiled to forbids that
//! only narrow, approvals held or refused as it says, floors only raised.

use super::*;
use crate::cedar::SessionInfo;
use crate::cedar::entities;
use crate::config::parse_policy_str;
use crate::egress::EgressPolicy;
use crate::github::Visibility;
use crate::l7::{Action, CompileEnv};
use crate::repo::RepoId;
use audit::Reason;
use netguard::canon_host;
use proptest::prelude::*;

const API: &str = r#"
version = 1
[[egress]]
host = "api.github.com"
id = "gh"
protocol = "github"
verbs = ["repo.read", "pr.create", "pr.merge", "issue.comment", "github.read"]
"#;

fn env() -> CompileEnv {
    CompileEnv {
        repo_remote: RepoId::parse("github.com/acme/web"),
        session: SessionInfo { expires_at: entities::now_epoch() + 3600, ..Default::default() },
        ..Default::default()
    }
}

fn gov(v: serde_json::Value) -> Result<Governance, String> {
    Governance::parse(&serde_json::to_vec(&v).unwrap())
}

fn base() -> serde_json::Value {
    serde_json::json!({ "version": VERSION, "issuer": "acme-it", "id": "baseline" })
}

fn with(mut v: serde_json::Value, key: &str, val: serde_json::Value) -> serde_json::Value {
    v[key] = val;
    v
}

fn policy(g: Option<&Governance>) -> EgressPolicy {
    let p = parse_policy_str(API).unwrap();
    let e = EgressPolicy::compile_with([("user", p.egress.as_slice())], &env()).unwrap();
    match g {
        Some(g) => e.with_governance(g).unwrap(),
        None => e,
    }
}

fn verb(v: &str) -> Vec<Action> {
    let method = if v.ends_with("read") { "GET" } else { "POST" };
    vec![
        Action::Http { method: method.into(), path: "/x".into() },
        Action::GitHub {
            verb: v.into(),
            repo: RepoId::parse("github.com/acme/web"),
            visibility: Visibility::Private,
            bodies: false,
            method: method.into(),
            path: "/x".into(),
            node: None,
            field: None,
        },
    ]
}

fn decide(p: &EgressPolicy, actions: &[Action]) -> (Result<(), Reason>, Option<Vec<String>>) {
    let mut adm = p.admit_host(&canon_host(b"api.github.com").unwrap(), 443).unwrap();
    p.admit_addrs(&mut adm, &["140.82.112.5".parse().unwrap()]).unwrap();
    let d = p.authorize_l7(&adm, actions);
    let approvable = p.approvable(&adm, actions, &d);
    (d.result, approvable)
}

#[test]
fn files_are_parsed_strictly() {
    assert!(gov(base()).is_ok());
    let rules = |r: serde_json::Value| with(base(), "approvals", r);
    for bad in [
        with(base(), "version", "broker.governance/v2".into()),
        with(base(), "issuer", "".into()),
        with(base(), "id", "a\nb".into()),
        with(base(), "extra", true.into()),
        with(base(), "min_isolation", "vm".into()),
        with(base(), "require", serde_json::json!({ "everything": true })),
        rules(serde_json::json!({ "require": ["net.connect"] })),
        rules(serde_json::json!({ "forbid": ["http.GET"] })),
        rules(serde_json::json!({ "require": ["pr.merge", "pr.merge"] })),
        rules(serde_json::json!({ "require": ["git.push"], "forbid": ["git.push"] })),
        rules(serde_json::json!({ "max_ttl_secs": 0 })),
        rules(serde_json::json!({ "max_ttl_secs": MAX_GRANT_SECS + 1 })),
        rules(serde_json::json!({ "quorum": 2 })),
    ] {
        assert!(gov(bad.clone()).is_err(), "{bad}");
    }
    assert!(Governance::parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    assert!(Governance::parse(b"not json").is_err());
}

#[test]
fn the_digest_names_the_bytes() {
    let a = Governance::parse(&serde_json::to_vec(&base()).unwrap()).unwrap();
    let b = Governance::parse(&serde_json::to_vec_pretty(&base()).unwrap()).unwrap();
    assert_ne!(a.digest, b.digest);
    assert!(a.digest.starts_with("sha256:") && a.digest.len() == 71);
}

#[test]
fn required_actions_are_held_for_approval() {
    let p = policy(None);
    assert_eq!(decide(&p, &verb("pr.create")).0, Ok(()));
    let g = gov(with(base(), "approvals", serde_json::json!({ "require": ["pr.create"] }))).unwrap();
    let p = policy(Some(&g));
    let (r, keys) = decide(&p, &verb("pr.create"));
    assert_eq!(r, Err(Reason::NeedsApproval));
    let keys = keys.expect("an approval would allow it");
    // Approved: exactly that action passes; reads were never affected.
    p.approvals().grant(keys[0].clone(), Scope::Once);
    assert_eq!(decide(&p, &verb("pr.create")).0, Ok(()));
    assert_eq!(decide(&p, &verb("repo.read")).0, Ok(()));
    assert_eq!(decide(&p, &verb("issue.comment")).0, Ok(()));
}

#[test]
fn forbidden_actions_are_never_approvable() {
    let g = gov(with(base(), "approvals", serde_json::json!({ "forbid": ["pr.merge", "issue.comment"] }))).unwrap();
    let p = policy(Some(&g));
    let (r, keys) = decide(&p, &verb("issue.comment"));
    assert_eq!(r, Err(Reason::GovernanceForbidden));
    assert_eq!(keys, None, "no approval is offered for a forbidden action");
    // pr.merge needs approval by default; governance forbids it: the
    // denial names governance and offers no approval.
    let (r, keys) = decide(&p, &verb("pr.merge"));
    assert_eq!(r, Err(Reason::GovernanceForbidden));
    assert_eq!(keys, None);
    // Even an approval granted for the key does not lift it.
    let unguarded = policy(None);
    let (_, k) = decide(&unguarded, &verb("pr.merge"));
    p.approvals().grant(k.unwrap()[0].clone(), Scope::Session);
    assert_eq!(decide(&p, &verb("pr.merge")).0, Err(Reason::GovernanceForbidden));
    assert_eq!(decide(&p, &verb("pr.create")).0, Ok(()));
}

#[test]
fn a_group_action_covers_its_members() {
    let g = gov(with(base(), "approvals", serde_json::json!({ "forbid": ["http.write"] }))).unwrap();
    let p = policy(Some(&g));
    assert_eq!(decide(&p, &verb("pr.create")).0, Err(Reason::GovernanceForbidden));
    assert_eq!(decide(&p, &verb("repo.read")).0, Ok(()));
}

#[test]
fn grants_follow_the_approval_rules() {
    let open = gov(base()).unwrap();
    assert_eq!(open.check_grant(Scope::Session, None, 600, None), Ok(600));
    assert_eq!(open.check_grant(Scope::Once, Some(MAX_GRANT_SECS), 600, None), Ok(MAX_GRANT_SECS));
    let strict = gov(with(
        base(),
        "approvals",
        serde_json::json!({ "max_ttl_secs": 300, "allow_session_scope": false, "require_reason": true }),
    ))
    .unwrap();
    // The default is cut to the cap; asking for more is refused.
    assert_eq!(strict.check_grant(Scope::Once, None, 600, Some("CHG-1")), Ok(300));
    assert!(strict.check_grant(Scope::Once, Some(301), 600, Some("CHG-1")).is_err());
    assert!(strict.check_grant(Scope::Session, Some(60), 600, Some("CHG-1")).is_err());
    assert!(strict.check_grant(Scope::Once, Some(60), 600, None).is_err());
    assert!(strict.check_grant(Scope::Once, Some(60), 600, Some("  ")).is_err());
    assert!(check_reason("CHG-1234: release").is_ok());
    assert!(check_reason("two\nlines").is_err());
    assert!(check_reason(&"x".repeat(501)).is_err());
}

#[test]
fn the_isolation_floor_never_admits_a_weaker_tier() {
    let g = gov(with(base(), "min_isolation", "container".into())).unwrap();
    assert!(!g.admits_tier("broker"));
    assert!(g.admits_tier("container") && g.admits_tier("microvm"));
    assert!(!g.admits_tier("unknown"));
    assert!(gov(base()).unwrap().admits_tier("broker"));
}

proptest! {
    /// Floors only switch protections on, whatever `broker.toml` says (I3).
    #[test]
    fn floors_only_raise(r in any::<bool>(), d in any::<bool>(), t in any::<bool>(),
                         fr in any::<bool>(), fd in any::<bool>(), ft in any::<bool>()) {
        let mut p = PolicyFile { version: 1, ..Default::default() };
        p.restrictions.required = r;
        p.data_policy.required = d;
        p.trifecta.deny_public_sinks_after_untrusted_input = t;
        let g = gov(with(base(), "require", serde_json::json!({
            "restrictions": fr, "data_policy": fd, "deny_public_sinks_after_untrusted_input": ft
        }))).unwrap();
        g.apply_floors(&mut p);
        prop_assert_eq!(p.restrictions.required, r || fr);
        prop_assert_eq!(p.data_policy.required, d || fd);
        prop_assert_eq!(p.trifecta.deny_public_sinks_after_untrusted_input, t || ft);
    }

    /// Any governance only narrows: whatever it requires or forbids, an
    /// action it allows the ungoverned policy allows too.
    #[test]
    fn governance_only_narrows(req in proptest::sample::subsequence(GOVERNED_ACTIONS.to_vec(), 0..4),
                               forb in proptest::sample::subsequence(GOVERNED_ACTIONS.to_vec(), 0..4),
                               v in proptest::sample::select(vec!["repo.read", "pr.create", "pr.merge", "issue.comment", "github.read", "gist.create"])) {
        let forb: Vec<&str> = forb.into_iter().filter(|a| !req.contains(a)).collect();
        let g = gov(with(base(), "approvals", serde_json::json!({ "require": req, "forbid": forb }))).unwrap();
        let governed = decide(&policy(Some(&g)), &verb(v)).0;
        let plain = decide(&policy(None), &verb(v)).0;
        prop_assert!(governed.is_err() || plain.is_ok(), "{v}: governed {governed:?}, plain {plain:?}");
    }
}
