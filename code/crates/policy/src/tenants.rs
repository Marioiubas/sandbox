//! `[tenant.<name>]` in `broker.toml` (ADR-085): whose workspaces a host
//! runs, where they live, and which of the policy's grants each tenant may
//! name. With no tenant in the file nothing changes; with one, a
//! `broker exec` request whose `workspace_id` belongs to none is refused.
//!
//! A tenant only narrows (I3): it names entries the file already holds.

use crate::config::PolicyFile;
use serde::Deserialize;
use std::path::{Component, Path};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    /// The `workspace_id`s that are this tenant's: exact, or a prefix
    /// followed by one final `*`.
    pub workspaces: Vec<String>,
    /// The directory all of its workspaces lie in. Nobody else's workload
    /// can read or list it.
    pub root: String,
    /// Ids of `[[egress]]` entries its requests may name (empty: none).
    #[serde(default)]
    pub network: Vec<String>,
    /// Credentials its requests may name (empty: none).
    #[serde(default)]
    pub credentials: Vec<String>,
    /// Pinned MCP servers its requests may name (empty: none).
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    /// The weakest isolation tier its workloads may run in.
    pub min_isolation: Option<String>,
    /// Whether its workloads may be reached from outside (ADR-095).
    #[serde(default)]
    pub inbound: bool,
}

/// `pattern` covers `id`.
fn covers(pattern: &str, id: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => pattern == id,
    }
}

/// Some id is covered by both.
fn overlap(a: &str, b: &str) -> bool {
    match (a.strip_suffix('*'), b.strip_suffix('*')) {
        (Some(x), Some(y)) => x.starts_with(y) || y.starts_with(x),
        _ => covers(a, b) || covers(b, a),
    }
}

/// 1-128 of the characters a `workspace_id` may have, and at most one `*`,
/// at the end. A lone `*` would make everyone's workspaces one tenant's.
fn valid_pattern(p: &str) -> bool {
    let id = p.strip_suffix('*').unwrap_or(p);
    !id.is_empty()
        && p.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_root(r: &str) -> bool {
    let p = Path::new(r);
    p.is_absolute()
        && p.parent().is_some()
        && !r.contains('\0')
        && p.components().all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

impl Tenant {
    pub fn owns(&self, workspace_id: &str) -> bool {
        self.workspaces.iter().any(|p| covers(p, workspace_id))
    }

    /// Whether `tier` is at least `min_isolation`.
    pub fn admits_tier(&self, tier: &str) -> bool {
        self.min_isolation.as_deref().is_none_or(|m| crate::restrictions::v2::at_least(tier, m))
    }
}

/// The tenant `workspace_id` belongs to: at most one, since no two overlap.
pub fn of<'a>(p: &'a PolicyFile, workspace_id: &str) -> Option<(&'a str, &'a Tenant)> {
    p.tenant.iter().find(|(_, t)| t.owns(workspace_id)).map(|(n, t)| (n.as_str(), t))
}

/// The tenant whose directory a pinned MCP server writes in, if any.
pub fn of_server<'a>(p: &'a PolicyFile, server: &str) -> Option<(&'a str, &'a Tenant)> {
    let s = p.mcp.get(server)?;
    let inside = |t: &Tenant| s.writable.iter().any(|w| Path::new(w).starts_with(&t.root));
    p.tenant.iter().find(|(_, t)| inside(t)).map(|(n, t)| (n.as_str(), t))
}

/// Whatever is ambiguous, or names what is not there, is an error.
pub fn validate(p: &PolicyFile) -> Result<(), String> {
    let all: Vec<(&String, &Tenant)> = p.tenant.iter().collect();
    for (name, t) in &all {
        if !crate::mcp::valid_name(name) {
            return Err(format!("tenant name {name:?} must be 1-32 of a-z, 0-9 and -"));
        }
        if t.workspaces.is_empty() {
            return Err(format!("tenant.{name}: workspaces is empty, so no request would be this tenant's"));
        }
        if let Some(w) = t.workspaces.iter().find(|w| !valid_pattern(w)) {
            return Err(format!("tenant.{name}: workspaces: {w:?} must be an id, or the start of one and a final *"));
        }
        if !valid_root(&t.root) {
            return Err(format!("tenant.{name}: root {:?} must be an absolute path below / without . or ..", t.root));
        }
        if let Some(m) = t.min_isolation.as_deref().filter(|m| !crate::restrictions::v2::TIERS.contains(m)) {
            return Err(format!("tenant.{name}: min_isolation {m:?} is not a tier"));
        }
        if t.inbound && !p.inbound.allow {
            return Err(format!("tenant.{name}: inbound needs [inbound] allow = true"));
        }
        for n in &t.network {
            if !p.egress.iter().any(|e| e.id.as_deref() == Some(n)) {
                return Err(format!("tenant.{name}: network: no egress entry has the id {n:?}"));
            }
        }
        for c in &t.credentials {
            let has = |e: &crate::config::EgressEntry| {
                e.credential.as_ref().is_some_and(|cr| cr.id.as_deref().or(e.id.as_deref()) == Some(c))
            };
            if !p.egress.iter().any(has) {
                return Err(format!("tenant.{name}: credentials: no egress entry uses {c:?}"));
            }
        }
        for m in &t.mcp_servers {
            if !p.mcp.contains_key(m) {
                return Err(format!("tenant.{name}: mcp_servers: no pinned server {m:?}"));
            }
        }
    }
    for (i, (a, x)) in all.iter().enumerate() {
        for (b, y) in &all[i + 1..] {
            if let Some((v, w)) =
                x.workspaces.iter().find_map(|v| y.workspaces.iter().find(|w| overlap(v, w)).map(|w| (v, w)))
            {
                return Err(format!("tenants {a} and {b} both have workspaces {v:?} and {w:?}"));
            }
            let (r, q) = (Path::new(&x.root), Path::new(&y.root));
            if r.starts_with(q) || q.starts_with(r) {
                return Err(format!("the roots of tenants {a} and {b} overlap"));
            }
        }
    }
    for w in p.filesystem.write.iter().map(Path::new) {
        if let Some((n, _)) = all.iter().find(|(_, t)| w.starts_with(&t.root) || Path::new(&t.root).starts_with(w)) {
            return Err(format!("filesystem.write: {} reaches into tenant {n}'s root", w.display()));
        }
    }
    // A server's own directories outlive a session: shared by two tenants
    // they would be a way from one to the other.
    for (server, s) in p.mcp.iter().filter(|(_, s)| !s.writable.is_empty()) {
        let users: Vec<&(&String, &Tenant)> = all.iter().filter(|(_, t)| t.mcp_servers.contains(server)).collect();
        if let [(a, _), (b, _), ..] = users[..] {
            return Err(format!(
                "mcp.{server} keeps files in {:?}, so tenants {a} and {b} cannot share it",
                s.writable
            ));
        }
        for w in s.writable.iter().map(Path::new) {
            for (name, t) in &all {
                let root = Path::new(&t.root);
                let theirs = users.iter().any(|(u, _)| u == name);
                if root.starts_with(w) || (w.starts_with(root) && !theirs) {
                    return Err(format!("mcp.{server}: writable {} reaches into tenant {name}'s root", w.display()));
                }
                // Anywhere else every session could read it.
                if theirs && !w.starts_with(root) {
                    return Err(format!("mcp.{server}: writable {} must lie in tenant {name}'s root", w.display()));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::config::parse_policy_str;

    const HOST: &str = "version = 1\n[[egress]]\nid = \"api\"\nhost = \"a.example\"\n\
        credential = { kind = \"static\", ref = \"env:X\", id = \"key\" }\n\
        [mcp.notes]\ncommand = [\"/bin/notes\"]\nwritable = [\"/srv/a/notes\"]\n[mcp.plain]\ncommand = [\"/bin/p\"]\n";
    const A: &str = "[tenant.a]\nworkspaces = [\"a\", \"a-*\"]\nroot = \"/srv/a\"\nnetwork = [\"api\"]\n\
        credentials = [\"key\"]\nmcp_servers = [\"notes\", \"plain\"]\nmin_isolation = \"container\"\n";

    fn parse(t: &str) -> Result<crate::PolicyFile, String> {
        parse_policy_str(&format!("{HOST}{t}")).map_err(|e| e.to_string())
    }

    #[test]
    fn a_workspace_has_one_tenant_or_none() {
        let p = parse(&format!("{A}[tenant.b]\nworkspaces = [\"b*\", \"A\"]\nroot = \"/srv/ab\"\n")).unwrap();
        let of = |id| super::of(&p, id).map(|(n, _)| n);
        assert_eq!([of("a"), of("a-1"), of("b"), of("bcd"), of("A")], ["a", "a", "b", "b", "b"].map(Some));
        assert_eq!([of("ab"), of("c"), of("")], [None, None, None]);
        let t = &p.tenant["a"];
        assert!(!t.admits_tier("broker") && t.admits_tier("container") && t.admits_tier("microvm"));
        assert!(!t.admits_tier("native") && !t.admits_tier("bogus"));
        assert!(p.tenant["b"].network.is_empty() && p.tenant["b"].admits_tier("broker"));
        assert_eq!(super::of_server(&p, "notes").map(|(n, _)| n), Some("a"));
        assert_eq!(super::of_server(&p, "plain"), None);
    }

    /// Two patterns overlap exactly when some id is covered by both.
    #[test]
    fn overlap_is_exact() {
        let ids: Vec<String> = (0..=4u32)
            .flat_map(|n| {
                (0..1u32 << n).map(move |b| (0..n).map(|i| if b >> i & 1 == 1 { 'a' } else { 'b' }).collect())
            })
            .filter(|s: &String| !s.is_empty())
            .collect();
        let short = ids.iter().filter(|s| s.len() < 4);
        let patterns: Vec<String> = short.flat_map(|s| [s.clone(), format!("{s}*")]).collect();
        for a in &patterns {
            for b in &patterns {
                let shared = ids.iter().any(|i| super::covers(a, i) && super::covers(b, i));
                assert_eq!(super::overlap(a, b), shared, "{a} {b}");
            }
        }
    }

    #[test]
    fn what_is_ambiguous_or_missing_is_refused() {
        let b = |s: &str| format!("{A}[tenant.b]\n{s}");
        for (bad, why) in [
            (b("workspaces = [\"a-1\"]\nroot = \"/srv/b\"\n"), "both have workspaces"),
            (b("workspaces = [\"a-1*\"]\nroot = \"/srv/b\"\n"), "both have workspaces"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/a/b\"\n"), "overlap"),
            (b("workspaces = [\"b\"]\nroot = \"/srv\"\n"), "overlap"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/a\"\n"), "overlap"),
            (b("workspaces = []\nroot = \"/srv/b\"\n"), "empty"),
            (b("workspaces = [\"*\"]\nroot = \"/srv/b\"\n"), "final *"),
            (b("workspaces = [\"b*c\"]\nroot = \"/srv/b\"\n"), "final *"),
            (b("workspaces = [\"b/c\"]\nroot = \"/srv/b\"\n"), "final *"),
            (b("workspaces = [\"b\"]\nroot = \"srv/b\"\n"), "absolute"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/../b\"\n"), "absolute"),
            (b("workspaces = [\"b\"]\nroot = \"/\"\n"), "absolute"),
            (b("workspaces = [\"b\"]\n"), "root"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\nbogus = 1\n"), "bogus"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\nmin_isolation = \"strong\"\n"), "not a tier"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\ninbound = true\n"), "needs [inbound]"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\nnetwork = [\"nope\"]\n"), "no egress entry"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\ncredentials = [\"nope\"]\n"), "no egress entry"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\nmcp_servers = [\"nope\"]\n"), "no pinned server"),
            (b("workspaces = [\"b\"]\nroot = \"/srv/b\"\nmcp_servers = [\"notes\"]\n"), "cannot share"),
            ("[tenant.b]\nworkspaces = [\"b\"]\nroot = \"/srv/a\"\n".into(), "reaches into"),
            (
                "[tenant.b]\nworkspaces = [\"b\"]\nroot = \"/srv/a/notes/b\"\nmcp_servers = [\"notes\"]\n".into(),
                "reaches into",
            ),
            ("[tenant.b]\nworkspaces = [\"b\"]\nroot = \"/srv/b\"\nmcp_servers = [\"notes\"]\n".into(), "must lie in"),
            (
                "[filesystem]\nwrite = [\"/srv\"]\n[tenant.b]\nworkspaces = [\"b\"]\nroot = \"/srv/b\"\n".into(),
                "reaches into",
            ),
            (
                "[filesystem]\nwrite = [\"/srv/b/x\"]\n[tenant.b]\nworkspaces = [\"b\"]\nroot = \"/srv/b\"\n".into(),
                "reaches into",
            ),
            ("[tenant.\"B b\"]\nworkspaces = [\"b\"]\nroot = \"/srv/b\"\n".into(), "tenant name"),
        ] {
            let e = parse(&bad).expect_err(&bad);
            assert!(e.contains(why), "{bad}\n{e}");
        }
    }
}
