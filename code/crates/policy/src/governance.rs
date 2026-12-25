//! Managed governance (`broker.governance/v1`, ADR-066): the rules an
//! organisation sets for every session on a machine, through its device
//! management. It names the actions that always need a human approval, the
//! actions no approval can allow, how approvals may be granted, an
//! isolation floor, and safety settings `broker.toml` may not turn off.
//!
//! Everything here only narrows (I3): the actions become Cedar forbids
//! (added through [`crate::cedar::Engine::with_forbids`], which refuses
//! anything else), and the floors can only switch protections on. A file
//! that does not parse is not "no governance": the broker refuses every
//! session (fail closed).
//!
//! What the file is trusted for comes from where it lives (a root-owned
//! system path, checked by `brokerd`), not from a signature: signed
//! governance waits for the G-CRYPTO decision.

use crate::approvals::Scope;
use crate::cedar::compile::{Compiled, lit};
use crate::config::PolicyFile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "broker.governance/v1";
/// The largest file accepted.
pub const MAX_BYTES: usize = 64 * 1024;
const MAX_TEXT: usize = 128;
/// The longest an approval may last, governance or not (ADR-057).
pub const MAX_GRANT_SECS: i64 = 24 * 3600;

/// The actions governance may name: the ones that change something
/// upstream, where a held request can be approved (ADR-037). Reads and the
/// connection-level actions are left to the egress policy.
pub const GOVERNED_ACTIONS: &[&str] = &[
    "http.write",
    "http.POST",
    "http.PUT",
    "http.PATCH",
    "http.DELETE",
    "http.OTHER",
    "git.push",
    "pr.create",
    "pr.merge",
    "issue.comment",
    "contents.write",
    "gist.create",
    "pkg.publish",
    "s3.put",
    "s3.delete",
    "mcp.call_tool",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub version: String,
    /// Who issued it (an IT or security team), for the audit trail.
    pub issuer: String,
    pub id: String,
    /// Higher in every new edition: a host refuses one that is older than it
    /// has had from this issuer (ADR-086). Without it, no order is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<u64>,
    /// Unix seconds. From then on every session is refused until a newer file
    /// arrives (ADR-086).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<i64>,
    #[serde(default)]
    pub approvals: ApprovalRules,
    #[serde(default)]
    pub require: Floors,
    /// The weakest isolation tier a `broker exec` workload may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_isolation: Option<String>,
}

/// How approvals work under this governance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRules {
    /// Actions held for a human approval even when policy grants them.
    #[serde(default)]
    pub require: Vec<String>,
    /// Actions denied outright: never approvable on this machine.
    #[serde(default)]
    pub forbid: Vec<String>,
    /// The longest an approval may be granted for (default: 24 h).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<i64>,
    /// Whether an approval may cover the rest of the session (default
    /// true); false allows single-use approvals only.
    #[serde(default = "yes")]
    pub allow_session_scope: bool,
    /// Whether the approver must state a reason, recorded on the row.
    #[serde(default)]
    pub require_reason: bool,
}

fn yes() -> bool {
    true
}

impl Default for ApprovalRules {
    fn default() -> Self {
        ApprovalRules {
            require: Vec::new(),
            forbid: Vec::new(),
            max_ttl_secs: None,
            allow_session_scope: true,
            require_reason: false,
        }
    }
}

/// Protections `broker.toml` may not leave off. Each can only be switched
/// on: `false` here means "as `broker.toml` says".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Floors {
    /// `[restrictions] required`: a missing overlay refuses every session.
    #[serde(default)]
    pub restrictions: bool,
    /// `[data_policy] required` for `broker exec` requests.
    #[serde(default)]
    pub data_policy: bool,
    /// `[trifecta] deny_public_sinks_after_untrusted_input`.
    #[serde(default)]
    pub deny_public_sinks_after_untrusted_input: bool,
    /// A fleet revocation list (ADR-086): without one every session is
    /// refused.
    #[serde(default)]
    pub revocations: bool,
}

/// A parsed governance file: its rules, exact digest and compiled forbids.
#[derive(Clone, Debug)]
pub struct Governance {
    pub file: File,
    /// `sha256:` of the file's exact bytes.
    pub digest: String,
    pub(crate) policies: Vec<Compiled>,
}

pub(crate) fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && s.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

fn actions(what: &str, v: &[String]) -> Result<(), String> {
    for (i, a) in v.iter().enumerate() {
        if !GOVERNED_ACTIONS.contains(&a.as_str()) {
            return Err(format!(
                "approvals.{what}: {a:?} is not a governed action (one of {})",
                GOVERNED_ACTIONS.join(", ")
            ));
        }
        if v[..i].contains(a) {
            return Err(format!("approvals.{what}: {a:?} is listed twice"));
        }
    }
    Ok(())
}

impl Governance {
    pub fn parse(bytes: &[u8]) -> Result<Governance, String> {
        if bytes.len() > MAX_BYTES {
            return Err(format!("governance file larger than {MAX_BYTES} bytes"));
        }
        let file: File = serde_json::from_slice(bytes).map_err(|e| format!("not a {VERSION} file: {e}"))?;
        if file.version != VERSION {
            return Err(format!("governance version {:?} is not {VERSION}", file.version));
        }
        for (name, v) in [("issuer", &file.issuer), ("id", &file.id)] {
            if !text_ok(v) {
                return Err(format!("governance {name} must be 1-{MAX_TEXT} printable ASCII characters"));
            }
        }
        crate::fleet::check_edition(file.serial, file.valid_until).map_err(|e| format!("governance {e}"))?;
        let a = &file.approvals;
        actions("require", &a.require)?;
        actions("forbid", &a.forbid)?;
        if let Some(both) = a.require.iter().find(|x| a.forbid.contains(x)) {
            return Err(format!("approvals: {both:?} is both required and forbidden; say which"));
        }
        if a.max_ttl_secs.is_some_and(|t| !(1..=MAX_GRANT_SECS).contains(&t)) {
            return Err(format!("approvals.max_ttl_secs is 1 to {MAX_GRANT_SECS}"));
        }
        if let Some(t) = &file.min_isolation
            && !crate::restrictions::v2::TIERS.contains(&t.as_str())
        {
            return Err(format!("min_isolation {t:?} is not one of {}", crate::restrictions::v2::TIERS.join(", ")));
        }
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let policies = compile(&file);
        Ok(Governance { file, digest, policies })
    }

    /// Whether a workload at `tier` meets the isolation floor (never a
    /// fallback below it).
    pub fn admits_tier(&self, tier: &str) -> bool {
        self.file.min_isolation.as_deref().is_none_or(|min| crate::restrictions::v2::at_least(tier, min))
    }

    /// Switch on every protection the floors require. Never switches one off.
    pub fn apply_floors(&self, p: &mut PolicyFile) {
        let f = &self.file.require;
        p.restrictions.required |= f.restrictions;
        p.data_policy.required |= f.data_policy;
        p.trifecta.deny_public_sinks_after_untrusted_input |= f.deny_public_sinks_after_untrusted_input;
    }

    /// The validity an approval may be granted with: `requested` (or the
    /// default, cut to the cap), refused when it exceeds the cap, when a
    /// session-wide scope is not allowed, or when a required reason is
    /// missing.
    pub fn check_grant(
        &self,
        scope: Scope,
        requested: Option<i64>,
        default: i64,
        reason: Option<&str>,
    ) -> Result<i64, String> {
        let a = &self.file.approvals;
        let cap = a.max_ttl_secs.unwrap_or(MAX_GRANT_SECS);
        let ttl = match requested {
            Some(t) if t > cap => {
                return Err(format!("governance {} caps approvals at {cap} seconds", self.file.id));
            }
            Some(t) => t,
            None => default.min(cap),
        };
        if scope == Scope::Session && !a.allow_session_scope {
            return Err(format!("governance {} allows single-use approvals only", self.file.id));
        }
        if a.require_reason && reason.is_none_or(|r| r.trim().is_empty()) {
            return Err(format!("governance {} requires a reason for every approval (--reason)", self.file.id));
        }
        Ok(ttl)
    }
}

/// A reason an approver states: one line of printable text, bounded.
pub fn check_reason(r: &str) -> Result<(), String> {
    if r.trim().is_empty() || r.len() > 500 || r.chars().any(char::is_control) {
        return Err("reason must be 1-500 characters of printable text on one line".into());
    }
    Ok(())
}

fn action_list(v: &[String]) -> String {
    v.iter().map(|a| format!("Broker::Action::{}", lit(a))).collect::<Vec<_>>().join(", ")
}

/// The forbids: required approvals are conditional on `context.session.
/// approved`, as the built-in publish and merge rules are; forbidden
/// actions have no condition at all.
fn compile(f: &File) -> Vec<Compiled> {
    let mut out = Vec::new();
    if !f.approvals.require.is_empty() {
        let id = format!("governance:{}:require", f.id);
        out.push(Compiled {
            src: format!(
                "@id({})\n@reason(\"needs_approval\")\nforbid (principal, action in [{}], resource)\nunless {{ context.session.approved }};",
                lit(&id),
                action_list(&f.approvals.require)
            ),
            id,
            grant: None,
        });
    }
    if !f.approvals.forbid.is_empty() {
        let id = format!("governance:{}:forbid", f.id);
        out.push(Compiled {
            src: format!(
                "@id({})\n@reason(\"governance_forbidden\")\nforbid (principal, action in [{}], resource);",
                lit(&id),
                action_list(&f.approvals.forbid)
            ),
            id,
            grant: None,
        });
    }
    out
}

#[cfg(test)]
mod tests;
