//! The effective-policy identity (ADR-055): one digest naming everything
//! that decides what an admitted request may do, and the plan document a
//! scheduler gets back before it launches.
//!
//! `policy_digest` names only the bytes of the host's `broker.toml`. What a
//! session enforces also depends on the external restriction overlay
//! (ADR-052), an approved repository layer, the grants the request selects,
//! the tier and the limits with how each is enforced. A scheduler that
//! planned against one of these and launched against another would be
//! trusting a policy that is no longer the one in force. The identity
//! below covers all of them; a request may bind it (`effective_policy_digest`)
//! and the overlay alone (`restrictions_digest`), and the broker refuses a
//! mismatch rather than running under different authority.
//!
//! The identity covers authority, not the workload: argv, environment,
//! workspace and inputs are not part of it.

use crate::{Enforcement, Failure, Isolation, VERSION};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The identity document's version.
pub const EFFECTIVE_VERSION: &str = "broker.effective-policy/v1";
/// The plan document's version (`broker exec --plan`).
pub const PLAN_VERSION: &str = "broker.exec-plan/v1";
/// A request's `restrictions_digest` when it was planned with no overlay.
pub const NO_RESTRICTIONS: &str = "none";

/// One limit the request sets, with how this host enforces it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitIdentity {
    pub name: String,
    pub value: u64,
    pub enforcement: Enforcement,
}

/// Everything that decides an admitted request's authority on this host.
///
/// Field order is fixed, sets are sorted and deduplicated, and absent
/// layers serialise as `null`, so the canonical bytes (compact JSON in
/// field order) and therefore the digest depend on content only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePolicy {
    pub version: String,
    /// The execution contract the request was admitted under.
    pub contract: String,
    /// `sha256:` of the host's `broker.toml` bytes (as `policy_digest`).
    pub policy_digest: String,
    /// `sha256:` of the restriction overlay's bytes, or `null` for none.
    pub restrictions_digest: Option<String>,
    /// `sha256:` of the approved repository layer, or `null` for none.
    pub repository_policy: Option<String>,
    pub isolation: Isolation,
    pub network: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub credentials: Vec<String>,
    pub limits: Vec<LimitIdentity>,
    /// The capability it was admitted within (ADR-057); absent without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<CapabilityRef>,
    /// `sha256:` of the restrictions the request carried (ADR-058); absent
    /// without any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_restrictions_digest: Option<String>,
    /// `sha256:` of the machine's managed governance (ADR-066); absent
    /// without one, so identities without governance are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_digest: Option<String>,
    /// The port it may be reached at (ADR-095); absent without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_port: Option<u16>,
}

/// Which capability, held by whom, delegated through which ancestors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityRef {
    pub id: String,
    pub principal: String,
    pub chain: Vec<String>,
    pub not_after: i64,
}

fn set(v: &[String]) -> Vec<String> {
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    v
}

/// The layers an admission found on the host.
pub struct Layers<'a> {
    pub policy_digest: &'a str,
    pub restrictions_digest: Option<&'a str>,
    pub repository_policy: Option<&'a str>,
    pub capability: Option<&'a crate::Capability>,
    pub task_restrictions_digest: Option<&'a str>,
    pub governance_digest: Option<&'a str>,
}

impl EffectivePolicy {
    /// The identity of `req` admitted on a host with `layers` and `support`.
    pub fn of(req: &crate::ExecutionRequest, layers: &Layers<'_>, support: &crate::LimitSupport) -> Self {
        let l = &req.limits;
        let mut limits: Vec<LimitIdentity> = [
            ("cpu_secs", l.cpu_secs, support.cpu_secs),
            ("file_size_bytes", l.file_size_bytes, support.file_size_bytes),
            ("gpus", (l.gpus > 0).then_some(u64::from(l.gpus)), support.gpus),
            ("memory_bytes", l.memory_bytes, support.memory_bytes),
            ("open_files", l.open_files, support.open_files),
            ("processes", l.processes, support.processes),
            ("session_memory_bytes", l.session_memory_bytes, support.session_memory_bytes),
            ("cpu_millicores", l.cpu_millicores, support.cpu_millicores),
            ("wall_secs", l.wall_secs, support.wall_secs),
            ("workspace_max_bytes", req.workspace_copy.map(|c| c.max()), Enforcement::Session),
            ("workspace_scratch_bytes", req.workspace_copy.map(|c| c.scratch()), Enforcement::Session),
        ]
        .into_iter()
        .filter_map(|(name, v, enforcement)| v.map(|value| LimitIdentity { name: name.into(), value, enforcement }))
        .collect();
        limits.sort_by(|a, b| a.name.cmp(&b.name));
        EffectivePolicy {
            version: EFFECTIVE_VERSION.into(),
            contract: VERSION.into(),
            policy_digest: layers.policy_digest.into(),
            restrictions_digest: layers.restrictions_digest.map(Into::into),
            repository_policy: layers.repository_policy.map(Into::into),
            isolation: req.isolation,
            network: set(&req.network),
            mcp_servers: set(&req.mcp_servers),
            credentials: set(&req.credentials),
            limits,
            capability: layers.capability.map(|c| CapabilityRef {
                id: c.id.clone(),
                principal: c.principal.clone(),
                chain: c.chain.clone(),
                not_after: c.not_after,
            }),
            task_restrictions_digest: layers.task_restrictions_digest.map(Into::into),
            governance_digest: layers.governance_digest.map(Into::into),
            inbound_port: req.inbound.map(|i| i.port),
        }
    }

    /// Compact JSON in field order: what the digest is taken over.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an identity always serialises")
    }

    /// `sha256:<hex>` of [`Self::canonical_bytes`].
    pub fn digest(&self) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(self.canonical_bytes())))
    }
}

/// What `broker exec --plan` reports: whether the request would be admitted
/// now, and under which identity. Nothing runs; a later launch that names
/// the digest is refused if anything in it changed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPlan {
    pub version: String,
    pub workspace_id: String,
    pub workload_id: String,
    pub attempt_id: String,
    pub admitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy: Option<EffectivePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy_digest: Option<String>,
    pub planned_at: i64,
}
