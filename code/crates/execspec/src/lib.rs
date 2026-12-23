//! The execution contract, `broker.exec/v1`: what a scheduler (ComputeMesh,
//! IntelligenceOS) asks the broker to run, what it gets back, and what a
//! broker host can do (ADR-050).
//!
//! A request carries identity (workspace, workload, attempt), the command,
//! artifact digests, and *references* to authority the user's policy already
//! holds: egress entries by id, MCP servers by name, credentials by name.
//! It never carries a credential, and it can only narrow the policy it
//! names by digest (I4). Everything is parsed strictly: unknown fields,
//! duplicate fields, floats where integers belong and over-long values are
//! refused, never coerced.
//!
//! The process sandbox shares the host kernel. Nothing here makes it safe
//! for hostile multi-tenant code, and a request cannot stop a workload from
//! misusing authority the request grants (Threat Model Non-Goals).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod capability;
pub use capability::{
    Attenuation, CAPABILITY_VERSION, Capability, MAX_DELEGATION, MAX_ROOT_SECS, limit_values as capability_limit_values,
};
pub mod accelerators;
pub mod data_policy;
mod effective;
pub mod evidence;
mod limits;
pub mod merkle;
pub mod proofs;
pub mod receipt;
pub use limits::{Enforcement, LimitSupport, ResourceUsage};
mod validate;
pub use effective::{
    CapabilityRef, EFFECTIVE_VERSION, EffectivePolicy, ExecutionPlan, Layers, LimitIdentity, NO_RESTRICTIONS,
    PLAN_VERSION,
};
pub use validate::{Invalid, policy_digest, validate};

pub mod features;

/// The only contract version this crate reads and writes.
pub const VERSION: &str = "broker.exec/v1";

/// Bounds on a request (refused beyond them).
pub mod bounds {
    pub const ID_LEN: usize = 128;
    pub const ARGV: usize = 256;
    pub const ARG_LEN: usize = 4096;
    pub const ENV: usize = 128;
    pub const ARTIFACTS: usize = 1024;
    pub const PATH_LEN: usize = 1024;
    pub const REFS: usize = 256;
    pub const REQUEST_BYTES: usize = 1 << 20;
    /// bwrap, its init, the shim's bridge and the workload (ADR-056).
    pub const MIN_PROCESSES: u64 = 8;
    pub const MIN_SESSION_MEMORY: u64 = 16 << 20;
    pub const MAX_MILLICORES: u64 = 1 << 20;
    /// Fencing tokens are 1 to 2^53, exact in every JSON reader (ADR-068).
    pub const MAX_FENCE: u64 = 1 << 53;
    /// A fenced request starts within 7 days; a fence is held that long.
    pub const FENCE_HORIZON_SECS: i64 = 7 * 24 * 3600;
    /// A lease runs at most this long past the moment it is granted or
    /// renewed (ADR-071).
    pub const MAX_LEASE_SECS: i64 = 300;
}

/// Where a workload runs. A host runs only the tiers it reports; a request
/// for another tier is refused, never run in a weaker one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    /// The scheduler's own trusted execution; never run by the broker.
    Native,
    /// The process sandbox with brokered egress and credentials.
    Broker,
    /// Reserved: no backend yet.
    Container,
    /// Reserved: no backend yet.
    Microvm,
}

impl Isolation {
    pub fn as_str(self) -> &'static str {
        match self {
            Isolation::Native => "native",
            Isolation::Broker => "broker",
            Isolation::Container => "container",
            Isolation::Microvm => "microvm",
        }
    }
}

/// A file in the workspace, by path relative to it and SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: String,
    pub sha256: String,
}

/// A file the workload is expected to produce; the result reports its digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputSpec {
    pub path: String,
}

/// Resource limits. Each one set must be enforced by the host, or the
/// request is refused (`limit_unsupported`); none is a scheduler hint.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Wall-clock seconds from launch; the session is killed at the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_secs: Option<u64>,
    /// CPU seconds, per process (RLIMIT_CPU).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_secs: Option<u64>,
    /// Largest file a process may write (RLIMIT_FSIZE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size_bytes: Option<u64>,
    /// Open descriptors per process (RLIMIT_NOFILE).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_files: Option<u64>,
    /// Address space per process (RLIMIT_AS, Linux only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    /// Processes and threads of the whole session together, including the
    /// sandbox's own few (Linux cgroup `pids.max`, ADR-056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<u64>,
    /// Memory of the whole session together, without swap; at the limit
    /// the whole session is killed (Linux cgroup `memory.max`, ADR-056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_memory_bytes: Option<u64>,
    /// CPU bandwidth of the whole session in thousandths of a CPU (1000 =
    /// one CPU); a session over it is throttled, not killed (Linux cgroup
    /// `cpu.max`, ADR-056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u64>,
    /// GPU devices (no backend isolates a GPU yet).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gpus: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// How cancellation ends the workload: SIGTERM to the session, then every
/// process of it is stopped and killed after `grace_secs` (ADR-049).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cancellation {
    #[serde(default = "default_grace")]
    pub grace_secs: u32,
}

impl Default for Cancellation {
    fn default() -> Self {
        Cancellation { grace_secs: default_grace() }
    }
}

fn default_grace() -> u32 {
    5
}

/// What a scheduler asks the broker to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequest {
    pub version: String,
    pub workspace_id: String,
    pub workload_id: String,
    pub attempt_id: String,
    /// The command: `argv[0]` is resolved on the sandbox's `PATH` (or is a path).
    pub argv: Vec<String>,
    /// Non-secret environment; secret-looking names are refused (I1).
    #[serde(default, deserialize_with = "validate::unique_map")]
    pub env: BTreeMap<String, String>,
    /// Absolute path of the workspace: the working directory and the only
    /// writable root besides the session's own temporary directory.
    pub workspace: String,
    #[serde(default)]
    pub inputs: Vec<ArtifactRef>,
    #[serde(default)]
    pub outputs: Vec<OutputSpec>,
    /// Ids of egress entries in the user's policy; only these apply.
    #[serde(default)]
    pub network: Vec<String>,
    /// Names of pinned MCP servers in the user's policy; only these apply.
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    /// Names of the credentials the selected entries may use. An entry
    /// whose credential is not named here is refused.
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default)]
    pub limits: Limits,
    pub isolation: Isolation,
    /// `sha256:<hex>` of the user policy the request was authorised
    /// against; a different policy on the host refuses it.
    pub policy_digest: String,
    /// Unix seconds after which the request may not start, and a running
    /// workload is ended.
    pub not_after: i64,
    #[serde(default)]
    pub cancellation: Cancellation,
    /// Optional (ADR-055): the restriction overlay the request was planned
    /// against, `sha256:<hex>` of its bytes or `none`. Any other overlay
    /// in force refuses it (`restrictions_mismatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrictions_digest: Option<String>,
    /// Optional (ADR-055): the [`EffectivePolicy`] digest the request was
    /// planned against (`broker exec --plan`). A different identity at
    /// launch refuses it (`effective_policy_mismatch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy_digest: Option<String>,
    /// The capability the request is admitted within (ADR-057); without
    /// one, the host user's own policy bounds it as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// Restrictions carried with the workload (a `broker.restrictions/v2`
    /// overlay, ADR-058): conjoined with the host's policy and overlay on
    /// whichever host runs it, so they survive relocation. Only narrows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrictions: Option<serde_json::Value>,
    /// Request-specific data-policy decisions, their payload manifest and
    /// any fulfilment evidence (`broker.data-policy/v1`, ADR-058). Any
    /// effective obligation refuses the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_policy: Option<data_policy::DataPolicy>,
    /// A verifier's nonce, 32 to 128 lowercase hex digits (ADR-064). It is
    /// chained on `session.start` and bound by the receipt: replay resistance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// The scheduler's fencing token for this workload (ADR-068), higher for
    /// each newer lease. A start consumes it: an equal or lower one is
    /// refused `superseded`, and a running attempt with a lower one ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence: Option<u64>,
    /// When the scheduler's lease on this attempt lapses, unless renewed
    /// (ADR-071; unix seconds, requires `fence`). The broker ends the
    /// attempt then, `expired`/`lease_expired`: the scheduler's authority
    /// may hand the workload to another host once the lease has lapsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<i64>,
}

impl ExecutionRequest {
    /// Parse strictly: JSON only, bounded size, no unknown or duplicate
    /// fields. Semantic checks are [`validate`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Invalid> {
        if bytes.len() > bounds::REQUEST_BYTES {
            return Err(Invalid::new("request larger than 1 MiB"));
        }
        serde_json::from_slice(bytes).map_err(|e| Invalid::new(format!("not a {VERSION} request: {e}")))
    }
}

/// Where a workload ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not started: the request was invalid or not allowed here.
    Refused,
    /// Exited 0.
    Succeeded,
    /// Exited non-zero or was killed by a signal it caused.
    Failed,
    /// Ended on the scheduler's request.
    Cancelled,
    /// Ended at `limits.wall_secs`.
    TimedOut,
    /// Ended at `not_after`.
    Expired,
    /// The broker could not run or finish it (not the workload's fault).
    Error,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Refused => "refused",
            State::Succeeded => "succeeded",
            State::Failed => "failed",
            State::Cancelled => "cancelled",
            State::TimedOut => "timed_out",
            State::Expired => "expired",
            State::Error => "error",
        }
    }
}

/// Why, in a stable code a scheduler can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    UnsupportedVersion,
    InvalidRequest,
    Expired,
    PolicyMismatch,
    IsolationUnavailable,
    GpuIsolationUnsupported,
    LimitUnsupported,
    UnknownNetworkGrant,
    UnknownMcpServer,
    UnknownCredential,
    CredentialNotReferenced,
    SecretEnvironment,
    WorkspaceInvalid,
    WorkspaceInRepository,
    InputMissing,
    InputMismatch,
    OutputInvalid,
    LaunchRefused,
    /// The overlay in force is not the one the request names (ADR-055).
    RestrictionsMismatch,
    /// The effective-policy identity is not the one the request names.
    EffectivePolicyMismatch,
    /// The session reached `session_memory_bytes` and was killed (ADR-056).
    MemoryLimit,
    /// The named capability is unknown, expired, revoked or issued under
    /// another policy (ADR-057).
    CapabilityInvalid,
    /// The request asks for more than its capability holds.
    CapabilityExceeded,
    /// The request carries data obligations whose fulfilment the broker
    /// cannot verify (ADR-058).
    ObligationUnverified,
    /// The host requires an authoritative data-policy decision and the
    /// request carries none (ADR-058).
    DataPolicyMissing,
    /// The request's data-policy route is incomplete, contradictory or not
    /// from an accepted authority and format (ADR-058).
    DataPolicyRejected,
    /// `argv[0]` does not resolve to an executable regular file on the
    /// request's `PATH` (ADR-060): refused, never run and reported as a
    /// failing workload.
    ExecutableMissing,
    /// The session's capability (or an ancestor) was revoked while it ran.
    Revoked,
    /// A newer attempt of the workload holds its fence (ADR-068): refused
    /// at admission, or ended while it ran.
    Superseded,
    /// The scheduler's lease lapsed without renewal (ADR-071).
    LeaseExpired,
    NonzeroExit,
    Signalled,
    Deadline,
    Cancelled,
    BrokerUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub reason: FailureReason,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputDigest {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// What the broker reports for one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionResult {
    pub version: String,
    pub workspace_id: String,
    pub workload_id: String,
    pub attempt_id: String,
    /// The broker session (its audit rows carry the same ids).
    #[serde(default)]
    pub session_id: Option<String>,
    pub state: State,
    #[serde(default)]
    pub failure: Option<Failure>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub signal: Option<i32>,
    #[serde(default)]
    pub outputs: Vec<OutputDigest>,
    pub started_at: i64,
    pub ended_at: i64,
    /// The identity the session enforced (ADR-055); absent on a refusal
    /// before admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy: Option<EffectivePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy_digest: Option<String>,
    /// What the session used, when it ran with aggregate limits (ADR-056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ResourceUsage>,
    /// What `argv[0]` was when it started (ADR-060); absent on a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<evidence::Executable>,
    /// [`evidence::digest`] of this result and its request (ADR-060),
    /// also on the session's audit stop row; absent on a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_digest: Option<String>,
}

impl ExecutionResult {
    /// A refusal before anything ran.
    pub fn refused(req: &RequestIds, reason: FailureReason, message: impl Into<String>, now: i64) -> Self {
        ExecutionResult {
            version: VERSION.into(),
            workspace_id: req.workspace_id.clone(),
            workload_id: req.workload_id.clone(),
            attempt_id: req.attempt_id.clone(),
            session_id: None,
            state: State::Refused,
            failure: Some(Failure { reason, message: message.into() }),
            exit_code: None,
            signal: None,
            outputs: vec![],
            started_at: now,
            ended_at: now,
            effective_policy: None,
            effective_policy_digest: None,
            usage: None,
            executable: None,
            evidence_digest: None,
        }
    }
}

/// The identity of a request, also when the rest of it did not parse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestIds {
    pub workspace_id: String,
    pub workload_id: String,
    pub attempt_id: String,
}

impl From<&ExecutionRequest> for RequestIds {
    fn from(r: &ExecutionRequest) -> Self {
        RequestIds {
            workspace_id: r.workspace_id.clone(),
            workload_id: r.workload_id.clone(),
            attempt_id: r.attempt_id.clone(),
        }
    }
}

/// One verified sandbox layer, as `broker doctor` reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerReport {
    pub name: String,
    pub ok: bool,
    pub required: bool,
}

/// What a broker host can run (`broker capabilities --json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub version: String,
    pub contract_versions: Vec<String>,
    pub broker_version: String,
    pub backend: String,
    /// Tiers this host runs; empty when a required layer is missing.
    pub isolation: Vec<Isolation>,
    pub os: String,
    pub arch: String,
    pub layers: Vec<LayerReport>,
    pub limits: LimitSupport,
    /// Why aggregate limits are or are not available (ADR-056), for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregate_limits: Option<String>,
    /// The digest a request must name to run against this host's policy.
    pub policy_digest: String,
    /// The external restriction overlay in force (`sha256:` of its bytes),
    /// which narrows every request further (ADR-052).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restrictions_digest: Option<String>,
    /// Additions to the contract this host supports ([`features`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Host accelerators and what each tier exposes (none), ADR-065.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerators: Option<accelerators::Report>,
    /// The machine's managed governance (`sha256:` of its bytes), ADR-066.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance_digest: Option<String>,
}

#[cfg(test)]
mod tests;
