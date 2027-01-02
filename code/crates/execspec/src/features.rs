//! Capability flags a host reports in [`crate::Capabilities::features`]: additions
//! to `broker.exec/v1` a scheduler may rely on only when listed. A broker
//! without them refuses a request that uses them (unknown fields).

/// `restrictions_digest` and `effective_policy_digest` on a request,
/// the identity on the result, and `broker exec --plan` (ADR-055).
pub const EFFECTIVE_POLICY: &str = "effective_policy/v1";
/// `capability` on a request: admission within a delegated capability
/// (ADR-057).
pub const CAPABILITY: &str = "capability/v1";
/// `restrictions` on a request and `broker.restrictions/v2` overlays
/// (ADR-058).
pub const RESTRICTIONS_V2: &str = "restrictions/v2";
/// `data_policy` on a request (ADR-058): checked; obligations refused.
pub const DATA_POLICY: &str = "data_policy/v1";
/// Results carry the executable identity and an evidence digest (ADR-060).
pub const EXEC_EVIDENCE: &str = "exec_evidence/v1";
/// The console interfaces (ADR-061): `broker events` (`broker.events/v1`),
/// operator approve and deny, and scoped session revocation, which a
/// stale lease cannot outrun (a revoked attempt is refused `revoked`).
pub const CONSOLE: &str = "console/v1";
/// `challenge` on a request, `broker exec --receipt` and `broker.receipt/v1`;
/// witnessed audit checkpoints `broker.checkpoint/v1` (ADR-064).
pub const EXEC_RECEIPT: &str = "exec_receipt/v1";
/// `accelerators` in capabilities: inventory and per-tier exposure (ADR-065).
pub const ACCELERATORS: &str = "accelerators/v1";
/// `governance_digest` in capabilities and the effective-policy identity:
/// the machine's managed governance (ADR-066).
pub const GOVERNANCE: &str = "governance/v1";
/// `broker audit tree-head`, consistency and inclusion proofs
/// (`broker.tree-head/v1`, `broker.consistency/v1`, `broker.inclusion/v1`):
/// a receipt checked without the host's log (ADR-067).
pub const AUDIT_PROOFS: &str = "audit_proofs/v1";
/// `fence` on a request: attempt fencing, the `superseded` reason (ADR-068).
pub const FENCING: &str = "fencing/v1";
/// `lease_expires_at` on a fenced request, `broker renew`, and the
/// `lease_expired` reason (ADR-071).
pub const LEASES: &str = "leases/v1";
/// `workspace_copy` on a request and a result: the `microvm` tier runs on a
/// copy and returns declared outputs only (ADR-075).
pub const WORKSPACE_COPY: &str = "workspace_copy/v1";
/// `tiers` and `virtualization` in capabilities (ADR-075).
pub const TIERS: &str = "tiers/v1";
/// `[tenant.<name>]` in the host's policy decides whose workspaces it runs;
/// a request outside its tenant is refused `tenant_denied` (ADR-085).
pub const TENANTS: &str = "tenants/v1";
/// `fleet_revocations` in capabilities: a `broker.revocations/v1` list ends
/// and refuses what it names, `revoked` (ADR-086).
pub const FLEET_REVOCATIONS: &str = "fleet_revocations/v1";
/// `inbound` on a request and `broker exec --inbound-fd`: one port of the
/// workload's can be reached from outside (ADR-095). Listed only by a host
/// that can do it and whose policy allows it.
pub const INBOUND: &str = "inbound/v1";
/// Every feature this version supports. A host advertises them all, but for
/// [`INBOUND`].
pub const ALL: [&str; 17] = [
    EFFECTIVE_POLICY,
    CAPABILITY,
    RESTRICTIONS_V2,
    DATA_POLICY,
    EXEC_EVIDENCE,
    CONSOLE,
    EXEC_RECEIPT,
    ACCELERATORS,
    GOVERNANCE,
    AUDIT_PROOFS,
    FENCING,
    LEASES,
    WORKSPACE_COPY,
    TIERS,
    TENANTS,
    FLEET_REVOCATIONS,
    INBOUND,
];
