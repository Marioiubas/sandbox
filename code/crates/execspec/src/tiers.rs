//! Why a host does or does not run each tier (ADR-075, feature `tiers/v1`).
//!
//! For people and for a scheduler's messages. [`crate::Capabilities::isolation`]
//! alone says what a host runs; nothing here admits a request.

use crate::Isolation;
use serde::{Deserialize, Serialize};

/// Where a workload's writes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Workspace {
    /// Into the workspace, at once.
    Live,
    /// Into a copy; declared outputs come back ([`crate::workspace_copy`]).
    Copied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierReport {
    pub tier: Isolation,
    /// Exactly whether `isolation` lists it.
    pub available: bool,
    pub workspace: Workspace,
    /// Why not, when it is not available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Hardware virtualisation, as this user can use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kvm {
    Usable,
    /// `/dev/kvm` exists and this user may not open it.
    NoAccess,
    Absent,
    /// Not Linux.
    UnsupportedOs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Virtualization {
    pub kvm: Kvm,
}

/// Every tier the contract names except `native`, which no broker runs.
pub const TIERS: [Isolation; 3] = [Isolation::Broker, Isolation::Container, Isolation::Microvm];

/// One entry per tier; `reason` is asked for the unavailable ones.
pub fn report(isolation: &[Isolation], reason: impl Fn(Isolation) -> String) -> Vec<TierReport> {
    TIERS
        .into_iter()
        .map(|tier| {
            let available = isolation.contains(&tier);
            TierReport {
                tier,
                available,
                workspace: if tier == Isolation::Microvm { Workspace::Copied } else { Workspace::Live },
                reason: (!available).then(|| reason(tier)),
            }
        })
        .collect()
}
