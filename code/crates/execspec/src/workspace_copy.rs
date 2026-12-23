//! A request that runs on a copy of its workspace (ADR-075, feature
//! `workspace_copy/v1`).
//!
//! The `broker` and `container` tiers run in the workspace itself: every
//! write is there at once. A microVM shares no directory with the host, so
//! the `microvm` tier runs on a copy, and only declared outputs come back.
//! A scheduler that did not expect that would lose files without an error.
//! So the request says it: `workspace_copy` is required for `microvm` and
//! refused for every other tier.

use crate::{ExecutionRequest, FailureReason, Invalid, Isolation};
use serde::{Deserialize, Serialize};

pub const MIN_SCRATCH: u64 = 16 << 20;
pub const DEFAULT_SCRATCH: u64 = 512 << 20;
pub const DEFAULT_MAX: u64 = 1 << 30;
/// Of either bound.
pub const LIMIT: u64 = 64 << 30;

/// The requester knows the workload runs on a copy, and how large it may be.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceCopy {
    /// Room for what the workload adds to the copy (default 512 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scratch_bytes: Option<u64>,
    /// The largest workspace to copy (default 1 GiB); a larger one is
    /// refused (`workspace_too_large`), never copied in part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
}

impl WorkspaceCopy {
    pub fn scratch(&self) -> u64 {
        self.scratch_bytes.unwrap_or(DEFAULT_SCRATCH)
    }
    pub fn max(&self) -> u64 {
        self.max_bytes.unwrap_or(DEFAULT_MAX)
    }
}

/// What was copied in, on the result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyReport {
    pub files: u64,
    pub bytes: u64,
    /// Entries the policy denies reading: absent from the copy.
    pub withheld: u64,
}

/// Bounds that hold on any host.
pub(crate) fn validate(c: &WorkspaceCopy) -> Result<(), Invalid> {
    if !(MIN_SCRATCH..=LIMIT).contains(&c.scratch()) {
        return Err(Invalid::new("workspace_copy.scratch_bytes is 16 MiB to 64 GiB"));
    }
    if !(1..=LIMIT).contains(&c.max()) {
        return Err(Invalid::new("workspace_copy.max_bytes is 1 byte to 64 GiB"));
    }
    Ok(())
}

/// Whether the request and its tier agree on where writes go. Checked once
/// the host is known to run the tier: a host without it says that first.
pub fn check_tier(r: &ExecutionRequest) -> Result<(), Invalid> {
    match (r.isolation, &r.workspace_copy) {
        (Isolation::Microvm, None) => Err(Invalid {
            reason: FailureReason::WorkspaceCopyRequired,
            message: "microvm runs on a copy of the workspace and returns declared outputs only: \
                      the request must say so (workspace_copy)"
                .into(),
        }),
        (Isolation::Microvm, Some(_)) | (_, None) => Ok(()),
        (t, Some(_)) => Err(Invalid {
            reason: FailureReason::WorkspaceCopyUnsupported,
            message: format!("{} runs in the workspace itself, not on a copy", t.as_str()),
        }),
    }
}
