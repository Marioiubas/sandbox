//! `linux-gvisor-prototype`: the `container` tier on gVisor (ADR-074).
//!
//! **A research prototype.** It is compiled only with the cargo feature
//! `prototype-gvisor`, which no release build sets. A build with it runs
//! this tier and nothing else: a request for `broker` is refused there, as
//! a request for `container` is refused everywhere else (ADR-062). Nothing
//! at run time chooses between tiers, so there is nothing to fall back to.
//!
//! The workload runs on gVisor's own kernel (the Sentry), never on the
//! host's. It has no network interface, an allowlisted filesystem view
//! ([`oci`]) and one socket, brokerd's. The shim is the guest's init: it
//! starts the same bridge as the broker tier, checks from inside that the
//! kernel it is on is not the host's, applies the same seccomp rules, and
//! verifies reads, writes and connects before the agent runs.

pub mod oci;

use crate::{BackendReport, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};
use std::path::PathBuf;

/// Where a root-owned `runsc` is expected. Never looked up on PATH.
pub const RUNSC_CANDIDATES: &[&str] = &["/usr/local/bin/runsc", "/usr/bin/runsc"];

pub struct GvisorBackend {
    pub runsc: Option<PathBuf>,
}

impl Default for GvisorBackend {
    fn default() -> Self {
        GvisorBackend { runsc: RUNSC_CANDIDATES.iter().map(PathBuf::from).find(|p| p.is_file()) }
    }
}

#[allow(dead_code)]
fn layer(name: &str, required: bool, ok: bool, detail: impl Into<String>) -> LayerStatus {
    LayerStatus { name: name.into(), required, ok, detail: detail.into() }
}

impl SandboxBackend for GvisorBackend {
    fn name(&self) -> &'static str {
        "linux-gvisor-prototype"
    }

    fn tier(&self) -> Option<crate::Tier> {
        Some(crate::Tier::Container)
    }

    #[cfg(not(target_os = "linux"))]
    fn probe(&self) -> anyhow::Result<BackendReport> {
        Ok(BackendReport {
            backend: self.name().into(),
            layers: vec![layer("linux", true, false, "gVisor runs only on Linux")],
            ..Default::default()
        })
    }

    #[cfg(target_os = "linux")]
    fn probe(&self) -> anyhow::Result<BackendReport> {
        Ok(launch::probe(self))
    }

    #[cfg(not(target_os = "linux"))]
    fn launch(&self, _spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        anyhow::bail!("gVisor runs only on Linux")
    }

    #[cfg(target_os = "linux")]
    fn launch(&self, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        launch::launch(self, spec)
    }
}

#[cfg(target_os = "linux")]
mod launch;
#[cfg(target_os = "linux")]
pub use launch::{kill, signal, sweep};
