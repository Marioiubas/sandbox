//! `linux-microvm-prototype`: the `microvm` tier on Firecracker (ADR-075).
//!
//! **A research prototype.** It is compiled only with the cargo feature
//! `prototype-microvm`, which no release build sets. A build with it runs
//! this tier and nothing else, and refuses when KVM, Firecracker, its jail
//! or its images are missing: nothing weaker ever stands in (ADR-062).
//!
//! The workload runs on a guest kernel, in a virtual machine with no network
//! device and no directory of the host. It works on a copy of the workspace
//! and only declared outputs come back, once brokerd has decided that the
//! run succeeded. Its one way out is a vsock port that [`supervise`] joins
//! to brokerd's own socket, so the proxy, the policy, the credentials and
//! the audit log are the same as in every tier.

use crate::{BackendReport, LayerStatus, SandboxBackend, SandboxHandle, SandboxSpec};

/// The machine's files, in the session directory.
pub const DIR: &str = "vm";

#[derive(Default)]
pub struct MicrovmBackend;

pub(crate) fn layer(name: &str, ok: bool, detail: impl Into<String>) -> LayerStatus {
    LayerStatus { name: name.into(), required: true, ok, detail: detail.into() }
}

impl SandboxBackend for MicrovmBackend {
    fn name(&self) -> &'static str {
        "linux-microvm-prototype"
    }

    fn tier(&self) -> Option<crate::Tier> {
        Some(crate::Tier::Microvm)
    }

    #[cfg(not(target_os = "linux"))]
    fn probe(&self) -> anyhow::Result<BackendReport> {
        Ok(BackendReport {
            backend: self.name().into(),
            layers: vec![layer("linux", false, "Firecracker runs only on Linux")],
            ..Default::default()
        })
    }

    #[cfg(target_os = "linux")]
    fn probe(&self) -> anyhow::Result<BackendReport> {
        Ok(launch::probe())
    }

    #[cfg(not(target_os = "linux"))]
    fn launch(&self, _spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        anyhow::bail!("Firecracker runs only on Linux")
    }

    #[cfg(target_os = "linux")]
    fn launch(&self, spec: SandboxSpec) -> anyhow::Result<SandboxHandle> {
        launch::launch(spec)
    }
}

#[cfg(target_os = "linux")]
mod launch;
#[cfg(target_os = "linux")]
pub mod supervise;
#[cfg(target_os = "linux")]
pub use launch::{end, executable, kill, signal, sweep};
