//! The `microvm` tier on Firecracker: **a research prototype** (ADR-075).
//!
//! No release build has it. `launcher/prototype-microvm` turns it on, and a
//! build with it runs this tier and nothing else (ADR-062): nothing at run
//! time chooses a tier, so there is nothing to fall back to.
//!
//! Four programs, from the least trusted up:
//! - [`guest`]: init of the virtual machine; starts the workload;
//! - Firecracker, in its jailer: its own user, namespaces and cgroup;
//! - [`helper`]: the only one that runs as root; starts the jailer and
//!   removes everything a machine leaves;
//! - the launcher's supervisor, as the user: joins the guest to brokerd.
//!
//! [`copy`] takes the workspace in and brings declared outputs back.

pub mod copy;
pub mod jail;
pub mod wire;

#[cfg(target_os = "linux")]
pub mod guest;
#[cfg(target_os = "linux")]
pub mod helper;
