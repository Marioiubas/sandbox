//! Subcommand groups of `broker`, kept apart from `main.rs` for size.

use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum RestrictionsCmd {
    Show {
        #[arg(long)]
        json: bool,
    },
    Approve {
        /// Approve only if the overlay is exactly this digest.
        #[arg(long)]
        sha: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum CapabilityCmd {
    /// Issue a capability to a principal from an attenuation file (JSON:
    /// principal, network, mcp_servers, credentials, limits, ttl_secs,
    /// delegable), bounded by broker.toml.
    Issue {
        file: std::path::PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Hand on a narrower capability: never more than the parent holds.
    Delegate {
        parent: String,
        file: std::path::PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a capability and everything delegated from it; sessions
    /// running under any of them end.
    Revoke { id: String },
    /// List capabilities in force.
    List {
        #[arg(long)]
        json: bool,
    },
}

/// `broker governance` (ADR-066).
#[derive(Subcommand, Debug)]
pub enum GovernanceCmd {
    /// Show the machine's managed governance: where it is read from,
    /// whether it can be trusted, and what it requires.
    Show {
        #[arg(long)]
        json: bool,
    },
}
