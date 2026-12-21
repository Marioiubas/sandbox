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

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// Verify the hash chain; exits non-zero at the first broken row. With
    /// `--witness`, also against checkpoints kept off the host (ADR-064);
    /// with `--tree-heads`, against witnessed tree heads (ADR-067).
    Verify {
        #[arg(long, conflicts_with = "tree_heads")]
        witness: Option<std::path::PathBuf>,
        #[arg(long)]
        tree_heads: Option<std::path::PathBuf>,
    },
    /// Print the verified head as a `broker.checkpoint/v1` line for a witness.
    Checkpoint,
    /// Print the Merkle tree head (`broker.tree-head/v1`) for a witness.
    TreeHead,
    /// Prove that the log at `--to` (default: now) extends the log at `--from`.
    Consistency {
        #[arg(long)]
        from: u64,
        #[arg(long)]
        to: Option<u64>,
    },
    /// Check a consistency proof against witnessed tree heads, without the
    /// log; on success print the new head for the witness to append.
    VerifyConsistency {
        proof: std::path::PathBuf,
        #[arg(long)]
        tree_heads: std::path::PathBuf,
    },
    /// Export decisions as OCSF 1.9.0 events: NDJSON to stdout, or to a SIEM
    /// (`--format hec` for a Splunk HEC-style collector, `--format otlp` for
    /// an OTLP/HTTP logs endpoint). Every event is validated first.
    Export {
        #[arg(long, default_value = "ocsf")]
        format: String,
        /// Sink URL (https://, or http:// on loopback only).
        #[arg(long)]
        to: Option<String>,
        /// Sink token as a secret reference (keychain:, env:, file:).
        #[arg(long)]
        token: Option<String>,
        /// Only events after this chain sequence number.
        #[arg(long, default_value_t = 0)]
        from_seq: i64,
    },
    /// Per-session counts: allows, denies by reason, approval prompts and
    /// grants, kernel denials, labels raised (from the audit log).
    Stats {
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show the most recent events.
    Tail {
        #[arg(short = 'n', default_value_t = 20)]
        n: u32,
    },
    /// Filtered rows via the daemon's `audit.query` (every filter is
    /// validated; hosts go through the canonicaliser).
    Query {
        #[arg(long)]
        session: Option<String>,
        /// Event kind, e.g. request.decision or session.start.
        #[arg(long)]
        kind: Option<String>,
        /// allow or deny.
        #[arg(long)]
        decision: Option<String>,
        /// A deny reason code, e.g. host_not_allowed.
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        host: Option<String>,
        /// Only rows after this sequence number.
        #[arg(long)]
        after: Option<i64>,
        #[arg(long)]
        limit: Option<u32>,
        /// One JSON object per row (with seq and chain hash).
        #[arg(long)]
        json: bool,
    },
}
