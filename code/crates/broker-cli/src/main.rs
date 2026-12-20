//! `broker`: the command-line client.
//!
//! A thin client: it holds no secrets and decides nothing. There is
//! deliberately no flag that disables the sandbox, the proxy or brokering
//! (I8); everything after `--` goes to the agent verbatim.

mod cmd;

use clap::{Parser, Subcommand};
use std::ffi::OsString;

const ABOUT: &str = "Run coding agents inside an OS sandbox whose only way out is the broker's egress proxy.";

const AFTER: &str = "\
What this does NOT do: it does not stop an injected agent from misusing \
authority the task legitimately holds; it limits what a hijacked agent can \
reach to the task's grants and records every decision outside the sandbox. \
Agent flags such as --dangerously-skip-permissions or --yolo change only \
the agent's own prompts, never the sandbox or the proxy. \
See docs/threat-model.md.";

#[derive(Parser, Debug)]
#[command(name = "broker", version, about = ABOUT, after_help = AFTER)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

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

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a command (an agent) inside a sandboxed, brokered session.
    Run {
        /// Built-in agent profile (default: detected from the command name).
        #[arg(long)]
        profile: Option<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<OsString>,
    },
    /// Run one `broker.exec/v1` request for a scheduler (ComputeMesh,
    /// IntelligenceOS): admitted against this host's policy, which it can
    /// only narrow; the result is written as JSON (ADR-050).
    Exec {
        /// The request (JSON, at most 1 MiB).
        #[arg(long)]
        request: std::path::PathBuf,
        /// Where to write the result (default: stderr).
        #[arg(long)]
        result: Option<std::path::PathBuf>,
        /// Admit only: write a `broker.exec-plan/v1` naming the
        /// effective-policy identity, run nothing (ADR-055).
        #[arg(long)]
        plan: bool,
        /// Also write a `broker.receipt/v1` here (ADR-064; unsigned).
        #[arg(long, conflicts_with = "plan")]
        receipt: Option<std::path::PathBuf>,
    },
    /// Check a `broker.receipt/v1` against this host's audit log (ADR-064).
    Receipt {
        #[command(subcommand)]
        action: cmd::receipt::ReceiptCmd,
    },
    /// The broker's evidence for a product console (`broker.evidence/v1`):
    /// per session, ids, policy and overlay digests, decision counts by
    /// reason, hosts, MCP tools, approvals and credential ids; never a
    /// credential value, a body or arguments (JSON).
    Evidence {
        /// Most recent sessions to include.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// What this host can run for `broker exec`: contract versions,
    /// isolation tiers, enforced limits and the policy digest.
    Capabilities {
        #[arg(long)]
        json: bool,
    },
    /// Run a command in record mode for policy learning: the same sandbox,
    /// proxy and credential rules; task permits relaxed to the org ceiling;
    /// every would-be deny recorded (then `broker suggest`).
    Learn {
        /// Built-in agent profile (default: detected from the command name).
        #[arg(long)]
        profile: Option<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<OsString>,
    },
    /// Mine `broker learn` sessions into a proposed broker.toml diff with
    /// evidence and replay statistics (nothing is applied automatically).
    Suggest {
        /// Minimum number of sessions a request must appear in (P1).
        #[arg(long, default_value_t = 2)]
        min_runs: usize,
        /// Write the proposed TOML here instead of printing it.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Check every isolation layer on this host and show the active policy.
    Doctor,
    /// Explain a decision from the audit log.
    Why {
        /// The request ID printed in a deny (for example req-01J...).
        request_id: String,
    },
    /// Inspect the hash-chained audit log.
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Repository policy in `.broker/`: show its status or approve its
    /// current content (it only ever narrows your policy).
    Policy {
        #[command(subcommand)]
        action: PolicyCmd,
    },
    /// Pinned MCP servers: `connect` (the stub an agent's MCP config runs
    /// inside the sandbox), `approve` and `list` (on the host).
    Mcp {
        #[command(subcommand)]
        action: McpCmd,
    },
    /// Sign in to the identity provider in `[identity.login]` (OIDC device
    /// login); new sessions are attributed to that identity and its groups.
    Login {
        /// Show who is signed in instead.
        #[arg(long)]
        status: bool,
    },
    /// Forget the current login.
    Logout,
    /// List requests waiting for your approval: what each would allow (the
    /// authority diff) and which requests raised the labels behind it.
    Approvals {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Approve a pending request after reviewing its authority diff; the
    /// agent then retries it. Runs on the host only.
    Approve {
        /// The approval ID the denial named (`apr-…`).
        id: String,
        /// Keep the approval for the rest of the session, not just once.
        #[arg(long)]
        for_session: bool,
        /// How long the approval lasts, in seconds (default 600, at most a
        /// day, never past the session's end) (ADR-057).
        #[arg(long)]
        ttl: Option<i64>,
        /// Do not ask for confirmation (the diff is still printed).
        #[arg(long)]
        yes: bool,
        /// The console's name for the person deciding, recorded as asserted.
        #[arg(long)]
        operator: Option<String>,
    },
    /// Decline a pending approval (ADR-061): nothing is granted, the
    /// request stays denied, and the decision is on the audit record.
    Deny {
        /// The approval ID (`apr-…`).
        id: String,
        /// The console's name for the person deciding, recorded as asserted.
        #[arg(long)]
        operator: Option<String>,
    },
    /// End sessions by scope and keep that scope from starting again until
    /// the revocation expires (ADR-061): one session, or every session of a
    /// `broker exec` workload or attempt. Revoking only removes authority.
    Revoke {
        /// One session, by its ID.
        #[arg(long, conflicts_with_all = ["workspace", "workload", "attempt"])]
        session: Option<String>,
        /// The workload's workspace (with --workload).
        #[arg(long, requires = "workload")]
        workspace: Option<String>,
        /// Every attempt of this workload, unless --attempt narrows it.
        #[arg(long, requires = "workspace")]
        workload: Option<String>,
        #[arg(long, requires = "workload")]
        attempt: Option<String>,
        /// The console's name for the person deciding, recorded as asserted.
        #[arg(long)]
        operator: Option<String>,
        /// How long the scope stays revoked, in seconds (default a day).
        #[arg(long)]
        ttl: Option<i64>,
    },
    /// The console event stream (`broker.events/v1`, ADR-061): audit rows a
    /// console may see, each with its chain hash, as JSON lines.
    Events {
        /// Resume after this sequence number (0: from the start).
        #[arg(long, default_value_t = 0)]
        after: i64,
        /// The chain hash the console saw at --after; the stream stops if
        /// the row there is not that one.
        #[arg(long)]
        expect: Option<String>,
        /// Keep streaming new rows as they are recorded.
        #[arg(long)]
        follow: bool,
        /// Only sessions, refusals, approvals, revocations, capabilities.
        #[arg(long)]
        lifecycle: bool,
    },
    /// Delegated capabilities (ADR-057): issue, delegate, revoke, list.
    Capability {
        #[command(subcommand)]
        action: CapabilityCmd,
    },
    /// The external restriction overlay (ADR-052, ADR-058): show it, or
    /// approve a v2 overlay's exact digest so sessions enforce it.
    Restrictions {
        #[command(subcommand)]
        action: RestrictionsCmd,
    },
    /// Manage the per-user daemon.
    Daemon {
        #[command(subcommand)]
        action: DaemonCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuditCmd {
    /// Verify the hash chain; exits non-zero at the first broken row. With
    /// `--witness`, also against checkpoints kept off the host (ADR-064).
    Verify {
        #[arg(long)]
        witness: Option<std::path::PathBuf>,
    },
    /// Print the verified head as a `broker.checkpoint/v1` line for a witness.
    Checkpoint,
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

#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// Show whether this repository's policy is present and approved.
    Status,
    /// Approve the repository policy's current content hash.
    Approve,
    /// Prove the formal gates (needs cvc5 1.3.1 via CVC5 or PATH). Exit 0:
    /// proved; 2: the policy widens the baseline (counterexamples shown,
    /// human approval required); 1: a hard gate failed.
    Check {
        /// Include this built-in profile's grants in both policies.
        #[arg(long)]
        profile: Option<String>,
        /// The policy to check (default: your broker.toml).
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
        /// Compare against this policy (enables the narrowing gate).
        #[arg(long)]
        baseline: Option<std::path::PathBuf>,
        /// Include this repository's `.broker/` policy (approved or not).
        #[arg(long)]
        repo: bool,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Evaluate a candidate policy beside yours on every request and log
    /// its verdict (shadow mode); it never decides anything.
    Shadow {
        /// The candidate broker.toml to activate.
        #[arg(conflicts_with_all = ["off", "report"])]
        file: Option<std::path::PathBuf>,
        /// Deactivate the candidate.
        #[arg(long)]
        off: bool,
        /// Report what the candidate would have changed.
        #[arg(long)]
        report: bool,
    },
    /// Write a profile's policy as a vendor-native config (defence in depth;
    /// never installed by the broker). The export report goes to stderr.
    Export {
        /// claude-code (managed-settings.json) or codex (requirements.toml).
        #[arg(long)]
        target: String,
        /// The built-in profile to export.
        #[arg(long)]
        profile: String,
        /// The user policy to include (default: your broker.toml).
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
        /// Write the file here instead of stdout.
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum McpCmd {
    /// Relay stdio to the pinned server `name` (inside a `broker run` session).
    Connect { name: String },
    /// Approve the server's current tool manifest (shows what changed).
    Approve {
        name: String,
        /// Approve only if the manifest is exactly this digest.
        #[arg(long)]
        sha: Option<String>,
    },
    /// List pinned servers and their approval state.
    List,
}

#[derive(Subcommand, Debug)]
pub enum DaemonCmd {
    Status,
    Stop,
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run { profile, command } => cmd::run::run(profile, command),
        Command::Learn { profile, command } => cmd::run::learn(profile, command),
        Command::Exec { request, result, plan: false, receipt } => cmd::exec::exec(request, result, receipt),
        Command::Exec { request, result, plan: true, .. } => cmd::exec::plan(request, result),
        Command::Receipt { action } => cmd::receipt::run(action),
        Command::Capabilities { json } => cmd::exec::capabilities(json),
        Command::Evidence { limit } => cmd::evidence::evidence(limit),
        Command::Suggest { min_runs, out } => cmd::suggest::suggest(min_runs, out),
        Command::Doctor => cmd::doctor::doctor(),
        Command::Why { request_id } => cmd::why::why(&request_id),
        Command::Audit { action: AuditCmd::Verify { witness: None } } => cmd::audit::verify(),
        Command::Audit { action: AuditCmd::Verify { witness: Some(w) } } => cmd::receipt::verify_witness(w, None),
        Command::Audit { action: AuditCmd::Checkpoint } => cmd::receipt::checkpoint(None),
        Command::Audit { action: AuditCmd::Tail { n } } => cmd::audit::tail(n),
        Command::Audit { action: AuditCmd::Stats { session, json } } => cmd::audit_stats::stats(session, json),
        Command::Audit { action: AuditCmd::Query { session, kind, decision, reason, host, after, limit, json } } => {
            let mut p = serde_json::Map::new();
            let mut put = |k: &str, v: Option<serde_json::Value>| {
                if let Some(v) = v {
                    p.insert(k.into(), v);
                }
            };
            put("session", session.map(Into::into));
            put("kind", kind.map(Into::into));
            put("decision", decision.map(Into::into));
            put("reason", reason.map(Into::into));
            put("host", host.map(Into::into));
            put("after_seq", after.map(Into::into));
            put("limit", limit.map(Into::into));
            cmd::audit::query(serde_json::Value::Object(p), json)
        }
        Command::Audit { action: AuditCmd::Export { format, to, token, from_seq } } => {
            cmd::export::export(cmd::export::Args { format, to, token, from_seq })
        }
        Command::Policy { action: PolicyCmd::Status } => cmd::policy::status(),
        Command::Policy { action: PolicyCmd::Approve } => cmd::policy::approve(),
        Command::Policy { action: PolicyCmd::Check { profile, policy, baseline, repo, json } } => {
            cmd::policy::check(cmd::policy::CheckArgs { profile, policy, baseline, repo, json })
        }
        Command::Policy { action: PolicyCmd::Shadow { file, off, report } } => {
            cmd::shadow::shadow(match (file, off, report) {
                (Some(f), _, _) => cmd::shadow::Action::Activate(f),
                (None, true, _) => cmd::shadow::Action::Off,
                (None, false, _) => cmd::shadow::Action::Report,
            })
        }
        Command::Policy { action: PolicyCmd::Export { target, profile, policy, out } } => {
            cmd::policy::export(cmd::policy::ExportArgs { target, profile, policy, out })
        }
        Command::Mcp { action: McpCmd::Connect { name } } => cmd::mcp::connect(&name),
        Command::Mcp { action: McpCmd::Approve { name, sha } } => cmd::mcp::approve(&name, sha),
        Command::Mcp { action: McpCmd::List } => cmd::mcp::list(),
        Command::Login { status } => cmd::login::login(status),
        Command::Logout => cmd::login::logout(),
        Command::Approvals { json } => cmd::approve::list(json),
        Command::Approve { id, for_session, ttl, yes, operator } => {
            cmd::approve::approve(&id, for_session, ttl, yes, operator.as_deref())
        }
        Command::Deny { id, operator } => cmd::console::deny(&id, operator.as_deref()),
        Command::Revoke { session, workspace, workload, attempt, operator, ttl } => {
            cmd::console::revoke(cmd::console::RevokeArgs { session, workspace, workload, attempt, operator, ttl })
        }
        Command::Events { after, expect, follow, lifecycle } => {
            cmd::events::events(after, expect.as_deref(), follow, lifecycle)
        }
        Command::Capability { action: CapabilityCmd::Issue { file, json } } => {
            cmd::capability::issue(&file, None, json)
        }
        Command::Capability { action: CapabilityCmd::Delegate { parent, file, json } } => {
            cmd::capability::issue(&file, Some(&parent), json)
        }
        Command::Capability { action: CapabilityCmd::Revoke { id } } => cmd::capability::revoke(&id),
        Command::Capability { action: CapabilityCmd::List { json } } => cmd::capability::list(json),
        Command::Restrictions { action: RestrictionsCmd::Show { json } } => cmd::restrictions::show(json),
        Command::Restrictions { action: RestrictionsCmd::Approve { sha } } => {
            cmd::restrictions::approve(sha.as_deref())
        }
        Command::Daemon { action: DaemonCmd::Status } => cmd::daemon::status(),
        Command::Daemon { action: DaemonCmd::Stop } => cmd::daemon::stop(),
    };
    std::process::exit(code);
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
