//! brokerd: the per-user broker daemon.
//!
//! It owns everything with authority on the endpoint: the session table, the
//! data-plane listeners, the policy, the resolver and the audit writer. It
//! never listens on TCP for control, and no sandbox can reach `ctl.sock`.

pub mod accelerators;
pub mod approvals;
pub mod aside;
pub mod audit_query;
pub mod clock;
pub mod delegation;
pub mod dirs;
pub mod enforcer;
pub mod exec;
pub mod fence;
pub mod fetch;
pub mod fleet;
pub mod governance;
pub mod harden;
pub mod host_policy;
pub mod identity;
pub mod inbound;
pub mod kernel_denials;
pub mod l7_pipeline;
pub mod labels;
pub mod lease;
pub mod leftovers;
pub mod login;
pub mod mcp;
pub mod pipeline;
pub mod process;
pub mod profiles;
pub mod proto;
pub mod refusal;
pub mod repo_policy;
pub mod restrictions;
pub mod revocation;
pub mod rewind;
pub mod server;
pub mod session;
pub mod session_l7;
pub mod session_util;
pub mod shadow;
pub mod single;
pub mod state_file;
pub mod tenants;
pub mod upstream;
mod workspace;
