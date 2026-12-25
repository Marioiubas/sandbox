pub mod approve;
pub mod audit;
pub mod audit_stats;
pub mod capability;
pub mod console;
pub mod ctl;
pub mod daemon;
pub mod doctor;
pub mod events;
pub mod evidence;
pub mod exec;
pub mod export;
pub mod governance;
pub mod login;
pub mod mcp;
mod mcp_view;
pub mod policy;
pub mod proofs;
pub mod receipt;
pub mod restrictions;
pub mod run;
pub mod shadow;
pub mod suggest;
pub mod term;
pub mod why;
pub mod witness;

/// Exit code when the broker itself refuses or fails (not the agent's code).
pub const EXIT_BROKER: i32 = 125;
