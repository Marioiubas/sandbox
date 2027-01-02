//! Execution evidence (ADR-060): what a verification backend such as
//! CodeProof needs to tell a verdict from a non-verdict, and to bind a
//! verdict to what actually ran.
//!
//! - [`FailureClass`]: every failure reason belongs to one class. Only a
//!   `succeeded` result and the `workload` class are verdicts about the
//!   workload; `request`, `host`, `limit` and `cancelled` say nothing about
//!   it (nothing ran, or it did not finish).
//! - [`Executable`]: the file `argv[0]` resolved to on the request's
//!   `PATH`, and the interpreter a `#!` line names, hashed by the broker
//!   right before the launch.
//! - [`digest`]: one `noetform.digest/v1` digest (domain `exec-evidence`)
//!   over the request's ids and argv, the executable, the verified inputs,
//!   the effective policy (which names the restrictions in force), the
//!   end state and the outputs. The broker writes it on the session's
//!   hash-chained stop row (I9). It is bound, not signed: signing waits
//!   for G-CRYPTO.

use crate::data_policy::digest::{count, digest as domain_digest, s};
use crate::{ExecutionRequest, ExecutionResult, FailureReason};
use serde::{Deserialize, Serialize};

pub const EXEC_EVIDENCE: &str = "exec-evidence";

/// A file the broker hashed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashedFile {
    pub path: String,
    pub sha256: String,
}

/// What `argv[0]` was when the workload started.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Executable {
    /// The resolved file (symbolic links followed).
    pub path: String,
    pub sha256: String,
    /// The interpreter its `#!` line names, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<HashedFile>,
}

/// What a failure says about the workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// The request is invalid or not permitted here: nothing ran.
    Request,
    /// This host cannot run it as asked (isolation, limits, launch, the
    /// broker itself): nothing trustworthy ran.
    Host,
    /// It ran into a limit or deadline: it did not finish.
    Limit,
    /// It was cancelled or its capability revoked: it did not finish.
    Cancelled,
    /// It ran and failed (exit status, signal, missing declared output):
    /// a verdict about the workload.
    Workload,
}

impl FailureReason {
    pub fn class(self) -> FailureClass {
        use FailureReason::*;
        match self {
            NonzeroExit | Signalled | OutputInvalid => FailureClass::Workload,
            MemoryLimit | Deadline => FailureClass::Limit,
            Cancelled | Revoked | Superseded | LeaseExpired => FailureClass::Cancelled,
            IsolationUnavailable | GpuIsolationUnsupported | LimitUnsupported | LaunchRefused | BrokerUnavailable => {
                FailureClass::Host
            }
            UnsupportedVersion
            | InvalidRequest
            | Expired
            | PolicyMismatch
            | UnknownNetworkGrant
            | UnknownMcpServer
            | UnknownCredential
            | CredentialNotReferenced
            | SecretEnvironment
            | WorkspaceInvalid
            | WorkspaceInRepository
            | WorkspaceCopyRequired
            | WorkspaceCopyUnsupported
            | WorkspaceTooLarge
            | TenantDenied
            | InboundUnsupported
            | InboundDenied
            | InputMissing
            | InputMismatch
            | ExecutableMissing
            | RestrictionsMismatch
            | EffectivePolicyMismatch
            | CapabilityInvalid
            | CapabilityExceeded
            | ObligationUnverified
            | DataPolicyMissing
            | DataPolicyRejected => FailureClass::Request,
        }
    }
}

fn opt(out: &mut Vec<u8>, x: Option<&str>) {
    match x {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            s(out, v);
        }
    }
}

/// The evidence digest of `res`, the result of `req`. Recomputable by
/// anyone holding both (the reference is `reference/digest.py`).
pub fn digest(req: &ExecutionRequest, res: &ExecutionResult) -> String {
    let mut b = Vec::new();
    for x in [&res.workspace_id, &res.workload_id, &res.attempt_id] {
        s(&mut b, x);
    }
    opt(&mut b, res.session_id.as_deref());
    count(&mut b, req.argv.len());
    for a in &req.argv {
        s(&mut b, a);
    }
    match &res.executable {
        None => b.push(0),
        Some(e) => {
            b.push(1);
            s(&mut b, &e.path);
            s(&mut b, &e.sha256);
            match &e.interpreter {
                None => b.push(0),
                Some(i) => {
                    b.push(1);
                    s(&mut b, &i.path);
                    s(&mut b, &i.sha256);
                }
            }
        }
    }
    count(&mut b, req.inputs.len());
    for i in &req.inputs {
        s(&mut b, &i.path);
        s(&mut b, &i.sha256);
    }
    opt(&mut b, res.effective_policy_digest.as_deref());
    s(&mut b, res.state.as_str());
    opt(&mut b, res.exit_code.map(|c| c.to_string()).as_deref());
    opt(&mut b, res.signal.map(|c| c.to_string()).as_deref());
    count(&mut b, res.outputs.len());
    for o in &res.outputs {
        s(&mut b, &o.path);
        s(&mut b, &o.sha256);
        s(&mut b, &o.size.to_string());
    }
    domain_digest(EXEC_EVIDENCE, &b)
}
