//! Operator and scheduler RPCs that change authority: approvals,
//! revocations, delegated capabilities and lease renewals.

use crate::proto::{self, codes};
use crate::session::Daemon;
use serde_json::Value;

pub(super) fn rpc(d: &Daemon, id: Value, method: &str, params: &Value) -> proto::Response {
    let (res, refused) = match method {
        "approval.list" => (Ok(crate::approvals::list_json(d)), codes::INVALID_PARAMS),
        "approval.deny" => (crate::approvals::deny_json(d, params), codes::INVALID_PARAMS),
        "approval.grant" => (crate::approvals::grant_json(d, params), codes::NOT_FOUND),
        "exec.renew" => (crate::lease::rpc(d, params), codes::INVALID_PARAMS),
        "session.revoke" => (crate::revocation::rpc(d, params), codes::INVALID_PARAMS),
        _ => (crate::delegation::rpc(d, method, params), codes::INVALID_PARAMS),
    };
    match res {
        Ok(v) => proto::ok(id, v),
        Err(e) => proto::err(id, refused, e, None),
    }
}
