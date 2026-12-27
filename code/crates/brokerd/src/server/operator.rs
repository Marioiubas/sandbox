//! Operator and scheduler RPCs that change authority: approvals,
//! revocations, delegated capabilities and lease renewals.

use crate::proto::{self, codes};
use crate::session::Daemon;
use crate::{delegation, revocation};
use execspec::Attenuation;
use serde_json::Value;

pub(super) fn rpc(d: &Daemon, id: Value, method: &str, params: &Value) -> proto::Response {
    let (res, refused) = match method {
        "approval.list" => (Ok(crate::approvals::list_json(d)), codes::INVALID_PARAMS),
        "approval.deny" => (crate::approvals::deny_json(d, params), codes::INVALID_PARAMS),
        "approval.grant" => (crate::approvals::grant_json(d, params), codes::NOT_FOUND),
        "exec.renew" => (crate::lease::rpc(d, params), codes::INVALID_PARAMS),
        "session.revoke" => (revoke(d, params), codes::INVALID_PARAMS),
        _ => (capability(d, method, params), codes::INVALID_PARAMS),
    };
    match res {
        Ok(v) => proto::ok(id, v),
        Err(e) => proto::err(id, refused, e, None),
    }
}

/// `session.revoke {session_id | workspace_id, workload_id[, attempt_id],
/// operator?, ttl_secs?}`. Running sessions in scope end at once.
pub(crate) fn revoke(d: &Daemon, params: &Value) -> Result<Value, String> {
    let scope = revocation::Scope::from_params(params)?;
    let op = revocation::operator(params)?;
    let secs = params.get("ttl_secs").map(|v| v.as_i64().ok_or("ttl_secs must be an integer")).transpose()?;
    let user = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    let out = revocation::revoke(
        &d.dirs,
        d.recorder.as_ref(),
        scope,
        op.as_deref(),
        &user,
        secs.unwrap_or(revocation::DEFAULT_SECS),
        crate::clock::now(),
    );
    tell(d, &out);
    out
}

/// Sessions look now whether this revocation is theirs. Not after an error
/// that stopped nothing: with an unreadable file every session that looks
/// counts as revoked, and one request would end them all.
fn tell<T>(d: &Daemon, out: &Result<T, String>) {
    if out.as_ref().map_or_else(|e| e.ends_with(revocation::NOT_RECORDED), |_| true) {
        d.enforcer.wake();
        d.revocations.send_modify(|n| *n += 1);
    }
}

/// The control-socket methods. The caller is the host user (the socket
/// admits no one else and no sandbox reaches it): it is the authenticated
/// issuer of every root, and it delegates and revokes on holders' behalf.
fn capability(d: &Daemon, method: &str, params: &Value) -> Result<Value, String> {
    let now = crate::clock::now();
    let rec = d.recorder.as_ref();
    let att = || -> Result<Attenuation, String> {
        serde_json::from_value(params.get("attenuation").cloned().unwrap_or_default())
            .map_err(|e| format!("attenuation: {e}"))
    };
    let id = |k: &str| params.get(k).and_then(|v| v.as_str()).map(str::to_string).ok_or(format!("{k} is required"));
    let user = crate::dirs::passwd_user().map(|u| format!("local:{}", u.name)).unwrap_or_else(|_| "local".into());
    match method {
        "capability.issue" => {
            Ok(serde_json::to_value(delegation::issue(&d.dirs, rec, &user, &att()?, now)?).expect("serialises"))
        }
        "capability.delegate" => {
            Ok(serde_json::to_value(delegation::delegate(&d.dirs, rec, &id("parent")?, &att()?, now)?)
                .expect("serialises"))
        }
        "capability.revoke" => {
            let ids = delegation::revoke(&d.dirs, rec, &id("capability")?, &user, now);
            tell(d, &ids);
            Ok(serde_json::json!({ "revoked": ids? }))
        }
        _ => delegation::list(&d.dirs, now),
    }
}
