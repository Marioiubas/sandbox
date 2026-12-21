//! Operator decisions a console such as IntelligenceOS makes through the
//! broker (ADR-061): decline a pending approval, revoke sessions by scope.
//! The console decides who may; the broker enforces what was decided, and
//! records the console's operator name as asserted, not verified.

use super::{EXIT_BROKER, ctl};
use serde_json::{Value, json};

fn call(method: &str, params: Value) -> anyhow::Result<Result<Value, String>> {
    let dirs = ctl::dirs()?;
    drop(ctl::connect_or_start(&dirs)?);
    let r = ctl::call(&dirs, method, params)?;
    Ok(match (r.result, r.error) {
        (Some(v), _) => Ok(v),
        (None, e) => Err(e.map(|e| e.message).unwrap_or_default()),
    })
}

fn finish(r: anyhow::Result<Result<Value, String>>, ok: impl FnOnce(&Value)) -> i32 {
    match r {
        Ok(Ok(v)) => {
            ok(&v);
            0
        }
        Ok(Err(m)) => {
            eprintln!("broker: {m}");
            1
        }
        Err(e) => {
            eprintln!("broker: {e:#}");
            EXIT_BROKER
        }
    }
}

pub fn deny(id: &str, operator: Option<&str>) -> i32 {
    let mut p = json!({ "approval": id });
    if let Some(o) = operator {
        p["operator"] = o.into();
    }
    finish(call("approval.deny", p), |_| println!("denied {id}; nothing was granted"))
}

pub struct RevokeArgs {
    pub session: Option<String>,
    pub workspace: Option<String>,
    pub workload: Option<String>,
    pub attempt: Option<String>,
    pub operator: Option<String>,
    pub ttl: Option<i64>,
}

/// Revoking only removes authority, so it asks no confirmation.
/// `broker renew` (ADR-071).
pub fn renew(workspace: &str, workload: &str, fence: u64, ttl: i64) -> i32 {
    let p = json!({"workspace_id": workspace, "workload_id": workload, "fence": fence, "ttl_secs": ttl});
    finish(call("exec.renew", p), |v| {
        println!("lease of fence {} runs until {} (unix)", v["fence"], v["expires_at"].as_i64().unwrap_or(0))
    })
}

pub fn revoke(a: RevokeArgs) -> i32 {
    let mut p = json!({});
    for (k, v) in [
        ("session_id", a.session),
        ("workspace_id", a.workspace),
        ("workload_id", a.workload),
        ("attempt_id", a.attempt),
        ("operator", a.operator),
    ] {
        if let Some(v) = v {
            p[k] = v.into();
        }
    }
    if let Some(t) = a.ttl {
        p["ttl_secs"] = t.into();
    }
    finish(call("session.revoke", p), |v| {
        println!(
            "revoked {} until {} (unix); running sessions in scope are ending",
            v["scope"],
            v["not_after"].as_i64().unwrap_or(0)
        )
    })
}
