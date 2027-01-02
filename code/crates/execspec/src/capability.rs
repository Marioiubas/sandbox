//! Delegated authority, `broker.capability/v1` (ADR-057): a capability is a
//! bounded, short-lived slice of the host user's policy held by a named
//! principal. It can be narrowed and handed on (delegated), never widened:
//! a child holds at most what its parent holds, for at most as long, with
//! fewer delegation steps left. A `broker.exec/v1` request that names a
//! capability is admitted only within it.
//!
//! A capability is a record in `brokerd`, reached only over the control
//! socket, never a bearer token inside a sandbox: no workload can issue,
//! delegate, approve or revoke one. What the holder does with authority it
//! legitimately holds is still its own (Threat Model Non-Goals).

use crate::{ExecutionRequest, FailureReason, Isolation, Limits};
use serde::{Deserialize, Serialize};

pub const CAPABILITY_VERSION: &str = "broker.capability/v1";
/// Longest validity of a capability issued by the host user.
pub const MAX_ROOT_SECS: i64 = 24 * 3600;
/// Most delegation steps below a root.
pub const MAX_DELEGATION: u8 = 4;
/// Most grant references of one kind.
pub const MAX_REFS: usize = 256;

/// One capability as `brokerd` records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub version: String,
    /// `cap-` and 26 random characters.
    pub id: String,
    /// Who holds it (`agent:planner`, `ci:release`): a name the issuer
    /// chose, carried on every row the holder's sessions write.
    pub principal: String,
    /// The authenticated issuer: `local:<user>` for a root, the parent's
    /// principal for a delegation.
    pub issuer: String,
    /// Ancestors, root first; empty for a root.
    pub chain: Vec<String>,
    /// Delegation steps left below this one (0: it cannot be delegated).
    pub delegable: u8,
    pub network: Vec<String>,
    pub mcp_servers: Vec<String>,
    pub credentials: Vec<String>,
    pub isolation: Vec<Isolation>,
    /// Ceilings: a limit set here must be set by a request, at most this.
    pub limits: Limits,
    /// The host policy it was issued under; void once that policy changes.
    pub policy_digest: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// What an issuer asks for: the same shape as a capability's authority.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attenuation {
    pub principal: String,
    #[serde(default)]
    pub network: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub credentials: Vec<String>,
    /// Empty: `broker` only.
    #[serde(default)]
    pub isolation: Vec<Isolation>,
    #[serde(default)]
    pub limits: Limits,
    pub ttl_secs: i64,
    #[serde(default)]
    pub delegable: u8,
}

fn principal_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= crate::bounds::ID_LEN
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b))
}

fn ref_ok(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= crate::bounds::ID_LEN
        && r.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn sorted(name: &str, v: &[String]) -> Result<Vec<String>, String> {
    if v.len() > MAX_REFS || v.iter().any(|r| !ref_ok(r)) {
        return Err(format!("{name}: at most {MAX_REFS} names of [A-Za-z0-9._:-]"));
    }
    let mut v = v.to_vec();
    v.sort();
    v.dedup();
    Ok(v)
}

/// Every limit with its value, for ceiling checks (`gpus` 0 is none).
pub fn limit_values(l: &Limits) -> [(&'static str, Option<u64>); 9] {
    [
        ("wall_secs", l.wall_secs),
        ("cpu_secs", l.cpu_secs),
        ("file_size_bytes", l.file_size_bytes),
        ("open_files", l.open_files),
        ("memory_bytes", l.memory_bytes),
        ("processes", l.processes),
        ("session_memory_bytes", l.session_memory_bytes),
        ("cpu_millicores", l.cpu_millicores),
        ("gpus", Some(u64::from(l.gpus))),
    ]
}

/// The first limit of `inner` that is unset where `outer` caps it, or
/// above that cap.
fn over_ceiling(outer: &Limits, inner: &Limits) -> Option<String> {
    limit_values(outer).into_iter().zip(limit_values(inner)).find_map(|((name, cap), (_, v))| match (cap, v) {
        (Some(c), Some(v)) if v > c => Some(format!("{name} {v} is above {c}")),
        (Some(c), None) => Some(format!("{name} must be set (at most {c})")),
        _ => None,
    })
}

fn subset(name: &str, inner: &[String], outer: &[String]) -> Result<(), String> {
    match inner.iter().find(|x| !outer.contains(x)) {
        Some(x) => Err(format!("{name} {x:?} is not held")),
        None => Ok(()),
    }
}

impl Capability {
    /// A root issued by the authenticated host user under `policy_digest`.
    pub fn root(
        id: String,
        issuer: &str,
        a: &Attenuation,
        policy_digest: &str,
        now: i64,
    ) -> Result<Capability, String> {
        if !(1..=MAX_ROOT_SECS).contains(&a.ttl_secs) {
            return Err(format!("ttl_secs is 1 to {MAX_ROOT_SECS}"));
        }
        if a.delegable > MAX_DELEGATION {
            return Err(format!("delegable is at most {MAX_DELEGATION}"));
        }
        Self::build(id, issuer.to_string(), vec![], a, policy_digest.to_string(), now, now + a.ttl_secs)
    }

    /// A child holding at most what `self` holds (ADR-057): every grant a
    /// subset, every ceiling at most the parent's, the tiers a subset, the
    /// validity inside the parent's, and fewer delegation steps left.
    pub fn delegate(&self, id: String, a: &Attenuation, now: i64) -> Result<Capability, String> {
        self.valid_at(now)?;
        if self.delegable == 0 {
            return Err(format!("{} cannot be delegated", self.id));
        }
        if a.delegable >= self.delegable {
            return Err(format!("delegable must be below the parent's {}", self.delegable));
        }
        if a.ttl_secs < 1 {
            return Err("ttl_secs is at least 1".into());
        }
        let child_isolation = if a.isolation.is_empty() { vec![Isolation::Broker] } else { a.isolation.clone() };
        if let Some(t) = child_isolation.iter().find(|t| !self.isolation.contains(t)) {
            return Err(format!("isolation {} is not held", t.as_str()));
        }
        subset("network", &a.network, &self.network)?;
        subset("mcp_servers", &a.mcp_servers, &self.mcp_servers)?;
        subset("credentials", &a.credentials, &self.credentials)?;
        if let Some(why) = over_ceiling(&self.limits, &a.limits) {
            return Err(why);
        }
        let mut chain = self.chain.clone();
        chain.push(self.id.clone());
        let not_after = (now + a.ttl_secs).min(self.not_after);
        Self::build(id, self.principal.clone(), chain, a, self.policy_digest.clone(), now, not_after)
    }

    fn build(
        id: String,
        issuer: String,
        chain: Vec<String>,
        a: &Attenuation,
        policy_digest: String,
        now: i64,
        not_after: i64,
    ) -> Result<Capability, String> {
        if !principal_ok(&a.principal) {
            return Err("principal: 1 to 128 of [A-Za-z0-9._:@/-]".into());
        }
        let mut isolation = if a.isolation.is_empty() { vec![Isolation::Broker] } else { a.isolation.clone() };
        isolation.sort_by_key(|t| t.as_str());
        isolation.dedup();
        Ok(Capability {
            version: CAPABILITY_VERSION.into(),
            id,
            principal: a.principal.clone(),
            issuer,
            chain,
            delegable: a.delegable,
            network: sorted("network", &a.network)?,
            mcp_servers: sorted("mcp_servers", &a.mcp_servers)?,
            credentials: sorted("credentials", &a.credentials)?,
            isolation,
            limits: a.limits.clone(),
            policy_digest,
            not_before: now,
            not_after,
        })
    }

    pub fn valid_at(&self, now: i64) -> Result<(), String> {
        if now < self.not_before || now >= self.not_after {
            return Err(format!("{} is not valid now (valid {} to {})", self.id, self.not_before, self.not_after));
        }
        Ok(())
    }

    /// Whether `req` stays within this capability now. A refusal names the
    /// first dimension it exceeds.
    pub fn covers(&self, req: &ExecutionRequest, now: i64) -> Result<(), (FailureReason, String)> {
        let exceeded = |m: String| (FailureReason::CapabilityExceeded, m);
        self.valid_at(now).map_err(|m| (FailureReason::CapabilityInvalid, m))?;
        if req.policy_digest != self.policy_digest {
            return Err((FailureReason::CapabilityInvalid, format!("{} was issued under another policy", self.id)));
        }
        if req.not_after > self.not_after {
            return Err(exceeded(format!("not_after {} is after the capability's {}", req.not_after, self.not_after)));
        }
        if !self.isolation.contains(&req.isolation) {
            return Err(exceeded(format!("isolation {} is not held", req.isolation.as_str())));
        }
        subset("network", &req.network, &self.network).map_err(exceeded)?;
        subset("mcp_servers", &req.mcp_servers, &self.mcp_servers).map_err(exceeded)?;
        subset("credentials", &req.credentials, &self.credentials).map_err(exceeded)?;
        if let Some(why) = over_ceiling(&self.limits, &req.limits) {
            return Err(exceeded(why));
        }
        // No capability holds a way in (ADR-095).
        if req.inbound.is_some() {
            return Err(exceeded("inbound is not held".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
