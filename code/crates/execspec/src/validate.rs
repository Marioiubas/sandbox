//! Semantic checks on a parsed request: everything that does not depend on
//! the host (the broker checks policy, workspace and inputs itself).

use crate::{ExecutionRequest, FailureReason, VERSION, bounds};
use serde::Deserializer;
use serde::de::{MapAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Component, Path};

/// A request that is not a valid `broker.exec/v1` request.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Invalid {
    pub reason: FailureReason,
    pub message: String,
}

impl Invalid {
    pub fn new(message: impl Into<String>) -> Self {
        Invalid { reason: FailureReason::InvalidRequest, message: message.into() }
    }
    fn with(reason: FailureReason, message: impl Into<String>) -> Self {
        Invalid { reason, message: message.into() }
    }
}

/// `sha256:<hex>` of a policy file's exact bytes (empty when there is none).
pub fn policy_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= bounds::ID_LEN
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A path relative to the workspace that stays inside it: no root, no `..`,
/// no `.`, no empty segment, no NUL.
pub(crate) fn relative_path_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= bounds::PATH_LEN
        && !p.contains('\0')
        && !p.contains('\\')
        && !p.starts_with('/')
        // Textually, segment by segment: `Path::components` drops `.` segments.
        && p.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
}

/// Check everything about `r` that holds on any host, at time `now`.
pub fn validate(r: &ExecutionRequest, now: i64) -> Result<(), Invalid> {
    if r.version != VERSION {
        return Err(Invalid::with(
            FailureReason::UnsupportedVersion,
            format!("version {:?} is not {VERSION}", r.version),
        ));
    }
    for (name, v) in [("workspace_id", &r.workspace_id), ("workload_id", &r.workload_id), ("attempt_id", &r.attempt_id)]
    {
        if !id_ok(v) {
            return Err(Invalid::new(format!("{name} must be 1-128 of [A-Za-z0-9._:-]")));
        }
    }
    if r.argv.is_empty() || r.argv.len() > bounds::ARGV || r.argv[0].is_empty() {
        return Err(Invalid::new("argv must have 1-256 entries and a command"));
    }
    if r.argv.iter().any(|a| a.len() > bounds::ARG_LEN || a.contains('\0')) {
        return Err(Invalid::new("an argument is over 4096 bytes or contains NUL"));
    }
    if r.env.len() > bounds::ENV
        || r.env.iter().any(|(k, v)| {
            k.is_empty()
                || k.len() > bounds::ID_LEN
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || v.len() > bounds::ARG_LEN
                || v.contains('\0')
        })
    {
        return Err(Invalid::new("env: at most 128 [A-Za-z0-9_] names, values up to 4096 bytes without NUL"));
    }
    let ws = Path::new(&r.workspace);
    if !ws.is_absolute()
        || r.workspace.len() > bounds::PATH_LEN
        || r.workspace.contains('\0')
        || ws.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || ws.parent().is_none()
    {
        return Err(Invalid::with(
            FailureReason::WorkspaceInvalid,
            "workspace must be an absolute path below / without . or ..",
        ));
    }
    if r.inputs.len() > bounds::ARTIFACTS || r.outputs.len() > bounds::ARTIFACTS {
        return Err(Invalid::new("at most 1024 inputs and 1024 outputs"));
    }
    for a in &r.inputs {
        if !relative_path_ok(&a.path) || !hex64(&a.sha256) {
            return Err(Invalid::new(format!(
                "input {:?}: a relative path inside the workspace and a lowercase SHA-256",
                a.path
            )));
        }
    }
    for o in &r.outputs {
        if !relative_path_ok(&o.path) {
            return Err(Invalid::new(format!("output {:?}: a relative path inside the workspace", o.path)));
        }
    }
    for (name, refs) in [("network", &r.network), ("mcp_servers", &r.mcp_servers), ("credentials", &r.credentials)] {
        if refs.len() > bounds::REFS || refs.iter().any(|x| !id_ok(x)) {
            return Err(Invalid::new(format!("{name}: at most 256 names of [A-Za-z0-9._:-]")));
        }
        let mut seen = std::collections::BTreeSet::new();
        if let Some(d) = refs.iter().find(|x| !seen.insert(x.as_str())) {
            return Err(Invalid::new(format!("{name}: {d:?} is listed twice")));
        }
    }
    let l = &r.limits;
    if [l.wall_secs, l.cpu_secs, l.file_size_bytes, l.open_files, l.memory_bytes, l.processes].contains(&Some(0)) {
        return Err(Invalid::new("a limit, when set, is at least 1"));
    }
    // Aggregate limits (ADR-056) cover the sandbox's own processes too, and
    // the kernel's CPU quota is at least 1 ms per 100 ms period.
    if l.processes.is_some_and(|p| p < bounds::MIN_PROCESSES) {
        return Err(Invalid::new(format!("processes covers the sandbox too: at least {}", bounds::MIN_PROCESSES)));
    }
    if l.session_memory_bytes.is_some_and(|m| m < bounds::MIN_SESSION_MEMORY) {
        return Err(Invalid::new("session_memory_bytes is at least 16 MiB"));
    }
    if l.cpu_millicores.is_some_and(|c| !(10..=bounds::MAX_MILLICORES).contains(&c)) {
        return Err(Invalid::new("cpu_millicores is 10 to 1048576"));
    }
    if !(r.policy_digest.starts_with("sha256:") && hex64(&r.policy_digest[7..])) {
        return Err(Invalid::new("policy_digest must be sha256:<64 lowercase hex>"));
    }
    let digest_ok = |d: &str| d.starts_with("sha256:") && hex64(&d[7..]);
    if let Some(d) = &r.restrictions_digest
        && d != crate::NO_RESTRICTIONS
        && !digest_ok(d)
    {
        return Err(Invalid::new("restrictions_digest must be sha256:<64 lowercase hex> or none"));
    }
    if let Some(c) = &r.challenge
        && !((32..=128).contains(&c.len())
            && c.len() % 2 == 0
            && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err(Invalid::new("challenge must be 32 to 128 lowercase hex digits (an even count)"));
    }
    if let Some(c) = &r.capability
        && !(c.len() == 30
            && c.starts_with("cap-")
            && c[4..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    {
        return Err(Invalid::new("capability must be cap-<26 of [a-z0-9]>"));
    }
    if let Some(v) = &r.restrictions
        && (!v.is_object() || serde_json::to_vec(v).map_or(true, |b| b.len() > 1 << 20))
    {
        return Err(Invalid::new("restrictions must be a broker.restrictions/v2 object of at most 1 MiB"));
    }
    if let Some(dp) = &r.data_policy {
        crate::data_policy::validate(dp).map_err(Invalid::new)?;
    }
    if let Some(d) = &r.effective_policy_digest
        && !digest_ok(d)
    {
        return Err(Invalid::new("effective_policy_digest must be sha256:<64 lowercase hex>"));
    }
    if r.not_after <= now {
        return Err(Invalid::with(
            FailureReason::Expired,
            format!("not_after {} is not after now ({now})", r.not_after),
        ));
    }
    if let Some(f) = r.fence {
        if !(1..=bounds::MAX_FENCE).contains(&f) {
            return Err(Invalid::new("fence is 1 to 2^53"));
        }
        if r.not_after > now.saturating_add(bounds::FENCE_HORIZON_SECS) {
            return Err(Invalid::new("a fenced request's not_after is at most 7 days ahead"));
        }
    }
    if let Some(at) = r.lease_expires_at {
        if r.fence.is_none() {
            return Err(Invalid::new("lease_expires_at needs a fence"));
        }
        if at <= now || at > now.saturating_add(bounds::MAX_LEASE_SECS) || at > r.not_after {
            return Err(Invalid::with(
                FailureReason::Expired,
                format!(
                    "lease_expires_at is after now, at most {}s ahead and not after not_after",
                    bounds::MAX_LEASE_SECS
                ),
            ));
        }
    }
    if let Some(c) = &r.workspace_copy {
        crate::workspace_copy::validate(c)?;
    }
    if let Some(i) = &r.inbound {
        i.check()?;
    }
    if r.cancellation.grace_secs > 300 {
        return Err(Invalid::new("cancellation.grace_secs is at most 300"));
    }
    Ok(())
}

/// A JSON object as a map, refusing a key given twice (serde_json would keep
/// the last one silently).
pub(crate) fn unique_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    struct V;
    impl<'de> Visitor<'de> for V {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object of strings with unique keys")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = m.next_entry::<String, String>()? {
                if out.insert(k.clone(), v).is_some() {
                    return Err(serde::de::Error::custom(format!("duplicate key {k:?}")));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(V)
}
