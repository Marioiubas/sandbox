//! Tenants (ADR-085): which one a `broker exec` request belongs to, what it
//! may name, and what no session sees of the others.
//!
//! This separates workloads that share one user and one kernel. It does not
//! make them safe from each other against a kernel bug, and timing and the
//! channels named in ADR-085 remain.

use crate::refusal::Refusal;
use execspec::{ExecutionRequest, FailureReason};
use policy::PolicyFile;
use policy::tenants::Tenant;
use std::path::{Path, PathBuf};

fn denied(m: impl Into<String>) -> Refusal {
    Refusal::new(FailureReason::TenantDenied, m)
}

/// Every tenant's root as the kernel knows it. One that is missing (it could
/// not be hidden), and two that turn out to be one directory or one inside
/// the other, are an error for everybody.
fn roots(p: &PolicyFile) -> Result<Vec<(&str, PathBuf)>, String> {
    let resolve = |(n, t): (&'_ String, &Tenant)| {
        launcher::fs_compile::resolve(Path::new(&t.root)).map_err(|e| format!("tenant {n}: {e}"))
    };
    let mut out: Vec<(&str, PathBuf)> = Vec::new();
    for (n, t) in &p.tenant {
        let r = resolve((n, t))?;
        if !r.is_dir() {
            return Err(format!("tenant {n}: root {} is not a directory", t.root));
        }
        if let Some((o, _)) = out.iter().find(|(_, q)| r.starts_with(q) || q.starts_with(&r)) {
            return Err(format!("the roots of tenants {o} and {n} overlap"));
        }
        out.push((n, r));
    }
    Ok(out)
}

/// A server keeps files elsewhere than the policy's text says: a link, which
/// a workload that may write there can have left. Only that server is
/// refused, or the workload could stop every tenant.
fn misplaced(p: &PolicyFile, roots: &[(&str, PathBuf)], server: &str) -> bool {
    let owner = policy::tenants::of_server(p, server).map(|(n, _)| n);
    p.mcp.get(server).is_some_and(|s| s.writable.iter().any(|w| elsewhere(roots, owner, Path::new(w))))
}

fn elsewhere(roots: &[(&str, PathBuf)], owner: Option<&str>, dir: &Path) -> bool {
    let Ok(d) = launcher::fs_compile::resolve(dir) else { return true };
    let lies_in = roots.iter().find(|(_, r)| d.starts_with(r)).map(|(n, _)| *n);
    lies_in != owner || roots.iter().any(|(_, r)| r.starts_with(&d))
}

/// Whose request this is, and that it stays within what is theirs. `ws` is
/// the canonical workspace. Nothing to say on a host without tenants.
pub fn admit(p: &PolicyFile, req: &ExecutionRequest, ws: &Path) -> Result<(), Refusal> {
    if p.tenant.is_empty() {
        return Ok(());
    }
    let (name, t) = policy::tenants::of(p, &req.workspace_id)
        .ok_or_else(|| denied(format!("workspace {:?} belongs to no tenant of this host", req.workspace_id)))?;
    let all = roots(p).map_err(denied)?;
    let root = &all.iter().find(|(n, _)| *n == name).ok_or_else(|| denied("no root"))?.1;
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(root).map_err(|e| denied(format!("tenant {name}: root: {e}")))?;
        if !m.is_dir() || m.uid() != nix::unistd::getuid().as_raw() || m.mode() & 0o022 != 0 {
            return Err(denied(format!(
                "tenant {name}: root must be a directory of this user, not writable by group or others"
            )));
        }
    }
    if ws == root || !ws.starts_with(root) {
        return Err(denied(format!("the workspace is not a directory inside tenant {name}'s root")));
    }
    if !t.admits_tier(req.isolation.as_str()) {
        return Err(denied(format!(
            "tenant {name} requires isolation {} or stronger; {} does not qualify",
            t.min_isolation.as_deref().unwrap_or("?"),
            req.isolation.as_str()
        )));
    }
    for (kind, named, may) in [
        ("network grant", &req.network, &t.network),
        ("credential", &req.credentials, &t.credentials),
        ("MCP server", &req.mcp_servers, &t.mcp_servers),
    ] {
        if let Some(x) = named.iter().find(|x| !may.contains(x)) {
            return Err(denied(format!("tenant {name} may not use {kind} {x:?}")));
        }
    }
    if req.inbound.is_some() && !t.inbound {
        return Err(denied(format!("tenant {name}'s workloads may not be reached from outside")));
    }
    if let Some(m) = req.mcp_servers.iter().find(|m| misplaced(p, &all, m)) {
        return Err(denied(format!("MCP server {m:?} keeps files outside tenant {name}'s root")));
    }
    Ok(())
}

/// The program, or the interpreter it names, is not another workspace's
/// file: its digest goes into the result, and the workload itself could not
/// read it. Asked before it is read.
pub fn check_program(p: &PolicyFile, program: &Path, ws: &Path) -> Result<(), Refusal> {
    let program = program.canonicalize().unwrap_or_else(|_| program.to_path_buf());
    let theirs = roots(p).map_err(denied)?.iter().any(|(_, r)| program.starts_with(r));
    if theirs && !program.starts_with(ws) {
        return Err(denied("the program is in a tenant's directory, outside this workspace"));
    }
    Ok(())
}

/// A `broker run` session is nobody's: it does not start in a tenant's
/// directory, and it is not offered a server that keeps a tenant's files.
pub fn local(mut p: PolicyFile, cwd: &Path) -> Result<PolicyFile, String> {
    if p.tenant.is_empty() {
        return Ok(p);
    }
    let repo = crate::session_util::repo_root(cwd);
    let all = roots(&p)?;
    if let Some((n, _)) = all.iter().find(|(_, r)| cwd.starts_with(r) || repo.starts_with(r)) {
        return Err(format!("{} belongs to tenant {n}: only `broker exec` works there", cwd.display()));
    }
    let is_theirs = |m: &&String| policy::tenants::of_server(&p, m).is_some() || misplaced(&p, &all, m);
    let theirs: Vec<String> = p.mcp.keys().filter(is_theirs).cloned().collect();
    p.mcp.retain(|m, _| !theirs.contains(m));
    Ok(p)
}

/// Whether a session gets only its own temporary directory: a tenant's
/// attempts, and pinned servers, which two tenants may both use.
pub fn closed(p: &PolicyFile, exec: bool, server: Option<&str>) -> bool {
    !p.tenant.is_empty() && (exec || server.is_some())
}

/// What a session does not see: every tenant's root, but for its own
/// writable directories in them, and, with `closed`, the temporary directory
/// all of the user's programs share. `write` is what the session
/// may write besides its own directories; `server` is the pinned MCP
/// server's name when it is one.
pub fn hidden(
    p: &PolicyFile,
    closed: bool,
    server: Option<&str>,
    write: &[PathBuf],
    shared_tmp: &Path,
) -> Result<Vec<PathBuf>, String> {
    if p.tenant.is_empty() {
        return Ok(vec![]);
    }
    let roots = roots(p)?;
    // The layer of a pinned server's session does not hold its own entry, so
    // whose it is comes from who may name it.
    let mut may = p.tenant.iter().filter(|(_, t)| server.is_some_and(|s| t.mcp_servers.iter().any(|m| m == s)));
    let owner = may.next().map(|(n, _)| n.as_str());
    if let Some(w) = write.iter().find(|w| elsewhere(&roots, owner, w)) {
        return Err(format!("{} is not where this session may write: see the tenants' roots", w.display()));
    }
    let mut out: Vec<PathBuf> = roots.into_iter().map(|(_, r)| r).collect();
    // On Linux a session has a /tmp of its own; elsewhere other sessions'
    // directories lie beside its own.
    let linux = cfg!(target_os = "linux");
    if (closed || linux) && !(linux && shared_tmp.starts_with("/tmp")) {
        out.push(shared_tmp.to_path_buf());
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
