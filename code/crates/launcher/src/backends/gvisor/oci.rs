//! The OCI runtime configuration of one gVisor session.
//!
//! Pure functions, golden-tested on every host.
//!
//! The view is an allowlist, unlike the broker tier's read-only host root
//! minus a deny list: the guest has an empty root, and only what is mounted
//! into it exists. A secret this module has never heard of is therefore
//! absent, not merely unlisted.

use crate::CompiledFsPolicy;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Host directories a workload needs to run at all: programs, libraries and
/// system configuration. Read-only, and only those that exist.
pub const SYSTEM_ROOTS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/opt"];

pub struct OciInputs<'a> {
    pub fs: &'a CompiledFsPolicy,
    pub cwd: &'a Path,
    pub env: &'a BTreeMap<String, String>,
    /// brokerd's per-session socket: the only way out.
    pub data_sock: &'a Path,
    /// The shim; the directory it is in is mounted read-only.
    pub shim: &'a Path,
    pub shim_spec: &'a str,
    pub argv: &'a [OsString],
    /// An empty directory: the guest's root.
    pub rootfs: &'a Path,
    /// An empty file of mode 0, bound over every denied file.
    pub mask: &'a Path,
    /// Some(true)=dir, Some(false)=file, None=missing (injected for tests).
    pub exists: &'a dyn Fn(&Path) -> Option<bool>,
}

fn text(p: &Path) -> anyhow::Result<&str> {
    // A path that is not UTF-8 cannot be written into the configuration
    // exactly, so it is refused rather than approximated.
    p.to_str().ok_or_else(|| anyhow::anyhow!("path is not UTF-8: {}", p.display()))
}

fn bind(src: &Path, dst: &Path, mode: &str) -> anyhow::Result<Value> {
    // Recursive: a mount the host has locked beneath the source cannot be
    // left out in a new user namespace (mount(2) fails with EINVAL).
    Ok(json!({"destination": text(dst)?, "source": text(src)?, "type": "bind", "options": ["rbind", mode]}))
}

fn tmpfs(dst: &Path, mode: &str) -> anyhow::Result<Value> {
    Ok(json!({"destination": text(dst)?, "source": "tmpfs", "type": "tmpfs", "options": ["nosuid", "nodev", mode]}))
}

/// Every mount, in order; a later one covers an earlier one.
fn mounts(i: &OciInputs) -> anyhow::Result<Vec<Value>> {
    let mut m = vec![
        json!({"destination": "/proc", "source": "proc", "type": "proc"}),
        tmpfs(Path::new("/dev"), "rw")?,
        tmpfs(Path::new("/tmp"), "rw")?,
    ];
    let mut shown: Vec<PathBuf> = Vec::new();
    for r in SYSTEM_ROOTS.iter().map(Path::new).filter(|r| (i.exists)(r).is_some()) {
        m.push(bind(r, r, "ro")?);
        shown.push(r.to_path_buf());
    }
    // The broker's own programs, and the program the request names when it
    // names one by absolute path outside the system directories.
    let mut programs: Vec<PathBuf> = i.shim.parent().map(Path::to_path_buf).into_iter().collect();
    if let Some(p) = i.argv.first().map(Path::new).filter(|p| p.is_absolute() && (i.exists)(p) == Some(false)) {
        programs.push(p.to_path_buf());
    }
    for p in programs {
        let covered = shown.iter().chain(&i.fs.writable).any(|s| p.starts_with(s));
        let denied = i.fs.deny_read.iter().chain(&i.fs.hidden).any(|d| p.starts_with(d));
        if !covered && !denied {
            m.push(bind(&p, &p, "ro")?);
            shown.push(p);
        }
    }
    // Somebody else's directories beneath anything shown (ADR-085), before
    // this session's own roots in them.
    for h in i.fs.hidden.iter().filter(|h| shown.iter().any(|s| h.starts_with(s)) && (i.exists)(h) == Some(true)) {
        m.push(tmpfs(h, "ro")?);
    }
    let way = i.fs.pinned_way();
    for w in &i.fs.writable {
        m.push(bind(w, w, "rw")?);
        shown.push(w.clone());
        let dotgit = w.join(".git");
        if (i.exists)(&dotgit) == Some(true) && !i.fs.missing_protected.contains(&dotgit) {
            // A mountpoint cannot be renamed or removed (deny_entry).
            m.push(bind(&dotgit, &dotgit, "rw")?);
        }
        for p in way.iter().filter(|p| p.starts_with(w) && **p != dotgit && (i.exists)(p) == Some(true)) {
            m.push(bind(p, p, "rw")?);
        }
        for d in i.fs.deny_write.iter().filter(|d| d.starts_with(w) && d.as_path() != w.as_path()) {
            if (i.exists)(d).is_some() || i.fs.missing_protected.contains(d) {
                m.push(bind(d, d, "ro")?);
            }
        }
        for p in i.fs.missing_protected.iter().filter(|p| p.starts_with(w) && !i.fs.deny_write.contains(p)) {
            m.push(bind(p, p, "ro")?);
        }
    }
    for c in i.fs.create_only.iter().filter(|c| (i.exists)(c) == Some(true)) {
        m.push(tmpfs(c, "rw")?);
    }
    // Secrets beneath anything shown. Last, so nothing above uncovers one.
    for d in i.fs.deny_read.iter().filter(|d| shown.iter().any(|s| d.starts_with(s))) {
        match (i.exists)(d) {
            Some(true) => m.push(tmpfs(d, "ro")?),
            Some(false) => m.push(bind(i.mask, d, "ro")?),
            None => {}
        }
    }
    m.push(bind(i.data_sock, i.data_sock, "rw")?);
    Ok(m)
}

/// The whole `config.json`. No capability, no new privilege, no namespace
/// shared with the host, and no field of the request reaches it except the
/// command, the environment and the working directory.
pub fn config(i: &OciInputs) -> anyhow::Result<Value> {
    let utf8 = |s: &OsString| s.to_str().map(str::to_owned).ok_or_else(|| anyhow::anyhow!("argument is not UTF-8"));
    let mut args = vec![text(i.shim)?.to_string(), "--spec".into(), i.shim_spec.into(), "--".into()];
    args.extend(i.argv.iter().map(utf8).collect::<anyhow::Result<Vec<_>>>()?);
    let env: Vec<String> = i.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let none: [&str; 0] = [];
    Ok(json!({
        "ociVersion": "1.2.1",
        "process": {
            "terminal": false,
            // Root of the session's own user namespace: outside it, the
            // user brokerd runs as.
            "user": {"uid": 0, "gid": 0},
            "args": args,
            "env": env,
            "cwd": text(i.cwd)?,
            "noNewPrivileges": true,
            "capabilities": {"bounding": none, "effective": none, "inheritable": none, "permitted": none, "ambient": none},
        },
        "root": {"path": text(i.rootfs)?, "readonly": true},
        "hostname": "sandbox",
        "mounts": mounts(i)?,
        "linux": {"namespaces": [
            {"type": "pid"}, {"type": "network"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"},
        ]},
    }))
}

/// `runsc`'s arguments. Everything that decides the boundary is here and
/// constant: no field of a request, no option and no variable selects it (I8).
pub fn runsc_args(state: &Path, bundle: &Path, id: &str) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["--rootless".into(), "--root".into(), state.into()];
    for f in [
        // No interface but the guest's own loopback.
        "--network=none",
        // Never ptrace (deprecated upstream), never chosen by the host.
        "--platform=systrap",
        // Only to reach the one socket mounted into the guest.
        "--host-uds=open",
        // Every file operation through the gofer, not host descriptors in
        // the Sentry.
        "--directfs=false",
        // No scratch file in the bundle; every write goes where it says.
        "--overlay2=none",
        // brokerd's own cgroup holds the session when it has limits.
        "--ignore-cgroups",
        "run",
        "--bundle",
    ] {
        a.push(f.into());
    }
    a.push(bundle.into());
    let fd = crate::shim::STATUS_FD;
    a.extend(["--pass-fd".into(), format!("{fd}:{fd}").into(), id.into()]);
    a
}

#[cfg(test)]
#[path = "oci_tests.rs"]
mod tests;
