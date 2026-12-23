//! Removing a placeholder only while it is still the object that was
//! created (ADR-070).
//!
//! A journal entry records the placeholder's path, its kind, its identity
//! (device, inode and change time) and its parent directory's (device and
//! inode). Removal:
//! - opens every ancestor from `/` without following symlinks, so a parent
//!   replaced by a symlink (or a renamed tree) is never acted on;
//! - checks the parent's identity, then the entry's, without following it;
//! - for a file placeholder, checks the content through an open descriptor;
//! - removes the name relative to the parent it opened: a directory only if
//!   empty (`rmdir`), a file only after the checks above.
//!
//! Anything else at that path (an empty directory the user made after a
//! crash, a symlink, a file of the same content) is a different object and
//! is left.
//!
//! In recovery nothing is removed while a sandbox of this broker may still
//! run ([`sandboxes_alive`]), nor a placeholder that a process visibly has
//! a mount on ([`mounts`]); those are retried later. The first is the
//! evidence relied on: on Ubuntu 24.04 a running sandbox's `mountinfo`
//! cannot be read by its own user (seen on CI), so mounts alone cannot
//! show that none is left.

use crate::fs_compile::{ROOT_DENY_ENTRY, ROOT_DENY_WRITE, placeholder_file};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// Mount points visible in any mount namespace this user can inspect.
pub(crate) type Mounts = BTreeSet<PathBuf>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    Dir,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ident {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
}

/// A directory by device and inode alone: its change time moves whenever
/// an entry is added or removed in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirIdent {
    dev: u64,
    ino: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) path: PathBuf,
    kind: Kind,
    it: Ident,
    parent: DirIdent,
}

impl Entry {
    /// What is at `p` now, if it is of `kind` (not a symlink).
    pub(crate) fn of(p: &Path, kind: Kind) -> Option<Entry> {
        let m = std::fs::symlink_metadata(p).ok()?;
        let ok = match kind {
            Kind::Dir => m.file_type().is_dir(),
            Kind::File => m.file_type().is_file(),
        };
        let parent = std::fs::symlink_metadata(p.parent()?).ok()?;
        (ok && parent.file_type().is_dir()).then(|| Entry {
            path: p.to_path_buf(),
            kind,
            it: ident_of(&m),
            parent: DirIdent { dev: parent.dev(), ino: parent.ino() },
        })
    }
}

fn ident_of(m: &std::fs::Metadata) -> Ident {
    Ident { dev: m.dev(), ino: m.ino(), ctime: m.ctime(), ctime_nsec: m.ctime_nsec() }
}

// `stat` field widths differ by platform.
#[allow(clippy::unnecessary_cast)]
fn ident_of_stat(st: &libc::stat) -> Ident {
    Ident {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        ctime: st.st_ctime as i64,
        ctime_nsec: st.st_ctime_nsec as i64,
    }
}

fn is_type(st: &libc::stat, t: libc::mode_t) -> bool {
    (st.st_mode as libc::mode_t & libc::S_IFMT) == t
}

/// What recovery did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Placeholders an earlier daemon left, removed.
    pub removed: usize,
    /// Left in place and kept journaled: still mounted on, or mounts could
    /// not be read. Retried at the next start.
    pub kept: usize,
    /// Journal entries dropped: gone, or no longer the object created.
    pub dropped: usize,
    pub(crate) kept_entries: Vec<Entry>,
}

/// A path that names a protected entry: the only kind ever made.
fn protected_name(p: &Path) -> bool {
    p.is_absolute()
        && !p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        && ROOT_DENY_ENTRY.iter().chain(ROOT_DENY_WRITE).any(|n| p.ends_with(n))
}

pub(crate) fn sweep(entries: &[Entry], mounts: Option<&Mounts>) -> Recovered {
    let mut r = Recovered::default();
    for e in entries {
        if !protected_name(&e.path) {
            r.dropped += 1;
        } else if mounts.is_none_or(|m| m.contains(&e.path)) {
            r.kept += 1;
            r.kept_entries.push(e.clone());
        } else if remove_if_ours(e) {
            r.removed += 1;
        } else {
            r.dropped += 1;
        }
    }
    r
}

fn cstr(s: &OsStr) -> Option<CString> {
    CString::new(s.as_bytes()).ok()
}

fn fd(raw: libc::c_int) -> Option<OwnedFd> {
    // SAFETY: a descriptor just returned by open(2)/openat(2), owned here.
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
}

/// The parent directory of `p`, every component opened without following
/// symlinks.
fn open_parent(p: &Path) -> Option<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated literal path.
    let mut dir = fd(unsafe { libc::open(c"/".as_ptr(), flags) })?;
    for c in p.parent()?.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => {
                let n = cstr(n)?;
                // SAFETY: a valid descriptor and NUL-terminated name.
                dir = fd(unsafe { libc::openat(dir.as_raw_fd(), n.as_ptr(), flags | libc::O_NOFOLLOW) })?;
            }
            _ => return None,
        }
    }
    Some(dir)
}

fn fstat(f: &OwnedFd) -> Option<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: a valid descriptor and a buffer of the right size.
    (unsafe { libc::fstat(f.as_raw_fd(), st.as_mut_ptr()) } == 0).then(|| unsafe { st.assume_init() })
}

fn lstat_at(dir: &OwnedFd, name: &CString) -> Option<libc::stat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: a valid descriptor, a NUL-terminated name and a buffer of the
    // right size.
    let r = unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    (r == 0).then(|| unsafe { st.assume_init() })
}

/// Remove the placeholder `e` describes if, and only if, it is still that
/// object. True if it was removed.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn remove_if_ours(e: &Entry) -> bool {
    let Some(name) = e.path.file_name().and_then(cstr) else { return false };
    let Some(dir) = open_parent(&e.path) else { return false };
    if fstat(&dir).map(|st| DirIdent { dev: st.st_dev as u64, ino: st.st_ino as u64 }) != Some(e.parent) {
        return false;
    }
    let Some(st) = lstat_at(&dir, &name) else { return false };
    if ident_of_stat(&st) != e.it {
        return false;
    }
    match e.kind {
        Kind::Dir => {
            // SAFETY: a valid descriptor and NUL-terminated name; fails
            // unless the directory is empty.
            is_type(&st, libc::S_IFDIR)
                && unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } == 0
        }
        Kind::File => {
            let Some(want) = placeholder_file(&e.path) else { return false };
            if !is_type(&st, libc::S_IFREG) {
                return false;
            }
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            // SAFETY: a valid descriptor and NUL-terminated name.
            let Some(f) = fd(unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) }) else { return false };
            if fstat(&f).map(|st| ident_of_stat(&st)) != Some(e.it) {
                return false;
            }
            let mut got = Vec::new();
            let read = std::io::Read::read_to_end(&mut std::io::Read::take(std::fs::File::from(f), 64), &mut got);
            // SAFETY: a valid descriptor and NUL-terminated name.
            read.is_ok() && got == want.as_bytes() && unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Journal {
    v: u32,
    entries: Vec<Entry>,
}

/// The entries of the journal at `j`; none if it is missing or unreadable
/// (then nothing is removed).
pub(crate) fn read_journal(j: &Path) -> Vec<Entry> {
    std::fs::read(j)
        .ok()
        .and_then(|b| serde_json::from_slice::<Journal>(&b).ok())
        .filter(|j| j.v == 1)
        .map(|j| j.entries)
        .unwrap_or_default()
}

/// Write `entries` to `j` (0600, through a temporary file renamed into
/// place), or remove `j` when there are none. Best effort.
pub(crate) fn write_journal(j: &Path, entries: &[&Entry]) {
    if entries.is_empty() {
        let _ = std::fs::remove_file(j);
        return;
    }
    let body = Journal { v: 1, entries: entries.iter().map(|e| (*e).clone()).collect() };
    let Ok(body) = serde_json::to_vec(&body) else { return };
    let tmp = j.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let written = {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(&body).and_then(|()| f.sync_all()))
    };
    if written.is_ok() {
        let _ = std::fs::rename(&tmp, j);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Decode a mount point as `/proc/*/mountinfo` writes it (`\040` for a
/// space, and so on).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn unescape(s: &str) -> PathBuf {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    PathBuf::from(OsStr::from_bytes(&out))
}

/// The mount points field of each `mountinfo` line.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn mount_points(mountinfo: &str) -> impl Iterator<Item = PathBuf> + '_ {
    mountinfo.lines().filter_map(|l| l.split(' ').nth(4)).map(unescape)
}

/// The mount points of every mount namespace whose `mountinfo` this user
/// can read. Supplementary: a namespace that cannot be read adds nothing.
#[cfg(target_os = "linux")]
pub(crate) fn mounts() -> Mounts {
    let mut all = Mounts::new();
    let mut seen_ns = BTreeSet::new();
    for dir in proc_pids() {
        if let Ok(ns) = std::fs::read_link(dir.join("ns/mnt"))
            && !seen_ns.insert(ns)
        {
            continue;
        }
        if let Ok(s) = std::fs::read_to_string(dir.join("mountinfo")) {
            all.extend(mount_points(&s));
        }
    }
    all
}

#[cfg(target_os = "linux")]
fn proc_pids() -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().as_bytes().iter().all(u8::is_ascii_digit))
        .map(|e| e.path())
}

/// Whether a sandbox of this broker may still run: a process of this user
/// with an argument under `sessions` (this broker's sessions directory).
/// Every Linux sandbox's `bwrap`, outside and as the namespace's init,
/// carries its session's socket path there; when both are gone, the
/// kernel has ended everything in the sandbox. `None` if `/proc` or a
/// process of this user cannot be read: then nothing is removed.
#[cfg(target_os = "linux")]
pub fn sandboxes_alive(sessions: &Path) -> Option<bool> {
    // SAFETY: geteuid(2) cannot fail.
    let me = unsafe { libc::geteuid() };
    std::fs::read_dir("/proc").ok()?;
    for dir in proc_pids() {
        let Ok(owner) = std::fs::metadata(&dir).map(|m| m.uid()) else { continue };
        if owner != me {
            continue;
        }
        match std::fs::read(dir.join("cmdline")) {
            Ok(argv) => {
                if argv.split(|b| *b == 0).any(|a| Path::new(OsStr::from_bytes(a)).starts_with(sessions)) {
                    return Some(true);
                }
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
            Err(_) => return None,
        }
    }
    Some(false)
}

/// Seatbelt makes no placeholders and no mounts.
#[cfg(not(target_os = "linux"))]
pub(crate) fn mounts() -> Mounts {
    Mounts::new()
}

#[cfg(not(target_os = "linux"))]
pub fn sandboxes_alive(_sessions: &Path) -> Option<bool> {
    Some(false)
}

/// What recovery may act on: the mounts seen, if no sandbox of this broker
/// may still run; `None` (remove nothing) otherwise.
pub(crate) fn evidence(sessions: &Path) -> Option<Mounts> {
    (sandboxes_alive(sessions) == Some(false)).then(mounts)
}
