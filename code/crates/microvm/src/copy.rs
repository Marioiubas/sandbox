//! The workspace into a private copy, and declared outputs back (ADR-075).
//!
//! Both walks hold a descriptor of each directory and open every entry
//! relative to it without following a symbolic link: something else that
//! writes the workspace meanwhile cannot lead them out of it.

use anyhow::{Context, bail};
use nix::dir::{Dir, Type};
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat, readlinkat, renameat};
use nix::sys::stat::{Mode, fstatat, mkdirat};
use nix::unistd::{UnlinkatFlags, symlinkat, unlinkat};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const DIR: OFlag = OFlag::O_RDONLY.union(OFlag::O_DIRECTORY).union(OFlag::O_NOFOLLOW).union(OFlag::O_CLOEXEC);
/// Deeper than any real tree; each level holds one descriptor.
const MAX_DEPTH: usize = 128;

/// What was copied, and how many entries were left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub files: u64,
    pub bytes: u64,
    pub withheld: u64,
}

/// The copy did not fit: nothing may run on part of a workspace.
#[derive(Debug, PartialEq, Eq)]
pub struct TooLarge(pub u64);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the workspace is larger than {} bytes", self.0)
    }
}
impl std::error::Error for TooLarge {}

/// Copy the tree `from` into the new directory `to`. Entries at or below a
/// path in `deny`, and what is neither a file, a directory nor a symbolic
/// link, are left out and counted.
pub fn stage(from: &Path, to: &Path, deny: &[PathBuf], max: u64) -> anyhow::Result<Copied> {
    let src = openat(nix::fcntl::AT_FDCWD, from, DIR, Mode::empty()).with_context(|| from.display().to_string())?;
    std::fs::create_dir(to)?;
    let mut n = Copied::default();
    walk(src, from, to, deny, max, &mut n, 0)?;
    Ok(n)
}

fn walk(
    src: OwnedFd,
    at: &Path,
    to: &Path,
    deny: &[PathBuf],
    max: u64,
    n: &mut Copied,
    depth: usize,
) -> anyhow::Result<()> {
    if depth > MAX_DEPTH {
        bail!("{}: nested too deeply", at.display());
    }
    let meta = File::from(src.try_clone()?).metadata()?;
    let mut dir = Dir::from_fd(src.try_clone()?)?;
    let entries: Vec<_> = dir.iter().collect::<Result<_, _>>()?;
    for e in entries {
        let name = e.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let os = std::ffi::OsStr::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name.to_bytes()));
        let (path, dest) = (at.join(os), to.join(os));
        if deny.iter().any(|d| path.starts_with(d)) {
            n.withheld += 1;
            continue;
        }
        let kind = match e.file_type() {
            Some(t) => t,
            None => match fstatat(&src, name, AtFlags::AT_SYMLINK_NOFOLLOW)?.st_mode & libc::S_IFMT {
                libc::S_IFREG => Type::File,
                libc::S_IFDIR => Type::Directory,
                libc::S_IFLNK => Type::Symlink,
                _ => Type::Fifo,
            },
        };
        match kind {
            Type::Directory => {
                let d = openat(&src, name, DIR, Mode::empty()).with_context(|| path.display().to_string())?;
                std::fs::create_dir(&dest)?;
                walk(d, &path, &dest, deny, max, n, depth + 1)?;
            }
            Type::Symlink => {
                let target = readlinkat(&src, name)?;
                symlinkat(target.as_os_str(), nix::fcntl::AT_FDCWD, &dest)?;
                n.files += 1;
            }
            Type::File => {
                // Not blocking: it may have become a pipe since it was listed.
                let f = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
                let mut f =
                    File::from(openat(&src, name, f, Mode::empty()).with_context(|| path.display().to_string())?);
                let m = f.metadata()?;
                if !m.is_file() {
                    n.withheld += 1;
                    continue;
                }
                let mut out = File::options().write(true).create_new(true).mode(0o600).open(&dest)?;
                let got = io::copy(&mut (&mut f).take(max.saturating_sub(n.bytes) + 1), &mut out)?;
                n.bytes += got;
                if n.bytes > max {
                    return Err(TooLarge(max).into());
                }
                n.files += 1;
                finish(&out, &m)?;
            }
            _ => n.withheld += 1,
        }
    }
    finish(&File::open(to)?, &meta)
}

/// Permissions (never setuid or setgid) and times, last: a read-only
/// directory must first be filled. The copy's owner can always read it, and
/// remove what is in its directories.
fn finish(f: &File, m: &std::fs::Metadata) -> anyhow::Result<()> {
    let keep = if m.is_dir() { 0o700 } else { 0o400 };
    f.set_permissions(std::fs::Permissions::from_mode(m.mode() & 0o777 | keep))?;
    f.set_times(std::fs::FileTimes::new().set_accessed(m.accessed()?).set_modified(m.modified()?))?;
    Ok(())
}

/// The SHA-256 of the regular file `rel` in the private tree `root`, reached
/// without a symbolic link.
pub fn digest(root: &Path, rel: &str) -> anyhow::Result<String> {
    let (dir, name) = parent(root, rel, false)?;
    let f = openat(&dir, name.as_os_str(), OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC, Mode::empty())?;
    let mut f = File::from(f);
    if !f.metadata()?.is_file() {
        bail!("not a regular file");
    }
    let mut h = Sha256::new();
    io::copy(&mut f, &mut h)?;
    Ok(hex::encode(h.finalize()))
}

/// The directory that holds `rel` below `root`, and the last name.
fn parent(root: &Path, rel: &str, create: bool) -> anyhow::Result<(OwnedFd, PathBuf)> {
    let rel = Path::new(rel);
    if rel.as_os_str().is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        bail!("{}: not a relative path of plain names", rel.display());
    }
    let mut d = openat(nix::fcntl::AT_FDCWD, root, DIR, Mode::empty())?;
    for c in rel.parent().into_iter().flat_map(Path::components) {
        if create {
            match mkdirat(&d, c.as_os_str(), Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        d = openat(&d, c.as_os_str(), DIR, Mode::empty())
            .with_context(|| format!("{}: {} is not a directory", rel.display(), c.as_os_str().display()))?;
    }
    Ok((d, rel.file_name().context("no name")?.into()))
}

/// Copied between two questions whether to go on.
const PART: u64 = 16 << 20;

/// Outputs written beside their places in the workspace. Dropped, they are
/// removed and every place is as it was (directories made for them stay).
pub struct Staged(Vec<(OwnedFd, String, PathBuf)>);

/// Write `outputs` beside their places in the workspace `ws`. `from` holds
/// them as files named by their position, executable or not. One that cannot
/// be written leaves none, and so does `go_on` when it says no: it is asked
/// again as the copying goes on.
pub fn stage_outputs(from: &Path, ws: &Path, outputs: &[String], go_on: &dyn Fn() -> bool) -> anyhow::Result<Staged> {
    let mut staged = Staged(vec![]);
    for (i, rel) in outputs.iter().enumerate() {
        let src = from.join(i.to_string());
        let mut f = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&src)
            .with_context(|| format!("{rel}: missing, or not a regular file"))?;
        let mode = f.metadata()?.mode() & 0o755;
        let (dir, name) = parent(ws, rel, true)?;
        if let Ok(st) = fstatat(&dir, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
            && st.st_mode & libc::S_IFMT != libc::S_IFREG
        {
            bail!("{rel}: something other than a regular file is there");
        }
        // Several attempts may stage in one workspace at once.
        static NTH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nth = NTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let part = format!(".broker-output-{}-{nth}", std::process::id());
        let flags = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let out = openat(&dir, part.as_str(), flags, Mode::from_bits_truncate(mode as _))?;
        staged.0.push((dir, part, name));
        let mut out = File::from(out);
        loop {
            if !go_on() {
                bail!("{rel}: not copied to its end");
            }
            if io::copy(&mut (&mut f).take(PART), &mut out).with_context(|| rel.clone())? == 0 {
                break;
            }
        }
        out.sync_all()?;
    }
    Ok(staged)
}

impl Staged {
    /// Rename each over its place: quick, whatever the sizes. A crash or an
    /// error between two renames can leave the earlier ones published.
    pub fn commit(mut self) -> anyhow::Result<()> {
        while !self.0.is_empty() {
            let (dir, part, name) = &self.0[0];
            renameat(dir, part.as_str(), dir, name.as_os_str()).with_context(|| name.display().to_string())?;
            self.0.remove(0);
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for (dir, part, _) in &self.0 {
            let _ = unlinkat(dir, part.as_str(), UnlinkatFlags::NoRemoveDir);
        }
    }
}

/// [`stage_outputs`] and [`Staged::commit`] at once.
pub fn publish(from: &Path, ws: &Path, outputs: &[String]) -> anyhow::Result<()> {
    stage_outputs(from, ws, outputs, &|| true)?.commit()
}

/// Copy `len` bytes of `from` to the empty file `to`, leaving holes where
/// `from` has them: a disk image is mostly free space.
#[cfg(target_os = "linux")]
pub fn sparse(from: &File, to: &File, len: u64) -> io::Result<()> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileExt;
    to.set_len(len)?;
    let seek = |at: i64, how| {
        nix::unistd::lseek(from.as_fd(), at, how)
            .map(Some)
            .or_else(|e| if e == Errno::ENXIO { Ok(None) } else { Err(e) })
    };
    let (mut at, mut b) = (0i64, vec![0u8; 1 << 20]);
    while let Some(start) = seek(at, nix::unistd::Whence::SeekData)? {
        let end = seek(start, nix::unistd::Whence::SeekHole)?.unwrap_or(len as i64).min(len as i64);
        at = start;
        while at < end {
            let n = b.len().min((end - at) as usize);
            from.read_exact_at(&mut b[..n], at as u64)?;
            to.write_all_at(&b[..n], at as u64)?;
            at += n as i64;
        }
        if at >= len as i64 {
            break;
        }
    }
    Ok(())
}

/// Write `b` to the new private file `p`.
pub fn write_new(p: &Path, b: &[u8]) -> io::Result<()> {
    File::options().write(true).create_new(true).mode(0o600).open(p)?.write_all(b)
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod tests;
