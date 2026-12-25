//! Reading files that may be the workload's own, of any size (ADR-082).

use super::Refusal;
use execspec::FailureReason;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Opens `p`, a canonical path, for reading: only if it still is one, so
/// nothing another workload has put in its place since it was checked is
/// followed (ADR-085), and only a regular file.
fn open_itself(p: &Path) -> std::io::Result<File> {
    let f = open_unfollowed(p)?;
    match f.metadata()?.is_file() {
        true => Ok(f),
        false => Err(std::io::Error::other("not a regular file")),
    }
}

#[cfg(target_os = "macos")]
fn open_unfollowed(p: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    File::options().read(true).custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK).open(p)
}

#[cfg(not(target_os = "macos"))]
fn open_unfollowed(p: &Path) -> std::io::Result<File> {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::Mode;
    let dir = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let file = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
    let bad = || std::io::Error::other("not an absolute path to a file");
    let (parent, name) = (p.parent().ok_or_else(bad)?, p.file_name().ok_or_else(bad)?);
    let mut d = open("/", dir, Mode::empty())?;
    for c in parent.strip_prefix("/").map_err(|_| bad())?.components() {
        d = openat(&d, c.as_os_str(), dir, Mode::empty())?;
    }
    Ok(File::from(openat(&d, name, file, Mode::empty())?))
}

/// The digest and size of the file at `p`, a canonical path. Asks `go_on` before each part it reads, and
/// is an error once that says no: a file of terabytes needs no disk space, and
/// hours to be read (ADR-082).
pub(super) fn sha256_file(p: &Path, go_on: &dyn Fn() -> bool) -> std::io::Result<(String, u64)> {
    const PART: u64 = 1 << 20;
    let mut f = open_itself(p)?;
    let (mut h, mut size) = (Sha256::new(), 0);
    loop {
        if !go_on() {
            return Err(std::io::Error::other("not read to its end"));
        }
        match std::io::copy(&mut (&mut f).take(PART), &mut h)? {
            0 => return Ok((hex::encode(h.finalize()), size)),
            n => size += n,
        }
    }
}

/// Whether to go on admitting a request: asked while files are read for it.
pub type Ask<'a> = &'a dyn Fn() -> Result<(), Refusal>;

/// `p` read under `ask`; what `ask` refuses is said rather than `bad`.
pub(super) fn read_under(ask: Ask, p: &Path, bad: FailureReason) -> Result<String, Refusal> {
    let read = sha256_file(p, &|| ask().is_ok());
    ask()?;
    read.map(|(sha, _)| sha).map_err(|e| Refusal::new(bad, format!("{}: {e}", p.display())))
}

/// A regular file at `rel` below `ws`, reached without a symbolic link.
pub(super) fn regular_file_in(ws: &Path, rel: &str) -> Result<PathBuf, String> {
    let p = ws.join(rel);
    let real = p.canonicalize().map_err(|e| format!("{rel}: {e}"))?;
    if !real.starts_with(ws) || real != p {
        return Err(format!("{rel}: reached through a symbolic link"));
    }
    let m = std::fs::symlink_metadata(&real).map_err(|e| format!("{rel}: {e}"))?;
    if !m.file_type().is_file() {
        return Err(format!("{rel}: not a regular file"));
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_that_became_a_link_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        for s in ["a/b", "other/b"] {
            std::fs::create_dir_all(ws.join(s)).unwrap();
            std::fs::write(ws.join(s).join("f"), s).unwrap();
        }
        let p = regular_file_in(&ws, "a/b/f").unwrap();
        let read = || sha256_file(&p, &|| true);
        assert_eq!(read().unwrap().1, 3);
        // The file, or a directory on the way, after it was checked.
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(ws.join("other/b/f"), &p).unwrap();
        assert!(read().is_err());
        std::fs::rename(ws.join("a"), ws.join("away")).unwrap();
        std::os::unix::fs::symlink(ws.join("other"), ws.join("a")).unwrap();
        assert!(std::fs::read(&p).is_ok() && read().is_err());
        // A pipe does not keep the broker waiting.
        std::fs::remove_file(ws.join("a")).unwrap();
        std::fs::create_dir_all(ws.join("a/b")).unwrap();
        nix::unistd::mkfifo(&p, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(read().is_err());
    }
}
