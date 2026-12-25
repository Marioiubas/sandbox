//! Reading files that may be the workload's own, of any size (ADR-082).

use super::Refusal;
use execspec::FailureReason;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The digest and size of a file. Asks `go_on` before each part it reads, and
/// is an error once that says no: a file of terabytes needs no disk space, and
/// hours to be read (ADR-082).
pub(super) fn sha256_file(p: &Path, go_on: &dyn Fn() -> bool) -> std::io::Result<(String, u64)> {
    const PART: u64 = 1 << 20;
    let mut f = std::fs::File::open(p)?;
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
