//! Small JSON records in the broker's state directory (outside every
//! sandbox, I5): read only when they are this user's private regular files,
//! replaced atomically. Callers fail closed on any error.

use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;

/// The record at `p`, or its default when there is none.
pub fn load<T: DeserializeOwned + Default>(p: &Path) -> Result<T, String> {
    use std::os::unix::fs::MetadataExt;
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    if !m.is_file() || m.uid() != nix::unistd::getuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private file of this user", p.display()));
    }
    let b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))
}

/// Replace the record at `p` (mode 0600, synced, renamed into place).
pub fn store<T: Serialize>(p: &Path, value: &T) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = p.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(&serde_json::to_vec_pretty(value).expect("serialises")).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}
