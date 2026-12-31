//! Small JSON records in the broker's state directory (outside every
//! sandbox, I5): read only when they are this user's private regular files,
//! replaced atomically. Callers fail closed on any error.

use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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

/// Nobody else changes the record at `p`, in this process or another, until
/// this is dropped: for what a command of the CLI reads, changes and writes.
pub fn alone(p: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.create(true).write(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let f = o.open(p.with_extension("lock"))?;
    f.lock()?;
    Ok(f)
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

/// What is on the audit record and not in a state file yet, or could not be
/// written there (ADR-076), by file. Every read of the file adds it, so it is
/// in force from its row on; the next successful replacement writes it; and a
/// daemon that starts reads it from the audit record again.
pub struct Unfiled<T>(Mutex<BTreeMap<PathBuf, Vec<T>>>);

impl<T: Clone> Default for Unfiled<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> Unfiled<T> {
    pub const fn new() -> Self {
        Unfiled(Mutex::new(BTreeMap::new()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<PathBuf, Vec<T>>> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn of(&self, p: &Path) -> Vec<T> {
        self.lock().get(p).cloned().unwrap_or_default()
    }

    #[cfg(test)]
    pub fn forget(&self, p: &Path) {
        self.lock().remove(p);
    }

    /// `items` are on the audit record. Before the file is written, which may
    /// take as long as the disk does.
    pub fn hold(&self, p: &Path, items: Vec<T>) {
        self.lock().entry(p.to_path_buf()).or_default().extend(items);
    }

    /// With `stored`'s outcome, the first `n` held are in the file now, or stay
    /// here with those that came after them. One writer of the file at a time.
    pub fn settle(&self, p: &Path, stored: Result<(), String>, n: usize) {
        match stored {
            Ok(()) => drop(self.lock().get_mut(p).map(|held| held.drain(..n))),
            Err(e) => eprintln!("brokerd: {e}; what is on the audit record stays in force"),
        }
    }
}
