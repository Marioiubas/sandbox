//! What a session may not rename, remove or replace (ADR-085). A policy
//! names a path, so moving the directory above it would take what it
//! protects out of its reach: at once under Seatbelt, whose rules are paths,
//! and for the next session on Linux, where a mask follows the directory it
//! is in. A link left in place of the workspace would lead whoever opens it
//! next somewhere else.
//!
//! Seatbelt denies it by rule. On Linux each is a mount point, which the
//! kernel does not rename or remove.

use super::CompiledFsPolicy;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `p`, once canonical, still is: nothing on the way was replaced by a link.
pub fn is_itself(p: &Path) -> bool {
    p.canonicalize().is_ok_and(|c| c == p)
}

impl CompiledFsPolicy {
    /// Writable directories, which are neither removed nor replaced.
    pub fn pinned_roots(&self) -> Vec<PathBuf> {
        self.writable.iter().filter(|w| !w.is_file()).cloned().collect()
    }

    /// What may not be read inside a writable root. Under another name it
    /// could be, so it is not written either.
    pub fn secrets_inside(&self) -> Vec<PathBuf> {
        let inside = |p: &&PathBuf| self.writable.iter().any(|w| p.starts_with(w));
        self.deny_read.iter().filter(inside).cloned().collect()
    }

    /// The directories between a writable root and anything a rule names
    /// inside it: their contents change freely, they stay where they are.
    pub fn pinned_way(&self) -> Vec<PathBuf> {
        let named = self.deny_write.iter().chain(&self.deny_entry).chain(&self.deny_read).chain(&self.writable);
        let inside = |p: &&Path| self.writable.iter().any(|w| p.starts_with(w) && *p != w.as_path());
        let way: BTreeSet<PathBuf> =
            named.flat_map(|p| p.ancestors().skip(1).take_while(inside).map(Path::to_path_buf)).collect();
        way.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_holds_a_named_path_stays_where_it_is() {
        let v = |l: &[&str]| l.iter().map(PathBuf::from).collect::<Vec<_>>();
        let f = CompiledFsPolicy {
            writable: v(&["/r", "/t", "/t/x/broker-1"]),
            deny_write: v(&["/r/.claude", "/r/n/m/.bin", "/home/.zshrc"]),
            deny_entry: v(&["/r/.git"]),
            deny_read: v(&["/r/conf/keys", "/home/.ssh"]),
            ..Default::default()
        };
        assert_eq!(f.pinned_roots(), f.writable);
        assert_eq!(f.secrets_inside(), v(&["/r/conf/keys"]));
        assert_eq!(f.pinned_way(), v(&["/r/conf", "/r/n", "/r/n/m", "/t/x"]));
    }
}
