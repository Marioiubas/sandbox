//! Repositories below a session's root (ADR-046, ADR-092): which were there
//! at launch, and at teardown the renaming aside of those that were not.
//! Linux cannot refuse their creation, and the user's next git command
//! there would run what their config and hooks say.
//!
//! The agent wrote the tree that is walked at teardown, so nothing in it is
//! taken on trust: a name in the way, a directory made unreadable or
//! read-only, and a tree too large to walk each end in a renamed repository
//! or in a line that says what was left, never in silence.

use super::is_itself;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How many entries are looked at before launch, where somebody waits.
const AT_LAUNCH: usize = 200_000;
/// And at teardown, where what is missed stays.
const AT_TEARDOWN: usize = 5_000_000;

/// The repositories below `root` at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub root: PathBuf,
    pub found: Vec<PathBuf>,
    /// Directories that could not be read then.
    unread: Vec<PathBuf>,
    /// The whole tree was looked at.
    complete: bool,
    at: SystemTime,
}

/// What teardown did about repositories the session made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quarantined {
    /// Renamed aside, under the names they had.
    pub moved: Vec<PathBuf>,
    /// Still where they were, or not looked at, and why.
    pub left: Vec<(PathBuf, String)>,
}

#[derive(Default)]
struct Walk {
    found: Vec<PathBuf>,
    unread: Vec<PathBuf>,
    complete: bool,
}

/// Existing `.git` entries below `root` (not `root/.git` itself): nested
/// repositories and submodule checkouts. Bounded walk, symlinks not followed.
pub fn nested_git(root: &Path) -> Vec<PathBuf> {
    walk(root, AT_LAUNCH, &mut |_| false).found
}

/// `open` is asked to make a directory readable that is not.
fn walk(root: &Path, most: usize, open: &mut dyn FnMut(&Path) -> bool) -> Walk {
    let (mut w, mut seen, mut stack) = (Walk::default(), 0usize, vec![root.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        let read = std::fs::read_dir(&dir).or_else(|e| if open(&dir) { std::fs::read_dir(&dir) } else { Err(e) });
        let Ok(rd) = read else {
            w.unread.push(dir);
            continue;
        };
        for e in rd.flatten() {
            seen += 1;
            if seen > most {
                return w;
            }
            let Ok(t) = e.file_type() else { continue };
            let path = e.path();
            if e.file_name() == ".git" {
                if dir != root {
                    w.found.push(path);
                }
            } else if t.is_dir() {
                stack.push(path);
            }
        }
    }
    w.complete = true;
    w
}

/// Directories whose permissions teardown changed, put back at the end.
#[derive(Default)]
struct Opened(Vec<(PathBuf, u32)>);

impl Opened {
    /// Let the owner read and change `dir`. Whoever made it so that they
    /// cannot is dead by now, and `dir` was reached without a symlink.
    fn open(&mut self, dir: &Path) -> bool {
        let Ok(m) = std::fs::symlink_metadata(dir) else { return false };
        let mode = m.permissions().mode() & 0o7777;
        if !m.is_dir() || mode & 0o700 == 0o700 {
            return false;
        }
        let ok = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o700)).is_ok();
        if ok {
            self.0.push((dir.to_path_buf(), mode));
        }
        ok
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        for (dir, mode) in self.0.iter().rev() {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(*mode));
        }
    }
}

impl Snapshot {
    pub fn take(root: &Path) -> Self {
        Self::take_up_to(root, AT_LAUNCH)
    }

    pub(super) fn take_up_to(root: &Path, most: usize) -> Self {
        let at = SystemTime::now();
        let w = walk(root, most, &mut |_| false);
        Snapshot { root: root.to_path_buf(), found: w.found, unread: w.unread, complete: w.complete, at }
    }

    /// Teardown, once every process of the session is dead: a `.git` that
    /// was not there at launch is renamed `.git.broker-quarantine-<tag>`,
    /// never deleted. One that may have been there, because the walk at
    /// launch did not get that far, is moved only if it is younger.
    pub fn quarantine(&self, tag: &str) -> Quarantined {
        let mut q = Quarantined::default();
        if !is_itself(&self.root) {
            return q; // It leads elsewhere now: that is not the session's.
        }
        let mut opened = Opened::default();
        let w = walk(&self.root, AT_TEARDOWN, &mut |d| opened.open(d));
        for g in w.found.into_iter().filter(|g| !self.found.contains(g)) {
            let new = || std::fs::symlink_metadata(&g).and_then(|m| m.created()).is_ok_and(|t| t >= self.at);
            let seen = self.complete && !self.unread.iter().any(|u| g.starts_with(u));
            if !seen && !new() {
                q.left.push((g, "it may have been there before the session, which could not look there then".into()));
                continue;
            }
            match aside(&g, tag, &mut opened) {
                Ok(()) => q.moved.push(g),
                Err(e) => q.left.push((g, format!("it could not be renamed: {e}"))),
            }
        }
        // What nobody can open, now or then, the session could not either.
        for d in w.unread.into_iter().filter(|d| !self.unread.contains(d)) {
            q.left.push((d, "it could not be read, so a repository in it would not be known".into()));
        }
        if !w.complete {
            q.left.push((self.root.clone(), format!("only {AT_TEARDOWN} entries below it were looked at")));
        }
        q
    }
}

fn aside(g: &Path, tag: &str, opened: &mut Opened) -> std::io::Result<()> {
    let name = |n: u32| match n {
        0 => g.with_file_name(format!(".git.broker-quarantine-{tag}")),
        // The session knows its tag, and may have taken the name.
        _ => g.with_file_name(format!(".git.broker-quarantine-{tag}-{:016x}", unforeseen())),
    };
    let to = (0..8).map(name).find(|p| std::fs::symlink_metadata(p).is_err());
    let to = to.ok_or_else(|| std::io::Error::other("no free name for it"))?;
    std::fs::rename(g, &to).or_else(|e| match g.parent() {
        Some(dir) if opened.open(dir) => std::fs::rename(g, &to),
        _ => Err(e),
    })
}

/// A number the session could not know: from the process's random hash keys.
fn unforeseen() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

#[cfg(test)]
#[path = "nested_tests.rs"]
mod tests;
