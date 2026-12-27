//! Repositories below a session's root (ADR-046, ADR-092): which were there
//! at launch, and at teardown the renaming aside of those that were not.
//! Linux cannot refuse their creation, and the user's next git command
//! there would run what their config and hooks say.
//!
//! The agent wrote the tree that is walked at teardown, and another session
//! may still be writing it. So nothing in it is taken on trust: a name in
//! the way, a directory made unreadable or read-only, and a tree too large
//! or too deep to walk each end in a renamed repository or in a line that
//! says what was left, never in silence.

mod tree;

use super::is_itself;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tree::Dir;

/// How many entries are looked at before launch, where somebody waits.
const AT_LAUNCH: usize = 200_000;
/// And at teardown, where what is missed stays: so many, for so long and so
/// deep (each level holds a descriptor).
const AT_TEARDOWN: usize = 5_000_000;
const TEARDOWN_TIME: Duration = Duration::from_secs(60);
const DEPTH: usize = 256;
/// Paths that are kept to be named; the others are counted.
const NAMED: usize = 64;

/// The repositories below `root` at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "Stored", try_from = "Stored")]
pub struct Snapshot {
    pub root: PathBuf,
    pub found: Vec<PathBuf>,
    /// Directories that could not be read then.
    unread: Vec<PathBuf>,
    /// Directories the walk had not finished when it had to stop.
    unseen: Vec<PathBuf>,
    at: SystemTime,
}

/// A [`Snapshot`] in a file. A path is any bytes, and the agent chose some:
/// one that is not UTF-8 must not keep the next session from starting.
#[derive(Serialize, Deserialize)]
struct Stored {
    root: String,
    found: Vec<String>,
    unread: Vec<String>,
    unseen: Vec<String>,
    at: SystemTime,
}

impl From<Snapshot> for Stored {
    fn from(s: Snapshot) -> Self {
        let one = |p: &PathBuf| base64::engine::general_purpose::STANDARD.encode(p.as_os_str().as_bytes());
        let all = |v: &Vec<PathBuf>| v.iter().map(one).collect();
        Stored { root: one(&s.root), found: all(&s.found), unread: all(&s.unread), unseen: all(&s.unseen), at: s.at }
    }
}

impl TryFrom<Stored> for Snapshot {
    type Error = base64::DecodeError;

    fn try_from(s: Stored) -> Result<Self, Self::Error> {
        let one =
            |p: String| Ok(PathBuf::from(OsString::from_vec(base64::engine::general_purpose::STANDARD.decode(p)?)));
        let all = |v: Vec<String>| v.into_iter().map(one).collect::<Result<Vec<_>, _>>();
        Ok(Snapshot {
            root: one(s.root)?,
            found: all(s.found)?,
            unread: all(s.unread)?,
            unseen: all(s.unseen)?,
            at: s.at,
        })
    }
}

/// What teardown did about repositories the session made. The first of each
/// are named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quarantined {
    /// Renamed aside, under the names they had.
    pub moved: Vec<PathBuf>,
    pub moved_total: usize,
    /// Still where they were, or not looked at, and why.
    pub left: Vec<(PathBuf, String)>,
    pub left_total: usize,
}

impl Quarantined {
    fn moved(&mut self, p: PathBuf) {
        self.moved_total += 1;
        if self.moved.len() < NAMED {
            self.moved.push(p);
        }
    }

    fn left(&mut self, p: PathBuf, why: impl Into<String>) {
        self.left_total += 1;
        if self.left.len() < NAMED {
            self.left.push((p, why.into()));
        }
    }
}

#[derive(Default)]
struct Walk {
    found: Vec<PathBuf>,
    unread: Vec<PathBuf>,
    unseen: Vec<PathBuf>,
}

/// Existing `.git` entries below `root` (not `root/.git` itself): nested
/// repositories and submodule checkouts. Bounded walk, symlinks not followed.
pub fn nested_git(root: &Path) -> Vec<PathBuf> {
    walk(root, AT_LAUNCH).found
}

fn walk(root: &Path, most: usize) -> Walk {
    let (mut w, mut seen, mut stack) = (Walk::default(), 0usize, vec![root.to_path_buf()]);
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            w.unread.push(dir);
            continue;
        };
        for e in rd.flatten() {
            seen += 1;
            if seen > most {
                stack.push(dir);
                w.unseen = stack;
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
    w
}

impl Snapshot {
    pub fn take(root: &Path) -> Self {
        Self::take_up_to(root, AT_LAUNCH)
    }

    pub(super) fn take_up_to(root: &Path, most: usize) -> Self {
        let at = SystemTime::now();
        let w = walk(root, most);
        Snapshot { root: root.to_path_buf(), found: w.found, unread: w.unread, unseen: w.unseen, at }
    }

    /// Teardown, once every process of the session is dead: a `.git` that
    /// was not there at launch is renamed `.git.broker-quarantine-<tag>`,
    /// never deleted. One that may have been there, because the walk at
    /// launch did not get that far, is moved only if it is younger. One made
    /// after `over`, if that is known, is not the session's.
    pub fn quarantine(&self, tag: &str, over: Option<SystemTime>) -> Quarantined {
        let mut q = Quarantined::default();
        if !is_itself(&self.root) {
            return q; // It leads elsewhere now: that is not the session's.
        }
        let known: HashSet<&Path> = self.found.iter().map(PathBuf::as_path).collect();
        let unread: HashSet<&Path> = self.unread.iter().map(PathBuf::as_path).collect();
        let dark: HashSet<&Path> = self.unread.iter().chain(&self.unseen).map(PathBuf::as_path).collect();
        let (mut seen, until) = (0usize, Instant::now() + TEARDOWN_TIME);
        let Ok(top) = Dir::root(&self.root) else {
            q.left(self.root.clone(), "it could not be read");
            return q;
        };
        let mut stack = vec![top];
        while let Some(dir) = stack.last_mut() {
            let Some((name, is_dir)) = dir.next() else {
                stack.pop();
                continue;
            };
            seen += 1;
            if seen > AT_TEARDOWN || (seen.is_multiple_of(1024) && Instant::now() > until) {
                q.left(self.root.clone(), format!("only {seen} entries below it were looked at"));
                break;
            }
            if name != ".git" {
                if is_dir && stack.len() >= DEPTH {
                    q.left(self.path(&stack, &name), "it is too deep to look there");
                } else if is_dir && let Some(dir) = stack.last() {
                    match dir.enter(&name) {
                        Ok(d) => stack.push(d),
                        // What nobody can open, now or then, the session
                        // could not either.
                        Err(_) if unread.contains(self.path(&stack, &name).as_path()) => {}
                        Err(_) => q.left(
                            self.path(&stack, &name),
                            "it could not be read, so a repository in it would not be known",
                        ),
                    }
                }
                continue;
            }
            if stack.len() == 1 {
                continue; // The root's own.
            }
            let path = self.path(&stack, &name);
            if known.contains(path.as_path()) {
                continue;
            }
            let Some(dir) = stack.last_mut() else { break };
            let born = dir.born(&name);
            if born.zip(over).is_some_and(|(b, o)| b > o) {
                q.left(path, "it was made after the session was over");
            } else if path.ancestors().any(|a| dark.contains(a)) && born.is_none_or(|b| b < self.at) {
                q.left(path, "it may have been there before the session, which could not look there then");
            } else {
                match aside(dir, &name, tag) {
                    Ok(()) => q.moved(path),
                    Err(e) => q.left(path, format!("it could not be renamed: {e}")),
                }
            }
        }
        q
    }

    fn path(&self, stack: &[Dir], name: &OsStr) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(stack.iter().skip(1).map(Dir::name));
        p.push(name);
        p
    }
}

fn aside(dir: &mut Dir, g: &OsStr, tag: &str) -> std::io::Result<()> {
    let name = |n: u32| match n {
        0 => OsString::from(format!(".git.broker-quarantine-{tag}")),
        // The session knows its tag, and may have taken the name.
        _ => OsString::from(format!(".git.broker-quarantine-{tag}-{:016x}", unforeseen())),
    };
    let to = (0..8).map(name).find(|n| !dir.has(n));
    let to = to.ok_or_else(|| std::io::Error::other("no free name for it"))?;
    dir.rename(g, &to).or_else(|e| if dir.open_up() { dir.rename(g, &to) } else { Err(e) })
}

/// A number the session could not know: from the process's random hash keys.
fn unforeseen() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

#[cfg(test)]
#[path = "nested_tests.rs"]
mod tests;
