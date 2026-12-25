//! Directories that are somebody else's (ADR-085): neither read nor listed,
//! except this session's writable roots inside them.

use super::{CompiledFsPolicy, FsError, FsInputs, resolve, within};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// The hidden directories, resolved. None may lie in a writable root: what
/// can be written there could be read there too.
pub(super) fn compile(i: &FsInputs, writable: &BTreeSet<PathBuf>) -> Result<Vec<PathBuf>, FsError> {
    let mut hidden = BTreeSet::new();
    for h in &i.hidden {
        let h = resolve(h)?;
        if let Some(w) = writable.iter().find(|w| within(&h, w)) {
            return Err(FsError::HoldsHidden { writable: w.clone(), hidden: h });
        }
        hidden.insert(h);
    }
    Ok(hidden.into_iter().collect())
}

impl CompiledFsPolicy {
    /// This session's writable roots inside its hidden directories.
    pub fn shown(&self) -> Vec<PathBuf> {
        self.writable.iter().filter(|w| self.hidden.iter().any(|h| w.starts_with(h))).cloned().collect()
    }

    /// Everything Landlock leaves out of what may be read. Writable roots
    /// have their own rule.
    pub fn unreadable(&self) -> Vec<PathBuf> {
        self.deny_read.iter().chain(&self.hidden).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn a_session_is_shown_only_its_own_part() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let p = |s: &str| root.join(s);
        for s in ["home", "a/ws1", "a/ws2", "b/ws", "tmp"] {
            std::fs::create_dir_all(p(s)).unwrap();
        }
        let inputs = |repo: &str| FsInputs {
            home: p("home"),
            repo: p(repo),
            session_tmp: p("tmp"),
            hidden: vec![p("a"), p("b"), p("later")],
            ..Default::default()
        };
        let c = compile(&inputs("a/ws1")).unwrap();
        assert_eq!(c.hidden, [p("a"), p("b"), p("later")], "one that does not exist yet too");
        assert_eq!(c.shown(), [p("a/ws1")]);
        assert!(c.unreadable().contains(&p("b")) && c.unreadable().contains(&p("home/.ssh")));
        // A writable root that holds a hidden directory, or is one.
        for repo in ["a", "b"] {
            assert!(matches!(compile(&inputs(repo)), Err(FsError::HoldsHidden { .. })), "{repo}");
        }
        let above = FsInputs { extra_write: vec![root.clone()], home: "/nonexistent/home".into(), ..inputs("a/ws1") };
        assert!(matches!(compile(&above), Err(FsError::HoldsHidden { .. })));
    }
}
