//! A session that runs on a copy of its workspace, in a kernel of its own
//! (the microVM tier, ADR-075): what goes in, what it said, what comes out.
//! In every default build these find nothing and do nothing.

use std::path::Path;

/// The request's side of a copied workspace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyIn {
    /// (relative path, SHA-256), checked on the copy.
    pub inputs: Vec<(String, String)>,
    /// Relative paths, the only files that come back.
    pub outputs: Vec<String>,
    pub max_bytes: u64,
    pub scratch_bytes: u64,
}

/// Entries that went into the copy, and those left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Copied {
    pub files: u64,
    pub bytes: u64,
    pub withheld: u64,
}

/// Why a launch refused the request, where that is the request's matter and
/// not the host's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The tier is not whole on this host.
    Unavailable,
    WorkspaceTooLarge,
    InputMismatch,
    ExecutableMissing,
    LimitUnsupported,
}

/// What the guest reported when its workload ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct End {
    pub usage: crate::cgroup::Usage,
}

/// The executable the guest was about to start, as the contract's JSON
/// (ADR-060): the host's own file of that name is not what runs.
pub fn executable(session_dir: &Path) -> Option<String> {
    #[cfg(all(target_os = "linux", feature = "prototype-microvm"))]
    {
        crate::backends::microvm::executable(session_dir)
    }
    #[cfg(not(all(target_os = "linux", feature = "prototype-microvm")))]
    {
        let _ = session_dir;
        None
    }
}

/// `None`: the machine ended without an account of its workload.
pub fn end(session_dir: &Path) -> Option<End> {
    #[cfg(all(target_os = "linux", feature = "prototype-microvm"))]
    {
        crate::backends::microvm::end(session_dir)
    }
    #[cfg(not(all(target_os = "linux", feature = "prototype-microvm")))]
    {
        let _ = session_dir;
        None
    }
}

/// Outputs the guest returned, beside their places in the workspace.
/// Dropped without [`Staged::commit`] none of them is left.
pub struct Staged {
    /// What the guest returned, by output: to digest.
    pub returned: Vec<std::path::PathBuf>,
    #[cfg(feature = "prototype-microvm")]
    staged: microvm::copy::Staged,
}

/// Write the outputs the guest returned beside their places in the
/// workspace: all, or an error and none. Asks `go_on` as it copies, and
/// stops with an error when that says no.
pub fn stage(
    session_dir: &Path,
    workspace: &Path,
    outputs: &[String],
    go_on: &dyn Fn() -> bool,
) -> Result<Staged, String> {
    #[cfg(feature = "prototype-microvm")]
    {
        let from = session_dir.join(crate::backends::microvm::DIR).join("out");
        let staged = microvm::copy::stage_outputs(&from, workspace, outputs, go_on).map_err(|e| format!("{e:#}"))?;
        Ok(Staged { returned: (0..outputs.len()).map(|i| from.join(i.to_string())).collect(), staged })
    }
    #[cfg(not(feature = "prototype-microvm"))]
    {
        let _ = (session_dir, workspace, outputs, go_on);
        Err("this build runs in the workspace itself".into())
    }
}

impl Staged {
    /// Put them in their places. The caller has decided that the run
    /// succeeded.
    pub fn commit(self) -> Result<(), String> {
        #[cfg(feature = "prototype-microvm")]
        return self.staged.commit().map_err(|e| format!("{e:#}"));
        #[cfg(not(feature = "prototype-microvm"))]
        Ok(())
    }
}

/// [`stage`] and [`Staged::commit`] at once.
pub fn publish(session_dir: &Path, workspace: &Path, outputs: &[String]) -> Result<(), String> {
    stage(session_dir, workspace, outputs, &|| true)?.commit()
}
