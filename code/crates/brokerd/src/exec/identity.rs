//! What `argv[0]` is right before a `broker exec` workload starts
//! (ADR-060): the file it resolves to on the session's `PATH` (as the
//! session itself resolves it) and the interpreter its `#!` line names,
//! each hashed by the broker. A command that does not resolve is refused
//! (`executable_missing`), so a verification backend never mistakes "not
//! found" for a failing workload.
//!
//! The hash is taken before the start: a file the workload may write (in
//! its workspace) can change after that, which the result cannot show.

use super::{Ask, Refusal, read_under};
use crate::session_util::resolve_command;
use execspec::FailureReason;
use execspec::evidence::{Executable, HashedFile};
use std::io::Read;
use std::path::Path;

/// The absolute interpreter a `#!` line names, if any.
fn shebang(p: &Path) -> Option<String> {
    let mut head = [0u8; 256];
    let n = std::fs::File::open(p).ok()?.read(&mut head).ok()?;
    let line = head[..n].strip_prefix(b"#!")?;
    let line = &line[..line.iter().position(|b| *b == b'\n').unwrap_or(line.len())];
    let interp = std::str::from_utf8(line).ok()?.split_whitespace().next()?;
    interp.starts_with('/').then(|| interp.to_string())
}

/// The program may be the workload's own file, of any size: `ask` is asked
/// while it is read. `may` is asked before (ADR-085).
pub fn executable(
    argv0: &str,
    path: Option<&str>,
    cwd: &Path,
    may: &dyn Fn(&Path) -> Result<(), Refusal>,
    ask: Ask,
) -> Result<Executable, Refusal> {
    let hash = |p: &Path| read_under(ask, p, FailureReason::ExecutableMissing);
    let missing = || {
        Refusal::new(
            FailureReason::ExecutableMissing,
            format!("{argv0:?} is not an executable file on the session's PATH"),
        )
    };
    let real = resolve_command(argv0, path, cwd).filter(|p| p.is_file()).ok_or_else(missing)?;
    let file = real.canonicalize().map_err(|_| missing())?;
    may(&file)?;
    let interpreter = match shebang(&real) {
        None => None,
        Some(i) => {
            let ip = Path::new(&i).canonicalize().map_err(|_| {
                Refusal::new(FailureReason::ExecutableMissing, format!("{argv0:?} names a missing interpreter {i:?}"))
            })?;
            may(&ip)?;
            Some(HashedFile { sha256: hash(&ip)?, path: ip.display().to_string() })
        }
    };
    Ok(Executable { sha256: hash(&file)?, path: real.display().to_string(), interpreter })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn resolves_hashes_and_refuses_what_is_missing() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let script = ws.join("check.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = executable("./check.sh", None, &ws, &|_| Ok(()), &|| Ok(())).unwrap();
        assert_eq!(e.path, script.display().to_string());
        assert!(
            e.sha256.len() == 64 && e.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "bare hex, as inputs and outputs"
        );
        let i = e.interpreter.expect("the #! interpreter");
        assert_eq!(i.path, Path::new("/bin/sh").canonicalize().unwrap().display().to_string());
        let sh = executable("sh", Some("/usr/bin:/bin"), &ws, &|_| Ok(()), &|| Ok(())).unwrap();
        assert!(sh.interpreter.is_none());
        for (a, p) in [("nosuch-command-xyz", Some("/usr/bin:/bin")), ("./missing.sh", None)] {
            assert_eq!(
                executable(a, p, &ws, &|_| Ok(()), &|| Ok(())).unwrap_err().reason,
                FailureReason::ExecutableMissing,
                "{a}"
            );
        }
        // Neither the program nor what its first line names is read unasked.
        for not in [script.clone(), Path::new("/bin/sh").canonicalize().unwrap()] {
            let may = |p: &Path| match p == not {
                true => Err(Refusal::new(FailureReason::TenantDenied, "no")),
                false => Ok(()),
            };
            let e = executable("./check.sh", None, &ws, &may, &|| Ok(())).unwrap_err();
            assert_eq!(e.reason, FailureReason::TenantDenied, "{not:?}");
        }
        std::fs::write(ws.join("bad.sh"), "#!/nonexistent/interp\n").unwrap();
        std::fs::set_permissions(ws.join("bad.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            executable("./bad.sh", None, &ws, &|_| Ok(()), &|| Ok(())).unwrap_err().reason,
            FailureReason::ExecutableMissing
        );
    }
}
