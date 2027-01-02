//! Why bwrap gets no user namespace on Ubuntu, and what to do about it
//! (ADR-094). Only for the message: whether the sandbox works is measured.

use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub const PROFILES: &str = "/etc/apparmor.d";
const GUIDE: &str = "see \"The AppArmor note\" in code/docs/deployment/packages.md";

/// What to add to bwrap's error on a host with Ubuntu's user-namespace gate.
/// `dir` is where AppArmor keeps its profiles.
pub fn advice(dir: &Path, bwrap: &Path) -> String {
    conflict(dir, bwrap).unwrap_or_else(|| {
        format!("Ubuntu AppArmor restricts unprivileged user namespaces; the broker's AppArmor profile is missing or not loaded, {GUIDE}")
    })
}

/// Two profiles that claim bwrap, and which one to remove. An installed broker
/// keeps working then, because bwrap keeps the broker's own profile; bwrap
/// fails for every other program.
pub fn conflict(dir: &Path, bwrap: &Path) -> Option<String> {
    let claims = claims(dir, bwrap);
    if claims.len() < 2 {
        return None;
    }
    let files = claims.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(" and ");
    let fix = match claims.iter().find(|p| p.ends_with("broker-bwrap")).map(|p| p.display()) {
        Some(f) => format!("remove the broker's old one: sudo apparmor_parser -R {f} && sudo rm {f}"),
        None => "keep the distribution's and remove the other".into(),
    };
    Some(format!("{files} both claim {}, so AppArmor uses neither; {fix}", bwrap.display()))
}

/// The profile files in `dir` that are attached to `program`.
fn claims(dir: &Path, program: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file() && p.file_name().is_some_and(|n| !dir.join("disable").join(n).exists()))
        .filter(|p| std::fs::read(p).is_ok_and(|b| attaches(&String::from_utf8_lossy(&b), program)))
        .collect();
    files.sort();
    files
}

/// Whether `text` has a profile for exactly `program`: `profile NAME PATH`,
/// `profile PATH` or `PATH {`. Patterns are not expanded.
fn attaches(text: &str, program: &Path) -> bool {
    text.lines().any(|line| {
        let mut words = line.split_whitespace().map(|w| Path::new(w.trim_matches('"')));
        match words.next() {
            Some(w) if w == Path::new("profile") => words.take(2).any(|w| w == program),
            Some(w) => {
                w == program
                    && words.next().is_some_and(|w| w.starts_with("{") || w.to_string_lossy().starts_with("flags="))
            }
            None => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = include_str!("../../../../../packaging/apparmor/broker-bwrap");
    const INSTALLED: &str = include_str!("../../../../../packaging/apparmor/broker");
    /// The header of Ubuntu 26.04's `bwrap-userns-restrict`.
    const UBUNTU: &str = "abi <abi/5.0>,\nprofile bwrap /usr/bin/bwrap flags=(attach_disconnected,mediate_deleted) {\n  allow userns,\n}\nprofile unpriv_bwrap flags=(attach_disconnected) {\n}\n";

    fn bwrap() -> &'static Path {
        Path::new("/usr/bin/bwrap")
    }

    #[test]
    fn a_profile_is_found_by_what_it_is_attached_to() {
        for text in [
            OURS,
            UBUNTU,
            "/usr/bin/bwrap {\n}",
            "profile \"/usr/bin/bwrap\" {\n}",
            "/usr/bin/bwrap flags=(complain) {\n}",
        ] {
            assert!(attaches(text, bwrap()), "{text}");
        }
        for text in [
            "",
            "  /usr/bin/bwrap rix,\n",
            "  Px /usr/bin/bwrap -> x,\n",
            "# profile bwrap /usr/bin/bwrap {\n",
            "profile other /usr/bin/other {\n  /usr/bin/bwrap rix,\n}",
        ] {
            assert!(!attaches(text, bwrap()), "{text}");
        }
    }

    /// The installed profile must never claim a program that others use.
    #[test]
    fn the_installed_profile_does_not_claim_bwrap() {
        let rules: String = INSTALLED.lines().filter(|l| !l.starts_with('#')).collect();
        assert!(rules.contains("userns,") && !rules.contains("bwrap"), "{rules}");
    }

    #[test]
    fn two_claims_are_named_with_the_one_to_remove() {
        let d = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| std::fs::write(d.path().join(name), text).unwrap();
        put("broker", INSTALLED);
        put("bwrap-userns-restrict", UBUNTU);
        assert!(advice(d.path(), bwrap()).contains("missing or not loaded"));
        assert_eq!(conflict(d.path(), bwrap()), None);

        put("broker-bwrap", OURS);
        let a = advice(d.path(), bwrap());
        let old = d.path().join("broker-bwrap");
        assert!(a.contains("both claim /usr/bin/bwrap") && a.contains("bwrap-userns-restrict"), "{a}");
        assert!(a.ends_with(&format!("sudo rm {}", old.display())), "{a}");
        assert_eq!(conflict(d.path(), bwrap()), Some(a));

        // Switched off the way aa-disable does it: no conflict.
        std::fs::create_dir(d.path().join("disable")).unwrap();
        put("disable/broker-bwrap", "");
        assert!(!advice(d.path(), bwrap()).contains("both claim"));
        // Another program's extra profile: no command for a file that is not ours.
        put("other-bwrap", UBUNTU);
        let a = advice(d.path(), bwrap());
        assert!(a.contains("both claim") && !a.contains("sudo"), "{a}");
        assert!(advice(&d.path().join("none"), bwrap()).contains("missing or not loaded"));
    }
}
