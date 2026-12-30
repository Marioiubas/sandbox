//! Generate the Seatbelt (SBPL) profile for one session.
//!
//! Shape: `(deny default)`; read-mostly filesystem with secret paths denied;
//! writes only in the writable roots, with the mandatory deny-write list
//! applied after (the last matching rule wins); a minimal set of Mach
//! services; network only to the session's loopback port. DNS (dnssd),
//! trustd, Launch Services and Apple Events are never reachable, because
//! each is an exfiltration or code-execution path outside the sandbox.
//!
//! Operation names were verified empirically on macOS 26.5 (see the
//! Seatbelt note's build log).

use crate::CompiledFsPolicy;
use std::fmt::Write;
use std::path::{Path, PathBuf};

pub struct SbplInputs<'a> {
    pub fs: &'a CompiledFsPolicy,
    pub broker_port: u16,
    pub tty: Option<&'a Path>,
    /// Appended to every deny rule (`with message`): the kernel's denial
    /// reports carry it, so the broker can attribute them to the session
    /// and put them on the audit record (ADR-041).
    pub tag: Option<&'a str>,
    /// A file in the session directory that only this profile may read:
    /// how the daemon recognises the session's processes at teardown,
    /// including those that left its process group (`reap`).
    pub marker: Option<&'a Path>,
}

pub use super::super::seatbelt_session_tag as session_tag;

/// Mach services every session may reach.
pub const MACH_ALLOW: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.bsd.dirhelper",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.cfprefsd.agent",
    "com.apple.cfprefsd.daemon",
];

/// Never allowed, listed explicitly for reviewers (deny default covers them).
pub const MACH_NEVER: &[&str] = &[
    "com.apple.dnssd.service",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb",
];

/// Quote a path for an SBPL string literal. Returns `None` for paths that
/// cannot be represented unambiguously.
pub fn quote(p: &Path) -> Option<String> {
    let s = p.to_str()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// A path as the start of an SBPL regex, each character for itself. One that
/// the literal cannot hold is refused (the launch fails).
fn regex_prefix(p: &Path) -> Option<String> {
    let mut out = String::from("^");
    for c in p.to_str()?.chars() {
        match c {
            '"' | '\\' => return None,
            c if c.is_control() => return None,
            '.' | '^' => out.extend(['\\', c]),
            c if !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-') => out.push(c),
            c => out.extend(['[', c, ']']),
        }
    }
    Some(out)
}

fn path_rules(kind: &str, paths: &[PathBuf]) -> Result<String, String> {
    let mut out = String::new();
    for p in paths {
        let q = quote(p).ok_or_else(|| format!("unrepresentable path {}", p.display()))?;
        // subpath covers the path itself and everything beneath it.
        let _ = write!(out, " ({kind} {q})");
    }
    Ok(out)
}

/// This session's writable roots in the shared temp dir.
fn own_scratch(fs: &CompiledFsPolicy, prefix: &Path) -> Vec<PathBuf> {
    fs.writable.iter().filter(|w| crate::fs_compile::text_prefix(w, prefix)).cloned().collect()
}

pub fn generate(i: &SbplInputs) -> Result<String, String> {
    let wm = match i.tag {
        Some(t) if t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'-') => {
            format!(" (with message \"{t}\")")
        }
        Some(_) => return Err("unrepresentable session tag".into()),
        None => String::new(),
    };
    let mut s = String::new();
    let _ = writeln!(s, "(version 1)\n(deny default{wm})");
    s.push_str(&super::kernel_values::rules(&wm));
    s.push_str("; processes stay in this sandbox; signals only within it (inspection: above)\n");
    s.push_str("(allow process-exec process-fork)\n");
    s.push_str("(allow signal (target same-sandbox))\n");
    s.push_str("(allow user-preference-read)\n(allow ipc-posix-sem)\n");
    s.push_str("; terminals: ptys created inside, plus the session's own tty\n");
    s.push_str("(allow pseudo-tty)\n");
    s.push_str("(allow file-read* file-write* file-ioctl (literal \"/dev/ptmx\"))\n");
    s.push_str(
        "(allow file-read* file-write* file-ioctl (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))\n",
    );
    if let Some(t) = i.tty {
        let q = quote(t).ok_or("unrepresentable tty path")?;
        let _ = writeln!(s, "(allow file-read* file-write* file-ioctl (literal {q}))");
    }
    s.push_str("(allow file-write-data file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\"))\n");
    s.push_str("; mach services (allowlist)\n(allow mach-lookup");
    for m in MACH_ALLOW {
        let _ = write!(s, " (global-name \"{m}\")");
    }
    s.push_str(")\n");
    s.push_str("; filesystem: read-mostly, secrets denied (I1)\n(allow file-read*)\n");
    if !i.fs.hidden.is_empty() {
        // Before the secrets, which stay denied inside what is shown again.
        let shown = i.fs.shown();
        let _ = writeln!(
            s,
            "; somebody else's directories (ADR-085)\n(deny file-read* process-exec*{}{wm})",
            path_rules("subpath", &i.fs.hidden)?
        );
        if !shown.is_empty() {
            // The way down to them can be resolved, never listed.
            let above = |w: &PathBuf| {
                let hidden = |a: &&Path| i.fs.hidden.iter().any(|h| a.starts_with(h));
                w.ancestors().skip(1).take_while(hidden).map(Path::to_path_buf).collect::<Vec<_>>()
            };
            let way: std::collections::BTreeSet<PathBuf> = shown.iter().flat_map(above).collect();
            let way: Vec<PathBuf> = way.into_iter().collect();
            let _ = writeln!(s, "(allow file-read-metadata{})", path_rules("literal", &way)?);
            let _ = writeln!(s, "(allow file-read* process-exec*{})", path_rules("subpath", &shown)?);
        }
    }
    for prefix in &i.fs.shared_scratch {
        // Other sessions' scratch (R16), before the secrets for the same reason.
        let re = regex_prefix(prefix).ok_or_else(|| format!("unrepresentable path {}", prefix.display()))?;
        let _ = writeln!(s, "; other sessions' scratch (R16)\n(deny file-read* process-exec* (regex #\"{re}\"){wm})");
        let own = own_scratch(i.fs, prefix);
        if !own.is_empty() {
            let _ = writeln!(s, "(allow file-read* process-exec*{})", path_rules("subpath", &own)?);
        }
    }
    if !i.fs.deny_read.is_empty() {
        let _ = writeln!(s, "(deny file-read*{}{wm})", path_rules("subpath", &i.fs.deny_read)?);
    }
    if !i.fs.writable.is_empty() {
        let _ = writeln!(s, "; writable roots\n(allow file-write*{})", path_rules("subpath", &i.fs.writable)?);
    }
    for (root, own) in &i.fs.scratch_git {
        // No `.git` in the shared temp dir outside this session's own roots
        // there (ADR-048): a later session started in it would take its task
        // repository from that file. Before the repository's own rule, which
        // still applies when the repository lies in it.
        let re = regex_prefix(root).ok_or_else(|| format!("unrepresentable path {}", root.display()))?;
        let _ = writeln!(
            s,
            "; no repositories in shared scratch (ADR-048)\n(deny file-write* (regex #\"{re}/(.+/)?\\.git(/|$)\"){wm})"
        );
        if !own.is_empty() {
            let _ = writeln!(s, "(allow file-write*{})", path_rules("subpath", own)?);
        }
    }
    for root in &i.fs.nested_git {
        // No `.git` below the repository root (ADR-046): a nested repository's
        // config and hooks would run in the user's next git command there.
        let re = regex_prefix(root).ok_or_else(|| format!("unrepresentable path {}", root.display()))?;
        let _ =
            writeln!(s, "; no nested repositories (ADR-046)\n(deny file-write* (regex #\"{re}/.+/\\.git(/|$)\"){wm})");
    }
    if !i.fs.create_only.is_empty() {
        // Files may be added, never changed or removed: other sessions run
        // what is in these directories (ADR-046). After every allow above.
        let _ = writeln!(
            s,
            "; add-only state shared with other sessions (ADR-046)\n(deny file-write-data file-write-unlink file-write-mode file-write-flags file-write-xattr{}{wm})",
            path_rules("subpath", &i.fs.create_only)?
        );
    }
    for prefix in &i.fs.shared_scratch {
        // Other sessions' scratch in the shared temp dir (R16): denied, then
        // this session's own roots there allowed again; before the
        // mandatory deny-write, which still wins.
        let re = regex_prefix(prefix).ok_or_else(|| format!("unrepresentable path {}", prefix.display()))?;
        let _ = writeln!(s, "; other sessions' scratch (R16)\n(deny file-write* (regex #\"{re}\"){wm})");
        let own = own_scratch(i.fs, prefix);
        if !own.is_empty() {
            let _ = writeln!(s, "(allow file-write*{})", path_rules("subpath", &own)?);
        }
    }
    if !i.fs.deny_write.is_empty() {
        let _ = writeln!(
            s,
            "; mandatory deny-write (I5); last match wins\n(deny file-write*{}{wm})",
            path_rules("subpath", &i.fs.deny_write)?
        );
    }
    if !i.fs.deny_entry.is_empty() {
        let _ = writeln!(
            s,
            "; entries that may not be renamed or replaced\n(deny file-write*{}{wm})",
            path_rules("literal", &i.fs.deny_entry)?
        );
    }
    let (roots, way, secrets) = (i.fs.pinned_roots(), i.fs.pinned_way(), i.fs.secrets_inside());
    if !secrets.is_empty() {
        let _ = writeln!(s, "(deny file-write*{}{wm})", path_rules("subpath", &secrets)?);
    }
    if !roots.is_empty() {
        let _ = writeln!(
            s,
            "; what a rule above names stays where it is (ADR-085)\n(deny file-write-unlink file-write-create{}{wm})",
            path_rules("literal", &roots)?
        );
    }
    if !way.is_empty() {
        let _ = writeln!(s, "(deny file-write-unlink{}{wm})", path_rules("literal", &way)?);
    }
    s.push_str("; network: only the broker's per-session loopback port (TB3)\n");
    let _ = writeln!(s, "(allow network-outbound (remote ip \"localhost:{}\"))", i.broker_port);
    s.push_str("; never reachable (explicit for review)\n(deny mach-lookup");
    for m in MACH_NEVER {
        let _ = write!(s, " (global-name \"{m}\")");
    }
    let _ = write!(s, "{wm})\n(deny appleevent-send{wm})\n(deny network-bind network-inbound{wm})\n");
    if let Some(m) = i.marker {
        let q = quote(m).ok_or("unrepresentable marker path")?;
        let _ = writeln!(
            s,
            "; the session's marker, readable under this profile only (teardown)\n(allow file-read-data (literal {q}))"
        );
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs() -> CompiledFsPolicy {
        CompiledFsPolicy {
            read_only_root: true,
            writable: vec!["/Users/dev/src/web".into(), "/private/tmp/b-1".into()],
            deny_read: vec!["/Users/dev/.ssh".into()],
            deny_write: vec!["/Users/dev/src/web/.git/hooks".into()],
            deny_entry: vec!["/Users/dev/src/web/.git".into()],
            missing_protected: vec![],
            shared_scratch: vec![],
            nested_git: vec![],
            scratch_git: vec![],
            create_only: vec![],
            hidden: vec![],
        }
    }

    /// ADR-093: a project may be anywhere. Each character stands for itself.
    #[test]
    fn a_pattern_begins_with_the_path_as_it_is() {
        let re = |p: &str| regex_prefix(Path::new(p));
        assert_eq!(re("/T/broker-1.x_y").as_deref(), Some(r"^/T/broker-1\.x_y"));
        assert_eq!(re("/U/My Projects (2)/c++").as_deref(), Some("^/U/My[ ]Projects[ ][(]2[)]/c[+][+]"));
        assert_eq!(re("/U/a^b[c]d|e*").as_deref(), Some(r"^/U/a\^b[[]c[]]d[|]e[*]"));
        assert_eq!(re("/U/caf\u{e9}").as_deref(), Some("^/U/caf\u{e9}"));
        for no in ["/U/a\"b", "/U/a\\b", "/U/a\nb"] {
            assert_eq!(re(no), None, "{no:?}");
        }
    }

    /// ADR-085: a tenant's directory is closed, the workspace in it is
    /// open, and a secret inside the workspace is closed again.
    #[test]
    fn hidden_directories_open_only_for_the_workspace_in_them() {
        let mut f = fs();
        f.writable = vec!["/srv/a/x/ws1".into()];
        f.hidden = vec!["/srv/a".into(), "/srv/b".into()];
        f.deny_read = vec!["/srv/a/x/ws1/.ssh".into()];
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).unwrap();
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} missing:\n{p}"));
        let closed = at(r#"(deny file-read* process-exec* (subpath "/srv/a") (subpath "/srv/b"))"#);
        let way = at(r#"(allow file-read-metadata (literal "/srv/a") (literal "/srv/a/x"))"#);
        let own = at(r#"(allow file-read* process-exec* (subpath "/srv/a/x/ws1"))"#);
        let secret = at(r#"(deny file-read* (subpath "/srv/a/x/ws1/.ssh"))"#);
        assert!(closed < way && way < own && own < secret, "{p}");
        // Another session's scratch is closed the same way, and the
        // workspace can be neither moved away nor replaced.
        f.writable.push("/T/broker-1".into());
        f.shared_scratch = vec!["/T/broker-".into()];
        f.deny_read.push("/T/broker-1/x/key".into());
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).unwrap();
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} missing:\n{p}"));
        let closed = at(r#"(deny file-read* process-exec* (regex #"^/T/broker-"))"#);
        let own = at(r#"(allow file-read* process-exec* (subpath "/T/broker-1"))"#);
        let secret = at(r#"(deny file-read* (subpath "/srv/a/x/ws1/.ssh") (subpath "/T/broker-1/x/key"))"#);
        assert!(closed < own && own < secret, "{p}");
        let pinned =
            at(r#"(deny file-write-unlink file-write-create (literal "/srv/a/x/ws1") (literal "/T/broker-1"))"#);
        assert!(pinned > p.rfind("(allow file-write*").unwrap(), "{p}");
        at(r#"(deny file-write-unlink (literal "/T/broker-1/x"))"#);
        at(r#"(deny file-write* (subpath "/srv/a/x/ws1/.ssh") (subpath "/T/broker-1/x/key"))"#);
    }

    /// ADR-046: no `.git` may be written below the repository root.
    #[test]
    fn nested_repositories_are_denied_by_pattern() {
        let mut f = fs();
        f.nested_git = vec!["/Users/dev/src/web".into()];
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).unwrap();
        assert!(p.contains(r#"(deny file-write* (regex #"^/Users/dev/src/web/.+/\.git(/|$)"))"#), "{p}");
    }

    /// ADR-048: the shared temp dir's rule, then the session's own roots
    /// there, then the repository's rule, then the add-only state: each
    /// later rule wins where they overlap.
    #[test]
    fn shared_scratch_repositories_are_denied_before_the_repository_rule() {
        let mut f = fs();
        f.scratch_git = vec![("/private/var/folders/x1/T".into(), vec!["/private/var/folders/x1/T/broker-S1".into()])];
        f.nested_git = vec!["/Users/dev/src/web".into()];
        f.create_only = vec!["/private/var/folders/x1/T/broker-S1/state".into()];
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).unwrap();
        let at = |needle: &str| p.find(needle).unwrap_or_else(|| panic!("{needle} missing:\n{p}"));
        let scratch = at(r#"(deny file-write* (regex #"^/private/var/folders/x1/T/(.+/)?\.git(/|$)"))"#);
        let own = at(r#"(allow file-write* (subpath "/private/var/folders/x1/T/broker-S1"))"#);
        let repo = at(r#"(deny file-write* (regex #"^/Users/dev/src/web/.+/\.git(/|$)"))"#);
        let add_only = at("(deny file-write-data file-write-unlink");
        assert!(scratch < own && own < repo && repo < add_only, "{p}");
    }

    /// The marker is readable under this profile only, as a literal.
    #[test]
    fn marker_is_a_literal_read_allow() {
        let f = fs();
        let m = Path::new("/Users/dev/.local/state/broker/sessions/S1/sandbox.mark");
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: Some(m) }).unwrap();
        assert!(p.ends_with(&format!("(allow file-read-data (literal \"{}\"))\n", m.display())), "{p}");
    }

    /// R16: another session's scratch in the shared temp dir is not
    /// writable; this session's own is, and the mandatory list still wins.
    #[test]
    fn other_sessions_scratch_is_denied() {
        let mut f = fs();
        f.writable.push("/private/var/folders/x1/T/broker-S1".into());
        f.writable.push("/private/var/folders/x1/T/broker-mcp-gh-S1".into());
        f.shared_scratch = vec!["/private/var/folders/x1/T/broker-".into()];
        let p = generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).unwrap();
        let deny = p.find("(deny file-write* (regex #\"^/private/var/folders/x1/T/broker-\"))").expect(&p);
        let own = p
            .find("(allow file-write* (subpath \"/private/var/folders/x1/T/broker-S1\") (subpath \"/private/var/folders/x1/T/broker-mcp-gh-S1\"))")
            .expect(&p);
        let mandatory = p.find("; mandatory deny-write").unwrap();
        let writable = p.find("; writable roots").unwrap();
        assert!(writable < deny && deny < own && own < mandatory, "{p}");
        // A dot is escaped; what the literal cannot hold is refused.
        f.shared_scratch = vec!["/private/var/f.x/T/broker-".into()];
        assert!(
            generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None })
                .unwrap()
                .contains(r#"^/private/var/f\.x/T/broker-"#)
        );
        f.shared_scratch = vec!["/private/var/f\"x/T/broker-".into()];
        assert!(generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).is_err());
    }

    #[test]
    fn golden_shape() {
        let f = fs();
        let p = generate(&SbplInputs {
            fs: &f,
            broker_port: 54017,
            tty: Some(Path::new("/dev/ttys003")),
            tag: None,
            marker: None,
        })
        .unwrap();
        assert!(p.starts_with("(version 1)\n(deny default)\n"));
        // With a session tag, every deny rule carries it (ADR-041).
        let tag = session_tag("01M3S0E43XS2PKE5QME2ETACHQ").unwrap();
        let t = generate(&SbplInputs { fs: &f, broker_port: 54017, tty: None, tag: Some(&tag), marker: None }).unwrap();
        let denies = t.lines().filter(|l| l.starts_with("(deny")).count();
        assert!(denies >= 6);
        assert_eq!(t.matches("(with message \"broker:01M3S0E43XS2PKE5QME2ETACHQ\")").count(), denies);
        assert_eq!(session_tag("a\"b"), None);
        assert!(
            generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: Some("x\") (allow default"), marker: None })
                .is_err()
        );
        assert!(p.contains("(deny file-read* (subpath \"/Users/dev/.ssh\"))"));
        assert!(p.contains("(allow network-outbound (remote ip \"localhost:54017\"))"));
        assert!(p.contains("(literal \"/dev/ttys003\")"));
        assert!(!p.contains("SecurityServer"));
        assert!(!p.contains("(allow mach-lookup (global-name \"com.apple.dnssd.service\")"));
        // Deny-write must come after the writable allow so it wins.
        let allow = p.find("(allow file-write* (subpath").unwrap();
        let deny = p.find("(deny file-write*").unwrap();
        assert!(deny > allow);
        assert!(p.contains("(deny file-write* (literal \"/Users/dev/src/web/.git\"))"));
    }

    #[test]
    fn quoting() {
        assert_eq!(quote(Path::new("/a \"b\"\\c")).unwrap(), "\"/a \\\"b\\\"\\\\c\"");
        assert!(quote(Path::new("/a\nb")).is_none());
        let mut f = fs();
        f.writable.push("/x\n(allow default)".into());
        assert!(generate(&SbplInputs { fs: &f, broker_port: 1, tty: None, tag: None, marker: None }).is_err());
    }

    #[test]
    fn only_one_network_allow() {
        let f = fs();
        let p = generate(&SbplInputs { fs: &f, broker_port: 4242, tty: None, tag: None, marker: None }).unwrap();
        assert_eq!(p.matches("(allow network").count(), 1);
    }
}
