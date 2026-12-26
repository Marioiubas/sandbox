//! What a macOS session may ask the kernel (ADR-084). `(deny default)` does
//! not stop a process from asking about others: some operations are allowed
//! unless a rule names them, and `sysctl-read` answers for every process.

/// Operations `(deny default)` does not cover, found by trying each on macOS
/// 26.5. Denied by name, before the rules that give a part of them back.
/// - `process-info*`: arguments, environment, open files and paths of every
///   process of the user, which hold their secrets (I1).
/// - `ipc-sysv*`: shared memory, queues and semaphores. Under the bare
///   default a process may make them; with the message this profile adds to
///   it, it may not. Named, so that nothing rests on that difference.
/// - `iokit-get-properties`, `nvram*`: the machine's identity.
/// - `iokit-open-service`: asking a driver for a connection. The default
///   refuses the connection, but only once the driver has been asked: its
///   code ran on the caller's number, and its own refusal came back. Neither
///   `iokit-open` nor `iokit*` changes that (ADR-089).
pub const NOT_COVERED_BY_DEFAULT: &[&str] =
    &["process-info*", "ipc-sysv*", "iokit-get-properties", "iokit-open-service", "nvram*"];

/// The values a session may read, by the start of their name: the machine's
/// processor, its own routes, and the directory of names.
pub const SYSCTL_PREFIXES: &[&str] = &["hw.", "machdep.cpu.", "net.routetable.", "sysctl."];

/// And by their whole name: what compilers, language runtimes and coding
/// agents were seen to read, and limits of the same kind. Nothing here
/// speaks of another process: no `kern.proc*`, and no lists of connections
/// (`net.*.pcblist`).
pub const SYSCTL_NAMES: &[&str] = &[
    "kern.argmax",
    "kern.bootargs",
    "kern.boottime",
    "kern.clockrate",
    "kern.hostname",
    "kern.iossupportversion",
    "kern.ipc.maxsockbuf",
    "kern.ipc.somaxconn",
    "kern.maxfiles",
    "kern.maxfilesperproc",
    "kern.maxproc",
    "kern.maxprocperuid",
    "kern.ngroups",
    "kern.osproductversion",
    "kern.osproductversioncompat",
    "kern.osrelease",
    "kern.osrevision",
    "kern.ostype",
    "kern.osvariant_status",
    "kern.osversion",
    "kern.secure_kernel",
    "kern.usrstack64",
    "kern.version",
    "kern.willshutdown",
    "machdep.ptrauth_enabled",
    "security.mac.lockdown_mode_state",
    "vm.loadavg",
    "vm.pagesize",
    "vm.swapusage",
];

/// The rules, after `(deny default)`; `wm` is what every denial carries.
pub fn rules(wm: &str) -> String {
    let list = |kind: &str, v: &[&str]| v.iter().map(|n| format!(" ({kind} \"{n}\")")).collect::<String>();
    let mut s = String::from("; not covered by the default denial (ADR-084)\n");
    for op in NOT_COVERED_BY_DEFAULT {
        s.push_str(&format!("(deny {op}{wm})\n"));
    }
    s.push_str("(allow process-info* (target same-sandbox))\n");
    let (prefixes, names) = (list("sysctl-name-prefix", SYSCTL_PREFIXES), list("sysctl-name", SYSCTL_NAMES));
    s.push_str(&format!("(allow sysctl-read{prefixes}{names})\n"));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_allowed_speaks_of_other_processes() {
        let r = rules(" (with message \"broker:S\")");
        for op in NOT_COVERED_BY_DEFAULT {
            assert!(r.contains(&format!("(deny {op} (with message \"broker:S\"))")), "{r}");
        }
        // The last matching rule wins: denied first, then its own given back.
        assert!(
            r.find("(deny process-info*").unwrap() < r.find("(allow process-info* (target same-sandbox))").unwrap()
        );
        assert!(!r.contains("(allow sysctl-read)"), "every value: {r}");
        for secret in
            ["kern.procargs2.1", "kern.procargs.1", "kern.proc.all", "kern.proc.pid.1", "net.inet.tcp.pcblist"]
        {
            assert!(!SYSCTL_NAMES.contains(&secret));
            assert!(!SYSCTL_PREFIXES.iter().any(|p| secret.starts_with(p)), "{secret}");
        }
    }
}
