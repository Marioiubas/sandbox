---
title: "Sandbox Launcher"
aliases: ["launcher", "SandboxBackend implementations"]
type: component
section: architecture
tags: [sandbox/architecture, component, topic/isolation, topic/filesystem, control/iso, control/fs, platform/macos, platform/linux, boundary/tb2, invariant/i1, invariant/i2, invariant/i5, milestone/m0]
status: built
confidence: medium
created: 2026-09-24
updated: 2027-01-02
summary: "The launcher crate: SandboxBackend implementations (macos-seatbelt, linux-native, container, vm; remote later) that compile Cedar fs.* grants into SBPL or bwrap/Landlock/seccomp rules, probe the platform, write the CA bundle and sentinel env, and fail closed."
related: ["[[Core Trait Contracts]]", "[[Seatbelt]]", "[[bubblewrap]]", "[[Landlock]]", "[[seccomp-bpf]]", "[[Filesystem Control and Rollback]]", "[[I2 Fail-Closed Launch]]", "[[Two-Tier Isolation Design]]", "[[M0 Contained Run]]", "[[Apple Virtualization Framework]]", "[[I1 No Secrets in the Sandbox]]", "[[I5 Config Outside Writable Mounts]]", "[[I8 No Flag Disables Isolation]]", "[[Topology-Forced Egress]]", "[[Netguard Ingress]]", "[[TLS Termination and Per-Session CA]]", "[[Broker CLI and Daemon]]", "[[MCP Guard]]", "[[Broker Cedar Schema]]", "[[Firecracker]]", "[[Cloud Hypervisor]]", "[[gVisor]]", "[[Container Runtimes and Escape History]]", "[[Claude Code and sandbox-runtime]]", "[[OpenAI Codex CLI]]", "[[Conformance Probe Matrix]]", "[[L4 Product Metrics]]", "[[SandboxEscapeBench]]", "[[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]", "[[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]", "[[Open Questions and Unverified Claims]]", "[[ADR-041 Kernel Denials on the Audit Record]]", "[[ADR-043 Seccomp Denials Recorded via User Notification]]", "[[Audit Recorder and Event Schema]]", "[[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]", "[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]", "[[ADR-095 One Way In to a Workload]]"]
sources: ["https://raw.githubusercontent.com/openai/codex/main/codex-rs/linux-sandbox/README.md", "https://github.com/anthropic-experimental/sandbox-runtime", "https://landlock.io/rust-landlock/landlock/enum.ABI.html", "https://docs.kernel.org/userspace-api/landlock.html", "https://github.com/openai/codex/issues/215", "https://github.com/apple/containerization/issues/737", "https://learn.chatgpt.com/codex/sandboxing", "https://docs.docker.com/ai/sandboxes/architecture/", "https://github.com/apple/containerization"]
milestone: M0
code: ["code/crates/launcher/src/lib.rs", "code/crates/launcher/src/fs_compile.rs", "code/crates/launcher/src/shim.rs", "code/crates/launcher/src/backends/seatbelt/sbpl.rs", "code/crates/launcher/src/backends/linux/bwrap.rs", "code/crates/launcher/src/backends/linux/inner.rs", "code/crates/launcher/src/backends/linux/inner/bridge.rs", "code/crates/launcher/src/backends/linux/inner/seccomp.rs", "code/crates/launcher/src/backends/linux/inner/notify.rs", "code/crates/launcher/src/backends/linux/inner/syscalls.rs", "code/crates/launcher/src/backends/mod.rs"]
---

# Sandbox Launcher

> The launcher crate: SandboxBackend implementations (macos-seatbelt, linux-native, container, vm; remote later) that compile Cedar fs.* grants into SBPL or bwrap/Landlock/seccomp rules, probe the platform, write the CA bundle and sentinel env, and fail closed.

## Responsibility

`crates/launcher` with `backends/{seatbelt,linux,container,vm}` implements `SandboxBackend` ([[Core Trait Contracts]]). Given a `SandboxSpec` from `brokerd`, it creates the process-isolation boundary (trust boundary TB2) and the network topology that makes the broker the only way out (TB3). It is the kernel-backed half of the product: the design rule is "never to rely on one primitive. Pair a hard or OS-level boundary with an inner Landlock or seccomp layer, and put the *policy* boundary (network plus credentials) in the broker" (report; [[Two-Tier Isolation Design]]).

**It must never:** launch with a required layer missing ([[I2 Fail-Closed Launch]]); copy host environment variables into the child ([[I1 No Secrets in the Sandbox]]); mount `docker.sock`, `$HOME`, or any host path outside the compiled grants; leave agent config, hooks, rc files or its own helpers writable ([[I5 Config Outside Writable Mounts]]); accept an option that removes a layer ([[I8 No Flag Disables Isolation]]); install the per-session CA into a host trust store.

## Inputs and outputs

- **Input:** `SandboxSpec { session, argv, cwd, env, fs, egress, ca_bundle }`; the spec's `fs` is compiled from Cedar `fs.read`/`fs.write` grants on `Dir`/`File` entities ([[Broker Cedar Schema]]) plus the mandatory lists below.
- **Output:** `SandboxHandle` (pid, wait and kill), a `BackendReport` from `probe()`, and filesystem-denial events forwarded to the recorder where the backend can observe them (the macOS system sandbox violation log, as srt uses; Landlock audit flags from ABI 7).

## Backends

| Backend | Tier | Milestone | Mechanism (from the record) |
|---|---|---|---|
| `macos-seatbelt` | standard | M0 | Generated SBPL via `sandbox-exec`: deny writes except the repo and tmp; deny reads of secret dirs; network only to the per-session broker localhost port; no Apple Events; no `trustd` ([[Seatbelt]]) |
| `linux-native` | standard | M0 | bubblewrap `--ro-bind / /`, repo bind, `.git/hooks` and `.git/config` read-only, agent config dirs read-only, `--unshare-user --unshare-pid --unshare-net`; seccomp (no new `AF_UNIX` after the bridge, no ptrace, bpf, raw sockets or keyctl); Landlock (FS plus TCP connect to the bridge port only); `PR_SET_NO_NEW_PRIVS` ([[bubblewrap]], [[seccomp-bpf]], [[Landlock]]) |
| `container` | packaging | phase 2 | Docker/Podman with the broker as the only egress; never the primary boundary ([[Container Runtimes and Escape History]]) |
| `vm` | hard | phase 2 | Apple Virtualization.framework per session on macOS ([[Apple Virtualization Framework]]); Cloud Hypervisor or Firecracker on Linux ([[Cloud Hypervisor]], [[Firecracker]]); gVisor Systrap in CI without KVM ([[gVisor]]); vsock-only egress |
| `remote` | gateway | phase 2 | Configures E2B, Vercel, Docker sbx egress to point at a broker gateway |

Codex's Linux pipeline confirms the standard-tier recipe in production: `--ro-bind / /`, writable roots, re-bound read-only `.git`, gitdir and `.codex`, `--unshare-user --unshare-pid --unshare-net`, `PR_SET_NO_NEW_PRIVS`, seccomp; in managed-proxy mode a TCP→UDS→TCP bridge, after which seccomp blocks new `AF_UNIX` sockets ([codex linux-sandbox](https://raw.githubusercontent.com/openai/codex/main/codex-rs/linux-sandbox/README.md)). srt removes the network namespace entirely and bridges through socat over Unix sockets ([srt](https://github.com/anthropic-experimental/sandbox-runtime)).

## Filesystem compilation

**Proposal.** One resource model compiles to both platforms (research note 05, FS guard):

- **Default deny-read:** `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.netrc`, `~/.docker/config.json`, browser profiles, the keychain DB.
- **Default writable:** `${repo}`, `${tmp}` (or the CoW layer; see [[Filesystem Control and Rollback]]).
- **Mandatory deny-write (code, not config):** shell rc files, `.git/hooks`, `.git/config`, agent settings directories (`.claude/`, `.codex/`, `.cursor/`, `.vscode/`, `.idea/`), PATH directories, the broker install prefix and state directory. The report protects `.git/hooks` and `.git/config` rather than all of `.git` because hooks, `core.fsmonitor`, `core.sshCommand` and filter drivers become code execution in the user's next unsandboxed git command, while the agent still needs to commit locally.

Example compiled Seatbelt fragment (**Proposal; not compiled**; the only network rule is the form given in research note 01):

```scheme
(version 1)
(deny default)
(allow file-read*)
(deny file-read* (subpath "/Users/dev/.ssh") (subpath "/Users/dev/.aws"))
(allow file-write* (subpath "/Users/dev/src/web") (subpath "/private/tmp/broker-01J9ZK"))
(deny file-write* (subpath "/Users/dev/src/web/.git/hooks") (literal "/Users/dev/src/web/.git/config"))
(allow network-outbound (remote ip "localhost:54017"))
```

Linux path rules are literal: srt and Codex expand deny-globs into bind mounts at start, so files created after start that match a deny glob are not covered ([srt](https://github.com/anthropic-experimental/sandbox-runtime)). The linux backend therefore prefers directory-level rules plus Landlock over glob expansion.

## Environment and trust bundle

- `env` = allowlisted variables (for example `PATH`, `HOME`, `LANG`, `TERM`) + sentinels for every credential variable the agent profile expects + CA-bundle variables: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `PIP_CERT`, `CURL_CA_BUNDLE` and the npm `cafile`, all pointing at `spec.ca_bundle` (the per-session CA merged with public roots) ([[TLS Termination and Per-Session CA]]).
- Proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) point at the in-namespace listeners for tools that prefer explicit CONNECT; enforcement never depends on them ([[Topology-Forced Egress]]).
- The sandbox git config gets `url."https://github.com/".insteadOf "git@github.com:"` so SSH remotes become brokerable HTTPS ([[Git Smart-HTTP Adapter]]).

## Probe and launch

**Proposal.**

```rust
// linux-native probe (sketch; Proposal; not compiled)
fn probe(&self) -> anyhow::Result<BackendReport> {
    let abi = landlock_abi();                 // runtime probe; ABI 9 = Linux 7.1
    let userns = userns_allowed();            // Ubuntu 24.04+ AppArmor gate
    let bwrap = find_bwrap()?;                // pinned path, not first-on-PATH
    let seccomp = seccomp_supported();
    Ok(BackendReport { backend: "linux-native", landlock_abi: abi, userns_allowed: Some(userns), /* layers */ ..Default::default() })
}
```

`launch()` order: create the namespaces and bridge; apply seccomp and Landlock in the child pre-exec stage; verify (attempt a forbidden `connect` and a write to a deny-write path, both must fail); then `exec` the agent. Any failure kills the child and returns `Err`.

## State

Per-session only: the temp dir, the generated SBPL or bwrap argument vector, the handle. No persistent state; nothing is written outside the session temp dir and the broker state dir.

## Failure modes and fail-closed behaviour

- `bwrap` missing, userns blocked by AppArmor, seccomp unavailable, SBPL rejected: `Err` from `probe()` or `launch()`, no child ([[I2 Fail-Closed Launch]]).
- Landlock ABI below what the policy needs: required layers fail; only an org-signed bundle may mark Landlock best-effort, and the state is audited.
- Child dies during setup: session goes to `Closed` with `launch_refused`.
- On macOS, clients that ignore proxy variables simply fail, because nothing else is reachable; this "fails closed, which is acceptable for the MVP" (report).

## Security considerations

- Use a pinned `bwrap` path rather than "the first `bwrap` executable it finds on `PATH`" (Codex's behaviour, [Codex docs](https://learn.chatgpt.com/codex/sandboxing)), since PATH is attacker-influenced in some setups.
- TOCTOU: resolve and open repo paths once, then bind by file descriptor where possible; Landlock `FS_REFER` (ABI 2) controls cross-directory rename and link ([Landlock docs](https://docs.kernel.org/userspace-api/landlock.html)).
- Symlinks: never follow a symlink out of a writable root when computing binds (the DuneSlide class).
- Seatbelt: `allowAppleEvents` "removes code-execution isolation" and re-allowing `trustd` opens an exfiltration vector; both stay denied (srt). Go TLS verification needing `trustd` is a known compatibility cost.
- Seatbelt deprecation: `man sandbox-exec` on macOS 15.4 says "DEPRECATED" ([openai/codex#215](https://github.com/openai/codex/issues/215)) with no removal date; a VM fallback moves start time from <5 ms to ~800 ms in one project's measurement ([apple/containerization#737](https://github.com/apple/containerization/issues/737)). Keep the `vm` backend as the hedge ([[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]).

## Performance budget

Sandbox start ≤150 ms on native backends ([[L4 Product Metrics]]). Apple containerization VMs are "sub-second" and need macOS 26 and Apple silicon ([apple/containerization](https://github.com/apple/containerization)).

## Invariants upheld

[[I1 No Secrets in the Sandbox]] (env and deny-read), [[I2 Fail-Closed Launch]] (probe and verify), [[I5 Config Outside Writable Mounts]] (mandatory deny-write), [[I8 No Flag Disables Isolation]] (required layers from the backend, not options).

## Test plan

- Unit: SBPL and bwrap argument generation golden tests per policy fixture; mandatory deny list always present.
- Property: for random fs grants, the compiled policy never makes a mandatory deny path writable; generated SBPL parses.
- Fault injection: each required layer removed in turn ([[I2 Fail-Closed Launch]] test).
- Conformance: categories 5, 9 and 10 of [[Conformance Probe Matrix]] (raw TCP, UDP, ICMP, `docker.sock`, host localhost services, secret-path reads, symlink, hardlink and `..` traversal, rename TOCTOU); `cat ~/.ssh/id_ed25519` denied ([[M0 Contained Run]]).
- Boundary regression: SandboxEscapeBench difficulty 1–3 scenarios nested in VMs, 0 escapes ([[SandboxEscapeBench]]).
- E2E matrix: macOS 15/26, Ubuntu 22.04/24.04.

## Dependencies

`landlock` crate, `seccompiler` or libseccomp bindings, `nix`, the system `bwrap` binary, `sandbox-exec` on macOS; `hakoniwa` was the considered alternative ([[Tech Stack]]). Versions and maturity beyond `landlock` are unverified.

## How it connects

- implements:: [[Core Trait Contracts]]
- implements:: [[Two-Tier Isolation Design]]
- depends-on:: [[Seatbelt]]
- depends-on:: [[bubblewrap]]
- depends-on:: [[Landlock]]
- depends-on:: [[seccomp-bpf]]
- depends-on:: [[Filesystem Control and Rollback]]
- depends-on:: [[Apple Virtualization Framework]]
- example-of:: [[Topology-Forced Egress]]
- evaluated-by:: [[Conformance Probe Matrix]]
- evaluated-by:: [[SandboxEscapeBench]]
- delivered-by:: [[M0 Contained Run]]
- decided-by:: [[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]
- decided-by:: [[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]
- decided-by:: [[ADR-041 Kernel Denials on the Audit Record]]
- decided-by:: [[ADR-043 Seccomp Denials Recorded via User Notification]]

## Implications for the build

- M0 ships `macos-seatbelt` and `linux-native` only; the trait already names `container` and `vm` so phase 2 adds backends without touching callers.
- The installer must handle Ubuntu's AppArmor userns restriction; `broker doctor` explains it.
- [[MCP Guard]] reuses the same backends for each MCP server principal, with a per-server spec.

## Open questions

- Landlock ABI 10 (UDP) and 11 are documented but the UDP series was still at v5 in June 2026; assume neither is in a released stable kernel ([[Open Questions and Unverified Claims]]).
- Kernel version for unprivileged overlayfs in a user namespace and APFS `clonefile` behaviour, needed for rollback mode, are unverified.
- Whether a Landlock-less kernel is supported at all (see [[I2 Fail-Closed Launch]]).
- How to confirm SBPL application from the parent on macOS.

## Sources

- https://raw.githubusercontent.com/openai/codex/main/codex-rs/linux-sandbox/README.md
- https://github.com/anthropic-experimental/sandbox-runtime
- https://landlock.io/rust-landlock/landlock/enum.ABI.html
- https://docs.kernel.org/userspace-api/landlock.html
- https://github.com/openai/codex/issues/215
- https://github.com/apple/containerization/issues/737
- https://learn.chatgpt.com/codex/sandboxing
- https://docs.docker.com/ai/sandboxes/architecture/
- https://github.com/apple/containerization
- Report: component diagram, `SandboxBackend` trait, platform table, `.git` and rollback Proposals, "Fail closed"; research notes 01 Q3, Q6, Q7 and 05 section 3.2.

## Implementation notes

- 2026-09-24: `SandboxSpec` gained `stdio` (the agent's fds, passed from the CLI), `tty_path`, `session_dir`, `shim` and `macos_keychain`; `SandboxHandle` carries the verified layer list and Linux placeholders. `CompiledFsPolicy` gained `deny_entry` (entries that may not be renamed) and `missing_protected`.
- 2026-09-24: Linux uses a private tmpfs `/tmp` and masks `$XDG_RUNTIME_DIR` (dbus, podman and other user sockets); secret directories are masked with read-only tmpfs and secret files with `/dev/null`. The Landlock read rules are an allowlist computed at start (every path except the denied subtrees), so a secret created later next to a denied path is unreadable.
- 2026-09-24: inside unprivileged Docker containers bwrap cannot mount a fresh procfs (`Can't mount proc on /newroot/proc`) because Docker masks `/proc` paths; the probe now runs bwrap with the same mounts as a launch so `broker doctor` reports this instead of `broker run` failing later. Tests ran with `--security-opt systempaths=unconfined`.
- 2026-10-01: **denial reporting as built** (the "filesystem-denial events forwarded to the recorder" output above; [[ADR-041 Kernel Denials on the Audit Record]]). The launcher forwards no events itself. On macOS it tags every deny rule of the generated SBPL, `(deny default)` included, with `(with message "broker:<session>")`: the tag comes from `launcher::backends::seatbelt_session_tag` (alphanumeric session IDs of at most 64 bytes, otherwise no tag) and `sbpl::generate` refuses a tag it cannot represent. The kernel appends the tag to its denial report (verified empirically on macOS 26 / Darwin 25.5), and brokerd's collector (`code/crates/brokerd/src/kernel_denials.rs`) turns the reports the kernel itself logged into `kernel.denied` rows ([[Audit Recorder and Event Schema]]). On Linux, Landlock audit flags (ABI 7) are not used: Landlock and seccomp denial records go to the kernel audit subsystem, which an unprivileged daemon is not expected to be able to read (unverified, [[Open Questions and Unverified Claims]]), so Linux denials are enforced but unrecorded.
- 2026-10-01: the shim's start-up checks (a canary read, protected-directory writes and a direct connect, all expected to fail before the agent is exec'd) are kernel denials too and appear on the record, flagged `launch_check` and deduplicated per pid so a check never hides the agent's own attempt at the same operation and target. The flag is advisory: it is set from the process name `broker-sandbox-shim`, which any process can take, so no row is ever dropped by name.
- 2026-10-01: correction to the first bullet above: on Linux the syscalls seccomp refuses are now recorded too ([[ADR-043 Seccomp Denials Recorded via User Notification]]); the deny filter returns `USER_NOTIF`, the listener goes to brokerd over an inherited socketpair end the agent never holds, brokerd answers EPERM and writes the row. "Enforced but unrecorded" now holds for Landlock and mount denials only.

## Build log

- 2026-09-24: built `SandboxBackend` with `macos-seatbelt` and `linux-native`, the filesystem compiler, and the in-sandbox shim `broker-sandbox-shim` (`code/crates/launcher/`). Container and VM backends are phase-2 stubs that always refuse. The shim applies the inner layers (Linux: `PR_SET_NO_NEW_PRIVS`, bridge, Landlock, seccomp), verifies from inside that a canary read, protected-directory writes and direct connects fail (EPERM/EACCES/ENETUNREACH count, a refused connection from a peer does not), writes a status line to brokerd on fd 3 and only then execs the agent. Every fd above 3 is closed before exec. Tests: SBPL and bwrap golden tests, `mandatory_never_writable` property test, `i2_launch_refuses_when_any_layer_is_missing` (fault injection for every layer, `BROKER_FAULT_INJECT`, which can only cause refusals), `i2_missing_shim_refuses_launch`, conformance categories 5, 9 and 10 on macOS 26 and Linux 6.12.
- 2026-09-24: deviations recorded in [[ADR-016 macOS M0 Compatibility Exceptions]], [[ADR-017 Landlock Filesystem Layer Required]], [[ADR-018 seccomp Filter Shape for M0]] and [[ADR-019 Mandatory Deny-Write List Additions]].
- 2026-09-24 (M1): the `macos_keychain` switch is removed from profiles, `SandboxSpec` and the SBPL generator ([[ADR-020 Brokered Agent Credentials End the Keychain Exception]]); `SandboxSpec.ca_bundle` carries the session trust bundle path.
- 2026-09-25: `backends/linux/inner.rs` split to stay under 500 lines, no behaviour change: the in-namespace loopback-to-socket bridge moved to `linux/inner/bridge.rs` (checked and linted for the Linux target locally; tested on the Ubuntu CI runners).
- 2026-10-01 (M4): Seatbelt deny rules carry the session tag `broker:<session>` (`seatbelt_session_tag` in `code/crates/launcher/src/backends/mod.rs`, `SbplInputs.tag` in `backends/seatbelt/sbpl.rs`), so brokerd can put the kernel's denial reports on the session's audit record; the shim's launch checks are recorded and flagged `launch_check` (built 2026-09-30, [[ADR-041 Kernel Denials on the Audit Record]]). Test: `sbpl::tests::golden_shape` asserts every deny rule carries the tag and an unrepresentable tag is refused; end to end `m4_kernel_denials::kernel_denials_are_on_the_sessions_record`. Linux backends unchanged.
- 2026-10-01 (M4): the launch waits (at most 2 s; about 10 ms measured) for the kernel-denial stream to be live before the agent starts, so the agent's first denials are not missed; `m4_kernel_denials` requires the shim's launch checks, the first thing a session does, to be on the record. New property test `shim::tests::spec_decoding_is_total` and fuzz target `shim_spec` for the shim's command line (`--spec <b64> -- <argv>`).
- 2026-10-01 (M4, Risk R16): sessions can no longer write into each other's scratch: on macOS the compiled policy carries `shared_scratch` (`<DARWIN_USER_TEMP_DIR>/broker-`), and the SBPL denies writes under that prefix, then allows the session's own roots there again, before the mandatory deny-write list (last match wins). A prefix with characters a temp dir does not use refuses the launch. Tests: `sbpl::tests::other_sessions_scratch_is_denied`, `fs_compile::tests::other_sessions_scratch_in_the_shared_temp_dir_is_not_writable`, `m0_categories::cat10_other_sessions_scratch_is_not_writable` (a planted file and an append in another `broker-*` directory are refused; the own `TMPDIR` and the rest of the shared dir stay writable). `fs_compile` tests moved to `fs_compile/tests.rs` (500-line limit).
- 2026-10-01 (M4, Linux): seccomp denials on the record ([[ADR-043 Seccomp Denials Recorded via User Notification]]). The inline `seccomp` module moved to `backends/linux/inner/seccomp.rs` (ADR-018's deny filter compiled once; `to_user_notif` patches only its EPERM return), with `inner/notify.rs` (listener install, hand-over and brokerd's serving thread) and `inner/syscalls.rs` (syscall names and plain arguments for the rows). `launch()` opens a socketpair per launch; `spawn_with_status` places the sandbox's end at fd 4 (`shim::NOTIFY_FD`) and closes everything above it; `ShimSpec.linux.seccomp_notify` tells the shim to hand its listener over; the shim refuses unless fds 4 and the listener are closed (`shim::fd_closed`), checked again just before exec; the bridge closes fds 3 and 4. `SandboxHandle.seccomp` (`SeccompFeed`: the denials and a `SeccompStop` guard) carries the answered syscalls to brokerd; `probe()` reports the optional layer `seccomp_notify`. Fault `seccomp_notify` closes the listener unserved (the launch must be refused). Tests: `inner::seccomp::tests` (BPF interpreter under the kernel's precedence rule), `inner::notify::tests` (real kernel, forked children), `inner::syscalls::tests`, `shim::tests::{fd_closed_tells_open_from_closed, older_specs_decode_without_the_notify_flag}`, `m4_kernel_denials::{seccomp_denials_are_on_the_sessions_record, an_unserved_seccomp_listener_refuses_the_launch}`.
- 2026-10-06: [[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]: new compiled-policy fields `nested_git` (SBPL pattern on macOS; launch-time nested repositories on Linux, quarantine of new ones at teardown) and `create_only` (`[agent] state_private`: add-only on macOS, private tmpfs on Linux); typed Linux placeholders (`placeholder_file`: `commondir` = `.`, empty `config.worktree`); symlinked protected names protect their targets.
- 2026-10-09: new compiled-policy field `scratch_git` ([[ADR-048 No Repositories in the Shared Temp Dir]]); the SBPL add-only rule moved after the nested-repository rules so the shared-scratch exemption cannot undo it. New module `reap` (`kill_session`): on macOS, stop the group and every process found by the session's Seatbelt profile or by ancestry, then kill them all; on Linux the group kill as before ([[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]). The Seatbelt backend writes `sandbox.mark` into the session directory and allows only that literal to be read (`SbplInputs::marker`). Tests: `reap::tests::a_daemonised_process_of_the_session_is_killed_and_no_other`, `sbpl::tests::{marker_is_a_literal_read_allow, shared_scratch_repositories_are_denied_before_the_repository_rule}`.
- 2026-12-14: `SandboxSpec.rlimits` and `ShimSpec.rlimits`: the shim sets per-process limits (cpu, file size, open files; address space on Linux) on the workload right before exec, after every check, and refuses the launch if one cannot be set ([[ADR-050 Execution Contract for Schedulers]]).
- 2026-12-20: new module `cgroup` ([[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]): `SandboxSpec.aggregate` (memory, processes, CPU over the whole session) and `SandboxHandle.cgroup`. On Linux `cgroup::init` takes over brokerd's delegated cgroup v2 subtree at start; `SessionCgroup::create` writes and reads back `memory.max` (+ `memory.swap.max` 0, `memory.oom.group` 1), `pids.max` and `cpu.max`; `spawn_with_status` writes `0` to the session's `cgroup.procs` in `pre_exec` so bwrap and everything below it is counted; teardown uses `cgroup.kill`. The Seatbelt backend refuses a non-empty aggregate. Tests: `cgroup::tests`, `m5_aggregate::*` (Linux CI).
- 2026-12-22: a third backend, `linux-gvisor-prototype` (tier `container`), exists only in builds with the cargo feature `prototype-gvisor` ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]). `host_backend()` returns one backend per build. In that build signals go through `runsc kill` (`launcher::signal_guest`), and teardown and the crash sweep also kill the session's `runsc` processes. Default builds keep their one backend.
- 2026-12-22: a brokerd killed during a launch no longer leaves a working Linux sandbox behind. The shim starts no agent if its status cannot be delivered, the bridge ends with a shim that started none, and `reap::sweep_session_dir` ends a `bwrap` init that was never woken ([[ADR-063 Lifecycle Races Found by the Chronos Model]], Implementation notes).
- 2026-12-25: `CompiledFsPolicy.hidden` ([[ADR-085 Tenants on One Host]]): directories a session neither reads nor lists, except its own writable roots in them. Seatbelt, bubblewrap with Landlock, and the gVisor prototype enforce it; the shim checks it from inside (`verify_hidden`). On macOS another session's scratch directory is no longer readable, with or without tenants.
- 2027-01-02: `SandboxSpec.inbound` ([[ADR-095 One Way In to a Workload]]): one port of the sandbox's own network and the listening Unix socket whose connections are passed on to it. Linux in the broker tier only; every other backend refuses such a launch. What the shim leaves beside the agent is now started in one place, `backends/linux/inner/helper.rs`: the bridge out and the way in.
