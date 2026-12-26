---
title: "ADR-084 What the Default Denial Does Not Cover on macOS"
aliases: ["ADR-084", "procargs", "process-info", "sysctl allowlist"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, invariant/i1, boundary/tb3]
status: built
confidence: high
created: 2026-12-25
updated: 2026-12-26
summary: "On macOS `(deny default)` does not cover `process-info` or IOKit properties, and `(allow sysctl-read)` answered for every process. An agent in any macOS session could read the arguments and environment of the user's other processes, where tokens live. The profile now denies these by name, and a session may read only a list of kernel values that says nothing about other processes."
related: ["[[ADR-089 Accelerators Stay Out of Reach]]", "[[I1 No Secrets in the Sandbox]]", "[[Seatbelt]]", "[[Sandbox Launcher]]", "[[ADR-016 macOS M0 Compatibility Exceptions]]", "[[ADR-041 Kernel Denials on the Audit Record]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/backends/seatbelt/kernel_values.rs", "code/crates/launcher/src/backends/seatbelt/sbpl.rs", "code/tests/conformance/src/bin/conformance-probe/others.rs", "code/tests/conformance/tests/m19_others.rs"]
---

# ADR-084 What the Default Denial Does Not Cover on macOS

> `(deny default)` is not the whole of "nothing else".

## Status

Built; merged with PR 28 (`af65c4d`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

[[I1 No Secrets in the Sandbox]] forbids secrets in the environment and arguments of processes outside the sandbox, as far as the sandbox can see them. On Linux a session has its own PID namespace. On macOS the profile said `(deny default)` and then `(allow process-info* (target same-sandbox))`, and everybody read that as "only its own processes".

It was not so. Found on 2026-12-25 while measuring what separates two tenants (roadmap Phase 19), on macOS 26.5.2, with canary values:

- `sysctl(KERN_PROCARGS2)` from inside a session returned the arguments **and the environment** of a process of the same user outside it. Every process id could be listed, so nothing had to be guessed. Programs signed by Apple hide their environment; `node`, `python` and coding agents do not.
- `proc_pidinfo` and `proc_pidpath` returned its directory, its open files and its program.
- `kern.proc.all` and `net.inet.tcp.pcblist` listed every process and connection of the machine.
- The machine's serial number was readable through IOKit.

System V shared memory was checked too and was closed: a session could neither open nor make a segment. That rests on a detail, since the bare `(deny default)` lets a process make one and only the form with a message, which the broker writes, does not.

The cause: Seatbelt allows some operations unless a rule names them. `(deny default)` does not count as naming them, so the `same-sandbox` rule added a permission to one that was already whole.

**Who was affected.** Every session on macOS since [[M0 Contained Run]], agent or MCP server. An injected agent could read a token from another program's environment. It could send it only to a host its policy allows. No version of the product has been released.

## Decision

1. The profile denies by name what the default does not cover: `process-info*` and `iokit-get-properties`. `ipc-sysv*` and `nvram*` are named as well, so that nothing rests on the detail above. After that, `process-info*` is given back for the session's own sandbox.
2. `sysctl-read` is a list of names in place of everything: processor and memory, versions, limits, the host name, the load, the machine's own routes. Nothing in it names another process or a connection. A value that is missing is refused and appears on the record ([[ADR-041 Kernel Denials on the Audit Record]]).
3. The list comes from measuring 32 commands (Node, Python, Rust, clang, Swift, Ruby, uv, git, Claude Code, shells and system tools).

## Alternatives

| Alternative | Why not |
|---|---|
| Deny only `KERN_PROCARGS*` | The others leak as well, and the next such value would be open. |
| `(deny process-info*)` with nothing given back | Runtimes ask about themselves. |
| Hide secrets from the user's processes | The broker does not start them. |

## Limits

- **What else the default does not cover.** Operations were tried one by one; Apple documents none of this. The ones named here are those that were found. Another macOS version may add more.
- **One more was found on 2026-12-26:** `iokit-open-service`. A refused session still reached the code of a driver. No connection was made. It is now named as well ([[ADR-089 Accelerators Stay Out of Reach]]).
- **NVRAM.** With the rule, IOKit still answers a request for the properties of `IODeviceTree:/options`. They are readable by every program without privileges, and hold settings of the machine, not of the user.
- **Notifications.** A session can post and hear Darwin notifications (`notify_post`), which carry a name and a number. Two sessions could signal each other with them. POSIX semaphores are the same kind of channel.
- **Process ids** are not secret: the tools of a session may learn that an id exists from the answer to `getsid`.
- **Tools.** `lsof` no longer works in a session, not even for its own processes, because it asks for the list of all. `ps`, `top` and `pgrep` did not work before either. Node, Python, Rust, clang, Swift, Ruby, uv, CMake, git and Claude Code were tried in a session with the new profile and ran. Codex, Gemini CLI, Go, Java and Bun are not installed here and were not.

## Invariants affected

[[I1 No Secrets in the Sandbox]] is restored on macOS for processes outside the session. None is weakened.

## Tests

- `m19_others::i1_a_session_sees_nothing_of_the_users_other_processes`: a process with a canary in its arguments and environment, and a segment of shared memory. Ten ways to look at them on macOS and three on Linux are open without a sandbox, which is checked first, and closed in a session. With the old rules put back, nine of the ten are open and the test fails.
- `kernel_values::tests::nothing_allowed_speaks_of_other_processes`: the rules, and their order.

## Relationships

- extends:: [[I1 No Secrets in the Sandbox]]
- extends:: [[ADR-016 macOS M0 Compatibility Exceptions]]

## Build log

- 2026-12-25: found, measured and built. On macOS 26.5.2 only; CI adds what its runners have.
