---
title: "ADR-079 One Daemon per State Directory"
aliases: ["ADR-079", "brokerd.lock", "daemon overlap"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/lifecycle, invariant/i9]
status: built
confidence: medium
created: 2026-12-24
updated: 2026-12-25
summary: "A daemon that ends gives up its socket first and then ends its sessions, so the next daemon could start beside it. Two writers of one audit log do not break the chain, but the first one's appends fail from then on, so its last sessions have no stop row. brokerd now holds a lock on its state directory for its whole life, and the next one waits up to 15 s for it."
related: ["[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[I2 Fail-Closed Launch]]", "[[Broker CLI and Daemon]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/single.rs", "code/crates/brokerd/src/main.rs", "code/crates/brokerd/src/process.rs", "code/crates/broker-cli/src/cmd/ctl.rs", "code/crates/audit/src/store/tests.rs", "code/tests/conformance/tests/m16_agreement.rs", "code/tests/conformance/tests/m17_ending.rs"]
---

# ADR-079 One Daemon per State Directory

> Two daemons never write one audit log.

## Status

Built; merged with PR 27 (`4ede5de`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The review of PR 26 suspected this from reading the code. It is real. A `brokerd` that ends removes its socket and then ends its sessions, for up to 10 s and longer. A `broker` command in that time finds no socket and starts a new daemon on the same state directory. Each daemon remembers the hash and number of the last row it wrote. Once the new one has written a row, the old one's appends fail. That fails closed and breaks no chain, but the old daemon's sessions then end without their `session.stop` row ([[I9 Hash-Chained Audit Outside the Sandbox]]).

## Decision

1. `brokerd` takes an exclusive `flock` on `brokerd.lock` in its state directory before it opens the audit log. It keeps the lock until the process is gone. The kernel releases it after a crash.
2. A new daemon that finds the lock held waits up to 15 s and logs "waiting for another brokerd to end". If a daemon is serving the socket, it gives up at once.
3. After 15 s it refuses to start. It never runs beside the other one.
4. `broker` waits 5 s longer than that for the socket. If the daemon it started has exited, it tries to connect once more, because another command may have started one.

## Alternatives

| Alternative | Why not |
|---|---|
| Keep the socket until the last session has ended | Clients would connect to a daemon that refuses them, and a crash leaves the file behind. |
| Read the last row again before every append | Two daemons would still sweep each other's sessions and hold different state in memory. |
| A pid file | Pids are reused, and a crash leaves the file. |

## Limits

- An ending daemon that needs more than 15 s makes the next start fail. Running the command again helps only if the daemon does end. Large outputs no longer keep it: it stops reading them ([[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]). What still can is a killed process that does not go, a disk or a network file system that does not answer, and the hashing of an MCP server's program, which is not interrupted. If the daemon ends after all, its last sessions have their stop rows, also those it had given up on after 10 s ([[ADR-088 In Force from the Row On]]). If it does not, it has to be found and killed by hand, and those sessions have no stop row; the next daemon does not write one either.
- **Finding it.** Its number is in `brokerd.pid` in its run directory. The file is written as soon as the daemon holds the lock, before it opens the audit log, and removed as the last thing before the process exits. By then the daemon has waited for its sessions and MCP servers, that is, for the threads of its runtime. It does not wait for plain threads such as `brokerd-ctl`, which answers `broker` commands: one that hangs then keeps the process and not the file. Chronos saw this only with a thread it had frozen.
- **The file can be left behind** by a panic, a crash, SIGINT, SIGHUP, SIGQUIT and SIGKILL; only SIGTERM once it serves, `daemon.shutdown` and the idle time end a daemon in order. Its number may then be another program's, so check that it is a `brokerd` first.
- `flock` on a network file system may not exclude another host. A state directory belongs to one host.

## Invariants affected

None is weakened. [[I9 Hash-Chained Audit Outside the Sandbox]] is stricter.

## Tests

- `audit::store::tests::a_second_writer_ends_the_first_ones_appends_and_breaks_no_chain` shows the reason.
- `brokerd::single::tests` (three), and `m16_agreement::a_daemon_does_not_start_beside_one_that_is_ending`. Without the lock the last one fails.
- `m17_ending` (four): `brokerd.pid` is there while a daemon waits for the audit log before it serves, while it is ending, while it stays because of sessions it gave up on, and while it stays because of an MCP server; and it is gone when the daemon is. The first two run `brokerd` itself. The others run the same code and the real sandbox in `brokerd-held`, a test program in which the process the daemon waits for does not go when it is killed.

## Relationships

- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extended by:: [[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]
- extended by:: [[ADR-088 In Force from the Row On]]

## Build log

- 2026-12-24: built with the tests above, on macOS. The checks of the whole change are in [[ADR-078 Ends Do Not Wait for Other Work]].
- 2026-12-25: `brokerd.pid` is kept until the sessions have ended. The text named it as the way to find a daemon that does not end, and it was already gone by then (found by the Chronos session).
- 2026-12-25: it is also kept when a session is left after the 10 s. Chronos froze a `bwrap` child: the file was gone after 10.0 s, and the daemon was still there after 32 s and kept the next one from starting.
- 2026-12-25: it is there until the daemon ends, not only for its sessions. An MCP server's session leaves the daemon's table before its process is waited for, so nothing counted it: with a frozen `bwrap` of a server Chronos saw the file go after 0.02 s and the daemon stay for more than 32 s, and the same while a server's program was hashed. `brokerd` now waits for its threads first and removes the file then (`brokerd::process::run`). The two tests that looked for this inside the server moved to the real process. Four deliberate breaks are noticed, the state before this change among them.
- 2026-12-25: "for as long as the daemon" was too strong at both ends, and a session given up after 10 s never got its stop row (both found by the Chronos session). The file is now written with the lock, the rows are written when the processes go, and the Limits say what is left: [[ADR-088 In Force from the Row On]].
