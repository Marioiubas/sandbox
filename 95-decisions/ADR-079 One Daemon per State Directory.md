---
title: "ADR-079 One Daemon per State Directory"
aliases: ["ADR-079", "brokerd.lock", "daemon overlap"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/lifecycle, invariant/i9]
status: proposal
confidence: medium
created: 2026-12-24
updated: 2026-12-25
summary: "A daemon that ends gives up its socket first and then ends its sessions, so the next daemon could start beside it. Two writers of one audit log do not break the chain, but the first one's appends fail from then on, so its last sessions have no stop row. brokerd now holds a lock on its state directory for its whole life, and the next one waits up to 15 s for it."
related: ["[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[I2 Fail-Closed Launch]]", "[[Broker CLI and Daemon]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/single.rs", "code/crates/brokerd/src/main.rs", "code/crates/broker-cli/src/cmd/ctl.rs", "code/crates/audit/src/store/tests.rs", "code/tests/conformance/tests/m16_agreement.rs"]
---

# ADR-079 One Daemon per State Directory

> Two daemons never write one audit log.

## Status

Built, not merged. A proposal until the owner accepts it. No person has reviewed it.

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

- An ending daemon that needs more than 15 s makes the next start fail. Running the command again helps only if the daemon does end. Large outputs no longer keep it: it stops reading them ([[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]). What still can is a disk or a network file system that does not answer. Then the old daemon has to be found and killed by hand, and the last sessions have no stop row. Its number is in `brokerd.pid` in its run directory. The file stays until the daemon's sessions have ended (until 2026-12-25 it was removed before that), and the next daemon writes its own only once it has the lock. A daemon gives its sessions 10 s. If one is left after that, because its killed process does not go, the file stays, whether the daemon then ends or not. After that, and after a crash, the file may be left behind and its number may be another program's, so check that it is a `brokerd` first.
- `flock` on a network file system may not exclude another host. A state directory belongs to one host.

## Invariants affected

None is weakened. [[I9 Hash-Chained Audit Outside the Sandbox]] is stricter.

## Tests

- `audit::store::tests::a_second_writer_ends_the_first_ones_appends_and_breaks_no_chain` shows the reason.
- `brokerd::single::tests` (three), and `m16_agreement::a_daemon_does_not_start_beside_one_that_is_ending`. Without the lock the last one fails.
- `agreement_tests::slow_kills::a_daemon_that_is_ending_can_be_found` and `a_daemon_that_leaves_a_session_behind_can_still_be_found`

## Relationships

- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extended by:: [[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]

## Build log

- 2026-12-24: built with the tests above, on macOS. The checks of the whole change are in [[ADR-078 Ends Do Not Wait for Other Work]].
- 2026-12-25: `brokerd.pid` is kept until the sessions have ended. The text named it as the way to find a daemon that does not end, and it was already gone by then (found by the Chronos session).
- 2026-12-25: it is also kept when a session is left after the 10 s. Chronos froze a `bwrap` child: the file was gone after 10.0 s, and the daemon was still there after 32 s and kept the next one from starting.
