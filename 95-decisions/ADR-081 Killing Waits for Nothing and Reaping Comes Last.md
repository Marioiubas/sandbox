---
title: "ADR-081 Killing Waits for Nothing and Reaping Comes Last"
aliases: ["ADR-081", "T12", "T14", "T15", "reap last"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, topic/fencing, topic/mcp]
status: built
confidence: medium
created: 2026-12-25
updated: 2026-12-30
summary: "The thread that ends sessions on time waited up to 2 s for each killed session's cgroup to be empty, so one slow kill made other leases end late. It now only sends signals; whoever tears a session down waits. A session's process is waited for as the very last step of its teardown, so no signal can reach a stranger that got its number. The same thread ends an MCP server 20 s after its attempt's normal end, whatever the server does."
related: ["[[ADR-078 Ends Do Not Wait for Other Work]]", "[[ADR-080 What Is Left of an Attempt That Is Over]]", "[[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]", "[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]", "[[MCP Guard]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/enforcer.rs", "code/crates/brokerd/src/enforcer/tests.rs", "code/crates/brokerd/src/session/running.rs", "code/crates/brokerd/src/mcp/mod.rs", "code/crates/launcher/src/cgroup/session.rs", "code/crates/launcher/src/reap.rs", "code/crates/launcher/src/backends/gvisor/launch.rs", "code/crates/launcher/src/backends/microvm/launch.rs", "code/crates/brokerd/src/server/agreement_tests/slow_kills.rs", "code/crates/brokerd/src/server/agreement_tests/reaped.rs", "code/tests/conformance/tests/m17_over.rs"]
---

# ADR-081 Killing Waits for Nothing and Reaping Comes Last

> One session's end never holds up another's, and a signal never reaches a stranger.

## Status

Built; merged with PR 27 (`4ede5de`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The Chronos session tested `0c6b0cf` on Linux and found three faults. All reproduce there; the first two are older than ADR-078.

- **T12.** The enforcing thread of [[ADR-078 Ends Do Not Wait for Other Work]] killed a session with aggregate limits and then waited until its cgroup was empty, up to 2 s. A process killed inside an `fsync` cannot die before its disk answers. Meanwhile no other lease was enforced. Chronos saw a fourth attempt overrun its lease by 5.0 and 5.1 s behind three such sessions.
- **T14.** The session's process was waited for as soon as it had ended. The teardown, and a daemon that stops, then sent SIGKILL to its process group again. If another program of the same user had that number by then, it died.
- **T15.** After a normal end an MCP call has 20 s ([[ADR-080 What Is Left of an Attempt That Is Over]]). The relay started that timer when it saw the agent's side close. A server that did not read its input kept the relay waiting in a write, so the timer never started: a call worked on for 42.3 s.

## Decision

1. **Killing sends signals and waits for nothing.** This holds for the process group, `cgroup.kill`, the gVisor processes and the microVM's supervisor. The enforcing thread, a revocation, a cancellation and a stopping daemon all use it.
2. **All that have to end are halted first.** On macOS a kill looks at every process of the user, twice or more, because a member may have left the group (ADR-049). On a machine at load 100 that took 0.3 to 0.8 s for each session, one after another: a weaker form of T12, which our own test showed. So the enforcing thread first halts the process group of every session that has to end (SIGSTOP on macOS, SIGKILL on Linux), and only then kills them one by one. It looks at all sessions again after each kill, so a lease that lapses meanwhile waits for one kill at most. If another thread is killing a session, it passes that one over and does not wait for the lock.
3. **The teardown waits**, before the outputs and the usage are read ([[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]): up to 2 s for a cgroup, and as before for the prototypes. It holds none of the enforcing thread's locks then.
4. **A session's process is waited for last**: after the last kill, after the session has left the daemon's table, and after its `session.stop` row. How it ended is read before that without reaping it. Until then the kernel gives its number, and that of its group, to nobody else.
5. **The daemon's table names only processes that were not waited for.** A daemon that stops holds the table while it sends its signals.
6. **What is left of a session is still found and killed**, by its cgroup, its group and, on macOS, its Seatbelt profile (ADR-049).
7. **The enforcing thread ends the 20 s.** A server's terms include when the process of the session it serves ended. 20 s later the server is killed, whatever its relay waits for.
8. **Nothing waits for a killed process while revocations are kept out.** An attempt's last look, its row and its answer are one step ([[ADR-076 The Audit Record Decides What Is Revoked]]), and every revocation and every start with a fence waits for that step. Reaping the process and removing the cgroup come after it (T18).
9. **The relay does not wait for the server either.** What the server has not read yet is kept, up to two frames of the largest size (2 MiB). Until that is reached, the relay goes on reading from both sides, so it sees the agent's side close.

## Alternatives

| Alternative | Why not |
|---|---|
| A thread for each kill | More threads just when the machine is busy, and a thread that hangs in each. |
| A shorter wait in the enforcing thread | It still adds up over the sessions. |
| Find a session by its directory only, once its process was waited for | Linux has no such search for the base tier, and it would lose the group. |
| `pidfd` | It names one process, not a group, and macOS has none. |
| Only repair the relay | It would still depend on everything the relay may wait for. |

## Limits

- **A killed process that waits for its disk is not gone.** The teardown waits for it twice, 2 s each time, so the `session.stop` row comes about 4 s after the end. `broker exec` reports up to 2.5 s after the row, because it waits until the session is gone: Chronos measured 4.1 and 6.6 s. The attempt is then concluded although such a process may still be there. Its cgroup, which cannot be removed while the process is in it, stays behind, empty in the end. It can run no more code, but a write it had begun may still arrive. This was so before. `brokerd` now logs it.
- **Other numbers are looked up and then used.** Members outside the group (macOS), `cgroup.procs` before Linux 5.14, the prototypes' processes and the target of a forwarded signal (Linux) are found by a search and signalled a moment later. A process that ends in between, and whose number is given out again in that moment, could be hit. They are not the broker's children, so it cannot hold their numbers.
- **On macOS a process that left the group** (`setsid`) is stopped only when the search reaches its session, so on a busy machine it may run on for as long as the searches for the sessions before it take. A session's process group is halted at once.
- **The prototypes read `/proc`** on the enforcing thread. Reading the command line of a process that is stuck in the kernel may itself wait. The base tier does not do this.
- **More than 2 MiB that a server does not read** stops the relay from reading on, in both directions. So a server that does read can hang too, when it writes an answer that nobody takes before it reads on: Chronos sent 6 calls of 700 KB at once to one whose answers are as large, and got no answer. If the agent then closes its side while the attempt goes on, the server stays until the attempt ends, and at most 20 s longer.
- **A process stays a zombie** while its attempt's outputs are read.

## Invariants affected

None is weakened. ADR-071's promise holds for sessions with aggregate limits too.

## Tests

- `agreement_tests::slow_kills` (four): attempts whose cgroup never gets empty, beside one whose lease lapses while they are killed; the same when they end by themselves; and that a teardown does wait, before it reads the outputs. The cgroup is a directory with the same files. A stopped process counts as ended here: it does nothing more.
- `agreement_tests::reaped::a_stranger_with_a_reused_process_number_is_left_alone`: the number is forced, and a stopping daemon signals all the while.
- `enforcer::tests` (three): `slow_kills_hold_up_nobody_else`, `what_works_for_a_session_ends_20_s_after_it`, `how_a_child_ended_is_known_before_it_is_waited_for`
- `agreement_tests::slow_kills::a_revocation_does_not_wait_for_another_attempts_processes` (T18)
- `launcher::cgroup::tests::only_a_teardown_waits_for_what_was_killed`
- `m17_over::a_server_that_reads_nothing_gets_no_more_than_the_time_after_a_normal_end`: the real binaries and sandbox, and that the call keeps its time.

**Negative controls.** On `0c6b0cf` the three slow attempts end 0.0, 2.1 and 4.2 s after their lease and the fourth 5.2 s after its own, and 1.7 s late beside attempts that end by themselves; the stranger is killed; the call works on 3 s after its window and longer. On the new code each of these deliberate breaks is noticed: the kill waits; the teardown does not; nothing is halted first; the enforcing thread waits for a session that is being killed; the process is waited for as soon as it has ended, or before the last kill; the enforcing thread does not end the 20 s. The relay's own timer and the enforcing thread each end the window, so the end-to-end test alone does not notice when only one of them fails.

## Relationships

- extends:: [[ADR-078 Ends Do Not Wait for Other Work]]
- extends:: [[ADR-080 What Is Left of an Attempt That Is Over]]
- extends:: [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]

## Build log

- 2026-12-30: on macOS the wait for a session's process returned already when that was stopped. It now goes on until the process has ended ([[ADR-093 What the Second Debugging Round Found|ADR-093]]).
- 2026-12-25: built in `brokerd` and `launcher`. macOS (arm64) only: 73 test binaries, 738 tests passed, 0 failed, 2 ignored. Library tests with the microVM feature, three clippy builds and fmt are clean. The Linux code was only type-checked (clippy for `x86_64-unknown-linux-gnu`, also with both prototype features).
- Not run: anything on Linux, so no real cgroup, no `fsync` on a slow disk and no gVisor; KVM, cvc5, CI.
- The first full run had two failures. One was the slow search on macOS (decision 2). The other was a message for a lapsed lease that differed from the existing one; the message was changed, not the test.
- Two breaks went unnoticed at first. In one test all leases ended at the same moment, so it no longer showed T12; the other was satisfied by a wait that came after the outputs were read. Both tests are stronger now, and the first led to the look between two kills.
- 2026-12-25 (T18): the Chronos session found that the cgroup was dropped, which waits up to 2.5 s, while the lock that keeps revocations out was held. A revocation of another attempt took 2.5 s, and that attempt ran on meanwhile. Our test shows 2.7 s for both on `66b7442`. The process is now reaped and the cgroup removed after the answer, without the lock (decision 8). `broker exec` still ends only after both. It fails again when the two steps are swapped.
