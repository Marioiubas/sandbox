---
title: "ADR-082 Files Are Read Only While the Attempt Can Still Succeed"
aliases: ["ADR-082", "T13", "sparse outputs", "interruptible hashing"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, topic/fencing]
status: built
confidence: medium
created: 2026-12-25
updated: 2026-12-25
summary: "A declared output of 8 TB takes no disk space and hours to hash, and neither a revocation nor a stopping daemon ended that, so one attempt could keep the next daemon from starting. Reading outputs, inputs and the program now stops within about a megabyte once the attempt has lost its authority, passed its deadline or the daemon stops, and the result does not say succeeded."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-075 Jailed Firecracker on a Copied Workspace]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[ADR-079 One Daemon per State Directory]]", "[[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/exec/reading.rs", "code/crates/brokerd/src/exec/ending.rs", "code/crates/brokerd/src/exec.rs", "code/crates/brokerd/src/session.rs", "code/crates/brokerd/src/server/serving.rs", "code/crates/microvm/src/copy.rs", "code/crates/brokerd/src/server/agreement_tests/unread.rs", "code/tests/conformance/tests/m16_agreement.rs"]
---

# ADR-082 Files Are Read Only While the Attempt Can Still Succeed

> Nobody waits for a file that no longer matters.

## Status

Built; merged with PR 27 (`4ede5de`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The Chronos session found this on `0c6b0cf` (T13). An attempt runs `truncate -s 8T out` and declares `out` as an output. That takes no disk space, and hashing it takes hours. A revocation did not end the hashing, and `broker daemon stop` refused because a session was running. After SIGTERM the daemon kept its lock ([[ADR-079 One Daemon per State Directory]]), so every new start failed after 15 s until somebody sent SIGKILL. The next attempt of the workload waited as well.

It reproduces, and it is the same for a declared input and for the program itself, which may both be files an earlier attempt left in the workspace.

## Decision

1. **Reading goes on only while it can matter.** Before each megabyte `brokerd` asks, from memory only, whether the attempt was revoked, stopped or superseded, whether its lease or its deadline has passed, and whether the daemon is stopping. If so, it reads no further.
2. **The result says why** and has no outputs: `cancelled` (`revoked`, `superseded`), `expired` (`lease_expired`, `deadline`) or `timed_out` (`deadline`). If the daemon stops, it is `error` with `broker_unavailable`: the command had ended, and nobody knows its outputs. It is not `succeeded` in any case. The `session.stop` row says the same.
3. **A deadline counts until the result is on record**, for a command that exited 0: `not_after`, and `wall_secs`, which the contract defines for the whole session. An attempt whose command ends in time and whose outputs are read past the deadline has not succeeded. `wall_secs` is measured from the moment of the start, not by whole seconds of the clock, and it is over for the result when the outputs have been read: that the rest of the teardown takes longer changes nothing (T16). `not_after` is a whole second and counts until the row. A lease already counted that way ([[ADR-071 Expiring Leases for Cross-Host Fencing]]).
4. **Before the start the same holds** for the inputs, the program and its interpreter. The start is refused with the matching reason.
5. **Copying a microVM's outputs back** asks the same question every 16 MB, and leaves nothing behind when it stops.

## Alternatives

| Alternative | Why not |
|---|---|
| Limit the size of outputs | Any limit is wrong for somebody, and a large file on a slow disk would still take long. It can be added later. |
| Skip the holes of sparse files | The digest needs their zeros, and a file of real data has the same effect. |
| Let the next daemon start beside the old one | It would lose the `session.stop` row (ADR-079). |

## Limits

- **An attempt with a distant deadline and no lease may be read for as long as that lasts.** `not_after` is required, but its value is the scheduler's choice, and only fenced requests have an upper bound (7 days). Such an attempt can be revoked, or the daemon can be stopped with SIGTERM. `broker daemon stop` still refuses while it runs.
- **A caller that cancels or goes away while outputs are read** is not noticed until the end.
- **A caller that dies at the moment the command exits 0**: which of the two `brokerd` sees first is chance. The row can say `cancelled` when an output is declared (6 of 8 in a test by Chronos), and `succeeded` when none is. Nobody is there to get an answer, so only the row says it.
- **`broker exec --plan` does not ask whether the daemon stops**, but it does not keep it either: in a test by Chronos the daemon was gone after 1.6 s and the caller got `broker_unavailable`. Hashing the program of an MCP server is not interrupted.
- **The first wait for killed processes counts against `wall_secs`.** It comes before the outputs are read and takes up to 2 s if a process does not go ([[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]). An attempt whose command ended in time can be `timed_out` for that reason.
- **`wall_secs` does not count time while the machine sleeps** (read in the code, not tested). `not_after` and a lease follow the clock, so they do.
- **One read that does not return**, because a disk or a network file system does not answer, is not interrupted. Nor is the `fsync` of a copied output.
- **Other slow teardown work is not interrupted**: removing a session's temporary directory with very many files, and looking for new repositories in the workspace.
- **An ancestor of the capability that is revoked while the program is read** ends the attempt at the latest right after its launch.

## Invariants affected

None is weakened.

## Tests

- `agreement_tests::unread` (seven): a revocation, one that could not be recorded, a lease, a deadline, a newer attempt and a stopping daemon each end the reading of an 8 TB output within 5 s, and the row agrees with the result; the inputs and the program of a start that is revoked are not read on.
- `m16_agreement::a_daemon_told_to_stop_leaves_an_endless_output_and_the_next_one_starts`: the real binaries and sandbox.
- `exec::ending::tests::nothing_succeeds_past_its_deadline` and `a_time_limit_is_measured_from_the_moment_it_began`
- `agreement_tests::whole_time::an_attempt_that_starts_late_in_a_second_has_all_of_its_time` and `slow_kills::a_result_that_was_ready_in_time_is_not_undone_by_a_slow_teardown` (T16)
- `microvm::copy::tests::staging_stops_when_it_is_told_to`
- `m17_over::hashing_the_inputs_of_other_requests_extends_no_lease` uses inputs of 1 TB, so its check that hashing was under way now holds in every build.

**Negative controls.** On `0c6b0cf` all seven of `unread` fail. So does the `m16_agreement` test: the result had not come 60 s after SIGTERM. On the new code each of these deliberate breaks is noticed: outputs are read to the end; the daemon does not say that it stops; no deadline while reading; no deadline at the last look; the inputs, or the program, are read to the end; copying back does not ask.

## Relationships

- extends:: [[ADR-079 One Daemon per State Directory]]
- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extends:: [[ADR-050 Execution Contract for Schedulers]]

## Build log

- 2026-12-25: built in `brokerd` and `microvm`. The checks of the whole change are in [[ADR-081 Killing Waits for Nothing and Reaping Comes Last]].
- 2026-12-25 (T16): decision 3 as first built compared whole seconds with the start rounded down, so `wall_secs` was over up to one second too early for the result. The Chronos session saw 3 of 10 attempts that ended in time reported as `timed_out`. The enforcing thread and the result now use one measure, the moment of the start.
