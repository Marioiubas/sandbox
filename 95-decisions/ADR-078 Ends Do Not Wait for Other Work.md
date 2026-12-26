---
title: "ADR-078 Ends Do Not Wait for Other Work"
aliases: ["ADR-078", "T7", "enforcer", "late leases"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, topic/fencing, invariant/i2]
status: built
confidence: medium
created: 2026-12-24
updated: 2026-12-25
summary: "A lease, a deadline or a revocation on record could end its attempt seconds late, because the check ran on the same few threads that hash outputs and wait for the audit log. The ends are now enforced by a thread of their own that reads memory only, starting on the thread that launched the process. Control connections also have a thread each. ADR-071's promise stays as it was written."
related: ["[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-077 Revoking Stops Work the Log Cannot Record]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I2 Fail-Closed Launch]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/enforcer.rs", "code/crates/brokerd/src/aside.rs", "code/crates/brokerd/src/server/serving.rs", "code/crates/brokerd/src/server.rs", "code/crates/brokerd/src/session/launch.rs", "code/crates/brokerd/src/server/agreement_tests/on_time.rs", "code/tests/conformance/tests/m15_leases.rs", "code/tests/conformance/tests/m17_over.rs"]
---

# ADR-078 Ends Do Not Wait for Other Work

> When a session has to end, it is killed by a thread that waits for nobody.

## Status

Built; merged with PR 27 (`4ede5de`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

[[ADR-071 Expiring Leases for Cross-Host Fencing]] promises that no process of a leased attempt runs after `lease_expires_at` plus kill latency (a 250 ms tick, then teardown). A scheduler relies on that when it hands the workload to another host. The Chronos session found that the promise did not hold when `brokerd` was busy (T7). It is older than ADR-076; `b5bd38c` has it too.

| Case | Chronos measured (Linux, 4 cores) |
|---|---|
| As many attempts as cores have large outputs hashed (4 × 400 MB, debug build) | 5.3 s and 6.2 s too long; a revocation took 3.8 s |
| As many operator requests as cores wait for a locked `audit.db` | 1.8 s |
| `audit.db` is locked right after the `session.start` row | 1.8 to 2.5 s |
| Any attempt has one network connection refused while `audit.db` is locked | 2.5 s, also with 16 threads; 8.8 s when the attempt keeps trying and the log is locked for 12 s |
| Four requests with 400 MB of inputs each are being admitted | 7.7 s and 8.2 s |

The cause: `brokerd`'s runtime has one worker thread per core. Hashing, teardown, audit rows and operator requests all kept those threads, and the check of the lease, the deadline and the revocations needed one of them. In the third case the check had not even started: the `session.ready` row, which may wait 5 s, came before it.

**Why one waiting thread is enough in the fourth case.** This is our reading of the runtime, and it fits the stacks Chronos saw. Of tokio's idle workers, one sleeps in the poll for sockets and timers and the others sleep on a condition variable. The worker that polls picks up the refused connection and runs its task itself. If that task then waits for the log without telling the runtime, nobody polls: no timer fires and no socket is read, however many workers there are. `block_in_place` tells the runtime, which gives the worker's place to another thread. An attempt could do this to its own lease.

All cases reproduce on `5b294e4`, also for `not_after` and for a revocation on record.

## Decision

1. **One thread ends sessions** (`enforcer.rs`). Every 250 ms, and at once after a revocation, it looks at every running session: is it revoked or stopped, has a newer attempt taken its fence, has its lease lapsed, has its deadline or time limit passed? If so, it kills the session's processes, and again on every look until they are gone. It sends the signals and does not wait for their effect ([[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]; at first it waited up to 2 s for a session with aggregate limits).
2. **It reads memory only.** It never waits for the audit log, a state file, the gate of ADR-076 or the daemon's session table. The locks it does take are never held while something is written.
3. **It starts on the launching thread**, as soon as the process exists and before the `session.ready` row. It knows of every revocation since before admission.
4. **No thread, no launch.** If the thread cannot be started, the launch is refused ([[I2 Fail-Closed Launch]]).
5. **The verdict stays where it was.** The connection still decides, records and answers how the attempt ended (ADR-076). Only the kill is early. The answer may come later, for example while its row waits for the log.
6. **A process id is not reused under it.** The process that ended is waited for only after the rest of its session was killed and the thread has let go of it. This was true for this thread only: the teardown and a stopping daemon could still signal a number that had been given back. [[ADR-081 Killing Waits for Nothing and Reaping Comes Last]] repairs that.
7. **Slow work leaves the shared threads.** Each control connection has a thread of its own, which carries its start, its hashing, its teardown and its rows. There is no pool that enough of them could fill. The rows of the proxy and the MCP relay are written with `block_in_place`, which hands the worker's other work to another thread. So a locked log or somebody's hashing no longer holds up other sessions' traffic or `daemon.status`, within the limit of 512 such threads (Limits).
8. **Sessions of pinned MCP servers are covered too.** Revoking one by its id now ends it. Before, it was recorded and had no effect.
9. **A daemon that stops** first finishes the rows of sessions that have ended ([[I9 Hash-Chained Audit Outside the Sandbox]]).

ADR-071's promise is not changed.

## Alternatives

| Alternative | Why not |
|---|---|
| More worker threads | It only moves the limit: one more large output and it is late again. |
| Only move the hashing away | The log and the operator requests have the same effect, and so would the next slow call somebody adds. |
| A timer inside the sandbox, or `RLIMIT_CPU` | A renewal has to move the deadline, and the workload could interfere. |
| Widen the promise | The owner excluded it, and a scheduler would have to wait longer for every handover. |

## Limits

- **The kill is on time; the result may be late.** A result still waits for its hashes and its row. A scheduler that waits for the lease and not for the result is not affected.
- **During the launch itself** nothing is enforced until the launcher has returned the process. An attempt whose lease lapses in that time is killed as soon as it returns.
- **A revocation counts once its row is written.** The sessions it ends notice within 250 ms, also while its state file is slow. Until 2026-12-25 they were told only after the file was replaced, which contradicted point 2 ([[ADR-088 In Force from the Row On]]). Its request may still wait up to 5 s for a locked log, and for the rows of attempts that are ending (ADR-076, Limits).
- **A stopped or starved `brokerd`** enforces nothing: a machine with no processor time left, a suspended host, or a killed daemon (ADR-071 and ADR-063 state these).
- **At most 512 rows of the proxy and the relay can wait at once.** `block_in_place` takes its threads from a pool of tokio's that holds 512. With a locked log and about 600 refused connections at once, `daemon.status` took 8 to 9 s; with 450 it took 0.01 s (Chronos, Linux). Leases still end on time, because the enforcing thread is not one of them.
- **The list of revocations and fences in memory grows** with every revocation and every fenced start (`revocation/watch.rs`). An entry is dropped once every session that was open when it was made has ended. So one session that stays open for weeks keeps all entries of those weeks; each is a few short strings.
- **One thread per open control connection.** Only the user who runs `brokerd` can open one.
- **Small files** (approvals, policies) are still read and written on whatever thread needs them.

## Invariants affected

None is weakened. [[I2 Fail-Closed Launch]] gains a case: no enforcement thread, no launch.

## Tests

In `server::agreement_tests::on_time`, on a runtime with two workers that are both blocked on purpose, so the result does not depend on the machine's speed:

- `a_lease_ends_on_time_while_every_worker_is_busy`
- `a_deadline_ends_on_time_while_every_worker_is_busy`
- `a_revocation_on_record_ends_its_attempt_while_every_worker_is_busy`
- `a_lease_ends_on_time_while_operators_wait_for_the_log`
- `a_lease_ends_on_time_while_the_attempts_own_row_waits_for_the_log`
- `requests_are_answered_while_others_wait_for_the_log`
- `a_time_limit_is_neither_cut_short_nor_overrun`
- `a_daemon_ends_after_what_it_still_has_to_record`

Elsewhere:

- `aside::tests::rows_that_wait_for_the_log_hold_up_nothing_else`
- `m15_leases::a_lease_ends_on_time_while_large_outputs_are_hashed`: the real binaries and sandbox, three attempts with 400 MB each and two workers.
- `m17_over::refused_connections_and_a_locked_log_extend_no_lease`: the attempt keeps opening refused connections while the log is locked.
- `m17_over::hashing_the_inputs_of_other_requests_extends_no_lease`: three requests with 1 TB of inputs each (sparse), two workers.
- `m3_mcp::a_revoked_server_session_ends_and_its_agent_goes_on`

**Negative controls.** On `5b294e4` the tests for the lease, the deadline and the revocation fail, late by 2.3 s or more (the tests stop watching about 3 s after the end). The time limit test passes there. On the new code, each of these deliberate breaks is noticed: the thread kills nothing; it skips the lease, the deadlines or the revocations; the guard is set only after the ready row; connections run on the shared threads; rows are written on them directly; a stopping daemon does not wait for rows.

## Relationships

- extends:: [[ADR-071 Expiring Leases for Cross-Host Fencing]]
- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extended by:: [[ADR-080 What Is Left of an Attempt That Is Over]]
- extended by:: [[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]
- extended by:: [[ADR-088 In Force from the Row On]]

## Build log

- 2026-12-24: built in `brokerd`. It covers all five cases of T7.
- 2026-12-24, macOS (arm64) only: 73 test binaries, 717 tests passed, 1 failed, 2 ignored. The failure was a time limit inside `m17_over`: the machine was overloaded, and the test waited only 60 s for three other requests to be hashed. With smaller files and a longer limit all 7 of its tests pass, and all 7 fail on `5b294e4`. Library tests with the microVM feature, three clippy builds and fmt are clean.
- Not run: Linux, KVM, cvc5, CI.
- One deliberate break went unnoticed at first (the guard set after the ready row): on a busy machine the test chose a lease longer than the time the log was locked. The test now accepts only a lease that ends in that time.
- Latency (`m4_latency`, debug build, three runs each in turns with `5b294e4`, on a machine that was also fuzzing): no difference beyond the spread between runs. First byte through the broker, median of the p50: 24.7 → 23.1 ms (splice), 29.9 → 32.2 ms (terminated), 30.0 → 29.5 ms (Nagle upstream). This shows only that nothing got much slower.
- 2026-12-25: the Chronos session tested `0c6b0cf` on Linux. All cases of T7 hold. It found T12 to T15; the repairs are in [[ADR-081 Killing Waits for Nothing and Reaping Comes Last]] and [[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]. Decisions 1, 6 and 7 and the Limits are corrected here.
- 2026-12-25: a revocation waited for its state file after all (T20, found by the Chronos session). Repaired: [[ADR-088 In Force from the Row On]].
