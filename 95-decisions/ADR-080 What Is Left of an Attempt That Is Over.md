---
title: "ADR-080 What Is Left of an Attempt That Is Over"
aliases: ["ADR-080", "T9", "T10", "T11", "MCP drain window"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, topic/fencing, topic/mcp, topic/approvals]
status: built
confidence: medium
created: 2026-12-24
updated: 2026-12-25
summary: "A revocation, the end of a lease, a higher fence, a deadline or a cancelled caller now ends the pinned MCP servers that work for an attempt at once; only a normal end leaves a running call its 20 s, and no longer than the attempt's own authority. The next attempt of the workload starts only when they are gone. An attempt that is revoked, superseded, past its lease or past its deadline is granted no approval."
related: ["[[ADR-038 MCP Server Sessions Share Agent Labels]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[ADR-068 Attempt Fencing for Scheduled Workloads]]", "[[ADR-037 Step-Up Approvals as Built]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[MCP Guard]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/enforcer.rs", "code/crates/brokerd/src/mcp/mod.rs", "code/crates/brokerd/src/session/mcp_launch.rs", "code/crates/brokerd/src/approvals.rs", "code/crates/brokerd/src/fence.rs", "code/crates/brokerd/src/revocation/watch.rs", "code/crates/brokerd/src/server/agreement_tests/over.rs", "code/tests/conformance/tests/m17_over.rs"]
---

# ADR-080 What Is Left of an Attempt That Is Over

> When an attempt loses its authority, nothing goes on working for it, and nothing more is granted to it.

## Status

Built; merged with PR 27 (`4ede5de`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The Chronos session found three things that outlived an attempt. All reproduce on `5b294e4`.

- **T9.** A tool call to a pinned MCP server went on for up to 20 s after its attempt was revoked, lost its lease or was superseded. It kept writing to the server's writable directory while the next attempt was already running. The relay waits up to 20 s for outstanding calls, and [[ADR-038 MCP Server Sessions Share Agent Labels]] point 7 allowed that. [[ADR-071 Expiring Leases for Cross-Host Fencing]] says that no process of a leased attempt runs on. Both could not be true.
- **T10.** `broker approve` granted an approval to an attempt whose revocation had expired in the meantime, although ADR-076 point 3 says that the revocation still counts for it. A superseded attempt, and one past its lease, were granted approvals as well.
- **T11.** A caller that died during the start left a session that never ended. This was the fault that [PR 26](https://github.com/Marioiubas/sandbox/pull/26) repaired after `5b294e4`: the test for T11 fails on `5b294e4` and passes on PR 26.

## Decision

1. **What ends an attempt ends its MCP servers.** A server's session is tied to the agent session it serves. The thread of [[ADR-078 Ends Do Not Wait for Other Work]] kills the server in the same look in which it kills the agent, for a revocation, a stop that could not be recorded, the end of the lease and a higher fence.
2. **So do a deadline, a time limit, a cancellation and a caller that is gone.** The owner's rule is that only a normal end keeps the window, and these are not normal ends. Nor is an attempt that is refused after its process has started, because its `session.ready` row could not be written ([[ADR-088 In Force from the Row On]]).
3. **A normal end keeps the 20 s, and no more authority than the attempt had.** A call may finish after the agent's process has ended by itself. A revocation, the time the lease would have lapsed, a higher fence or `not_after` still ends it in that window. A lease that was given back counts until the time it was last extended to. The window ends after 20 s whatever the server does ([[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]; until then a server that did not read its input could prolong it).
4. **The next attempt waits for the servers too.** A server holds its workload's slot (ADR-068) from before it starts until it is torn down. An attempt with a higher fence launches only when the older attempt and its servers are gone. A server is not started for an attempt that is already over.
5. **An attempt that is over is granted no approval.** `broker approve` asks the enforcement thread's own question: was the attempt revoked since before its admission, stopped, superseded, or is it past its lease or its deadline? This also decides the open question for superseded attempts and lapsed leases: **refused**. A grant could only widen what an attempt may do that must do nothing any more. The same holds for a call held in the session of an MCP server that works for such an attempt.
6. **The server's `session.stop` row says why** it was ended (`ended`), when it was ended this way.

## Alternatives

| Alternative | Why not |
|---|---|
| A shorter window after a revocation | Any window is time in which two attempts work at once. |
| Let the relay end the server when the agent's connection closes | It runs on the shared threads that ADR-078 found late, and it cannot see a revocation in the window after a normal end. |
| Count a superseded attempt's approval as harmless, because it is about to be killed | The grant would be on record for an attempt that has no authority, and it would depend on timing whether it was used. |

## Limits

- **A call that is cut short may leave half its work.** The server is killed, as the agent is. What it already sent or wrote stays.
- **The next attempt may wait longer to start**, for the teardown of the servers, up to the 30 s of ADR-068. After that it is refused.
- **An approval granted just before the end** is on record. It is of no use afterwards. If the lease lapses while the approval's row is being written, the row stands as well.
- **A time limit** (`limits.wall_secs`) counts the attempt's process, not the window after a normal end. `not_after` counts for both.
- **Sessions of `broker run`** have no fence or lease. A revocation or a caller that is gone ends their servers as above.
- **An untested check:** that a server is not started for an attempt that is already over. The slot and the enforcement thread would end it at its first look anyway.

## Invariants affected

None is weakened. [[ADR-038 MCP Server Sessions Share Agent Labels]] point 7 is narrowed, and ADR-071's promise now holds for MCP servers too.

## Tests

`m17_over` runs the real binaries and sandbox, with a server that works for 30 s and writes ten times a second:

- `a_revocation_ends_the_attempts_mcp_call`
- `the_end_of_a_lease_ends_the_attempts_mcp_call`
- `a_higher_fence_ends_the_attempts_mcp_call_before_the_next_one_runs`
- `a_caller_that_dies_ends_the_attempts_mcp_call`
- `after_a_normal_end_a_call_goes_on_until_the_attempt_loses_its_authority`

`server::agreement_tests::over`, with the order forced:

- `an_attempt_that_is_not_over_can_be_granted_an_approval`
- `no_approval_is_granted_after_a_revocation_that_has_expired`
- `no_approval_is_granted_to_a_superseded_attempt`
- `no_approval_is_granted_after_the_lease`
- `a_session_whose_caller_died_while_its_row_waited_ends` (T11)

**Negative controls.** On `5b294e4` all `m17_over` tests fail, and all of `over` except the first. Each of these deliberate breaks is noticed: the server ignores the session it serves; a newer attempt does not wait for servers; a dead caller ends no server; a renewal is forgotten once the lease is given back; a fence is not noted; `broker approve` does not ask the thread.

## Relationships

- narrows:: [[ADR-038 MCP Server Sessions Share Agent Labels]]
- extends:: [[ADR-071 Expiring Leases for Cross-Host Fencing]]
- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extends:: [[ADR-078 Ends Do Not Wait for Other Work]]
- extended by:: [[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]
- extended by:: [[ADR-088 In Force from the Row On]]

## Build log

- 2026-12-24: built in `brokerd`.
- 2026-12-24, macOS (arm64) only: 73 test binaries, 717 tests passed, 1 failed, 2 ignored. The failure was a time limit inside `m17_over`: the machine was overloaded, and the test waited only 60 s for three other requests to be hashed. With smaller files and a longer limit all 7 of its tests pass, and all 7 fail on `5b294e4`. Library tests with the microVM feature, three clippy builds and fmt are clean.
- Not run: Linux, KVM, cvc5, CI.
- A break that went unnoticed led to a stronger test, and that test found a fault in this repair: a renewal less than 250 ms before a normal end was forgotten, so a call was cut off at the old time (too early, never too late). Fixed.
- 2026-12-25: the MCP server of an attempt that was refused after its start got the 20 s of a normal end (T19, found by the Chronos session). Repaired: [[ADR-088 In Force from the Row On]].
