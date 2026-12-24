---
title: "ADR-077 Revoking Stops Work the Log Cannot Record"
aliases: ["ADR-077", "T5", "unrecorded revocation", "stop without a row"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/lifecycle, invariant/i9]
status: built
confidence: medium
created: 2026-12-24
updated: 2026-12-24
summary: "When the audit log cannot be written, broker revoke used to be refused and the attempt ran on. The owner decided (T5, option B) that the attempts in scope are stopped all the same. The command still fails and says that nothing is revoked and that later starts are not refused, and the stopped attempt is reported cancelled, not revoked. This is one stated exception to I9: ending work may take effect without its row, because it only takes authority away."
related: ["[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/revocation.rs", "code/crates/brokerd/src/revocation/watch.rs", "code/crates/brokerd/src/exec/ending.rs", "code/crates/brokerd/src/server.rs", "code/crates/brokerd/src/server/agreement_tests/unrecorded.rs"]
---

# ADR-077 Revoking Stops Work the Log Cannot Record

> If a revocation cannot be recorded, nothing is revoked, but what runs in its scope is stopped.

## Status

Accepted by the owner and built (2026-12-24).

## Context

[[I9 Hash-Chained Audit Outside the Sandbox]] says that a decision is on the audit log before it takes effect, and that a failed write turns the decision into a deny. For a revocation that had a strange result: on a full disk or a locked log, `broker revoke` was refused and the attempt it named ran on to its end (T5 in [[ADR-076 The Audit Record Decides What Is Revoked]]). "Recorded first" and "always stoppable" cannot both hold while the log cannot be written.

## Decision

When the `session.revoked` row cannot be written:

1. **What runs in the scope is stopped:** attempts and sessions on this host that are starting, running or ending.
2. **The command fails**, with a message that nothing is revoked, that later starts are not refused, and that what runs is being stopped.
3. **The result says what happened.** A stopped attempt is `cancelled` with reason `cancelled` ("stopped by a revocation that could not be recorded"), never `revoked` and never `succeeded`. It has no outputs.
4. **Nothing is remembered.** No state file is written. The same attempt can start again, as the message says. An operator who needs that refused must repair the log and revoke again.

## The exception to I9

I9 is weakened in one point: ending work may take effect without a row that says who asked for it. It was the owner's choice, for these reasons:

- It only takes authority away. No request, credential, launch or approval is allowed without its row.
- Nothing false is claimed. The log has no revocation, and neither the command nor the result says there was one.
- The end itself still belongs on the log as `session.stop`. For an attempt it has the state and message above; for an agent session (`broker run`) it has `ended` with the same words. If that row fails as well, the result has no evidence digest and says so (ADR-076). In both cases `brokerd` writes a line to its own log.

What is lost: the audit log does not name the person who asked. An auditor finds a `cancelled` stop with that message, or a session with no stop at all.

Everything else in I9 stands. In particular, revocations that are recorded still have their row first.

## Alternatives

| Alternative | Why not |
|---|---|
| Keep refusing (A) | Work that an operator wants ended runs on while the disk is full. |
| Revoke now, record later (C) | It claims a revocation that is not on record, reverses the order of I9, and the same full disk may refuse the marker. |
| End everything when the log cannot be written (D) | One held lock would end all work on the host. |

## Limits

- `broker capability revoke` is unchanged: if its row cannot be written, it is refused and changes nothing.
- A revocation that fails for another reason (an invalid scope, or a revocation file that cannot be read) stops nothing. While that file cannot be read, no attempt can start or succeed.
- A log that is only locked makes the command wait up to its 5 s limit before it stops anything.
- Only this host's sessions are stopped, as with every revocation.

## Invariants affected

- Weakens [[I9 Hash-Chained Audit Outside the Sandbox]] in the one point above.

## Tests

- `server::agreement_tests::unrecorded::a_revocation_that_cannot_be_recorded_stops_what_runs`: the attempt in scope ends `cancelled`; another attempt goes on to succeed; no `session.revoked` row exists; the same attempt can start again.
- `server::agreement_tests::unrecorded::a_revocation_that_cannot_be_recorded_decides_an_attempt_that_is_ending`: the same for an attempt that had already exited, with the stop row failing too.

- `…::a_revocation_that_cannot_be_recorded_stops_an_agent_session`: a `broker run` session, by its id, with the reason on its row.
- `…::a_revocation_refused_for_an_unreadable_file_ends_no_session`: a revocation refused for another reason tells no session to look.

## Relationships

- decided-by:: the owner, 2026-12-24
- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extends:: [[ADR-061 Console Interfaces for IntelligenceOS]]

## Build log

- 2026-12-24: built with the tests above. Negative controls: with `Watch::stopped` always false, both tests fail; with the last look not asking for it, the second fails. The full suite is in ADR-076's log. The second review of ADR-076 found that a revocation refused for an unreadable file ended every session on the host, against the Limits above; fixed the same day. No person has reviewed this.
