---
title: "ADR-068 Attempt Fencing for Scheduled Workloads"
aliases: ["ADR-068", "Phase 13 fencing", "attempt fencing", "fencing token", "fencing/v1", "superseded"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/execution, topic/lifecycle, milestone/m4]
status: built
confidence: medium
created: 2026-12-21
updated: 2026-12-24
summary: "Roadmap Phase 13. An optional fence (a scheduler's fencing token, 1 to 2^53) on broker.exec/v1 requests. Per workload the broker keeps the highest fence a start consumed: an equal or lower fence, or none once the workload is fenced, is refused superseded; a running attempt with a lower fence is ended and reported cancelled/superseded, and the newer launches only once it is torn down. Fences are held 7 days, and a fenced request's not_after is at most 7 days ahead. Closes the Chronos model's H1 (stale retry after a revocation expires) and H3 (two attempts both run) for schedulers that opt in. Feature fencing/v1. broker doctor reports an unreadable revocation or fence record."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[Chronos Lifecycle Model]]", "[[MOC Decisions]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/fence.rs", "code/crates/brokerd/src/state_file.rs", "code/crates/execspec/src/validate.rs", "code/crates/broker-cli/src/cmd/doctor.rs", "code/tests/conformance/tests/m13_fencing.rs"]
---

# ADR-068 Attempt Fencing for Scheduled Workloads

> A scheduler that gives each lease a fencing token can rely on Sandbox to refuse a stale lease's attempt and to end an older attempt when a newer one starts.

## Status

Built (2026-12-21; merged in PR 15, `dc3f1b5`). Proposed the same day. This is Phase 13 of the Noetform Boundary roadmap. Like Phase 12, it needs nothing from the owner.

## Context

[[ADR-063 Lifecycle Races Found by the Chronos Model]] fixed the races the Chronos model found inside Sandbox. It left two hypotheses as documented limits, because fixing them meant changing the execution contract ([[ADR-050 Execution Contract for Schedulers]]):
- **H1.** A revocation lasts its TTL. A stale lease that retries the revoked attempt after the TTL runs (`revocation-expires-then-stale-retry`, observed in `m8_lifecycle`).
- **H3.** Sandbox does not fence attempts. Two attempts of one workload sent at once both run.

Both are the classic lease problem. A process that believes it holds a lease after the lease moved on still acts. The standard answer is a fencing token: a number that grows with each lease, checked by the resource, which refuses any token lower than one it has seen. The resource here is the broker. It is the one place every attempt on a host must pass through. The scheduler cannot fence on its own: a stale lease's request may already be in flight when the scheduler moves on.

## Decision

### The field

`broker.exec/v1` gains an optional `fence`, an integer from 1 to 2^53, exact in every JSON reader. Schedulers may send it only when the host lists the feature `fencing/v1`. An older broker refuses it as an unknown field, which fails closed. Validation refuses a fence out of range, and refuses a fenced request whose `not_after` is more than 7 days ahead (`invalid_request`). Unfenced requests are unchanged: no new limit, and the same digests and identities.

### The rule

For each `(workspace_id, workload_id)` the broker keeps the highest fence a start has consumed: the *mark*.
- **Admission** refuses `superseded` when the workload has a mark and the request's fence is equal or lower, or absent. `broker exec --plan` reports the same.
- **Start** checks and consumes the fence in one step under a lock, before the session launches. A fence is spent whether or not the launch then succeeds. A retry carries a higher one.
- **Running attempts.** Consuming a fence wakes every running session, as a revocation does. A `broker exec` session whose workload now has a higher mark is ended: state `cancelled`, reason `superseded`, no outputs. An unfenced running attempt is ended too once its workload becomes fenced. The newer start waits, before it launches, until every other `broker exec` session of its workload on this daemon has been torn down (at most 30 s, else `broker_unavailable`; refused `superseded` if a still newer fence is taken meanwhile). The two attempts never run at once.
- **The fence is recorded** on the `session.start` row (the `execution` detail). A superseded attempt's `session.stop` row carries the `superseded` reason.

`superseded` is a new failure reason in the `cancelled` class: the attempt did not finish, and it is not the workload's fault.

### How long a fence is held

A mark is kept for 7 days after the start that consumed it. A fenced request may not start later than 7 days after it is admitted. The broker cannot see when a scheduler issued a request, so the guarantee rests on a scheduler contract: **issue each fenced request at most 7 days before its `not_after`.** Then any request with a lower fence was issued before the newer one, and it has expired before the mark is dropped. The broker enforces the part it can see, `not_after ≤ admission + 7 days`.

The record holds marks for at most 65,536 workloads. A start that would add another is refused `broker_unavailable`, so the record never grows without bound.

### Storage and failure

The record is `fences.json` in the broker's state directory, outside every sandbox (I5). Like `session-revocations.json` it is read only when it is a private regular file of the user. Both now share one small reader and writer (`state_file.rs`). If the record is unreadable, every fenced or unfenced `broker exec` start is refused, and every running `broker exec` attempt ends: fail closed.

`broker doctor` now reports both records: the revocations in force, the fences held, or `UNREADABLE, every broker exec is refused`. This closes the 2026-12-20 open question that doctor did not report an unreadable revocation record.

## Honest limits

- **Opt-in.** A scheduler that sends no `fence` keeps today's behaviour, H1 and H3 included.
- **Per host.** Marks are kept by one broker. A scheduler that may send one workload to two hosts must fence across hosts itself. [[ADR-071 Expiring Leases for Cross-Host Fencing]] gives it the means: expiring leases the host enforces.
- **Exclusion is per daemon.** The newer attempt waits for the older one's teardown on the same broker daemon. An attempt left running by a daemon that crashed is swept at the next daemon's start (ADR-063), before anything launches.
- **The horizon is a contract.** A scheduler that issues a fenced request more than 7 days before its `not_after` can see a stale request outlive its mark.
- **The model.** The Chronos lifecycle model (Chronos ADR-0055) still awaits its owner's acceptance, and its predictions do not include fences. `m8_lifecycle` still agrees with them because its scenarios send no fence. A fenced configuration for the model is a question for its owner.
- **Scope.** This limits which attempt runs. It does not limit what a running attempt may do with the authority its request grants ([[Threat Model Non-Goals]]).

## Alternatives considered

| Alternative | Why not |
|---|---|
| Leave fencing to schedulers (ADR-063's position) | A scheduler cannot recall a request already in flight. Only the resource that runs attempts can refuse a stale one. |
| Make revocations permanent | Revocations would grow without bound, and an operator's revocation would mean "never again" for a workload id. |
| Fence on `attempt_id` order | Attempt ids are opaque strings, often random. Schedulers already have lease numbers. |
| Launch the newer attempt at once, ending the older one alongside | The first design. Linux CI showed it unsafe: the older session's teardown removed the read-only placeholders it had made in the shared workspace while the newer sandbox was binding them, so the newer launch failed (`launch_refused`). Waiting for teardown removes both that race and the overlap. The older attempt is killed with SIGKILL, so the wait is bounded by its teardown, not a grace period. |
| Refuse unfenced starts only when they arrive with a fence lower than the mark | An unfenced start would then bypass fencing for a fenced workload. |

## Consequences

- ComputeMesh, CodeProof or any scheduler can close H1 and H3 by sending its lease number. Nothing changes for a scheduler that does not.
- The `exec_request` parser changed, so its fuzz hours restart. No coverage rationale is claimed.
- The execution contract has one more optional field and one more failure reason. Its README documents both.

## Invariants affected

- **I2** (upheld): an unreadable record refuses every launch.
- **I5** (upheld): the record lives in the state directory, outside every writable mount.
- **I8:** no flag skips fencing. It applies to every request that carries a fence and to every start of a fenced workload.
- **I9** (upheld): the fence is on the start row, and `superseded` is on the stop row.

None is weakened. The change only narrows: it refuses starts and ends attempts, and never admits anything that was refused before.

## Tests

- `brokerd::fence::tests::{only_a_higher_fence_starts_and_it_supersedes_the_running_one, a_fence_is_held_for_the_horizon_then_dropped, an_unreadable_record_fails_closed}`.
- `brokerd::exec::tests::{admission_refuses_a_superseded_attempt, a_revocation_on_record_before_the_result_decides_it}` (the latter now also covers `superseded`).
- `execspec::tests::fences_are_bounded`.
- `m13_fencing::{a_newer_fence_supersedes_the_running_attempt_and_refuses_stale_ones, a_stale_retry_after_its_revocation_expires_is_refused, doctor_reports_unreadable_lifecycle_records, capabilities_advertise_fencing}`.
- The `exec_request` fuzz target asserts that a valid fence is in range and within the horizon.

## Relationships

- decided-by:: Noetform Boundary roadmap Phase 13
- extends:: [[ADR-050 Execution Contract for Schedulers]]
- resolves:: [[ADR-063 Lifecycle Races Found by the Chronos Model]] (H1 and H3, for fenced workloads)

## Build log

- 2026-12-21: built on branch `phase13-fencing`.
  - **Code:** `brokerd::fence`, `brokerd::state_file` (shared with `revocation`), `execspec` (`fence`, `bounds::{MAX_FENCE, FENCE_HORIZON_SECS}`, `FailureReason::Superseded`, `features::FENCING`), and admission, start and the session loop in `brokerd`. Also `broker doctor`.
  - **CI fix (Linux):** the first push launched the newer attempt alongside the older one's teardown, and on Ubuntu 22.04/24.04 the newer launch failed ("sandbox did not report readiness"): the older session's teardown removed placeholders in the shared workspace that the newer sandbox was binding. The newer start now waits for the older session's teardown (`brokerd::fence::slots`), and `m13_fencing` asserts the older attempt's last heartbeat is no later than the newer one's first.
  - **Also:** `settle`, `Ending` and `result` moved to `brokerd/src/exec/ending.rs` so `exec.rs` stays under 500 lines.
  - **Local results (macOS 26):** full workspace suite (80 test binaries) passes, clippy clean; `m13_fencing` 4/4; `m8_lifecycle` 8/8 unchanged; `exec_request` fuzz smoke clean (6,726,281 runs in 61 s).
- 2026-12-21: merged (PR 15, `dc3f1b5`) after CI passed on Ubuntu 22.04/24.04 and macOS 15/26. Status `built`. The placeholder race it exposed was fixed in [[ADR-069 Shared Placeholders for Concurrent Sessions]] (PR 16).
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: a newer attempt that takes the fence while the older one ends supersedes it, or finds its result on record; nothing falls between.
- 2026-12-24: a new attempt also waits for the pinned MCP servers of the older one, and they are killed with it ([[ADR-080 What Is Left of an Attempt That Is Over]]).
