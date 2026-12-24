---
title: "ADR-071 Expiring Leases for Cross-Host Fencing"
aliases: ["ADR-071", "Phase 15", "leases/v1", "lease_expired", "broker renew", "cross-host fencing"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/execution, topic/lifecycle, milestone/m4]
status: built
confidence: medium
created: 2026-12-21
updated: 2026-12-24
summary: "Roadmap Phase 15. Keeps per-host exclusion (fences, ADR-068) apart from cluster-wide authority (the scheduler's). A fenced broker.exec/v1 request may carry lease_expires_at (at most 300 s ahead, not after not_after); the scheduler renews it with broker renew while it can reach the host; the broker ends the attempt when the lease lapses (expired/lease_expired, no outputs), checked on the wall clock four times a second. A scheduler that reassigns a workload only after the old lease plus its clock-skew bound plus teardown has passed has at most one attempt running across hosts. External effects must still check fences themselves. Feature leases/v1."
related: ["[[ADR-068 Attempt Fencing for Scheduled Workloads]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/lease.rs", "code/crates/brokerd/src/server.rs", "code/crates/brokerd/src/server/operator.rs", "code/crates/brokerd/src/exec/ending.rs", "code/crates/execspec/src/validate.rs", "code/crates/broker-cli/src/cmd/console.rs", "code/tests/conformance/tests/m15_leases.rs"]
---

# ADR-071 Expiring Leases for Cross-Host Fencing

> Fences keep one attempt per workload on one host. A lease lets a scheduler keep one attempt per workload across hosts, as long as it follows one rule about time.

## Status

Built (2026-12-23; merged in PR 18, `d8ec041`): the Sandbox side. Proposed 2026-12-21. Phase 15 of the roadmap. The ComputeMesh and Chronos sides are separate draft PRs in those repositories. Neither has been accepted by its owner.

## Context

[[ADR-068 Attempt Fencing for Scheduled Workloads]] lists its limit plainly: marks are kept by one broker, so "a scheduler that may send one workload to two hosts must fence across hosts itself". ComputeMesh is such a scheduler. Its failure notes say that in a half-open partition "the same task can be running on two machines": the coordinator evicts the worker after 15 s and requeues the task, while the worker keeps the task running until it notices, after 20 s, that it has lost the coordinator.

The owner's directive for Phase 15 asks for a contract that keeps **per-host exclusion** apart from **cluster-wide authority**, and says that external effects must check fences themselves.

Only the scheduler knows which host holds a workload. A broker on a partitioned host cannot learn that the workload moved. What a broker can do is stop on time: if the scheduler's authority over an attempt is a lease with an expiry, the host that runs the attempt can end it when the lease lapses, whether or not the scheduler can still reach it.

## Decision

### The field and the renewal

- `broker.exec/v1` gains an optional `lease_expires_at` (unix seconds). It is allowed only with `fence`, must be after now, at most 300 s ahead, and not after `not_after`. A request that breaks this is refused (`invalid_request` without a fence, `expired` otherwise). The feature is `leases/v1`. An older broker refuses the unknown field, which fails closed.
- `broker renew --workspace W --workload L --fence F --ttl SECS` (RPC `exec.renew`) sets the lease to now + `SECS` (1 to 300). A renewal never shortens a lease. It is refused unless the attempt holding fence `F` is running on this daemon and its lease has not lapsed, and the lease may not run past the request's `not_after`. Every renewal is audited as `lease.renewed`, attributed to the session (I9).

### Enforcement

- The attempt takes its lease before anything of it is launched, so a renewal is not refused for an attempt that is already running. A start that fails gives the lease up.
- The session loop checks the lease against the wall clock every 250 ms. When it has lapsed, the attempt is killed and reported `expired` with the new reason `lease_expired` (`cancelled` failure class, no outputs, exit code 124).
- The wall clock is used, not a monotonic timer, so a host that was suspended past the lease ends the attempt as soon as the daemon runs again.
- A lapsed lease is never revived. An attempt whose lease lapsed before its result was written is not reported `succeeded`, as for revocations in ADR-063.
- Leases are kept in the daemon's memory. A daemon that dies takes its attempts with it (Linux `--die-with-parent`), and the next daemon sweeps what is left before anything launches (ADR-063, ADR-070).

### The split of responsibility

| | Who | What it guarantees |
|---|---|---|
| Per-host exclusion | Broker | At most one attempt per workload on this host (fences, ADR-068). |
| Lease enforcement | Broker | No process of a leased attempt runs on this host after `lease_expires_at` plus kill latency (250 ms tick, then teardown), by this host's clock. |
| Cluster-wide authority | Scheduler | Which host holds the workload. **Rule:** hand it to another host only after the old lease's `lease_expires_at`, plus the scheduler's bound on clock skew to the host, plus teardown time, has passed. |
| External effects | The system receiving them | Refuse an effect carrying a stale fence. A lease bounds when an attempt runs, not what it already sent. |

Under the rule, at most one attempt of a workload runs across hosts. The broker cannot check the rule. It only ends its own attempt on time.

## Honest limits

- **Clocks.** The guarantee is in the host's wall-clock time. A scheduler that underestimates clock skew can overlap two attempts. A host whose clock jumps backwards extends its attempts by the jump.
- **Kill latency.** Up to 250 ms to notice, then teardown. On Linux teardown kills the sandbox's process namespace. On macOS it kills the session's processes by profile (ADR-049).
- **Suspended hosts.** A resumed host's workload processes and its daemon wake together. The workload may run until the daemon's next tick, at most 250 ms after the daemon is scheduled.
- **Effects in flight.** A request the attempt sent before its lease lapsed may still land afterwards. Only the receiving system can refuse it by fence.
- **Opt-in.** Without `lease_expires_at`, a fenced attempt behaves exactly as in ADR-068.
- **Scope.** This limits when an attempt runs. It does not limit what a running attempt may do with the authority its request grants ([[Threat Model Non-Goals]]).
- **Not modelled yet.** The Chronos lifecycle model (Chronos ADR-0055) does not include fences or leases. A two-host extension is proposed to its owner as a separate draft PR, and it is modelled behaviour only.

## Alternatives considered

| Alternative | Why not |
|---|---|
| A cluster-wide fence store shared by brokers | It would make every broker depend on a coordination service, which is what a partition takes away. The scheduler already is the authority, with its own durable store. |
| Tie the attempt to the scheduler's connection (end it when the `broker exec` CLI goes away) | Already true, and kept. It does not cover a worker that is frozen or suspended, or one whose kill is delayed. A lease ends the attempt even when the scheduler's process on the host cannot act. |
| Leases without fences | A lease names no attempt. With the fence, a renewal from a stale lease cannot extend a newer attempt, and per-host exclusion still holds. |
| Longer leases (minutes to hours) | The bound on overlap after a partition is the lease length. 300 s caps it. Schedulers renew far more often. |
| Stamping the fence on egress requests | Useful for some upstreams, but it is a new L7 surface and upstreams would have to opt in. Left as a possible later step. Effects must check fences from a source they trust, such as the scheduler's commit protocol. |

## Consequences

- ComputeMesh can bound its half-open-partition overlap by giving each assignment a lease shorter than its eviction delay and renewing it on heartbeats. That is a ComputeMesh change, proposed as a draft PR.
- The `exec_request` parser changed again, so its fuzz hours restart. No coverage rationale is claimed. A 61 s smoke ran clean (7,387,436 runs).
- The execution contract has one more optional field, one more failure reason, one more audit event kind and one more CLI command. The contract README documents them under "Leases across hosts".

## Invariants affected

- **I2** (upheld): nothing launches that did not before. A lease only ends attempts.
- **I8:** no flag skips the lease check. It applies to every request that carries `lease_expires_at`.
- **I9** (upheld): every renewal is a `lease.renewed` row, and `lease_expired` is on the stop row.

None is weakened. The change only narrows.

## Tests

- `execspec::tests::leases_are_bounded`.
- `brokerd::lease::tests::{a_lease_lapses_at_its_expiry_unless_renewed, renewal_is_refused_for_a_stale_fence_a_lapsed_lease_or_past_not_after, an_attempt_without_its_lease_counts_as_lapsed}`.
- `brokerd::lease::start_tests::{a_lease_is_renewable_before_the_workload_can_run, a_failed_launch_leaves_no_lease}`: a backend renews from inside its own launch, so the outcome does not depend on timing.
- `brokerd::exec::tests::a_revocation_on_record_before_the_result_decides_it`, which now also covers `lease_expired` and keeps `not_after` as `deadline`.
- `m15_leases::{an_unrenewed_lease_ends_the_attempt, renewals_keep_the_attempt_running_and_only_its_fence_renews}`, end to end: an unrenewed lease ends the attempt and the workload stops beating; renewals keep it running past its first expiry; stale, unstarted, zero and over-300 s renewals are refused; a lapsed lease is not revived; renewals are on the event stream.
- The `exec_request` fuzz target asserts that a valid lease has a fence, is at most 300 s ahead and is not after `not_after`.

### Negative controls

| Mutation | Test that fails |
|---|---|
| The session loop never checks the lease | `m15_leases::an_unrenewed_lease_ends_the_attempt` ("the attempt did not end within 30s"), run on macOS 2026-12-21 |
| `renew` ignores the fence | `brokerd::lease::tests::renewal_is_refused_for_a_stale_fence_a_lapsed_lease_or_past_not_after` |
| A lapsed lease can be renewed | the same test, "a lapsed lease is not revived" |
| The lease is registered only after the launch (the order until 2026-12-23) | `lease::start_tests::a_lease_is_renewable_before_the_workload_can_run`; with 1.5 s added after the launch, also `m15_leases::renewals_keep_the_attempt_running_and_only_its_fence_renews`, with the message CI gave |
| A failed launch keeps its lease | `lease::start_tests::a_failed_launch_leaves_no_lease` |

## Relationships

- decided-by:: owner directive, Phase 15 (2026-12-21)
- extends:: [[ADR-068 Attempt Fencing for Scheduled Workloads]]
- extends:: [[ADR-050 Execution Contract for Schedulers]]

## Build log

- 2026-12-21: built on branch `phase15-leases`, stacked on PR 17.
  - **Code:** `brokerd::lease` (lease table, `Held`, `exec.renew`), the session loop's lease tick in `brokerd::server`, operator RPCs moved to `brokerd::server::operator` so `server.rs` stays under 500 lines, `Ending::lease_lapsed` and `lease_expired` in `brokerd::exec::ending`, `execspec` (`lease_expires_at`, `bounds::MAX_LEASE_SECS`, `FailureReason::LeaseExpired`, `features::LEASES`), `audit::EventKind::LeaseRenewed`, and `broker renew`.
  - **Local results (macOS 26):** full workspace suite passes (81 test binaries), clippy clean, fmt clean; `m15_leases` 2/2, `m13_fencing` 4/4, `m8_lifecycle` 8/8; `exec_request` fuzz smoke clean (7,387,436 runs in 61 s).
- 2026-12-23: merged (PR 18, `d8ec041`) after CI passed on Linux and macOS. Status `built` for the Sandbox side only.
- 2026-12-23: fix, a renewal could be refused for an attempt that was running. The lease was registered only after the launch had returned, `session.ready` was on record and the client had been answered; the workload was already running by then. A renewal in that gap got "no running attempt of that workload holds a lease". It failed closed (nothing ran longer than its lease), but a scheduler could take a live attempt for a lost one. `Daemon::start_inner` now takes the lease before the launch. Found by `m15_leases` on Ubuntu 22.04 on `main`, twice ([51369693107](https://github.com/Marioiubas/sandbox/actions/runs/51369693107), [51369864757](https://github.com/Marioiubas/sandbox/actions/runs/51369864757)).
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: a renewal used to extend the lease before its row, so one that reported an error had extended it. The row now comes first.
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: an attempt whose lease lapsed while it waited for the one it supersedes is not launched (`refused`/`lease_expired`).
- 2026-12-24: the end of a lease could be seconds late when `brokerd` was hashing outputs or waiting for its log. [[ADR-078 Ends Do Not Wait for Other Work]] keeps the promise above; its wording is unchanged. Tests: `server::agreement_tests::on_time`, `m15_leases::a_lease_ends_on_time_while_large_outputs_are_hashed`.
- 2026-12-24: "no process of a leased attempt" now includes the pinned MCP servers that work for it. Before, a tool call could go on for 20 s after the lease ([[ADR-080 What Is Left of an Attempt That Is Over]]).
