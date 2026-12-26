---
title: "Chronos Lifecycle Model"
aliases: ["Phase 8 lifecycle model", "Chronos reliability laboratory", "lifecycle fault injection", "m8_lifecycle"]
type: eval
section: build
tags: [sandbox/build, eval, topic/lifecycle, topic/evaluation, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-26
summary: "Roadmap Phase 8. The Chronos lifecycle model covers sessions, approvals, revocation, deadlines, cancellation, daemon crashes and restarts, and stale scheduler leases. It was read from Sandbox ee6ab8b and explored exhaustively in small scope. At the pin it found five races: an orphan after a daemon crash, an orphan beside the next attempt, success after revocation, a grant after revocation, and a grant row without a grant. ADR-063 fixes all five. m8_lifecycle replays 8 of the model's scenarios against the real system with real signals and compares the outcomes with the model's predictions. A second model covers leases, fences and capabilities; code/tests/chronos-authority kills and holds up the real daemon at the steps that model names. The predictions are modeled behavior; simulation alone does not show the boundary holds."
related: ["[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[L1 Conformance Suite]]", "[[Evaluation Harness]]", "[[Open Questions and Unverified Claims]]", "[[MOC Build]]"]
sources: []
code: ["code/tests/conformance/tests/m8_lifecycle.rs", "code/tests/conformance/chronos/", "code/tests/chronos-authority/", "code/crates/brokerd/src/leftovers.rs"]
---

# Chronos Lifecycle Model

> A model of Sandbox's session lifecycle, its counterexamples turned into regression tests, and its predictions checked against real fault injection.

## What is modelled

Chronos is the owner's own deterministic-simulation project. The model lives there, in `rust/src/sandbox/` on the branch `proposed/sandbox-lifecycle-model`. It is Chronos ADR-0055, **proposed**, in draft pull request Marioiubas/chronos#3. It is std-only Rust, it opens no sockets, and it states that it is "modeled behavior".

The model was read from Sandbox at `ee6ab8b`:

| Part | What it covers |
|---|---|
| Attempt | start, retry (a stale lease), admission, launch, the loop's revocation check, exit, the result, stop (SIGTERM), the deadline |
| Revocation | by attempt, workload or session (ADR-061), with a TTL that lapses at ticks |
| Approval | ask, grant (row, then grant), deny, as ADR-057 and `approvals.rs` do them |
| Failure | daemon crash, daemon and CLI crash together, restart |
| Platform | Linux, where the sandbox dies with its parent, and macOS, where Seatbelt processes survive |

The exploration is exhaustive and breadth first. It covers every interleaving in which at most three of five actors each act once: revoker, stale lease, crash, approver and canceller. That is 26 budgets. The first violation found is therefore the shortest one. Each counterexample replays under the default budget, and is saved as a fixture.

## Properties and findings

The invariants should hold. The hypotheses are known limits, expected to fail, and are documented in ADR-063.

| Property | Kind | At `ee6ab8b` | With ADR-063 |
|---|---|---|---|
| L2 no success after a revocation | invariant | fails (both) | holds |
| L3 nothing runs after its result | invariant | fails (macOS) | holds |
| L4 no orphan beside a session | invariant | fails (macOS) | holds |
| A1 no grant after a revocation | invariant | fails (both) | holds |
| A2 every grant row has its grant | invariant | fails (both) | holds |
| A3 a deny is final | invariant | holds | holds |
| H1 a revoked attempt never runs again | hypothesis | fails | fails: revocations expire |
| H2 a launch under revocation is caught before it starts | hypothesis | fails | fails: the loop's first check ends it |
| H3 one attempt at a time | hypothesis | fails | fails: fencing is the scheduler's job |

An ablation run removes one fix at a time. Every fix is needed on macOS. On Linux the two sweeps are not needed in the model, because the parent-death signal already ends the sandbox. The model does not cover a daemon killed during a launch, where the start sweep is needed there too ([[ADR-063 Lifecycle Races Found by the Chronos Model]], Implementation notes).

## Counterexamples as regression tests

Every invariant counterexample became a test that fails without its fix. The table is in [[ADR-063 Lifecycle Races Found by the Chronos Model]] under Validation. The unit tests are deterministic. The A2 test, for example, uses a test-only hook between the row and the grant, rather than relying on timing.

## Simulated vs real

The comparison is in `code/tests/conformance/tests/m8_lifecycle.rs`.

The model marks a scenario replayable when its external events can be ordered on a real machine. The replayable predictions are copied unchanged into `code/tests/conformance/chronos/`, with their Chronos revision recorded. The harness turns each event into a real action:

- `broker exec` with a heartbeat workload;
- `broker revoke --ttl`;
- SIGTERM to the CLI;
- SIGKILL to brokerd, or to brokerd and the CLI together;
- a 5 s tick.

It then compares three things with the prediction:

- each attempt's outcome;
- whether any heartbeat kept moving after its result;
- how many heartbeats were live (at most the predicted number, because sampling can miss an overlap but never invent one).

| Scenario | Model (`macos-fixed`) | Real, macOS 26, fixed | Model (`macos-pin`) | Real, macOS 26, `ee6ab8b` |
|---|---|---|---|---|
| daemon-crash-while-running | broker_unavailable; none run on | agrees | runs on after result | agrees: ran on, CLI said "the session was stopped" |
| daemon-crash-restart-next-attempt | 1 live at end | agrees | 2 live | agrees: 2 live |
| daemon-and-cli-crash-then-next-attempt | 1 live at end | agrees | 2 live | agrees: 2 live |
| revoke-attempt-while-running | cancelled/revoked, refused/revoked, succeeded | agrees | same | agrees |
| revoke-workload-before-start | refused/revoked | agrees | same | agrees |
| revocation-expires-then-stale-retry | cancelled/revoked, then succeeded (H1) | agrees | same | agrees |
| stop-running-attempt | cancelled | agrees | same | agrees |
| deadline-while-running | expired | agrees | same | agrees |

L2, A1 and A2 are races inside the daemon. A process-level harness cannot order them reliably, so they are covered by deterministic unit tests, not by this comparison.

## Leases, fences and revocations: a second harness

A second Chronos model covers what the first leaves out: leases and their renewal, fences, capabilities, and a daemon whose log or state files are slow or cannot be written. It found T1 to T21. PR 27 repaired T1 to T18, and PR 33 T19 to T21. Both are merged.

`m8_lifecycle` places its events from outside, so it cannot hit a moment inside the daemon. `code/tests/chronos-authority/` can. A small library is loaded into the real `brokerd`. It recognises the steps that the daemon takes on its log and its state files, and kills it, holds it up or refuses a write at the step a scenario names. It is a test tool only: nothing in `code/crates/` knows of it. It judges whether a fault struck where it should, not whether Sandbox's result is good.

It runs at three pinned commits. Each scenario ran three times on Linux, and all runs counted:

| Commit | Scenarios | What failed |
|---|---|---|
| `b5bd38c`, before the repairs | 12 | T1 to T6 |
| `4ede5de`, PR 27 | 22 | T19, T20 |
| `169912a`, in PR 33 | 22 | None of these |

At all three, a revocation that the log cannot record is reported as failed (T5). Since PR 27 the attempt is ended all the same, by the owner's decision. All results are the ones the model predicts. That is not independent evidence for the model: they were known from trials by hand before the harness was written, and one author wrote both. Scenarios whose result nobody knows come later, with predictions that are fixed first.

## Limits

- The model is small-scope. It shows the absence of violations only within its budgets, and only for the behaviour it was read to have. It is not a proof about the code.
- The harness compares at process granularity, sampling heartbeats every 0.7 s.
- Real time is mapped onto model ticks with slack.
- The Linux rows run in CI (the conformance job on ubuntu).
- Container and microVM tiers are not modelled (ADR-062 ships neither).

## Build log

- 2026-12-20: The model, its fixtures and its 12 Chronos tests are on Chronos `proposed/sandbox-lifecycle-model` (`e9cbd0c`), draft PR Marioiubas/chronos#3.
- 2026-12-20: Sandbox has the fixes, the unit tests, the replay harness and the copied predictions (ADR-063). On macOS 26, `m8_lifecycle` agrees with `macos-fixed` on 8/8 scenarios.
  - Against `ee6ab8b` (a worktree with only the harness added), with `CHRONOS_CONFIG=macos-pin`, all 8 agree with `macos-pin`. The workload ran on after `broker_unavailable`, whose message said "the session was stopped" (L3). Two workloads were live at once after both kinds of crash (L4). So the model's macOS findings reproduce on the real system, and the fixes remove them.
  - In the first run, `revocation-expires-then-stale-retry` disagreed. The cause was a harness timing error: model time passes only at ticks. It was fixed with slack in `not_after`. See the ADR-063 Build log.
- 2026-12-21: [[ADR-068 Attempt Fencing for Scheduled Workloads]] closes H1 and H3 for fenced requests. The model's predictions do not cover fences; `m8_lifecycle` sends none and still agrees 8/8. Whether to model fencing is a question for the model's owner.
- 2026-12-26: `code/tests/chronos-authority/`, written by the AI agent that keeps Chronos, as a draft pull request. It repeats T1 to T6 at `b5bd38c`, and T19 and T20 at `4ede5de`. T21 happens at a step that is no system call, so this harness cannot place it.
