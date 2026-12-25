---
title: "ADR-061 Console Interfaces for IntelligenceOS"
aliases: ["ADR-061", "console/v1", "broker.events/v1", "broker events", "scoped session revocation", "operator approvals"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i1, invariant/i3, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-25
summary: "Console interfaces, feature `console/v1`. `broker events` (`broker.events/v1`) streams allowlisted audit projections as NDJSON, each row with its seq and chain hash, plus checkpoints; a console resumes with `--after SEQ --expect HASH`, and a rewritten, rolled-back or broken chain stops the stream. Operators approve or deny pending approvals, and their console-asserted name is recorded as `operator` with `operator_asserted`. `broker revoke` ends sessions by scope (one session, or a workspace's workload or attempt) and refuses the scope's later `broker exec` starts as `revoked` until the revocation expires. Refused exec rows now name their workload and reason. Nothing in the stream carries a credential value or raw content."
related: ["[[ADR-053 Evidence Export for Product Consoles]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[I1 No Secrets in the Sandbox]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Audit Recorder and Event Schema]]", "[[MOC Decisions]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-077 Revoking Stops Work the Log Cannot Record]]", "[[ADR-086 Fleet Revocation and Editions of Managed Files]]"]
sources: []
superseded_by:
---

# ADR-061 Console Interfaces for IntelligenceOS

> The console decides who may; the broker enforces what was decided, and says so on a record the console can follow without trusting.

## Status

Built (2026-12-20; CI green at ba1476e). This is Phase 6 of the Noetform Boundary roadmap, "IntelligenceOS console integration":

- "Extend broker.evidence/v1 through versioned interfaces."
- "Support authenticated event streams, operator approvals, scoped session revocation, capability reporting and reliable lifecycle telemetry."
- "Never expose credential values or sensitive raw content through ordinary console evidence."
- "IntelligenceOS controls user authorization and deployment decisions. Sandbox independently enforces applicable restrictions."

It moves to `built` when CI passes on Linux and macOS.

## Context

[[ADR-053 Evidence Export for Product Consoles]] gave consoles `broker evidence`: a point-in-time, allowlisted summary per session. A console that runs agents needs four more things:

- **A live feed** it can resume without missing or double-counting anything, and that tells it when the record under it changed.
- **A way to decline an approval.** Before this ADR, a pending approval could only be granted or left to expire.
- **A way to stop work by scope.** A scheduler's attempt can be relocated or retried, so stopping one process is not enough; the retry must be refused too.
- **To know which of these a host supports.**

None of this may widen authority. A console bug must not leak a secret, and an operator name that the console supplies is not something the broker can verify.

## Decision

**Feature `console/v1`.** Hosts advertise it in `broker capabilities --json` `features`. Adding a feature string is additive: no schema changes and no new fields on `broker.exec/v1` or `broker.evidence/v1`.

**Event stream: `broker events` (`broker.events/v1`).**

- **Format.** One JSON object per line. Each row carries `seq` and `hash` (its audit chain hash). After each batch comes a `checkpoint {seq, hash}` naming the last verified row. While `--follow` is idle, a checkpoint is emitted every 10 s as a heartbeat.
- **Resuming.** The console stores the last checkpoint and passes `--after SEQ --expect HASH`. The broker first checks that the row at SEQ still has that hash (`CursorMismatch` otherwise) and that it exists (`CursorBeyondEnd` otherwise). That second check catches a truncated tail, which `broker audit verify` alone cannot see.
- **Verification.** Every later row is checked against its predecessor before it is printed. A broken row stops the stream at that row, so a gap is always an error and never a silent loss. Reads happen in one read transaction per page of 500.
- **Implementation.** `audit::read_verified`, with `audit::Cursor`. The chain walker is shared with `verify` (`store/follow.rs`).
- **`--lifecycle`** keeps only these kinds:
  - sessions: `session.start`, `session.ready`, `session.stop` and `session_aborted`;
  - `launch_refused`;
  - approvals: `approval.requested`, `approval.granted` and `approval.denied`;
  - `session.revoked`;
  - capabilities: `capability.issued`, `capability.delegated` and `capability.revoked`.
- **Projection.** Fields are copied from a fixed list per kind, as ADR-053 does. A free-form detail never passes through. That covers refusal messages, layer detail text, argv, environment, stdout, tool arguments, bodies and credential values.
- **Authentication** is the host's own: the audit database is a private file of the host user, and only that user can run `broker events` against it. Integrity is the chain. Signing the stream is not done here (see "Not done").

**Operator approvals.**

- **Deny.** A new `approval.deny` control method and `broker deny`. They drop a pending approval and record `approval.denied` with the authority diff it would have granted. The held request stays denied.
- **Operator name.** `approval.grant`, `approval.deny` and `session.revoke` take an optional `operator`, the console's name for the person. It is recorded as `operator` with `operator_asserted: true`: printable, at most 128 characters, and never checked. The console authenticates its users; the socket admits only the host user.

**Scoped session revocation.**

- **Interface.** A new `session.revoke` control method and `broker revoke`.
- **Scope.** Either one session id, or a workspace id plus workload id, optionally narrowed to one attempt id. A workload scope always names its workspace, so tenants' workload ids never collide.
- **Order of operations.** The revocation goes on the audit chain (`session.revoked`) first. It is then stored in `session-revocations.json`, a private file of the user in the state directory (I5), with an expiry: default a day, at most 30 days.
- **Effect.** The daemon then bumps the existing revocation signal. Every running session now checks both its capability chain (ADR-057) and the scope record, so sessions without a capability are covered too. A session in scope ends; an exec ends `cancelled` with reason `revoked`. `exec::admit` refuses a `broker exec` request in scope with `revoked` before anything runs, which is what stops a stale lease. An unreadable record counts as revoked (fail closed).
- **Missed signals.** Each session also checks once when it subscribes, so a revocation recorded between admission and subscription is not missed. This race also existed for ADR-057 capability revocation and is fixed by the same line.
- **Lifting.** There is no un-revoke. A revocation expires, and lifting one early would be a widening.

**Lifecycle telemetry.** A refused `broker exec` start now records its workspace, workload and attempt ids and its failure reason on the `launch_refused` row. The console therefore sees a revoked attempt's retry refused, not just "a launch failed".

**Capability reporting.** Two reports exist and need no change beyond the feature string:

- `broker capabilities --json`: the host's tiers, layers, limits, policy and overlay digests, and features.
- `broker capability list`: the delegated capabilities, their attenuations and whether each is revoked.

Neither contains a secret.

## Alternatives considered

- **Signing each event.** Rejected for now. Key custody and a signature format belong to G-CRYPTO, which is not granted. The chain plus a console-held cursor detects rewriting, truncation and gaps. It does not prove origin to a third party, and that is stated as a limit.
- **Pushing events to a console endpoint (webhook or OTLP).** Rejected here. It needs a destination, credentials for it and delivery retries, which are a deployment decision IntelligenceOS controls. Pulling over the user's own account needs none. The existing exporters (`broker audit export`, OTLP) remain available for SIEM delivery.
- **A daemon-served stream over the control socket.** Deferred. Reading the database read-only gives the same guarantees and needs no daemon, and the daemon stays the single writer. A socket method can be added under the same version string.
- **Verifying the operator.** Rejected. The broker has no directory of console users. A name it cannot check is recorded as asserted rather than dropped or trusted.
- **Revoking by killing the process the console names.** Rejected. It does not survive a retry or relocation, and the console would need the pid.

## Consequences

- **What consoles gain.** A console can follow the broker's record, resume after a restart, and detect a rewritten or rolled-back log. It can decline approvals and stop a workload so that retries are refused. It can discover all of this through `console/v1`.
- **New fail-closed surface.** A corrupted or foreign-owned `session-revocations.json` refuses every `broker exec` and ends running sessions at the next revocation signal. `broker doctor` does not yet report this file.
- **The stream reads the whole prefix once** when a console resumes without a known hash (`--after` without `--expect`). With `--expect`, that check is one lookup.
- **Operator names are not authority.** Nothing in the broker grants or withholds on them.

## Invariants affected

- [[I1 No Secrets in the Sandbox]]: the stream's projection is an allowlist. Its canary tests cover every kind, including argv, environment, stdout, tool arguments, headers, layer detail and refusal messages.
- [[I3 Probabilistic Components Only Narrow]]: a console operator's decisions are human ones. Deny and revoke only narrow; approve still needs the bound authority diff (ADR-057).
- [[I9 Hash-Chained Audit Outside the Sandbox]]: every deny and every revocation is recorded before it takes effect. The stream verifies the chain as it reads.

## Relationships

- Extends [[ADR-053 Evidence Export for Product Consoles]], which remains the per-session summary.
- Reuses the revocation signal from [[ADR-057 Delegated Capabilities and Bound Approvals]].
- Exec ids and reasons come from [[ADR-050 Execution Contract for Schedulers]]. The executable and evidence digest in stop rows come from [[ADR-060 Execution Evidence and Training Workloads]].

## Not done

- **Signed or pushed exports.** Signing waits for G-CRYPTO; pushing is a deployment decision.
- **A daemon-served stream.**
- **`broker doctor` reporting the revocation record.**
- **Cross-engine correlation** (from ADR-053).
- **An IntelligenceOS adapter.** IntelligenceOS draft PR 15 is unchanged and stays a draft.

## Build log

- 2026-12-20: Implemented on branch `phase6-console`, stacked on Phase 5.
  - **Audit store:** `crates/audit/src/store/follow.rs` (the chain walker shared with `verify`, `read_verified`, `Cursor`), new `VerifyError::{CursorMismatch, CursorBeyondEnd}`, and `EventKind::{ApprovalDenied, SessionRevoked}`.
  - **Revocation:** `crates/brokerd/src/revocation.rs` (scope, record, `session.revoke`).
  - **Approvals:** `approvals.rs` gained `deny_json` and the operator field. Its tests moved to `approvals/tests.rs` to stay under 500 lines.
  - **Daemon:** `server.rs` (the `approval.deny` and `session.revoke` methods, the scope check in the session loop, the check at subscription), `exec.rs` (admission refuses a revoked scope, feature `console/v1`) and `session.rs` (refusals carry exec ids and reason).
  - **CLI:** `crates/broker-cli/src/cmd/events.rs` and `cmd/console.rs`, with `deny`, `revoke`, `events` and `approve --operator` in `main.rs`. The I8 flag test moved to `main_tests.rs`.
  - **Docs:** `code/docs/contracts/console-v1/README.md`.
  - **Tests:**
    - `store::tests::a_cursor_resumes_exactly_and_detects_rewrites_and_rollbacks` and `the_stream_never_hands_out_an_unverified_row`;
    - `revocation::tests::*`;
    - `approvals::tests::an_operator_can_deny_and_both_decisions_name_the_operator`;
    - `cmd::events::tests::nothing_but_listed_fields_leaves_for_any_kind`;
    - conformance `m6_console::an_operator_revokes_an_attempt_and_the_console_sees_it` (a real daemon: revoke a running attempt, refuse the retry, stream it, resume, reject a foreign cursor).
- 2026-12-20: status `built`: CI green on Linux (ubuntu-22.04, 24.04) and macOS (15, 26) at ba1476e (https://github.com/Marioiubas/sandbox/actions/runs/50620820548).
- 2026-12-20: ADR-063: a scoped revocation now also refuses pending approvals of the session and decides a result written after it; it still lapses at its TTL (the model's H1).
- 2026-12-20: Phase 9: `broker audit checkpoint` lines are a witness format alongside `broker events` cursors; whether IntelligenceOS keeps them is an owner question in [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]].
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: `broker revoke` exits 0 when the revocation is on record, and what is on record is in force, also after a failed store or a crash. Exit 125 means that no answer came: the outcome is unknown. Its time to live limits later starts only.
- 2026-12-24: [[ADR-077 Revoking Stops Work the Log Cannot Record]]: when the row cannot be written, `broker revoke` still fails, and what runs in the scope is stopped.
- 2026-12-25: an organisation can revoke on every host with one file ([[ADR-086 Fleet Revocation and Editions of Managed Files]]). `broker revoke` stays as it is.
