---
title: "ADR-050 Execution Contract for Schedulers"
aliases: ["ADR-050", "broker.exec/v1", "broker exec"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i1, invariant/i4, invariant/i8, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-14
updated: 2027-01-02
summary: "Schedulers (ComputeMesh, IntelligenceOS) run workloads through `broker exec --request`, a versioned, strictly parsed contract (`broker.exec/v1`). A request names a policy digest and selects egress entries, credentials and MCP servers the user policy already holds. It can only narrow that policy, never carries a secret, writes only its workspace, and gets a deadline, cancellation and per-process limits that are enforced or refused. `broker capabilities` reports what a host can run."
related: ["[[Broker CLI and Daemon]]", "[[Sandbox Launcher]]", "[[I1 No Secrets in the Sandbox]]", "[[I4 Repo Policy Only Narrows]]", "[[I8 No Flag Disables Isolation]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-095 One Way In to a Workload]]"]
sources: []
superseded_by: 
---

# ADR-050 Execution Contract for Schedulers

> Other systems run work under the broker through one versioned contract that can only take authority away.

## Status

built (2026-12-14, M4). First consumer: ComputeMesh's `broker` execution backend (ComputeMesh ADR 0003, branch `sandbox-backend`).

**Extended by [[ADR-095 One Way In to a Workload]]** (2027-01-02): a request may name one port its workload is reached at.

## Context

IntelligenceOS composes independent engines (ComputeMesh, NeuralSurgeon, CodeProof, AegisQ, Sandbox). ComputeMesh runs each task as a process of the worker's user. Agent workloads, generated code and evaluations need the broker's sandbox and credential brokering. They need it without a scheduler holding secrets, or being able to widen what the host's user policy allows. Until now the only entry point was the interactive `broker run`, whose policy comes from a profile detected from the command line.

## Decision

**Contract (`code/crates/execspec`, fixtures in `code/docs/contracts/execution-v1/`).** `ExecutionRequest` carries:
- identity: `workspace_id`, `workload_id` and `attempt_id`;
- the command: `argv`, a non-secret `env`, and an absolute `workspace`;
- artifacts: `inputs` (path and SHA-256) and `outputs` (paths);
- references into the host's user policy: `network` (egress entry ids), `credentials` (credential names) and `mcp_servers` (pinned server names);
- `limits` (`wall_secs`, `cpu_secs`, `file_size_bytes`, `open_files`, `memory_bytes`, `processes`, `gpus`);
- `isolation` (`native`, `broker`, `container` or `microvm`);
- `policy_digest` (`sha256:` of the user policy's exact bytes);
- `not_after`;
- `cancellation.grace_secs`.

Parsing is strict. Unknown or duplicate fields, duplicate env keys, floats for integers, bodies over 1 MiB, and ids or paths outside their grammar are all refused. `ExecutionResult` has a terminal `state` (`refused`, `succeeded`, `failed`, `cancelled`, `timed_out`, `expired` or `error`) with a stable `failure.reason` code and output digests. `Capabilities` lists the tiers the host runs (empty when a required layer is missing), how each limit is enforced, and the policy digest.

**Admission (`brokerd::exec`).** brokerd, not the caller, decides, and every rule refuses rather than relaxes:
- the version must match, and the request must not be expired;
- the tier must be `broker`;
- every requested limit must be enforceable here; `gpus` and `processes` never are;
- the digest must equal the policy bytes the session will enforce: they are read once, digested, then parsed;
- the workspace must be the session directory, owned by the user, not group- or world-writable, and not inside a repository (whose root would become writable);
- no env name may look like a secret;
- inputs must be regular files inside the workspace, reached without links, with matching digests;
- every named egress entry, MCP server and credential must exist. An entry whose credential is not named is refused, and so is a named credential no selected entry uses.

**Narrowing.** The session enforces a copy of the user policy holding only the named egress entries and MCP servers, with no extra writable roots: the workspace and the session's own temp directory only. An approved repository layer and every forbid still apply. The profile is always `default`, never detected from `argv`; the mode is always enforce (I8).

**Enforcement.**
- **Deadline:** the wall-clock limit or `not_after`, whichever is first. It ends the session, including processes that left its group ([[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]).
- **Cancellation:** SIGINT or SIGTERM to `broker exec` sends SIGTERM to the session, then kills it after the grace period. A killed CLI ends the session as any lost client does.
- **Limits:** set by the shim on the workload just before exec (RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, and RLIMIT_AS on Linux). Failing to set one refuses the launch.
- **Outputs:** digested after every process of the session is gone. A missing, linked or non-regular output fails a run that exited 0.

**Record (I9).** `session.start` carries the request's ids, digest, grants and limits. Every row of the session names `exec:<workspace>/<workload>/<attempt>` as its task. `session.stop` carries the state, failure and output digests. Refusals brokerd decides are `launch.refused` rows.

**CLI.** `broker exec --request FILE [--result FILE]` and `broker capabilities [--json]`. The exec flag list is fixed and checked (I8). Exit codes: the workload's on success or failure, 124 at the deadline, 130 cancelled, 125 refused or error.

## Integration architecture (IntelligenceOS)

| Concern | Owner | Interface |
|---|---|---|
| Process, filesystem and network containment; tool authorisation; per-task credential injection | Sandbox | `broker.exec/v1`, `broker capabilities` |
| Placement, leases, attempt fencing, artifacts, workspaces | ComputeMesh | `JobSpec.isolation`/`broker`; `lease-L` is the contract's `attempt_id` |
| Data classification, cryptographic policy, provider privacy | AegisQ (review-gated) | Interface built: the restriction overlay ([[ADR-052 External Restriction Overlay]]), forbids only. AegisQ producing it waits on its review gates. It never overrides a broker denial; there is no second credential store. |
| Intervention semantics for agent research | NeuralSurgeon | Broker side built: `tools.allow` (read-only diagnostics) and `tools.approve` (per-call human approval) ([[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]). NeuralSurgeon's controller still checks numerical and step limits; broker grants alone are insufficient. The policy reference's example uses NeuralSurgeon's real server (`neuralsurgeon mcp <runs> --allow-surgery --policy ...`, read tools allowed, `surgery` in `tools.write` and `tools.approve`); not yet run end to end against it. |
| Test and evaluation execution | CodeProof | Built on CodeProof's side, merged 2026-12-20 (Marioiubas/codeproof#35, CodeProof 0.35.0): `--exec-mode brokered` runs each command through `broker exec` on a copy of the tree without `.git`, failing closed on a missing broker, a missing layer, a refusal or an unreadable result. Evaluation datasets and thresholds stay outside every writable mount. |
| Sessions, approvals, denials, evidence views | IntelligenceOS Studio | Broker side built: `broker evidence` ([[ADR-053 Evidence Export for Product Consoles]]), plus `broker capabilities`. Never credentials or request content. Consumer merged 2026-12-20 into IntelligenceOS's integration branch (Marioiubas/intelligenceos#7): `intelos sandbox` imports both into the ledger by named fields; the Studio marks approving from the console and a live stream as design-only. |

Audit sources stay separate, correlated by the workload and attempt ids; IntelligenceOS ingests and verifies them. Since [[ADR-054 TLS Provider aws-lc-rs]] the broker's TLS legs negotiate hybrid key exchange where both peers support it, and each leg is recorded; AegisQ's per-destination requirements come later through the policy interface, after its G-CRYPTO approval.

## Threat model of the integration

- **A scheduler that lies** (wrong digest, an unknown grant, a native tier, GPUs): refused by brokerd. The scheduler never holds a secret and cannot widen the user policy.
- **A stale grant**, where the policy changed after authorisation: refused by the digest check (`policy_mismatch`).
- **A workload trying to persist or escape:** writes only reach the workspace and its temp directory. Daemonised descendants end with the session. Request and result files sit outside the workspace (ComputeMesh), and outputs are read only after the session is gone.
- **Credential exposure:** only sentinels reach the sandbox, and only for entries the request names together with their credential (I1). The broker CLI's own environment is never the workload's.
- **Not covered:** misuse of granted authority ([[Threat Model Non-Goals]]); hostile multi-tenant code on a shared kernel; GPU isolation; session-wide CPU, memory or process-count limits (rlimits are per process; no cgroups); covert channels through granted hosts. No claim of strong multi-tenant isolation without independent review.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| A request carries its own egress rules as a second Cedar layer | The engine's narrowing slot holds one layer (the repository's). Stacking a second would change the formal gates' encoding. Selecting a subset of existing entries narrows by construction. |
| Credentials in the request | Violates I1 at the scheduler. Names only; the broker resolves them. |
| ComputeMesh depends on the `execspec` crate | Different edition and MSRV (2021/1.88 against 2024/1.96). The wire format is the contract; ComputeMesh checks itself against the published fixtures. |
| Treat unsupported limits as hints | A scheduler would believe a limit held. Refused instead (`limit_unsupported`, `gpu_isolation_unsupported`). |

## Consequences

- A host's user policy must give entries an `id` to make them selectable.
- `memory_bytes` is refused on macOS (RLIMIT_AS is not enforced there).
- **Residual:** `outputs` are digested on the host while the user owns the files. A workload that left a link in a parent directory is refused (`output_invalid`), not followed.
- **Residual:** the per-process limits do not bound the session as a whole.

## Invariants affected

Upholds I1 (names, not secrets; sentinels only), I4 (a request only narrows), I8 (no exec flag or field selects a profile, mode or weaker tier) and I9 (ids on every row; refusals on the record). Weakens none.

## Tests

- **`execspec`:**
  - `tests::{fixtures_parse_and_round_trip, parsing_is_strict, semantic_checks_refuse_with_a_reason, unsupported_limits_are_named, parse_is_total, accepted_paths_stay_inside}`;
  - fuzz target `exec_request`: 14.4 M runs locally, clean.
- **`brokerd`:** `exec::tests::{admitted_requests_only_narrow, refusals_name_their_reason, the_workspace_is_checked, inputs_are_regular_files_inside_the_workspace, results_follow_the_ending, the_deadline_is_the_earlier_of_wall_clock_and_expiry}`.
- **End to end:** `m5_exec`, 9 tests:
  - digests and ids;
  - refusals that run nothing;
  - only the named egress entries apply;
  - credentials only as sentinels and only when named;
  - writes confined to the workspace;
  - the deadline ends daemonised descendants;
  - cancellation;
  - the file-size limit;
  - capabilities.

  Two mutations, no narrowing and no write confinement, fail `only_the_named_egress_entries_apply` and `writes_are_confined_to_the_workspace`.
- **I8:** `broker-cli::tests::no_flag_disables_isolation` pins `exec`'s flags.
- **ComputeMesh:** `isolation::tests` (7) and `tests/broker.rs` end to end against this broker. A mutation running broker tasks natively fails it.

## Relationships

- decided-by:: IntelligenceOS integration (owner request, 2026-12-14)
- extends:: [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]

## Build log

- 2026-12-14: built.
  - Code: `code/crates/execspec/`, `code/crates/brokerd/src/exec.rs`, `code/crates/broker-cli/src/cmd/exec.rs`, `code/crates/launcher/src/shim.rs` (`rlimits`), `code/crates/brokerd/src/server.rs` (deadline, cancellation, `execution.result`, `daemon.capabilities`).
  - Fixtures: `code/docs/contracts/execution-v1/`.
  - Tests: as above. macOS 26 locally; Linux via CI.
- 2026-12-20: extended by [[ADR-055 Effective-Policy Identity in the Execution Contract]]: optional `restrictions_digest` and `effective_policy_digest`, `broker exec --plan`, and the enforced identity on the result. `policy_digest` is unchanged.
- 2026-12-20: results name the executable and carry an evidence digest; every failure reason has a class, and a command that does not resolve is refused (`executable_missing`) rather than reported as a failing workload ([[ADR-060 Execution Evidence and Training Workloads]]).
- 2026-12-20: ADR-063: a revocation on record when the result is written decides it (`cancelled`/`revoked`, never `succeeded`); `broker_unavailable` is written only after the CLI has stopped what the session left; Sandbox does not fence attempts (the scheduler must).
- 2026-12-20: Phase 9: optional `challenge` request field and `broker exec --receipt` (feature `exec_receipt/v1`); see [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]].
- 2026-12-21: optional `fence` field and failure reason `superseded` (feature `fencing/v1`): [[ADR-068 Attempt Fencing for Scheduled Workloads]].
- 2026-12-25: [[ADR-085 Tenants on One Host]]: on a host whose policy lists tenants, `workspace_id` decides what a request may name and where its workspace lies. Until then it was only written down.
