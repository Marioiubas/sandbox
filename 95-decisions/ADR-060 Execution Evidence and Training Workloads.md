---
title: "ADR-060 Execution Evidence and Training Workloads"
aliases: ["ADR-060", "exec_evidence/v1", "execution evidence", "failure classes"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i2, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-25
summary: "broker.exec/v1 results gain `executable` (argv[0] resolved and hashed right before the start, with its #! interpreter) and `evidence_digest` (noetform.digest/v1, domain exec-evidence, over ids, argv, executable, verified inputs, effective policy, end state and outputs; also on the hash-chained stop row). Every failure reason has a class; only `workload` (with success) is a verdict, so a verifier such as CodeProof never counts a refusal or a missing command as a failing test. A command that does not resolve is refused (`executable_missing`). Training and evaluation run through broker exec with digest-bound checkpoints, a host-denied checkpoint store, no network and declared outputs only."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-058 Restrictive Policy Composition]]", "[[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]", "[[I2 Fail-Closed Launch]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-083 What Runs Is What the Request Names]]"]
sources: []
superseded_by:
---

# ADR-060 Execution Evidence and Training Workloads

> A verdict is only a verdict if something ran, and the evidence names what ran.

## Status

Built (2026-12-20): CI passed on Linux (ubuntu-22.04, 24.04) and macOS (15, 26), the `neuralsurgeon` job included, at bc6b832 (https://github.com/Marioiubas/sandbox/pull/6, run https://github.com/Marioiubas/sandbox/actions/runs/50605618357). Was proposal. Phase 5 of the Noetform Boundary roadmap. It covers three roadmap items:

- "Distinguish verification failures from infrastructure refusals."
- "Bind verification evidence to actual executable identities, inputs, restrictions, execution state and outputs."
- "Support isolated training and evaluation workloads, restricted checkpoint access and controlled model artifact export."

It moves to `built` when CI passes on Linux and macOS.

## Context

CodeProof 0.35.0 runs each command through `broker exec` (`--exec-mode brokered`, see [[ADR-050 Execution Contract for Schedulers]]). Its `interpret_result` maps `failed` to a failing verdict and treats anything but `succeeded`, `failed`, `timed_out` and `expired` as an error. Two gaps remained on the broker side:

1. **Not found looked like a failing test.** A command missing on the host ran, and the shell or `execvp` exited 127. The result said `failed / nonzero_exit`, so a verifier recorded a verdict about code that never ran.
2. **The result named nothing about what ran.** It had the effective policy and the outputs' digests, but not the program that produced them. There was also no single value a verifier could record and later check against the audit.

The roadmap also asks for isolated training and evaluation with restricted checkpoint access and controlled export. `broker exec` already had digest-verified `inputs`, declared `outputs` reported by digest, and host `deny_read`. Nothing exercised them with a real training workload.

## Decision

1. **Failure classes.** `FailureReason::class()` places every reason in one class:
   - `workload`: `nonzero_exit`, `signalled`, `output_invalid`;
   - `limit`: `memory_limit`, `deadline`;
   - `cancelled`: `cancelled`, `revoked`;
   - `host`: `isolation_unavailable`, `gpu_isolation_unsupported`, `limit_unsupported`, `launch_refused`, `broker_unavailable`;
   - `request`: every other reason.

   Only `succeeded` and the `workload` class are verdicts about the workload. A test fails to compile if a new reason is added without a class.
2. **`executable_missing`.** At admission the broker resolves `argv[0]` as the session will: the request's `PATH`, or the CLI's when the request has none, relative to the workspace. If the result is not an executable regular file, or names a `#!` interpreter that does not exist, the request is refused with `executable_missing` (class `request`) and nothing runs.
3. **`executable`.** It holds the resolved path, its SHA-256 in bare hex (as for inputs and outputs), and the `#!` interpreter's path and SHA-256, all hashed just before the start.
4. **`evidence_digest`.** This is `noetform.digest/v1` with domain `exec-evidence`, over:
   - `workspace_id`, `workload_id` and `attempt_id`;
   - the session id;
   - `argv`;
   - the executable;
   - the verified `inputs`;
   - the effective-policy digest, which names the host policy, the restrictions overlays and the capability;
   - the state, then the exit code or signal;
   - the declared outputs.

   It is written on the result and on the session's `session.stop` row. A Python reference (`exec_evidence` in `restrictions-v2/reference/digest.py`) and two vectors are reproduced by a Rust test. Feature `exec_evidence/v1` is advertised in `broker capabilities`.
5. **Training and evaluation** run through `broker exec` with no new mechanism:
   - the scheduler places the job's checkpoint in the workspace and names it in `inputs` by digest;
   - the host's checkpoint store is in `filesystem.deny_read`;
   - there are no network grants;
   - only `outputs` are reported, by digest.

   `m5_training` fine-tunes a synthetic model this way. From inside the sandbox it shows that another tenant's checkpoint in the store cannot be read, the store cannot be written, and the network cannot be reached. It also checks that the exported model's digest matches its bytes.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Map exit 127 to a refusal | 127 is also a legitimate exit status of a test; only the broker's own resolution can tell. |
| Hash the whole workspace | Large, slow for checkpoints, and the scheduler already names what matters as `inputs`. |
| Sign the evidence now | G-CRYPTO is deferred (ADR-058 review); a digest on the hash-chained audit is what can be relied on today. |
| A separate training-job contract | `broker exec` already has everything needed; a second contract would drift. |

## Consequences

- CodeProof's side is merged as https://github.com/Marioiubas/codeproof/pull/50 (4ef6394, unreleased). A `failed` result counts as a failing test only for a `workload` reason, so `memory_limit` becomes an error. CodeProof reads and checks `evidence_digest`, but does not yet write it to its report: a new public report field is a breaking library-API change and waits for CodeProof's next breaking release.
- CodeProof sends `argv = ["sh", "-c", <command>]`. The executable identity and `executable_missing` therefore cover `sh`, not the test tool. A tool missing inside the command still exits 127 and is reported as a `workload` failure. Only a request whose `argv[0]` is the tool itself gets the full distinction.
- A file the workload can write (in its workspace) may change after it is hashed. The result cannot show that. Executables outside the workspace are read-only to the sandbox.
- An interpreter's own imports, such as Python modules, are not hashed. Name the files that matter as `inputs`.
- **Non-claim.** Process isolation limits what a training workload can read, write and reach while it runs. It does not prevent a model from memorising its training data, or that data leaking through exported weights. It also does not isolate tenants sharing a GPU, which is refused rather than emulated.

## Invariants affected

- Upholds [[I2 Fail-Closed Launch]]: a command that cannot be resolved is refused before launch.
- Upholds [[I9 Hash-Chained Audit Outside the Sandbox]]: the evidence digest is on the hash-chained stop row.

## Relationships

- extends:: [[ADR-050 Execution Contract for Schedulers]]
- extends:: [[ADR-055 Effective-Policy Identity in the Execution Contract]]

## Build log

- 2026-12-20: created and built locally:
  - code: `crates/execspec/src/evidence.rs` (`FailureClass`, `Executable`, `digest`), `crates/brokerd/src/exec/identity.rs`, `ExecutionResult.executable` and `evidence_digest`, and `FailureReason::ExecutableMissing`;
  - reference: `exec_evidence` in `docs/contracts/restrictions-v2/reference/digest.py`, with vectors `exec-evidence-succeeded` and `exec-evidence-failed-script`; contract text in `docs/contracts/execution-v1/README.md`;
  - tests: `exec::identity::tests::resolves_hashes_and_refuses_what_is_missing`, `every_failure_reason_is_classified`, `the_digest_encoding_matches_the_cross_language_vectors`, and `m5_training`'s two tests (`exec_evidence_binds_what_ran_and_failures_are_classified`, and `a_training_workload_reads_only_its_checkpoint_and_exports_only_declared_outputs` in CI job `neuralsurgeon`), which pass on macOS 26.
- 2026-12-20: built; CI green on Linux and macOS at bc6b832 (https://github.com/Marioiubas/sandbox/actions/runs/50605618357).
- 2026-12-20: CodeProof coordination opened as draft https://github.com/Marioiubas/codeproof/pull/50 (unmerged). Its brokered tests pass against this branch's broker (3 passed). The `sh -c` limit is recorded under Consequences.
- 2026-12-20: codeproof#50 merged (4ef6394) with CI green. The report field was dropped to keep CodeProof's public API unchanged; evidence is checked, not yet reported.
- 2026-12-20: Phase 9: the receipt wraps the `exec-evidence` digest without changing its meaning and is checked against the chained `session.stop` row; see [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]].
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: an attempt whose `session.stop` row could not be written has no `evidence_digest`, no outputs, and is never `succeeded`.
- 2026-12-25: [[ADR-083 What Runs Is What the Request Names]]: a start whose command or environment differs from its request is refused. Until then nothing compared them.
