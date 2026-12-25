---
title: "ADR-083 What Runs Is What the Request Names"
aliases: ["ADR-083", "argv agreement"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i9]
status: built
confidence: high
created: 2026-12-25
updated: 2026-12-25
summary: "A start of `broker exec` carries a command and an environment beside its request. brokerd ran the first and hashed, recorded and attested the second, and compared nothing. A start whose command or environment is not the one its request names is now refused with `invalid_request`; only `PATH` may be added."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/exec/same.rs", "code/crates/brokerd/src/session.rs", "code/crates/brokerd/src/server/agreement_tests/starts.rs"]
---

# ADR-083 What Runs Is What the Request Names

> Evidence about one command must not come from running another.

## Status

Built; merged with PR 28 (`af65c4d`, 2026-12-25) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

`session.start` has its own `argv`, `cwd` and `env`, for every kind of session. A `broker exec` start also carries the `broker.exec/v1` request, which has them too. The session runs the first ones. The executable's digest, the evidence digest and the receipt ([[ADR-060 Execution Evidence and Training Workloads]], [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]) speak of the second. `brokerd` compared the directory with the request's workspace and nothing else.

`broker exec` sends the same in both, so no evidence it produced is wrong. Another client of the control socket could send two different ones, and its result would name a command that did not run. That client runs as the same user as `brokerd`, outside every sandbox: a sandboxed agent cannot reach the socket. So this was a gap in what evidence shows, not a way out of the sandbox.

## Decision

1. Before a request is admitted, `argv` must equal the request's, and so must every variable of its `env`. If not, the start is refused with `invalid_request`: nothing runs and no fence is spent.
2. A client may add one variable, `PATH`, when the request names none. It finds the command, whose path and digest the evidence then names.
3. The refusal names the variable, never its value.

## Alternatives

| Alternative | Why not |
|---|---|
| Ignore the outer fields and use the request's | A client that sends two different commands is wrong about something. Running one of them silently hides it. |
| Hash the outer `argv` into the evidence | It would change what `exec-evidence` means, and verifiers recompute it from the request. |

## Limits

- **`PATH` is not in the evidence digest.** What it resolved `argv[0]` to is. The `PATH` the workload itself uses for its children comes from the client and is not recorded.
- The evidence digest does not cover `env` at all, as before. A verifier that needs it compares the request.

## Invariants affected

None is weakened. [[I9 Hash-Chained Audit Outside the Sandbox]]: the `session.stop` row's evidence now names what ran, whichever client asked.

## Tests

`agreement_tests::starts::what_runs_is_what_the_request_names`: another command, another shell, a changed, a missing and an added variable are each refused and nothing starts; then the pair `broker exec` sends runs under the same fence. Without the comparison the test fails at its first case.

## Relationships

- extends:: [[ADR-060 Execution Evidence and Training Workloads]]
- extends:: [[ADR-050 Execution Contract for Schedulers]]

## Build log

- 2026-12-25: built, `code/crates/brokerd/src/exec/same.rs`. Found while repairing something else and reported to the owner the same day.
