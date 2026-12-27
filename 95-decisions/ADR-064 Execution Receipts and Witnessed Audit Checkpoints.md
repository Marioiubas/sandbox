---
title: "ADR-064 Execution Receipts and Witnessed Audit Checkpoints"
aliases: ["ADR-064", "Phase 9 evidence", "execution receipt", "broker.receipt/v1", "broker.checkpoint/v1", "witnessed checkpoint", "exec_receipt/v1"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/evidence, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-27
summary: "Roadmap Phase 9. A request may carry a verifier's challenge (feature exec_receipt/v1), chained on its session.start row. broker exec --receipt writes a broker.receipt/v1 that binds the result, the challenge and the session's chained session.stop row (noetform.digest/v1, domain exec-receipt). broker receipt verify checks every chained field against the log. broker audit checkpoint prints the chain head as a broker.checkpoint/v1 line for a witness to keep off the host, and audit verify --witness detects a rewritten-and-rechained or rolled-back log that plain verification passes. Nothing is signed: authentication is a deferred slot until G-CRYPTO, and a receipt claiming a signature is refused. Sustained fuzzing and conformance campaigns run on ComputeMesh and produce evidence records, not verdicts. No external review exists; a scope and package are prepared."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-053 Evidence Export for Product Consoles]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Audit Recorder and Event Schema]]", "[[M4 Release-Gate Evidence Matrix]]", "[[External Security Review Package]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
---

# ADR-064 Execution Receipts and Witnessed Audit Checkpoints

> A verifier can check that an outcome answers its own challenge and is the one the host's chained log recorded. A witness holding checkpoints can detect a log rewritten since. None of this shows who produced it until G-CRYPTO.

## Status

proposal (2026-12-20). Becomes `built` when CI passes on the Phase 9 PR.

## Context

Roadmap Phase 9 asks for three things:
- authenticated execution receipts;
- externally witnessed audit checkpoints;
- evidence that cannot be replayed.

Today a scheduler gets two things:
- a `broker.exec/v1` result;
- the ADR-060 evidence digest, which is also on the `session.stop` row.

That leaves three gaps:
1. **Replay.** Nothing ties a result to the request a verifier made, so an old result can be presented again.
2. **Rewrite.** The audit chain ([[I9 Hash-Chained Audit Outside the Sandbox]]) catches an edited row. But a host user who can write the SQLite file can rewrite a row and re-chain every later one, or truncate the tail, and `broker audit verify` still passes. The hash chain has no anchor outside the host.
3. **Authentication.** Nothing is signed. The signature scheme, key custody (AegisQ or a KMS) and trust anchors are the G-CRYPTO gate, which has not been granted. So "authenticated" receipts cannot be delivered in this phase. Delivering anything that looks signed would be an unsupported security claim.

## Decision

**Challenge (feature `exec_receipt/v1`).**
- A request may carry `challenge`: 32 to 128 lowercase hex digits, even length, chosen fresh by the verifier.
- A malformed challenge refuses the request (`invalid_request`).
- It is recorded in the `session.start` row's `execution.challenge`, so it is chained.
- It changes nothing else about the request. `policy_digest` and the ADR-060 `exec-evidence` digest keep their meanings.

**Receipt (`broker.receipt/v1`).** `broker exec --receipt PATH` writes a receipt after the result, and only for a result with a session (something ran). It holds:
- the unchanged result;
- the challenge;
- an anchor `{genesis, seq, hash}` naming the session's `session.stop` row;
- the broker version;
- `receipt_digest`, a `noetform.digest/v1` digest in the new domain `exec-receipt`, ending in an empty reserved extension list;
- `authentication: {status: "unauthenticated", deferred_to: "G-CRYPTO"}`.

Parsing is strict:
- unknown fields are refused;
- the size is capped at 1 MiB;
- any other authentication status is refused, so a claimed signature is never treated as checked.

**Receipt verification (`broker receipt verify`).** The command checks:
- the digest;
- that the genesis is the log's own;
- that the anchor row exists, has that hash, and is the session's `session.stop`;
- that every result field the row chains equals the receipt's: state, failure, outputs, executable, effective policy, exit code and evidence digest;
- the start row's challenge and ids;
- the challenge, when `--challenge` is given;
- with `--witness`, the whole log against the checkpoints, and whether a checkpoint at or after the anchor covers it.

Re-digesting a forged receipt therefore does not help, because the comparison is against the chained rows, not against the receipt's own digest.

**Checkpoints (`broker.checkpoint/v1`).**
- `broker audit checkpoint` verifies the chain and prints `{version, genesis, seq, hash, at}` as one line, for a witness to keep off the host.
- `broker audit verify --witness FILE` verifies the chain and requires the row at each witnessed seq to have the witnessed hash. `audit::verify_witnessed` reports:
  - `CursorMismatch` for a rewrite;
  - `CursorBeyondEnd` for a rollback;
  - another-log for a checkpoint from a different genesis.
- An empty witness file is refused.

**Campaigns.** `code/eval/campaigns/` builds a pinned fuzz bundle:
- the commit, toolchain, cargo-fuzz version, `Cargo.lock` hash and every binary's SHA-256 go into a manifest;
- the bundle digest is the SHA-256 of that manifest.

It submits it to ComputeMesh, and counts clean hours only for records from that exact bundle. A conformance campaign builds a `git archive` of HEAD on each tagged worker and reports differing or failed tests. Both produce **evidence records, not verdicts**. Whether hours count toward a gate stays with the [[M4 Release-Gate Evidence Matrix]] rules and their owners.

**External review.** None can be obtained or claimed here. [[External Security Review Package]] prepares the scope and the materials.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Sign receipts now with a local Ed25519 key | Picks the scheme, custody and trust anchors that G-CRYPTO reserves for AegisQ and the owners, and a host-held key proves nothing against the host user. |
| Put the challenge inside `exec-evidence` | Silently changes an existing digest's meaning. The receipt wraps it instead. |
| Trust the receipt's own digest | Anyone can recompute an unsigned digest. Verification compares against the chained rows. |
| A Merkle log with inclusion proofs now | It changes the audit store's format, which needs its own ADR. The hash chain plus witness covers rewrite and rollback detection for a verifier that has the log. |
| Witness by publishing checkpoints to a public transparency log | It is an external service and publishes metadata, which needs the owner's authorization. The format allows any witness the owner chooses. |
| Let the campaign collector say "E1 met" | It would decide a gate the owners own. The collector reports hours and crashes, nothing more. |

## Consequences

- **Replay.** A verifier who sends a fresh challenge can reject any receipt not issued for it.
- **Rewrite and rollback.** These are detectable at the cost of running a witness. A rewrite after the last checkpoint is not detected until the next one.
- **Authenticity.** None is gained. Anyone can write a self-consistent receipt, and the docs say so, as does the CLI (`unauthenticated: binding and anchor only; signing waits for G-CRYPTO`).
- **The verifier needs the log or a copy of it.** A remote verifier without it can check only internal consistency.
- **A new parser means a new fuzz target.** The receipt and checkpoint parsers get the `receipt` target and property tests. The `exec_request` grammar gained a field, so its fuzz hours count again from this change (E1).
- **I8.** The `--receipt` flag is an output path. The I8 test's pinned list for `exec` was reviewed and extended.

## Invariants affected

- **I9** (upheld and extended): the challenge is chained, and the chain can now be anchored outside the host.
- **I8:** no flag weakens isolation; `--receipt` only adds an output.

No invariant is weakened.

## Relationships

- decided-by:: Noetform Boundary roadmap Phase 9
- supersedes::
- motivated-by:: [[ADR-060 Execution Evidence and Training Workloads]], [[I9 Hash-Chained Audit Outside the Sandbox]]

## Build log

- 2026-12-20: created and implemented.
  - **Code:**
    - `execspec::receipt` and `ExecutionRequest.challenge`;
    - `audit::verify_witnessed` (`crates/audit/src/store/witness.rs`);
    - `broker receipt verify`, `broker exec --receipt`, `broker audit checkpoint` and `broker audit verify --witness` (`crates/broker-cli/src/cmd/receipt.rs`);
    - the `session.start` challenge.
  - **Reference:** `exec_receipt` in `docs/contracts/restrictions-v2/reference/digest.py`, plus the vectors `exec-receipt-1` and `exec-receipt-revoked-no-challenge`.
  - **Tests:**
    - `execspec::receipt::tests::*` (8, including 2 property tests);
    - `m9_receipts::a_receipt_binds_its_challenge_and_its_chained_record`;
    - `m9_receipts::a_witnessed_checkpoint_exposes_a_rewritten_or_rolled_back_log`;
    - fuzz target `receipt`, clean for 5.75M runs in 60 s locally.
  - **Docs:** `code/docs/contracts/receipt-v1/README.md` (including the owner questions for AegisQ, CodeProof and IntelligenceOS), the "Evidence and its limits" section of `code/docs/threat-model.md`, and `code/eval/campaigns/README.md`.
- 2026-12-20: merged into main (PRs #5–#11 merged in stack order at the owner's request); status set to built.
- 2026-12-21: the limit "verifying an anchor needs the log" is addressed by [[ADR-067 Merkle Proofs over the Audit Log]]: tree heads, inclusion proofs (`broker receipt prove`, `receipt verify --proof --tree-heads`) and consistency proofs. Checkpoints are unchanged.
- 2026-12-25: a program keeps the witness's record and says which host a receipt belongs to ([[ADR-087 A Witness Knows Whose Log It Is]]). Receipts themselves are unchanged and still unsigned.
- 2026-12-27: `verify` also compares signal, usage, workspace copy, start, end and the digest of the effective policy, which could be changed before. The stop row has start and end now ([[ADR-092 What the Debugging Review Found]]).
