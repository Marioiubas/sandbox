---
title: "ADR-067 Merkle Proofs over the Audit Log"
aliases: ["ADR-067", "Phase 12 proofs", "audit proofs", "broker.tree-head/v1", "broker.inclusion/v1", "broker.consistency/v1", "audit_proofs/v1", "Merkle tree head"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/evidence, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-21
updated: 2026-12-25
summary: "Roadmap Phase 12. An RFC 9162 Merkle tree over the audit log's chain hashes (leaf i = row i+1), computed from the log, with no change to its format. broker audit tree-head prints broker.tree-head/v1 for a witness. broker receipt prove writes broker.inclusion/v1: the receipt's session start and stop rows with their audit paths, so a verifier holding a witnessed head checks the receipt without the host's log. broker audit consistency and verify-consistency (broker.consistency/v1) let a witness accept a newer head only if the log was appended to, refusing rewrites, rollbacks and forks. Feature audit_proofs/v1. Hashes only: nothing is signed (G-CRYPTO)."
related: ["[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-053 Evidence Export for Product Consoles]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Audit Recorder and Event Schema]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/execspec/src/merkle.rs", "code/crates/execspec/src/proofs.rs", "code/crates/audit/src/store/witness.rs", "code/crates/broker-cli/src/cmd/proofs.rs", "code/tests/conformance/tests/m12_proofs.rs", "code/tests/fuzz/fuzz_targets/audit_proofs.rs"]
---

# ADR-067 Merkle Proofs over the Audit Log

> A verifier that holds a tree head a witness kept can check a receipt without the host's log. A witness accepts a newer head only with a proof that the log was appended to, not rewritten.

## Status

Built (2026-12-21; merged as PR #14, `f0c7a04`, after CI passed on macOS 15/26 and Ubuntu 22.04/24.04). This is Phase 12 of the Noetform Boundary roadmap. The roadmap's other open items all wait on the owner (G-CRYPTO, budget, credentials, hardware, an external reviewer). This one was left open by [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]], whose limits say a hash chain has no compact inclusion proof. The ADR moves to `built` when CI passes on Linux and macOS and the PR merges.

## Context

ADR-064 gave the audit log two things: receipts anchored to a chained `session.stop` row, and checkpoints, each a row's seq and chain hash kept off the host. That design has two gaps:
- **Verifying a receipt needs the log.** A remote verifier, such as CodeProof, a scheduler or IntelligenceOS, needs the host's log or a full copy of it. Without one it can check only the receipt's internal consistency.
- **A witness cannot check growth on its own.** To learn whether a newer checkpoint extends an older one, the witness must read every row in between. With only the two checkpoints, a rewrite is invisible until someone holding the log runs `audit verify --witness`.

Certificate Transparency solved both with a Merkle tree over the log ([RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) section 2.1, which carries over RFC 6962's tree):
- an inclusion proof shows a leaf is in the tree with a given root, in O(log n) hashes;
- a consistency proof shows one tree is a prefix of another, in O(log n) hashes.

Neither needs a signature. Signatures say who produced a head. They do not affect whether the proofs hold.

## Decision

### The tree

- **Leaves.** The tree is RFC 9162's over leaves `D[i]` = the 32-byte chain hash of audit row `seq = i + 1`. The tree of size `n` covers rows `1..=n`.
- **Hashing.** SHA-256 with the RFC's domain separation: `0x00` before a leaf, `0x01` before two children.
- **What the root binds.** Chain hashes already bind every body and the genesis, so a root binds them too.
- **Storage.** The tree is computed from a fully verified walk of the chain. Nothing is stored, and the audit format (`FORMAT_VERSION` 1) is unchanged.
- **Reference vectors.** The implementation reproduces Certificate Transparency's published roots, audit paths and consistency paths. These are checked by `execspec::merkle::tests::{roots_match_the_reference_vectors, paths_match_the_reference_vectors}`, and an independent Python computation matched them.

### Documents (feature `audit_proofs/v1`)

| Document | Fields | Made by |
|---|---|---|
| `broker.tree-head/v1` | `genesis`, `size`, `root`, `at` | `broker audit tree-head` |
| `broker.inclusion/v1` | `genesis`, `size`, `root`, and 1 to 16 `entries`, each `{seq, prev, body, path}` | `broker receipt prove FILE [--size N]` |
| `broker.consistency/v1` | `genesis`, `old_size`, `old_root`, `new_size`, `new_root`, `path` | `broker audit consistency --from N [--to M]` |

All three documents are handled the same way:
- they are parsed strictly (no unknown fields, lowercase 64-hex hashes, at most 1 MiB, paths of at most 128 hashes);
- an empty witness file is refused;
- they are new documents, not new fields on `broker.checkpoint/v1`, so existing checkpoint consumers are unaffected.

### Checking a receipt without the log

`broker receipt prove` puts the session's `session.start` and `session.stop` rows in the proof. Each row is given as the previous chain hash plus its exact chained body.

`broker receipt verify FILE --proof P --tree-heads W [--challenge C]` then reads nothing from the host. It passes only if all of these hold:
1. The receipt parses and is internally consistent, as in ADR-064, and it answers `C`.
2. The proof's head (genesis, size, root) is one the witness file holds.
3. Each row's chain hash, recomputed as SHA-256(prev ‖ body), is the leaf its audit path proves into that root. Row 1 must follow the genesis.
4. The anchor row is the receipt's anchor (same seq and hash), is a `session.stop` row, and belongs to the receipt's session. A `session.start` row of the same session comes before it.
5. Every field the two rows record agrees with the receipt. This is the same comparison the online check uses (`compare` in `cmd/receipt.rs`).

`--proof` requires `--tree-heads`, and the CLI refuses it otherwise. It cannot be combined with `--witness` or `--audit`.

### A witness that only appends

1. The witness keeps `broker audit tree-head` lines.
2. To extend, the host runs `broker audit consistency --from <witnessed size>`.
3. The witness runs `broker audit verify-consistency PROOF --tree-heads W`. It passes only if:
   - the proof's old head is in `W`;
   - no head in `W` has the new size with another root (a fork);
   - the RFC 9162 check holds.
4. On success it prints the new head for the witness to append.

Rewrites, rollbacks (a smaller "new" size) and forks are refused. `broker audit verify --tree-heads W` checks the host's own log against every witnessed head.

## Honest limits

- **Nothing is signed.** A head says which rows a log held when the witness saw it. It does not say who wrote them. Anyone can compute a head over a log they made up. What they cannot do is make a log that matches a head someone else already witnessed. Signed heads wait for G-CRYPTO.
- **Coverage is limited to what was witnessed.** A rewrite after the last witnessed head is not detected until the next consistency check.
- **The witness's own channel and storage are outside Sandbox.** If the host can edit the witness file, the witness proves nothing.
- **Proofs disclose the two rows they carry.** An inclusion proof reveals the session's start and stop rows. These are the receipt's own session. No other row content is revealed, only hashes.
- **Cost.** Proofs are computed from a full verified walk each time: O(n) hashing per command. Large logs may later need a stored tree, which would be its own ADR.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Add `root` to `broker.checkpoint/v1` | Its consumers parse it with unknown fields denied. A new document breaks nobody. |
| Ship the hash chain between two positions as the proof | It is linear in the rows in between and discloses their bodies. |
| Store the tree in the audit database | That changes the audit format. Computing the tree on demand is enough at today's sizes. |
| Wait for G-CRYPTO | Proofs do not need signatures. Signing a head later adds authenticity without changing these documents. |

## Consequences

- CodeProof, a scheduler or IntelligenceOS can check a receipt with the receipt, a small proof and the heads they witnessed.
- A witness can follow a log with O(log n) work per step, without reading it.
- There is a new parser, so there is a new fuzz target, `audit_proofs`, with 0 h toward E1.

## Invariants affected

- **I9** (upheld and extended): the hash-chained log can now be checked against witnessed heads with compact proofs.
- **I8:** the new flags only select inputs and outputs. No flag weakens isolation.

None is weakened.

## Tests

- `execspec::merkle::tests::*`: reference vectors, ranges, and property tests (every leaf and every prefix proves; a damaged proof fails; verification is total).
- `execspec::proofs::tests::*`: strict parsing, edited rows and heads refused, and a rewrite refused.
- `audit::store::tests::leaves_are_the_chain_and_rows_recompute`.
- `m12_proofs::{a_receipt_is_checked_without_the_log, a_witness_accepts_appends_and_refuses_rewrites_rollbacks_and_forks, capabilities_advertise_audit_proofs}`.
- The fuzz target `audit_proofs`.

## Relationships

- decided-by:: Noetform Boundary roadmap Phase 12
- extends:: [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]
- motivated-by:: [[I9 Hash-Chained Audit Outside the Sandbox]]

## Build log

- 2026-12-21: built on branch `phase12-merkle-proofs`.
  - **Code:** `execspec::merkle`, `execspec::proofs`, `audit::verify_leaves`, and `crates/broker-cli/src/cmd/proofs.rs`.
  - **CLI:** `broker audit tree-head`, `consistency`, `verify-consistency`, `audit verify --tree-heads`, `broker receipt prove` and `receipt verify --proof --tree-heads`.
  - **Also:** `AuditCmd` moved to `subcmd.rs` so `main.rs` stays under 500 lines.
  - **Local results (macOS 26):** `m12_proofs` 3/3; fuzz smoke of `audit_proofs` clean (3,411,777 runs in 61 s).
- 2026-12-21: merged into main at the owner's request (PR #14, merge commit `f0c7a04`); CI green on macOS 15/26 and Ubuntu 22.04/24.04, fuzz-smoke included. Status set to built.
- 2026-12-25: `broker witness` does the steps of "A witness that only appends" and remembers a contradiction ([[ADR-087 A Witness Knows Whose Log It Is]]).
