# Execution receipts and witnessed checkpoints (ADR-064)

Feature `exec_receipt/v1` in `broker capabilities --json`. Status: **proposal**. Nothing here is signed.

## What a receipt is for

A verifier asks for one execution and later accepts its outcome. CodeProof judging a test run is one example; a scheduler committing outputs is another. A receipt lets that verifier check three things:

1. **This outcome answers my request.** The request carries the verifier's `challenge`, and the receipt binds it. This is replay resistance: a receipt for another request, or an earlier run, does not verify against a new challenge.
2. **The host recorded this outcome.** The receipt names the session's hash-chained `session.stop` row (the anchor). Verification compares every result field that the row chains with the receipt's:
   - state, failure, outputs, executable, effective policy and its digest, exit code, signal, usage, workspace copy, start, end and evidence digest (rows written before ADR-092 have no start and end);
   - from the `session.start` row, the challenge and the workspace, workload and attempt ids.
3. **The record was not rewritten since.** A witness kept checkpoints of the log off the host. Verification requires the log to still match them.

It does **not** show who produced the receipt or the log. Before G-CRYPTO there is no signature, and the receipt says so (`authentication.status: "unauthenticated"`). In practice:

- Anyone who can write a file can make an internally consistent receipt.
- Anyone who can write the host's audit log can rewrite history that nobody witnessed.
- A receipt that claims a signature is refused, never accepted as unverified.

## Request

`challenge` (optional): 32 to 128 lowercase hex digits (16 to 64 bytes), chosen fresh by the verifier per request. It is recorded on the session's `session.start` row. A malformed challenge refuses the request (`invalid_request`).

## `broker exec --receipt PATH`

This writes a `broker.receipt/v1` beside the result, for a result that has a session (something ran) and an `evidence_digest`. An attempt whose end could not be written to the audit record has none (ADR-076): it gets no receipt, stderr says why, and the exit code is 125. A refused request runs nothing and gets no receipt; stderr says so, and the exit code is the refusal's. Example:

```json
{
  "version": "broker.receipt/v1",
  "result": { "...": "the broker.exec/v1 result, unchanged" },
  "challenge": "c0c0…",
  "anchor": {"genesis": "<64 hex>", "seq": 42, "hash": "<64 hex>"},
  "broker_version": "0.9.0",
  "receipt_digest": "sha256:…",
  "authentication": {"status": "unauthenticated", "deferred_to": "G-CRYPTO"}
}
```

`receipt_digest` is a `noetform.digest/v1` digest, domain `exec-receipt`. It covers the following fields, then an empty list reserved for extensions:

- the version;
- the workspace, workload and attempt ids;
- the session id, the state and the failure reason;
- the evidence digest;
- the challenge;
- the anchor's genesis, seq and hash;
- the broker version.

The reference is `exec_receipt` in [`../restrictions-v2/reference/digest.py`](../restrictions-v2/reference/digest.py). The vectors are `exec-receipt-*` in `reference/digest-vectors.json`. The existing `exec-evidence` digest and `policy_digest` keep their meaning: the receipt wraps them and redefines neither.

## `broker receipt verify FILE [--challenge HEX] [--witness FILE] [--audit DB]`

Exit 0 means the receipt holds against the log: this host's, or the copy given with `--audit`. The command checks:

- the digest;
- that the receipt's genesis is the log's own;
- the anchor row;
- every chained field listed above;
- the challenge, if `--challenge` is given;
- with `--witness`, the log against every checkpoint in the file.

The output says whether a checkpoint at or after the anchor covers it, whether the receipt is bound to any challenge, and that it is unauthenticated.

## Checkpoints: `broker audit checkpoint` and `broker audit verify --witness FILE`

`broker audit checkpoint` verifies the chain and prints its head as one line:

```json
{"version":"broker.checkpoint/v1","genesis":"<64 hex>","seq":1234,"hash":"<64 hex>","at":1797260000}
```

- **A witness keeps these lines off the host.** The witness can be a console, a scheduler, CodeProof, or any append-only store the host user cannot edit.
- **What verification detects.** `broker audit verify --witness FILE` fails in three cases:
  - the row at a witnessed seq is no longer the one witnessed, because history was rewritten and re-chained, which plain `audit verify` cannot see;
  - the log ends before a witnessed seq (rolled back);
  - a checkpoint is from another log.
- **An empty witness file verifies nothing** and is refused.

## Merkle proofs: checking without the log (ADR-067, feature `audit_proofs/v1`)

The audit log's chain hashes are the leaves of an RFC 9162 Merkle tree: leaf `i` is the chain hash of row `i + 1`. The tree is computed from the verified log; the log's format is unchanged.

- **`broker audit tree-head`** prints the tree over the whole log for a witness to keep:

  ```json
  {"version":"broker.tree-head/v1","genesis":"<64 hex>","size":1234,"root":"<64 hex>","at":1797260000}
  ```

- **`broker receipt prove FILE [--size N]`** writes a `broker.inclusion/v1` proof. It carries the session's `session.start` and `session.stop` rows (each row's previous chain hash and its exact chained body) and their audit paths to the tree of size `N` (default: the whole log).
- **`broker receipt verify FILE --proof P --tree-heads W [--challenge C]`** reads nothing from the host. It requires all of these:
  - the proof's head is one in `W`;
  - each row hashes into that root;
  - the anchor is the receipt's session's stop row;
  - both rows record exactly what the receipt claims.
- **`broker audit consistency --from N [--to M]`** writes a `broker.consistency/v1` proof that the tree of size `M` extends the tree of size `N`.
- **`broker audit verify-consistency PROOF --tree-heads W`** checks such a proof without the log. Its old head must be in `W`, and no head in `W` may have the new size with another root (a fork). On success it prints the new head to append to `W`. Rewrites, rollbacks and forks are refused.
- **`broker audit verify --tree-heads W`** checks the host's own log against every witnessed head.

The heads and proofs are unsigned, like everything here.

## Limits

- **No authenticity before G-CRYPTO.** A witness knows what the host showed it, over whatever channel it used. `broker witness` ([witness-v1](../witness-v1/README.md), ADR-087) keeps that per host, and `receipt verify --witnessed --host` checks a receipt against it. That convinces whoever trusts the witness, and nobody else.
- **Without a witnessed tree head, verifying an anchor needs the log.** A verifier holding a witnessed `broker.tree-head/v1` can check a receipt with a `broker.inclusion/v1` proof and nothing else (ADR-067). A verifier with neither the log nor a head can check only the receipt's internal consistency.
- **Coverage is limited to what was witnessed.** A rewrite after the last witnessed checkpoint is not detected until the next one. Witness often.
- **Content is bound at the time it was hashed.** Output files the workload may write can change after they were hashed. The receipt binds their hashes, not the files.
- **A receipt is not a verdict.** Use the failure classes (ADR-060): only `succeeded` and the `workload` class say anything about the workload.

## Questions for the owners of the trust formats

These are open. Nothing below is decided by Sandbox.

**For AegisQ (G-CRYPTO):**

1. Which signature scheme signs a receipt and a checkpoint? Would a detached signature over the canonical bytes of the receipt digest, placed in `authentication`, fit the scheme?
2. Who holds the key: AegisQ, a KMS, or a per-host key enrolled with one of them? How are trust anchors distributed to verifiers (CodeProof, IntelligenceOS, schedulers)?
3. Should the witness sign the tree heads it accepts, and nothing else be signed? ADR-087 proposes this: one key that no host has, and receipts tied to a signed head by an inclusion proof.
4. Are the domains `exec-receipt` and the reserved extension list acceptable under `noetform.digest/v1`, or does the digest scheme need its own review first?

**For CodeProof (a verifier):**

1. Will CodeProof issue a `challenge` per brokered run, and keep it until the result arrives?
2. Can CodeProof keep checkpoints, acting as a witness, and check receipts against them? Or does it need a receipt that verifies without the host's log, which requires an inclusion-proof design?
3. Which result fields must a receipt bind for a CodeProof verdict beyond those listed above? For example, the test command's own output digest.

**For IntelligenceOS (a console):** IntelligenceOS can hold checkpoints from `broker events` cursors. Should those be the witness file format, or should it keep `broker.checkpoint/v1` lines?
