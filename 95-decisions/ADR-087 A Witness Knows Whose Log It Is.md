---
title: "ADR-087 A Witness Knows Whose Log It Is"
aliases: ["ADR-087", "Phase 21 execution evidence", "broker witness", "broker.witness/v1", "witness file"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/identity, invariant/i9]
status: built
confidence: medium
created: 2026-12-25
updated: 2026-12-26
summary: "broker witness runs on another machine and follows the audit logs of the hosts its operator enrols. It asks a host over a channel the operator trusts, such as ssh, for its log's tree head and a proof that the log only grew, and keeps both the answer and the time by its own clock. A log that was replaced, shortened or rewritten contradicts what was witnessed; that is remembered for good, and receipts from that host are then refused. broker receipt verify --witnessed --host checks a receipt against this and says whose log has it and since when. Nothing is signed: what a signature has to cover is written down for the G-CRYPTO decision."
related: ["[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[ADR-067 Merkle Proofs over the Audit Log]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[ADR-086 Fleet Revocation and Editions of Managed Files]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[Audit Recorder and Event Schema]]", "[[Open Questions and Unverified Claims]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/execspec/src/witness.rs", "code/crates/broker-cli/src/cmd/witness.rs", "code/crates/broker-cli/src/cmd/receipt.rs", "code/tests/conformance/tests/m21_witness.rs", "code/tests/fuzz/fuzz_targets/witness_log.rs"]
---

# ADR-087 A Witness Knows Whose Log It Is

> A receipt says what a log recorded. The witness says whose log that is, and since when it has been so.

## Status

Built (roadmap Phase 21); merged with PR 31 (`5db559e`, 2026-12-26) on the owner's word. AI agents wrote and reviewed it. No person has reviewed it.

## Context

The roadmap calls this phase "authenticated execution evidence" and says that it depends on G-CRYPTO: the signature scheme, who holds the keys, and how a verifier learns whom to trust. That decision is not made, and nothing here does new cryptography before it is.

[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]] and [[ADR-067 Merkle Proofs over the Audit Log]] left two gaps that need no signature:

- **Nobody says whose log it is.** A receipt and a tree head name a log by its genesis, a random number. A verifier could not tell the build server's log from one somebody made up this morning.
- **Nobody is the witness.** ADR-067 describes one that keeps tree heads and accepts only growth. In practice that was a text file and five commands to run by hand in the right order. A contradiction was an error message, and gone afterwards.

## Decision

1. **`broker witness`** runs on a machine that the hosts cannot write to. It needs no `brokerd` there. The hosts need nothing new either: it uses `broker audit tree-head` and `broker audit consistency`, which they have had since ADR-067.
2. **`enrol`** gives a host a name and records its log's tree head. The operator says how to reach it, for example `-- ssh build-1 broker`. So who answers is decided by ssh and its host keys, not by the broker. It prints the log's genesis, to compare on the host itself.
3. **`update`** asks again. The log may be as it was, or longer with a proof. The proof has to start from the root the witness has, not from one the host names.
4. **A contradiction** is another log (`another_log`), a shorter one (`rolled_back`) or changed rows (`rewritten`). It is written down, and the record ends there. Showing the old log again does not repair it. To start afresh, the operator enrols the host under another name.
5. **No answer** is not a contradiction. An unreachable host, an error, or an answer that is not the document asked for or not a well-formed proof, records nothing. The host's record gets old, and `status --max-age` reports that.
6. **The file.** One `<host>.witness` per host, with one `broker.witness/v1` line per look: the name, when the witness asked and when it had the answer (by its own clock), genesis, size and root. Of the looks at one size it keeps the first and the last. It is parsed strictly, replaced as a whole, and believed only if nobody else can write it or its directory.
7. **`broker receipt verify FILE --proof P --witnessed DIR --host NAME`** accepts a receipt only if its anchor is in the log known by that name and that log never contradicted itself. It then says by when the host showed a log that reaches the anchor, and when it last showed one that did not. Any other combination of these options is refused and never answered with a lesser check.
8. **A contradiction is not lost.** It is reported and recorded also when the witness's clock went back, and growth leaves room for it in a file that is nearly full. What a host sends is escaped before it reaches the terminal.

## What a signature would have to cover

For the owner and AegisQ, before G-CRYPTO is decided. Nothing of this is built.

- **What to sign.** One tree head covers every row before it, and an inclusion proof ties a receipt to a tree head. So signing tree heads is enough, and receipts need no signature of their own.
- **Who signs.** The witness, not the host. The broker runs as the host's user, so that user could use any key it has, and a signature by it would prove nothing against that user. The witness is a separate machine with a separate operator.
- **Proposal.** The witness signs each line it accepts, with one key held by AegisQ or a KMS. A verifier then needs that one key, and neither the witness's files nor a key for each host.
- **Still to decide:** the scheme (also whether it has to resist quantum computers), who holds and replaces the key, and how verifiers get to know it.

## Alternatives

| Alternative | Why not |
|---|---|
| Sign receipts on the host | It decides G-CRYPTO on the side, and the host's user could sign anything. |
| A server the hosts report to | It needs authenticated hosts, a protocol and an operator. Asking over ssh uses what is there. |
| Hosts push their tree heads | Then the host decides when it is looked at, and someone has to notice when it stops. |
| Publish tree heads in a public transparency log | It is an outside service and shows when a company works. The owner would have to decide that. |
| Forgive a contradiction when the old log is back | Then a host could show one log to the witness and another to everybody else, in turns. |
| Treat no answer as a contradiction | A network fault would end a host's record for good. |

## Limits

- **Nothing is signed.** The file convinces whoever trusts the witness's machine, its operator and the channel. It convinces nobody else.
- **The host writes its own rows.** Someone who controls the host's account can have the log say what they like from the start. The witness shows only that it was not changed after it was seen.
- **What happens between two looks** and is undone before the second is not seen. Look often.
- **"Did not"** is about the log the host showed at that time. It could have held rows back.
- **The first look is trusted.** Compare the genesis on the host.
- **Restoring a host from a backup** is a contradiction as well. The witness cannot tell why a log became shorter. The same could happen if a host loses power and its disk loses the last rows; on macOS the log is not written with `F_FULLFSYNC` (not tried).
- **The proof names a size.** `broker receipt prove --size` must be given a size the witness has seen, as `broker witness status --json` prints it.
- **Two witnesses are not compared** with each other.
- **Large logs** are read as a whole for each answer (ADR-067).

## Invariants

- **I9** extended: that a log was deleted and begun again, or rewritten, is noticed and remembered on another machine. This also covers a limit of [[ADR-086 Fleet Revocation and Editions of Managed Files]]: whoever deletes the log to make a host forget the editions it has had is noticed, though not stopped.
- No invariant is weakened. The new commands start no session and change nothing on a host.

## Tests

- `m21_witness` (3, end to end), `execspec::witness::tests` (9, with a property test: every rewrite of a witnessed row is noticed), `broker-cli` `cmd::witness::tests` (5) and `cmd::receipt::tests` (1).
- The fuzz target `witness_log`.

## Build log

- 2026-12-25: built on branch `phase21-witness`.
- 2026-12-25: an AI review found nine faults; eight are repaired and the ninth, which is only suspected, is a limit above (loss of power on macOS). The worst: `receipt verify --witnessed D --host H --audit L` dropped the first two options without a word and checked only the log it was given, because clap waives a required option that conflicts with one that is present.
- 2026-12-25: checked on macOS 26.5.2 at `afa917e`: 80 test binaries, 822 passed, 0 failed, 2 ignored; `witness_log` ran 2,744,878 times in 60 s without a crash; 21 deliberate breaks, all noticed. One of them showed first that no test failed when lines were allowed after a contradiction; that test was added. The Linux code was type-checked and not run here.
- 2026-12-26: merged (PR 31, `5db559e`) on the owner's word, with CI green on macOS and Linux at `3b5dbc5`.
