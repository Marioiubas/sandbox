---
title: "ADR-076 The Audit Record Decides What Is Revoked"
aliases: ["ADR-076", "audit agreement", "T1 to T6", "deciding gate"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/audit, topic/lifecycle, invariant/i9]
status: built
confidence: medium
created: 2026-12-24
updated: 2026-12-25
summary: "The audit log and the broker's behaviour could disagree: an attempt revoked while its outputs were hashed was reported succeeded, a revocation on record could fail to take effect, a refused renewal extended a lease, and an end that was not on record was reported succeeded. Now a revocation on the audit record is in force, also after a failed write or a crash; an attempt's last look for a revocation, its session.stop row and its answer are one step to revocations; a lease is extended only after its row; and an attempt whose end could not be recorded did not succeed. What happens when a revocation itself cannot be recorded is ADR-077."
related: ["[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-060 Execution Evidence and Training Workloads]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-068 Attempt Fencing for Scheduled Workloads]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-075 Jailed Firecracker on a Copied Workspace]]", "[[I2 Fail-Closed Launch]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]", "[[ADR-077 Revoking Stops Work the Log Cannot Record]]", "[[ADR-086 Fleet Revocation and Editions of Managed Files]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/revocation.rs", "code/crates/brokerd/src/revocation/watch.rs", "code/crates/brokerd/src/delegation.rs", "code/crates/brokerd/src/state_file.rs", "code/crates/brokerd/src/lease.rs", "code/crates/brokerd/src/exec/ending.rs", "code/crates/brokerd/src/session/running.rs", "code/crates/brokerd/src/server/agreement_tests.rs", "code/tests/conformance/tests/m16_agreement.rs"]
---

# ADR-076 The Audit Record Decides What Is Revoked

> What the audit record says was revoked is revoked, and an attempt succeeded only if the record says so before any revocation that covers it.

## Status

Built and merged at the owner's request (PR 26, `bcc877a`, 2026-12-24). AI reviewers read it; no person has.

## Context

The Chronos session reported six disagreements between the audit log and the broker's behaviour at `b5bd38c`. No attacker is needed, and nothing left its sandbox. All six reproduce here.

| | What happened | Verdict |
|---|---|---|
| T1 | `session.revoked` is written, the revocation file cannot be replaced. The caller gets an error, and the attempt runs on and succeeds. | Defect |
| T2 | brokerd dies between that row and that file. After a restart the revoked attempt starts again. | Defect |
| T3 | `lease.renewed` cannot be written. The caller gets an error, and the lease is extended all the same. | Defect |
| T4 | `session.stop` cannot be written. The caller gets `succeeded`, and nothing in the log is wrong. | Defect |
| T5 | `session.revoked` cannot be written. The revocation is refused and the attempt runs on. | Followed from I9; changed by ADR-077 |
| T6 | An attempt has exited and its outputs are being hashed. It is revoked, `broker revoke` exits 0, and it is then reported `succeeded`. No fault is needed. | Defect |

They broke promises of [[ADR-063 Lifecycle Races Found by the Chronos Model]] (no `succeeded` after a covering revocation), [[ADR-071 Expiring Leases for Cross-Host Fencing]] (every renewal is a row) and [[ADR-060 Execution Evidence and Training Workloads]] (the evidence digest is on the stop row).

Found on the way, with the same causes, and repaired too:

- Revoking a **capability** had the order of T1 and T2. Issuing one left a row for a capability that was never stored.
- An attempt that ended **between** a revocation's row and its file succeeded, without any fault.
- An `approval.granted` row could be written **after** a revocation had completed.
- A **clock** that ran ahead while another revocation was stored lifted the earlier one for good.
- A **lease** that lapsed, or a **newer attempt** that took the fence, during the hashing did not decide the result.
- A revocation with a **short time to live** could expire before the result was written, and then did not count.

## Decision

1. **On record means in force.** The row still comes first (I9). The state file now only saves reading the log.
   - It is in force from the row on, not from the file on ([[ADR-088 In Force from the Row On]]). Until 2026-12-25 running sessions were told only after the file was replaced.
   - If the file cannot be replaced after the row, the revocation is held in the daemon's memory, running sessions are told, and the caller gets success. A refusal (exit 1) means that nothing was revoked, though what runs may be stopped (ADR-077). A lost connection (exit 125) means that the outcome is unknown, and the CLI says so.
   - A starting daemon reads the revocations on its audit record and puts in force what the file does not have, before it admits anything. If it cannot read one, it does not serve (I2). It stops what earlier daemons left running before that, so a daemon that cannot serve leaves no orphan. The same holds for capabilities.
   - A capability on record as issued that is not in the store cannot be used, and a `capability.revoked` row says so.
2. **One step for the last look and the result.** A gate (`revocation::deciding`, `revocation::revoking`) has two sides.
   - A revocation holds it alone from its row until it is in force. A claim of a higher fence has no row: it writes its file first and then takes the gate to tell older attempts. Neither holds it while a file is written ([[ADR-088 In Force from the Row On]]).
   - An ending attempt holds it from its last look, through its `session.stop` row, until its answer is in the caller's socket. An approval holds it from its checks until it is granted. These do not exclude each other.
   - Outputs are hashed before the gate is taken, so a large output does not delay a revocation. An attempt revoked meanwhile is judged again, without outputs.
3. **A time to live limits later starts.** A revocation made while an attempt starts, runs or ends counts for that attempt even if it expires first (`revocation::watch`). One that had run out before the attempt was requested does not, however long its file took ([[ADR-088 In Force from the Row On]]). That holds for an approval too since [[ADR-080 What Is Left of an Attempt That Is Over]].
4. **A lease is extended after its row.** If the lease lapses while the row is written, it is not revived. The row is there, the caller gets an error, and the attempt ends as `lease_expired`.
5. **No row, no success.** If the stop row cannot be written, `succeeded` becomes `error`/`broker_unavailable`, without outputs and without an evidence digest. Any other end keeps its state and reason, says that it is not on record, and has no digest either.
6. **Expired revocations are dropped by number** (the newest 1,024 stay), not by age.
7. **Outputs from a workspace copy** (ADR-075, prototype only) are written beside their places before the gate and renamed into place inside it. An attempt that is revoked, superseded or out of lease changes no file of the workspace.

8. **Asked again right before the launch.** An attempt may wait up to 30 s for the one it supersedes. If it was revoked meanwhile, or its lease lapsed, nothing of it runs (`refused`, `revoked` or `lease_expired`).
9. **A client that leaves during the start** no longer leaves a session that nobody supervises. The session ends like any other whose client is gone, with its `session.stop` row. Before, brokerd dropped it: on macOS the workload ran on, and a later `broker revoke` exited 0 and stopped nothing.

## T5: decided separately

"Recorded first" and "always stoppable" cannot both hold while the log cannot be written. The owner decided that what runs is stopped without claiming a revocation: [[ADR-077 Revoking Stops Work the Log Cannot Record]], which also lists the options that were not taken.

## Limits

- **An answer on its way.** An attempt whose result was on record before the revocation keeps it. Its answer is in the caller's socket by then, but the caller may read it, or the CLI may write its result file, after the revocation. A very large answer may not fit in the socket at once. The order of the rows in the log is what decides.
- **Leases are about time.** The last look at the lease and the row are not one step for the clock. A row that waits (up to 5 s for a held lock) may be written after the lease lapsed.
- **Published, and then not on record.** With a workspace copy, the renames come before the row. If the row then fails, the outputs are in the workspace and the result says `error`.
- **A slow log.** A revocation waits for rows of attempts that are ending, and they wait for it: about the log's own 5 s busy limit each. Several revocations wait one after another. Deadlines, leases and revocations on record are no longer noticed late because of it ([[ADR-078 Ends Do Not Wait for Other Work]]).
- **An end that is not on record stays that way.** `broker audit verify` still finds nothing wrong with a session that has a start and no stop, because a crash leaves the same. brokerd's own log names the session.
- **A commit that failed and reached the disk.** If SQLite reports a revocation's commit as failed and the row turns out to be there after a restart, the revocation is in force from then on.
- **`broker doctor`** asks the running daemon, which also counts what is only in its memory. Without one, or with an older one, it says "at least" and why. Capabilities are not in that count.
- **After a downgrade** an older broker does not read revocations from the log. One that was never in the file is then not in force.
- **Outputs from a workspace copy** (prototype) are hashed in the guest's copy and wait in the workspace until the last step. Another session that may write there can replace one in between. A crash there leaves files named `.broker-output-*`.
- **Revoking the session of a pinned MCP server** by its id did not end it here; it does since [[ADR-078 Ends Do Not Wait for Other Work]].
- **Fences and the clock.** `fences.json` drops marks by age, so a clock more than 7 days ahead can still lose one. Not repaired here.
- **macOS, a daemon killed during a launch.** The caller does not know the session yet, and a workload that was already told to start runs on until the next daemon's sweep. ADR-063 states this limit. It is unchanged.

## Alternatives

| Alternative | Why not |
|---|---|
| Look once more just before the row | It makes the window smaller and does not close it. |
| File first, then row | A revocation would take effect before it is recorded (I9), and a crash between them would leave one that nobody can explain. |
| Append a "revocation failed" row after a failed store | The disk that refused the file may refuse the row, and a crash writes neither. |
| Read the log at every check instead of keeping a file | A query per check, for state that changes rarely. The file stays as a cache. |
| One lock for everything that ends | Attempts that end together would no longer share one commit of the log. |
| Keep the revocations in `audit.db` as a table | One transaction for the row and the state is the cleanest form. It changes the log's format and its writers, and every reader of the file. Worth considering later. |

## Consequences

- `broker revoke` now succeeds where it used to report an error after a failed store. Its promise is the same: exit 0 means revoked.
- A result may have a `session_id` and no `evidence_digest`. `broker exec --receipt` gives no receipt for it.
- `audit.db` gains an index on `kind`. The chain and the row format are unchanged, and an older broker opens the file as before. The first start on a large log builds the index.
- After an upgrade, revocations that are on record and unexpired but were lost before (T2) come back in force.

## Invariants affected

None is weakened.

- [[I2 Fail-Closed Launch]]: stricter. A daemon that cannot put its recorded revocations in force does not serve.
- [[I9 Hash-Chained Audit Outside the Sandbox]]: stricter. Renewals now also follow their row, and an end without a row is no verdict.

## Tests

In `brokerd`:

- `server::agreement_tests` drives real attempts through the server with an unconfined backend. Each order is forced: a trigger in `audit.db` refuses rows of one kind, a directory in the way refuses the file, and the test holds a lock that teardown needs.
- `delegation::tests`, `revocation::tests::a_clock_that_ran_ahead_lifts_no_revocation`, `approvals::tests::no_grant_is_recorded_after_a_revocation_that_completed`, `lease::tests::only_a_recorded_renewal_of_a_lease_still_held_extends_it`.

Elsewhere:

- `microvm::copy::tests::staged_outputs_are_in_place_only_once_committed`.
- `m16_agreement`, end to end with the real binaries and sandbox: T6 with 150 MB of outputs, and T2 with brokerd killed.

### Negative controls

First, the tests ran on the unchanged code of `b5bd38c` (commit `9de9b48` holds them): the ten that show T1 to T4, T6 and the cases found on the way failed, and the one that pinned T5 as it was passed. Against binaries without the repair, both `m16_agreement` tests fail. The T2 test stops there at its first check, so the crash itself is shown on the old code only by the test in `brokerd`.

Then each part of the finished repair was broken on its own (2026-12-24, macOS). Every break was noticed:

| Break | Tests that fail |
|---|---|
| No second look after the outputs are hashed | six of `agreement_tests`, among them T6 |
| Revocations do not take the gate | `an_attempt_that_ends_inside_a_revocation_is_revoked`, `no_grant_is_recorded_after_a_revocation_that_completed` |
| A revocation that is not in the file is forgotten | `a_revocation_on_record_holds_though_its_file_was_not_written` (T1) |
| The same for capabilities | `a_capability_revocation_on_record_holds_though_its_file_was_not_written` |
| No recovery at start | `a_daemon_starts_with_what_its_audit_record_revoked`, `removing_an_unreadable_revocation_file_lifts_nothing_on_record` |
| Capability recovery gives up on an unreadable file | `a_file_that_was_unreadable_at_start_lifts_no_revocation` |
| Expired revocations are dropped by age | `a_clock_that_ran_ahead_lifts_no_revocation` |
| A running attempt does not see expired revocations | `a_revocation_that_expires_while_the_attempt_ends_still_decides_it` |
| The lease is extended before its row | `only_a_recorded_renewal_of_a_lease_still_held_extends_it`, `a_renewal_that_is_not_on_record_extends_nothing` (T3) |
| A failed stop row is ignored | `an_attempt_whose_end_is_not_on_record_did_not_succeed` (T4) |

The test that runs many attempts against revocations with nothing arranged (`whichever_is_on_record_first_decides`) does not notice a missing gate: that window is too small to hit by chance. The two tests in the second row force it.

## Relationships

- extends:: [[ADR-063 Lifecycle Races Found by the Chronos Model]]
- extends:: [[ADR-071 Expiring Leases for Cross-Host Fencing]]
- extends:: [[ADR-061 Console Interfaces for IntelligenceOS]]
- extended by:: [[ADR-088 In Force from the Row On]]

## Build log

- 2026-12-24: built on the local branch `audit-agreement`, from `b5bd38c`. Kept local until the owner asked to publish it the same day; then merged with `main` at `2ec73fe` (PR 25, which takes the lease before the launch).
  - **Local results (macOS 26, arm64, debug):** all 72 test binaries of the workspace pass (676 tests, 2 ignored), clippy with `-D warnings` and fmt are clean. In the first full run one new test failed: its capability expired a second before its request. The test was wrong and is corrected; the `brokerd` library then passed 3 of 3 runs.
  - **With the microVM prototype's feature:** the library tests of `brokerd`, `launcher` and `microvm` pass on macOS.
  - **Not run:** Linux, CI, the prototype on KVM, and a full disk (the tests refuse the write in other ways).
  - **First review:** one AI review of the first version found six points: an expired or dropped revocation could still miss a running attempt, capability recovery ignored an unreadable file, outputs from a copy were published while the gate was held and before the last word, one wrong comment, and duplicate entries. All are fixed or listed under Limits.
  - **Cost:** on a log of 100,000 rows, reading one kind of row takes 0.5 ms with the new index and 49 ms without; building the index took 0.11 s once (SQLite alone, outside the broker).
  - **After merging `main` and adding [[ADR-077 Revoking Stops Work the Log Cannot Record]]:** all 72 test binaries pass on macOS (679 tests, 2 ignored); clippy is clean for the default build and for both prototype features; fmt is clean.
  - **Second review (2026-12-24):** three AI reviewers who had not written the code read it on PR 26, each with its own scope (order and crashes; invariants and abuse; tests and claims). They found no way around the gate. Fixed after it:
    - a refused `broker revoke` with an unreadable file ended every session on the host (new in ADR-077's change, found by all three);
    - points 8 and 9 above, both older than this ADR;
    - a daemon that could not serve did not sweep first;
    - a revocation with a very short time to live could be missed by a session that started between two of its steps;
    - the list of watched revocations grew on a host that was never idle;
    - a session's stop row could name very many repositories (now 32 and a total), and a row too large to write is an end that is not on record;
    - the contract's promise about errors, two tests that could pass without the case they name, and one that passed without recovery.

    Each code fix was taken out again on its own, and a test noticed, except the cap on the names in a row, which has no test. No person has reviewed this.
  - **After the second review:** all 72 test binaries pass on macOS (688 tests, 2 ignored); clippy is clean for the default build and both prototype features; the library tests of `brokerd`, `launcher` and `microvm` pass with the microVM feature. The version before these fixes (`5768cb9`) passed CI on Linux and macOS.
- 2026-12-24: merged (PR 26, `bcc877a`) after CI passed on Linux and macOS. Found later and repaired: `broker doctor` said "0 in force" when a revocation was only in the daemon's memory (T8), and two daemons could overlap ([[ADR-079 One Daemon per State Directory]]).
- 2026-12-24: point 3 did not hold for approvals: `broker approve` asked only which revocations are in force now. Repaired ([[ADR-080 What Is Left of an Attempt That Is Over]]).
- 2026-12-25: the fleet's revocation list follows the same rule: on record first, then in force ([[ADR-086 Fleet Revocation and Editions of Managed Files]]).
- 2026-12-25: what runs was told of a revocation only once its file was replaced (T20, found by the Chronos session). Repaired: [[ADR-088 In Force from the Row On]].
