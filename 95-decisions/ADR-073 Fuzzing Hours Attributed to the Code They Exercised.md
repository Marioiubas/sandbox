---
title: "ADR-073 Fuzzing Hours Attributed to the Code They Exercised"
aliases: ["ADR-073", "Phase 17", "fuzz-hours ledger", "fuzzing hours attribution", "continuous adversarial assurance"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/evaluation, topic/fuzzing, milestone/m4]
status: built
confidence: medium
created: 2026-12-21
updated: 2026-12-30
summary: "Roadmap Phase 17 (the part that needs no owner compute). The nightly per-target fuzzing total never resets, so it counts hours run on older code toward today's code, which M4 E1 forbids without a coverage rationale. hours.py ties every nightly run to its commit and counts a target's hours only on its current fingerprint: the target source plus every crate and package it reaches in the fuzz lockfile. Backfilled from 65 retained nightly runs (1769 records): of about 3,470 hours, 74 fall on the fingerprints of origin/main f489c66; no target reaches 24 h there without a person's rationale. Chronos lease counterexamples are mapped to Sandbox regression tests where the host can enforce them."
related: ["[[M4 Release-Gate Evidence Matrix]]", "[[M4 Harden and Ship]]", "[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[ADR-071 Expiring Leases for Cross-Host Fencing]]", "[[ADR-072 Deny Precedence Across Policy Layers]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/eval/campaigns/hours.py", "code/eval/campaigns/test_hours.py", "code/eval/campaigns/ledger/fuzz-nightly.jsonl", "code/eval/campaigns/README.md", "code/tests/fuzz/fuzz_targets/restrictions.rs", ".github/workflows/ci.yml"]
---

# ADR-073 Fuzzing Hours Attributed to the Code They Exercised

> An hour of fuzzing is evidence only about the code it ran against.

## Status

Built (2026-12-23; merged in PR 20, `73073e4`). Proposed 2026-12-21. Phase 17 of the roadmap: continuous adversarial assurance.
- **Built here:** the parts that need no new compute.
- **Not done:**
  - long campaigns on a commit that stays. Every target but `fleet_revocations` and `witness_log` had 24 h on the code of its time (2026-12-22 to 2026-12-28);
  - CodeProof regression evidence, which is CodeProof's to produce;
  - any decision about whether hours count. That belongs to the [[M4 Release-Gate Evidence Matrix]] and its owners.

## Context

`fuzz-nightly.yml` fuzzes each target for 2 h a night and keeps one running total per target, cached between runs. The total never resets. The matrix read those totals (126-166 h) as E1 evidence and corrected by hand for the parsers it knew had changed (`exec_request`, `sentinel`).

M4 E1 and the owner's rule both say historical hours do not count for materially changed parsing code without an explicit coverage rationale. A hand-kept list of "parsers that changed" misses changes in the crates a target links (`audit`, `policy`, `l7`) and in its third-party packages.

## Decision

- **A ledger, not a total.** `hours.py fetch` reads each nightly run's per-target line (`<target>: <s> s this run (exit <code>)`) and the run's commit from the GitHub run logs. It writes them to `eval/campaigns/ledger/fuzz-nightly.jsonl`, which is committed because the logs expire after 90 days.
- **Fingerprint per target and commit.** It covers:
  - the target's source;
  - the fuzz crate's `[dependencies]` lines and the root manifest's `[workspace.dependencies]` lines for the packages it reaches (they choose features, which no lockfile records; the root lines were added 2026-12-22);
  - every package the target reaches in `tests/fuzz/Cargo.lock`, starting from the crates it names. Workspace crates count by the git ids of their `src/` and `Cargo.toml`; others by version, source and checksum.
  An unresolvable package is recorded as such.
- **Counting.** `hours.py report --at REV` counts a run's seconds only when its commit has REV's fingerprint for that target.
  - A non-zero exit on the current fingerprint is an unresolved crash.
  - Stale hours are listed with the components that changed: the exact subject a coverage rationale must address.
- **Carry-over only by a person.** Hours cross fingerprints only through an entry `{target, from, to, rationale, by}` in a carry-over file. An entry with an empty rationale or no author is ignored. The tool never writes one.
- **Coarse on purpose.** Crate granularity can discard hours a reviewer would keep (for example, `canon` uses only `audit::Reason`, yet any `audit` change makes its hours stale). It never counts hours a finer analysis would drop.

## Observed (2026-12-21, at `origin/main` `f489c66`)

- **Backfill:** 65 nightly runs retained (2026-10-13 to 2026-12-21), 1,769 records, about 3,473 h. Two runs' logs were already gone.
- **The runs fall on only four commits.** The nightly fuzzes `main`, and most hours ran on `2661951` (October) and `1893840` (2026-12-15).
- **Counted at `f489c66`: 74 h across all 35 targets; no target reaches 24 h.**
  - Typical stale causes: `audit`, `policy`, `l7`, `execspec` and `creds` changed. The serde family, `tokio`, `rusqlite` and `rustls` moved versions. The fuzz crate gained its `hex` and `sha2` dependency lines.
  - `device_flow` comes closest: 14 h counted; its 114 stale hours differ only in the serde packages.
- **Not a crash finding.** No unresolved crash on a current fingerprint. The 2026-12-15 `sentinel` failure was on an older fingerprint and is resolved (matrix).

This does **not** say the earlier hours are worthless. It says each carry-over needs a person's rationale against the listed changes, which the matrix did not record.

## Chronos counterexamples as regression mapping

The Chronos model of [[ADR-071 Expiring Leases for Cross-Host Fencing]] (Chronos ADR-0058, draft) found counterexamples for four configurations:

| Counterexample | Who must prevent it | Sandbox regression |
|---|---|---|
| `rule+fences-only` (host does not end lapsed attempts): X1 and E1 broken | the host | `m15_leases::an_unrenewed_lease_ends_the_attempt`; negative control: with the lease tick disabled it fails |
| a lapsed lease revived by renewal | the host | `m15_leases::renewals_keep_the_attempt_running_and_only_its_fence_renews` (lapsed is not revived) |
| `early-reassign`: reassignment before lease + skew + teardown | the scheduler | none possible on the host; documented rule in the execution contract |
| `rule+skew-beyond-bound`: actual skew above the assumed bound | the operator's clock discipline | none possible; documented assumption |
| `rule` E1 with an unchecked receiver | external receivers (they must check fences) | none possible; documented in ADR-071 |

## Also

- **`restrictions` fuzz target.** Gained an oracle for Phase 16's `Overlay::allows_host`: it never panics, every listed host is allowed, a catch-all never is, and an empty list allows nothing. It ran 60 s locally, clean (956k runs). Its hours restart.
- **CI.** `test_hours.py` runs on every push: 10 tests on a synthetic repository.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Reset the nightly total on any commit | Loses hours that an unrelated change (docs, another crate) did not affect. Most hours would be lost. |
| File-level or function-level attribution (coverage maps) | More precise but needs instrumented builds per commit and a coverage store. A later refinement can replace the fingerprint without changing the ledger. |
| Let the tool decide carry-over from diff size | A probabilistic or heuristic judgement widening evidence; the rule asks for an explicit rationale by a person. |

## Invariants affected

None. This changes evidence accounting, not enforcement.

## Tests

- `python3 -I code/eval/campaigns/test_hours.py`: 10 tests, including:
  - transitive dependency changes stale a target's hours; unreachable lock changes do not;
  - feature choices in the fuzz crate count;
  - crashes on current code fail; carry-over needs a rationale and an author;
  - the log parser ignores the echo template.
- **Negative control:** without the dependency walk, 2 tests fail (transitive change, reachable package).

## Relationships

- decided-by:: owner directive, Phase 17 (2026-12-21)
- refines:: [[M4 Release-Gate Evidence Matrix]] (E1 evidence)

## Build log

- 2026-12-21: built on branch `phase17-assurance`, stacked on Phase 16 (PR 19).
- 2026-12-22: fingerprints now include the root `[workspace.dependencies]` lines of reachable packages. Turning on `serde_json`'s `float_roundtrip` there changed the code under test without changing any fingerprint. Test: `test_features_chosen_in_the_workspace_manifest_are_part_of_the_fingerprint`.
- 2026-12-22: `soak.py` runs a bundle on one computer in resumable one-hour slices; slices the computer slept through do not count.
- 2026-12-23: `hours.py import` adds a local or ComputeMesh campaign to the ledger, under the commit its bundle was built from. It takes only records of exactly those binaries, refuses a bundle built from uncommitted changes, and keeps tasks that did not end cleanly. `report` reads several ledgers. Four tests; each of the three rules has a negative control. First use: 24 h on each of eight parsers at `2e40b8a` ([[M4 Release-Gate Evidence Matrix]]).
- 2026-12-23: merged (PR 20, `73073e4`) after CI passed on Linux and macOS. `hours.py report --at origin/main` counts 24.0 h for eight targets and none for the other 27. Status `built`.
- 2026-12-23: fix, two crates were missing from the fingerprints. `hours.py` knew only the crates that the root `[workspace.dependencies]` names, so it recorded `brokerd` and `microvm` by version and not by source. A change in `brokerd` left the fingerprints of `fetch_url`, `jsonrpc` and `kernel_report` as they were, and one in `microvm` that of `vm_wire`: their hours would have counted for code they had not run. Every directory of `crates/` is now read, and a local package the script cannot find matches only the same `code/` tree. Two tests, both failing on the old script. At `b5bd38c` the verdict of every target is the same with either script, so no hours recorded as counted were wrong. The other 32 fingerprints are unchanged.
- 2026-12-26: a run whose log GitHub no longer gives as a whole is read job by job, and a job that failed without a result is recorded with exit `unknown`; on current code it holds the gate until a person explains it ([[ADR-090 One Commit for a Release Candidate]]). A report takes about 25 s instead of 200: git is asked each question once.
- 2026-12-28: second local campaign imported: 34 targets, 24 h each at `4c664d4`, no crash. At `9f9b32b` three of them still count ([[M4 Release-Gate Evidence Matrix]]).
- 2026-12-30: files that a crate compiles in from outside its `src/` are part of the fingerprint, and a crash in a slice that was set aside is a finding until it is explained in its record ([[ADR-093 What the Second Debugging Round Found]]).
