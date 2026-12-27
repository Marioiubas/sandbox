---
title: "ADR-090 One Commit for a Release Candidate"
aliases: ["ADR-090", "Phase 23", "release candidate", "candidate freeze", "probe rows"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/evaluation, topic/fuzzing, topic/supply-chain, milestone/m4]
status: built
confidence: medium
created: 2026-12-26
updated: 2026-12-27
summary: "Roadmap Phase 23, the part that is not the owner's or an outside party's. The release gates are judged at one commit, the candidate, and evidence counts there only if it ran on that commit or on code that is the same for what it shows. This matters now: at 6ff86e7 no fuzz target has 24 h, 30 of 38 have 2 h, and for 31 of the 34 targets of the campaign that is still running, the code has changed since it began. Every surface added since ADR-050 has a probe row that names its tests and its control, checked in CI. A nightly fuzz job that fails without a result is on record as unknown and holds the gate until a person explains it. No candidate is chosen here and nothing is declared ready."
related: ["[[M4 Release-Gate Evidence Matrix]]", "[[M4 Harden and Ship]]", "[[Conformance Probe Matrix]]", "[[L1 Conformance Suite]]", "[[Risk Register]]", "[[External Security Review Package]]", "[[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]", "[[ADR-042 Release Packaging as Built]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/tests/conformance/probes.toml", "code/eval/release/probes.py", "code/eval/release/test_probes.py", "code/eval/campaigns/hours.py", "code/tests/conformance/src/record.rs", ".github/workflows/ci.yml"]
---

# ADR-090 One Commit for a Release Candidate

> Evidence about another version of the code is not evidence about the one that ships.

## Status

Built (PR 38, merged 2026-12-26 as `80cfd08`). AI agents wrote it. No person has reviewed it.

## Context

Phase 23 is release qualification. Four of the five hard gates of [[M4 Harden and Ship]] need somebody else: a security firm (E7), machines and a model budget (E6, and with it category 12 of E2), Apple credentials and the owner's word (E9). What is left is to say truthfully where the rest stands. Three things were in the way.

1. **Fuzzing hours never add up.** Hours count only for the code they ran on ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]). Most phases changed a crate that many targets reach. At `6ff86e7`, after more than 4,000 h in all, 78 h count: 6 h for three targets, 2 h for thirty and none for five. The campaign on 34 targets that began on 2026-12-23 runs `4c664d4`. For 31 of them the code has changed since, so those hours will not count for `main`. The other three (`mcp_frame`, `jwt`, `device_flow`) are the same.
2. **The probe matrix ended in October.** Twenty surfaces were added after it, from the execution contract to the witness. Their tests exist. Nobody could say from the matrix which test tries what, and whether a control goes with it.
3. **A failed night was invisible.** One missing job log makes GitHub refuse the log of the whole run. `hours.py` then left out the whole night and printed one line. So the failure of `sni` on 2026-12-23 was in no report.

## Decision

- **One commit is the candidate.** Every gate is judged at it. For each piece of evidence the matrix names the commit it ran on. If that is another commit, it counts only when what it shows is the same there: for fuzzing the fingerprint of ADR-073, otherwise a rationale that a person writes.
- **After the candidate is chosen, only repairs go in.** A repair makes a new candidate. What has to be done again follows from what it touched:

| Gate | Again after a repair |
|---|---|
| E1 fuzzing | the targets whose fingerprint changed |
| E2 conformance | all of it; it takes minutes |
| E3 latency | all of it; it takes minutes |
| E6 boundary escape | if the launcher or a sandbox profile changed |
| E7 external review | what the reviewer says, for the part that changed |
| E9 artifacts | all of it; they are built from the commit |

- **The order:** merge everything that is wanted, choose the commit, then start the long runs. Not the other way round.
- **Probe rows are data, and checked.** `tests/conformance/probes.toml` has one row per surface: what is out of policy, the tests that try it, the control, where the reason is read from the record, and what the row does not show. `eval/release/probes.py --check` runs in CI. `--log` says from the output of `cargo test` which rows passed.
- **A job that failed and left no result is recorded** with exit `unknown` and no hours. On the current code, or on code whose hours are carried over, it holds the gate until an entry `{target, run, rationale, by}` explains it. A person writes that entry; the tool never does.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Count the hours of the last months together | It is what ADR-073 found wrong: most of them ran on code of October. |
| A finer fingerprint, by function or by covered line | It would keep more hours. It would also need trust in a coverage tool for a hard gate. A person can carry hours over with a rationale instead. |
| Stop the running campaign | The owner's directive is to let it finish. It can still find a defect that is there today. |
| Write the probe rows into the note by hand | That is how the matrix came to end in October. |
| Treat a lost runner as harmless | It looks the same as a target that eats the machine's memory. |

## Consequences

- **Long runs start late and once.** On this Mac, 24 h for 38 targets at 8 a time are about five days without another change. The nightly job alone needs 12 nights.
- **A change in `audit` restarts most targets,** because they reach it for one type. That type could live in a crate of its own; not done here, since it would restart them too.
- **A new surface needs a row.** CI checks the rows that are there. It cannot see a surface that nobody wrote down.

## Limits

- **No candidate is chosen here.** That is the owner's choice, and so is every release.
- **A passed row says no more than its tests do.** A test that misses its prerequisites prints that it skipped, and passes. Where that is known, the row says so.
- **Few rows are fully on the record** (rule 3 of the matrix). For 2 rows a test reads every reason, for 13 some of them, for 3 none, and 2 are checks outside the broker. Mostly it is the tests that do not look, not the broker that does not write. What the kernel refuses under Landlock and mounts is not written by the broker at all.
- **One row, session limits, can only be shown on Linux.** The other 19 are shown on both systems, some by other tests on each.
- **`hours.py fetch` reads the last attempt of a run.** If somebody ran a night again after a crash, it says so and no more.
- **The unknown nights:** of five, three were lost runners by GitHub's account (`app_token` 2026-10-29, `sentinel` 2026-12-08, `sni` 2026-12-23), one was cancelled (`git_route` 2026-10-27), and one is the `canon` crash that was repaired in September. None ran on code that is current.

## Invariants affected

- [[I9 Hash-Chained Audit Outside the Sandbox]]: fifteen tests now also read from the record why a launch was refused or an attempt ended. Nothing else about it changed.
- None is weakened. No product code changed.

## Relationships

- decided-by:: the owner's directive on Phases 19 to 23
- extends:: [[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]
- motivated-by:: [[M4 Release-Gate Evidence Matrix]]
- evaluated-by:: [[Conformance Probe Matrix]]

## Build log

- 2026-12-26: created. `probes.toml` with 20 rows naming 81 tests; `probes.py` with 4 tests of its own; `hours.py` reads jobs one by one, records unknown ends, and answers in 25 s instead of 200; the ledger has the nights up to 2026-12-26.
- 2026-12-26: an AI agent that had not written it reviewed it and found real faults, all repaired:
  - Row P15 named a test that shows the opposite: without a fence, an attempt runs again once its revocation has expired. That is a known limit (ADR-068 is the answer), and the row now says so.
  - Eight rows said "on the record" of reasons that no test reads. Six tests now read them; the rest of the claims was taken back. The checker has a "no" now and refuses a "partly" without a test.
  - `hours.py` hid a crash on older code whose hours were carried over. It blocks now. The tool had this fault since ADR-073; no hours were ever carried over.
  - `--log` called a row passed when only one of its tests had run. Now each has to, except those for another operating system.
- 2026-12-26: rows judged with `--log`: macOS 26.5.2 19 of 20 (session limits exist on Linux only); Ubuntu 22.04 and 24.04 20 of 20, from the CI logs of `3904166`, whose product code is the same.
- 2026-12-26: checked on macOS 26.5.2: 845 tests in 81 test binaries passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean; 17 tests of `hours.py` and 4 of `probes.py`. The Linux code was type-checked, not run here. No product code changed.
- 2026-12-27: merged as PR 38 (`80cfd08`).
