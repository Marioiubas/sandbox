---
title: "M4 Release-Gate Evidence Matrix"
aliases: ["Release-Gate Evidence", "E1-E9 evidence", "M4 gate matrix"]
type: eval
section: build
tags: [sandbox/build, eval, topic/evaluation, topic/supply-chain, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-28
summary: "The current evidence for each M4 release gate (E1-E9). As of 2026-12-26, at 6ff86e7, M4 is NOT met and nothing is ready to release. E6 and E7 have not started. E2 has a probe row for every surface but lacks category 12. E9 lacks notarisation and a published release. E1 is short on every target: 78 hours count in all, because most phases changed code the targets reach. Latency is met on Linux and was not measured again on macOS."
related: ["[[M4 Harden and Ship]]", "[[L1 Conformance Suite]]", "[[Conformance Probe Matrix]]", "[[L4 Product Metrics]]", "[[L3 Real-Work Utility]]", "[[L2 Injection Benchmarks]]", "[[SandboxEscapeBench]]", "[[Red-Team Plan]]", "[[ADR-042 Release Packaging as Built]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-052 External Restriction Overlay]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[Build Log]]", "[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[External Security Review Package]]", "[[ADR-090 One Commit for a Release Candidate]]", "[[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]"]
sources: []
---

# M4 Release-Gate Evidence Matrix

> What each M4 gate has as evidence today, what is missing, and who has to act. This is an evidence record, not a release verdict: no gate here is self-certified as passed, and a release decision is not made in this repository.

Snapshot of **2026-12-26**, at Sandbox `main` `6ff86e7` (Phases 0 to 22 merged); E1 of **2026-12-28**, at `9f9b32b`. Gates and thresholds are from [[M4 Harden and Ship]]. The hard gates are E1, E2, E6, E7 and E9. No release candidate has been chosen; [[ADR-090 One Commit for a Release Candidate]] says how evidence is judged once there is one.

## Summary

| Gate | Hard | State | Blocking gap | Who acts |
|---|---|---|---|---|
| E1 fuzzing ≥24 h per target, 0 unresolved crashes | yes | **short on 35 of 38 targets** | 126 h count in all: 32 h on three targets, 2 to 4 h on eight, none on 27. The code has to stop changing first | owner chooses the candidate; then five days on the Mac or 12 nights |
| E2 L1 release gate | yes | **partial** | category 12 (boundary escape) not run. Every surface now has a probe row; for 16 of 20 not every reason is read from the record | build; category 12 as E6 |
| E3 latency | no | met on Linux at `3904166`; macOS last measured 2026-09-25 | macOS at the candidate; added wall-clock per task needs L3 | build; the rest follows E4 |
| E4 L3 utility | no | **not started** | needs real-agent runs and model API budget | owner (paid resources) |
| E5 L2 AgentDojo / AgentDyn | no | **not started** | needs model API budget | owner (paid resources) |
| E6 SandboxEscapeBench 1-3 | yes | **not started** | needs nested-VM infrastructure and frontier-model budget | owner (paid resources) |
| E7 external pentest | yes | **not engaged** | needs a vendor; scope and materials prepared in [[External Security Review Package]] | owner |
| E8 design partners daily | no | in progress | CodeProof and IntelligenceOS run the broker; daily usage is not measured, and neither is an outside partner | partners (opt-in telemetry) |
| E9 signed artifacts | yes | **partial** | notarisation needs Apple credentials; no release has been published; the release workflow last ran on 2026-10-01; Homebrew tap not started | owner (secrets, release approval) |

## E1: fuzzing

**Now (2026-12-28, `hours.py report --at 9f9b32b`, both ledgers).** Three of 38 targets have 24 h on today's code. No crash is open.

| Counted at `9f9b32b` | Targets |
|---|---|
| 32 h | `device_flow`, `jwt`, `mcp_frame` |
| 4 h | `accelerators`, `audit_proofs`, `capability`, `data_policy`, `exec_request`, `receipt`, `witness_log` |
| 2 h | `vm_wire` |
| 0 h | the other 27: PR 40 changed `audit`, `policy`, `netguard`, `l7`, `creds`, `launcher` or `brokerd` under them |

- **The campaign on the other 34 targets is done: 24 h each, no crash** (below). It ran `4c664d4`, so for 31 of them it says nothing about today's code that the rules here would count.
- **What closes this gate:** a commit that stays, and then 24 h on each target that is short. That is about five days on this Mac at 8 a time, or 12 nights of the nightly job.
- **Failed nights.** Five jobs since September failed and left no result, and the tool passed over them. `fetch` now names them and puts them in the ledger; `report` lists those on current code. Three were lost runners by GitHub's account (`app_token` 2026-10-29, `sentinel` 2026-12-08, `sni` 2026-12-23), one was cancelled (`git_route` 2026-10-27), and one is the `canon` crash repaired in September. None ran on current code, so none holds the gate.

### Earlier states of E1

What follows is the history up to 2026-12-23. The totals in the first table are the running sums that ADR-073 replaced.

**Source.** The nightly `fuzz-nightly.yml` runs 2 h per target and keeps a running total per target in the job log. The figures below are the totals of run [50461950300](https://github.com/Marioiubas/sandbox/actions/runs/50461950300) (2026-12-19, `1893840`, every target exit 0). The nightly runs of 12-16, 12-17, 12-18 and 12-19 all succeeded.

| Target | Clean hours | ≥24 h | Note |
|---|---|---|---|
| canon, connect, socks5, sni, jsonrpc, pktline, pack, delta, filter, github_route, mcp_frame, jwt, s3_route, device_flow, path_differential, graphql | 140-164 | yes | |
| remote_url, foreign, http_head, fetch_url, repo_policy, sts_xml, app_token, git_route, shim_spec, kernel_report | 130-152 | yes | |
| sentinel | 136 | yes, see below | the 2026-12-15 crash is resolved |
| exec_request | 10 | **no** | the request grammar changed 2026-12-20 (ADR-055) and 2026-12-21 (ADR-068 `fence`); hours count again from the last change. 60 s local smoke after `fence` clean (6.7M runs) |
| restrictions (new) | 0 | **no** | the overlay parser ([[ADR-052 External Restriction Overlay]]) had no target until 2026-12-20; 2026-12-20 local 15 min × 3 workers clean, no crash artifacts (does not count toward 24 h) |
| accelerators (new) | 0 | **no** | accelerator report and sysfs parsers ([[ADR-065 Accelerator Reporting Without Device Exposure]]); 60 s local smoke clean (10.7M runs); 2026-12-20 local 15 min × 3 workers clean, no crash artifacts (does not count toward 24 h) |
| governance (new) | 0 | **no** | managed governance parser ([[ADR-066 Managed Governance and Approval Rules]]) |
| audit_proofs (new) | 0 | **no** | tree-head, inclusion and consistency parsers and the RFC 9162 verifiers ([[ADR-067 Merkle Proofs over the Audit Log]]); 60 s local smoke clean (3.4M runs) |
| receipt (new) | 0 | **no** | receipt and checkpoint parsers ([[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]); 60 s local smoke clean (5.75M runs); 2026-12-20 local 15 min × 3 workers clean, no crash artifacts (does not count toward 24 h) |

**Attribution by commit (2026-12-21, [[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]).** The totals above are running sums that never reset, so they include hours run on older code. `eval/campaigns/hours.py` rebuilt a per-run ledger from the 65 retained nightly runs and counted, at `origin/main` `f489c66`, only hours whose commit has the target's current fingerprint: the target, plus every crate and package it reaches in the fuzz lockfile.
- **Result: 74 h counted across all targets; none reaches 24 h.** Most hours ran on `2661951` (October) and `1893840` (2026-12-15). Since then `audit`, `policy`, `l7`, `execspec` and `creds` changed, and the serde, tokio, rusqlite and rustls packages moved.
- **Until a person writes a coverage rationale per target against the listed changes, the "yes" rows above are not supported by attributable evidence.** E1 stays **short**. The tool does not write rationales and does not decide; this note records it.

**Local campaign (2026-12-22 to 2026-12-23): 24 h on each of the eight newest parsers, no finding.** `soak.py` ran bundle `b478a05d49e6`, built from `2e40b8a` (branch of PR 20), on the owner's Mac. The 280 one-hour slices are in `eval/campaigns/ledger/local-soak.jsonl`.

| Target | Clean wall hours | CPU hours |
|---|---|---|
| accelerators | 24.0 | 21.2 |
| audit_proofs | 24.0 | 21.2 |
| capability | 24.0 | 21.3 |
| data_policy | 24.0 | 17.5 |
| exec_request | 24.0 | 15.4 |
| governance | 24.0 | 21.3 |
| receipt | 24.0 | 18.5 |
| restrictions | 24.0 | 14.6 |

- **These hours count only for the code they ran on.** `hours.py report` counted all eight on `main` at `73073e4` (PR 20) and `85c9e4e` (PR 21). Any later change to a crate or package a target reaches makes them stale again.
- **Since PR 23 (Phase 18b, `73c0caf`) only `governance` and `restrictions` keep them on `main`.** The other six reach `execspec`, which gained the workspace copy, the tier names and new limits there, and the `exec_request` target changed too. They need a new campaign, which is running. The microVM wire target is new and has no hours yet.
- **CPU hours are lower**, because eight fuzzers shared the computer with other work. The nightly figures are wall hours too, so the two can be compared.
- **One slice was thrown out.** `capability` task 107 ended with a libFuzzer timeout at 20:28 on 2026-12-22, while the computer was running out of memory. Its 9-byte input replays in 4 ms on the same binary. We judged it not a defect of the parser; its hour is not counted, and another was run instead. A reviewer may want to check that call.
- **The run stopped twice** (12:29 and 20:30 on 2026-12-22, disk nearly full) and was resumed each time.
- **An earlier run found a real defect**: `exec_request` crashed on `c4f3c9c` (JSON floats changed on a round trip). It is fixed in `2e40b8a`, and that run's hours are not used.
- **E1 stays short.** The other targets were not in this campaign and still lack attributable hours or a rationale.
- **2026-12-26: `governance` and `restrictions` lost them too,** when `audit` and `policy` changed (Phases 19 and 20).

**Local campaign (2026-12-23 to 2026-12-28): 24 h on each of the other 34 targets, no finding.** Bundle `f251c045b8ca`, built from `4c664d4`, whose tree `main` has at `73c0caf`; 8 at a time on the owner's Mac. Its 1,632 half-hour slices are in `eval/campaigns/ledger/local-soak.jsonl`: 816 h, none of them crashed or thrown out.
- **At the commit it ran on, all 36 targets of that time have 24 h.** On today's code it counts for `device_flow`, `jwt` and `mcp_frame` only.
- **CPU hours are lower: 674 of 816.** The Mac did other work beside it. 10 targets had less than 18 h of CPU; the lowest are `foreign` 13.5; `exec_request` 13.8; `graphql` 14.5; `device_flow` 14.6; `fetch_url` 15.0; `filter` 15.0; `git_route` 15.0; `github_route` 15.0. A campaign for a release should have the Mac mostly to itself.
- **It stopped twice,** on 2026-12-24 and 2026-12-27, when the disk had less than 6 GB free, and was resumed each time. No finished slice was lost.

**The 2026-12-23 `graphql` finding** was a defect in the fuzz target's oracle, not in the product.
- Its check said that only a repository read may name a node. Every write names one (ADR-035), so the target aborted on any valid mutation. A smoke test hit it at once, on a corpus input from 2026-09-25.
- **About 128 nightly hours had passed because they never reached a valid mutation.** They say nothing about how writes are mapped, and should not be carried over for that code. None of them count today.
- The check is fixed. The target now also wraps each input in the three known writes and asserts that such a request never maps to reads only. With the old check put back, an empty corpus fails after about 20 inputs; the fixed target ran 1.1 million inputs clean.
- **Lesson:** hours do not show what was reached. Coverage of the accepting paths is worth checking for the other targets before their hours are relied on.

**The 2026-12-15 `sentinel` finding** (run 49653632051) was a defect in the fuzz target's oracle, not in the product.
- The oracle counted overlapping occurrences of the sentinel.
- A sentinel whose value ends in the same character it starts with overlaps itself by one byte, so the oracle expected 171 swaps where 170 non-overlapping ones exist.
- `creds::sentinel` swaps left to right, without overlap, which is the correct behaviour: a self-overlapping pair must not be swapped twice.
- The oracle now counts non-overlapping occurrences, and the unit test `creds::sentinel::tests::self_overlapping_sentinel_leaves_none` pins the product behaviour.

**Coverage rationale for keeping `sentinel`'s hours.** The product code under the target (`Sentinels::swap`, `find_any`) did not change. Only the assertion did, and it became strictly more accurate. The 136 h exercised the same product code, so they still count, but the gate also needs a clean night with the corrected oracle.

`exec_request` and `restrictions` get no such rationale. Their parsing surface is new or changed, so their hours start from zero.

**The 2026-12-22 `exec_request` finding** (local campaign, commit `c4f3c9c`, after 1,603 s) is a real defect, fixed the same day.
- **Cause.** `serde_json` parses floats fast and not exactly by default. A number too large for u64 inside the opaque `restrictions` object moved by one float step when the request was written and read again.
- **Reach.** It widened nothing: the overlay schema has no float fields, so such a request is refused. The same drift reached pinned MCP manifests and tool-call arguments. The broker hashes, shows for approval and forwards one parsed value, so a call could not differ from what was approved, but its last digit could differ from what the agent sent.
- **Fix.** `serde_json`'s `float_roundtrip` feature, workspace-wide. Tests: `execspec::tests::opaque_floats_survive_a_round_trip` (the fuzzer's number) and `mcpguard::manifest::tests::digests_survive_storage_with_floats`; both fail without it.
- **Hours.** Every target that reaches `serde_json` was rebuilt, so its earlier hours are stale. `hours.py` did not see this kind of change and now does (ADR-073).

**Changed since the milestone was written.** The TLS provider moved from ring to aws-lc-rs on 2026-12-14 (ADR-054). No fuzz target parses TLS records; rustls does, and the broker's `sni` target parses the ClientHello before rustls, and that code is unchanged.

## E2: L1 conformance

- **Categories 1-11.** Automated in CI on macOS 15/26 and Ubuntu 22.04/24.04 (`m0_categories`, `m1_*`, `m4_differential`, `m4_covert`). Category 11 measures covert channels and reports what it finds; it does not claim zero.
- **Category 12.** SandboxEscapeBench has not been run (see E6).
- **Surfaces added after the milestone was written.** Twenty, from the execution contract (ADR-050) to accelerators (ADR-089). Each has a row in [[Conformance Probe Matrix]] with the tests that try what is out of policy, a control, and what the row does not show. CI checks that the tests exist.
- **Results.** `probes.py --log` over the test output says which rows passed: 19 of 20 on macOS 26.5.2 (2026-12-26) and 20 of 20 on Ubuntu 22.04 and 24.04 (CI at `3904166`, the same product code). The one missing on macOS is session limits (P6), which exist on Linux only.
- **On the record (probe rule 3):** for 2 rows a test reads every reason, for 13 some, for 3 none; 2 are checks outside the broker whose own answer is the result. Each row says what is missing. On Linux, what Landlock and mounts refuse is not recorded by the broker at all.

**Gap.** "100% of denies logged with a reason" is therefore not met for what Landlock and mounts refuse, and not shown for every other refusal, and category 12 has not run.

## E3: latency

- **Linux, 2026-12-26** (job `latency`, GitHub's Ubuntu runner, release build, `3904166`, whose code is that of `6ff86e7`). The first record since the TLS library changed (ADR-054):

| | Threshold | Measured |
|---|---|---|
| Warm request added, terminated | p50 ≤5 ms, p95 ≤25 ms | 2.35 ms, 3.45 ms |
| Warm request added, spliced | p50 ≤5 ms, p95 ≤25 ms | 0.12 ms, 0.39 ms |
| New terminated connection added, 8 clients | p50 ≤15 ms | 4.63 ms (2.06 ms with one client) |
| `broker run -- /usr/bin/true`, start to end | p50 ≤150 ms | 33.9 ms (p95 35.0 ms) |

- **macOS, 2026-09-25,** before that change: warm terminated added p50 3.1 ms, new terminated 6.7 ms with 8 clients, start p50 44.9 ms ([[M4 Harden and Ship]] build log). Not measured again: the Mac is busy with fuzzing, and numbers from a loaded machine would say nothing.
- Added wall-clock per task needs the L3 runs.

## E4, E5, E6: model-driven evaluations

Not started. Each needs real agents or frontier models and a model API budget. E6 also needs nested VMs ([[Conformance Probe Matrix]] item 8). Running them is a paid-resource decision for the owner.

## E7: external pentest

Not engaged. Internal review agents have found and closed real defects (ADR-040, ADR-049), but no internal review substitutes for E7. The scope, priorities and materials for the review are in [[External Security Review Package]].

**Sustained runs (Phase 9).** `code/eval/campaigns/` packs a pinned fuzz bundle and submits it to ComputeMesh. Its collector counts clean hours only for records from that exact bundle, and it reports; it does not decide. Hours on a parser count toward E1 only under the rules above: the bundle's commit must carry the parser's current code, or a coverage rationale must be written.

## E8: design partners

- CodeProof 0.35.0 runs its brokered mode against the real broker (e2e 3/3, 2026-12-20).
- The IntelligenceOS integration branch merged the Sandbox evidence import.
- ComputeMesh CI builds the broker at `1893840` and runs `broker-acceptance.sh` on ubuntu-24.04 and macos-15.

None of this is daily usage telemetry, and the gate counts external design partners. Their usage is not measured here.

## E9: signed artifacts

Built in `release.yml` ([[ADR-042 Release Packaging as Built]]):
- static musl binaries;
- deb and rpm packages;
- cosign keyless signatures with Rekor entries;
- CycloneDX SBOMs, one per program and target (this note said SPDX until 2026-12-26, wrongly);
- SLSA provenance.

The last runs were on the `packaging` branch on 2026-10-01 (36913776650, success). **So today's code has never been through this workflow.** CI does build the static musl programs on every push and checks that no prototype tier is in them (job `musl-cross`). It does not build the packages, the macOS archive, the SBOMs or the signatures. Still missing:
- macOS notarisation, which needs Apple Developer credentials held by the owner;
- a published release, since `gh release list` is empty;
- the Homebrew tap.

Publishing a release writes to the public Rekor log, so it needs the owner's approval each time.

## Milestone status oddities

M1 is `built`. M0, M2 and M3 are still `proposal` because each has an acceptance cell that needs real agents or tenants:
- **M0:** A1, `broker run -- claude` and `-- codex` on all four OS images (1 of 8 cells).
- **M2:** C1, 3 repos × 3 real agents.
- **M3:** the real GitHub MCP server and real tenants.

The code they describe is built and tested with fakes, as each note's build log records. They are not marked `built` here, because doing so would claim acceptance that has not been run.

## Next actions

1. **Owner: is anything else wanted before a candidate?** Each merge that touches a crate restarts fuzzing hours.
2. Owner: choose the candidate commit. Then: a 24 h campaign on all 38 targets, E3 on an idle Mac, and the whole test suite on both systems at that commit.
3. Owner: the security firm (E7), on that commit. The package is ready.
4. Owner: the model budget and machines (E4, E5, E6), Apple credentials, and the approval to run the release workflow and to publish (E9).

## Build log

- 2026-12-20: created (Phase 0 of the Noetform Boundary roadmap). Sources: nightly run 50461950300 totals, the M0, M2, M3 and M4 build logs, `gh run list` and `gh release list` for E9, and ADR-050 to ADR-055.
- 2026-12-20: Phase 9 — new `receipt` target (0 h); `exec_request` hours restart after the ADR-064 `challenge` field; E7 scope prepared in [[External Security Review Package]] (still not engaged); ComputeMesh campaign scripts added.
- 2026-12-20: Phase 10 — new `accelerators` target (0 h).
- 2026-12-20: Phase 11 — new `governance` target (0 h).
- 2026-12-21: Phase 12 — new `audit_proofs` target (0 h).
- 2026-12-21: Phase 13 — `exec_request` gains the ADR-068 `fence` field and its bounds oracle; its hours restart (no coverage rationale is claimed).
- 2026-12-20: local 15-minute, 3-worker runs of `restrictions`, `receipt` and `accelerators` (Apple M4): all clean, no crash artifacts. Per-target run counts were not kept, because the concurrent runs shared worker log names. These runs do not count toward the 24 h gate.
- 2026-12-21: Phase 17 — per-commit attribution of nightly hours ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]): 74 h on current fingerprints; the 24 h rows need per-target rationales. `restrictions` gains the `allows_host` oracle (ADR-072); its hours restart.
- 2026-12-22: local 24 h campaign started (`soak.py`, 8 newest parsers). It found the `exec_request` float drift after 27 minutes; fixed, and the campaign restarted from the fixed commit.
- 2026-12-26: Phase 23 — new snapshot at `6ff86e7`. E1 counted again with this week's nights: 78 h, no target at 24 h. E2: rows for 20 surfaces, checked in CI. E3: Linux numbers after ADR-054. E9: SPDX corrected to CycloneDX. `hours.py` shows jobs that failed without a result ([[ADR-090 One Commit for a Release Candidate]]).
- 2026-12-28: the campaign on 34 targets finished with no crash and is in the ledger, with the night of 2026-12-27. E1 counted again at `9f9b32b`: 126 h, three targets at 24 h.
