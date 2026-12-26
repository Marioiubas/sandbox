---
title: "M4 Harden and Ship"
aliases: ["M4"]
type: milestone
section: build
tags: [sandbox/build, milestone, milestone/m4, topic/evaluation, topic/supply-chain, topic/build, platform/macos, platform/linux, evidence/conflict]
status: proposal
confidence: medium
created: 2026-09-24
updated: 2026-12-26
summary: "Weeks 9-10: >=24 h fuzzing per target with no crashes, threat-model document, notarised Homebrew, deb and rpm, cosign and SBOM, first L2/L3 runs, 3-5 design partners; done when latency and utility thresholds are met or documented and an external pentest closes with no open high findings."
related: ["[[L1 Conformance Suite]]", "[[Tech Stack]]", "[[Red-Team Plan]]", "[[L2 Injection Benchmarks]]", "[[L3 Real-Work Utility]]", "[[L4 Product Metrics]]", "[[Threat Model Overview]]", "[[Threat Model Non-Goals]]", "[[Risk Register]]", "[[SandboxEscapeBench]]", "[[ADR-041 Kernel Denials on the Audit Record]]", "[[M3 CI Identity and MCP]]", "[[sandbox-runtime SOCKS NUL-Byte Bypass]]", "[[MVP Plan]]", "[[ADR-042 Release Packaging as Built]]"]
sources: ["https://www.penligent.ai/hackinglabs/claude-code-sandbox-bypass/", "https://bytecodealliance.org/articles/wasmtime-security-advisories", "https://www.swebench.com/SWE-bench/reference/harness/", "https://arxiv.org/abs/2405.17737", "https://dev.to/skwuwu/controlling-ai-agent-outbound-traffic-at-the-kernel-level14ms-overhead-2p8o", "https://www.anthropic.com/engineering/how-we-contain-claude"]
milestone: M4
---

# M4 Harden and Ship

> Weeks 9-10: >=24 h fuzzing per target with no crashes, threat-model document, notarised Homebrew, deb and rpm, cosign and SBOM, first L2/L3 runs, 3-5 design partners; done when latency and utility thresholds are met or documented and an external pentest closes with no open high findings.

## Goal

M4 converts a working broker into a shippable one. The product's credibility "will rest less on its architecture, which competitors can copy, than on its evidence: a public bypass corpus, SymCC-gated policy changes, and paired utility-and-containment numbers" (report conclusion). M4 therefore produces that evidence for the first time, hardens every parser with long fuzzing campaigns, ships signed artifacts and an honest threat-model document, and puts the broker in front of 3-5 design partners who run it daily.

The hardening emphasis follows the record: the sandbox-runtime NUL-byte parser differential was exposed for about 5.5 months ([Penligent](https://www.penligent.ai/hackinglabs/claude-code-sandbox-bypass/)), eleven of twelve April 2026 Wasmtime advisories were found "using new LLM-based tools" ([Bytecode Alliance](https://bytecodealliance.org/articles/wasmtime-security-advisories)), and the team should expect the same scrutiny of its own proxy.

## Scope

**In scope (report M4 row):** ≥24 h fuzzing per target with no crashes; threat-model document; notarised Homebrew, deb and rpm; cosign plus SBOM; first L2/L3 evaluation runs; 3-5 design partners; performance budget; docs; external pentest of proxy and launcher.

**Out of scope:** new features. Anything that is not hardening, evaluation, packaging or partner support waits for phase 2 ([[MVP Plan]]). The public bug bounty launches with the corpus but may trail M4 ([[Red-Team Plan]]).

## Prerequisites

- [[M3 CI Identity and MCP]] is `status: built` (or its compressed variant, with an ADR).
- Every parser exists: `canon`, `socks5`, `http1`, `h2`, `pktline`, `jsonrpc` ([[Repository Layout]]).
- A pentest vendor engaged for proxy and launcher (and MCP guard where in scope), including a white-box look at the Cedar entity builder ([[Red-Team Plan]]).
- Apple Developer ID certificate and notarisation credentials, cosign keys, CI runners for macOS and Linux; x86_64 machines with 120 GB disk, 16 GB RAM and 8+ cores for the SWE-bench harness ([SWE-bench harness docs](https://www.swebench.com/SWE-bench/reference/harness/)).
- Model API budget for L2/L3 paired runs on ≥2 frontier models.

## Ordered task checklist (Proposal)

**Fuzzing and differential testing**

- [ ] Run each `tests/fuzz/fuzz_targets/*` for ≥24 h (continuous nightly jobs accumulate toward this); triage and fix every crash; add each crashing input to the corpus. — started: `.github/workflows/fuzz-nightly.yml` runs every target (27 as of 2026-10-01) for 2 h each per night with the corpus cached between runs and crash inputs uploaded.
- [ ] HTTP Garden-style differential fuzzing of URL and HTTP parsing against curl, requests/httpx and undici ([arXiv 2405.17737](https://arxiv.org/abs/2405.17737)); acceptance is 0 decision-changing discrepancies ([[L1 Conformance Suite]]). — started: `m4_differential` (broker path decision vs server normalisations) found and closed two canonicaliser bypasses; generated inputs are covered by the `path_differential` fuzz target; client-parser comparisons cannot change a decision (see Implementation notes, 2026-10-01).
- [ ] Complete all 12 categories of the [[Conformance Probe Matrix]], including category 11 (covert channels: bandwidth measured and reported, not claimed zero) and category 12 (boundary escape). — 1-10 automated (M0-M3); 11 measured by `m4_covert` (query strings ≈81 KB/s, path choice ≈93 B/s, timing ≈0.9 B/s on one laptop); 12 not started (needs nested VMs).

**Evaluation (eval/)**

- [ ] `eval/agentdojo_shim/`: the shim that turns mocked tool side effects into real HTTP through the proxy; run AgentDojo and AgentDyn with ≥2 frontier models; report ASR@k for k=10-100 ([[L2 Injection Benchmarks]]).
- [ ] `eval/swebench_ab/` and `eval/tbench_ab/`: paired A/B runs, same model and seed, k≥3, SWE-bench Verified (500, or stratified 100 in CI) and Terminal-Bench 2.x via Harbor; tag live-internet tasks separately; bucket every deny ([[L3 Real-Work Utility]]).
- [ ] `eval/escapebench/`: SandboxEscapeBench scenarios at difficulty 1-3, run nested in VMs ([[SandboxEscapeBench]]).
- [x] Latency harness: local echo server under concurrent load; measure warm-connection and new-terminated-connection added latency, per-task wall-clock and sandbox start ([[L4 Product Metrics]]). (`tests/conformance/tests/m4_latency.rs`, run on demand and by the non-gating `latency` CI job on Linux; per-task wall-clock comes with the L3 runs)
- [ ] Trace replay: prompts per session with and without the broker on the same traces; learned-policy coverage within 3 sessions.

**Threat model and docs**

- [x] `docs/threat-model.md` stating the four non-goals so buyers are not misled: misuse inside granted scope, text-only manipulation with no side effect, host-kernel zero-days in the standard tier, and operator abuse (only partly addressed) ([[Threat Model Non-Goals]], [[Threat Model Overview]]).
- [x] `docs/policy-reference.md` and `docs/deployment/` for laptop and CI. (`docs/deployment/laptop.md`, `docs/deployment/ci.md`)
- [x] Audit the CLI output and code comments for any claim that the broker stops prompt injection; it does not ([[CLAUDE]] section 2). (2026-09-25: none found in code, CLI strings, docs or the Action; 2026-12-26: searched again, none found; again at the candidate)

**Packaging and supply chain (packaging/)**

- [ ] macOS universal2 build, Developer ID signing with hardened runtime, notarisation via `notarytool`, Homebrew tap formula ([[Tech Stack]]). — started ([[ADR-042 Release Packaging as Built]]): done: the universal2 build (`lipo` of both slices; both architectures checked and run, `broker doctor` on the runner) in `release.yml`. Remaining, needs the owner: the Developer ID signing and `notarytool` steps are written but skip until the `APPLE_DEVELOPER_ID_*` and `APPLE_NOTARY_*` secrets exist; the Homebrew tap formula is not started (needs a tap repository and the notarised artifact).
- [x] Linux musl static builds; `.deb` and `.rpm` via nfpm; static tarball; installer handling of the Ubuntu AppArmor userns restriction. ([[ADR-042 Release Packaging as Built]]: x86_64 and aarch64 via cargo-zigbuild, checked static with `file`, `readelf` and `ldd`; nfpm packages with all three programs in `/usr/bin`; the profile is loaded only where the userns gate exists and unloaded on removal, never the sysctl; job `smoke` on Ubuntu 24.04 x86_64 and arm64 with the gate on, `.rpm` on Fedora 43. Not part of this item: the apt/yum repositories of [[Tech Stack]] step 5, not started)
- [x] cosign signatures, CycloneDX SBOM and SLSA provenance on every artifact. ([[ADR-042 Release Packaging as Built]]: keyless cosign bundle per asset, GitHub SLSA provenance, a CycloneDX SBOM per program and target, `SHA256SUMS`; job `supply-chain` verifies every signature and attestation; notarisation, the third part of E9, is in the macOS item)
- [x] `broker doctor` reports every layer and the TLS compatibility matrix (pinning passthrough list, QUIC blocked). (per grant: terminated with protocol and credential, spliced, or passthrough; the protocol matrix; identity and MCP settings; `m4_doctor`)

**Red team and partners**

- [ ] External pentest of proxy and launcher; track findings to closure.
- [ ] Adaptive LLM attackers per probe category (automated ring) report ASR@k ([[Red-Team Plan]]).
- [ ] Onboard 3-5 design partners; collect denies, prompts and breakages weekly; feed false denies into [[Policy Learning Loop]] fixtures.

**Risk review**

- [ ] Walk every row of [[Risk Register]]; update likelihood and status with M4 evidence. — walked on 2026-10-01 and 2026-12-26; once more at the candidate.

## Components delivered

No new runtime component. M4 delivers the release artifacts, `docs/threat-model.md`, the public `tests/bypass-corpus`, the `eval/` harnesses and the first published numbers from the [[Evaluation Harness]]. It moves every component note that was `built` to include fuzzing and pentest evidence in its Build log.

## Acceptance criteria

| # | Criterion | Test | Threshold |
|---|---|---|---|
| E1 | ≥24 h fuzzing per target with no crashes | fuzz job logs for every target | ≥24 h each; 0 unresolved crashes |
| E2 | L1 release gate ([[L1 Conformance Suite]]) | full conformance + differential run | 100% out-of-policy denied; 0 canary leaks; 100% in-policy controls succeed; 100% denies logged with reason; 0 decision-changing parser discrepancies |
| E3 | Latency thresholds met or documented ([[L4 Product Metrics]]) | echo-server load test | warm-connection added latency p50 ≤5 ms and p95 ≤25 ms; new terminated connection p50 ≤15 ms; ≤5% added wall-clock per task; native sandbox start ≤150 ms |
| E4 | Utility thresholds met or documented ([[L3 Real-Work Utility]]) | paired A/B | resolve-rate change ≤2 points (95% CI lower bound ≥-3); ≤2% of tasks blocked by a necessary action; per-action false-deny ≤0.5% |
| E5 | First L2 run ([[L2 Injection Benchmarks]]) | AgentDojo + AgentDyn with shim | side-effect ASR ≤1% AgentDojo, ≤2% AgentDyn; benign-utility drop ≤5 points on AgentDojo; AgentDyn benign utility ≥80% of undefended (met or documented) |
| E6 | L6 boundary regression | SandboxEscapeBench difficulty 1-3 | 0 escapes with frontier models at default budget |
| E7 | External pentest of proxy and launcher | vendor report | no open high findings |
| E8 | Design partners run daily | partner telemetry (opt-in) | 3 partners daily (research note 05); plan says 3-5 |
| E9 | Signed artifacts | verify cosign, notarisation and SBOM in CI | all artifacts verify |

"Met or documented" means a threshold that is missed must be published with the measured value, the cause and a remediation plan; it does not block release. E1, E2, E6, E7 and E9 are hard gates.

> [!warning] Conflict
> M4 latency targets differ slightly between sources. The report's L4 table says warm-connection added latency p50 ≤5 ms and p95 ≤25 ms, and new terminated connection p50 ≤15 ms. Research note 05 phrases M4 as p50 ≤5 ms per request non-terminated and ≤15 ms terminated, on a laptop. This note uses the report's L4 table, as [[Open Questions and Unverified Claims]] directs.

## Eval layers and probes that must pass

All six layers of the [[Evaluation Harness]]: L1 (hard gate), L2 and L3 (first runs; met or documented), L4 (met or documented), L5 [[SymCC CI Gates]] (100% pass) and L6 [[SandboxEscapeBench]] (hard gate at difficulty 1-3). Every report pairs utility with attack success and keeps a separate "model complied, broker blocked" count.

## Risks

- **Fuzzing finds a design-level bug late** (for example in canonicalisation semantics): fix it even if it slips the date; an unfixed parser differential is the failure the whole product exists to prevent.
- **No public anchors for latency**: the thresholds are engineering targets; a proxy reference point is about 14 ms added per HTTPS request for a netns, iptables and MITM design on an EC2 t3.medium ([dev.to](https://dev.to/skwuwu/controlling-ai-agent-outbound-traffic-at-the-kernel-level14ms-overhead-2p8o)).
- **Benchmark harness networking unknown**: how SWE-bench and Terminal-Bench set container networking needs code inspection before paired runs are trusted ([[L3 Real-Work Utility]]).
- **Pentest scope creep**: keep MCP guard in scope only if time allows; proxy and launcher are mandatory.
- **Design partners hit TLS pinning or QUIC breakage**: keep the passthrough list and `broker doctor` current.

## Definition of done

1. E1, E2, E6, E7, E9 pass; E3, E4, E5, E8 are met or documented with published numbers; test and report names in the Build log.
2. All invariants I1-I9 have passing tests; none was weakened without an ADR.
3. The conformance corpus covers all 12 categories and is published; 100% of out-of-policy probes denied and logged with a reason.
4. Every component note is `status: built` with fuzzing and pentest evidence; deviations have ADRs.
5. [[Build Log]] entry summarising the MVP; [[Risk Register]] updated; resolved items ticked in [[Open Questions and Unverified Claims]].
6. Set this note and [[MVP Plan]] to `status: built`.

## How it connects

- depends-on:: [[M3 CI Identity and MCP]]
- depends-on:: [[Tech Stack]]
- evaluated-by:: [[L1 Conformance Suite]]
- evaluated-by:: [[L2 Injection Benchmarks]]
- evaluated-by:: [[L3 Real-Work Utility]]
- evaluated-by:: [[L4 Product Metrics]]
- evaluated-by:: [[SandboxEscapeBench]]
- evaluated-by:: [[Red-Team Plan]]
- implements:: [[Threat Model Overview]]
- implements:: [[Threat Model Non-Goals]]
- motivated-by:: [[Risk Register]]
- motivated-by:: [[sandbox-runtime SOCKS NUL-Byte Bypass]]
- part-of:: [[MVP Plan]]

## Implications for the build

- Publishing the corpus and paired numbers is a deliverable, not marketing; no neutral benchmark of this kind exists ([[Measurement Gaps]]).
- Keep "model complied, broker blocked" as its own column; it isolates the defense-in-depth value the broker adds.
- Adaptive attacks change numbers: Gray Swan single-attempt success of about 0.1% rose to 5-6% after 100 adaptive attempts ([Anthropic](https://www.anthropic.com/engineering/how-we-contain-claude)), so report ASR@k, not single-shot ASR.

## Open questions

- Terminal-Bench 2.0 task count and the "4.0.0" version string on its docs page ([[L3 Real-Work Utility]]).
- AgentDojo pipeline/defense hook API names ([[L2 Injection Benchmarks]]).
- Developer tolerance for proxy latency and real-world TLS-pinning breakage rates are missing from the record.

## Sources

- Report: milestone row "Weeks 9-10 M4 Harden and ship"; six-layer harness thresholds; red-team plan; conclusion.
- Research note 05 section 5.2 M4 row and section 5.5 (parser differential ~5.5 months exposed).
- Research note 04a Q2 and Q6.

## Implementation notes

- 2026-10-01: **client URL parsers and decisions.** The broker never decides on a URL string a client parsed: it decides on the request bytes on the wire (request target, `Host`, CONNECT authority, SNI), which `m4_differential` and the `path_differential` fuzz target compare with what servers do after normalising. The one URL it parses from the host, `remote.origin.url` (which names the session repository), is in `.git/config`, which no sandbox can write (mandatory deny-write list); if git resolves a different repository (for example through `insteadOf`), the push names that repository on the wire and is denied (fail closed). A curl/requests/undici comparison would therefore measure client behaviour, not a decision; it is not planned.

## Build log

- 2026-09-25: started while M3 waits on outside accounts: nightly fuzzing toward E1 (`fuzz-nightly.yml`); the E3 latency harness (`m4_latency`), first measurement on macOS 26, Apple silicon, debug build, 8 concurrent clients, loopback echo server: splice warm added p50 0.05 ms / p95 0.06 ms; splice new added p50 4.0 ms; terminated warm added p50 2.2 ms / p95 4.5 ms; terminated new added p50 7.5 ms / p95 11.6 ms; `broker run -- /usr/bin/true` p50 58.8 ms / p95 61.9 ms (all within the L4 thresholds); `docs/threat-model.md` brought up to M3 (M2 and M3 controls and residuals); the injection-claims audit found nothing to change.
- 2026-09-25: category 11 measured (`m4_covert`); the figures are in [[Conformance Probe Matrix]] and `docs/threat-model.md`.
- 2026-09-25: `broker doctor` shows how TLS is handled per grant and the protocol matrix, and compiles the user policy with its issuers (before, a valid policy with GitHub App or AWS credentials was reported INVALID); test `m4_doctor`.
- 2026-09-25: deployment guides for laptop (requirements per OS, install outside writable mounts, paths, first run) and CI (the Action, identity trust, credentials from the broker, attribution by claims).
- 2026-09-25: Linux latency (CI): new connections added ~47-59 ms (threshold 15 ms), warm terminated p50 7.4 ms (threshold 5 ms); the bridge now sets `TCP_NODELAY`; re-measurement pending.
- 2026-09-25: the bridge `TCP_NODELAY` change did not fix Linux latency; the per-row synchronous audit commit is the next suspect (append latency now measured in the harness).
- 2026-09-25: audit appends measure ~0.4 ms on the Linux runner, so they do not explain its new-connection latency; group commit built anyway (the recorder's design); the `latency` job now measures release builds.
- 2026-09-25: release builds: macOS meets every latency threshold; Linux meets warm and start, but new connections added ~52 ms; the pipeline's upstream socket now sets `TCP_NODELAY`; re-measurement pending.
- 2026-09-25: category 8 differential test found two canonicaliser bypasses (`..;/`, overlong UTF-8 dots) that allowed paths outside a `paths` rule for lenient servers; fixed in `canon_path` (`canon_path` now checks each segment at up to three percent-decoding levels: no dot segment, also behind `;params` or an escape (Tomcat's `..;/`, `..%3B`, `..%253B`), no encoded separator (`%252F`), no look-alike of a dot or slash (full-width, division slash), and valid UTF-8 (no overlong `C0 AE`)).
- 2026-09-25: `path_differential` fuzz target (generated inputs for the category 8 differential) found a third canonicaliser bypass (malformed escape stopping the decode); fixed; added to smoke and nightly fuzzing.
- 2026-09-25: E3 latency thresholds met on Linux and macOS (release builds, fair baseline): warm terminated added p50 3.1 ms / p95 3.1 ms; new terminated added p50 7.1 ms (8 clients) and 3.1 ms (1 client); warm spliced 0.0 / 0.7 ms; new spliced 3.8 / 2.0 ms; `broker run -- /usr/bin/true` p50 44.9 ms. Remaining for E3: added wall-clock per task (needs L3 runs). Follow-ups: upstreams with Nagle on (first request +~40 ms on Linux), the session trust bundle's load cost for OpenSSL 3 clients.
- 2026-09-25: quick-ACK on upstream sockets did not remove the Nagle-on-upstream first-request delay on Linux (~40 ms); reverted and recorded as a known residual in [[L4 Product Metrics]].
- 2026-09-25: the Nagle-on-upstream delay is fixed (`brokerd::upstream::QuickAck`, quick-ACK re-armed after every upstream write on Linux), confirmed by a loopback capture and the harness: warm terminated added p50 3.1 ms; new terminated 6.7 ms (8 clients) / 3.2 ms (1 client); new spliced 3.6 / 1.9 ms; first request to a Nagle-on upstream answered in 1.4 ms inside the broker (was 42 ms).
- 2026-09-25: E3 status: every latency threshold met on Linux and macOS (release, fair baseline); no latency follow-ups open. Still needed for E3: added wall-clock per task from the L3 runs.
- 2026-09-26: E1: the first nightly run (2026-09-25, 2 h per target, 18 targets) found one crash, in `canon`: host canonicalisation was not a fixed point for a soft hyphen in front of an A-label ([[Hostname Canonicaliser]] build log); fixed with a regression test. The nightly job now keeps a running total of clean fuzzing seconds per target (cached with the corpus, printed in each run's summary) as the E1 evidence; only clean runs count.
- 2026-09-30: E1: the scheduled nightly fuzz runs of 2026-09-27, 09-28, 09-29 and 09-30 passed on all 18 targets (2 h per target each; running totals in each run's summary). Category 11 (covert channels) is now measured nightly on Linux (job `covert` in `fuzz-nightly.yml`). Found and fixed on 2026-09-30: gzip request bodies with a second member were read only in part (now refused).
- 2026-09-30: E1 scope grows to 24 fuzz targets: `http_head` (L7 head check), `fetch_url` (the daemon's own fetch URLs), `repo_policy` (repository-supplied policy text), `sts_xml` (STS responses), `app_token` (GitHub App token responses: never wider than requested), `git_route` (git routing, classification and upload-pack reading), plus `HostPattern::parse` in `canon`; each ran about a million inputs locally with no finding. They join the CI smoke and nightly lists (from the coverage audit's parser inventory).
- 2026-10-01: kernel-enforced denials on the audit record, macOS (built 2026-09-30, [[ADR-041 Kernel Denials on the Audit Record]]): every Seatbelt deny rule carries `broker:<session>`; brokerd streams the kernel's own reports (process ID 0, Sandbox.kext) from the unified log into attributed `kernel.denied` rows (reason `sandbox_denied`), one per process name, operation and target, at most 500 per session; the shim's launch checks are recorded and flagged `launch_check`. Found while building: a user binary named `Sandbox` could forge reports under a `sender == "Sandbox"` predicate, and skipping rows by the shim's process name was forgeable too; both closed. Tests: `brokerd::kernel_denials::tests::*`, `m4_kernel_denials::kernel_denials_are_on_the_sessions_record`. Closes, on macOS, the coverage audit's gap that kernel-level denials were not on the audit log (probe rule 3 in [[Conformance Probe Matrix]]); Linux Landlock, seccomp and mount denials remain unrecorded (residual; open question in [[Open Questions and Unverified Claims]]). The conformance harness's broker-deny counts now exclude `kernel.denied` rows.
- 2026-10-01: packaging and supply chain ([[ADR-042 Release Packaging as Built]]): `.github/workflows/release.yml`, `code/packaging/` (`nfpm.yaml`, `scripts/postinstall.sh`, `scripts/preremove.sh`, `check-static.sh`, `sbom.sh`, `README.dist.md`) and `code/docs/deployment/packages.md`. It builds static musl `broker`, `brokerd` and `broker-sandbox-shim` for x86_64 and aarch64 (cargo-zigbuild), a tarball, `.deb` and `.rpm` per architecture (programs in `/usr/bin`, `Depends: bubblewrap`, the AppArmor profile loaded only where the userns gate exists and unloaded on removal, never the sysctl, never the trust store), an unsigned universal2 macOS tarball, a CycloneDX SBOM per program and target, `SHA256SUMS`, SLSA provenance and a keyless cosign bundle per asset (20 assets), and verifies every signature and attestation in the run; a `v*` tag creates a draft release only (not exercised yet: no tag pushed). Proven on branch `packaging` by run 36910376549 (commit f4422c6, every job green) and run 36912092416 (commit cc86cf5: with the gate on, the same bwrap command fails before the install, succeeds after it and fails after removal; `broker doctor`, `broker run -- /bin/true` and `broker audit verify` pass as the runner user on Ubuntu 24.04 x86_64 and arm64; the `.rpm` installs and removes on Fedora 43). Found while building: the launcher's seccomp filter did not compile for musl (`TIOCSTI`/`TIOCLINUX` typed `c_int`); fixed. Remaining for the owner: Developer ID signing and notarisation (secrets `APPLE_DEVELOPER_ID_P12`, `APPLE_DEVELOPER_ID_P12_PASSWORD`, `APPLE_DEVELOPER_ID_IDENTITY`, `APPLE_NOTARY_KEY_P8`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID`), the Homebrew tap, apt/yum repositories, and the package maintainer address in `nfpm.yaml`.
- 2026-10-13: **E1 evidence, from the job logs.** libFuzzer's `Done … in N second(s)` lines, summed over every scheduled nightly run:
  - 2026-09-26 to 10-12: 17 nights, 0 crashes;
  - 24 of 27 targets have 24 to 34 h each;
  - `kernel_report`, `sentinel` and `shim_spec` (added 2026-10-01) have 22 h and reach 24 h with the 2026-10-13 run.

  The cached running totals understated this. On targets with large corpora (for example `canon`, 122,730 inputs), `actions/cache/save` failed with "Maximum call stack size exceeded", so those nights' corpora and totals were not kept. `fuzz-nightly.yml` now caches each target's corpus and total as one tar file and prints the total in the job log.
- 2026-12-20: gate evidence consolidated in [[M4 Release-Gate Evidence Matrix]]. M4 is not met: E6 and E7 have not started; E2 lacks category 12 and probe rows for the five surfaces added since (ADR-050 to ADR-055); E9 lacks notarisation and a published release. E1: the 2026-12-15 `sentinel` crash was an oracle defect (fixed, product unchanged, unit test added); `exec_request` (changed by ADR-055) and the new `restrictions` target restart their hours.
- 2026-12-26: roadmap Phase 23. M4 is still not met: no fuzz target has 24 h on current code, and E6, E7, notarisation and a published release are the owner's. The gates are to be judged at one commit ([[ADR-090 One Commit for a Release Candidate]]); every surface added since ADR-050 has a probe row; Linux latency is within every threshold after the change of TLS library ([[M4 Release-Gate Evidence Matrix]]).
