---
title: "Build Log"
aliases: ["Changelog"]
type: meta
section: meta
tags: [sandbox/meta, meta, topic/build]
status: verified
confidence: high
created: 2026-09-24
updated: 2027-01-02
summary: "Chronological, append-only log Claude Code writes while building: date, milestone, what changed, notes updated, ADRs created, test status."
related: ["[[CLAUDE]]", "[[MVP Plan]]", "[[M0 Contained Run]]", "[[M1 Secrets Outside]]", "[[M2 Policy Audit and Learn]]", "[[M3 CI Identity and MCP]]", "[[M4 Harden and Ship]]", "[[Dashboard]]"]
sources: []
---

# Build Log

Append-only. One entry per work session, newest at the bottom. Never rewrite past entries; correct them with a new entry that links back. The current milestone is the first of [[M0 Contained Run]], [[M1 Secrets Outside]], [[M2 Policy Audit and Learn]], [[M3 CI Identity and MCP]], [[M4 Harden and Ship]] whose status is not `built` (see [[Dashboard]]).

## Entry template

Copy this block for each session:

```markdown
### YYYY-MM-DD: <short title>

- **Milestone:** [[M0 Contained Run]]
- **Goal of the session:** 
- **Built:** crates, modules, commands (with `code/...` paths)
- **Tests:** added / passing / failing (names); conformance probes added (category numbers)
- **Invariants touched:** I1-I9 affected and how each is still enforced
- **Notes updated:** [[...]] (status changes, Build log sections added)
- **ADRs created or changed:** [[ADR-0NN ...]]
- **Open questions resolved or raised:** link [[Open Questions and Unverified Claims]] entries
- **Next step:** 
```

## Milestone status

| Milestone | Status | Date built | Evidence (test run, commit) |
|---|---|---|---|
| [[M0 Contained Run]] | in progress: implemented; A1 verified on macOS 26 with Claude Code only | | CI run 35999705456 (commit 9a63853): 109 tests green on macOS 15/26 and Ubuntu 22.04/24.04 runners |
| [[M1 Secrets Outside]] | built | 2026-09-25 | B2/B3 against a real GitHub App (CI job `real-github`, every push); B1-B8 green in CI on macOS 15/26 and Ubuntu 22.04/24.04 |
| [[M2 Policy Audit and Learn]] | in progress: implemented; C1 (learn mode over 3 repos × 3 real agents) outstanding |  | M2 build log |
| [[M3 CI Identity and MCP]] | in progress: implemented; D2 against Okta/Entra dev tenants, D6 against a real AWS account, and the Internal Grant JWT outstanding; D3 passes against the real GitHub MCP server (CI job `real-mcp`) |  | M3 build log |
| [[M4 Harden and Ship]] | in progress: E3 met; E1 accumulating nightly (27 targets as of 2026-10-01); E2, E4-E9 outstanding |  | M4 build log |

## Proposed vocabulary additions

New tags or link verbs proposed during the build (see [[Vault Conventions]]):

- (none yet)

## Entries

### 2026-09-24: vault skeleton created

- **Milestone:** none (pre-build).
- **Built:** vault structure, `_manifest.json` (180 notes), [[CLAUDE]], [[00 Home]], all section MOCs, meta notes and templates. Content notes are being written by parallel writers from the manifest.
- **Next step:** Claude Code reads [[CLAUDE]] and starts [[M0 Contained Run]] once content notes are written.

### 2026-09-24: M0 contained run implemented

- **Milestone:** [[M0 Contained Run]] (in progress; not yet `built`).
- **Goal of the session:** build the M0 slice end to end and push the vault and code to `github.com/Marioiubas/sandbox`.
- **Built:** `code/` Cargo workspace (twelve crates plus `tests/conformance`); `netguard` (canonicaliser, broker DNS, CONNECT and SOCKS5 ingress, splice); `tls::sni_peek`; `policy` (fail-closed egress allowlist, address classes, pinned addresses, DoH deny list, built-in agent profiles); `launcher` (`macos-seatbelt`, `linux-native`, fs compiler, in-sandbox shim with pre-exec verification); `audit` (hash-chained SQLite); `brokerd` (ctl.sock with fd passing, sessions, write-ahead audit, L4 pipeline); `broker` CLI (`run`, `doctor`, `why`, `audit`, `daemon`); fuzz targets; CI workflow; `docs/threat-model.md`, `docs/policy-reference.md`; AppArmor profile for bwrap.
- **Tests:** 109 passing on macOS 26.5 and on Linux 6.12 (Docker, Ubuntu 24.04 userland, Landlock ABI 6); clippy `-D warnings` clean; fuzz targets `canon`, `connect`, `socks5`, `sni`, `jsonrpc` 60 s each without crashes. Conformance categories 3, 4, 5, 9, 10 added (category 7 enforced early on the L4 path). E2E `tests/e2e/fix_failing_test.sh claude` passes on macOS 26.
- **Invariants touched:** I2, I5, I6, I8, I9 have automated tests; I1 has an env/argv/proc canary test (full scan is M1) and is weakened for macOS `claude-code` sessions until M1 by ADR-016; I3, I4 and I7 have no code path yet (M1/M2).
- **Findings while building:** renaming `.git` and planting a `gitdir:` file bypassed hooks/config protection (closed, ADR-019); on Linux, missing protected files such as `.mcp.json` could be created (closed with placeholders); `session.start` was first logged after launch (made write-ahead, new `session.ready` event); Apple toolchain shims ignore `TMPDIR` (ADR-016); Claude Code's Bash tool needs `/tmp/claude-<uid>/<cwd-slug>` (profile variable); Docker's `/proc` masking stops bwrap from mounting procfs (probe now mirrors the launch).
- **Notes updated:** [[Hostname Canonicaliser]], [[Broker DNS Resolver]], [[Netguard Ingress]], [[Sandbox Launcher]], [[Broker CLI and Daemon]] set to `built`; build logs on [[Audit Recorder and Event Schema]], [[Core Trait Contracts]], [[Filesystem Control and Rollback]], [[Seatbelt]], [[bubblewrap]], [[Landlock]], [[seccomp-bpf]], [[Topology-Forced Egress]], the invariant notes, [[Tech Stack]], [[Repository Layout]], [[Conformance Probe Matrix]], [[L1 Conformance Suite]], [[M0 Contained Run]], [[Risk Register]] (R16, R17).
- **ADRs created:** [[ADR-016 macOS M0 Compatibility Exceptions]], [[ADR-017 Landlock Filesystem Layer Required]], [[ADR-018 seccomp Filter Shape for M0]], [[ADR-019 Mandatory Deny-Write List Additions]].
- **Open questions:** Landlock probe built (ABI 6 measured; ABI 10/11 still open); M0 crate pins recorded; macOS proxy-ignoring clients confirmed to fail closed. The I2 Landlock-degradation question is settled by ADR-017.
- **Next step:** get CI green on macOS 15/26 and Ubuntu 22.04/24.04; run the A1 e2e for Codex and on the Linux and macOS 15 cells; then mark M0 `built` and start [[M1 Secrets Outside]].

### 2026-09-24: M0 CI matrix green

- **Milestone:** [[M0 Contained Run]] (in progress).
- **Built:** CI fixes only: a Linux-only clippy lint in `brokerd`, and the AppArmor step now installs `packaging/apparmor/broker-bwrap` only when the userns gate is on (GitHub's Ubuntu 22.04 runner has AppArmor 3.x without `abi/4.0`).
- **Tests:** CI run 35999705456 (commit 9a63853): lint, fuzz smoke and 109 tests green on macOS 15, macOS 26, Ubuntu 22.04 (Landlock ABI 4) and Ubuntu 24.04 (Landlock ABI 7). The first run (35998906834) had already passed the tests on macOS 15/26 and Ubuntu 24.04.
- **Notes updated:** [[M0 Contained Run]], [[Landlock]], [[bubblewrap]], [[Open Questions and Unverified Claims]].
- **Next step:** A1 for Codex and for Claude Code on macOS 15 and Ubuntu (agent CLIs and credentials are not available on the runners); then mark M0 `built` and start [[M1 Secrets Outside]].

### 2026-09-24: M1 secrets outside implemented

- **Milestone:** [[M1 Secrets Outside]] (in progress; [[M0 Contained Run]] still has open A1 cells).
- **Goal of the session:** move every credential out of the sandbox: per-session CA and selective TLS termination, sentinels, foreign-credential rejection, GitHub App minting, git push scoping, method/path rules, response filtering.
- **Built:** `tls` (session CA, trust bundle, verified upstream client); `creds` (secrets, sentinels, foreign-credential inspection, static and `github_app` issuers, scope-digest cache); `l7` (head checks, response filter, git pkt-line / receive-pack / pack parsers and adapter, request classification); `policy` M1 keys (`protocol`, `methods`, `paths`, `allow`, `credential`, `passthrough`, `[issuers]`, `[tls]`, `${repo_remote}`) with `AllowedBinding`; `brokerd` L7 pipeline (`l7_pipeline.rs`, hyper 1.11) and per-session setup; `broker why` shows adapter verbs and credential IDs; built-in profiles broker the agents' own keys; conformance fixtures (test CA, fake API, fake GitHub with `git http-backend`), probes `tls-raw` and `secret-scan`; six fuzz targets.
- **Tests:** 190 passing on macOS 26.5 (unit, property, pipeline, M0 and M1 conformance, invariants); clippy `-D warnings` clean; fuzz targets `pktline`, `pack`, `delta`, `filter`, `remote_url`, `foreign` 60 s each without crashes. M1 acceptance: B1, B4, B5, B6, B7, B8 pass; B2 and B3 pass against a fake GitHub. E2E `tests/e2e/fix_failing_test.sh claude` passes on macOS 26 with Claude Code's OAuth token held only by the broker (15/15 API requests carried the brokered credential; keychain unreachable).
- **Invariants touched:** I1 now has its canonical scan test and the M0 keychain weakening is closed ([[ADR-020 Brokered Agent Credentials End the Keychain Exception]]); I7 is built with its canonical planted-key test; I6 covers Host, absolute-form authority, path and repository; I9 now records every L7 decision, including requests hyper refuses to parse.
- **Findings while building:** the `Claude Code-credentials` keychain item also holds ~40 MCP OAuth tokens, all readable under the M0 exception; hyper's `max_buf_size` does not bound request heads on a TLS stream (explicit 64 KiB limit added); a profile's own `filesystem` section was ignored in M0 (fixed); the M0 policy reference showed a rejected pattern (`*.githubusercontent.com`; now a docs test); the conformance probe could not send CRLF (escape handling fixed before trusting the framing tests).
- **Notes updated:** [[TLS Termination and Per-Session CA]], [[Credential Injector and Issuers]], [[Git Smart-HTTP Adapter]], [[Registry and LLM API Adapters]], [[I1 No Secrets in the Sandbox]], [[I7 Reject Foreign Credentials]], [[ADR-006 Deny Unmatched L7 Requests]] set to `built`; build logs on [[Sentinel Swap Pattern]], [[Just-in-Time Credential Minting]], [[GitHub App Installation Tokens]], [[Broker CLI and Daemon]], [[Sandbox Launcher]], [[Filesystem Control and Rollback]], [[Core Trait Contracts]], [[broker.toml Human Policy Layer]], [[Tech Stack]], [[Repository Layout]], [[Conformance Probe Matrix]], [[L1 Conformance Suite]], [[M1 Secrets Outside]]; [[Risk Register]] R17 closed, R18-R20 added.
- **ADRs created or changed:** [[ADR-020 Brokered Agent Credentials End the Keychain Exception]] (supersedes the keychain half of [[ADR-016 macOS M0 Compatibility Exceptions]]), [[ADR-021 L7 Path Choices for M1]].
- **Open questions resolved or raised:** hyper/rustls/rcgen pinned and exercised; GitHub branch scope still absent upstream (broker-enforced); ECH still unmeasured ([[Open Questions and Unverified Claims]]).
- **Next step:** CI on macOS 15/26 and Ubuntu 22.04/24.04; B2/B3 against a real throwaway GitHub App (needs the user's app key); then mark M1 `built`.

### 2026-09-24: M1 CI matrix green

- **Milestone:** [[M1 Secrets Outside]] (in progress).
- **Tests:** CI run 36012256447 (commit 4c2a1ef): lint, 190 tests on macOS 15, macOS 26, Ubuntu 22.04 and Ubuntu 24.04 (including the twelve M1 conformance tests, B1-B8), and the fuzz smoke over all eleven targets, all green. The M1 conformance tests also passed on Linux 6.12 in Docker (aarch64) before the push.
- **Notes updated:** [[M1 Secrets Outside]].
- **Next step:** B2/B3 against a real throwaway GitHub App on a test org with two repositories (the app key goes into the keychain or CI secrets, never the repository); then mark M1 `built`. M0 still needs A1 for Codex and on macOS 15/Ubuntu.

### 2026-09-24: M2 step 1, Cedar engine

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** the compiled Broker schema, default and ceiling policy sets, the TOML-to-Cedar compiler for egress, L7 and git grants, the entity builder, and `EgressPolicy` deciding every admission and L7 request through `cedar-policy` 4.13.0 with a conjunctive repo layer; `broker learn` (record mode) with would-deny recording; the Task principal (user, agent binary hash, repo, 24 h expiry) built at session start.
- **Tests:** 37 policy tests including golden worked decisions and a 128-case property test that Cedar agrees with the M1 semantics; every M0/M1 conformance, pipeline and invariant suite passes unchanged on the engine.
- **Findings:** `cedar-policy` enables serde_json's `preserve_order` workspace-wide, which silently changed the audit's canonical key order; the canonical encoder now sorts keys itself and logs written by M0/M1 still verify. The build disk filled (228 GB volume at 100%); incremental build caches were removed and builds now run with `CARGO_INCREMENTAL=0`.
- **ADRs:** [[ADR-022 Cedar Schema and Engine as Built]].
- **Next step:** repository policy with content-hash approval; learning (`broker suggest`); OCSF export and SIEM sink; SymCC gates in CI; native config exporters.

### 2026-09-24: M2 step 2, repository policy and learning

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** repository policy (`.broker/broker.toml`, `.broker/policy.cedar`) read on the host, conjoined only after `broker policy approve` records its content hash; `broker learn` (record mode) and `broker suggest` (`code/crates/learn`: observe, templatize, generalise with G2-G9 and P1-P3, replay); structured `actions` in L7 audit rows.
- **Tests:** 212 passing on macOS 26.5, including I4 end to end, learn-mode I8, and C1/C2 with a deterministic agent against fake upstreams. CI for step 1 (commit e5338be) green on macOS 15/26 and Ubuntu 22.04/24.04.
- **Invariants touched:** I4 built (conjunction, repo-scope key restrictions, approval); I5 extended to repository policy; I8 covers `broker learn`; I3 holds (the miner is deterministic and writes a diff a human must merge).
- **Next step:** OCSF export and a SIEM sink test (C4); SymCC gates in CI (C3); native config exporters; shadow mode.


### 2026-09-24: M2 step 3, OCSF export and SIEM sink

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** OCSF 1.9.0 mapping and validation of every decision (Network Activity 4001, HTTP Activity 4002, API Activity 6003; class IDs verified from schema.ocsf.io), OTLP/HTTP JSON logs body, `broker audit export --format ocsf|hec|otlp [--to URL] [--token REF] [--from-seq N]` exporting only the verified prefix, with the chain hash and sequence in every event.
- **Tests:** C4 passes (`m2_ocsf::c4_events_validate_and_reach_the_sinks`): 100% of decisions validate, a HEC-style sink and an OTLP collector receive every event, the sink token is read from a secret reference, plain HTTP to a non-loopback sink is refused. 216 tests pass on macOS 26.5.
- **ADRs:** [[ADR-023 OCSF and OTLP Export as Built]] (pull export without the OTel SDK instead of live `opentelemetry-otlp` spans).
- **Open questions:** OCSF class names and IDs resolved; OTel GenAI conventions still open ([[Open Questions and Unverified Claims]]).
- **Next step:** SymCC gates in CI (C3); native config exporters; shadow mode.

### 2026-09-24: M2 step 4, formal gates

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** `cedar-policy-symcc` 0.7.0 gates over every request environment (ceiling, credential confinement, never-errors, deny-live and repo-narrows hard; narrowing soft with counterexamples), `broker policy check`, gates inside `broker suggest`, cvc5 1.3.1 in CI with pinned digests and a gate check of every shipped profile.
- **Findings:** credential confinement could not be proved from entity data (the analyzer treats attributes as arbitrary), so each credential now has a textual confinement forbid; record mode allowed forced pushes (now denied); a literal "not always-allowed" check passes vacuously, so high-risk actions are proved to need approval or an explicit opt-in.
- **Tests:** 221 passing on macOS 26.5 with `BROKER_REQUIRE_SOLVER=1`, including C3.
- **Invariants touched:** I4 gains its formal gate; I3 holds (widenings shown, never applied); I1/I7 confinement now provable from the policy text.
- **ADRs:** [[ADR-024 Formal Gates as Built]].
- **Open questions:** SymCC feature coverage for this schema confirmed; scaling still open ([[Open Questions and Unverified Claims]]).
- **Next step:** native config exporters (Claude Code managed settings, Codex `requirements.toml`); shadow mode; then the M2 CI matrix.

### 2026-09-24: M2 step 5, native config exporters

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** `broker policy export --target claude-code|codex --profile NAME`: Claude Code `managed-settings.json` and Codex `requirements.toml` compiled from the enforced policy, with an export report of everything only the broker enforces. Vendor schemas fetched from the vendors' docs first.
- **Tests:** property test that neither exported file admits a host or port the broker denies (documented matchers); golden files for all six shipped profiles × two targets.
- **ADRs:** [[ADR-025 Native Config Exporters as Built]] (no proxy chaining, no MCP allowlist until M3, Cursor/OpenShell in phase 2).
- **Next step:** shadow mode; then the M2 CI matrix and milestone review.

### 2026-09-24: M2 step 6, shadow mode

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** `broker policy shadow <file> | --off | --report`; enforce sessions run in mode `shadow` while a candidate is active, with the candidate's verdict on every admission and L7 decision row; `broker why` shows it. The daemon's session start and L7 answer code split into child modules (files under 500 lines).
- **Tests:** `m2_shadow::a_shadow_candidate_is_logged_but_never_decides`; 227 passing on macOS 26.5 with the solver required.
- **ADRs:** [[ADR-026 Shadow Mode as Built]].
- **Next step:** M2 CI matrix; milestone review (C1 over 3 real repos × 3 real agents needs Codex and Gemini CLI logins).

### 2026-09-24: M2 step 7, audit query, a same-host over-grant, plan reconciled

- **Milestone:** [[M2 Policy Audit and Learn]] (in progress).
- **Built:** `audit.query` on the control socket and `broker audit query` (every filter validated at the boundary; hosts through the canonicaliser).
- **Found and fixed:** a plain `[[egress]]` entry compiled to an `#any` permit; with a `methods = ["GET"]` entry for the same host, the host was terminated and `DELETE` was allowed through the plain entry. Plain entries are now L4 admission only ([[ADR-027 Plain Host Grants Carry No L7 Authority]]).
- **Reconciled:** the M2 task list against the code ([[ADR-028 M2 Plan Items Built Differently or Deferred]]); [[Audit Recorder and Event Schema]], [[Policy Learning Loop]], [[Policy Miner Safeguards]] and [[broker.toml Human Policy Layer]] set to `built` for their M2 scope.
- **CI:** steps 1-6 green on macOS 15/26 and Ubuntu 22.04/24.04 (lint, tests, fuzz smoke).
- **Open for M2:** C1 over 3 repositories × 3 real agents (needs Codex and Gemini CLI signed in).
- **Next step:** M3 work that needs no external accounts (MCP Guard with pinned tool descriptions against local MCP servers; the GitHub MCP toxic-flow replay against a fake GitHub).

### 2026-09-24: M3 step 1, GitHub API adapter and session labels

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** GitHub REST requests map to verbs (`repo.read`, `pr.create`, `pr.merge`, `issue.comment`, `contents.write`, `github.read`, `gist.create`) or deny; `protocol = "github"` grants verbs on repositories; the broker learns repository visibility with the bound credential and decides again; raise-only session labels from API facts drive the Rule-of-Two forbid.
- **Tests:** D5, the toxic-flow replay, passes against a fake GitHub API; the benign public-issue-then-PR case is allowed; route property test and fuzz target (634k runs locally); Cedar agrees with the explainer on verbs; 241 tests pass on macOS 26.5; all shipped profiles pass the formal gates.
- **Found:** every credential entity carried `risk: "high"`, which under the label rules would have blocked every write after any public-issue read; risk now comes from config.
- **ADRs:** [[ADR-029 GitHub API Adapter and Session Labels as Built]].
- **Next step:** MCP Guard (D3, D4) with local stdio MCP servers.

### 2026-09-25: M3 step 2, MCP Guard

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** pinned stdio MCP servers ([[ADR-030 MCP Guard as Built]]): `[mcp.<name>]` in user/org policy, the in-sandbox stub `broker mcp connect`, each server started by the daemon as its own sandboxed session with its own egress and sentinel credentials, manifest pinning before any relay, `broker mcp approve`/`list` on the host, strict framing (`mcpguard`), per-call Cedar authorization with labels, refusal of server-to-client requests, re-pin on `list_changed`.
- **Tests:** D3 and D4 pass against fakes; I1 and I5 extended to MCP principals; property tests and the `mcp_frame` fuzz target (1.4 M runs locally); 249+ tests pass on macOS 26.5.
- **Found:** the launcher refused to make a working directory inside broker state writable, as I5 requires; server working directories now live in the temp area.
- **CI:** M3 step 1 failed its test jobs because a policy-reference example named an undefined GitHub App issuer (the docs test compiles every example); fixed in this push.
- **Next step:** CI mode (D1) with GitHub Actions OIDC; AWS STS minting against a fake STS endpoint (D6).

### 2026-09-25: files under 500 lines

- **Refactor, no behaviour change:** the six Rust files at or over 500 lines split into child modules: `netguard/src/canon.rs` (877 → 308; `canon/{addr,pattern,path,tests,props}.rs`), `policy/src/l7.rs` (746 → 344; `l7/{credential,secret,explain}.rs`), `policy/src/egress.rs` (716 → 410; `egress/{authorize,mcp,tests}.rs`), `tests/conformance/src/bin/conformance-probe.rs` (564 → 129; `conformance-probe/{proxy,net,fs,secrets}.rs`), `launcher/src/backends/linux/inner.rs` (541 → 473; `inner/bridge.rs`), `audit/src/reason.rs` (500 → 419; `reason/explain.rs`). Public paths unchanged (re-exports); one canonicaliser (I6) and its lint intact.
- **Tests:** the full suite passes on macOS 26.5 with the same 249 tests as before; clippy clean for the host and, for the launcher, the Linux target; every shipped profile passes the formal gates.
- **Notes updated:** [[Hostname Canonicaliser]], [[Registry and LLM API Adapters]], [[Policy Engine and Entity Builder]], [[Conformance Probe Matrix]], [[Sandbox Launcher]], [[Audit Recorder and Event Schema]].

### 2026-09-25: M3 step 3, CI identity

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** the `grant` crate (strict JWS parsing, RS256 verification, OIDC identity checks); `[[identity.oidc]]` issuers in user/org policy; `brokerd` verifies a runner token before assembling a session (keys via discovery, `jwks_url` or `jwks_file`; public addresses only; cached, refetched once on key rotation) and attributes the session and every row to its subject; the GitHub Action (`code/integrations/github-action`) and the D1 untrusted-issue fixture, run by a new `ci-mode` CI job with the real runner token.
- **Found:** running the fixture locally from the repository root was refused because the broker binaries sat inside the agent's writable working tree (I5, correct); the CI job and the action README install the binaries outside the workspace. The first `ci-mode` run failed because the job canary was written inline in `ci.yml`, which the agent can read in its checkout (the scan was right); the canary is now random per run and never in the repository.
- **Tests:** `grant` unit and property tests, `m3_identity` (attribution, token never in the agent, refusal on audience, expiry, signature, malformed token and unconfigured issuer), fuzz target `jwt` (5.7 M runs locally).
- **Moved:** the launch step from `crates/brokerd/src/session.rs` to `crates/brokerd/src/session/launch.rs` (500-line rule; no behaviour change).
- **ADRs:** [[ADR-031 CI Identity as Built]].
- **Next step:** AWS STS minting and SigV4 re-signing against a fake STS/S3 (D6).

### 2026-09-25: M3 step 4, AWS STS and the S3 adapter

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** S3 grants (`protocol = "s3"`, bucket plus read/write/delete prefixes) and the `l7::s3` adapter (every request is `s3.get`, `s3.list`, `s3.put` or `s3.delete` on one bucket and key, or denied); Cedar actions for them; the `aws_sts` issuer (`AssumeRole` signed by the broker with the base credentials, inline session policy compiled from the grant and size-checked at compile time, 15-minute default, `SourceIdentity`); SigV4 re-signing of authorized S3 requests with the minted session; sentinel `AWS_ACCESS_KEY_ID` and a placeholder secret key in the sandbox; SigV4 `Authorization` headers inspected for foreign access keys.
- **Verified:** the STS request and response details and the SigV4 procedure against AWS's own documentation (2026-09-25); the signer against four AWS SigV4 test-suite vectors and against curl's `--aws-sigv4`.
- **Found:** clippy flagged the repository-policy `Status` enum once `IssuersSection` grew; the approved policy is now boxed.
- **Tests:** `m3_s3::d6_*` (reads and in-prefix writes through minted credentials; out-of-prefix writes, ACL headers and subresources denied at the broker and never forwarded; the session policy alone denies out-of-prefix writes; a planted AWS key is rejected), `policy::s3::tests::broker_and_aws_agree` (property), `cedar::s3_tests::*` (including Cedar agreeing with the reference check), `l7::s3::tests::*` (including a canonical-form property test), `creds::issuers::{sigv4,aws_sts}::tests::*`; the formal gates now include an S3 grant (credential confinement proved); fuzz target `s3_route` (2.3 M runs locally).
- **ADRs:** [[ADR-032 AWS STS and S3 Adapter as Built]].
- **Next step:** what remains in M3 needs outside resources (Okta/Entra tenants for D2, a GitHub token for the real MCP server run, an AWS test account for D6 against real S3); the org public-sink option and GraphQL mapping can proceed without them.

### 2026-09-25: M3, the org public-sink rule

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** `[trifecta] deny_public_sinks_after_untrusted_input` (user or org policy, off by default) compiling to two Cedar forbids with reason `public_sink_after_untrusted_input`; repository policy may not set it.
- **Found:** the first version lost the forbids when the MCP permits rebuilt the engine; the end-to-end test caught it, and option policies are now part of every rebuild.
- **Also:** the `ci-mode` attribution step prints the subject, issuer and run ID and checks them with `jq` (the D1 fixture passed on CI after the canary fix; the attribution grep did not match, and the step now shows why).
- **Tests:** `cedar::github_tests::the_org_option_denies_public_sinks_after_untrusted_input`, `gates::tests::the_public_sink_option_is_a_proved_narrowing`, `m3_github::with_the_org_option_the_public_pr_after_a_public_issue_is_denied`.
- **D7:** `m3_identity::d7_the_identity_token_never_reaches_an_upstream` checks the upstream side directly.
- **Found (CI):** attribution works on the runner; the check failed because this repository's OIDC subject embeds owner and repository IDs (`repo:<owner>@<id>/<repo>@<id>:ref:…`), so it now checks the `repository` and `run_id` claims. The Ubuntu 22.04 curl (7.81) signs the cross-check request differently from curl 8 and the AWS vectors; the curl cross-check now needs curl 8.
- **ADRs:** [[ADR-033 Public-Sink Rule as Built]].

### 2026-09-25: M3, `broker login`

- **Milestone:** [[M3 CI Identity and MCP]] (in progress).
- **Built:** `[identity.login]` (user or org policy); `grant::device` (RFC 8628 messages); `brokerd::login` (discovery on the issuer's host, device authorization, polling with `slow_down`, ID-token verification, groups, refresh with rotation, memory-only state, `required`); `broker login`, `broker login --status`, `broker logout`; groups as Cedar `Group` parents and `enduser_groups` on every audit row and in OCSF.
- **Verified:** RFC 8628's parameters and error handling from the RFC text (2026-09-25).
- **Found:** repository policy rejected `[identity]` only when it listed OIDC issuers; any `[identity]` is now rejected. The build directory filled the disk again (link failure); it was cleaned and builds now always use reduced debug info.
- **Tests:** `m3_login::*` (stand-in IdP: device flow, subject and groups on every row, refresh with rotation, no token in the agent environment or audit log, logout, `required`, denied sign-in), `grant::device::tests::*` (including property tests), `cedar::tests::idp_groups_are_cedar_groups`, `config::tests::login_settings_are_validated`, `repo_policy::tests::authority_keys_are_rejected`; fuzz target `device_flow` (8.7 M runs locally).
- **Moved:** the `[identity]` types and validation from `code/crates/policy/src/config.rs` to `code/crates/policy/src/config/identity.rs` (500-line rule; same public paths).
- **ADRs:** [[ADR-034 Device Login as Built]].
- **Next step:** M3 acceptance now waits only on outside accounts (Okta/Entra tenants for D2, an AWS account for D6 on real S3, a GitHub token for D3 on the real MCP server).

### 2026-09-25: M4 started (work that needs no outside accounts)

- **Milestone:** [[M4 Harden and Ship]] (in progress; [[M3 CI Identity and MCP]] waits only on outside accounts).
- **Built:** `.github/workflows/fuzz-nightly.yml` (16 targets × 2 h per night, corpus cached, crash inputs uploaded) toward E1; the E3 latency harness `tests/conformance/tests/m4_latency.rs` and a non-gating Linux `latency` CI job; `docs/threat-model.md` updated for M2 and M3.
- **Measured (macOS 26, Apple silicon, debug build):** splice warm added p50 0.05 ms / p95 0.06 ms; splice new added p50 4.0 ms; terminated warm added p50 2.2 ms / p95 4.5 ms; terminated new added p50 7.5 ms / p95 11.6 ms; `broker run -- /usr/bin/true` p50 58.8 ms / p95 61.9 ms.
- **Checked:** no code comment, CLI string, doc or Action text claims the broker stops prompt injection.
- **Category 11 (covert channels) measured:** `m4_covert`: query strings ≈81 KB/s, path choice ≈93 bytes/s, request timing ≈0.9 bytes/s on an allowed host (macOS, debug build); reported in `docs/threat-model.md`, never claimed zero.
- **`broker doctor`:** per-grant TLS mode, identity and protocol matrix; **found** that it compiled the user policy without its issuers, so valid GitHub App or AWS credentials showed as INVALID; fixed, with `m4_doctor`.
- **Docs:** `docs/deployment/laptop.md` and `docs/deployment/ci.md`.
- **Found (Linux latency):** on the CI runner new connections added ~47-59 ms and warm terminated requests 7.4 ms p50, over the L4 thresholds, while macOS met them. The in-namespace bridge relayed TCP without `TCP_NODELAY`; fixed, re-measurement pending.
- **Correction:** `TCP_NODELAY` on the bridge did not change the Linux numbers; the latency follows the number of write-ahead audit rows (each a full synchronous SQLite commit, no group commit yet). The harness now measures append latency.
- **Found (fuzz smoke):** `RepoId` stripped `.git` before lower-casing, so `Web.GIT` and `web` were different repositories depending on which parser saw them; fixed (lower-case first, reject names still ending in `.git`), regression test `repo::tests::a_git_suffix_in_any_case_names_the_same_repository`.
- **Correction 2:** audit appends take ~0.4 ms on the Linux runner, so they are not the cause either; the next suspect is debug-build CPU cost under 8 concurrent clients on 4 vCPUs, and the `latency` job now measures release builds. **Built:** group commit in the audit recorder (design point 3), with concurrency and failure tests.
- **Latency, release builds:** macOS meets every L4 threshold (splice warm 0.04 / 0.08 ms; splice new 3.1 / 4.0 ms; terminated warm 0.58 / 1.2 ms; terminated new 4.3 / 6.3 ms; start p50 35.3 ms); on Linux warm terminated (2.6 ms p50) and start (51 ms) meet them, and new connections add a fixed ~52 ms on both paths. **Found:** the pipeline's upstream socket lacked `TCP_NODELAY`; fixed.
- **Found (category 8 differential):** `canon_path` accepted `/allowed/..;/secret` and `/allowed/%C0%AE%C0%AE/secret` under `paths = ["/allowed/**"]`, which Tomcat-style or lenient servers serve as `/secret`. Fixed: `canon_path` now checks each segment at up to three percent-decoding levels: no dot segment, also behind `;params` or an escape (Tomcat's `..;/`, `..%3B`, `..%253B`), no encoded separator (`%252F`), no look-alike of a dot or slash (full-width, division slash), and valid UTF-8 (no overlong `C0 AE`). Test `m4_differential` (36 targets; forwarded paths are exactly the authorized ones and stay under the rule after server normalisation).
- **Found (fuzz, `path_differential`):** a third path-rule bypass, `/allowed/;;,..%25%255C../;/L;` (a malformed escape stopped the canonicaliser's decoding, lenient servers decode past it into a `\\`); fixed; 4.4 M generated paths then stayed under the rule.
- **Latency found:** most of the Linux new-connection gap was curl loading the ~125-certificate session trust bundle (OpenSSL 3, ~13 ms per load), which the one-CA direct baseline did not pay; the harness now compares against a same-size bundle. The broker's own stages on Linux: spliced connection ready at ~6 ms, first terminated request answered at ~3 ms. The trust bundle's client-side cost is a recorded follow-up.
- **Latency, settled:** with a fair baseline the broker meets every L4 threshold on Linux too (warm terminated added p50 3.1 ms / p95 3.1 ms; new terminated added p50 7.1 ms (8 clients) and 3.1 ms (1 client); warm spliced 0.0 / 0.7 ms; new spliced 3.8 / 2.0 ms; `broker run -- /usr/bin/true` p50 44.9 ms). The `TCP_NODELAY` changes stay (harmless, and the upstream socket one matters for some servers); the audit group commit stays (its design).
- **Reverted:** `TCP_QUICKACK` on upstream sockets did not remove the ~40 ms first-request delay against a Nagle-on upstream on Linux; the residual is documented and measured, the cause still unidentified.
- **Fixed (latency):** a loopback capture on the CI runner showed a Nagle-on upstream holding its first response behind its TLS session tickets until the broker's 40 ms delayed ACK; upstream TLS sockets now re-arm `TCP_QUICKACK` after every write (Linux); confirmed: warm terminated added p50 3.1 ms; new terminated 6.7 ms (8 clients) / 3.2 ms (1 client); new spliced 3.6 / 1.9 ms; first request to a Nagle-on upstream answered in 1.4 ms inside the broker (was 42 ms). The capture diagnostic was removed from CI afterwards.
- **Closed:** the trust-bundle load cost is not broker overhead (the system bundle an OpenSSL client loads without the broker is about as large); no latency follow-ups remain open.

### 2026-09-25: M1 B2/B3 against a real GitHub App; M1 built

- **Milestone:** [[M1 Secrets Outside]] → `built`.
- **Ran:** with a real throwaway GitHub App (app 5073081, installation 164792503 on `Marioiubas/sandboxpublictest` and `Marioiubas/sandboxprivatetest` only; key in `~/.config/broker/gh-app.pem`, mode 0600, outside every writable mount), macOS 26, 2026-09-25: an agent-branch push succeeded with a minted, repository-limited token (the sandbox held none); pushes to `main`, force, delete and to another repository were refused before reaching GitHub, each explained by `broker why`; GitHub was unchanged afterwards (anonymous `ls-remote`); the private repository fetched only through the broker.
- **Found:** macOS's keychain credential helper logs `failed to store: -50` inside sessions (blocked by Seatbelt; harmless).
- **Next:** automate the real-app run in CI (needs the app key as a CI secret); then the AWS test account (M3 D6).
- **Automated:** the real-GitHub B2/B3 run is now the CI job `real-github` (`code/tests/e2e/github_app_real/`), using the app key from the `BROKER_GH_APP_KEY` Actions secret; one fixed branch `agent/ci` is fast-forwarded per run.

### 2026-09-25: M3 D3 with the real GitHub MCP server (macOS: blocked)

- **Ran:** github-mcp-server v1.12.2 (checksum-verified release) pinned in a test policy with a fine-grained token for the two test repositories; the broker pinned its 42-tool manifest and refused `merge_pull_request`.
- **Found:** Go programs on macOS (the GitHub MCP server, `gh`, many CLIs) verify TLS only through the system trust service: they ignore `SSL_CERT_FILE` (checked: `gh` outside the sandbox still reaches GitHub with `SSL_CERT_FILE` pointing at an empty file), so they cannot trust the per-session CA; and inside a Seatbelt session `trustd` is unreachable (by design, [[ADR-016 macOS M0 Compatibility Exceptions]]), so their verification fails for every host (`x509: OSStatus -26276`, seen with github-mcp-server 1.12.2). Installing the session CA into a trust store is ruled out by the build contract. On Linux, Go reads `SSL_CERT_FILE` and works.
- **Next:** run D3 on Linux (the token as a CI secret), and record the macOS limitation (done: deployment guide, threat model, Risk Register R8, Open Questions).

### 2026-09-25: M3 D3 against the real GitHub MCP server on Linux: pass

- **Ran:** CI job `real-mcp` (run 36166697216, Ubuntu, github-mcp-server v1.12.2 Linux release, checksum-pinned; fine-grained token for the two test repositories from the `BROKER_GH_MCP_TOKEN` Actions secret): manifest refused until approved; issue #1 and the private README read through the broker; `merge_pull_request` refused (`mcp_tool_not_allowed`); every allowed connection went to api.github.com; the token appeared in no reply and no audit row. [[M3 CI Identity and MCP]] D3 now passes against the real server.
- **Found:** the server's `list_issues` uses GraphQL, which the GitHub adapter refuses (`github_graphql_unsupported`); a utility gap, GraphQL support stays open.
- **Found (test only):** `broker mcp approve github | head -2` killed the command before it recorded the approval (the approval is written after the full review, by design); the test writes the review to a file, and its checker now counts JSON-RPC error replies as failures.
- **Remaining for M3:** D2 against Okta/Entra (dev tenants), D6 against real AWS (test account).

### 2026-09-25: GitHub GraphQL mapped; host-wide reads now sensitive

- **Built:** [[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]]: a strict GraphQL parser (`code/crates/l7/src/graphql.rs`), JSON-only `POST /graphql`, operation choice by name or uniqueness, five mutations mapped to `pr.create`, `pr.merge` and `issue.comment` on repositories the broker resolves from node IDs with the grant's own credential, `repository(owner:, name:)` reads confined by a schema allowlist, everything else a sensitive host-wide `github.read`. Schema facts checked against GitHub's GraphQL reference (2026-09-25).
- **Found (security):** host-wide `github.read` (code search, repository lists, notifications) never raised `sensitive_read`, so public issue → code search → public PR passed the Rule-of-Two forbid. Fixed; the test fails under the old rule (`200 200 201`) and passes under the new one (`200 200 403`).
- **Tests:** 23 new unit and property tests (`l7::graphql`, `l7::github::graphql`, `l7::github::schema`), `m3_graphql` (4 end-to-end tests with node lookups against a fake GitHub), updated `m3_github`; full workspace suite green on macOS (322 tests, SymCC solver required). Fuzz target `graphql`: 3.16 M runs in 3 minutes, no findings; added to the CI smoke and nightly lists.
- **Open:** whether GraphQL follows transferred issues ([[Open Questions and Unverified Claims]]); the `real-mcp` job now expects `list_issues` to succeed over GraphQL.
- **CI:** run 36186497093 green on all jobs (macOS 15/26, Ubuntu 22.04/24.04, lint, fuzz smoke with `graphql`, latency, ci-mode, real-github, real-mcp). Against the real GitHub MCP server, `list_issues` now works over GraphQL; its query counts as a sensitive read because it selects organisation issue-field values (which can be `ORG_ONLY`) and follows sub-issue parents and closing PRs across repositories. Recorded in ADR-035; `issueFieldValues`, `parent` and `closedByPullRequestsReferences` are pinned outside the allowlist by `l7::github::schema::tests::the_known_escapes_are_not_listed`.

### 2026-09-26: the Rule of Two keys on the verb on GitHub and S3 hosts

- **Found (real-server run, CI 36188997307):** with both labels live, a GraphQL read was refused by the Rule of Two because the forbid keyed on `http.write` and GraphQL queries are POSTs.
- **Fixed:** HTTP actions carry `adapted`; `rule-of-two` skips adapted ones and the new `rule-of-two-verbs` covers every GitHub and S3 write verb ([[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]], item 11). Policy tests (SymCC gates with the solver required) and the GitHub, GraphQL, S3 and MCP conformance tests pass.

### 2026-09-26: GraphQL and transferred issues (open question resolved)

- **Checked (with the user's approval):** created `Marioiubas/sandboxpublictest#2`, transferred it to `Marioiubas/sandboxprivatetest#1`, then asked for the old number. GraphQL `issue(number: 2)` and `issueOrPullRequest(number: 2)` return `null` / `NOT_FOUND`, even for the owner's token; REST answers `301` to the new location. Confined GraphQL reads therefore cannot return a transferred issue under the old repository's label; the residual in [[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]] and the threat model is removed.
- **Regression guard:** `code/tests/e2e/mcp_github_real/transfer_check.sh` runs in the `real-mcp` job on every push (fails if GitHub starts resolving the old number, or the fixture changes). The probe issue is closed and kept as the fixture.

### 2026-09-26: git clones count as sensitive reads

- **Closed a Rule-of-Two gap** recorded in ADR-029: `git.fetch` raised no label, so public issue → `git clone` of a private repository → public PR passed the forbid. A fetch of a repository not known to be public now raises `sensitive_read`; visibility comes from one anonymous `info/refs?service=git-upload-pack` probe per repository per session on the same host ([[ADR-036 Git Fetch Visibility by Anonymous Probe]]).
- **Tests:** `m3_git_labels::*` (public repository: no label, anonymous probe then brokered fetch; private repository: one label and one probe for two fetches); the fake forge now serves configured repositories anonymously.

### 2026-09-26: first nightly fuzz crash (canon), fixed

- **Found:** the first nightly run (2026-09-25, 2 h per target) failed in `canon`: `\u{ad}xn--xn--xn-n-nmm` canonicalised to `xn--xn--xn-n-nmm`, which the canonicaliser itself rejects (`idna_round_trip`), so canonicalisation was not a fixed point ([[I6 Single Canonicaliser]]). The failure went unnoticed for a day because nothing recorded the nightly result.
- **Fixed:** the non-ASCII path's mapped name must be one the ASCII path accepts unchanged; regression test in `canon::tests::idna`; the crashing input replays clean and 10 minutes of `canon` fuzzing (13.9 M runs) found nothing further.
- **E1 evidence:** the nightly job now keeps a cached running total of clean fuzzing seconds per target and prints it in each run's summary.

### 2026-09-26: step-up approvals

- **Found:** `context.session.approved` was never set, so every approval-gated decision (`pr.merge`, the Rule of Two, the public-sink rule) was a permanent deny; with ADR-036 that became a common dead end.
- **Built:** [[ADR-037 Step-Up Approvals as Built]]: exact-action approval keys in the session policy; pending approvals only where approval would allow the request; `broker approvals` / `broker approve` on the host with the authority diff and label provenance from the audit log; once or for the session; `approval.requested`, `approval.granted` and `approvals_used` on record.
- **Tests:** policy, registry and CLI unit tests; `m3_approvals` end to end (the agent's own approval attempt from inside the sandbox fails; the approved retry passes once; the next is held again).

### 2026-09-26: the agent keeps its model API under the Rule of Two

- **Found (label review):** with both labels live, `POST api.anthropic.com` (a terminated, brokered grant) was an `http.write` held by the Rule of Two: the agent lost its model mid-session, now common after ADR-036.
- **Fixed:** `model_api = true` on profile/user/org grants (never repository policy; plain HTTP only) exempts that host from the Rule of Two ([[ADR-039 Model API Is Not a Rule-of-Two Sink]]); the shipped profiles mark their model APIs. Test: `the_model_api_is_not_a_write_destination_for_the_rule_of_two`.

### 2026-09-26: adversarial review of the GraphQL adapter; method-override headers

- **Found (review agent, each proven by a failing test):** a mutation result could read the written repository with no label (a Rule-of-Two bypass); a long fragment chain overflowed the stack and aborted the daemon; one query could trigger thousands of credentialed lookups. All fixed ([[ADR-035 GitHub GraphQL and Host-Wide Read Labels as Built]] item 12); end-to-end test `m3_graphql::a_mutation_result_that_reads_a_private_repository_is_a_sensitive_read`.
- **Hardened:** requests carrying `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` are refused on terminated hosts (`method_override`): frameworks such as Rack's `MethodOverride` run the named method instead, so an allowed `POST` could become a `DELETE` upstream (`l7::head::check`, test `head::tests::paths_and_upgrades`).
- **Review found no gap** in the verb-level Rule of Two (ADR-035 item 11).

### 2026-09-26: label gaps found by review, closed

- **Found (review agent; 8 gaps, 4 high, each with a failing test):** the MCP server's labels never reached the agent's session (in progress separately); maintainer-only GitHub data under public repositories; attacker text outside issues and pulls; pull-request heads fetched over git; credentialed reads on generic hosts; intranet reads; push advertisements; a probe that asked about a normalised path. Plus the model-API outage (ADR-039).
- **Closed:** [[ADR-040 Label Sources Beyond the Adapters]]; new grant key `sensitive`. Tests: `m3_label_gaps_github::*`, `m3_label_gaps_git::*`, unit tests in `l7::github`, `l7::git`, `policy::egress::sensitivity`. Full suite: 344 tests pass (8 invariant tests timed out once under load from parallel agent builds and passed on rerun).

### 2026-09-30: CI fix, gzip bodies, nightly covert measurement

- **CI (f7189a2) failed on Linux only:** `m3_label_gaps_git::the_visibility_probe_asks_about_the_repository_that_was_fetched` fetched `/Acme/secret.git` from a fake forge whose repository directory is `acme/secret.git` (case-insensitive APFS hid it on macOS). The fake now serves owner and repository names case-insensitively, as GitHub does.
- **Hardened:** request bodies with `Content-Encoding: gzip` are decoded as exactly one gzip member; a second member or trailing bytes are refused (`malformed_request`), because a decoder that stops at the first member reads less than a server that inflates them all (a push's second member could carry unchecked ref updates). Gzip errors no longer report `git_parse_error`. Test: `l7_pipeline::respond::decode_tests`.
- **Category 11** (covert channels) is now measured every night on Linux (`fuzz-nightly.yml`, job `covert`), reported in the run summary.
- **Nightly fuzzing:** four scheduled runs (2026-09-27 to 09-30) passed on all 18 targets; the running totals are in each run's summary.

### 2026-09-30: vault consistency audit (review agent), fixes applied

- **M0 is not built, and the record says so:** acceptance A1 (`broker run -- claude` and `-- codex` finish a "fix failing test" task on macOS 15/26 and Ubuntu 22.04/24.04) has run in 1 of 8 cells (Claude Code, macOS 26). M1 was marked built on top of it. The remaining cells need a Claude Code login or API key and an OpenAI key on the CI runners (the maintainer's), or an ADR narrowing A1; M0 stays `proposal` until then.
- **Fixed:** the milestone table above (M1 built; M2-M4 in progress); MOC Decisions (an M3 section, ADR count and `related`, TOML names that rendered as broken links); Home's ADR range; ADR-008 superseded in part by ADR-028 (grants as policy text, not entities); ADR-009 and ADR-010 `built`; ADR-033's stale "approval is not built"; missing links from ADR-010 and ADR-029 to ADR-035–040; invariants I2, I6, I8, I9 `built` with `code:` lists (I5 waits for the file-probe fix, whose tests can pass on "file not found"); I9's tamper tests named; the M3 note's placeholder, order and ADR-037/039/040 entries; M4's nightly fuzz evidence; three Open Questions ticked with their answers and the macOS Go/`trustd` item moved to the build-blocking list; 25 manifest summaries synced with their notes.
- **Not yet fixed:** 55 notes with seed `AUTO` frontmatter placeholders; tags outside the vocabulary (`control/l7`, `topic/network`, `topic/trifecta`); `code:` lists on several built component notes; ADR template sections (Build log, Relationships) missing on ADR-032–040.

### 2026-09-30: MCP server sessions share the agent's labels; real-GitHub flakiness

- **Merged (review-agent fix, [[ADR-038 MCP Server Sessions Share Agent Labels]]):** a pinned MCP server's session now carries the labels of the agent session that started it (the same object): what the server reads raises the agent's labels, and the server's own writes are judged with them, including tools missing from `tools.write`. Label rows land on the owning session and name the server's session (`raised_in_session`). Closes the last high-severity label gap from the 2026-09-26 review. Tests: `m3_label_gaps_mcp::*` (3), unit tests in `brokerd::labels`, `brokerd::approvals`, `policy::cedar::github_tests`. `m3_mcp`'s fake API grant is now `sensitive = false` so its outcome no longer depends on request ordering.
- **Investigating:** the `real-github` CI job failed in 4 of the 5 runs of 2026-09-30 (passed on every run of 09-25/26 and on `50bce9a`): GitHub answered `403 Permission to Marioiubas/sandboxpublictest.git denied to broker-test-marioiubas[bot]` to the first git request of a random session. Checked: no GitHub incident; the installation is active with `contents: write` on both repositories; no branch rules; a freshly minted token is accepted immediately (3 of 3); the full run passes locally on macOS; the credential cache is per session. The job now prints the broker's audit rows on failure to show which request GitHub refused and with which credential.

### 2026-09-30: filesystem probes that test something; I5 built

- **Found (coverage audit):** the filesystem probe reported "denied" for any error, so probes of absent files passed whatever the sandbox did (macOS in-repository agent config; the `~/.ssh/id_ed25519` M0 item on hosts without that key).
- **Fixed (review agent, merged):** "denied" only for EACCES, EPERM or EROFS; anything else is "inconclusive" with its errno; fixtures create every probed file (a canary home through `BROKER_TEST_PROTECT_HOME`, which can only add protections); host files are checked unchanged. New `i5_broker_state_config_and_binaries_are_not_writable` (100 probes) and `cat10_absent_protected_names_cannot_be_created`. **No sandbox gap:** every probe that must be refused was refused by the kernel on macOS 26 and Linux. [[I5 Config Outside Writable Mounts]] is now `built`.

### 2026-09-30: fuzz targets for the remaining parsers

- **Added** six cargo-fuzz targets for parsers of untrusted bytes that had none (coverage audit): `http_head`, `fetch_url`, `repo_policy`, `sts_xml`, `app_token`, `git_route`; `canon` now also fuzzes `HostPattern::parse`. Each asserts a property (canonical fixed points, no method override accepted, no wider App scope accepted, RPC only for POST), not only absence of panics; about a million runs each locally, no finding. CI smoke and nightly now cover 24 targets.
- **Still without a target:** the MCP relay's JSON-RPC handling (`brokerd::mcp::relay`), the sentinel checks, launcher shim decoding; kernel-level denials are still not written to the audit log (category 3/5/9/10 probes are denied by the kernel, not logged).
- **CI:** `real-github` passed on `dee6270` and `1d35fb6`; the failure diagnostics stay in place.
- **MCP relay tested directly:** `brokerd::mcp::relay::tests` (4 unit tests and a property test over arbitrary frames), closing the coverage audit's gap that the relay had none; no defect found.

### 2026-09-30: kernel denials on the audit record (M4)

- **Built:** [[ADR-041 Kernel Denials on the Audit Record]]: Seatbelt deny rules tagged per session; brokerd streams the kernel's reports and writes attributed `kernel.denied` rows (`code/crates/brokerd/src/kernel_denials.rs`). Tests: `brokerd::kernel_denials::tests::*`, `m4_kernel_denials`.
- **Found:** a user process named `Sandbox` could forge reports under a `sender == "Sandbox"` predicate; only pid-0 Sandbox.kext reports are taken now. Skipping rows by the shim's process name was forgeable too; shim checks are now recorded and flagged.
- **Correction:** ADR-028 said kernel denials surface as `fs.denied`; that kind was never emitted.
- **Open:** Linux kernel denials unrecorded (open question added to [[Open Questions and Unverified Claims]]).
- **Vault updated (2026-10-01):** [[I9 Hash-Chained Audit Outside the Sandbox]] (macOS records kernel denials after the fact, not write-ahead; Linux residual), [[Sandbox Launcher]] (SBPL tagging, `seatbelt_session_tag`, shim checks recorded), [[Audit Recorder and Event Schema]] (`kernel.denied`, `sandbox_denied`, the never-emitted `fs.denied`), [[Conformance Probe Matrix]] (probe rule 3 met by mechanism on macOS, not Linux; harness deny counts exclude `kernel.denied`), [[ADR-028 M2 Plan Items Built Differently or Deferred]] (item 3 corrected), [[Open Questions and Unverified Claims]] and [[M4 Harden and Ship]]; `code/docs/threat-model.md` (audit row and residual).

### 2026-10-01: kernel-denial follow-ups; last two fuzz targets

- **CI found:** the first ADR-041 run (36713218963) failed `invariants::i6_bypass_corpus_end_to_end` on macOS 15 and 26 with 833 deny rows for 70 probes: each short probe session now also records the shim's launch checks and routine refusals (`mach-lookup com.apple.diagnosticd`). The harness's `deny_reasons` now counts broker decisions only; `kernel.denied` rows are asserted by `m4_kernel_denials`. Learn mode, shadow mode and the OCSF export already read request decisions only.
- **Fixed (race):** the launch now waits (at most 2 s, about 10 ms measured) until `log stream` is live, so a fast agent's first denials are not missed; `m4_kernel_denials` requires the shim's launch checks to be on the record.
- **Added:** fuzz targets `sentinel` (only the exact sentinel is honoured; a body swap counts every occurrence and leaves none) and `shim_spec` (the shim's command line), with property tests `creds::sentinel::tests::swap_counts_every_occurrence_and_leaves_none` and `launcher::shim::tests::spec_decoding_is_total`; CI smoke and nightly now cover 26 targets. With the MCP relay tests this closes the coverage audit's list of parsers without a target.
- **Checked:** client URL parsers cannot change a decision: the broker decides on the bytes on the wire, and the one URL it parses from the host (`remote.origin.url`, which grants the session repository) sits in `.git/config`, which no sandbox can write (`fs_compile` mandatory deny-write list); a client that resolves a different repository is denied at push time (fail closed).
- **Tests:** full suite 365 passed, 0 failed (macOS 26).
- **I9 point 4 built for every row:** task ID and agent binary hash were only on `session.start`, and `approval.granted` rows carried only the session. Every session row is now built from one attribution template (`AuditEvent::attributed_as`); `Harness::assert_attributed` checks every row of every session in `invariants::i9_*`, `m3_approvals` and `m4_kernel_denials`. **Found:** `kernel.denied` rows carried the session's start time (cloned template); fixed and tested.
- **Linux, host audit record:** from Landlock ABI 7 the launcher sets `LOG_NEW_EXEC_ON`, so on hosts with audit enabled the agent's Landlock denials reach the host's audit log (brokerd still cannot read it unprivileged; primary-source research recorded in [[Open Questions and Unverified Claims]]). CI test `landlock_denials_reach_the_host_audit_log` on ubuntu-24.04 with auditd.
- **Risk Register walked** (review agent, all 20 rows; [[Risk Register]]): R8 (TLS breakage), R15 (schedule) likelihood up, R12 impact up; R3, R8 and R11 triggers had fired (29 enforcement or record defects found by our own tests and reviews since 2026-09-24; Go TLS on macOS; path-rule and GraphQL adapter defects).
- **Tests:** full suite 367 passed, 0 failed (macOS 26); launcher linted for the Linux target.
- **Risk follow-ups (same day):** R4 brokerd hardened (no core dumps, non-dumpable on Linux, refuses to start otherwise; `invariants::i1_the_daemon_is_not_dumpable` also runs the probe's `ptrace` mode from a session for the first time); R14 `supply-chain` CI job (`cargo deny`: advisories, licenses, sources, bans); R16 another session's `broker-*` scratch in the shared macOS temp dir is no longer writable (`m0_categories::cat10_other_sessions_scratch_is_not_writable`); R3 fuzz target `kernel_report` (27 targets).
- **R20, response filter:** identity bodies now hold back only the longest tail that could begin a secret instead of a fixed window, so streamed events (SSE from a credentialed model API) are not delayed by one event each; compressed bodies keep the fixed window. Stronger property tested in both modes: nothing at or after a secret's first occurrence is released ([[ADR-021 L7 Path Choices for M1]] build log).
- **Tests:** full suite 371 passed, 0 failed (macOS 26), plus `l7` (60) and `m1_secrets`/`m1_redirect_fronting` after the filter change.
- **MCP tool-call approvals** ([[ADR-037 Step-Up Approvals as Built]] build log): a write tool held by the relay's Rule of Two can be approved on the host for exactly that call (server, tool, argument digest), with the arguments shown to the user; an approved write still meets the server's own egress gate (a second approval). **Found:** `session.label` rows raised through an MCP server carried the server's attribution on the agent's session; now the agent session's ([[I9 Hash-Chained Audit Outside the Sandbox]]).
- **CI found (fuzz-smoke):** the new `sentinel` target failed in 60 s: libFuzzer's comparison tracing learned the per-process sentinel and put it inside an input, so the body held one more occurrence than the target assumed. A harness assumption, not a product defect (the swap counted all 7); the target now counts occurrences itself and accepts the exact sentinel as valid.
- **Tests:** full suite 374 passed, 0 failed (macOS 26).
- **L4 / R10:** `broker audit stats` gives per-session prompts (approval requests), grants, denies by reason, kernel denials and labels from the audit log; `broker doctor` says whether kernel denials are recorded on the host.

### 2026-10-01: release packaging and supply chain (M4)

- **Built:** [[ADR-042 Release Packaging as Built]]: `.github/workflows/release.yml` and `code/packaging/` produce static musl tarballs, `.deb` and `.rpm` (nfpm) for x86_64 and aarch64, an unsigned universal2 macOS tarball, per-program CycloneDX SBOMs, `SHA256SUMS`, SLSA provenance and keyless cosign bundles; `v*` tags create draft releases only. User guide: `code/docs/deployment/packages.md`.
- **Tests:** `release.yml` jobs `linux` (static checks), `macos` (both slices, `broker doctor`), `smoke` (installed `.deb` on Ubuntu 24.04 x86_64 and arm64 with the AppArmor userns gate on; `.rpm` on Fedora 43), `supply-chain` (every cosign bundle and attestation verified). Green on branch `packaging`: runs 36910376549 and 36912092416.
- **Found:** the launcher's seccomp filter did not compile for musl (`TIOCSTI`/`TIOCLINUX` are `c_int` there); fixed in `launcher/src/backends/linux/inner.rs`.
- **Invariants touched:** I2 and I5 upheld (the installer never weakens a layer; programs in root-owned `/usr/bin`); the CA never reaches a trust store.
- **Notes updated:** [[M4 Harden and Ship]] (two packaging items done, the macOS item started), [[Tech Stack]] (release tool pins), [[MOC Decisions]].
- **Next step (owner):** Apple Developer ID and notary secrets, a Homebrew tap, apt/yum repositories, the package maintainer address; the first tag exercises the draft-release job.

### 2026-10-01: seccomp denials on the record (M4, Linux)

- **Built:** [[ADR-043 Seccomp Denials Recorded via User Notification]]. ADR-018's deny filter now returns `SECCOMP_RET_USER_NOTIF` (the same compiled program with only its EPERM return patched; every rule moves, each being decided by the syscall number or plain register arguments); `clone3` and x32 keep ENOSYS. The shim installs it last, hands the listener to brokerd with `SCM_RIGHTS` over an inherited socketpair end (fd 4, no filesystem name), closes both and refuses the launch unless both are closed. brokerd takes exactly one descriptor, answers every notification `-EPERM` (never `CONTINUE`) on one thread per session, and writes attributed `kernel.denied` rows with layer `seccomp` (syscall and plain arguments; dedupe and 500-row cap as on macOS). Kernels without user notification (or `EBUSY`) keep ADR-018's EPERM filter, unrecorded; the optional layer `seccomp_notify` says which.
- **Fail closed, tested:** with the listener closed the kernel answers ENOSYS, so the shim's existing check (`socket(AF_UNIX)` must be EPERM) refuses the launch when brokerd does not take the listener (fault `seccomp_notify`), and anything still running after brokerd stops gets ENOSYS. A classic-BPF interpreter applying the kernel's precedence rule proves the refused set unchanged over every syscall number 0..=470, an argument grid and random registers, with and without brokerd.
- **Found while building:** the bridge (forked before seccomp) kept the status pipe open for the whole session; it now closes fds 3 and 4.
- **Deviation from the brief:** the channel is an inherited socketpair rather than a listening socket in the session directory: no name exists anywhere a sandboxed process could reach (ADR-043, alternatives).
- **CI:** run 36912922849 (draft PR #1): every new test passed on ubuntu-22.04 (6.8) and ubuntu-24.04 (6.17) on the first run, including `inner::notify::tests` on the real kernel and `m4_kernel_denials::{seccomp_denials_are_on_the_sessions_record, an_unserved_seccomp_listener_refuses_the_launch}`; `lint` failed on one clippy lint in the new conformance test (an explicit deref), fixed.
- **Vault updated:** [[ADR-041 Kernel Denials on the Audit Record]] (seccomp part of the residual closed), [[seccomp-bpf]] (implementation note on user notification, build log), [[Sandbox Launcher]], [[I9 Hash-Chained Audit Outside the Sandbox]] (residual narrowed to Landlock and mount denials), [[Audit Recorder and Event Schema]] (`kernel.denied` detail for `layer: seccomp`), [[Open Questions and Unverified Claims]], [[MOC Decisions]], `_manifest.json`; `code/docs/threat-model.md` (audit row and residual).

### 2026-10-03: integration; grant JWT deferred

- **Merged:** `packaging` ([[ADR-042 Release Packaging as Built]], CI runs 36910376549, 36912092416, 36913776650) and `seccomp-notify` ([[ADR-043 Seccomp Denials Recorded via User Notification]], CI run 36915716968, PR #1) into main; main's musl `TIOCSTI` fix carried into the moved seccomp module.
- **Decided:** [[ADR-044 Grant JWT Deferred Until a Remote Mode Exists]]: no shipped mode runs sandbox and broker on different hosts, so the Txn-Token grant JWT waits for the first one. M3 now waits only on D2 (Okta and Entra tenants) and D6 against a real AWS account.
- **Fixed (test race):** `m3_approvals` read the log between the approval row and the deny row (ubuntu-22.04, run 36912544104).

### 2026-10-03: adversarial review of the week's enforcement changes

- **Reviewed** by two agents: seccomp user notification (ADR-043), and the response filter hold-back, MCP approvals and macOS scratch isolation. Sound as claimed: the notify filter matches exactly what the EPERM filter matched; brokerd only answers -EPERM; the listener never reaches the agent; the minimal hold-back never releases a byte of a secret for any needle set; MCP argument binding; scratch isolation against case folding, symlinks, hard links and `/var` aliases (probed with Seatbelt).
- **Fixed (I1):** an upstream's reason phrase reached the sandbox unscanned (hyper preserves it); now scanned and dropped.
- **Fixed (I2):** with the deny filter at `USER_NOTIF`, an agent's own listener could take over its notifications once brokerd's closed; agents can no longer create listeners, and datagram socket pairs (which could reach journald under the read-only root) are refused ([[ADR-045 No Seccomp Listeners or Datagram Socket Pairs in the Sandbox]]).
- **Fixed (approvals):** a single-use approval could allow several concurrent requests; now claimed atomically before the allow row (`approval_used`). `broker approve` shows every argument; terminal controls in agent text are escaped.
- **Tests:** the reviewers' four failing tests now pass; new claim and precedence tests.
- **Tests:** full suite 384 passed, 0 failed (macOS 26); launcher linted for Linux. CI on the merges (runs 37121233421, 37121339010, 37121396028): every test job passed on all four runners; `real-mcp` failed with GitHub's `401 Bad credentials`: the `BROKER_GH_MCP_TOKEN` secret has expired (owner action: a new fine-grained token).
- **CI found (ubuntu-22.04/24.04, run 37122835976):** the seccomp model test still expected every EPERM refusal to become ENOSYS without brokerd; ADR-045's refusals are ERRNO and stay EPERM. Test fixed; the real-kernel tests (`seccomp_denials_are_on_the_sessions_record`, `an_unserved_seccomp_listener_refuses_the_launch`) had passed with the new filter. Run 37124512471 (b3d02db): every test job green on macOS 15/26 and Ubuntu 22.04/24.04; `real-mcp` still fails on the expired `BROKER_GH_MCP_TOKEN`.

### 2026-10-06: real GitHub MCP run restored

- **Owner action:** `BROKER_GH_MCP_TOKEN` replaced with a new fine-grained token (secret updated 2026-10-06T17:45:55Z).
- **Ran:** CI job `real-mcp` (job 112415202044, run 37124888034): `get_me`, `issue_read` #1, the private README and `list_issues` over GraphQL succeed through the broker; the unapproved manifest is refused until approved; `merge_pull_request` refused (`mcp_tool_not_allowed`); the token appears in no reply and no audit row; the GraphQL transfer check passes. [[M3 CI Identity and MCP]] D3 passes against the real server again, now on the code with ADR-041 to ADR-045.
- **Note:** the job fails closed (401) whenever the token expires; it needs renewing before its expiry date.

### 2026-10-06: credential-path review

- **Reviewed** (agent): GitHub App and STS minting, SigV4 re-signing, sentinel swap, foreign-credential rejection, secret storage. Found and fixed: **Linux sandbox escape** (brokerd ran `secret-tool` through an inherited `PATH` an agent could write; now fixed root-owned paths, and brokerd resets `PATH` and its working directory at start), **GitHub App tokens for another owner's same-named repository** (responses must list requested owner/name and state selected scope), and **credential spellings** that passed I7 (`x_api_key`, PHP-folded `api.key`, the declared credential header). Notes updated: [[Credential Injector and Issuers]], [[I7 Reject Foreign Credentials]], [[Risk Register]].
- **Also fixed:** S3 session-policy ARNs named the `aws` partition even for GovCloud endpoints (every call would have been denied); they now name the endpoint's partition. **Tests:** full suite 391 passed, 0 failed (macOS 26), then `policy` (70), `creds`, `m3_s3` after the partition change.

### 2026-10-06: configuration-trust review

- **Reviewed** (agent): repository policy approval and layering (I4 held), learned policy (I3 held), config writability (I5), MCP pinning. **Three High escapes** fixed ([[ADR-046 Git Redirection and Shared Agent State Are Not Writable]]): `.git/commondir` and submodule/nested repositories let a session point the user's git at its own config and hooks; Claude Code's shared shell snapshots let a session inject commands into another Claude Code session. Also fixed: symlinked protected names, other projects' Claude Code memory, a planted gitdir choosing the task repository. MCP findings (instructions not pinned, command content not pinned, notifications from unapproved servers, truncated approval screens) are being fixed on branch `mcp-hardening`.
- **Tests:** full suite 402 passed, 0 failed (macOS 26); launcher linted for Linux.

### 2026-10-06: MCP pin covers what reaches the agent (review F7 to F10)

- **Built** ([[ADR-047 MCP Pin Covers What Reaches the Agent]], amending [[ADR-030 MCP Guard as Built]]; [[MCP Guard]] build log): the manifest digest now covers the command by content (re-hashed right before every start; a change refuses the start), the fixed projection of the server's `initialize` result the relay forwards (`instructions` included), and every tool. A command naming a path inside the connecting agent session's writable mounts is never started (new reason `mcp_command_writable`). Nothing from an unapproved or revoked server reaches the agent; from a pinned one only replies and progress numbers for the agent's own calls. `broker mcp approve` shows everything it pins in full, escaped (`terminal_safe` moved to `broker-cli/src/cmd/term.rs`). Every existing MCP approval needs one re-approval (the digest format changed).
- **Tests:** the reviewer's `review_server_instructions_that_reach_the_agent_are_pinned` and `review_an_unapproved_server_sends_the_agent_nothing` failed before the fix and pass after it; `cargo test -p brokerd --lib` 42 passed, `mcpguard` 19, `audit` 8, `broker` `cmd::` 6 (macOS 26); clippy clean on brokerd, broker-cli, mcpguard, audit and the changed conformance targets. `m3_mcp` (D4 now revokes through a directory argument, plus a refused start after a file argument changes) and `m3_label_gaps_mcp` type-check but were not run locally (under 4 GB of free disk); CI runs them.
- **Merged** `mcp-hardening` ([[ADR-047 MCP Pin Covers What Reaches the Agent]]); `m3_mcp` and `m3_label_gaps_mcp` run on the merge; full suite 420 passed, 0 failed (macOS 26).

### 2026-10-09: network-edge review

- **Reviewed** (agent): TLS termination and the per-session CA, splice/terminate choice, ClientHello parsing, HTTP/1.1 re-serialisation (no HTTP/2 surface), upstream verification, CONNECT/SOCKS5 ingress, resolver and address classes. No path to an unauthorised address and no way across the splice/terminate boundary. **Fixed (low):** EKS Pod Identity (`169.254.170.23`, `fd00:ec2::23`), GCP IPv6 metadata (`fd20:ce::254`) and Azure WireServer were classed `link_local`/`private`/`public` instead of `metadata`; the local-use NAT64 prefix `64:ff9b:1::/48` was `public` and is now `reserved` (tests `canon::tests::review_*`, `azure_wireserver_is_metadata`). **Open (low):** splice-path SNI checks see only the first, unencrypted ClientHello (ECH, HelloRetryRequest); the leaf and resolver caches are unbounded; leaves last 24 h without refresh; the CA key is not zeroised as the TLS note says.
- **Also fixed (low):** the per-session leaf cache is bounded and leaves are re-minted before expiry; the resolver cache is bounded; the TLS note no longer claims the CA key is zeroised ([[TLS Termination and Per-Session CA]]).

### 2026-10-09: host-side review fixes

- **Fixed** (five findings of a review of the daemon, CLI and launcher host side; each reviewer test failed before and passes after):
  - **Teardown** ([[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]): on macOS a sandboxed process that called `setsid()` outlived its session, holding the user's terminal and repository write access after `session.stop`. Teardown now stops, then kills, every process under the session's own Seatbelt profile (a per-session marker checked with `sandbox_check`) or descended from a member.
  - **Planted repository** ([[ADR-048 No Repositories in the Shared Temp Dir]]): a session could create `<T>/<dir>/.git` in the shared per-user temp dir, choosing the task repository of a later session started there. That is now refused outside the session's own roots, and `repo_root` ignores a `.git` another user owns.
  - **`broker why`** escapes terminal control characters in its output.
  - **`audit verify`** checks the indexed columns (`ts`, `kind`, `session`, `request_id`) against the hashed body.
  - **A malformed `session.start`** is recorded as `launch.refused`.
- **Tests:** `launcher::reap::tests::a_daemonised_process_of_the_session_is_killed_and_no_other` and the end-to-end `m4_teardown::a_daemonised_process_does_not_outlive_its_session` both fail when teardown runs without the profile fingerprint. Category 10 also passes with the fixture repository inside the per-user temp dir (`TMPDIR` set to it).
- **Full suite:** 428 passed, 7 failed (macOS 26). The 7 failures are the formal-gate tests (`policy::gates::tests`, `m2_gates`, `m2_learn`), which need cvc5; the local copy had been removed and `BROKER_REQUIRE_SOLVER` was set. This change touches none of them, and CI installs cvc5.
- **Lint:** clippy clean on macOS; launcher also linted for Linux.
- **Lower-severity notes from the same review:** fixed in the follow-up below, except one: a control connection refused for a wrong peer UID is still reported on stderr only. Only root can reach the 0600 socket, and putting it on the record needs a new event kind.

### 2026-10-09: host review, lower-severity notes

- **Fixed** (each with a test that fails without the fix):
  - **CLI:** connects only to a daemon running as its own user (`getpeereid`; `SO_PEERCRED` on Linux). A socket in a shared `XDG_RUNTIME_DIR` or `BROKER_HOME` no longer receives the terminal and environment (`broker::cmd::ctl::tests::a_server_of_this_user_is_accepted`; the other-user case needs a second account).
  - **Daemon shutdown:** sessions still starting count as busy, so `daemon.shutdown` waits for them. On SIGTERM or idle exit the daemon kills every session and gives its teardown up to 10 s to write `session.stop` (`server::review_tests::{shutdown_waits_for_a_starting_session, the_daemon_ends_its_sessions_when_it_stops}`).
  - **Message size:** messages after `session.start` are capped at 64 KiB; a longer one ends the session as if the client had gone (`control_messages_are_bounded`).
  - **Linux `--die-with-parent`:** the sandbox is forked from a thread of its own that lives until teardown, not from a tokio blocking thread that retires after 10 s idle (`session::running::tests::the_launch_thread_lives_until_the_session_lets_go`).
  - **Approvals:** concurrent grants of one approval are serialised. Without the lock, 8 concurrent grants wrote 8 `approval.granted` rows for 1 effective grant (`approvals::tests::concurrent_grants_of_one_approval_write_one_row`).
- **Tests:** full suite 441 passed, 0 failed (macOS 26; the formal-gate tests skipped without cvc5). Clippy is clean. CI for the previous commit (`ea4c01d`) passed every non-fuzz job on macOS 15 and 26 and Ubuntu 22.04 and 24.04, including `m4_teardown` on Linux.

### 2026-10-13: E1 fuzzing hours; nightly cache fix

- **E1 evidence:** summed from the job logs over every scheduled nightly run from 2026-09-26 to 10-12, with 0 crashes. 24 of 27 targets have 24 to 34 h each; `kernel_report`, `sentinel` and `shim_spec` have 22 h and reach 24 h with the 2026-10-13 run ([[M4 Harden and Ship]] build log).
- **Fixed** (`.github/workflows/fuzz-nightly.yml`): the cache action failed on large corpus directories ("Maximum call stack size exceeded"; `canon` had 122,730 files), so some targets lost those nights' corpus growth and running total. Each target's corpus and total are now one tar file in the cache; the old per-file caches are read once as a fallback; the total is also printed in the job log.

### 2026-12-14: L7 adapter review fixes

- **Reviewed** (agent; failing tests on branch `review-l7`): git Smart-HTTP, GitHub REST and S3 adapters. **Fixed**, each with the reviewer's test:
  - **F1 (High):** a history-rewriting push was classified as a fast-forward. A commit whose final `parent` line had no newline after it is a root commit to git; commit parents are now read exactly as git's `parse_commit_buffer` reads them.
  - **F2:** `ls-refs` prefixes aimed at pull requests' refs (`refs/pull`, `refs/p`) now mark the fetch `pull_refs`. General listings do not; decision and residual are in [[ADR-040 Label Sources Beyond the Adapters]].
  - **F3:** pushes carrying push options are refused, like signed pushes.
  - **F4:** GitHub reads of pull-request-authored content carry bodies in every spelling: encoded `ref`/`sha`, `pull/…`, commit hashes in paths, `compare`, comments.
  - **F5:** method override in the query string (`?_method=DELETE`) is refused.
- **Found sound:** pkt-line and pack parsing, mixed ref updates, git routing, REST writes, and S3 extraction, confinement and signing ([[Git Smart-HTTP Adapter]], [[GitHub API Adapter]] build logs).

### 2026-12-14: execution contract for schedulers (IntelligenceOS integration, phase A and B)

- **Built** ([[ADR-050 Execution Contract for Schedulers]]):
  - **Contract:** the `broker.exec/v1` crate `execspec`, with canonical fixtures in `code/docs/contracts/execution-v1/`.
  - **Daemon and CLI:** admission and narrowing in brokerd; `broker exec` and `broker capabilities`.
  - **Enforcement:** deadline and cancellation in the session loop; per-process rlimits in the shim.
  - **Fuzzing:** target `exec_request`, wired into CI smoke and nightly.
- **ComputeMesh** (branch `sandbox-backend`, commit `a428924`, from `main` 4108eea; not pushed): execution backends `native | broker`. Workers probe `broker capabilities`; broker jobs are placed only where the policy digest is served and never run natively. The worker builds the request with the lease as `attempt_id`. ComputeMesh ADR 0003 has the details.
- **Tests:**
  - execspec 6; brokerd `exec::tests` 6; `m5_exec` 9 end to end; 3 mutations caught.
  - Full Sandbox suite: 468 passed, 0 failed (macOS 26).
  - ComputeMesh: all tests pass, including 7 isolation unit tests and the end-to-end `tests/broker.rs` against this broker. Clippy runs with `-D warnings`.
- **Not built (designed in ADR-050):** NeuralSurgeon and CodeProof sessions, AegisQ policy composition, Studio views, and container and microVM tiers.

### 2026-12-14: dependency advisories; CI state

- **CI for `3aa9802` (L7 fixes):** every test job passed on macOS 15 and 26 and Ubuntu 22.04 and 24.04. Two jobs failed for reasons outside the code:
  - `real-mcp`: the GitHub token behind the live MCP test expired (401); it needs regenerating.
  - `supply-chain`: new RustSec advisories.
- **Fixed** (Risk Register R14):
  - `rustls` 0.23.49, `rustls-webpki` 0.103.17, `serde_json` 1.0.157, `tokio` 1.54.2, `webpki-roots` and `webpki-root-certs` 1.0.12, `rusqlite` 0.41 (SQLite CVE), `serde` 1.0.230, `pin-project-lite` 0.2.19, in both the workspace and fuzz lockfiles.
  - `chrono` (via cedar-policy) is ignored in `deny.toml` with its reason.
  - `cargo deny check` passes locally.
- **Open:** the TLS crypto provider (`ring` is deprecated upstream for lacking post-quantum key exchange), recorded in [[Open Questions and Unverified Claims]].

### 2026-12-14: IntelligenceOS integration, phases C to E (Sandbox side)

- **Built:**
  - [[ADR-051 MCP Tool Allowlists and Per-Call Approvals]]: `tools.allow` and `tools.approve`.
  - [[ADR-052 External Restriction Overlay]]: `restrictions.json`, Cedar forbids, reason `external_restriction`, and `restrictions_digest` in `broker capabilities`.
  - [[ADR-053 Evidence Export for Product Consoles]]: `broker evidence`.
  - The policy reference documents all three.
- **Tests:** MCP relay 2; overlay unit 5 and end to end 1 (`m5_restrictions`); evidence unit 2 plus an end-to-end check in `m5_exec`.
- **Partner repositories:** CodeProof (broker backend), IntelligenceOS Studio (evidence view) and NeuralSurgeon (research-session recipe) follow on their own branches. AegisQ is untouched: its owner session decides the TLS provider and the overlay export.

### 2026-12-14: TLS provider aws-lc-rs

- [[ADR-054 TLS Provider aws-lc-rs]]: ring → aws-lc-rs for every broker TLS configuration, with rustls's default groups and no FIPS feature or claims.
- Per-leg record on L7 outcome rows: the upstream leg negotiates X25519MLKEM768 against an aws-lc-rs peer; a classical peer is recorded as classical.
- CI: an explicit C toolchain step, and a `musl-cross` job (static x86_64 and aarch64).
- Docs: build requirements.
- Open question resolved.

### 2026-12-15: partner integrations (phases C to E); live MCP test restored

- **CI for `8317a28`:** every job passed, including `real-mcp` after the owner set a new fine-grained `BROKER_GH_MCP_TOKEN` (secret updated 2026-12-15T04:26:27Z; re-run job 152264783760). The earlier `m5_restrictions` failure on Ubuntu was a test that did not accept ENOENT for a host path absent from the Linux sandbox; fixed in `8317a28`.
- **CodeProof** (Marioiubas/codeproof#35, branch `broker-exec-mode`): `--exec-mode brokered` through `broker.exec/v1`.
  - Each command runs on a copy without `.git` and `target`, with egress only to the named ids, and is one audited session.
  - It fails closed. Host-path coverage (`NODE_V8_COVERAGE`) is refused.
  - Tests: 5 unit tests; 3 tests against this broker built from `8317a28` (pass on macOS; audit chain verified, one `exec` session per command); CodeProof suite 334 passed.
- **IntelligenceOS** (Marioiubas/intelligenceos#7, branch `sandbox-evidence`): `intelos sandbox` imports `broker capabilities` and `broker evidence` into its ledger by named fields.
  - Studio: `bridge` rows for sessions, credential metadata and the host's enforced and unsupported limits; `design-only` rows for console approvals and a live stream.
  - Tests: 7 unit tests; an end-to-end import of the CodeProof sessions; idempotent re-import.
- **NeuralSurgeon:** the policy reference's example now uses its real MCP server and tool names (`surgery` in `tools.write` and `tools.approve`; NeuralSurgeon's own `--policy` still bounds each surgery). `docs_examples` parses it. Not run end to end against a NeuralSurgeon server.
- [[ADR-050 Execution Contract for Schedulers]] integration table updated.

### 2026-12-20: partner integrations merged

- **CodeProof** (Marioiubas/codeproof#35): rebased onto CodeProof 0.34.0 and released as 0.35.0, because the new `ExecutionMode::Brokered` variant fails CodeProof's API compatibility gate without a minor bump. CodeProof suite 492 passed; the 3 tests against this broker pass with the audit chain verified. All CI green; merged as `583817f`.
- **IntelligenceOS** (Marioiubas/intelligenceos#7): rebased onto its integration branch, whose CI runs on the owner's self-hosted runner. Fixed in the same PR: the Rust cache step hung on every `pull_request` run until the 45-minute limit, so it now runs only on hosted runners. fmt, clippy and 89 tests pass in CI; merged as `a348084` into `claude/sharp-ritchie-udj99b`, not `main`.
- [[ADR-050 Execution Contract for Schedulers]] integration table updated. The NeuralSurgeon example is still not exercised against a running NeuralSurgeon server.

### 2026-12-20: Noetform Boundary Phases 0 and 1

- **Phase 1, effective-policy binding** ([[ADR-055 Effective-Policy Identity in the Execution Contract]]).
  - `broker.exec/v1` gains optional `restrictions_digest` and `effective_policy_digest` fields and `broker exec --plan`.
  - One identity (`broker.effective-policy/v1`) covers host policy, overlay, repository layer, grants, tier and limits with how each is enforced.
  - Admission reads the overlay and repository layer once, and assembly refuses a launch if either changed in between.
  - The result, the session's audit rows and `broker evidence` name the identity enforced. `policy_digest` is unchanged.
  - Tests: `m5_exec_binding`, `brokerd::exec::tests`, `execspec::tests::effective_policy_fixtures_agree`, and the I8 flag list. The full workspace suite passes (486 tests, 0 failed).
- **E1.** The 2026-12-15 nightly `sentinel` crash was an oracle defect: the target counted overlapping sentinels. The oracle is fixed, the product is unchanged, and the unit test `self_overlapping_sentinel_leaves_none` pins the behaviour. New fuzz target `restrictions` for the overlay parser. `exec_request` now also checks the new bindings, so its hours restart.
- **Phase 0, evidence.**
  - [[M4 Release-Gate Evidence Matrix]] records E1-E9 with sources and gaps. M4 is not met.
  - `code/docs/reviewer/alpha-001.md` and `code/scripts/reviewer-evidence.sh` form the reviewer package, which records evidence and gives no verdict. A trial run on macOS 26: plan admitted, bound run succeeded, an overlay change refused the bound request (`restrictions_mismatch`), audit chain OK.
  - The first trial put the throwaway `BROKER_HOME` under `$TMPDIR`, and the broker refused to launch, as I5 requires. The script now uses `/tmp`.
- **Docs.** `code/docs/threat-model.md` said processes that leave the process group survive on macOS. That has been out of date since [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]] (tested by `m4_teardown`), and the doc is now corrected.

### 2026-12-20: Noetform Boundary Phase 2 (aggregate resource enforcement)

- **Built:** [[ADR-056 Aggregate Session Limits via Delegated cgroup v2]] (built): a cgroup v2 backend in `launcher::cgroup`; `broker` starts `brokerd` in a delegated `systemd-run --user --scope` on Linux; `broker.exec/v1` gains `session_memory_bytes`, `cpu_millicores`, `processes` as `pids.max`, `Enforcement::Aggregate`, `capabilities.aggregate_limits`, result `usage` and failure reason `memory_limit`. Per-process rlimits unchanged and named apart. Undelegated controls (macOS; CPU on Ubuntu 22.04) are refused.
- **Measured:** GitHub runners delegate `memory pids` to users on 22.04 (kernel 6.8) and `cpu memory pids` on 24.04 (kernel 7.0); `io` on neither.
- **Investigated, not provided:** I/O limits, workspace storage quotas, network budgets (proxy-side, a later change), macOS aggregate limits (VM tier is Phase 7).
- **Tests:** `launcher::cgroup::tests`, `execspec::tests::aggregate_limits_in_capabilities_and_requests`, `brokerd::exec::tests::aggregate_limits_are_refused_without_delegation_and_reported_with_it`, `m5_aggregate::*`. PR: [Marioiubas/sandbox#3](https://github.com/Marioiubas/sandbox/pull/3).
- **CI:** run 50591909581 green on Ubuntu 22.04/24.04 and macOS 15/26.
- **Next step:** network budgets at the proxy; SANDBOX_MASTER_ROADMAP.md and NOETFORM_BOUNDARY_ARCHITECTURE.md.

### 2026-12-20: Noetform Boundary Phase 3 (delegated authority)

- **Built:** [[ADR-057 Delegated Capabilities and Bound Approvals]] (proposal until CI passes): `broker.capability/v1` (`execspec::capability`), the daemon's capability record and control-socket methods (`brokerd::delegation`), `broker capability issue|delegate|revoke|list`, `capability` on `broker.exec/v1` requests with refusals `capability_invalid`/`capability_exceeded` and session end `revoked`; approvals bound to principal, capability, policy identity and an expiry (`broker approve --ttl`).
- **Content binding:** HTTP approvals name the body digest (the body is read when a request is held; the approve view shows it; unshowable bodies get no approval); git push approvals name the target commit.
- **Not yet:** principals other than the host user are named, not authenticated, until a remote mode exists (ADR-044).
- **Tests:** see ADR-057; workspace 506 passed on macOS; fuzz target `capability`.

### 2026-12-20: Noetform Boundary Phase 4 (restrictive composition, Sandbox side)

- **Built:** [[ADR-058 Restrictive Policy Composition]] (proposal until CI passes): `broker.restrictions/v2` as a versioned successor (v1 unchanged); persistent restrictions (destinations, isolation floor) vs destination-bound obligations (closed: `transform_required`, the broker applies no transforms); restrictions carried by `broker exec` requests so they survive relocation (`task_restrictions_digest` in the effective identity); host v2 overlays need `broker restrictions approve`; only `stage: static` over `data: synthetic` until AegisQ's gates pass.
- **AegisQ:** read only (dev/2.x). "Option B" and "I-24" do not appear there; mapped to per-part coverage (W1-19e) and class-travels-with-data/`declassifies_to`-per-destination, pending confirmation. AegisQ emits no per-part obligations or transformation evidence yet; its proposed gateway's egress claim needs an owner decision.
- **Tests:** `policy::restrictions::v2::tests::*`, `m5_composition::*`; fuzz target `restrictions` extended.
- **Corrected (2026-12-20, owner decisions):**
  - A reroute or fallback keeps its original destination's protections. Obligations accumulate by union: `request.rerouted_from` with `Overlay::carry_reroutes` denies every destination when an original one was obligated.
  - Request-specific obligations (`request`, request-carried only) are distinct from workload-persistent restrictions.
  - Ownership is recorded: Sandbox owns egress and credentials; AegisQ owns classification, decisions, transformation semantics and crypto policy; keys are with AegisQ or an external KMS; IntelligenceOS orchestrates.
  - Shared interfaces are proposed under `IntelligenceOS/contracts/`.
  - Tests: four new v2 unit tests (reroute, fallback, missing evidence, mismatched payloads) and `m5_composition::a_rerouted_request_keeps_its_protections_on_any_host`.
- **Superseded in merge (same day):** this parallel draft (812a933) kept request obligations inside the overlay (`request`, `rerouted_from`, `transform_required`). The merge took the request-carried `broker.obligations/v1` design below instead; see [[ADR-058 Restrictive Policy Composition]].

### 2026-12-20: ADR-058 corrected against AegisQ 16260a7 (Option B, I-24)

- **Correction:** the first ADR-058 put data obligations in the overlay, bound to a destination, and said a reroute is decided afresh without them. AegisQ I-24 (FORMAL_POLICY_SPEC S-10.2) keeps the original destination's applicable obligations across a reroute and a kill-switch fallback. Obligations now travel with the request as `broker.obligations/v1` sets, one per decision on its route. They are merged by union, a reroute set without its origin's set is refused, and **every obligated request is refused** (`obligation_unverified`), whatever evidence it carries, until fulfilment can be verified (P0a, P0b, G-SEC and G-CRYPTO preserved). `transform_required` was removed before release. v2 overlays now carry only workload-persistent restrictions.
- **Owner decisions recorded:**
  - Sandbox owns egress and credential brokering; AegisQ owns classification, decisions, transformation semantics and cryptographic policy; AegisQ or a KMS owns key custody; IntelligenceOS orchestrates.
  - Permissions compose by intersection and obligations by union; whatever is incompatible, missing or unverifiable denies.
- **Also:**
  - `[restrictions] required = true` makes a host overlay mandatory (C-1, Marioiubas/sandbox#2).
  - `broker restrictions approve` now works on a fresh host.
  - The shared interface draft and 22 synthetic fixtures are at `code/docs/contracts/restrictions-v2/` (proposed for `IntelligenceOS/contracts/`, joint review). They cover reroute, fallback, relocation, missing evidence and mismatched payloads.
- **Tests:**
  - `execspec::obligations::tests::*`, `policy::restrictions::v2::tests::*`;
  - `m5_composition::{…, a_required_overlay_that_is_missing_refuses_every_session, the_shared_contract_fixtures_hold}`;
  - new fuzz target `obligations` (in fuzz-smoke and nightly);
  - workspace: 520 tests pass, clippy clean.

### 2026-12-20: ADR-057 and ADR-058 built

- [[ADR-057 Delegated Capabilities and Bound Approvals]]: CI green on Linux and macOS (PR #4, merged to main).
- [[ADR-058 Restrictive Policy Composition]]: CI green on Linux and macOS after the I-24 correction (PR #5 at 12db7e5). Returned to `proposal` the same day, pending the review corrections below and joint review.

### 2026-12-20: ADR-058 review corrections (independent review at 12db7e5)

- **Kept:** the request-carried design, with parallel commit 812a933 preserved as history; obligations are never embedded in persistent overlays.
- **Replaced `broker.obligations/v1` with `broker.data-policy/v1`:**
  - an ordered payload manifest with immutable request-scoped part identities;
  - decision ids, with route assembly by IntelligenceOS and validation by Sandbox. A route must be one chain, from one direct decision to one final destination. Cycles (zero finals, SB-01), disconnected or branching routes, missing origins, duplicate or contradictory decisions and wrong authority bindings are refused;
  - host `[data_policy]` rules: `required`, `authorities` and `formats`. Omission denies where a decision is required; an authoritative empty set admits;
  - proposed format identifier `aegisq.data-decision/1-experimental`;
  - evidence checked binding by binding (attempt, issuer, manifest, parts, decision history, final destination, effective obligations; SB-02) and never treated as authenticated.
- **Digest encoding `noetform.digest/v1`:** length-prefixed, domain-separated and versioned. A standard-library Python reference implementation produces cross-language vectors that the Rust tests reproduce.
- **Shared interface:** JSON Schemas, 38 synthetic fixtures generated by the reference, and CI lint checks for vectors, regeneration and schemas. Proposed to IntelligenceOS as draft PR https://github.com/Marioiubas/intelligenceos/pull/15, unmerged.
- **Constraints unchanged:** every obligated request is still refused; P0a, P0b, G-SEC and G-CRYPTO are preserved; PR #5 stays in draft; ADR-058 is back to `proposal`, pending joint review.
- **Tests:** `execspec::data_policy::tests::*` and `m5_composition::the_shared_contract_fixtures_hold` (38 fixtures); fuzz target `data_policy`. Workspace: 521 tests pass, clippy clean.

### 2026-12-20: Phase 5, NeuralSurgeon end to end, execution evidence and training workloads

- **Milestone:** Noetform Boundary roadmap Phase 5 (Sandbox side). Phases 6 to 10 not started.
- **NeuralSurgeon ([[ADR-059 Writable MCP Server Directories and the NeuralSurgeon Integration]]):** the real `neuralsurgeon mcp` server (pinned commit, CPU torch) runs behind the MCP Guard in CI. Read-only diagnostics work. Surgery needs an exact approval, which runs once, and a session approval expires. NeuralSurgeon's own surgery policy still rejects an approved out-of-range call. New pieces:
  - `[mcp.*] writable` directories, pinned in the approved manifest;
  - `tools/list` filtered by the allowlist;
  - float-argument approvals recorded as exact JSON.
- **Execution evidence ([[ADR-060 Execution Evidence and Training Workloads]]):** results gain `executable` (argv[0] and its `#!` interpreter by digest) and `evidence_digest` (`noetform.digest/v1`, domain `exec-evidence`, also on the stop row). Every failure reason has a class; only `workload` is a verdict. A command that does not resolve is refused with `executable_missing`. The Python reference and vectors are reproduced in Rust.
- **Training workloads:** a synthetic fine-tune runs through `broker exec`. It reads only its digest-bound checkpoint, cannot read another tenant's checkpoint in the host-denied store, cannot write the store or reach the network, and exports only declared outputs by digest. No claim is made that isolation prevents memorisation or leakage through weights.
- **Not changed:** CodeProof, NeuralSurgeon, IntelligenceOS and AegisQ repositories; PR #5 and IntelligenceOS PR #15 stay in draft; no acceptance pins.
- **Tests:** `m5_neuralsurgeon::*`, `m5_training::*`, `exec::identity::tests::*`, `every_failure_reason_is_classified`, `the_digest_encoding_matches_the_cross_language_vectors`, `writable_directories_are_pinned_and_never_overlap_the_agent_or_the_command`, `a_call_with_float_arguments_can_be_approved_and_is_recorded`.
- **CI:** green on Linux (ubuntu-22.04, 24.04) and macOS (15, 26), the `neuralsurgeon` job included, at bc6b832 (https://github.com/Marioiubas/sandbox/actions/runs/50605618357). ADR-059 and ADR-060 set to `built`. PR #6 is a draft stacked on #5 and is not merged.
- **CodeProof:** draft https://github.com/Marioiubas/codeproof/pull/50 (unmerged). A `failed` result counts as a failing test only for a `workload` reason, and the report records `broker_evidence`. 526 CodeProof tests pass, and its brokered tests pass against this broker. Limit: `sh -c` hides a missing test tool behind exit 127.
- **CodeProof merged:** https://github.com/Marioiubas/codeproof/pull/50 (4ef6394), CI green. Only `workload` reasons are failing tests, and evidence is checked. Writing evidence into the report was dropped: cargo-semver-checks flags a new public `TestRunSummary` field as breaking, so it waits for CodeProof's next breaking release. No CodeProof release was made.

### 2026-12-20: Phase 6, console interfaces for IntelligenceOS

- **Milestone:** Noetform Boundary roadmap Phase 6 (Sandbox side). Phases 7 to 10 not started.
- **Decision:** [[ADR-061 Console Interfaces for IntelligenceOS]] (proposal until CI passes), feature `console/v1`.
- **Event stream:** `broker events` (`broker.events/v1`) emits NDJSON of allowlisted projections. Each row carries its seq and chain hash; checkpoints come after each batch and as a heartbeat. Resuming with `--after SEQ --expect HASH` verifies the console's cursor first. A rewritten row (`CursorMismatch`), a truncated tail (`CursorBeyondEnd`, which `audit verify` alone cannot see) or a broken link stops the stream at that row. `--lifecycle` keeps sessions, refusals, approvals, revocations and capabilities.
- **Operator decisions:** `broker deny` and `approval.deny` record `approval.denied` and grant nothing. Approve, deny and revoke take `--operator`, recorded as asserted (`operator_asserted: true`) and never checked.
- **Scoped revocation:** `broker revoke --session` or `--workspace/--workload [--attempt]`. It is recorded first (`session.revoked`), then stored privately with an expiry (default a day). Running sessions in scope end (`cancelled`/`revoked`), and later `broker exec` starts in scope are refused `revoked`, so a stale lease cannot outrun the revocation. An unreadable record fails closed. Each session now also checks once at subscription, which closes a missed-signal race that also affected ADR-057 capability revocation.
- **Telemetry:** refused `broker exec` rows carry workload ids and the reason code.
- **Not changed:** the `broker.exec/v1` and `broker.evidence/v1` schemas, IntelligenceOS (draft PR 15 unchanged), AegisQ and CodeProof. No signing (G-CRYPTO) and no push delivery.
- **Tests:** workspace 537 passed, 0 failed (macOS 26, NeuralSurgeon included); clippy clean. New:
  - `m6_console::an_operator_revokes_an_attempt_and_the_console_sees_it`;
  - `cmd::events::tests::nothing_but_listed_fields_leaves_for_any_kind`;
  - `store::tests::a_cursor_resumes_exactly_and_detects_rewrites_and_rollbacks` and `the_stream_never_hands_out_an_unverified_row`;
  - `revocation::tests::*`;
  - `approvals::tests::an_operator_can_deny_and_both_decisions_name_the_operator`.
- **Docs:** `code/docs/contracts/console-v1/README.md`.

### 2026-12-20: Phase 7, exact isolation tiers and the hard-tier investigation

- **Milestone:** Noetform Boundary roadmap Phase 7 (Sandbox side). Phases 8 to 10 not started.
- **Decision:** [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]] (proposal until CI passes).
- **Exact tiers:** a request runs in the tier it names, or is refused `isolation_unavailable` and runs nothing. There is no downgrade and no upgrade, and `native` is never run. `launcher::SandboxBackend::tier()` (no default) names the backend's tier; capabilities, admission (`exec::admit_on`) and `exec.plan` all take it from there. Seatbelt and Linux are `broker`. The reserved container and VM backends name their tier but offer no usable layer. `Unsupported` (Windows and any other OS without a reviewed backend) offers no tier and refuses everything.
- **Investigation:** `code/eval/isolation/` and the non-gating `isolation-bench` workflow compare native, broker, gVisor (Systrap, no network) and Firecracker (no NIC) on CPU workloads. Results are in [[Isolation Tier Measurements]]. On ubuntu-24.04, startup p50 is 12 / 83 / 51 / 1035 ms, CPU throughput is near native in every tier, every probe passes and no tier has a network. No hard-tier backend ships.
- **Not changed:** the `broker.exec/v1` schema (the tier names were already reserved), IntelligenceOS, CodeProof, NeuralSurgeon and AegisQ. PRs 5, 6, 7 and IntelligenceOS PR 15 stay in draft.
- **Tests:** `exec::tests::a_request_runs_only_in_the_tier_it_names`, `exec::tests::an_unsupported_host_offers_no_tier`, and `m5_exec::*` (now also refuses `container` end to end). CI test matrix green on PR 8 (https://github.com/Marioiubas/sandbox/pull/8); `isolation-bench` run 50627726777.
- **Open questions:** the secondary gVisor start figure is confirmed on CI; Firecracker cold start, snapshot restore, Cloud Hypervisor and Apple VZ are still open ([[Open Questions and Unverified Claims]]).

### 2026-12-20: Phase 8, the Chronos reliability laboratory

- **Milestone:** Noetform Boundary roadmap Phase 8. Phases 9 and 10 not started.
- **Decision:** [[ADR-063 Lifecycle Races Found by the Chronos Model]] (proposal until CI passes). Deliverable: [[Chronos Lifecycle Model]].
- **Model:** Chronos ADR-0055 (proposed; draft https://github.com/Marioiubas/chronos/pull/3, `e9cbd0c`), read from Sandbox `ee6ab8b`.
  - Small-scope exhaustive: 26 budgets, at most 3 of 5 actors.
  - Six invariants and three documented hypotheses.
  - Each counterexample is minimal and saved as a fixture.
- **Found at the pin:**
  - L3 (macOS): the workload outlives a killed brokerd, and the CLI says "the session was stopped".
  - L4 (macOS): an orphan beside the next attempt.
  - L2: `succeeded` after a recorded revocation.
  - A1: a grant after a scoped revocation.
  - A2: an `approval.granted` row with no grant.
- **Fixes:**
  - the CLI sweeps a lost session, and says only what it found;
  - a starting daemon sweeps sessions earlier daemons left (`brokerd::leftovers`, `launcher::reap::sweep_session_dir`);
  - `exec::settle` re-checks revocation before the result;
  - a grant checks scoped revocation, and `unregister` takes the `granting` lock.
- **Simulated vs real:** `m8_lifecycle` replays 8 replayable scenarios with real signals. On macOS 26 the real system agrees with the model in all 16 runs: 8 with the fixes against `macos-fixed`, 8 at `ee6ab8b` against `macos-pin` (L3 and L4 reproduced). One first-run disagreement was a harness timing error and is recorded in ADR-063.
- **Semantic change (documented first):** an attempt revoked before its result is written is `cancelled`/`revoked`, even if it exited 0. See `code/docs/contracts/execution-v1/README.md`.
- **Not changed:** the `broker.exec/v1` schema, the reason codes, the exit codes, IntelligenceOS, AegisQ, CodeProof and NeuralSurgeon. Draft PRs 5–8, IntelligenceOS 15 and Chronos 3 stay unmerged.
- **Tests:**
  - New unit tests: `launcher::reap::tests::a_sweep_by_directory_finds_the_session_without_its_root`, `leftovers::tests::*` (3), `exec::tests::a_revocation_on_record_before_the_result_decides_it`, `approvals::tests::an_approval_is_not_granted_once_its_attempt_is_revoked`, `approvals::tests::a_grant_row_always_has_its_grant_even_as_the_session_ends`.
  - New conformance tests: `m8_lifecycle::chronos_*` (8).
  - Existing suites still pass: brokerd, launcher, broker-cli, and m5_exec, m5_exec_binding, m6_console, m3_approvals, m4_teardown and invariants. Clippy is clean.
- **Open questions:** what a dead daemon leaves under a container or microVM tier; owner acceptance of Chronos ADR-0055; attempt fencing (H1, H3).
- **2026-12-20, ADR-062 built:** CI green on every job of PR 8 at `ee6ab8b`.

### 2026-12-20: Phase 9, evidence and continuous assurance

- **Milestone:** Noetform Boundary roadmap Phase 9. Phase 10 not started.
- **Decision:** [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]] (proposal until CI passes). New note: [[External Security Review Package]].
- **Built:**
  - an optional `challenge` on `broker.exec/v1` (feature `exec_receipt/v1`), chained on `session.start`;
  - `broker exec --receipt`, writing an unauthenticated `broker.receipt/v1` (digest domain `exec-receipt`, with reference vectors);
  - `broker receipt verify`, which checks every chained `session.stop` field, the start row's challenge and ids, and optionally a witness;
  - `broker audit checkpoint` and `broker audit verify --witness`, backed by `audit::verify_witnessed`.
- **Not claimed:** authenticity. Signing waits for G-CRYPTO (scheme, custody, trust anchors), and a receipt claiming a signature is refused. Without the log, a verifier can check only internal consistency.
- **Campaigns:** `code/eval/campaigns/` produces pinned ComputeMesh fuzz bundles and conformance runs. These are evidence records, not verdicts; gate decisions stay with their owners. Not yet run on ComputeMesh: the owner starts sustained runs.
- **External review (E7):** not engaged. Scope and materials are prepared; no review is claimed.
- **Coordination:** owner questions for AegisQ (G-CRYPTO), CodeProof (challenge, witness) and IntelligenceOS (witness format) are in `code/docs/contracts/receipt-v1/README.md`. None of those repositories was changed.
- **Not changed:**
  - the meaning of `policy_digest` and `exec-evidence`;
  - result schema, reason codes and exit codes;
  - P0a, P0b, G-SEC and G-CRYPTO;
  - acceptance pins.

  Draft PRs 5–9, IntelligenceOS 15 and Chronos 3 stay unmerged.
- **Tests:**
  - `execspec::receipt::tests::*` (8, including 2 property tests);
  - `m9_receipts::*` (2: forgeries including re-digested ones, replay, refusal, rewrite and re-chain, rollback, foreign and empty witness);
  - fuzz target `receipt` (60 s local, 5.75M runs, clean).
  - Existing suites still pass: execspec, audit, broker-cli, brokerd, launcher, and m5_exec, m5_exec_binding, m5_restrictions, m5_delegation, m6_console, m8_lifecycle and invariants. Clippy and fmt are clean.
  - The I8 flag pin for `exec` was reviewed and extended for `--receipt`, which is an output path only.
- **E1:** `exec_request` hours restart (new field), and `receipt` starts at 0 h.
- **Open questions:** G-CRYPTO for receipts; inclusion proofs; who runs the witness; the E7 vendor ([[Open Questions and Unverified Claims]]).

### 2026-12-20: Phase 10, Constellation research (accelerators)

- **Milestone:** Noetform Boundary roadmap Phase 10, the last phase. No release and no acceptance verdict.
- **Decision:** [[ADR-065 Accelerator Reporting Without Device Exposure]] (proposal until CI passes). Research record: [[Accelerator Isolation Research]].
- **Built:**
  - `broker capabilities` reports `broker.accelerators/v1` (feature `accelerators/v1`): the host inventory, with PCI identity matching Constellation's observed-manifest vocabulary, and `exposure: none` for every tier. `Exposure` has a single value, so a report claiming more does not parse.
  - Requests with `gpus > 0` stay refused.
- **Measured:**
  - Apple M4, macOS 26.5.2: Metal finds the GPU on the host (64 MiB allocation) and no device in a session. Seatbelt is deny-default with no `iokit-open`.
  - Linux: no accelerator node in the session's `/dev` (asserted on CI).
- **Not run:** the NVIDIA protocol (`code/eval/accelerators/nvidia_probe.py`) for allocation visibility, residual memory, cleanup after SIGKILL and reset reporting. There is no such hardware here, and renting it would need the owner's authorization.
- **Not claimed:** secure GPU sharing, device isolation, confidential execution or cross-device memory isolation.
- **Roadmap deliverables indexed** in `code/docs/SANDBOX_MASTER_ROADMAP.md`. Also new: `code/docs/NOETFORM_BOUNDARY_ARCHITECTURE.md` and `code/docs/PLATFORM_GUARANTEES.md`.
- **Constellation:** read only. Its source is frozen and was not changed.
- **Tests:**
  - `execspec::accelerators::tests::*` (6);
  - `brokerd::accelerators::tests::*` (1);
  - `m10_accelerators::*` (2 on macOS, 2 on Linux);
  - fuzz target `accelerators` (60 s local, 10.7M runs, clean).
  - Existing suites still pass, and clippy, fmt and rustdoc are clean.
- **Also:** `execspec::features` moved to its own file to stay under 500 lines.
- **Open questions:** NVIDIA measurements; `/sys` PCI metadata in Linux sessions; Intel Mac inventory.

### 2026-12-20: drafts merged

- At the owner's request, PRs #5–#11 (roadmap phases 4–10) were marked ready and merged into main in stack order, with merge commits (no rebase or force-push). Every head had green CI on macOS 15/26 and Ubuntu 22.04/24.04. No release was cut: `release.yml` runs only on `v*` tags and the `packaging` branch.
- [[ADR-063 Lifecycle Races Found by the Chronos Model]], [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]] and [[ADR-065 Accelerator Reporting Without Device Exposure]] are now built.
- [[ADR-058 Restrictive Policy Composition]] stays proposal: its code is merged, but no joint review is recorded.
- Local fuzzing: `restrictions`, `receipt` and `accelerators` ran 15 min × 3 workers each, clean. These runs do not count toward the 24 h gate.

### 2026-12-20: Phase 11, enterprise governance

- **Scope.** The roadmap ended at Phase 10. The owner chose "Enterprise governance", use case 3 in section 12 of the independent review, as Phase 11. Built on branch `phase11-governance` as [[ADR-066 Managed Governance and Approval Rules]] (proposal until CI passes and the PR merges).
- **What it does.** The organisation installs `broker.governance/v1` through device management in a root-owned system path. With it the organisation can:
  - hold named actions for a human approval even when `broker.toml` grants them;
  - forbid actions outright, with the new reason `governance_forbidden` and no approval offered;
  - cap how long approvals last, allow single use only, and require a reason, which is recorded on the `approval.granted` row (`broker approve --reason`);
  - set an isolation floor for `broker exec`;
  - switch protections on that `broker.toml` may not leave off.
- **Safety properties.** Governance only narrows: forbids through `Engine::with_forbids`, and floors that only switch protections on. Untrusted or unparseable governance refuses every session and every approval. Approvals are bound to the governance digest. Capabilities and the effective-policy identity name it (feature `governance/v1`), and identities without governance are unchanged.
- **Also changed.** When several forbids decide a denial, one no approval can lift now names it, so no useless approval is offered.
- **Honest limits.** Governance is trusted by file ownership: administrators can change it, and it is not signed (G-CRYPTO). Every approver is the host user, so there is no multi-party approval, and no `quorum` field is accepted.
- **Tests:**
  - `policy::governance::tests::*` (9, including two property tests);
  - `brokerd::governance::tests::*` (3);
  - `m11_governance::*` (3);
  - the new fuzz target `governance` (added to CI fuzz-smoke and the nightly run): 60 s locally, 968,309 runs, clean.
  - The full workspace suite passes locally on macOS (78 test binaries), and clippy is clean.
- **Docs:** `policy-reference.md` ("Managed governance"), the execution-v1 README, `PLATFORM_GUARANTEES.md`, `SANDBOX_MASTER_ROADMAP.md` (Phase 11 row) and `NOETFORM_BOUNDARY_ARCHITECTURE.md`. In the vault: [[Control Plane and Policy Bundles]] (implementation notes), [[I3 Probabilistic Components Only Narrow]], the M4 matrix (`governance` target, 0 h), and Open Questions (multi-party approval, signed governance, MDM fit).
- **Also:** `broker-cli` subcommand enums moved to `subcmd.rs` to keep `main.rs` under 500 lines.


### 2026-12-21: Phase 11 merged; Phase 12, Merkle proofs over the audit log

- **Phase 11 merged.** At the owner's request, PR #13 was marked ready and merged with a merge commit (`990fb79`). CI was green on macOS 15/26 and Ubuntu 22.04/24.04, including fuzz-smoke. [[ADR-066 Managed Governance and Approval Rules]] is now built.
- **Phase 12 choice.** The owner said "continue". Every remaining roadmap item waits on the owner (G-CRYPTO, budget, credentials, hardware, an external reviewer), except the limit [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]] left open: a verifier needed the host's log. Phase 12 closes it as [[ADR-067 Merkle Proofs over the Audit Log]], on branch `phase12-merkle-proofs`, proposal until CI passes and the PR merges.
- **What it does.**
  - An RFC 9162 Merkle tree over the chain hashes, computed from the verified log. The audit format is unchanged.
  - `broker audit tree-head` (`broker.tree-head/v1`).
  - `broker receipt prove` and `receipt verify --proof --tree-heads` (`broker.inclusion/v1`): a receipt is checked without the host's log.
  - `broker audit consistency` and `verify-consistency` (`broker.consistency/v1`): a witness accepts a newer head only along appends, and refuses rewrites, rollbacks and forks.
  - `audit verify --tree-heads`.
  - Feature `audit_proofs/v1`.
- **Evidence.** The implementation reproduces Certificate Transparency's published roots, audit paths and consistency paths. Nothing is signed (G-CRYPTO).
- **Tests:**
  - `execspec::merkle::tests::*` (7, including four property tests);
  - `execspec::proofs::tests::*` (4);
  - `audit::store::tests::leaves_are_the_chain_and_rows_recompute`;
  - `m12_proofs::*` (3);
  - the new fuzz target `audit_proofs` (60 s locally, 3,411,777 runs, clean; added to CI fuzz-smoke and the nightly run).
- **Docs:** the receipt-v1 README ("Merkle proofs"), `PLATFORM_GUARANTEES.md`, `SANDBOX_MASTER_ROADMAP.md` (Phase 11 built, Phase 12 row) and `NOETFORM_BOUNDARY_ARCHITECTURE.md`. In the vault: ADR-064, I9, [[Audit Recorder and Event Schema]], the M4 matrix (`audit_proofs` 0 h), and Open Questions (compact proofs resolved; whether to store the tree is open).
- **Also:** `AuditCmd` moved to `broker-cli/src/subcmd.rs` so `main.rs` stays under 500 lines.

### 2026-12-21: Phase 12 merged; Phase 13, attempt fencing

- **Phase 12 merged.** At the owner's request ("merge and continue"), PR #14 was marked ready and merged with a merge commit (`f0c7a04`). CI was green on macOS 15/26 and Ubuntu 22.04/24.04, fuzz-smoke included. [[ADR-067 Merkle Proofs over the Audit Log]] is now built.
- **Phase 13 choice.** The remaining roadmap items still wait on the owner. Two items in Open Questions did not: the lifecycle model's H1 and H3, which [[ADR-063 Lifecycle Races Found by the Chronos Model]] left to schedulers, and `broker doctor` not reporting an unreadable revocation record. Phase 13 closes both as [[ADR-068 Attempt Fencing for Scheduled Workloads]], on branch `phase13-fencing`, proposal until CI passes and the PR merges.
- **What it does.**
  - Optional `fence` on `broker.exec/v1`, 1 to 2^53; a fenced request starts within 7 days (feature `fencing/v1`).
  - Per workload, the broker keeps the highest fence a start consumed. An equal, lower or missing fence is refused `superseded`. An older running attempt is ended and reported `cancelled`/`superseded`.
  - Fences are held 7 days in `fences.json` in the state directory. An unreadable record refuses every `broker exec` and ends running ones.
  - `broker doctor` reports revocations and fences, or that either record is unreadable.
  - `brokerd::state_file` is the shared reader and writer for both records.
- **Limits.** Opt-in; per host; the 7-day horizon is a scheduler contract. The Chronos model's predictions do not cover fences; `m8_lifecycle` sends none and still agrees 8/8.
- **Tests:**
  - `brokerd::fence::tests::*` (3);
  - `brokerd::exec::tests::admission_refuses_a_superseded_attempt`, and `superseded` in `a_revocation_on_record_before_the_result_decides_it`;
  - `execspec::tests::fences_are_bounded`;
  - `m13_fencing::*` (4);
  - the `exec_request` fuzz target gained a fence oracle and a fenced seed: 60 s locally, 6,726,281 runs, clean. Its hours restart.
- **Docs:** the execution-v1 README ("Attempt fencing", `fence`, `superseded`), `PLATFORM_GUARANTEES.md`, `SANDBOX_MASTER_ROADMAP.md` (Phase 12 built, Phase 13 row) and `NOETFORM_BOUNDARY_ARCHITECTURE.md`. In the vault: ADR-050, ADR-063, [[Chronos Lifecycle Model]], the M4 matrix (`exec_request` hours restart), and Open Questions (fencing and the doctor gap resolved).
- **CI fix (Linux).** The first push failed `m13_fencing` on Ubuntu 22.04 and 24.04. The newer attempt launched while the older one was being torn down. That teardown removed read-only placeholders the older session had made in the shared workspace, and the newer sandbox was binding them, so its launch failed (`launch_refused`). The newer start now waits until the older session has been torn down (`brokerd::fence::slots`, at most 30 s), so the two never run at once. The same race affects any two concurrent sessions in one workspace on Linux; it is recorded in Open Questions.

### 2026-12-21: Shared placeholders for concurrent sessions (ADR-069)

- **What.** Linux covers each missing protected name in the workspace (`.mcp.json`, `.envrc`, `.git`, ...) with an empty read-only placeholder. Placeholders are now reference-counted across the daemon's sessions (`launcher::placeholders`), and only the last session holding one removes it.
- **Why.** Phase 13's CI found that one session's teardown removed placeholders another session in the workspace relied on:
  - a session launching at that moment failed;
  - a running session could lose the read-only mount over the name, because removing a directory detaches mounts on it in other namespaces (inferred, not observed);
  - a second session bound the first session's `.git` placeholder with writable contents.
- **Also.** The launch's error paths now release placeholders, including two early returns that leaked them. They also remove file placeholders, not only directories.
- **Tests.**
  - `launcher::placeholders::tests::the_last_session_removes_a_shared_placeholder`;
  - `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` (Linux, CI).
- **Branch.** `phase13b-placeholders`, stacked on PR 15.

### 2026-12-21: Phase 13 merged; placeholders swept after a crash

- **Merged.**
  - PR 15 (`dc3f1b5`, [[ADR-068 Attempt Fencing for Scheduled Workloads]]);
  - PR 16 (`f489c66`, [[ADR-069 Shared Placeholders for Concurrent Sessions]]).
  - Both had CI green on Ubuntu 22.04/24.04 and macOS 15/26. Both ADRs are now `built`, and roadmap Phase 13 is built.
- **Crash sweep.**
  - The daemon journals the placeholders it holds in `state/placeholders.json`.
  - A daemon starting after a crash first stops the sessions the crashed one left. It then removes the journaled placeholders that still name a protected entry and are still exactly a placeholder.
  - This was the first version. It was reworked the same day into [[ADR-070 Crash-Safe Placeholder Recovery]] (see below).
- **Tests.**
  - `launcher::placeholders::tests::a_crashed_daemons_placeholders_are_swept`;
  - `m8_lifecycle::chronos_daemon_crash_restart_next_attempt` and `chronos_daemon_and_cli_crash_then_next_attempt`, which now check (on Linux) that no placeholder is left after the next attempt ends.

### 2026-12-21: Phase 14, crash-safe placeholder recovery (ADR-070)

- **Why.** A source review of PR 17's first crash sweep raised three concerns, and the code confirmed each:
  - it matched placeholders by path and content, so an empty directory a user made after the crash looked the same;
  - it followed symlinks in ancestors;
  - on Linux it never checked whether a sandbox of the crashed daemon still had a mount on the placeholder.
- **What.**
  - Journal entries record the placeholder's device, inode and change time, and its parent's device and inode.
  - Removal opens every ancestor with `O_NOFOLLOW`, re-checks identity and removes relative to the opened parent. Teardown uses the same check.
  - Recovery keeps any placeholder a process of this user has a mount on, and removes nothing if mounts cannot be read. Kept entries stay journaled and are retried every 2 s, at exit and at the next start.
- **Tests.**
  - Eleven unit tests in `launcher::placeholders::tests`.
  - Negative controls: each of the four defences was broken on purpose, and the tests that should fail did (recorded in ADR-070).
  - A Linux positive control in `m13_fencing`: the mount scan sees a running sandbox's mount.
- **Residual windows.** Listed in ADR-070: an object recreated on the same inode within one coarse clock tick; a rename between the identity check and the unlink; processes the scan cannot see; unjournaled placeholders. Cross-host exclusion is not claimed.
- **Roadmap.** Phases 14–23 were added as proposals, following the owner's directive.
- **PR.** PR 17 stays a draft.
- **CI finding.** On Ubuntu 24.04 the mount scan could not read a running sandbox's `mountinfo`. Recovery now relies on the sandboxes' arguments under the sessions directory (`sandboxes_alive`), with positive and negative controls on Linux. Mounts are supplementary.

### 2026-12-21: Phase 15, expiring leases for cross-host fencing (ADR-071)

- **Why.** Fences (ADR-068) are per host. ComputeMesh documents that in a half-open partition one task can run on two machines. Only the scheduler knows which host holds a workload, but the host can stop on time if the scheduler's authority is a lease that expires.
- **Built (Sandbox side).** A fenced `broker.exec/v1` request may carry `lease_expires_at` (at most 300 s ahead). `broker renew` extends it while the scheduler can reach the host. The broker ends an attempt whose lease lapsed (`expired`/`lease_expired`), checked on the wall clock every 250 ms. Renewals are audited (`lease.renewed`). Feature `leases/v1`. The contract README states the scheduler's rule: reassign only after the old lease plus clock skew plus teardown.
- **Tests.** `execspec::tests::leases_are_bounded`, three `brokerd::lease` unit tests, `m15_leases` (2 end-to-end tests), and the fuzz target's lease assertion. Negative control: with the lease check disabled, `m15_leases::an_unrenewed_lease_ends_the_attempt` fails.
- **Results (macOS 26).** Full workspace suite passes, clippy and fmt clean, `exec_request` fuzz smoke clean (7,387,436 runs in 61 s).
- **Also.** CI on PR 17 found that a running sandbox's `mountinfo` is unreadable on Ubuntu 24.04. Recovery now relies on sandbox arguments (ADR-070).
- **Cross-repository.** ComputeMesh (send the fence and a lease, renew on heartbeats) and Chronos (a two-host model of the lease rule) are separate draft PRs for their owners. Nothing in either is merged.

### 2026-12-21: Phase 16 (Sandbox side), deny precedence across policy layers (ADR-072)

- **Finding.** A data-policy route's final destination was checked against `broker.toml` and the request's `network` only. A route to a destination the approved overlay or the request's restrictions forbade was admitted and ran; the proxy still denied the connection. Negative control: with the new filter disabled, `deny-precedence-overlay-excludes-final-destination` runs and succeeds.
- **Fix.** The destinations a route may end at are filtered by every restriction layer (`Overlay::allows_host`, through the single canonicaliser). The order of refusal reasons is unchanged.
- **Fixtures.** Seven synthetic ones added to the shared restrictions-v2 contract: four for deny precedence (one positive), three for unavailable authorities. The 38 existing fixtures regenerate byte-for-byte unchanged. 45 now run end to end in `m5_composition`.
- **Not done.** The joint review by AegisQ, IntelligenceOS and CodeProof. Transformation enforcement stays gated.
- **Phase 15.** PR 18 passed CI on Linux and macOS; the macOS 26 failure on its first run was a timing flake in `m6_console`, fixed.

### 2026-12-21: Phase 17, fuzzing hours attributed to the code they exercised (ADR-073)

- **Finding.** The nightly per-target totals (126-166 h) never reset, so they counted hours run on older code. Rebuilt a per-run ledger from 65 retained nightly runs (1,769 records, about 3,473 h). Counted only runs whose commit shares the target's current fingerprint (the target, plus the crates and packages it reaches in the fuzz lockfile). Result at `origin/main` `f489c66`: **74 h in all, no target at 24 h**. E1 carry-over needs per-target rationales by a person; the matrix now says so.
- **Built.**
  - `eval/campaigns/hours.py` (`fetch`, `report`; carry-over only from a person's entry);
  - `test_hours.py` (10 tests, run in CI); negative control: without the dependency walk, 2 fail;
  - the committed ledger;
  - the `allows_host` oracle in the `restrictions` fuzz target (60 s local, clean).
- **Chronos.** The lease counterexamples are mapped: the host-enforceable ones (`rule+fences-only`, revival) to `m15_leases` tests; `early-reassign`, `skew-beyond-bound` and the unchecked receiver are outside the host.
- **Not done.** 24 h campaigns (owner compute), CodeProof regression evidence, the rationales themselves.
- **Phase 16.** PR 19 CI green.
- **CI flake fixed (2026-12-22).** `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` failed once on Ubuntu 24.04 with an empty probe result. The probe's redirection created `probed-pb` before the attempt ran, so the test could read it too early. The placeholder was not breached. The result is now renamed into place (tight poll: old script empty 60/60, new `denied` 60/60).
- **Local campaign (2026-12-22).** `soak.py` started 24 h per target on the owner's Mac for the 8 newest parsers, bundle `1e39bd08`, commit `c4f3c9c`. Results are not in yet.
- **Fuzz finding fixed (2026-12-22).** The campaign crashed `exec_request` after 27 minutes: floats in opaque JSON drifted by one step on a round trip. Fixed with `serde_json`'s `float_roundtrip`; nothing was widened ([[M4 Release-Gate Evidence Matrix]]). The first campaign was stopped after 29 minutes, because its binaries predate the fix, and restarted.
- **Fingerprint gap fixed.** `hours.py` now sees feature choices in the root manifest ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]).
- **Local campaign finished (2026-12-23).** 24 clean wall hours on each of the eight newest parsers at `2e40b8a`, no finding; 280 slices imported with the new `hours.py import`. They count at PR 20 and PR 21 only. One `capability` slice was thrown out as a timeout caused by the computer running out of memory ([[M4 Release-Gate Evidence Matrix]]).

### 2026-12-22: Phase 18, hard isolation prototypes (ADR-074)

- **What.** The same `broker.exec/v1` requests can now run on gVisor and in a Firecracker microVM, to compare them on evidence ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]). Neither ships.
  - gVisor is a full launcher backend, compiled only with the cargo feature `prototype-gvisor`. A build has one backend, so there is no runtime choice and no fallback.
  - Firecracker is a stand-alone program (`code/crates/launcher/examples/microvm_prototype`), outside brokerd and without the jailer.
  - `packaging/check-no-prototype.sh` fails CI if a release program contains either.
- **Found while building.**
  - **A crashed daemon left the gVisor workload running,** and the next attempt ran beside it. Three `m8_lifecycle` tests failed. Fixed in the prototype with a parent-death signal and a sweep.
  - **Cancellation never reached the gVisor workload.** Fixed through `runsc kill`. The new test `m5_exec::cancellation_reaches_the_workload_before_it_is_killed` runs on every tier.
  - **A check of mine was broken.** `tiers.py` could not find brokerd (it is not dumpable), so its first `supervisor_sigkill` failure did not come from a leak. It now finds the daemon through its parent and requires that at least 12 of 16 kills happened.
  - **ADR-062 was wrong about gVisor's record.** Two advisories from 2026 are known.
- **Tests.** The conformance fixtures read `BROKER_TEST_TIER`. Tests that differ on gVisor are listed with reasons in `code/eval/isolation/known-differences.txt`.
- **Not done.** Escape testing, the jailer, brokerd integration for the microVM, and any claim of isolation between hostile tenants.
- **Then CI found a leak in the shipped Linux tier.** The comparison killed brokerd 100 ms into a session and `bwrap` stayed. Reproduced locally in 6 of 90 launches; no workload was among the leftovers. Three gaps closed, each with a test that always fails without its fix ([[ADR-063 Lifecycle Races Found by the Chronos Model]], Implementation notes). The first version of the end-to-end test passed on the broken launcher too, which is why the certain tests exist.
- **Fuzz campaign.** Stopped at 20:30 with 9 to 12 CPU hours per target. The Mac ran out of memory at 20:28 (a Python process of 9 GB, not the campaign's; the 8 fuzzers and Docker had left little room; the owner's desktop session was killed), and `capability` hit libFuzzer's timeout in the stall. The 9-byte input replays in 4 ms, so it is not a parser defect. That slice is in `rejected`, and its hours do not count. `soak.py` now also stops when memory is low (exit 75, run it again later), and the campaign resumes overnight without Docker.
- **Results.** CI is green at `3358b85`, and no comparison check fails on any tier ([51139180717](https://github.com/Marioiubas/sandbox/actions/runs/51139180717)). Startup p50: 68 ms shipped, 165 ms gVisor, 212 ms Firecracker. CPU work costs about 5% on either. Small files take 9 times as long on gVisor and 1.3 times on Firecracker, so ADR-074 now recommends gVisor for CPU-bound work only ([[Isolation Tier Measurements]]).
- **Phase 18 is complete as a prototype.** ADR-074 stays a proposal until the owner decides. Neither tier ships.

### 2026-12-22: fix, a brokerd killed during a launch left a Linux sandbox behind (ADR-063)

- **Found** by the Phase 18 tier comparison, on the shipped tier: 6 of 90 launches left `bwrap` and the bridge running when brokerd was killed within 120 ms. No workload was among the leftovers.
- **Three gaps closed**, each with a test that always fails without its fix: `crash_tests` (2) and `shim_status` in `launcher`. `m8_launch_crash` runs the race end to end.
- **Independent review changed it.** The first version set a parent-death signal before `bwrap` ran. That could kill `bwrap` before it woke its init and leave the init asleep for good; 180 clean launches had not shown it. The signal is gone, and a sweep on Linux ends such an init.
- **Separate from Phase 18** (PR 22), so that `main` gets it without the prototypes. Merged into the Phase 18 branch the same day. The gVisor prototype keeps the early signal, because `runsc run` does not die with its parent and has no such gap.
- **CI flake fixed (2026-12-22).** `m13_fencing::concurrent_sessions_in_one_workspace_share_placeholders` failed again on Ubuntu 24.04 with an empty probe result. The placeholder was not breached: the test read the result file before the answer was in it. The fix made higher in the stack (`de1b724`, PR 20) is brought down to PR 17.

### 2026-12-22: Phase 18b, a jailed Firecracker tier on a copied workspace (ADR-075)

- **Direction.** The owner asked to proceed with Firecracker (contract, jailer, crash cleanup, limits, governance), to keep gVisor as an experimental alternative for CPU-bound workloads, and never to downgrade isolation silently.
- **What.** [[ADR-075 Jailed Firecracker on a Copied Workspace]]: `workspace_copy` and `tiers` in `broker.exec/v1`; the crate `microvm` (root helper, guest init, copy, messages); the backend `linux-microvm-prototype` behind the cargo feature `prototype-microvm`; outputs published only after success. The stand-alone Firecracker program of ADR-074 is gone. No release contains any of it (draft PR 23).
- **Launch-crash fix.** Extracted from Phase 18 into its own PR against `main` (PR 22), rewritten after two review rounds. The owner accepted the two AI review rounds as the independent review; no human reviewed it. Merged to `main` as `e1808d6`.
- **First CI run on KVM.** Stopped in the installer, on two mistakes of mine:
  - `sha256sum -c` only warns about a line that is no checksum, so the two artifacts still marked `unpinned` passed. It now runs with `--strict`.
  - `SHA256SUMS` was writable by its group. The helper refused to run from there, as it should.
- **Guest artifacts pinned.** Firecracker publishes a checksum for its release archive but none for its CI kernel and root filesystem. Their SHA-256 values are those of the first CI download: they detect a change from now on, and do not show that the first copy was good.
- **Then the installer and the helper's `probe` and `verify` ran on a KVM host,** and CI stopped before the first machine on two tests: a usage table that rustdoc compiled as code (Linux only), and an admission test that assumed no build can limit processes. Both fixed.
- **`m15_leases` was too tight.** Leases count whole seconds, so a 2 s renewal may lapse after little more than 1 s. It failed once on Ubuntu 24.04. With renewals slowed to 1.1 s apart the old test failed in 1 of 2 runs; the new one passes.
- **First run on KVM** ([51162506083](https://github.com/Marioiubas/sandbox/actions/runs/51162506083)). Jail, copy, crash, limit and no-KVM checks pass. One failed: running out of memory was reported as a failed command. Fixed in the guest (overcommit). Startup p50 is 329 ms against 77 ms for the shipped tier on the same runner ([[Isolation Tier Measurements]]).
- **Second run on KVM** ([51168681978](https://github.com/Marioiubas/sandbox/actions/runs/51168681978)): the `memory_limit` fix works and every isolation, limit and crash check passes. The new copy-cost measurement failed on a naming error in `vm_checks.py`, now fixed; it has not produced numbers yet.
- **Fuzzing (2026-12-23).** Of the 24 h campaign on eight parsers, only the hours of `governance` and `restrictions` count on this branch: `execspec` changed here and the other six reach it ([[M4 Release-Gate Evidence Matrix]]).
- **Third run on KVM is green** ([51173192772](https://github.com/Marioiubas/sandbox/actions/runs/51173192772)). Copying costs more by file count than by size: 5,000 small files add about 1.2 s to a launch, 200 MiB in 200 files about 0.6 s ([[Isolation Tier Measurements]]).

### 2026-12-23: Phases 14 to 16 merged; ADR-075 accepted

- **Merged at the owner's request:** PR 17 (`f84cfe2`, [[ADR-070 Crash-Safe Placeholder Recovery]]), PR 18 (`d8ec041`, [[ADR-071 Expiring Leases for Cross-Host Fencing]]) and PR 19 (`f2ceb5f`, [[ADR-072 Deny Precedence Across Policy Layers]]). After each merge, `main` had exactly the tree CI had tested. PR 20 now targets `main`.
- **Status.** ADR-070 and ADR-071 are `built`. ADR-072 stays a proposal, because the joint review of the shared restrictions-v2 fixtures is open.
- **Accepted by the owner:** [[ADR-075 Jailed Firecracker on a Copied Workspace]]. PR 23 stays a draft. The external review, new fuzzing hours, a guest the project builds itself and a real installer are still needed before any release contains it.
- **Later the same day:** PR 20 merged (`73073e4`, [[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]], now `built`). `main` again had exactly the tested tree. Checked there: eight fuzz targets count 24.0 h, the other 27 none, so M4 E1 stays short.
- **The owner accepted** [[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]. PR 21 now targets `main` and stays a draft; neither tier ships.
- **`graphql` fuzz target fixed.** The smoke test of the next campaign's bundle found that its oracle rejected every valid mutation. The product was right. The nightly runs had never reached one, so about 128 h of clean fuzzing did not cover the write mapping ([[M4 Release-Gate Evidence Matrix]]). The target now builds writes from every input.

### 2026-12-23: Phases 18 and 18b merged; the 34-target fuzzing campaign started

- **Merged at the owner's request:** PR 21 (`85c9e4e`, [[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]) and PR 23 (`73c0caf`, [[ADR-075 Jailed Firecracker on a Copied Workspace]]). After each merge, `main` had exactly the tree CI had tested. Both ADRs are `built`, as prototypes: no release contains either tier, and the external review is open.
- **Fuzzing.** On the new `main`, only `governance` and `restrictions` keep their 24 h. A campaign on the other 34 targets is running ([[M4 Release-Gate Evidence Matrix]]).
- **One failure on `main` looked into.** `real-mcp` failed at `f84cfe2` ([51296099785](https://github.com/Marioiubas/sandbox/actions/runs/51296099785)): `api.github.com` resolved to a loopback address on that runner, and the broker refused it (`loopback_addr`), as it should. PR 17 had not changed name resolution. The same job passed the day before and again at `73073e4`, which contains the same resolver. We take it for a fault of that runner; the log does not show which component gave the wrong answer.

### 2026-12-23: fix, lease renewals refused while an attempt starts (ADR-071)

- **Merged at the owner's request:** PR 24 (`b5bd38c`, notes only).
- **`main` was red** at `85c9e4e` and `73c0caf`: `m15_leases` failed on Ubuntu 22.04, although both trees had passed on their pull requests. It was a race in the product, not a slow runner: the first renewal came before the broker had registered the lease of an attempt that was already running.
- **Fixed** in `brokerd`: the lease is taken before the launch ([[ADR-071 Expiring Leases for Cross-Host Fencing]], Build log). Two tests that do not depend on timing; the first fails without the fix, the second when a failed launch keeps its lease.
- **Local results (macOS 26):** `brokerd` 102/102, clippy and fmt clean, and the 16 conformance test binaries that cover `broker exec` and the invariants pass (`m8_launch_crash` runs only on Linux). The rest of the suite is left to CI.
- **The hours tool missed that at first.** It did not hash the source of `brokerd` and `microvm`, so it reported no change. Fixed, with tests; no hours counted so far were wrong ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]], Build log).
- **Fuzzing hours.** `brokerd` changed, so the hours of the targets that reach it (`fetch_url`, `jsonrpc`, `kernel_report`) restart once this is merged. The other targets keep theirs.

### 2026-12-24: The audit record and the broker's behaviour agree (ADR-076)

- **Report.** The Chronos session described six cases, T1 to T6, in which the audit log and the broker disagreed at `b5bd38c`. All six reproduce. T1, T2, T3, T4 and T6 were defects and are repaired. T5 followed from I9; the owner decided that a revocation that cannot be recorded still stops what runs ([[ADR-077 Revoking Stops Work the Log Cannot Record]]).
- **Repair.** [[ADR-076 The Audit Record Decides What Is Revoked]]: a recorded revocation is in force, also after a failed write or a crash; an attempt's last look, its row and its answer are one step; a lease follows its row; no row, no success.
- **Also repaired:** the same faults for capabilities, a late approval row, a clock that ran ahead, a lease or a fence lost while outputs are hashed, and a revocation that expired too soon.
- **Checked** on macOS only: all 72 test binaries, clippy and fmt; ten deliberate breaks, all noticed. Linux and CI have not run, and no person has reviewed it.
- **The fuzzing campaign stopped from 16:03:59 to about 16:05** because this work's builds left less than 6 GB of disk free. It resumed after they were deleted. Its finished hours are kept.
- **Published and reviewed the same day.** PR 25 merged (`2ec73fe`). The repair is [PR 26](https://github.com/Marioiubas/sandbox/pull/26), public at the owner's decision. Three AI reviewers read it; what they found is fixed or listed in ADR-076 (Build log and Limits) and in [[Open Questions and Unverified Claims]]. The most serious fault was older: a client that died during a start left an unsupervised session.

### 2026-12-24: Ends on time, and nothing left of an attempt that is over (ADR-078, ADR-079, ADR-080)

- **Report.** The Chronos session tested `5b294e4` on Linux: T1 to T4 and T6 hold. It described T5 (the owner chose option B) and T7 to T11. All of them reproduce on `5b294e4`. T11 was already repaired by PR 26; here it only gets a test for the reported order.
- **T5.** Option B was already in PR 26 for sessions, workloads and attempts. `broker capability revoke` now does the same ([[ADR-077 Revoking Stops Work the Log Cannot Record]]).
- **T7.** A thread that reads memory only ends leases, deadlines, superseded and revoked attempts on time, whatever else the daemon does ([[ADR-078 Ends Do Not Wait for Other Work]]).
- **T8.** `broker doctor` asks the daemon as well as the file, and says "at least" when it cannot know.
- **T9 and T10.** What ends an attempt ends its MCP servers at once, and an attempt that is over is granted no approval ([[ADR-080 What Is Left of an Attempt That Is Over]]).
- **Also repaired:** two daemons could overlap on one state directory ([[ADR-079 One Daemon per State Directory]]); revoking the session of an MCP server by its id had no effect.
- **Checked** on macOS only: 73 test binaries, 717 passed, 1 failed, 2 ignored. The failure was a limit in a new test on an overloaded machine; corrected, and its binary passes 7 of 7. Three clippy builds and fmt are clean. Seventeen deliberate breaks, all noticed; two only after their tests were strengthened. No latency change beyond the noise. Linux, KVM, cvc5 and CI have not run. No person has reviewed it.
- **Fuzzing hours.** `brokerd` changed, so the hours of the targets that reach it restart once this is merged. The running campaign was not touched.
- **Not published.** Committed locally. Next: Chronos tests it on Linux, then a draft pull request that an AI reviews.

### 2026-12-25: Killing waits for nothing, and nothing is read for an attempt that is over (ADR-081, ADR-082)

- **Report.** The Chronos session tested `0c6b0cf` on Linux: T1 to T11 hold. It found T12 to T15, all four of which reproduce here on `0c6b0cf`.
- **T12.** The thread that ends sessions on time waited for each killed session's cgroup to be empty. It now only sends signals, and the teardown waits ([[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]). On macOS the search for a session's processes had a similar, smaller effect on a busy machine; every session that has to end is now halted before the first search.
- **T13.** Outputs, inputs and programs are read only while the attempt can still succeed and the daemon is not stopping ([[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]). A deadline now counts until the result is on record.
- **T14.** A session's process is waited for as the last step of its teardown, so no signal reaches a stranger that got its number.
- **T15.** The 20 s after a normal end are over after 20 s, whatever the MCP server does.
- **Words corrected** in ADR-077, ADR-078, ADR-079 and ADR-080: the wait of `broker revoke`, the limit of 512 waiting threads, the list of revocations in memory, and what to do when an ending daemon does not end. The check in `m17_over` that inputs are still being hashed now holds in every build.
- **Checked** on macOS only: 73 test binaries, 738 passed, 0 failed, 2 ignored; three clippy builds and fmt clean; fourteen deliberate breaks, all noticed, two only after their tests were strengthened. The Linux code was type-checked and not run. KVM, cvc5 and CI have not run. No person has reviewed it.
- **Found on the way, not repaired:** nothing compares the `argv` that runs with the one the evidence names ([[Open Questions and Unverified Claims]]).
- **Fuzzing hours.** `brokerd`, `launcher` and `microvm` changed, so the hours of the targets that reach them restart once this is merged. The running campaign was not touched.
- **Not published.** Committed locally. Next: Chronos tests it on Linux, then a draft pull request that an AI reviews.

### 2026-12-25: All of its time, a stub that works through pipes, and revocations that do not wait (T16 to T18)

- **Report.** The Chronos session tested `66b7442` on Linux: T1 to T15 hold. It found T16 to T18. T16 and T18 reproduce here on `66b7442`. T17 does not: macOS has no `splice(2)`.
- **T16, a fault of `66b7442`.** `wall_secs` was compared by whole seconds with the start rounded down, so an attempt that ended in time could be reported as timed out. It is measured from the moment of the start now, and what counts is when the outputs had been read ([[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]).
- **T17.** `broker mcp connect` copies with plain reads and writes ([[ADR-030 MCP Guard as Built]]). Repaired without having seen the fault.
- **T18.** An ended attempt's process is reaped and its cgroup removed after its answer, no longer while revocations are kept out ([[ADR-081 Killing Waits for Nothing and Reaping Comes Last]]).
- **`brokerd.pid`** stays until the daemon's sessions have ended, so a daemon that does not end can be found ([[ADR-079 One Daemon per State Directory]]).
- **Words corrected** in ADR-079, ADR-081 and ADR-082: the times of a stuck teardown and its cgroup that stays, the relay that stops in both directions, a caller that dies as the command exits, and two reads that are not interrupted.
- **Checked** on macOS only: 73 test binaries, 744 passed, 0 failed, 2 ignored, and the binary of one test that was extended afterwards again (9 of 9); library tests with the microVM feature; three clippy builds and fmt clean; twenty deliberate breaks, all noticed. The Linux code was type-checked and not run. gVisor, KVM, cvc5 and CI have not run. No person has reviewed it.
- **A test that fails now and then** under heavy load, older than this: `agreement_tests::unrecorded::a_revocation_refused_for_an_unreadable_file_ends_no_session` (Chronos: 2 of 1336 runs, 6 of 1270 before). Not looked into.
- **Fuzzing hours.** `brokerd` changed, so the hours of the targets that reach it restart once this is merged. The running campaign was not touched.
- **Not published.** Committed locally. Next: Chronos tests it on Linux, then a draft pull request that an AI reviews.

### 2026-12-25: Small corrections before the pull request (T1 to T18)

- **Report.** The Chronos session tested `f70807d` on Linux: T1 to T18 hold. Of 42 attempts 0 were timed out (15 before), 20 of 20 calls through pipes were answered (0 before), and a revocation beside a stuck teardown took 0.01 s (2.5 s before). Its suite: 763 passed, 1 failed, 4 ignored; the one cannot pass as root and passes as a normal user. For T12 and T18 it used a build that reports missing cgroup controllers as present. A new AI agent reviewed the commit: ready with corrections.
- **`brokerd.pid`** also stays when a session is left after the 10 s an ending daemon gives them ([[ADR-079 One Daemon per State Directory]]).
- **The cause of T17 was wrong** in our notes and in the message of `f70807d`: one splice, from the socket into the stdout pipe, is enough ([[ADR-030 MCP Guard as Built]]).
- **Two tests.** The one for T17 has a limit from outside the session, so with the fault it fails after 90 s and does not hang. The one for T16 adapts when it starts an attempt to how busy the machine is. Beside 50 busy loops on 10 cores the old version failed 3 of 3 times and the new one passed 3 of 3. Beside 80 it showed nothing until they ended.
- **Words** in [[ADR-082 Files Are Read Only While the Attempt Can Still Succeed]]: what counts against `wall_secs`, and `exec --plan` in a daemon that stops.
- **Checked** on macOS: 73 test binaries, 745 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. Eight deliberate breaks of what changed, all noticed. The Linux code of this commit was type-checked and not run here. gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **Published** as the draft [PR 27](https://github.com/Marioiubas/sandbox/pull/27). In its first CI run the tests passed on macOS 15 and 26, Ubuntu 22.04 and 24.04, and the Firecracker job on KVM. `tiers` failed: two tests of this branch, on the gVisor prototype only. One showed an older fault of the prototype, launches that come together ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]). The other killed an MCP server from the host, where a guest's processes cannot be seen; the test's server now ends itself. No test was skipped or listed as a known difference.
- **Next.** Another test by Chronos on Linux. The owner decides about the merge.

### 2026-12-25: `brokerd.pid` is there for as long as the daemon

- **Report.** The Chronos session tested `4e92980` and `6ef747d` on Linux: the corrections hold. Its suite: 764 passed, 1 failed, 4 ignored; the one cannot pass as root and passes as a normal user. CI passed at `6ef747d`, `tiers` too. A second new AI agent reviewed `f70807d..6ef747d`: ready with corrections, which follow.
- **`brokerd.pid`** also went while the daemon stayed because of an MCP server. It is now removed last, when the daemon's threads are gone ([[ADR-079 One Daemon per State Directory]]). Its tests run the real process.
- **gVisor prototype.** What launches that come together do when the first try fails is now named as a limit ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]).
- **The T17 test** shows the output it has when it gives up.
- **Checked** on macOS: 75 test binaries, 746 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean; four deliberate breaks, all noticed. In a first run two other tests failed while the machine was overloaded (load above 100): `a_daemon_starts_with_what_its_audit_record_revoked` found a socket still open, probably held for a moment by a process another test was just forking, and `a_caller_that_dies_ends_the_attempts_mcp_call` measured 1.1 s where 1.0 s is allowed. Both programs then passed 3 of 3 times and in the full run counted here. The Linux code of this commit was type-checked and not run here. gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **Found on the way, not repaired:** on macOS a `brokerd` that is killed with SIGKILL leaves the `log stream` process behind that reads the kernel's denials for each session. Hundreds had gathered from test runs. It holds no secret and enforces nothing, but nothing ends it.
- **Next.** CI. The owner decides about the merge.

### 2026-12-25: PR 27 merged; three faults repaired, one of them against I1

- **Merged.** [PR 27](https://github.com/Marioiubas/sandbox/pull/27) with T1 to T18, as `4ede5de`, on the owner's word and with CI green at `a207ee2`. ADR-078 to ADR-082 are built.
- **I1 did not hold on macOS.** An agent in any session could read the arguments and environment of the user's other processes, where tokens live, and list every process and connection of the machine. It has been so since [[M0 Contained Run]]. Found with canary values while measuring what separates two tenants for Phase 19. `(deny default)` does not cover `process-info`, and every kernel value was readable. The profile now denies by name what the default leaves open, and gives a session a list of kernel values ([[ADR-084 What the Default Denial Does Not Cover on macOS]]). Linux has its own process namespace. The product has no release.
- **What runs is what the request names.** A start of `broker exec` whose command or environment differs from its request is refused; brokerd ran the one and attested the other ([[ADR-083 What Runs Is What the Request Names]]).
- **`log stream`** ends with a `brokerd` that is killed ([[ADR-041 Kernel Denials on the Audit Record]]).
- **Tests.** Stand-in processes of three unit test files now end with their directory; one that outlived its test held a test run open.
- **Checked** on macOS 26.5.2: 76 test binaries, 750 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean; three deliberate breaks, one per repair, all noticed. The Linux code was type-checked and not run here; gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **Seen for Phase 19, not repaired:** on macOS one attempt can read another's workspace and scratch directory, both can write the user's shared temporary directory, and a request can name any grant, credential or MCP server of the host's policy whatever its `workspace_id`. That is what the contract says today. Tenants are the next work.
- **Next.** A draft pull request and its CI. The owner decides about the merge.

### 2026-12-25: PR 28 merged; Phase 19, tenants on one host

- **Merged.** [PR 28](https://github.com/Marioiubas/sandbox/pull/28) as `af65c4d`, on the owner's word and with CI green at `2cf5514`. ADR-083 and ADR-084 are built.
- **CI was red on `main` after PR 27**, in one job (Ubuntu 24.04) and one test: `unrecorded::a_revocation_refused_for_an_unreadable_file_ends_no_session`, which Chronos had seen fail now and then. The fault was in the test. A session looks for revocations once right after its start; on a slow machine it looked while the test held the file unreadable, and then it ends, as it should. The test now waits for that first look. With the look delayed on purpose the old test fails and the new one passes.
- **Tenants** ([[ADR-085 Tenants on One Host]]). The host's policy lists them: whose workspaces, one root directory, and which grants, credentials and MCP servers each may name. A request outside its tenant is refused `tenant_denied`. No session sees a tenant's directory, except its own workspace. All tenants share one user and one kernel, so this is not a boundary for hostile code.
- **Two AI reviews** of it found faults that are older than tenants, too. A session could move a directory out from under the rules that protect something in it: a git hook ([[I5 Config Outside Writable Mounts]]), or a secret the policy names in the repository ([[I1 No Secrets in the Sandbox]]). Both are repaired for every session. The product has no release.
- **Checked** on macOS 26.5.2: 78 test binaries, 772 passed, 0 failed, 2 ignored, and one test added afterwards with the library it is in (179 passed); library tests with the microVM feature; three clippy builds and fmt clean. Deliberate breaks of the pinned directories, the secrets inside a workspace, the launch check and the repaired test, all noticed. The Linux code was type-checked and not run here; gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **NeuralSurgeon.** The contract's README shows one server entry for each tenant. Nothing was changed in NeuralSurgeon.
- **Fuzzing hours.** `policy`, `launcher` and `brokerd` changed, so the hours of the targets that reach them restart once this is merged. The running campaign was not touched.
- **Published** as the draft [PR 29](https://github.com/Marioiubas/sandbox/pull/29). In its first CI run the tests passed on macOS 15 and 26, Ubuntu 22.04 and 24.04 (the first run of the Linux code), and the Firecracker job. `tiers` failed on one new test, on the gVisor prototype only: the test kept its MCP server's script in a file that the prototype's guest is not shown, so the server never started. The script is now part of the server's command. No test was skipped or listed as a known difference.
- **Next.** CI again. The owner decides about the merge.

### 2026-12-25: PR 29 merged; Phase 20, revoking on every host

- **Merged.** [PR 29](https://github.com/Marioiubas/sandbox/pull/29) as `adea5f8`, on the owner's word and with CI green at `1a846e6`. [[ADR-085 Tenants on One Host]] is built.
- **Fleet revocation** ([[ADR-086 Fleet Revocation and Editions of Managed Files]]). An organisation installs one root-owned file on every host that names what it has revoked. Running sessions it names end about a second later, and new ones are refused. If the file cannot be used, nothing new starts and nothing that runs is ended. An older edition of that file, or of `governance.json`, is refused; the audit log remembers which ones a host has had.
- **Not built:** approval by several people, and signatures (G-CRYPTO). The first needs a decision by the owner, see [[Open Questions and Unverified Claims]].
- **Two AI reviews.** The first found ten faults, five medium and five low, the second six low ones. All are repaired except one that concerned audit rows of an unpublished version of this branch. The worst: a start that was going to be refused had already taken its workload's fence, and so ended the attempt that ran.
- **Checked** on macOS 26.5.2: 79 test binaries, 803 passed, 1 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. The one that failed is `a_daemon_starts_with_what_its_audit_record_revoked`, seen once before. The fault was in the test: it listens again on a socket of which a process another test is just starting still holds a copy. With a copy held on purpose the old test fails and the new one passes. After the repair its library passed 3 of 3 times (196 tests); the full run was not repeated. 17 deliberate breaks of the new code, all noticed. The fuzz targets `fleet_revocations` and `governance` ran for 60 s each without a crash, before the last small repairs. The Linux code was type-checked and not run here; gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **Measured:** a running session ended 0.5 s and 1.0 s after the file changed (two measurements, a debug build).
- **Fuzzing hours.** `policy` and `brokerd` changed, so the hours of the targets that reach them restart once this is merged. There is one more target, 37 in all. The running campaign was not touched.
- **Next.** A draft pull request and its CI. The owner decides about the merge.

### 2026-12-25: Phase 21, a witness that knows whose log it is

- **Merged.** [PR 30](https://github.com/Marioiubas/sandbox/pull/30) as `b986a7a`, on the owner's word and with CI green at `00c5bc8`. [[ADR-086 Fleet Revocation and Editions of Managed Files]] is built.
- **Built** ([[ADR-087 A Witness Knows Whose Log It Is]]). `broker witness` runs on another machine and follows the audit logs of the hosts its operator enrols. A log that was replaced, shortened or rewritten contradicts what was witnessed. That is remembered for good, and receipts from that host are then refused. `broker receipt verify --witnessed DIR --host NAME` says whose log has a receipt, and by when.
- **Not built:** signatures. G-CRYPTO is not decided. The ADR writes down what a signature would have to cover and proposes that the witness signs tree heads, and that no host has a key.
- **The owner decided** that approval by several people is not built now ([[ADR-086 Fleet Revocation and Editions of Managed Files]]).
- **An AI review** found nine faults: one high, three medium and five low. Eight are repaired; the ninth is only suspected and is written down as a limit. The worst: `receipt verify` dropped the witness without a word when `--audit` was given too. Every combination of these options is now either checked as asked or refused.
- **Checked** on macOS 26.5.2: 80 test binaries, 822 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. 21 deliberate breaks of the new code, all noticed; one of them first showed a missing test, which was added. The fuzz target `witness_log` ran for 60 s without a crash. The Linux code was type-checked and not run here; gVisor, KVM and cvc5 were not run. No person has reviewed it.
- **Fuzzing hours.** `execspec` changed, so the hours of the targets that reach it restart once this is merged. There is one more target, 38 in all. The running campaign was not touched.
- **Next.** A draft pull request and its CI. The owner decides about the merge.

### 2026-12-26: PR 31 merged; the contract's table of digests

- **Merged.** [PR 31](https://github.com/Marioiubas/sandbox/pull/31) as `5db559e`, on the owner's word and with CI green at `3b5dbc5`. [[ADR-087 A Witness Knows Whose Log It Is]] is built.
- **Contract `restrictions-v2`.** Its table of digest domains now lists `exec-evidence` and `exec-receipt` too ([[ADR-060 Execution Evidence and Training Workloads]], [[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]). No encoding changed. A second small encoder, written from the table alone, reproduces the four vectors of these two domains.
- **Removed:** a compiled Python file that was tracked by mistake.
- **Next.** The copy of this contract in IntelligenceOS follows once this is merged.

### 2026-12-26: three more faults found by the Chronos session (T19 to T21)

- **Base.** The work started from `00c5bc8`, not from `4ede5de` as asked, because Phases 19 and 20 changed the same files. `4ede5de` is contained in it.
- **Repaired** ([[ADR-088 In Force from the Row On]]). The MCP server of an attempt that was refused after its start no longer works on for 20 s. A revocation ends what runs once its row is written, not once its file is. No approval is on record as granted before its session is ready.
- **Ending daemons.** A session given up after 10 s still gets its stop row when its process goes. `brokerd.pid` is there from the lock on. [[ADR-079 One Daemon per State Directory]] now says when it is left behind.
- **Tests.** One existing test got a real time instead of a made-up one; what it asserts is unchanged. The test program `brokerd-held` ends with its test.
- **Tested on Linux by the Chronos session** at `e0d1d84`: 835 passed, one failed that cannot pass as root and passes as a normal user. The three faults show on `00c5bc8` and are gone. With `main` at `5db559e` merged in: 853 passed, the same one failed. Its review was made by an AI agent and found nothing that blocks the change.
- **After that:** a start of `broker exec` without a fence no longer waits for the file of one, and two tests were added for the moment when a revocation is in force.
- **Checked** on macOS 26.5.2 with `main` at `5db559e` merged in: 838 passed, 0 failed, 2 ignored. The Linux code was only type-checked here. AI agents wrote and reviewed all of it. No person has reviewed it.
- **Fuzzing hours.** `brokerd` changed, so the hours of the targets that reach it restart once this is merged. The running campaign was not touched.
- **Two older faults on macOS**, found because CI failed once on a test that was there before. Sessions that start at the same moment shared the directory of the Seatbelt probe, so one of them could be refused ([[I2 Fail-Closed Launch]]). A teardown could stop and kill a process of another sandbox while a session's directory was being removed ([[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]). Both are repaired, with tests that fail without the repair. The full suite on macOS 26.5.2 after that: 841 passed, 0 failed, 2 ignored.
- **Told once.** After PR 33, with the owner's consent: running sessions are told of a revocation once, no longer a second time after its file is there. One existing test now asserts that admission refuses who starts meanwhile. Details and checks: [[ADR-088 In Force from the Row On]]. `brokerd` changed again, so those fuzzing hours restart again once this is merged.
- **Next.** A draft pull request. The Chronos session tests its last commit on Linux, and the owner decides about the merge.

### 2026-12-26: PR 33 merged

- **Merged.** [PR 33](https://github.com/Marioiubas/sandbox/pull/33) as `1252ed7`, on the owner's word and with CI green on macOS and Linux at `eb70709`. [[ADR-088 In Force from the Row On]] is built.
- **What the Chronos session tested** is `169912a`, by its own account; we did not see that run. After it came the two repairs for macOS, changes in two test files and notes. The owner knew that when they agreed to the merge. No code that runs on Linux changed in between.
- **Fuzzing hours.** Four of the 38 targets restart: `fetch_url`, `jsonrpc` and `kernel_report` (`brokerd`), and `shim_spec` (`launcher`). By the ledger they had no hours that counted before the merge either. The running campaign was not touched; it exercises `4c664d4`, and its hours count only for that code.
- **One more test that depended on luck.** The T19 test failed on Ubuntu 22.04 on a branch that only changed notes. When another row is ahead of the ready row, the test called too early in all of its six tries. It now calls early and late in turn, and it tells a server that is left from bad luck ([[ADR-088 In Force from the Row On]]). No code of the broker changed.
- **Next.** The second time that running sessions are told of a revocation goes, with the owner's consent, in a pull request of its own.

### 2026-12-26: PR 35 and 36 merged; Phase 22, accelerators (research only)

- **Merged** on the owner's word with CI green: [PR 35](https://github.com/Marioiubas/sandbox/pull/35) as `f65c1e9`, [PR 36](https://github.com/Marioiubas/sandbox/pull/36) as `d4686dd`. Compared with PR 33, the fuzzing hours of `fetch_url`, `jsonrpc` and `kernel_report` restart (`brokerd`). The running campaign exercises `4c664d4` and was not touched.
- **Phase 22** ([[ADR-089 Accelerators Stay Out of Reach]]). No session gets an accelerator and nothing about GPU isolation is claimed. Ruled out: every way that leaves the host's GPU driver within the workload's reach, and one device for two sessions at once. The one candidate is a whole device for one session in a virtual machine; nine requirements say what it would have to show first.
- **Repaired on macOS.** The default denial refuses a connection to a driver only after the driver was asked. The profile now names `iokit-open-service`, so no driver of the host is asked for an IOKit connection by a session. No connection was ever made.
- **A test that showed too little.** With the GPU driver opened to a session on purpose, the Metal test of Phase 10 still passed. `m22_accelerators` asks the drivers and services themselves.
- **An AI review** confirmed the rule and found six faults in the evidence and its wording, all repaired. The heaviest: the new Linux test would have failed on ordinary Ubuntu hosts.
- **Firecracker** passes host devices since v1.19.0, as a preview. The prototype does not, and a test pins that.
- **Measured** on an Apple M4: no leftover GPU memory between two processes. For buffers a control shows that the method finds what is left; for local memory there is no such control. It shows nothing about isolation ([[Accelerator Isolation Research]]).
- **Not done:** anything on a discrete GPU. There is none here, and rented ones need the owner's authorization. Constellation is about Windows and splitting frames over two GPUs, its source is frozen, and it has nothing on isolation; only its PCI vocabulary is used, as before.
- **Fuzzing hours.** Five of the 38 targets restart once this is merged: `fetch_url`, `jsonrpc`, `kernel_report` and `shim_spec` (`launcher`), and `vm_wire` (`microvm`).
- **First CI run of PR 37:** the new Linux test passed on Ubuntu and failed on the gVisor prototype, which does not know `nodev`. Test repaired; the list of devices in gVisor's container description is pinned as well.

### 2026-12-26: a test for outputs that are read while a revocation's file is slow

- **Why.** Chronos's campaign found that at `4ede5de` the outputs of a revoked attempt were read on until the revocation's file was there. The repair of T20 ended that too, but no test looked at it. Nor did one revoke by capability while outputs were read. Proposed and written by the AI agent that keeps Chronos, on the owner's word.
- **Added:** `server::agreement_tests::unread::a_revocation_on_record_ends_the_reading_of_outputs_before_its_file_is_there`. No code of the broker changed.
- **Checked** on Linux in a container, as root: the library tests of `brokerd` three times (212 passed each time), and the new test 33 times, 30 of them with six at once. It fails when running sessions are told only after the file, for a revocation and for a capability. macOS and the other crates were left to CI.
- **Fuzzing hours.** Hours are tied to the source folder of a crate, and this test is in one. So `fetch_url`, `jsonrpc` and `kernel_report` (`brokerd`) restart, by `hours.py`, though what they exercise is unchanged. The last nightly run was before PR 33 and 36 changed the same folder, so nothing that counts today is lost if this is merged before the next one.
- **Invariants touched:** none.
- **Notes updated:** [[ADR-088 In Force from the Row On]].
- **Not reviewed** by anyone but its author.

### 2026-12-26: Chronos's harness for leases, fences and revocations

- **Goal.** A tool that repeats Chronos's findings T1 to T6, T19 and T20 on the real `broker` and `brokerd`, so that they no longer rest on trials by hand. Built by the AI agent that keeps Chronos, on the owner's word.
- **Built:** `code/tests/chronos-authority/` and its workflow. A library loaded into the daemon kills it, holds it up or refuses a write at a named step. Nothing in `code/crates/` changed, and no repair is proposed.
- **Reviewed twice** by an AI agent that wrote neither the harness nor Sandbox. It found no wrong result in these scenarios. The first time it found eleven ways in which another scenario could have fooled the harness, and checks that missed some violations. The second time it found that some of the repairs had gaps of their own, and that one check (`b21`) could rarely fail for a daemon that is right. All are repaired or written down as limits, and the scenarios that showed most of them are in `check/`. The last repairs were not reviewed again. One finding is worth knowing for Sandbox too: while anyone has the audit log open, a daemon that restarts after a kill does not see a row that was safe but not yet in SQLite's index. So look at a copy.
- **Checked** on Linux in a container, as root: 168 runs at three pinned commits counted. Two more did not, because the machine stood still, and were repeated: GitHub's first run of this had failed on such a stall. T1 to T6 fail at `b5bd38c`, T19 and T20 at `4ede5de`, and none of them at `169912a`, on the way to the merge of PR 33. `check_harness.py` places faults wrongly on purpose and alters good results: 99 checks, all noticed. Sandbox's own tests were not run for this, because nothing they cover changed. macOS is not covered.
- **Invariants touched:** none.
- **Notes updated:** [[Chronos Lifecycle Model]]. No ADR.
- **A campaign beside it:** `code/tests/chronos-campaign/` has 46 scenarios that nobody had tried. Chronos committed its predictions before any of them ran here. They run ten times each when the label `chronos-campaign` is put on the pull request. That happened once: 1,320 runs, and all agree with the predictions. Three failures that only Chronos's model had shown came true at the older commits: success after a capability was revoked, in two ways, at `b5bd38c`, and outputs read on after a revocation at `4ede5de`. None of them is left at `169912a`. No new fault was found. The harness also names the daemon's digest in a field that Chronos reads.
- **Next.** The owner has agreed to the merge of PR 34 once its CI is green with PR 39 merged in.

## 2026-12-26 — Phase 23: release qualification, what can be prepared ([[ADR-090 One Commit for a Release Candidate]])

- **PR 37 merged** (`6ff86e7`), so [[ADR-089 Accelerators Stay Out of Reach]] is `built`.
- **Nothing is ready to release, and this session did not say otherwise.** Four hard gates wait for others: E6 and with it category 12, E7, and Apple credentials and a published release (E9). E1 waits for the code to stop changing.
- **Fuzzing, counted again:** 78 h on today's code, of more than 4,100. The running campaign runs `4c664d4`; for 31 of its 34 targets the code has changed since. So the gates are to be judged at one candidate commit, and the long runs come after it is chosen.
- **`hours.py`** had left out the whole night of 2026-12-23, and with it a failed `sni` job, because one job log was gone. It now reads job by job and records an unknown end. Five were found since September; none on current code.
- **Probe rows** P1 to P20 in `code/tests/conformance/probes.toml` for the surfaces added since ADR-050, checked in CI by `code/eval/release/probes.py`. For 16 of them the tests do not read every reason from the record.
- **Fifteen tests** now also read from the record why a launch was refused or an attempt ended. No product code changed.
- **One test repaired for good, it is hoped:** the timing test of [[ADR-088 In Force from the Row On]] that had failed twice in CI failed here under load. It no longer has to guess a moment.
- **Brought up to date:** [[M4 Release-Gate Evidence Matrix]], [[Risk Register]] (R21 to R25 new), [[External Security Review Package]], the roadmap, the platform guarantees and the README, which still said M2 was in progress.
- **Wording:** docs, README and the help texts of the CLI searched for claims that go too far. None found.
- **An AI review** found that one row cited a test showing the opposite, that eight rows claimed more of the record than their tests read, and that `hours.py` would have hidden a crash on carried-over code. All repaired ([[ADR-090 One Commit for a Release Candidate]] build log).
- **PR 39 and PR 34 merged meanwhile** (`11383af`, a test only; `5cf2305`, Chronos's harness, no product code) and were merged into this branch. The hours that count are the same as at `6ff86e7`.

## 2026-12-27 — Debugging and architecture ([[ADR-091 Modules Keep to Their Layers]], [[ADR-092 What the Debugging Review Found]])

- **PR 38 merged** (`80cfd08`), so [[ADR-090 One Commit for a Release Candidate]] is `built`.
- **Asked for by the owner:** look for faults in what is there, and check that the structure still holds.
- **Four AI reviewers** read the code: credentials and audit, sessions, isolation, network and policy. Each claim was checked before anything changed; two were wrong. About twenty were real, in code that had tests.
- **Repaired:** what a session leaves in the workspace and could hide; requests and uploads that went on when they should not; approvals that covered more than was shown; publishing without an approval; MCP servers that changed without saying to what; socket families; the login refresh; receipts; learned paths.
- **Reviewed** by an AI agent that had not written it: 14 findings, all checked. The worst were that an approval held late still covered other writes, and that the renaming could change permissions outside the workspace. Twelve are repaired; two are limits.
- **Structure:** the crates had no circle. In `brokerd` 18 modules used each other; now 12 do. Who may use whom is one file, checked in CI. Its first catch was a fault in this session's own change.
- **Notes brought up to date:** [[Core Trait Contracts]] named two traits that were never built, [[Repository Layout]] two crates too few.
- **Fuzzing hours:** 78 h counted before, 32 do now. No candidate is chosen, so no long run is lost.
- **For the owner:** whether repositories in extra writable directories should be protected too ([[Open Questions and Unverified Claims]]).
- **PR 40 merged** (`9f9b32b`), so both decisions are `built`. The owner leaves repositories in extra writable directories unprotected; the policy reference says so.

## 2026-12-28 — The 34-target fuzzing campaign is done ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]])

- **Result:** 24 h on each of 34 targets, 816 h in all, no crash. It ran `4c664d4`, the code of 2026-12-23.
- **On today's code** (`9f9b32b`) 126 h count, with the night of 2026-12-27. `device_flow`, `jwt` and `mcp_frame` have their 24 h; the other 35 are short, 27 of them at zero after PR 40.
- **CPU:** 674 of the 816 h. The Mac was busy with builds and tests beside it.
- **It stopped twice,** on 2026-12-24 and 2026-12-27, with the disk nearly full; the second time this session's test copies had filled it. It went on where it was.
- **Not done:** a campaign at a release candidate. The owner has not chosen one.

## 2026-12-30 — A second round of debugging ([[ADR-093 What the Second Debugging Round Found]])

- **PR 41 merged** (`60b4208`). No candidate is chosen; the long fuzzing run waits for the owner's word.
- **Asked for by the owner:** debug again before a candidate is frozen.
- **CI first.** `main` had been red on some nights. Two causes: a lease test that measured from a random part of a second, and GitHub runners that reach GitHub through a forwarder on their own loopback address. Both repaired. The second can only be tried on `main`.
- **Three AI reviewers** read the code: leases and sessions, the path of a request, the sandbox with the command line and the scripts. All 17 findings held when checked.
- **The worst was this project's own repair of three days before.** On macOS a session could move a repository into the project, and the user's next `git status` ran the session's program outside the sandbox. It is on `main` since PR 40.
- **Also repaired:** push options that the broker did not see; memory that one session could take from all; spellings of header and parameter names; approvals that did not cover headers, and MCP approvals that nobody could give; a policy check that missed a removed restriction; launches refused for a space in a path or a linked `~/.aws`; the GitHub action.
- **A fourth AI agent then read the repairs** and got past the most important one twice: a session can lock the directory, and a repository need have no `.git`. The second had been there since M0, on Linux too. Both closed, with twelve smaller points.
- **Every start now records which layers applied** (`policy_layers`). That was the last open point of issue 2.
- **A reproduction of mine was wrong at first:** the mark that was to show the escape had been left by the session itself. The control (the same test without the repair) showed it.
- **Fuzzing evidence:** the nights of 2026-12-28 to 30 are in the ledger, 76 h each, no crash. A crash in a slice that was set aside no longer passes unseen, and files compiled in count for the fingerprint.
- **Checked** on macOS 26.5.2: 83 test binaries, 910 passed, none failed, 2 left out as always. Three clippy builds, the Linux code linted and not run. 26 repairs taken back one at a time: each time the test for it failed.
- **CI failed at the first commit** (`43181dc`) and showed one more fault, on macOS: `brokerd` took a stopped process for one that had ended. A session whose first process paused was killed, and what the broker killed was recorded with the wrong signal. Repaired. Two of the new tests were at fault themselves, and one job could not install Rust.
- **Not run here:** the formal gates. They need `cvc5`, which this Mac does not have: CI runs them.

## 2027-01-01 — Ubuntu 26.04 and two profiles for bwrap ([[ADR-094 The Broker's Profile Claims Only the Broker]])

- **Found from ComputeMesh:** on GitHub's ubuntu-26.04 every sandbox was refused once `broker-bwrap` was installed. Ubuntu 26.04 has its own profile for `/usr/bin/bwrap`, and AppArmor uses neither of two.
- **Changed:** the package's profile is for `broker` and `brokerd` and leaves bwrap alone. `broker doctor` names a conflict and the file to remove; before, it advised installing the cause.
- **CI:** the test job and the package test also run on Ubuntu 26.04.
- **Checked** on a Mac mini with Ubuntu 26.04 (kernel 7.0, Landlock ABI 8), without the profile: 921 tests passed. Six MCP tests failed because their test server needs `curl` in `/usr/bin`, which that machine does not have. Clippy for the launcher on Linux; the launcher's tests, `invariants` and `m0_categories` on macOS.
- **The package** passed the release workflow's test on 2027-01-02, on Ubuntu 24.04 and 26.04, x86_64 and arm64 ([run 53286959027](https://github.com/Marioiubas/sandbox/actions/runs/53286959027), no release made). The profile is enough on 24.04. The six MCP tests passed in CI on 26.04.
- **Not tested:** what AppArmor's boot service does with the file on Ubuntu 22.04, whose parser does not know `userns`.

## 2027-01-02 — A workload that may be reached ([[ADR-095 One Way In to a Workload]])

- **Asked for by the owner:** ComputeMesh cannot run a service in the sandbox, because nobody can connect to one. This is the half that belongs here.
- **Built:** `inbound` in the request, `[inbound] allow` in the policy and `inbound` for a tenant, `broker exec --inbound-fd`, the feature `inbound/v1`, and a helper in the sandbox that passes connections on. Linux in the broker tier only, off by default.
- **An exception to "the proxy is the only way out":** what the workload answers passes no egress rule. So it is refused together with restrictions, data-policy decisions and delegated capabilities. Risk R26, probe row P23.
- **A second AI agent read it** and found seven faults, none of them a way out. The worst: callers could use up the session's limit on processes and so end its bridge. All repaired; the ADR names them.
- **Also changed for every session on Linux:** the shim waits until each helper says that it runs, and the bridge goes on when there is no thread for a connection.
- **The test that lists the options of `broker exec`** failed, as it should, and now names the new one with its reason.
- **Checked** on macOS 26.5.2: 923 tests passed, none failed. On a Mac mini with Ubuntu 26.04: 937 passed. Six MCP tests failed there, as before, because their test server needs `curl` in `/usr/bin`. Clippy on both, and for the two prototype builds on Linux.
- **Not tested:** arm64 on Linux, other Ubuntu versions (CI runs them), long-lived connections, a real scheduler.
