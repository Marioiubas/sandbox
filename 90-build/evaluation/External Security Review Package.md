---
title: "External Security Review Package"
aliases: ["External Review Scope", "M4 E7 package", "pentest scope"]
type: eval
section: build
tags: [sandbox/build, eval, topic/evaluation, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "The scope and materials for the external security review M4 requires (E7). Status: NOT ENGAGED. No review has been done and none is claimed. It names what an external reviewer should attack first (the proxy, the launcher, the canonicaliser, the L7 parsers, the exec contract and the evidence chain) and the materials to hand over. Choosing and paying a vendor, and accepting the review's findings, belong to the owner."
related: ["[[M4 Release-Gate Evidence Matrix]]", "[[M4 Harden and Ship]]", "[[Red-Team Plan]]", "[[ADR-064 Execution Receipts and Witnessed Audit Checkpoints]]", "[[Threat Model Overview]]", "[[Threat Model Non-Goals]]", "[[Trust Boundaries]]", "[[L1 Conformance Suite]]", "[[Conformance Probe Matrix]]", "[[Risk Register]]"]
sources: []
---

# External Security Review Package

> M4 needs an external pentest of the proxy and launcher that closes with no open high findings. This note prepares that review. It does not stand in for it.

## Status

**Not engaged.** No vendor has been chosen, no review has run, and no finding has been reported. Internal review agents, Chronos models and fuzzing have found and fixed real defects (ADR-040, ADR-049, ADR-063). None of that counts as E7. The owner decides on the vendor, the budget, the timing and the acceptance of findings.

## Scope, in priority order

1. **Escape from the standard tier.**
   - Seatbelt profile generation (macOS).
   - bubblewrap, seccomp and Landlock setup (Linux).
   - The in-sandbox shim's layer checks.
   - Teardown, including processes that leave the group.
   - Leftover sweeps (ADR-049, ADR-063).

   Goal: run code outside the sandbox, or keep running after teardown.
2. **Egress bypass.**
   - The single canonicaliser (I6).
   - DNS resolution.
   - CONNECT, SOCKS5 and SNI handling, and IP-literal and metadata-address encodings.

   Goal: reach a host the policy does not allow.
3. **Credential exposure and confusion.**
   - Sentinel swapping, foreign-credential rejection (I7) and response scrubbing.
   - GitHub App, STS and OAuth minting.

   Goal: get a real secret into the sandbox, or make the broker attach one to the wrong host or request.
4. **L7 parser and authorization confusion.**
   - HTTP/1.1, h2, pkt-line, pack and delta parsing, JSON-RPC, MCP frames and GraphQL.
   - The Cedar entity builder.

   Goal: a request the broker authorizes as one action that an upstream executes as another.
5. **Config and policy integrity.**
   - Content-hash approval (I5).
   - Repository-policy narrowing (I4).
   - Restriction overlays, delegated capabilities and data-policy admission (ADR-052, ADR-057, ADR-058).
6. **The exec contract and its evidence.**
   - `broker.exec/v1` validation and its isolation-tier refusals.
   - The audit chain (I9).
   - Receipts and witness verification (ADR-064), with the explicit premise that nothing is signed until G-CRYPTO.
7. **The daemon's local interfaces.** The per-user socket, the console interfaces (ADR-061) and approvals.

**Out of scope.** These are documented non-goals, but a finding about them is still welcome:
- misuse of authority a grant legitimately holds;
- host-kernel zero-days against the standard tier;
- an attacker running their own broker.

See [[Threat Model Non-Goals]].

## Materials to hand over

- **The repository at a pinned commit.** It contains `code/docs/threat-model.md` and the contract docs under `code/docs/contracts/`.
- **The bypass corpus** (`code/tests/bypass-corpus/`) and the conformance suite (`code/tests/conformance/`), which a reviewer can run as a baseline.
- **Fuzz targets** (`code/tests/fuzz/`), with the latest campaign report from `code/eval/campaigns/`. The report states the bundle digest it applies to.
- **The current gate state:** [[M4 Release-Gate Evidence Matrix]], [[Risk Register]], and the Open Questions note.
- **Reviewer-evidence script:** `code/scripts/reviewer-evidence.sh`.

## What the owner must decide

- **The vendor and the budget.** This is a paid resource, so the owner chooses.
- **Access.** Whether the reviewer gets throwaway GitHub, AWS and Okta dev tenants. Their credentials are created by the owner and never put in the repository.
- **Timing.** The review should run on a commit that the release will ship, or close to it. A review of an older commit needs a rationale for what changed since, just as fuzz hours do.
- **Acceptance.** E7 is met only when the vendor's report closes with no open high findings. Sandbox does not mark E7 met on its own.

## Build log

- 2026-12-20: created (roadmap Phase 9). Status: not engaged.
