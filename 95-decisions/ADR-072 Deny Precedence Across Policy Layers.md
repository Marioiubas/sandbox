---
title: "ADR-072 Deny Precedence Across Policy Layers"
aliases: ["ADR-072", "Phase 16", "deny precedence", "unavailable authority", "cross-authority conformance"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/policy, topic/composition, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-21
updated: 2026-12-23
summary: "Roadmap Phase 16 (Sandbox side). A data-policy route's final destination must be allowed by every layer (broker.toml with the request's network, the approved host overlay, the request's own restrictions); before this, admission checked broker.toml only, so a route whose destination an overlay forbade was admitted and ran (egress was still denied at the proxy). Seven synthetic fixtures added to the shared restrictions-v2 contract: deny precedence (4) and unavailable authorities (3). Transformation enforcement stays gated; nothing here authenticates decisions."
related: ["[[ADR-058 Restrictive Policy Composition]]", "[[ADR-052 External Restriction Overlay]]", "[[ADR-066 Managed Governance and Approval Rules]]", "[[I3 Probabilistic Components Only Narrow]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/exec.rs", "code/crates/policy/src/restrictions.rs", "code/docs/contracts/restrictions-v2/reference/fixtures.py", "code/docs/contracts/restrictions-v2/README.md", "code/tests/conformance/tests/m5_composition.rs"]
---

# ADR-072 Deny Precedence Across Policy Layers

> When policy layers disagree about a destination, the deny wins, and Sandbox says so at admission instead of only at the proxy.

## Status

Proposal (2026-12-21), merged in PR 19 (`f2ceb5f`, 2026-12-23). Phase 16 of the roadmap, Sandbox side only. The code is on `main`; the status stays `proposal`, like ADR-058, until the joint review. The shared fixtures are part of the restrictions-v2 interface, which still awaits joint review by the AegisQ, IntelligenceOS and Sandbox owners. CodeProof's review was asked for in the directive and has not happened. Nothing here is accepted on their behalf.

## Context

[[ADR-058 Restrictive Policy Composition]] says permissions compose by intersection. Its admission check for data-policy routes asks whether the route's final destination is "one this request may reach". It answered from `broker.toml` and the request's `network` only. The approved host overlay and the request's own `restrictions` were enforced later, per connection, at the egress proxy.

So a route whose final destination an overlay forbids was admitted. With no obligations, it ran. Its connection to the forbidden destination was still denied, so no authority leaked. But the admission answer was wrong, and the workload ran against a route no layer as a whole allowed. The negative control below shows this happened.

The owner's directive asks for synthetic fixtures for deny precedence, obligations and unavailable authorities, with real transformation enforcement still gated.

## Decision

- **Deny precedence.** The destinations a data-policy route may end at are the request's granted egress hosts, filtered to those that every restriction layer allows: the approved host overlay and the request's `restrictions`. `Overlay::allows_host` says whether some allow entry covers every name a host pattern covers. Anything that does not parse is not allowed. Ports are not part of this check; they are still enforced per connection.
- **Refusal order is unchanged.** The overlay and task restrictions are still loaded, checked and refused in full at their existing place in admission. The filter reads them earlier only to narrow, so it can only turn an admission into a refusal.
- **Unavailable authorities.** These are not a new mechanism. Three fixtures pin down that every substitute an orchestrator could send when the authority is unreachable is refused:
  - no decision on a requiring host: `data_policy_missing`;
  - a decision from an authority the host does not accept: `data_policy_rejected`;
  - evidence without a decision: `data_policy_rejected`.
  The contract README states that a host that does not require decisions is not governed by them.
- **Obligations.** Unchanged. Every effective obligation is still refused (`obligation_unverified`); the existing reroute, fallback and evidence fixtures cover them.

## Fixtures added (synthetic, `*.example`, repeated-digit digests)

| Covers | Fixture | Expect |
|---|---|---|
| deny precedence | `deny-precedence-overlay-excludes-final-destination` | `data_policy_rejected` |
| deny precedence | `deny-precedence-task-restrictions-exclude-final-destination` | `data_policy_rejected` |
| deny precedence | `deny-precedence-reroute-target-excluded` | `data_policy_rejected` |
| deny precedence | `deny-precedence-every-layer-allows` | runs (positive) |
| unavailable authority | `authority-unavailable-required-host` | `data_policy_missing` |
| unavailable authority | `authority-unavailable-orchestrator-substitutes` | `data_policy_rejected` |
| unavailable authority | `authority-unavailable-evidence-without-decision` | `data_policy_rejected` |

They are generated by `reference/fixtures.py`. Regenerating them left the 38 existing fixtures byte-for-byte unchanged. They pass `reference/check_schemas.py`, and every fixture runs end to end through `broker exec` in `m5_composition`.

## Honest limits

- **Host-level only.** An overlay that allows a host on port 443 while `broker.toml` grants it on another port passes admission; the connection is denied at the proxy.
- **Decisions are still claims.** Nothing authenticates them (G-CRYPTO). Transformation enforcement does not exist and stays gated (P0a, P0b, G-SEC).
- **Not reviewed.** AegisQ, IntelligenceOS and CodeProof have not reviewed these fixtures.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Leave it to the proxy | No authority leaked, but admission reported a route as reachable when it was not, and the workload ran. Fail closed means refusing at the first point that can know. |
| Reorder admission to load overlays before the data-policy check | It would change which reason wins for existing fixtures and consoles that map reasons. Narrowing the destination set changes nothing else. |
| Compile the overlay's Cedar policies and evaluate a synthetic request | Heavier, and still per host. The allow list is the overlay's whole permission surface. |

## Invariants affected

- **I3, I4** (upheld): layers only narrow; no decision widens what another layer denies.
- **I6** (upheld): hosts are compared through the single canonicaliser (`HostPattern`).

None is weakened.

## Tests

- `policy::restrictions::tests::an_overlay_allows_a_host_only_if_an_entry_covers_it`.
- `m5_composition::the_shared_contract_fixtures_hold`, now 45 fixtures.
- **Negative control:** with the layer filter disabled, `the_shared_contract_fixtures_hold` fails on `deny-precedence-overlay-excludes-final-destination`, which runs and succeeds (run on macOS 2026-12-21).

## Relationships

- decided-by:: owner directive, Phase 16 (2026-12-21)
- extends:: [[ADR-058 Restrictive Policy Composition]]

## Build log

- 2026-12-21: built on branch `phase16-conformance`, stacked on PR 18. Full workspace suite passes on macOS 26 (81 test binaries), clippy and fmt clean.
- 2026-12-23: merged (PR 19, `f2ceb5f`) after CI passed on Linux and macOS. The joint review of the shared fixtures is still open, and transformation enforcement stays gated.
