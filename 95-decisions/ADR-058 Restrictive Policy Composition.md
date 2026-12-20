---
title: "ADR-058 Restrictive Policy Composition"
aliases: ["ADR-058", "broker.restrictions/v2", "broker.obligations/v1", "restrictive composition", "task restrictions", "request-specific data obligations"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, topic/policy, invariant/i3, invariant/i4, invariant/i5, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "broker.restrictions/v2, a versioned successor to the ADR-052 overlay, carries only workload-persistent restrictions (allowed destinations, an isolation floor) that bind every request, retry, reroute, fallback and relocation. Request-specific data obligations (AegisQ Option B, per part) travel with the request as broker.obligations/v1 sets, one per decision on its route; the original destination's obligations survive a reroute or kill-switch fallback and are merged by union with the target's (AegisQ I-24). The broker applies no transforms and cannot verify fulfilment, so every obligated request is refused (obligation_unverified). Permissions compose by intersection, obligations by union; incompatible, missing or unverifiable requirements deny. Host v2 overlays need digest approval and can be required. Static synthetic only until AegisQ's gates pass."
related: ["[[ADR-052 External Restriction Overlay]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[MOC Decisions]]", "[[ADR-050 Execution Contract for Schedulers]]"]
sources: []
superseded_by:
---

# ADR-058 Restrictive Policy Composition

> AegisQ remains the data-policy authority; Sandbox remains the runtime enforcement authority. Permissions meet by intersection, obligations by union, and anything that cannot be verified denies.

## Status

Built (2026-12-20): CI passed on Linux (ubuntu-22.04, 24.04) and macOS (15, 26), fuzz-smoke included, at 12db7e5 (https://github.com/Marioiubas/sandbox/pull/5). Was proposal (2026-12-20). This is Phase 4 of the Noetform Boundary roadmap, Sandbox side only. Revised the same day against AegisQ `dev/2.x` at `16260a7`: the first version was written from `37622d3`, which predates Option B and I-24, and it got reroute wrong (see "Correction"). It moves to `built` when CI passes on Linux and macOS. Nothing in AegisQ or IntelligenceOS was changed.

## Context

Four layers decide what a workload may do:
- the host's sandbox policy (`broker.toml`, with org and approved repository layers);
- the task's grants (a `broker exec` request and the capability it names, ADR-050 and ADR-057);
- organization policy (the managed layers of `broker.toml`);
- AegisQ's data-policy decisions.

What AegisQ provides, read at `dev/2.x` `16260a7` (read-only, through the GitHub API):
- **Option B, per-part obligations (built).** `Decision.obligations` in `crates/aegisq-policy/src/data/engine.rs` serialises one `Obligation {part, kind, categories, flows}` per part and kind. `merge_obligations` takes the union of categories (an absent list, meaning the whole part, absorbs any list) and of flows. `FORMAL_POLICY_SPEC.md` section 13 records the owner's decision (2026-12-20).
- **I-24 (owner's invariant, tested).** S-10.2 of `docs/FORMAL_POLICY_SPEC.md`: "a reroute, the kill-switch fallback included, carries the target's whole decision and the transform obligations of the original destination's flows". "Applicable" means flows that match at the original destination and whose own `require` that destination meets. The engine's tests for it fail on the earlier engine.
- **What is not available.** The decision format is an offline experimental one, usable for synthetic integration design. There is no production decision interface, no enforcement of payload transformation and no authenticated transformation evidence. P0a, P0b, G-SEC and G-CRYPTO still gate all of them.
- **Integration spec.** AegisQ's `docs/NOETFORM_INTEGRATION_SPEC.md` (P6) states the composition rule: union of obligations, and deny on incompatible or unverifiable ones (N-3); no obligated outcome through a component that cannot enforce it (N-4). It also lists gap C-1 (Marioiubas/sandbox#2: a missing overlay silently means none). Its N-5 says a reroute is decided afresh by every authority for the new destination. That is about **permissions**: the original's allow is not inherited. It does not drop the original's obligations, which I-24 keeps.

## Correction

The first version of this ADR said "a reroute away from [a destination] gets only the new destination's own decision, never the first destination's obligations", and it put obligations in the overlay, bound to a destination. Both were wrong. Under I-24 the original destination's applicable obligations survive a reroute and a kill-switch fallback, and are merged with the target's. A destination-bound obligation in a static overlay would be shed by exactly that reroute. So obligations moved out of the overlay and onto the request, and the `transform_required` reason it introduced was removed before release. A parallel draft of this correction (commit 812a933) kept request obligations inside the overlay, as a `request` section with `rerouted_from` that closed every destination (`transform_required`). It was superseded when the branches were merged: obligations in AegisQ's Option B shape, carried per decision on the route, let the broker check the route's completeness and the evidence binding, which an overlay section cannot.

## Decision

### Ownership (owner's architecture decision, 2026-12-20)

| Concern | Owner |
|---|---|
| Runtime network egress enforcement, credential brokering | Sandbox |
| Data classification, data-policy decisions, transformation semantics, cryptographic policy | AegisQ |
| Key custody | AegisQ or an external KMS |
| Orchestration | IntelligenceOS |
| The semantic decision and the restriction-export mapping | AegisQ |
| `broker.restrictions/v2` and its enforcement semantics | Sandbox |
| Shared versioned interfaces | `IntelligenceOS/contracts/`, jointly reviewed |

AegisQ's proposed gateway integrates with Sandbox's egress path and does not duplicate it. This settles the first version's open question about two egress authorities.

### Composition rule

- Effective **permissions** are the intersection of every layer, and each layer only removes:
  - `broker.toml` (user and org);
  - the approved repository layer (I4);
  - the host overlay;
  - the task-carried overlay;
  - the request's grant subset;
  - the named capability (ADR-057).
- Effective mandatory **obligations** are the union of every applicable decision's obligations.
- **Incompatible, missing or unverifiable requirements deny execution.**

### Two kinds of restriction

**Workload-persistent restrictions**: `broker.restrictions/v2` (`policy::restrictions::v2`). This is a versioned successor: v1 files keep their exact meaning. Its fields:
- `issuer`, `id` and `source_digest`, as in v1;
- `stage`: only `"static"`, meaning hand-written restrictions approved explicitly;
- `data`: only `"synthetic"`;
- `persistent.allow`: the only destinations any request may reach (canonical name and broker-resolved address, I6);
- `persistent.min_isolation`: the weakest tier (`broker` < `container` < `microvm`). A request below it is refused with `isolation_unavailable` and never falls back.

They compile to Cedar forbids on `net.resolve` and `net.connect`, so they bind every request of every session, a reroute or fallback target included. v2 has no field for destination-bound obligations, and an overlay that carries one is rejected.

**Request-specific data obligations**: `broker.obligations/v1` (`execspec::obligations`, feature `obligations/v1`). A `broker.exec/v1` request carries `obligations`, one set per decision on its route. Each set has:
- authority, decision format, policy digest and destination;
- `route`: `direct`, `reroute` or `kill-switch-fallback`, with `from` naming the destination it left;
- AegisQ's Option B items: `part`, `kind`, `categories`, `flows`;
- optional evidence.

The broker refuses before anything else is looked at:
- `invalid_request`: a malformed set, an unknown version, kind or route, or `from` given exactly when it should not be;
- `obligation_unverified`, each with a message naming the gap:
  - a reroute or fallback set without its origin's set (its protections would be lost);
  - more than one final destination;
  - any obligation at all once the sets are merged by union. Then the evidence is checked:
    - no evidence;
    - evidence that does not bind the exact request (`workload_id/attempt_id`), every obligated part with its input and output digests, the policy digest, the final destination and the digest of the merged obligations;
    - evidence that binds all of these but cannot be authenticated.

So no obligated request runs. That holds N-4 and the owner's instruction to keep obligated requests denied until the requirements can be verified. A later ADR may admit evidence only after AegisQ's transformation, evidence and signing reviews pass.

### Relocation and fallback

- The overlay a request carries and its obligation sets travel with every retry or relocated attempt. They are checked on whichever host runs it, including a host with no overlay of its own.
- A broker without `restrictions/v2` or `obligations/v1` refuses the unknown field rather than dropping it.
- The carried overlay is named in the effective-policy identity (`task_restrictions_digest`; absent otherwise, so existing digests are unchanged).
- A task-carried overlay needs no approval: it can only remove authority (I3).

### Host overlays: approval and requirement

A host v2 `restrictions.json` takes effect only after `broker restrictions approve` records its exact digest in the state directory, outside every mount (I5). Until then every session is refused, and any edit needs a new approval. `[restrictions] required = true` in `broker.toml` makes the overlay mandatory: a missing file refuses every session. This closes C-1 (Marioiubas/sandbox#2) for hosts that set it. An unreadable or unparseable `broker.toml` counts as requiring the overlay.

### Shared interface

The interface specification and its fixtures are drafted at `code/docs/contracts/restrictions-v2/` and proposed for `IntelligenceOS/contracts/`, pending joint review. Fixtures:
- 21 negative fixtures, covering reroute, kill-switch fallback, isolation fallback, relocation, missing evidence, payload mismatches (request, part, destination, policy, obligations), incompatible destinations, malformed sets and the stage and data gates;
- one positive fixture.

All of them are synthetic. The conformance suite runs each one end to end through `broker exec` on a fresh host.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Extend v1 in place | The roadmap forbids silently changing an existing field's meaning. |
| Destination-bound obligations in the overlay (this ADR's first version) | A reroute or fallback sheds them, contradicting I-24. |
| Take only the final decision's obligations | The same loss: the original destination's protections disappear on reroute. |
| Apply transforms in the broker | Duplicates AegisQ's transformation semantics, which are gated; the broker has no content classification. |
| Admit obligated requests that carry well-formed evidence | Nothing can authenticate the evidence before G-CRYPTO, so it is a claim and not a fact. |
| Host overlay only (v1 model) | A relocated workload on a host without the overlay would lose its protections. |

## Open questions (joint review)

1. The `decision_format` identifier, and how a set is bound to the request that carries it (IntelligenceOS or the gateway assembles the route).
2. Part identity and the digest canonicalisation for fulfilment evidence.
3. The evidence signature scheme and key custody (G-CRYPTO; AegisQ or KMS).
4. The session class bound for exporting persistent restrictions (AegisQ integration spec, section 8, item 3).
5. Overlay signing waits for G-CRYPTO. Until then the integrity check is the host user's digest approval.

## Invariants

- **I3:** overlays only narrow; obligations can only refuse.
- **I4:** the repository layer is still only a narrowing.
- **I5:** the overlay and its approval are outside every writable mount.
- **I6:** overlay hosts go through the one canonicaliser.
- None is weakened.

## Tests

- `policy::restrictions::v2::tests::{persistent_restrictions_bind_every_destination, overlays_compose_by_intersection, only_static_synthetic_restrictions_are_accepted, the_isolation_floor_admits_only_tiers_at_or_above_it}`.
- `execspec::obligations::tests::{no_obligations_admit_and_any_obligation_refuses, reroutes_and_fallbacks_keep_the_original_obligations, obligations_accumulate_by_union, evidence_that_does_not_bind_or_is_not_authenticated_refuses, malformed_and_incompatible_sets_are_refused}`.
- `m5_composition::{an_approved_v2_overlay_composes_by_intersection, a_required_overlay_that_is_missing_refuses_every_session, restrictions_carried_by_a_request_survive_relocation, the_shared_contract_fixtures_hold}`.
- `m5_restrictions` (v1) still passes.
- Fuzz targets: `restrictions` covers v2. The new `obligations` target checks two things: the merge is an order-free union that drops nothing, and no obligated request is ever admitted. It is seeded from the fixtures and added to fuzz-smoke and the nightly run. This parser is new, so no earlier fuzzing hours count for it.

## Build log

- 2026-12-20: built on branch `phase4-restrictive-composition`.
  - Code: `code/crates/policy/src/restrictions/v2.rs`, `code/crates/brokerd/src/restrictions.rs`, `code/crates/broker-cli/src/cmd/restrictions.rs`, `code/crates/execspec` (`restrictions` field, `task_restrictions_digest`).
- 2026-12-20: corrected against AegisQ `16260a7` (Option B, I-24).
  - Destination-bound obligations moved out of the overlay into request-carried `broker.obligations/v1` sets (`code/crates/execspec/src/obligations.rs`). They are merged by union across reroute and fallback, and every obligated request is refused (`obligation_unverified`).
  - `transform_required` was removed.
  - Added `[restrictions] required` (C-1), and `broker restrictions approve` now creates the state directory on a fresh host.
  - Added the shared interface draft and its fixtures (`code/docs/contracts/restrictions-v2/`) and the `obligations` fuzz target.
- 2026-12-20: CI green on Linux and macOS at 12db7e5 (https://github.com/Marioiubas/sandbox/pull/5); status set to built.
