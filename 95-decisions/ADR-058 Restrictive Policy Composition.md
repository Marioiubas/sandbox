---
title: "ADR-058 Restrictive Policy Composition"
aliases: ["ADR-058", "broker.restrictions/v2", "broker.obligations/v1", "restrictive composition", "task restrictions", "request-specific data obligations"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, topic/policy, invariant/i3, invariant/i4, invariant/i5, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "broker.restrictions/v2 carries only workload-persistent restrictions (allowed destinations, an isolation floor) that bind every request, retry, reroute, fallback and relocation. Request-specific data-policy decisions travel on the request as broker.data-policy/v1, assembled by IntelligenceOS: an ordered payload manifest with immutable part identities, one decision per hop of the route, and evidence placeholders. The broker requires one chain from one direct decision to one final destination, from accepted authorities and formats; the original destination's obligations survive a reroute or kill-switch fallback by union (AegisQ I-24); every obligated request is refused (obligation_unverified), and evidence is checked binding by binding against a cross-language digest encoding (noetform.digest/v1) but never treated as authenticated. Omission denies where a decision is required. Static synthetic only; pending joint review."
related: ["[[ADR-052 External Restriction Overlay]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[MOC Decisions]]", "[[ADR-072 Deny Precedence Across Policy Layers]]", "[[ADR-050 Execution Contract for Schedulers]]"]
sources: []
superseded_by:
---

# ADR-058 Restrictive Policy Composition

> AegisQ remains the data-policy authority; Sandbox remains the runtime enforcement authority. Permissions meet by intersection, obligations by union, and anything that cannot be verified denies.

## Status

Proposal, pending joint review (2026-12-20). This is Phase 4 of the Noetform Boundary roadmap, Sandbox side only.

History:
- The first version was written from AegisQ `37622d3`, which predates Option B and I-24, and it got reroute wrong (see "Correction").
- The corrected version was briefly marked `built` after CI passed at 12db7e5 (https://github.com/Marioiubas/sandbox/pull/5).
- An independent source review at 12db7e5 then approved the architecture in principle, subject to corrections (see "Review corrections") and to joint review. The status went back to `proposal`.

PR #5 stays in draft until the joint review. No production authorization and no Alpha 001 pin change follows from this ADR. Nothing in AegisQ was changed. The shared interface is proposed to IntelligenceOS as a draft PR only.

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

**Request-specific data-policy decisions**: `broker.data-policy/v1` (`execspec::data_policy`, feature `data_policy/v1`). IntelligenceOS assembles the route; Sandbox checks it. A `broker.exec/v1` request carries `data_policy` with three parts:
- `parts`: the ordered payload manifest, with immutable request-scoped part identities and digests. AegisQ's part index `i` is `parts[i]`.
- `decisions`: one per authoritative decision on the route. Each has an `id`, authority, format, policy digest and destination, a `route` (`direct`, `reroute` or `kill-switch-fallback`), `from` (the id of the decision it reroutes) and AegisQ's Option B items.
- `evidence`: placeholders that test the binding rules.

The broker refuses:
- `invalid_request`: a malformed structure.
- `data_policy_missing`: omission (no `data_policy`, or an empty decision list) where `[data_policy] required = true`. A decision with an empty obligation list is an authoritative empty set and is not an omission.
- `data_policy_rejected`, in any of these cases:
  - the decisions are not one chain from exactly one direct decision to exactly one final destination: a missing origin, a cycle (zero finals, SB-01), a branch, a disconnected decision, a duplicate id or a destination decided twice;
  - an authority or format the host does not list in `[data_policy] authorities` and `formats` (both empty by default);
  - a reroute decided by another authority, or under another policy digest, than its origin;
  - a final destination the request may not reach;
  - an obligated part index outside the manifest.
- `obligation_unverified`: any effective obligation, merged by union across the whole route. The evidence is checked binding by binding, and the message names the first that fails:
  - the attempt (evidence is reissued for a retry or relocation);
  - an issuer that is an accepted authority (never the orchestrator);
  - the manifest digest;
  - each obligated part's identity and input digest;
  - the complete decision-history digest;
  - the final destination;
  - the effective-obligations digest.

  Evidence whose bindings all match is still refused as "not authenticated".

So no obligated request runs. That holds N-4 and the owner's instruction to keep obligated requests denied until actual transformation enforcement and evidence authentication have been independently approved. The decisions themselves are not authenticated either, so `[data_policy]` is for synthetic fixtures only.

### Review corrections (independent review at 12db7e5)

| Item | Resolution |
|---|---|
| 1. Draft PR in `IntelligenceOS/contracts/` | Draft PR https://github.com/Marioiubas/intelligenceos/pull/15 (`contracts/sandbox/restrictive-composition/1/`, with SHA256SUMS pins and a pin test). Not merged; no acceptance pins changed. |
| 2. Decision-format identifier | `aegisq.data-decision/1-experimental` proposed, pending AegisQ's confirmation. Formats a host does not list are refused. |
| 3. Part identity | Immutable request-scoped ids in an ordered payload manifest. Indices map to manifest positions. The manifest digest changes on reorder, replacement or modification, and evidence bound to the old manifest is refused. |
| 4. Digest encoding | `noetform.digest/v1`: an explicit length-prefixed encoding with domain separation and a version. A Python reference implementation, written apart from the Rust one, produces cross-language test vectors that the Rust tests reproduce and CI checks. Serde output is not the standard. |
| 5. Signatures and trust | Deferred to G-CRYPTO. AegisQ or an approved KMS holds the keys. Sandbox will verify against independently configured trust anchors. IntelligenceOS cannot be an evidence issuer. |
| 6. Route assembly, retries | IntelligenceOS assembles the route and Sandbox validates its completeness and authorization. Obligations travel on the request; evidence is attempt-bound. |
| 7. SB-01 | A route with zero finals (a cycle) is refused. There are regressions for cycles, disconnected routes, missing origins, duplicate and contradictory decisions, and wrong authority bindings. |
| 8. SB-02 | The specification states what evidence must bind and that digest syntax is not verification. Placeholders are never described as authenticated. |
| 9. Omission versus empty | Distinguished. Omission denies where a decision is required. |
| 10. Obligated requests | Still refused in every case. |

### Relocation and fallback

- The overlay a request carries and its `data_policy` travel with every retry or relocated attempt; evidence does not, because it is attempt-bound. They are checked on whichever host runs it, including a host with no overlay of its own.
- A broker without `restrictions/v2` or `data_policy/v1` refuses the unknown field rather than dropping it.
- The carried overlay is named in the effective-policy identity (`task_restrictions_digest`; absent otherwise, so existing digests are unchanged).
- A task-carried overlay needs no approval: it can only remove authority (I3).

### Host overlays: approval and requirement

A host v2 `restrictions.json` takes effect only after `broker restrictions approve` records its exact digest in the state directory, outside every mount (I5). Until then every session is refused, and any edit needs a new approval. `[restrictions] required = true` in `broker.toml` makes the overlay mandatory: a missing file refuses every session. This closes C-1 (Marioiubas/sandbox#2) for hosts that set it. An unreadable or unparseable `broker.toml` counts as requiring the overlay.

### Shared interface

The interface specification is drafted at `code/docs/contracts/restrictions-v2/`, together with:
- JSON Schemas;
- the reference encoding and its test vectors;
- 37 negative fixtures and 1 positive, all synthetic, generated by `reference/fixtures.py`.

It is proposed as a draft PR to `IntelligenceOS/contracts/`, pending joint review. The conformance suite runs each fixture end to end through `broker exec` on a fresh host. CI checks that the vectors reproduce, that the fixtures regenerate unchanged and that they match the schemas.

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

1. AegisQ to confirm `aegisq.data-decision/1-experimental`.
2. How IntelligenceOS binds an assembled route to authoritative decisions it did not make. Until authentication exists, the route is a claim.
3. The canonical definition of a part's bytes before and after the transform.
4. G-CRYPTO: the signature scheme, key custody and the distribution of trust anchors.
5. The session class bound for exporting persistent restrictions (AegisQ integration spec, section 8, item 3).
6. Overlay signing waits for G-CRYPTO. Until then the integrity check is the host user's digest approval.

## Invariants

- **I3:** overlays only narrow; obligations can only refuse.
- **I4:** the repository layer is still only a narrowing.
- **I5:** the overlay and its approval are outside every writable mount.
- **I6:** overlay hosts go through the one canonicaliser.
- None is weakened.

## Tests

- `policy::restrictions::v2::tests::{persistent_restrictions_bind_every_destination, overlays_compose_by_intersection, only_static_synthetic_restrictions_are_accepted, the_isolation_floor_admits_only_tiers_at_or_above_it}`.
- `execspec::data_policy::tests::{the_digest_encoding_matches_the_cross_language_vectors, omission_denies_where_required_and_an_authoritative_empty_set_admits, routes_must_be_one_complete_chain, reroutes_keep_and_union_the_original_obligations, evidence_is_checked_binding_by_binding_and_never_authenticated, malformed_data_policy_is_invalid}`.
- `m5_composition::{an_approved_v2_overlay_composes_by_intersection, a_required_overlay_that_is_missing_refuses_every_session, restrictions_carried_by_a_request_survive_relocation, the_shared_contract_fixtures_hold}`.
- `m5_restrictions` (v1) still passes.
- CI lint: `reference/digest.py --check`, fixture regeneration, `reference/check_schemas.py`.
- Fuzz targets: `restrictions` covers v2. The new `data_policy` target checks that the merge is an order-free union that drops nothing and that digests are deterministic, and that no obligated request, no omission where a decision is required and no route with more than one origin is ever admitted. It is seeded from the fixtures and added to fuzz-smoke and the nightly run. This parser is new, so no earlier fuzzing hours count for it.

## Build log

- 2026-12-20: built on branch `phase4-restrictive-composition`.
  - Code: `code/crates/policy/src/restrictions/v2.rs`, `code/crates/brokerd/src/restrictions.rs`, `code/crates/broker-cli/src/cmd/restrictions.rs`, `code/crates/execspec` (`restrictions` field, `task_restrictions_digest`).
- 2026-12-20: corrected against AegisQ `16260a7` (Option B, I-24).
  - Destination-bound obligations moved out of the overlay into request-carried `broker.obligations/v1` sets (`code/crates/execspec/src/obligations.rs`). They are merged by union across reroute and fallback, and every obligated request is refused (`obligation_unverified`).
  - `transform_required` was removed.
  - Added `[restrictions] required` (C-1), and `broker restrictions approve` now creates the state directory on a fresh host.
  - Added the shared interface draft and its fixtures (`code/docs/contracts/restrictions-v2/`) and the `obligations` fuzz target.
- 2026-12-20: CI green on Linux and macOS at 12db7e5 (https://github.com/Marioiubas/sandbox/pull/5); status set to built.
- 2026-12-20: corrections from the independent review at 12db7e5 (items 1 to 10, see "Review corrections").
  - `broker.obligations/v1` was replaced by `broker.data-policy/v1` (`code/crates/execspec/src/data_policy.rs`, `data_policy/route.rs`, `data_policy/digest.rs`). It adds the payload manifest, decision ids, full route checks (SB-01), host `[data_policy]` rules, the `noetform.digest/v1` encoding and per-binding evidence checks (SB-02).
  - New failure reasons: `data_policy_missing` and `data_policy_rejected`.
  - Status back to `proposal`, pending joint review.
- 2026-12-20: code merged into main (PR #5) at the owner's request. Status stays proposal: the joint review has not been recorded, and merging is not that review.
- 2026-12-21: the final-destination check now honours every restriction layer, and seven fixtures were added for deny precedence and unavailable authorities ([[ADR-072 Deny Precedence Across Policy Layers]]).
