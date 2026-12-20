---
title: "ADR-058 Restrictive Policy Composition"
aliases: ["ADR-058", "broker.restrictions/v2", "restrictive composition", "task restrictions"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, topic/policy, invariant/i3, invariant/i4, invariant/i5, milestone/m4]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "broker.restrictions/v2, a versioned successor to the ADR-052 overlay. Permissions compose by intersection, mandatory obligations by union, and anything missing, incompatible or unverifiable denies. Workload-persistent restrictions (allowed destinations, an isolation floor) bind every request, retry, reroute and relocation. Destination-bound obligations close their destination (transform_required). Request-specific obligations travel with the request and close every destination; a reroute or fallback keeps its original destination's protections. Restrictions travel with the workload in its broker exec request. A host v2 overlay takes effect only after the host user approves its exact digest. Only static restrictions over synthetic data until AegisQ's gates pass. Records the owner's ownership decision of 2026-12-20."
related: ["[[ADR-052 External Restriction Overlay]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[MOC Decisions]]", "[[Threat Model Non-Goals]]"]
sources: []
superseded_by:
---

# ADR-058 Restrictive Policy Composition

> AegisQ remains the data-policy authority; Sandbox remains the runtime enforcement authority. Permissions compose by intersection, mandatory obligations by union, and whatever cannot be verified denies.

## Status

Proposal (2026-12-20). This is Phase 4 of the Noetform Boundary roadmap, Sandbox side only. It moves to `built` when CI passes on Linux and macOS. Nothing in AegisQ was changed by this ADR.

Corrected on 2026-12-20 after the owner's decisions (below). The first draft said a reroute gets only the new destination's decision, "never the first destination's obligations". That was wrong, and it no longer describes AegisQ either: a reroute keeps the original destination's protections.

## Owner decisions (2026-12-20)

These answer the first draft's open questions 1 to 4.
1. **Ownership.**
   - Sandbox owns runtime network egress enforcement and credential brokering.
   - AegisQ owns data classification, data-policy decisions, transformation semantics and cryptographic policy.
   - AegisQ or an external KMS owns cryptographic key custody.
   - IntelligenceOS orchestrates the request.
   - AegisQ's proposed gateway integrates with Sandbox; it does not duplicate Sandbox's network and credential broker.
2. **Composition.** Effective permissions compose by intersection. Effective mandatory obligations accumulate by union. Requirements that are incompatible, missing or unverifiable deny execution.
3. **Interfaces.**
   - AegisQ owns the semantic decision and the mapping that exports restrictions from it.
   - Sandbox owns `broker.restrictions/v2` and its enforcement semantics.
   - Shared versioned interfaces belong under `IntelligenceOS/contracts/`, reviewed jointly by both authorities.
4. **What exists.**
   - AegisQ's offline experimental decision format may be used for synthetic integration design.
   - A production decision interface does not exist. Neither does enforcement of actual payload transformation, nor authenticated transformation evidence.
   - Obligated requests stay denied until those requirements can be verified.
   - AegisQ's P0a, P0b, G-SEC and G-CRYPTO gates are preserved.
5. **Two kinds of obligation.** Workload-persistent restrictions are distinct from request-specific data obligations. Future evidence that an obligation was fulfilled must bind all of these:
   - the exact request;
   - the data-part identities;
   - the input and output digests;
   - the policy digest;
   - the final destination;
   - the obligations that applied.
6. **Scope now.** Static synthetic overlays only. No production gateway, transformation or signing functionality before the respective review gates pass.

## Context

Four layers decide what a workload may do:
- the host's sandbox policy (`broker.toml`, with org and approved repository layers);
- the task's grants (a `broker exec` request and the capability it names, ADR-050 and ADR-057);
- organization policy (the managed layers of `broker.toml`);
- AegisQ's data-policy decisions.

The roadmap requires that these compose restrictively and that mandatory protections survive rerouting, fallback and workload relocation.

What AegisQ provides today (branch `dev/2.x`; its `docs/FORMAL_POLICY_SPEC.md` and `docs/NOETFORM_INTEGRATION_SPEC.md`):
- **Per-part obligations ("Option B", AegisQ AQ-02(b)).** An `allow-with-transform` decision carries `obligations`: one per data part and transform kind, with the categories it applies to and the flows that require it. A transform that would apply to no part denies.
- **Reroutes keep their protections ("I-24", AegisQ S-10.2).** A rerouted request, the kill-switch fallback included, carries the target's whole decision *and* the transform obligations of its original destination's flows. A protecting flow whose transform applies to no part fails the reroute. Reroutes only add obligations.
- **Gates.**
  - All AegisQ data-policy code is experimental and unreviewed.
  - Its gateway, its applying of transforms to bytes, and `pseudonymize`/`tokenize` are gated by P0a and G-CRYPTO.
  - P0b gates any production data. Fixtures are synthetic only.
  - AegisQ signs no policies yet; it pins them by SHA-256.
  - Its decisions are an offline, experimental format, not a production interface.

## Decision

### `broker.restrictions/v2` (`policy::restrictions::v2`)

v2 is a versioned successor: v1 files keep their exact meaning, and v2 is chosen by its `version` field. A v2 overlay has these fields:
- `issuer`, `id` and `source_digest`, as in v1.
- `stage`: only `"static"` is accepted. These are hand-written, explicitly approved restrictions. Live AegisQ decisions are refused until its review gates authorize them.
- `data`: only `"synthetic"` is accepted, until P0b.
- `persistent.allow`: the only destinations any request may reach, matched on the canonical name and the broker-resolved address (I6).
- `persistent.min_isolation`: the weakest tier any workload may run at (`broker`, `container`, `microvm`).
- `destinations[]`: each is a host (and optional ports) with `obligations` (`redact`, `drop-field`, `pseudonymize` or `tokenize`, with categories and, optionally, the data parts they apply to) and/or required `evidence` (`classification`, `transformation`).
- `request` (only in restrictions a request carries): `obligations` and `evidence` that bind the request's data at every destination, and `rerouted_from`, the exact hosts a rerouted or fallen-back request was first bound for.

No field presents fulfilment evidence. An overlay that tries, with digests that match or not, is refused as malformed.

### Three kinds of restriction

| Kind | Where | Binds | Broker effect today |
|---|---|---|---|
| Workload-persistent | `persistent` (host or request) | every request of every session and every attempt, whatever the destination | forbids outside `allow` (`external_restriction`); refuses a tier below the floor (`isolation_unavailable`) |
| Destination-bound | `destinations` (host or request) | data going to that destination | the destination is closed (`transform_required`) |
| Request-specific | `request` (request only) | this request's data, wherever it goes | every destination is closed (`transform_required`) |

**Workload-persistent** restrictions compile to forbids on `net.resolve` and `net.connect`, the same mechanism as v1, so they apply to every request of every session. They also travel with the workload (see below). A redirect, retry, reroute or fallback is still bound by them. A fallback to a weaker isolation tier is refused, never taken.

**Destination-bound** obligations compile to a forbid that matches the named destination (reason `transform_required`). The broker applies no transforms and verifies no evidence: AegisQ's transforms are gated and no evidence format is approved. So every such destination is closed, which fails closed.

**Request-specific** obligations compile to a forbid on every destination (reason `transform_required`). A host's `restrictions.json` may not hold them: they belong to one request, not to the host, and such a file refuses every session.

### Reroutes and fallbacks keep the original destination's protections

A reroute never removes the original destination's protections. Obligations accumulate by union: a rerouted request is bound by the target's obligations *and* by the original destination's.

The broker cannot see a reroute: it sees a connection to a new host. So the request declares one:
1. The request names its original destinations in `request.rerouted_from`.
2. At session assembly, `Overlay::carry_reroutes` checks each named host against the destination-bound entries of the host overlay and of the request's own restrictions.
3. Matching is by the canonical host, wildcards included, and ignores ports, so a port difference never drops a protection.
4. If any entry binds obligations or evidence to an original destination, the request is obligated wherever it goes. Since the broker cannot discharge those obligations, every destination is denied (`transform_required`).
5. The session's grants record `rerouted from <host>: its protections stay`.

A fallback is the same case. Relocation is covered as well, because the request carries `request` with the rest of its restrictions to whichever host runs it.

The residual risk:
- A request that is rerouted without declaring `rerouted_from` is, to the broker, a new request.
- Declaring it is the orchestrator's obligation (IntelligenceOS) under the shared contract, and the export mapping's (AegisQ).
- A broker cannot track which bytes of a workload's data were meant for which destination ([[Threat Model Non-Goals]]). Within one workload, an injected agent that sends data it holds to a destination the restrictions leave open is not stopped by this mechanism.
- What limits it is `persistent.allow` (keep it to the destinations the data may reach) and request-specific obligations (which close everything).

### Task-carried restrictions (relocation)

A `broker.exec/v1` request may carry `restrictions`, a v2 overlay (feature `restrictions/v2`). Handling:
- It is conjoined with the host's policy and the host's overlay. Its policy ids are scoped `restriction:task:…`, so the same issuer id can appear in both layers.
- It is parsed again at session assembly, where reroutes are carried.
- It is named in the effective-policy identity (`task_restrictions_digest`; absent otherwise, so existing digests are unchanged). What a reroute carries is derived from that digest and the host overlay's, both in the identity.
- A retry or a relocated attempt carries the same restrictions to any broker host, including one with no overlay. A broker without the `restrictions/v2` feature refuses the unknown field, so the protection cannot be silently dropped.
- A v1 overlay, or one at another stage or over other data, is `invalid_request`.
- A task-carried overlay needs no approval: it can only remove destinations, add obligations or raise the isolation floor (I3).

### Approval of host overlays

A v2 `restrictions.json` takes effect only after the host user runs `broker restrictions approve` (optionally `--sha` to pin the exact digest).
- The approved digest is recorded in the state directory, outside every mount (I5).
- Until then every session is refused, not run without it. Any edit needs a new approval.
- `broker restrictions show` prints what the overlay closes, including each destination's obligations and the isolation floor.

This is the "explicitly approved static restrictions" the roadmap asks for.

### Composition

The effective authority is the intersection of every layer, and the effective obligations are the union of every layer's. Each layer only removes destinations or adds obligations:
- `broker.toml` (user and org);
- the approved repository layer (I4);
- the host overlay;
- the task-carried overlay;
- the request's grant subset;
- the named capability (ADR-057).

The overlays are Cedar forbids, and a forbid overrides any permit. The policy tests check the result in both orders. A requirement the broker cannot verify (obligations, evidence) is a denial, never a pass.

### Shared interface (proposed)

The shared, versioned interface between AegisQ, Sandbox and IntelligenceOS is proposed under `IntelligenceOS/contracts/` for joint review by both authorities. It covers:
- what AegisQ exports;
- what Sandbox accepts;
- the orchestrator's duty to declare reroutes, fallbacks and relocations;
- the binding future fulfilment evidence must have;
- negative fixtures: reroute, fallback, relocation, missing evidence and mismatched payloads.

Until it is reviewed, it is a proposal and this ADR's v2 format is the only one the broker accepts.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Extend v1 in place | The roadmap forbids silently changing an existing field's meaning; a versioned successor keeps v1 exact. |
| Apply transforms in the broker | That duplicates AegisQ's data-policy authority. AegisQ's transforms are G-CRYPTO gated, and the broker would need content classification it does not have. |
| Ignore obligations the broker cannot meet | Protections would disappear at the enforcement point. Closing the destination fails closed. |
| A reroute takes only the target's decision (this ADR's first draft) | It drops the original destination's protections. Owner decision: they accumulate by union. |
| Infer reroutes from traffic | The broker cannot link a new connection to data meant for another destination. The request declares them, and an undeclared reroute is a contract violation by the orchestrator. |
| Request obligations in the host overlay | They bind one request's data, not every workload on the host. |
| Host overlay only (v1 model) | A relocated workload on a host without the overlay would lose its protections. |

## Open questions

1. The export mapping from AegisQ decisions to `broker.restrictions/v2` is AegisQ's. It is not built, and AegisQ's P0a gate forbids gateway code, so overlays stay hand-written.
2. The fulfilment-evidence format (binding request, data parts, input and output digests, policy digest, final destination and obligations) is for the shared contract and needs G-CRYPTO before anything signs or verifies it. Until then no obligated destination opens.
3. Overlay signing waits for G-CRYPTO. Until then the integrity check is the host user's digest approval.

## Invariants

- **I3:** overlays only narrow; carried protections only add.
- **I4:** the repository layer is still only a narrowing.
- **I5:** the overlay and its approval are outside every writable mount.
- **I6:** overlay hosts and `rerouted_from` hosts go through the one canonicaliser.
- None is weakened.

## Tests

- `policy::restrictions::v2::tests`:
  - `persistent_restrictions_bind_everywhere_and_obligations_close_their_destination`
  - `a_reroute_keeps_the_original_destinations_protections` (reroute fixture; fails if the carry is removed)
  - `a_fallback_keeps_the_original_destinations_protections` (fallback fixture)
  - `request_obligations_and_missing_evidence_deny_every_destination` (missing-evidence fixture)
  - `claimed_fulfilment_and_malformed_requests_are_refused` (mismatched-payload fixture)
  - `overlays_compose_by_intersection`
  - `only_static_synthetic_restrictions_are_accepted`
  - `the_isolation_floor_admits_only_tiers_at_or_above_it`
- The v1 tests are unchanged and pass.
- `m5_composition`:
  - `an_approved_v2_overlay_composes_by_intersection`
  - `restrictions_carried_by_a_request_survive_relocation`
  - `a_rerouted_request_keeps_its_protections_on_any_host` (relocation fixture; a host overlay with request obligations is refused)
- `m5_restrictions` (v1) still passes.
- The fuzz target `restrictions` covers v2.

## Build log

- 2026-12-20: built on branch `phase3-delegated-authority`.
  - Code: `code/crates/policy/src/restrictions/v2.rs`, `code/crates/brokerd/src/restrictions.rs`, `code/crates/broker-cli/src/cmd/restrictions.rs`, `code/crates/execspec` (`restrictions` field, `task_restrictions_digest`).
  - New deny reason `transform_required`.
- 2026-12-20: corrected after the owner's decisions.
  - Reroutes and fallbacks keep the original destination's protections (`request.rerouted_from`, `Overlay::carry_reroutes`).
  - Request-specific obligations (`request`) are distinct from workload-persistent restrictions.
  - Ownership and the shared-contract location are recorded.
