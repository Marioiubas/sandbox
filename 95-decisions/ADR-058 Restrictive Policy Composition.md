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
summary: "broker.restrictions/v2, a versioned successor to the ADR-052 overlay. Persistent restrictions (allowed destinations, an isolation floor) bind every request, retry, reroute and relocation. Destination-bound data-policy obligations close their destination (transform_required) because the broker applies no transforms. A broker exec request can carry its restrictions so they travel with the workload. A host v2 overlay takes effect only after the host user approves its exact digest. Only static restrictions over synthetic data are accepted until AegisQ's review gates pass. All layers compose by intersection."
related: ["[[ADR-052 External Restriction Overlay]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I3 Probabilistic Components Only Narrow]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
---

# ADR-058 Restrictive Policy Composition

> AegisQ remains the data-policy authority; Sandbox remains the runtime enforcement authority. Their decisions meet only by intersection.

## Status

Proposal (2026-12-20). This is Phase 4 of the Noetform Boundary roadmap, Sandbox side only. It moves to `built` when CI passes on Linux and macOS. Nothing in AegisQ was changed.

## Context

Four layers decide what a workload may do:
- the host's sandbox policy (`broker.toml`, with org and approved repository layers);
- the task's grants (a `broker exec` request and the capability it names, ADR-050 and ADR-057);
- organization policy (the managed layers of `broker.toml`);
- AegisQ's data-policy decisions.

The roadmap requires that these compose by intersection and that mandatory protections survive rerouting, fallback and workload relocation.

What AegisQ provides today was read from its repository (branch `dev/2.x` at 37622d3):
- **Per-part coverage, per-request decision.** AegisQ decides coverage per data part and allows a request only if every part is covered (design `data-policy.md`, work item W1-19e, built). Its decision serialises transforms as one request-level label (for example `drop-field+redact`). It does not serialise per-part obligations.
- **Persistent versus destination-bound.** "The original class travels with the data". `declassifies_to` and transforms apply only to the current destination check. A reroute takes the target's full decision, one hop only. A missing or unreachable target means deny.
- **Gates.** All AegisQ data-policy code is `experimental, UNREVIEWED`. Its gateway, its applying of transforms to bytes, and `pseudonymize`/`tokenize` are gated by P0a and G-CRYPTO. P0b gates any production data. Fixtures are synthetic only. AegisQ signs no policies yet; it pins them by SHA-256.
- **No interface for external enforcers.** AegisQ defines none. Its own (proposed) gateway also claims egress and credential brokering, which conflicts with "no two egress authorities". That is the owner's decision, recorded below as open.

The roadmap names "Option B per-part transformation obligations" and "I-24 persistent versus destination-bound policy semantics". Neither label appears anywhere in AegisQ. This ADR maps them onto the AegisQ concepts above, and the mapping must be confirmed (open question 1).

## Decision

### `broker.restrictions/v2` (`policy::restrictions::v2`)

v2 is a versioned successor: v1 files keep their exact meaning, and v2 is chosen by its `version` field. A v2 overlay has these fields:
- `issuer`, `id` and `source_digest`, as in v1;
- `stage`: only `"static"` is accepted. These are hand-written, explicitly approved restrictions. Live AegisQ decisions are refused until its review gates authorize them.
- `data`: only `"synthetic"` is accepted, until P0b.
- `persistent.allow`: the only destinations any request may reach, matched on the canonical name and the broker-resolved address (I6).
- `persistent.min_isolation`: the weakest tier any workload may run at (`broker`, `container`, `microvm`).
- `destinations[]`: each is a host (and optional ports) with `obligations` (`redact`, `drop-field`, `pseudonymize` or `tokenize`, with categories and, optionally, the data parts they apply to) and/or required `evidence` (`classification`, `transformation`).

### Persistent versus destination-bound

**Persistent** restrictions compile to forbids on `net.resolve` and `net.connect`, the same mechanism as v1, so they apply to every request of every session. They also travel with the workload (see below). Effects:
- A redirect or reroute is a new destination, decided afresh, and the persistent forbid still applies.
- A fallback to a weaker isolation tier is refused (`isolation_unavailable`), never taken.

**Destination-bound** obligations compile to a forbid that matches only the destination named (reason `transform_required`). The broker applies no transforms and verifies no evidence: AegisQ's transforms are gated and its evidence has no format. So every such destination is closed, which fails closed. A reroute away from it gets only the new destination's own decision, never the first destination's obligations or declassification, matching AegisQ's rule "a reroute takes the target's full decision". Once AegisQ emits authoritative transformation evidence, a later ADR can let evidence that names the exact obligation open the destination.

### Task-carried restrictions (relocation)

A `broker.exec/v1` request may carry `restrictions`, a v2 overlay (feature `restrictions/v2`). Handling:
- It is conjoined with the host's policy and the host's overlay. Its policy ids are scoped `restriction:task:…`, so the same issuer id can appear in both layers.
- It is parsed again at session assembly.
- It is named in the effective-policy identity (`task_restrictions_digest`; absent otherwise, so existing digests are unchanged).
- A retry or a relocated attempt carries the same restrictions to any broker host, including one with no overlay. A broker without the `restrictions/v2` feature refuses the unknown field, so the protection cannot be silently dropped.
- A v1 overlay, or one at another stage or over other data, is `invalid_request`.
- A task-carried overlay needs no approval: it can only remove destinations or raise the isolation floor (I3).

### Approval of host overlays

A v2 `restrictions.json` takes effect only after the host user runs `broker restrictions approve` (optionally `--sha` to pin the exact digest). The approved digest is recorded in the state directory, outside every mount (I5). Until then every session is refused, not run without it. Any edit needs a new approval. `broker restrictions show` prints what the overlay closes, including each destination's obligations and the isolation floor. This is the "explicitly approved static restrictions" the roadmap asks for.

### Composition

The effective authority is the intersection of every layer. Each layer only removes:
- `broker.toml` (user and org);
- the approved repository layer (I4);
- the host overlay;
- the task-carried overlay;
- the request's grant subset;
- the named capability (ADR-057).

The overlays are Cedar forbids, and a forbid overrides any permit. The policy tests check the intersection in both orders.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Extend v1 in place | The roadmap forbids silently changing an existing field's meaning; a versioned successor keeps v1 exact. |
| Apply transforms in the broker | That duplicates AegisQ's data-policy authority. AegisQ's transforms are G-CRYPTO gated, and the broker would need content classification it does not have. |
| Ignore obligations the broker cannot meet | Protections would disappear at the enforcement point. Closing the destination fails closed. |
| Host overlay only (v1 model) | A relocated workload on a host without the overlay would lose its protections. |

## Open questions (owner or AegisQ)

1. Confirm that "Option B" and "I-24" mean AegisQ's per-part coverage (W1-19e) and its rule that the class travels with the data while `declassifies_to` binds only the current destination. Neither label exists in AegisQ.
2. AegisQ serialises no per-part obligations and no transformation evidence. A format for both is needed before any closed destination can be opened.
3. Who exports AegisQ's effective policy to `broker.restrictions/v2`? AegisQ's P0a gate forbids gateway code, so for now the overlays are hand-written static files.
4. AegisQ's proposed gateway also claims egress and credential brokering. Which product is the egress authority needs an owner decision.
5. Overlay signing waits for G-CRYPTO. Until then the integrity check is the host user's digest approval.

## Invariants

- **I3:** overlays only narrow.
- **I4:** the repository layer is still only a narrowing.
- **I5:** the overlay and its approval are outside every writable mount.
- **I6:** overlay hosts go through the one canonicaliser.
- None is weakened.

## Tests

- `policy::restrictions::v2::tests::{persistent_restrictions_bind_everywhere_and_obligations_only_their_destination, overlays_compose_by_intersection, only_static_synthetic_restrictions_are_accepted, the_isolation_floor_admits_only_tiers_at_or_above_it}`.
- The v1 tests are unchanged and pass.
- `m5_composition::{an_approved_v2_overlay_composes_by_intersection, restrictions_carried_by_a_request_survive_relocation}`.
- `m5_restrictions` (v1) still passes.
- The fuzz target `restrictions` now covers v2.

## Build log

- 2026-12-20: built on branch `phase3-delegated-authority`. Code: `code/crates/policy/src/restrictions/v2.rs`, `code/crates/brokerd/src/restrictions.rs`, `code/crates/broker-cli/src/cmd/restrictions.rs`, `code/crates/execspec` (`restrictions` field, `task_restrictions_digest`). New deny reason `transform_required`.
