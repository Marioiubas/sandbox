# Restrictions and data obligations: shared interface (draft)

Status: **draft for joint review.** It is proposed for `IntelligenceOS/contracts/`, where shared versioned interfaces belong, and needs review by the AegisQ and Sandbox owners there. Until then this copy is Sandbox's statement of what it accepts and how it enforces it. Decision record: ADR-058 (vault `95-decisions/`). AegisQ reference: `dev/2.x` at `16260a7`. That covers `Decision.obligations` (Option B) in `crates/aegisq-policy/src/data/engine.rs`, and invariant I-24 and S-10.2 in `docs/FORMAL_POLICY_SPEC.md`.

Everything here is **static and synthetic**. No production decision interface exists yet. No payload transformation is enforced and no transformation evidence is authenticated. AegisQ's review gates P0a, P0b, G-SEC and G-CRYPTO still apply. Until each requirement can be verified, every obligated request is denied.

## 1. Ownership

| Concern | Owner |
|---|---|
| Runtime network egress enforcement, credential brokering | Sandbox |
| Data classification, data-policy decisions, transformation semantics, cryptographic policy | AegisQ |
| Key custody | AegisQ or an external KMS |
| Orchestration (placing, retrying, relocating workloads; composing decisions) | IntelligenceOS |
| The semantic decision and its mapping into restrictions (the export) | AegisQ |
| `broker.restrictions/v2`, `broker.obligations/v1` as consumed, and their enforcement semantics | Sandbox |
| This shared interface | joint, under `IntelligenceOS/contracts/` |

AegisQ's proposed gateway integrates with Sandbox's egress path. It does not duplicate it.

## 2. Composition

- **Permissions compose by intersection.** Each layer only removes authority: `broker.toml`, the host's overlay, the overlay a request carries, a delegated capability and the request itself.
- **Mandatory obligations accumulate by union.** One obligation per part and kind, with the union of categories (absent means all of the part, which absorbs any list) and of requiring flows. This is the same merge AegisQ applies.
- **Incompatible, missing or unverifiable requirements deny execution.**

## 3. Two kinds of restriction

| | Workload-persistent restrictions | Request-specific data obligations |
|---|---|---|
| Format | `broker.restrictions/v2` | `broker.obligations/v1` sets on the request |
| Binds | every request of every session and attempt, wherever it goes | one request, on its route |
| Carried by | the host (`restrictions.json`, digest-approved) and/or the request (`restrictions`) | the request (`obligations`) |
| Survives reroute, fallback, relocation | yes: it binds every destination and every host that runs the workload | yes: the original destination's set stays on the request and is merged with the target's (AegisQ I-24) |
| Enforced today | yes (Cedar forbid, isolation floor) | refused: `obligation_unverified` |

A destination-bound obligation does not belong in an overlay. Rerouting away from that destination would shed it, so v2 has no field for one, and an overlay that tries to add one is rejected.

### 3.1 `broker.restrictions/v2`

```json
{"version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-1",
 "source_digest": "sha256:<64 hex>", "stage": "static", "data": "synthetic",
 "persistent": {"allow": [{"host": "api.example", "ports": [443]}], "min_isolation": "broker"}}
```

`allow` lists the only destinations any request may reach (empty: none). `min_isolation` is one of `broker` < `container` < `microvm`. A request asking for a lower tier is refused with `isolation_unavailable`; it is never downgraded. Unknown fields, a `stage` other than `static` or `data` other than `synthetic` are rejected.

A host overlay takes effect only after `broker restrictions approve` records its exact digest. With `[restrictions] required = true` in `broker.toml`, a missing overlay refuses every session (AegisQ gap C-1, Marioiubas/sandbox#2).

### 3.2 `broker.obligations/v1`

One set per decision on the request's route:

```json
{"version": "broker.obligations/v1", "authority": "aegisq",
 "decision_format": "aegisq-data-decision/experimental",
 "policy_digest": "sha256:<64 hex>", "destination": "b.example",
 "route": "reroute", "from": "a.example",
 "obligations": [{"part": 0, "kind": "redact", "categories": ["pii.email"], "flows": ["flow.email"]}],
 "evidence": []}
```

- `route` is `direct`, `reroute` or `kill-switch-fallback`. `from` is present exactly when the route is not `direct`.
- `obligations` uses AegisQ's Option B shape: `part` (index into the request's parts), `kind` (`drop-field`, `redact`, `pseudonymize`, `tokenize`), `categories` (absent means the whole part), `flows` (non-empty).
- A reroute or fallback set requires the set of the destination it left, from the same authority. Without it the original protections would be lost, so the request is refused.
- The route must end at exactly one final destination.

### 3.3 Fulfilment evidence (future)

Before evidence could ever count, it must bind:

| Field | Binds |
|---|---|
| `request` | the exact request: `<workload_id>/<attempt_id>` |
| `parts[]` | each obligated part's identity, with `input_digest` and `output_digest` |
| `policy_digest` | the deciding policy |
| `final_destination` | where the transformed data goes |
| `obligations_digest` | the merged obligations it fulfils (`sha256` of their compact JSON) |
| `issuer`, `signature` | who attests it; no scheme is approved before G-CRYPTO |

Sandbox checks each binding and names the first that fails. Even evidence that binds everything is refused today, because nothing can authenticate it.

## 4. Fixtures

`fixtures/negative/*.json` and `fixtures/positive/*.json` are the executable contract. Each fixture has the same shape:

```json
{"name": "...", "covers": "reroute", "description": "...",
 "host": {"overlay": null, "approve": false, "required": false},
 "request": {"obligations": [...], "restrictions": {...}},
 "expect": {"state": "refused", "reason": "obligation_unverified", "message_contains": "..."}}
```

`request` is merged over a base `broker.exec/v1` request (`workload_id` `job-1`, `attempt_id` `attempt-1`, network `a`). Sandbox runs every fixture end to end, each on a fresh host, through `broker exec` (`tests/conformance/tests/m5_composition.rs`). A negative fixture must be refused with its reason and must run nothing.

| Covers | Fixtures |
|---|---|
| reroute | `reroute-sheds-original`, `reroute-carries-original`, `reroute-union` |
| fallback | `kill-switch-fallback-sheds-original`, `kill-switch-fallback-carries-original`, `isolation-fallback` |
| relocation | `relocation-overlay-absent`, `relocation-required-overlay-missing`, `relocation-unapproved-overlay` |
| missing evidence | `missing-evidence`, `evidence-bound-unauthenticated` |
| mismatched payload | `evidence-wrong-request`, `evidence-wrong-part`, `evidence-wrong-destination`, `evidence-wrong-policy`, `evidence-wrong-obligations` |
| incompatible, malformed, gates | `incompatible-final-destinations`, `obligations-unknown-version`, `destination-bound-obligations-in-overlay`, `gate-production-data`, `gate-live-decisions` |
| baseline | `direct-no-obligations` (positive) |

All values are synthetic: `*.example` hosts and repeated-digit digests.

## 5. Open for joint review

1. The value of `decision_format`. AegisQ's decision is experimental, so Sandbox does not interpret it.
2. How a part's identity and digests are defined (bytes before and after the transform; canonicalisation).
3. The evidence signature scheme and key custody (G-CRYPTO; AegisQ or KMS).
4. Whether IntelligenceOS or the gateway assembles the route's sets, and how a set is bound to the request it came with.
5. The session class bound for exporting persistent restrictions (AegisQ integration spec, section 8, item 3).
