# Restrictions and data-policy decisions: shared interface (draft)

Status: **draft for joint review.** It is proposed for `IntelligenceOS/contracts/`, where shared versioned interfaces belong, and needs review by the AegisQ, Sandbox and IntelligenceOS owners. An independent source review of Sandbox at `12db7e5` approved the architecture in principle, subject to the corrections this version makes. Decision record: ADR-058 (Sandbox vault). AegisQ reference: `dev/2.x` at `16260a7`. That covers `Decision.obligations` (Option B) in `crates/aegisq-policy/src/data/engine.rs`, and I-24 and S-10.2 in `docs/FORMAL_POLICY_SPEC.md`.

Everything here is **static and synthetic**. None of the following exists yet:
- a production decision interface;
- payload transformation enforcement;
- authenticated decisions or transformation evidence.

AegisQ's gates P0a, P0b, G-SEC and G-CRYPTO apply unchanged. **Every request with an effective obligation is refused**, until both transformation enforcement and evidence authentication have been independently approved.

## 1. Ownership

| Concern | Owner |
|---|---|
| Runtime network egress enforcement, credential brokering | Sandbox |
| Data classification, data-policy decisions, transformation semantics, cryptographic policy | AegisQ |
| Key custody | AegisQ or an approved external KMS |
| Orchestration and **route assembly** (placing, retrying, relocating; collecting the decisions on a request's route) | IntelligenceOS |
| The semantic decision and its mapping into restrictions (the export) | AegisQ |
| `broker.restrictions/v2`, `broker.data-policy/v1` as consumed, and their enforcement semantics | Sandbox |
| This shared interface | joint, under `IntelligenceOS/contracts/` |

AegisQ's proposed gateway integrates with Sandbox's egress path. It does not duplicate it. IntelligenceOS assembles routes but does not decide them, and **must not mint authoritative transformation receipts**: Sandbox refuses evidence whose issuer is not an accepted authority.

## 2. Composition

- **Permissions compose by intersection.** Each layer only removes authority.
- **Mandatory obligations accumulate by union**, using AegisQ's merge: one obligation per part and kind, with the union of categories (absent means the whole part, which absorbs any list) and of requiring flows.
- **Incompatible, missing or unverifiable requirements deny.**
- **A deny in any layer wins** (ADR-072). A data-policy route's final destination must be one that every layer allows: `broker.toml` with the request's `network`, the approved host overlay, and the request's own `restrictions`. Otherwise the route is refused `data_policy_rejected`, before anything runs. No decision can widen what another layer denies. The check is by host; ports are still enforced per connection.
- **An unavailable authority is never a reason to run ungoverned.** If the authority cannot be reached, what an orchestrator can send instead is refused: no decision on a host that requires one (`data_policy_missing`), a decision from an authority the host does not accept (`data_policy_rejected`), or fulfilment evidence without a decision (`data_policy_rejected`). A host that does not require decisions is not governed by them; requiring them is the host's choice (`[data_policy] required`, or managed governance).

## 3. Workload-persistent restrictions: `broker.restrictions/v2`

They bind every request of every session and attempt, wherever it goes, including a reroute or fallback target and a relocated attempt. Schema: [`schemas/restrictions-v2.schema.json`](schemas/restrictions-v2.schema.json).

```json
{"version": "broker.restrictions/v2", "issuer": "aegisq", "id": "synthetic-1",
 "source_digest": "sha256:<64 hex>", "stage": "static", "data": "synthetic",
 "persistent": {"allow": [{"host": "api.example", "ports": [443]}], "min_isolation": "broker"}}
```

- `allow` lists the only destinations any request may reach; an empty list means none.
- `min_isolation` is one of `broker` < `container` < `microvm`. A lower tier is refused, never fallen back to.
- There is no field for destination-bound obligations. A reroute would shed one, so an overlay that carries one is rejected.
- A host overlay takes effect only once its exact digest is approved.
- `[restrictions] required = true` makes a missing overlay refuse every session.

## 4. Request-specific decisions: `broker.data-policy/v1`

Carried on a `broker.exec/v1` request as `data_policy`. Schema: [`schemas/data-policy-v1.schema.json`](schemas/data-policy-v1.schema.json).

```json
{"version": "broker.data-policy/v1",
 "parts": [{"id": "part-a", "digest": "sha256:<64 hex>"}, {"id": "part-b", "digest": "sha256:<64 hex>"}],
 "decisions": [
   {"id": "d0", "authority": "aegisq", "decision_format": "aegisq.data-decision/1-experimental",
    "policy_digest": "sha256:<64 hex>", "destination": "a.example", "route": "direct",
    "obligations": [{"part": 0, "kind": "redact", "categories": ["pii.email"], "flows": ["flow.email"]}]},
   {"id": "d1", "authority": "aegisq", "decision_format": "aegisq.data-decision/1-experimental",
    "policy_digest": "sha256:<64 hex>", "destination": "b.example", "route": "reroute", "from": "d0",
    "obligations": []}],
 "evidence": []}
```

### 4.1 Payload manifest and part identity

- `parts` is the **ordered payload manifest**. Each part has an immutable, request-scoped `id`, unique within the request, and the `digest` of its bytes.
- AegisQ's numeric part index `i` means `parts[i]`, so the mapping is unambiguous. An obligation on an index with no manifest entry is rejected.
- The manifest digest (§5) covers order, identities and digests. **Reordering, replacing or modifying a part changes it** and invalidates any binding to it.
- In `broker exec` the broker does not see payload bytes. It checks identities and claimed digests, not content. Whoever forwards the payload must check its bytes against the manifest; no component does that yet (§7).

### 4.2 Decision format

`decision_format` names the authority's format. Sandbox proposes **`aegisq.data-decision/1-experimental`** for AegisQ's current offline experimental decision, subject to AegisQ's confirmation. A host accepts only the formats it lists (`[data_policy] formats`), and every other format is refused.

### 4.3 Omission versus an authoritative empty set

- A missing `data_policy`, or an empty `decisions` list, is an **omission**. With `[data_policy] required = true`, omission is refused (`data_policy_missing`).
- A decision with `"obligations": []` is an **authoritative empty set**: the authority decided that nothing is required. It admits the request, but only as far as data policy is concerned.

### 4.4 Route assembly and integrity

IntelligenceOS assembles the route. Each entry must come from an authoritative decision. Sandbox refuses (`data_policy_rejected`) unless all of the following hold:
- the decisions form **one chain**: exactly one `direct` decision, each reroute or `kill-switch-fallback` naming an existing decision id in `from`, no decision rerouted twice, every decision reachable from the direct one, and exactly one final decision. This rules out cycles, routes with zero finals (SB-01), disconnected decisions and branches;
- there are no duplicate ids and no destination decided twice on one route (contradictory or cyclic decisions);
- every decision is from an authority the host accepts (`[data_policy] authorities`), in a format it accepts;
- a reroute is decided by the same authority, under the same policy digest, as the decision it reroutes;
- the final destination is one the request may reach.

### 4.5 Obligations survive reroute, fallback, retry and relocation

The obligations of every decision on the route are merged by union, so the original destination's obligations survive a reroute or kill-switch fallback (AegisQ I-24). A retry or relocated attempt carries the same `data_policy`, so its mandatory obligations come along. Fulfilment evidence is **attempt-bound**, so it must be revalidated or reissued for the new attempt.

## 5. Digest encoding: `noetform.digest/v1`

Digests are computed over an explicit byte encoding, not any language's serialiser, with domain separation and a version:

| Notation | Meaning |
|---|---|
| `S(x)` | UTF-8 bytes of `x`, prefixed by their length as a 4-byte big-endian unsigned integer |
| `L(items)` | the item count as a 4-byte big-endian unsigned integer, followed by the items |
| `O(x)` | `0x00` if absent; `0x01` followed by `x` if present |
| `digest(domain, body)` | `"sha256:" + lowercase hex(SHA-256(S("noetform.digest/v1") ‖ S(domain) ‖ body))` |

Obligations are encoded canonically:
- merged as in §2;
- sorted by part, then kind (byte order);
- categories and flows sorted (byte order) and deduplicated.

One obligation encodes as `S(decimal part) ‖ S(kind) ‖ O(L(S(category)…)) ‖ L(S(flow)…)`.

| Domain | Body |
|---|---|
| `part-manifest` | `L(S(id) ‖ S(digest) …)` in manifest order |
| `obligations` | `L(obligation …)` of the effective obligations |
| `decision-history` | `L(S(id) ‖ S(authority) ‖ S(decision_format) ‖ S(policy_digest) ‖ S(destination) ‖ S(route) ‖ O(S(from)) ‖ L(obligation …) …)`, from the direct decision to the final one |
| `exec-evidence` | `S(workspace_id) ‖ S(workload_id) ‖ S(attempt_id) ‖ O(S(session_id)) ‖ L(S(argument) …) ‖ O(executable) ‖ L(S(path) ‖ S(sha256) …) ‖ O(S(effective_policy_digest)) ‖ S(state) ‖ O(S(decimal exit code)) ‖ O(S(decimal signal)) ‖ L(S(path) ‖ S(sha256) ‖ S(decimal size) …)` (first the inputs, last the outputs) |
| `exec-receipt` | `S(version) ‖ S(workspace_id) ‖ S(workload_id) ‖ S(attempt_id) ‖ O(S(session_id)) ‖ S(state) ‖ O(S(failure reason)) ‖ O(S(evidence_digest)) ‖ O(S(challenge)) ‖ S(genesis) ‖ S(decimal seq) ‖ S(hash) ‖ S(broker_version) ‖ L()` |

The last two are not part of this interface. They belong to Sandbox's `broker.exec/v1` results and `broker.receipt/v1` receipts, use the same encoding, and are listed here so that no other use takes their names. In `exec-evidence`, an executable encodes as `S(path) ‖ S(sha256) ‖ O(S(interpreter path) ‖ S(interpreter sha256))`; the arguments and inputs are the request's, everything else is the result's.

The reference implementation is [`reference/digest.py`](reference/digest.py), written independently of the Rust one and using only Python's standard library. Cross-language test vectors are in [`reference/digest-vectors.json`](reference/digest-vectors.json). Sandbox's Rust implementation must reproduce every vector, and CI checks that the Python reference does too. A new encoding gets a new scheme name; v1 never changes.

## 6. Fulfilment evidence (future)

**Digest syntax alone is not verification, and nothing here is authenticated evidence.** The `evidence` entries are placeholders that let the binding requirements be tested. Before any evidence could count, it would have to bind all of the following:

| Field | Binds |
|---|---|
| `workspace_id`, `workload_id`, `attempt_id` | the exact attempt; reissued for a retry or relocation |
| `manifest_digest` | the actual payload manifest (order, identities, digests) |
| `parts[]` | every obligated part's identity, its input digest (which must equal its manifest digest) and its output digest |
| `decision_history_digest` | the complete policy-decision history, from origin to final |
| `final_destination` | where the transformed data goes |
| `obligations_digest` | the effective (merged) obligations |
| `issuer` | an accepted authority, never the orchestrator |
| `signature` | authenticity, **deferred to G-CRYPTO** |

Sandbox checks each binding and names the first that fails. Evidence whose bindings all match is still refused: *"the evidence's bindings match but it is not authenticated"*. When authentication is approved:
- signature scheme selection and the cryptographic implementation belong to G-CRYPTO;
- AegisQ or an approved external KMS holds the keys;
- Sandbox verifies against trust anchors configured independently on the host, not taken from the request.

## 7. What remains unverified

- The decisions themselves are unauthenticated claims assembled by the orchestrator. Their format is experimental, and only synthetic fixtures use them.
- In `broker exec` the broker sees no payload bytes, so part digests are claims there.
- No component transforms payloads.
- So no obligated request runs anywhere.

## 8. Fixtures

[`fixtures/`](fixtures) holds 43 negative fixtures and 2 positive fixtures. [`reference/fixtures.py`](reference/fixtures.py) generates them, computing evidence digests with the reference encoding. They follow [`schemas/fixture.schema.json`](schemas/fixture.schema.json):

```json
{"name": "...", "covers": "reroute", "description": "...",
 "host": {"overlay": null, "approve": false, "required": false,
          "data_policy": {"required": false, "authorities": ["aegisq"], "formats": ["aegisq.data-decision/1-experimental"]}},
 "request": {"data_policy": {...}, "restrictions": {...}},
 "expect": {"state": "refused", "reason": "obligation_unverified", "message_contains": "..."}}
```

- `request` is merged over a base `broker.exec/v1` request (workspace `w`, workload `job-1`, attempt `attempt-1`, network `a`).
- Sandbox runs every fixture end to end, each on a fresh host, through `broker exec` (`tests/conformance/tests/m5_composition.rs`).
- A negative fixture must be refused with its reason and must run nothing.
- [`reference/check_schemas.py`](reference/check_schemas.py) checks every fixture against the schemas. The four fixtures expecting `invalid_request` are invalid by design.

| Covers | Fixtures |
|---|---|
| reroute | `reroute-sheds-original`, `reroute-carries-original`, `reroute-union` |
| fallback | `kill-switch-fallback-sheds-original`, `kill-switch-fallback-carries-original`, `isolation-fallback` |
| relocation | `relocation-overlay-absent`, `relocation-required-overlay-missing`, `relocation-unapproved-overlay`, `relocation-attempt-bound-evidence` |
| omission | `omitted-decision-required`, `empty-decision-list-required` |
| route integrity (SB-01) | `route-cycle`, `route-disconnected`, `route-branching`, `route-two-origins`, `final-destination-not-granted` |
| duplicate or contradictory | `route-duplicate-decision`, `route-contradictory-policy`, `route-destination-twice` |
| authority and format | `authority-not-configured`, `authority-switch-on-reroute`, `unknown-decision-format` |
| part identity | `part-outside-manifest`, `evidence-reordered-manifest` |
| missing evidence | `missing-evidence`, `evidence-bound-unauthenticated` |
| mismatched payload (SB-02) | `evidence-wrong-manifest-digest`, `evidence-wrong-parts`, `evidence-wrong-decision-history-digest`, `evidence-wrong-final-destination`, `evidence-wrong-obligations-digest`, `evidence-wrong-issuer` |
| gates and malformed input | `gate-production-data`, `gate-live-decisions`, `destination-bound-obligations-in-overlay`, `data-policy-unknown-version` |
| deny precedence (ADR-072) | `deny-precedence-overlay-excludes-final-destination`, `deny-precedence-task-restrictions-exclude-final-destination`, `deny-precedence-reroute-target-excluded`, `deny-precedence-every-layer-allows` (positive) |
| unavailable authority | `authority-unavailable-required-host`, `authority-unavailable-orchestrator-substitutes`, `authority-unavailable-evidence-without-decision` |
| baseline | `direct-no-obligations` (positive) |

All values are synthetic: `*.example` hosts and repeated-digit digests.

## 9. Open for joint review

1. AegisQ to confirm the identifier `aegisq.data-decision/1-experimental`.
2. How IntelligenceOS binds an assembled route to authoritative decisions it did not make (until authentication exists, Sandbox treats the route as a claim).
3. The canonical definition of a part's bytes (before and after the transform) for `digest` and `output_digest`.
4. G-CRYPTO: the signature scheme, key custody (AegisQ or KMS) and how trust anchors are distributed.
5. The session class bound for exporting persistent restrictions (AegisQ integration spec, section 8, item 3).
