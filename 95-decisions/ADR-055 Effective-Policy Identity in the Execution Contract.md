---
title: "ADR-055 Effective-Policy Identity in the Execution Contract"
aliases: ["ADR-055", "effective-policy identity", "broker exec --plan", "broker.effective-policy/v1"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, topic/policy, invariant/i4, invariant/i8, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "broker.exec/v1 gains two optional request fields and a plan mode. A request can bind the restriction overlay (restrictions_digest) and a single effective-policy identity covering host policy, overlay, approved repository layer, selected grants, tier and limits with their enforcement (effective_policy_digest). broker exec --plan admits without running and reports the identity; a launch whose identity changed is refused. The result, audit rows and evidence name the identity enforced. policy_digest keeps its meaning; requests without the fields behave as before."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-052 External Restriction Overlay]]", "[[ADR-053 Evidence Export for Product Consoles]]", "[[I4 Repo Policy Only Narrows]]", "[[I8 No Flag Disables Isolation]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[M4 Release-Gate Evidence Matrix]]", "[[MOC Decisions]]"]
sources: []
superseded_by: 
---

# ADR-055 Effective-Policy Identity in the Execution Contract

> A scheduler plans against one identity; the broker runs under that identity or not at all.

## Status

built (2026-12-20). Phase 1 of the Noetform Boundary roadmap (an external review of `1893840` found the gap).

## Context

`broker.exec/v1` ([[ADR-050 Execution Contract for Schedulers]]) binds `policy_digest`, the `sha256:` of the host's `broker.toml` bytes. What a session actually enforces also depends on:

- the external restriction overlay ([[ADR-052 External Restriction Overlay]]), reported separately as `restrictions_digest`;
- an approved repository layer, if the workspace is a repository root ([[I4 Repo Policy Only Narrows]]);
- the grants the request selects, the tier, and each limit with how this host enforces it.

None of these were bound. ComputeMesh could place a workload after seeing one overlay, and the broker could launch it under another. The overlay only narrows, so a change cannot widen authority. But the scheduler would record an authority that was not the one enforced, and an AegisQ restriction the scheduler relied on could be replaced between planning and launch without anyone noticing.

The overlay was also read twice per session (capabilities, then assembly), and admission did not read it at all.

## Decision

**Identity (`execspec::EffectivePolicy`, `broker.effective-policy/v1`).** Fields, in this order:
- `version`, `contract`;
- `policy_digest`;
- `restrictions_digest` (`null` for none);
- `repository_policy` (`sha256:` of the approved layer, `null` for none or unapproved, which is ignored);
- `isolation`;
- `network`, `mcp_servers`, `credentials` (sorted, deduplicated);
- `limits`: each limit set, as `{name, value, enforcement}`, sorted by name.

The digest is `sha256:` of the compact JSON in that order. The workload (argv, env, workspace, inputs, attempt) is not part of it: two attempts of the same job have the same identity.

**Request (optional fields, `broker.exec/v1`).**
- `restrictions_digest`: `sha256:<hex>` or `"none"`. Any other overlay in force refuses the request (`restrictions_mismatch`).
- `effective_policy_digest`: a different identity at admission refuses the request (`effective_policy_mismatch`).

Both are checked strictly (grammar errors are `invalid_request`). A broker that predates them refuses them as unknown fields, so a scheduler that binds fails closed on an old broker. `broker capabilities` lists `features: ["effective_policy/v1"]` so a scheduler can check first.

**Plan.** `broker exec --request R --plan [--result P]` runs admission only, in the request's workspace, and writes `broker.exec-plan/v1`: `admitted`, `failure`, the identity and its digest. Nothing runs. It exits 0 when admitted and 125 when not. The new flag only removes behaviour (no launch), and the I8 flag test lists it explicitly.

**One read, enforced as admitted.** Admission reads the overlay and the repository layer once and builds the identity from them. Assembly then reads both again to compile the session, and refuses the launch if either differs from what admission read. So the identity reported is the identity enforced.

**Record.**
- The identity and its digest are on the result.
- The digest is on `session.start` grants (`effective policy: sha256:…`) and on the `session.stop` execution detail.
- `broker evidence` exports it as `execution.effective_policy`.

**Compatibility.** `policy_digest` keeps its meaning. A request without the new fields is admitted exactly as before. The result and capabilities only gain fields; ComputeMesh, CodeProof and IntelligenceOS read them leniently, which was checked on 2026-12-20.

## Not covered

- **Policy validity period and revocation state.** The broker has no revocation list for policy. `not_after` bounds a request, not a policy. A revocable, versioned policy needs a policy issuer, which is a separate design (Phase 3, delegated authority).
- **Binary identity.** The broker's own build is reported as `broker_version`, not as a digest of the binary. Signed execution receipts would carry it (Phase 9).
- **AegisQ obligations beyond hosts.** The overlay is still per host ([[ADR-052 External Restriction Overlay]]). Data-class obligations need AegisQ's reviewed design.
- **Credential values.** The identity names credentials. Their issued tokens differ per session and are never part of it (I1).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Redefine `policy_digest` to cover the overlay | Silently changes a field ComputeMesh already pins. A scheduler built against the old meaning would read a mismatch as a policy change. |
| `broker.exec/v2` | Every consumer would have to move at once for a change that is purely additive. Optional fields with a feature flag let them opt in. |
| The scheduler computes the identity itself | It would need the host's overlay, repository layer and limit enforcement, which only the broker host knows. The broker computes it and reports it (plan), and fixtures let consumers check their parsing. |
| Accept a different overlay if it is narrower | "Narrower" needs a semantic comparison of host patterns. Equality is simple, and a scheduler that wants the new overlay re-plans. |

## Invariants

- **I4:** the repository layer is now part of the identity. A change to it between plan and launch refuses the launch.
- **I8:** `--plan` cannot turn anything off. The flag-list test asserts `exec` takes exactly `request`, `result` and `plan`.
- **I9:** the identity is on the session's audit rows.
- None is weakened.

## Tests

- `execspec::tests::effective_policy_fixtures_agree`: the fixtures `effective-policy.json`, `plan.json` and `request-bound.json` agree, and the golden digest is fixed.
- `brokerd::exec::tests::{the_effective_policy_is_bound_at_admission, the_identity_is_canonical, the_result_names_the_identity}`.
- End to end, `m5_exec_binding`:
  - `a_plan_binds_the_launch_to_the_effective_policy`: the plan runs nothing; a bound launch runs and reports the identity; after an overlay change the bound launch is refused (`restrictions_mismatch`, or `effective_policy_mismatch` when only the identity is bound) and runs nothing.
  - `capabilities_advertise_the_binding`.
- The fuzz target `exec_request`: bindings that validate are digests, and the identity does not depend on grant order.
- `broker-cli::tests::no_flag_disables_isolation` (I8 flag list).

## Build log

- 2026-12-20: built.
  - Code: `code/crates/execspec/src/effective.rs`, `execspec` request, result and capabilities fields, `brokerd::exec::{admit, plan}`, session assembly check, `exec.plan` RPC, `broker exec --plan`, evidence field.
  - Docs: `code/docs/contracts/execution-v1/README.md` and its three new fixtures.
