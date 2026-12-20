---
title: "ADR-052 External Restriction Overlay"
aliases: ["ADR-052", "broker.restrictions/v1", "restrictions.json"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/integration, invariant/i4, invariant/i5, milestone/m4]
status: built
confidence: medium
created: 2026-12-14
updated: 2026-12-20
summary: "Another authority (AegisQ, after its review gates) can restrict the destinations every session may reach with `restrictions.json` (`broker.restrictions/v1`) in the broker's config directory. It compiles to Cedar forbids on `net.resolve`/`net.connect`, so it only narrows and never grants. An overlay that does not parse refuses every session, and its issuer, id and digest are on every session's record."
related: ["[[ADR-058 Restrictive Policy Composition]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[I4 Repo Policy Only Narrows]]", "[[I5 Config Outside Writable Mounts]]", "[[I6 Single Canonicaliser]]", "[[Broker CLI and Daemon]]", "[[MOC Decisions]]"]
sources: []
superseded_by: 
---

# ADR-052 External Restriction Overlay

> Data-policy restrictions from AegisQ compose restrictively with the broker's own policy: neither can loosen the other.

## Status

built (2026-12-14). IntelligenceOS integration, phase D (Sandbox side). AegisQ does not produce the file yet: its data-policy design is unreviewed (P0a, G-SEC). This defines the interface the broker enforces.

## Context

AegisQ owns data classification, provider policy and cryptographic policy. Sandbox owns process isolation, egress and credential injection. Decisions must combine restrictively, without two credential stores or two conflicting egress authorities. AegisQ's design resolves an *effective policy*, with its own SHA-256, that names permitted destinations by host.

## Decision

- **File:** `<config dir>/restrictions.json`, outside every writable mount (I5). Contents: `{version: "broker.restrictions/v1", issuer, id, source_digest, allow: [{host, ports?}]}`. Parsing is strict: unknown fields, other versions, port 0, a malformed digest, and patterns the canonicaliser refuses (I6) are all errors.
- **Semantics:** a destination is reachable only if the broker's policy allows it **and** some overlay entry matches it. An empty `allow` reaches nothing.
- **Mechanism:** one `forbid` on `net.resolve` and `net.connect`, `unless` a host/port alternative matches, annotated `external_restriction`. A forbid overrides any permit, so the overlay can only narrow. `Engine::with_forbids` accepts nothing but forbids.
- **Fail closed:** a file that exists but does not parse refuses every session (`launch.refused`).
- **Record:** each session's `grants` on `session.start` name the overlay's issuer and id, the destination count, the file digest and `source_digest`. `broker capabilities` reports `restrictions_digest`.

## Not done (owner and review gated)

- AegisQ exporting its effective policy to this format.
- Data-class-aware rules: the overlay is per host. A class-dependent rule would need class facts the broker does not have.
- Signing the overlay.

## Tests

- `policy::restrictions::tests::{an_overlay_only_narrows, an_overlay_never_grants, an_empty_overlay_denies_everything, overlays_are_parsed_strictly, the_digest_names_the_bytes}`.
- End to end, `m5_restrictions`: narrowing in a real session; the overlay is unreadable and unwritable from inside; a broken overlay refuses the launch.

## Build log

- 2026-12-14: built (`code/crates/policy/src/restrictions.rs`, `code/crates/brokerd/src/restrictions.rs`).
- 2026-12-20: the overlay is now read once at admission and bound into the effective-policy identity, and a change between admission and launch refuses the launch ([[ADR-055 Effective-Policy Identity in the Execution Contract]]). New fuzz target `restrictions`.
- 2026-12-20: v1 unchanged. A versioned successor, `broker.restrictions/v2`, adds workload-persistent restrictions (including an isolation floor), task-carried restrictions and digest approval ([[ADR-058 Restrictive Policy Composition]]). Request-specific data obligations travel with the request instead and are refused until they can be verified.
- 2026-12-20: "Not done" item C-1 is closed for hosts that set `[restrictions] required = true`: a missing overlay then refuses every session ([[ADR-058 Restrictive Policy Composition]]). Test: `m5_composition::a_required_overlay_that_is_missing_refuses_every_session`.
