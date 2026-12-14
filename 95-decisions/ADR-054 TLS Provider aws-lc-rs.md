---
title: "ADR-054 TLS Provider aws-lc-rs"
aliases: ["ADR-054", "aws-lc-rs", "TLS crypto provider"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/tls, topic/supply-chain, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-14
updated: 2026-12-14
summary: "The broker's TLS crypto provider moves from ring (deprecated as a rustls provider in 0.23.48) to aws-lc-rs, rustls's recommended provider, with rustls's own default key-exchange groups. Each terminated TLS leg's negotiated version and group is recorded on its own. The change makes no quantum-safe, FIPS or compliance claim, does not enable the FIPS feature, and adds no AegisQ dependency. The build now needs a C compiler (and CMake on some targets)."
related: ["[[TLS Termination and Per-Session CA]]", "[[ADR-004 Selective TLS Termination with Per-Session CA]]", "[[ADR-052 External Restriction Overlay]]", "[[Audit Recorder and Event Schema]]", "[[Risk Register]]", "[[Open Questions and Unverified Claims]]", "[[MOC Decisions]]"]
sources: []
superseded_by: 
---

# ADR-054 TLS Provider aws-lc-rs

> One TLS provider, rustls's default groups, and a per-leg record of what each handshake actually negotiated.

## Status

built (2026-12-14). Owner's decision: adopt on this project's own review schedule, without waiting for AegisQ.

## Context

rustls 0.23.48 deprecated its `ring` provider, which has no post-quantum key exchange. AegisQ uses rustls with aws-lc-rs, and its gateway design proposes the same pairing. That design and its group list still await human cryptographic review (G-CRYPTO), so there is no approved AegisQ policy to align with yet.

## Decision

- **Provider:** `tls::session_ca::provider()` returns `rustls::crypto::aws_lc_rs::default_provider()`. This is the one provider every broker TLS configuration uses: agent-facing leaves, upstream clients and issuer APIs. `rcgen` (session CA and leaf keys) and `tokio-rustls` also move to aws-lc-rs.
- **Groups:** the broker uses rustls's own default list for its version (0.23.49: X25519MLKEM768, SECP384R1, X25519, SECP256R1). The broker pins no group list and presents none as approved by AegisQ or anyone else.
- **Per-leg record:** under selective termination the agent→broker leg and the broker→upstream leg are separate handshakes. Every L7 `request.outcome` row carries `tls: {client: {version, kx_group}, upstream: {version, kx_group}}`, and each leg reports only what it negotiated. A hybrid group protects only the leg that negotiated it. Authentication stays classical (ECDSA leaves from the session CA, and the upstream's own certificates). Connections the broker does not terminate (the L4 path) carry no such field, because the broker sees no handshake there.
- **No claims:** the change is never described as quantum-safe, FIPS or compliant, and aws-lc-rs's `fips` feature is not enabled.
- **No AegisQ coupling:** Sandbox depends on no AegisQ crate. AegisQ can later impose rules such as "require a hybrid group for this destination" through an explicit interface (the restriction overlay, [[ADR-052 External Restriction Overlay]], extended after G-CRYPTO approval), combined restrictively with the broker's own rules.

## Consequences

- **Build:** `aws-lc-sys` compiles AWS-LC from C. It needs a C compiler, and CMake on some targets. Windows would need extra tools, but Windows is not a supported platform.
  - CI installs the C toolchain explicitly in the test matrix.
  - A new `musl-cross` job builds the release's static musl binaries (x86_64 and aarch64, cargo-zigbuild) on every push and checks they are static.
  - `docs/deployment/laptop.md` names the requirement.
- **Two crypto libraries for now:** the non-TLS uses of `ring` stay. These are RS256 signing for GitHub App JWTs, RS256 verification of OIDC tokens, SigV4 HMAC and test digests. None involves key exchange; moving them to aws-lc-rs is a separate, reviewable change.
- **Licences:** `cargo deny` passes with the new dependencies.

## Invariants affected

None weakened. I9 gains a field (the per-leg TLS record). The CA is still never installed in the host trust store.

## Tests

- `tls::session_ca::tests::each_leg_records_its_own_group`:
  - both ends on defaults negotiate X25519MLKEM768;
  - a peer offering only X25519 is recorded as X25519, not as hybrid.
- End to end, `m1_secrets::b6_llm_call_succeeds_with_injected_key`: every outcome row records both legs. The upstream leg is TLS 1.3 with X25519MLKEM768; the agent's leg is whatever its client (curl) negotiated.

## Build log

- 2026-12-14: built (`code/Cargo.toml`, `code/crates/tls/src/session_ca.rs`, `code/crates/brokerd/src/l7_pipeline.rs`, `code/crates/brokerd/src/l7_pipeline/respond.rs`, `.github/workflows/ci.yml`).
