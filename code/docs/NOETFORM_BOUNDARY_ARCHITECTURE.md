# Noetform Boundary architecture

How Sandbox (`broker` and `brokerd`) sits between workloads and everything else, and the versioned contracts that other systems use to reach it. This page maps how the pieces fit. Formats are in [`contracts/`](contracts/). Platform guarantees are in [PLATFORM_GUARANTEES.md](PLATFORM_GUARANTEES.md). Status is in [SANDBOX_MASTER_ROADMAP.md](SANDBOX_MASTER_ROADMAP.md).

## The boundary

```
  scheduler / console / agent CLI                   owners' systems
  (ComputeMesh, CodeProof, IntelligenceOS)          (AegisQ, Noetform Assurance)
        │ broker exec / run / events / evidence             │ restriction overlays,
        ▼                                                   ▼ data-policy decisions
  ┌──────────────────────── host (trusted) ────────────────────────────┐
  │ brokerd: admission (Cedar + contract checks) · credential minting  │
  │          egress proxy (DNS, TLS, L7 adapters) · audit log (I9)     │
  │          capabilities (tiers, limits, accelerators: none)          │
  │   ┌──────────── session (untrusted) ─────────────┐                 │
  │   │ workload: no secrets (I1), no route but the  │ ──► broker      │
  │   │ broker, no accelerator, writable workspace   │     proxy only  │
  │   └──────────────────────────────────────────────┘                 │
  └────────────────────────────────────────────────────────────────────┘
        │ minted, short-lived credentials, per request
        ▼
  upstreams (GitHub, S3, registries, MCP servers in their own sessions)
```

**What is trusted.**
- **Trusted:** the host user's account, `brokerd`, its configuration (I5), and the OS sandbox primitives (Seatbelt; bubblewrap, seccomp and Landlock).
- **Untrusted:** everything inside a session, and everything it reads.

**What the broker does not judge.** It narrows authority to the task and records its use. It does not judge intent: an injected workload can still misuse what it was granted ([threat-model.md](threat-model.md)).

## Contracts

| Contract | Version | Who uses it | Doc |
|---|---|---|---|
| Execution | `broker.exec/v1` with features `effective_policy/v1`, `capability/v1`, `restrictions/v2`, `data_policy/v1`, `exec_evidence/v1`, `console/v1`, `exec_receipt/v1`, `accelerators/v1`, `governance/v1`, `audit_proofs/v1`, `fencing/v1`, `fleet_revocations/v1` | ComputeMesh, CodeProof, NeuralSurgeon workloads | [execution-v1](contracts/execution-v1/README.md) |
| Capabilities | `broker capabilities --json` | every scheduler, before it submits | execution-v1 |
| Restrictions | `broker.restrictions/v2` (proposal) | AegisQ issues; the broker only narrows | [restrictions-v2](contracts/restrictions-v2/) |
| Governance | `broker.governance/v1` (proposal, ADR-066) | The organisation's device management installs it root-owned; it only narrows sessions and approval rules | [policy-reference.md](policy-reference.md), "Managed governance" |
| Fleet revocation | `broker.revocations/v1` (ADR-086) | The organisation's device management installs it root-owned; it ends and refuses what it names | [revocations-v1](contracts/revocations-v1/README.md) |
| Delegation | `broker.capability/v1` | hosts delegate bounded authority | ADR-057 |
| Console | `broker.events/v1`, approvals, scoped revocation | IntelligenceOS | [console-v1](contracts/console-v1/) |
| Evidence | `broker.evidence/v1`, `exec-evidence` digest | consoles, verifiers | execution-v1 |
| Receipts and checkpoints | `broker.receipt/v1`, `broker.checkpoint/v1`; Merkle `broker.tree-head/v1`, `broker.inclusion/v1`, `broker.consistency/v1` (ADR-067); all unauthenticated | verifiers, witnesses | [receipt-v1](contracts/receipt-v1/README.md) |
| Witness | `broker.witness/v1` (ADR-087); unsigned | A machine the hosts cannot write to; it asks each host for its tree head over a channel its operator chose | [witness-v1](contracts/witness-v1/README.md) |
| Accelerator report | `broker.accelerators/v1` (inventory; exposure `none`) | schedulers placing GPU work elsewhere | execution-v1 |

**Rules every contract follows:**
- **Additions are announced.** Each new field comes with a feature string.
- **Unknown fields are refused**, never ignored.
- **A request only narrows** the host's policy.
- **A tier is never downgraded or upgraded.** A request runs in the tier it names, or it is refused.
- **Digests use `noetform.digest/v1`.** The reference encoder is in `contracts/restrictions-v2/reference/`, and new domains are added without redefining old ones.

## Request lifecycle

1. **Plan (optional).** `broker exec --plan` reports the effective-policy identity without running anything.
2. **Admit.** The broker validates the contract, checks the policy digest, tier, limits, restrictions, data policy and capability, and evaluates Cedar. Anything unparseable or unmatched is refused.
3. **Launch.** It starts the sandbox with every required layer, or it does not launch at all (I2). The `session.start` row is chained, and carries the request ids and any challenge.
4. **Run.** Egress goes through the broker, which authorizes each request, mints a credential just before forwarding, and records the decision.
5. **Stop.** Teardown ends every process of the session. A revocation on record decides the result (ADR-063). The `session.stop` row binds the evidence digest.
6. **Prove (optional).** A receipt binds the result to the chained rows. A witness checkpoint anchors the log off the host (ADR-064); a witnessed tree head lets a verifier check the receipt without the log (ADR-067).

## Who owns what outside Sandbox

| Area | Owner | Sandbox's part |
|---|---|---|
| Signing scheme, key custody, trust anchors (G-CRYPTO) | AegisQ and the owners | an authentication slot, deferred |
| Restriction and data-policy semantics | AegisQ | enforce and refuse; never weaken |
| Acceptance, reviewer pins, release verdicts | IntelligenceOS, Noetform Assurance | supply evidence only |
| Lifecycle model | Chronos (ADR-0055, proposed) | replay its predictions as tests |
| Sustained compute (fuzzing, conformance) | ComputeMesh, on the owner's machines | campaign scripts; records, not verdicts |
| Multi-GPU runtime research | Constellation | a shared PCI identity vocabulary; sessions get no device |
