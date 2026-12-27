# Sandbox master roadmap (Noetform Boundary)

The status of each phase of the Noetform Boundary roadmap, with where its evidence lives. Status as of 2026-12-26.

- **"Built"** means the ADR is `built`: implemented, tested, and passing CI.
- **"Proposal"** means implemented and merged, but still waiting on a review or decision outside Sandbox (named in the row).

**Nothing here is a release or an acceptance verdict.**
- Release gates are in the vault's *M4 Release-Gate Evidence Matrix*.
- Alpha 001 acceptance belongs to IntelligenceOS and Noetform Assurance.

## Phases

| Phase | What | Decision | Status | Where |
|---|---|---|---|---|
| 0 | Close existing acceptance requirements; M4 gate matrix | — | done (evidence matrix) | vault *M4 Release-Gate Evidence Matrix*, [reviewer/alpha-001.md](reviewer/alpha-001.md) |
| 1 | Execution-contract hardening, effective-policy identity | ADR-050, ADR-055 | built | [contracts/execution-v1](contracts/execution-v1/README.md) |
| 2 | Aggregate resource enforcement (Linux cgroup v2) | ADR-056 | built (merged, PR 3) | execution-v1 README, "Aggregate limits" |
| 3 | Delegated authority | ADR-057 | built (merged, PR 4) | execution-v1 README, "Delegated capabilities" |
| 4 | AegisQ restrictive composition | ADR-058 | proposal (merged, PR 5); joint review still pending | [contracts/restrictions-v2](contracts/restrictions-v2/) |
| 5 | NeuralSurgeon and CodeProof, execution evidence | ADR-059, ADR-060 | built (merged, PR 6) | execution-v1 README, "Execution evidence" |
| 6 | IntelligenceOS console | ADR-061 | built (merged, PR 7) | [contracts/console-v1](contracts/console-v1/) |
| 7 | Hard isolation tiers | ADR-062 | built (merged, PR 8); no hard-tier backend shipped | vault *Isolation Tier Measurements* |
| 8 | Chronos reliability laboratory | ADR-063 | built (merged, PR 9) | vault *Chronos Lifecycle Model*, `tests/conformance/chronos/` |
| 9 | Evidence and continuous assurance | ADR-064 | built (merged, PR 10); signing waits for G-CRYPTO | [contracts/receipt-v1](contracts/receipt-v1/README.md), [eval/campaigns](../eval/campaigns/README.md) |
| 10 | Constellation research: accelerators | ADR-065 | built (merged, PR 11); NVIDIA measurements not run | [eval/accelerators](../eval/accelerators/README.md), [PLATFORM_GUARANTEES.md](PLATFORM_GUARANTEES.md) |
| 11 | Enterprise governance: managed rules for sessions and approvals | ADR-066 | built (merged, PR 13); signed governance waits for G-CRYPTO, multi-party approval for a remote mode | [policy-reference.md](policy-reference.md), "Managed governance" |
| 12 | Verifiable audit: Merkle proofs over the audit log | ADR-067 | built (merged, PR 14); heads and proofs unsigned until G-CRYPTO | [contracts/receipt-v1](contracts/receipt-v1/README.md), "Merkle proofs" |
| 13 | Attempt fencing for scheduled workloads | ADR-068, ADR-069 | built (merged, PR 15; shared Linux placeholders, PR 16); opt-in per request, per host | [contracts/execution-v1](contracts/execution-v1/README.md), "Attempt fencing" |
| 14 | Crash-safe filesystem and session recovery | ADR-070 | built (merged, PR 17) | ADR-070 "Residual windows"; `launcher::placeholders` |
| 15 | Cross-host fencing: expiring leases the host enforces; per-host exclusion kept apart from the scheduler's cluster-wide authority | ADR-071 | built (merged, PR 18); ComputeMesh and Chronos sides are draft PRs awaiting their owners | [contracts/execution-v1](contracts/execution-v1/README.md) "Leases across hosts" |
| 16 | Cross-authority policy conformance (Sandbox side): deny precedence across layers; synthetic fixtures for deny precedence and unavailable authorities | ADR-072 | proposal (merged, PR 19); AegisQ, IntelligenceOS and CodeProof review not yet done; transformation enforcement stays gated | [contracts/restrictions-v2](contracts/restrictions-v2/README.md) §2, §8 |
| 17 | Continuous adversarial assurance, the part needing no new compute: fuzzing hours attributed per commit and fingerprint; Chronos lease counterexamples mapped to host regressions | ADR-073 | built (merged, PR 20); no target has 24 h on today's code, because most phases changed code that the targets reach; a campaign on 34 targets runs since 2026-12-23, and its hours will count for the three whose code is unchanged; CodeProof regression evidence not started | [eval/campaigns](../eval/campaigns/README.md) "Which hours count" |
| 18 | Hard isolation, research prototype: gVisor as a launcher backend behind an off-by-default build feature, and Firecracker as a stand-alone program, both on `broker.exec/v1`; one tier per build, no fallback | ADR-074 | built as a prototype (merged, PR 21); accepted by the owner (2026-12-23); external review pending; **neither tier ships**; no claim of multi-tenant isolation | `eval/isolation/`; `isolation-bench` job `tiers` |
| 18b | The microvm tier as a backend: Firecracker under its jailer, behind brokerd, on a copied workspace that `broker.exec/v1` names; crash cleanup, session limits, no stand-in when KVM is missing. gVisor stays an experimental alternative for CPU-bound workloads | ADR-075 | built as a prototype (merged, PR 23); accepted by the owner (2026-12-23); external review pending; **not in any release** |
| 19 | Tenants on one host: the host's policy lists them and what each may name; a request outside its tenant is refused, and no session sees another tenant's directory. One user and one kernel, so not a boundary for hostile code | ADR-085 | built (merged, PR 29) | `m19_tenants`; [execution-v1](contracts/execution-v1/README.md) |
| 20 | Fleet governance and revocation: one root-owned file on every host names what the organisation has revoked; running sessions it names end and new ones are refused; an older edition of it or of the governance file is refused. Trust comes from file ownership, not from signatures. Approval by several people is not built, by the owner's decision (2026-12-25) | ADR-086 | built (merged, PR 30) | `m20_fleet`; [revocations-v1](contracts/revocations-v1/README.md) |
| 21 | Execution evidence, the part that needs no signature: a witness on another machine follows the audit logs of enrolled hosts, accepts only growth and remembers a contradiction; a receipt can be checked against what it saw. Nothing is signed (G-CRYPTO) | ADR-087 | built (merged, PR 31) | `m21_witness` |
| 22 | Accelerators, research only: no session gets one, and on macOS no driver of the host is asked. What a design would have to show first is written down | ADR-089 | built (merged, PR 37); nothing tried on a discrete GPU | `m22_accelerators`; [eval/accelerators](../eval/accelerators/README.md) |
| 23 | Release qualification, the part that is not the owner's or an outside party's: gates judged at one commit, a checked probe row for each surface added since ADR-050, evidence and risks brought up to date | ADR-090 | built (merged, PR 38); **nothing is qualified for release** | `tests/conformance/probes.toml`; `eval/release/`; vault *M4 Release-Gate Evidence Matrix* |

## Roadmap deliverables

| Deliverable | Where |
|---|---|
| Master roadmap | this file |
| Boundary architecture | [NOETFORM_BOUNDARY_ARCHITECTURE.md](NOETFORM_BOUNDARY_ARCHITECTURE.md) |
| Current M4 release-gate evidence matrix | vault: *M4 Release-Gate Evidence Matrix* |
| Alpha 001 reviewer execution package | [reviewer/alpha-001.md](reviewer/alpha-001.md), `scripts/reviewer-evidence.sh` |
| Versioned execution-security contract | [contracts/execution-v1](contracts/execution-v1/README.md) |
| Linux aggregate resource-enforcement design and tests | ADR-056; `m5_aggregate` |
| Delegated-authority specification | ADR-057; `m5_delegation` |
| AegisQ policy-composition contract | [contracts/restrictions-v2](contracts/restrictions-v2/), ADR-058 (proposal) |
| NeuralSurgeon and CodeProof integration evidence | ADR-059, ADR-060; `m5_neuralsurgeon`, `m5_training` |
| Chronos lifecycle model and regression fixtures | ADR-063; `m8_lifecycle`, `tests/conformance/chronos/` |
| Hard-isolation feasibility report | ADR-062; vault *Isolation Tier Measurements* |
| Signed-evidence design and review packet | ADR-064, [contracts/receipt-v1](contracts/receipt-v1/README.md), vault *External Security Review Package*. Design only: signing waits for G-CRYPTO. |
| Supported-platform and security-guarantee matrix | [PLATFORM_GUARANTEES.md](PLATFORM_GUARANTEES.md) |
| Managed governance and approval rules | ADR-066; `m11_governance` |
| Merkle tree heads, inclusion and consistency proofs | ADR-067; `m12_proofs` |
| Attempt fencing (the lifecycle model's H1 and H3) | ADR-068; `m13_fencing` |

## Proposed next phases (owner directive, 2026-12-21)

These are proposals. None is approved for release, and each states what it depends on.

| Phase | Milestone | Priority | Depends on |
|---|---|---|---|
| 15 | Distributed workload fencing: a versioned contract that keeps per-host exclusion separate from cluster-wide authority. External effects must check fences themselves. | P0 | Joint design with ComputeMesh and Chronos |
| 16 | Cross-authority policy conformance: synthetic fixtures for deny precedence, obligations and unavailable authorities. Real transformation enforcement stays gated. | P0 | AegisQ, IntelligenceOS and CodeProof joint review |
| 17 | Continuous adversarial assurance: 24 h fuzzing, Chronos counterexamples, and CodeProof regression evidence. | P0 | Owner-authorized isolated compute |
| 18 | Hard isolation backend: a research prototype comparing an established microVM with gVisor, behind `broker.exec/v1`, with no silent downgrade. | P0 | Linux KVM hosts |
| 21 | Signing the execution evidence. The part that needs no signature is built (above); [ADR-087](../../95-decisions/ADR-087%20A%20Witness%20Knows%20Whose%20Log%20It%20Is.md) says what a signature would have to cover. | P1 | G-CRYPTO |
| 22 | Accelerator isolation (research only). What needs no hardware is done: [ADR-089](../../95-decisions/ADR-089%20Accelerators%20Stay%20Out%20of%20Reach.md) says what is ruled out and what a design would have to show. No session gets a device. | P2 | A host with a discrete GPU; physical validation; independent review |
| 23 | Enterprise release qualification. What can be prepared is prepared ([ADR-090](../../95-decisions/ADR-090%20One%20Commit%20for%20a%20Release%20Candidate.md)). The rest: a candidate commit, 24 h of fuzzing per target on it, the external review, boundary-escape tests, signing. | P1 | The owner, a security firm, a model budget, Apple credentials |

## What remains open

These items are owned by others or need the owner's decision. None is done here:
- **G-CRYPTO:** the signature scheme, key custody and trust anchors for evidence, receipts and checkpoints.
- **The external security review (M4 E7).** Not engaged.
- **Model-driven evaluations** (E4, E5, E6). These need a paid budget.
- **Release signing and notarisation (E9).** These need the owner's credentials and approval.
- **A hard isolation tier backend** (microVM or gVisor). Prototyped (ADR-074); not shipped. The owner decides whether either goes on, and an external review comes first.
- **Accelerator access for sessions.** None today. Any design would need physical validation on the owner's hardware and an independent review first.
- **Multi-party approval and signed fleet governance.** Approvals come from the host user only; governance and the fleet's revocation list are trusted by file ownership. Both need authenticated remote principals and G-CRYPTO.
- **A candidate commit.** The long runs only count once the code stops changing.
- **Sustained fuzzing to at least 24 h** on all 38 targets, on that commit.
