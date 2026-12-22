---
title: "ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation"
aliases: ["ADR-062", "exact isolation tiers", "no tier downgrade", "Phase 7 isolation tiers"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, invariant/i2, invariant/i8, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-22
summary: "A request runs in exactly the isolation tier it names or is refused `isolation_unavailable`: no downgrade, no upgrade, never `native`. The tier comes from the host's backend (`SandboxBackend::tier`, no default), which drives capabilities, admission and `exec.plan` alike; an OS without a reviewed backend (Windows) offers no tier and runs nothing. gVisor and Firecracker were measured on CPU workloads (near-native throughput; startup about 50 ms and about 1 s on CI) but no container or microVM backend ships: each needs its own ADR and the conformance probes first."
related: ["[[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]", "[[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-058 Restrictive Policy Composition]]", "[[Two-Tier Isolation Design]]", "[[Isolation Tier Measurements]]", "[[gVisor]]", "[[Firecracker]]", "[[Container Runtimes and Escape History]]", "[[I2 Fail-Closed Launch]]", "[[I8 No Flag Disables Isolation]]", "[[Sandbox Launcher]]", "[[MOC Decisions]]", "[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]"]
sources: []
superseded_by:
---

# ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation

> A request runs in exactly the isolation tier it names or is refused; the host's backend decides which tier that is; gVisor and Firecracker are measured but not shipped.

## Status

proposal (2026-12-20). Moves to built when CI on PR 8 is green.

## Context

Phase 7 of the Noetform Boundary roadmap asks for several things:
- an investigation of hardened containers and microVMs;
- a comparison of startup, memory, throughput, compatibility and security;
- starting with CPU workloads;
- stronger isolation treated "as an explicit required capability, never an optional optimization";
- no silent downgrade of execution tiers;
- Windows staying fail-closed until a separately reviewed backend exists.

The execution contract ([[ADR-050 Execution Contract for Schedulers]]) already reserves `container` and `microvm` and refuses them, and the `min_isolation` floor ([[ADR-058 Restrictive Policy Composition]]) already lets a stronger tier satisfy a weaker floor. Two gaps remained:

1. **Admission did not ask the backend.** `exec::admit` compared the requested tier with a hard-coded `broker`, and capabilities listed `broker` whenever the backend probe passed. That was right for today's backends, but nothing tied the tier to the backend. A future gVisor backend could have been admitted as `broker`, or a `broker` request could have run on it with evidence naming a tier that did not run.
2. **The hard tiers had not been measured.** [[ADR-002 OS Process Sandbox by Default with VM Hard Tier]], [[gVisor]] and [[Firecracker]] rely on secondary figures (Firecracker ≤125 ms to guest init, gVisor about 50 ms).

## Decision

1. **Tiers are exact.** A request runs in the tier it names, or is refused with `isolation_unavailable` and runs nothing:
   - no fallback to a weaker tier;
   - no silent upgrade to a stronger one, because the result's `effective_policy.isolation` must name the tier that ran;
   - `native` is never run.
   A caller that accepts several tiers states the floor in restrictions (`min_isolation`) and asks for the tier it wants. The `admits_tier` ordering applies to the floor, not to substitution.
2. **The backend names its tier.** `launcher::SandboxBackend::tier()` has no default and returns `Broker`, `Container`, `Microvm` or `None`. `exec::tier_of` maps it to the contract's `Isolation`. Capabilities (`isolation`), admission (`exec::admit_on`) and `exec.plan` all use it, so they cannot disagree.
   - Seatbelt and the Linux backend are `Broker`.
   - The reserved container and VM backends name their tier but report no usable layer, so a host with them offers nothing.
   - `Unsupported` (any OS without a reviewed backend, Windows included) is `None`.
3. **Windows stays fail-closed.** `Unsupported` offers no tier, lists nothing in capabilities and refuses every request. Adding a Windows backend needs its own reviewed ADR.
4. **The investigation result is a measurement, not a backend.** `code/eval/isolation/` and the non-gating `isolation-bench` workflow compare native, broker, gVisor and Firecracker ([[Isolation Tier Measurements]]). No container or microVM backend ships in this change.

### Security comparison (from the record, not measured here)

| Tier | Boundary | What an escape must defeat | Record |
|---|---|---|---|
| broker | Host kernel, reached through namespaces, seccomp and Landlock (Linux) or Seatbelt (macOS); no network interface or loopback-only egress | One kernel's attack surface, narrowed by the filter | Kernel and Seatbelt bugs are the dominant class ([[Two-Tier Isolation Design]], [[Container Runtimes and Escape History]]) |
| container (gVisor) | A user-space kernel (Sentry), with its own seccomp filter that forbids host `connect(2)` | The Sentry, then the narrow host syscall set | No 2023–2026 Sentry escape CVE was found in the record ([[gVisor]]) |
| microvm (Firecracker) | A separate guest kernel behind KVM and a small Rust VMM, jailed | The guest kernel, then the VMM, then KVM | 2026 jailer and virtio-PCI CVEs; pin the version and prefer MMIO ([[Firecracker]]) |

None of these stops an injected agent from misusing authority it legitimately holds ([[Threat Model Non-Goals]]). A stronger tier narrows what an escape reaches; it does not narrow what the broker grants. Nothing here supports a claim of strong multi-tenant or GPU isolation.

### Next step (proposal, not built)

- **Container tier:** a gVisor backend, CPU workloads first.
  - An OCI bundle with `--network=none`, a read-only root, and only the workspace and output directories bound.
  - Systrap; ptrace is rejected. On Linux 7.0 the per-run cost is about 50 ms and about 40 MiB.
  - Egress, once wanted, goes through a Unix socket to the broker, never through a NIC.
  - It ships only after the [[Conformance Probe Matrix]] passes inside it, with its own ADR.
- **Microvm tier:** a Firecracker backend under the jailer, with these requirements:
  - only vsock for egress and a `/dev/kvm` probe;
  - the version pin from [[Firecracker]];
  - a minimal guest kernel and a snapshot-restore path, since a cold boot of a general-purpose guest costs about 1 s on nested-virtualization CI.
  - It ships only after the same probes pass, with its own ADR.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Let a stronger tier satisfy any weaker request (run `broker` requests in gVisor when available) | That is an upgrade the evidence would misreport, and it makes the tier a scheduling hint rather than a requirement. A caller that wants this sets a `min_isolation` floor and asks for the stronger tier explicitly. |
| Fall back to `broker` when the requested hard tier cannot start | A silent downgrade, which the roadmap forbids. It also contradicts [[I2 Fail-Closed Launch]]. |
| Ship a gVisor or Firecracker backend in this phase | The phase asks for an investigation first. A backend needs the probe matrix, egress design and teardown semantics of its own, and each runtime has sharp edges recorded in its note. |
| A default `tier()` returning `Broker` | A new backend would silently claim the broker tier. Requiring an explicit answer prevents that. |

## Consequences

- Capabilities, admission and planning cannot disagree about the tier, and a new backend cannot be admitted under another tier's name.
- No behaviour change on macOS or Linux today: both backends are `Broker`, as admission assumed before.
- A Windows build, if one existed, would advertise no tier and refuse every request. The workspace does not build on Windows today.
- Hard-tier numbers now come from CI, not from secondary sources. They are runner-dependent planning figures.

## Invariants affected

- Upholds [[I2 Fail-Closed Launch]]: an unavailable tier refuses and runs nothing; there is no fallback.
- Upholds [[I8 No Flag Disables Isolation]]: no request field selects `native`.
- No invariant is weakened.

## Relationships

- decided-by:: Noetform Boundary roadmap Phase 7
- supersedes::
- motivated-by:: [[ADR-050 Execution Contract for Schedulers]], [[ADR-058 Restrictive Policy Composition]], [[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]

## Build log

- 2026-12-20: created and built on branch `phase7-isolation-tiers` (draft PR 8).
  - Code: `launcher::Tier` and `SandboxBackend::tier`; `exec::tier_of`, `exec::admit_on` and `exec::plan(.., tier)`; the session admits on its backend's tier.
  - Tests: `exec::tests::a_request_runs_only_in_the_tier_it_names`, `exec::tests::an_unsupported_host_offers_no_tier`, and `m5_exec` (now also refuses `container` end to end).
  - Measurements: `code/eval/isolation/` and `.github/workflows/isolation-bench.yml`, results in [[Isolation Tier Measurements]].
- 2026-12-20: CI green on every job of PR 8 at `ee6ab8b` (ubuntu-22.04, 24.04, macOS 15, 26, isolation-bench, musl, latency, fuzz-smoke); status set to built.
- 2026-12-22: Phase 18 prototypes both tiers behind the contract ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]). It also corrects the security table above: two gVisor advisories from 2026 are now known (CVE-2026-96812 and CVE-2026-95702), so "no 2023–2026 Sentry escape CVE was found" no longer holds.
- 2026-12-20: Phase 10 follows on accelerators: every tier reports exposure `none`; see [[ADR-065 Accelerator Reporting Without Device Exposure]].
