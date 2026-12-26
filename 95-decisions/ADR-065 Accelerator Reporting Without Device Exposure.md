---
title: "ADR-065 Accelerator Reporting Without Device Exposure"
aliases: ["ADR-065", "Phase 10 accelerators", "Constellation research", "broker.accelerators/v1", "accelerators/v1"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, topic/accelerators, invariant/i2, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-26
summary: "Roadmap Phase 10 (Constellation research). broker capabilities reports a broker.accelerators/v1 block (feature accelerators/v1): the host's GPUs and accelerators, read on the host with PCI identity fields that match Constellation's observed-manifest vocabulary, and per tier an exposure that is always 'none'. No tier gives a session a device, and requests with gpus > 0 stay refused. This was measured, not assumed. On an Apple M4, Metal finds the GPU on the host and none in a session, because Seatbelt never allows iokit-open. On Linux the session's /dev has no accelerator node. An NVIDIA measurement protocol (allocation visibility, residual memory, cleanup after SIGKILL, reset reporting) is written but not run: no such hardware is available here. No GPU sharing, device isolation or confidential execution is claimed."
related: ["[[ADR-089 Accelerators Stay Out of Reach]]", "[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]", "[[Accelerator Isolation Research]]", "[[Isolation Tier Measurements]]", "[[I2 Fail-Closed Launch]]", "[[Threat Model Non-Goals]]", "[[M4 Release-Gate Evidence Matrix]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
---

# ADR-065 Accelerator Reporting Without Device Exposure

> A host says which accelerators it has and that no tier exposes any of them. Sessions get no device. That is measured on each OS, and nothing about GPU isolation is claimed.

## Status

proposal (2026-12-20). CI passes on all four platforms (PR 11). Like ADR-063 and ADR-064, this becomes `built` when its draft PR is merged.

## Context

Roadmap Phase 10 asks for three things:
1. Investigate accelerator capability reporting and approved device isolation.
2. Measure allocation, memory separation, reset behaviour and cleanup.
3. Claim no secure GPU sharing, confidential execution or cross-device memory isolation without physical validation and an independent review.

What existed before this ADR:
- `limits.gpus > 0` was refused (`Enforcement::Unsupported`).
- `broker capabilities` printed one line, "gpu not isolated".
- Nobody had checked whether a session could reach the GPU anyway.

That last gap matters most. A process sandbox that let a workload open the GPU would expose a shared device and its driver, whatever the `gpus` limit says.

Constellation (`Marioiubas/constellation-phase0`, source frozen) identifies adapters by PCI vendor, device and address, with strict canonical forms. Reusing that vocabulary lets the two projects describe the same hardware the same way without coupling their code.

## Decision

1. **Report, never grant.** `Capabilities.accelerators` is a `broker.accelerators/v1` block, announced by the feature `accelerators/v1`. It holds:
   - `inventory`: vendor and device IDs as 4 lowercase hex digits, PCI address `dddd:bb:dd.f`, kind, and `unified_memory`;
   - `host_nodes`: `/dev/nvidia*`, `/dev/kfd`, `/dev/dri/*` and `/dev/accel/*`;
   - `exposure`: one entry per tier this host runs.

   `Exposure` has a single value, `none`, so a report claiming anything else does not parse. The inventory decides nothing. Requests with `gpus > 0` stay refused, and nothing about requests changes.
2. **Inventory is read on the host:**
   - Linux: `/sys/bus/pci/devices` classes 0x03 and 0x12, through strict parsers;
   - Apple silicon: one integrated, unified-memory GPU;
   - Intel Macs and Windows: none.
3. **Measure what sessions get:**
   - macOS: a Metal probe in a session must find no device;
   - Linux: the session's `/dev` must hold no accelerator node.

   Both are in `m10_accelerators`, which runs on CI for both OSes.
4. **A protocol for real devices.** `eval/accelerators/nvidia_probe.py` covers allocation visibility, residual memory between processes, cleanup after SIGKILL and reset reporting. It never resets anything. It runs only on the owner's hardware, and its records are evidence, not verdicts.

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Pass `/dev/nvidia*` or `/dev/dri` into the bwrap session when `gpus > 0` | It would expose a shared device and its driver, with no validated memory separation or reset. That is exactly the claim Phase 10 forbids without physical validation and review. |
| Allow `iokit-open` for the AGX user client on macOS | Same reason. Apple's GPU is shared and has unified memory with the host. |
| Report only a boolean `gpu: false` | It loses the inventory a scheduler needs to place GPU work on another tier or host. |
| Make exposure a free-form string | A future build or a forged report could claim `isolated` or `shared`. A one-value enum makes any such claim a parse error. |
| Run the NVIDIA probe on a rented cloud GPU | Paid resources need the owner's authorization. |

## Consequences

- **Schedulers can see** that a host has GPUs and that this broker will not give them to a session.
- **A new field on `Capabilities`.** Strict parsers on an older execspec refuse the unknown `accelerators` field, as with every earlier addition. The feature string announces it.
- **Linux sessions can still read `/sys`.** That includes the host's PCI IDs: metadata, not access. Recorded as a residual risk.
- **New parsers mean a new fuzz target:** `accelerators`. It ran 10.7M runs clean in 60 s locally.
- **`execspec::features` moved into its own file** to keep `lib.rs` under 500 lines. `features::ALL` is the advertised list.

## Invariants affected

- **I2 is upheld.** No layer is relaxed: no device node and no IOKit access is added.
- No invariant is weakened.

## Relationships

- decided-by:: Noetform Boundary roadmap Phase 10
- motivated-by:: [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]

## Build log

- 2026-12-20: created and implemented.
  - **Code:** `execspec::accelerators` (with tests), `brokerd::accelerators`, the `Capabilities.accelerators` field, `features::ACCELERATORS` and `features::ALL`, and the `broker capabilities` output.
  - **Tests:**
    - `execspec::accelerators::tests::*` (6, including 2 property tests);
    - `brokerd::accelerators::tests::the_host_report_is_well_formed_and_exposes_nothing`;
    - `m10_accelerators::capabilities_report_no_exposure_for_any_tier`;
    - `m10_accelerators::a_session_finds_no_gpu` (macOS);
    - `m10_accelerators::a_session_has_no_accelerator_device_nodes` (Linux, CI);
    - fuzz target `accelerators`.
  - **Measured on an Apple M4 with macOS 26.5.2:** on the host, Metal finds the GPU and allocates 64 MiB. In a session, no device.
  - **Docs:** `code/eval/accelerators/README.md`, the execution-v1 README section "Accelerators", `code/docs/PLATFORM_GUARANTEES.md`, `code/docs/SANDBOX_MASTER_ROADMAP.md` and `code/docs/NOETFORM_BOUNDARY_ARCHITECTURE.md`.
- 2026-12-20: CI run 50638470250 (PR 11) passed. `m10_accelerators`: `a_session_finds_no_gpu` passed on macOS 15 and 26; `a_session_has_no_accelerator_device_nodes` passed on Ubuntu 22.04 and 24.04; `capabilities_report_no_exposure_for_any_tier` passed on all four. The hosted runners have no discrete GPU, so the Linux result shows the mechanism, not behaviour on a GPU host.
- 2026-12-20: merged into main (PRs #5–#11 merged in stack order at the owner's request); status set to built.
- 2026-12-26: Phase 22 ([[ADR-089 Accelerators Stay Out of Reach]]) found that the Metal test alone does not show that the GPU driver is closed, and added one that asks the drivers themselves. What this ADR decided is unchanged.
