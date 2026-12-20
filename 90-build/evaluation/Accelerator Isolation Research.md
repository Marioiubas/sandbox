---
title: "Accelerator Isolation Research"
aliases: ["Constellation research", "GPU isolation research", "Phase 10 measurements"]
type: eval
section: build
tags: [sandbox/build, eval, topic/evaluation, topic/accelerators]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "Phase 10 research record. What each tier gives a session of the host's accelerators: nothing, measured on an Apple M4 (Metal finds the GPU on the host, none in a session) and asserted on Linux CI (no accelerator node in the session's /dev). The NVIDIA protocol for allocation visibility, residual memory, cleanup and reset is written but not run, because there is no hardware here. Open: any design that gives a session a device needs physical validation and independent review first."
related: ["[[ADR-065 Accelerator Reporting Without Device Exposure]]", "[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[Isolation Tier Measurements]]", "[[M4 Release-Gate Evidence Matrix]]", "[[Threat Model Non-Goals]]", "[[MOC Build]]"]
sources: []
---

# Accelerator Isolation Research

> Sessions get no accelerator, and that is measured. Device sharing is not designed. Its measurement protocol exists but has not been run.

## Questions (roadmap Phase 10)

1. What does a host report about its accelerators, and in what vocabulary?
2. Can a session reach a GPU today, whatever the `gpus` limit says?
3. On a device that is shared, what can one process learn about, or inherit from, another? This covers allocation, memory separation, reset and cleanup.

## Findings

| # | Finding | Evidence | Status |
|---|---|---|---|
| 1 | `broker capabilities` reports the inventory and `exposure: none` per tier, using PCI identity fields that match Constellation's observed manifests | `m10_accelerators::capabilities_report_no_exposure_for_any_tier` | measured (macOS 26 locally; macOS 15/26 and Ubuntu 22.04/24.04 on CI) |
| 2 | macOS: Metal finds no device in a session. On the host it finds the Apple M4 GPU and allocates 64 MiB. The Seatbelt profile is deny-default with no `iokit-open` | `m10_accelerators::a_session_finds_no_gpu`, Apple M4, macOS 26.5.2; also passes on hosted macOS 15/26 runners | measured |
| 3 | Linux: the session's `/dev` is bubblewrap's minimal one, with no `nvidia*`, `kfd`, `dri` or `accel` | `m10_accelerators::a_session_has_no_accelerator_device_nodes` | passed on Ubuntu 22.04/24.04 CI (no GPU on hosted runners, so this shows the mechanism, not GPU-host behaviour) |
| 4 | Linux: `/sys` is bound read-only, so a session can read host PCI IDs | `launcher` bwrap arguments (`--ro-bind / /`) | residual, documented |
| 5 | Allocation visibility, residual memory, cleanup and reset on a discrete GPU | `code/eval/accelerators/nvidia_probe.py` | **not run**: no NVIDIA host available |

## What would be needed before a session gets a device

None of this is designed or decided. It is listed so that the gap is explicit:
- **Physical validation on the owner's hardware.** At minimum: the NVIDIA probe across sizes and repetitions; MIG versus whole-device behaviour; and what one tenant can observe of another (the process list, memory usage).
- **A defined cleanup and reset procedure** between workloads, with evidence that it removes residual data. A probe run with zero residual bytes is not that evidence.
- **An independent review** of the design and the measurements.
- **An ADR** that names what is isolated and what is not.

Until all of these exist, Sandbox does not claim secure GPU sharing, device isolation, confidential execution or cross-device memory isolation.

## Build log

- 2026-12-20: created (Phase 10). Findings 1–2 were measured locally, 3 runs on CI, 4 is documented, and 5 is not run.
- 2026-12-20: CI run 50638470250 (PR 11) passed. Findings 1–3 pass on all four CI platforms.
