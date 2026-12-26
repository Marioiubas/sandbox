---
title: "Accelerator Isolation Research"
aliases: ["Constellation research", "GPU isolation research", "Phase 10 measurements"]
type: eval
section: build
tags: [sandbox/build, eval, topic/evaluation, topic/accelerators]
status: proposal
confidence: medium
created: 2026-12-20
updated: 2026-12-26
summary: "Research record of Phases 10 and 22. What each tier gives a session of the host's accelerators: nothing, measured on an Apple M4 (Metal finds the GPU on the host, none in a session) and asserted on Linux CI (no accelerator node in the session's /dev). The NVIDIA protocol for allocation visibility, residual memory, cleanup and reset is written but not run, because there is no hardware here. Phase 22 added the other drivers and services of a Mac (none reachable), leftover GPU memory on an Apple M4 (none found; for local memory no control could show that the method would find it), and what a design would have to show. Open: any design that gives a session a device needs physical validation and independent review first."
related: ["[[ADR-089 Accelerators Stay Out of Reach]]", "[[ADR-065 Accelerator Reporting Without Device Exposure]]", "[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[Isolation Tier Measurements]]", "[[M4 Release-Gate Evidence Matrix]]", "[[Threat Model Non-Goals]]", "[[MOC Build]]"]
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
| 6 | macOS: a session gets no connection to the drivers of the GPU, the Neural Engine, the video encoder and decoder, the JPEG and scaler units; no service that does such work for a caller; no OpenCL device; no hardware encoder. Since Phase 22 the drivers are not even asked | `m22_accelerators::a_session_reaches_no_accelerator_driver_or_service` | measured, Apple M4, macOS 26.5.2 |
| 7 | Finding 2 alone does not show that the GPU driver is closed: Metal finds no device in a session even when the profile opens the driver | deliberate break, 2026-12-26 | measured |
| 8 | Linux: every mount that a session can reach outside `/dev` is `nodev`, so a device node on a disk opens nothing | `m22_accelerators::no_mount_of_a_session_opens_a_device_node` | CI |
| 9 | Leftover GPU memory between two processes, outside any session | `code/eval/accelerators/metal_residue.swift` | measured on one Apple M4, below |

## Leftover GPU memory on an Apple M4 (2026-12-26)

One process fills GPU memory with a marker. Another allocates the same amount and counts the marker before it writes. macOS 26.5.2, three sizes, five runs each. Only counts are kept, never contents. Record: `code/eval/accelerators/results/apple-m4-2026-12-26.jsonl`.

| What | Marker found | Anything but zero found |
|---|---|---|
| Private buffers of 1, 64 and 1,024 MiB, after the first process ended | 0 of 15 runs | 0 of 15 |
| Local memory (32 KiB in each of 4,096 groups), after the first process ended | 0 of 15 | 0 of 15 |
| Local memory while the other process keeps writing (200 reads; 223 to 248 writes, some of them before the reads began) | 0 of 15 | 0 of 15 |
| Control: a buffer in the place of one the same process freed | all of it, every time | |
| Control: the marker read in the dispatch that wrote it | all of it, every time | |
| Control: local memory written, then read by the same process | **0 of 15** | |

**What it says.** For buffers: the method finds what is left within a process, and found nothing between two. For local memory it says little: that reads as zero even to the process that wrote it, so there is no control that finds a leftover, and the zeros between two processes are no evidence of separation. An AI review found this; the first version of this note claimed more. All of it fits what Apple says about LeftoverLocals and chips from the M3 on. **What it does not say:** that the GPU keeps its users apart. Registers, caches, timing, other sizes, crashes and other chips were not looked at.

## What would be needed before a session gets a device

The full list, with how each would be shown, is in [[ADR-089 Accelerators Stay Out of Reach]] (R1 to R9). In short:

- **Physical validation on the owner's hardware.** At minimum: the NVIDIA probe across sizes and repetitions; MIG versus whole-device behaviour; and what one tenant can observe of another (the process list, memory usage).
- **A defined cleanup and reset procedure** between workloads, with evidence that it removes residual data. A probe run with zero residual bytes is not that evidence.
- **An independent review** of the design and the measurements.
- **An ADR** that names what is isolated and what is not.

Until all of these exist, Sandbox does not claim secure GPU sharing, device isolation, confidential execution or cross-device memory isolation.

## Build log

- 2026-12-20: created (Phase 10). Findings 1–2 were measured locally, 3 runs on CI, 4 is documented, and 5 is not run.
- 2026-12-20: CI run 50638470250 (PR 11) passed. Findings 1–3 pass on all four CI platforms.
- 2026-12-26: Phase 22: findings 6 to 9, the measurement on the M4, and the requirements in [[ADR-089 Accelerators Stay Out of Reach]].
