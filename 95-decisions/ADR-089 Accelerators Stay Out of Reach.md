---
title: "ADR-089 Accelerators Stay Out of Reach"
aliases: ["ADR-089", "Phase 22 accelerators", "GPU isolation requirements", "iokit-open-service"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, topic/accelerators, invariant/i2, boundary/tb3]
status: built
confidence: medium
created: 2026-12-26
updated: 2026-12-26
summary: "Roadmap Phase 22, research only. No tier gives a session an accelerator, and none is designed here. Three ways to give one were compared on published evidence: a device node, a forwarding driver such as gVisor's nvproxy, and a whole device passed to a microVM. The first two are ruled out, because the host's GPU driver stays within the workload's reach. The third is the only one worth validating, and this note says what it would have to show first. What was built: on macOS a request for an IOKit connection is refused before a driver of the host is asked, the microVM tier is pinned to no host device, and both are tested. Leftover GPU memory was measured on an Apple M4: none found, which proves nothing about isolation."
related: ["[[ADR-065 Accelerator Reporting Without Device Exposure]]", "[[Accelerator Isolation Research]]", "[[ADR-084 What the Default Denial Does Not Cover on macOS]]", "[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]", "[[ADR-075 Jailed Firecracker on a Copied Workspace]]", "[[Firecracker]]", "[[gVisor]]", "[[Seatbelt]]", "[[I2 Fail-Closed Launch]]", "[[Threat Model Non-Goals]]", "[[Open Questions and Unverified Claims]]", "[[MOC Decisions]]"]
sources: ["https://arxiv.org/abs/2609.16546", "https://gputhor.com/", "https://gpubreach.ca/", "https://gpuhammer.com/", "https://arxiv.org/html/2507.08166v1", "https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/", "https://kb.cert.org/vuls/id/446598", "https://gvisor.dev/docs/user_guide/gpu/", "https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods", "https://github.com/firecracker-microvm/firecracker/blob/main/docs/device-passthrough.md", "https://docs.kernel.org/driver-api/vfio.html", "https://docs.nvidia.com/datacenter/tesla/mig-user-guide/concepts.html", "https://nvd.nist.gov/vuln/detail/CVE-2025-23266", "https://nvd.nist.gov/vuln/detail/CVE-2024-0132"]
superseded_by:
code: ["code/crates/launcher/src/backends/seatbelt/kernel_values.rs", "code/crates/microvm/src/jail.rs", "code/tests/conformance/tests/m22_accelerators.rs", "code/tests/conformance/probes/accel_reach.py", "code/eval/accelerators/metal_residue.swift"]
---

# ADR-089 Accelerators Stay Out of Reach

> No session gets an accelerator. If one ever does, it is a whole device in a virtual machine of its own, after measurements and a review that do not exist yet.

## Status

Built; merged with PR 37 (`6ff86e7`, 2026-12-26) on the owner's word. AI agents wrote it, and an AI agent reviewed it. No person has reviewed it.

## Context

The owner's directive for Phase 22: secure accelerator access is wanted in the end, GPU isolation stays research only, and nothing about it is claimed for production without physical validation and an independent review. [[ADR-065 Accelerator Reporting Without Device Exposure]] settled what is reported. Two questions were left:

1. Is it really nothing that a session reaches? Phase 10 asked Metal on macOS and looked for device nodes in `/dev` on Linux. It did not ask about the Neural Engine, the video units, or services that do such work for a caller.
2. What would a design have to show before a session gets a device?

### What was found here

- **On macOS a refused session still reached the driver.** Asked for a connection of a kind that does not exist, the GPU driver answered a session with its own refusal (`kIOReturnUnsupported`), not with the sandbox's (`kIOReturnNotPermitted`). So `(deny default)` refuses the connection only after the driver's code has run on a number the caller chose. No connection was ever made. It is one more case of [[ADR-084 What the Default Denial Does Not Cover on macOS]]. Naming `iokit-open-service` closes it; `iokit-open` and `iokit*` do not. Measured on macOS 26.5.2.
- **The Metal test was too weak.** With a profile that opens the GPU driver to a session on purpose, `m10_accelerators::a_session_finds_no_gpu` still passed. Metal needs more than the driver, so its answer does not show that the driver is closed.
- **Firecracker can pass a host device since v1.19.0** (2026-12-17), as a developer preview ([documentation](https://github.com/firecracker-microvm/firecracker/blob/main/docs/device-passthrough.md)). The microVM prototype has none because nothing asks for one, no longer because it is impossible.

### What is published

| Fact | Source |
|---|---|
| An unprivileged GPU program can get a root shell on the host by flipping bits in the GPU's memory, with the IOMMU on. The way there is memory-safety faults in the NVIDIA kernel driver. | [GPUBreach](https://gpubreach.ca/), IEEE S&P 2026 |
| The same with ECC on, which NVIDIA recommends as a defence. Shown on an RTX A6000. On the A4000, A4500 and A5000 bits were flipped too, but with ECC off: the cloud provider gave no way to turn it on. | [GPUThor](https://arxiv.org/abs/2609.16546), CCS 2026 |
| Their first attack saw no flips on an A100 with HBM memory. The authors do not call that immunity. | [GPUHammer](https://gpuhammer.com/) |
| On some AMD, Apple, Qualcomm and Imagination GPUs one process could read what another left in local memory. Apple says the M3 and A17 have fixes. NVIDIA says it is not affected. | [Trail of Bits](https://blog.trailofbits.com/2024/01/16/leftoverlocals-listening-to-llm-responses-through-leaked-gpu-local-memory/), [CERT VU#446598](https://kb.cert.org/vuls/id/446598) |
| gVisor's `nvproxy` hands allowed calls on to the host's NVIDIA kernel driver. Its documentation says it is much less effective against faults in that driver and adds no isolation of the hardware. | [gVisor](https://gvisor.dev/docs/user_guide/gpu/) |
| Google advises against sharing a GPU by time between sandboxed pods, because it is not fully isolated between them. | [GKE Sandbox](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods) |
| Two faults in the NVIDIA Container Toolkit, each scored 9.0 by NVIDIA, let a container get out. | [CVE-2025-23266](https://nvd.nist.gov/vuln/detail/CVE-2025-23266), [CVE-2024-0132](https://nvd.nist.gov/vuln/detail/CVE-2024-0132) |
| MIG gives each GPU instance its own memory path and protects memory between them. The four pages read do not say what happens to the memory of an instance that is destroyed. | [NVIDIA](https://docs.nvidia.com/datacenter/tesla/mig-user-guide/concepts.html) |
| Firecracker resets a passed device only if the device can be reset. A reset does not clear firmware or other lasting state, and such a device is to be treated as untrusted. | [Firecracker](https://github.com/firecracker-microvm/firecracker/blob/main/docs/device-passthrough.md) |
| Devices that the IOMMU cannot tell apart form a group, and the group is what is handed over. Without an IOMMU nothing confines what the device writes. | [Linux VFIO](https://docs.kernel.org/driver-api/vfio.html) |

## Decision

1. **No session gets an accelerator, in any tier.** `exposure` stays `none`, its only value, and `limits.gpus > 0` stays refused. There is no option for it.
2. **The macOS profile names `iokit-open-service`** among what the default denial does not cover. A session's request for an IOKit connection ends at the sandbox and no driver of the host is asked.
3. **The microVM tier is pinned to no host device.** A test holds the whole list of sections in Firecracker's configuration and every argument it gets. gVisor's arguments were pinned already, without `--nvproxy`. The description of its container is pinned now as well: a device listed there would be served by a driver of the host without any flag ([source](https://github.com/google/gvisor/blob/release-20261222.0/runsc/boot/vfs.go)).
4. **Ruled out: every way that leaves the host's GPU driver within the workload's reach.** That is a device node in the standard tier, `iokit-open` on macOS, and `nvproxy`. GPUBreach gets to the host through that driver, with the IOMMU on.
5. **Ruled out: one device for two sessions at the same time**, whether by time slices, MPS or MIG. For MIG the evidence is missing rather than bad.
6. **The only candidate is a whole device for one session, in a virtual machine.** The host's GPU driver is then not involved; the guest has its own. That this also takes away the last step of GPUBreach is our conclusion, not something the paper says or anyone has shown here. It is a candidate for validation, not a plan.

### What the candidate would have to show first

| # | Requirement | How it would be shown |
|---|---|---|
| R1 | One device belongs to one session. The host's desktop and other sessions never use it. | Two requests at once; the second is refused |
| R2 | The host's driver for it is not bound, before, during and after. | Read the binding on the host; a request with it bound is refused |
| R3 | The whole IOMMU group goes to the guest. No IOMMU, or the mode without one, is a refusal. | Turn each off; the launch fails ([[I2 Fail-Closed Launch]]) |
| R4 | Nothing of one session is left for the next: memory, registers, firmware, NVRAM. A device that cannot be reset and cleared is used for one owner only. | Markers written by one session and looked for by the next, with a control that finds them, at many sizes, also after a crash |
| R5 | The device reaches no other device: no peer-to-peer transfers, no NVLink, no RDMA. Otherwise there is a way out that is not the proxy. | Try each from the guest |
| R6 | Bits flipped in the device's memory harm only the session that flips them. | A test on the very model in use; ECC alone is not an answer |
| R7 | The tier is named exactly in the request. If the device or the tier is missing the request is refused, never run without. | As for every tier today |
| R8 | The record says which device a session had, by the PCI fields of [[ADR-065 Accelerator Reporting Without Device Exposure]]. | The audit log and the receipt |
| R9 | An independent review of the design and of the measurements, and an ADR that says what is isolated and what is not. | The owner arranges it |

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Prototype passthrough now | There is no such hardware here. Firecracker's support is a preview nine days old. Code that cannot be tested against a device would only look like progress. |
| Allow `nvproxy` in the gVisor prototype | See decision 4. It also ties the tier to the driver versions gVisor knows. |
| Allow Metal on macOS for "trusted" agents | The GPU and its memory are the user's own desktop's. An agent that is injected is not trusted. |
| Leave the driver reachable, since no connection was made | The driver's code ran on the caller's input, for every driver of the machine. Closing it costs one line and no function: every such connection was refused before as well. |
| Report `/dev/vfio` as a way to an accelerator | A group there can be any device. It would say more than is known. |

## Consequences

- **Tools in a macOS session lose nothing.** What is refused now was refused before, only later.
- **Workloads that need a GPU run elsewhere.** A scheduler sees that in `broker capabilities`.
- **`launcher` and `microvm` change**, so the fuzzing hours of the targets that reach them restart once this is merged.

## Limits

- **Drivers were tried by name:** the GPU, shared surfaces, the Neural Engine, video encoder and decoder, JPEG and scaler units. The rule covers every driver; the test tries these.
- **Setting a driver's properties** was refused by the sandbox without a rule of its own, for the two drivers tried.
- **Finding a driver is still possible.** A session can learn that a driver exists, as it can read the machine's model.
- **On Linux** the new test looks at mounts, not at a real GPU. No host with one was available.
- **gVisor ignores `nodev`** ([source](https://github.com/google/gvisor/blob/release-20261222.0/pkg/sentry/vfs/options.go)). A device node opens there only if gVisor itself implements the device. So for that tier the test asks which nodes a session has, not how its mounts are flagged.
- **The rule is about IOKit connections.** Drivers that are files in `/dev` on macOS are not covered by it. What a session may open there is as before and was not looked at in this phase.
- **Leftover memory on the M4** ([[Accelerator Isolation Research]]): none was found, one machine, one driver version. For buffers a control shows that the method finds what is left. For local memory there is no such control: it reads as zero even to the process that wrote it, so those zeros say nothing about separation. Apple names the M3 and A17 as fixed; that later chips are is our reading, and it fits.

## Invariants affected

- [[I2 Fail-Closed Launch]] is upheld: no layer is relaxed, and a macOS version that does not know the rule refuses the profile, so the session does not start.
- None is weakened.

## Relationships

- decided-by:: the owner's directive on Phases 19 to 23
- motivated-by:: [[ADR-065 Accelerator Reporting Without Device Exposure]], [[ADR-084 What the Default Denial Does Not Cover on macOS]]

## Build log

- 2026-12-26: created and implemented.
  - **Tests:** `m22_accelerators::a_session_reaches_no_accelerator_driver_or_service` (macOS), `m22_accelerators::no_mount_of_a_session_opens_a_device_node` (Linux), `jail::tests::no_host_device_is_passed_to_the_guest`.
  - **An AI review of this change** confirmed the rule and found faults in the evidence, all repaired: the Linux test read a table that also lists covered mounts and would have failed on ordinary Ubuntu hosts; the local-memory measurement had no control that finds a leftover; the ECC result was credited to four GPUs instead of one; the checks of services and of the encoder could pass on a machine that has none.
  - **Deliberate breaks, all noticed:** the rule removed; a profile that allows the drivers; a passed device in Firecracker's configuration; `--enable-pci` among its arguments.
  - **Checked on macOS 26.5.2:** 81 test binaries, 845 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. For Linux the code was only type-checked; the first run of the Linux test is in CI.
- 2026-12-26: first CI run of the pull request, at `b217257`. `no_mount_of_a_session_opens_a_device_node` passed on Ubuntu 22.04 and 24.04 and failed on the gVisor prototype, where every mount reports that device nodes work, also those we ask to be `nodev`. The fault was in the test, which asked the wrong question for that tier. It now asks per tier, and looks for device nodes in all of `/dev`, not only at its top. Reading gVisor's source for this showed that its container description was not pinned: `no_host_device_is_named_to_the_guest` does that now, and noticed a listed device.
- 2026-12-26: second CI run, at `facc715`. The test passed on the gVisor prototype and failed on Ubuntu, again through its own fault: it listed device nodes with `find`, which trusts the type in the directory listing. bubblewrap mounts each node over a plain file, so `find` saw none of them. The test's own check that the listing finds `/dev/null` caught it. It now asks with `lstat` about each entry.
- 2026-12-26: merged on the owner's word with CI green at `3904166` ([PR 37](https://github.com/Marioiubas/sandbox/pull/37), `6ff86e7`).
