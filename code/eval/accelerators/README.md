# Accelerator measurements (ADR-065, ADR-089)

**What the broker does with accelerators: it gives a session none.**
- `broker capabilities` lists the host's accelerators and reports `exposure: none` for every tier.
- A request with `limits.gpus > 0` is refused.

The measurements here check that claim, and they collect evidence for any future design that would give a session a device. They are not part of such a design.

## Measured so far

| Host | Outside a session | Inside a `broker` session | Test |
|---|---|---|---|
| Apple M4, macOS 26.5.2 | Metal finds the GPU and allocates 64 MiB | Metal finds no device | `m10_accelerators::a_session_finds_no_gpu` |
| Apple M4, macOS 26.5.2 | GPU driver opens; OpenCL finds the GPU; a hardware video encoder starts | refused by the sandbox: drivers of the GPU, the Neural Engine and the video and image units, their services, OpenCL, the encoder | `m22_accelerators::a_session_reaches_no_accelerator_driver_or_service` |
| Linux CI (no GPU) | — | no `nvidia*`, `dri`, `kfd` or `accel` node in the session's `/dev` | `m10_accelerators::a_session_has_no_accelerator_device_nodes` |

**Why the session finds no GPU on macOS.** The Seatbelt profile denies by default and never allows `iokit-open`, so the GPU's IOKit user client cannot be opened. It also names `iokit-open-service`, because the default denial refuses a connection only after the driver was asked.

**Why on Linux.** The session gets bubblewrap's minimal `/dev`. The host's `/sys` is still readable, so a session can read the PCI IDs of the host's devices, but it cannot use them.

## Leftover GPU memory on a Mac

`metal_residue.swift` looks for what one process leaves in GPU memory for the next, outside any session. It covers private buffers and the GPU's local memory (LeftoverLocals, CVE-2023-4969), the latter also while the other process keeps writing. It counts a marker and never prints contents. For buffers a control shows that it finds a marker that is left. For local memory there is none: on the M4 it reads as zero even to the process that wrote it (`control_threadgroup_same_process`), so zeros between processes are no evidence of separation there.

```bash
swiftc -O metal_residue.swift -o /tmp/metal_residue && /tmp/metal_residue --mib 64 --runs 5
```

On an Apple M4 with macOS 26.5.2 it found nothing, at 1, 64 and 1,024 MiB, five runs each ([record](results/apple-m4-2026-12-26.jsonl)). **That does not show that the GPU keeps its users apart.** Registers, caches, timing, crashes and other chips were not looked at.

## Not measured: device sharing on a discrete GPU

`nvidia_probe.py` measures what one process can learn about, or inherit from, another on the same NVIDIA GPU. It covers four things:
- **Allocation:** what `nvidia-smi` shows other users while a process holds memory.
- **Separation:** whether a fresh allocation contains an earlier process's data.
- **Cleanup:** how long the device takes to release memory after a SIGKILL.
- **Reset:** what the device reports about MIG mode and its reset status. It never performs a reset.

It needs an NVIDIA host. None is available here, so **it has not been run**. The owner runs it on their own hardware, for example through ComputeMesh with `--require cuda`; the command is in the script's header.

**A record is evidence, not a verdict.** Zero residual bytes in one run does not show that the device isolates memory.

**What the broker does not claim:** secure GPU sharing, confidential execution or cross-device memory isolation. Any of those would need physical validation and independent review first (roadmap Phase 10).
