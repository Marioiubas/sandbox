# Accelerator measurements (ADR-065)

**What the broker does with accelerators: it gives a session none.**
- `broker capabilities` lists the host's accelerators and reports `exposure: none` for every tier.
- A request with `limits.gpus > 0` is refused.

The measurements here check that claim, and they collect evidence for any future design that would give a session a device. They are not part of such a design.

## Measured so far

| Host | Outside a session | Inside a `broker` session | Test |
|---|---|---|---|
| Apple M4, macOS 26.5.2 | Metal finds the GPU and allocates 64 MiB | Metal finds no device | `m10_accelerators::a_session_finds_no_gpu` |
| Linux CI (no GPU) | — | no `nvidia*`, `dri`, `kfd` or `accel` node in the session's `/dev` | `m10_accelerators::a_session_has_no_accelerator_device_nodes` |

**Why the session finds no GPU on macOS.** The Seatbelt profile denies by default and never allows `iokit-open`, so the GPU's IOKit user client cannot be opened.

**Why on Linux.** The session gets bubblewrap's minimal `/dev`. The host's `/sys` is still readable, so a session can read the PCI IDs of the host's devices, but it cannot use them.

## Not measured: device sharing on a discrete GPU

`nvidia_probe.py` measures what one process can learn about, or inherit from, another on the same NVIDIA GPU. It covers four things:
- **Allocation:** what `nvidia-smi` shows other users while a process holds memory.
- **Separation:** whether a fresh allocation contains an earlier process's data.
- **Cleanup:** how long the device takes to release memory after a SIGKILL.
- **Reset:** what the device reports about MIG mode and its reset status. It never performs a reset.

It needs an NVIDIA host. None is available here, so **it has not been run**. The owner runs it on their own hardware, for example through ComputeMesh with `--require cuda`; the command is in the script's header.

**A record is evidence, not a verdict.** Zero residual bytes in one run does not show that the device isolates memory.

**What the broker does not claim:** secure GPU sharing, confidential execution or cross-device memory isolation. Any of those would need physical validation and independent review first (roadmap Phase 10).
