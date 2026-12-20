---
title: "Isolation Tier Measurements"
aliases: ["isolation-bench", "Tier Comparison", "Hard Tier Measurements"]
type: eval
section: build
tags: [sandbox/build, eval, topic/isolation, topic/evaluation, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "Measured comparison of four execution tiers on the same CPU workloads (Phase 7, ADR-062): native, broker (Seatbelt; bwrap+seccomp+Landlock), gVisor (runsc, Systrap, no network) and Firecracker (no NIC). On a GitHub ubuntu-24.04 runner: startup p50 12 / 83 / 51 / 1035 ms, CPU throughput within about 10% of native for all four, all compatibility probes pass and no tier has a network. Planning numbers from shared CI runners, not requirements; no backend for gVisor or Firecracker ships."
related: ["[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[Two-Tier Isolation Design]]", "[[gVisor]]", "[[Firecracker]]", "[[Seatbelt]]", "[[bubblewrap]]", "[[L4 Product Metrics]]", "[[Evaluation Harness]]", "[[Open Questions and Unverified Claims]]", "[[MOC Build]]"]
sources: []
code: ["code/eval/isolation/bench.sh", "code/eval/isolation/firecracker-setup.sh", "code/eval/isolation/report.py", ".github/workflows/isolation-bench.yml"]
---

# Isolation Tier Measurements

> Measured comparison of four execution tiers on the same CPU workloads (Phase 7, [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]). Planning numbers from shared CI runners, not requirements.

## Method

`code/eval/isolation/bench.sh OUT TIER...` runs the same workloads in each tier. The non-gating `isolation-bench` workflow runs it on `ubuntu-24.04` (all four tiers) and `macos-15` (native and broker). It reports results to the job summary and a `results.jsonl` artifact.

| Tier | How the workload runs |
|---|---|
| native | `bash -c` on the host. The baseline, not an execution tier. |
| broker | `broker exec` with `isolation: "broker"` and no network grants, end to end: request validation, admission, sandbox launch, result and audit row. Seatbelt on macOS; bubblewrap, seccomp and Landlock on Linux. |
| gvisor | `sudo runsc --network=none --platform=systrap --ignore-cgroups do bash -c`. The gVisor release assets are checksum-verified (`SHA512SUMS`). |
| firecracker | A fresh microVM per run: `firecracker --no-api --config-file`, 2 vCPU, 1024 MiB, no network device. The shared root drive is read-only, and each run's script comes on a second read-only drive. The guest's init runs it, prints its status on the serial console and resets. |

Workloads:
- **Startup:** the wall time of `true`, 20 runs, p50 and p90.
- **CPU:** `sha256` of 1024 MiB from `/dev/zero`, the median of 3 runs. `cpu_throughput` subtracts the startup p50.
- **Compatibility probes:** fork/exec, Python threads, `/tmp` writes, a 256 MiB allocation, `/proc/self` (Linux), and the *absence* of DNS and TCP. The native tier is expected to have a network.
- **Memory:** the peak RSS of the runner process (`/usr/bin/time`). For broker, two figures: the daemon (`brokerd`, shared by all sessions) and the per-session sandbox processes besides the workload (`bwrap`, `broker-sandbox-shim`).

## Results

### Linux: GitHub `ubuntu-24.04` runner (Azure, 4 vCPU, nested KVM), 2026-12-20

From run [50627726777](https://github.com/Marioiubas/sandbox/actions/runs/50627726777). Versions:
- gVisor `release-20261214.0`.
- Firecracker v1.19.0, with guest kernel `firecracker-ci/v1.15/x86_64/vmlinux-6.1.155` and root filesystem `ubuntu-24.04.squashfs` from the same set.

| metric | native | broker | gvisor | firecracker |
|---|---|---|---|---|
| startup p50 | 12 ms | 83 ms | 51 ms | 1035 ms |
| startup p90 | 13 ms | 85 ms | 56 ms | 1038 ms |
| CPU wall (1 GiB sha256) | 685 ms | 761 ms | 777 ms | 1687 ms |
| CPU throughput | 1522 MiB/s | 1510 MiB/s | 1411 MiB/s | 1569 MiB/s |
| probes (fork, threads, tmp, 256 MiB, /proc) | pass | pass | pass | pass |
| no DNS, no TCP | (has network) | pass | pass | pass |
| memory | 1980 KiB peak | daemon 19996 KiB + 4428 KiB per session | 41364 KiB (largest runsc process) | 67468 KiB (VMM incl. touched guest memory) |

Earlier runs on the same day, on AWS-hosted runners, put broker startup at 69–73 ms and native CPU at 779–823 ms. Treat differences under about 10% as runner noise.

### macOS: GitHub `macos-15` runner (arm64), same run

| metric | native | broker (Seatbelt) |
|---|---|---|
| startup p50 / p90 | 23 / 30 ms | 229 / 277 ms |
| CPU wall | 806 ms | 943 ms |
| CPU throughput | 1308 MiB/s | 1433 MiB/s |
| probes, no DNS, no TCP | pass (has network) | pass |
| memory | 1120 KiB peak | daemon 16320 KiB; no per-session process |

Two other runs that day: broker startup p50 175 ms on `macos-15`, and 237 ms locally (macOS 26, arm64).

## Reading the numbers

- **CPU-bound work runs at near-native speed in every tier.** The cost of isolation for CPU workloads is almost entirely in startup.
- **Broker startup is end-to-end `broker exec`, not a bare sandbox launch.** It includes validating the request and its policy digest, admission, launch, output hashing and the audit write. On Linux it is under the [[L4 Product Metrics]] figure of 150 ms for a native sandbox start. On macOS it is above it (175–229 ms on CI). That is a different, wider measurement, and it should be broken down before anyone claims or rejects the L4 target.
- **gVisor (Systrap) starts in about 50 ms,** matching the secondary figure in [[gVisor]]. It runs the probes unchanged with no network, and its Sentry and gofer processes peak at about 40 MiB.
- **Firecracker startup here is about 1 s, and it is not the VMM's boot time.** It includes building the per-run job image (`mkfs.ext4`), booting a general-purpose Ubuntu kernel (6.1) under *nested* KVM on a cloud VM, a fixed 300 ms pause so the serial line drains before reset, and VMM teardown. The specification figure of ≤125 ms to guest init ([[Firecracker]]) is for a minimal guest on bare metal and is neither confirmed nor contradicted here. Snapshot restore was not measured.
- **Per-session memory:**
  - broker: about 4.4 MiB on Linux (bwrap and the shim) and none on macOS (`sandbox-exec` execs the workload directly);
  - gVisor: tens of MiB;
  - Firecracker: the touched guest memory plus the VMM.

## What these numbers do not show

- **Security.** No escape testing was done. The security comparison in [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]] comes from the primitives notes, not from these runs.
- **Workloads other than CPU-bound ones.** I/O, network through the broker, and GPU were not measured. GPU isolation is not claimed for any tier.
- **Variance across hosts.** Each figure comes from one run on shared runners.

## Build log

- 2026-12-20: created with the first complete Linux and macOS runs. Getting the hard tiers running in CI needed four fixes:
  - gVisor binaries now come from GitHub release assets, because the bucket path returns 404.
  - `runsc` needs its `gvisor-bin/` sidecars installed beside it.
  - Guest artifacts come from the newest published `firecracker-ci/vX.Y` set at or below the release.
  - The guest drains the console before resetting.
