---
title: "Isolation Tier Measurements"
aliases: ["isolation-bench", "Tier Comparison", "Hard Tier Measurements"]
type: eval
section: build
tags: [sandbox/build, eval, topic/isolation, topic/evaluation, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-23
summary: "Measured comparison of four execution tiers on the same CPU workloads (Phase 7, ADR-062): native, broker (Seatbelt; bwrap+seccomp+Landlock), gVisor (runsc, Systrap, no network) and Firecracker (no NIC). On a GitHub ubuntu-24.04 runner: startup p50 12 / 83 / 51 / 1035 ms, CPU throughput within about 10% of native for all four, all compatibility probes pass and no tier has a network. Phase 18 (ADR-074) repeats it through broker.exec/v1 for broker, gVisor and Firecracker: startup p50 68 / 165 / 212 ms, CPU within about 5%, but 2,000 small files take 9 times as long on gVisor and 1.3 times on Firecracker. Planning numbers from shared CI runners, not requirements; no backend for gVisor or Firecracker ships."
related: ["[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]", "[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[Two-Tier Isolation Design]]", "[[gVisor]]", "[[Firecracker]]", "[[Seatbelt]]", "[[bubblewrap]]", "[[L4 Product Metrics]]", "[[Evaluation Harness]]", "[[Open Questions and Unverified Claims]]", "[[MOC Build]]"]
sources: []
code: ["code/eval/isolation/tiers.py", "code/eval/isolation/checks.py", "code/eval/isolation/conformance.sh", "code/eval/isolation/bench.sh", "code/eval/isolation/firecracker-setup.sh", "code/eval/isolation/report.py", ".github/workflows/isolation-bench.yml"]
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

## Phase 18: the same requests in three tiers

`code/eval/isolation/tiers.py` sends the same `broker.exec/v1` requests to the shipped build, the gVisor prototype build and the Firecracker prototype ([[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]). `checks.py` then checks isolation, limits and cleanup. It runs in the `tiers` job of `isolation-bench`.

Run [51139180717](https://github.com/Marioiubas/sandbox/actions/runs/51139180717), 2026-12-22, `3358b85`: GitHub `ubuntu-24.04`, Linux 7.0 (Azure), 4 vCPU, nested KVM, release builds, gVisor `release-20261222.0`, Firecracker v1.19.0.

| metric | broker | container (gVisor) | microvm (Firecracker) |
|---|---|---|---|
| startup p50 / p90 | 68 / 129 ms | 165 / 287 ms | 212 / 263 ms |
| sha256 of 512 MiB | 298 ms | 311 ms | 313 ms |
| 100,000 `getppid` calls | 43 ms | 65 ms | 52 ms |
| start 100 processes | 45 ms | 242 ms | 76 ms |
| 2,000 small files | 127 ms | 1,143 ms | 168 ms |
| write 256 MiB and fsync | 1,337 ms | 1,008 ms | 910 ms |
| read 256 MiB back | 11 ms | 17 ms | 15 ms |
| idle memory, processes | 1 MiB, 3 | 65 MiB, 14 | 56 MiB, 1 |
| added latency through the proxy, warm connection, p50 (spliced / terminated) | 0.2 / 2.8 ms | 1.4 / 3.8 ms | not measured |
| guest to one host socket | not measured | not measured | 261 MiB/s |

- **Not the same as the table above.** There, gVisor ran as root with a bare script and started in 51 ms. Here it runs without root, behind brokerd, with every launch check. Firecracker's 1,035 ms included a general-purpose guest and a fixed 300 ms pause; here the guest is one static program.
- **The microVM's workspace was almost empty.** It is copied in as a disk image, so a large one takes longer. That was not measured.
- **Disk writes are noise.** All three depend on the runner's disk, and the shipped tier came out slowest.
- **An earlier run the same day** ([51121289760](https://github.com/Marioiubas/sandbox/actions/runs/51121289760)) gave startup of 106 / 155 / 215 ms and the same ratios for files and processes on gVisor.
- **Every check passes on every tier.** That covers a list of known ways out, not escape testing.

## Phase 18b: Firecracker under its jailer, behind brokerd

The `microvm` job runs the same requests on the backend of [[ADR-075 Jailed Firecracker on a Copied Workspace]], beside the shipped tier on the same runner. First run on KVM: [51162506083](https://github.com/Marioiubas/sandbox/actions/runs/51162506083), 2026-12-22, `e044496`, GitHub `ubuntu-24.04`, nested KVM, release builds.

| metric | broker | microvm (jailed) |
|---|---|---|
| startup p50 / p90 | 77 / 163 ms | 329 / 539 ms |
| sha256 of 512 MiB | 298 ms | 311 ms |
| 100,000 `getppid` calls | 43 ms | 52 ms |
| start 100 processes | 45 ms | 78 ms |
| 2,000 small files | 129 ms | 168 ms |
| write 256 MiB and fsync | 1,383 ms | 917 ms |
| read 256 MiB back | 11 ms | 19 ms |
| idle memory, processes | 1 MiB, 3 | 64 MiB, 5 |
| a refused request, p50 | 0.8 ms | 1.4 ms |

- **Startup is about 120 ms more than the unjailed prototype's** (212 ms, another run on another runner). `sudo`, the helper's checks, the jailer and brokerd are now in it.
- **Work inside costs what it did before.** The jail does not slow the guest.
- **Every check passed but one.** A workload over its session memory got an allocation error and was reported as `nonzero_exit`, not as `memory_limit`. The bound held.
- **The workspace was almost empty here.** Larger ones are measured below.

**What copying the workspace costs.** Third run on KVM, [51173192772](https://github.com/Marioiubas/sandbox/actions/runs/51173192772), `84141a6`, every check green. Each figure is the median of three whole launches of `true`:

| workspace | launch | more than empty |
|---|---|---|
| empty | 227 ms | |
| 5,000 files of 4 KiB (20 MiB) | 1,467 ms | 1,240 ms |
| 200 files of 1 MiB (200 MiB) | 860 ms | 633 ms |

- **The number of files matters more than their size:** very roughly 0.25 ms per small file and 3 ms per MiB. That is two points on one shared runner, not a model.
- **Every attempt pays it**, because each one gets a fresh copy. A repository with tens of thousands of files would wait many seconds; that was not measured. Nothing is optimised yet.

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
- **GPU, workspaces over 200 MiB or 5,000 files, and parallel sessions.** None of these was measured. GPU isolation is not claimed for any tier.
- **Variance across hosts.** Each figure comes from one run on shared runners.

## Build log

- 2026-12-20: created with the first complete Linux and macOS runs. Getting the hard tiers running in CI needed four fixes:
  - gVisor binaries now come from GitHub release assets, because the bucket path returns 404.
  - `runsc` needs its `gvisor-bin/` sidecars installed beside it.
  - Guest artifacts come from the newest published `firecracker-ci/vX.Y` set at or below the release.
  - The guest drains the console before resetting.
