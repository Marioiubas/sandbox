---
title: "ADR-074 Hard Isolation Prototypes for gVisor and Firecracker"
aliases: ["ADR-074", "Phase 18", "hard isolation prototype", "gVisor prototype", "microVM prototype"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, topic/evaluation, invariant/i2, invariant/i8, milestone/m4]
status: built
confidence: medium
created: 2026-12-22
updated: 2026-12-25
summary: "Roadmap Phase 18, a research prototype: the same broker.exec/v1 requests run on gVisor (container tier, a full launcher backend behind the off-by-default cargo feature prototype-gvisor) and in a Firecracker microVM (microvm tier, a stand-alone example program). One backend per build, so no runtime choice and no fallback; release binaries are checked to contain neither. Recommends gVisor as the first hard tier for CPU workloads that need the live workspace, and a jailed Firecracker for hostile tenants once the contract can describe a copied workspace. Neither ships."
related: ["[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]", "[[ADR-043 Seccomp Denials Recorded via User Notification]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[Isolation Tier Measurements]]", "[[gVisor]]", "[[Firecracker]]", "[[Two-Tier Isolation Design]]", "[[Sandbox Launcher]]", "[[Conformance Probe Matrix]]", "[[I2 Fail-Closed Launch]]", "[[I8 No Flag Disables Isolation]]", "[[ADR-075 Jailed Firecracker on a Copied Workspace]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/launcher/src/backends/gvisor/", "code/crates/launcher/src/backends/linux/guest.rs", "code/eval/isolation/tiers.py", "code/eval/isolation/checks.py", "code/eval/isolation/conformance.sh", "code/eval/isolation/known-differences.txt", "code/packaging/check-no-prototype.sh", ".github/workflows/isolation-bench.yml"]
---

# ADR-074 Hard Isolation Prototypes for gVisor and Firecracker

> Two established isolation technologies run the same `broker.exec/v1` requests, so they can be compared on evidence. Neither ships.

## Status

**Accepted by the owner (2026-12-23).** Proposed 2026-12-22. Phase 18 of the roadmap, a research prototype, merged to `main` on 2026-12-23 (PR 21, `85c9e4e`). `built` means the prototype exists on `main` behind a build feature that is off by default. Neither tier ships. Acceptance covers this design and its recommendation. It is not the external review below, and it does not allow a release.

## Context

The shipped tiers (Seatbelt; bubblewrap with seccomp and Landlock) share the host's kernel. That contains a coding agent, but it cannot support a claim of strong isolation between hostile tenants. [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]] measured gVisor and Firecracker with bare scripts and left two questions open:

1. Can either run behind the existing execution contract, with the broker's egress, audit, limits and lifecycle rules?
2. What does a crashed daemon leave running under each?

The owner's directive sets the limits: use established technology, write no hypervisor, keep `broker.exec/v1`, and never silently downgrade a tier.

## Decision

1. **gVisor is prototyped as a real launcher backend** (`linux-gvisor-prototype`, tier `container`).
   - It exists only in builds with the cargo feature `prototype-gvisor`, which is off by default.
   - Such a build has that one backend. It refuses `broker` requests, just as every other build refuses `container`. Nothing at run time chooses a tier, so there is nothing to fall back to.
   - The guest has no network interface and one socket, brokerd's.
   - Its filesystem is an allowlist: system directories read-only, the workspace writable, protected names read-only. The broker tier shows the whole host root read-only; this tier does not.
   - The shim checks from inside that the kernel is not the host's, and refuses to start the agent otherwise.
2. **Firecracker is prototyped as a stand-alone program** (`examples/microvm_prototype`, tier `microvm`), not as a backend.
   - It takes the same request file and writes the same result file.
   - The workspace goes in as a disk image. Only declared outputs come back, over vsock. The host never mounts or parses a filesystem the guest wrote.
   - It refuses every request field that needs the broker's governance: grants, leases, fences, delegation and data routes.
3. **Release builds are checked.** `packaging/check-no-prototype.sh` runs on the static Linux release programs in CI and fails if either prototype is in them. The `tiers` job checks that the guard does reject a prototype build.
4. **Neither tier ships from this change.** Default builds still offer `broker` only.

## Findings

### Lifecycle: `runsc` outlived a crashed daemon

The Chronos lifecycle tests ([[ADR-063 Lifecycle Races Found by the Chronos Model]]) failed on the first gVisor version. After brokerd was killed, the workload kept running, and the next attempt ran beside it. bubblewrap dies with its parent (`--die-with-parent`). `runsc run` makes its children die with it but does not itself die with its parent.

Two changes close it in the prototype:
- the launcher sets a parent-death signal on `runsc` before it executes, and refuses if the parent has already gone;
- teardown, and the sweep a starting daemon runs, kill every `runsc` process whose `--root` is the session's own directory. `runsc`'s source admits that its sandbox process can be left behind if its parent dies before it has armed its own signal.

### Cancellation did not reach the workload

The Linux code finds the agent as "the process whose inner PID is 2", which is true of bubblewrap only. In gVisor that names one of the guest kernel's own processes. Signalling `runsc run` instead does not work either: attached, it forwards nothing, and a SIGTERM ends the guest at once. Signals now go through `runsc kill` to the guest's init, which passes them to the agent. `m5_exec::cancellation_reaches_the_workload_before_it_is_killed` is new and runs in every tier.

### The shipped tier leaked during a launch

The comparison killed the daemon at many moments and found one the shipped `broker` tier did not survive: a `bwrap` sandbox left behind by a brokerd killed during a launch. It is fixed in every Linux build; [[ADR-063 Lifecycle Races Found by the Chronos Model]] has the cause, the numbers and the tests. A parent-death signal set before exec, first written for the gVisor prototype, was tried for `bwrap` too and turned out to be wrong there, so only the gVisor prototype sets it.

### Firecracker's vsock does not pass on a half-close

A guest that finishes sending but still wants to receive is not reported to the host as end of file (Firecracker v1.19.0: the connection stays open until both directions close). HTTP and TLS do not depend on it. A protocol that does would hang, so a backend needs its own framing or must say so.

### Contract semantics

- **gVisor keeps them.** The workspace is the caller's directory, live.
- **Firecracker does not, fully.** A write that is not a declared output never returns. The contract does not say today whether undeclared writes are visible to the caller. A microVM backend needs that made explicit, for example by a capability such as `workspace: live | copied`, before a scheduler can rely on it.

### What the gVisor tier loses

- **Seccomp denials are enforced but not recorded.** gVisor has no seccomp user notification ([[ADR-043 Seccomp Denials Recorded via User Notification]]). `doctor` says so.
- **No inner Landlock layer.** The Sentry does not offer it by default. The seccomp rules and the guest kernel remain.
- **The agent is uid 0 inside.** Rootless `runsc run` maps only container uid 0 to the caller. It has no capabilities and no host privilege, but some coding agents refuse to run as root.
- **`limits.processes` is refused.** `pids.max` would count the Sentry's own threads. Whole-session memory and CPU limits are enforced where a cgroup is delegated.
- **The first launches of a daemon depend on one try.** Before its first launch a daemon tries whether a guest starts at all, and launches that come together wait for that try. If it succeeds, none of them tries again. If it fails, each of them tries again, one after the other: 6 callers whose try failed after 1 s got their answers after 1 to 6 s (Chronos). A try that never returns would keep them all; that is read from the code, not tried. No launch goes ahead without a try that succeeded.
- **Programs outside the system directories and the workspace are not visible.** Agents installed in a home directory need explicit read grants.

## Security comparison

This is from the vendors' documents and advisories. No escape testing was done here, and none of it supports a claim of strong multi-tenant or GPU isolation.

| | gVisor (as prototyped) | Firecracker |
|---|---|---|
| What the workload talks to | The Sentry, a kernel written in Go | A Linux guest kernel |
| What an escape must defeat | The Sentry, then its host seccomp filter and namespaces; or the gofer, which serves files | The guest kernel and the VMM or KVM, then the jailer |
| Needs | An unprivileged user namespace | `/dev/kvm`; the jailer needs root |
| Not in the prototype | The systemd or root setup gVisor's own production guides assume | **The jailer**, one uid and network namespace per VM, SMT, KSM and swap settings |

**Correction to [[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]].** It said that no 2023–2026 Sentry escape CVE was found. Two gVisor advisories from 2026 are now known (NVD and GitHub advisories, checked 2026-12-22):
- **CVE-2026-96812:** the gofer passed `/dev/cuse` from a container image, giving root on the host. The prototype uses no image and exposes no host devices, but the fix is a reason to pin.
- **CVE-2026-95702:** a use-after-free in the Sentry's overlay filesystem gave code execution in the Sentry, still inside its host seccomp filter and namespaces. Fixed in `release-20260831.0`. The prototype turns the overlay off.

Firecracker has a third 2026 advisory beyond the two in its note: **CVE-2026-122192** (high; 0.23.0 to 1.16.1; fixed in 1.16.2 and 1.17.0). A shipped backend would have to refuse older versions of either.

## Measurements

From CI run [51139180717](https://github.com/Marioiubas/sandbox/actions/runs/51139180717) at `3358b85` (GitHub `ubuntu-24.04`, 4 vCPU, nested KVM, release builds). The full table and method are in [[Isolation Tier Measurements]]. These are planning numbers from one shared runner.

| | broker (shipped) | gVisor | Firecracker |
|---|---|---|---|
| Startup, p50 | 68 ms | 165 ms | 212 ms |
| CPU (sha256 of 512 MiB) | 298 ms | 311 ms | 313 ms |
| Start 100 processes | 45 ms | 242 ms (5.4×) | 76 ms (1.7×) |
| Create, read and delete 2,000 small files | 127 ms | 1,143 ms (9×) | 168 ms (1.3×) |
| Idle memory of the sandbox | 1 MiB | 65 MiB | 56 MiB |
| Isolation, limit and lifecycle checks | all pass | all pass | all pass |
| Supervisor killed 31 times, processes left | 0 | 0 | 0 |

What they say:
- **CPU work costs about 5% on either.**
- **gVisor is slow at what coding agents do most:** starting processes and touching many small files.
- **Firecracker is close to the shipped tier once it runs.** Its workspace here was almost empty, though. Copying a large one in (3 ms here) will cost more and was not measured.
- **A killed Firecracker adapter leaves its session directory behind** (31 of 31), with a copy of the workspace in it. No process stays, but a backend needs brokerd's sweep for the files.
- **Firecracker reports running out of memory as a failed command,** not as `memory_limit`. A backend needs to tell them apart.

## Recommendation

1. **Container tier first, on gVisor, for CPU-bound workloads.** It keeps the contract's live workspace, needs no KVM or root, and passes the conformance suite apart from the listed differences. **Not for build-and-test loops of coding agents:** the measured file and process costs are too high.
2. **Microvm tier second, on Firecracker under its jailer,** for hosts that run tenants who may be hostile to each other. It is the stronger boundary, and the more expensive one to run correctly. It is also the faster of the two for file and process work, so if hard isolation for coding agents is the goal, this is the tier to fund, and the contract change comes first.
3. **Offer them as separate tiers, never as substitutes.** A caller names the tier. A host that lacks it refuses.

**Owner's direction (2026-12-22):** proceed with Firecracker (contract, jailer, crash cleanup, limits, governance); keep gVisor as an experimental alternative for CPU-bound workloads; never downgrade silently. The Firecracker work is [[ADR-075 Jailed Firecracker on a Copied Workspace]], which replaces the stand-alone program described here.

### Before the container tier could ship

- An external review covers the backend. (The owner accepted this ADR on 2026-12-23.)
- `runsc` is pinned by version and digest, and older versions are refused.
- The uid 0 question is decided: accept it, or require a root helper for a full id map.
- `limits.processes` gets an answer.
- Read grants for agents installed outside the system directories.
- Throughput for file-heavy work is acceptable to the owner, given the measured cost.

### Before the microvm tier could ship

- The contract describes a copied workspace.
- The jailer, one uid and network namespace per VM, and Firecracker's host settings.
- Removal of a crashed session's files, and `memory_limit` reported as such.
- brokerd integration: audit rows, grants, leases, fences, revocation, and the crash sweep.
- A fuzz target for the vsock framing (`wire.rs`). It has property tests only, and the project's rules require a target for every parser that ships.
- A pinned, minimal guest kernel and root filesystem that the project builds or verifies.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Choose the tier at run time by a flag or by what the host supports | A flag that picks isolation is one mistake away from a downgrade ([[I8 No Flag Disables Isolation]]). One backend per build makes it impossible. |
| Kata Containers or Docker with `runsc` | Both bring a root daemon, whose socket would itself be an escape. |
| Cloud Hypervisor for its shared directories (virtio-fs) | It would keep the live workspace, at the cost of a file server on the host that parses guest requests. Worth a look if a copied workspace proves unacceptable. |
| gVisor's own network stack for egress | A second path out, beside the proxy. `--network=none` and one socket keep [[Topology-Forced Egress]]. |
| Copy the guest's disk back and mount it | The host kernel would parse a filesystem an attacker wrote. |

## Consequences

- The conformance suite can now run against another tier (`BROKER_TEST_TIER`). `known-differences.txt` lists every test that differs, with its reason. A new failure and a stale entry both fail the script.
- Default Linux builds get the launch-crash fixes above. Nothing else in them changes.
- CI gains one job, `tiers`, in the non-gating `isolation-bench` workflow.

## Invariants affected

- [[I2 Fail-Closed Launch]]: held. A missing or non-root-owned `runsc`, a guest that will not start, and a kernel that turns out to be the host's each refuse the launch.
- [[I8 No Flag Disables Isolation]]: held. The tier is fixed when the program is built.
- No invariant is weakened.

## Build log

- 2026-12-22: prototypes, comparison scripts and the CI job written on `phase18-hard-isolation` (draft PR 21).
- 2026-12-22, gVisor on a local Linux 7.0 arm64 container, debug build:
  - **Conformance:** 129 tests pass in one full run. Five failed: the four in `known-differences.txt`, and `m5_delegation`, whose request did not name the tier (a test error; fixed, and it passes on a rerun).
  - **Skipped, not passed:** `m5_aggregate::processes_bind_the_session` and `the_workload_cannot_loosen_its_cgroup` need `limits.processes`. The memory and CPU tests were skipped in the full run and pass on a rerun with a delegated cgroup.
  - **Comparison checks:** none failed. brokerd was killed at 16 moments of a session's life, and nothing was left running.
  - **Negative control:** without the parent-death signal and the sweep, three `m8_lifecycle` daemon-crash tests fail.
- 2026-12-22, first CI run of `tiers` ([51121289760](https://github.com/Marioiubas/sandbox/actions/runs/51121289760)): both variants built, and conformance on gVisor gave 130 passes and the 4 known differences. The comparison step failed on four checks:
  - `broker`, `supervisor_sigkill`: **a real leak in the shipped tier** (above).
  - `container`, `supervisor_sigkill`: a false alarm. brokerd had not started at that moment, so nothing was killed. The check now waits for the sandbox's first process, then kills at 31 moments.
  - `microvm`, `output_digest`: the workspace image's root directory belonged to root, so the workload could not write to it. Fixed with `root_owner`. The throughput run failed for the same reason.
  - `microvm`, `system_read_only`: the workload could write to `/`. That was the guest's own tmpfs, never the host. It is now read-only.
  - The microVM's egress test also hung on the half-close above. The test now counts bytes instead.
- 2026-12-22, second CI run ([51139180717](https://github.com/Marioiubas/sandbox/actions/runs/51139180717), `3358b85`): every PR check passes, including `tiers`. No comparison check fails on any tier. Conformance on gVisor: 131 passes and the 4 known differences.
- 2026-12-22, macOS 26, default build: the workspace suite passes (634 passed, 2 ignored).
- 2026-12-23: the owner accepted this ADR.
- 2026-12-23: merged (PR 21, `85c9e4e`) at the owner's request; `main` had exactly the tree CI had tested (`6cce724`). The external review is still open, and release builds are still checked to contain neither prototype.
- 2026-12-25: fixed in the gVisor prototype: when several first launches of a daemon came together, all but one were refused. Each of them tried whether a guest starts, in one directory named after `brokerd`'s process. Now they wait for the first one, and need no try of their own if it succeeded (see the limits). It failed closed. A test that starts three attempts at once showed it in the CI of [PR 27](https://github.com/Marioiubas/sandbox/pull/27); that the attempts were refused for this reason is our reading, because the test does not keep what the CLI says. Test: `launch::tests::launches_that_come_together_all_learn_that_a_guest_starts`.
