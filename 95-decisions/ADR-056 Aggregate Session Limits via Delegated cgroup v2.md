---
title: "ADR-056 Aggregate Session Limits via Delegated cgroup v2"
aliases: ["ADR-056", "aggregate limits", "cgroup backend", "session_memory_bytes", "cpu_millicores"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, topic/integration, platform/linux, platform/macos, invariant/i2, invariant/i5, invariant/i8, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-20
summary: "On Linux, brokerd runs in a cgroup v2 subtree delegated to its user (the CLI starts it with systemd-run --user --scope -p Delegate=yes) and gives each broker exec session with aggregate limits its own cgroup: session_memory_bytes (memory.max, no swap, whole session killed at the limit), processes (pids.max) and cpu_millicores (cpu.max), each written and read back. Controls the host does not delegate are reported unsupported and refused. Per-process rlimits are unchanged and named apart. macOS has no aggregate limits. I/O, storage quotas and network budgets are not provided."
related: ["[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-055 Effective-Policy Identity in the Execution Contract]]", "[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[I2 Fail-Closed Launch]]", "[[I5 Config Outside Writable Mounts]]", "[[I8 No Flag Disables Isolation]]", "[[Sandbox Launcher]]", "[[M4 Release-Gate Evidence Matrix]]", "[[MOC Decisions]]"]
sources: ["https://docs.kernel.org/admin-guide/cgroup-v2.html", "https://systemd.io/CGROUP_DELEGATION/"]
superseded_by: 
---

# ADR-056 Aggregate Session Limits via Delegated cgroup v2

> A scheduler that reserves 2 GiB for a workload gets 2 GiB for the whole workload, enforced by the kernel, or a refusal. It never gets a per-process limit dressed up as a total.

## Status

built (2026-12-20). Phase 2 of the Noetform Boundary roadmap; Linux tests pass on Ubuntu 22.04 and 24.04 in [Marioiubas/sandbox#3](https://github.com/Marioiubas/sandbox/pull/3).

## Context

`broker.exec/v1` ([[ADR-050 Execution Contract for Schedulers]]) enforces `cpu_secs`, `file_size_bytes`, `open_files` and, on Linux, `memory_bytes` as rlimits on **each process**. A workload of many processes can use any multiple of them. `processes` was refused everywhere, because `RLIMIT_NPROC` counts every process of the user. ComputeMesh reserves resources per workload, so a per-process limit does not back its reservation.

Linux cgroup v2 enforces totals over a set of processes. An unprivileged daemon can use it only inside a subtree delegated to it: moving a process between two cgroups needs write access to `cgroup.procs` of their common ancestor ([kernel cgroup-v2, "Delegation Containment"](https://docs.kernel.org/admin-guide/cgroup-v2.html)). systemd delegates a subtree to a unit with `Delegate=yes` ([systemd](https://systemd.io/CGROUP_DELEGATION/)).

**Measured on the GitHub-hosted runners, 2026-12-20** (probe run on branch `cgroup-probe`):

| | Ubuntu 22.04 (kernel 6.8) | Ubuntu 24.04 (kernel 7.0) |
|---|---|---|
| cgroup v2 unified | yes | yes |
| `systemd-run --user --scope -p Delegate=yes` | works without lingering; the scope is owned by the user | same |
| Controllers delegated to the user scope | `memory pids` | `cpu memory pids` |
| `io` delegated to users | no | no |

## Decision

**Contract (additive; older brokers refuse the new fields as unknown).** Limits are named so a per-process limit is never read as a total:

| Limit | Scope | Linux mechanism | Enforcement reported |
|---|---|---|---|
| `cpu_secs`, `file_size_bytes`, `open_files`, `memory_bytes` | each process | rlimit (unchanged) | `per_process` |
| `processes` | whole session, including the sandbox's own few processes | `pids.max` | `aggregate` |
| `session_memory_bytes` | whole session, no swap | `memory.max`, `memory.swap.max` 0, `memory.oom.group` 1 | `aggregate` |
| `cpu_millicores` | whole session (1000 = one CPU) | `cpu.max` per 100 ms | `aggregate` |
| `wall_secs` | whole session | broker deadline | `session` |

- `Enforcement::Aggregate` is new.
- `capabilities.limits` reports each control as this daemon verified it at start, and `capabilities.aggregate_limits` says why one is missing.
- Bounds: `processes` ≥ 8, `session_memory_bytes` ≥ 16 MiB, and `cpu_millicores` from 10 to 1,048,576.
- The result gains `usage`: `memory_peak_bytes`, `oom_kills`, `pids_max_hits`, `cpu_usec` and `cpu_throttled_periods`. It also gains a failure reason, `memory_limit`, for when the kernel killed the session at `session_memory_bytes`.
- The effective-policy identity ([[ADR-055 Effective-Policy Identity in the Execution Contract]]) lists each limit with its enforcement, so a change of delegation changes the identity.

**Daemon start.**
- On Linux, `broker` starts `brokerd` under `systemd-run --user --scope --collect -p Delegate=yes`, taken from a fixed path and never looked up on `PATH`.
- If there is no user manager, it starts `brokerd` plainly, as before. `BROKER_NO_SYSTEMD_SCOPE` forces the plain start.

**Takeover (`launcher::cgroup::init`, before any thread or child exists).** `brokerd` uses its cgroup only if all of the following hold:
- it is on the unified hierarchy at `/sys/fs/cgroup`;
- the directory, `cgroup.procs` and `cgroup.subtree_control` are owned by its user;
- it is the only process in the cgroup.

It then:
1. moves itself into `<own>/daemon`;
2. enables `+memory +pids +cpu` for the controllers present;
3. reads the result back.

Memory counts as available only with swap accounting (`memory.swap.max`), because otherwise a workload could swap past its limit. Any failure leaves the aggregate limits unsupported, with the reason recorded.

**Per session (`SessionCgroup`).**
1. `<own>/s-<session>` is created, each limit is written to it, and each is read back. A mismatch refuses the launch. Memory is rounded down to whole pages first, because the kernel keeps whole pages.
2. The forked child writes `0` to the cgroup's `cgroup.procs` in `pre_exec` (one async-signal-safe `write(2)`), before bwrap runs. Every process of the session is therefore counted, including bwrap, its init and the bridge.
3. Teardown writes `cgroup.kill` (Linux 5.14 and later) and waits until the cgroup is empty. On older kernels it SIGKILLs each pid until the cgroup is empty. It then removes the cgroup.

**The workload cannot loosen its limits.** Inside the sandbox the cgroup tree is mounted read-only (`--ro-bind / /`), the sandbox has its own cgroup namespace, and Landlock denies writes outside the writable roots. `m5_aggregate::the_workload_cannot_loosen_its_cgroup` asserts that no cgroup file of the user opens for writing from inside.

**Fail closed.**
- A request with an aggregate limit the daemon did not verify is refused (`limit_unsupported`) and runs nothing.
- The Seatbelt backend refuses any aggregate limit.
- No native or weaker fallback exists, and no flag adds one (I8).

## Not provided (investigated)

- **I/O limits.** `io.max` is not delegated to users on either runner image. It also needs the block device under the workspace, which may be overlayfs, tmpfs or a network filesystem. Not offered until a deployment delegates `io` and the device can be resolved.
- **Workspace storage quotas.** cgroups do not limit disk use. Options are a per-session loop-mounted filesystem (needs privilege), project quotas on XFS or ext4 (needs administrator setup), or a per-workspace tmpfs, which counts against `memory.max`. `file_size_bytes` still bounds each file. No quota is offered.
- **Network budgets.** All egress already passes through the broker proxy, so a byte or request budget per session is enforceable there without cgroups. It is a separate change, with the budget in the request and denials audited.
- **Process-tree termination.** On Linux, the PID namespace already ended every process. `cgroup.kill` adds a kill that does not depend on the tree. On macOS, ADR-049's profile-based teardown remains.
- **macOS.** There is no per-session resource container for unprivileged processes. Seatbelt has no resource rules; `RLIMIT_AS` is not enforced; there are no `task_policy` aggregates for process groups. Aggregate limits are refused on macOS. A VM tier (Virtualization.framework, [[ADR-013 Seatbelt for macOS MVP with VZ Hedge]]) would give whole-VM memory and CPU limits. That belongs to Phase 7 (hard isolation tiers).

## Alternatives considered

| Alternative | Why rejected |
|---|---|
| Reuse `memory_bytes` as the session total on Linux | It silently changes the meaning of a field that schedulers already send. |
| Run `brokerd` as root, or a setuid cgroup helper | Adds privileged code to the trusted base. Delegation gives the same control unprivileged. |
| Poll usage from `brokerd` and kill over the limit | Racy and late, and memory overshoots before the poll. The kernel enforces at allocation time. |
| Use the cgroup when present, otherwise rlimits | A scheduler would get a weaker guarantee than it reserved. It is refused instead. |

## Invariants

- **I2:** an aggregate limit that cannot be set refuses the launch. The cgroup is created and verified before the sandbox starts.
- **I5:** cgroup files are outside every writable mount (tested).
- **I8:** no new flag. `BROKER_NO_SYSTEMD_SCOPE` only removes delegation, which turns aggregate limits into refusals.
- None is weakened.

## Tests

- `launcher::cgroup::tests`: path, flat-keyed file and `cpu.max` parsing, and refusal of undelegated controls.
- `execspec::tests::aggregate_limits_in_capabilities_and_requests`: the grammar, an old capabilities report still parsing, and the identity naming the enforcement.
- `brokerd::exec::tests::aggregate_limits_are_refused_without_delegation_and_reported_with_it`.
- End to end, `m5_aggregate`:
  - `unsupported_aggregate_limits_are_refused` (every OS; on Linux CI, pids and memory must be delegated);
  - Linux: `session_memory_binds_the_processes_together` (two 48 MiB processes pass under 512 MiB and are killed under 64 MiB, with `memory_limit`);
  - Linux: `processes_bind_the_session`;
  - Linux: `cpu_bandwidth_throttles_the_session` (24.04);
  - Linux: `the_workload_cannot_loosen_its_cgroup`.

## Build log

- 2026-12-20: built on branch `phase2-aggregate-limits` ([Marioiubas/sandbox#3](https://github.com/Marioiubas/sandbox/pull/3)). Code: `code/crates/launcher/src/cgroup.rs`, `cgroup/linux.rs`, `execspec/src/limits.rs`, `broker-cli/src/cmd/ctl.rs`.
- 2026-12-20: CI run 50591909581 green on ubuntu-22.04, ubuntu-24.04, macos-15 and macos-26. `m5_exec::refusals_are_results_and_run_nothing` now refuses whichever limit the host reports unsupported (processes is enforced on Linux with delegation).
