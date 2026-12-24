---
title: "ADR-075 Jailed Firecracker on a Copied Workspace"
aliases: ["ADR-075", "Phase 18b", "copied workspace", "workspace_copy", "microVM backend", "broker-vm-jail"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/isolation, invariant/i1, invariant/i2, invariant/i8, invariant/i9, milestone/m4]
status: built
confidence: medium
created: 2026-12-22
updated: 2026-12-24
summary: "The microvm tier as a launcher backend behind brokerd, still a prototype that no release contains: Firecracker under its own jailer, started by one small root helper that takes numbers and open descriptors but no paths, on a copy of the workspace. broker.exec/v1 gains optional fields: a microvm request must say it runs on a copy (workspace_copy/v1), and capabilities explain every tier and report KVM (tiers/v1). Declared outputs are published only after an attempt has succeeded. A host without KVM, the jailer or an intact image refuses; no other tier stands in."
related: ["[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]]", "[[ADR-062 Exact Isolation Tiers and the Hard-Tier Investigation]]", "[[ADR-002 OS Process Sandbox by Default with VM Hard Tier]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-056 Aggregate Session Limits via Delegated cgroup v2]]", "[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[Firecracker]]", "[[gVisor]]", "[[Two-Tier Isolation Design]]", "[[Sandbox Launcher]]", "[[Isolation Tier Measurements]]", "[[I1 No Secrets in the Sandbox]]", "[[I2 Fail-Closed Launch]]", "[[I8 No Flag Disables Isolation]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[MOC Decisions]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]"]
sources: ["https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md", "https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md"]
superseded_by:
code: ["code/crates/microvm/", "code/crates/launcher/src/backends/microvm/", "code/crates/launcher/src/guest.rs", "code/crates/execspec/src/workspace_copy.rs", "code/crates/execspec/src/tiers.rs", "code/crates/brokerd/src/exec/tiers.rs", "code/crates/brokerd/src/exec/copy_tests.rs", "code/eval/isolation/broker-vm-setup.sh", "code/eval/isolation/vm_checks.py", "code/tests/fuzz/fuzz_targets/vm_wire.rs", ".github/workflows/isolation-bench.yml"]
---

# ADR-075 Jailed Firecracker on a Copied Workspace

> A microVM shares no directory with the host, so the contract has to say that the workload runs on a copy. With that said, Firecracker runs under its jailer and under the same broker as every other tier.

## Status

**Accepted by the owner (2026-12-23).** Proposed 2026-12-22. Built as a prototype and merged to `main` on 2026-12-23 (PR 23, `73c0caf`), behind a build feature that is off by default. No release contains it. Acceptance covers this design. It is not the external review below, and it does not allow a release.

## Context

[[ADR-074 Hard Isolation Prototypes for gVisor and Firecracker]] ran Firecracker outside brokerd and without the jailer. It listed what was missing before a backend could exist: a contract for a copied workspace, the jailer, crash cleanup, whole-session limits, and the broker's own governance. The owner asked for exactly those (2026-12-22), kept gVisor as an experimental alternative for CPU-bound workloads, and repeated one rule: never silently downgrade isolation when Firecracker or KVM is unavailable.

## Decision

### 1. The contract says where writes go

- **`workspace_copy`** is a new optional request field (feature `workspace_copy/v1`). It is required for `microvm` and refused for every other tier. A scheduler that does not know about the copy is told so (`workspace_copy_required`) instead of losing files.
- **The copy is bounded.** A workspace over `max_bytes` is refused (`workspace_too_large`), never copied in part.
- **Inputs are checked on the copy,** so what was verified is what runs.
- **What the policy denies reading is not in the copy at all,** and the result counts it as `withheld`.
- **Declared outputs are published only after the attempt has succeeded:** after revocation, fence and lease have had their last word. All are written beside their places first, then renamed. An output the policy denies writing refuses the request before anything runs.
- **`capabilities` explains every tier** (feature `tiers/v1`): available or not, why not, live or copied workspace, and whether KVM answers. It is for placement and messages. Admission asks the backend, never this.

### 2. One backend per build

The backend exists only with the cargo feature `launcher/prototype-microvm`. The feature is off by default and does not compile together with the gVisor one. Such a build runs `microvm` and nothing else. The backend refuses with `isolation_unavailable` if KVM does not answer, the helper cannot be reached, a file of the installation is missing or can be changed by anyone but root, or cgroup v2 lacks a controller. There is no code that could choose another tier.

### 3. One small root helper

Firecracker's jailer needs real root. brokerd does not run as root and does not get to. So one program does, `broker-vm-jail`, reached through a sudo rule for its four verbs.

- **It takes no path, name or argument from its caller.** The request is three bounded numbers. The disk image and the job arrive as open descriptors, which the caller could only have if it may read them.
- **Its own files are root's:** `/opt/broker-vm`, checked up to `/` before every machine.
- **Each machine has a slot** with its own user, jail directory and cgroup, held by a file lock.

### 4. The chain that ends a machine

| What dies | What ends the machine |
|---|---|
| The workload | The guest's init reports, the supervisor collects, the helper removes everything |
| brokerd | The supervisor has a parent-death signal; its end closes the helper's stdin; the helper kills and removes |
| The supervisor | The same, from its second step |
| The helper | The machine's first process is init of its own PID namespace and has a parent-death signal, so the kernel ends the machine. Its files stay until a sweep, which runs at once when a session ended before its time, and before the slot is used again |

The helper holds a lock on the session until the machine is gone. brokerd's teardown and its start sweep wait for that lock, so a replacement does not start beside its predecessor.

### 5. The same governance

The guest has no network device. Its one way out is a vsock port that the supervisor joins to brokerd's own socket. Policy, credentials, fences, leases, revocation and audit are therefore the ones every tier has. The host never mounts or parses a filesystem the guest wrote.

The executable's identity comes from the guest, because the host's file of that name is not what runs. It is sent before the workload starts and is on `session.ready`.

### 6. Limits

| Limit | Enforced by |
|---|---|
| `session_memory_bytes` | The guest's memory size (at least 128 MiB), and the jail's cgroup around the whole VMM. Reported as `memory_limit` |
| `cpu_millicores` | The number of vCPUs, and `cpu.max` on the jail's cgroup |
| `processes` | `RLIMIT_NPROC` for the workload's user, which nothing else in the guest has |
| Per-process limits | The guest kernel |

## What it does not do

- **It is not shown to resist an escape.** Nothing here tested one. No claim of isolation between hostile tenants follows from it.
- **A guest that takes over its own kernel can lie** about how its workload ended, what it used and which executable ran, within the bounds the host checks. It cannot name a path, reach another host or get a credential that way.
- **Any user with the sudo rule can fill all 16 slots.** It is for a host with one trusted operator account.
- **A crash between two renames can publish some outputs and not others.** Each file is whole.
- **MCP servers and `broker run` are refused.** So is a workspace owned by root.
- **Not vendored:** the guest kernel and root filesystem are Firecracker's CI artifacts, pinned by the checksum of our first download, because Firecracker publishes none for them. They are not a reviewed or minimal guest.
- **SMT, KSM and swap** are reported by the probe and not enforced.

## gVisor

The owner keeps gVisor as an **experimental alternative for CPU-bound workloads** (2026-12-22). Its prototype and its CI job stay as they are. It keeps a live workspace and needs neither KVM nor root. The measured cost of processes and small files makes it a poor fit for build-and-test loops. It is never used in place of Firecracker, or the other way round.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Run brokerd as root | The daemon parses hostile network traffic. One small program that parses three numbers is a far smaller thing to trust. |
| A setuid helper | The same power without sudo's rule, log and per-user control. |
| Firecracker without the jailer | A VMM escape would then have the user's own files and network. |
| Tell schedulers about the copy in documentation only | A caller that missed it would lose files without an error. |
| Fall back to `broker` when KVM is missing | The downgrade the owner forbids ([[I8 No Flag Disables Isolation]]). |
| Publish outputs when the workload exits 0 | A revocation could still win the race, and a revoked attempt must leave nothing behind ([[ADR-063 Lifecycle Races Found by the Chronos Model]]). |
| virtio-fs for a live workspace | Firecracker has none, and it would put a file server for guest requests on the host. |

## Before it could ship

- An external review covers the helper, the jail and the guest. (The owner accepted this ADR on 2026-12-23.)
- New fuzzing hours for the parsers that reach `execspec`, and for `vm_wire` ([[M4 Release-Gate Evidence Matrix]]).
- A guest kernel and root filesystem that the project builds or verifies, and an update path for Firecracker advisories (a version floor in the installer).
- An installer and removal path that is not a test script.
- Host settings enforced, not only reported.
- `m*` conformance tests that can run against this tier. They use `broker run`, which it refuses, so `vm_checks.py` stands in for them.
- Copy cost measured on workspaces larger than 200 MiB or 5,000 files, and reduced if it matters: every attempt pays it.

## Invariants affected

- [[I1 No Secrets in the Sandbox]]: held. The guest gets the same environment and trust bundle as every tier, and denied files are not copied.
- [[I2 Fail-Closed Launch]]: held and extended to KVM, the jail, the images and the guest's own checks.
- [[I8 No Flag Disables Isolation]]: held. The tier is fixed when the program is built.
- [[I9 Hash-Chained Audit Outside the Sandbox]]: held. The rows are brokerd's.
- No invariant is weakened.

## Build log

- 2026-12-22: contract step (`6cd7e5e`), backend, helper and guest (`d803467`), installer, checks, fuzz target and CI job (`92f3036`). macOS: `brokerd` 100, `launcher` 44, `execspec` 51 and `microvm` 11 unit tests pass; clippy is clean for macOS and Linux.
- 2026-12-22, found by rereading before the first run: after `unshare(CLONE_NEWPID)` the helper could not have started a thread (it now forks into the new namespaces); it could have signalled a process id it had already reaped; the supervisor could have written a second status into a reused descriptor; and an output below `.git` was refused where the policy allows it.
- 2026-12-22, **first run on KVM** ([51162506083](https://github.com/Marioiubas/sandbox/actions/runs/51162506083), `e044496`): every check passed but one.
  - **Passed:** no way out of the list was open; only declared outputs came back, and none from a failed run; denied files were not copied; the VMM ran as its own user with no capabilities, seccomp on, its own namespaces and no network interface but loopback; three machines ran side by side; killing brokerd, the supervisor, the helper or Firecracker left nothing running (31 kills at spread moments and 11 aimed ones), and the next run worked.
  - **No stand-in:** without `/dev/kvm`, without the jailer, or with an image others can write, the request was refused with `isolation_unavailable`, and `capabilities` said why. It ran again once the piece was back.
  - **Failed:** running out of session memory was reported as `nonzero_exit`. The guest kernel refused an allocation larger than the whole guest, so nothing was killed. The guest now overcommits, as a host with more memory than one session does, and the kill is reported as `memory_limit`.
  - Measurements: [[Isolation Tier Measurements]].
- 2026-12-22, second run on KVM ([51168681978](https://github.com/Marioiubas/sandbox/actions/runs/51168681978), `b393794`): **running out of session memory is now reported as `memory_limit`**, with one OOM kill counted. Every isolation, limit and crash check passed. The job still failed, because the new copy-cost measurement had a naming error in the script; what a large workspace costs is still not measured.
- 2026-12-23, third run on KVM ([51173192772](https://github.com/Marioiubas/sandbox/actions/runs/51173192772), `84141a6`): **every check passes.** Copy cost measured: a launch takes 227 ms with an empty workspace, 860 ms with 200 MiB in 200 files and 1,467 ms with 5,000 small files ([[Isolation Tier Measurements]]).
- 2026-12-23: the owner accepted this ADR.
- 2026-12-23: merged (PR 23, `73c0caf`) at the owner's request; `main` had exactly the tree CI had tested (`4c664d4`). Everything under "Before it could ship" is still open. A 24 h fuzzing campaign on 34 targets, `vm_wire` among them, started the same day on that commit.
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: outputs are staged beside their places and renamed only in the step that records the result (`microvm::copy::stage_outputs`), so an attempt revoked meanwhile changes no file.
