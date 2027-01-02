# Supported platforms and security guarantees

What `broker` enforces, on which platform, and what it does not claim. Each row names the test that checks it. The threat model and its residual risks are in [threat-model.md](threat-model.md); this page summarises them by platform. As of 2026-12-26, no release has been published and the M4 release gates are not met.

## Platforms

| Platform | Status | Isolation tier | CI |
|---|---|---|---|
| macOS 15, macOS 26 (Apple silicon) | supported | `broker`: Seatbelt (`sandbox-exec`) | `macos-15`, `macos-26` |
| Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04 | supported | `broker`: bubblewrap with no network interface, seccomp, Landlock (ABI ≥ 1; ABI ≥ 4 also confines TCP) | `ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04` |
| Other Linux with the same kernel features | expected to work, not tested | as Ubuntu | — |
| Windows | not supported: the backend offers no tier, so every request is refused | none | — |
| Hard tier (microVM, gVisor) | research prototypes, not shipped (ADR-062, ADR-074, ADR-075); release programs are checked to contain neither | none | workflow `isolation-bench`, job `tiers`; says nothing about a release |

`broker doctor` checks every layer. Launch is refused if any required layer is missing (I2), and no flag skips a layer (I8).

## Guarantees in the `broker` tier

| Guarantee | macOS | Linux | Checked by |
|---|---|---|---|
| The broker's proxy is the only way out; DNS is resolved by the broker | yes | yes, but for the answers of a workload that may be reached (`[inbound]`, off by default) | `m0_categories`, `invariants`, `m26_inbound` |
| No secret in the session, only per-session sentinels (I1) | yes | yes | `m1_secrets`, `invariants` |
| Foreign credentials are rejected (I7) | yes | yes | `m1_secrets` |
| Policy, config and hooks cannot be written from inside (I5) | yes | yes | `invariants` |
| Every decision goes to a hash-chained log outside the session (I9) | yes | yes | `invariants`, `m9_receipts` |
| A rewritten or rolled-back log is detected against a witness | yes | yes | `m9_receipts` |
| A receipt is checked, and a log's growth followed, without the log: Merkle proofs against witnessed tree heads (ADR-067) | yes | yes | `m12_proofs` |
| A witness on another machine knows which host a log belongs to and remembers for good that it was replaced, shortened or rewritten; a receipt is checked against that (ADR-087; not signed) | yes | yes | `m21_witness` |
| A fenced workload's stale or unfenced retry is refused, and an older running attempt is ended before a newer one launches (ADR-068, opt-in, per host) | yes | yes | `m13_fencing` |
| Per-process CPU, file-size and open-file limits | yes | yes | `m5_exec` |
| Per-process memory limit | no (refused) | yes | `m5_exec` |
| Whole-session memory, process and CPU limits | no (refused) | yes, with delegated cgroup v2 (ADR-056) | `m5_aggregate` |
| Processes are ended at teardown, including those that leave the group | yes, by Seatbelt profile (ADR-049) | yes, by PID namespace | `m4_teardown`, `m8_lifecycle`, `m8_launch_crash` |
| Refused kernel operations are recorded | partly (rate-limited reports) | seccomp refusals yes; Landlock no | `m4_kernel_denials` |
| No accelerator reachable from a session | yes: Metal finds no device; no driver or service of the GPU, the Neural Engine or the video units answers | yes: no device node in `/dev`, and none works elsewhere | `m10_accelerators`, `m22_accelerators` |
| Managed governance (root-owned `governance.json`) only narrows; untrusted governance refuses every session (ADR-066) | yes | yes | `m11_governance` |
| A fleet revocation list (root-owned `revocations.json`) ends the running sessions it names and refuses them; an unusable or older list refuses every start (ADR-086) | yes | yes | `m20_fleet` |

## Accelerators

- **No tier gives a session a GPU or other accelerator.**
  - `broker capabilities` lists the host's devices and reports `exposure: none` for each tier (ADR-065).
  - A request with `limits.gpus > 0` is refused.
  - On macOS a session's request for an IOKit connection is refused before a driver of the host is asked (ADR-089).
  - The microVM prototype passes no host device, although Firecracker can since v1.19.0.
- **On Linux a session can read the host's PCI device list in `/sys`.** That is device metadata, not access.
- **What the broker does not claim:**
  - secure GPU sharing;
  - device isolation between workloads;
  - confidential execution;
  - cross-device memory isolation.

  Any of those needs physical validation on real hardware and an independent review first. The measurement protocol is in [`eval/accelerators/`](../eval/accelerators/README.md). It has not been run on a discrete GPU. What a design would have to show first is in [ADR-089](../../95-decisions/ADR-089%20Accelerators%20Stay%20Out%20of%20Reach.md).

## Never claimed, on any platform

- **Prompt-injection protection.** It does not prevent prompt injection, and it does not stop an agent from misusing authority it legitimately holds.
- **Zero exfiltration.** Allowed destinations remain channels.
- **Escape-proof standard tier.** It shares the host kernel.
- **Signed or authenticated evidence.** Receipts, checkpoints, tree heads and proofs are unsigned until G-CRYPTO.
- **Governance against the machine's administrators, or multi-party approval.** Governance and the fleet's revocation list are trusted by file ownership, are not signed (G-CRYPTO), and every approval comes from the host user (ADR-066, ADR-086).
- **An external security review.** None has been done yet (M4 E7).
