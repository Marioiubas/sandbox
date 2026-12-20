# Alpha 001 reviewer package: Sandbox (Noetform Boundary)

What an independent reviewer needs to check the Sandbox side of Alpha 001:
- what to build;
- how to produce execution evidence;
- where each claim is tested;
- what is *not* claimed.

This package supplies evidence and runs no verdicts. Alpha 001 acceptance is decided through IntelligenceOS and Noetform Assurance, under their own acceptance suite and reviewer pins. Nothing here changes those, and nothing here is a sign-off.

## 1. Pins

| Item | Value |
|---|---|
| Repository | https://github.com/Marioiubas/sandbox (Apache-2.0), product code in `code/` |
| Commit ComputeMesh CI builds today | `1893840fd026b0ca6aa4eeb0f8e6831f9f090c85` |
| Contract | `broker.exec/v1`, `code/docs/contracts/execution-v1/` |
| Effective-policy binding | added after that pin (ADR-055); optional, so the pinned consumers are unaffected |

A reviewer should review the commit the acceptance suite pins. If that pin moves to a commit with ADR-055, `broker capabilities --json` lists `"features": ["effective_policy/v1"]`.

## 2. Build and record evidence

On macOS 15 or later, or Ubuntu 22.04/24.04 (bubblewrap, seccomp, and Landlock ABI ≥ 1 required):

```sh
git clone https://github.com/Marioiubas/sandbox && cd sandbox/code
git checkout <pinned commit>
scripts/reviewer-evidence.sh /path/to/evidence
```

The script exists from the ADR-055 commit onward. For an earlier pin, run it from a later checkout pointed at the pinned build, or run the same commands by hand. It refuses to run on a tree with uncommitted changes, so the evidence always names a commit. It writes:

| File | What it is |
|---|---|
| `manifest.json` | source commit, rustc, OS, SHA-256 of `broker`, `brokerd`, `broker-sandbox-shim` and of every evidence file, and the exit code of each step |
| `capabilities.json` | `broker capabilities --json`: contract versions, tiers available here, policy digest, limit enforcement |
| `plan.json` | `broker exec --plan` for a fixed sample: admission only, nothing runs |
| `result.json` | the sample run, bound to the plan's identity |
| `refused.json` | the same bound request after the restriction overlay changed: expected `refused` / `restrictions_mismatch` |
| `evidence.json` | `broker evidence` (no credential values, bodies or arguments) |
| `audit-verify.txt` | `broker audit verify`: the hash chain |
| `doctor.txt` | `broker doctor`: layers present, policy validity |

The sample uses a throwaway `BROKER_HOME`, an empty host policy (`version = 1`), no credentials and no egress.

## 3. The Sandbox-dependent Alpha 001 case

The IntelligenceOS acceptance suite lists `isolation-unavailable-computemesh` as a Sandbox-dependent case. Its expected behaviour is a refusal, never a native fallback. The broker refuses, and runs nothing, when:

| Condition | Result | Test |
|---|---|---|
| A required isolation layer is missing | `refused` / `isolation_unavailable`, or the launch fails closed (I2) | `invariants::i2_*`, `m5_exec::refusals_are_results_and_run_nothing` |
| The request asks for another tier (`microvm`, `native`) | `refused` / `isolation_unavailable`; never downgraded | `m5_exec::refusals_are_results_and_run_nothing` |
| The request asks for GPUs | `refused` / `gpu_isolation_unsupported` | same |
| A limit the host cannot enforce | `refused` / `limit_unsupported` | same |
| `capabilities` reports no tier | `isolation: []`, so a scheduler must not place work | `m5_exec::capabilities_report_the_contract_and_the_policy_digest` |

No flag turns isolation off (I8, `broker-cli::tests::no_flag_disables_isolation`).

## 4. What the evidence shows, claim by claim

| Claim | Where it is tested |
|---|---|
| A request only narrows host policy; unknown grants are refused | `m5_exec::only_the_named_egress_entries_apply`, `refusals_are_results_and_run_nothing` |
| No secret enters the workload; credentials arrive as sentinels | `m5_exec::credentials_reach_only_named_entries_and_only_as_sentinels`, `invariants::i1_*` |
| Writes are confined to the workspace | `m5_exec::writes_are_confined_to_the_workspace` |
| Deadline and cancellation end the workload and its descendants | `m5_exec::the_deadline_ends_the_workload_and_its_descendants`, `cancellation_ends_the_workload`, `m4_teardown` |
| The restriction overlay only narrows and is recorded | `m5_restrictions` |
| The identity planned is the identity enforced (ADR-055) | `m5_exec_binding::a_plan_binds_the_launch_to_the_effective_policy` |
| Every decision is in a hash-chained audit log outside the sandbox | `invariants::i9_*`, `audit verify` |

## 5. Not claimed

- **Hostile multi-tenant code and GPUs.** The process sandbox shares the host kernel. It is not a boundary for hostile multi-tenant code, and it does not isolate GPUs.
- **Misuse of granted authority.** The broker does not stop a workload from misusing authority its request grants. It shrinks that authority and records its use.
- **M4 release gates.** The gates are not met. `90-build/evaluation/M4 Release-Gate Evidence Matrix.md` in the vault lists what is missing: the external pentest (E7), SandboxEscapeBench (E6), and notarised, published releases (E9).
- **Fuzzing hours.** Hours for `exec_request` and `restrictions` start from their 2026-12-20 changes.
- **Quantum safety, FIPS, compliance certification.** None is claimed.

## 6. Contacts and process

- Report findings as GitHub issues on the repository. Report security issues privately, as a GitHub security advisory on the repository.
- Review outcomes belong in the IntelligenceOS / Noetform Assurance record.
