---
title: "ADR-063 Lifecycle Races Found by the Chronos Model"
aliases: ["ADR-063", "Phase 8 lifecycle races", "orphan sweep", "result re-check", "atomic grant"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, invariant/i9, invariant/i2, milestone/m4]
status: built
confidence: medium
created: 2026-12-20
updated: 2026-12-25
summary: "Roadmap Phase 8. The Chronos lifecycle model (Chronos ADR-0055, proposed) found five candidate races at ee6ab8b, and a real SIGKILL confirmed the first. (1) On macOS a workload outlived a killed brokerd while the CLI reported 'the session was stopped'. (2) The next attempt could run beside that orphan. (3) A revoked attempt could be reported succeeded. (4) An approval could be granted after its session was revoked. (5) An approval.granted row could be written for a grant that never took effect. Four fixes: the CLI sweeps a lost session before it reports, and says only what it found; a starting daemon sweeps sessions earlier ones left; a revocation on record when the result is written decides it; a grant checks scoped revocation and cannot be split from its row by the session ending. Each fix has a test that fails without it. The real system matches the model's predictions for 8 replayable scenarios."
related: ["[[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]]", "[[ADR-050 Execution Contract for Schedulers]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[ADR-061 Console Interfaces for IntelligenceOS]]", "[[Chronos Lifecycle Model]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[I2 Fail-Closed Launch]]", "[[Threat Model Non-Goals]]", "[[MOC Decisions]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-088 In Force from the Row On]]"]
sources: []
superseded_by:
---

# ADR-063 Lifecycle Races Found by the Chronos Model

> What a dead daemon leaves running is stopped before anyone is told the session ended. A revocation on record decides the result. A grant is refused once its session is revoked, and it cannot be split from its audit row.

## Status

Proposal (2026-12-20). The code, the tests, and the comparison with real fault injection are on the branch `phase8-chronos-lifecycle` (stacked on Phase 7). It is set to built once CI is green on macOS and Linux. The Chronos model is on Chronos's own proposal branch, ADR-0055 there. It is a draft pull request, not merged, awaiting the owner's acceptance.

## Context

Roadmap Phase 8 ("Chronos reliability laboratory") asks for four things:

- model Sandbox's real lifecycle semantics in Chronos;
- investigate races involving revocation, approval, expiry, cancellation, restarts and stale scheduler leases;
- turn counterexamples into executable regression tests;
- compare simulated results with real fault-injection experiments.

The standing guidance: "Simulation alone does not establish that the real security boundary holds."

The model ([[Chronos Lifecycle Model]]) was read from the code at `ee6ab8b`. It explores every interleaving with up to three of five actors: revoker, stale lease, crash, approver and canceller. The search is breadth first, so each counterexample is minimal. At the pin it found the following.

| Model property | Shortest path | What it means in Sandbox |
|---|---|---|
| **L3** nothing runs after its result (macOS) | `start launch daemon:crash` | `brokerd` killed: Seatbelt has no parent-death signal, so the workload keeps running and writing to the workspace. Meanwhile the CLI writes `error`/`broker_unavailable` with "the session was stopped". |
| **L4** no orphan beside a session (macOS) | `… daemon:crash daemon:restart retry launch` | The scheduler retries, and two processes write the same workspace. |
| **L2** no success after a revocation | `start launch exit revoke finish` | The loop's `select!` is unbiased, and nothing re-checks before the result. A revocation already on record can be followed by `succeeded`. |
| **A1** no grant after a revocation | `start launch revoke ask grant` | `grant_json` checked capability revocation (ADR-057) but not session or workload revocation (ADR-061). |
| **A2** every `approval.granted` row takes effect | `… ask grant` with the session ending before `grant_until` | The row is written first (I9), then `grant_until` fails with "no longer running". The audit then says granted, and nothing was. |

**A real spot-check before any fix** confirmed L3. On macOS 26 at `ee6ab8b`:

- A 12 s `broker exec` workload wrote a counter every second.
- `kill -9 brokerd` came after 3 s.
- The CLI exited 125 with "lost the connection to brokerd; the session was stopped".
- The workload wrote all 12 counts and its final marker.

What held throughout: Seatbelt still applied, and the proxy died with the daemon, so the orphan had no network and no credentials (I1 and the egress invariants were never at stake). The defect is two writers in one workspace, and a result that is no longer the last word.

## Decision

Each change below is a semantic change, stated here before the code.

1. **The CLI sweeps a lost session before it reports** (`brokerd::leftovers::lost_connection`; `broker exec` and `broker run`).
   - The CLI keeps the session ID from the start response.
   - On a lost connection it stops every process left of that session, found by its directory alone. There is no root pid, so the sweep uses the session's own Seatbelt profile and the descendants of those processes (`launcher::reap::sweep_session_dir`, ADR-049's method without the group).
   - The message states only what the sweep found: "stopped N process(es) left of session S", or "nothing of session S was left running".
   - On Linux the message named the parent-death signal that ended the sandbox. Since 2026-12-22 the CLI sweeps there too and reports what it found.
   - The state stays `error`/`broker_unavailable` and the exit stays 125.
2. **A starting daemon sweeps what earlier ones left** (`leftovers::sweep_all`, run in `Server::bind` once the socket is this daemon's).
   - Every directory under `run/s/` named by a session ID is a session whose daemon died, since a clean teardown removes its directory.
   - Its processes are stopped, then its directories are removed.
   - This covers a CLI killed together with its daemon, where nothing else is left to sweep. Any later `broker` command starts the daemon, so the sweep comes before the next attempt launches.
3. **A revocation on record when the result is written decides it** (`exec::settle`, called after the session loop).
   - If the loop did not see a revocation, the daemon checks once more before the result.
   - If a matching revocation is on record (capability, session, workload or attempt), the attempt is `cancelled`/`revoked` and its outputs are not reported, even if it exited 0 first.
   - Rationale: a scheduler that revoked an attempt must not commit that attempt's outputs. `succeeded` after `session.revoked` is a contradiction in the audit stream.
   - The failure message now says "revoked: its capability, session, workload or attempt". It used to say "its capability", which was wrong for ADR-061's scopes.
4. **A grant checks scoped revocation, and cannot be split from its row.**
   - `grant_json` refuses an approval whose session is revoked by any scope. `Binding` now carries the execution's workspace, workload and attempt IDs.
   - `Registry::unregister` (session end) takes the same `granting` lock that `grant_json` holds from its checks through the row to `grant_until`. The lock order is the same everywhere: `granting` first.
   - A grant lost to a daemon crash after its row goes with the session, which ended with the daemon.
   - The lock covers the end of a session, not its start: a session that runs but is not ready yet cannot be granted anything. Until 2026-12-25 the row was written before that was found out, so the promise did not hold there. It is now asked before the row ([[ADR-088 In Force from the Row On]]).

**Not changed, and documented as limits** (the model's hypotheses):

- **H1.** A revocation expires. A stale lease retrying after that runs (`revocation-expires-then-stale-retry`, observed).
- **H2.** Admission and launch are separate steps. A revocation between them lets the workload start, and the loop's first check ends it.
- **H3.** Sandbox does not fence attempts. Two attempts of one workload sent at once both run. Fencing is the scheduler's job. Making it Sandbox's would need its own ADR.

## Alternatives

- **Tie the macOS sandbox to the daemon's lifetime.** For example, a watchdog process, or a kqueue `NOTE_EXIT` watcher in the shim. Rejected for now: the watcher would itself have to survive the daemon and outlive any sandboxed process. A sweep by profile reuses ADR-049's reviewed mechanism.
- **Write the result only after a final revocation check inside the select loop** (a biased `select!`). This only narrows the window, because an exit can still land between the check and the result. A check after the loop is the last point before the result.
- **Grant first, then write the row.** Rejected: it breaks "no row, no approval" (I9), because a request could be served on a grant that is not yet recorded.
- **Fence attempts in Sandbox (H3).** It would change the execution contract (ADR-050) for every scheduler. Out of scope.

## Consequences

- The model's six invariants hold in all configurations with the fixes. Its ablation test shows each fix is needed:
  - without the CLI sweep, L3 returns;
  - without the start sweep, L4 returns;
  - without the re-check, L2 returns;
  - without the grant fix, A1 and A2 return.
- **Real fault injection agrees with the model.** `m8_lifecycle` replays the 8 replayable scenarios against the real CLI, daemon and sandbox, and compares outcomes, anything running after its result, and live processes.
  - With these fixes, all 8 agree with `macos-fixed`.
  - Against the unfixed pin, all 8 agree with `macos-pin`. L3 and L4 reproduce for real.
  - One first-run disagreement was a harness error and is recorded below.
- A scheduler sees `cancelled`/`revoked` where it used to see `succeeded` for an attempt revoked just as it finished. That is the intended change.
- **Correction (2026-12-22).** "On Linux the sandbox dies with brokerd" was not true during a launch. See `## Implementation notes`.
- Container and microVM tiers do not ship (ADR-062), so their daemon-crash behaviour is not modelled or tested. A backend for either needs its own answer to "what does a dead daemon leave running".

**Correction (2026-12-22).** "On Linux the sandbox dies with brokerd" was not true during a launch. See `## Implementation notes`.

## Invariants and notes affected

- [[I9 Hash-Chained Audit Outside the Sandbox]] is strengthened. An `approval.granted` row always has its grant (since [[ADR-088 In Force from the Row On]] also while the session starts), and no `succeeded` follows a `session.revoked` that covers it.
- [[I2 Fail-Closed Launch]] is unchanged. The start sweep runs after the single-instance check and never relaxes a launch.
- No invariant is weakened.
- Notes updated: [[ADR-049 Teardown Finds Session Processes by Seatbelt Profile]], [[ADR-050 Execution Contract for Schedulers]], [[ADR-057 Delegated Capabilities and Bound Approvals]], [[ADR-061 Console Interfaces for IntelligenceOS]], [[Chronos Lifecycle Model]], and `code/docs/contracts/execution-v1/README.md`.

## Validation

Every test below fails without its fix, except the agreement replays, which compare the whole system.

| Finding | Test | Without the fix |
|---|---|---|
| L3/F1 orphan after a crash | `m8_lifecycle::chronos_daemon_crash_while_running` (real SIGKILL); `launcher::reap::a_sweep_by_directory_finds_the_session_without_its_root` | the orphan keeps beating after the result (pin run) |
| L4 orphan beside the next attempt | `m8_lifecycle::chronos_daemon_and_cli_crash_then_next_attempt`; `leftovers::a_start_sweep_removes_what_an_earlier_daemon_left` | 2 processes live at the end (pin run) |
| L2 success after revocation | `exec::a_revocation_on_record_before_the_result_decides_it` | `succeeded` |
| A1 grant after revocation | `approvals::an_approval_is_not_granted_once_its_attempt_is_revoked` | fails (checked by removing the check) |
| A2 row without grant | `approvals::a_grant_row_always_has_its_grant_even_as_the_session_ends` (a hook between row and grant) | "the row is written but the grant failed" (checked by removing the lock) |
| Agreement with the model | `m8_lifecycle::chronos_*` (8 scenarios) | — |

## Implementation notes

**A daemon killed during a launch could leave a Linux sandbox behind (found and fixed 2026-12-22).** A comparison of isolation tiers for roadmap Phase 18 killed brokerd 100 ms into a session and found `bwrap` and the shim's bridge still running. `m8_lifecycle` kills brokerd only once the workload runs, so it could not see this.

- **How often.** With brokerd killed within 120 ms of the sandbox's first process, on a loaded arm64 container: 6 of 90 launches left something.
- **What was left.** `bwrap`'s namespace init and the egress bridge. No workload was among the leftovers. In 2 of the 90 the workload did start after brokerd was killed; it did not stay.
- **Why it matters even so.** The leftover keeps its mounts, so [[ADR-070 Crash-Safe Placeholder Recovery]] removes nothing while it lives, and nothing would have ended it before a reboot.

Three gaps, each closed in every Linux build:
1. **The shim ignored a failed status write.** It started the agent although brokerd could not hear it. Now a status that cannot be delivered means no agent (all platforms).
2. **The bridge outlived a shim that gave up,** and `bwrap`'s init waited for it. It now watches a pipe from the shim and ends with it unless an agent is starting. A signal does not work here: Landlock's signal scope forbids the shim to kill a process from before its ruleset.
3. **A `bwrap` killed before it wakes its init leaves the init asleep for good.** `bwrap` arms its parent-death signal, then wakes the init by writing to an eventfd. The init holds its own copy, so its read never ends, and it has not armed a signal yet. The gap is about one system call wide. The init runs nothing, but it keeps its mounts and the workload's stdio. Every starting daemon now kills each `bwrap` that names a dead session's directory, before it launches anything.

A sandbox whose brokerd died before `bwrap` armed its signal finishes its setup; then gap 1's rule stops it. It ends by itself.

**A first version of this fix was wrong.** It also set the parent-death signal between fork and exec. That made gap 3 wider: the signal could then arrive at any moment between the clone and the wake-up. Independent review of PR 22 found it by reading `bubblewrap.c`; 180 clean launches had not. That signal is gone from the shipped tier (the gVisor prototype still sets it for `runsc run`, which arms none of its own and has no such gap), and the count of 180 says nothing about the present code.

| Gap | Test that always fails without the fix |
|---|---|
| 1 | `launcher` `shim_status::no_agent_starts_once_brokerd_is_gone` |
| 2 | `launcher` `crash_tests::the_bridge_ends_with_a_shim_that_started_no_agent` |
| 3 | `launcher` `crash_tests::the_sweep_ends_an_init_that_a_killed_bubblewrap_never_woke` |

`m8_launch_crash` runs the race end to end. The windows are small, so without the fixes it fails in some runs only.

**Not covered.** If brokerd dies while a session is still being launched, the CLI does not know the session yet, so an init left by gap 3 stays until the next daemon starts. Until then it also holds the workload's stdout and stderr open: a caller that reads them to the end waits that long. macOS has no parent-death signal. A workload already told to start still outlives a killed brokerd there until the CLI's or the next daemon's sweep, as decided above.


## Build log

- 2026-12-20: Spot-check at `ee6ab8b` (macOS 26): the workload outlived `kill -9 brokerd`, and the CLI said "the session was stopped".
- 2026-12-20: Chronos model and fixtures: Chronos `proposed/sandbox-lifecycle-model` (`e9cbd0c`, Marioiubas/chronos#3, ADR-0055 proposed). The replayable predictions are copied to `code/tests/conformance/chronos/` with that revision.
- 2026-12-20: Fixes and tests:
  - `crates/brokerd/src/leftovers.rs` (new);
  - `launcher::reap::sweep_session_dir`;
  - `Server::bind`;
  - the `broker exec` and `broker run` lost-connection paths;
  - `exec::settle` and the server loop;
  - `approvals::grant_json`, `Registry::unregister`, `Binding::exec`.
- 2026-12-20: `m8_lifecycle` on macOS 26 with the fixes: 8/8 scenarios agree with `macos-fixed`.
- 2026-12-20: `m8_lifecycle` at `ee6ab8b` (harness only, `CHRONOS_CONFIG=macos-pin`): 8/8 agree with `macos-pin`.
  - `daemon-crash-while-running`: the workload kept running after `broker_unavailable` "the session was stopped".
  - `daemon-crash-restart-next-attempt` and `daemon-and-cli-crash-then-next-attempt`: 2 workloads live at the end.
  - **Harness triage.** In the first run, `revocation-expires-then-stale-retry` saw `refused/expired` where the model predicts `succeeded`. Model time passes only at ticks, but each real step also takes time. The retry came 16 s after the start, past a 15 s `not_after`. `not_after` now gets 2 s of slack per untimed event. This was a harness error, not a model or Sandbox defect.
- 2026-12-20: merged into main (PRs #5–#11 merged in stack order at the owner's request); status set to built.
- 2026-12-21: H1 and H3 are closed for schedulers that send a fencing token: [[ADR-068 Attempt Fencing for Scheduled Workloads]] (feature `fencing/v1`). Unfenced requests behave as above, so `m8_lifecycle` and its predictions are unchanged (8/8 still agree).
- 2026-12-21: the daemon-start sweep also removes the placeholders a crashed daemon left in workspaces ([[ADR-069 Shared Placeholders for Concurrent Sessions]]). `Swept` gains `placeholders`.
- 2026-12-22: the crash-during-launch gaps found and closed (`shim.rs`, `linux/inner/bridge.rs`, `reap.rs`; tests in `linux/crash_tests.rs`, `tests/shim_status.rs`, `m8_launch_crash.rs`). Taken out of Phase 18 (PR 21) as its own change to `main`, at the owner's request. The counts were made on the Phase 18 branch with the first version of the fix, on Linux 7.0 arm64. Revised after independent review the same day: the early signal removed, the Linux sweep added, the status pipe close-on-exec from the start, and `m8_launch_crash` timed from the real sandbox instead of a probe. A second review found that `m8_launch_crash` then accepted a surviving bridge or workload; it now accepts only a `bwrap` with no child. It also led to the start-up probe running without `--die-with-parent`.
- 2026-12-22: the first version was checked on Linux 7.0 arm64 from a clean build: `launcher` tests, `m8_launch_crash`, `m8_lifecycle` (8), `m5_exec` (10), `invariants` (14), `m0_categories` (9), `m13_fencing` (5), `m4_kernel_denials` (2), `m4_teardown`, `m15_leases` (2). The gVisor build passes the same apart from its two listed `m4_kernel_denials` differences.
- 2026-12-24: decision 3 left a window: the outputs are hashed after that last look, so a revocation could still be followed by `succeeded`. [[ADR-076 The Audit Record Decides What Is Revoked]] makes the last look, the row and the answer one step.
- 2026-12-24: [[ADR-076 The Audit Record Decides What Is Revoked]]: a CLI that died while its session was starting left the session without supervision, and on macOS its workload running. The session now ends as with any other lost client. A starting daemon sweeps before it does anything that can fail.
- 2026-12-25: point 4 had a gap at the start of a session (T21, found by the Chronos session). Repaired: [[ADR-088 In Force from the Row On]].
