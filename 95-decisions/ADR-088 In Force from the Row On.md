---
title: "ADR-088 In Force from the Row On"
aliases: ["ADR-088", "T19", "T20", "T21"]
type: decision
section: decisions
tags: [sandbox/decisions, decision, topic/lifecycle, topic/approvals, topic/mcp, invariant/i9]
status: built
confidence: medium
created: 2026-12-25
updated: 2026-12-30
summary: "Three places where the audit record and the broker still disagreed for a while. A revocation took effect only once its state file was replaced; it now does from its row on. An approval could be on record as granted for a session that was not ready yet, and was not granted; that is now asked before the row. An attempt refused after its process had started left its MCP server the 20 s of a normal end; it no longer does. A daemon that gave up on a session after 10 s now writes its stop row when the process goes after all."
related: ["[[ADR-063 Lifecycle Races Found by the Chronos Model]]", "[[ADR-076 The Audit Record Decides What Is Revoked]]", "[[ADR-078 Ends Do Not Wait for Other Work]]", "[[ADR-079 One Daemon per State Directory]]", "[[ADR-080 What Is Left of an Attempt That Is Over]]", "[[ADR-057 Delegated Capabilities and Bound Approvals]]", "[[I9 Hash-Chained Audit Outside the Sandbox]]", "[[I2 Fail-Closed Launch]]", "[[MOC Decisions]]"]
sources: []
superseded_by:
code: ["code/crates/brokerd/src/fence.rs", "code/crates/brokerd/src/enforcer.rs", "code/crates/brokerd/src/revocation.rs", "code/crates/brokerd/src/revocation/gate.rs", "code/crates/brokerd/src/revocation/watch.rs", "code/crates/brokerd/src/delegation.rs", "code/crates/brokerd/src/state_file.rs", "code/crates/brokerd/src/approvals.rs", "code/crates/brokerd/src/process.rs", "code/crates/brokerd/src/server/serving.rs", "code/crates/brokerd/src/session/running.rs", "code/tests/conformance/tests/m17_over.rs", "code/tests/conformance/tests/m17_ending.rs"]
---

# ADR-088 In Force from the Row On

> What is on record is in force, and what is not in force is not on record.

## Status

Built; merged with PR 33 (`1252ed7`, 2026-12-26) on the owner's word. AI agents wrote and reviewed it, and the review by the Chronos session was made by an AI agent too. No person has reviewed it.

## Context

The Chronos session ran `4ede5de` on Linux and placed delays at chosen system calls. It found three faults. How often they happen without a placed delay is not known.

- **T19.** The row `session.ready` could not be written, because the log was locked for longer than 5 s. The attempt was refused (`launch_refused`) and killed. A tool call that it had already sent still started its MCP server, which worked on for 17 to 18.5 s. The server found no reason why its attempt had ended and took it for a normal end ([[ADR-080 What Is Left of an Attempt That Is Over]]).
- **T20.** `broker revoke` wrote its row, then replaced its state file, and only then told the running sessions. With the file held up for 2, 4 or 6 s, the agent and its MCP server went on for that long. [[ADR-078 Ends Do Not Wait for Other Work]] says that an end never waits for a state file. There was a second effect: a revocation with a time to live of 2 s whose file took 6 s stopped an attempt that was requested after it had run out.
- **T21.** `broker approve` wrote `approval.granted` and then found that the session was not registered yet. The command failed and the approval stayed pending, but the row stayed as well. [[ADR-063 Lifecycle Races Found by the Chronos Model]] says that every such row has its grant.

## Decision

1. **A session that is let go before its process ended by itself ended early.** The guard of the enforcement thread says so when it is dropped (`Guard::disarm`). This covers every way out of a launch, not only the one Chronos found, so no caller has to remember it. The attempt's MCP servers then get no time, and their `session.stop` rows say "its launch was refused". One that is still waiting for its own first row is not started: every launch asks once more, after that row, whether its session is over.
2. **A revocation is in force from its row on.** After the row it is first held in memory, where admission reads it, then told to what runs, and only then written to its file. The same goes for a capability. **Nothing that ends waits for that file.** The gate of ADR-076 is released before it, so what another revocation names ends too, an attempt can finish and an approval can be granted. A higher fence takes the gate only after its file is written. A start without a fence takes nothing, so it only looks and waits for no file; if a fence is taken right after that look, the start is superseded like any attempt that runs. Each file has one writer at a time, and what is on record while another one writes goes into the next writing.
3. **A revocation carries when it was asked for and when it runs out.** It counts for whatever began before it was asked for, even if it has run out since (ADR-076, point 3). For what began later it counts only while it lasts. Admission judges by the same clock.
4. **`broker approve` asks before the row whether the session is ready.** If it is not, the command fails with "not ready yet, or no longer running", nothing is on record and the approval stays pending. After the row nothing can fail any more: the grant does not look the approval up again, so one that expires or is cancelled meanwhile is still granted, as the row says.
5. **`brokerd.pid` is written as soon as the daemon holds its lock,** before it opens the audit log. A daemon that hangs there can be found. A daemon does not start, and does not touch that file, where another one is serving, also if that one holds another lock or none.
6. **A session given up after 10 s still gets its `session.stop` row** if its process goes later. The stopping daemon stays until every session it supervises has ended, and sends the kill again once a second. It stayed for such a process before as well, but without writing the row. The row is missing only if the log cannot take it. A client that has stopped, and so does not read that its session has started, does not keep the daemon. The row says what is known: the signal or exit code the process ended with, and the same result that the caller gets.

## Alternatives

| Alternative | Why not |
|---|---|
| T19: mark the session in the branch for the failed row | It works. The next early exit somebody adds would have the fault again. |
| T20: tell sessions before the row | Something would be ended for a revocation that may never be on record (I9). |
| T20: tell sessions first and keep the gate until the file is there | Our first version. The AI review found that a second revocation then waited for the first one's file, and what it named ran on. |
| T21: register the session before its ready row | An approval could be granted to a session that is then refused. |
| Stop row: name it as a limit | The process's end is seen anyway, and the record is what others rely on. |

## Limits

- **The answer to `broker revoke` still waits for its file.** The kill does not. While the file is slow, sessions notice on the thread's next look, up to 250 ms later.
- **Commands that write the same file** still wait for each other: the answers of other revocations, issuing and delegating capabilities, and starts of `broker exec` that carry a fence.
- **A revocation that runs out while a request comes in** may still end that attempt, if the request came in while the row was being written: the revocation lasted when the request began, and had run out when it was admitted. Both have to fall within those moments. A request that comes in after the row is only judged by admission.
- **Reading a state file** can wait for the disk too. A revocation reads its file before its row, and refuses if it cannot. On a disk that does not answer at all, the row cannot be written either.
- **A capability delegated at the same moment** as its parent is revoked may be missing from the list in the `capability.revoked` row and in the command's answer. It is revoked all the same, because it names its parent.
- **A row that cannot be written** revokes nothing. [[ADR-077 Revoking Stops Work the Log Cannot Record]] says what is stopped then.
- **An attempt refused for want of its ready row** may have run for as long as the row waited: 5 s, or 10 s if another row was ahead of it (on Linux that of a refused system call), and longer on a slow machine. It has a `session.start` row, and a `launch_refused` row if the log can be written again.
- **Between that last question and the launch** there is still a moment. A server started in it is ended by the thread's first look.
- **An approval has to be given again** if it was refused because the session was not ready. That takes a person, but the time is short: from the process's start until its ready row is written.
- **No stop row** is written for a session whose daemon is killed by hand or crashes, or that was still being launched when the 10 s were over.
- **`brokerd.pid` is left behind** by a panic, a crash and every signal but SIGTERM (SIGINT, SIGHUP, SIGQUIT, SIGKILL), and by SIGTERM as long as the daemon does not serve yet.

## Invariants affected

None is weakened. [[I9 Hash-Chained Audit Outside the Sandbox]] is stricter: no row says "granted" for what was not granted, and a late end is on record. [[I2 Fail-Closed Launch]]: a refused launch leaves nothing that works for it.

## Tests

| For | Test |
|---|---|
| T19 | `enforcer::tests::only_a_session_that_ended_by_itself_leaves_time_to_what_works_for_it`; `m17_over::an_attempt_refused_for_want_of_its_ready_row_leaves_no_server` (real binaries and sandbox, the log locked until the attempt is killed); `server::agreement_tests::starts::nothing_launches_that_was_over_when_its_first_row_was_written` |
| T20 | `server::agreement_tests::on_time::a_revocation_on_record_ends_its_attempt_before_its_file_is_there` (attempt and capability); `unread::a_revocation_on_record_ends_the_reading_of_outputs_before_its_file_is_there` (the same for outputs that are being read); `on_time::a_revocation_waits_for_no_other_ones_file`; `starts::nobody_waits_for_the_file_of_a_fence`; `fence::tests::a_start_without_a_fence_does_not_wait_for_the_file_of_one`; `revocation::gate::tests::a_revocation_is_in_force_when_the_gate_is_released`; `delegation::tests::a_capability_is_revoked_when_the_gate_is_released`; `delegation::tests::nothing_is_delegated_inside_a_revocation`; `revocation::tests::a_revocation_that_ran_out_before_its_file_was_there_ends_nobody_later`; `revocation::tests::who_starts_before_the_file_is_replaced_is_refused`; `revocation::watch::tests::what_admission_let_in_is_not_ended_once_the_file_is_there`; `revocation::watch::tests::a_revocation_that_ran_out_before_its_row_was_there_ends_nobody_later` |
| T21 | `approvals::tests::nothing_is_on_record_as_granted_before_its_session_is_ready`; `approvals::tests::a_grant_on_record_takes_effect_though_its_approval_ran_out_meanwhile` |
| Points 5 and 6 | `m17_ending::a_daemon_that_does_not_serve_yet_can_be_found`; `m17_ending::a_daemon_that_leaves_a_session_behind_can_still_be_found` (now also `broker exec`, the rows and the chain); `server::agreement_tests::starts::a_client_that_does_not_read_its_answer_keeps_no_daemon`; `single::tests::a_daemon_does_not_start_where_another_one_serves_without_this_lock` |

In one existing test, what was there was changed: `revocation::tests::a_watch_taken_before_the_file_is_replaced_sees_the_revocation` used a made-up time of 1 for "now", so its revocation had run out decades before the watch began. It then used the real time, and what it asserted was unchanged. Since 2026-12-26 it asserts something else, with the owner's consent: not that the watch sees the revocation, but that admission refuses who starts then. It is now called `who_starts_before_the_file_is_replaced_is_refused`. Two others were only extended: `revocation::tests::revocations_persist_expire_and_fail_closed` and `m17_ending::a_daemon_that_leaves_a_session_behind_can_still_be_found`.

## Relationships

- extends:: [[ADR-063 Lifecycle Races Found by the Chronos Model]]
- extends:: [[ADR-076 The Audit Record Decides What Is Revoked]]
- extends:: [[ADR-078 Ends Do Not Wait for Other Work]]
- extends:: [[ADR-079 One Daemon per State Directory]]
- extends:: [[ADR-080 What Is Left of an Attempt That Is Over]]

## Build log

- 2026-12-25: built in `brokerd`, on top of `00c5bc8` ([[ADR-086 Fleet Revocation and Editions of Managed Files]]), which contains `4ede5de` and changed the same files.
- 2026-12-25: two AI reviews of the repairs. The first found seven points. The most important: a second revocation waited for the file of the first. The second round found one fault that a repair of the first had brought in (a caller could lose its answer when the daemon was stopped at that moment) and five small ones. All are repaired or named under Limits.
- 2026-12-26: checked on macOS 26.5.2.
  - 79 test binaries: 816 passed, 0 failed, 2 ignored. One test was added afterwards; its library passed three times (207 tests).
  - Library tests with the microVM feature, three clippy builds and fmt: clean. The Linux code was type-checked, not run. KVM, gVisor and cvc5 were not run.
  - 24 deliberate breaks. 22 made a test fail. One (the gate kept while a capability's file is written) made the tests hang, as two locks were then taken in both orders. One is not noticed: that the ending daemon waits for its MCP servers' sessions by number as well. It also waits for their threads, so that break changes nothing a test can see.
- 2026-12-26: the Chronos session tested commit `e0d1d84` on Linux, before the changes named below. 835 tests passed and one failed; that one cannot pass as root and passes as a normal user. T19, T20 (attempts and capabilities) and T21 show on `00c5bc8` and are gone. A trial merge with `main` at `5db559e` gave 853 passed and the same one failed. A separate AI agent of that session reviewed the change and found nothing that blocks it. We did not see these runs ourselves.
- 2026-12-26: after that review. Every start of `broker exec` waited for the writer of `fences.json`, also one without a fence (Chronos saw 4.7 s; `00c5bc8` did the same). One without a fence no longer does. Two tests now fail if a revocation is held only after the gate is released; none did before.
- 2026-12-26: a third AI review, only of what changed after `e0d1d84`, found no fault. Its two small suggestions (a `must_use` mark, a comment on the order of locks) and one outdated sentence here are done.
- 2026-12-26: checked again on macOS 26.5.2, with `main` at `5db559e` merged in: 80 test binaries, 838 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. Four more deliberate breaks, all noticed. After that only the mark, the comment and notes changed, and the library tests of `brokerd` were repeated (210 passed). The Linux code was type-checked, not run here. KVM, gVisor and cvc5 were not run.
- 2026-12-26: the first CI run passed on Ubuntu 22.04 and 24.04. On macOS 15 and 26 the same new test failed, and nothing else: `m17_over::an_attempt_refused_for_want_of_its_ready_row_leaves_no_server`. The fault was in the test: it assumed that a row waits 5 s for the log, and on a slow machine it waits several times as long, so the test never found the moment it needs. Slowed down on purpose, the old test fails here in the same way. The new one measures that time and passed 9 of 9 runs, six of them slowed down, and it still notices the fault it is for. `brokerd` was not changed.
- 2026-12-26: merged (PR 33, `1252ed7`) on the owner's word, with CI green on macOS and Linux at `eb70709`.
- 2026-12-26: running sessions are told of a revocation once, no longer a second time after its file is there. The owner agreed to this and to the change of the one test that asked for it.
  - Nobody needs the second time. Every attempt begins to watch first and looks at the record next, where the revocation is from its row on. An MCP server's session follows the session it serves. Capabilities were told once already.
  - What it did: an attempt that came in while the file was written, and was admitted because the revocation had run out, was ended for it all the same. That no longer happens. A revocation that still lasts refuses that attempt, as before.
  - Two new tests. One is for this. The other is for a row that takes longer than its revocation lasts, which an older test no longer covers.
  - Four deliberate breaks, all noticed: the second time put back, the revocation held only after the gate is released, its end ignored, and running sessions not told at all.
  - Checked on macOS 26.5.2: 80 test binaries, 843 passed, 0 failed, 2 ignored; library tests with the microVM feature; three clippy builds and fmt clean. The Linux code was type-checked, not run here. An AI agent wrote this change; no second one has reviewed it, and no person.
- 2026-12-26: `m17_over::an_attempt_refused_for_want_of_its_ready_row_leaves_no_server` failed once more, on Ubuntu 22.04, in the pull request with these notes. Again the fault was in the test, not in the broker. Two threads write to the log while an attempt starts on Linux: one the ready row, one the rows of refused system calls. If the second comes first, the ready row waits for it and then for its own turn, and is written in one commit with whatever has come by then. The test always called at 40% of the wait, so its call shared that commit and gave up with it, in all six tries. It now calls at 40% and at 75% in turn. With that order forced on macOS the old test failed in all six tries, and the new one passed each time. The test also took the ready row of a server that is left for the attempt's own, so that T19 itself would have been reported as "this shows nothing"; with T19 put back it now says "a server is left". We have not seen the order of the rows on Linux itself; the times in the log of the failed run fit it.
- 2026-12-26: merged on the owner's word with CI green: the repaired test ([PR 35](https://github.com/Marioiubas/sandbox/pull/35), `f65c1e9`) and telling running sessions once ([PR 36](https://github.com/Marioiubas/sandbox/pull/36), `d4686dd`).
- 2026-12-26 (Phase 23): `m17_over::an_attempt_refused_for_want_of_its_ready_row_leaves_no_server` failed a third time, now on macOS under heavy load. It was the test again. It picked one moment to call, and had to guess whether the ready row was the first to wait for the log (5 s) or behind another (10 s). On macOS too a row of a kernel refusal can be ahead. Now it calls every 2 s, so one call is always waiting.
  - Passed at the first try 6 times in a row and 4 times in parallel, beside 8 fuzzers.
  - Deliberate break: with the early end taken out of `Guard::disarm` it fails, because the server worked on.
- 2026-12-26: one more test for T20, proposed by the Chronos session. Its campaign had shown at `4ede5de` that the outputs of a revoked attempt were read on while the revocation's file was slow. That was repaired here together with the rest, and no test looked at it. It passes, and fails when a revocation, or a capability's, is told to running sessions only after its file. No code of the broker changed. An AI agent wrote it, and nobody has reviewed it.
- 2026-12-30: an attempt that the stopping daemon killed is `error`/`broker_unavailable` instead of `failed`; the row and the caller still agree ([[ADR-093 What the Second Debugging Round Found]]).
