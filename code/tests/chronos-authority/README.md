# Differential harness for leases, fences and revocations (Chronos)

Chronos, a deterministic simulation laboratory, models how one host grants, renews, supersedes and revokes an attempt of `broker exec`. It predicts what happens when the daemon is killed or held up, or when its audit log or its state files cannot be written. This harness does the same to the **real `broker` and `brokerd`** and writes down what happened, as `chronos-observation/1` files. `chronos compare` then sets the two side by side. The harness does not know the predictions and never says whether a result is good.

It changes nothing in `code/crates/` and is no part of Sandbox's own tests. It needs Linux, bubblewrap, gcc and Python 3.

```sh
cd code/tests/chronos-authority
./build.sh 169912a BUILD                        # a pinned commit, and the library that places the faults
python3 -I check_harness.py BUILD OUT           # does every fault strike where it should? (not for b5bd38c)
python3 -I harness.py BUILD OUT --runs 3        # every scenario in scenarios/
```

`BUILD` and `OUT` may not be below `/tmp`, which a session does not see, and `OUT` needs a short path, because the daemon's sockets are in it.

## The three commits

They are pins for research only. They accept nothing.

| Commit | What it is | What is known there |
|---|---|---|
| `b5bd38c` | `main` before the repairs | T1 to T6 fail |
| `4ede5de` | The merge of PR 27, which repairs T1 to T18 | T19 and T20 fail |
| `169912a` | A commit of PR 33, which repairs T19 to T21. What was merged differs from it only in tests, notes and the macOS sandbox | None of them fails |

At all three, a revocation that cannot be recorded is reported as failed (T5). Since PR 27 the attempt is ended all the same. That is the owner's decision, and the check `b10` still says so.

## What it does

A scenario names commands with their times, and faults. One tick is 100 ms, for the start of commands, work, leases, the reading of outputs, and faults. A step of Sandbox takes as long as it takes. Sandbox counts a lease in whole seconds, so one that is renewed may end up to 1 s earlier than the scenario says. Every run has its own broker home, its own daemon and its own log.

| Part | Role |
|---|---|
| `steps.c` | Loaded into the daemon with `LD_PRELOAD`. It recognises the steps the daemon takes on its audit log and its state files, writes each one down, and strikes at the one a fault names: a real `SIGKILL`, a sleep, or `ENOSPC`. It also lets outputs be read no faster than 1 MiB a tick, and an MCP server start late. It takes itself out of the environment, so nothing the daemon starts has it. |
| `harness.py` | Sends the commands with the real CLI and watches from outside: the log, the state files, the answers and exit statuses. Every attempt writes a sign of life each 50 ms, and so does a second process of it that never ends by itself. An MCP server does so for as long as it runs. Each attempt has a program name of its own, which is in every row of its session. From these it works out the checks `b1` to `b25`. |
| `check_harness.py` | Checks the harness itself (below). |

An MCP server gets its tool call at once and without a greeting. The daemon greets it itself. T19 does not show with a client that greets first.

## When a run counts

A run is `success` only if all of this holds. Otherwise it is `inconclusive`, says why, and every check in it is `not_observable`.

- Every kill and pause struck once, at the step it names, and that step was one of the scenario's own commands. The rows of an MCP server are no such step, and neither is what a daemon writes into its files while it starts. What the log and the state files held at that moment is looked up from outside.
- `kill before supervise` found an attempt at work.
- It was the first such step after the fault's time.
- **The model's slower steps would not have changed the run, as far as this can be seen here.** No fault came shortly after such a step of another command: 5 ticks after a revocation's or a renewal's, 14 after an attempt's, 20 after the end of one with a fence. The end of a time without a log or files keeps the same distance from what it refused, a command sent after a strike keeps it from the strike, and the end of an attempt's work from its lease. This catches much and not all of it: two commands sent in the same tick, or a revocation sent a tick or two after a start, can come in another order here than in the model. Whoever writes a scenario has to choose times that leave room.
- No other command, and no MCP server, waited for the log while a pause held it.
- The daemon was dead after a kill. A pause was as long as asked, and at most 0.5 s longer, by what changed outside afterwards. Outputs were read as slowly as asked.
- While the log was down no row came, and while the state files were down none was replaced. A row or file of one of the commands was refused in that time. What a daemon writes while it starts does not count.
- The library saw the same rows as the log has in the end, and `broker audit verify` accepts the log.
- An MCP server that was ready got its call, unless its attempt was ended just then, and one that was to start late did so, once.
- If a lease ended earlier than the scenario says, no command, fault or end of work was due in between.
- No command was sent more than 200 ms late, every command was answered, the host's clock was not set, and the machine never stood still for 200 ms. A run in which it did is repeated, at most twice. The spoiled run is kept and counted as `inconclusive`.

The harness never opens the log while the daemon may be killed. It reads copies. An open connection would change what a crash does: the next daemon then takes over SQLite's index of the log as it is, and does not see a row that was safe in the log and not yet in the index.

`check_harness.py` makes `steps.c` strike elsewhere than it says, too briefly, for too long, or not at all. Each of these runs must become inconclusive, for the right reason. Then it runs the scenarios in `check/`. Most of them once fooled this harness: an independent AI reviewer found them. Last, it changes what good runs left, one thing at a time, and each check that this harness can see must fail. One right run that looks odd must not.

"Soon", as in "ended soon", is 1 s here: 250 ms between two looks at a lease, and time for processes to be told, killed and seen. The faults last at least 1 s, most of them several. A sandbox may start up to 0.5 s after the daemon asked for the last time whether its attempt may still run (`b24`). Whatever ended the attempt before its first row counts without that allowance.

## Scenarios

The files in `scenarios/` are copies from Chronos. **All of them are known:** a trial by hand showed the result, or the scenario is a control without a fault. So they test this harness, not the model. Scenarios whose result nobody knows are added only after Chronos has committed its predictions.

| Scenario | What happens |
|---|---|
| `control-*` (6) | An end, a revocation, a renewal, a lease that ends, fences, a capability: without a fault |
| `t1`, `t2` | A revocation's file cannot be written; the daemon is killed before it is |
| `t3`, `t4`, `t5` | The log cannot take the row of a renewal, an end, a revocation |
| `t6`, `t13-*` | A revocation, a lease or a newer attempt comes while the outputs are read |
| `t7` | The row that a session is ready waits for longer than the lease |
| `t9-*` | An MCP server is still working when its attempt ends or is ended |
| `t19` | An attempt is refused after it called its MCP server |
| `t20` | The file of a revocation is slow, after its row |

`b5bd38c` runs T1 to T6 and the controls.

## What it keeps

`OUT/N/observation.json` is the observation, and `OUT/N/record.json` gives every command, row, fault and life by its time in ticks. `OUT/N/kept/` has the audit log, the state files, requests, results, signs of life, and what `steps.c` saw. It also has the daemon's own log, and the audit log as it was at every strike. The rest of the broker's home is deleted.

## Limits

- Linux on one host. macOS has other sandboxes and is not run.
- Refused by name: a second host, clock changes, approvals, lost answers, and faults at a step that is no system call. T21 is such a step, so it is not here.
- A renewal that fails while its attempt ends for another reason is often `not_observable` for `b3`, `b4` and `b7`: nothing outside shows whether it moved the lease.
- `b11`, `b12`, `b13` and `b17` are never exercised here.
- A pause before or after a row holds up the whole log. The model holds up one command only. Where that matters, the scenario is refused or the run is inconclusive.
- `b14` sees what still runs after the answer. A process that ended between its last sign of life and the answer, up to 50 ms, looks the same either way.
- A step is recognised by the files and system calls of these three commits. Another commit needs a pin of its own, and `check_harness.py` run on it.
- `build.sh` adds a worktree to your clone. `git worktree remove BUILD/source` takes it away.
- The binaries are built without link-time optimisation.
- It was written by an AI agent.
