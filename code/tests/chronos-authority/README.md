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
| `169912a` | PR 33, which repairs T19 to T21 | None of them fails |

At all three, a revocation that cannot be recorded is reported as failed (T5). Since PR 27 the attempt is ended all the same. That is the owner's decision, and the check `b10` still says so.

## What it does

A scenario names commands with their times, and faults. One tick is 100 ms, for the start of commands, work, leases, the reading of outputs, and faults. A step of Sandbox takes as long as it takes. Every run has its own broker home, its own daemon and its own log.

| Part | Role |
|---|---|
| `steps.c` | Loaded into the daemon with `LD_PRELOAD`. It recognises the steps the daemon takes on its audit log and its state files, writes each one down, and strikes at the one a fault names: a real `SIGKILL`, a sleep, or `ENOSPC`. It also lets outputs be read no faster than 1 MiB a tick, and an MCP server start late. It takes itself out of the environment, so nothing the daemon starts has it. |
| `harness.py` | Sends the commands with the real CLI and watches from outside: the log, the state files, the answers and exit statuses. Every attempt and every MCP server writes a sign of life each 50 ms. From these it works out the checks `b1` to `b25`. |
| `check_harness.py` | Checks the harness itself (below). |

An MCP server gets its tool call at once and without a greeting. The daemon greets it itself. T19 does not show with a client that greets first.

## When a run counts

A run is `success` only if all of this holds. Otherwise it is `inconclusive`, says why, and every check in it is `not_observable`.

- Every kill and pause struck once, where it was named. What the log and the state files held at that moment is looked up from outside, in a copy of the log.
- The daemon was dead after a kill. A pause was as long as asked, by what changed outside afterwards.
- While the log was down no row came, and while the state files were down none was replaced. Something was refused in that time.
- The library saw the same rows as the log has in the end, and `broker audit verify` accepts the log.
- An MCP server that was ready got its call, and one that was to start late did so, once.
- No command was sent more than 200 ms late, and the machine never stood still for that long.

`check_harness.py` makes `steps.c` strike elsewhere than it says, too briefly, or not at all. Each of these runs must become inconclusive, for the right reason. Then it changes what good runs left, one thing at a time, and each check that this harness can see must fail.

"Soon", as in "ended soon", is 1 s here: 250 ms between two looks at a lease, and time for processes to be told, killed and seen. The faults last at least 1 s, most of them several.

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

`OUT/N/observation.json` is the observation, and `OUT/N/record.json` gives every command, row, fault and life by its time in ticks. `OUT/N/kept/` has the audit log, the state files, requests, results, signs of life, and what `steps.c` saw. The rest of the broker's home is deleted.

## Limits

- Linux on one host. macOS has other sandboxes and is not run.
- Refused by name: a second host, clock changes, approvals, lost answers, and faults at a step that is no system call. T21 is such a step, so it is not here.
- A pause before a row holds up the whole log. The model holds up one command only. The harness refuses a scenario where that would matter.
- A step is recognised by the files and system calls of these three commits. Another commit needs a pin of its own, and `check_harness.py` run on it.
- The binaries are built without link-time optimisation.
- It was written by an AI agent.
