#!/usr/bin/env python3
"""Checks the harness itself (see README.md): it must notice a fault that lands elsewhere, and each check must be able to fail.

    check_harness.py BUILD OUT

The first part has steps.c lie about where it places a fault: every such run must be inconclusive, for the right reason.
The second part alters what good runs left, one thing at a time: the altered run must be doubted, or fail the named check.
"""

import concurrent.futures
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `python3 -I` leaves it out.
import harness

FOLDER = os.path.join(harness.HERE, "scenarios")
# What steps.c does instead of what the plan says, in which scenario, and what the harness must say about it.
LIES = (
    ("nothing", "t20-revocation-waits-for-its-file", "did not strike"),
    ("nothing", "t2-killed-while-revoking", "did not strike"),
    ("next-row", "t19-server-of-a-refused-attempt", "there is no session.start row yet"),
    ("late-row", "t7-ready-row-waits", "struck elsewhere: the newest row is session.ready"),
    ("late-file", "t20-revocation-waits-for-its-file", "session-revocations.json was replaced"),
    ("late-file", "t2-killed-while-revoking", "session-revocations.json was replaced"),
    ("short", "t20-revocation-waits-for-its-file", "lasted"),
    ("short", "t7-ready-row-waits", "lasted"),
    ("not-refused", "t5-revoked-without-a-log", "the library and the log differ in rows"),
    ("not-refused", "t1-revocation-not-stored", "was replaced while that was to fail"),
)


def first_start(a):
    return a.run.scenario.starts[0]


def the(a, verb):
    return next(c for c in a.commands if c.verb == verb)


def second_daemon(a):
    a.daemons.append((a.run.scenario.starts[1].beats["first"] - 0.05, 0))
    first_start(a).beats["last"] = a.run.scenario.starts[1].beats["first"] + 1


def won(c):
    c.word = "succeeded"


def won_late(c):
    c.word = "succeeded"
    c.stop_row.t = c.answered


def refuse(a, step, c):
    """As if the row of this command had been refused."""
    kind = {"revoke-row": "session.revoked", "renew-row": "lease.renewed"}[step]
    a.rows = [r for r in a.rows if r.command is not c]
    c.row = None
    a.refused.append((c.sent, 0, "refused", step, "0", kind, "-", "-"))


def renewal(a, row, extended, word):
    c = the(a, "renew")
    if not row:
        refuse(a, "renew-row", c)
    c.extended, c.word = extended, word


def unlogged(a):
    c, f = first_start(a), a.run.scenario.faults[0]
    c.start_row, c.beats["first"] = None, a.run.at(f.at) + 0.1


def set_beat(which, value):
    def change(a):
        c = first_start(a)
        c.beats[which] = value(a, c)
    return change


# A good scenario, the check that must fail, and the one thing that is changed in what the run left.
ALTERED = (
    ("control-revoked", 1, lambda a: won_late(first_start(a))),
    ("control-revoked", 2, lambda a: won_late(first_start(a))),
    ("control-renewed", 3, lambda a: renewal(a, False, True, "ok")),
    ("control-renewed", 4, lambda a: renewal(a, True, True, "error")),
    ("control-fences", 5, set_beat("last", lambda a, c: a.run.scenario.starts[1].beats["first"] + 0.05)),
    ("control-lease-ends", 6, set_beat("last", lambda a, c: c.lease_ends + 3)),
    ("control-renewed", 7, lambda a: renewal(a, False, True, "error")),
    ("t5-revoked-without-a-log", 7, unlogged),
    ("control-end", 8, lambda a: setattr(first_start(a), "stop_row", None)),
    ("control-end", 9, lambda a: first_start(a).start_row.detail["execution"].update(policy_digest="sha256:0")),
    ("control-revoked", 10, lambda a: (refuse(a, "revoke-row", the(a, "revoke")), setattr(the(a, "revoke"), "word", "error"))),
    ("control-end", 14, set_beat("last", lambda a, c: c.answered + 0.5)),
    ("control-fences", 15, second_daemon),
    ("control-revoked", 16, lambda a: won_late(first_start(a))),
    ("control-revoked", 18, set_beat("last", lambda a, c: next(r for r in a.rows if r.kind == "session.revoked").t + 3)),
    ("control-lease-ends", 19, lambda a: won(first_start(a))),
    ("control-fences", 19, lambda a: won_late(first_start(a))),
    ("t9-call-after-a-normal-end", 20, lambda a: first_start(a).served.update(last=first_start(a).beats["done"] + 25)),
    ("t9-call-of-a-revoked-attempt", 20, lambda a: first_start(a).served.update(last=first_start(a).beats["last"] + 3)),
    ("control-end", 21, lambda a: setattr(first_start(a), "end_tried", False)),
    ("t13-revoked-while-read-for-long", 22, lambda a: first_start(a).reading.update(until=first_start(a).reading["until"] + 3)),
    ("control-revoked", 23, lambda a: setattr(a, "rows", [r for r in a.rows if r.kind != "session.revoked"])),
    ("control-revoked", 24, set_beat("first", lambda a, c: c.answered + 3)),
    ("t9-call-of-a-revoked-attempt", 24, lambda a: first_start(a).served.update(first=first_start(a).beats["last"] + 3, last=first_start(a).beats["last"] + 4)),
    ("control-revoked", 25, lambda a: setattr(the(a, "revoke"), "sent", the(a, "revoke").sent - 3)),
)


def drop_row(run):
    run.events = [e for e in run.events if not (e[2] == "row" and e[3] == "ready-row")]


def held_twice(run):
    run.events.append(next(e for e in run.events if e[2] == "server-opened"))


# A scenario, what is changed, and what the harness must say about it.
DOUBTED = (
    ("control-end", lambda run: setattr(run, "lagged", 0.5), "the machine stood still"),
    ("control-end", lambda run: setattr(run, "verified", 1), "audit verify"),
    ("control-end", lambda run: setattr(run.scenario.commands[0], "sent", run.scenario.commands[0].sent + 0.5), "late"),
    ("control-end", drop_row, "the library and the log differ"),
    ("t9-call-after-a-normal-end", lambda run: os.rename(f"{run.folder}/s/beats", f"{run.folder}/s/hidden"), "never got its call"),
    ("t19-server-of-a-refused-attempt", held_twice, "was held up"),
)


def main():
    build, out = harness.load_build(sys.argv[1]), os.path.abspath(sys.argv[2])
    if not harness.PINS[build["revision"]][1]:
        sys.exit("check_harness.py: give a build that has MCP servers in its scenarios")
    os.makedirs(out)
    path = lambda name: os.path.join(FOLDER, name + ".json")
    good = sorted({name for name, *_ in (*ALTERED, *DOUBTED)})
    bad = []

    def say(right, text):
        print(("ok    " if right else "WRONG ") + text, flush=True)
        if not right:
            bad.append(text)

    def leave(job):
        number, name = job
        run = harness.Run(build, harness.Scenario(path(name)), f"{out}/g{number}")
        run.go()
        run.stopping = None
        harness.confirm(run)
        return run

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        lies = [pool.submit(harness.observe, build, path(name), out, f"l{i}-1", lie) for i, (lie, name, _) in enumerate(LIES)]
        runs = {name: pool.submit(leave, (i, name)) for i, name in enumerate(good)}
        for job, (lie, name, words) in zip(lies, LIES):
            seen = job.result()
            because = seen["volatile"]["inconclusive_because"]
            run = seen["runs"][0]
            right = any(words in b for b in because) and run["outcome"] is None and set(run["properties"].values()) == {"not_observable"}
            say(right, f"{name}, placed wrongly ({lie}): {because}")
        runs = {name: job.result() for name, job in runs.items()}

    for name, run in runs.items():
        say(not run.troubles, f"{name} as it was: {run.troubles}")
    for name, number, change in ALTERED:
        before = harness.Checks(harness.Account(copy.deepcopy(runs[name]))).status(number)
        account = harness.Account(copy.deepcopy(runs[name]))
        change(account)
        checks = harness.Checks(account)
        say(before != "fail" and checks.status(number) == "fail",
            f"{name}, altered: {harness.CHECKS[number - 1]} was {before}, now {checks.failed.get(number)}")
    for name, change, words in DOUBTED:
        run = copy.deepcopy(runs[name])
        change(run)
        run.troubles.clear()
        harness.confirm(run)
        say(any(words in t for t in run.troubles), f"{name}, altered: {run.troubles}")
    print(f"{len(LIES) + len(runs) + len(ALTERED) + len(DOUBTED)} checks, {len(bad)} wrong")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
