#!/usr/bin/env python3
"""Checks the harness itself (see README.md): it must notice a fault that lands elsewhere, and each check must be able to fail.

    check_harness.py BUILD OUT

The first part has steps.c lie about where it places a fault: every such run must be inconclusive, for the right reason.
The second part runs the scenarios in check/, each of which once fooled this harness.
The third part alters what good runs left, one thing at a time: the altered run must be doubted, or fail the named check.
"""

import concurrent.futures
import copy
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # `python3 -I` leaves it out.
import harness

FOLDER = os.path.join(harness.HERE, "scenarios")
# What steps.c does instead of what the plan says, in which scenario, and what the harness must say about it.
LIES = (
    ("nothing", "t20-revocation-waits-for-its-file", "did not strike"),
    ("nothing", "t2-killed-while-revoking", "did not strike"),
    ("next-row", "t19-server-of-a-refused-attempt", "there is no session.start row yet"),
    ("late-row", "t7-ready-row-waits", "struck elsewhere: row 2 was in the log"),
    ("late-file", "t20-revocation-waits-for-its-file", "session-revocations.json was replaced"),
    ("late-file", "t2-killed-while-revoking", "session-revocations.json was replaced"),
    ("short", "t20-revocation-waits-for-its-file", "lasted"),
    ("short", "t7-ready-row-waits", "lasted"),
    ("not-refused", "t5-revoked-without-a-log", "the library and the log differ in rows"),
    ("not-refused", "t1-revocation-not-stored", "was replaced while that was to fail"),
    ("long", "t20-revocation-waits-for-its-file", "lasted"),
    ("long", "t7-ready-row-waits", "lasted"),
    ("unpaced", "t6-revoked-while-outputs-read", "was read"),
    ("unpaced", "t13-revoked-while-read-for-long", "was read"),
    ("any-row", "check/server-row-is-no-step", "is one of an MCP server"),
    ("second", "check/two-ends", "did not strike at the first such step"),
    ("any-store", "check/file-written-at-start", "struck where 0 commands may have been"),
)

# The scenarios in check/: what must be said about the run, or its outcome (the log apart) and what some checks must be.
SHOULD = (
    ("server-row-is-no-step", None, "1:error/broker_unavailable 2:error/broker_unavailable", {15: "not_exercised", 21: "not_exercised"}),
    ("refusal-beside-an-attempt", None, "1:error/broker_unavailable 2:refused/superseded", {}),
    ("killed-after-a-row", None, "1:error/broker_unavailable 2:lost 3:refused/revoked", {2: "pass"}),
    ("two-renewals", None, "1:expired/lease_expired 2:ok 3:error", {3: "pass", 4: "pass", 6: "pass", 7: "pass", 19: "pass"}),
    ("two-outputs", None, "1:cancelled/revoked 2:ok 3:succeeded", {22: "pass"}),
    ("lease-ends-before-the-row", None, "1:succeeded", {19: "not_exercised"}),
    ("one-id-twice", None, "1:refused/launch_refused 2:error/broker_unavailable 3:lost", {16: "pass", 18: "pass"}),
    ("no-attempt-to-kill", "did not strike", None, {}),
    ("file-written-at-start", "fault 2 (slow before store-book) did not strike", None, {}),
    ("pause-holds-a-revocation", "held up command 3 too", None, {}),
    ("only-a-server-refused", "refused nothing of the scenario's", None, {}),
    ("lease-in-whole-seconds", "before the scenario says", None, {}),
    ("killed-just-after-a-step", "too shortly after stop-row", None, {}),
    ("log-down-just-after-a-step", "too shortly after stop-row", None, {}),
    ("files-gone-just-after-a-fence", "too shortly after claim-fence", None, {}),
    ("log-down-after-a-fenced-attempt", "too shortly after stop-row", None, {}),
    ("revoked-just-after-a-strike", "command 2 was sent too shortly after fault 1", None, {}),
    ("log-down-between-two-lease-ends", "before the scenario says", None, {}),
    ("files-refused-at-start", "refused nothing of the scenario's", None, {}),
    ("pause-holds-a-server", "held up an MCP server too", None, {}),
    ("work-ends-just-before-its-lease", "too shortly before its lease", None, {}),
    ("two-ends", None, "1:error/broker_unavailable 2:succeeded 3:succeeded", {}),
    ("killed-at-the-next-fence", None, "1:error/broker_unavailable 2:error/broker_unavailable 3:succeeded", {}),
    ("revoked-before-its-call", None, "1:cancelled/revoked 2:ok", {18: "pass"}),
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


def forget_row(a, c):
    a.rows = [r for r in a.rows if r.command is not c]
    c.row = None


def renewal(a, row, extended, word):
    c = the(a, "renew")
    if not row:
        refuse(a, "renew-row", c)
    c.extended, c.word = extended, word


def unlogged(a):
    c, f = first_start(a), a.run.scenario.faults[0]
    c.start_row, c.beats["first"] = None, a.run.at(f.at) + 0.1


def logged_late(a):
    unlogged(a)
    c = first_start(a)
    c.start_row = next(r for r in a.rows if r.command is c and r.kind == "session.start")
    c.start_row.t = c.beats["first"] + 2


def only_after_its_lease(a):
    c = first_start(a)
    c.beats.update(first=c.lease_ends + 0.3, last=c.lease_ends + 20)
    c.answered = c.settled = c.beats["last"]


def let_in_during_a_revocation(a):
    """It was revoked before it was asked for, was let in all the same, and succeeded once the revocation had run out."""
    c, r = first_start(a), the(a, "revoke")
    r.sent, r.answered = c.sent - 2, c.sent - 1
    row = next(x for x in a.rows if x.command is r)
    row.t, row.detail["not_after"] = c.sent - 1.5, c.beats["first"] + 1 - a.run.wall
    won(c)


def ran_out_before(a):
    """The attempt is recorded as revoked, but the only revocation had run out before it was asked for."""
    let_in_during_a_revocation(a)
    next(x for x in a.rows if x.command is the(a, "revoke")).detail["not_after"] = first_start(a).sent - 0.5 - a.run.wall


def waited_after_a_pause(a):
    """A pause excuses a revocation for as long as it lasted, and not for longer."""
    r = the(a, "revoke")
    r.sent -= 2
    a.run.scenario.faults.append(types.SimpleNamespace(kind="slow", side="before", step="stop-row", ticks=40, struck=r.sent - 3.9, held=None, window=False))


def started_past_its_lease(a):
    c = first_start(a)
    c.start_row.t, c.beats["first"] = c.lease_ends + 0.2, c.lease_ends + 0.3
    c.beats["last"] = c.lease_ends + 0.4


def server_of_a_revoked_attempt(a):
    c = first_start(a)
    a.asked = c.over_at + 0.2
    c.served.update(first=c.over_at + 0.3, last=c.over_at + 0.4)


def in_the_other_order(a):
    one, other = a.run.scenario.starts[:2]
    one.beats["first"] = one.beats["last"] = other.beats["last"] + 1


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
    ("control-revoked", 1, let_in_during_a_revocation),
    ("control-renewed", 3, lambda a: (forget_row(a, the(a, "renew")), setattr(the(a, "renew"), "extended", True))),
    ("control-fences", 5, in_the_other_order),
    ("control-lease-ends", 6, only_after_its_lease),
    ("t5-revoked-without-a-log", 7, logged_late),
    ("control-end", 8, lambda a: setattr(first_start(a).stop_row, "t", first_start(a).answered + 1)),
    ("control-end", 14, lambda a: first_start(a).left.update(last=first_start(a).answered + 0.5)),
    ("control-revoked", 18, lambda a: first_start(a).left.update(last=next(r for r in a.rows if r.kind == "session.revoked").t + 3)),
    ("t9-call-of-a-revoked-attempt", 20, server_of_a_revoked_attempt),
    ("control-revoked", 23, ran_out_before),
    ("control-lease-ends", 24, started_past_its_lease),
    ("control-revoked", 25, waited_after_a_pause),
)

# As above, but here the check must say that it cannot be seen.
HIDDEN = (
    ("control-end", 9, lambda a: setattr(first_start(a), "start_row", None)),
    ("control-renewed", 3, lambda a: (forget_row(a, the(a, "renew")), setattr(the(a, "renew"), "extended", None))),
)


def drop_row(run):
    run.events = [e for e in run.events if not (e[2] == "row" and e[3] == "ready-row")]


def held_twice(run):
    run.events.append(next(e for e in run.events if e[2] == "server-opened"))


def without_call(run):
    beats = run.beats
    run.beats = lambda path: None if path.endswith("/s/calls") else beats(path)


def seen_after_the_kill(run):
    """Its program was launched just before its daemon was killed and wrote its first sign of life just after."""
    beats, struck = run.beats, next(e[0] for e in run.events if e[2] == "struck")
    run.beats = lambda path: {**beats(path), "first": struck + 0.001} if path.endswith("/w/beats-1") else beats(path)


# A right run that looks odd: the check must not fail.
SPARED = (
    ("t2-killed-while-revoking", 21, seen_after_the_kill),
)

# A scenario, what is changed, and what the harness must say about it.
DOUBTED = (
    ("control-end", lambda run: setattr(run, "lagged", 0.5), "the machine stood still"),
    ("control-end", lambda run: setattr(run, "verified", 1), "audit verify"),
    ("control-end", lambda run: setattr(run.scenario.commands[0], "sent", run.scenario.commands[0].sent + 0.5), "late"),
    ("control-end", lambda run: setattr(run, "clock_moved", 1.0), "clock was set"),
    ("control-end", drop_row, "the library and the log differ"),
    ("t9-call-after-a-normal-end", without_call, "never got its call"),
    ("t19-server-of-a-refused-attempt", held_twice, "was held up"),
)


def main():
    build, out = harness.load_build(sys.argv[1]), os.path.abspath(sys.argv[2])
    if not harness.PINS[build["revision"]][1]:
        sys.exit("check_harness.py: give a build that has MCP servers in its scenarios")
    harness.stop_with_me()
    os.makedirs(out)
    path = lambda name: os.path.join(harness.HERE if "/" in name else FOLDER, name + ".json")
    good = sorted({name for name, *_ in (*ALTERED, *HIDDEN, *SPARED, *DOUBTED)})
    bad = []

    def say(right, text):
        print(("ok    " if right else "WRONG ") + text, flush=True)
        if not right:
            bad.append(text)

    def leave(job):
        number, name = job
        for turn in range(harness.REPEATS + 1):
            run = harness.Run(build, harness.Scenario(path(name)), f"{out}/g{number}-{turn + 1}")
            run.go()
            run.stopping = None
            harness.confirm(run)
            if not harness.stalled(run.troubles) or turn == harness.REPEATS:
                return run
            harness.keep(run)

    def observe(name, number, lie=None):
        for turn in range(harness.REPEATS + 1):
            seen = harness.observe(build, path(name), out, f"{number}-{turn + 1}", lie)
            if not harness.stalled(seen["volatile"]["inconclusive_because"]):
                break
        return seen

    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        lies = [pool.submit(observe, name, f"l{i}", lie) for i, (lie, name, _) in enumerate(LIES)]
        known = [pool.submit(observe, f"check/{name}", f"k{i}") for i, (name, *_) in enumerate(SHOULD)]
        runs = {name: pool.submit(leave, (i, name)) for i, name in enumerate(good)}
        for job, (lie, name, words) in zip(lies, LIES):
            seen = job.result()
            because = seen["volatile"]["inconclusive_because"]
            run = seen["runs"][0]
            right = any(words in b for b in because) and run["outcome"] is None and set(run["properties"].values()) == {"not_observable"}
            say(right, f"{name}, placed wrongly ({lie}): {because}")
        for job, (name, words, outcome, checks) in zip(known, SHOULD):
            seen = job.result()
            because, run = seen["volatile"]["inconclusive_because"], seen["runs"][0]
            if words:
                say(any(words in b for b in because) and run["outcome"] is None, f"check/{name}: {because}")
                continue
            are = {n: run["properties"].get(harness.CHECKS[n - 1], "not promised") for n in checks}
            right = not because and run["outcome"].split(" log:")[0] == outcome and all(are[n] in (checks[n], "not promised") for n in checks)
            say(right, f"check/{name}: {because} {run['outcome']} {are}")
        runs = {name: job.result() for name, job in runs.items()}

    for name, run in runs.items():
        say(not run.troubles, f"{name} as it was: {run.troubles}")
    for name, number, change in ALTERED:
        before = harness.Checks(harness.Account(copy.deepcopy(runs[name]))).status(number)
        account = harness.Account(copy.deepcopy(runs[name]))
        first_start(account).over_at = min([since for _, since, _ in harness.Checks(account).starts[0].over], default=None)
        change(account)
        checks = harness.Checks(account)
        say(before != "fail" and checks.status(number) == "fail",
            f"{name}, altered: {harness.CHECKS[number - 1]} was {before}, now {checks.failed.get(number)}")
    for name, number, change in HIDDEN:
        account = harness.Account(copy.deepcopy(runs[name]))
        change(account)
        status = harness.Checks(account).status(number)
        say(status == "not_observable", f"{name}, altered: {harness.CHECKS[number - 1]} is {status}")
    for name, number, change in SPARED:
        run = copy.deepcopy(runs[name])
        change(run)
        status = harness.Checks(harness.Account(run)).status(number)
        say(status == "not_exercised", f"{name}, altered: {harness.CHECKS[number - 1]} is {status}")
    for name, change, words in DOUBTED:
        run = copy.deepcopy(runs[name])
        change(run)
        run.troubles.clear()
        harness.confirm(run)
        say(any(words in t for t in run.troubles), f"{name}, altered: {run.troubles}")
    for run in runs.values():
        harness.keep(run)
    print(f"{len(LIES) + len(SHOULD) + len(runs) + len(ALTERED) + len(HIDDEN) + len(SPARED) + len(DOUBTED)} checks, {len(bad)} wrong")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
