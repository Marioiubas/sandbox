#!/usr/bin/env python3
"""Runs Chronos scenarios on real `broker` and `brokerd` binaries and writes down what happened (see README.md).

It sends a scenario's commands with the real CLI, lets steps.c place the faults inside the real daemon, and watches from
outside: the audit log, the record files, the sessions' own signs of life, answers and exit statuses. Each run becomes
one `chronos-observation/1` file. It does not know what Chronos predicted, and it never says whether a result is good.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# The commits it runs, how many of the checks each promises, and whether its scenarios may call MCP servers.
PINS = {
    "b5bd38c9d4ff192a63aa691b94394acd7ed85af7": (15, False),
    "4ede5de73e5de67222cb72b639e5b8c7723c0d80": (23, True),
    "169912a132ebc407c009d09f58603424196153e9": (25, True),
}
# The commit from which on a revocation counts for what began after it was asked for only while it lasts (ADR-088).
BY_TERMS = "169912a132ebc407c009d09f58603424196153e9"
TICK = 0.1
# "Soon", in ticks: 250 ms between two looks at a lease, and time for processes to be told, killed and seen.
SOON = 10
# How long after the end of an attempt its MCP server may work: 20 s.
AFTER_END = 200
# A sandbox starts within that many ticks after the daemon asks for the last time.
LAUNCH = 5
# A revocation is on record within that many ticks.
RECORDED = 12
# Seconds between two looks from outside, and between two signs of life of an attempt.
LOOK, BEAT = 0.02, 0.05
# A run in which the machine stood still for longer than that, in seconds, is not judged.
LAG = 0.2
# Linux takes a file's time from a clock that may be that far behind.
FILE_CLOCK = 0.01
CHECKS = ("b1-revoked-is-over", "b2-no-success-after-revoked-row", "b3-extension-has-its-row",
          "b4-failed-renewal-changes-nothing", "b5-one-fenced-attempt", "b6-ends-with-its-lease",
          "b7-nothing-new-without-a-log", "b8-success-has-its-stop-row", "b9-runs-under-its-policy",
          "b10-revocable-without-a-log", "b11-one-host-at-a-time", "b12-no-grant-after-revocation",
          "b13-granted-row-takes-effect", "b14-nothing-after-the-result", "b15-no-orphan-beside-an-attempt",
          "b16-revoked-while-there", "b17-over-is-granted-nothing", "b18-over-is-ended-soon", "b19-over-cannot-succeed",
          "b20-servers-end-too", "b21-an-end-has-its-row", "b22-over-is-read-no-further",
          "b23-unrecorded-is-not-claimed", "b24-over-is-not-launched", "b25-no-revocation-waits-for-a-file")
ROWS = {"session.start": "start-row", "session.ready": "ready-row", "session.stop": "stop-row", "launch_refused": "refuse-row",
        "session.revoked": "revoke-row", "capability.revoked": "revoke-row", "lease.renewed": "renew-row"}
RECORDS = ("session-revocations.json", "capabilities.json", "fences.json")
CONFIG = "version = 1\n"
mono = time.monotonic


class Refused(Exception):
    """The scenario or the setup is not one this harness can run."""


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def need(condition, message):
    if not condition:
        raise Refused(message)


# ---------------------------------------------------------------------------------------------------------- scenario


class Command:
    def __init__(self, number, entry):
        kinds = [k for k in ("start", "revoke", "renew") if k in entry]
        need(len(kinds) == 1 and set(entry) == {"at", "node", kinds[0]}, f"command {number} is not one this harness knows")
        self.number, self.at, self.verb = number, entry["at"], kinds[0]
        body = self.body = entry[self.verb]
        known = {"start": {"attempt", "fence", "lease", "work", "outputs", "capability", "mcp", "mcp_start"},
                 "revoke": {"attempt", "capability", "ticks"}, "renew": {"fence", "ttl"}}[self.verb]
        need(set(body) <= known, f"command {number}: this harness does not do {', '.join(sorted(set(body) - known))}")
        need(entry["node"] == "n1", f"command {number}: this harness has one host")
        for name in ("lease", "ttl", "ticks"):
            need(body.get(name, 10) % 10 == 0, f"command {number}: {name} is not in whole seconds, which is all Sandbox takes")
        self.attempt, self.fence, self.capability = (body.get(k) for k in ("attempt", "fence", "capability"))
        self.lease = body.get("lease")
        # What happened to it.
        self.sent = self.answered = self.exit = self.word = self.session = self.killed_with = None
        self.stderr, self.result = "", None

    def describe(self):
        return f"t={self.at} {self.verb} " + " ".join(f"{k} {v}" for k, v in self.body.items())


class Fault:
    def __init__(self, number, entry):
        self.number, self.kind, self.at, self.ticks = number, entry["kind"], entry["at"], entry.get("ticks")
        need(entry["node"] == "n1", f"fault {number}: this harness has one host")
        self.side = "after" if "after" in entry else "before"
        self.step = entry.get(self.side)
        keys = {"at", "kind", "node"}
        if self.kind in ("log-down", "records-down"):
            need(set(entry) <= keys | {"ticks"}, f"fault {number} has unknown fields")
        else:
            need(self.kind in ("kill", "slow"), f"fault {number}: this harness places no {self.kind}")
            need(set(entry) == keys | {self.side} | ({"ticks"} if self.kind == "slow" else set()), f"fault {number} has unknown fields")
            places = {"kill": {"supervise"}, "slow": set()}[self.kind] if self.side == "before" else set()
            places = places | set(ROWS.values()) | {"store-book"} | ({"claim-fence"} if self.side == "before" else set())
            need(self.step in places, f"fault {number}: {self.side} {self.step} is no system call, so this harness cannot place it")
        self.struck = None

    @property
    def window(self):
        return self.kind in ("log-down", "records-down")

    def describe(self):
        text = f"t={self.at} {self.kind}" + (f" {self.side} {self.step}" if self.step else "")
        return text + (f" for {self.ticks} ticks" if self.ticks else "")


class Scenario:
    def __init__(self, path):
        self.file, self.path, self.sha256 = os.path.basename(path), path, sha256(path)
        with open(path) as f:
            entry = json.load(f)
        known = {"schema", "name", "model", "scenario", "seed", "conditions", "cluster", "horizon", "workload", "faults", "description"}
        need(set(entry) <= known, f"{self.file} has unknown fields")
        need(entry["schema"] == "chronos-scenario/1", f"{self.file} is no chronos-scenario/1")
        self.name = entry["name"]
        need(re.fullmatch(r"[a-z0-9.-]+", self.name), f"{self.file}: name")
        cluster = entry.get("cluster", {})
        need(cluster in ({}, {"hosts": 1}), f"{self.file}: this harness has one host, and runs Sandbox as it is")
        self.commands = [Command(i + 1, e) for i, e in enumerate(entry["workload"])]
        self.faults = [Fault(i + 1, e) for i, e in enumerate(entry.get("faults", []))]
        self.starts = [c for c in self.commands if c.verb == "start"]
        self.calls = [c for c in self.starts if c.body.get("mcp")]
        self.outputs = max([c.body.get("outputs", 0) for c in self.starts], default=0)
        need(len(self.calls) <= 1, f"{self.file}: at most one attempt with an MCP server")
        need(len({c.body.get("outputs", 0) for c in self.starts} - {0}) <= 1, f"{self.file}: outputs of one length only")
        # A pause before a row holds the log, so another command's row would wait for it too, unlike in the model.
        for f in (f for f in self.faults if f.kind == "slow" and f.step in ROWS.values()):
            others = [c.number for c in self.commands if f.at < c.at <= f.at + f.ticks]
            need(not others, f"{self.file}: fault {f.number} would hold up the row of command {others[:1]} too")


# --------------------------------------------------------------------------------------------------------------- run

WORK = """
now() { read u _ < /proc/uptime; u="${u%.*}${u#*.}"; }
now; end=$((u + $2))
while [ "$u" -lt "$end" ]; do echo "$u" >> "beats-$1"; sleep 0.05; now; done
[ "$3" = 0 ] || truncate -s "${3}M" chronos-output
now; echo "$u done" >> "beats-$1"
"""
# The agent's side of an MCP connection: it stays open until the attempt ends.
CALL = """(cat "$5"; sleep 1000) | "$4" mcp connect x > mcp-answers 2> mcp-errors &
"""
SERVER = """#!/usr/bin/python3 -IB
# An MCP server whose one tool works for a while and leaves a sign of life every 50 ms.
import json, sys, time
def send(v): print(json.dumps(v), flush=True)
def beat(word=""):
    with open(sys.argv[1] + "/beats", "a") as f: f.write(f"{int(time.clock_gettime(time.CLOCK_BOOTTIME) * 100)}{word}\\n")
for line in sys.stdin:
    v = json.loads(line); m = v.get("method"); i = v.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "chronos", "version": "1"}}})
    elif m == "tools/list":
        send({"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "work", "description": "works", "inputSchema": {"type": "object", "properties": {}}}]}})
    elif m == "tools/call":
        end = time.monotonic() + float(sys.argv[2])
        while time.monotonic() < end: beat(); time.sleep(0.05)
        beat(" done")
        send({"jsonrpc": "2.0", "id": i, "result": {"content": [], "isError": False}})
"""
HELLO = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
              "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "chronos", "version": "1"}}},
         {"jsonrpc": "2.0", "method": "notifications/initialized"}]
WORK_CALL = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "work", "arguments": {}}}


def alive(pid):
    """Whether the process still runs; one that is dead and not yet reaped does not."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] not in "ZX"
    except OSError:
        return False


class Run:
    """One scenario on one fresh broker home."""

    def __init__(self, build, scenario, folder, lie=None):
        self.build, self.scenario, self.folder, self.lie = build, scenario, folder, lie
        # A socket's path may have 107 bytes, and a session's is 46 longer than the home's.
        need(len(folder.encode()) <= 58, f"{folder} is too long for the daemon's sockets")
        need(not (folder + "/").startswith("/tmp/"), "a session does not see the host's /tmp: put the output elsewhere")
        for name in ("", "h", "h/config", "w", "c", "s"):
            os.makedirs(f"{folder}/{name}", mode=0o700)
        self.db, self.troubles = f"{folder}/h/state/audit.db", []
        # CLOCK_BOOTTIME and the wall clock against CLOCK_MONOTONIC.
        self.boot = mono() - time.clock_gettime(time.CLOCK_BOOTTIME)
        self.wall = mono() - time.time()
        self.t0 = None
        self.stopping = threading.Event()
        self.seen, self.files, self.snapshots, self.events = {}, [], {}, []
        self.lagged = 0.0
        self.capabilities = {}
        environment = {k: v for k, v in os.environ.items() if not k.startswith("BROKER_")}
        self.environment = dict(environment, BROKER_HOME=f"{folder}/h", BROKER_NO_SYSTEMD_SCOPE="1", BROKER_DAEMON_IDLE_SECS="600",
                                BROKER_GOVERNANCE_DIR=f"{folder}/c/none", LD_PRELOAD=build["steps"], CHRONOS_DIR=f"{folder}/c")

    def tick(self, t):
        return None if t is None else round((t - self.t0) / TICK, 1)

    def late(self, t, since):
        return (t - since) / TICK

    def at(self, tick):
        return self.t0 + tick * TICK

    def write(self, name, text, mode=0o600):
        path = f"{self.folder}/{name}"
        with open(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
            f.write(text)
        os.rename(path + ".new", path)
        return path

    def broker(self, *arguments):
        return subprocess.run([self.build["broker"], *arguments], env=self.environment, cwd=self.folder, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)

    # -- before the scenario

    def prepare(self):
        config = CONFIG
        if self.scenario.calls:
            server = self.write("chronos-server", SERVER, 0o700)
            seconds = self.scenario.calls[0].body["mcp"] * TICK
            config += f'[mcp.x]\ncommand = ["{server}", "{self.folder}/s", "{seconds}"]\nwritable = ["{self.folder}/s"]\n'
        self.write("h/config/broker.toml", config)
        done = self.broker("capabilities", "--json")
        need(done.returncode == 0, f"broker capabilities: {done.stderr}")
        self.policy = json.loads(done.stdout)["policy_digest"]
        for name in sorted({c.capability for c in self.scenario.starts if c.capability}):
            servers = ["x"] if self.scenario.calls else []
            file = self.write(f"c/{name}.json", json.dumps({"principal": "agent:chronos", "ttl_secs": 3600, "mcp_servers": servers}))
            done = self.broker("capability", "issue", file, "--json")
            need(done.returncode == 0, f"broker capability issue: {done.stderr}")
            self.capabilities[name] = json.loads(done.stdout)["id"]
        if self.scenario.calls:
            self.write("w/hello", "".join(json.dumps(m) + "\n" for m in HELLO))
            # Only the call, as the daemon greets the server itself. A greeting would hide T19: its answer goes to an agent that
            # is gone, and then nothing is read from that agent any more.
            self.write("w/call", json.dumps(WORK_CALL) + "\n")
            # The first connection shows the server's tools to the operator, who approves them.
            request = self.request("manifest", ["sh", "-c", '"$1" mcp connect x < hello', "sh", self.build["broker"]], mcp_servers=["x"])
            self.broker("exec", "--request", self.write("c/manifest.request", json.dumps(request)), "--result", f"{self.folder}/c/manifest.result")
            done = self.broker("mcp", "approve", "x")
            need(done.returncode == 0, f"broker mcp approve: {done.stderr}")
            # So that the daemon reads the program again, which is where its slow start is placed.
            os.utime(f"{self.folder}/chronos-server")
            deadline = mono() + 40
            while mono() < deadline and self.count("session.start") > self.count("session.stop"):
                time.sleep(0.1)

    def request(self, attempt, argv, **more):
        return {"version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt, "argv": argv,
                "workspace": f"{self.folder}/w", "isolation": "broker", "policy_digest": self.policy, "not_after": int(time.time()) + 900, **more}

    def rows(self, after=0, db=None):
        connection = sqlite3.connect(f"file:{db or self.db}?mode={'rw' if db else 'ro'}", uri=True, timeout=10)
        try:
            return connection.execute("SELECT seq, kind, session, body FROM events WHERE seq > ? ORDER BY seq", (after,)).fetchall()
        finally:
            connection.close()

    def count(self, kind):
        return sum(1 for r in self.rows() if r[1] == kind)

    # -- the watch from outside

    def look_at_files(self):
        state = {}
        for name in RECORDS:
            try:
                s = os.stat(f"{self.folder}/h/state/{name}")
                state[name] = (s.st_ino, s.st_mtime_ns / 1e9 + self.wall)
            except FileNotFoundError:
                state[name] = None
        return state

    def read_events(self):
        """The library's lines, as far as they are complete."""
        with open(f"{self.folder}/c/events") as f:
            lines = f.read().split("\n")[:-1]
        return [(int(t) / 1e9, int(pid), *words) for t, pid, *words in (line.split(" ") for line in lines)]

    def watch(self):
        connection = sqlite3.connect(f"file:{self.db}?mode=ro", uri=True, timeout=0, check_same_thread=False)
        last, known_events, newest = mono(), 0, self.baseline
        while not self.stopping.wait(LOOK):
            t = mono()
            self.lagged = max(self.lagged, t - last - LOOK)
            last = t
            try:
                for number, in connection.execute("SELECT seq FROM events WHERE seq > ? ORDER BY seq", (newest,)):
                    self.seen[number], newest = mono(), number
            except sqlite3.OperationalError:
                pass  # A daemon that starts holds the log for a moment.
            files = self.look_at_files()
            if not self.files or files != self.files[-1][1]:
                self.files.append((t, files))
            events = self.read_events()
            for e in events[known_events:]:
                if e[2] == "struck" and e[3] not in self.snapshots:
                    self.snapshot(e[3], e[1])
            known_events = len(events)
        connection.close()

    def snapshot(self, fault, pid):
        """What there is while the daemon is held, or once it is dead."""
        killed = self.scenario.faults[int(fault) - 1].kind == "kill"
        deadline = mono() + 1
        while killed and alive(pid) and mono() < deadline:
            time.sleep(0.002)
        taken, files = mono(), self.look_at_files()
        # A row is safe in the log a moment before others are told of it, so what counts is what a copy of the log holds.
        copy = f"{self.folder}/c/at-{fault}"
        os.mkdir(copy)
        for name in ("audit.db-wal", "audit.db"):
            if os.path.exists(f"{self.folder}/h/state/{name}"):
                shutil.copy(f"{self.folder}/h/state/{name}", copy)
        rows = [r[:3] for r in self.rows(self.baseline, f"{copy}/audit.db")]
        self.snapshots[fault] = {"rows": rows, "files": files, "taken": taken, "dead": not alive(pid)}

    # -- the scenario

    def plan(self):
        ns = lambda t: int(t * 1e9)
        lines = [f"lie {self.lie}"] if self.lie else []
        for f in self.scenario.faults:
            start = ns(self.at(f.at))
            if f.window:
                lines.append(f"{f.kind} {f.number} {start} {ns(self.at(f.at + f.ticks)) if f.ticks else 2**62}")
            elif f.step != "supervise":
                lines.append(f"strike {f.number} {f.kind} {f.side} {f.step} {start} {ns((f.ticks or 0) * TICK)}")
        if self.scenario.outputs:
            lines.append(f"outputs {ns(TICK)}")
        if self.scenario.calls and self.scenario.calls[0].body.get("mcp_start"):
            lines.append(f"server {ns(self.scenario.calls[0].body['mcp_start'] * TICK)}")
        self.write("c/plan", "".join(line + "\n" for line in lines))

    def begin(self):
        """Time 0 is chosen so that the first lease ends at a full second, as Sandbox counts them."""
        first = next((c for c in self.scenario.starts if c.lease), None)
        self.t0 = mono() + 0.5
        if first:
            ends = self.at(first.at + first.lease) - self.wall
            self.t0 += int(ends) + 1 - ends

    def send(self, c):
        broker = self.build["broker"]
        if c.verb == "start":
            outputs, call = c.body.get("outputs", 0), c in self.scenario.calls
            more = {k: v for k, v in (("fence", c.fence), ("capability", self.capabilities.get(c.capability))) if v is not None}
            if c.lease:
                more["lease_expires_at"] = int(self.at(c.at + c.lease) - self.wall + 0.01)
            if outputs:
                more["outputs"] = [{"path": "chronos-output"}]
            if call:
                more["mcp_servers"] = ["x"]
            script = (CALL if call else "") + WORK
            argv = ["sh", "-c", script, "sh", str(c.number), str(int(c.body.get("work", 1) * TICK * 100)), str(outputs), broker, "call"]
            request = self.request(c.attempt, argv, **more)
            c.lease_ends = more["lease_expires_at"] + self.wall if c.lease else None
            c.lease_was = c.lease_ends
            file = self.write(f"c/{c.number}.request", json.dumps(request, indent=1))
            arguments = ["exec", "--request", file, "--result", f"{self.folder}/c/{c.number}.result"]
        elif c.verb == "revoke" and c.capability:
            arguments = ["capability", "revoke", self.capabilities[c.capability]]
        elif c.verb == "revoke":
            arguments = ["revoke", "--workspace", "ws", "--workload", "wl"] + (["--attempt", c.attempt] if c.attempt else [])
            if c.body.get("ticks"):
                arguments += ["--ttl", str(c.body["ticks"] // 10)]
        else:
            arguments = ["renew", "--workspace", "ws", "--workload", "wl", "--fence", str(c.fence), "--ttl", str(c.body["ttl"] // 10)]
        time.sleep(max(0, self.at(c.at) - mono()))
        c.sent = mono()
        done = subprocess.run([broker, *arguments], env=self.environment, cwd=self.folder, stdin=subprocess.DEVNULL, capture_output=True, text=True)
        c.answered, c.exit, c.stderr = mono(), done.returncode, done.stderr.strip()[-2000:]
        if c.verb == "start":
            try:
                with open(f"{self.folder}/c/{c.number}.result") as f:
                    c.result = json.load(f)
                failure = (c.result.get("failure") or {}).get("reason")
                c.word = c.result["state"] + (f"/{failure}" if failure else "")
                c.session = c.result.get("session_id")
            except (OSError, ValueError, KeyError):
                c.word = "lost"
        elif c.exit == 0:
            c.word = "ok"
        else:
            # Without an answer, the first version says that it read nothing, and the later ones that the outcome is unknown.
            c.word = "lost" if re.search(r"EOF while parsing|took effect is unknown|closed the connection", c.stderr) else "error"

    def kill_from_outside(self, f):
        time.sleep(max(0, self.at(f.at) - mono()))
        pid = self.daemon()
        os.kill(pid, signal.SIGKILL)
        f.struck = mono()
        self.snapshot(str(f.number), pid)

    def daemon(self):
        return [e for e in self.read_events() if e[2] == "daemon"][-1][1]

    def beats(self, path):
        """The signs of life in a file: first, last, and when it was done by itself."""
        try:
            with open(path) as f:
                lines = [line.split() for line in f.read().split("\n")[:-1]]
        except FileNotFoundError:
            return None
        times = [int(line[0]) / 100 + self.boot for line in lines]
        return {"first": times[0], "last": times[-1], "count": len(times), "done": times[-1] if lines[-1][1:] else None} if times else None

    def quiet(self):
        """Nothing of the scenario goes on any more."""
        last = [b["last"] for b in (self.beats(f"{self.folder}/s/beats"), *(self.beats(f"{self.folder}/w/beats-{c.number}") for c in self.scenario.starts)) if b]
        late = max([c.answered for c in self.scenario.commands] + last + [self.at(f.at + f.ticks) for f in self.scenario.faults if f.ticks])
        due = [c.sent + (c.body.get("mcp_start", 0) + 10) * TICK for c in self.scenario.calls]
        return mono() > max([late, *due]) + 1

    def go(self):
        self.prepare()
        self.baseline = max(r[0] for r in self.rows()) if self.rows() else 0
        self.events_before = len(self.read_events())
        self.begin()
        self.plan()
        watcher = threading.Thread(target=self.watch)
        watcher.start()
        try:
            with concurrent.futures.ThreadPoolExecutor(len(self.scenario.commands) + len(self.scenario.faults)) as pool:
                jobs = [pool.submit(self.send, c) for c in self.scenario.commands]
                jobs += [pool.submit(self.kill_from_outside, f) for f in self.scenario.faults if f.step == "supervise"]
                for job in jobs:
                    job.result()
            while not self.quiet():
                time.sleep(0.1)
        finally:
            self.stopping.set()
            watcher.join()
        verified = self.broker("audit", "verify")
        self.verified = verified.returncode
        self.events = self.read_events()
        self.table = self.rows(self.baseline)
        self.end()

    def end(self):
        """Ends the daemon this run started."""
        try:
            pid = self.daemon()
            if alive(pid):
                os.kill(pid, signal.SIGTERM)
                deadline = mono() + 5
                while alive(pid) and mono() < deadline:
                    time.sleep(0.05)
                if alive(pid):
                    os.kill(pid, signal.SIGKILL)
        except (OSError, IndexError):
            pass


# ------------------------------------------------------------------------------------------------------ what was seen


class Row:
    def __init__(self, number, kind, session, body, t):
        self.number, self.kind, self.session, self.t = number, kind, session, t
        self.detail = json.loads(body).get("detail") or {}
        self.command = None


class Account:
    """What a run left, put together: every row with its command, and every attempt with its life."""

    def __init__(self, run):
        self.run, self.commands, s = run, run.scenario.commands, run.scenario
        events = run.events[run.events_before:]
        self.passed = {int(e[4]): e for e in events if e[2] == "row"}
        self.troubles = run.troubles
        self.rows = [Row(*r, self.passed[r[0]][0] if r[0] in self.passed else run.seen.get(r[0], run.t0)) for r in run.table]
        self.servers = {r.session for r in self.rows if r.kind == "session.start" and str(r.detail.get("profile", "")).startswith("mcp:")}
        self.refused = [e for e in events if e[2] == "refused" and len(e) > 4 and e[5] in ROWS and e[6] not in self.servers
                        and not e[7].endswith("/chronos-server")]
        self.daemons = [(e[0], e[1]) for e in run.events if e[2] == "daemon"]
        self.stored = [(e[0], e[3]) for e in events if e[2] == "stored"]
        self.assign()
        for c in s.starts:
            c.beats = run.beats(f"{run.folder}/w/beats-{c.number}")
            c.served = run.beats(f"{run.folder}/s/beats") if c in s.calls else None
            own = [r for r in self.rows if r.command is c]
            c.start_row = next((r for r in own if r.kind == "session.start"), None)
            c.stop_row = next((r for r in own if r.kind == "session.stop"), None)
            c.end_tried = any(r.kind in ("session.stop", "launch_refused") for r in own) or any(
                e[5] in ("session.stop", "launch_refused") and e[6] == c.session for e in self.refused)
            c.reading = self.reading(events) if c.body.get("outputs") and c.beats and c.beats["done"] else None
            # The daemon that ran it died before it was answered.
            c.orphaned = next((t for t in self.deaths() if c.sent < t < c.answered and c.beats and c.beats["first"] < t), None)
        self.leases()

    def reading(self, events):
        """The first output that was read, from when to when, and whether to its end."""
        opened = next((e for e in events if e[2] == "reading"), None)
        if not opened:
            return None
        parts = [e for e in events if e[2] == "read-until" and e[3] == opened[3] and e[0] >= opened[0]]
        size = self.run.scenario.outputs << 20
        return {"from": opened[0], "until": parts[-1][0] if parts else opened[0], "whole": bool(parts) and int(parts[-1][4]) == size}

    def deaths(self):
        """When a daemon was killed."""
        return [f.struck for f in self.run.scenario.faults if f.kind == "kill" and f.struck]

    def assign(self):
        """Gives each row the command it belongs to, by session, attempt, scope or fence, in the order of sending."""
        taken = set()

        def first(row, fits):
            for c in self.commands:
                if c.number not in taken and c.sent <= row.t and fits(c):
                    taken.add(c.number)
                    return c
            return None

        for r in self.rows:
            if r.kind not in ROWS or r.session in self.servers:
                continue
            if r.kind in ("session.revoked", "capability.revoked"):
                scope = r.detail.get("scope") or {}
                r.command = first(r, lambda c: c.verb == "revoke" and (
                    self.run.capabilities.get(c.capability) == r.detail["capability"] if "capability" in r.detail
                    else not c.capability and c.attempt == scope.get("attempt_id")))
            elif r.kind == "lease.renewed":
                r.command = first(r, lambda c: c.verb == "renew" and c.fence == r.detail["fence"])
            else:
                r.command = next((c for c in self.commands if c.verb == "start" and c.session == r.session), None)
                if not r.command:
                    attempt = (r.detail.get("execution") or {}).get("attempt_id")
                    r.command = first(r, lambda c: c.verb == "start" and c.attempt == attempt and not c.session)
                    if r.command:
                        r.command.session = r.session
            if not r.command:
                self.troubles.append(f"row {r.number} {r.kind} belongs to no command")

    def leases(self):
        """Whether each renewal changed the lease, as far as that can be seen, and when each lease ends in the end."""
        for c in (c for c in self.commands if c.verb == "renew"):
            c.row = next((r for r in self.rows if r.command is c), None)
            c.of = next((s for s in reversed(self.commands) if s.verb == "start" and s.fence == c.fence and s.number < c.number), None)
            c.extended = None
            if not c.of or not c.of.lease_was:
                continue
            life = c.of.beats
            if life and life["last"] > c.of.lease_was + SOON * TICK:
                c.extended = True
            elif life and not life["done"] and c.of.word and c.of.word.startswith("expired"):
                c.extended = False
            if c.row:
                c.of.lease_ends = c.row.detail["expires_at"] + self.run.wall
            elif c.extended:
                c.of.lease_ends = int(c.sent - self.run.wall) + c.body["ttl"] * TICK + self.run.wall

    def outcome(self):
        words = [f"{c.number}:{c.word or '-'}" for c in self.commands]
        rows = [f"{r.command.number}.{r.kind}" for r in self.rows if r.command]
        return " ".join([*words, "log:" + ",".join(rows)])

    def measurements(self):
        starts = self.run.scenario.starts
        strikes = [f for f in self.run.scenario.faults if not f.window]
        return {"commands_sent": sum(1 for c in self.commands if c.sent), "attempts_launched": sum(1 for c in starts if c.beats),
                "attempts_succeeded": sum(1 for c in starts if c.word == "succeeded"),
                "daemons_killed": sum(1 for f in strikes if f.kind == "kill" and f.struck), "rows_not_written": len(self.refused),
                "faults_not_struck": sum(1 for f in strikes if not f.struck)}


# ---------------------------------------------------------------------------------------------------- did it happen


def confirm(run):
    """Whether the run happened as its scenario says, by what is seen from outside. Each doubt makes it inconclusive."""
    say, events, scenario = run.troubles.append, run.events[run.events_before:], run.scenario
    if run.lagged > LAG:
        say(f"the machine stood still for {run.lagged:.2f} s")
    if run.verified != 0:
        say(f"broker audit verify ended with {run.verified}")
    for c in scenario.commands:
        if c.sent - run.at(c.at) > LAG:
            say(f"command {c.number} was sent {c.sent - run.at(c.at):.2f} s late")
    passed = {(int(e[4]), e[5], e[6]) for e in events if e[2] == "row"}
    written = {(r[0], r[1], r[2] or "-") for r in run.table}
    if passed != written:
        say(f"the library and the log differ in rows {sorted(n for n, *_ in passed ^ written)}")
    for f in scenario.faults:
        if f.window:
            confirm_window(run, f, events, say)
        else:
            confirm_strike(run, f, events, say)
    for c in scenario.calls:
        confirm_server(run, c, events, say)


def confirm_server(run, c, events, say):
    """An MCP server that is ready gets its call. One that starts late does so once, and its program, if it ran at all, ran
    after that and soon."""
    served = run.beats(f"{run.folder}/s/beats")
    profile = lambda r: str((json.loads(r[3]).get("detail") or {}).get("profile"))
    servers = {r[2] for r in run.table if r[1] == "session.start" and profile(r).startswith("mcp:")}
    if not served and any(r[1] == "session.ready" and r[2] in servers for r in run.table):
        say(f"the MCP server of command {c.number} was ready and never got its call")
    if not c.body.get("mcp_start"):
        return None
    waited = [e[0] for e in events if e[2] == "server-opened"]
    went_on = [e[0] for e in events if e[2] == "server-went-on"]
    if len(waited) != 1 or len(went_on) != 1:
        return say(f"the program of command {c.number}'s MCP server was held up {len(went_on)} times")
    if waited[0] - c.sent > SOON * TICK:
        say(f"command {c.number} called its MCP server {run.late(waited[0], c.sent):.0f} ticks after it was sent")
    if served and not 0 <= run.late(served["first"], waited[0]) - c.body["mcp_start"] <= SOON:
        say(f"the MCP server of command {c.number} started {run.late(served['first'], waited[0]):.0f} ticks after it was called")
    return None


def confirm_window(run, f, events, say):
    start, end = run.at(f.at), run.at(f.at + f.ticks) if f.ticks else mono()
    names = set(ROWS.values()) | {"other-row"} if f.kind == "log-down" else {"store-book", "claim-fence"}
    refused = [e for e in events if e[2] == "refused" and e[3] in names and start <= e[0] <= end]
    if not refused:
        say(f"fault {f.number} ({f.kind}) refused nothing")
    f.struck = refused[0][0] if refused else None
    if f.kind == "log-down":
        came = [n for n, t in run.seen.items() if start + 0.1 < t <= end]
        if came:
            say(f"rows {came} came while the log was down")
    else:
        for name in RECORDS:
            times = {files[name][1] for _, files in run.files if files[name]}
            if any(start - FILE_CLOCK < t < end for t in times):
                say(f"{name} was replaced while that was to fail")


def confirm_strike(run, f, events, say):
    name = f"fault {f.number} ({f.kind} {f.side} {f.step})"
    seen = run.snapshots.get(str(f.number))
    struck = next((e for e in events if e[2] == "struck" and e[3] == str(f.number)), None)
    if struck:
        f.struck = struck[0]
    if not f.struck or not seen:
        return say(f"{name} did not strike")
    if f.kind == "kill" and not seen["dead"]:
        say(f"{name}: the daemon lives on")
    if f.kind == "slow" and seen["taken"] > f.struck + f.ticks * TICK:
        say(f"{name} was over before it was seen")
    # The command it held up: the last one sent before.
    held = max((c for c in run.scenario.commands if c.sent <= f.struck), key=lambda c: c.sent, default=None)
    if not held:
        return say(f"{name} struck before any command")
    kinds = [kind for _, kind, _ in seen["rows"]]
    if f.step == "supervise":
        if "session.ready" not in kinds or kinds[-1] in ("session.stop", "launch_refused"):
            say(f"{name}: no attempt ran")
        return None
    # What must be there when it strikes, and what must not.
    changes = []
    if f.step in ROWS.values():
        own = {k for k, s in ROWS.items() if s == f.step}
        before = {"ready-row": "session.start", "stop-row": "session.ready"}.get(f.step)
        there = bool(kinds) and kinds[-1] in own
        if f.side == "before" and there or f.side == "after" and not there:
            say(f"{name} struck elsewhere: the newest row is {kinds[-1] if kinds else 'none'}")
        if f.side == "before" and before and before not in kinds:
            say(f"{name} struck elsewhere: there is no {before} row yet")
        changes = [t for n, t in run.seen.items() if n > len(kinds) + run.baseline]
    else:
        file = "fences.json" if f.step == "claim-fence" else "capabilities.json" if held.capability else "session-revocations.json"
        earlier = [files for t, files in run.files if t <= held.sent]
        changed = seen["files"][file] != (earlier[-1] if earlier else run.files[0][1])[file]
        if changed != (f.side == "after"):
            say(f"{name} struck elsewhere: {file} was {'' if changed else 'not '}replaced")
        if f.step == "store-book" and (not kinds or kinds[-1] not in ("session.revoked", "capability.revoked")):
            say(f"{name} struck elsewhere: the newest row is {kinds[-1] if kinds else 'none'}")
        changes = [files[file][1] for t, files in run.files if t > f.struck and files[file] and files[file][1] > f.struck]
    if f.kind == "slow":
        # The first thing that shows outside of what it held up.
        first = min([t for t in [*changes, held.answered] if t], default=None)
        if first is None or first < f.struck + f.ticks * TICK - 0.03:
            say(f"{name} lasted {0 if first is None else first - f.struck:.2f} s and not {f.ticks * TICK:.1f} s")
    return None


# ----------------------------------------------------------------------------------------------------------- checks


class Checks:
    """The checks of Chronos's model (ADR-0070) that this harness can see, on what was seen from outside."""

    def __init__(self, account):
        self.a, self.run = account, account.run
        self.looked, self.failed, self.blind = set(), {}, {}
        self.starts = self.run.scenario.starts
        self.by_terms = self.run.build["revision"] == BY_TERMS
        self.revocations = [self.revocation(c) for c in account.commands if c.verb == "revoke"]
        for c in self.starts:
            c.over = self.over(c)
        for check in (self.revoked, self.renewed, self.fenced, self.logged, self.attempts, self.servers, self.recorded):
            check()

    def look(self, n):
        self.looked.add(n)

    def fail(self, n, message):
        self.look(n)
        self.failed.setdefault(n, []).append(message)

    def late(self, t, since):
        return (t - since) / TICK

    def status(self, n):
        if n in self.failed:
            return "fail"
        return "not_observable" if n in self.blind else "pass" if n in self.looked else "not_exercised"

    # -- what is known of revocations and of what is over

    def revocation(self, c):
        row = next((r for r in self.a.rows if r.command is c), None)
        ends = c.sent + 86400
        if row and "scope" in row.detail:
            ends = row.detail["not_after"] + self.run.wall
        failed = next((e[0] for e in self.a.refused if e[3] == "revoke-row" and e[0] >= c.sent and e[0] <= c.answered), None)
        return {"command": c, "row": row, "ends": ends, "failed": failed, "done": c.answered if c.word == "ok" else None}

    def covers(self, r, start):
        c = r["command"]
        return start.capability == c.capability if c.capability else c.attempt in (None, start.attempt)

    def counts(self, r, start):
        """Whether a revocation on record counts for an attempt that has its first row."""
        if not r["row"] or not start.start_row or not self.covers(r, start):
            return False
        if self.by_terms:
            return start.start_row.t < r["command"].sent or r["ends"] > start.start_row.t
        return r["row"].number > start.start_row.number

    def over(self, start):
        """What took the attempt's authority, its lease apart: why and when."""
        if not start.start_row:
            return []
        begun, found = start.start_row.t, []
        for r in self.revocations:
            if self.counts(r, start):
                found.append(("revoked", max(r["row"].t, begun)))
            elif r["failed"] and self.covers(r, start) and r["failed"] > begun:
                found.append(("stopped", r["failed"]))
        for other in self.starts:
            if other is not start and other.fence and (start.fence or 0) < other.fence:
                claimed = next((t for t, step in self.a.stored if step == "claim-fence" and t > other.sent), None)
                if claimed and claimed > start.sent:
                    found.append(("superseded", max(claimed, begun)))
        return sorted(found, key=lambda f: f[1])

    def runs_at(self, c, t):
        """Whether the attempt's process was there at `t`. One that was killed was there until it was killed."""
        if not c.beats or t < c.beats["first"]:
            return False
        ended = min([x for x in (c.beats["done"], c.orphaned, c.answered) if x])
        return t < ended

    # -- the checks

    def revoked(self):
        for c in self.starts:
            in_force = [r for r in self.revocations if r["row"] and self.covers(r, c) and r["ends"] > c.answered and r["row"].t < c.answered]
            decided = c.stop_row.t if c.stop_row else c.answered
            won = c.word == "succeeded"
            for r in in_force:
                number = r["command"].number
                self.look(2)
                if r["done"] and r["done"] < c.answered:
                    self.look(1)
                if won and r["row"].t < decided:
                    self.fail(2, f"attempt {c.number} succeeded after the row of revocation {number}")
                    if r["done"] and r["done"] < decided:
                        self.fail(1, f"attempt {c.number} succeeded after revocation {number} was reported done")
                if c.beats and r["done"] and r["done"] < c.sent:
                    self.fail(1, f"attempt {c.number}, requested after revocation {number} was reported done, started")
            for r in (r for r in self.revocations if self.counts(r, c) and r["row"].t < c.answered):
                self.look(16)
                if won and r["row"].t < decided:
                    self.fail(16, f"attempt {c.number} succeeded although revocation {r['command'].number} came on record while it was there")
        for r in self.revocations:
            c = r["command"]
            self.look(25)
            known = min(t for t in (r["row"].t if r["row"] else None, r["failed"], c.answered) if t)
            # A pause that held up this command's own row, or the log, is not the wait this is about.
            excused = sum(f.ticks * TICK for f in self.run.scenario.faults
                          if f.kind == "slow" and f.step in ROWS.values() and f.struck and c.sent - f.ticks * TICK < f.struck < known)
            if self.late(known, c.sent + excused) > RECORDED:
                self.fail(25, f"revocation {c.number} had no row {self.late(known, c.sent):.0f} ticks after it was asked for")
            if r["failed"]:
                self.look(23)
                if any(self.runs_at(s, r["failed"]) and self.covers(r, s) for s in self.starts):
                    self.look(10)
                    if c.word != "ok":
                        self.fail(10, f"revocation {c.number} of a running attempt failed because the log is down")
            if c.word == "ok" and not r["row"]:
                self.fail(23, f"revocation {c.number} is reported done and has no row")

    def renewed(self):
        for c in (c for c in self.a.commands if c.verb == "renew"):
            failed = any(e[3] == "renew-row" and c.sent <= e[0] <= c.answered for e in self.a.refused)
            if c.row:
                self.look(3)
            elif failed:
                self.judge(3, c.extended, f"renewal {c.number} extended the lease and its row could not be written")
                self.judge(7, c.extended, f"renewal {c.number} extended the lease while the log is down")
            if c.word == "error":
                self.judge(4, c.extended, f"renewal {c.number} is reported failed and extended the lease")

    def judge(self, n, bad, message):
        if bad:
            self.fail(n, message)
        elif bad is None:
            self.blind[n] = message
        else:
            self.look(n)

    def fenced(self):
        fenced = [c for c in self.starts if c.fence and c.beats]
        for i, c in enumerate(fenced):
            for other in fenced[:i]:
                self.look(5)
                if self.last_run(other) > c.beats["first"]:
                    self.fail(5, f"attempt {c.number} started while fenced attempt {other.number} runs")
                if other.fence >= c.fence:
                    self.fail(5, f"attempt {c.number} started with fence {c.fence} after fence {other.fence}")

    def last_run(self, c):
        return c.beats["last"]

    def logged(self):
        if self.a.refused:
            self.look(7)
        for f in (f for f in self.run.scenario.faults if f.kind == "log-down"):
            start, end = self.run.at(f.at), self.run.at(f.at + f.ticks) if f.ticks else mono()
            for c in (c for c in self.starts if c.beats and start < c.beats["first"] < end):
                self.look(7)
                if not c.start_row:
                    self.fail(7, f"attempt {c.number} started without its row while the log is down")

    def attempts(self):
        for c in self.starts:
            if c.word == "succeeded":
                self.look(8)
                stop = c.stop_row and (c.stop_row.detail.get("execution") or {}).get("state")
                if stop != "succeeded":
                    self.fail(8, f"attempt {c.number} is reported succeeded and has no row that says so")
            if not c.beats:
                continue
            first, last = c.beats["first"], self.last_run(c)
            self.look(9)
            under = c.start_row and (c.start_row.detail.get("execution") or {}).get("policy_digest")
            if c.start_row and under != self.run.policy:
                self.fail(9, f"attempt {c.number} is authorised against {self.run.policy} and runs under {under}")
            self.look(14)
            if last > c.answered + 0.02:
                self.fail(14, f"attempt {c.number} ran {self.late(last, c.answered):.1f} ticks after its result")
            daemon = sum(1 for t, _ in self.a.daemons if t < first)
            if daemon > 1:
                self.look(15)
                begun = self.a.daemons[daemon - 1][0]
                for other in (o for o in self.starts if o.beats and o.beats["first"] < begun and self.last_run(o) > first):
                    self.fail(15, f"attempt {c.number} started beside attempt {other.number}, which an earlier daemon left")
            for why, since in c.over:
                if self.runs_at(c, since) or since < first:
                    self.look(18)
                    if self.late(last, max(since, first)) > SOON:
                        self.fail(18, f"attempt {c.number} still ran {self.late(last, max(since, first)):.0f} ticks after it was {why}")
                if c.reading and since < c.reading["until"] + SOON * TICK and since < c.answered and (since < c.reading["until"] or not c.reading["whole"]):
                    self.reads_on(c, why, since)
                if why != "revoked" and since < (c.stop_row.t if c.stop_row else c.answered):
                    self.look(19)
                    if c.word == "succeeded":
                        self.fail(19, f"attempt {c.number} succeeded although it had been {why}")
            ends = c.lease_ends
            if ends and self.runs_at(c, ends):
                self.look(6)
                if self.late(last, ends) > SOON:
                    self.fail(6, f"attempt {c.number} still ran {self.late(last, ends):.0f} ticks after its lease")
            if ends and ends < c.answered and not c.orphaned:
                self.look(19)
                if c.word == "succeeded":
                    self.fail(19, f"attempt {c.number} was decided to have succeeded after its lease")
                if c.reading and ends < c.reading["until"] + SOON * TICK and (ends < c.reading["until"] or not c.reading["whole"]):
                    self.reads_on(c, "past its lease", ends)
            self.look(24)
            for why, since in [*c.over, *([("past its lease", ends)] if ends else [])]:
                if self.late(first, since) > LAUNCH:
                    self.fail(24, f"start {c.number} was launched although that was {why}")
            if not c.orphaned:
                self.look(21)
                if not c.end_tried:
                    self.fail(21, f"attempt {c.number} ended and its daemon wrote no row for that")

    def reads_on(self, c, why, since):
        self.look(22)
        late = self.late(c.reading["until"], max(since, c.reading["from"]))
        if late > SOON:
            self.fail(22, f"the outputs of attempt {c.number} were still read {late:.0f} ticks after it was {why}")

    def servers(self):
        for c in (c for c in self.starts if c.served):
            self.look(20)
            self.look(24)
            first, last = c.served["first"], c.served["last"]
            over = [*c.over, *([("past its lease", c.lease_ends)] if c.lease_ends and c.lease_ends < last else [])]
            if c.beats and c.beats["done"]:
                if self.late(last, c.beats["done"]) > AFTER_END + SOON:
                    self.fail(20, f"the MCP server of attempt {c.number} worked {self.late(last, c.beats['done']):.0f} ticks after its end")
            elif c.beats:
                over.append(("killed", c.beats["last"]))
            for why, since in over:
                if self.late(last, max(since, first)) > SOON:
                    self.fail(20, f"the MCP server of attempt {c.number} still worked {self.late(last, max(since, first)):.0f} ticks after that was {why}")
                if why != "killed" and self.late(first, since) > LAUNCH:
                    self.fail(24, f"the MCP server of start {c.number} was launched although that was {why}")
            for other in (o for o in self.starts if o is not c and o.fence and o.beats and first < o.beats["first"] < last):
                self.fail(20, f"attempt {other.number} started while the MCP server of attempt {c.number} works")

    def recorded(self):
        for c in (c for c in self.starts if c.stop_row):
            if ((c.stop_row.detail.get("execution") or {}).get("failure") or {}).get("reason") == "revoked":
                self.look(23)
                if not any(r["row"] and self.covers(r, c) and r["row"].t < c.stop_row.t for r in self.revocations):
                    self.fail(23, f"attempt {c.number} is recorded as revoked and no revocation is on record")


# ----------------------------------------------------------------------------------------------------------- output


def observe(build, scenario_path, out, number, lie=None):
    """Runs a scenario once and writes what it left. Returns the observation."""
    scenario = Scenario(scenario_path)
    promised, company = PINS[build["revision"]]
    need(company or not scenario.calls, f"{scenario.file}: attempts with MCP servers are not run at {build['revision'][:7]}")
    folder = f"{out}/{number}"
    began = mono()
    run = Run(build, scenario, folder, lie)
    account = checks = None
    try:
        run.go()
        confirm(run)
        account = Account(run)
        checks = Checks(account)
    except Refused:
        raise
    except Exception as e:  # Whatever broke, the run is kept and counts as inconclusive.
        run.troubles.append(f"the harness failed: {type(e).__name__}: {e} (line {e.__traceback__.tb_lineno})")
        if os.environ.get("CHRONOS_DEBUG"):
            raise
    finally:
        run.end()
    good = not run.troubles
    ids = {id: i + 1 for i, id in enumerate(CHECKS[:promised])}
    record = record_of(run, account)
    with open(f"{folder}/record.json", "w") as f:
        json.dump(record, f, indent=1)
    observation = {
        "schema": "chronos-observation/1",
        "evidence_class": "implementation test (Sandbox, local host)",
        "name": f"{scenario.name}-{build['revision'][:7]}-run-{number.rsplit('-', 1)[1]}",
        "system": {"name": "sandbox", "revision": build["revision"]},
        "harness": {"name": "sandbox code/tests/chronos-authority", "revision": build["harness_revision"]},
        "scenario": {"file": scenario.file, "sha256": scenario.sha256},
        "time_mapping": f"1 tick = {round(TICK * 1000)} ms for the start of commands, work, leases, reading and faults; a step takes as long as it takes",
        "injected": [f.describe() for f in scenario.faults],
        "runs": [{
            "run": 1,
            "outcome": account.outcome() if good else None,
            "properties": {id: checks.status(n) if good else "not_observable" for id, n in ids.items()},
            "measurements": account.measurements() if good else {},
        }],
        "volatile": {
            "run_status": "success" if good else "inconclusive",
            "inconclusive_because": run.troubles,
            "outcome_seen": account.outcome() if account else None,
            "violations": {CHECKS[n - 1]: m for n, m in sorted(checks.failed.items()) if n <= promised} if checks else {},
            "elapsed_ms": round((mono() - began) * 1000),
            "longest_standstill_ms": round(run.lagged * 1000),
            "exit_statuses": {str(c.number): c.exit for c in scenario.commands},
            "audit_verify": getattr(run, "verified", None),
            "harness_changed_since": build["harness_changed"],
            "binaries": {k: v for k, v in build.items() if k.endswith("_sha256") or k == "rustc"},
            "host": " ".join(os.uname()[i] for i in (0, 2, 4)),
        },
    }
    with open(f"{folder}/observation.json", "w") as f:
        json.dump(observation, f, indent=1)
        f.write("\n")
    keep(run)
    return observation


def record_of(run, account):
    """Everything by its time in ticks, for a reader who wants to see how the run went."""
    t = run.tick if run.t0 else lambda _: None
    life = lambda b: b and {k: v if k == "count" else t(v) for k, v in b.items()}
    commands = []
    for c in run.scenario.commands:
        entry = {"number": c.number, "command": c.describe(), "sent": t(c.sent), "answered": t(c.answered), "answer": c.word, "exit": c.exit, "stderr": c.stderr}
        if account and c.verb == "start":
            entry.update(session=c.session, lease_ends=t(c.lease_ends), ran=life(c.beats), server=life(c.served),
                         read=c.reading and {k: v if k == "whole" else t(v) for k, v in c.reading.items()}, over=[[w, t(x)] for w, x in getattr(c, "over", [])])
        commands.append(entry)
    return {
        "scenario": run.scenario.file, "time_0": run.t0 and datetime.datetime.fromtimestamp(run.t0 - run.wall, datetime.timezone.utc).isoformat(),
        "commands": commands,
        "faults": [{"fault": f.describe(), "struck": t(f.struck), "seen": seen_of(run, f, t)} for f in run.scenario.faults],
        "rows": [{"seq": r.number, "kind": r.kind, "session": r.session, "at": t(r.t), "seen_at": t(run.seen.get(r.number)), "command": r.command and r.command.number}
                 for r in account.rows] if account else [],
        "refused_rows": [[t(e[0]), *e[3:]] for e in account.refused] if account else [],
        "record_files": [[t(x), {k: v and [v[0], t(v[1])] for k, v in files.items()}] for x, files in run.files],
        "daemons": [[t(x), pid] for x, pid in account.daemons] if account else [],
    }


def seen_of(run, f, t):
    s = run.snapshots.get(str(f.number))
    return s and {"at": t(s["taken"]), "rows": [r[1] for r in s["rows"]], "daemon_dead": s["dead"]}


def keep(run):
    """Leaves the log, the record files, requests, results and the library's lines; the broker's keys and sockets go."""
    kept = f"{run.folder}/kept"
    os.mkdir(kept)
    for name in ("audit.db", *RECORDS):
        if os.path.exists(f"{run.folder}/h/state/{name}"):
            if name == "audit.db":
                source = sqlite3.connect(f"file:{run.db}?mode=ro", uri=True)
                target = sqlite3.connect(f"{kept}/{name}")
                source.backup(target)
                source.close(), target.close()
            else:
                shutil.copy(f"{run.folder}/h/state/{name}", kept)
    for name in (n for n in os.listdir(f"{run.folder}/c") if os.path.isfile(f"{run.folder}/c/{n}")):
        shutil.copy(f"{run.folder}/c/{name}", kept)
    for folder in ("w", "s"):
        for name in os.listdir(f"{run.folder}/{folder}"):
            if name != "chronos-output" and os.path.isfile(f"{run.folder}/{folder}/{name}"):
                shutil.copy(f"{run.folder}/{folder}/{name}", f"{kept}/{'server-' if folder == 's' else ''}{name}")
    if os.environ.get("CHRONOS_DEBUG"):
        return
    for folder in ("h", "c", "w", "s"):
        shutil.rmtree(f"{run.folder}/{folder}", ignore_errors=True)


def all_scenarios(build):
    """The committed scenarios, but for those with an MCP server where the commit's model has none."""
    folder = os.path.join(HERE, "scenarios")
    paths = [os.path.join(folder, name) for name in sorted(os.listdir(folder))]
    return [p for p in paths if PINS[build["revision"]][1] or runs_at_first(p)]


def runs_at_first(path):
    """T1 to T6 and their controls are what was tried at the first commit."""
    return re.match(r"(control|t[1-6])-", os.path.basename(path)) is not None


def load_build(directory):
    """What build.sh made, checked against its own record."""
    directory = os.path.abspath(directory)
    with open(os.path.join(directory, "build.json")) as f:
        build = json.load(f)
    need(build["revision"] in PINS, f"the build is of {build['revision']}, which is no pin")
    for name in ("broker", "brokerd", "broker-sandbox-shim", "steps"):
        build[name] = os.path.join(directory, name + (".so" if name == "steps" else ""))
        need(sha256(build[name]) == build[name + "_sha256"], f"{build[name]} is not what build.sh made")
    git = lambda *a: subprocess.run(["git", "-C", HERE, *a], capture_output=True, text=True).stdout.strip()
    # The last commit that changed this directory. Later commits elsewhere run the same harness.
    build["harness_revision"] = git("log", "-1", "--format=%H", "--", ".") or "0" * 40
    build["harness_changed"] = bool(git("status", "--porcelain", "--", "."))
    return build


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("build", help="what build.sh made")
    parser.add_argument("out", help="a new directory for the results, with a short path")
    parser.add_argument("scenarios", nargs="*", help="scenario files; all committed ones if none is given")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=3)
    options = parser.parse_args()
    try:
        build = load_build(options.build)
        out = os.path.abspath(options.out)
        os.makedirs(out)
        paths = options.scenarios or all_scenarios(build)
        for p in paths:
            Scenario(p)
        jobs = [(p, f"{i + 1}-{n + 1}") for n in range(options.runs) for i, p in enumerate(paths)]
        bad = 0
        with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
            for observation in pool.map(lambda job: observe(build, job[0], out, job[1]), jobs):
                run, more = observation["runs"][0], observation["volatile"]
                failed = [k.split("-")[0] for k, v in run["properties"].items() if v == "fail"]
                print(f"{more['run_status']:12} {observation['name']}\n             {more['outcome_seen']}" + (f"\n             failed: {', '.join(failed)}" if failed else ""), flush=True)
                for trouble in more["inconclusive_because"]:
                    print(f"             {trouble}", flush=True)
                bad += more["run_status"] != "success"
    except Refused as e:
        sys.exit(f"harness.py: {e}")
    print(f"{len(jobs)} runs, {bad} inconclusive")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
