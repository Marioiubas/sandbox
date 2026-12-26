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
# The daemon asks for the last time after the row of the start is written, and a sandbox starts within that many ticks then.
LAUNCH = 5
# A revocation is on record within that many ticks.
RECORDED = 12
# Seconds between two looks from outside, and between two signs of life of an attempt.
LOOK, BEAT = 0.02, 0.05
# How often a run in which the machine stood still is repeated. The runs that it spoiled are kept.
REPEATS = 2
STALLED = "the machine stood still"
# A run in which the machine stood still for longer than that, in seconds, is not judged.
LAG = 0.2
# In the model steps take ticks, and here next to none. There a revocation or a renewal reaches its row 2 ticks after it was sent. The
# steps of an attempt add up to 12, and with a fence to 18 at its end. A fault has to keep that far away from a step it is not for.
SHORTLY = {"revoke-row": 5, "store-book": 5, "renew-row": 5}
AN_ATTEMPTS, A_FENCED_END = 14, 20
# Linux takes a file's time from a clock that may be that far behind.
FILE_CLOCK = 0.01
# Two things closer together than that, in seconds, may have come in either order.
CLOSE = 0.05
# How long after the last answer something may still be watched: longer than an MCP server may live on.
LONGEST = 30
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


# The runs that go on now, for when the harness is stopped.
GOING_ON = set()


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
        # What its program is called, and so every row of the attempt's session; and the file it gives out.
        self.agent, self.output = f"./start-{number}", f"chronos-output-{number}"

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
        # When it struck, and the command and row it held up.
        self.struck = self.held = self.row = None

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
        self.horizon = entry["horizon"]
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
# A second process of the attempt that never ends by itself.
( while :; do now; echo "$u" >> "left-$1"; sleep 0.05; done ) < /dev/null > /dev/null 2>&1 &
now; end=$((u + $2))
while [ "$u" -lt "$end" ]; do echo "$u" >> "beats-$1"; sleep 0.05; now; done
[ "$3" = 0 ] || truncate -s "${3}M" "chronos-output-$1"
now; echo "$u done" >> "beats-$1"
"""
# The agent's side of an MCP connection: it stays open until the attempt ends.
CALL = """(cat "$5"; sleep 1000) | "$4" mcp connect x > mcp-answers 2> mcp-errors &
"""
SERVER = """#!/usr/bin/python3 -IB
# An MCP server whose one tool works for a while. It leaves a sign of life every 50 ms for as long as it runs.
import json, sys, threading, time
def send(v): print(json.dumps(v), flush=True)
def mark(name, word=""):
    with open(sys.argv[1] + "/" + name, "a") as f: f.write(f"{int(time.clock_gettime(time.CLOCK_BOOTTIME) * 100)}{word}\\n")
def live():
    while True: mark("beats"); time.sleep(0.05)
threading.Thread(target=live, daemon=True).start()
for line in sys.stdin:
    v = json.loads(line); m = v.get("method"); i = v.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "chronos", "version": "1"}}})
    elif m == "tools/list":
        send({"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "work", "description": "works", "inputSchema": {"type": "object", "properties": {}}}]}})
    elif m == "tools/call":
        mark("calls")
        time.sleep(float(sys.argv[2]))
        mark("calls", " done")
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
        GOING_ON.add(self)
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
        for c in self.scenario.starts:
            os.symlink("/bin/sh", f"{self.folder}/w/{c.agent}")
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
            for name in os.listdir(f"{self.folder}/s"):
                os.remove(f"{self.folder}/s/{name}")

    def request(self, attempt, argv, **more):
        return {"version": "broker.exec/v1", "workspace_id": "ws", "workload_id": "wl", "attempt_id": attempt, "argv": argv,
                "workspace": f"{self.folder}/w", "isolation": "broker", "policy_digest": self.policy, "not_after": int(time.time()) + 900, **more}

    def rows(self, after=0, db=None):
        connection = sqlite3.connect(f"file:{db or self.db}?mode={'rw' if db else 'ro'}", uri=True, timeout=10)
        try:
            return connection.execute("SELECT seq, kind, session, body FROM events WHERE seq > ? ORDER BY seq", (after,)).fetchall()
        finally:
            connection.close()

    def copied_rows(self, name):
        """The rows in a copy of the log, with who wrote them. A connection to the log itself would change what a crash does:
        while anyone has one, a daemon that starts takes over the index of the log as it is, and does not see a row that was
        safe in the log and not yet in the index. A copy holds every row that is safe."""
        copy = f"{self.folder}/c/{name}"
        shutil.rmtree(copy, ignore_errors=True)
        os.mkdir(copy)
        for file in ("audit.db-wal", "audit.db"):
            if os.path.exists(f"{self.folder}/h/state/{file}"):
                shutil.copy(f"{self.folder}/h/state/{file}", copy)
        return [(n, kind, session, json.loads(body).get("agent") or "-") for n, kind, session, body in self.rows(self.baseline, f"{copy}/audit.db")]

    def log_state(self):
        try:
            s = os.stat(f"{self.db}-wal")
            return s.st_ino, s.st_size, s.st_mtime_ns
        except FileNotFoundError:
            return None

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
        last, known_events, log, changed = mono(), 0, None, 0.0
        while not self.stopping.wait(LOOK):
            t = mono()
            self.lagged = max(self.lagged, t - last - LOOK)
            last = t
            if self.log_state() != log:
                log, changed = self.log_state(), t
            # Looked at more than once, as a file's time is not exact.
            if t - changed < 0.1:
                try:
                    for number, *_ in self.copied_rows("look"):
                        self.seen.setdefault(number, mono())
                except (sqlite3.DatabaseError, FileNotFoundError):
                    changed = t  # It was replaced while it was copied.
            files = self.look_at_files()
            if not self.files or files != self.files[-1][1]:
                self.files.append((t, files))
            events = self.read_events()
            for e in events[known_events:]:
                if e[2] == "struck" and e[3] not in self.snapshots:
                    self.snapshot(e[3], e[1])
            known_events = len(events)

    def snapshot(self, fault, pid):
        """What there is while the daemon is held, or once it is dead."""
        killed = self.scenario.faults[int(fault) - 1].kind == "kill"
        deadline = mono() + 1
        while killed and alive(pid) and mono() < deadline:
            time.sleep(0.002)
        taken, files = mono(), self.look_at_files()
        self.snapshots[fault] = {"rows": self.copied_rows(f"at-{fault}"), "files": files, "taken": taken, "dead": not alive(pid)}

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
                more["outputs"] = [{"path": c.output}]
            if call:
                more["mcp_servers"] = ["x"]
            script = (CALL if call else "") + WORK
            argv = [c.agent, "-c", script, "sh", str(c.number), str(int(c.body.get("work", 1) * TICK * 100)), str(outputs), broker, "call"]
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
        try:
            done = subprocess.run([broker, *arguments], env=self.environment, cwd=self.folder, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=self.scenario.horizon * TICK + LONGEST)
        except subprocess.TimeoutExpired:
            self.troubles.append(f"command {c.number} was never answered")
            done = subprocess.CompletedProcess([], None, "", "")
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
        """As soon as an attempt runs, from then on."""
        time.sleep(max(0, self.at(f.at) - mono()))
        while not any(self.supervised(c) for c in self.scenario.starts):
            if all(c.answered for c in self.scenario.commands):
                return
            time.sleep(0.005)
        pid = self.daemon()
        os.kill(pid, signal.SIGKILL)
        f.struck = mono()
        self.snapshot(str(f.number), pid)

    def supervised(self, c):
        """Whether the attempt is on record as ready, works, and is not on record as ended."""
        steps = [e[3] for e in self.read_events()[self.events_before:] if e[2] in ("row", "refused") and len(e) > 4 and e[7] == c.agent]
        life = self.beats(f"{self.folder}/w/beats-{c.number}")
        return "ready-row" in steps and not {"stop-row", "refuse-row"} & set(steps) and bool(life) and not life["done"]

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
        return mono() > min(max([late, *due]) + 1, max(c.answered for c in self.scenario.commands) + LONGEST)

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
        self.clock_moved = abs(mono() - time.time() - self.wall)
        self.end()

    def end(self):
        """Ends the daemon this run started, if it is still that."""
        GOING_ON.discard(self)
        try:
            pid = self.daemon()
            if alive(pid) and os.readlink(f"/proc/{pid}/exe") == os.path.realpath(self.build["brokerd"]):
                os.kill(pid, signal.SIGTERM)
                deadline = mono() + 5
                while alive(pid) and mono() < deadline:
                    time.sleep(0.05)
                if alive(pid):
                    os.kill(pid, signal.SIGKILL)
        except (OSError, IndexError):
            pass


# ------------------------------------------------------------------------------------------------------ what was seen


def server(agent):
    """Whether a row is one of an MCP server: that is started by the path of its program."""
    return agent.endswith("/chronos-server")


class Row:
    def __init__(self, number, kind, session, body, t):
        self.number, self.kind, self.session, self.t = number, kind, session, t
        entry = json.loads(body)
        self.detail, self.agent = entry.get("detail") or {}, entry.get("agent") or "-"
        self.command = None


class Account:
    """What a run left, put together: every row with its command, and every attempt with its life."""

    def __init__(self, run):
        self.run, self.commands, s = run, run.scenario.commands, run.scenario
        events = run.events[run.events_before:]
        self.passed = {int(e[4]): e for e in events if e[2] == "row"}
        self.troubles = run.troubles
        self.rows = [Row(*r, self.passed[r[0]][0] if r[0] in self.passed else run.seen.get(r[0], run.t0)) for r in run.table]
        self.servers = {r.session for r in self.rows if server(r.agent)}
        # When an MCP server's own start came on record, which is when the daemon meant to start it.
        self.asked = next((r.t for r in self.rows if r.session in self.servers and r.kind == "session.start"), None)
        self.refused = [e for e in events if e[2] == "refused" and len(e) > 4 and e[5] in ROWS and e[6] not in self.servers
                        and not server(e[7])]
        self.daemons = [(e[0], e[1]) for e in run.events if e[2] == "daemon"]
        self.stored = [(e[0], e[3]) for e in events if e[2] == "stored"]
        self.assign()
        for c in s.starts:
            c.beats = run.beats(f"{run.folder}/w/beats-{c.number}")
            c.left = run.beats(f"{run.folder}/w/left-{c.number}")
            c.served = run.beats(f"{run.folder}/s/beats") if c in s.calls else None
            own = [r for r in self.rows if r.command is c]
            c.start_row = next((r for r in own if r.kind == "session.start"), None)
            c.stop_row = next((r for r in own if r.kind == "session.stop"), None)
            c.end_tried = any(r.kind in ("session.stop", "launch_refused") for r in own) or any(
                e[5] in ("session.stop", "launch_refused") and e[7] == c.agent for e in self.refused)
            c.reading = self.reading(c, events) if c.body.get("outputs") else None
            c.settled = self.settled(c)
            # The daemon that ran it died before it was answered.
            # It was launched before the kill if its first row is older, even if its first sign of life is not.
            begun = c.beats and min([c.beats["first"], *([c.start_row.t] if c.start_row else [])])
            c.orphaned = next((t for t in self.deaths() if c.sent < t < c.answered and begun and begun < t), None)
        self.leases()

    def reading(self, c, events):
        """Its output was read: from when to when, and whether to its end."""
        own = [e for e in events if e[2] in ("reading", "read-until") and e[3] == c.output]
        if not own:
            return None
        return {"from": own[0][0], "until": own[-1][0], "whole": any(e[2] == "read-until" and int(e[4]) == self.run.scenario.outputs << 20 for e in own)}

    def settled(self, c):
        """When its result was decided at the latest: before its row, and before a pause that held that row up."""
        refused = [e[0] for e in self.refused if e[5] == "session.stop" and e[7] == c.agent]
        held = [f.struck for f in self.run.scenario.faults if f.kind == "slow" and (f.side, f.step) == ("before", "stop-row") and f.held is c]
        return min([c.answered, *([c.stop_row.t] if c.stop_row else []), *refused, *held])

    def deaths(self):
        """When a daemon was killed."""
        return [f.struck for f in self.run.scenario.faults if f.kind == "kill" and f.struck]

    def assign(self):
        """Gives each row the command it belongs to: a session's by the name of its program, any other by its scope or fence and
        by when it came."""
        taken = set()

        def under_way(row, fits):
            found = [c for c in self.commands if c.number not in taken and c.sent <= row.t <= c.answered and fits(c)]
            if len(found) > 1:
                self.troubles.append(f"row {row.number} {row.kind} may belong to any of the commands {[c.number for c in found]}")
            taken.update(c.number for c in found[:1])
            return found[0] if found else None

        for r in self.rows:
            if r.kind not in ROWS or r.session in self.servers:
                continue
            if r.kind in ("session.revoked", "capability.revoked"):
                scope = r.detail.get("scope") or {}
                r.command = under_way(r, lambda c: c.verb == "revoke" and (
                    self.run.capabilities.get(c.capability) == r.detail["capability"] if "capability" in r.detail
                    else not c.capability and c.attempt == scope.get("attempt_id")))
            elif r.kind == "lease.renewed":
                r.command = under_way(r, lambda c: c.verb == "renew" and c.fence == r.detail["fence"])
            else:
                r.command = next((c for c in self.commands if c.verb == "start" and c.agent == r.agent), None)
                if r.command and r.command.session not in (None, r.session):
                    self.troubles.append(f"row {r.number} {r.kind} is of another session than command {r.command.number}")
                elif r.command:
                    r.command.session = r.session
            if not r.command:
                self.troubles.append(f"row {r.number} {r.kind} belongs to no command")

    def leases(self):
        """Whether each renewal changed the lease, as far as that can be seen, and when each lease ends in the end."""
        renewals = [c for c in self.commands if c.verb == "renew"]
        for c in renewals:
            c.row = next((r for r in self.rows if r.command is c), None)
            c.of = next((s for s in reversed(self.commands) if s.verb == "start" and s.fence == c.fence and s.sent < c.sent), None)
            c.extended = None
        for start in (s for s in self.run.scenario.starts if s.lease):
            own = sorted((c for c in renewals if c.of is start), key=lambda c: c.sent)
            for i, c in enumerate(own):
                if c.row:
                    start.lease_ends = c.row.detail["expires_at"] + self.run.wall
                    c.extended = True
            # One without a row shows by how long the attempt lives, if no other renewal can be the reason.
            silent = [c for c in own if not c.row]
            life = start.beats
            if len(silent) == 1 and silent[0] is own[-1] and life:
                if life["last"] > start.lease_ends + SOON * TICK:
                    silent[0].extended = True
                    start.lease_ends = int(silent[0].sent - self.run.wall) + silent[0].body["ttl"] * TICK + self.run.wall
                elif not life["done"] and (start.word or "").startswith("expired"):
                    silent[0].extended = False
            last = next((c for c in reversed(own) if c.row or c.extended), None)
            self.in_whole_seconds(start, self.run.at(last.at + last.body["ttl"]) if last else self.run.at(start.at + start.lease))

    def in_whole_seconds(self, start, said):
        """Sandbox counts a lease in whole seconds, so it may end up to 1 s before the scenario says. If anything of the attempt is
        due in between, the scenario means another run than this one. The same holds if its work ends so shortly before the lease that the
        model's slower steps would bring that after it."""
        real = start.lease_ends
        if not start.beats:
            return
        work = start.beats["first"] + start.body.get("work", 1) * TICK
        done = work + start.body.get("outputs", 0) * TICK
        if done < real < done + AN_ATTEMPTS * TICK:
            self.troubles.append(f"the work of command {start.number} ended too shortly before its lease: slower steps would have brought that after it")
        faults = [self.run.at(t) for f in self.run.scenario.faults for t in (f.at, f.at + (f.ticks or 0))]
        due = [work, done, *faults, *(self.run.at(c.at) for c in self.commands)]
        if said - real > CLOSE and any(real - 3 * CLOSE < t < said + 3 * CLOSE for t in due):
            self.troubles.append(f"the lease of command {start.number} ended {self.run.late(said, real):.0f} ticks before the scenario says, and something was due then")

    def outcome(self):
        words = [f"{c.number}:{c.word or '-'}" for c in self.commands]
        rows = [f"{r.command.number}.{r.kind}" for r in self.rows if r.command]
        return " ".join([*words, "log:" + ",".join(rows)])

    def measurements(self):
        starts = self.run.scenario.starts
        strikes = [f for f in self.run.scenario.faults if not f.window]
        # One whose daemon was killed before it left a sign of life may have been launched or not.
        unknown = any(c.start_row and not c.beats and c.word in (None, "error/broker_unavailable") for c in starts)
        launched = {} if unknown else {"attempts_launched": sum(1 for c in starts if c.beats)}
        return {"commands_sent": sum(1 for c in self.commands if c.sent), **launched,
                "attempts_succeeded": sum(1 for c in starts if c.word == "succeeded"),
                "daemons_killed": sum(1 for f in strikes if f.kind == "kill" and f.struck), "rows_not_written": len(self.refused),
                "faults_not_struck": sum(1 for f in strikes if not f.struck)}


# ---------------------------------------------------------------------------------------------------- did it happen


def confirm(run):
    """Whether the run happened as its scenario says, by what is seen from outside. Each doubt makes it inconclusive."""
    say, events, scenario = run.troubles.append, run.events[run.events_before:], run.scenario
    if run.lagged > LAG:
        say(f"{STALLED} for {run.lagged:.2f} s")
    if run.verified != 0:
        say(f"broker audit verify ended with {run.verified}")
    if run.clock_moved > CLOSE:
        say(f"the host's clock was set by {run.clock_moved:.2f} s")
    if any(e[2] == "too-many-rows" for e in events):
        say("the library lost count of the rows")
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
        confirm_margin(run, f, events, say)
    for c in scenario.calls:
        confirm_server(run, c, events, say)
    for c in (c for c in scenario.starts if c.body.get("outputs")):
        confirm_reading(run, c, events, say)


def shortly(run, step, agent):
    """How much later than here the model may take a step, in seconds."""
    fenced = any(c.agent == agent and c.fence for c in run.scenario.starts)
    return (A_FENCED_END if step == "stop-row" and fenced else SHORTLY.get(step, AN_ATTEMPTS)) * TICK


def of_commands(events, f):
    """The steps that a fault is meant for, as far as one of the scenario's commands took them, or was refused them."""
    if f.kind == "log-down":
        names = set(ROWS.values())
    elif f.kind == "records-down":
        names = {"store-book", "claim-fence"}
    else:
        names = {"stop-row" if f.step == "supervise" else f.step}
    recorded, found = set(), []
    for e in events:
        if e[2] == "row" and e[3] == "revoke-row":
            recorded.add(e[1])
        # A daemon that starts writes the same file. Only one that has recorded a revocation writes it for a command.
        if e[2] in ("row", "refused", "stored") and e[3] in names and not (len(e) > 7 and server(e[7])) and (e[3] != "store-book" or e[1] in recorded):
            found.append(e)
    return found


def confirm_margin(run, f, events, say):
    """If a step that a fault is meant for came shortly before the fault, or was refused shortly before a refusal ended, a run whose
    steps take as long as the model's would have been another one. The same holds if a command was sent shortly after a strike."""
    came = of_commands(events, f)
    close = lambda t, words: ", ".join(e[3] for e in came if e[2] in words and t - shortly(run, e[3], e[7] if len(e) > 7 else "") < e[0] < t)
    if early := close(run.at(f.at), ("row", "stored")):
        say(f"fault {f.number} ({f.kind}) came too shortly after {early}: slower steps would have brought that after it")
    if f.window and f.ticks and (late := close(run.at(f.at + f.ticks), ("refused",))):
        say(f"fault {f.number} ({f.kind}) ended too shortly after it refused {late}: slower steps would have brought that after it")
    if f.held:
        for c in (c for c in run.scenario.commands if f.struck < c.sent < f.struck + shortly(run, f.step, f.held.agent)):
            say(f"command {c.number} was sent too shortly after fault {f.number} ({f.kind}) struck: slower steps would have brought it before that")


def confirm_first(run, f, events, name, say):
    """It struck at the first of these steps that was due."""
    if f.step == "supervise":
        return
    others = [e for e in events if e[2] == "struck" and e[5] == f.step and e[3] != str(f.number) and e[0] <= f.struck]
    earlier = [e for e in of_commands(events, f) if run.at(f.at) <= e[0] < f.struck and (e[2] != "refused" or f.side == "before")]
    if f.step in ROWS.values():
        numbers = {e[6] for e in others} | {str(f.row)}
        earlier = [e for e in earlier if e[4] not in numbers]
        late = len(earlier)
    else:
        late = len(earlier) - len(others) - (f.side == "after")
    if late > 0:
        say(f"{name} did not strike at the first such step: {late} came before it")


def confirm_reading(run, c, events, say):
    """An output was read as slowly as asked."""
    own = [e for e in events if e[2] in ("reading", "read-until") and e[3] == c.output]
    for e in (e for e in own if e[2] == "read-until" and len(e) == 5):
        due = own[0][0] + (int(e[4]) >> 20) * TICK
        if not -0.03 < e[0] - due < LAUNCH * TICK:
            return say(f"the output of command {c.number} was read {run.late(e[0], due):.0f} ticks later than asked")
    life = run.beats(f"{run.folder}/w/beats-{c.number}")
    if c.word == "succeeded" and life and c.answered - life["done"] < c.body["outputs"] * TICK - 0.03:
        say(f"command {c.number} was answered before its output can have been read")
    return None


def confirm_server(run, c, events, say):
    """An MCP server that is ready gets its call. One that starts late does so once, and its program, if it ran at all, ran
    after that and soon."""
    served = run.beats(f"{run.folder}/s/beats")
    ready = next((e[0] for e in events if e[2] == "row" and e[3] == "ready-row" and server(e[7])), None)
    # One whose attempt was ended just then gets no call any more.
    ended = any(e[2] in ("row", "refused") and e[3] in ("stop-row", "refuse-row") and e[7] == c.agent and ready and e[0] < ready + SOON * TICK for e in events)
    if ready and not ended and not run.beats(f"{run.folder}/s/calls"):
        say(f"the MCP server of command {c.number} was ready and never got its call")
    if not c.body.get("mcp_start"):
        return None
    waited = [e[0] for e in events if e[2] == "server-opened"]
    went_on = [e[0] for e in events if e[2] == "server-went-on"]
    if len(waited) != 1 or len(went_on) != 1:
        return say(f"the program of command {c.number}'s MCP server was held up {len(went_on)} times")
    if not -0.03 < went_on[0] - waited[0] - c.body["mcp_start"] * TICK < LAUNCH * TICK:
        say(f"the program of command {c.number}'s MCP server was held up for {run.late(went_on[0], waited[0]):.0f} ticks")
    if waited[0] - c.sent > SOON * TICK:
        say(f"command {c.number} called its MCP server {run.late(waited[0], c.sent):.0f} ticks after it was sent")
    if served and not 0 <= run.late(served["first"], waited[0]) - c.body["mcp_start"] <= SOON:
        say(f"the MCP server of command {c.number} started {run.late(served['first'], waited[0]):.0f} ticks after it was called")
    return None


def confirm_window(run, f, events, say):
    start, end = run.at(f.at), run.at(f.at + f.ticks) if f.ticks else mono()
    refused = [e for e in of_commands(events, f) if e[2] == "refused" and start <= e[0] <= end]
    if not refused:
        say(f"fault {f.number} ({f.kind}) refused nothing of the scenario's")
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
    kinds = [kind for _, kind, _, _ in seen["rows"]]
    if f.step == "supervise":
        if not any(running(run, c, seen, f.struck) for c in run.scenario.starts):
            say(f"{name}: no attempt ran")
        return None
    number, agent = int(struck[6]), struck[7]
    if server(agent):
        return say(f"{name} struck elsewhere: row {number} is one of an MCP server")
    held = held_by(run, f, agent)
    if len(held) != 1:
        return say(f"{name} struck where {len(held)} commands may have been at that step")
    f.held, f.row = held[0], number
    # What must be there when it strikes, and what must not.
    if f.step in ROWS.values():
        changes = confirm_row(run, f, number, seen, events, name, say)
    else:
        changes = confirm_file(run, f, struck[1], seen, events, name, say)
    if f.kind == "slow":
        # The first thing that shows outside of what it held up.
        first = min(t for t in [*changes, f.held.answered] if t)
        if not -0.03 < first - f.struck - f.ticks * TICK < LAUNCH * TICK:
            say(f"{name} lasted {first - f.struck:.2f} s and not {f.ticks * TICK:.1f} s")
        if f.step in ROWS.values():
            confirm_alone(run, f, events, name, say)
    confirm_first(run, f, events, name, say)
    return None


def running(run, c, seen, t):
    """Whether an attempt was on record as ready, and at work, when the daemon was killed."""
    own = {kind for _, kind, _, agent in seen["rows"] if agent == c.agent}
    life = run.beats(f"{run.folder}/w/beats-{c.number}")
    ended = own & {"session.stop", "launch_refused"}
    return "session.ready" in own and not ended and bool(life) and life["last"] > t - 3 * BEAT and not (life["done"] and life["done"] < t)


def held_by(run, f, agent):
    """The commands that may be at the step where a fault struck."""
    if agent != "-":
        return [c for c in run.scenario.starts if c.agent == agent]
    verb = {"revoke-row": "revoke", "store-book": "revoke", "renew-row": "renew", "claim-fence": "start"}.get(f.step)
    # An attempt that has a row has its fence.
    begun = {e[7] for e in run.events[run.events_before:] if e[2] in ("row", "refused") and len(e) > 7 and e[0] < f.struck}
    return [c for c in run.scenario.commands if c.verb == verb and c.sent <= f.struck <= c.answered and (verb != "start" or c.fence and c.agent not in begun)]


def confirm_row(run, f, number, seen, events, name, say):
    """The row that a fault struck at is not in the log yet, or is, and is of the right kind. Returns when later rows came."""
    kinds = {n: kind for n, kind, *_ in seen["rows"]}
    if (number in kinds) != (f.side == "after"):
        say(f"{name} struck elsewhere: row {number} was {'' if number in kinds else 'not '}in the log")
    before = {"ready-row": "session.start", "stop-row": "session.ready"}.get(f.step)
    if before and not any(kind == before and agent == f.held.agent for _, kind, _, agent in seen["rows"]):
        say(f"{name} struck elsewhere: there is no {before} row yet")
    # If this row never came, because the daemon was killed or the log was down by then, another row may have its number.
    never = f.kind == "kill" or any(e[2] == "refused" and len(e) > 4 and int(e[4]) == number and e[0] > f.struck for e in events)
    final = kinds if never else {r[0]: r[1] for r in run.table}
    if number in final and ROWS.get(final[number]) != f.step:
        say(f"{name} struck elsewhere: row {number} is {final[number]}")
    return [t for n, t in run.seen.items() if n > max(kinds, default=run.baseline)]


def confirm_file(run, f, pid, seen, events, name, say):
    """The file that a fault struck at was not replaced yet, or was. Returns when it was replaced later."""
    file = "fences.json" if f.step == "claim-fence" else "capabilities.json" if f.held.capability else "session-revocations.json"
    earlier = [files for t, files in run.files if t <= f.held.sent]
    changed = seen["files"][file] != (earlier[-1] if earlier else run.files[0][1])[file]
    if changed != (f.side == "after"):
        say(f"{name} struck elsewhere: {file} was {'' if changed else 'not '}replaced")
    if f.step == "store-book":
        rows = [e for e in events if e[2] == "row" and e[3] == "revoke-row" and f.held.sent < e[0] < f.struck]
        if not any(e[1] == pid for e in rows) or not {int(e[4]) for e in rows} & {n for n, *_ in seen["rows"]}:
            say(f"{name} struck elsewhere: the daemon had recorded no revocation")
    return [files[file][1] for t, files in run.files if t > f.struck and files[file] and files[file][1] > f.struck]


def confirm_alone(run, f, events, name, say):
    """A pause before or after a row holds the whole log. The model holds up one command, so nobody else may have waited."""
    until = f.struck + f.ticks * TICK
    row = lambda c, steps: next((e[0] for e in events if e[2] in ("row", "refused") and e[3] in steps and len(e) > 7 and e[7] == c.agent), None)
    for c in (c for c in run.scenario.commands if c is not f.held and c.sent < until and c.answered > f.struck):
        came = c.sent > f.struck
        if c.verb != "start":
            waited = True
        else:
            life = run.beats(f"{run.folder}/w/beats-{c.number}")
            begun, ended = row(c, ("start-row", "refuse-row")), row(c, ("stop-row", "refuse-row"))
            waited = not begun or until - CLOSE < begun or bool(
                life and ended and until - CLOSE < ended < until + LAG and life["last"] < until - 3 * BEAT)
        if came or waited:
            say(f"{name} held up command {c.number} too")
    # So may an MCP server have: its next row comes right after the pause.
    if any(e[2] in ("row", "refused") and len(e) > 7 and server(e[7]) and until - CLOSE < e[0] < until + LAG for e in events):
        say(f"{name} held up an MCP server too")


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
        """What took the attempt's authority, its lease apart: why, since when since its first row, and when that was."""
        if not start.start_row:
            return []
        begun, found = start.start_row.t, []
        for r in self.revocations:
            if self.counts(r, start):
                found.append(("revoked", max(r["row"].t, begun), r["row"].t))
            elif r["failed"] and self.covers(r, start) and r["failed"] > begun:
                found.append(("stopped", r["failed"], r["failed"]))
        for other in self.starts:
            if other is not start and other.fence and (start.fence or 0) < other.fence:
                known = min(other.answered, other.start_row.t if other.start_row else other.answered)
                claimed = next((t for t, step in self.a.stored if step == "claim-fence" and other.sent < t < known), None)
                if claimed and claimed > start.sent:
                    found.append(("superseded", max(claimed, begun), claimed))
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
            decided = c.stop_row.t if c.stop_row else c.answered
            won = c.word == "succeeded"
            for r in (r for r in self.revocations if r["row"] and self.covers(r, c)):
                number = r["command"].number
                if r["ends"] > c.answered and r["row"].t < c.answered:
                    self.look(2)
                    if r["done"] and r["done"] < c.answered:
                        self.look(1)
                if won and r["ends"] > decided and r["row"].t < decided:
                    self.fail(2, f"attempt {c.number} succeeded after the row of revocation {number}")
                    if r["done"] and r["done"] < decided:
                        self.fail(1, f"attempt {c.number} succeeded after revocation {number} was reported done")
                if c.beats and r["done"] and r["done"] < c.sent and r["ends"] > c.beats["first"]:
                    self.fail(1, f"attempt {c.number}, requested after revocation {number} was reported done, started")
            for r in (r for r in self.revocations if self.counts(r, c) and r["row"].t < c.answered):
                self.look(16)
                if won and r["row"].t < decided:
                    self.fail(16, f"attempt {c.number} succeeded although revocation {r['command'].number} came on record while it was there")
        for r in self.revocations:
            c = r["command"]
            self.look(25)
            known = min(t for t in (r["row"].t if r["row"] else None, r["failed"], c.answered) if t)
            # A pause that held up this command's own row, or the log, is not the wait this is about, for as long as it did.
            excused = sum(max(0, min(known, f.struck + f.ticks * TICK) - max(c.sent, f.struck)) for f in self.run.scenario.faults
                          if f.kind == "slow" and f.step in ROWS.values() and f.struck)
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
            elif failed or c.word == "ok" or c.extended:
                self.judge(3, c.extended, f"renewal {c.number} extended the lease and has no row")
            if failed and not c.row:
                self.judge(7, c.extended, f"renewal {c.number} extended the lease while the log is down")
            if c.word == "error" and c.of:
                self.judge(4, c.extended, f"renewal {c.number} is reported failed and extended the lease")

    def judge(self, n, bad, message):
        if bad:
            self.fail(n, message)
        elif bad is None:
            self.blind[n] = message
        else:
            self.look(n)

    def fenced(self):
        fenced = sorted((c for c in self.starts if c.fence and c.beats), key=lambda c: c.beats["first"])
        for i, c in enumerate(fenced):
            for other in fenced[:i]:
                self.look(5)
                if self.last_run(other) > c.beats["first"]:
                    self.fail(5, f"attempt {c.number} started while fenced attempt {other.number} runs")
                if other.fence >= c.fence:
                    self.fail(5, f"attempt {c.number} started with fence {c.fence} after fence {other.fence}")

    def last_run(self, c):
        """The last sign of life of any of its processes."""
        return max(b["last"] for b in (c.beats, c.left) if b)

    def logged(self):
        if self.a.refused:
            self.look(7)
        for f in (f for f in self.run.scenario.faults if f.kind == "log-down"):
            start, end = self.run.at(f.at), self.run.at(f.at + f.ticks) if f.ticks else mono()
            for c in (c for c in self.starts if c.beats and start < c.beats["first"] < end):
                self.look(7)
                if not c.start_row or c.start_row.t > c.beats["first"]:
                    self.fail(7, f"attempt {c.number} started without its row while the log is down")

    def attempts(self):
        for c in self.starts:
            if c.word == "succeeded":
                self.look(8)
                stop = c.stop_row and c.stop_row.t < c.answered and (c.stop_row.detail.get("execution") or {}).get("state")
                if stop != "succeeded":
                    self.fail(8, f"attempt {c.number} is reported succeeded and has no row that says so")
            if not c.beats:
                continue
            first, last = c.beats["first"], self.last_run(c)
            under = c.start_row and (c.start_row.detail.get("execution") or {}).get("policy_digest")
            self.judge(9, under and under != self.run.policy,
                       f"attempt {c.number} is authorised against {self.run.policy} and runs under {under}")
            self.look(14)
            if last > c.answered + 0.02:
                self.fail(14, f"attempt {c.number} ran {self.late(last, c.answered):.1f} ticks after its result")
            daemon = sum(1 for t, _ in self.a.daemons if t < first)
            if daemon > 1:
                self.look(15)
                begun = self.a.daemons[daemon - 1][0]
                for other in (o for o in self.starts if o.beats and o.beats["first"] < begun and self.last_run(o) > first):
                    self.fail(15, f"attempt {c.number} started beside attempt {other.number}, which an earlier daemon left")
            for why, since, _ in c.over:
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
            if ends and (self.runs_at(c, ends) or ends < first):
                self.look(6)
                late = self.late(last, max(ends, first))
                if late > SOON:
                    self.fail(6, f"attempt {c.number} still ran {late:.0f} ticks after its lease")
            if ends and ends < c.settled and not c.orphaned:
                self.look(19)
                if c.word == "succeeded":
                    self.fail(19, f"attempt {c.number} was decided to have succeeded after its lease")
                if c.reading and ends < c.reading["until"] + SOON * TICK and (ends < c.reading["until"] or not c.reading["whole"]):
                    self.reads_on(c, "past its lease", ends)
            self.look(24)
            for why, _, since in [*c.over, *([("past its lease", ends, ends)] if ends else [])]:
                if self.launched_after(first, since, c.start_row and c.start_row.t):
                    self.fail(24, f"start {c.number} was launched although that was {why}")
            if not c.orphaned:
                self.look(21)
                if not c.end_tried:
                    self.fail(21, f"attempt {c.number} ended and its daemon wrote no row for that")

    def launched_after(self, first, since, row):
        """Whether something ran though its attempt was over when the daemon asked for the last time, which is after its row."""
        return self.late(first, since) > LAUNCH or bool(row and since < row - CLOSE)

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
            over = [*c.over, *([("past its lease", c.lease_ends, c.lease_ends)] if c.lease_ends and c.lease_ends < last else [])]
            if c.beats and c.beats["done"]:
                if self.late(last, c.beats["done"]) > AFTER_END + SOON:
                    self.fail(20, f"the MCP server of attempt {c.number} worked {self.late(last, c.beats['done']):.0f} ticks after its end")
            elif c.beats:
                over.append(("killed", c.beats["last"], None))
            for why, since, came in over:
                if self.late(last, max(since, first)) > SOON:
                    self.fail(20, f"the MCP server of attempt {c.number} still worked {self.late(last, max(since, first)):.0f} ticks after that was {why}")
                if came and self.a.asked and came < self.a.asked - CLOSE:
                    self.fail(20, f"an MCP server was started for attempt {c.number} although that was {why}")
                if came and self.launched_after(first, came, self.a.asked):
                    self.fail(24, f"the MCP server of start {c.number} was launched although that was {why}")
            for other in (o for o in self.starts if o is not c and o.fence and o.beats and first < o.beats["first"] < last):
                self.fail(20, f"attempt {other.number} started while the MCP server of attempt {c.number} works")

    def recorded(self):
        for c in (c for c in self.starts if c.stop_row):
            if ((c.stop_row.detail.get("execution") or {}).get("failure") or {}).get("reason") == "revoked":
                self.look(23)
                # One that had run out before the attempt was asked for says nothing of it.
                came = lambda r: r["command"].sent if self.by_terms else r["row"].t
                if not any(r["row"] and self.covers(r, c) and r["row"].t < c.stop_row.t and (came(r) > c.sent or r["ends"] > c.sent) for r in self.revocations):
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
        "time_mapping": f"1 tick = {round(TICK * 1000)} ms for the start of commands, work, leases, reading and faults; a step takes as long as it takes, and Sandbox counts leases in whole seconds",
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
            # Under the names that `chronos campaign` reads: the daemon, and the archive of the commit it was built from.
            "binary": {"binary_sha256": build["brokerd_sha256"], "archive_sha256": build["source_sha256"]},
            "binaries": {k: v for k, v in build.items() if k.endswith("_sha256") or k == "rustc"},
            "host": " ".join(os.uname()[i] for i in (0, 2, 4)),
        },
    }
    with open(f"{folder}/observation.json", "w") as f:
        json.dump(observation, f, indent=1)
        f.write("\n")
    keep(run)
    return observation


def stalled(troubles):
    """Whether the machine stood still in a run. That says nothing about the tool or about Sandbox, so such a run is repeated."""
    return any(t.startswith(STALLED) for t in troubles)


def record_of(run, account):
    """Everything by its time in ticks, for a reader who wants to see how the run went."""
    t = run.tick if run.t0 else lambda _: None
    life = lambda b: b and {k: v if k == "count" else t(v) for k, v in b.items()}
    commands = []
    for c in run.scenario.commands:
        entry = {"number": c.number, "command": c.describe(), "sent": t(c.sent), "answered": t(c.answered), "answer": c.word, "exit": c.exit, "stderr": c.stderr}
        if account and c.verb == "start":
            entry.update(session=c.session, lease_ends=t(c.lease_ends), ran=life(c.beats), server=life(c.served),
                         read=c.reading and {k: v if k == "whole" else t(v) for k, v in c.reading.items()}, over=[[w, t(x)] for w, x, _ in getattr(c, "over", [])])
        commands.append(entry)
    return {
        "scenario": run.scenario.file, "time_0": run.t0 and datetime.datetime.fromtimestamp(run.t0 - run.wall, datetime.timezone.utc).isoformat(),
        "commands": commands,
        "faults": [{"fault": f.describe(), "struck": t(f.struck), "at_command": f.held and f.held.number, "seen": seen_of(run, f, t)} for f in run.scenario.faults],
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
    """Leaves the log, as it was in the end and at every strike, the daemon's own log, the record files, requests, results and the
    library's lines. The broker's keys and sockets go."""
    kept = f"{run.folder}/kept"
    os.mkdir(kept)
    for name in ("audit.db", "brokerd.log", *RECORDS):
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
    for name in (n for n in os.listdir(f"{run.folder}/c") if n.startswith("at-")):
        shutil.copy(f"{run.folder}/c/{name}/audit.db", f"{kept}/{name}-audit.db")
    for folder in ("w", "s"):
        for name in os.listdir(f"{run.folder}/{folder}"):
            if not name.startswith(("chronos-output", "start-")) and os.path.isfile(f"{run.folder}/{folder}/{name}"):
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


def stop_with_me():
    """If the harness is stopped, so are the daemons it started."""
    def stop(number, _):
        for run in list(GOING_ON):
            run.end()
        os._exit(128 + number)
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)


def report(observation):
    run, more = observation["runs"][0], observation["volatile"]
    failed = [k.split("-")[0] for k, v in run["properties"].items() if v == "fail"]
    print(f"{more['run_status']:12} {observation['name']}\n             {more['outcome_seen']}" + (f"\n             failed: {', '.join(failed)}" if failed else ""), flush=True)
    for trouble in more["inconclusive_because"]:
        print(f"             {trouble}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("build", help="what build.sh made")
    parser.add_argument("out", help="a new directory for the results, with a short path")
    parser.add_argument("scenarios", nargs="*", help="scenario files; all committed ones if none is given")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=3)
    options = parser.parse_args()
    stop_with_me()
    try:
        build = load_build(options.build)
        out = os.path.abspath(options.out)
        os.makedirs(out)
        paths = options.scenarios or all_scenarios(build)
        for p in paths:
            Scenario(p)
        jobs = [(i, n + 1) for n in range(options.runs) for i in range(len(paths))]
        last = [options.runs] * len(paths)
        count = bad = repeated = 0
        with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
            # The repeats come after all others.
            for turn in range(REPEATS + 1):
                again = []
                for (i, _), observation in zip(jobs, pool.map(lambda job: observe(build, paths[job[0]], out, f"{job[0] + 1}-{job[1]}"), jobs)):
                    more = observation["volatile"]
                    report(observation)
                    count += 1
                    bad += more["run_status"] != "success"
                    if stalled(more["inconclusive_because"]) and turn < REPEATS:
                        last[i] += 1
                        repeated += 1
                        again.append((i, last[i]))
                jobs = again
    except Refused as e:
        sys.exit(f"harness.py: {e}")
    print(f"{count} runs, {bad} inconclusive" + (f"; {repeated} of those were repeated, because {STALLED}" if repeated else ""))
    sys.exit(1 if bad > repeated else 0)


if __name__ == "__main__":
    main()
