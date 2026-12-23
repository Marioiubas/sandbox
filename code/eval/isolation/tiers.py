#!/usr/bin/env python3
"""Compare isolation tiers through one contract, broker.exec/v1 (ADR-074).

    tiers.py OUT_DIR TIER=RUNNER...

RUNNER is a directory holding `broker` and `brokerd` (a default build gives
`broker`, a `prototype-gvisor` build gives `container`), or, for `microvm`,
the `microvm_prototype` program (with FC_BIN, FC_KERNEL, FC_ROOTFS and
FC_INITRD set). Every tier gets the same requests, end to end: checks,
launch, run, output digests, result.

Writes OUT_DIR/tiers.json and OUT_DIR/tiers.md. Measured on one machine at
one time; not requirements, and not evidence of resistance to an attacker.
"""

import json
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
STARTS = int(os.environ.get("STARTS", "20"))
RUNS = int(os.environ.get("RUNS", "3"))
POLICY = "version = 1\n"
SCHEDULER = {"workspace_id": "bench", "attempt_id": "a"}

# Printed by a workload as `T name milliseconds`: timed inside the tier, so
# startup is not in it. dash, coreutils and python3 only.
TIMED = r"""
import os, subprocess, sys, time
def t(name, f):
    s = time.perf_counter(); f(); print("T", name, round((time.perf_counter() - s) * 1000, 2), flush=True)
def small():
    os.mkdir("small")
    for i in range(2000):
        with open(f"small/{i}", "wb") as f: f.write(b"x" * 1024)
    for i in range(2000):
        with open(f"small/{i}", "rb") as f: f.read()
        os.stat(f"small/{i}")
    for i in range(2000): os.unlink(f"small/{i}")
    os.rmdir("small")
def write():
    b = os.urandom(1 << 20)
    with open("big", "wb", 0) as f:
        for _ in range(256): f.write(b)
        os.fsync(f.fileno())
def read():
    with open("big", "rb", 0) as f:
        while f.read(1 << 20): pass
def syscalls():
    for _ in range(100000): os.getppid()
def spawn():
    for _ in range(100): subprocess.run(["/bin/true"])
def cpu():
    import hashlib
    b = bytes(1 << 20); h = hashlib.sha256()
    for _ in range(512): h.update(b)
for name, f in (("cpu_sha256_512m", cpu), ("getppid_100k", syscalls), ("spawn_100", spawn), ("files_2000", small), ("write_256m_fsync", write), ("read_256m", read)):
    t(name, f)
os.unlink("big")
"""

MIB = 1 << 20


class Tier:
    def __init__(self, name, runner, out):
        self.name, self.runner, self.out = name, Path(runner).resolve(), out / name
        shutil.rmtree(self.out, ignore_errors=True)
        (self.out / "home" / "config").mkdir(parents=True)
        self.policy = self.out / "home" / "config" / "broker.toml"
        self.policy.write_text(POLICY)
        self.home = tempfile.mkdtemp(prefix=f"bk.{name[:3]}.", dir="/tmp")
        os.makedirs(f"{self.home}/config")
        Path(f"{self.home}/config/broker.toml").write_text(POLICY)
        self.env = {**os.environ, "BROKER_HOME": self.home, "MICROVM_TIMINGS": str(self.out / "microvm.jsonl")}
        self.n = 0
        self.ws = tempfile.mkdtemp(prefix="ws.", dir="/tmp")
        import hashlib
        self.digest = "sha256:" + hashlib.sha256(POLICY.encode()).hexdigest()

    def request(self, argv, **over):
        self.n += 1
        return {
            "version": "broker.exec/v1", **SCHEDULER, "workload_id": f"w{self.n}", "argv": argv,
            "workspace": os.path.realpath(self.ws), "isolation": self.name, "policy_digest": self.digest,
            "not_after": int(time.time()) + 600, "limits": {"wall_secs": 120}, **over,
        }

    def start(self, req, extra=()):
        rq, rs = self.out / f"{self.n}.req.json", self.out / f"{self.n}.res.json"
        rq.write_text(json.dumps(req))
        if self.name == "microvm":
            cmd = [str(self.runner), "--policy", str(self.policy)]
        else:
            cmd = [str(self.runner / "broker"), "exec"]
        cmd += ["--request", str(rq), "--result", str(rs), *extra]
        p = subprocess.Popen(cmd, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return p, rs

    def run(self, argv, extra=(), **over):
        t = time.perf_counter()
        p, rs = self.start(self.request(argv, **over), extra)
        out, err = p.communicate(timeout=200)
        ms = (time.perf_counter() - t) * 1000
        r = json.loads(rs.read_text()) if rs.exists() else {"state": "no_result"}
        r["reason"] = (r.get("failure") or {}).get("reason")
        return r, out, err, ms

    def close(self):
        if self.name != "microvm":
            subprocess.run([str(self.runner / "broker"), "daemon", "stop"], env=self.env, capture_output=True)
        for d in (self.home, self.ws):
            shutil.rmtree(d, ignore_errors=True)


def procs():
    """{pid: (ppid, comm, cmdline, pss KiB)} of what this user can read."""
    out = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            st = Path(f"/proc/{p}/stat").read_text()
            cmd = Path(f"/proc/{p}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
            pss = 0
            try:
                roll = Path(f"/proc/{p}/smaps_rollup").read_text()
                pss = next(int(x.split()[1]) for x in roll.splitlines() if x.startswith("Pss:"))
            except (OSError, StopIteration):
                pss = int(Path(f"/proc/{p}/statm").read_text().split()[1]) * 4
            rest = st[st.rindex(")") + 2:].split()
            if rest[0] != "Z":
                out[int(p)] = (int(rest[1]), st[st.index("(") + 1:st.rindex(")")], cmd, pss)
        except (OSError, ValueError):
            pass
    return out


MARKS = ("bwrap", "broker-sandbox-", "runsc", "gvisor", "firecracker")


def session_procs(ps):
    """The sandbox's own processes and every descendant of one."""
    # By program name, not path: a build directory may be named for a tier.
    # Rootless runsc runs itself again as /proc/self/exe.
    found = {p for p, v in ps.items() if any(m in v[1] or m in v[2].split(" ")[0].rsplit("/", 1)[-1] for m in MARKS)
             or v[2].startswith("/proc/self/exe --rootless")}
    grew = True
    while grew:
        more = {p for p, v in ps.items() if v[0] in found} - found
        found |= more
        grew = bool(more)
    return found


def median(xs):
    return round(statistics.median(xs), 1)


def startup(t, m):
    xs = []
    for _ in range(STARTS):
        r, _, err, ms = t.run(["true"])
        assert r["state"] == "succeeded", (r, err)
        xs.append(ms)
    xs.sort()
    m["startup_p50_ms"], m["startup_p90_ms"] = median(xs), round(xs[int(0.9 * (len(xs) - 1))], 1)


def timed(t, m):
    rows = {}
    for _ in range(RUNS):
        r, out, err, _ = t.run(["python3", "-c", TIMED])
        assert r["state"] == "succeeded", (r, out, err[-800:])
        for line in out.splitlines():
            if line.startswith("T "):
                _, k, v = line.split()
                rows.setdefault(k, []).append(float(v))
    for k, v in rows.items():
        m[f"{k}_ms"] = median(v)


def memory(t, m):
    p, _ = t.start(t.request(["sh", "-c", "sleep 4"]))
    time.sleep(2.5)
    ps = procs()
    s = session_procs(ps)
    own = [p for p in s if ps[p][2].split(" ")[0] not in ("sleep", "sh")]
    m["memory_idle_mib"] = round(sum(ps[p][3] for p in own) / 1024, 1)
    m["memory_processes"] = len(own)
    p.communicate(timeout=60)


def egress(t, m):
    """Bytes a second through the tier's only way out, to a host sink."""
    if t.name != "microvm":
        # These two share brokerd's proxy; the `m4_latency` conformance test
        # measures requests through it from inside each (see isolation-bench).
        return
    d = tempfile.mkdtemp(prefix="eg.", dir="/tmp")
    path = f"{d}/s"
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(8)

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            left = 256 << 20  # counted: a microVM does not pass on a half-close
            while left and (b := c.recv(1 << 16)):
                left -= len(b)
            c.sendall(b"!")
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    r, out, err, _ = t.run(["python3", "-c", SEND], extra=("--egress-sock", path))
    s.close()
    shutil.rmtree(d, ignore_errors=True)
    assert r["state"] == "succeeded", (r, out, err[-500:])
    m["egress_mib_s"] = float(out.split()[-1])


SEND = """
import socket, time
s = socket.create_connection(("127.0.0.1", 3128)); b = bytes(1 << 16); t = time.perf_counter()
for _ in range(4096): s.sendall(b)
s.recv(1); print(round(256 / (time.perf_counter() - t), 1))
"""


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(HERE))
    import checks
    results = {}
    for spec in sys.argv[2:]:
        name, _, runner = spec.partition("=")
        t = Tier(name, runner, out)
        m, c = {}, {}
        try:
            for f in (startup, timed, memory, egress):
                try:
                    f(t, m)
                except Exception as e:  # one failed measurement is a result
                    m[f"{f.__name__}_error"] = repr(e)[:600]
            c = checks.run(t)
        finally:
            t.close()
        results[name] = {"metrics": m, "checks": c}
        print(json.dumps({name: results[name]}, indent=1), flush=True)
    (out / "tiers.json").write_text(json.dumps(results, indent=1) + "\n")
    (out / "tiers.md").write_text(checks.render(results))
    # A failed check is reported, not hidden, and fails the run.
    bad = [f"{t}/{k}" for t, r in results.items() for k, v in r["checks"].items() if v[0] == "FAIL"]
    print("failed checks:", bad or "none")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
