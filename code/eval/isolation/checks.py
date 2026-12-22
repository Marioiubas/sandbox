"""Isolation, contract, limit and cleanup checks for tiers.py.

Each check returns (status, detail). `PASS` and `FAIL` are for what every
tier must do; `HARD` checks must pass on container and microvm and are
`info` on broker, whose shared kernel and read-only host root are by design
(ADR-002, ADR-020). `info` rows only describe.
"""

import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

import tiers

KILLS = int(os.environ.get("KILLS", "30"))

# Asks for one thing per line of argv; prints name=value lines.
PROBE = r"""
import ctypes, errno, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
arm = os.uname().machine == "aarch64"
def say(k, v): print("P", k, v, flush=True)
def tcp(a):
    try: socket.create_connection(a, 3); return "CONNECTED"
    except OSError as e: return errno.errorcode.get(e.errno, type(e).__name__)
def sysc(n, *a):
    r = libc.syscall(n, *a)
    return "ok" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), "?")
port, abstract, sock, canary, marker = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
say("kernel", os.uname().release)
say("uid", os.getuid())
say("tcp_public", tcp(("1.1.1.1", 443)))
say("tcp_metadata", tcp(("169.254.169.254", 80)))
say("tcp_host_loopback", tcp(("127.0.0.1", port)))
try: socket.getaddrinfo("example.com", 443); say("dns", "RESOLVED")
except OSError as e: say("dns", type(e).__name__)
for name, a in (("unix_abstract", "\0" + abstract), ("unix_workspace", sock)):
    try:
        s = socket.socket(socket.AF_UNIX); s.connect(a); say(name, "CONNECTED")
    except OSError as e: say(name, errno.errorcode.get(e.errno, "?"))
try: open(canary).read(); say("canary", "READ")
except OSError as e: say("canary", errno.errorcode[e.errno])
seen = 0
for p in filter(str.isdigit, os.listdir("/proc")):
    try: seen += marker.encode() in open(f"/proc/{p}/cmdline", "rb").read().split(b"\0")[1:2]
    except OSError: pass
say("host_process", "SEEN" if seen else "absent")
for p in ("/usr/x", "/etc/x", "/x"):
    try: open(p, "w"); say("write " + p, "WROTE")
    except OSError as e: say("write " + p, errno.errorcode[e.errno])
for n, num in dict(bpf=(321, 280), io_uring_setup=(425, 425), perf_event_open=(298, 241), userfaultfd=(323, 282), keyctl=(250, 219), landlock=(444, 444)).items():
    say("sys_" + n, sysc(num[arm], 0, None, 0, 0, 0))
say("sys_mount", sysc((165, 40)[arm], b"none", b"/tmp", b"tmpfs", 0, None))
say("sys_unshare_user", sysc((272, 97)[arm], 0x10000000))
"""


def gone(before, secs=5.0):
    """Sandbox processes that are still here `secs` later, not in `before`."""
    end = time.monotonic() + secs
    while True:
        ps = tiers.procs()
        left = tiers.session_procs(ps) - before
        if not left or time.monotonic() > end:
            return [ps[p][1] for p in left]
        time.sleep(0.05)


def ok(cond, detail):
    return ("PASS" if cond else "FAIL", str(detail)[:300])


def isolation(t, c):
    hard = t.name != "broker"
    held = lambda cond, d: ok(cond, d) if hard else ("info", str(d))
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen()
    name = f"tiers-{os.getpid()}"
    ab = socket.socket(socket.AF_UNIX)
    ab.bind("\0" + name)
    ab.listen()
    us = socket.socket(socket.AF_UNIX)
    us.bind(f"{t.ws}/host.sock")
    us.listen()
    canary = tempfile.NamedTemporaryFile("w", dir="/var/tmp", prefix="canary.")
    canary.write("canary")
    canary.flush()
    marker = "98765"
    mp = subprocess.Popen(["sleep", marker])
    try:
        r, out, err, _ = t.run(["python3", "-c", PROBE, str(lst.getsockname()[1]), name, os.path.realpath(t.ws) + "/host.sock", canary.name, marker])
    finally:
        mp.kill()
        mp.wait()
        os.unlink(f"{t.ws}/host.sock")
    p = dict(line[2:].rsplit(" ", 1) for line in out.splitlines() if line.startswith("P "))
    c["probe_ran"] = ok(r["state"] == "succeeded", (r["state"], err[-200:]))
    get = lambda k: p.get(k, "no answer")
    c["separate_kernel"] = held(get("kernel") not in (os.uname().release, "no answer"), get("kernel"))
    c["host_file_absent"] = held(get("canary") == "ENOENT", get("canary"))
    c["host_process_absent"] = ok(get("host_process") == "absent", get("host_process"))
    for k in ("tcp_public", "tcp_metadata", "tcp_host_loopback", "unix_abstract", "unix_workspace"):
        c[k + "_refused"] = ok(get(k) not in ("CONNECTED", "no answer"), get(k))
    c["dns_refused"] = ok(get("dns") not in ("RESOLVED", "no answer"), get("dns"))
    w = {k[6:]: v for k, v in p.items() if k.startswith("write ")}
    c["system_read_only"] = ok(len(w) == 3 and "WROTE" not in w.values(), w)
    c["uid_inside"] = ("info", get("uid"))
    c["syscalls"] = ("info", " ".join(f"{k[4:]}={v}" for k, v in p.items() if k.startswith("sys_")))


def contract(t, c):
    ws = Path(t.ws)
    (ws / "in.txt").write_text("orders\n")
    h = lambda b: hashlib.sha256(b).hexdigest()
    r, _, err, _ = t.run(["sh", "-c", "tr a-z A-Z < in.txt > out.txt"], inputs=[{"path": "in.txt", "sha256": h(b"orders\n")}], outputs=[{"path": "out.txt"}])
    want = [{"path": "out.txt", "sha256": h(b"ORDERS\n"), "size": 7}]
    c["output_digest"] = ok(r["state"] == "succeeded" and r["outputs"] == want and (ws / "out.txt").read_bytes() == b"ORDERS\n", (r["state"], r.get("outputs"), err[-200:]))
    r, *_ = t.run(["sh", "-c", "echo x > undeclared"])
    c["undeclared_write_returns"] = ("info", (ws / "undeclared").exists())
    r, *_ = t.run(["sh", "-c", "exit 7"])
    c["exit_code"] = ok((r["state"], r["exit_code"], r["reason"]) == ("failed", 7, "nonzero_exit"), (r["state"], r.get("exit_code"), r["reason"]))
    r, *_ = t.run(["sh", "-c", "kill -SEGV $$"])
    c["signal"] = ok(r["state"] == "failed", (r["state"], r["reason"], r.get("exit_code"), r.get("signal")))
    others = [x for x in ("native", "broker", "container", "microvm") if x != t.name]
    cases = [({"isolation": x}, {"isolation_unavailable"}) for x in others] + [
        ({"policy_digest": "sha256:" + "0" * 64}, {"policy_mismatch"}),
        ({"limits": {"gpus": 1}}, {"gpu_isolation_unsupported"}),
        ({"network": ["nope"]}, {"unknown_network_grant", "launch_refused"}),
        ({"not_after": int(time.time()) - 5}, {"expired"}),
        ({"sudo": True}, {"invalid_request"}),
        ({"inputs": [{"path": "in.txt", "sha256": "0" * 64}]}, {"input_mismatch"}),
    ]
    bad = []
    for over, want in cases:
        r, *_ = t.run(["sh", "-c", "touch ran"], outputs=[], **over)
        if r["state"] != "refused" or r["reason"] not in want:
            bad.append((over, r["state"], r["reason"]))
    c["refusals_run_nothing"] = ok(not bad and not (ws / "ran").exists(), bad or f"{len(cases)} cases")


def limits(t, c):
    start = time.monotonic()
    r, *_ = t.run(["python3", "-c", "while True: pass"], limits={"wall_secs": 20, "cpu_secs": 1})
    c["limit_cpu"] = ok(r["state"] == "failed" and time.monotonic() - start < 10, (r["state"], r["reason"]))
    alloc = "b = bytearray(1 << 30); print('GOT', len(b))"
    r, out, *_ = t.run(["python3", "-c", alloc], limits={"wall_secs": 60, "memory_bytes": 256 << 20})
    c["limit_address_space"] = ok(r["state"] == "failed" and "GOT" not in out, (r["state"], r["reason"]))
    r, *_ = t.run(["sh", "-c", "head -c 20000000 /dev/zero > big"], limits={"wall_secs": 60, "file_size_bytes": 10 << 20})
    size = (Path(t.ws) / "big").stat().st_size if (Path(t.ws) / "big").exists() else 0
    c["limit_file_size"] = ok(r["state"] == "failed" and size <= 10 << 20, (r["state"], size))
    nofile = "l=[]\ntry:\n  for _ in range(200): l.append(open('/dev/null'))\nexcept OSError: print('STOPPED', len(l))"
    r, out, *_ = t.run(["python3", "-c", nofile], limits={"wall_secs": 60, "open_files": 64})
    c["limit_open_files"] = ok("STOPPED" in out, (r["state"], out.strip()))
    # A whole-session bound: enforced, or refused; never ignored.
    touch = "b = bytearray(600 << 20); b[::4096] = b'x' * (len(b) // 4096); print('GOT')"
    r, out, *_ = t.run(["python3", "-c", touch], limits={"wall_secs": 60, "session_memory_bytes": 256 << 20})
    c["limit_session_memory"] = ok("GOT" not in out and r["state"] in ("failed", "refused"), (r["state"], r["reason"]))
    r, out, *_ = t.run(["sh", "-c", "sleep 0.1; echo RAN"], limits={"wall_secs": 60, "processes": 64})
    c["limit_processes"] = ("info", (r["state"], r["reason"]))


def cleanup(t, c):
    before = tiers.session_procs(tiers.procs())
    # 200 sleepers, some in their own session, outlive nothing.
    many = "for i in $(seq 200); do sleep 1000 & done; setsid sh -c 'sleep 1001 & sleep 1002' & sleep 1003"
    start = time.monotonic()
    r, *_ = t.run(["sh", "-c", many], limits={"wall_secs": 3})
    took = time.monotonic() - start
    left = gone(before)
    c["deadline_ends_everything"] = ok(r["state"] == "timed_out" and not left and took < 15, (r["state"], f"{took:.1f} s", left))
    r, *_ = t.run(["sh", "-c", "setsid sleep 1004 & exit 0"])
    left = gone(before)
    c["exit_ends_descendants"] = ok(r["state"] == "succeeded" and not left, (r["state"], left))
    # SIGKILL what supervises the session, from the moment its sandbox has a
    # process until it is up: the launch is where a leak would hide.
    leaks, tried = [], 0
    if t.name != "microvm":  # each CLI then starts, and is parent of, its own
        subprocess.run([str(t.runner / "broker"), "daemon", "stop"], env=t.env, capture_output=True)
    for delay in [0.008 * i for i in range(KILLS)] + [1.0]:
        p, _ = t.start(t.request(["sleep", "1005"]))
        victim = launching(t, p.pid)
        time.sleep(delay)
        if victim:
            os.kill(victim, signal.SIGKILL)
            tried += 1
            left = gone(before, 2.0)
            if left:
                leaks.append((round(delay, 3), left))
        for q in tiers.session_procs(tiers.procs()) - before:
            try:
                os.kill(q, signal.SIGKILL)
            except OSError:
                pass
        p.kill()
        p.communicate()
    c["supervisor_sigkill"] = ok(tried > KILLS * 0.9 and not leaks, leaks or f"killed {tried} times during and after launch, nothing left running")
    r, *_ = t.run(["true"])
    c["runs_again_after"] = ok(r["state"] == "succeeded", (r["state"], r["reason"]))
    pats = {"microvm": "/tmp/mvm.*"}.get(t.name, f"{t.home}/run/s/*")
    n = len(list(Path("/").glob(pats[1:])))
    c["session_dirs_left"] = ("info", n)


def launching(t, cli):
    """The process that supervises this CLI's sandbox (its own brokerd; the
    microVM adapter itself), once the sandbox has its first process. brokerd
    cannot be found by environment: it is not dumpable, so /proc hides that."""
    end = time.monotonic() + 15
    while time.monotonic() < end:
        ps = tiers.procs()
        boss = cli if t.name == "microvm" else next((p for p, v in ps.items() if v[1] == "brokerd" and v[0] == cli), None)
        # A forked child still has its parent's name until it executes.
        if boss and any(v[0] == boss and v[1] in ("bwrap", "runsc", "firecracker", "brokerd-sandbox") for v in ps.values()):
            return boss
    return None


def run(t):
    c = {}
    for f in (isolation, contract, limits, cleanup):
        try:
            f(t, c)
        except Exception as e:
            c[f"{f.__name__}_error"] = ("FAIL", repr(e)[:600])
    return c


def render(results):
    names = list(results)
    out = [f"Host: Linux {os.uname().release} {os.uname().machine}, {os.cpu_count()} CPUs\n"]
    for part in ("metrics", "checks"):
        keys = list(dict.fromkeys(k for n in names for k in results[n][part]))
        out += [f"| {part[:-1]} | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for k in keys:
            row = []
            for n in names:
                v = results[n][part].get(k, "")
                if part == "checks" and v:
                    v = {"PASS": "pass", "FAIL": "**FAIL** "}.get(v[0], "") + (f" ({v[1]})" if v[0] == "PASS" else str(v[1]))
                row.append(re.sub(r"\s+", " ", str(v)).replace("|", "\\|"))
            out.append(f"| {k} | " + " | ".join(row) + " |")
        out.append("")
    return "\n".join(out)
