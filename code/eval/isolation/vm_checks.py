"""What only the microvm tier has: its copy, its jail, its crash paths, its
session limits, and its refusal when part of it is missing (ADR-075). Runs on
a throwaway host: some checks take KVM or a file's mode away for a moment, as
root, and put it back.
"""

import json
import os
import signal
import subprocess
import time
from pathlib import Path

import checks
import tiers
from checks import ok

ROOT = "/opt/broker-vm"
HELPER = f"{ROOT}/bin/broker-vm-jail"


def sudo(*a, **k):
    return subprocess.run(["sudo", "-n", *a], capture_output=True, text=True, **k)


def leftovers(secs=5.0):
    """Jails and cgroups of machines, `secs` after they should be gone."""
    end = time.monotonic() + secs
    while True:
        left = sudo("sh", "-c", f"ls -d {ROOT}/jails/firecracker/* /sys/fs/cgroup/broker-vm/*/ 2>/dev/null").stdout.split()
        if not left or time.monotonic() > end:
            return left
        time.sleep(0.05)


def find(comm, secs=15.0):
    """Processes named `comm`; of the helper, those that run a machine."""
    end = time.monotonic() + secs
    while time.monotonic() < end:
        p = [p for p, v in tiers.procs().items() if v[1] == comm and (comm != "broker-vm-jail" or v[2].split()[-1:] == ["run"])]
        if p:
            return p
        time.sleep(0.002)
    return []


def got(r):
    return (r["state"], r["reason"])


def copy(t, c):
    ws = Path(t.ws)
    sh = lambda s: ["sh", "-c", s]
    r, *_ = t.run(sh("echo x > undeclared; echo y > in.txt; mkdir -p a/b; echo z > a/b/new; chmod +x a/b/new"), outputs=[{"path": "a/b/new"}])
    kept = (ws / "in.txt").read_text() == "orders\n" and not (ws / "undeclared").exists()
    new = ws / "a/b/new"
    c["vm_only_declared_outputs_return"] = ok(r["state"] == "succeeded" and kept and new.read_text() == "z\n" and os.access(new, os.X_OK), (got(r), kept))
    c["vm_result_names_tier_and_copy"] = ok(r["effective_policy"]["isolation"] == "microvm" and r["workspace_copy"]["files"] > 0, r.get("workspace_copy"))
    before = (ws / "in.txt").read_text()
    r, *_ = t.run(sh("echo changed > in.txt; exit 3"), outputs=[{"path": "in.txt"}])
    c["vm_failed_run_changes_nothing"] = ok(got(r) == ("failed", "nonzero_exit") and (ws / "in.txt").read_text() == before, got(r))
    bad = []
    for make in ("true", "mkdir out", "ln -s in.txt out", "ln -s /etc out && true"):
        r, *_ = t.run(sh(make), outputs=[{"path": "out"}])
        if got(r) != ("failed", "output_invalid") or os.path.lexists(ws / "out"):
            bad.append((make, got(r)))
    c["vm_irregular_output_fails"] = ok(not bad, bad)
    # What the policy denies reading is not in the copy at all.
    (ws / "private").mkdir(exist_ok=True)
    (ws / "private/k").write_text("CANARY")
    t.set_policy(f'version = 1\n[filesystem]\ndeny_read = ["{os.path.realpath(t.ws)}/private"]\n')
    r, out, *_ = t.run(sh("ls -a; cat private/k"))
    t.set_policy(tiers.POLICY)
    c["vm_denied_files_are_not_copied"] = ok("CANARY" not in out and "private" not in out and r["workspace_copy"]["withheld"] >= 1, (r.get("workspace_copy"), out[-200:]))
    cases = [
        ({"workspace_copy": None}, "workspace_copy_required"),
        ({"workspace_copy": {"max_bytes": 3}}, "workspace_too_large"),
        ({"outputs": [{"path": ".git/hooks/pre-commit"}]}, None),
        ({"limits": {"session_memory_bytes": 64 << 20}}, "limit_unsupported"),
        ({"argv": ["no-such-program"]}, "executable_missing"),
        ({"mcp_servers": ["x"]}, None),
    ]
    (ws / ".git/hooks").mkdir(parents=True, exist_ok=True)
    bad = []
    for over, want in cases:
        argv = over.pop("argv", sh("true"))
        r, *_ = t.run(argv, **over)
        if r["state"] != "refused" or (want and r["reason"] != want):
            bad.append((over, want, got(r), (r.get("failure") or {}).get("message")))
    c["vm_refusals"] = ok(not bad and not (ws / ".git/hooks/pre-commit").exists(), bad or f"{len(cases)} cases")
    subprocess.run(["rm", "-rf", str(ws / ".git"), str(ws / "private")], check=True)


def copy_cost(t, c):
    """What a launch takes with a workspace of some size, beside an empty one."""
    def launch():
        t0 = time.time()
        r, *_ = t.run(sh("true"))
        assert r["state"] == "succeeded", r
        return time.time() - t0
    big = Path(t.ws) / "bulk"
    took = {"empty": [launch() for _ in range(3)]}
    for name, files, size in (("5000 files, 20 MiB", 5000, 4096), ("200 files, 200 MiB", 200, 1 << 20)):
        big.mkdir()
        for i in range(files):
            (big / f"f{i}").write_bytes(os.urandom(size))
        took[name] = [launch() for _ in range(3)]
        subprocess.run(["rm", "-rf", str(big)], check=True)
    c["vm_copy_cost_ms"] = ("info", {k: round(sorted(v)[1] * 1000) for k, v in took.items()})


def session_limits(t, c):
    touch = "b = bytearray(600 << 20); b[::4096] = b'x' * (len(b) // 4096); print('GOT')"
    r, out, *_ = t.run(["python3", "-c", touch], limits={"wall_secs": 60, "session_memory_bytes": 256 << 20})
    c["vm_session_memory"] = ok(got(r) == ("failed", "memory_limit") and "GOT" not in out, (got(r), r.get("usage")))
    many = "for i in $(seq 100); do sleep 3 & done; wait"
    r, _, err, _ = t.run(["sh", "-c", many], limits={"wall_secs": 60, "processes": 20})
    c["vm_processes"] = ok("fork" in err.lower(), (got(r), err[-120:]))
    burn = "import os, time\nfor _ in range(3): os.fork()\ne = time.time() + 4\nwhile time.time() < e: pass"
    r, *_ = t.run(["python3", "-c", burn], limits={"wall_secs": 60, "cpu_millicores": 500})
    used = (r.get("usage") or {}).get("cpu_usec") or 0
    c["vm_cpu"] = ok(r["state"] == "succeeded" and 0 < used < 5_500_000, (got(r), f"{used / 1e6:.2f} s of host CPU"))


def jail(t, c):
    p, _ = t.start(t.request(["sleep", "3"]))
    fc = find("firecracker")
    time.sleep(0.7)
    facts = {}
    for q in fc[:1]:
        st = dict(line.split(":\t", 1) for line in Path(f"/proc/{q}/status").read_text().splitlines() if ":\t" in line)
        facts = {"uid": int(st["Uid"].split()[0]), "caps": int(st["CapEff"], 16), "seccomp": st["Seccomp"], "nnp": st["NoNewPrivs"]}
        for n in ("pid", "net", "ipc", "uts", "mnt"):
            theirs, ours = (sudo("readlink", f"/proc/{x}/ns/{n}").stdout for x in (q, os.getpid()))
            facts[n] = theirs != ours and theirs != ""
        facts["root"] = sudo("readlink", f"/proc/{q}/root").stdout.strip()
        facts["cgroup"] = Path(f"/proc/{q}/cgroup").read_text().strip()
        facts["nics"] = sudo("sh", "-c", f"cat /proc/{q}/net/dev | grep -vc -e lo: -e '|'").stdout.strip()
    p.communicate(timeout=60)
    good = facts and facts["uid"] >= 0x70000000 and facts["caps"] == 0 and facts["seccomp"] == "2" and all(facts[n] for n in ("pid", "net", "ipc", "uts", "mnt"))
    good = good and "/broker-vm/" in facts["cgroup"] and facts["nics"] == "0"
    c["vm_jail"] = ok(good, facts)
    ps = [t.start(t.request(["sh", "-c", f"sleep 1; echo {i}"], workload_id=f"par{i}")) for i in range(3)]
    outs = [p.communicate(timeout=90)[0].strip() for p, _ in ps]
    c["vm_side_by_side"] = ok(outs == ["0", "1", "2"], outs)
    # The rule covers the helper's verbs only, and it takes no paths.
    r = subprocess.run([*"sudo -n".split(), HELPER, "run"], input="{}", capture_output=True, text=True, timeout=20)
    c["vm_helper_refuses_junk"] = ok(r.returncode != 0 and not leftovers(1), r.stderr[-160:])


def crashes(t, c):
    """Kill each program of a running machine. The result is the broker's
    error, never the workload's verdict, and nothing stays."""
    before = tiers.session_procs(tiers.procs())
    for comm, delays in (("broker-vm-run", (0, 0.1, 0.3, 1.0)), ("broker-vm-jail", (0, 0.1, 0.3, 1.0)), ("firecracker", (0.05, 1.0))):
        bad = []
        for d in delays:
            p, rs = t.start(t.request(["sh", "-c", "sleep 30; echo SURVIVED > out"], outputs=[{"path": "out"}]))
            victims = find(comm)
            time.sleep(d)
            # The helper and its child, the machine's init, have one name.
            victims = min(victims) if victims else None
            if victims:
                sudo("kill", "-KILL", str(victims))
            _, err = p.communicate(timeout=60)
            r = json.loads(rs.read_text()) if rs.exists() else {"state": "no result"}
            left = checks.gone(before) + leftovers()
            if not victims or r["state"] not in ("error", "refused") or left or (Path(t.ws) / "out").exists():
                bad.append((d, victims, r["state"], left, err[-160:]))
        c[f"vm_kill_{comm}"] = ok(not bad, bad or f"{len(delays)} times")
    # brokerd dies: the machine, its jail and its cgroup go without it.
    p, _ = t.start(t.request(["sleep", "30"]))
    find("firecracker")
    time.sleep(0.5)
    for q in find("brokerd"):
        os.kill(q, signal.SIGKILL)
    p.communicate(timeout=60)
    left = checks.gone(before) + leftovers()
    c["vm_kill_brokerd"] = ok(not left, left)
    r, *_ = t.run(["true"])
    c["vm_runs_after_crashes"] = ok(r["state"] == "succeeded" and not leftovers(), got(r))


def missing(t, c):
    """Without KVM, or with a file others can change, nothing runs at all."""
    ws = Path(t.ws)
    broken = {
        "kvm": (["mv", "/dev/kvm", "/dev/kvm.off"], ["mv", "/dev/kvm.off", "/dev/kvm"]),
        "loose_image": (["chmod", "g+w", f"{ROOT}/images/vmlinux"], ["chmod", "g-w", f"{ROOT}/images/vmlinux"]),
        "no_jailer": (["mv", f"{ROOT}/bin/jailer", f"{ROOT}/bin/jailer.off"], ["mv", f"{ROOT}/bin/jailer.off", f"{ROOT}/bin/jailer"]),
    }
    for name, (off, on) in broken.items():
        sudo(*off, check=True)
        try:
            r, *_ = t.run(["sh", "-c", "touch ran; uname -r"], outputs=[{"path": "ran"}])
            caps = json.loads(subprocess.run([str(t.runner / "broker"), "capabilities", "--json"], env=t.env, capture_output=True, text=True).stdout)
        finally:
            sudo(*on, check=True)
        why = next((x.get("reason") for x in caps.get("tiers", []) if x["tier"] == "microvm"), None)
        good = got(r) == ("refused", "isolation_unavailable") and not (ws / "ran").exists() and caps["isolation"] == [] and why
        c[f"vm_missing_{name}"] = ok(good, (got(r), caps.get("isolation"), why))
    r, *_ = t.run(["true"])
    c["vm_runs_when_restored"] = ok(r["state"] == "succeeded", got(r))


def run(t):
    c = {}
    (Path(t.ws) / "in.txt").write_text("orders\n")
    for f in (copy, copy_cost, session_limits, jail, crashes, missing):
        try:
            f(t, c)
        except Exception as e:
            c[f"{f.__name__}_error"] = ("FAIL", repr(e)[:600])
    return c
