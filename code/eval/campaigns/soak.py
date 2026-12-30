#!/usr/bin/env python3
"""Run a fuzz bundle on this computer for hours, in resumable slices
(roadmap Phase 17, ADR-073). For a machine without ComputeMesh.

  soak.py run BUNDLE --dir DIR --hours H [--workers N] [--slice SECONDS]
              [--min-free-gb G] [--min-free-memory PERCENT]

Each target is fuzzed until its clean slices add up to H hours; N targets
run at a time, one process each. Every slice is one run-fuzz-task.sh task
and leaves a `broker.fuzz-task/v1` record in DIR/out, so `campaign.py
collect DIR/out --bundle BUNDLE` reports it. The corpus carries over from
slice to slice. Run the same command again to resume: at most the running
slices are lost.

Three rules keep the hours honest:
  - A slice during which the computer slept is moved to DIR/rejected: its
    wall-clock seconds were not fuzzing.
  - A target whose slice crashed or ended abnormally is not run again: the
    crash is a finding to triage, and later slices would only repeat it.
  - Each slice's CPU seconds are logged in DIR/soak.jsonl, so wall hours on
    an overloaded computer can be told apart from fuzzing.

It stops everything, keeping finished slices, on SIGTERM or SIGINT, or when
less than G GB of disk or PERCENT of memory is free. Low memory exits with
75 (try again later): on 2026-12-22 a computer that ran out of memory ended
its user's session and gave a fuzzer a false timeout. Standard library only.
"""
import argparse
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import campaign  # noqa: E402

SLEEP_TOLERANCE = 30
TRY_LATER = 75  # EX_TEMPFAIL


def free_memory_percent():
    """What the kernel can still hand out, in percent; None if unknown."""
    try:
        if sys.platform == "darwin":
            return int(subprocess.run(["/usr/sbin/sysctl", "-n", "kern.memorystatus_level"],
                                      capture_output=True, check=True).stdout)
        with open("/proc/meminfo") as f:
            m = {k: int(v.split()[0]) for k, v in (line.split(":", 1) for line in f)}
        return 100 * m["MemAvailable"] // m["MemTotal"]
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
        return None


class Soak:
    def __init__(self, a):
        self.manifest, self.digest = campaign.load_bundle(a.bundle)
        self.a, self.bundle, self.dir = a, os.path.abspath(a.bundle), os.path.abspath(a.dir)
        with open(os.path.join(self.bundle, "targets.txt")) as f:
            self.targets = f.read().split()
        self.queue = list(range(len(self.targets)))
        self.stop, self.why, self.lock = threading.Event(), None, threading.Lock()
        self.low_memory = False
        for d in ("out", "rejected"):
            os.makedirs(os.path.join(self.dir, d), exist_ok=True)

    def log(self, **kw):
        line = json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **kw})
        with self.lock, open(os.path.join(self.dir, "soak.jsonl"), "a") as f:
            f.write(line + "\n")

    def halt(self, why):
        self.why = self.why or why
        self.stop.set()

    def done(self, idx):
        """(clean seconds, bad, next round) from this bundle's records."""
        t, n, clean, bad, last = self.targets[idx], len(self.targets), 0, False, -1
        for sub in ("out", "rejected"):
            for _, r in campaign.records(os.path.join(self.dir, sub)):
                if r["target"] != t or r["bundle"] != self.digest:
                    continue
                last = max(last, r["task"] // n)
                bad |= campaign.finding(r, aside=sub == "rejected")
                if sub == "out":
                    clean += r["seconds"]
        return clean, bad, last + 1

    def slice(self, idx, rnd):
        t, i = self.targets[idx], idx + rnd * len(self.targets)
        work = os.path.join(self.dir, "work")
        mine = os.path.join(work, f"{t}.{i}")
        shutil.rmtree(mine, ignore_errors=True)  # a slice that was cut short
        os.makedirs(mine)
        prev = os.path.join(work, f"{t}.{i - len(self.targets)}", "corpus")
        if os.path.isdir(prev):
            os.rename(prev, os.path.join(mine, "corpus"))
        wall, awake = time.time(), time.monotonic()
        # Its own process group, so stopping reaches the fuzzer too.
        p = subprocess.Popen(["nice", "-n", "10", "sh", os.path.join(self.bundle, "run-fuzz-task.sh"), str(i),
                              str(self.a.slice)], cwd=self.dir, start_new_session=True)
        while True:
            pid, _, usage = os.wait4(p.pid, os.WNOHANG)
            if pid:
                break
            if self.stop.wait(1):
                os.killpg(p.pid, signal.SIGKILL)
                os.wait4(p.pid, 0)
                # Hand the corpus back, so a resumed run starts from it.
                if os.path.isdir(os.path.join(mine, "corpus")) and rnd:
                    os.makedirs(os.path.dirname(prev), exist_ok=True)
                    os.rename(os.path.join(mine, "corpus"), prev)
                return
        # macOS and Linux: the monotonic clock stands still during sleep.
        slept = (time.time() - wall) - (time.monotonic() - awake)
        if slept > SLEEP_TOLERANCE:
            for name in (f"{t}.{i}.json", f"{t}.{i}.log-tail.txt"):
                os.replace(os.path.join(self.dir, "out", name), os.path.join(self.dir, "rejected", name))
        self.log(event="slice", target=t, task=i, cpu_seconds=round(usage.ru_utime + usage.ru_stime),
                 slept_seconds=round(max(slept, 0)), counted=slept <= SLEEP_TOLERANCE)

    def worker(self):
        try:
            while not self.stop.is_set():
                with self.lock:
                    if not self.queue:
                        return
                    idx = self.queue.pop(0)
                while not self.stop.is_set():
                    clean, bad, rnd = self.done(idx)
                    if bad or clean >= self.a.hours * 3600:
                        self.log(event="target", target=self.targets[idx], clean_seconds=clean,
                                 result="finding" if bad else "complete")
                        break
                    self.slice(idx, rnd)
        except Exception as e:  # never keep running half a campaign silently
            self.halt(f"{type(e).__name__}: {e}")

    def run(self):
        lock = open(os.path.join(self.dir, "lock"), "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            sys.exit(f"{self.dir} is in use by another soak")
        for s in (signal.SIGTERM, signal.SIGINT):
            signal.signal(s, lambda n, _: self.halt(signal.Signals(n).name))
        self.log(event="start", pid=os.getpid(), bundle=self.digest, commit=self.manifest["commit"],
                 hours=self.a.hours, workers=self.a.workers, targets=self.targets)
        threads = [threading.Thread(target=self.worker) for _ in range(self.a.workers)]
        for t in threads:
            t.start()
        while any(t.is_alive() for t in threads):
            if shutil.disk_usage(self.dir).free < self.a.min_free_gb * 1e9:
                self.halt(f"less than {self.a.min_free_gb} GB of disk free")
            memory = free_memory_percent()
            if memory is not None and memory < self.a.min_free_memory and not self.stop.is_set():
                self.low_memory = True
                self.halt(f"{memory}% of memory free, less than {self.a.min_free_memory}%")
            time.sleep(1)
        self.log(event="end", stopped=self.why)
        return TRY_LATER if self.low_memory else 1 if self.why else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    r = p.add_subparsers(dest="cmd", required=True).add_parser("run")
    r.add_argument("bundle")
    r.add_argument("--dir", required=True)
    r.add_argument("--hours", type=float, required=True)
    r.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    r.add_argument("--slice", type=int, default=3600)
    r.add_argument("--min-free-gb", type=float, default=6)
    r.add_argument("--min-free-memory", type=int, default=15)
    sys.exit(Soak(p.parse_args()).run())


if __name__ == "__main__":
    main()
