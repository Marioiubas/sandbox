#!/usr/bin/env python3
"""Accelerator isolation measurements on an NVIDIA host (ADR-065, Phase 10).

Measures what one process can learn about, or inherit from, another on the
same GPU, with no root and no reset:

  allocation   process A allocates; what nvidia-smi shows other users
               (its PID, its memory) while it runs.
  separation   A fills a buffer with a marker and exits; B allocates the
               same size and reads it back before writing. Counts marker
               bytes B can see (residual data from A).
  cleanup      A allocates and is SIGKILLed; how long until the device's
               used memory is back to the baseline.
  reset        whether the device reports MIG mode, and its reset status
               fields. No reset is performed (needs root and the owner).

Writes one JSON record (broker.accelerator-probe/v1) to stdout or --out.
It is evidence, not a verdict: nothing here makes GPU sharing safe, and the
broker gives sessions no GPU at all.

Needs: the NVIDIA driver (libcuda.so.1 and nvidia-smi). Standard library only.
Run on the owner's own host, e.g. through ComputeMesh:
  cmesh submit --require cuda --gpus 1 --input nvidia_probe.py --collect 'out/*' \
      -r 0:0 -- sh -c 'mkdir -p out && python3 nvidia_probe.py --out out/probe.json'
"""
import argparse
import ctypes
import json
import os
import platform
import signal
import subprocess
import sys
import time

MARKER = 0xA5
MIB = 1 << 20


def smi(args):
    try:
        r = subprocess.run(["nvidia-smi"] + args, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def used_mib(index):
    out = smi(["-i", str(index), "--query-gpu=memory.used", "--format=csv,noheader,nounits"])
    return int(out.splitlines()[0]) if out else None


class Cuda:
    def __init__(self, index):
        self.lib = ctypes.CDLL("libcuda.so.1")
        self.check(self.lib.cuInit(0), "cuInit")
        dev = ctypes.c_int()
        self.check(self.lib.cuDeviceGet(ctypes.byref(dev), index), "cuDeviceGet")
        self.ctx = ctypes.c_void_p()
        self.check(self.lib.cuCtxCreate_v2(ctypes.byref(self.ctx), 0, dev), "cuCtxCreate")

    @staticmethod
    def check(rc, what):
        if rc != 0:
            raise RuntimeError(f"{what} failed: CUresult {rc}")

    def alloc(self, n):
        p = ctypes.c_uint64()
        self.check(self.lib.cuMemAlloc_v2(ctypes.byref(p), ctypes.c_size_t(n)), "cuMemAlloc")
        return p

    def fill(self, p, byte, n):
        self.check(self.lib.cuMemsetD8_v2(p, ctypes.c_ubyte(byte), ctypes.c_size_t(n)), "cuMemsetD8")
        self.check(self.lib.cuCtxSynchronize(), "cuCtxSynchronize")

    def read(self, p, n):
        buf = (ctypes.c_ubyte * n)()
        self.check(self.lib.cuMemcpyDtoH_v2(buf, p, ctypes.c_size_t(n)), "cuMemcpyDtoH")
        return bytes(buf)


def child(mode, index, mib):
    """Runs in a separate process: 'fill' writes the marker and exits;
    'hold' allocates and waits to be killed; 'scan' counts marker bytes."""
    c = Cuda(index)
    n = mib * MIB
    p = c.alloc(n)
    if mode == "fill":
        c.fill(p, MARKER, n)
        print("filled", flush=True)
        return 0
    if mode == "hold":
        c.fill(p, MARKER, n)
        print("holding", flush=True)
        time.sleep(600)
        return 0
    data = c.read(p, n)
    print(json.dumps({"bytes": n, "marker_bytes": data.count(bytes([MARKER])), "nonzero_bytes": n - data.count(0)}))
    return 0


def run_child(mode, index, mib, wait=True):
    cmd = [sys.executable, "-I", os.path.abspath(__file__), "--child", mode, "--index", str(index), "--mib", str(mib)]
    if wait:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        return r
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)


def measure(index, mib):
    rec = {"schema": "broker.accelerator-probe/v1", "os": platform.platform(),
           "gpu": smi(["-i", str(index), "--query-gpu=name,pci.bus_id,driver_version,memory.total",
                       "--format=csv,noheader"]),
           "mib": mib}
    base = used_mib(index)
    rec["baseline_used_mib"] = base

    # allocation: what others see while A holds memory
    a = run_child("hold", index, mib, wait=False)
    a.stdout.readline()
    rec["allocation"] = {
        "compute_apps_visible": smi(["-i", str(index), "--query-compute-apps=pid,used_memory", "--format=csv,noheader"]),
        "used_mib_during": used_mib(index),
    }
    # cleanup: SIGKILL A, time until used memory returns to baseline
    t0 = time.monotonic()
    a.send_signal(signal.SIGKILL)
    a.wait()
    released = None
    while time.monotonic() - t0 < 60:
        u = used_mib(index)
        if u is not None and base is not None and u <= base + 2:
            released = round(time.monotonic() - t0, 3)
            break
        time.sleep(0.05)
    rec["cleanup"] = {"seconds_to_baseline_after_sigkill": released, "used_mib_after": used_mib(index)}

    # separation: A fills and exits normally; B reads fresh memory
    fill = run_child("fill", index, mib)
    scan = run_child("scan", index, mib)
    rec["separation"] = {"fill_ok": fill.returncode == 0,
                         "scan": json.loads(scan.stdout) if scan.returncode == 0 else scan.stderr[-500:]}

    # reset: report, never perform
    rec["reset"] = {"mig_mode": smi(["-i", str(index), "--query-gpu=mig.mode.current", "--format=csv,noheader"]),
                    "reset_status": smi(["-i", str(index), "-q", "-d", "RESET_STATUS"]) or "not reported",
                    "performed": False}
    rec["note"] = ("Evidence only. Marker bytes in 'separation' mean a later process saw an earlier one's data; "
                   "zero means none was seen at this size on this run, not that the device isolates memory.")
    return rec


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--index", type=int, default=0)
    ap.add_argument("--mib", type=int, default=256)
    ap.add_argument("--out")
    ap.add_argument("--child", choices=["fill", "hold", "scan"], help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.child:
        return child(a.child, a.index, a.mib)
    if smi(["-L"]) is None:
        sys.exit("nvidia-smi not available: this probe needs an NVIDIA host")
    text = json.dumps(measure(a.index, a.mib), indent=2) + "\n"
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
