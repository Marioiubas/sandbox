#!/usr/bin/env python3
"""Tests for soak.py with stand-in fuzzers (standard library only).

  python3 -I eval/campaigns/test_soak.py
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import campaign  # noqa: E402
import soak  # noqa: E402

# Stand-ins: each adds one corpus file and sleeps for -max_total_time.
OK = '#!/bin/sh\nn=$(ls "$1" | wc -l | tr -d " ")\n: > "$1/in$n"\nsleep "${2#*=}"\n'
CRASH = '#!/bin/sh\nfor a; do case $a in -artifact_prefix=*) : > "${a#*=}crash-1";; esac; done\nexit 77\n'


class Soak(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.bundle, self.dir = os.path.join(self.tmp.name, "b"), os.path.join(self.tmp.name, "run")
        os.makedirs(os.path.join(self.bundle, "bin"))
        bins = {}
        for name, text in (("good", OK), ("bad", CRASH)):
            path = os.path.join(self.bundle, "bin", name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
            bins[name] = campaign.sha256_file(path)
        shutil.copy2(os.path.join(HERE, "run-fuzz-task.sh"), self.bundle)
        body = campaign.canonical({"commit": "c", "dirty": False, "host": "h", "targets": bins})
        for name, data in (("targets.txt", b"good\nbad\n"), ("manifest.json", body + b"\n"),
                           ("bundle-digest.txt", hashlib.sha256(body).hexdigest().encode())):
            with open(os.path.join(self.bundle, name), "wb") as f:
                f.write(data)

    def tearDown(self):
        self.tmp.cleanup()

    def soak(self, seconds, slice_=1, free=0, memory=0):
        return soak.Soak(argparse.Namespace(bundle=self.bundle, dir=self.dir, hours=seconds / 3600, workers=2,
                                            slice=slice_, min_free_gb=free,
                                            min_free_memory=memory))

    def names(self, sub):
        return sorted(n for n in os.listdir(os.path.join(self.dir, sub)) if n.endswith(".json"))

    def test_slices_add_up_the_corpus_carries_over_and_a_crash_stops_its_target(self):
        self.assertEqual(self.soak(3).run(), 0)
        good = [n for n in self.names("out") if n.startswith("good")]
        self.assertGreaterEqual(len(good), 2)
        self.assertEqual([n for n in self.names("out") if n.startswith("bad")], ["bad.1.json"], "run once")
        last = max(int(n.split(".")[1]) for n in good)
        self.assertEqual(len(os.listdir(os.path.join(self.dir, "work", f"good.{last}", "corpus"))), len(good))
        again = self.soak(3)
        self.assertEqual(again.run(), 0)
        self.assertEqual([n for n in self.names("out") if n.startswith("good")], good, "a finished target is not rerun")

    def test_a_slice_the_computer_slept_through_is_not_counted(self):
        s = self.soak(1)
        real = time.time
        jumps = iter([0])
        with mock.patch.object(soak.time, "time", lambda: real() + next(jumps, 600)):
            s.slice(0, 0)
        self.assertEqual((self.names("out"), self.names("rejected")), ([], ["good.0.json"]))
        self.assertEqual(s.done(0), (0, False, 1), "nothing counted, and its number is not reused")

    def test_a_crash_in_a_slice_that_is_not_counted_stops_its_target(self):
        s = self.soak(1)
        real = time.time
        jumps = iter([0])
        with mock.patch.object(soak.time, "time", lambda: real() + next(jumps, 600)):
            s.slice(1, 0)
        self.assertEqual((self.names("out"), self.names("rejected")), ([], ["bad.1.json"]))
        self.assertEqual(s.done(1), (0, True, 1), "it is a finding all the same")
        p = os.path.join(self.dir, "rejected", "bad.1.json")
        with open(p) as f:
            r = json.load(f)
        with open(p, "w") as f:
            json.dump({**r, "triage": "why the code is not at fault"}, f)
        self.assertEqual(s.done(1), (0, False, 1))
        self.assertTrue(soak.campaign.finding({"exit": 1, "triage": "said"}), "not where the hours count")

    def test_stopping_kills_the_fuzzer_and_keeps_only_finished_slices(self):
        s = self.soak(60, slice_=60)
        threading.Timer(1.5, s.halt, ["test"]).start()
        start = time.monotonic()
        self.assertEqual(s.run(), 1)
        self.assertLess(time.monotonic() - start, 15)
        self.assertEqual([n for n in self.names("out") if n.startswith("good")], [])

    def test_low_disk_stops_it(self):
        self.assertEqual(self.soak(60, slice_=60, free=1e9).run(), 1)
        with open(os.path.join(self.dir, "soak.jsonl")) as f:
            self.assertIn("disk", json.loads(f.readlines()[-1])["stopped"])

    def test_low_memory_stops_it_and_asks_to_be_run_again(self):
        self.assertIn(soak.free_memory_percent(), range(101), "measured on this system")
        with mock.patch.object(soak, "free_memory_percent", lambda: 9):
            self.assertEqual(self.soak(60, slice_=60, memory=10).run(), soak.TRY_LATER)
        with open(os.path.join(self.dir, "soak.jsonl")) as f:
            self.assertIn("9% of memory", json.loads(f.readlines()[-1])["stopped"])
        self.assertEqual([n for n in self.names("out") if n.startswith("good")], [])


if __name__ == "__main__":
    unittest.main()
