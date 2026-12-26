#!/usr/bin/env python3
"""Tests for probes.py on a synthetic tree (standard library only).

  python3 -I eval/release/test_probes.py
"""
import copy
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probes  # noqa: E402

SUITE = """
/// Says something.
#[test]
fn denied_here() {
}

#[cfg(target_os = "linux")]
#[test]
fn control_here() {}

#[test]
#[ignore = "on demand"]
fn on_demand() {}

#[test]
#[cfg_attr(target_os = "macos", ignore = "slow")]
fn off_on_macos() {}

fn helper() {}
"""
ROW = {"id": "P1", "surface": "S", "adr": ["ADR-001"], "category": [1], "out_of_policy": "x",
       "denied": ["m1::denied_here"], "control": ["m1::control_here"], "record": "row", "recorded": ["m1::denied_here"], "gap": "The control is for Linux only."}
LOG = """\
     Running unittests src/lib.rs (target/debug/deps/brokerd-0123456789abcdef)
test mcp::relay::tests::in_a_crate ... ok
test result: ok. 1 passed
     Running tests/m1.rs (target/debug/deps/m1-0123456789abcdef)
test denied_here ... ok
test control_here ... \x1b[32mok\x1b[0m
test result: ok. 2 passed
     Running tests/m2.rs (target/debug/deps/m2-0123456789abcdef)
test denied_here ... FAILED
"""


class Probes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.code = self.tmp.name
        self.write("tests/conformance/tests/m1.rs", SUITE)
        self.write("crates/brokerd/src/mcp/relay_tests.rs", "#[test]\nfn in_a_crate() {}\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text):
        p = os.path.join(self.code, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def faults(self, **over):
        row = {k: v for k, v in {**copy.deepcopy(ROW), **over}.items() if v is not None}
        return probes.check(self.code, [row])

    def test_a_whole_row_passes(self):
        self.assertEqual(self.faults(), [])
        self.assertEqual(self.faults(denied=["brokerd/src/mcp/relay_tests::in_a_crate"]), [])

    def test_every_missing_part_is_named(self):
        for over, says in [({"control": None}, "no control"), ({"denied": []}, "no denied"), ({"surface": ""}, "no surface"),
                           ({"record": "yes"}, "record is one of"), ({"recorded": None}, "names no test that reads them"),
                           ({"record": "partly", "gap": None}, "does not say what is missing"),
                           ({"record": "partly", "recorded": [], "gap": "On Linux"}, "that is no"), ({"record": "no", "recorded": [], "gap": None}, "does not say what is missing"),
                           ({"gap": None}, "names a test for linux only"), ({"control": ["m1::off_on_macos"]}, "ignored"), ({"category": [13]}, "from 1 to 12"),
                           ({"contrl": 1}, "unknown key contrl"),
                           ({"denied": ["m1::renamed"]}, "no such function"), ({"denied": ["m9::x"]}, "no file"),
                           ({"control": ["m1::helper"]}, "not a test"), ({"recorded": ["m1::on_demand"]}, "ignored")]:
            got = self.faults(**over)
            self.assertEqual(sum(says in g for g in got), 1, (over, got))
            self.assertLessEqual(len(got), 1 + (over.get("gap", "") is None), (over, got))
        self.assertIn("P1: twice", probes.check(self.code, [ROW, ROW]))

    def test_the_vaults_table_is_replaced_between_its_marks_only(self):
        note = f"before\n{probes.BEGIN}\nold\n{probes.END}\nafter\n"
        new = probes.placed(note, [ROW])
        self.assertTrue(new.startswith("before\n") and new.endswith(f"{probes.END}\nafter\n") and "old" not in new)
        self.assertEqual(probes.placed(new, [ROW]), new, "a second time changes nothing")
        self.assertNotEqual(probes.placed(new, [{**ROW, "surface": "T"}]), new)
        self.assertIsNone(probes.placed("no marks", [ROW]))

    def test_a_log_says_what_passed_failed_and_did_not_run(self):
        seen, unfinished = probes.outcomes(LOG)
        self.assertEqual(unfinished, 1, "m2 began and gave no result")
        self.assertEqual(probes.outcomes(LOG + "test result: FAILED. 0 passed\n")[1], 0)
        linux = {"m1::control_here": "linux", "m4::on_linux": "linux", "m4::on_macos": "macos"}.get
        verdict = lambda seen=seen, **o: probes.judge([{**ROW, **o}], seen, linux)[0][1:]
        self.assertEqual(verdict(), ("passed", []))
        self.assertEqual(verdict(denied=["m1::denied_here", "m2::denied_here"]), ("FAILED", ["m2::denied_here"]))
        self.assertEqual(verdict(denied=["brokerd/src/mcp/relay_tests::in_a_crate"])[0], "passed")
        for over in ({"denied": ["m1::denied_here", "m3::denied_here"]}, {"control": ["m3::control_here"]},
                     {"recorded": ["m1::on_demand"]}):
            self.assertEqual(verdict(**over)[0], "NOT RUN", over)
        self.assertEqual(verdict(denied=["m1::denied_here", "m4::on_macos"]), ("passed", ["m4::on_macos"]), "said")
        self.assertEqual(verdict(denied=["m1::denied_here", "m4::on_linux"]), ("NOT RUN", ["m4::on_linux"]),
                         "the control says that this log is from Linux")
        mac = {k: v for k, v in seen.items() if k[1] != "control_here"}
        self.assertEqual(verdict(seen=mac), ("elsewhere", ["m1::control_here"]), "no control, so it shows nothing")
        self.assertEqual(verdict(seen={})[0], "NOT RUN", "an empty log is no evidence")


if __name__ == "__main__":
    unittest.main()
