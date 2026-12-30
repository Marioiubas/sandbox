#!/usr/bin/env python3
"""Tests for hours.py on a synthetic repository (standard library only).

  python3 -I eval/campaigns/test_hours.py
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import campaign  # noqa: E402
import hours  # noqa: E402


def sh(cwd, *args):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def pkg(name, deps=(), version="0.1.0", source=None, checksum=None):
    out = f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
    if source:
        out += f'source = "{source}"\nchecksum = "{checksum}"\n'
    if deps:
        out += "dependencies = [\n" + "".join(f' "{d}",\n' for d in deps) + "]\n"
    return out + "\n"


def lock(serde="1.0.0", rand="0.8.0"):
    reg = "registry+https://github.com/rust-lang/crates.io-index"
    return ("version = 4\n\n" + pkg("audit") + pkg("broker-fuzz", ["libfuzzer-sys", "netguard", "policy"])
            + pkg("libfuzzer-sys", version="0.4.0", source=reg, checksum="aa") + pkg("netguard", ["serde"])
            + pkg("policy", ["netguard"]) + pkg("rand", version=rand, source=reg, checksum="r" + rand)
            + pkg("serde", version=serde, source=reg, checksum="s" + serde))


def write(root, path, text):
    p = os.path.join(root, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


class Hours(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.code = os.path.join(self.root, "code")
        sh(self.root, "git", "init", "-q")
        sh(self.root, "git", "config", "user.email", "t@example.invalid")
        sh(self.root, "git", "config", "user.name", "t")
        write(self.code, "Cargo.toml", '[workspace.dependencies]\nnetguard = { path = "crates/netguard" }\n'
              'policy = { path = "crates/policy" }\naudit = { path = "crates/audit" }\n')
        write(self.code, "crates/netguard/Cargo.toml", "[dependencies]\nserde.workspace = true\n")
        write(self.code, "crates/netguard/src/lib.rs", "// v1\n")
        write(self.code, "crates/policy/Cargo.toml", "[dependencies]\nnetguard.workspace = true\n"
              "[dev-dependencies]\naudit.workspace = true\n")
        write(self.code, "crates/policy/src/lib.rs", "// v1\n")
        write(self.code, "crates/audit/Cargo.toml", "[dependencies]\n")
        write(self.code, "crates/audit/src/lib.rs", "// v1\n")
        write(self.code, "tests/fuzz/Cargo.lock", lock())
        write(self.code, "tests/fuzz/Cargo.toml", '[dependencies]\nnetguard = { path = "../../crates/netguard" }\n'
              '\n[[bin]]\nname = "canon"\n')
        write(self.code, "tests/fuzz/fuzz_targets/canon.rs", "use netguard::canon;\n")
        write(self.code, "tests/fuzz/fuzz_targets/overlay.rs", "fn f() { policy::x(); }\n")
        self.c1 = self.commit("one")

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, msg):
        sh(self.root, "git", "add", "-A")
        sh(self.root, "git", "commit", "-qm", msg)
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.root, capture_output=True, text=True).stdout.strip()

    def fp(self, target, rev):
        return hours.Repo(self.code).fingerprint(target, rev)

    def test_a_change_in_a_crate_reaches_only_targets_that_depend_on_it(self):
        write(self.code, "crates/policy/src/lib.rs", "// v2\n")
        c2 = self.commit("policy")
        self.assertEqual(self.fp("canon", self.c1), self.fp("canon", c2))
        self.assertNotEqual(self.fp("overlay", self.c1), self.fp("overlay", c2))

    def test_a_change_in_a_transitive_dependency_makes_hours_stale(self):
        write(self.code, "crates/netguard/src/lib.rs", "// v2\n")
        c2 = self.commit("netguard")
        self.assertNotEqual(self.fp("overlay", self.c1), self.fp("overlay", c2), "policy depends on netguard")

    def named_by_path(self):
        """`brokerd`, which only the fuzz crate names, by its path."""
        write(self.code, "crates/brokerd/Cargo.toml", '[package]\nname = "brokerd"\n[dependencies]\n')
        write(self.code, "crates/brokerd/src/lib.rs", "// v1\n")
        write(self.code, "tests/fuzz/Cargo.lock", lock() + pkg("brokerd"))
        write(self.code, "tests/fuzz/fuzz_targets/fetch.rs", "fn f() { brokerd::x(); }\n")
        return self.commit("brokerd")

    def test_a_crate_outside_workspace_dependencies_is_hashed_too(self):
        c2 = self.named_by_path()
        write(self.code, "crates/brokerd/src/lib.rs", "// v2\n")
        c3 = self.commit("brokerd v2")
        self.assertNotEqual(self.fp("fetch", c2), self.fp("fetch", c3))
        self.assertEqual(self.fp("canon", c2), self.fp("canon", c3))

    def test_a_local_package_without_known_source_never_matches_another_commit(self):
        write(self.code, "tests/fuzz/Cargo.lock", lock() + pkg("elsewhere"))
        write(self.code, "tests/fuzz/fuzz_targets/fetch.rs", "fn f() { elsewhere::x(); }\n")
        c2 = self.commit("a package kept outside crates/")
        write(self.code, "vendor/elsewhere/src/lib.rs", "// v2\n")
        c3 = self.commit("it changed")
        self.assertEqual(self.fp("fetch", c2), self.fp("fetch", c2))
        self.assertNotEqual(self.fp("fetch", c2), self.fp("fetch", c3))

    def test_a_file_compiled_in_from_outside_the_crate_is_part_of_the_fingerprint(self):
        write(self.code, "crates/policy/src/cedar/mod.rs", 'const P: &str = include_str!("../../../../policies/a.cedar");\n')
        write(self.code, "policies/a.cedar", "permit\n")
        c2 = self.commit("a policy that is compiled in")
        write(self.code, "policies/a.cedar", "forbid\n")
        write(self.code, "policies/b.cedar", "nobody includes it\n")
        c3 = self.commit("another policy")
        self.assertNotEqual(self.fp("overlay", c2), self.fp("overlay", c3))
        self.assertEqual(self.fp("canon", c2), self.fp("canon", c3), "canon does not depend on policy")
        write(self.code, "tests/fuzz/fuzz_targets/canon.rs",
              'use netguard::canon;\nconst P: &str = include_str!("../../../policies/a.cedar");\n')
        c4 = self.commit("the target itself includes it")
        write(self.code, "policies/a.cedar", "permit\n")
        self.assertNotEqual(self.fp("canon", c4), self.fp("canon", self.commit("back")))

    def test_dev_dependencies_and_unrelated_files_do_not(self):
        write(self.code, "crates/audit/src/lib.rs", "// v2\n")
        write(self.code, "crates/policy/tests/t.rs", "// a test\n")
        write(self.code, "README.md", "docs\n")
        c2 = self.commit("unrelated")
        self.assertEqual(self.fp("overlay", self.c1), self.fp("overlay", c2))

    def test_the_target_and_the_packages_it_reaches_are_part_of_the_fingerprint(self):
        write(self.code, "tests/fuzz/fuzz_targets/canon.rs", "use netguard::canon; // stronger oracle\n")
        c2 = self.commit("oracle")
        write(self.code, "tests/fuzz/Cargo.lock", lock(serde="1.0.1"))
        c3 = self.commit("serde")
        self.assertNotEqual(self.fp("canon", self.c1), self.fp("canon", c2))
        self.assertNotEqual(self.fp("canon", c2), self.fp("canon", c3), "netguard reaches serde")
        self.assertIsNone(self.fp("missing", c3))

    def test_a_lockfile_change_the_target_cannot_reach_does_not(self):
        write(self.code, "tests/fuzz/Cargo.lock", lock(rand="0.9.0"))
        write(self.code, "tests/fuzz/Cargo.toml", '[dependencies]\nnetguard = { path = "../../crates/netguard" }\n'
              '\n[[bin]]\nname = "canon"\n[[bin]]\nname = "new_target"\n')
        c2 = self.commit("unrelated dependency, new target")
        self.assertEqual(self.fp("canon", self.c1), self.fp("canon", c2))

    def test_feature_choices_in_the_fuzz_crate_are_part_of_the_fingerprint(self):
        write(self.code, "tests/fuzz/Cargo.toml", '[dependencies]\nnetguard = { path = "../../crates/netguard", '
              'features = ["x"] }\n\n[[bin]]\nname = "canon"\n')
        c2 = self.commit("features")
        self.assertNotEqual(self.fp("canon", self.c1), self.fp("canon", c2))

    def test_features_chosen_in_the_workspace_manifest_are_part_of_the_fingerprint(self):
        """The lockfile does not record them (found 2026-12-22: float_roundtrip)."""
        text = open(os.path.join(self.code, "Cargo.toml")).read()
        write(self.code, "Cargo.toml", text + 'rand = "0.8"\n')
        c2 = self.commit("a dependency the target does not reach")
        self.assertEqual(self.fp("canon", self.c1), self.fp("canon", c2))
        write(self.code, "Cargo.toml", text + 'serde = { version = "1", features = ["x"] }\n')
        c3 = self.commit("workspace features")
        self.assertNotEqual(self.fp("canon", self.c1), self.fp("canon", c3), "netguard reaches serde")

    def test_report_counts_only_the_current_fingerprint(self):
        write(self.code, "crates/policy/src/lib.rs", "// v2\n")
        c2 = self.commit("policy")
        recs = [
            {"run": 1, "sha": self.c1, "target": "overlay", "seconds": 20 * 3600, "exit": 0},
            {"run": 2, "sha": c2, "target": "overlay", "seconds": 7200, "exit": 0},
            {"run": 1, "sha": self.c1, "target": "canon", "seconds": 20 * 3600, "exit": 0},
            {"run": 2, "sha": c2, "target": "canon", "seconds": 5 * 3600, "exit": 0},
        ]
        rep = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2)["targets"]}
        self.assertEqual(rep["overlay"]["counted_s"], 7200)
        self.assertEqual(rep["overlay"]["stale_s"], 20 * 3600)
        self.assertFalse(rep["overlay"]["meets_24h"])
        self.assertEqual(rep["canon"]["counted_s"], 25 * 3600)
        self.assertTrue(rep["canon"]["meets_24h"])

    def test_a_crash_on_current_code_fails_and_an_old_one_does_not(self):
        write(self.code, "crates/netguard/src/lib.rs", "// fixed\n")
        c2 = self.commit("fix")
        recs = [{"run": 1, "sha": self.c1, "target": "canon", "seconds": 60, "exit": 1},
                {"run": 2, "sha": c2, "target": "canon", "seconds": 30 * 3600, "exit": 0}]
        rep = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2)["targets"]}
        self.assertTrue(rep["canon"]["meets_24h"])
        recs.append({"run": 3, "sha": c2, "target": "canon", "seconds": 60, "exit": 1})
        rep = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2)["targets"]}
        self.assertEqual(rep["canon"]["crashes"], [3])
        self.assertFalse(rep["canon"]["meets_24h"])

    def test_a_run_with_an_unknown_end_is_shown_until_a_person_explains_it(self):
        jobs = [{"name": "fuzz (canon)", "conclusion": "failure"}, {"name": "fuzz (jwt)", "conclusion": "failure"},
                {"name": "fuzz (pack)", "conclusion": "success"}, {"name": "covert", "conclusion": "failure"}]
        self.assertEqual(hours.without_result(jobs, {"jwt"}), ["canon"], "jwt left its line: a crash, not unknown")
        self.assertEqual(hours.without_result(jobs, {"jwt"}, passed=True), ["pack"])
        recs = [{"run": 1, "sha": self.c1, "target": "canon", "seconds": 30 * 3600, "exit": 0},
                {"run": 2, "sha": self.c1, "target": "canon", "seconds": 0, "exit": hours.UNKNOWN}]
        why = {"target": "canon", "run": 2, "rationale": "the runner was lost", "by": "owner"}
        for carry, meets in [([], False), ([{**why, "by": ""}], False), ([{**why, "run": 3}], False), ([why], True)]:
            row = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), self.c1, carry)["targets"]}["canon"]
            self.assertEqual((row["meets_24h"], row["unknown"], row["crashes"]), (meets, [] if meets else [2], []), carry)
        write(self.code, "crates/netguard/src/lib.rs", "// v2\n")
        c2 = self.commit("netguard")
        row = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2)["targets"]}["canon"]
        self.assertEqual(row["unknown"], [], "it says nothing about code that has changed since")

    def test_hours_carry_over_only_with_a_rationale_and_an_author(self):
        write(self.code, "crates/policy/src/lib.rs", "// v2\n")
        c2 = self.commit("policy")
        old, new = self.fp("overlay", self.c1), self.fp("overlay", c2)
        recs = [{"run": 1, "sha": self.c1, "target": "overlay", "seconds": 30 * 3600, "exit": 0}]
        for carry, want in [([], 0), ([{"target": "overlay", "from": old, "to": new, "rationale": ""}], 0),
                            ([{"target": "overlay", "from": old, "to": new, "rationale": "r", "by": "owner"}], 30 * 3600)]:
            rep = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2, carry)["targets"]}
            self.assertEqual(rep["overlay"]["carried_s"], want, carry)
        # What went wrong on the older code comes along with its hours.
        carry = [{"target": "overlay", "from": old, "to": new, "rationale": "r", "by": "owner"}]
        for exit, crashes, unknown in [(0, [], []), (77, [9], []), (hours.UNKNOWN, [], [9])]:
            more = recs + [{"run": 8, "sha": self.c1, "target": "overlay", "seconds": 30 * 3600, "exit": 0},
                           {"run": 9, "sha": self.c1, "target": "overlay", "seconds": 5, "exit": exit}]
            row = {t["target"]: t for t in hours.report(more, hours.Repo(self.code), c2, carry)["targets"]}["overlay"]
            self.assertEqual((row["crashes"], row["unknown"], row["meets_24h"]), (crashes, unknown, exit == 0))

    def bundle(self, sha, dirty=False):
        b = os.path.join(self.root, "bundle")
        write(b, "bin/canon", "binary")
        self.bin = hashlib.sha256(b"binary").hexdigest()
        m = {"commit": sha, "dirty": dirty, "host": "test", "targets": {"canon": self.bin}}
        self.digest = hashlib.sha256(campaign.canonical(m)).hexdigest()
        write(b, "manifest.json", json.dumps(m))
        write(b, "bundle-digest.txt", self.digest)
        return b

    def task(self, where, n, **over):
        r = {"schema": "broker.fuzz-task/v1", "target": "canon", "task": n, "bundle": self.digest,
             "binary_sha256": self.bin, "seconds": 13 * 3600, "exit": 0, "crashes": 0, **over}
        write(self.root, f"run/{where}/canon.{n}.json", json.dumps(r))

    def take(self, bundle, ledger):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            hours.import_tasks(argparse.Namespace(fetched=os.path.join(self.root, "run/out"), bundle=bundle, ledger=ledger))
        return out.getvalue()

    def test_imported_tasks_count_for_the_bundles_commit_only_and_once(self):
        b, ledger = self.bundle(self.c1), os.path.join(self.root, "l.jsonl")
        self.task("out", 0)
        self.task("out", 1)
        self.task("out", 2, bundle="another")
        self.task("out", 3, binary_sha256="another")
        self.task("rejected", 4)
        said = self.take(b, ledger)
        self.assertIn("2 of other binaries", said)
        self.assertIn("1 rejected slices", said)
        self.take(b, ledger)
        recs = hours.load(ledger)
        self.assertEqual([(r["sha"], r["seconds"], r["exit"]) for r in recs], [(self.c1, 13 * 3600, 0)] * 2)
        row = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), self.c1)["targets"]}["canon"]
        self.assertTrue(row["meets_24h"])
        write(self.code, "crates/netguard/src/lib.rs", "// v2\n")
        c2 = self.commit("netguard")
        row = {t["target"]: t for t in hours.report(recs, hours.Repo(self.code), c2)["targets"]}["canon"]
        self.assertEqual((row["counted_s"], row["stale_s"]), (0, 26 * 3600))

    def test_a_crash_in_a_slice_set_aside_fails_the_collection(self):
        b = self.bundle(self.c1)
        self.task("out", 0)
        a = argparse.Namespace(fetched=os.path.join(self.root, "run/out"), bundle=b, out=None)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(hours.campaign.collect(a), 0)
            self.task("rejected", 1, exit=77)
            self.assertEqual(hours.campaign.collect(a), 1)

    def test_an_imported_crash_or_abnormal_end_is_not_clean(self):
        b, ledger = self.bundle(self.c1), os.path.join(self.root, "l.jsonl")
        self.task("out", 0, seconds=30 * 3600)
        for n, over in ((1, {"exit": 77}), (2, {"crashes": 1})):
            self.task("out", n, **over)
        self.take(b, ledger)
        row = {t["target"]: t for t in hours.report(hours.load(ledger), hours.Repo(self.code), self.c1)["targets"]}["canon"]
        self.assertEqual(len(row["crashes"]), 2)
        self.assertFalse(row["meets_24h"])

    def test_what_a_rejected_slice_found_is_imported_unless_somebody_explained_it(self):
        b, ledger = self.bundle(self.c1), os.path.join(self.root, "l.jsonl")
        self.task("out", 0, seconds=30 * 3600)
        self.task("rejected", 1)
        self.task("rejected", 2, exit=70, crashes=1, triage="the computer had no memory left; replays in 4 ms")
        self.assertIn("2 rejected slices", self.take(b, ledger))
        def row():
            rows = hours.report(hours.load(ledger), hours.Repo(self.code), self.c1)["targets"]
            return {t["target"]: t for t in rows}["canon"]
        self.assertEqual((row()["crashes"], row()["meets_24h"]), ([], True))
        self.task("rejected", 3, exit=77, crashes=1)
        self.take(b, ledger)
        self.assertEqual((len(row()["crashes"]), row()["counted_s"], row()["meets_24h"]), (1, 30 * 3600, False))

    def test_a_bundle_of_uncommitted_code_is_refused(self):
        b = self.bundle(self.c1, dirty=True)
        self.task("out", 0)
        with self.assertRaises(SystemExit):
            self.take(b, os.path.join(self.root, "l.jsonl"))

    def test_log_lines_parse_and_the_echo_template_does_not(self):
        log = ('fuzz (canon)\tFuzz\t2026Z echo "$t: ${ran} s this run (exit $status), ..."\n'
               "fuzz (canon)\tFuzz\t2026Z canon: 7201 s this run (exit 0), 166 h 13 min in total\n"
               "fuzz (jwt)\tFuzz\t2026Z jwt: 12 s this run (exit 1), 0 h 0 min in total\n")
        self.assertEqual(hours.parse_log(log), [("canon", 7201, 0), ("jwt", 12, 1)])


if __name__ == "__main__":
    unittest.main()
