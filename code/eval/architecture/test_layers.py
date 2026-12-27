#!/usr/bin/env python3
"""layers.py says no when it should (ADR-091). Standard library only."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layers  # noqa: E402

LAYERS = [
    {"name": "low", "modules": ["a"]},
    {"name": "high", "modules": ["b", "c"], "circle": ["b", "c"]},
]
GOOD = {"a": set(), "b": {"a", "c"}, "c": {"b"}}


class Modules(unittest.TestCase):
    def test_good(self):
        self.assertEqual(layers.judge_modules(LAYERS, GOOD), [])

    def test_upwards(self):
        bad = layers.judge_modules(LAYERS, GOOD | {"a": {"b"}})
        self.assertIn("module a (low) may not use b (high)", bad)

    def test_new_circle_and_one_that_is_gone(self):
        self.assertEqual(len(layers.judge_modules(LAYERS, GOOD | {"c": set()})), 1)
        flat = [{"name": "all", "modules": ["a", "b", "c"]}]
        self.assertEqual(len(layers.judge_modules(flat, GOOD)), 1)

    def test_without_a_place(self):
        self.assertIn("module d has no layer", layers.judge_modules(LAYERS, GOOD | {"d": set()}))
        self.assertIn("module c is gone", layers.judge_modules(LAYERS, {"a": set(), "b": {"a"}}))


class Crates(unittest.TestCase):
    def test_all(self):
        may = {"x": [], "y": ["x"]}
        self.assertEqual(layers.judge_crates(may, {"x": set(), "y": {"x"}}), [])
        self.assertEqual(layers.judge_crates(may, {"x": {"y"}, "y": {"x"}}), ["crate x may not use y"])
        self.assertEqual(len(layers.judge_crates(may, {"x": set(), "y": set()})), 1)
        self.assertEqual(len(layers.judge_crates(may, {"x": set(), "y": {"x"}, "z": set()})), 1)


class Source(unittest.TestCase):
    def test_what_a_file_uses(self):
        src = """
use crate::one::{A, b::C};
use crate::{two, three::{self, D}, four as other};
use std::crate_name;
// crate::comment::x
fn f() { crate::five::g(super::six::H) }
#[cfg(test)]
mod tests {
    use crate::seven;
}
"""
        self.assertEqual(layers.used(src, 1), {"one", "two", "three", "four", "five", "six"})
        self.assertEqual(layers.used("use super::x; use super::super::y;", 2), {"y"})

    def test_a_tree(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "a"))
            for name, text in {
                "lib.rs": "mod a; mod b;",
                "a.rs": "mod inner;",
                "a/inner.rs": "use super::super::b;",
                "a/tests.rs": "use crate::c;",
                "b.rs": "",
                "c.rs": "",
            }.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
            self.assertEqual(layers.modules(d), {"a": {"b"}, "b": set(), "c": set()})


if __name__ == "__main__":
    unittest.main()
