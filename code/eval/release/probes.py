#!/usr/bin/env python3
"""The probe rows of the newer surfaces, checked against the tests (ADR-090).

`tests/conformance/probes.toml` names, for each surface added after the first
twelve categories, the tests that try what is out of policy, the control that
shows the same way open when it is allowed, and where the reason is read from
the record. A list like that goes stale without anyone noticing, so:

  probes.py --check
      Fails when a row lacks a part, or names a test that does not exist, is
      not a test, or is #[ignore]d; when a surface claims "row" without a test
      that reads one; and when the vault's table is not the one below.

  probes.py --table [--write]
      Prints the table for the vault note, or puts it there.

  probes.py --log FILE [--log FILE ...]
      FILE is the output of `cargo test`; give one per operating system. For
      each row:
        passed     every test it names passed
        elsewhere  what did not run is for another operating system, and
                   nothing out of policy, or no control, is left
        NOT RUN    a test did not run although it is for this system
        FAILED
      Tests that are for another system are named also when the row passed.
      Exits 1 for NOT RUN and FAILED, and for a test binary without a result.

A test that finds its prerequisites missing prints "skipped:" and passes, so
a passed row says no more than its tests do; `gap` says what is known of that.

The rows are evidence, not a verdict. Standard library only.
"""
import argparse
import os
import re
import sys
import tomllib

CODE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROWS = "tests/conformance/probes.toml"
NOTE = "../90-build/evaluation/Conformance Probe Matrix.md"
BEGIN, END = "<!-- probes.toml: begin -->", "<!-- probes.toml: end -->"
TESTS = ("denied", "control", "recorded")
RECORD = {"row": "yes", "verifier": "the check's own answer", "partly": "partly", "no": "**no**"}
SYSTEMS = {"macos": "macOS", "linux": "Linux"}
KEYS = {"id", "surface", "adr", "category", "out_of_policy", "denied", "control", "record", "recorded", "gap"}


def load(code):
    with open(os.path.join(code, ROWS), "rb") as f:
        return tomllib.load(f)["probe"]


def split(name):
    """("file", "test") of a name such as `m5_exec::x` or `brokerd/src/a::x`."""
    where, _, test = name.rpartition("::")
    return ("crates/" if "/" in where else "tests/conformance/tests/") + where + ".rs", test


def only_on(code, name):
    """The operating system `name` is built for, if it is one ("macos")."""
    path, test = split(name)
    with open(os.path.join(code, path), encoding="utf-8") as f:
        text = f.read()
    own = re.search(rf"((?:^[ \t]*(?:#\[.*\]|//.*)\n)*)^[ \t]*(?:async )?fn {re.escape(test)}\(\)", text, re.M)
    m = re.search(r'^#!\[cfg\(target_os = "(\w+)"\)\]', text, re.M) or own and re.search(r'#\[cfg\(target_os = "(\w+)"\)\]', own.group(1))
    return m.group(1) if m else None


def fault(code, name):
    """Why `name` is no test that runs by itself, or None."""
    path, test = split(name)
    try:
        with open(os.path.join(code, path), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return f"{name}: no file {path}"
    m = re.search(rf"((?:^[ \t]*(?:#\[.*\]|///.*|//.*)\n)*)^[ \t]*(?:async )?fn {re.escape(test)}\(\)", text, re.M)
    if not m:
        return f"{name}: no such function in {path}"
    attributes = [line.strip() for line in m.group(1).splitlines() if line.strip().startswith("#[")]
    if not any(re.match(r"#\[(tokio::)?test\b", a) for a in attributes):
        return f"{name}: not a test"
    if any(re.match(r"#\[(ignore|cfg_attr\(.*\bignore\b)", a) for a in attributes):
        return f"{name}: ignored, so it does not run by itself"
    return None


def check(code, rows):
    out, ids = [], set()
    for r in rows:
        who = r.get("id", "a row without an id")
        if who in ids:
            out.append(f"{who}: twice")
        ids.add(who)
        out += [f"{who}: unknown key {k}" for k in sorted(set(r) - KEYS)]
        for k in ("surface", "adr", "out_of_policy", "denied", "control"):
            if not r.get(k):
                out.append(f"{who}: no {k}")
        if not all(isinstance(c, int) and 1 <= c <= 12 for c in r.get("category", [0])):
            out.append(f"{who}: categories are numbers from 1 to 12")
        if r.get("record") not in RECORD:
            out.append(f"{who}: record is one of {', '.join(RECORD)}")
        if r.get("record") == "row" and not r.get("recorded"):
            out.append(f"{who}: says that its refusals are on the record and names no test that reads them")
        if r.get("record") == "partly" and not r.get("recorded"):
            out.append(f"{who}: partly on the record, and names no test that reads any of it: that is no")
        if r.get("record") in ("partly", "no") and not r.get("gap"):
            out.append(f"{who}: not all on the record, and does not say what is missing")
        wrong = [why for k in TESTS for n in r.get(k, []) if (why := fault(code, n))]
        out += [f"{who}: {why}" for why in wrong]
        if not wrong:
            for system in {only_on(code, n) for k in TESTS for n in r.get(k, [])} - {None}:
                if SYSTEMS.get(system, system) not in r.get("gap", ""):
                    out.append(f"{who}: names a test for {system} only, and its gap does not say so")
    return out


def table(rows):
    out = ["| # | Surface | Decision | Cat. | Out of policy | Tried by | On the record | What the row does not show |",
           "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        tried = {}
        for n in r["denied"]:
            where, _, test = n.rpartition("::")
            tried.setdefault(where, []).append(test)
        by = ", ".join(f"`{w}` ({len(t)})" for w, t in tried.items())
        cells = [r["id"], r["surface"], ", ".join(r["adr"]), ", ".join(map(str, r["category"])) or "–",
                 r["out_of_policy"], by, RECORD[r["record"]], r.get("gap", "–")]
        out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(out)


def placed(note, rows):
    """`note` with the table between its two marks, or None without them."""
    a, b = note.find(BEGIN), note.find(END)
    return None if a < 0 or b < a else f"{note[:a]}{BEGIN}\n{table(rows)}\n{note[b:]}"


def outcomes(text):
    """({(test binary or crate, test): "ok" | "FAILED" | "ignored"},
    how many test binaries began and gave no result)

    A count, because the two kinds of lines may change places in a CI log."""
    out, where, open_ = {}, "", 0
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if m := re.search(r"Running (?:unittests )?(\S+) \(\S*/deps/(\S+?)-[0-9a-f]+(?:\.exe)?\)", line):
            where = m.group(2)
            open_ += 1
        elif re.search(r"\bDoc-tests \w", line):
            open_ += 1
        elif re.search(r"\btest result: (ok|FAILED)\.", line):
            open_ -= 1
        elif m := re.search(r"\btest (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)\b", line):
            key = where, m.group(1).rpartition("::")[2]
            if out.get(key) != "FAILED":
                out[key] = m.group(2)
    return out, max(open_, 0)


def result(name, seen):
    path, test = split(name)
    if path.startswith("crates/"):
        crate = path.split("/")[1].replace("-", "_")
        binaries = {crate, crate.removesuffix("_cli")}
    else:
        binaries = {os.path.basename(path)[:-3]}
    got = {v for (b, t), v in seen.items() if t == test and b in binaries}
    return "FAILED" if "FAILED" in got else "ok" if "ok" in got else "not run"


def judge(rows, seen, system_of):
    """[(row, "passed" | "elsewhere" | "NOT RUN" | "FAILED", tests to name)];
    `system_of(name)` is the system a test is for, or None."""
    names = {n for r in rows for k in TESTS for n in r.get(k, [])}
    got = {n: result(n, seen) for n in names}
    # A test for one system that ran says that the log is from there.
    here = {system_of(n) for n in names if got[n] != "not run"} - {None}
    out = []
    for r in rows:
        mine = list(dict.fromkeys(n for k in TESTS for n in r.get(k, [])))
        failed = [n for n in mine if got[n] == "FAILED"]
        missing = [n for n in mine if got[n] == "not run"]
        lost = [n for n in missing if system_of(n) is None or system_of(n) in here]
        tried = all(any(got[n] == "ok" for n in r[k]) for k in ("denied", "control"))
        if failed:
            out.append((r, "FAILED", failed))
        elif lost:
            out.append((r, "NOT RUN", lost))
        else:
            out.append((r, "passed" if tried else "elsewhere", missing))
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", action="store_true")
    p.add_argument("--table", action="store_true")
    p.add_argument("--write", action="store_true")
    p.add_argument("--log", action="append", default=[])
    p.add_argument("--code", default=CODE, help=argparse.SUPPRESS)
    a = p.parse_args()
    rows, note = load(a.code), os.path.join(a.code, NOTE)
    if a.log:
        seen, bad = {}, False
        for path in a.log:
            with open(path, encoding="utf-8", errors="replace") as f:
                got, unfinished = outcomes(f.read())
            for k, v in got.items():
                seen[k] = v if seen.get(k) != "FAILED" else "FAILED"
            if unfinished:
                bad = True
                print(f"{path}: {unfinished} test binaries began and gave no result")
        judged = judge(rows, seen, lambda n: only_on(a.code, n))
        for r, verdict, tests in judged:
            print(f"{r['id']:4} {verdict:9} {r['surface']}" + (f"  ({'failed' if verdict == 'FAILED' else 'not run' if verdict == 'NOT RUN' else 'for another system'}: {', '.join(tests)})" if tests else ""))
        sys.exit(bad or any(v in ("FAILED", "NOT RUN") for _, v, _ in judged))
    faults = check(a.code, rows)
    if a.table and not faults:
        if not a.write:
            print(table(rows))
            return
        with open(note, encoding="utf-8") as f:
            new = placed(f.read(), rows)
        if new is None:
            sys.exit(f"no marks in {note}")
        with open(note, "w", encoding="utf-8") as f:
            f.write(new)
        return
    if a.check and not faults:
        with open(note, encoding="utf-8") as f:
            text = f.read()
        if placed(text, rows) != text:
            faults = ["the vault's table is not the one of probes.toml: run probes.py --table --write"]
    for f in faults:
        print(f, file=sys.stderr)
    if not faults:
        print(f"{len(rows)} probe rows, {len({n for r in rows for k in TESTS for n in r.get(k, [])})} tests named, all there")
    sys.exit(1 if faults else 0)


if __name__ == "__main__":
    main()
