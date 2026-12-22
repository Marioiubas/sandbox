#!/usr/bin/env python3
"""Fuzzing hours tied to the code they exercised (roadmap Phase 17, ADR-073).

The nightly workflow keeps one running total per target. That total never
resets, so hours spent on an old version of a parser would be counted for
its new version. M4 E1 forbids exactly that: hours count only for the code
the target exercises now, unless a coverage rationale carries them over.

  hours.py fetch  --repo OWNER/NAME [--workflow fuzz-nightly.yml] [--limit N] --ledger FILE
      Read the per-run lines ("<target>: <s> s this run (exit <code>)") from
      the logs of the workflow's runs, with each run's commit, and merge them
      into FILE (JSON lines, one record per target per run, sorted, no
      duplicates). Logs expire (90 days on public repositories), so fetch at
      least that often and commit the ledger.

  hours.py report --ledger FILE [--at REV] [--carry FILE] [--json]
      For each fuzz target at REV (default HEAD): the clean seconds from runs
      whose commit has the same fingerprint for that target as REV, the
      seconds on other fingerprints (stale), and every non-zero exit on the
      current fingerprint (an unresolved crash). Exits 1 if any target is
      under 24 h or has an unresolved crash.

A target's fingerprint at a commit covers: the target's source file, the
fuzz crate's [dependencies] and the root [workspace.dependencies] lines for
the packages it reaches (they choose features, which no lockfile records),
and every package the target can reach
through tests/fuzz/Cargo.lock from the crates it names (a workspace crate
by the git ids of its src/ and Cargo.toml, any other by version, source and
checksum). Any change in any of them makes earlier hours stale. That is
deliberately coarse: it may discard hours a reviewer would keep, never the
reverse. Hours are carried across fingerprints only by an entry in the
carry-over file ({"target", "from", "to", "rationale", "by"}), which a
person writes; this script never writes one.

The report is an evidence record, not a verdict: whether hours count toward
M4 E1 is decided by the M4 Release-Gate Evidence Matrix and its owners.
Standard library only.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = os.path.dirname(os.path.dirname(HERE))
GATE_SECONDS = 24 * 3600
RUN_LINE = re.compile(r"\b([a-z0-9_]+): (\d+) s this run \(exit (\d+)\)")


def git(*args, cwd=CODE, check=True):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r


class Repo:
    """Reads files of `code/` at any commit, through git only."""

    def __init__(self, code=CODE):
        self.code = code
        self.prefix = git("rev-parse", "--show-prefix", cwd=code).stdout.strip()
        self._fp = {}
        self.parts = {}

    def oid(self, rev, path):
        r = git("rev-parse", "--verify", "--quiet", f"{rev}:{self.prefix}{path}", cwd=self.code, check=False)
        return r.stdout.strip() if r.returncode == 0 else None

    def show(self, rev, path):
        r = git("show", f"{rev}:{self.prefix}{path}", cwd=self.code, check=False)
        return r.stdout if r.returncode == 0 else None

    def crates(self, rev):
        """Workspace crate name -> directory, from the root Cargo.toml."""
        text = self.show(rev, "Cargo.toml") or ""
        return dict(re.findall(r'^([A-Za-z0-9_-]+)\s*=\s*\{\s*path\s*=\s*"(crates/[A-Za-z0-9_-]+)"', text, re.M))

    def lock(self, rev):
        """tests/fuzz/Cargo.lock as {name: [package, ...]}."""
        pkgs, cur, key = {}, None, None
        for line in (self.show(rev, "tests/fuzz/Cargo.lock") or "").splitlines():
            s = line.strip()
            if s == "[[package]]":
                cur = {"dependencies": []}
                continue
            if cur is None or not s or s.startswith("#"):
                continue
            m = re.match(r'(\w+) = "(.*)"$', s)
            if m:
                cur[m.group(1)] = m.group(2)
                if m.group(1) == "name":
                    pkgs.setdefault(m.group(2), []).append(cur)
            elif s.startswith("dependencies = ["):
                key = "dependencies"
            elif key and s.startswith('"'):
                cur[key].append(s.strip('",'))
            elif s == "]":
                key = None
        return pkgs

    def dep_lines(self, rev, path, section):
        """{package: line} from one dependency section of a Cargo.toml
        (features chosen there change what is built)."""
        out, on = {}, False
        for line in (self.show(rev, path) or "").splitlines():
            if line.startswith("["):
                on = line.strip() == section
            elif on and (m := re.match(r"\s*([A-Za-z0-9_-]+)\s*[.=]", line)):
                out[m.group(1)] = line.strip()
        return out

    def fingerprint(self, target, rev):
        """None if the target does not exist at `rev`. Parts: the target's
        source, the fuzz crate's dependency lines, and every package the
        target can reach in tests/fuzz/Cargo.lock: a workspace crate by its
        src/ tree and Cargo.toml, any other by name, version, source and
        checksum. A crate named but absent from the lock is recorded as such."""
        key = (target, rev)
        if key in self._fp:
            return self._fp[key]
        src = self.show(rev, f"tests/fuzz/fuzz_targets/{target}.rs")
        if src is None:
            self._fp[key] = None
            return None
        crates, lock = self.crates(rev), self.lock(rev)
        chosen = {"fuzz-dependency": self.dep_lines(rev, "tests/fuzz/Cargo.toml", "[dependencies]"),
                  "workspace-dependency": self.dep_lines(rev, "Cargo.toml", "[workspace.dependencies]")}
        by_ident = {n.replace("-", "_"): n for n in lock}
        todo = {"libfuzzer-sys"} | {by_ident[m] for m in re.findall(r"\b([a-z_][a-z0-9_]*)::", src) if m in by_ident}
        seen, parts = set(), [f"target {self.oid(rev, f'tests/fuzz/fuzz_targets/{target}.rs')}"]
        while todo:
            ref = todo.pop()
            if ref in seen:
                continue
            seen.add(ref)
            name, _, version = ref.partition(" ")
            version = version.split(" ")[0]
            cands = [p for p in lock.get(name, []) if not version or p.get("version") == version]
            if len(cands) != 1:
                parts.append(f"unresolved {ref} {len(cands)}")
                continue
            pkg = cands[0]
            parts += [f"{where} {lines[name]}" for where, lines in chosen.items() if name in lines]
            if "source" not in pkg and name in crates:
                parts.append(f"{name} {self.oid(rev, crates[name] + '/src')} {self.oid(rev, crates[name] + '/Cargo.toml')}")
            else:
                parts.append(f"{name} {pkg.get('version')} {pkg.get('source')} {pkg.get('checksum')}")
            todo |= set(pkg["dependencies"]) - seen
        fp = "sha256:" + hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()
        self._fp[key] = fp
        self.parts[fp] = set(parts)
        return fp

    def targets(self, rev):
        r = git("ls-tree", "--full-tree", "--name-only", f"{rev}:{self.prefix}tests/fuzz/fuzz_targets", cwd=self.code)
        return sorted(n[:-3] for n in r.stdout.split() if n.endswith(".rs"))


def parse_log(text):
    """(target, seconds, exit) for every per-run line of a job log."""
    out = {}
    for line in text.splitlines():
        if "${ran}" in line:  # the echo command itself
            continue
        m = RUN_LINE.search(line)
        if m:
            out[m.group(1)] = (int(m.group(2)), int(m.group(3)))
    return [(t, s, e) for t, (s, e) in sorted(out.items())]


def load(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def save(path, records):
    uniq = {(r["run"], r["target"]): r for r in records}
    with open(path, "w", encoding="utf-8") as f:
        for k in sorted(uniq):
            f.write(json.dumps(uniq[k], sort_keys=True) + "\n")


def fetch(args):
    have = load(args.ledger)
    done = {r["run"] for r in have}
    runs = json.loads(subprocess.run(
        ["gh", "run", "list", "--repo", args.repo, "--workflow", args.workflow, "--limit", str(args.limit),
         "--json", "databaseId,headSha,createdAt,status"], capture_output=True, text=True, check=True).stdout)
    added = 0
    for run in runs:
        if run["status"] != "completed" or run["databaseId"] in done:
            continue
        log = subprocess.run(["gh", "run", "view", str(run["databaseId"]), "--repo", args.repo, "--log"],
                             capture_output=True, text=True)
        if log.returncode != 0:
            print(f"run {run['databaseId']}: log unavailable ({log.stderr.strip()[:80]})", file=sys.stderr)
            continue
        for t, s, e in parse_log(log.stdout):
            have.append({"run": run["databaseId"], "sha": run["headSha"], "date": run["createdAt"][:10],
                         "target": t, "seconds": s, "exit": e})
            added += 1
    save(args.ledger, have)
    print(f"{added} records added, {len(have)} in {args.ledger}")


def changed(repo, old, new):
    """The components (crate, package, target, fuzz dependency) whose part
    differs between two fingerprints: what a coverage rationale must address."""
    a, b = repo.parts.get(old, set()), repo.parts.get(new, set())
    return sorted({" ".join(p.split(" ")[:2 if p.startswith(("fuzz-dependency", "workspace-dependency")) else 1])
                   for p in a ^ b})


def report(records, repo, rev, carry=()):
    rev = git("rev-parse", rev, cwd=repo.code).stdout.strip()
    rows = []
    for t in repo.targets(rev):
        now = repo.fingerprint(t, rev)
        carried = {c["from"] for c in carry if c.get("target") == t and c.get("to") == now
                   and c.get("rationale") and c.get("by")}
        row = {"target": t, "fingerprint": now, "counted_s": 0, "carried_s": 0, "stale_s": 0,
               "runs": 0, "crashes": [], "stale": {}}
        for r in records:
            if r["target"] != t:
                continue
            fp = repo.fingerprint(t, r["sha"])
            if fp == now and r["exit"] != 0:
                row["crashes"].append(r["run"])
            elif fp == now:
                row["counted_s"] += r["seconds"]
                row["runs"] += 1
            elif fp in carried and r["exit"] == 0:
                row["carried_s"] += r["seconds"]
            else:
                row["stale_s"] += r["seconds"]
                if fp is not None:
                    st = row["stale"].setdefault(fp, {"seconds": 0, "last_sha": r["sha"], "changed": changed(repo, fp, now)})
                    st["seconds"] += r["seconds"]
        row["stale"] = sorted(row["stale"].values(), key=lambda x: -x["seconds"])
        row["meets_24h"] = row["counted_s"] + row["carried_s"] >= GATE_SECONDS and not row["crashes"]
        rows.append(row)
    return {"version": "broker.fuzz-hours/v1", "at": rev, "gate_seconds": GATE_SECONDS, "targets": rows}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--repo", required=True)
    f.add_argument("--workflow", default="fuzz-nightly.yml")
    f.add_argument("--limit", type=int, default=200)
    f.add_argument("--ledger", required=True)
    r = sub.add_parser("report")
    r.add_argument("--ledger", required=True)
    r.add_argument("--at", default="HEAD")
    r.add_argument("--carry")
    r.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.cmd == "fetch":
        return fetch(a)
    carry = json.load(open(a.carry, encoding="utf-8")) if a.carry else []
    rep = report(load(a.ledger), Repo(), a.at, carry)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"at {rep['at'][:12]}; hours count only on each target's current fingerprint")
        for t in rep["targets"]:
            flag = "ok " if t["meets_24h"] else "NO "
            print(f"{flag} {t['target']:18} {t['counted_s'] / 3600:7.1f} h counted  {t['carried_s'] / 3600:6.1f} h carried"
                  f"  {t['stale_s'] / 3600:7.1f} h stale  {t['runs']:3} runs"
                  + (f"  CRASH runs {t['crashes']}" if t["crashes"] else ""))
            for st in t["stale"][:2]:
                print(f"      stale {st['seconds'] / 3600:6.1f} h (last at {st['last_sha'][:8]}): changed {', '.join(st['changed'])}")
    sys.exit(0 if all(t["meets_24h"] for t in rep["targets"]) else 1)


if __name__ == "__main__":
    main()
