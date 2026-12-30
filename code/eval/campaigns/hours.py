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
      least that often and commit the ledger. A job that failed and left no
      such line (a lost runner, a failed build) is recorded too, with no
      hours and exit "unknown": nobody can say that it found nothing.

  hours.py import DIR --bundle BUNDLE --ledger FILE
      Merge the task records of a campaign run elsewhere (`soak.py`, or
      `cmesh fetch`) into FILE, under the commit BUNDLE was built from. Only
      records of exactly these binaries are taken, and a bundle built from
      uncommitted changes is refused: no commit describes it. Tasks that
      crashed or ended abnormally are kept, so that `report` shows them.

  hours.py report --ledger FILE [--ledger FILE ...] [--at REV] [--carry FILE] [--json]
      For each fuzz target at REV (default HEAD): the clean seconds from runs
      whose commit has the same fingerprint for that target as REV, the
      seconds on other fingerprints (stale), and every non-zero exit on the
      current fingerprint (an unresolved crash). Exits 1 if any target is
      under 24 h, has an unresolved crash or a run with an unknown end.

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
person writes; this script never writes one. The same file explains a run
with an unknown end: {"target", "run", "rationale", "by"}.

The report is an evidence record, not a verdict: whether hours count toward
M4 E1 is decided by the M4 Release-Gate Evidence Matrix and its owners.
Standard library only.
"""
import argparse
import functools
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import campaign  # noqa: E402

CODE = os.path.dirname(os.path.dirname(HERE))
GATE_SECONDS = 24 * 3600
UNKNOWN = "unknown"  # the exit of a job that failed and left no result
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
        # A commit never changes, so each question is put to git once.
        for f in ("oid", "show", "crates", "lock", "dep_lines"):
            setattr(self, f, functools.lru_cache(maxsize=None)(getattr(self, f)))

    def oid(self, rev, path):
        r = git("rev-parse", "--verify", "--quiet", f"{rev}:{self.prefix}{path}", cwd=self.code, check=False)
        return r.stdout.strip() if r.returncode == 0 else None

    def show(self, rev, path):
        r = git("show", f"{rev}:{self.prefix}{path}", cwd=self.code, check=False)
        return r.stdout if r.returncode == 0 else None

    def crates(self, rev):
        """Workspace crate name -> directory: every directory of crates/,
        whether or not the root [workspace.dependencies] names it."""
        r = git("ls-tree", "--full-tree", "--name-only", f"{rev}:{self.prefix}crates", cwd=self.code, check=False)
        out = {}
        for d in r.stdout.split():
            m = re.search(r'^name\s*=\s*"([^"]+)"', self.show(rev, f"crates/{d}/Cargo.toml") or "", re.M)
            out[m.group(1) if m else d] = f"crates/{d}"
        return out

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

    def compiled_in(self, rev, code):
        """The files outside `code` (a crate's src/ or a target) that it
        includes in what is built: the default policies, the built-in
        profiles, an example a target begins with."""
        r = git("grep", "-E", r'include_(str|bytes)!\("', rev, "--", code, cwd=self.code, check=False)
        out = set()
        for line in r.stdout.splitlines():
            src, _, text = line[len(rev) + 1:].partition(":")
            for name in re.findall(r'include_(?:str|bytes)!\("([^"]+)"', text):
                p = os.path.normpath(os.path.join(os.path.dirname(src), name))
                if not p.startswith(f"{code}/"):
                    out.add(p)
        return sorted(out)

    def fingerprint(self, target, rev):
        """None if the target does not exist at `rev`. Parts: the target's
        source and the files it includes, the fuzz crate's dependency lines, and every package the
        target can reach in tests/fuzz/Cargo.lock: a workspace crate by its
        src/ tree, Cargo.toml and the files it includes from elsewhere, any other by name, version, source and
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
        parts += [f"target {p} {self.oid(rev, p)}"
                  for p in self.compiled_in(rev, f"tests/fuzz/fuzz_targets/{target}.rs")]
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
                parts += [f"{name} {p} {self.oid(rev, p)}" for p in self.compiled_in(rev, f"{crates[name]}/src")]
            elif "source" not in pkg:
                # Local code this script cannot find: only the same code/ matches.
                parts.append(f"unresolved {name} at {self.oid(rev, '')}")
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
        for k in sorted(uniq, key=lambda k: (str(k[0]), k[1])):
            f.write(json.dumps(uniq[k], sort_keys=True) + "\n")


def gh(*args):
    r = subprocess.run(["gh", *args], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else None


def without_result(jobs, seen, passed=False):
    """Targets without a line in `seen` whose job did not pass (or did)."""
    ended = [j for j in jobs if j["conclusion"] != "skipped" and (j["conclusion"] == "success") == passed]
    named = {m.group(1) for j in ended if (m := re.fullmatch(r"fuzz \(([a-z0-9_]+)\)", j["name"]))}
    return sorted(named - set(seen))


def fetch(args):
    have = load(args.ledger)
    done = {}
    for r in have:
        done.setdefault(r["run"], set()).add(r["target"])
    runs = json.loads(subprocess.run(
        ["gh", "run", "list", "--repo", args.repo, "--workflow", args.workflow, "--limit", str(args.limit),
         "--json", "databaseId,headSha,createdAt,status,conclusion,attempt"], capture_output=True, text=True, check=True).stdout)
    added = 0
    for run in runs:
        n, repo = str(run["databaseId"]), ("--repo", args.repo)
        seen = done.get(run["databaseId"], set())
        if run["status"] != "completed" or seen and run["conclusion"] == "success":
            continue
        if run.get("attempt", 1) > 1:
            print(f"run {n}: run again {run['attempt'] - 1} times; only the last is read, so look at the others", file=sys.stderr)
        jobs = json.loads(gh("run", "view", n, *repo, "--json", "jobs") or '{"jobs": []}')["jobs"]
        if not jobs:
            print(f"run {n}: its jobs could not be read; fetch again", file=sys.stderr)
            continue
        new = []
        if not seen:
            # One missing job log makes the log of the whole run unreadable.
            text = gh("run", "view", n, *repo, "--log")
            if text is None:
                text = "\n".join(gh("run", "view", *repo, "--job", str(j["databaseId"]), "--log") or "" for j in jobs)
            new = parse_log(text)
        known = seen | {t for t, _, _ in new}
        for t in without_result(jobs, known, passed=True):
            print(f"run {n}: no result of {t} could be read though its job passed; its hours are not counted", file=sys.stderr)
        lost = without_result(jobs, known)
        for t in lost:
            print(f"run {n}: the job of {t} failed and left no result", file=sys.stderr)
        for t, s, e in new + [(t, 0, UNKNOWN) for t in lost]:
            have.append({"run": run["databaseId"], "sha": run["headSha"], "date": run["createdAt"][:10],
                         "target": t, "seconds": s, "exit": e})
            added += 1
    save(args.ledger, have)
    print(f"{added} records added, {len(have)} in {args.ledger}")


def task_records(fetched, bundle, aside=False):
    """(ledger records, records of other binaries) from a campaign's tasks."""
    manifest, digest = campaign.load_bundle(bundle)
    if manifest["dirty"]:
        raise SystemExit("the bundle was built from uncommitted changes: its hours belong to no commit")
    out, foreign = [], 0
    for path, r in campaign.records(fetched):
        t = r.get("target")
        if r.get("bundle") != digest or t not in manifest["targets"] or r.get("binary_sha256") != manifest["targets"][t]:
            foreign += 1
            continue
        bad = campaign.finding(r, aside)
        out.append({"run": f"{digest[:12]}-{r['task']}", "sha": manifest["commit"],
                    "date": time.strftime("%Y-%m-%d", time.gmtime(os.path.getmtime(path))),
                    "target": t, "seconds": int(r["seconds"]), "exit": (r.get("exit") or 1) if bad else 0})
    return out, foreign


def import_tasks(args):
    new, foreign = task_records(args.fetched, args.bundle)
    # soak.py moves slices it does not count beside its results. Their hours
    # stay out; what they found does not.
    beside = campaign.set_aside(args.fetched)
    found = [r for r in task_records(beside, args.bundle, aside=True)[0] if r["exit"] != 0]
    new += found
    save(args.ledger, load(args.ledger) + new)
    print(f"{len(new)} records of this bundle, {sum(r['exit'] != 0 for r in new)} of them not clean; "
          f"{foreign} of other binaries left out; {len(load(args.ledger))} in {args.ledger}")
    aside = len(list(campaign.records(beside))) - len(found)
    if aside:
        print(f"{aside} rejected slices beside {args.fetched} were not imported: say why in the evidence note")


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
        carried = {c["from"] for c in carry if c.get("target") == t and "from" in c and c.get("to") == now
                   and c.get("rationale") and c.get("by")}
        explained = {c["run"] for c in carry if c.get("target") == t and "run" in c
                     and c.get("rationale") and c.get("by")}
        row = {"target": t, "fingerprint": now, "counted_s": 0, "carried_s": 0, "stale_s": 0,
               "runs": 0, "crashes": [], "unknown": [], "stale": {}}
        for r in records:
            if r["target"] != t:
                continue
            fp = repo.fingerprint(t, r["sha"])
            if r["exit"] == UNKNOWN:
                if (fp == now or fp in carried) and r["run"] not in explained:
                    row["unknown"].append(r["run"])
            elif (fp == now or fp in carried) and r["exit"] != 0:
                row["crashes"].append(r["run"])
            elif fp == now:
                row["counted_s"] += r["seconds"]
                row["runs"] += 1
            elif fp in carried:
                row["carried_s"] += r["seconds"]
            else:
                row["stale_s"] += r["seconds"]
                if fp is not None:
                    st = row["stale"].setdefault(fp, {"seconds": 0, "last_sha": r["sha"], "changed": changed(repo, fp, now)})
                    st["seconds"] += r["seconds"]
        row["stale"] = sorted(row["stale"].values(), key=lambda x: -x["seconds"])
        row["meets_24h"] = row["counted_s"] + row["carried_s"] >= GATE_SECONDS and not row["crashes"] and not row["unknown"]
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
    i = sub.add_parser("import")
    i.add_argument("fetched")
    i.add_argument("--bundle", required=True)
    i.add_argument("--ledger", required=True)
    r = sub.add_parser("report")
    r.add_argument("--ledger", required=True, action="append")
    r.add_argument("--at", default="HEAD")
    r.add_argument("--carry")
    r.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.cmd == "fetch":
        return fetch(a)
    if a.cmd == "import":
        return import_tasks(a)
    carry = json.load(open(a.carry, encoding="utf-8")) if a.carry else []
    rep = report([r for f in a.ledger for r in load(f)], Repo(), a.at, carry)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"at {rep['at'][:12]}; hours count only on each target's current fingerprint")
        for t in rep["targets"]:
            flag = "ok " if t["meets_24h"] else "NO "
            print(f"{flag} {t['target']:18} {t['counted_s'] / 3600:7.1f} h counted  {t['carried_s'] / 3600:6.1f} h carried"
                  f"  {t['stale_s'] / 3600:7.1f} h stale  {t['runs']:3} runs"
                  + (f"  CRASH runs {t['crashes']}" if t["crashes"] else "")
                  + (f"  UNKNOWN END of runs {t['unknown']}" if t["unknown"] else ""))
            for st in t["stale"][:2]:
                print(f"      stale {st['seconds'] / 3600:6.1f} h (last at {st['last_sha'][:8]}): changed {', '.join(st['changed'])}")
    sys.exit(0 if all(t["meets_24h"] for t in rep["targets"]) else 1)


if __name__ == "__main__":
    main()
