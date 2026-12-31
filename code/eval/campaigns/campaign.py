#!/usr/bin/env python3
"""Sustained fuzzing and reproducible conformance campaigns on ComputeMesh
(ADR-064, roadmap Phase 9).

  campaign.py bundle  [--targets a,b] [--out DIR]
      Build every fuzz target (cargo +nightly fuzz build -O -a: optimised,
      with the debug assertions and overflow checks nightly has) and write a
      bundle: bin/<target>, targets.txt, seeds/, run-fuzz-task.sh, and a
      manifest naming the commit, the toolchain and each binary's SHA-256.
      The bundle digest is the SHA-256 of the canonical manifest.

  campaign.py submit  BUNDLE --hours H --require TAG [--tasks-per-target K] [--dry-run]
      Print (or run) the `cmesh submit` that fuzzes each target K times for
      H hours, one task each, collecting out/*.

  campaign.py collect FETCHED_DIR --bundle BUNDLE [--out report.json]
      Read the task records `cmesh fetch` wrote. Count clean hours per
      target only for tasks that ran this exact bundle (bundle digest and
      binary hash match) and found no crash. List every crash with its
      input. The report is an evidence record. It is not a gate verdict:
      whether hours count toward M4 E1 is decided by the rules in the M4
      Release-Gate Evidence Matrix and by its owners, not by this script.

  campaign.py source  [--out DIR]
      Pack the committed tree at HEAD (git archive, so nothing uncommitted)
      as DIR/source.tar.gz with COMMIT, plus run-conformance-task.sh.

  campaign.py csubmit DIR --tags T1,T2 [--dry-run]
      Print (or run) one `cmesh submit` per worker tag, each running the
      conformance suite once on a worker with that tag.

  campaign.py compare FETCHED_DIR
      Compare the conformance records: every failed test, and every test
      whose outcome differs between hosts (a host-dependent result is a
      finding to triage, whatever the majority says).

  campaign.py local   BUNDLE --seconds S
      Run every target's task script here (a smoke test of the bundle,
      without ComputeMesh).

Standard library only.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CODE = os.path.dirname(os.path.dirname(HERE))
FUZZ = os.path.join(CODE, "tests", "fuzz")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def out_of(cmd, cwd=CODE):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def all_targets():
    names = []
    with open(os.path.join(FUZZ, "Cargo.toml"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("name = ") and not line.endswith('"broker-fuzz"'):
                names.append(line.split('"')[1])
    return [n for n in names if os.path.exists(os.path.join(FUZZ, "fuzz_targets", n + ".rs"))]


def bundle(args):
    targets = args.targets.split(",") if args.targets else all_targets()
    out = os.path.abspath(args.out)
    if os.path.exists(out):
        sys.exit(f"{out} exists; a bundle is written once")
    dirty = out_of(["git", "status", "--porcelain", "--", "."])
    # cargo-fuzz builds one named target, or all of them when none is named.
    for t in targets if args.targets else [None]:
        subprocess.run(["cargo", "+nightly", "fuzz", "build", "-O", "-a", "--fuzz-dir", FUZZ] + ([t] if t else []),
                       cwd=CODE, check=True)
    triple = out_of(["rustc", "+nightly", "-vV"]).split("host: ")[1].split()[0]
    os.makedirs(os.path.join(out, "bin"))
    bins = {}
    for t in targets:
        src = os.path.join(FUZZ, "target", triple, "release", t)
        shutil.copy2(src, os.path.join(out, "bin", t))
        bins[t] = sha256_file(src)
        seeds = os.path.join(FUZZ, "corpus", t)
        if os.path.isdir(seeds):
            shutil.copytree(seeds, os.path.join(out, "seeds", t))
    shutil.copy2(os.path.join(HERE, "run-fuzz-task.sh"), out)
    with open(os.path.join(out, "targets.txt"), "w") as f:
        f.write("\n".join(targets) + "\n")
    manifest = {
        "schema": "broker.fuzz-bundle/v1",
        "commit": out_of(["git", "rev-parse", "HEAD"]),
        "dirty": bool(dirty),
        "rustc": out_of(["rustc", "+nightly", "--version"]),
        "cargo_fuzz": out_of(["cargo", "+nightly", "fuzz", "--version"]),
        "host": triple,
        "targets": bins,
        "cargo_lock_sha256": sha256_file(os.path.join(CODE, "Cargo.lock")),
    }
    with open(os.path.join(out, "manifest.json"), "wb") as f:
        f.write(canonical(manifest) + b"\n")
    digest = hashlib.sha256(canonical(manifest)).hexdigest()
    with open(os.path.join(out, "bundle-digest.txt"), "w") as f:
        f.write(digest + "\n")
    if dirty:
        print("warning: the tree has uncommitted changes; the manifest says so", file=sys.stderr)
    print(f"bundle {digest} ({len(targets)} targets, {manifest['host']}) at {out}")


def load_bundle(path):
    with open(os.path.join(path, "manifest.json"), "rb") as f:
        manifest = json.loads(f.read())
    digest = open(os.path.join(path, "bundle-digest.txt")).read().strip()
    if hashlib.sha256(canonical(manifest)).hexdigest() != digest:
        sys.exit("the bundle's manifest does not match its digest")
    for t, h in manifest["targets"].items():
        if sha256_file(os.path.join(path, "bin", t)) != h:
            sys.exit(f"bin/{t} does not match the manifest")
    return manifest, digest


def submit(args):
    manifest, digest = load_bundle(args.bundle)
    n = len(manifest["targets"]) * args.tasks_per_target
    secs = int(args.hours * 3600)
    # The binaries are native: only workers of the bundle's platform can run
    # them. ComputeMesh routes by the tags workers were started with
    # (`cmesh worker --tag ...`), so the operator names that tag.
    cmd = ["cmesh", "submit", "--input", args.bundle, "--collect", "out/*", "-r", f"0:{n - 1}",
           "--timeout", str(secs + 600), "--attempts", "1", "--require", args.require]
    cmd += ["--", "sh", f"{os.path.basename(os.path.normpath(args.bundle))}/run-fuzz-task.sh", "{i}", str(secs)]
    print(" ".join(cmd))
    print(f"# bundle {digest}: {n} tasks, {args.hours} h each, on workers tagged {args.require}"
          f" (they must be {manifest['host']})", file=sys.stderr)
    if not args.dry_run:
        subprocess.run(cmd, check=True)


def finding(r, aside=False):
    """Whether a slice ended with a crash or a timeout. One set `aside`,
    because the computer slept or ran out of memory, is a finding too until
    somebody has written into its record, as "triage", why the code is not at
    fault. One whose hours count is one whatever is written there."""
    return (r.get("exit") != 0 or r.get("crashes", 0) > 0) and not (aside and r.get("triage"))


def set_aside(fetched):
    """Where soak.py moves the slices it does not count: beside its results."""
    return os.path.join(fetched, os.pardir, "rejected")


def records(root):
    for d, _, files in os.walk(root):
        for name in files:
            if name.endswith(".json") and not name.endswith(".artifacts"):
                p = os.path.join(d, name)
                try:
                    with open(p, encoding="utf-8") as f:
                        r = json.load(f)
                except (OSError, ValueError):
                    continue
                if r.get("schema") == "broker.fuzz-task/v1":
                    yield p, r


def collect(args):
    manifest, digest = load_bundle(args.bundle)
    per = {t: {"clean_seconds": 0, "tasks": 0, "crashes": [], "rejected": 0} for t in manifest["targets"]}
    foreign = 0
    for path, r in records(args.fetched):
        t = r.get("target")
        if t not in per or r.get("bundle") != digest or r.get("binary_sha256") != manifest["targets"][t]:
            # Not this bundle: its hours say nothing about these binaries.
            foreign += 1
            continue
        e = per[t]
        e["tasks"] += 1
        if r.get("crashes", 0) > 0:
            e["crashes"].append({"record": os.path.relpath(path, args.fetched), "os": r.get("os")})
        elif r.get("exit") != 0:
            # libFuzzer exits non-zero on a crash, OOM or timeout it may not
            # have saved: such a task counts no hours.
            e["rejected"] += 1
        else:
            e["clean_seconds"] += int(r.get("seconds", 0))
    aside = set_aside(args.fetched)
    for path, r in records(aside):
        t = r.get("target")
        ours = t in per and r.get("bundle") == digest and r.get("binary_sha256") == manifest["targets"][t]
        if ours and finding(r, aside=True):
            per[t]["crashes"].append({"record": os.path.relpath(path, args.fetched), "os": r.get("os")})
    report = {
        "schema": "broker.fuzz-campaign/v1",
        "bundle": digest,
        "commit": manifest["commit"],
        "dirty": manifest["dirty"],
        "host": manifest["host"],
        "targets": {t: dict(e, clean_hours=round(e["clean_seconds"] / 3600, 2)) for t, e in per.items()},
        "records_not_from_this_bundle": foreign,
        "note": "An evidence record, not a gate verdict. Hours on parsing code that changed after this commit "
                "do not carry over without a coverage rationale (M4 Release-Gate Evidence Matrix, E1).",
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
    sys.stdout.write(text)
    crashed = [t for t, e in per.items() if e["crashes"] or e["rejected"]]
    return 1 if crashed else 0


def local(args):
    load_bundle(args.bundle)
    work = os.path.abspath(os.path.join(args.bundle, os.pardir, "local-run"))
    os.makedirs(work, exist_ok=True)
    n = len(open(os.path.join(args.bundle, "targets.txt")).read().split())
    script = os.path.join(os.path.abspath(args.bundle), "run-fuzz-task.sh")
    for i in range(n):
        subprocess.run(["sh", script, str(i), str(args.seconds)], cwd=work, check=True)
    print(f"records in {work}/out (as `cmesh fetch` would give them); platform {platform.system()}")


def source(args):
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=False)
    commit = out_of(["git", "rev-parse", "HEAD"])
    tar = os.path.join(out, "source.tar")
    repo = out_of(["git", "rev-parse", "--show-toplevel"])
    subprocess.run(["git", "archive", "--format=tar", "-o", tar, f"{commit}:code"], cwd=repo, check=True)
    with open(os.path.join(out, "COMMIT"), "w") as f:
        f.write(commit + "\n")
    subprocess.run(["tar", "-rf", tar, "-C", out, "COMMIT"], check=True)
    subprocess.run(["gzip", "-n", tar], check=True)
    shutil.copy2(os.path.join(HERE, "run-conformance-task.sh"), out)
    print(f"source {commit} ({sha256_file(tar + '.gz')}) at {out}")


def csubmit(args):
    # One job per tagged host: ComputeMesh places a task on any worker with
    # the tag, so a tag per machine (or per OS image) names where it runs.
    d = os.path.abspath(args.dir)
    for tag in args.tags.split(","):
        cmd = ["cmesh", "submit", "--input", os.path.join(d, "source.tar.gz"), "--input",
               os.path.join(d, "run-conformance-task.sh"), "--collect", "out/*", "-r", "0:0",
               "--timeout", "7200", "--attempts", "1", "--require", tag, "-n", f"conformance-{tag}",
               "--", "sh", "run-conformance-task.sh", "{i}", tag]
        print(" ".join(cmd))
        if not args.dry_run:
            subprocess.run(cmd, check=True)


def compare(args):
    recs = []
    for d, _, files in os.walk(args.fetched):
        for name in files:
            if name.startswith("conformance.") and name.endswith(".json"):
                with open(os.path.join(d, name), encoding="utf-8") as f:
                    r = json.load(f)
                if r.get("schema") == "broker.conformance-task/v1":
                    recs.append(r)
    if not recs:
        sys.exit("no conformance records")
    commits = {r["commit"] for r in recs}
    names = sorted({t for r in recs for t in r["tests"]})
    rows, bad = [], 0
    for t in names:
        seen = {f"{r.get('tag')}:{r['os']}-{r['arch']}": r["tests"].get(t, "missing") for r in recs}
        if len(set(seen.values())) > 1 or "FAILED" in seen.values():
            rows.append({"test": t, "outcomes": seen})
            bad += 1
    report = {"schema": "broker.conformance-campaign/v1", "commits": sorted(commits), "hosts": len(recs),
              "tests": len(names), "unbuilt": [r["task"] for r in recs if r["build_exit"] != 0],
              "differing_or_failed": rows,
              "note": "An evidence record, not a gate verdict."}
    print(json.dumps(report, indent=2))
    return 1 if bad or len(commits) > 1 or report["unbuilt"] else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("--targets")
    b.add_argument("--out", default="fuzz-bundle")
    s = sub.add_parser("submit")
    s.add_argument("bundle")
    s.add_argument("--hours", type=float, required=True)
    s.add_argument("--tasks-per-target", type=int, default=1)
    s.add_argument("--require", required=True, help="the worker tag of the bundle's platform")
    s.add_argument("--dry-run", action="store_true")
    c = sub.add_parser("collect")
    c.add_argument("fetched")
    c.add_argument("--bundle", required=True)
    c.add_argument("--out")
    so = sub.add_parser("source")
    so.add_argument("--out", default="conformance-source")
    cs = sub.add_parser("csubmit")
    cs.add_argument("dir")
    cs.add_argument("--tags", required=True, help="comma-separated worker tags, one job each")
    cs.add_argument("--dry-run", action="store_true")
    co = sub.add_parser("compare")
    co.add_argument("fetched")
    lo = sub.add_parser("local")
    lo.add_argument("bundle")
    lo.add_argument("--seconds", type=int, default=10)
    a = p.parse_args()
    sys.exit({"bundle": bundle, "submit": submit, "collect": collect, "local": local, "source": source,
              "csubmit": csubmit, "compare": compare}[a.cmd](a) or 0)


if __name__ == "__main__":
    main()
