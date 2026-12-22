#!/usr/bin/env bash
# The conformance suite against a `prototype-gvisor` build (ADR-074).
#   conformance.sh OUT_DIR   # BROKER_TEST_TIER=container, CARGO_TARGET_DIR optional
#
# Reports every test; fails if a test outside known-differences.txt fails, or
# if one listed there passes (the list must stay true). Runs four test
# programs at a time.
set -uo pipefail
out=${1:?usage: conformance.sh OUT_DIR}; mkdir -p "$out"; out=$(cd "$out" && pwd)
cd "$(dirname "$0")/../.."
export BROKER_TEST_TIER=container
cargo build --workspace --bins --locked --features launcher/prototype-gvisor || exit 1
cargo test --workspace --no-run --locked --features launcher/prototype-gvisor --message-format=json > "$out/build.json" || exit 1
python3 - "$out" <<'PY'
import json, subprocess, sys, re, os
from concurrent.futures import ThreadPoolExecutor
out = sys.argv[1]
exes = {}
for line in open(f"{out}/build.json"):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"] and "conformance" in m["package_id"]:
        exes[m["target"]["name"]] = m["executable"]
def run(kv):
    name, exe = kv
    try:
        p = subprocess.run([exe, "--test-threads=2"], capture_output=True, text=True, timeout=900, cwd="tests/conformance")
        text = p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        text = (e.stdout or b"").decode(errors="replace") + f"\ntest {name}::TIMED_OUT ... FAILED\n"
    open(f"{out}/{name}.log", "w").write(text)
    return [(f"{name}::{t}", r) for t, r in re.findall(r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED|ignored)", text, re.M)]
with ThreadPoolExecutor(int(os.environ.get("JOBS", "4"))) as ex:
    rows = sorted(r for rs in ex.map(run, exes.items()) for r in rs)
known = {}
p = "eval/isolation/known-differences.txt"
for line in open(p) if os.path.exists(p) else []:
    if line.strip() and not line.startswith("#"):
        k, _, why = line.strip().partition(" ")
        known[k] = why.strip()
failed = {t for t, r in rows if r == "FAILED"}
new, stale = sorted(failed - set(known)), sorted(k for k in known if k not in failed and (k, "ignored") not in rows)
n = {k: sum(r == k for _, r in rows) for k in ("ok", "FAILED", "ignored")}
s = f"### Conformance on the gVisor prototype\n\n{n['ok']} pass, {n['FAILED']} fail ({len(known)} known differences), {n['ignored']} ignored\n\n"
s += "".join(f"- `{t}`: {known[t]}\n" for t in sorted(failed & set(known)))
s += "".join(f"- **new failure** `{t}`\n" for t in new) + "".join(f"- **no longer fails** `{t}`\n" for t in stale)
open(f"{out}/summary.md", "w").write(s)
print(s)
if os.environ.get("GITHUB_STEP_SUMMARY"): open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(s)
sys.exit(1 if new or stale or not n["ok"] else 0)
PY
