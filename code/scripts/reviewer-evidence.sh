#!/usr/bin/env bash
# Collect execution evidence for an independent reviewer (Alpha 001 package,
# docs/reviewer/alpha-001.md). Builds the broker at the checked-out commit,
# runs a fixed sample through the real daemon and sandbox in a throwaway
# BROKER_HOME, and writes everything to OUT:
#
#   manifest.json       source commit, toolchain, OS, binary SHA-256s
#   capabilities.json   `broker capabilities --json`
#   plan.json           `broker exec --plan` for the sample request
#   result.json         the sample run bound to that plan
#   refused.json        the same request after the overlay changed (must be refused)
#   evidence.json       `broker evidence`
#   audit-verify.txt    `broker audit verify` (exit status recorded)
#   doctor.txt          `broker doctor`
#
# It uses no credentials and no network beyond what cargo needs to build;
# the sample requests no egress. It records; it does not judge. Pass or fail
# of any acceptance case is decided by the reviewer, not by this script.
#
# Usage: scripts/reviewer-evidence.sh OUT_DIR
set -euo pipefail

out=${1:?usage: reviewer-evidence.sh OUT_DIR}
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

cd "$here"
if [ -n "$(git status --porcelain -- crates Cargo.toml Cargo.lock)" ]; then
  echo "reviewer-evidence: the source tree has uncommitted changes; evidence must name a commit" >&2
  exit 2
fi
commit=$(git rev-parse HEAD)
cargo build --locked --release --bins
bin="$here/target/release"

# Not under $TMPDIR: sessions may write there, and the broker refuses to
# launch when its own state could be written by the sandbox (I5).
home=$(mktemp -d /tmp/broker-review.XXXXXX)
ws=$(mktemp -d /tmp/broker-review-ws.XXXXXX)
cleanup() { BROKER_HOME="$home" "$bin/broker" daemon stop >/dev/null 2>&1 || true; rm -rf "$ws"; }
trap cleanup EXIT
export BROKER_HOME="$home"
mkdir -p "$home/config"
printf 'version = 1\n' > "$home/config/broker.toml"
overlay() {
  printf '{"version":"broker.restrictions/v1","issuer":"reviewer","id":"%s","source_digest":"sha256:%064d","allow":[%s]}' \
    "$1" 0 "$2" > "$home/config/restrictions.json"
}
overlay sample '{"host":"pypi.org"}'

"$bin/broker" capabilities --json > "$out/capabilities.json"
policy=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["policy_digest"])' "$out/capabilities.json")
now=$(date +%s)
request() { # $1 = file, $2 = extra JSON members
  cat > "$1" <<EOF
{"version":"broker.exec/v1","workspace_id":"review","workload_id":"sample.1","attempt_id":"a1",
 "argv":["sh","-c","printf 'reviewed\\n' > out.txt"],"workspace":"$ws","outputs":[{"path":"out.txt"}],
 "isolation":"broker","policy_digest":"$policy","not_after":$((now + 600)),"limits":{"wall_secs":60}$2}
EOF
}
request "$home/req.json" ""
set +e
"$bin/broker" exec --request "$home/req.json" --plan --result "$out/plan.json"; plan_rc=$?
eff=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("effective_policy_digest") or "")' "$out/plan.json")
rdig=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["effective_policy"]["restrictions_digest"])' "$out/plan.json")
request "$home/bound.json" ",\"restrictions_digest\":\"$rdig\",\"effective_policy_digest\":\"$eff\""
"$bin/broker" exec --request "$home/bound.json" --result "$out/result.json"; run_rc=$?
overlay changed '{"host":"pypi.org"},{"host":"files.pythonhosted.org"}'
"$bin/broker" exec --request "$home/bound.json" --result "$out/refused.json"; refused_rc=$?
"$bin/broker" evidence > "$out/evidence.json"
"$bin/broker" audit verify > "$out/audit-verify.txt" 2>&1; verify_rc=$?
"$bin/broker" doctor > "$out/doctor.txt" 2>&1; doctor_rc=$?
set -e

python3 - "$out" "$commit" "$bin" "$plan_rc" "$run_rc" "$refused_rc" "$verify_rc" "$doctor_rc" <<'EOF'
import hashlib, json, os, platform, subprocess, sys
out, commit, bin_dir, *codes = sys.argv[1:]
def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()
bins = {b: sha(os.path.join(bin_dir, b)) for b in ("broker", "brokerd", "broker-sandbox-shim") if os.path.exists(os.path.join(bin_dir, b))}
files = {f: sha(os.path.join(out, f)) for f in sorted(os.listdir(out)) if f != "manifest.json"}
manifest = {
    "version": "broker.reviewer-evidence/v1",
    "source_commit": commit,
    "rustc": subprocess.run(["rustc", "--version"], capture_output=True, text=True).stdout.strip(),
    "os": platform.platform(),
    "binaries_sha256": bins,
    "exit_codes": dict(zip(["plan", "run", "refused", "audit_verify", "doctor"], map(int, codes))),
    "files_sha256": files,
    "note": "Recorded evidence only. Acceptance is decided by the reviewer, not by this script.",
}
json.dump(manifest, open(os.path.join(out, "manifest.json"), "w"), indent=2)
print(json.dumps(manifest["exit_codes"]))
EOF
echo "evidence written to $out (broker state, including the audit database, kept in $home)"
