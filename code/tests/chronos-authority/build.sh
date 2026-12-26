#!/usr/bin/env bash
# Builds one of the pinned Sandbox commits and steps.c into OUT, and writes down what was built.
#   build.sh COMMIT OUT [CARGO_TARGET_DIR]
# OUT may not be below /tmp: a session does not see the host's /tmp, and its MCP client is in OUT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pin=$(sed -n 's/^    "\('"$1"'[0-9a-f]*\)": .*$/\1/p' "$here/harness.py")
[ "${#pin}" = 40 ] || { echo "build.sh: $1 is not one of harness.py's pins" >&2; exit 2; }
mkdir -p "$2"
out=$(cd "$2" && pwd)
source="$out/source"
if [ ! -d "$source" ]; then
  git -C "$here" cat-file -e "$pin^{commit}" 2>/dev/null || git -C "$here" fetch --depth 1 origin "$pin"
  git -C "$here" worktree add --detach "$source" "$pin"
fi
[ "$(git -C "$source" rev-parse HEAD)" = "$pin" ]
[ -z "$(git -C "$source" status --porcelain)" ]
export CARGO_TARGET_DIR="${3:-$out/target}"
# The released profile without its link-time optimisation, which takes long and changes no step.
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
(cd "$source/code" && cargo build --release --locked -p broker-cli -p brokerd -p launcher --bins)
for b in broker brokerd broker-sandbox-shim; do install -m 0755 "$CARGO_TARGET_DIR/release/$b" "$out/$b"; done
gcc -std=gnu11 -Wall -Wextra -Werror -O2 -shared -fPIC -o "$out/steps.so" "$here/steps.c" -ldl
sum() { sha256sum "$1" | cut -d' ' -f1; }
cat > "$out/build.json" <<JSON
{
  "revision": "$pin",
  "source_sha256": "$(git -C "$source" archive --format=tar "$pin" | sha256sum | cut -d' ' -f1)",
  "broker_sha256": "$(sum "$out/broker")",
  "brokerd_sha256": "$(sum "$out/brokerd")",
  "broker-sandbox-shim_sha256": "$(sum "$out/broker-sandbox-shim")",
  "steps_sha256": "$(sum "$out/steps.so")",
  "rustc": "$(cd "$source/code" && rustc --version)"
}
JSON
cat "$out/build.json"
