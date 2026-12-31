#!/usr/bin/env bash
# Take the job's token out of what the agent can read. actions/checkout leaves
# it in the workspace's git configuration, once per submodule and nested
# checkout, or (from version 6 on) in a file in $RUNNER_TEMP that the
# configuration includes. With its `ssh-key` input it leaves the private key
# in $RUNNER_TEMP. The broker brokers git credentials itself. Fails if a token
# is still there afterwards.
#   clean.sh DIRECTORY...
set -euo pipefail

# As actions/checkout writes it.
ssh_key='-i "\$RUNNER_TEMP/([^/"]+)"'

configs() { find "$@" -type f \( -name config -o -name config.worktree \) -path '*/.git/*' -print0; }

while IFS= read -r -d '' f; do
  # git exits 1 when nothing matches.
  while IFS= read -r -d '' k; do
    git config --file "$f" --unset-all "$k"
  done < <(git config --file "$f" -z --name-only --get-regexp '^http\.(.*\.)?extraheader$' | sort -zu || true)
  while IFS= read -r -d '' kv; do
    k=${kv%%$'\n'*} v=${kv#*$'\n'}
    case "$v" in
      # That value only: the same key may name a file of the user's.
      */git-credentials-*.config) git config --file "$f" --fixed-value --unset-all "$k" "$v" || true ;;
    esac
  done < <(git config --file "$f" -z --get-regexp '^include(if\..*)?\.path$' || true)
  if cmd=$(git config --file "$f" --get core.sshcommand) && [[ $cmd =~ $ssh_key ]]; then
    if [ -n "${RUNNER_TEMP:-}" ]; then rm -f "$RUNNER_TEMP/${BASH_REMATCH[1]}"; fi
    git config --file "$f" --unset-all core.sshcommand
  fi
done < <(configs "$@")

if [ -n "${RUNNER_TEMP:-}" ]; then
  find "$RUNNER_TEMP" -maxdepth 1 -type f -name 'git-credentials-*.config' -delete
fi

left=0
while IFS= read -r -d '' f; do
  # A header, or a login written into an address.
  if grep -qiE 'extraheader|authorization:|://[^/@[:space:]]*:[^/@[:space:]]+@|gh[a-z]_[a-z0-9]{20}|github_pat_' "$f"; then
    echo "::error::a git credential is still in $f; not starting the agent"
    left=1
  fi
done < <(configs "$@")
# Also what git reads from the user's and the system's configuration.
for d in "$@"; do
  # Read to the end first: grep stops at what it finds, and git would then
  # fail on a closed pipe, which must not pass for "nothing found".
  sent=$(git -C "$d" config --get-regexp '^http\.(.*\.)?extraheader$' || true)
  if grep -qi authorization <<<"$sent"; then
    echo "::error::git still sends an Authorization header from $d (its user or system configuration); not starting the agent"
    left=1
  fi
done
exit "$left"
