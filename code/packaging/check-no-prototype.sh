#!/bin/sh
# Shipped programs contain no isolation prototype (ADR-074): a build with one
# runs that tier instead of the broker tier.
#   check-no-prototype.sh PROGRAM...
set -eu
[ $# -gt 0 ] || { echo "usage: $0 PROGRAM..." >&2; exit 2; }
for f in "$@"; do
  [ -f "$f" ] || { echo "$f: missing" >&2; exit 1; }
  if grep -aq -e 'linux-gvisor-prototype' -e 'microvm prototype' -e 'linux-microvm-prototype' "$f"; then
    echo "$f: contains an isolation prototype" >&2
    exit 1
  fi
done
echo "no prototype in: $*"
