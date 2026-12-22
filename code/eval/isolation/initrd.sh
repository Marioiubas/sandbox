#!/usr/bin/env bash
# An initramfs whose only program is the microVM prototype, as /init.
#   initrd.sh STATIC_PROGRAM OUT.cpio
set -euo pipefail
bin=$(realpath "$1"); out=$(realpath -m "$2")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
install -m 0755 "$bin" "$d/init"
mkdir -p "$d/dev"
(cd "$d" && find . | cpio --quiet -o -H newc -R 0:0) > "$out"
