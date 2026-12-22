#!/usr/bin/env bash
# Install what the microVM prototype needs on an x86_64 Linux host with KVM
# (ADR-075), all of it root's, below /opt/broker-vm, with a sudo rule that
# lets USER run its helper and nothing else.
#
#   broker-vm-setup.sh WORK_DIR GUEST_INIT JAIL_HELPER USER
#
# GUEST_INIT and JAIL_HELPER are broker-vm-guest and broker-vm-jail, built
# static. Firecracker, the guest kernel and the root filesystem are
# Firecracker's own release and CI artifacts, by fixed name and SHA-256
# (firecracker.sha256). A research prototype: not for machines that matter.
set -euo pipefail
[ $# -eq 4 ] || { sed -n '2,12p' "$0"; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$1; GUEST=$(realpath "$2"); JAIL=$(realpath "$3"); WHO=$4
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "x86_64 Linux only" >&2; exit 1; }
id "$WHO" > /dev/null
[ "$(id -u "$WHO")" != 0 ] || { echo "USER must not be root" >&2; exit 1; }
[[ "$WHO" =~ ^[a-z_][a-z0-9_-]*$ ]] || { echo "not a plain user name" >&2; exit 1; }
mkdir -p "$WORK"; cd "$WORK"
FC=v1.19.0
CI=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/x86_64
curl -fsSLO "https://github.com/firecracker-microvm/firecracker/releases/download/$FC/firecracker-$FC-x86_64.tgz" &
curl -fsSLO "$CI/vmlinux-6.1.155" &
curl -fsSLO "$CI/ubuntu-24.04.squashfs" &
wait
# --strict: without it a line that is no checksum only warns, and passes.
sha256sum --strict -c "$HERE/firecracker.sha256" || { echo "got:"; sha256sum ./*.tgz vmlinux-* ./*.squashfs; exit 1; }
tar -xzf "firecracker-$FC-x86_64.tgz"

"$HERE/initrd.sh" "$GUEST" initrd.cpio
sudo rm -rf root
sudo unsquashfs -q -d root ubuntu-24.04.squashfs > /dev/null
rm -f rootfs.ext4; truncate -s 2G rootfs.ext4
sudo mkfs.ext4 -q -d root -F rootfs.ext4
sudo rm -rf root

D=/opt/broker-vm
sudo install -d -o root -g root -m 0755 $D $D/bin $D/images $D/jails $D/slots
R=release-$FC-x86_64
put() { sudo install -o root -g root -m "$1" "$2" "$D/$3"; }
put 0755 "$JAIL" bin/broker-vm-jail
put 0755 "$R/firecracker-$FC-x86_64" bin/firecracker
put 0755 "$R/jailer-$FC-x86_64" bin/jailer
put 0644 vmlinux-6.1.155 images/vmlinux
put 0644 initrd.cpio images/initrd.cpio
put 0644 rootfs.ext4 images/rootfs.ext4
(cd $D && sha256sum bin/* images/*) > sums
put 0644 sums SHA256SUMS
rm -f rootfs.ext4

# The helper's stdin carries descriptors, so sudo must not put a terminal
# between it and the caller.
H=$D/bin/broker-vm-jail
printf 'Defaults!%s !use_pty, !requiretty\n%s ALL=(root) NOPASSWD: %s probe, %s verify, %s run, %s sweep\n' \
  $H "$WHO" $H $H $H $H > sudoers
sudo visudo -cqf sudoers
sudo install -o root -g root -m 0440 sudoers /etc/sudoers.d/broker-vm
sudo -u "$WHO" sudo -n $H verify
