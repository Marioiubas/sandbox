#!/usr/bin/env bash
# Fetch Firecracker, a guest kernel and an Ubuntu rootfs for bench.sh (x86_64
# or aarch64 Linux with /dev/kvm). Follows Firecracker's getting-started guide:
# the kernel and rootfs are Firecracker's own CI artifacts for the release.
#
#   eval/isolation/firecracker-setup.sh DIR   # prints FC_KERNEL=… FC_ROOTFS=… FC_VERSION=…
set -euo pipefail
DIR=${1:?usage: firecracker-setup.sh DIR}
mkdir -p "$DIR"
cd "$DIR"
ARCH=$(uname -m)
REL=https://github.com/firecracker-microvm/firecracker/releases
VERSION=$(basename "$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$REL/latest")")
curl -fsSL "$REL/download/$VERSION/firecracker-$VERSION-$ARCH.tgz" | tar -xz
install -m 0755 "release-$VERSION-$ARCH/firecracker-$VERSION-$ARCH" ./firecracker
BUCKET=https://s3.amazonaws.com/spec.ccfc.min
LIST=http://spec.ccfc.min.s3.amazonaws.com
keys() { curl -fsSL "$LIST/?prefix=$1&list-type=2" | grep -o '<Key>[^<]*' | sed 's/<Key>//' || true; }
# Firecracker publishes guest artifacts for some releases only: take the
# newest plain vX.Y set at or below this release that has both a kernel and
# an Ubuntu rootfs (guest kernels are not tied to the VMM version).
REL_MINOR=${VERSION#v}; REL_MINOR=${REL_MINOR%.*}
KEY=""; UKEY=""
for ci in $(curl -fsSL "$LIST/?prefix=firecracker-ci/&list-type=2&delimiter=/" | grep -o '<Prefix>[^<]*' |
            sed 's#<Prefix>firecracker-ci/##; s#/$##' | grep -E '^v[0-9]+\.[0-9]+$' | sort -rV); do
  [ "$(printf '%s\n%s\n' "${ci#v}" "$REL_MINOR" | sort -V | tail -1)" = "$REL_MINOR" ] || continue
  KEY=$(keys "firecracker-ci/$ci/$ARCH/vmlinux-" | grep -E "/vmlinux-[0-9]+\.[0-9]+\.[0-9]{1,3}$" | sort -V | tail -1)
  UKEY=$(keys "firecracker-ci/$ci/$ARCH/ubuntu-" | grep -E "/ubuntu-[0-9]+\.[0-9]+\.squashfs$" | sort -V | tail -1)
  [ -n "$KEY" ] && [ -n "$UKEY" ] && break
done
[ -n "$KEY" ] && [ -n "$UKEY" ] || { echo "no Firecracker guest artifacts for $VERSION ($ARCH)" >&2; exit 1; }
curl -fsSL -o vmlinux "$BUCKET/$KEY"
curl -fsSL -o rootfs.squashfs "$BUCKET/$UKEY"
sudo rm -rf root && sudo unsquashfs -q -d root rootfs.squashfs > /dev/null
# The guest's init: run the workload, report its status on the console, then
# reset (reboot=k makes Firecracker exit). The root drive is read-only and
# shared; each run's script comes on a small second drive (/dev/vdb). No
# network device is configured.
sudo tee root/bench-init > /dev/null <<'EOF'
#!/bin/bash
mount -t proc proc /proc
mount -t tmpfs tmpfs /tmp
mkdir -p /tmp/job && mount -o ro /dev/vdb /tmp/job
export PATH=/usr/sbin:/usr/bin:/sbin:/bin TMPDIR=/tmp
bash /tmp/job/script
rc=$?
# The serial line is drained asynchronously; a reset straight after the echo
# can drop it, so give the UART a moment before resetting.
echo "BENCH_RC=$rc"
sleep 0.3
echo b > /proc/sysrq-trigger
EOF
sudo chmod 0755 root/bench-init
truncate -s 2G rootfs.ext4
sudo mkfs.ext4 -q -d root -F rootfs.ext4
sudo rm -rf root rootfs.squashfs
echo "FC_VERSION=$VERSION"
echo "FC_KERNEL=$PWD/vmlinux"
echo "FC_ROOTFS=$PWD/rootfs.ext4"
echo "FC_KERNEL_KEY=$KEY"
echo "FC_ROOTFS_KEY=$UKEY"
