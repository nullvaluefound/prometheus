#!/bin/sh
# Builds the sandbox seed ISO on the Proxmox host: the guest files from deploy/sandbox/guest plus the VirtIO serial
# driver and the QEMU guest agent taken from a pinned virtio-win ISO, whose SHA-256 must match.
# Usage: build-seed.sh VIRTIO_ISO VIRTIO_SHA256 GUEST_DIR OUTPUT_ISO
set -eu
iso=$1 expected=$2 guest=$3 output=$4
echo "$expected  $iso" | sha256sum -c --quiet -
work=$(mktemp -d)
mnt=$(mktemp -d)
trap 'umount "$mnt" 2>/dev/null || true; rmdir "$mnt"; rm -rf "$work"' EXIT
mount -o loop,ro "$iso" "$mnt"
mkdir "$work/vioserial"
for name in vioser.inf vioser.sys vioser.cat; do cp "$mnt/vioserial/w10/amd64/$name" "$work/vioserial/"; done
cp "$mnt/guest-agent/qemu-ga-x86_64.msi" "$work/"
umount "$mnt"
for name in install.ps1 collector.ps1 sysmon.xml; do cp "$guest/$name" "$work/"; done
sed 's/$/\r/' "$guest/install.cmd" > "$work/install.cmd"
(cd "$work" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum) > "$work/SHA256SUMS"
genisoimage -quiet -V PROMSEED -J -R -o "$output" "$work"
sha256sum "$output"
