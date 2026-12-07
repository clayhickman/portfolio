#!/usr/bin/env bash
# vm-baseline.sh <vm> <label> [note] — offline baseline of a UEFI + vTPM libvirt VM
# Captures disk (reflink copy on Btrfs), UEFI variables, vTPM state and domain XML,
# plus a MANIFEST of original paths that vm-restore.sh reads.
set -euo pipefail
trap 'echo "ERROR: line $LINENO failed: $BASH_COMMAND" >&2' ERR
export LIBVIRT_DEFAULT_URI=qemu:///system
VM=${1:?usage: vm-baseline.sh <vm> <label> [note]}
LABEL=${2:?usage: vm-baseline.sh <vm> <label> [note]}
DEST="/var/lib/libvirt/images/baselines/$VM/$(date +%F)-$LABEL"

state=$(virsh domstate "$VM")
[[ $state == "shut off" ]] || { echo "ERROR: $VM is '$state'. Shut it down first." >&2; exit 1; }
[[ ! -e $DEST ]] || { echo "ERROR: $DEST already exists" >&2; exit 1; }

BLK=$(virsh domblklist "$VM" --details)
DISK=$(awk '$2=="disk" && !f {print $4; f=1}' <<<"$BLK")
XML=$(virsh dumpxml "$VM")
NVRAM=$(sed -n 's:.*<nvram[^>]*>\(.*\)</nvram>.*:\1:p' <<<"$XML")
UUID=$(virsh domuuid "$VM")
TPMDIR=/var/lib/libvirt/swtpm/$UUID
for p in "$DISK" "$NVRAM"; do [[ -n $p && -e $p ]] || { echo "ERROR: missing '$p'" >&2; exit 1; }; done
sudo test -d "$TPMDIR" || { echo "ERROR: missing $TPMDIR" >&2; exit 1; }

sudo mkdir -p "$DEST"
sudo cp --reflink=always "$DISK" "$DEST/disk.qcow2"
sudo cp --reflink=auto "$NVRAM" "$DEST/nvram.fd"
sudo cp -a --reflink=auto "$TPMDIR" "$DEST/swtpm"
virsh dumpxml --security-info "$VM" | sudo tee "$DEST/domain.xml" >/dev/null
printf 'vm=%s\nuuid=%s\ndisk=%s\nnvram=%s\ntpmdir=%s\ncreated=%s\nnote=%s\n' \
  "$VM" "$UUID" "$DISK" "$NVRAM" "$TPMDIR" "$(date -Is)" "${3:-}" | sudo tee "$DEST/MANIFEST" >/dev/null

echo "Baseline created: $DEST"
sudo ls -la "$DEST"
sudo btrfs filesystem du -s "$DEST"
