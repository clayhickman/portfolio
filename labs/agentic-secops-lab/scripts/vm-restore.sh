#!/usr/bin/env bash
# vm-restore.sh <vm> <baseline-dir> — restore a UEFI + vTPM VM from vm-baseline.sh output
# Saves the current state first, then restores disk, UEFI variables and vTPM state together.
set -euo pipefail
export LIBVIRT_DEFAULT_URI=qemu:///system
VM=${1:?usage: vm-restore.sh <vm> <baseline-dir>}
SRC=${2:?usage: vm-restore.sh <vm> <baseline-dir>}

sudo test -f "$SRC/MANIFEST" || { echo "ERROR: no MANIFEST in $SRC" >&2; exit 1; }
get() { sudo sed -n "s/^$1=//p" "$SRC/MANIFEST"; }
M_VM=$(get vm); M_UUID=$(get uuid); DISK=$(get disk); NVRAM=$(get nvram); TPMDIR=$(get tpmdir)

[[ $M_VM == "$VM" ]] || { echo "ERROR: baseline belongs to '$M_VM', not '$VM'" >&2; exit 1; }
[[ $(virsh domuuid "$VM") == "$M_UUID" ]] || { echo "ERROR: UUID mismatch. $VM was redefined after this baseline" >&2; exit 1; }
state=$(virsh domstate "$VM")
[[ $state == "shut off" ]] || { echo "ERROR: $VM is '$state'. Shut it down first." >&2; exit 1; }

# safety net: save the current state first (reflink, instant, near-zero space)
SAFE="/var/lib/libvirt/images/baselines/$VM/.pre-restore-$(date +%F-%H%M%S)"
sudo mkdir -p "$SAFE"
sudo cp --reflink=always "$DISK" "$SAFE/disk.qcow2"
sudo cp --reflink=auto "$NVRAM" "$SAFE/nvram.fd"
sudo cp -a --reflink=auto "$TPMDIR" "$SAFE/swtpm"

# restore all three pieces together
sudo cp --reflink=always "$SRC/disk.qcow2" "$DISK"
sudo cp --reflink=auto "$SRC/nvram.fd" "$NVRAM"
sudo rm -rf "$TPMDIR"
sudo cp -a --reflink=auto "$SRC/swtpm" "$TPMDIR"

echo "Restored $VM from $SRC"
echo "Previous state saved to: $SAFE"
