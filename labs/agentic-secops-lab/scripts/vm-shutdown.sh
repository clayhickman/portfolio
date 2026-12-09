#!/usr/bin/env bash
# vm-shutdown.sh <vm> [timeout-seconds] — clean shutdown that never hangs the terminal
# Sends an ACPI power-button request (returns at once, unlike agent mode), then waits
# for "shut off" and reports progress. It never forces the VM off: a slow shutdown is
# usually Windows installing updates, and interrupting that can corrupt the install.
set -euo pipefail
trap 'echo "ERROR: line $LINENO failed: $BASH_COMMAND" >&2' ERR
export LIBVIRT_DEFAULT_URI=qemu:///system
VM=${1:?usage: vm-shutdown.sh <vm> [timeout-seconds, default 900]}
TIMEOUT=${2:-900}
[[ $TIMEOUT =~ ^[0-9]+$ ]] || { echo "ERROR: timeout must be a number of seconds" >&2; exit 2; }

state=$(virsh domstate "$VM")
if [[ $state == "shut off" ]]; then echo "$VM is already shut off."; exit 0; fi
[[ $state == "running" ]] || { echo "ERROR: $VM is '$state', not running" >&2; exit 1; }

virsh shutdown --mode acpi "$VM" >/dev/null
echo "ACPI shutdown sent to $VM at $(date +%T). Waiting up to ${TIMEOUT}s..."

start=$SECONDS
while (( SECONDS - start < TIMEOUT )); do
  sleep 5
  state=$(virsh domstate "$VM")
  if [[ $state == "shut off" ]]; then
    echo "$VM shut off after $((SECONDS - start))s."
    exit 0
  fi
  (( (SECONDS - start) % 60 < 5 )) && echo "  still $state after $((SECONDS - start))s"
done

cat >&2 <<EOF
$VM is still '$state' after ${TIMEOUT}s. Not forcing it off.
Look at the console first: virt-viewer -c qemu:///system $VM
If it says "Working on updates", keep waiting. If it is frozen, decide on
'virsh -c qemu:///system destroy $VM' yourself: it is a power cut.
EOF
exit 1
