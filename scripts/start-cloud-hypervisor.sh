#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

usage() {
  echo "usage: $0 <vm-id> <cloud-hypervisor> [arguments...]" >&2
  exit 2
}

[ "$#" -ge 2 ] || usage

VM_ID=$1
shift

[[ "$VM_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "invalid vm-id: $VM_ID" >&2
  exit 2
}

command -v systemd-run >/dev/null || { echo "systemd-run is required" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemctl is required" >&2; exit 1; }
command -v "$1" >/dev/null || { echo "command not found: $1" >&2; exit 1; }

UNIT="iaas-vm-${VM_ID}.service"

if systemctl is-active --quiet "$UNIT"; then
  echo "$UNIT is already running" >&2
  exit 1
fi

# A transient service is deliberately used instead of --scope. systemd becomes
# the VM's parent and systemd-run returns after execve() succeeds, so a node
# agent crash does not terminate the VMM.
systemd-run \
  --unit="$UNIT" \
  --slice=iaas.slice \
  --service-type=exec \
  --collect \
  --expand-environment=no \
  --property=Restart=no \
  --property=KillMode=mixed \
  --property=TimeoutStopSec=30s \
  --description="IaaS VM $VM_ID" \
  -- "$@"

systemctl is-active --quiet "$UNIT"
echo "$UNIT"
