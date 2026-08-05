#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

[ "$#" -eq 1 ] || { echo "usage: $0 <vm-id>" >&2; exit 2; }

VM_ID=$1
[[ "$VM_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "invalid vm-id: $VM_ID" >&2
  exit 2
}

UNIT="iaas-vm-${VM_ID}.service"

if systemctl is-active --quiet "$UNIT"; then
  systemctl stop "$UNIT"
fi

for _ in $(seq 1 100); do
  systemctl is-active --quiet "$UNIT" || exit 0
  sleep 0.1
done

echo "$UNIT did not stop within 10 seconds" >&2
exit 1
