#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

[[ "$#" -eq 2 ]] || { echo "usage: $0 <volume-id> <device-id>" >&2; exit 2; }
VOLUME_ID=$1
DEVICE_ID=$2
RUBLK=${RUBLK:-rublk}

[[ "$VOLUME_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "invalid volume-id: $VOLUME_ID" >&2
  exit 2
}
[[ "$DEVICE_ID" =~ ^[0-9]+$ ]] || {
  echo "invalid device-id: $DEVICE_ID" >&2
  exit 2
}
[[ "$(id -u)" -eq 0 ]] || { echo "root is required" >&2; exit 1; }

for cmd in "$RUBLK" systemctl timeout; do
  command -v "$cmd" >/dev/null || { echo "$cmd is required" >&2; exit 1; }
done

UNIT="iaas-ublk-${VOLUME_ID}.service"
DEVICE="/dev/ublkb${DEVICE_ID}"

if [[ -e "$DEVICE" ]]; then
  timeout 10 "$RUBLK" del --number "$DEVICE_ID"
fi
if systemctl is-active --quiet "$UNIT" || systemctl is-failed --quiet "$UNIT"; then
  systemctl stop "$UNIT" || true
fi
systemctl reset-failed "$UNIT" 2>/dev/null || true

for _ in $(seq 1 50); do
  load_state=$(systemctl show --property=LoadState --value "$UNIT" 2>/dev/null || true)
  if [[ ! -e "$DEVICE" && ( -z "$load_state" || "$load_state" == not-found ) ]]; then
    exit 0
  fi
  sleep 0.1
done

echo "$UNIT or $DEVICE did not stop within 5 seconds" >&2
exit 1
