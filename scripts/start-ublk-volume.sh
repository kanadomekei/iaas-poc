#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

usage() {
  echo "usage: $0 <volume-id> <device-id> <backing-file>" >&2
  exit 2
}

[[ "$#" -eq 3 ]] || usage
VOLUME_ID=$1
DEVICE_ID=$2
BACKING_FILE=$3
RUBLK=${RUBLK:-rublk}
BUFFERED_IO=${BUFFERED_IO:-false}

[[ "$VOLUME_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || {
  echo "invalid volume-id: $VOLUME_ID" >&2
  exit 2
}
[[ "$DEVICE_ID" =~ ^[0-9]+$ ]] || {
  echo "invalid device-id: $DEVICE_ID" >&2
  exit 2
}
[[ "$BUFFERED_IO" == true || "$BUFFERED_IO" == false ]] || {
  echo "BUFFERED_IO must be true or false" >&2
  exit 2
}
[[ "$(id -u)" -eq 0 ]] || { echo "root is required" >&2; exit 1; }

for cmd in "$RUBLK" realpath systemctl systemd-run; do
  command -v "$cmd" >/dev/null || { echo "$cmd is required" >&2; exit 1; }
done

RUBLK=$(realpath "$(command -v "$RUBLK")")
BACKING_FILE=$(realpath -e "$BACKING_FILE")
[[ -f "$BACKING_FILE" ]] || { echo "backing file is not a regular file: $BACKING_FILE" >&2; exit 1; }

UNIT="iaas-ublk-${VOLUME_ID}.service"
DEVICE="/dev/ublkb${DEVICE_ID}"

if systemctl is-active --quiet "$UNIT"; then
  echo "$UNIT is already running" >&2
  exit 1
fi
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE already exists" >&2; exit 1; }

args=(add loop
  --number "$DEVICE_ID"
  --file "$BACKING_FILE"
  --user-recovery
  --foreground)
if [[ "$BUFFERED_IO" == true ]]; then
  args+=(--buffered-io)
fi

# Restart is deliberately disabled: after an unexpected server exit the ublk
# device is QUIESCED and must be recovered, not added again with the same ID.
systemd-run \
  --unit="$UNIT" \
  --slice=iaas-storage.slice \
  --service-type=exec \
  --collect \
  --expand-environment=no \
  --property=Restart=no \
  --property=KillMode=mixed \
  --property=TimeoutStopSec=10s \
  --description="IaaS ublk volume $VOLUME_ID" \
  -- "$RUBLK" "${args[@]}"

for _ in $(seq 1 50); do
  if [[ -b "$DEVICE" ]] && systemctl is-active --quiet "$UNIT"; then
    echo "$UNIT"
    echo "$DEVICE"
    exit 0
  fi
  sleep 0.1
done

echo "$UNIT did not create $DEVICE within 5 seconds" >&2
systemctl --no-pager --full status "$UNIT" >&2 || true
exit 1
