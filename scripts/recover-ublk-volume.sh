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

for cmd in "$RUBLK" grep realpath systemctl systemd-run; do
  command -v "$cmd" >/dev/null || { echo "$cmd is required" >&2; exit 1; }
done

RUBLK=$(realpath "$(command -v "$RUBLK")")
UNIT="iaas-ublk-${VOLUME_ID}.service"
DEVICE="/dev/ublkb${DEVICE_ID}"

[[ -b "$DEVICE" ]] || { echo "$DEVICE does not exist" >&2; exit 1; }
if ! "$RUBLK" list --number "$DEVICE_ID" | grep -q 'state QUIESCED'; then
  echo "$DEVICE is not QUIESCED" >&2
  exit 1
fi

systemctl stop "$UNIT" 2>/dev/null || true
systemctl reset-failed "$UNIT" 2>/dev/null || true
for _ in $(seq 1 50); do
  load_state=$(systemctl show --property=LoadState --value "$UNIT" 2>/dev/null || true)
  [[ -z "$load_state" || "$load_state" == not-found ]] && break
  sleep 0.1
done
load_state=$(systemctl show --property=LoadState --value "$UNIT" 2>/dev/null || true)
[[ -z "$load_state" || "$load_state" == not-found ]] || {
  echo "$UNIT was not collected before recovery" >&2
  exit 1
}

# rublk recover forks a daemon, so Type=forking keeps the recovered server in
# the transient unit's cgroup and lets systemd select it as MainPID.
systemd-run \
  --unit="$UNIT" \
  --slice=iaas-storage.slice \
  --service-type=forking \
  --collect \
  --expand-environment=no \
  --property=Restart=no \
  --property=KillMode=mixed \
  --property=TimeoutStartSec=10s \
  --property=TimeoutStopSec=10s \
  --description="Recovered IaaS ublk volume $VOLUME_ID" \
  -- "$RUBLK" recover --number "$DEVICE_ID"

for _ in $(seq 1 50); do
  if systemctl is-active --quiet "$UNIT" \
    && "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q 'state LIVE'; then
    main_pid=$(systemctl show --property=MainPID --value "$UNIT")
    [[ "$main_pid" -gt 0 ]] || break
    echo "$UNIT"
    echo "$DEVICE"
    exit 0
  fi
  sleep 0.1
done

echo "$UNIT did not recover $DEVICE within 5 seconds" >&2
systemctl --no-pager --full status "$UNIT" >&2 || true
exit 1
