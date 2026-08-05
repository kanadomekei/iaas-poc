#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# systemd所有のublk daemonをSIGKILLし、QUIESCEDから新しいtransient
# serviceへ復旧してデータを保持できることを確認する。デバイスはマウントしない。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
START="$ROOT_DIR/scripts/start-ublk-volume.sh"
STOP="$ROOT_DIR/scripts/stop-ublk-volume.sh"
RECOVER="$ROOT_DIR/scripts/recover-ublk-volume.sh"
RUBLK=${RUBLK:-rublk}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-recovery-test}
DEVICE="/dev/ublkb${DEVICE_ID}"
UNIT="iaas-ublk-${VOLUME_ID}.service"
WORK_DIR=$(mktemp -d /var/tmp/iaas-poc-ublk-systemd-recovery.XXXXXX)
BACKING_FILE="$WORK_DIR/backing.raw"
PATTERN_FILE="$WORK_DIR/pattern.bin"
OBSERVED_FILE="$WORK_DIR/observed.bin"

cleanup() {
  status=$?
  RUBLK="$RUBLK" "$STOP" "$VOLUME_ID" "$DEVICE_ID" >/dev/null 2>&1 || true
  if [[ "$WORK_DIR" == /var/tmp/iaas-poc-ublk-systemd-recovery.* ]]; then
    rm -rf "$WORK_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$RUBLK" cmp dd fallocate grep systemctl; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }

fallocate -l 64M "$BACKING_FILE"
dd if=/dev/urandom of="$PATTERN_FILE" bs=4096 count=1 status=none

echo "systemd所有のuser recovery付きublk volumeを起動"
RUBLK="$RUBLK" "$START" "$VOLUME_ID" "$DEVICE_ID" "$BACKING_FILE" >/dev/null
FIRST_PID=$(systemctl show --property=MainPID --value "$UNIT")
[[ "$FIRST_PID" -gt 0 ]] || { echo "$UNIT has no MainPID" >&2; exit 1; }
dd if="$PATTERN_FILE" of="$DEVICE" bs=4096 count=1 oflag=direct conv=fsync status=none

echo "MainPID $FIRST_PID をSIGKILL"
systemctl kill --kill-whom=main --signal=SIGKILL "$UNIT"
for _ in $(seq 1 50); do
  if "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q 'state QUIESCED'; then
    break
  fi
  sleep 0.1
done
"$RUBLK" list --number "$DEVICE_ID" | grep -q 'state QUIESCED' || {
  echo "$DEVICE did not enter QUIESCED" >&2
  exit 1
}
echo "device state: QUIESCED"

echo "新しいsystemd transient serviceとしてrecover"
RUBLK="$RUBLK" "$RECOVER" "$VOLUME_ID" "$DEVICE_ID" >/dev/null
SECOND_PID=$(systemctl show --property=MainPID --value "$UNIT")
[[ "$SECOND_PID" -gt 0 && "$SECOND_PID" -ne "$FIRST_PID" ]] || {
  echo "recovered service has no new MainPID" >&2
  exit 1
}
"$RUBLK" list --number "$DEVICE_ID" | grep -q 'state LIVE'
echo "device state: LIVE MainPID=$SECOND_PID"

dd if="$DEVICE" of="$OBSERVED_FILE" bs=4096 count=1 iflag=direct status=none
cmp "$PATTERN_FILE" "$OBSERVED_FILE"

echo "PASS: systemd-owned ublk recovery"
