#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# desired ublk volumeをCloud Hypervisorのvirtio-blk diskとして接続し、
# VMM APIのRunning状態・disk path・停止後のraw dataを確認する。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT_DIR/target/release/vmswitch}
RUBLK=${RUBLK:-rublk}
CLOUD_HYPERVISOR=${CLOUD_HYPERVISOR:-cloud-hypervisor}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-cloud-hypervisor-test}
VM_ID=${VM_ID:-ublk-disk-test}
DEVICE="/dev/ublkb${DEVICE_ID}"
VOLUME_UNIT="iaas-ublk-${VOLUME_ID}.service"
VM_UNIT="iaas-vm-${VM_ID}.service"
WORK_ROOT=${WORK_ROOT:-/var/tmp/iaas-poc-ublk-cloud-hypervisor}
CACHE_DIR="$WORK_ROOT/cache"
mkdir -p "$CACHE_DIR"
RUN_DIR=$(mktemp -d "$WORK_ROOT/run.XXXXXX")
API_DIR=$(mktemp -d /run/iaas-poc-ublk-vm.XXXXXX)
BACKING_FILE="$RUN_DIR/backing.raw"
PATTERN_FILE="$RUN_DIR/pattern.bin"
OBSERVED_FILE="$RUN_DIR/observed.bin"
DESIRED="$RUN_DIR/desired.json"
API_SOCKET="$API_DIR/cloud-hypervisor.sock"
VM_INFO="$RUN_DIR/vm-info.json"
SERIAL_LOG="$RUN_DIR/serial.log"

FIRMWARE_URL=https://github.com/cloud-hypervisor/edk2/releases/download/ch-1e1b96f126/CLOUDHV.fd
FIRMWARE_SHA256=9fb511fc0dd423d90a79615a90a8ace9b9e078b4a115ea2c459e0ac2f4e60218
FIRMWARE="$CACHE_DIR/CLOUDHV.fd"

cleanup() {
  status=$?
  "$ROOT_DIR/scripts/stop-cloud-hypervisor.sh" "$VM_ID" >/dev/null 2>&1 || true
  RUBLK="$RUBLK" "$ROOT_DIR/scripts/stop-ublk-volume.sh" \
    "$VOLUME_ID" "$DEVICE_ID" >/dev/null 2>&1 || true
  if [[ "$RUN_DIR" == "$WORK_ROOT"/run.* ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ "$API_DIR" == /run/iaas-poc-ublk-vm.* ]]; then
    rm -rf "$API_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$BIN" "$RUBLK" "$CLOUD_HYPERVISOR" cmp curl dd fallocate jq realpath sha256sum systemctl; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ -c /dev/kvm ]] || { echo "/dev/kvmがありません" >&2; exit 1; }
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }
systemctl show --property=LoadState --value "$VM_UNIT" 2>/dev/null | grep -qx not-found || {
  echo "$VM_UNIT は既に存在します" >&2
  exit 1
}

RUBLK=$(realpath "$(command -v "$RUBLK")")
CLOUD_HYPERVISOR=$(realpath "$(command -v "$CLOUD_HYPERVISOR")")

if [[ ! -f "$FIRMWARE" ]] \
  || ! echo "$FIRMWARE_SHA256  $FIRMWARE" | sha256sum -c - >/dev/null 2>&1; then
  curl -fL "$FIRMWARE_URL" -o "$FIRMWARE.part"
  echo "$FIRMWARE_SHA256  $FIRMWARE.part" | sha256sum -c - >/dev/null
  mv "$FIRMWARE.part" "$FIRMWARE"
fi

fallocate -l 64M "$BACKING_FILE"
dd if=/dev/urandom of="$PATTERN_FILE" bs=4096 count=1 status=none

cat >"$DESIRED" <<EOF
{
  "volumes": [
    {
      "volume_id": "$VOLUME_ID",
      "device_id": $DEVICE_ID,
      "rublk": "$RUBLK",
      "backing_file": "$BACKING_FILE",
      "buffered_io": false
    }
  ],
  "vms": []
}
EOF

echo "desired volumeをreconcileして$DEVICEを作成"
REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].applied == true' <<<"$REPORT" >/dev/null
systemctl is-active --quiet "$VOLUME_UNIT"
dd if="$PATTERN_FILE" of="$DEVICE" bs=4096 count=1 seek=8 \
  oflag=direct conv=fsync,notrunc status=none

echo "$DEVICEをCloud Hypervisorへ接続"
"$ROOT_DIR/scripts/start-cloud-hypervisor.sh" "$VM_ID" "$CLOUD_HYPERVISOR" \
  --api-socket "$API_SOCKET" \
  --firmware "$FIRMWARE" \
  --disk path="$DEVICE" \
  --cpus boot=1 \
  --memory size=512M \
  --serial file="$SERIAL_LOG" \
  --console off >/dev/null

for _ in $(seq 1 100); do
  if curl --unix-socket "$API_SOCKET" -fsS \
    http://localhost/api/v1/vm.info -o "$VM_INFO" 2>/dev/null; then
    break
  fi
  systemctl is-active --quiet "$VM_UNIT" || {
    echo "$VM_UNIT exited before its API became ready" >&2
    systemctl --no-pager --full status "$VM_UNIT" >&2 || true
    exit 1
  }
  sleep 0.1
done

[[ -s "$VM_INFO" ]] || { echo "Cloud Hypervisor API did not become ready" >&2; exit 1; }
jq -e '.state == "Running"' "$VM_INFO" >/dev/null
jq -e --arg device "$DEVICE" '[.. | strings] | index($device) != null' \
  "$VM_INFO" >/dev/null
echo "Cloud Hypervisor state: Running, disk: $DEVICE"

"$ROOT_DIR/scripts/stop-cloud-hypervisor.sh" "$VM_ID"
dd if="$DEVICE" of="$OBSERVED_FILE" bs=4096 count=1 skip=8 iflag=direct status=none
cmp "$PATTERN_FILE" "$OBSERVED_FILE"

echo "PASS: Cloud Hypervisor uses desired ublk volume"
