#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Ubuntu Noble cloud imageをdesired ublk volumeとして公開し、Cloud Hypervisor
# から起動したguestのcloud-init完了マーカーをserial logで確認する。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT_DIR/target/release/vmswitch}
RUBLK=${RUBLK:-rublk}
CLOUD_HYPERVISOR=${CLOUD_HYPERVISOR:-cloud-hypervisor}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-ubuntu-boot-test}
VM_ID=${VM_ID:-ublk-ubuntu-test}
BOOT_TIMEOUT_SECONDS=${BOOT_TIMEOUT_SECONDS:-300}
DEVICE="/dev/ublkb${DEVICE_ID}"
VOLUME_UNIT="iaas-ublk-${VOLUME_ID}.service"
VM_UNIT="iaas-vm-${VM_ID}.service"
WORK_ROOT=${WORK_ROOT:-/var/tmp/iaas-poc-ublk-ubuntu}
CACHE_DIR=${CACHE_DIR:-/var/tmp/iaas-poc-cloud-hypervisor/cache}
mkdir -p "$WORK_ROOT" "$CACHE_DIR"
RUN_DIR=$(mktemp -d "$WORK_ROOT/run.XXXXXX")
API_DIR=$(mktemp -d /run/iaas-poc-ublk-ubuntu.XXXXXX)
BACKING_FILE="$RUN_DIR/ubuntu-noble.raw"
SEED_DISK="$RUN_DIR/cloud-init.img"
DESIRED="$RUN_DIR/desired.json"
API_SOCKET="$API_DIR/cloud-hypervisor.sock"
SERIAL_LOG="$RUN_DIR/serial.log"
VM_INFO="$RUN_DIR/vm-info.json"

UBUNTU_IMAGE=noble-server-cloudimg-amd64.img
UBUNTU_BASE_URL=https://cloud-images.ubuntu.com/noble/current
FIRMWARE_URL=https://github.com/cloud-hypervisor/edk2/releases/download/ch-1e1b96f126/CLOUDHV.fd
FIRMWARE_SHA256=9fb511fc0dd423d90a79615a90a8ace9b9e078b4a115ea2c459e0ac2f4e60218
FIRMWARE="$CACHE_DIR/CLOUDHV.fd"
volume_owned=false
vm_owned=false
RAW_TEMPLATE_PART=""

cleanup() {
  status=$?
  if [[ "$vm_owned" == true ]]; then
    "$ROOT_DIR/scripts/stop-cloud-hypervisor.sh" "$VM_ID" >/dev/null 2>&1 || true
  fi
  if [[ "$volume_owned" == true ]]; then
    RUBLK="$RUBLK" "$ROOT_DIR/scripts/stop-ublk-volume.sh" \
      "$VOLUME_ID" "$DEVICE_ID" >/dev/null 2>&1 || true
  fi
  if [[ "$RUN_DIR" == "$WORK_ROOT"/run.* ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ "$API_DIR" == /run/iaas-poc-ublk-ubuntu.* ]]; then
    rm -rf "$API_DIR"
  fi
  if [[ -n "$RAW_TEMPLATE_PART" && "$RAW_TEMPLATE_PART" == "$CACHE_DIR"/*.raw.part.* ]]; then
    rm -f "$RAW_TEMPLATE_PART"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$BIN" "$RUBLK" "$CLOUD_HYPERVISOR" awk curl grep jq mcopy mkdosfs qemu-img realpath sha256sum systemctl tail; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ "$BOOT_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] \
  || { echo "BOOT_TIMEOUT_SECONDS は正の整数にしてください" >&2; exit 1; }
[[ -c /dev/kvm ]] || { echo "/dev/kvmがありません" >&2; exit 1; }
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VOLUME_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VOLUME_UNIT は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VM_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VM_UNIT は既に存在します" >&2; exit 1; }

RUBLK=$(realpath "$(command -v "$RUBLK")")
CLOUD_HYPERVISOR=$(realpath "$(command -v "$CLOUD_HYPERVISOR")")

if [[ ! -f "$FIRMWARE" ]] \
  || ! echo "$FIRMWARE_SHA256  $FIRMWARE" | sha256sum -c - >/dev/null 2>&1; then
  curl -fL "$FIRMWARE_URL" -o "$FIRMWARE.part"
  echo "$FIRMWARE_SHA256  $FIRMWARE.part" | sha256sum -c - >/dev/null
  mv "$FIRMWARE.part" "$FIRMWARE"
fi

SOURCE_IMAGE="$CACHE_DIR/$UBUNTU_IMAGE"
SUMS="$RUN_DIR/SHA256SUMS"
curl -fsSL "$UBUNTU_BASE_URL/SHA256SUMS" -o "$SUMS"
EXPECTED=$(awk -v name="$UBUNTU_IMAGE" '{ file=$2; sub(/^\*/, "", file); if (file == name) print $1 }' "$SUMS")
[[ -n "$EXPECTED" ]] || { echo "$UBUNTU_IMAGEのchecksumがありません" >&2; exit 1; }
if [[ ! -f "$SOURCE_IMAGE" ]] \
  || ! echo "$EXPECTED  $SOURCE_IMAGE" | sha256sum -c - >/dev/null 2>&1; then
  curl -fL "$UBUNTU_BASE_URL/$UBUNTU_IMAGE" -o "$SOURCE_IMAGE.part"
  echo "$EXPECTED  $SOURCE_IMAGE.part" | sha256sum -c - >/dev/null
  mv "$SOURCE_IMAGE.part" "$SOURCE_IMAGE"
fi

RAW_TEMPLATE="$CACHE_DIR/ubuntu-noble-${EXPECTED}.raw"
if [[ ! -f "$RAW_TEMPLATE" ]]; then
  echo "Ubuntu Noble imageをcached raw templateへ変換"
  RAW_TEMPLATE_PART="$RAW_TEMPLATE.part.$$"
  qemu-img convert -f qcow2 -O raw "$SOURCE_IMAGE" "$RAW_TEMPLATE_PART"
  chmod 0444 "$RAW_TEMPLATE_PART"
  mv "$RAW_TEMPLATE_PART" "$RAW_TEMPLATE"
  RAW_TEMPLATE_PART=""
else
  echo "cached raw templateを使用: $RAW_TEMPLATE"
fi

cat >"$RUN_DIR/meta-data" <<EOF
instance-id: iaas-poc-ublk-ubuntu
local-hostname: iaas-ublk-ubuntu
EOF
cat >"$RUN_DIR/user-data" <<'EOF'
#cloud-config
bootcmd:
  - [sh, -c, "echo UBLK_GUEST_BOOT_STARTED > /dev/ttyS0"]
runcmd:
  - [sh, -c, "echo UBLK_GUEST_BOOT_OK > /dev/ttyS0"]
EOF
cat >"$RUN_DIR/network-config" <<'EOF'
version: 2
ethernets: {}
EOF
mkdosfs -n CIDATA -C "$SEED_DISK" 8192 >/dev/null
mcopy -oi "$SEED_DISK" "$RUN_DIR/user-data" ::user-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/meta-data" ::meta-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/network-config" ::network-config

cat >"$DESIRED" <<EOF
{
  "volumes": [
    {
      "volume_id": "$VOLUME_ID",
      "device_id": $DEVICE_ID,
      "rublk": "$RUBLK",
      "backing_file": "$BACKING_FILE",
      "source_template": "$RAW_TEMPLATE",
      "logical_block_size": 512,
      "buffered_io": false
    }
  ],
  "vms": []
}
EOF

volume_owned=true
echo "cached raw templateからUbuntu root backing fileをprovision"
PROVISION_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_backing" and .volume_changes[0].applied == true' \
  <<<"$PROVISION_REPORT" >/dev/null

echo "Ubuntu root diskをdesired ublk volumeとして起動"
START_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_runtime" and .volume_changes[0].applied == true' \
  <<<"$START_REPORT" >/dev/null

echo "Ubuntu guestをublk root diskから起動"
vm_owned=true
"$ROOT_DIR/scripts/start-cloud-hypervisor.sh" "$VM_ID" "$CLOUD_HYPERVISOR" \
  --api-socket "$API_SOCKET" \
  --firmware "$FIRMWARE" \
  --disk path="$DEVICE" path="$SEED_DISK",readonly=on \
  --cpus boot=2 \
  --memory size=1024M \
  --serial file="$SERIAL_LOG" \
  --console off >/dev/null

ready=false
for _ in $(seq 1 "$BOOT_TIMEOUT_SECONDS"); do
  if grep -q 'UBLK_GUEST_BOOT_OK' "$SERIAL_LOG" 2>/dev/null; then
    ready=true
    break
  fi
  systemctl is-active --quiet "$VM_UNIT" || {
    echo "$VM_UNIT exited while waiting for guest boot" >&2
    systemctl --no-pager --full status "$VM_UNIT" >&2 || true
    tail -100 "$SERIAL_LOG" >&2 || true
    exit 1
  }
  sleep 1
done
[[ "$ready" == true ]] || {
  echo "Ubuntu guest cloud-init did not finish within $BOOT_TIMEOUT_SECONDS seconds" >&2
  tail -100 "$SERIAL_LOG" >&2 || true
  exit 1
}

curl --unix-socket "$API_SOCKET" -fsS http://localhost/api/v1/vm.info -o "$VM_INFO"
jq -e '.state == "Running"' "$VM_INFO" >/dev/null
jq -e --arg device "$DEVICE" '[.. | strings] | index($device) != null' \
  "$VM_INFO" >/dev/null

echo "PASS: Ubuntu booted from desired ublk volume"
