#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Talos Linux NoCloud imageをdesired ublk volumeとして公開し、Cloud Hypervisor
# から起動したguestのTalos APIへ静的IPで到達できることを確認する。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT_DIR/target/release/vmswitch}
RUBLK=${RUBLK:-rublk}
CLOUD_HYPERVISOR=${CLOUD_HYPERVISOR:-cloud-hypervisor}
TALOSCTL=${TALOSCTL:-talosctl}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-talos-boot-test}
VM_ID=${VM_ID:-ublk-talos-test}
DATAPLANE_VM_ID=${DATAPLANE_VM_ID:-31}
TENANT_ID=${TENANT_ID:-31}
BRIDGE=${BRIDGE:-br-talos-test}
TAP=${TAP:-tap-talos-test}
HOST_IP=${HOST_IP:-172.31.0.1}
VM_IP=${VM_IP:-172.31.0.11}
VM_MAC=${VM_MAC:-52:54:00:00:00:31}
API_TIMEOUT_SECONDS=${API_TIMEOUT_SECONDS:-300}
DEVICE="/dev/ublkb${DEVICE_ID}"
VOLUME_UNIT="iaas-ublk-${VOLUME_ID}.service"
VM_UNIT="iaas-vm-${VM_ID}.service"
WORK_ROOT=${WORK_ROOT:-/var/tmp/iaas-poc-ublk-talos}
CACHE_DIR=${CACHE_DIR:-/var/tmp/iaas-poc-cloud-hypervisor/cache}
mkdir -p "$WORK_ROOT" "$CACHE_DIR"
RUN_DIR=$(mktemp -d "$WORK_ROOT/run.XXXXXX")
BACKING_FILE="$RUN_DIR/talos.raw"
SEED_DISK="$RUN_DIR/cidata.img"
DESIRED="$RUN_DIR/desired.json"
TALOS_STATUS="$RUN_DIR/machine-status.json"
TALOS_CONFIG_DIR="$RUN_DIR/talos-config"
TALOSCONFIG="$TALOS_CONFIG_DIR/talosconfig"

TALOS_VERSION=${TALOS_VERSION:-v1.13.3}
TALOS_SCHEMATIC=${TALOS_SCHEMATIC:-376567988ad370138ad8b2698212367b8edcb69b5fd68c80be1f2ec7d603b4ba}
TALOS_IMAGE="nocloud-amd64.raw.xz"
TALOS_IMAGE_URL="https://factory.talos.dev/image/${TALOS_SCHEMATIC}/${TALOS_VERSION}/${TALOS_IMAGE}"
FIRMWARE_URL=https://github.com/cloud-hypervisor/edk2/releases/download/ch-1e1b96f126/CLOUDHV.fd
FIRMWARE_SHA256=9fb511fc0dd423d90a79615a90a8ace9b9e078b4a115ea2c459e0ac2f4e60218
FIRMWARE="$CACHE_DIR/CLOUDHV.fd"
vm_started=false
volume_started=false
bridge_created=false
RAW_TEMPLATE_PART=""

cleanup() {
  status=$?
  if [[ "$vm_started" == true ]]; then
    "$ROOT_DIR/scripts/stop-cloud-hypervisor.sh" "$VM_ID" >/dev/null 2>&1 || true
  fi
  if [[ "$volume_started" == true ]]; then
    RUBLK="$RUBLK" "$ROOT_DIR/scripts/stop-ublk-volume.sh" \
      "$VOLUME_ID" "$DEVICE_ID" >/dev/null 2>&1 || true
  fi
  ip link del "$TAP" >/dev/null 2>&1 || true
  if [[ "$bridge_created" == true ]]; then
    ip link del "$BRIDGE" >/dev/null 2>&1 || true
  fi
  rm -f "/run/iaas/${VM_ID}.vmswitch-owner.json"
  rm -rf /sys/fs/bpf/vmswitch >/dev/null 2>&1 || true
  if [[ "$RUN_DIR" == "$WORK_ROOT"/run.* ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ -n "$RAW_TEMPLATE_PART" && "$RAW_TEMPLATE_PART" == "$CACHE_DIR"/*.raw.part.* ]]; then
    rm -f "$RAW_TEMPLATE_PART"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$BIN" "$RUBLK" "$CLOUD_HYPERVISOR" "$TALOSCTL" \
  awk curl ip journalctl jq mcopy mkdosfs qemu-img realpath sha256sum systemctl timeout xz; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ "$API_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] \
  || { echo "API_TIMEOUT_SECONDS は正の整数にしてください" >&2; exit 1; }
[[ -c /dev/kvm ]] || { echo "/dev/kvmがありません" >&2; exit 1; }
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }
[[ ! -e "/sys/class/net/$BRIDGE" ]] || { echo "$BRIDGE は既に存在します" >&2; exit 1; }
[[ ! -e "/sys/class/net/$TAP" ]] || { echo "$TAP は既に存在します" >&2; exit 1; }
[[ ! -e /sys/fs/bpf/vmswitch ]] \
  || { echo "/sys/fs/bpf/vmswitch は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VOLUME_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VOLUME_UNIT は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VM_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VM_UNIT は既に存在します" >&2; exit 1; }

RUBLK=$(realpath "$(command -v "$RUBLK")")
CLOUD_HYPERVISOR=$(realpath "$(command -v "$CLOUD_HYPERVISOR")")
TALOSCTL=$(realpath "$(command -v "$TALOSCTL")")

if [[ ! -f "$FIRMWARE" ]] \
  || ! echo "$FIRMWARE_SHA256  $FIRMWARE" | sha256sum -c - >/dev/null 2>&1; then
  curl -fL "$FIRMWARE_URL" -o "$FIRMWARE.part"
  echo "$FIRMWARE_SHA256  $FIRMWARE.part" | sha256sum -c - >/dev/null
  mv "$FIRMWARE.part" "$FIRMWARE"
fi

SOURCE_IMAGE="$CACHE_DIR/${TALOS_VERSION}-${TALOS_IMAGE}"
SOURCE_CHECKSUM="$SOURCE_IMAGE.sha256"
if [[ ! -f "$SOURCE_IMAGE" ]] \
  || [[ ! -f "$SOURCE_CHECKSUM" ]] \
  || ! sha256sum -c "$SOURCE_CHECKSUM" >/dev/null 2>&1 \
  || ! xz -t "$SOURCE_IMAGE"; then
  echo "Talos ${TALOS_VERSION} NoCloud imageをImage Factoryから取得"
  rm -f "$SOURCE_IMAGE.part" "$SOURCE_CHECKSUM"
  curl -fL "$TALOS_IMAGE_URL" -o "$SOURCE_IMAGE.part"
  xz -t "$SOURCE_IMAGE.part"
  mv "$SOURCE_IMAGE.part" "$SOURCE_IMAGE"
  sha256sum "$SOURCE_IMAGE" >"$SOURCE_CHECKSUM"
else
  echo "cached Talos imageを使用: $SOURCE_IMAGE"
fi

SOURCE_SHA256=$(awk '{print $1}' "$SOURCE_CHECKSUM")
RAW_TEMPLATE="$CACHE_DIR/talos-nocloud-${TALOS_VERSION}-${SOURCE_SHA256}.raw"
if [[ ! -f "$RAW_TEMPLATE" ]]; then
  echo "Talos NoCloud imageをcached raw templateへ展開"
  RAW_TEMPLATE_PART="$RAW_TEMPLATE.part.$$"
  xz -dc "$SOURCE_IMAGE" >"$RAW_TEMPLATE_PART"
  qemu-img info --output=json "$RAW_TEMPLATE_PART" \
    | jq -e '.format == "raw" and .["virtual-size"] > 0' >/dev/null
  chmod 0444 "$RAW_TEMPLATE_PART"
  mv "$RAW_TEMPLATE_PART" "$RAW_TEMPLATE"
  RAW_TEMPLATE_PART=""
else
  echo "cached raw templateを使用: $RAW_TEMPLATE"
fi

mkdir -p "$TALOS_CONFIG_DIR"
"$TALOSCTL" gen config iaas-poc-talos "https://$VM_IP:6443" \
  --output "$TALOS_CONFIG_DIR" \
  --install-disk /dev/vda \
  --talos-version "$TALOS_VERSION" \
  --with-docs=false \
  --with-examples=false

cat >"$RUN_DIR/meta-data" <<EOF
instance-id: iaas-poc-ublk-talos
local-hostname: iaas-talos
EOF
cat >"$RUN_DIR/network-config" <<EOF
version: 1
config:
  - type: physical
    name: eth0
    mac_address: "$VM_MAC"
    subnets:
      - type: static
        address: $VM_IP
        netmask: 255.255.255.0
EOF
mkdosfs -n CIDATA -C "$SEED_DISK" 8192 >/dev/null
mcopy -oi "$SEED_DISK" "$TALOS_CONFIG_DIR/controlplane.yaml" ::user-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/meta-data" ::meta-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/network-config" ::network-config

echo "Talos用bridgeを作成: $BRIDGE ($HOST_IP/24)"
ip link add "$BRIDGE" type bridge
bridge_created=true
ip addr add "$HOST_IP/24" dev "$BRIDGE"
ip link set "$BRIDGE" up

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
      "buffered_io": true
    }
  ],
  "vms": [
    {
      "vm_id": "$VM_ID",
      "dataplane_vm_id": $DATAPLANE_VM_ID,
      "tenant_id": $TENANT_ID,
      "ipv4": "$VM_IP",
      "mac": "$VM_MAC",
      "tap": "$TAP",
      "egress_allow": ["$HOST_IP/32"],
      "launch": {
        "cloud_hypervisor": "$CLOUD_HYPERVISOR",
        "firmware": "$FIRMWARE",
        "disks": [
          {"path": "$DEVICE"},
          {"path": "$SEED_DISK", "readonly": true}
        ],
        "bridge": "$BRIDGE",
        "cpus": 2,
        "memory_mib": 2048
      }
    }
  ]
}
EOF

echo "Talos root backing fileをtemplateからprovision"
"$BIN" reconcile --desired "$DESIRED" --apply --json >/dev/null

echo "Talos root diskをdesired ublk volumeとして起動"
volume_started=true
"$BIN" reconcile --desired "$DESIRED" --apply --json >/dev/null

echo "Talos guestを起動"
vm_started=true
LAUNCH_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e 'any(.changes[]?; .resource == "vm_runtime" and .applied)' \
  <<<"$LAUNCH_REPORT" >/dev/null

echo "Talos APIを待機: $VM_IP:50000"
ready=false
for _ in $(seq 1 "$API_TIMEOUT_SECONDS"); do
  if timeout 5 "$TALOSCTL" get machinestatus \
    --talosconfig "$TALOSCONFIG" \
    --nodes "$VM_IP" --endpoints "$VM_IP" --output json \
    >"$TALOS_STATUS" 2>/dev/null; then
    ready=true
    break
  fi
  systemctl is-active --quiet "$VM_UNIT" || {
    echo "$VM_UNIT exited while waiting for Talos API" >&2
    systemctl --no-pager --full status "$VM_UNIT" >&2 || true
    journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
    exit 1
  }
  sleep 1
done
[[ "$ready" == true ]] || {
  echo "Talos API did not respond within $API_TIMEOUT_SECONDS seconds" >&2
  ip addr show "$BRIDGE" >&2 || true
  ip neigh show dev "$BRIDGE" >&2 || true
  journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
  exit 1
}

jq -e 'type == "object" or type == "array"' "$TALOS_STATUS" >/dev/null
echo "PASS: Talos ${TALOS_VERSION} booted from desired ublk volume and Talos API responded"
