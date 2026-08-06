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
DISABLE_IO_URING=${DISABLE_IO_URING:-true}
DISABLE_AIO=${DISABLE_AIO:-true}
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
INVENTORY="$RUN_DIR/node-inventory.json"
TALOS_STATUS="$RUN_DIR/machine-status.json"
TALOS_CONFIG_DIR="$RUN_DIR/talos-config"
TALOSCONFIG="$TALOS_CONFIG_DIR/talosconfig"

TALOS_VERSION=${TALOS_VERSION:-v1.13.3}
# Cloud HypervisorはUEFIで起動するため、dual bootのauto imageではなく
# sd-boot専用imageを使う。auto imageは初回起動時にTalosが不要なGRUB
# partitionを削除してGPTを書き直すため、ublk経路の検証に余計な破壊的I/Oが入る。
TALOS_SCHEMATIC=${TALOS_SCHEMATIC:-9ed5fecdacb36b5c5427b87d409f1065cfb2df69b0f71c58b868d9d466d8dab3}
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

wait_for_talos_api() {
  status_file=$1
  echo "Talos APIを待機: $VM_IP:50000"
  for _ in $(seq 1 "$API_TIMEOUT_SECONDS"); do
    if timeout 5 "$TALOSCTL" get machinestatus \
      --talosconfig "$TALOSCONFIG" \
      --nodes "$VM_IP" --endpoints "$VM_IP" --output json \
      >"$status_file" 2>/dev/null; then
      jq -e 'type == "object" or type == "array"' "$status_file" >/dev/null
      return 0
    fi
    systemctl is-active --quiet "$VM_UNIT" || {
      echo "$VM_UNIT exited while waiting for Talos API" >&2
      systemctl --no-pager --full status "$VM_UNIT" >&2 || true
      journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
      return 1
    }
    sleep 1
  done
  echo "Talos API did not respond within $API_TIMEOUT_SECONDS seconds" >&2
  ip addr show "$BRIDGE" >&2 || true
  ip neigh show dev "$BRIDGE" >&2 || true
  journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
  return 1
}

volume_status_is_ready() {
  jq -e '
    [.. | objects | select(has("phase")) | .phase | tostring | ascii_downcase]
    | any(. == "ready" or . == "6" or . == "volume_phase_ready")
  ' "$1" >/dev/null
}

volume_status_is_failed() {
  jq -e '
    [.. | objects | select(has("phase")) | .phase | tostring | ascii_downcase]
    | any(. == "failed" or . == "7" or . == "volume_phase_failed")
  ' "$1" >/dev/null
}

wait_for_talos_storage_ready() {
  label=$1
  state_file="$RUN_DIR/${label}-state-volume-status.json"
  ephemeral_file="$RUN_DIR/${label}-ephemeral-volume-status.json"
  echo "TalosのSTATE・EPHEMERAL volume永続化を待機"

  deadline=$((SECONDS + API_TIMEOUT_SECONDS))
  while (( SECONDS < deadline )); do
    state_ready=false
    ephemeral_ready=false
    state_failed=false
    ephemeral_failed=false
    if timeout 5 "$TALOSCTL" get volumestatus STATE \
      --talosconfig "$TALOSCONFIG" \
      --nodes "$VM_IP" --endpoints "$VM_IP" --output json \
      >"$state_file" 2>/dev/null; then
      volume_status_is_ready "$state_file" && state_ready=true
      volume_status_is_failed "$state_file" && state_failed=true
    fi
    if timeout 5 "$TALOSCTL" get volumestatus EPHEMERAL \
      --talosconfig "$TALOSCONFIG" \
      --nodes "$VM_IP" --endpoints "$VM_IP" --output json \
      >"$ephemeral_file" 2>/dev/null; then
      volume_status_is_ready "$ephemeral_file" && ephemeral_ready=true
      volume_status_is_failed "$ephemeral_file" && ephemeral_failed=true
    fi
    if [[ "$state_ready" == true && "$ephemeral_ready" == true ]]; then
      echo "Talos storage ready: STATE, EPHEMERAL"
      return 0
    fi
    if [[ "$state_failed" == true || "$ephemeral_failed" == true ]]; then
      echo "Talos storage entered failed phase" >&2
      jq . "$state_file" >&2 || true
      jq . "$ephemeral_file" >&2 || true
      journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
      return 1
    fi
    systemctl is-active --quiet "$VM_UNIT" || {
      echo "$VM_UNIT exited while waiting for Talos storage" >&2
      systemctl --no-pager --full status "$VM_UNIT" >&2 || true
      journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
      return 1
    }
    sleep 1
  done

  echo "Talos storage did not become ready within $API_TIMEOUT_SECONDS seconds" >&2
  for status_file in "$state_file" "$ephemeral_file"; do
    if [[ -s "$status_file" ]]; then
      echo "--- $status_file" >&2
      jq . "$status_file" >&2 || true
    fi
  done
  journalctl --no-pager -u "$VM_UNIT" -n 150 >&2 || true
  return 1
}

assert_clean_boot_journal() {
  invocation_id=$1
  journal_file=$2
  journalctl --no-pager "_SYSTEMD_INVOCATION_ID=$invocation_id" >"$journal_file"
  if grep -Eq 'I/O error, dev vda|Buffer I/O error on dev vda|error running phase.*failed to write GPT|\[talos\] rebooting in' \
    "$journal_file"; then
    echo "Talos boot中にroot disk I/O errorまたはguest再起動を検出しました" >&2
    grep -E 'I/O error, dev vda|Buffer I/O error on dev vda|failed to write GPT|\[talos\] rebooting in' \
      "$journal_file" >&2 || true
    return 1
  fi
}

assert_inventory() {
  checkpoint_file=$(jq -r '.desired_checkpoint.file' "$INVENTORY")
  jq -e \
    --arg node_id "$(tr -d '\n' </etc/machine-id)" \
    --arg desired_path "$DESIRED" \
    '.schema_version == 2
     and .managed_by == "vmswitch"
     and .node_id == $node_id
     and .generation == 1
     and .desired_path == $desired_path
     and (.desired_checkpoint.sha256 | length) == 64' \
    "$INVENTORY" >/dev/null
  jq -e \
    '(.volumes | length) == 1 and (.vms | length) == 1' \
    "$(dirname "$INVENTORY")/$checkpoint_file" >/dev/null
}

assert_disk_backend_arguments() {
  main_pid=$(systemctl show --property=MainPID --value "$VM_UNIT")
  [[ "$main_pid" =~ ^[1-9][0-9]*$ && -r "/proc/$main_pid/cmdline" ]] \
    || { echo "$VM_UNIT の実行中プロセスを取得できません" >&2; return 1; }
  expected_disk="path=$DEVICE,image_type=raw"
  if [[ "$DISABLE_IO_URING" == true ]]; then
    expected_disk+=",_disable_io_uring=on"
  fi
  if [[ "$DISABLE_AIO" == true ]]; then
    expected_disk+=",_disable_aio=on"
  fi
  tr '\0' '\n' <"/proc/$main_pid/cmdline" \
    | grep -Fx -- "$expected_disk" >/dev/null \
    || { echo "Cloud Hypervisorへ期待したdisk backend設定が渡っていません: $expected_disk" >&2; return 1; }
}

for cmd in "$BIN" "$RUBLK" "$CLOUD_HYPERVISOR" "$TALOSCTL" \
  awk curl ip journalctl jq mcopy mkdosfs qemu-img realpath sha256sum systemctl timeout tr xz; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
[[ "$API_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] \
  || { echo "API_TIMEOUT_SECONDS は正の整数にしてください" >&2; exit 1; }
[[ "$DISABLE_IO_URING" == true || "$DISABLE_IO_URING" == false ]] \
  || { echo "DISABLE_IO_URING はtrueまたはfalseにしてください" >&2; exit 1; }
[[ "$DISABLE_AIO" == true || "$DISABLE_AIO" == false ]] \
  || { echo "DISABLE_AIO はtrueまたはfalseにしてください" >&2; exit 1; }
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

SOURCE_IMAGE="$CACHE_DIR/${TALOS_SCHEMATIC}-${TALOS_VERSION}-${TALOS_IMAGE}"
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
      "capacity_bytes": 10737418240,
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
          {
            "path": "$DEVICE",
            "image_type": "raw",
            "disable_io_uring": $DISABLE_IO_URING,
            "disable_aio": $DISABLE_AIO
          },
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
"$BIN" reconcile --desired "$DESIRED" --inventory "$INVENTORY" --apply --json >/dev/null

echo "Talos root diskをdesired ublk volumeとして起動"
volume_started=true
"$BIN" reconcile --desired "$DESIRED" --inventory "$INVENTORY" --apply --json >/dev/null

echo "Talos guestを起動"
vm_started=true
LAUNCH_REPORT=$("$BIN" reconcile \
  --desired "$DESIRED" --inventory "$INVENTORY" --apply --json)
jq -e 'any(.changes[]?; .resource == "vm_runtime" and .applied)' \
  <<<"$LAUNCH_REPORT" >/dev/null
VM_INVOCATION_ID=$(systemctl show --property=InvocationID --value "$VM_UNIT")
[[ "$VM_INVOCATION_ID" =~ ^[0-9a-f]{32}$ ]] \
  || { echo "$VM_UNIT のInvocationIDを取得できません" >&2; exit 1; }
assert_disk_backend_arguments

wait_for_talos_api "$TALOS_STATUS"
wait_for_talos_storage_ready first-boot
assert_inventory
assert_clean_boot_journal "$VM_INVOCATION_ID" "$RUN_DIR/vm-first-boot-journal.log"

echo "host再起動相当のruntime消失を模擬"
"$ROOT_DIR/scripts/stop-cloud-hypervisor.sh" "$VM_ID"
vm_started=false
RUBLK="$RUBLK" "$ROOT_DIR/scripts/stop-ublk-volume.sh" "$VOLUME_ID" "$DEVICE_ID"
volume_started=false
rm -f "/run/iaas/${VM_ID}.vmswitch-owner.json" "/run/iaas/${VM_ID}.sock"
ip link del "$TAP" >/dev/null 2>&1 || true
rm -rf /sys/fs/bpf/vmswitch
[[ -f "$BACKING_FILE" && -f "$INVENTORY" ]] \
  || { echo "永続backingまたはnode inventoryが失われました" >&2; exit 1; }

echo "persistent inventoryからublk volumeを再作成"
volume_started=true
RESTORE_VOLUME_REPORT=$("$BIN" reconcile \
  --desired "$DESIRED" --inventory "$INVENTORY" --apply --json)
jq -e 'any(.volume_changes[]?; .resource == "volume_runtime" and .applied)' \
  <<<"$RESTORE_VOLUME_REPORT" >/dev/null

echo "persistent inventoryからTalos guestを再作成"
vm_started=true
RESTORE_VM_REPORT=$("$BIN" reconcile \
  --desired "$DESIRED" --inventory "$INVENTORY" --apply --json)
jq -e 'any(.changes[]?; .resource == "vm_runtime" and .applied)' \
  <<<"$RESTORE_VM_REPORT" >/dev/null
RESTORE_INVOCATION_ID=$(systemctl show --property=InvocationID --value "$VM_UNIT")
[[ "$RESTORE_INVOCATION_ID" =~ ^[0-9a-f]{32}$ && "$RESTORE_INVOCATION_ID" != "$VM_INVOCATION_ID" ]] \
  || { echo "$VM_UNIT の新しいInvocationIDを取得できません" >&2; exit 1; }
assert_disk_backend_arguments

wait_for_talos_api "$RUN_DIR/restored-machine-status.json"
wait_for_talos_storage_ready restored-boot
assert_inventory
assert_clean_boot_journal "$RESTORE_INVOCATION_ID" "$RUN_DIR/vm-restored-boot-journal.log"
echo "PASS: Talos ${TALOS_VERSION} and ublk runtime recovered from persistent node inventory"
