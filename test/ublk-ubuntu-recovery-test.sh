#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Ubuntuがdesired ublk root diskから稼働している間にuserspace serverを
# 繰り返し強制終了し、reconcile復旧後にguestのfsync付きheartbeatが再開することを確認する。

set -euo pipefail

[[ "$(id -u)" -eq 0 ]] || { echo "rootで実行してください" >&2; exit 1; }

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${BIN:-$ROOT_DIR/target/release/vmswitch}
RUBLK=${RUBLK:-rublk}
CLOUD_HYPERVISOR=${CLOUD_HYPERVISOR:-cloud-hypervisor}
DEVICE_ID=${DEVICE_ID:-0}
VOLUME_ID=${VOLUME_ID:-ubuntu-recovery-test}
VM_ID=${VM_ID:-ublk-ubuntu-recovery-test}
BOOT_TIMEOUT_SECONDS=${BOOT_TIMEOUT_SECONDS:-300}
RECOVERY_TIMEOUT_SECONDS=${RECOVERY_TIMEOUT_SECONDS:-60}
RECOVERY_CYCLES=${RECOVERY_CYCLES:-3}
RECOVERY_MODE=${RECOVERY_MODE:-manual}
AGENT_INTERVAL_MS=${AGENT_INTERVAL_MS:-250}
DEVICE="/dev/ublkb${DEVICE_ID}"
VOLUME_UNIT="iaas-ublk-${VOLUME_ID}.service"
VM_UNIT="iaas-vm-${VM_ID}.service"
AGENT_UNIT="iaas-agent-${VM_ID}.service"
WORK_ROOT=${WORK_ROOT:-/var/tmp/iaas-poc-ublk-ubuntu-recovery}
CACHE_DIR=${CACHE_DIR:-/var/tmp/iaas-poc-cloud-hypervisor/cache}
mkdir -p "$WORK_ROOT" "$CACHE_DIR"
RUN_DIR=$(mktemp -d "$WORK_ROOT/run.XXXXXX")
API_DIR=$(mktemp -d /run/iaas-poc-ublk-ubuntu-recovery.XXXXXX)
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
agent_owned=false
RAW_TEMPLATE_PART=""

cleanup() {
  status=$?
  if [[ "$agent_owned" == true ]]; then
    systemctl stop "$AGENT_UNIT" >/dev/null 2>&1 || true
    systemctl reset-failed "$AGENT_UNIT" >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do
      load_state=$(systemctl show --property=LoadState --value "$AGENT_UNIT" 2>/dev/null || true)
      [[ -z "$load_state" || "$load_state" == not-found ]] && break
      sleep 0.1
    done
  fi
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
  if [[ "$API_DIR" == /run/iaas-poc-ublk-ubuntu-recovery.* ]]; then
    rm -rf "$API_DIR"
  fi
  if [[ -n "$RAW_TEMPLATE_PART" && "$RAW_TEMPLATE_PART" == "$CACHE_DIR"/*.raw.part.* ]]; then
    rm -f "$RAW_TEMPLATE_PART"
  fi
  return "$status"
}
trap cleanup EXIT

for cmd in "$BIN" "$RUBLK" "$CLOUD_HYPERVISOR" awk curl date grep journalctl jq mcopy mkdosfs qemu-img realpath sha256sum systemctl systemd-run tail; do
  command -v "$cmd" >/dev/null || { echo "$cmd が必要です" >&2; exit 1; }
done
for value in "$BOOT_TIMEOUT_SECONDS" "$RECOVERY_TIMEOUT_SECONDS" "$RECOVERY_CYCLES" "$AGENT_INTERVAL_MS"; do
  [[ "$value" =~ ^[1-9][0-9]*$ ]] \
    || { echo "timeout、RECOVERY_CYCLES、AGENT_INTERVAL_MSは正の整数にしてください" >&2; exit 1; }
done
[[ "$RECOVERY_MODE" == manual || "$RECOVERY_MODE" == agent ]] \
  || { echo "RECOVERY_MODEはmanualまたはagentにしてください" >&2; exit 1; }
[[ -c /dev/kvm ]] || { echo "/dev/kvmがありません" >&2; exit 1; }
[[ ! -e "$DEVICE" ]] || { echo "$DEVICE は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VOLUME_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VOLUME_UNIT は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$VM_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$VM_UNIT は既に存在します" >&2; exit 1; }
[[ "$(systemctl show --property=LoadState --value "$AGENT_UNIT" 2>/dev/null)" == not-found ]] \
  || { echo "$AGENT_UNIT は既に存在します" >&2; exit 1; }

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
instance-id: iaas-poc-ublk-ubuntu-recovery
local-hostname: iaas-ublk-ubuntu-recovery
EOF
cat >"$RUN_DIR/user-data" <<'EOF'
#cloud-config
write_files:
  - path: /usr/local/sbin/iaas-ublk-heartbeat
    permissions: '0755'
    content: |
      #!/bin/sh
      set -eu
      state=/var/lib/iaas-ublk-heartbeat
      counter=0
      if [ -r "$state" ]; then
        read -r counter < "$state"
      fi
      while :; do
        counter=$((counter + 1))
        printf '%s\n' "$counter" > "${state}.tmp"
        mv "${state}.tmp" "$state"
        sync -f "$state"
        printf 'UBLK_GUEST_HEARTBEAT %s\n' "$counter" > /dev/ttyS0
        sleep 1
      done
  - path: /etc/systemd/system/iaas-ublk-heartbeat.service
    permissions: '0644'
    content: |
      [Unit]
      Description=IaaS ublk recovery heartbeat
      After=local-fs.target

      [Service]
      Type=simple
      ExecStart=/usr/local/sbin/iaas-ublk-heartbeat
      Restart=always
      RestartSec=1

      [Install]
      WantedBy=multi-user.target
runcmd:
  - [systemctl, daemon-reload]
  - [systemctl, enable, --now, iaas-ublk-heartbeat.service]
  - [sh, -c, "echo UBLK_RECOVERY_TEST_READY > /dev/ttyS0"]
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

latest_heartbeat() {
  if [[ ! -f "$SERIAL_LOG" ]]; then
    echo 0
    return
  fi
  awk '/UBLK_GUEST_HEARTBEAT [0-9]+/ {
         for (i = 1; i <= NF; i++) {
           if ($i == "UBLK_GUEST_HEARTBEAT" && $(i + 1) + 0 > max) {
             max = $(i + 1) + 0
           }
         }
       }
       END { print max + 0 }' "$SERIAL_LOG"
}

volume_owned=true
echo "cached raw templateからUbuntu root backing fileをprovision"
PROVISION_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_backing" and .volume_changes[0].applied == true' \
  <<<"$PROVISION_REPORT" >/dev/null

echo "Ubuntu root diskをdesired ublk volumeとして起動"
START_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json)
jq -e '.volume_changes[0].resource == "volume_runtime" and .volume_changes[0].applied == true' \
  <<<"$START_REPORT" >/dev/null

echo "Ubuntu guestとfsync付きheartbeatを起動"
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
  heartbeat=$(latest_heartbeat)
  if grep -q 'UBLK_RECOVERY_TEST_READY' "$SERIAL_LOG" 2>/dev/null \
    && [[ "$heartbeat" -ge 2 ]]; then
    ready=true
    break
  fi
  systemctl is-active --quiet "$VM_UNIT" || {
    echo "$VM_UNIT exited while waiting for guest heartbeat" >&2
    systemctl --no-pager --full status "$VM_UNIT" >&2 || true
    tail -100 "$SERIAL_LOG" >&2 || true
    exit 1
  }
  sleep 1
done
[[ "$ready" == true ]] || {
  echo "guest heartbeat did not start within $BOOT_TIMEOUT_SECONDS seconds" >&2
  tail -100 "$SERIAL_LOG" >&2 || true
  exit 1
}

if [[ "$RECOVERY_MODE" == agent ]]; then
  echo "vmswitch agentを${AGENT_INTERVAL_MS}ms周期で起動"
  agent_owned=true
  systemd-run \
    --unit="$AGENT_UNIT" \
    --slice=iaas.slice \
    --service-type=exec \
    --collect \
    --expand-environment=no \
    --property=Restart=no \
    --property=KillMode=mixed \
    --property=TimeoutStopSec=10s \
    --description="IaaS automatic ublk recovery test agent" \
    -- "$BIN" agent \
    --desired "$DESIRED" \
    --interval-ms "$AGENT_INTERVAL_MS" \
    --json >/dev/null
  systemctl is-active --quiet "$AGENT_UNIT"
fi

CURRENT_PID=$(systemctl show --property=MainPID --value "$VOLUME_UNIT")
[[ "$CURRENT_PID" -gt 0 ]] || { echo "$VOLUME_UNIT has no MainPID" >&2; exit 1; }
MAX_RECOVERY_MS=0

for cycle in $(seq 1 "$RECOVERY_CYCLES"); do
  echo "recovery cycle $cycle/$RECOVERY_CYCLES: rublk MainPID $CURRENT_PID をSIGKILL"
  BASELINE_HEARTBEAT=$(latest_heartbeat)
  QUIESCED_OBSERVED=false
  RECOVERY_STARTED_MS=$(date +%s%3N)
  systemctl kill --kill-whom=main --signal=SIGKILL "$VOLUME_UNIT"
  for _ in $(seq 1 100); do
    if "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q 'state QUIESCED'; then
      QUIESCED_OBSERVED=true
      break
    fi
    if [[ "$RECOVERY_MODE" == agent ]]; then
      observed_pid=$(systemctl show --property=MainPID --value "$VOLUME_UNIT" 2>/dev/null || true)
      if [[ "$observed_pid" =~ ^[1-9][0-9]*$ && "$observed_pid" -ne "$CURRENT_PID" ]]; then
        break
      fi
    fi
    sleep 0.1
  done
  if [[ "$RECOVERY_MODE" == manual && "$QUIESCED_OBSERVED" != true ]]; then
    echo "device did not remain QUIESCED for manual recovery" >&2
    "$RUBLK" list --number "$DEVICE_ID" >&2 || true
    exit 1
  fi
  systemctl is-active --quiet "$VM_UNIT"
  if [[ "$QUIESCED_OBSERVED" == true ]]; then
    BASELINE_HEARTBEAT=$(latest_heartbeat)
    echo "device state observed: QUIESCED, guest heartbeat: $BASELINE_HEARTBEAT"
  else
    echo "agent recovered before QUIESCED poll, pre-failure heartbeat: $BASELINE_HEARTBEAT"
  fi

  if [[ "$RECOVERY_MODE" == manual ]]; then
    echo "reconcile --applyでublk volumeを復旧"
    if ! RECOVER_REPORT=$("$BIN" reconcile --desired "$DESIRED" --apply --json); then
      jq . <<<"$RECOVER_REPORT" >&2 || echo "$RECOVER_REPORT" >&2
      exit 1
    fi
    jq -e '.blockers == [] and .volume_changes[0].applied == true' \
      <<<"$RECOVER_REPORT" >/dev/null
  else
    echo "vmswitch agentによる自動復旧を待機"
  fi

  NEXT_PID=0
  for _ in $(seq 1 "$((RECOVERY_TIMEOUT_SECONDS * 10))"); do
    candidate_pid=$(systemctl show --property=MainPID --value "$VOLUME_UNIT" 2>/dev/null || true)
    if [[ "$candidate_pid" =~ ^[1-9][0-9]*$ && "$candidate_pid" -ne "$CURRENT_PID" ]] \
      && systemctl is-active --quiet "$VOLUME_UNIT" \
      && "$RUBLK" list --number "$DEVICE_ID" 2>/dev/null | grep -q 'state LIVE'; then
      NEXT_PID=$candidate_pid
      break
    fi
    if [[ "$RECOVERY_MODE" == agent ]] && ! systemctl is-active --quiet "$AGENT_UNIT"; then
      echo "$AGENT_UNIT exited while waiting for automatic storage recovery" >&2
      systemctl --no-pager --full status "$AGENT_UNIT" >&2 || true
      exit 1
    fi
    sleep 0.1
  done
  [[ "$NEXT_PID" -gt 0 ]] || {
    echo "$RECOVERY_MODE recovery has no new rublk MainPID" >&2
    [[ "$RECOVERY_MODE" == agent ]] \
      && journalctl -u "$AGENT_UNIT" --no-pager -n 20 >&2 || true
    exit 1
  }

  recovered=false
  for _ in $(seq 1 "$RECOVERY_TIMEOUT_SECONDS"); do
    AFTER_HEARTBEAT=$(latest_heartbeat)
    if [[ "$AFTER_HEARTBEAT" -gt "$BASELINE_HEARTBEAT" ]]; then
      recovered=true
      break
    fi
    systemctl is-active --quiet "$VM_UNIT" || {
      echo "$VM_UNIT exited while waiting for recovered guest I/O" >&2
      systemctl --no-pager --full status "$VM_UNIT" >&2 || true
      exit 1
    }
    sleep 1
  done
  [[ "$recovered" == true ]] || {
    echo "guest I/O did not resume within $RECOVERY_TIMEOUT_SECONDS seconds" >&2
    tail -100 "$SERIAL_LOG" >&2 || true
    exit 1
  }

  RECOVERY_FINISHED_MS=$(date +%s%3N)
  RECOVERY_MS=$((RECOVERY_FINISHED_MS - RECOVERY_STARTED_MS))
  if (( RECOVERY_MS > MAX_RECOVERY_MS )); then
    MAX_RECOVERY_MS=$RECOVERY_MS
  fi
  echo "cycle $cycle: device LIVE, rublk MainPID $CURRENT_PID -> $NEXT_PID"
  echo "cycle $cycle: guest heartbeat $BASELINE_HEARTBEAT -> $AFTER_HEARTBEAT, recovery ${RECOVERY_MS}ms"
  CURRENT_PID=$NEXT_PID
done

curl --unix-socket "$API_SOCKET" -fsS http://localhost/api/v1/vm.info -o "$VM_INFO"
jq -e '.state == "Running"' "$VM_INFO" >/dev/null
jq -e --arg device "$DEVICE" '[.. | strings] | index($device) != null' \
  "$VM_INFO" >/dev/null

echo "PASS: Ubuntu guest I/O recovered across $RECOVERY_CYCLES ublk failures (max ${MAX_RECOVERY_MS}ms)"
