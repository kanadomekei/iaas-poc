#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Cloud Hypervisorの本物のvirtio-net/TAPをvmswitchへ接続する統合テスト。
# rootで実行する。ホストを直接変更したくない場合はcontainer wrapperを使う:
#
#   ./test/cloud-hypervisor-tap-container-test.sh

set -euo pipefail

BIN=${BIN:-./target/release/vmswitch}
ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
START_VM="$ROOT_DIR/scripts/start-cloud-hypervisor.sh"
STOP_VM="$ROOT_DIR/scripts/stop-cloud-hypervisor.sh"
INSTALL_AGENT="$ROOT_DIR/scripts/install-node-agent.sh"
WORK_DIR=${WORK_DIR:-/var/tmp/iaas-poc-cloud-hypervisor}
CACHE_DIR="$WORK_DIR/cache"
mkdir -p "$CACHE_DIR"
RUN_DIR=$(mktemp -d "$WORK_DIR/run.XXXXXX")
API_DIR=$(mktemp -d /run/iaas-poc.XXXXXX)
API_SOCKET="$API_DIR/vm001.sock"

BRIDGE=br-iaas
TAP=tap-vm001
HOST_IP=172.30.0.1
VM_IP=172.30.0.11
VM_MAC=52:54:00:00:00:11
VM_ID=1
TENANT=7

UBUNTU_IMAGE=noble-server-cloudimg-amd64.img
UBUNTU_BASE_URL=https://cloud-images.ubuntu.com/noble/current
FIRMWARE_URL=https://github.com/cloud-hypervisor/edk2/releases/download/ch-1e1b96f126/CLOUDHV.fd
FIRMWARE_SHA256=9fb511fc0dd423d90a79615a90a8ace9b9e078b4a115ea2c459e0ac2f4e60218

CH_PID=""
CH_UNIT="iaas-vm-vm001.service"
AGENT_UNIT="vmswitch-agent.service"
pass=0
fail=0
ok() { echo -e "  \033[32mPASS\033[0m $*"; pass=$((pass + 1)); }
ng() { echo -e "  \033[31mFAIL\033[0m $*"; fail=$((fail + 1)); }
info() { echo -e "\033[36m==\033[0m $*"; }

cleanup() {
  status=$?
  systemctl stop "$AGENT_UNIT" 2>/dev/null || true
  "$STOP_VM" vm001 2>/dev/null || true
  ip link del "$TAP" 2>/dev/null || true
  ip link del "$BRIDGE" 2>/dev/null || true
  rm -rf /sys/fs/bpf/vmswitch 2>/dev/null || true
  if [[ "$RUN_DIR" == "$WORK_DIR"/run.* ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ "$API_DIR" == /run/iaas-poc.* ]]; then
    rm -rf "$API_DIR"
  fi
  return "$status"
}
trap cleanup EXIT

counter() {
  "$BIN" stats | awk -v key="$1" '$1 == key { print $2 }'
}

assert_increased() {
  name=$1
  before=$2
  after=$3
  if [ "$after" -gt "$before" ]; then
    ok "$name ($before -> $after)"
  else
    ng "$name ($before -> $after)"
  fi
}

require_command() {
  command -v "$1" >/dev/null || { echo "$1 が必要です"; exit 1; }
}

download_firmware() {
  firmware="$CACHE_DIR/CLOUDHV.fd"
  if [ ! -f "$firmware" ] || ! echo "$FIRMWARE_SHA256  $firmware" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$firmware"
    curl -fL "$FIRMWARE_URL" -o "$firmware.part"
    echo "$FIRMWARE_SHA256  $firmware.part" | sha256sum -c - >/dev/null
    mv "$firmware.part" "$firmware"
  fi
  echo "$firmware"
}

download_ubuntu_image() {
  image="$CACHE_DIR/$UBUNTU_IMAGE"
  sums="$RUN_DIR/SHA256SUMS"
  curl -fsSL "$UBUNTU_BASE_URL/SHA256SUMS" -o "$sums"
  expected=$(awk -v name="$UBUNTU_IMAGE" '{ file=$2; sub(/^\*/, "", file); if (file == name) print $1 }' "$sums")
  [ -n "$expected" ] || { echo "$UBUNTU_IMAGE のchecksumが見つかりません"; exit 1; }

  if [ ! -f "$image" ] || ! echo "$expected  $image" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$image"
    curl -fL "$UBUNTU_BASE_URL/$UBUNTU_IMAGE" -o "$image.part"
    echo "$expected  $image.part" | sha256sum -c - >/dev/null
    mv "$image.part" "$image"
  fi
  echo "$image"
}

[ "$(id -u)" -eq 0 ] || { echo "rootで実行してください"; exit 1; }
[ -c /dev/kvm ] || { echo "/dev/kvmがありません"; exit 1; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvmを読み書きできません"; exit 1; }
[ -x "$BIN" ] || { echo "$BINがありません"; exit 1; }

for cmd in cloud-hypervisor curl ip jq mkdosfs mcopy mountpoint ping qemu-img sshpass systemctl systemd-run; do
  require_command "$cmd"
done

mkdir -p /sys/fs/bpf
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

"$INSTALL_AGENT" "$BIN" >/dev/null
sed -i 's/^VMSWITCH_INTERVAL_MS=.*/VMSWITCH_INTERVAL_MS=200/' \
  /etc/iaas-poc/vmswitch-agent.env

info "Cloud Hypervisor firmwareとUbuntu Noble imageを準備"
FIRMWARE=$(download_firmware)
SOURCE_IMAGE=$(download_ubuntu_image)
GUEST_DISK="$RUN_DIR/ubuntu-noble.raw"
qemu-img convert -p -f qcow2 -O raw "$SOURCE_IMAGE" "$GUEST_DISK"

info "cloud-init seedを作成"
cat >"$RUN_DIR/meta-data" <<EOF
instance-id: iaas-poc-vm001
local-hostname: iaas-vm001
EOF

cat >"$RUN_DIR/user-data" <<'EOF'
#cloud-config
password: cloud123
chpasswd:
  expire: false
ssh_pwauth: true
EOF

cat >"$RUN_DIR/network-config" <<EOF
version: 2
ethernets:
  vmnic:
    match:
      macaddress: "$VM_MAC"
    set-name: eth0
    addresses:
      - $VM_IP/24
EOF

SEED_DISK="$RUN_DIR/cloud-init.img"
mkdosfs -n CIDATA -C "$SEED_DISK" 8192 >/dev/null
mcopy -oi "$SEED_DISK" "$RUN_DIR/user-data" ::user-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/meta-data" ::meta-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/network-config" ::network-config

info "bridge、TAP、eBPF policyを作成"
ip link add "$BRIDGE" type bridge
ip addr add "$HOST_IP/24" dev "$BRIDGE"
ip link set "$BRIDGE" up
ip tuntap add dev "$TAP" mode tap
ip link set "$TAP" master "$BRIDGE"
ip link set "$TAP" up

rm -rf /sys/fs/bpf/vmswitch
"$BIN" attach --dev "$TAP"
"$BIN" add-vm --dev "$TAP" --vm-id "$VM_ID" --tenant "$TENANT" --ip "$VM_IP" --mac "$VM_MAC"
"$BIN" allow --vm-id "$VM_ID" --cidr "$HOST_IP/32"

DESIRED_SOURCE="$RUN_DIR/desired-source.json"
DESIRED_STATE="/var/lib/iaas-poc/desired.json"
cat >"$DESIRED_SOURCE" <<EOF
{
  "vms": [
    {
      "vm_id": "vm001",
      "dataplane_vm_id": $VM_ID,
      "tenant_id": $TENANT,
      "ipv4": "$VM_IP",
      "mac": "$VM_MAC",
      "tap": "$TAP"
    }
  ]
}
EOF
"$BIN" write-desired --from "$DESIRED_SOURCE" --out "$DESIRED_STATE" >/dev/null

DESIRED_BEFORE=$(sha256sum "$DESIRED_STATE" | awk '{print $1}')
echo 'not-json' >"$RUN_DIR/invalid-desired.json"
if ! "$BIN" write-desired \
  --from "$RUN_DIR/invalid-desired.json" \
  --out "$DESIRED_STATE" >/dev/null 2>&1 \
  && [ "$(sha256sum "$DESIRED_STATE" | awk '{print $1}')" = "$DESIRED_BEFORE" ]; then
  ok "不正な期待状態は拒否し、既存ファイルを保持した"
else
  ng "不正な期待状態で既存ファイルが変化した"
fi

info "Cloud Hypervisor VMをtransient serviceとして起動"
SERIAL_LOG="$RUN_DIR/serial.log"
CH_LOG="$RUN_DIR/cloud-hypervisor.log"
"$START_VM" vm001 cloud-hypervisor \
  --api-socket "$API_SOCKET" \
  --firmware "$FIRMWARE" \
  --disk path="$GUEST_DISK" path="$SEED_DISK" \
  --cpus boot=2 \
  --memory size=1024M \
  --net tap="$TAP",mac="$VM_MAC" \
  --serial file="$SERIAL_LOG" \
  --console off \
  >"$CH_LOG"

if systemctl is-active --quiet "$CH_UNIT"; then
  ok "短命な起動スクリプト終了後もtransient serviceが稼働している"
else
  ng "transient serviceが稼働していない"
fi

CH_PID=$(systemctl show --property=MainPID --value "$CH_UNIT")
CH_PPID=$(ps -o ppid= -p "$CH_PID" | tr -d ' ')
if [ "$CH_PID" -gt 1 ] && [ "$CH_PPID" -eq 1 ]; then
  ok "Cloud Hypervisorの親はsystemdである (pid=$CH_PID)"
else
  ng "Cloud Hypervisorがsystemdから独立起動されていない (pid=$CH_PID ppid=$CH_PPID)"
fi

SSH=(sshpass -p cloud123 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 ubuntu@"$VM_IP")
ready=false
for _ in $(seq 1 180); do
  if ! systemctl is-active --quiet "$CH_UNIT"; then
    echo "Cloud Hypervisorが終了しました"
    systemctl status "$CH_UNIT" --no-pager || true
    journalctl -u "$CH_UNIT" --no-pager -n 100 || true
    tail -100 "$SERIAL_LOG" 2>/dev/null || true
    exit 1
  fi
  if "${SSH[@]}" true >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
[ "$ready" = true ] || {
  echo "VMのSSH起動を180秒待ちましたがtimeoutしました"
  tail -100 "$SERIAL_LOG" 2>/dev/null || true
  exit 1
}
ok "Ubuntu VMが起動しSSH接続できる"

info "T0: 新しい制御プロセスが実リソースからVM状態を復元"
OBSERVED_JSON=$("$BIN" observe --json)
if jq -e \
  'length == 1
   and .[0].vm_id == "vm001"
   and .[0].active_state == "active"
   and .[0].sub_state == "running"
   and .[0].main_pid > 1
   and .[0].api_responding
   and (.[0].taps | length == 1)
   and .[0].taps[0].name == "tap-vm001"
   and .[0].taps[0].exists
   and .[0].taps[0].ifindex > 0
   and .[0].taps[0].bpf_vm.vm_id == 1
   and .[0].taps[0].bpf_vm.tenant_id == 7
   and .[0].taps[0].bpf_vm.ipv4 == "172.30.0.11"
   and .[0].taps[0].bpf_vm.mac == "52:54:00:00:00:11"
   and .[0].issues == []' \
  <<<"$OBSERVED_JSON" >/dev/null; then
  ok "systemd・/proc・API socket・TAP・eBPF mapからvm001を復元した"
else
  ng "vm001の復元結果が実リソースと一致しない"
  echo "$OBSERVED_JSON"
fi

if "$BIN" observe --strict >/dev/null; then
  ok "strict observeで不整合がない"
else
  ng "strict observeが不整合を検出した"
fi

RECONCILE_CLEAN=$("$BIN" reconcile --desired "$DESIRED_STATE" --json)
if jq -e '.converged and (.changes | length == 0) and (.blockers | length == 0)' \
  <<<"$RECONCILE_CLEAN" >/dev/null; then
  ok "期待状態と現実が一致するとreconcileは変更しない"
else
  ng "一致状態で不要なreconcile差分が出た"
  echo "$RECONCILE_CLEAN"
fi

info "T1: ホストからVMへping"
before=$(counter rx_from_vm)
if ping -c2 -W2 -q "$VM_IP" >/dev/null; then
  ok "ホストからVMへ疎通した"
else
  ng "ホストからVMへのpingが失敗した"
fi
after=$(counter rx_from_vm)
assert_increased "virtio-net/TAPからrx_from_vm" "$before" "$after"

info "T2: VMからホストへSG許可済み通信"
before=$(counter pass_uplink)
if "${SSH[@]}" ping -c2 -W2 -q "$HOST_IP" >/dev/null; then
  ok "VMからホストへ疎通した"
else
  ng "VMからホストへのpingが失敗した"
fi
after=$(counter pass_uplink)
assert_increased "SG許可通信でpass_uplink" "$before" "$after"

info "T3: 実VMからのIP spoofingをdrop"
before=$(counter drop_spoof_ip)
"${SSH[@]}" 'iface=$(ip -o -4 addr show | awk '\''$4 ~ /^172\.30\.0\.11\// {print $2}'\''); sudo ip addr add 172.30.0.66/24 dev "$iface"; ping -I 172.30.0.66 -c2 -W1 172.30.0.1 >/dev/null 2>&1 || true; sudo ip addr del 172.30.0.66/24 dev "$iface"'
after=$(counter drop_spoof_ip)
assert_increased "偽装IPをdrop" "$before" "$after"

info "T4: 常駐agentが後から発生したeBPF登録driftを自動修復"
systemctl start "$AGENT_UNIT"
sleep 0.6
AGENT_PID=$(systemctl show --property=MainPID --value "$AGENT_UNIT")
AGENT_PPID=$(ps -o ppid= -p "$AGENT_PID" | tr -d ' ')
if systemctl is-active --quiet "$AGENT_UNIT" \
  && [ "$AGENT_PID" -gt 1 ] \
  && [ "$AGENT_PPID" -eq 1 ]; then
  ok "systemd serviceとしてagentが継続reconcileを開始した"
else
  ng "systemd serviceとしてagentを起動できない"
  systemctl status "$AGENT_UNIT" --no-pager || true
fi

"$INSTALL_AGENT" "$BIN" >/dev/null
AFTER_REINSTALL_PID=$(systemctl show --property=MainPID --value "$AGENT_UNIT")
if systemctl is-active --quiet "$AGENT_UNIT" \
  && [ "$AFTER_REINSTALL_PID" = "$AGENT_PID" ]; then
  ok "稼働中agentのbinaryとunitをatomicに再導入した"
else
  ng "再導入によって稼働中agentが停止または再起動した"
fi

systemctl restart "$AGENT_UNIT"
sleep 0.3
RESTARTED_PID=$(systemctl show --property=MainPID --value "$AGENT_UNIT")
if systemctl is-active --quiet "$AGENT_UNIT" \
  && [ "$RESTARTED_PID" -gt 1 ] \
  && [ "$RESTARTED_PID" != "$AGENT_PID" ]; then
  ok "systemctl restart後にagentが現実から再開した"
else
  ng "systemctl restart後にagentが再開しない"
fi

echo 'not-json' >"$DESIRED_STATE"
sleep 0.6
AFTER_INVALID_PID=$(systemctl show --property=MainPID --value "$AGENT_UNIT")
if systemctl is-active --quiet "$AGENT_UNIT" \
  && [ "$AFTER_INVALID_PID" = "$RESTARTED_PID" ]; then
  ok "期待状態が壊れてもagentは再起動せず次周期を待つ"
else
  ng "壊れた期待状態でagentが停止または再起動した"
fi
"$BIN" write-desired --from "$DESIRED_SOURCE" --out "$DESIRED_STATE" >/dev/null

"$BIN" add-vm --dev "$TAP" --vm-id "$VM_ID" --tenant 99 --ip "$VM_IP" --mac "$VM_MAC" >/dev/null
repaired=false
for _ in $(seq 1 50); do
  if [ "$("$BIN" observe --json | jq -r '.[0].taps[0].bpf_vm.tenant_id')" = "$TENANT" ]; then
    repaired=true
    break
  fi
  sleep 0.1
done
REPAIRED_JSON=$("$BIN" observe --json)
AGENT_JOURNAL=$(journalctl -u "$AGENT_UNIT" --no-pager -o cat)
if [ "$repaired" = true ] \
  && jq -e \
    '.[0].taps[0].bpf_vm.tenant_id == 7 and .[0].issues == []' \
    <<<"$REPAIRED_JSON" >/dev/null \
  && jq -Rse \
    '[splits("\\n") | fromjson?]
     | any(.[];
         .report != null
         and any(.report.changes[]?;
           .resource == "bpf_vm_registration"
           and .applied
           and (.reason | contains("tenant=99"))))' \
    <<<"$AGENT_JOURNAL" >/dev/null; then
  ok "復旧した期待状態を読み直し、後発tenant driftを自動修復した"
else
  ng "常駐agentがeBPF登録を修復できない"
  echo "$AGENT_JOURNAL"
  echo "$REPAIRED_JSON"
fi

info "最終統計"
"$BIN" stats
echo
echo "=============================="
echo " PASS: $pass   FAIL: $fail"
echo "=============================="
[ "$fail" -eq 0 ]
