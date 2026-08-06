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
VM_STATE_DIR=""

BRIDGE=br-iaas
MANAGED_BRIDGE=br-managed
MANAGED_OVERLAY=vx-managed
TAP=tap-vm001
HOST_IP=172.30.0.1
VM_IP=172.30.0.11
VM_MAC=52:54:00:00:00:11
VM_ID=1
TENANT=7
TAP2=tap-vm002
VM_IP2=172.30.0.12
VM_MAC2=52:54:00:00:00:12
VM_ID2=2

UBUNTU_IMAGE=noble-server-cloudimg-amd64.img
UBUNTU_BASE_URL=https://cloud-images.ubuntu.com/noble/current
FIRMWARE_URL=https://github.com/cloud-hypervisor/edk2/releases/download/ch-1e1b96f126/CLOUDHV.fd
FIRMWARE_SHA256=9fb511fc0dd423d90a79615a90a8ace9b9e078b4a115ea2c459e0ac2f4e60218

CH_PID=""
CH_UNIT="iaas-vm-vm001.service"
CH_UNIT2="iaas-vm-vm002.service"
VM2_OWNER="/run/iaas/vm002.vmswitch-owner.json"
AGENT_UNIT="vmswitch-agent.service"
RUNTIME_JOURNAL="/var/lib/iaas-poc/node-inventory.runtime.json"
pass=0
fail=0
ok() { echo -e "  \033[32mPASS\033[0m $*"; pass=$((pass + 1)); }
ng() { echo -e "  \033[31mFAIL\033[0m $*"; fail=$((fail + 1)); }
info() { echo -e "\033[36m==\033[0m $*"; }

cleanup() {
  status=$?
  systemctl stop "$AGENT_UNIT" 2>/dev/null || true
  "$STOP_VM" vm001 2>/dev/null || true
  "$STOP_VM" vm002 2>/dev/null || true
  ip link del "$TAP" 2>/dev/null || true
  ip link del "$TAP2" 2>/dev/null || true
  ip link del "$BRIDGE" 2>/dev/null || true
  ip link del "$MANAGED_BRIDGE" 2>/dev/null || true
  ip link del "$MANAGED_OVERLAY" 2>/dev/null || true
  rm -rf /sys/fs/bpf/vmswitch 2>/dev/null || true
  if [[ "$RUN_DIR" == "$WORK_DIR"/run.* ]]; then
    rm -rf "$RUN_DIR"
  fi
  if [[ "$API_DIR" == /run/iaas-poc.* ]]; then
    rm -rf "$API_DIR"
  fi
  if [[ "$VM_STATE_DIR" == /var/lib/iaas-poc/test.* ]]; then
    rm -rf "$VM_STATE_DIR"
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
VM_STATE_DIR=$(mktemp -d /var/lib/iaas-poc/test.XXXXXX)
sed -i 's/^VMSWITCH_INTERVAL_MS=.*/VMSWITCH_INTERVAL_MS=200/' \
  /etc/iaas-poc/vmswitch-agent.env

info "Cloud Hypervisor firmwareとUbuntu Noble imageを準備"
FIRMWARE_SOURCE=$(download_firmware)
FIRMWARE="$VM_STATE_DIR/CLOUDHV.fd"
cp "$FIRMWARE_SOURCE" "$FIRMWARE"
SOURCE_IMAGE=$(download_ubuntu_image)
GUEST_DISK="$VM_STATE_DIR/ubuntu-noble.raw"
GUEST_DISK2="$VM_STATE_DIR/ubuntu-noble-vm002.raw"
qemu-img convert -p -f qcow2 -O raw "$SOURCE_IMAGE" "$GUEST_DISK"
qemu-img convert -p -f qcow2 -O raw "$SOURCE_IMAGE" "$GUEST_DISK2"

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

SEED_DISK="$VM_STATE_DIR/cloud-init.img"
mkdosfs -n CIDATA -C "$SEED_DISK" 8192 >/dev/null
mcopy -oi "$SEED_DISK" "$RUN_DIR/user-data" ::user-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/meta-data" ::meta-data
mcopy -oi "$SEED_DISK" "$RUN_DIR/network-config" ::network-config

cat >"$RUN_DIR/meta-data-vm002" <<EOF
instance-id: iaas-poc-vm002
local-hostname: iaas-vm002
EOF

cat >"$RUN_DIR/network-config-vm002" <<EOF
version: 2
ethernets:
  vmnic:
    match:
      macaddress: "$VM_MAC2"
    set-name: eth0
    addresses:
      - $VM_IP2/24
EOF

SEED_DISK2="$VM_STATE_DIR/cloud-init-vm002.img"
mkdosfs -n CIDATA -C "$SEED_DISK2" 8192 >/dev/null
mcopy -oi "$SEED_DISK2" "$RUN_DIR/user-data" ::user-data
mcopy -oi "$SEED_DISK2" "$RUN_DIR/meta-data-vm002" ::meta-data
mcopy -oi "$SEED_DISK2" "$RUN_DIR/network-config-vm002" ::network-config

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
  "networks": [
    {
      "network_id": "managed-test",
      "bridge": "$MANAGED_BRIDGE",
      "tenant_id": $TENANT,
      "mtu": 1500
    }
  ],
  "overlay": {
    "overlay_id": "primary",
    "device": "$MANAGED_OVERLAY",
    "destination_port": 4789,
    "mtu": 1450
  },
  "remote_endpoints": [
    {
      "network_ref": "managed-test",
      "ipv4": "172.30.0.99",
      "vtep": "192.0.2.20"
    }
  ],
  "vms": [
    {
      "vm_id": "vm001",
      "dataplane_vm_id": $VM_ID,
      "tenant_id": $TENANT,
      "ipv4": "$VM_IP",
      "mac": "$VM_MAC",
      "tap": "$TAP",
      "egress_allow": ["$HOST_IP/32"]
    },
    {
      "vm_id": "vm002",
      "dataplane_vm_id": $VM_ID2,
      "tenant_id": $TENANT,
      "ipv4": "$VM_IP2",
      "mac": "$VM_MAC2",
      "tap": "$TAP2",
      "egress_allow": ["$HOST_IP/32"],
      "launch": {
        "cloud_hypervisor": "/usr/local/bin/cloud-hypervisor",
        "firmware": "$FIRMWARE",
        "disks": [
          { "path": "$GUEST_DISK2" },
          { "path": "$SEED_DISK2", "readonly": true }
        ],
        "bridge": "$BRIDGE",
        "cpus": 2,
        "memory_mib": 1024
      }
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

systemctl start "$AGENT_UNIT"
vm2_launched=false
for _ in $(seq 1 100); do
  if systemctl is-active --quiet "$CH_UNIT2"; then
    vm2_launched=true
    break
  fi
  if ! systemctl is-active --quiet "$AGENT_UNIT"; then
    break
  fi
  sleep 0.1
done
[ "$vm2_launched" = true ] || {
  echo "agentがvm002を起動できませんでした"
  systemctl status "$AGENT_UNIT" --no-pager || true
  journalctl -u "$AGENT_UNIT" --no-pager -n 100 || true
  exit 1
}

if systemctl is-active --quiet "$CH_UNIT" \
  && systemctl is-active --quiet "$CH_UNIT2" \
  && [ "$vm2_launched" = true ]; then
  ok "agentがmissing vm002のTAP・eBPF・systemd serviceを作成した"
else
  ng "agentがmissing vm002を起動できていない"
fi
if [ -f "$VM2_OWNER" ]; then
  ok "agentがvm002の所有checkpointを作成した"
else
  ng "agentがvm002の所有checkpointを作成していない"
  ls -la /run/iaas 2>/dev/null || true
  journalctl -u "$AGENT_UNIT" --no-pager -n 100 || true
  exit 1
fi
if [ -f "$RUNTIME_JOURNAL" ] \
  && jq -e \
    '.schema_version == 1
     and .managed_by == "vmswitch"
     and (.phase == "applying" or .phase == "awaiting_observation" or .phase == "converged")
     and (.desired_sha256 | length == 64)' \
    "$RUNTIME_JOURNAL" >/dev/null; then
  ok "agentが永続runtime journalへreconcile世代とphaseを記録した"
else
  ng "agentの永続runtime journalが不正"
  cat "$RUNTIME_JOURNAL" 2>/dev/null || true
fi
if [ -d "/sys/class/net/$MANAGED_BRIDGE/bridge" ] \
  && [ -f "/run/iaas/network-managed-test.vmswitch-owner.json" ]; then
  ok "agentが宣言されたbridgeと所有checkpointを作成した"
else
  ng "agentが宣言されたbridgeを作成していない"
fi
if [ -e "/sys/class/net/$MANAGED_OVERLAY" ] \
  && [ -f "/run/iaas/overlay-primary.vmswitch-owner.json" ] \
  && tc -j filter show dev "$MANAGED_OVERLAY" ingress \
    | jq -e 'any(.[]?; .options.bpf_name == "from_overlay")' >/dev/null; then
  ok "agentが宣言されたVXLANとfrom_overlay attachmentを作成した"
else
  ng "agentが宣言されたoverlay dataplaneを作成していない"
fi

CH_PID=$(systemctl show --property=MainPID --value "$CH_UNIT")
CH_PPID=$(ps -o ppid= -p "$CH_PID" | tr -d ' ')
CH_PID2=$(systemctl show --property=MainPID --value "$CH_UNIT2")
CH_PPID2=$(ps -o ppid= -p "$CH_PID2" | tr -d ' ')
if [ "$CH_PID" -gt 1 ] && [ "$CH_PPID" -eq 1 ] \
  && [ "$CH_PID2" -gt 1 ] && [ "$CH_PPID2" -eq 1 ]; then
  ok "2台のCloud Hypervisorの親はsystemdである (pid=$CH_PID,$CH_PID2)"
else
  ng "Cloud Hypervisorがsystemdから独立起動されていない (pid=$CH_PID/$CH_PID2 ppid=$CH_PPID/$CH_PPID2)"
fi

SSH=(sshpass -p cloud123 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 ubuntu@"$VM_IP")
SSH2=(sshpass -p cloud123 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 ubuntu@"$VM_IP2")
ready=false
for _ in $(seq 1 180); do
  if ! systemctl is-active --quiet "$CH_UNIT" || ! systemctl is-active --quiet "$CH_UNIT2"; then
    echo "Cloud Hypervisorが終了しました"
    systemctl status "$CH_UNIT" --no-pager || true
    systemctl status "$CH_UNIT2" --no-pager || true
    journalctl -u "$CH_UNIT" --no-pager -n 100 || true
    journalctl -u "$CH_UNIT2" --no-pager -n 100 || true
    tail -100 "$SERIAL_LOG" 2>/dev/null || true
    exit 1
  fi
  if "${SSH[@]}" true >/dev/null 2>&1 && "${SSH2[@]}" true >/dev/null 2>&1; then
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
ok "2台のUbuntu VMが起動しSSH接続できる"

info "T0: 新しい制御プロセスが実リソースからVM状態を復元"
OBSERVED_JSON=$("$BIN" observe --json)
if jq -e \
  '(map({key: .vm_id, value: .}) | from_entries) as $vms
   | length == 2
   and $vms.vm001.active_state == "active"
   and $vms.vm001.api_responding
   and $vms.vm001.taps[0].bpf_vm.vm_id == 1
   and $vms.vm001.taps[0].bpf_vm.tenant_id == 7
   and $vms.vm001.issues == []
   and $vms.vm002.active_state == "active"
   and $vms.vm002.api_responding
   and $vms.vm002.taps[0].bpf_vm.vm_id == 2
   and $vms.vm002.taps[0].bpf_vm.tenant_id == 7
   and $vms.vm002.issues == []' \
  <<<"$OBSERVED_JSON" >/dev/null; then
  ok "systemd・/proc・API socket・TAP・eBPF mapから2台を復元した"
else
  ng "2台の復元結果が実リソースと一致しない"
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
if jq -e '.phase == "converged" and (.actions | length > 0)' \
  "$RUNTIME_JOURNAL" >/dev/null; then
  ok "runtime journalが初回applyからconvergedへ遷移した"
else
  ng "runtime journalがconvergedへ遷移していない"
  cat "$RUNTIME_JOURNAL" 2>/dev/null || true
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

info "T1b: 同一tenantの実VM間通信"
before=$(counter local_redirect)
if "${SSH[@]}" ping -c2 -W2 -q "$VM_IP2" >/dev/null; then
  ok "vm001からvm002へ疎通した"
else
  ng "vm001からvm002へのpingが失敗した"
fi
after=$(counter local_redirect)
assert_increased "実VM間通信でlocal_redirect" "$before" "$after"

info "T2: VMからホストへSG許可済み通信"
before=$(counter pass_uplink)
if "${SSH[@]}" ping -c2 -W2 -q "$HOST_IP" >/dev/null; then
  ok "VMからホストへ疎通した"
else
  ng "VMからホストへのpingが失敗した"
fi
after=$(counter pass_uplink)
assert_increased "SG許可通信でpass_uplink" "$before" "$after"

info "T2b: 常駐agentが稼働VMのSG追加・削除を自動修復"
before=$(counter drop_sg)
"${SSH[@]}" \
  "nohup ping -c100 -i0.2 -W1 $HOST_IP >/dev/null 2>&1 </dev/null &"
jq \
  '(.vms[] | select(.vm_id == "vm001") | .egress_allow) = ["172.30.0.254/32"]' \
  "$DESIRED_SOURCE" >"$RUN_DIR/desired-sg-deny.json"
"$BIN" write-desired \
  --from "$RUN_DIR/desired-sg-deny.json" \
  --out "$DESIRED_STATE" >/dev/null
sg_replaced=false
sg_reported=false
for _ in $(seq 1 100); do
  AGENT_JOURNAL=$(journalctl -u "$AGENT_UNIT" --no-pager -o cat)
  if jq -Rse \
    '[splits("\\n") | fromjson?]
     | any(.[];
         .report != null
         and any(.report.changes[]?;
           .vm_id == "vm001"
           and .resource == "egress_policy"
           and .applied
           and (.reason | contains("add=[172.30.0.254/32]"))
           and (.reason | contains("remove=[172.30.0.1/32]"))))' \
    <<<"$AGENT_JOURNAL" >/dev/null; then
    sg_reported=true
  fi
  if [ "$sg_reported" = true ]; then
    break
  fi
  sleep 0.1
done
if [ "$sg_reported" = true ]; then
  for _ in $(seq 1 20); do
    after=$(counter drop_sg)
    if [ "$after" -gt "$before" ]; then
      sg_replaced=true
      break
    fi
    sleep 0.1
  done
fi
if [ "$sg_replaced" = true ] && [ "$sg_reported" = true ]; then
  ok "desired更新でSG許可を置換し、古い宛先を遮断した"
else
  ng "常駐agentがSG許可の追加・削除を適用できない"
  echo "$AGENT_JOURNAL"
fi

"$BIN" write-desired --from "$DESIRED_SOURCE" --out "$DESIRED_STATE" >/dev/null
sg_restored=false
for _ in $(seq 1 50); do
  if "${SSH[@]}" ping -c1 -W1 -q "$HOST_IP" >/dev/null 2>&1; then
    sg_restored=true
    break
  fi
  sleep 0.1
done
if [ "$sg_restored" = true ]; then
  ok "desired更新でSG許可を再追加し、agent再起動なしで疎通を復元した"
else
  ng "常駐agentがSG許可を復元できない"
fi

info "T3: 実VMからのIP spoofingをdrop"
before=$(counter drop_spoof_ip)
"${SSH[@]}" 'iface=$(ip -o -4 addr show | awk '\''$4 ~ /^172\.30\.0\.11\// {print $2}'\''); sudo ip addr add 172.30.0.66/24 dev "$iface"; ping -I 172.30.0.66 -c2 -W1 172.30.0.1 >/dev/null 2>&1 || true; sudo ip addr del 172.30.0.66/24 dev "$iface"'
after=$(counter drop_spoof_ip)
assert_increased "偽装IPをdrop" "$before" "$after"

info "T3b: TC from_vm filterの欠落を観測して自動修復"
systemctl stop "$AGENT_UNIT"
tc filter del dev "$TAP" ingress
TC_MISSING_JSON=$("$BIN" observe --json)
if jq -e \
  '.[] | select(.vm_id == "vm001")
   | .taps[0].tc_from_vm_attached == false
     and any(.issues[]?; contains("has no from_vm program"))' \
  <<<"$TC_MISSING_JSON" >/dev/null \
  && ! "$BIN" observe --strict >/dev/null 2>&1; then
  ok "observeがTAPのfrom_vm欠落を検出した"
else
  ng "observeがTAPのfrom_vm欠落を検出できない"
  echo "$TC_MISSING_JSON"
fi

systemctl start "$AGENT_UNIT"
tc_repaired=false
for _ in $(seq 1 100); do
  if [ "$("$BIN" observe --json | jq -r '.[] | select(.vm_id == "vm001") | .taps[0].tc_from_vm_attached')" = true ]; then
    tc_repaired=true
    break
  fi
  sleep 0.1
done
before=$(counter rx_from_vm)
"${SSH[@]}" ping -c2 -W2 -q "$HOST_IP" >/dev/null
after=$(counter rx_from_vm)
AGENT_JOURNAL=$(journalctl -u "$AGENT_UNIT" --no-pager -o cat)
if [ "$tc_repaired" = true ] \
  && [ "$after" -gt "$before" ] \
  && jq -Rse \
    '[splits("\\n") | fromjson?]
     | any(.[];
         .report != null
         and any(.report.changes[]?;
           .vm_id == "vm001"
           and .resource == "tc_attachment"
           and .applied))' \
    <<<"$AGENT_JOURNAL" >/dev/null; then
  ok "agentがfrom_vmを再attachし、eBPF処理を復元した"
else
  ng "agentがfrom_vmを修復できない"
  echo "$AGENT_JOURNAL"
fi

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
for _ in $(seq 1 100); do
  if [ "$("$BIN" observe --json | jq -r '.[] | select(.vm_id == "vm001") | .taps[0].bpf_vm.tenant_id')" = "$TENANT" ]; then
    repaired=true
    break
  fi
  sleep 0.1
done
REPAIRED_JSON=$("$BIN" observe --json)
AGENT_JOURNAL=$(journalctl -u "$AGENT_UNIT" --no-pager -o cat)
if [ "$repaired" = true ] \
  && jq -e \
    '.[] | select(.vm_id == "vm001")
     | .taps[0].bpf_vm.tenant_id == 7 and .issues == []' \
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

info "T5: vm002の停止がvm001の安全な修復を妨げない"
[ -f "$VM2_OWNER" ] || {
  ng "T5開始前にvm002の所有checkpointが消失した"
  ls -la /run/iaas 2>/dev/null || true
  exit 1
}
systemctl stop "$AGENT_UNIT"
"$STOP_VM" vm002
[ -f "$VM2_OWNER" ] || {
  ng "vm002のsystemd停止で所有checkpointが消失した"
  ls -la /run/iaas 2>/dev/null || true
  exit 1
}
VM2_OWNER_BACKUP="$RUN_DIR/vm002-owner.json"
cp "$VM2_OWNER" "$VM2_OWNER_BACKUP"
rm "$VM2_OWNER"
"$BIN" add-vm --dev "$TAP" --vm-id "$VM_ID" --tenant 98 --ip "$VM_IP" --mac "$VM_MAC" >/dev/null
systemctl start "$AGENT_UNIT"
isolated_repair=false
for _ in $(seq 1 100); do
  if [ "$("$BIN" observe --json | jq -r '.[] | select(.vm_id == "vm001") | .taps[0].bpf_vm.tenant_id')" = "$TENANT" ]; then
    isolated_repair=true
    break
  fi
  sleep 0.1
done
AGENT_JOURNAL=$(journalctl -u "$AGENT_UNIT" --no-pager -o cat)
if [ "$isolated_repair" = true ] \
  && jq -Rse \
    '[splits("\\n") | fromjson?]
     | any(.[];
         .report != null
         and any(.report.blockers[]?;
           contains("vm002") and contains("refusing to reuse existing TAP"))
         and any(.report.changes[]?;
           .vm_id == "vm001"
           and .applied
           and (.reason | contains("tenant=98"))))' \
    <<<"$AGENT_JOURNAL" >/dev/null; then
  ok "vm002が停止中でもagentはvm001のtenant driftを修復した"
else
  ng "vm002のblocking driftがvm001の修復を妨げた"
  echo "$AGENT_JOURNAL"
fi
systemctl stop "$AGENT_UNIT"
install -m0600 "$VM2_OWNER_BACKUP" "$VM2_OWNER"

info "T6: VMのabsent lifecycleが停止途中のcleanupと稼働VM停止を収束させる"
systemctl stop "$AGENT_UNIT"
VM2_ABSENT="$RUN_DIR/desired-vm002-absent.json"
jq '(.vms[] | select(.vm_id == "vm002") | .state) = "absent"' \
  "$DESIRED_SOURCE" >"$VM2_ABSENT"

if ! STALE_CLEANUP_REPORT=$("$BIN" reconcile --desired "$VM2_ABSENT" --apply --json); then
  ng "停止済みvm002のcleanup reconcileがblockされた"
  echo "$STALE_CLEANUP_REPORT"
  exit 1
fi
if jq -e \
  'any(.changes[]?;
     .vm_id == "vm002" and .resource == "vm_network" and .applied)' \
  <<<"$STALE_CLEANUP_REPORT" >/dev/null \
  && [ ! -e "/sys/class/net/$TAP2" ] \
  && [ ! -e "$VM2_OWNER" ]; then
  ok "停止済みvm002の所有checkpointからTAP・BPF・SG cleanupを再開した"
else
  ng "停止済みvm002のcleanupを完了できない"
  echo "$STALE_CLEANUP_REPORT"
fi

if ! VM2_RELAUNCH_REPORT=$("$BIN" reconcile --desired "$DESIRED_SOURCE" --apply --json); then
  ng "vm002の再作成reconcileがblockされた"
  echo "$VM2_RELAUNCH_REPORT"
  exit 1
fi
if jq -e \
  'any(.changes[]?;
     .vm_id == "vm002" and .resource == "vm_runtime" and .applied)' \
  <<<"$VM2_RELAUNCH_REPORT" >/dev/null \
  && systemctl is-active --quiet "$CH_UNIT2" \
  && [ -f "$VM2_OWNER" ]; then
  ok "cleanup後にvm002を再作成し所有checkpointを復元した"
else
  ng "cleanup後にvm002を再作成できない"
  echo "$VM2_RELAUNCH_REPORT"
fi

if ! VM2_STOP_REPORT=$("$BIN" reconcile --desired "$VM2_ABSENT" --apply --json); then
  ng "稼働vm002のabsent reconcileがblockされた"
  echo "$VM2_STOP_REPORT"
  exit 1
fi
if ! VM2_ABSENT_CLEAN=$("$BIN" reconcile --desired "$VM2_ABSENT" --json); then
  ng "vm002 cleanup後の収束確認がblockされた"
  echo "$VM2_ABSENT_CLEAN"
  exit 1
fi
if jq -e \
  'any(.changes[]?;
     .vm_id == "vm002" and .resource == "vm_runtime" and .applied)' \
  <<<"$VM2_STOP_REPORT" >/dev/null \
  && jq -e '.converged and (.changes | length == 0) and (.blockers | length == 0)' \
  <<<"$VM2_ABSENT_CLEAN" >/dev/null \
  && ! systemctl is-active --quiet "$CH_UNIT2" \
  && [ ! -e "/sys/class/net/$TAP2" ] \
  && [ ! -e "$VM2_OWNER" ] \
  && [ -f "$GUEST_DISK2" ] \
  && [ -f "$SEED_DISK2" ]; then
  ok "稼働vm002を停止しnetwork資源だけ削除してdiskを保持した"
else
  ng "稼働vm002のabsent lifecycleが収束しない"
  echo "$VM2_STOP_REPORT"
  echo "$VM2_ABSENT_CLEAN"
fi

info "T7: 宣言networkのabsent lifecycle"
jq '(.remote_endpoints[0].vtep) = "192.0.2.21"' \
  "$VM2_ABSENT" >"$RUN_DIR/remote-updated.json"
REMOTE_UPDATE_REPORT=$(
  "$BIN" reconcile --desired "$RUN_DIR/remote-updated.json" --apply --json
)
if jq -e \
  'any(.remote_endpoint_changes[]?;
     .ipv4 == "172.30.0.99" and .network_ref == "managed-test" and .applied)' \
  <<<"$REMOTE_UPDATE_REPORT" >/dev/null; then
  ok "remote endpointのVTEP driftを宣言状態へ更新した"
else
  ng "remote endpointのVTEP driftを修復できない"
  echo "$REMOTE_UPDATE_REPORT"
fi

jq '.overlay.destination_port = 8472' \
  "$RUN_DIR/remote-updated.json" >"$RUN_DIR/overlay-updated.json"
OVERLAY_UPDATE_REPORT=$(
  "$BIN" reconcile --desired "$RUN_DIR/overlay-updated.json" --apply --json
)
if jq -e \
  'any(.overlay_changes[]?;
     .overlay_id == "primary" and .resource == "overlay_runtime" and .applied)' \
  <<<"$OVERLAY_UPDATE_REPORT" >/dev/null \
  && ip -d link show dev "$MANAGED_OVERLAY" | grep -q 'dstport 8472'; then
  ok "overlay transport driftをVXLAN再作成で修復した"
else
  ng "overlay transport driftを修復できない"
  echo "$OVERLAY_UPDATE_REPORT"
fi

jq '(.networks[] | select(.network_id == "managed-test") | .state) = "absent"
    | .overlay.state = "absent"
    | .remote_endpoints = []' \
  "$RUN_DIR/overlay-updated.json" >"$RUN_DIR/network-absent.json"
"$BIN" write-desired \
  --from "$RUN_DIR/network-absent.json" \
  --out "$DESIRED_STATE" >/dev/null
NETWORK_DELETE_REPORT=$(
  "$BIN" reconcile --desired "$RUN_DIR/network-absent.json" --apply --json
)
if jq -e \
  'any(.network_changes[]?;
     .network_id == "managed-test" and .resource == "network_bridge" and .applied)' \
  <<<"$NETWORK_DELETE_REPORT" >/dev/null \
  && jq -e \
    'any(.remote_endpoint_changes[]?;
       .ipv4 == "172.30.0.99" and (.network_ref == null) and .applied)' \
    <<<"$NETWORK_DELETE_REPORT" >/dev/null \
  && [ ! -e "/sys/class/net/$MANAGED_BRIDGE" ] \
  && [ ! -e "/run/iaas/network-managed-test.vmswitch-owner.json" ] \
  && jq -e \
    'any(.overlay_changes[]?;
       .overlay_id == "primary" and .resource == "overlay_runtime" and .applied)' \
    <<<"$NETWORK_DELETE_REPORT" >/dev/null \
  && [ ! -e "/sys/class/net/$MANAGED_OVERLAY" ] \
  && [ ! -e "/run/iaas/overlay-primary.vmswitch-owner.json" ]; then
  ok "所有bridgeとVXLANをstate=absentで削除した"
else
  ng "宣言network/overlayのabsent lifecycleが収束しない"
  echo "$NETWORK_DELETE_REPORT"
fi

info "最終統計"
"$BIN" stats
echo
echo "=============================="
echo " PASS: $pass   FAIL: $fail"
echo "=============================="
[ "$fail" -eq 0 ]
