#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# 3つの特権コンテナを Host A / Host B / forged VTEP に見立て、実際の
# VXLAN UDPパケットで from_vm -> from_overlay の一周を検証する。

set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
IMAGE=vmswitch-vxlan-e2e:local
SUFFIX="$$"
NETWORK="vmswitch-e2e-${SUFFIX}"
HOST_A="vmswitch-host-a-${SUFFIX}"
HOST_B="vmswitch-host-b-${SUFFIX}"
ATTACKER="vmswitch-attacker-${SUFFIX}"
BIN=/work/target/release/vmswitch

VM_A_IP=10.0.0.11
VM_A_MAC=52:54:00:00:00:11
VM_B_IP=10.0.0.12
VM_B_MAC=52:54:00:00:00:12
TENANT=7

pass=0
fail=0
ok() { echo -e "  \033[32mPASS\033[0m $*"; pass=$((pass + 1)); }
ng() { echo -e "  \033[31mFAIL\033[0m $*"; fail=$((fail + 1)); }
info() { echo -e "\033[36m==\033[0m $*"; }

dump_stats() {
  for host in "$HOST_A" "$HOST_B"; do
    if docker inspect "$host" >/dev/null 2>&1; then
      echo "--- $host stats ---"
      docker exec "$host" "$BIN" stats 2>/dev/null || true
    fi
  done
}

cleanup() {
  status=$?
  if [ "$status" -ne 0 ] || [ "$fail" -ne 0 ]; then
    dump_stats
  fi
  docker rm -f "$HOST_A" "$HOST_B" "$ATTACKER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

counter() {
  docker exec "$1" "$BIN" stats | awk -v key="$2" '$1 == key { print $2 }'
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

start_host() {
  docker run -d --rm --privileged \
    --name "$1" \
    --network "$NETWORK" \
    --mount "type=bind,src=$ROOT_DIR,dst=/work,readonly" \
    --mount type=bind,src=/nix/store,dst=/nix/store,readonly \
    "$IMAGE" >/dev/null
}

setup_vm_host() {
  container=$1
  vm_ip=$2
  vm_mac=$3
  vm_id=$4

  docker exec \
    -e BIN="$BIN" \
    -e VM_IP="$vm_ip" \
    -e VM_MAC="$vm_mac" \
    -e VM_ID="$vm_id" \
    -e TENANT="$TENANT" \
    "$container" bash -lc '
      set -euo pipefail
      mkdir -p /sys/fs/bpf
      mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
      rm -rf /sys/fs/bpf/vmswitch

      ip netns add vm
      ip link add veth-vm type veth peer name eth0 netns vm
      ip link set veth-vm up
      ip netns exec vm ip link set eth0 address "$VM_MAC"
      ip netns exec vm ip addr add "$VM_IP/24" dev eth0
      ip netns exec vm ip link set eth0 mtu 1450
      ip netns exec vm ip link set eth0 up
      ip netns exec vm ip link set lo up

      ip link add vxlan0 type vxlan external dstport 4789
      ip link set vxlan0 up

      "$BIN" attach --dev veth-vm --vxlan vxlan0
      "$BIN" add-vm --dev veth-vm --vm-id "$VM_ID" --tenant "$TENANT" \
        --ip "$VM_IP" --mac "$VM_MAC"
    '
}

send_wrong_vni_packet() {
  container=$1
  destination=$2
  # VXLAN header (I flag + VNI 8) + Ethernet + 最小IPv4 header。
  printf '\x08\x00\x00\x00\x00\x00\x08\x00\x52\x54\x00\x00\x00\x12\x52\x54\x00\x00\x00\x11\x08\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\xfd\x00\x00\x0a\x00\x00\x0b\x0a\x00\x00\x0c' \
    | docker exec -i "$container" socat -u STDIN "UDP4-DATAGRAM:$destination:4789"
}

send_unknown_destination_packet() {
  container=$1
  destination=$2
  # VNI 7、登録済みsource VM、未登録destination 10.0.0.99。
  printf '\x08\x00\x00\x00\x00\x00\x07\x00\x52\x54\x00\x00\x00\x99\x52\x54\x00\x00\x00\x11\x08\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\xfd\x00\x00\x0a\x00\x00\x0b\x0a\x00\x00\x63' \
    | docker exec -i "$container" socat -u STDIN "UDP4-DATAGRAM:$destination:4789"
}

send_forged_vtep_packet() {
  container=$1
  destination=$2
  # VNIとinner sourceは正しいが、outer sourceはATTACKERのIPになる。
  printf '\x08\x00\x00\x00\x00\x00\x07\x00\x52\x54\x00\x00\x00\x12\x52\x54\x00\x00\x00\x11\x08\x00\x45\x00\x00\x14\x00\x00\x00\x00\x40\xfd\x00\x00\x0a\x00\x00\x0b\x0a\x00\x00\x0c' \
    | docker exec -i "$container" socat -u STDIN "UDP4-DATAGRAM:$destination:4789"
}

command -v docker >/dev/null || { echo "docker が必要です"; exit 1; }
command -v nix >/dev/null || { echo "nix が必要です"; exit 1; }
[ -d /nix/store ] || { echo "/nix/store が必要です"; exit 1; }

info "release binaryとテスト用イメージを準備"
cd "$ROOT_DIR"
nix develop --command cargo build --release --locked
docker build -q -f test/Dockerfile.vxlan-e2e -t "$IMAGE" test >/dev/null

docker network create "$NETWORK" >/dev/null
start_host "$HOST_A"
start_host "$HOST_B"
start_host "$ATTACKER"

HOST_A_IP=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$NETWORK\"}}{{.IPAddress}}{{end}}" "$HOST_A")
HOST_B_IP=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$NETWORK\"}}{{.IPAddress}}{{end}}" "$HOST_B")
ATTACKER_IP=$(docker inspect -f "{{with index .NetworkSettings.Networks \"$NETWORK\"}}{{.IPAddress}}{{end}}" "$ATTACKER")

info "Host A / Host BにVMとcollect-metadata VXLANを作成"
setup_vm_host "$HOST_A" "$VM_A_IP" "$VM_A_MAC" 1
setup_vm_host "$HOST_B" "$VM_B_IP" "$VM_B_MAC" 2

info "T0: BPF runtime manifest不一致をfail closedで拒否"
if docker exec "$HOST_A" sh -ceu '
  manifest=/run/iaas/dataplane-manifest.json
  cp "$manifest" /tmp/dataplane-manifest.json
  sed -i "s/\"object_sha256\": \"[^\"]*\"/\"object_sha256\": \"tampered\"/" "$manifest"
  if "$1" stats >/dev/null 2>&1; then
    exit 1
  fi
  mv /tmp/dataplane-manifest.json "$manifest"
  "$1" stats >/dev/null
' sh "$BIN"; then
  ok "object hash不一致のpinned mapを拒否し、manifest復元後に再利用できた"
else
  ng "BPF runtime manifestの整合性検証が機能しない"
fi

docker exec "$HOST_A" "$BIN" add-remote-vm --tenant "$TENANT" --ip "$VM_B_IP" --vtep "$HOST_B_IP"
docker exec "$HOST_B" "$BIN" add-remote-vm --tenant "$TENANT" --ip "$VM_A_IP" --vtep "$HOST_A_IP"
docker exec "$HOST_A" ip netns exec vm ip neigh replace "$VM_B_IP" lladdr "$VM_B_MAC" dev eth0 nud permanent
docker exec "$HOST_B" ip netns exec vm ip neigh replace "$VM_A_IP" lladdr "$VM_A_MAC" dev eth0 nud permanent

info "T0b: TAPだけの再attachでnode-wide VXLAN設定を保持"
if docker exec "$HOST_A" "$BIN" attach --dev veth-vm >/dev/null; then
  ok "TC drift修復相当の再attachが成功した"
else
  ng "TAPの再attachに失敗した"
fi

info "T1: 同一テナントの2ホスト間VXLAN ping"
a_encap_before=$(counter "$HOST_A" encap_redirect)
b_rx_before=$(counter "$HOST_B" rx_overlay)
b_decap_before=$(counter "$HOST_B" decap_redirect)
if docker exec "$HOST_A" ip netns exec vm ping -c2 -W2 -q "$VM_B_IP" >/dev/null; then
  ok "Host A VMからHost B VMへ疎通した"
else
  ng "2ホスト間VXLAN pingが失敗した"
fi
a_encap_after=$(counter "$HOST_A" encap_redirect)
b_rx_after=$(counter "$HOST_B" rx_overlay)
b_decap_after=$(counter "$HOST_B" decap_redirect)
assert_increased "Host Aでencap_redirect" "$a_encap_before" "$a_encap_after"
assert_increased "Host Bでrx_overlay" "$b_rx_before" "$b_rx_after"
assert_increased "Host Bでdecap_redirect" "$b_decap_before" "$b_decap_after"

info "T2: VXLAN MTU内の1400-byte ICMP payload"
if docker exec "$HOST_A" ip netns exec vm ping -M do -s 1400 -c2 -W2 -q "$VM_B_IP" >/dev/null; then
  ok "inner MTU 1450で1400-byte pingが通る"
else
  ng "1400-byte pingが失敗した"
fi

info "T3: 誤ったVNIを受信側で破棄"
before=$(counter "$HOST_B" drop_vni_mismatch)
send_wrong_vni_packet "$HOST_A" "$HOST_B_IP"
after=$(counter "$HOST_B" drop_vni_mismatch)
assert_increased "VNI不一致をdrop" "$before" "$after"

info "T4: 正しいVNIでも未登録の宛先IPは破棄"
before=$(counter "$HOST_B" drop_no_meta)
send_unknown_destination_packet "$HOST_A" "$HOST_B_IP"
after=$(counter "$HOST_B" drop_no_meta)
assert_increased "未登録のoverlay宛先をdrop" "$before" "$after"

info "T5: 登録元と異なるVTEPからの偽装パケットを破棄"
before=$(counter "$HOST_B" drop_vtep_mismatch)
send_forged_vtep_packet "$ATTACKER" "$HOST_B_IP"
after=$(counter "$HOST_B" drop_vtep_mismatch)
assert_increased "未登録VTEPをdrop" "$before" "$after"

echo
info "最終統計"
dump_stats
echo
echo "=============================="
echo " PASS: $pass   FAIL: $fail"
echo "=============================="
[ "$fail" -eq 0 ]
