#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# vmswitch の実機検証ハーネス (要 root)
#
#   sudo -E env "PATH=$PATH" ./test/netns-test.sh
#
# network namespace を VM に見立てて、IaaS に必要な 4 つの分離が
# eBPF だけで成立するかを実際に確認する:
#
#   T1: 同一テナント間の疎通             -> 通る (local_redirect)
#   T2: 別テナント間の疎通                -> 落ちる (drop_tenant)
#   T2b: 別テナント宛て ARP               -> 落ちる (drop_tenant)
#   T3: IPv4 / ARP IP スプーフィング      -> 落ちる (drop_spoof_ip)
#   T4: MAC スプーフィング                -> 落ちる (drop_spoof_mac)
#   T5: セキュリティグループ外への通信     -> 落ちる (drop_sg)
#   T6: リモート VM の tenant / VXLAN 経路 -> 分離して encap
#
# veth を TAP の代わりに使う。TC ingress + bpf_redirect の挙動は同じ。

set -euo pipefail

BIN="${BIN:-./target/release/vmswitch}"
PIN=/sys/fs/bpf/vmswitch

VM1_IP=10.0.0.11 ; VM1_MAC=52:54:00:00:00:11
VM2_IP=10.0.0.12 ; VM2_MAC=52:54:00:00:00:12
EXT_IP=10.0.0.99
REMOTE_IP=10.0.0.98

pass=0; fail=0
ok()   { echo -e "  \033[32mPASS\033[0m $*"; pass=$((pass+1)); }
ng()   { echo -e "  \033[31mFAIL\033[0m $*"; fail=$((fail+1)); }
info() { echo -e "\033[36m==\033[0m $*"; }

cleanup() {
  ip netns del vm1 2>/dev/null || true
  ip netns del vm2 2>/dev/null || true
  ip link del veth-vm1 2>/dev/null || true
  ip link del veth-vm2 2>/dev/null || true
  ip link del vxlan-test 2>/dev/null || true
  rm -rf "$PIN" 2>/dev/null || true
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "root で実行してください"; exit 1; }
[ -x "$BIN" ] || { echo "$BIN がありません (nix develop --command cargo build --release)"; exit 1; }

cleanup
info "netns と veth を作る"
ip netns add vm1
ip netns add vm2
ip link add veth-vm1 type veth peer name eth0 netns vm1
ip link add veth-vm2 type veth peer name eth0 netns vm2

ip link set veth-vm1 up
ip link set veth-vm2 up
ip link add vxlan-test type vxlan external dstport 4789
ip link set vxlan-test up

ip netns exec vm1 ip link set eth0 address $VM1_MAC
ip netns exec vm2 ip link set eth0 address $VM2_MAC
ip netns exec vm1 ip addr add $VM1_IP/24 dev eth0
ip netns exec vm2 ip addr add $VM2_IP/24 dev eth0
ip netns exec vm1 ip link set eth0 up
ip netns exec vm2 ip link set eth0 up
ip netns exec vm1 ip link set lo up
ip netns exec vm2 ip link set lo up

# ARP を介さず policy 部分だけを見たいので静的 neigh を入れる
ip netns exec vm1 ip neigh replace $VM2_IP lladdr $VM2_MAC dev eth0 nud permanent
ip netns exec vm2 ip neigh replace $VM1_IP lladdr $VM1_MAC dev eth0 nud permanent
ip netns exec vm1 ip neigh replace $EXT_IP lladdr $VM2_MAC dev eth0 nud permanent
ip netns exec vm1 ip neigh replace $REMOTE_IP lladdr $VM2_MAC dev eth0 nud permanent

info "BPF をロードして veth にアタッチ"
mkdir -p /sys/fs/bpf
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
"$BIN" attach --dev veth-vm1 --dev veth-vm2 --vxlan vxlan-test || { echo "attach 失敗"; exit 1; }

# ロード結果を確認
echo "  loaded programs:"
if command -v bpftool >/dev/null && bpftool prog show >/dev/null 2>&1; then
  bpftool prog show | grep -E "from_vm|from_overlay" | sed 's/^/    /'
else
  echo "    (bpftool unavailable; attach の成功結果で verifier 通過を確認)"
fi
echo "  pinned maps:"
ls "$PIN" | sed 's/^/    /'
for map in vm_by_ifindex ifindex_by_ip remote_by_ip sg_allow stats dataplane_config; do
  [ -e "$PIN/$map" ] || { echo "pin された map がありません: $map"; exit 1; }
done

stat_of() { "$BIN" stats | awk -v k="$1" '$1==k{print $2}'; }

# ---------------------------------------------------------------- T1
info "T1: 同一テナント (tenant=7) 同士の疎通"
"$BIN" add-vm --dev veth-vm1 --vm-id 1 --tenant 7 --ip $VM1_IP --mac $VM1_MAC >/dev/null
"$BIN" add-vm --dev veth-vm2 --vm-id 2 --tenant 7 --ip $VM2_IP --mac $VM2_MAC >/dev/null
before=$(stat_of local_redirect)
if ip netns exec vm1 ping -c2 -W1 -q $VM2_IP >/dev/null 2>&1; then
  ok "同一テナントは疎通する"
else
  ng "同一テナントが疎通しない"
fi
after=$(stat_of local_redirect)
[ "$after" -gt "$before" ] && ok "local_redirect が増えた ($before -> $after)" \
                           || ng "local_redirect が増えていない ($before -> $after)"

# ---------------------------------------------------------------- T2
info "T2: vm2 を別テナント (tenant=8) に変更"
"$BIN" add-vm --dev veth-vm2 --vm-id 2 --tenant 8 --ip $VM2_IP --mac $VM2_MAC >/dev/null
before=$(stat_of drop_tenant)
if ip netns exec vm1 ping -c2 -W1 -q $VM2_IP >/dev/null 2>&1; then
  ng "別テナントに疎通してしまった (分離できていない)"
else
  ok "別テナントには到達できない"
fi
after=$(stat_of drop_tenant)
[ "$after" -gt "$before" ] && ok "drop_tenant が増えた ($before -> $after)" \
                           || ng "drop_tenant が増えていない ($before -> $after)"

# 元に戻す
"$BIN" add-vm --dev veth-vm2 --vm-id 2 --tenant 7 --ip $VM2_IP --mac $VM2_MAC >/dev/null

# ---------------------------------------------------------------- T2b
info "T2b: 別テナント宛ての ARP を bridge に流さない"
"$BIN" add-vm --dev veth-vm2 --vm-id 2 --tenant 8 --ip $VM2_IP --mac $VM2_MAC >/dev/null
ip netns exec vm1 ip neigh del $VM2_IP dev eth0 2>/dev/null || true
before=$(stat_of drop_tenant)
ip netns exec vm1 ping -c1 -W1 -q $VM2_IP >/dev/null 2>&1 || true
after=$(stat_of drop_tenant)
[ "$after" -gt "$before" ] && ok "別テナント宛て ARP を落とした ($before -> $after)" \
                           || ng "別テナント宛て ARP が落ちていない ($before -> $after)"
"$BIN" add-vm --dev veth-vm2 --vm-id 2 --tenant 7 --ip $VM2_IP --mac $VM2_MAC >/dev/null
ip netns exec vm1 ip neigh replace $VM2_IP lladdr $VM2_MAC dev eth0 nud permanent

# ---------------------------------------------------------------- T3
info "T3: vm1 が別 IP を名乗る (IP スプーフィング)"
ip netns exec vm1 ip addr add 10.0.0.66/24 dev eth0
before=$(stat_of drop_spoof_ip)
ip netns exec vm1 ping -c2 -W1 -q -I 10.0.0.66 $VM2_IP >/dev/null 2>&1 || true
after=$(stat_of drop_spoof_ip)
[ "$after" -gt "$before" ] && ok "偽装 IP のパケットを落とした ($before -> $after)" \
                           || ng "偽装 IP が落ちていない ($before -> $after)"
ip netns exec vm1 ip addr del 10.0.0.66/24 dev eth0

# ---------------------------------------------------------------- T3b
info "T3b: ARP payload 内で別 IP を名乗る"
before=$(stat_of drop_spoof_ip)
# Ethernet(dst/src/type) + Ethernet/IPv4 ARP request。Ethernet/ARP sender MAC は
# vm1 の登録値だが、ARP sender IP だけを 10.0.0.66 に偽装する。
printf '\xff\xff\xff\xff\xff\xff\x52\x54\x00\x00\x00\x11\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01\x52\x54\x00\x00\x00\x11\x0a\x00\x00\x42\x00\x00\x00\x00\x00\x00\x0a\x00\x00\x0c' \
  | ip netns exec vm1 socat -u STDIN INTERFACE:eth0
after=$(stat_of drop_spoof_ip)
[ "$after" -gt "$before" ] && ok "ARP payload の偽装 IP を落とした ($before -> $after)" \
                           || ng "ARP payload の偽装 IP が落ちていない ($before -> $after)"

# ---------------------------------------------------------------- T4
info "T4: vm1 が別 MAC を名乗る (MAC スプーフィング)"
before=$(stat_of drop_spoof_mac)
ip netns exec vm1 ip link set eth0 down
ip netns exec vm1 ip link set eth0 address 52:54:00:00:00:99
ip netns exec vm1 ip link set eth0 up
ip netns exec vm1 ip neigh replace $VM2_IP lladdr $VM2_MAC dev eth0 nud permanent
ip netns exec vm1 ping -c2 -W1 -q $VM2_IP >/dev/null 2>&1 || true
after=$(stat_of drop_spoof_mac)
[ "$after" -gt "$before" ] && ok "偽装 MAC のパケットを落とした ($before -> $after)" \
                           || ng "偽装 MAC が落ちていない ($before -> $after)"
ip netns exec vm1 ip link set eth0 down
ip netns exec vm1 ip link set eth0 address $VM1_MAC
ip netns exec vm1 ip link set eth0 up
ip netns exec vm1 ip neigh replace $VM2_IP lladdr $VM2_MAC dev eth0 nud permanent
ip netns exec vm1 ip neigh replace $EXT_IP lladdr $VM2_MAC dev eth0 nud permanent
ip netns exec vm1 ip neigh replace $REMOTE_IP lladdr $VM2_MAC dev eth0 nud permanent

# ---------------------------------------------------------------- T5
info "T5: セキュリティグループ (未登録の宛先へは出さない)"
before=$(stat_of drop_sg)
ip netns exec vm1 ping -c2 -W1 -q $EXT_IP >/dev/null 2>&1 || true
after=$(stat_of drop_sg)
[ "$after" -gt "$before" ] && ok "SG 未許可の宛先を落とした ($before -> $after)" \
                           || ng "SG が効いていない ($before -> $after)"

info "T5b: SG で許可すると uplink へ抜ける"
"$BIN" allow --vm-id 1 --cidr $EXT_IP/32 >/dev/null
before=$(stat_of pass_uplink)
ip netns exec vm1 ping -c2 -W1 -q $EXT_IP >/dev/null 2>&1 || true
after=$(stat_of pass_uplink)
[ "$after" -gt "$before" ] && ok "許可後は uplink へ渡った ($before -> $after)" \
                           || ng "許可しても uplink へ渡っていない ($before -> $after)"

# ---------------------------------------------------------------- T6
info "T6: 同一テナントのリモート VM は VXLAN 経路へ送る"
"$BIN" add-remote-vm --tenant 7 --ip $REMOTE_IP --vtep 192.0.2.20 >/dev/null
before=$(stat_of encap_redirect)
ip netns exec vm1 ping -c2 -W1 -q $REMOTE_IP >/dev/null 2>&1 || true
after=$(stat_of encap_redirect)
[ "$after" -gt "$before" ] && ok "リモート VM を VXLAN へ送った ($before -> $after)" \
                           || ng "リモート VM が VXLAN 経路へ入っていない ($before -> $after)"

# ---------------------------------------------------------------- T6b
info "T6b: 別テナントのリモート VM は送信元ホストで落とす"
"$BIN" add-remote-vm --tenant 8 --ip $REMOTE_IP --vtep 192.0.2.20 >/dev/null
before=$(stat_of drop_tenant)
ip netns exec vm1 ping -c2 -W1 -q $REMOTE_IP >/dev/null 2>&1 || true
after=$(stat_of drop_tenant)
[ "$after" -gt "$before" ] && ok "別テナントのリモート宛てを落とした ($before -> $after)" \
                           || ng "リモート宛てのテナント分離が効いていない ($before -> $after)"

echo
info "統計"
"$BIN" stats | sed 's/^/  /'
echo
echo "=============================="
echo " PASS: $pass   FAIL: $fail"
echo "=============================="
[ "$fail" -eq 0 ]
