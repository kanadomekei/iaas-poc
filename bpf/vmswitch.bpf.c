// SPDX-License-Identifier: Apache-2.0
//
// vmswitch: IaaS 基盤向け eBPF データパスの検証用プロトタイプ
//
// 検証したいのは「IaaS に必要なネットワーク分離が eBPF で書けるか」の 4 点:
//   1. アンチスプーフィング (VM は登録された MAC/IP しか名乗れない)
//   2. テナント分離        (同一ホスト上でも別テナントには到達できない)
//   3. セキュリティグループ (VM ごとの宛先 CIDR 許可リスト)
//   4. オーバーレイの VNI 強制 (別ホストから来た VNI と着地先テナントの一致検査)
//
// アタッチ位置:
//   from_vm      -> 各 VM の TAP の TC ingress  (VM -> 外)
//   from_overlay -> collect_md な vxlan0 の TC ingress (他ホスト -> VM)

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define TC_ACT_OK       0
#define TC_ACT_SHOT     2
#define TC_ACT_REDIRECT 7

#define ETH_P_IP  0x0800
#define ETH_P_ARP 0x0806
#define ETH_ALEN  6

// ---------------------------------------------------------------- 型定義

struct vm_meta {
    __u32 vm_id;
    __u32 tenant_id;
    __u32 ipv4;          // network byte order
    __u8  mac[ETH_ALEN];
    __u8  pad[2];
    __u32 flags;
};

struct remote_meta {
    __u32 tenant_id;
    __u32 vtep_ipv4;     // network byte order
};

struct dataplane_config {
    __u32 schema_version;
    __u32 vxlan_ifindex;
    __u32 uplink_ifindex;
    __u32 flags;
};

// Ethernet/IPv4 ARP の固定長 payload。struct arphdr の直後に続く可変部も
// 含めて検証し、ARP payload 内の MAC/IP spoofing を防ぐ。
struct arp_eth_ipv4 {
    __be16 htype;
    __be16 ptype;
    __u8   hlen;
    __u8   plen;
    __be16 oper;
    __u8   sha[ETH_ALEN];
    __be32 spa;
    __u8   tha[ETH_ALEN];
    __be32 tpa;
} __attribute__((packed));

// per-VM の宛先 CIDR 許可リスト。map-in-map を避けるため
// キーに vm_id を含めた単一の LPM trie にしている。
// prefixlen = 32 (vm_id 全体) + CIDR のプレフィックス長
struct sg_key {
    __u32 prefixlen;
    __u32 vm_id;         // host byte order
    __u32 addr;          // network byte order
};

enum stat_idx {
    ST_RX_FROM_VM = 0,
    ST_DROP_SPOOF_MAC,
    ST_DROP_SPOOF_IP,
    ST_DROP_TENANT,
    ST_DROP_SG,
    ST_DROP_NO_META,
    ST_LOCAL_REDIRECT,
    ST_ENCAP_REDIRECT,
    ST_RX_OVERLAY,
    ST_DROP_VNI_MISMATCH,
    ST_DROP_VTEP_MISMATCH,
    ST_DECAP_REDIRECT,
    ST_PASS_UPLINK,
    ST__MAX,
};

// ---------------------------------------------------------------- マップ

// TAP ifindex -> VM メタデータ
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, struct vm_meta);
} vm_by_ifindex SEC(".maps");

// VM の IPv4 -> TAP ifindex (同一ホスト上の宛先解決)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, __u32);
} ifindex_by_ip SEC(".maps");

// リモート VM の IPv4 -> テナントと収容ホストの underlay IP (VTEP)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, struct remote_meta);
} remote_by_ip SEC(".maps");

// セキュリティグループ (egress allow list)
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 65536);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, struct sg_key);
    __type(value, __u8);
} sg_allow SEC(".maps");

// 統計
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, ST__MAX);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// runtime更新可能なnode-wide dataplane設定。ロード時定数にするとVXLANの
// 再作成時に全TAP programの再attachが必要になるため、pin済みarrayで共有する。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    __type(key, __u32);
    __type(value, struct dataplane_config);
} dataplane_config SEC(".maps");

// ---------------------------------------------------------------- 補助

static __always_inline void bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline int mac_eq(const __u8 *a, const __u8 *b)
{
    for (int i = 0; i < ETH_ALEN; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static __always_inline int sg_allowed(__u32 vm_id, __u32 daddr)
{
    struct sg_key k = {
        .prefixlen = 64,        // vm_id(32) + addr(32) の完全一致から LPM が降りていく
        .vm_id     = vm_id,
        .addr      = daddr,
    };
    return bpf_map_lookup_elem(&sg_allow, &k) != NULL;
}

// ---------------------------------------------------------------- VM -> 外

SEC("classifier")
int from_vm(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    bump(ST_RX_FROM_VM);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_SHOT;

    __u32 ifindex = skb->ingress_ifindex;
    struct vm_meta *me = bpf_map_lookup_elem(&vm_by_ifindex, &ifindex);
    if (!me) {
        // 未登録のデバイスからのトラフィックは通さない
        bump(ST_DROP_NO_META);
        return TC_ACT_SHOT;
    }

    // (1) MAC アンチスプーフィング: 送信元 MAC は登録値のみ
    if (!mac_eq(eth->h_source, me->mac)) {
        bump(ST_DROP_SPOOF_MAC);
        return TC_ACT_SHOT;
    }

    __u16 proto = bpf_ntohs(eth->h_proto);

    if (proto == ETH_P_ARP) {
        struct arp_eth_ipv4 *arp = (void *)(eth + 1);
        if ((void *)(arp + 1) > data_end)
            return TC_ACT_SHOT;

        // Ethernet/IPv4 の ARP request/reply だけを扱う。
        if (bpf_ntohs(arp->htype) != 1 ||
            bpf_ntohs(arp->ptype) != ETH_P_IP ||
            arp->hlen != ETH_ALEN || arp->plen != 4 ||
            (bpf_ntohs(arp->oper) != 1 && bpf_ntohs(arp->oper) != 2))
            return TC_ACT_SHOT;

        // Ethernet header だけでなく ARP payload 内の sender も検証する。
        if (!mac_eq(arp->sha, me->mac)) {
            bump(ST_DROP_SPOOF_MAC);
            return TC_ACT_SHOT;
        }
        // ARP probe は sender IP=0 を使うため request に限り許可する。
        if (arp->spa != me->ipv4 &&
            !(arp->spa == 0 && bpf_ntohs(arp->oper) == 1)) {
            bump(ST_DROP_SPOOF_IP);
            return TC_ACT_SHOT;
        }

        // ローカル VM 宛ての ARP は bridge に flood させず、テナントを
        // 検査して対象 TAP に直接送る。
        __u32 tpa = arp->tpa;
        __u32 *peer_ifindex = bpf_map_lookup_elem(&ifindex_by_ip, &tpa);
        if (peer_ifindex && *peer_ifindex != ifindex) {
            struct vm_meta *peer = bpf_map_lookup_elem(&vm_by_ifindex, peer_ifindex);
            if (!peer) {
                bump(ST_DROP_NO_META);
                return TC_ACT_SHOT;
            }
            if (peer->tenant_id != me->tenant_id) {
                bump(ST_DROP_TENANT);
                return TC_ACT_SHOT;
            }
            bump(ST_LOCAL_REDIRECT);
            return bpf_redirect(*peer_ifindex, 0);
        }

        // 外部 IP 宛てと gratuitous ARP は Phase 1 の bridge に任せる。
        return TC_ACT_OK;
    }

    if (proto != ETH_P_IP)
        return TC_ACT_SHOT;   // IPv4 と ARP 以外は落とす

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_SHOT;

    // (1) IP アンチスプーフィング
    if (ip->saddr != me->ipv4) {
        bump(ST_DROP_SPOOF_IP);
        return TC_ACT_SHOT;
    }

    __u32 daddr = ip->daddr;

    // (2) 同一ホスト上の VM 宛て -> テナント一致を検査して直接リダイレクト
    __u32 *peer_ifindex = bpf_map_lookup_elem(&ifindex_by_ip, &daddr);
    if (peer_ifindex) {
        struct vm_meta *peer = bpf_map_lookup_elem(&vm_by_ifindex, peer_ifindex);
        if (!peer) {
            bump(ST_DROP_NO_META);
            return TC_ACT_SHOT;
        }
        if (peer->tenant_id != me->tenant_id) {
            bump(ST_DROP_TENANT);
            return TC_ACT_SHOT;
        }
        bump(ST_LOCAL_REDIRECT);
        // flags=0 -> 対象デバイスの egress = VM 側へ送出
        return bpf_redirect(*peer_ifindex, 0);
    }

    // (4) 別ホストの VM 宛て -> VNI=tenant_id で encap して vxlan0 へ
    struct remote_meta *remote = bpf_map_lookup_elem(&remote_by_ip, &daddr);
    if (remote) {
        if (remote->tenant_id != me->tenant_id) {
            bump(ST_DROP_TENANT);
            return TC_ACT_SHOT;
        }
        // リモート宛先として登録済みなのに VXLAN が未設定なら、外部通信へ
        // フォールバックさせず fail-closed にする。
        __u32 config_key = 0;
        struct dataplane_config *config =
            bpf_map_lookup_elem(&dataplane_config, &config_key);
        if (!config || config->schema_version != 1 || !config->vxlan_ifindex) {
            bump(ST_DROP_NO_META);
            return TC_ACT_SHOT;
        }

        struct bpf_tunnel_key key = {};
        key.tunnel_id   = me->tenant_id;   // VNI = テナント ID
        key.remote_ipv4 = bpf_ntohl(remote->vtep_ipv4);
        key.tunnel_tos  = 0;
        key.tunnel_ttl  = 64;

        if (bpf_skb_set_tunnel_key(skb, &key, sizeof(key), 0) < 0)
            return TC_ACT_SHOT;

        bump(ST_ENCAP_REDIRECT);
        return bpf_redirect(config->vxlan_ifindex, 0);
    }

    // (3) 外部宛て -> セキュリティグループ検査
    if (!sg_allowed(me->vm_id, daddr)) {
        bump(ST_DROP_SG);
        return TC_ACT_SHOT;
    }

    bump(ST_PASS_UPLINK);
    return TC_ACT_OK;   // ホストのスタックへ (この先で SNAT なりルーティングなり)
}

// ---------------------------------------------------------------- 他ホスト -> VM

SEC("classifier")
int from_overlay(struct __sk_buff *skb)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    bump(ST_RX_OVERLAY);

    struct bpf_tunnel_key key = {};
    if (bpf_skb_get_tunnel_key(skb, &key, sizeof(key), 0) < 0)
        return TC_ACT_SHOT;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_SHOT;

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return TC_ACT_SHOT;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_SHOT;

    // inner source IP は、制御プレーンに登録されたテナント/VTEPからのみ
    // 受け入れる。VNIだけでは任意のホストがtenant_idを名乗れてしまう。
    struct remote_meta *src = bpf_map_lookup_elem(&remote_by_ip, &ip->saddr);
    if (!src || bpf_ntohl(src->vtep_ipv4) != key.remote_ipv4) {
        bump(ST_DROP_VTEP_MISMATCH);
        return TC_ACT_SHOT;
    }
    if (src->tenant_id != (__u32)key.tunnel_id) {
        bump(ST_DROP_VNI_MISMATCH);
        return TC_ACT_SHOT;
    }

    __u32 daddr = ip->daddr;
    __u32 *ifindex = bpf_map_lookup_elem(&ifindex_by_ip, &daddr);
    if (!ifindex) {
        bump(ST_DROP_NO_META);
        return TC_ACT_SHOT;
    }

    struct vm_meta *dst = bpf_map_lookup_elem(&vm_by_ifindex, ifindex);
    if (!dst) {
        bump(ST_DROP_NO_META);
        return TC_ACT_SHOT;
    }

    // (4) VNI と着地先 VM のテナントが一致しなければ落とす
    //     = 他テナントの VTEP から偽の VNI を打ち込まれても届かない
    if (dst->tenant_id != (__u32)key.tunnel_id) {
        bump(ST_DROP_VNI_MISMATCH);
        return TC_ACT_SHOT;
    }

    bump(ST_DECAP_REDIRECT);
    return bpf_redirect(*ifindex, 0);
}

char _license[] SEC("license") = "GPL";
