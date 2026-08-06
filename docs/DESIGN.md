# 自作 IaaS 基盤 — 設計文書

k8s ノードを供給するための「薄い IaaS」を自作する。
本書は設計判断とその根拠、およびロードマップをまとめたもの。

> この文書は長期構想と技術選定の背景を残すための資料であり、一部の実装状況は歴史的記述を含む。
> 現在のコード境界、永続状態、障害復旧、検証済み範囲については
> [ARCHITECTURE.md](ARCHITECTURE.md)を正本とする。

---

## 0. 前提条件

| 項目 | 決定 |
|---|---|
| 物理ノード | **2〜3台**（Ceph を組むなら3台推奨） |
| **BMC** | **あり**（サーバ機） |
| 目的 | **学習と実験が主。ただし実際に常用もしたい** |
| 最初の到達点 | **VM が1台起動して ping が通る** |
| 既存環境 | Talos Linux + Kubernetes |
| 開発方針 | Rust 中心、Nix で環境を固定 |

---

## 1. アーキテクチャ

3層に分ける。**層ごとに時間スケールが違うので、技術も分ける。**

```
┌─────────────────────────────────────────────────┐
│ 制御プレーン            秒〜分                    │
│   CAPI インフラプロバイダ + CCM 相当              │
│   「どの VM をどこに置くか」「期待状態の管理」     │
│   → Go + controller-runtime                     │
├─────────────────────────────────────────────────┤
│ ノードエージェント      ミリ秒〜秒                │
│   Cloud Hypervisor の起動/停止、TAP、RBD map     │
│   seed.iso 生成                                  │
│   → Rust                                        │
├─────────────────────────────────────────────────┤
│ データプレーン          ナノ秒〜マイクロ秒         │
│   vmswitch (eBPF) + Cloud Hypervisor + Ceph RBD  │
│   → C (eBPF) + Rust                             │
└─────────────────────────────────────────────────┘
```

**層をまたぐ運命共有を切る**（上が死んでも下が生き続ける）。

---

## 2. 技術選択と根拠

| 領域 | 選択 | 根拠 |
|---|---|---|
| **VMM** | **Cloud Hypervisor** | NSDI '20 の実測で **ネットワーク 22.5 Gb/s**（Firecracker 15.1）、起動もわずかに速い。メモリオーバーヘッド 13MB（FC は 3MB）は長寿命 VM では無視できる。**PCI/VFIO 対応**なので将来の GPU パススルーの目が残る |
| **ストレージ** | **Ceph RBD を krbd で map** → `--disk path=/dev/rbdX` | Cloud Hypervisor に librbd バックエンドは無い。SPDK + vhost-user-blk は最適化フェーズに回す |
| **イメージ** | **RBD の snapshot + clone**（O(1)） | reflink / CoW と同じ思想。Phase 1 はローカルの `cp --reflink=always`（XFS）で代用 |
| **ゲスト設定** | **cloud-init NoCloud を ISO で挿入** | **メタデータサービスを作らずに済む**（KubeVirt 方式）。169.254.169.254 の経路もポリシーも不要 |
| **ネットワーク** | **eBPF (TC) + フラット L3**、SNAT は netfilter | 単一テナントなら overlay 不要。**conntrack はカーネルに任せる**（自作すると CubeVS 級の作業量） |
| **LoadBalancer** | **MetalLB / Cilium LB-IPAM** | 自作不要。CCM の4つの仕事のうち一番重いものが消える |
| **CSI** | **Ceph CSI を直接** | Cinder 相当の中間層が不要 |
| **クラスタ管理** | **CAPI + CABPT/CACPPT (Talos)** | Talos の資産がそのまま活きる |
| **開発環境** | **Nix flake** | 動作確認済み。`clang-unwrapped` + `hardeningDisable` が必須 |
| **ホスト OS** | **AlmaLinux 10**（kernel 6.12）推奨 | AlmaLinux 9 は 5.14 ベースで eBPF 機能の有無が読みにくい。Nix で開発環境は固定できるので、OS に要求するのはカーネルの機能だけ |

### あえて作らないもの

**k8s が下のインフラに要求するのは4つだけ**（CCM の仕事）:

1. Node に topology ラベルを付ける
2. Node のアドレスを設定する
3. **VM が消えたら Node オブジェクトを削除する**
4. `Service type=LoadBalancer` を実装する

そして CAPI プロバイダが要求するのは:

- イメージからマシンを作る
- ブートストラップデータ（Talos machine config）を渡す
- **`spec.providerID` をセットする**
- `status.ready` を報告する
- マシンを消す

**これを満たせば「クラウド」として十分機能する。** OpenStack のうち自作が必要なのは
**Nova + Glance + メタデータサービス相当だけ**で、Octavia は MetalLB、Cinder は Ceph CSI、
Keystone は k8s RBAC、Heat は CAPI が代替する。

---

## 3. CubeSandbox から採用する設計パターン

同じスタック（Cloud Hypervisor 系 + eBPF + CoW + Rust/Go）の本番実装から。

| # | パターン | 理由 |
|---|---|---|
| **1** | **最小の状態機械**（実質3状態、駆動要因2つ、不可逆な操作は1つ） | 状態を増やすと遷移が爆発する。**最初にしか決められない** |
| **2** | **VM 内部をステートレスに保つ**（状態は全部外） | 作り直し可能になる = フェンシング不要、ローリング置換が成立 |
| **3** | **チョークポイント設計**（迂回経路を作らない） | 監査もポリシーも後付けできる。**逆に後から穴は塞げない** |
| **4** | **reflink / snapshot による O(1) クローン** | テンプレートから N 台作るコストが実質ゼロ |
| **5** | **層ごとの言語分離と、運命共有の切断** | 制御プレーンが死んでもデータプレーンが生きる |

**真似してはいけないもの**: CubeVS の「全サンドボックスが同一内部 IP」モデル。
これはメモリスナップショット起動に強く結びついた特殊解で、k8s ノードには使えない。

---

## 4. VM のライフサイクル（最小の状態機械）

```
                       timeout / 明示的な stop
      create()   ┌─────────┐ ────────────────────► ┌─────────┐
     ───────────►│ running │                       │ stopped │
                 │         │◄──── start() ──────── │         │
                 └────┬────┘                       └────┬────┘
        delete()      │                                 │ delete()
        ──────────────┘                                 │
                      ▼                                 ▼
                ┌────────────┐
                │ terminated │   ← 不可逆
                └────────────┘
```

- 状態は **running / stopped / terminated** の3つ（+ 遷移中の transient）
- **`delete()` は不可逆で、常に勝つ**
- 遷移の駆動要因を2つ以上に増やさない

---

## 5. Phase 1 の設計（VM 1台 + ping）

### ネットワーク：まずブリッジ、後でルーテッドに

```
VM ──> tap0 ──[TC ingress: vmswitch]──> br0 ──> eno1 ──> LAN
              ↑
       ここでアンチスプーフィングと SG を適用
       （L2 転送はブリッジに任せる）
```

- **(A) ブリッジ**（Phase 1）: 物理 LAN と同じサブネット。家の DHCP/DNS がそのまま使え、
  MetalLB の L2 announce も動く。**既存の vmswitch がコード変更なしで動く**
  （`from_vm` は宛先が同一ホストの VM でなければ `TC_ACT_OK` でホストスタックに渡すため）
- **(B) ルーテッド**（Phase 3 以降）: ブリッジなし、TAP ごとに `/32`、
  eBPF が ARP プロキシと転送を担当。CubeVS と同じ設計

### Cloud Hypervisor の起動

```bash
systemd-run --unit=iaas-vm-001.service --slice=iaas.slice \
  --service-type=exec --collect \
  cloud-hypervisor \
    --api-socket /run/iaas/vm-001.sock \
    --cpus boot=2 --memory size=4G \
    --kernel /var/lib/iaas/hypervisor-fw \
    --disk path=/var/lib/iaas/volumes/vm-001.raw \
    --disk path=/var/lib/iaas/seeds/vm-001-seed.iso,readonly=on \
    --net tap=tap-vm001,mac=52:54:00:00:00:01 \
    --serial tty --console off
```

**2つの必須事項:**

1. **`--api-socket` を必ず付ける** — 後から REST API で操作できる。
   付けないと制御手段が SIGTERM しかなくなる
2. **Cloud Hypervisor をエージェントの子プロセスにしない** — `systemd-run`のtransient serviceで切り離す。
   `--scope`は`systemd-run`自身が親となる同期実行なので、この用途には使わない。
   `--service-type=exec`ならsystemdが親となり、VMMの`execve()`成功後に起動成功が返る。
   副産物として **cgroup によるリソース制限**（CPU weight / memory.max / io.max）が手に入り、
   ノイジーネイバー対策がタダで付く

### ゲスト設定

```
seed.iso  （genisoimage -volid cidata -joliet -rock user-data meta-data）
 ├── user-data  … Talos machine config または cloud-init
 └── meta-data  … instance-id, hostname
```

2つ目の `--disk` として渡すだけ。**メタデータサービスを立てる必要がない。**

### ストレージの抽象化（境界だけ先に決める）

```rust
trait VolumeBackend {
    fn clone_from_template(&self, template: &str, name: &str) -> Result<PathBuf>;
    fn attach(&self, name: &str) -> Result<PathBuf>;   // -> /dev/rbdX or .../disk.raw
    fn detach(&self, name: &str) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}
```

- Phase 1: `LocalFileBackend`（XFS 上で `cp --reflink=always` = O(1) クローン）
- Phase 3: `RbdBackend`（`rbd clone` → `rbd map`）

**ローカルでも reflink を使っておけば、RBD に移行しても意味論が変わらない。**

### Phase 1 チェックリスト

```
□ 1台のホストに AlmaLinux 10 を入れる
☑ nix flake で cloud-hypervisor / iproute2 / cloud-init seed生成ツールを用意
□ br0 を作って物理 NIC を入れる
□ Talos の Image Factory から metal の raw イメージを取得
☑ Ubuntu cloud imageで先に実VMを検証
□ ベースイメージを /var/lib/iaas/templates/ に置く（XFS 上）
□ cp --reflink=always でクローン
☑ cloud-init seed diskを生成
☑ tapを作ってテスト用bridgeに入れる
☑ vmswitchをattachし、VMとSGを登録
☑ systemd transient serviceでcloud-hypervisorを起動
☑ VMからhost / hostからVMにping
☑ vmswitch statsでpass_uplinkが増えていることを確認
☑ ★ 起動スクリプトが終了してもVMが生き続けることを確認
```

**最後の1行が Phase 1 の本当のゴール。** ここが通れば設計原則が実装に落ちている証明になる。

---

## 6. 今のうちに穴を空けておくもの

Phase 1 では作らないが、**後から入れられなくなる**もの。

### ① フェンシングのインターフェース

BMC があるので、定義だけしておく。

```rust
trait PowerControl {
    fn power_off(&self, node: &NodeId) -> Result<()>;   // Redfish/IPMI で強制断
    fn power_on(&self, node: &NodeId) -> Result<()>;
    fn power_state(&self, node: &NodeId) -> Result<PowerState>;
}
```

フェイルオーバーの手順は必ずこの順序:

```
1. ノード A が応答しない と判断
2. 【Redfish で A を強制電源断し、OFF を確認する】← 飛ばすとデータが壊れる
3. 古いクライアントを Ceph の OSD blocklist に追加
4. ノード B で VM を起動
```

**ただし、k8s ノード用途なら「VM を作り直す」方式にすることでフェンシング自体を不要にできる。**
ノードが落ちたら同じ VM を別ホストで起こし直すのではなく、
**新しい名前・新しいボリュームで新しい VM を作る**（cattle 方式）。
k8s の Node lifecycle controller と CAPI の MachineHealthCheck が後始末をする。
**推奨は「実装しない。ただしインターフェースだけ切っておく」。**

### ② ノードエージェントの状態復元（crash-only）

エージェント起動時、**自分の記録ではなく現実から復元する**。

```rust
fn observe() -> Vec<RunningVm> {
    // iaas-vm-*.serviceを列挙する
    // MainPIDの/proc/<pid>/cmdlineからAPI socketとTAPを復元する
    // /api/v1/vmm.ping、/sys/class/net、pinned eBPF mapを実際に確認する
    // rbd showmapped を見る
}
```

`vmswitch observe [--json] [--strict]`としてsystemd・プロセス・API socket・TAP・eBPF mapまで実装済み。
RBDとの照合はストレージ実装時に追加する。これがあればエージェントはいつ殺されても
現実から復帰できる。**後から足すのは非常に面倒。**

`vmswitch reconcile --desired desired.json [--apply]`は完全な期待VM一覧と観測結果を比較する。
稼働VM/API/TAPの欠落や余分なVMはblocking driftとして人間または上位制御プレーンへ返し、
既存TAPのeBPF登録と稼働VMのegress allow-listを安全な収束対象として自動修復する。SGは
`sg_allow`の全keyを観測し、desired VMごとに不足CIDRを追加、余分なCIDRを削除する。削除を先に
適用して途中失敗時もfail-closedに保ち、desiredにないVMのSGには触れない。VM ID、dataplane ID、
TAP、IPv4、MACの重複は期待状態の検証時に拒否し、複数VM間のmap keyとL2 identityの衝突を防ぐ。
各TAPのTC ingressは`tc -j filter show`から`from_vm`を観測する。明確な欠落だけを短命なattach
子プロセスで修復し、コマンド失敗や解釈不能な出力は未知状態としてblockerにする。

VMがmissingで`launch`が明示されている場合だけ、既存firmware/disk/bridgeを前提に、TAP作成、
bridge接続、eBPF attach、VM・SG登録、transient service起動を順に適用する。起動前の失敗では
追加したmap/SG状態とTAPをロールバックする。既存TAPの再利用、disk作成、VM削除は所有権や
データ損失の判断が必要なため自動化しない。現時点の動的attachはbridge mode限定である。

`vmswitch agent --desired /run/iaas/desired.json`はこの観測・修復を一定間隔で繰り返す。
期待状態は周期ごとに読み直し、個々の周期が失敗してもプロセスを終了しないレベルトリガ型である。
上位制御プレーンは`vmswitch write-desired`を使い、JSON検証後に同一filesystem上で`fsync`と
atomic renameを行う。これによりagentが部分書き込みを読むことを避け、更新失敗時には直前の
正常な期待状態を維持する。

本番では`vmswitch-agent.service`がagentプロセスを所有し、`Restart=always`でクラッシュから
再起動する。unitは必要なBPF/network capabilityと`/sys/fs/bpf`への書き込みだけを許す。
`PrivateTmp=yes`で`/tmp`と`/var/tmp`は隔離されるため、VMとのAPI socketは共有される
`/run/iaas/<vm-id>.sock`に置く。agent再起動後もsystemd、`/proc`、API socket、TAP、pinned mapを
再観測するため、agent固有のcheckpointは必要としない。

### ③ ID 体系

後から変えられない。**同じ ID で串刺しにする**と `observe()` が書きやすい。

```
tap-<vmid>
iaas-vm-<vmid>.service
/run/iaas/<vmid>.sock
<pool>/vm-<vmid>          （RBD）
```

### ④ 型で不変条件を守る

コメントで維持している不変条件を型に載せる。

```rust
#[repr(transparent)]
#[derive(Clone, Copy)]
struct Be32(u32);          // ネットワークバイトオーダーであることが型で保証される

struct VmMeta {
    ipv4: Be32,            // ← u32 + コメントではなく
}
```

同様に `vm_id` と `tenant_id`、`ifindex` と `ip` も newtype で分ける
（どちらも `u32` なので取り違えても現状は型エラーにならない）。

---

## 7. ロードマップ

| Phase | 内容 | 技術 | 目安 |
|---|---|---|---|
| **1** | **VM 1台 + ping** | CH + TAP + br0 + vmswitch + 手動スクリプト | **完了** |
| **2** | Talos VM が立ち上がって k8s になる | seed.iso で machine config 注入 | +1週 |
| **3** | Rust ノードエージェント化、複数 VM、reflink → RBD | agent・複数VM・既存diskからの起動は完了、RBDは未着手 | +2〜3週 |
| **4** | 制御プレーン（CAPI インフラプロバイダ） | Go + controller-runtime | +2〜4週 |
| **5** | 深掘り：ルーテッドネットワーク、フェンシング、スケジューラ | eBPF、Redfish、sched_ext | 好きなだけ |

**制御プレーンの置き場所の原則:**

> **管理クラスタは、この IaaS 上の VM であってはいけない。**（自分を殺せてしまう）

Phase 1〜2 は開発 PC の kind/k3s で十分。Phase 4 で「3台のうち1台に k3s 常駐」か
「既存の Talos クラスタを管理クラスタにする」を選ぶ。

---

## 8. 既存の PoC（`iaas-poc/`）

```
flake.nix              nix devShell（clang18 / libbpf1.7 / bpftool7.7 / cargo1.97）
bpf/vmswitch.bpf.c     データプレーン（eBPF, C, 2 プログラム / 5 マップ / 535 命令スロット）
src/main.rs            ローダ + 制御プレーン（Rust, aya 0.13）
build.rs               clang -target bpf → llvm-strip -g を cargo から自動実行
systemd/vmswitch-agent.service hardening済みnode agent unit
scripts/install-node-agent.sh binaryとunitの導入（稼働中binaryもatomicに更新）
test/netns-test.sh     実機検証ハーネス（要 root、12項目を自動判定）
test/vxlan-e2e-test.sh 3コンテナで2ホスト + 偽装VTEPを再現（8項目）
test/cloud-hypervisor-tap-test.sh 2台の実Ubuntu VM + eBPF + systemd agent（24項目）
```

### 実装済みの分離

| # | 分離 | 実装 |
|---|---|---|
| 1 | アンチスプーフィング | TAP の ifindex から登録済み MAC/IP を引き、不一致は `TC_ACT_SHOT` |
| 2 | テナント分離 | 宛先 VM の `tenant_id` を比較。一致すれば `bpf_redirect` で直接転送 |
| 3 | セキュリティグループ | `vm_id` をキーに含めた単一 LPM trie（`prefixlen = 32 + CIDR長`） |
| 4 | オーバーレイの VNI 強制 | `bpf_skb_set/get_tunnel_key` で VNI=tenant_id を打ち、着地先と照合 |

### 検証状況

- **確認済み**: nix によるビルド再現、eBPF のコンパイル（`-Wall -Werror`）、
  BTF生成、Rustローダ、verifier、TC attach、マップpinning、netns上のIPv4/ARP
  アンチスプーフィング、ローカル/リモートのテナント分離、SG
- **3コンテナで確認済み**: VXLAN往復、overlay受信/decap、MTU 1450、VNI不一致、
  未登録宛先、登録元と異なるVTEPのdrop
- **2台の実VMで確認済み**: Cloud Hypervisor v53.0 + Ubuntu Noble、UEFI/cloud-init、virtio-net/TAP、
  transient serviceへのプロセス分離、起動スクリプト終了後の生存、systemd・`/proc`・API ping・
  TAP・eBPF mapからの状態復元、稼働中agentのatomic再導入、systemd再起動、
  missing VMのTAP・eBPF・SG・systemd起動、壊れた期待状態を跨ぐ生存、
  復旧後のtenant drift自動修復、atomicな期待状態更新、
  同一tenantのVM間local redirect、1台停止中も別VMを修復できる障害分離、host↔VM通信、
  SG許可、guest内で追加した偽装IPv4のdrop（20項目）
- **未検証**: 物理ホスト2台、暗号学的ホスト認証、物理NICを含むbridge、Talos、
  RBD状態との照合

単一ホスト: `sudo -E env "PATH=$PATH" ./test/netns-test.sh`

2ホスト相当: `./test/vxlan-e2e-test.sh`

実VM + TAP: `./test/cloud-hypervisor-tap-container-test.sh`

### 踏んだハマりどころ

1. **nixpkgs の cc-wrapper は BPF ターゲットで壊れる**
   → `llvmPackages_18.clang-unwrapped` + `hardeningDisable = [ "all" ]`
2. **`include_bytes!` はアライメント1なので aya の ELF パースが失敗する**
   → `aya::include_bytes_aligned!` を使う（エラーは `error parsing ELF data` としか出ない）
3. **aya が受け付ける TC のセクション名は `classifier`**（libbpf の `tc` は不可）
4. **kernel 6.6以降ではayaが既定でTCXを使い、プロセス終了時にFD closeで外れる**
   → 現在は永続CLI用にlegacy netlinkを明示。TCXならlinkをpinする
5. **`map_pin_path()` だけではマップはpinされない**
   → map定義に `LIBBPF_PIN_BY_NAME` を付け、`MapData::from_pin(..)` で再オープンする

---

## 9. 設計原則（この設計の背骨）

| 原則 | 意味 |
|---|---|
| **制御プレーン / データプレーンの分離** | 判断は遅くてよい層に、実行は速い層に。**per-packet で制御プレーンに問い合わせない** |
| **レベルトリガ** | イベントに反応するのではなく、**あるべき姿と現実を毎回比べる**。取りこぼしても次で直る |
| **fail-static** | **上の層が死んでも下の層は動き続ける**。eBPF マップを pin する、CH を子プロセスにしない |
| **crash-only** | 正常終了を実装しない。**いつ殺されても現実から再構築できる**ようにする |
| **fail-closed** | 判断できないものは通さない（untrusted を扱う以上、可用性より一貫性） |
| **降りられる抽象** | 上位が足りないとき下位に降りられること。XLA が失敗し Triton が勝った理由 |
| **既存の標準に乗る** | 自分の API を発明しない（CAPI コントラクト、Talos machine config、OpenAI 互換…） |
| **摩擦を下げることが価値** | 「できる」と「日常的に書ける」の距離が、参加できる人数を決める |
| **測ってから作る** | 分散化・最適化の前に単一マシンのベースラインを取る（COST の教訓） |

---

## 10. このプロジェクトの位置づけ

**NIST SP 800-145 の定義では、これは「クラウド」ではない。**
5つの必須特性のうち、満たすのはセルフサービスとネットワークアクセスだけで、
マルチテナントも弾力性も計測もない。

**正確には「IaaS の制御プレーン」あるいは「仮想化基盤の宣言的な管理層」であり、
価値の源泉はセルフサービス性（VM を作るのが人間の作業ではなく API 呼び出しになること）に尽きる。**

GOV.UK PaaS（7年、172サービス、稼働率99.95%で廃止）や Weaveworks（GitOps を発明して廃業）の
事例が示す通り、**プラットフォームの価値は代替手段との相対値でしか測れず、代替手段は改善し続ける**。

**ただしこのプロジェクトには収益化の圧力も競合比較もない。**
成果物より「仮説を検証できる環境を持つこと」自体に価値がある、という前提で進める。
