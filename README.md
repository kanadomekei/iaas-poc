# iaas-poc — Cloud Hypervisor + eBPF + Ceph による薄い IaaS の検証

k8s ノード用 VM を供給する「薄い IaaS」を自作できるかの検証。
このリポジトリは **ネットワーク分離を eBPF だけで書けるか** の部分を実際に作って確かめるもの。

現行実装の状態境界、reconcile順序、障害復旧、テスト階層は
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)にまとめている。長期構想と選定理由は[docs/DESIGN.md](docs/DESIGN.md)を参照。

```
iaas-poc/
├── flake.nix              # nix devShell (clang/bpftool/libbpf/rust/iproute2)
├── bpf/vmswitch.bpf.c     # データプレーン (eBPF, C)
├── bpf/vmlinux.h          # bpftool btf dump から生成
├── src/main.rs            # 副作用を持たない薄いbinary entrypoint
├── src/lib.rs             # VM/eBPF観測・reconcileのlibrary crate
├── src/app.rs             # CLI commandから制御プレーン処理への配線
├── src/cli.rs             # CLI定義とパーステスト
├── src/command.rs         # 外部command・systemd共通処理
├── src/desired_state.rs   # desiredの正規化・参照整合性・起動前提検証
├── src/model.rs           # desired/observed/reconcileのデータ型
├── src/node_runtime.rs    # runtime directory・BPF pin・VM unitの信頼済み配置
├── src/reconciler.rs      # 資源調停・typed action DAG・inventory/journal連携
├── src/vm_ownership.rs    # VM所有checkpointの形式・atomic公開・検証
├── src/volume.rs          # ublk volumeの型・観測・provision・復旧
├── build.rs               # BPF の自動ビルド (clang -target bpf → llvm-strip -g)
├── scripts/start-cloud-hypervisor.sh # systemd transient serviceでVM起動
├── scripts/stop-cloud-hypervisor.sh  # VM停止
├── scripts/install-node-agent.sh      # node agentのbinary/unitをsystemdへ導入
├── systemd/vmswitch-agent.service     # hardening済み常駐agent unit
├── systemd/vmswitch-agent.env         # desired state pathと周期の既定値
├── test/netns-test.sh     # 単一ホスト検証ハーネス (要 root)
├── test/vxlan-e2e-test.sh # 3コンテナで2ホスト + 偽装VTEPを検証
├── test/cloud-hypervisor-tap-test.sh           # 実VM + TAP 統合テスト
├── test/cloud-hypervisor-tap-container-test.sh # 上記を特権コンテナ内で実行
├── test/ublk-cloud-hypervisor-test.sh           # desired ublk volume + VMM disk統合テスト
├── test/ublk-reconcile-test.sh                 # template provisioning + ublk起動・復旧テスト
├── test/ublk-ubuntu-boot-test.sh                # desired ublk root disk + Ubuntu boot統合テスト
├── test/ublk-ubuntu-recovery-test.sh            # 稼働中Ubuntuのublk障害復旧テスト
├── test/ublk-talos-boot-test.sh                 # desired ublk root disk + Talos API統合テスト
├── test/ublk-ubuntu-agent-recovery-test.sh      # node agentによるublk自動復旧テスト
├── test/Dockerfile.vxlan-e2e
└── test/Dockerfile.cloud-hypervisor
```

## セットアップ

```bash
nix develop
cargo build --release
```

`bpf/vmlinux.h` を再生成する場合:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
```

## 使い方

```bash
# BPF をロードして TAP にアタッチ (マップは /sys/fs/bpf/vmswitch に pin)
sudo ./target/release/vmswitch attach --dev tap0 --dev tap1 [--vxlan vxlan0]

# VM を登録
sudo ./target/release/vmswitch add-vm --dev tap0 --vm-id 1 --tenant 7 \
     --ip 10.0.0.11 --mac 52:54:00:00:00:11

# 別ホストの VM (ローカル TAP とは別のマップに登録する)
sudo ./target/release/vmswitch add-remote-vm --tenant 7 \
     --ip 10.0.0.99 --vtep 192.168.1.20

# セキュリティグループ (egress 許可 CIDR)
sudo ./target/release/vmswitch allow --vm-id 1 --cidr 8.8.8.8/32

# 統計
sudo ./target/release/vmswitch stats

# systemd・実プロセス・Cloud Hypervisor API・TAP・eBPF mapからVM状態を復元
sudo ./target/release/vmswitch observe
sudo ./target/release/vmswitch observe --json --strict

# 完全な期待VM一覧との差分を確認し、安全なeBPF登録差分だけを修復
sudo ./target/release/vmswitch reconcile --desired desired.json --json
sudo ./target/release/vmswitch reconcile \
     --desired /var/lib/iaas-poc/desired.json \
     --inventory /var/lib/iaas-poc/node-inventory.json --apply --json

# 検証済みの期待状態を同一filesystem内のrenameで安全に更新
sudo ./target/release/vmswitch write-desired \
     --from desired-next.json --out /run/iaas/desired.json

# 期待状態を毎周期読み直し、観測と安全な修復を繰り返すノードagent
sudo ./target/release/vmswitch agent \
     --desired /var/lib/iaas-poc/desired.json \
     --inventory /var/lib/iaas-poc/node-inventory.json \
     --interval-ms 5000 --json
```

## 実装している分離

| # | 分離 | 実装 |
|---|------|------|
| 1 | アンチスプーフィング | TAP の ifindex から引いた登録済み MAC/IP と、Ethernet・IPv4・ARP payload の送信元を突き合わせ、不一致は `TC_ACT_SHOT` |
| 2 | テナント分離 | 同一ホスト上のIPv4/ARP宛先と、別ホスト上の宛先VMの `tenant_id` を比較し、不一致なら drop。同一ホストなら `bpf_redirect` で相手のTAPへ直接転送 |
| 3 | セキュリティグループ | `vm_id` をキーに含めた単一の LPM trie。`prefixlen = 32 + CIDR長` で per-VM の CIDR 許可リストになる (map-in-map 不要) |
| 4 | オーバーレイの VNI/VTEP 強制 | 送信側は VNI=tenant_id で collect_md なvxlan0へredirect。受信側はinner source IPに登録されたtenant/VTEP、実際のouter source VTEP、VNI、着地先VMのtenantを照合し、不一致ならdrop |

## 検証状況

### この環境で確認できたこと

- `nix develop` による再現可能なビルド環境 (clang 18.1.8 / libbpf 1.7.0 / cargo 1.97 / bpftool 7.7.0)
- eBPF プログラムのコンパイル (`-Wall -Werror` 通過、2 プログラム / 6 マップ)
- BTF の生成確認 (`.maps` DATASEC に pinning 付き6マップ、`struct vm_meta` 24バイト、`struct remote_meta` 8バイト、runtime dataplane config 16バイト)
- Rust ローダのビルド、Clippy (`-D warnings`)、ユニットテスト 57 件
- 特権付き一時コンテナ内で verifier、TC attach、マップ pinning、netns テスト **12 項目すべて通過**
- 3コンテナによるVXLAN end-to-endテスト **8項目すべて通過**
- Cloud Hypervisor v53.0 + Ubuntu Noble の2台実VM/TAPテスト **28項目すべて通過**
- raw templateからのatomicなvolume backing作成、desired volumeのmissing起動・QUIESCED復旧と、ublk diskを接続したCloud HypervisorのRunning・データ保持を確認
- logical sector 512のdesired ublk volumeをroot diskとしてUbuntu Nobleを起動し、cloud-init完了を確認
- Talos Linux v1.13.3 sd-boot NoCloudを10GiBのbuffered ublk root diskから起動し、CIDATAの静的IP・Machine Configuration、STATE・EPHEMERAL volumeのreadyを確認。Cloud Hypervisor v53へ`image_type=raw`を明示した同期backendを使い、host再起動相当のruntime消失後に永続node inventoryからublk・VMを再作成してTalos APIと両volumeが復旧することを確認
- 稼働中Ubuntuのrublk serverを3回連続でSIGKILLし、各回QUIESCEDからreconcileで復旧後にguestのfsync付きroot disk I/O再開を確認（SIGKILLからheartbeat再開まで最大2498ms）
- 250ms周期のnode agent稼働中にUbuntuのrublk serverを3回連続でSIGKILLし、手動操作なしでdeviceのLIVE復帰とguestのfsync付きI/O再開を確認（最大1505ms）
- IPv4/ARPアンチスプーフィング、ローカル/リモートのテナント分離、SG、VXLAN往復、MTU 1450、誤VNI、未登録宛先、偽装VTEPをカウンタで確認
- systemd transient serviceとして2台の実VMを起動し、agentによるmissing VMのTAP・eBPF・SG・systemd起動、稼働VMのSG追加・削除、TC `from_vm`欠落の観測・再attach、状態復元、同一tenant間のlocal redirect、systemd再起動、1台停止中も別VMのtenant driftを修復できる障害分離、SSH、host↔VM通信、guest内からのIP偽装dropを確認

### 未検証

- 物理ホスト2台でのVXLAN end-to-end通信
- 暗号学的なホスト認証（現在のVTEP照合はunderlay IPを信頼する）
- 物理NICを含む実ホストbridge、RBD状態との照合
- 実際のホスト電源再起動をまたいだnode inventory、volume、VM、TAP、eBPF状態の自動復旧

実機で:

```bash
sudo -E env "PATH=$PATH" ./test/netns-test.sh

# Docker上でHost A / Host B / 偽装Hostを作り、VXLANを一周させる
./test/vxlan-e2e-test.sh

# /dev/kvm を使い、Cloud Hypervisor + Ubuntu VM + TAP + eBPFを一周させる
# 初回は公式firmwareとUbuntu cloud imageを ~/.cache/iaas-poc/ 以下へ取得する
./test/cloud-hypervisor-tap-container-test.sh

# sd-boot専用Talos NoCloudをublk root diskから起動し、永続storageとruntime再作成を確認する
# 初回はImage Factoryから約110MiBの圧縮イメージを取得する
nix develop -c sh -c '
  sudo env PATH="$PATH" BIN="$PWD/target/release/vmswitch" \
    RUBLK=/home/kanadome/.cargo/bin/rublk \
    ./test/ublk-talos-boot-test.sh
'
```

本番ホストではVMプロセスをノードエージェントの子にせず、systemdへ所有させる:

```bash
sudo ./scripts/start-cloud-hypervisor.sh vm001 cloud-hypervisor [Cloud Hypervisorの引数...]
sudo ./scripts/stop-cloud-hypervisor.sh vm001
```

起動側は`--scope`ではなくtransient serviceを使用する。`--service-type=exec`により、
Cloud Hypervisorの`execve()`成功後にだけ起動成功を返す。

`desired.json`はそのノード上の完全な期待VM一覧として扱う。`launch`のないVMや所有権を確認できない
リソースは勝手に作成・削除せずblocking driftとして報告する。既存TAPに対する`vm_by_ifindex`と
`ifindex_by_ip`の登録に加え、稼働VMの`egress_allow`も追加・削除の両方向へ収束させる。
Allow-listは削除を先に適用して途中失敗時もfail-closedに保ち、desiredにないVMのルールには触れない。
さらに`tc -j filter show`で各TAPのingressを観測し、`from_vm`が明確に欠落している場合は短命な
`vmswitch attach`子プロセスで再attachする。TC状態を観測できない場合は自動操作せずblockerにする。
複数VMでmap keyやL2 identityが衝突しないよう、VM ID、dataplane ID、TAP、IPv4、MACは期待状態の
検証時に一意性を強制する。

ublk volumeも同じ期待状態へ含められる。`missing`ならsystemd transient serviceとして起動し、
userspace server障害後の`QUIESCED`なら`rublk recover`を`Type=forking`の新しいunitとして実行する。
`LIVE`でもsystemd所有でないvolumeや解釈不能な状態は自動操作せずblockerにする。

```json
{
  "schema_version": 2,
  "node": {
    "node_id": "worker-01"
  },
  "volumes": [
    {
      "volume_id": "vm002-root",
      "state": "present",
      "deletion_policy": "retain",
      "device_id": 0,
      "rublk": "/home/kanadome/.cargo/bin/rublk",
      "backing_file": "/var/lib/iaas-poc/volumes/vm002.raw",
      "source_template": "/var/lib/iaas-poc/templates/ubuntu-noble.raw",
      "capacity_bytes": 10737418240,
      "logical_block_size": 512,
      "buffered_io": false
    }
  ],
  "vms": []
}
```

`schema_version`を省略した既存ファイルはv1入力として読み取り、検証済みのatomic出力とnode inventoryでは
v2へ正規化する。未知のversionはfail-closedで拒否する。`node.node_id`を指定したapplyは
`/etc/machine-id`が一致するノードだけで実行できる。runtime pathやBPF pin rootのようなホストローカル設定は
ワークロードdesiredへ混在させず、独立したnode configで管理する。
`vm_id`と`volume_id`はJSON上では従来どおり文字列だが、内部では別々の型として扱い、空文字、128 byte超、
先頭の記号、`[A-Za-z0-9._-]`以外をdeserialize時点で拒否する。これによりVM IDとvolume IDの取り違えを
コンパイル時に検出できる。

`source_template`と`capacity_bytes`は省略可能。`backing_file`が存在せず`source_template`が指定されている場合、
reconcileは同じdirectoryの一時ファイルへ`cp --reflink=auto --sparse=always`で作成し、データを
`fsync`してからhard linkで公開する。reflink対応filesystemではCoW clone、非対応filesystemでは
sparse copyにフォールバックする。`capacity_bytes`がtemplateより大きければ、コピー後のsparse
backingを指定容量まで拡張する。templateより小さい容量、block sizeに整列しない容量、期待容量と
異なる既存backingは安全のためblockする。既存の`backing_file`は上書きしない。backing作成とublk起動は
別々のreconcile周期で行い、古い観測結果との競合を避ける。

VMからmanaged volumeを接続するときはdevice番号を直接重複記述せず、diskに
`{ "volume_ref": "vm002-root" }`を指定する。Agentは参照先volumeの`device_id`から実際の
`/dev/ublkbN`を解決する。外部ファイル・外部block deviceには従来の`path`を使う。`path`と
`volume_ref`の同時指定、未指定、存在しないvolume、`state: "absent"`のvolume参照は拒否する。

Agentがprovisionしたbackingには、同じdirectoryへ
`<backing_file>.vmswitch-owner.json`という所有権メタデータもatomicに作成する。メタデータには
schema version、管理主体、volume ID、backing path、作成元template、期待容量、作成時刻を記録する。
既存backingにメタデータがなければ外部管理リソースとして起動できるが、メタデータが存在して
volume IDやpathがdesiredと一致しない場合は操作をblockする。また、メタデータだけが残っている
場合はデータ消失の可能性があるため、templateから同じpathへ自動再作成しない。

volumeを停止する場合は、エントリを単純に削除せず`state: "absent"`を明示する。既定の
`deletion_policy: "retain"`ではublk runtimeだけを停止し、backingと所有権メタデータを保持する。
`deletion_policy: "delete"`では、runtime停止後の次のreconcile周期に、所有権が一致する通常ファイル
だけを削除する。所有権がない外部backing、systemd所有を確認できないruntime、デバイスを参照中の
プロセス、absent volumeをdiskとして指定するVMがある場合は操作をblockする。意図しないデータ削除を
避けるため、desired一覧からvolumeエントリを消しただけでは停止・削除を行わない。

`logical_block_size`は省略可能で、指定時は`512`、`1024`、`2048`、`4096`のいずれかにする。
既存のクラウドイメージは一般に512-byte sector前提なので、ublkからOS diskとして公開する場合は
`512`を指定する。省略時はrublkの既定値を使う。

VMの`launch.disks[].path`には通常ファイルだけでなく`/dev/ublkb0`のようなブロックデバイスも
指定できる。volumeを起動・復旧した周期ではVM操作を次の観測周期へ送り、古い観測結果との競合を
避ける。`volume_id`と`device_id`はそれぞれノード内で一意でなければならない。

Cloud Hypervisor v53の非同期RAW backendからublk block deviceへGPT同期書き込みを行うと、
guestへI/O errorが返る組み合わせを確認している。io_uringは再現性をもって失敗し、Linux AIOも
成功・失敗の両方を観測した一方、同期backendでは同じTalos初回起動が成功する。このためublk diskには
`"image_type": "raw"`、`"disable_io_uring": true`、`"disable_aio": true`を指定する。
`image_type`を省略するとCloud Hypervisor v53は自動判定したraw diskのsector 0書き込みを保護のため
拒否する。それぞれCloud Hypervisorの`image_type=raw`、
`_disable_io_uring=on`、`_disable_aio=on`へ変換され、通常ファイルのdiskでは既定の`false`を使う。

bridgeはtop-level `networks`で宣言できる。missing bridgeはAgentが作成して所有権checkpointを残し、
所有bridgeだけをMTU修復・`state: "absent"`で削除する。既存の外部bridgeは状態が一致すれば利用できるが、
所有権なしでは変更・削除しない。

```json
"networks": [
  { "network_id": "tenant-a", "bridge": "br-tenant-a", "tenant_id": 7, "mtu": 1500 }
],
"overlay": {
  "overlay_id": "primary",
  "device": "vxlan0",
  "destination_port": 4789,
  "local_vtep": "192.0.2.10",
  "mtu": 1450
},
"remote_endpoints": [
  { "network_ref": "tenant-a", "ipv4": "10.0.0.99", "vtep": "192.0.2.20" }
]
```

top-level `overlay`はnode-wide collect-metadata VXLANを表す。Agentはmissing linkを作成し、
`from_overlay`をTC ingressへattachし、共有`dataplane_config` mapのifindexを更新する。
所有権checkpointがあるVXLANだけをMTU修復・`state: "absent"`削除し、外部作成linkは削除しない。

`remote_endpoints`はnetworkの`tenant_id`からBPF overlay metadataを生成し、追加・VTEP変更・削除を
`remote_by_ip` mapへ収束させる。フィールド自体を省略すると従来の`add-remote-vm`管理を保持し、
空配列を明示するとmapを空へ収束させる。重複IP、存在しない／absent network参照、tenant未設定は拒否する。

BPF attachは`/run/iaas/dataplane-manifest.json`へmap ABI世代と埋め込みBPF objectのSHA-256を記録する。
pin済みmapにmanifestがない、ABI/object hashが異なる、attach途中の`preparing`状態である場合、別プロセスからの
map操作はfail closedで拒否する。これにより、upgrade後に互換性不明なmapを誤って読み書きしない。

既存のfirmware・disk・networkからmissing VMを起動する場合は、そのVMに`launch`を明示する:

```json
{
  "vm_id": "vm002",
  "state": "present",
  "dataplane_vm_id": 2,
  "tenant_id": 7,
  "ipv4": "172.30.0.12",
  "mac": "52:54:00:00:00:12",
  "tap": "tap-vm002",
  "egress_allow": ["172.30.0.1/32"],
  "launch": {
    "cloud_hypervisor": "/usr/local/bin/cloud-hypervisor",
    "firmware": "/var/lib/iaas-poc/CLOUDHV.fd",
    "disks": [
      { "path": "/var/lib/iaas-poc/vm002.raw" },
      { "path": "/var/lib/iaas-poc/vm002-seed.img", "readonly": true }
    ],
    "network_ref": "tenant-a",
    "cpus": 2,
    "memory_mib": 1024
  }
}
```

外部管理bridgeとの互換入力では`network_ref`の代わりに`bridge`を指定できる。両方指定、未指定、
存在しないnetwork、`state: "absent"`のnetwork参照は拒否する。networkを作成した周期は参照VMだけを
次回観測まで待機させ、無関係なVM reconcileは継続する。

VMもvolumeと同様に、停止・ネットワーク資源の削除にはエントリを消すのではなく
`state: "absent"`を明示する。Agentが起動したVMには`/run/iaas/<vm_id>.vmswitch-owner.json`を作成し、
systemd unit、TAP ifindex、dataplane identity、API socketを記録する。absentへのreconcileは、unitの
description・slice・プロセス引数と所有権メタデータが一致する場合だけCloud Hypervisorを停止し、
SG、BPF map登録、TAP、API socket、所有権メタデータの順に片付ける。途中でAgentが停止しても
所有権メタデータをcheckpointとして次周期にcleanupを再開できる。所有権を確認できない既存VMや、
identityが一致しないTAPは自動停止・削除しない。VMのdiskファイルやvolume dataはこの処理では
削除しない。`/run/iaas`はsystemdの`RuntimeDirectoryPreserve=yes`でAgentの停止・再起動を越えて
保持し、マシン再起動時にのみ破棄される。

Agentが作るCloud Hypervisor・ublk transient unitには共通のsystemd hardeningを適用する。
`NoNewPrivileges`、kernel/control-group保護、namespace・SUID/SGID・realtime制限、native syscall ABI、
`TasksMax=512`、`LimitNOFILE=65536`、`OOMPolicy=stop`を設定し、capability bounding setはVMを
`CAP_NET_ADMIN`、ublk serverを`CAP_SYS_ADMIN`に限定する。常駐Agent自身にも同じresource上限を設定し、
ublk lifecycle操作に必要な`CAP_SYS_ADMIN`を明示する。

`write-desired`は起動前提となる実行ファイル・firmware・disk・bridgeの存在も確認する。agentは
missing unitに対しTAP作成、bridge接続、eBPF attach/VM・SG登録、transient service起動を行う。
途中失敗時は追加したBPF/SG状態とTAPをロールバックする。既存TAPは所有権を判断できないため
自動再利用せずblocking driftにする。VM起動はbridge modeを対象とし、diskは宣言済みvolumeを
`volume_ref`で参照する。bridge、VXLAN、remote endpoint、BPF runtime設定もdesiredから調停する。

`write-desired`は入力をデシリアライズして検証してから、一時ファイルの`fsync`、`rename`、
親ディレクトリの`fsync`という順で更新する。`agent`は各周期でファイルを開き直すため、
更新を再起動なしで取り込める。JSONの破損、観測エラー、blocking driftが発生しても常駐処理は
終了せず、周期ごとの結果をJSON Linesで出力して次回のreconcileを続ける。

`reconcile --apply`とagentの各reconcile周期は`/run/iaas/reconcile.lock`を排他的に取得する。
別のapplyが進行中なら二重起動せず、その周期をエラーとして次回へ送る。ホスト操作に使う外部
コマンドは既定30秒のdeadline、stdout/stderr各1MiBの取得上限、子孫を含むprocess group停止を
共通executorで適用し、応答しない`systemctl`、`rublk`、`ip`、`tc`でagent全体が永久停止することを
防ぐ。desiredとnode inventoryのatomic JSON置換も同じ実装を使用する。
`/run/iaas`配下のsocket・所有checkpoint・lock・dataplane manifest、`/sys/fs/bpf/vmswitch`配下の
pinned map、`iaas-vm-*.service`というunit namespaceは`node_runtime`の信頼済みlayoutへ集約している。
これらはクラスタから渡されるdesiredには含めず、ホスト資源の所有権判定と同じtrust domainに置く。

reconcileのJSON reportは互換用の`changes`・`volume_changes`に加えて、typed `actions` DAGを返す。
各nodeはVMまたはvolumeをsubjectとする安定したID、resource種別、`depends_on`、`satisfied`・`pending`・
`applied`・`blocked`のstateを持つ。volume backing→volume runtime、managed disk→VM runtime、VM runtime→
TC・BPF登録・egress policyという順序を明示し、欠落参照・重複ID・cycleを内部検証する。
volumeを作成・復旧した周期では、そのvolumeを`volume_ref`で参照するVMだけを次回観測まで`pending`にする。
無関係なVMの起動・drift修復は同じ周期内で継続し、1つのstorage変更がノード全体のreconcileを止めない。

常駐agentは`/var/lib/iaas-poc/node-inventory.json`を小さなmanifestとして使い、`/etc/machine-id`から
得たnode identity、schema、世代番号、利用するdesired path、世代別desired checkpointの相対file名と
SHA-256を記録する。checkpointを先にfsyncし、最後にmanifestをatomic公開するため、電源断時もmanifestが
未完成snapshotを指さない。v1のembedded desired inventoryは次回checkpoint時にv2へ移行する。
期待状態が変わらない周期では書き込まず、変更時だけ世代を進める。既存inventoryが別nodeのもの、
別desired path用、破損、symlink、未知schema、checkpoint欠落・digest不一致の場合は、resource操作前に
その周期を停止する。
reconcileにblockerがなければ操作後の期待状態を保存するため、ホスト再起動で`/run/iaas`、TAP、
eBPF map、transient unitが消えても、永続desiredとnode inventoryを照合して同じidentityから再作成
できる。inventoryはdesiredの代替ではなく安全確認用なので、desiredが欠落・破損した場合は復旧を
推測せず停止する。

同じdirectoryの`node-inventory.runtime.json`は、desired SHA-256、復旧試行回数、`applying`・
`awaiting_observation`・`converged`・`blocked` phase、typed action graph、blockerを2相で記録する。
resource操作前に`applying`をatomic公開し、プロセス停止で残った場合は次回をrecovery attemptとして扱う。
同じdesired世代で結果が変わらないAgent周期は書き換えないため、定常時に永続diskをfsyncし続けない。

本番ホストへnode agentを導入する場合:

```bash
sudo ./scripts/install-node-agent.sh ./target/release/vmswitch
sudo ./target/release/vmswitch write-desired \
  --from desired.json --out /var/lib/iaas-poc/desired.json
sudo systemctl start vmswitch-agent
sudo journalctl -u vmswitch-agent -f -o cat
```

周期、期待状態、node inventoryのパスは`/etc/iaas-poc/vmswitch-agent.env`で変更する。unitは
`CAP_BPF`・`CAP_NET_ADMIN`・`CAP_PERFMON`だけを残し、filesystemを原則read-onlyにした上で
`/sys/fs/bpf`だけを書き込み可能にする。`PrivateTmp=yes`のため、Cloud HypervisorのAPI socketは
隔離される`/tmp`・`/var/tmp`ではなく、`/run/iaas`などの共有runtime directoryへ置く。

## ハマりどころ (この PoC で実際に踏んだもの)

1. **nixpkgs の cc-wrapper は BPF ターゲットで壊れる**
   `-fzero-call-used-regs` などの hardening フラグと `--gcc-toolchain` が BPF では通らない。
   `llvmPackages_18.clang-unwrapped` を使い、`hardeningDisable = [ "all" ]` を付ける。

2. **`include_bytes!` はアライメント 1 なので aya が ELF パースに失敗する**
   `error parsing ELF data` としか出ないので原因が分かりにくい。
   `aya::include_bytes_aligned!` を使う。

3. **aya が受け付ける TC のセクション名は `classifier`**
   libbpf は `SEC("tc")` を受けるが、aya 0.13 (aya-obj 0.2.1) は `SEC("classifier")` のみ。

4. **aya 0.13 は kernel 6.6 以降で既定の TCX link を使う**
   TCX は FD-based なので、`mem::forget` してもプロセス終了時の FD close で外れる。
   現在は永続CLIの意味論を保つため `TcAttachOptions::Netlink` を明示している。
   TCXを使うならlink自体をbpffsへpinする必要がある。

5. **`map_pin_path()` だけではマップは pin されない**
   BPF map定義に `__uint(pinning, LIBBPF_PIN_BY_NAME)` を付けた上で、
   `EbpfLoader::map_pin_path()` を使う。別プロセスでは `MapData::from_pin` + `Map::HashMap(...)` で開く
   (aya 0.13 では `MapData` から直接 `HashMap::try_from` はできない)。
