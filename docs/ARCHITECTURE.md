# iaas-poc 現行アーキテクチャ

この文書は、現在のコードが実際に持つ境界、永続状態、安全性、障害復旧を説明する正本である。
将来構想と技術選定の背景は[DESIGN.md](DESIGN.md)を参照する。

## 1. 対象範囲

このPoCは、1台のLinuxホスト上でCloud Hypervisor VM、ublk volume、bridge/VXLAN、eBPF policyを
宣言状態へ収束させるnode agentを実装している。複数ホスト間のVXLAN datapathはコンテナE2Eで
検証しているが、クラスタ全体の配置判断、API、認証、課金、CAPI provider、Cephはまだ対象外である。

現在確認できている主な機能:

- Cloud Hypervisorをsystemd transient serviceとして起動・停止・再観測
- UbuntuおよびTalos Linuxをdesired ublk root volumeから起動
- rublk userspace server障害後のQUIESCED検出と自動recover
- bridge、VXLAN、remote endpoint、TAP、TC attachment、VM metadata、egress SGの宣言的調停
- MAC/IP spoofing、tenant、VNI、VTEP、未登録宛先のfail-closed drop
- node agent停止、runtime消失、VMM/ublk userspace process障害からの再収束

## 2. 実行時の層

```text
上位制御プレーン（未実装）
    │ desired.jsonをatomic更新
    ▼
vmswitch node agent（Rust / systemd）
    ├─ desiredの検証・正規化
    ├─ 現実の観測
    ├─ typed action DAGの作成
    └─ 安全な差分だけapply
         │
         ├─ systemd ── Cloud Hypervisor / rublk
         ├─ netlink ── bridge / TAP / VXLAN / TC
         └─ pinned eBPF maps ── identity / SG / overlay metadata
```

データパスは制御プロセスへper-packet問い合わせをしない。eBPF programとmapをpinし、VMMはagentの
子プロセスではなくsystemdが所有する。このためagentが停止してもVMと転送は原則として継続する。

## 3. 状態は寿命ごとに分ける

| 状態 | 代表パス | 役割 | 消失時の扱い |
|---|---|---|---|
| desired state | `/var/lib/iaas-poc/desired.json` | 上位が要求する完全な資源集合 | 推測せず停止 |
| node inventory manifest | `/var/lib/iaas-poc/node-inventory.json` | node identity、desired identity、checkpoint世代 | 不正・別nodeなら停止 |
| inventory checkpoint | inventory隣の世代ファイル | 検証済みdesiredの復旧根拠 | digest不一致なら停止 |
| runtime journal | `node-inventory.runtime.json` | desired SHA、phase、試行、action DAG、blocker | 現実を再観測して更新 |
| ownership checkpoint | `/run/iaas/*.vmswitch-owner.json` | 自動停止・削除・再利用してよい根拠 | 所有不明としてfail closed |
| machine/runtime state | systemd、`/proc`、socket、netdev、BPF map | 現在動いている実体 | 毎周期再観測 |
| durable volume data | backing fileと隣接owner metadata | guestデータとその管理所有権 | deletion policyに従う |

重要なのは、inventoryやjournalを現実の代わりにしないことである。再起動後もsystemd、`/proc`、API
socket、netdev、rublk、pinned mapを再観測し、checkpointは「操作する権限があるか」の判定に使う。

## 4. trust boundary

入力は二種類に分ける。

1. `desired.json`: 上位制御プレーンから来るデータ。schema、typed ID、重複、参照、path、CIDR、
   capacity、network/volume lifecycleをすべて検証してから使う。
2. node runtime layout: `/run/iaas`、`/sys/fs/bpf/vmswitch`、`iaas-vm-*.service`など、ホスト資源の
   所有権判定に使う信頼済み配置。`src/node_runtime.rs`へ集約し、desiredから変更できない。

任意pathやunit prefixをdesiredへ入れると、上位入力だけでホスト上の別資源を所有物として扱えるため、
この二つを統合してはいけない。将来nodeごとに変更可能にする場合も、root所有のnode configとして
起動時に一度だけ読み、desiredとは別のtrust domainに置く。

## 5. reconcileの流れ

```text
排他lock
  → desired読込・正規化・検証
  → node target / inventory identity検証
  → runtime journal開始
  → overlay / network / volumeを観測・調停
  → VMとSGをfail-closedで観測
  → 変更資源を参照するVMだけpendingへ遅延
  → VM runtime / BPF identity / TC / SGを資源単位で調停
  → typed action DAGとblockerを生成
  → blockerがなければinventory checkpoint公開
  → runtime journalをconverged / awaiting_observation / blockedへ更新
```

action DAGの主な依存関係:

```text
network bridge ─┬─> VM runtime ─┬─> BPF VM registration
                │               ├─> TC attachment
overlay runtime ┴─> remote      └─> egress policy

volume backing ─> volume runtime ─> VM runtime
```

あるVMやvolumeがunsafeでも、依存しない別VMの修復は続ける。全体を一つのトランザクションとして
扱わず、各操作を冪等にして次周期の再観測で収束させる。

## 6. crash recovery

- node agent crash: systemdが再起動し、現実とdesiredを再比較する。
- Cloud Hypervisor crash: systemd状態とAPI socket不整合として観測する。
- rublk crash: ublk deviceがQUIESCEDになり、同じbacking fileで`rublk recover`する。
- `/run`やBPF pin消失: 永続desired/inventoryからruntime資源を再作成する。
- 途中apply: journalが`applying`なら次回のrecovery attemptとして扱う。ただし操作完了の判断は
  journalだけでは行わず、必ず実資源を再観測する。
- desired破損・node identity不一致・所有権不明: 自動推測せずblockerを返す。

本物のホスト電源断では、guest filesystem、backing store、systemd起動順序まで関係する。現在は
runtime消失の模擬とTalos再起動復旧まで検証済みであり、実ホストrebootを自動判定する試験は残っている。

## 7. コード境界

| module | 責務 |
|---|---|
| `desired_state` | 入力の正規化、schema・ID・参照・起動前提検証 |
| `reconciler` | 資源report統合、依存遅延、action DAG、inventory/journal連携 |
| `inventory` / `runtime_journal` | 永続checkpointと調停進捗 |
| `node_runtime` | 信頼済みruntime layout |
| `vm_ownership` | VM owner schema、atomic公開、検証、削除 |
| `network` / `overlay` / `remote_endpoint` | network資源の観測・調停 |
| `volume` | ublk backing、runtime、所有権、lifecycle |
| `dataplane_*` | pinned map ABI、BPF object identity、node-wide設定 |
| `lib.rs` | VM/BPFの低レベル観測・操作と公開command |

`lib.rs`は当初の3,300行超から約2,100行まで分割した。次の抽出候補はVM runtime操作と低レベルBPF
map APIである。`volume.rs`も1,400行超あるため、backend、ownership、provision、runtime recoveryへの
分割余地がある。

## 8. テスト階層

変更リスクに応じて下から順に実行する。

| tier | 内容 | command |
|---|---|---|
| 0 | format、84 unit tests、Clippy、release build | `nix develop -c sh -c 'cargo fmt --check && cargo test && cargo clippy --all-targets --all-features -- -D warnings && cargo build --release'` |
| 1 | 実eBPF + netns / 3 container VXLAN | `sudo ./test/netns-test.sh`、`./test/vxlan-e2e-test.sh` |
| 2 | systemd + 2 Ubuntu VM + agent lifecycle | `./test/cloud-hypervisor-tap-container-test.sh` |
| 3 | host kernel ublk + Ubuntu/Talos +障害復旧 | `sudo ... ./test/ublk-*-test.sh` |
| 4 | 実ホスト再起動、複数物理host、永続backend | 未自動化 |

Tier 0はすべてのPRで必須。network/BPF変更はTier 1、VM/reconcile/systemd変更はTier 2、ublkやguest
boot変更は対応するTier 3を必須とする。長時間試験はimage templateをcacheしてもguest boot待ちが
支配的なので、unit testの代替にはしない。

## 9. 次に行う大規模変更

優先度順:

1. **実ホストreboot試験**: reboot前にtest manifestを永続化し、boot後のagent起動、ublk、Talos API、
   STATE/EPHEMERAL継続を別プロセスで判定する。
2. **VM runtime / BPF API分割**: `lib.rs`からsystemd/VMM操作とmap操作を分離し、reconcilerがtraitまたは
   明示的interfaceだけに依存する形へする。
3. **volume backend分割**: 現在のrublk固有実装をbackend interfaceの後ろへ置き、local file、将来の
   Ceph RBD、remote block backendで同じlifecycleを使えるようにする。
4. **root所有node config**: compile-timeのruntime layoutを必要な範囲だけ起動時設定へし、形式検証後に
   immutable contextとして各moduleへ注入する。desiredからは設定できないままにする。
5. **上位API/CAPI provider**: node agentが安定してから、配置、generation配布、status集約、認証を実装する。
6. **物理hostの安全性**: mTLS、artifact署名、BMC fencing、Ceph client blocklist、監査logを追加する。

現段階でTemporalやKubernetes controllerをnode内reconcileへ持ち込む必要はない。node agentは短い周期の
レベルトリガ処理であり、長時間workflowより冪等な観測と所有権証明が重要である。workflow engineが必要に
なるのは、複数hostにまたがる配置・image転送・fencing・段階的rolloutを上位制御プレーンで扱う時点である。

