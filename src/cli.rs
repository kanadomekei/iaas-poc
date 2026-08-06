// SPDX-License-Identifier: Apache-2.0

use clap::{Parser, Subcommand};
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "vmswitch", about = "eBPF datapath for a thin IaaS (PoC)")]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) cmd: Cmd,
}

#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// BPF をロードして TAP / vxlan デバイスにアタッチする
    Attach {
        /// VM 側デバイス (TAP または veth)。複数指定可
        #[arg(long = "dev")]
        devs: Vec<String>,
        /// collect_md モードの vxlan デバイス (省略可)
        #[arg(long)]
        vxlan: Option<String>,
        /// アップリンク NIC (省略可)
        #[arg(long)]
        uplink: Option<String>,
        /// アタッチ後に常駐する (Ctrl-C で detach)
        #[arg(long)]
        daemon: bool,
    },
    /// VM を登録する
    AddVm {
        #[arg(long)]
        dev: String,
        #[arg(long)]
        vm_id: u32,
        #[arg(long)]
        tenant: u32,
        #[arg(long)]
        ip: Ipv4Addr,
        #[arg(long)]
        mac: String,
    },
    /// 別ホスト上の VM と VTEP を登録する
    AddRemoteVm {
        #[arg(long)]
        tenant: u32,
        #[arg(long)]
        ip: Ipv4Addr,
        /// この VM が乗っているホストの underlay IP
        #[arg(long)]
        vtep: Ipv4Addr,
    },
    /// セキュリティグループ (egress 許可 CIDR) を追加する
    Allow {
        #[arg(long)]
        vm_id: u32,
        /// 例: 0.0.0.0/0, 8.8.8.8/32
        #[arg(long)]
        cidr: String,
    },
    /// 統計を表示する
    Stats,
    /// systemd・Cloud Hypervisor API・TAP・eBPF mapから実際のVM状態を復元する
    Observe {
        /// JSON形式で出力する
        #[arg(long)]
        json: bool,
        /// 不整合が1つでもあれば終了コードを非0にする
        #[arg(long)]
        strict: bool,
    },
    /// JSONの期待状態と現実を比較し、安全なeBPF登録差分を収束させる
    Reconcile {
        /// このノード上の完全な期待VM一覧を記述したJSON
        #[arg(long)]
        desired: PathBuf,
        /// 修復を適用する（省略時はdry-run）
        #[arg(long)]
        apply: bool,
        /// JSON形式で結果を出力する
        #[arg(long)]
        json: bool,
        /// apply前に更新する永続ノードインベントリ（省略時は無効）
        #[arg(long)]
        inventory: Option<PathBuf>,
    },
    /// 期待状態を検証し、同一directory内のrenameでatomicに更新する
    WriteDesired {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// observe/reconcileを一定間隔で繰り返すノードエージェント
    Agent {
        #[arg(long)]
        desired: PathBuf,
        /// 再起動をまたいで期待状態とノードidentityを保持するチェックポイント
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long, default_value_t = 5000)]
        interval_ms: u64,
        /// テスト・診断用。省略時は無期限に実行する
        #[arg(long)]
        iterations: Option<u64>,
        /// 1周期を1行のJSONとして出力する
        #[arg(long)]
        json: bool,
    },
    /// (デバッグ) 埋め込まれた BPF オブジェクトを書き出す
    DumpObj {
        #[arg(long, default_value = "/tmp/embedded.bpf.o")]
        out: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_vm_registration() {
        let cli = Cli::try_parse_from([
            "vmswitch",
            "add-vm",
            "--dev",
            "tap0",
            "--vm-id",
            "1",
            "--tenant",
            "7",
            "--ip",
            "10.0.0.11",
            "--mac",
            "52:54:00:00:00:11",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::AddVm { .. }));
    }

    #[test]
    fn parses_remote_vm_overlay_metadata() {
        let cli = Cli::try_parse_from([
            "vmswitch",
            "add-remote-vm",
            "--tenant",
            "7",
            "--ip",
            "10.0.0.99",
            "--vtep",
            "192.168.1.20",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::AddRemoteVm {
                tenant: 7,
                ip,
                vtep
            } if ip == Ipv4Addr::new(10, 0, 0, 99)
                && vtep == Ipv4Addr::new(192, 168, 1, 20)
        ));
    }

    #[test]
    fn parses_overlay_only_attach() {
        let cli = Cli::try_parse_from(["vmswitch", "attach", "--vxlan", "vxlan0"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Attach {
                devs,
                vxlan: Some(device),
                ..
            } if devs.is_empty() && device == "vxlan0"
        ));
    }

    #[test]
    fn parses_strict_json_observe() {
        let cli = Cli::try_parse_from(["vmswitch", "observe", "--json", "--strict"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Observe {
                json: true,
                strict: true
            }
        ));
    }

    #[test]
    fn parses_agent_with_persistent_inventory() {
        let cli = Cli::try_parse_from([
            "vmswitch",
            "agent",
            "--desired",
            "/var/lib/iaas-poc/desired.json",
            "--inventory",
            "/var/lib/iaas-poc/node-inventory.json",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Agent {
                desired,
                inventory: Some(inventory),
                ..
            } if desired.as_path() == std::path::Path::new("/var/lib/iaas-poc/desired.json")
                && inventory.as_path()
                    == std::path::Path::new("/var/lib/iaas-poc/node-inventory.json")
        ));
    }
}
