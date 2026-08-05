// SPDX-License-Identifier: Apache-2.0
//
// vmswitch: eBPF データパスのローダ / 制御プレーン (PoC)
//
//   vmswitch attach  --dev tap0 [--vxlan vxlan0] --daemon
//   vmswitch add-vm  --dev tap0 --vm-id 1 --tenant 7 --ip 10.0.0.5 --mac 52:54:00:00:00:05
//   vmswitch add-remote-vm --tenant 7 --ip 10.0.0.9 --vtep 192.0.2.20
//   vmswitch allow   --vm-id 1 --cidr 0.0.0.0/0
//   vmswitch stats
//
// マップは /sys/fs/bpf/vmswitch に pin するので、attach したプロセスとは
// 別のプロセスからポリシーを更新できる (= 制御プレーンとデータプレーンの分離)。

use std::net::Ipv4Addr;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{HashMap as BpfHashMap, LpmTrie, Map, MapData, PerCpuArray};
use aya::programs::tc::{NlOptions, TcAttachOptions};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{EbpfLoader, Pod};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

const PIN_PATH: &str = "/sys/fs/bpf/vmswitch";
// NOTE: include_bytes! はアライメント 1 の static を作るため、object クレートの
// ELF パースが "error parsing ELF data" で失敗する。aya の aligned 版を使うこと。
const BPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/vmswitch.bpf.o"));

// BPF 側の struct vm_meta と 1 バイトも違わないレイアウトにする
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct VmMeta {
    vm_id: u32,
    tenant_id: u32,
    ipv4: u32, // network byte order
    mac: [u8; 6],
    pad: [u8; 2],
    flags: u32,
}
unsafe impl Pod for VmMeta {}
const _: () = assert!(std::mem::size_of::<VmMeta>() == 24);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct RemoteMeta {
    tenant_id: u32,
    vtep_ipv4: u32, // network byte order
}
unsafe impl Pod for RemoteMeta {}
const _: () = assert!(std::mem::size_of::<RemoteMeta>() == 8);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SgKeyBody {
    vm_id: u32,
    addr: u32,
}
unsafe impl Pod for SgKeyBody {}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SgRule {
    prefix_len: u32,
    addr: Ipv4Addr,
}

impl SgRule {
    fn cidr(self) -> String {
        format!("{}/{}", self.addr, self.prefix_len)
    }

    fn key(self, vm_id: u32) -> LpmKey<SgKeyBody> {
        LpmKey::new(
            32 + self.prefix_len,
            SgKeyBody {
                vm_id,
                addr: u32::from_ne_bytes(self.addr.octets()),
            },
        )
    }
}

type ObservedSgPolicies = std::collections::BTreeMap<u32, std::collections::BTreeSet<SgRule>>;

const STAT_NAMES: &[&str] = &[
    "rx_from_vm",
    "drop_spoof_mac",
    "drop_spoof_ip",
    "drop_tenant",
    "drop_sg",
    "drop_no_meta",
    "local_redirect",
    "encap_redirect",
    "rx_overlay",
    "drop_vni_mismatch",
    "drop_vtep_mismatch",
    "decap_redirect",
    "pass_uplink",
];

#[derive(Parser)]
#[command(name = "vmswitch", about = "eBPF datapath for a thin IaaS (PoC)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// BPF をロードして TAP / vxlan デバイスにアタッチする
    Attach {
        /// VM 側デバイス (TAP または veth)。複数指定可
        #[arg(long = "dev", required = true)]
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

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Attach {
            devs,
            vxlan,
            uplink,
            daemon,
        } => cmd_attach(devs, vxlan, uplink, daemon),
        Cmd::AddVm {
            dev,
            vm_id,
            tenant,
            ip,
            mac,
        } => cmd_add_vm(&dev, vm_id, tenant, ip, &mac),
        Cmd::AddRemoteVm { tenant, ip, vtep } => cmd_add_remote_vm(tenant, ip, vtep),
        Cmd::Allow { vm_id, cidr } => cmd_allow(vm_id, &cidr),
        Cmd::Stats => cmd_stats(),
        Cmd::Observe { json, strict } => cmd_observe(json, strict),
        Cmd::Reconcile {
            desired,
            apply,
            json,
        } => cmd_reconcile(&desired, apply, json),
        Cmd::WriteDesired { from, out } => cmd_write_desired(&from, &out),
        Cmd::Agent {
            desired,
            interval_ms,
            iterations,
            json,
        } => cmd_agent(&desired, interval_ms, iterations, json),
        Cmd::DumpObj { out } => {
            std::fs::write(&out, BPF_OBJ)?;
            println!("wrote {} bytes to {out}", BPF_OBJ.len());
            Ok(())
        }
    }
}

#[derive(Debug, PartialEq, Serialize)]
struct ObservedBpfVm {
    vm_id: u32,
    tenant_id: u32,
    ipv4: Ipv4Addr,
    mac: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredState {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    volumes: Vec<DesiredVolume>,
    vms: Vec<DesiredVm>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredVolume {
    volume_id: String,
    device_id: u32,
    rublk: PathBuf,
    backing_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_template: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    logical_block_size: Option<u32>,
    #[serde(default)]
    buffered_io: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredVm {
    vm_id: String,
    dataplane_vm_id: u32,
    tenant_id: u32,
    ipv4: Ipv4Addr,
    mac: String,
    tap: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    egress_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launch: Option<DesiredLaunch>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredLaunch {
    cloud_hypervisor: PathBuf,
    firmware: PathBuf,
    disks: Vec<DesiredDisk>,
    bridge: String,
    cpus: u16,
    memory_mib: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredDisk {
    path: PathBuf,
    #[serde(default)]
    readonly: bool,
}

#[derive(Debug, Serialize)]
struct ReconcileChange {
    vm_id: String,
    resource: &'static str,
    tap: String,
    reason: String,
    applied: bool,
}

#[derive(Debug, Serialize)]
struct ReconcileReport {
    apply: bool,
    converged: bool,
    changes: Vec<ReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    volume_changes: Vec<VolumeReconcileChange>,
    blockers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VolumeReconcileChange {
    volume_id: String,
    resource: &'static str,
    device: String,
    reason: String,
    applied: bool,
}

#[derive(Debug, Serialize)]
struct AgentTick {
    iteration: u64,
    converged: bool,
    report: Option<ReconcileReport>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ObservedTap {
    name: String,
    exists: bool,
    ifindex: Option<u32>,
    operstate: Option<String>,
    bpf_vm: Option<ObservedBpfVm>,
    tc_from_vm_attached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tc_observation_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ObservedVm {
    vm_id: String,
    unit: String,
    active_state: String,
    sub_state: String,
    main_pid: u32,
    api_socket: Option<String>,
    api_responding: bool,
    taps: Vec<ObservedTap>,
    issues: Vec<String>,
}

impl ObservedVm {
    fn healthy(&self) -> bool {
        self.issues.is_empty()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ObservedVolumeState {
    Missing,
    Live,
    Quiesced,
    Unknown,
}

#[derive(Debug, Serialize)]
struct ObservedVolume {
    volume_id: String,
    unit: String,
    device_id: u32,
    device: String,
    device_exists: bool,
    active_state: String,
    sub_state: String,
    main_pid: u32,
    state: ObservedVolumeState,
    backing_file_exists: bool,
    backing_file_regular: bool,
}

fn command_stdout(mut command: Command, description: &str) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("failed to run {description}"))?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).with_context(|| format!("{description} returned non-UTF-8"))
}

fn systemd_vm_units(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|unit| unit.starts_with("iaas-vm-") && unit.ends_with(".service"))
        .map(str::to_owned)
        .collect()
}

fn systemd_properties(output: &str) -> std::collections::HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn option_values(args: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            if let Some(value) = iter.next() {
                values.push(value.clone());
            }
        } else if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
            values.push(value.to_owned());
        }
    }
    values
}

fn cloud_hypervisor_runtime(args: &[String]) -> (Option<String>, Vec<String>) {
    let api_socket = option_values(args, "--api-socket").into_iter().next();
    let taps = option_values(args, "--net")
        .into_iter()
        .filter_map(|net| {
            net.split(',')
                .find_map(|field| field.strip_prefix("tap="))
                .filter(|tap| !tap.is_empty())
                .map(str::to_owned)
        })
        .collect();
    (api_socket, taps)
}

fn process_args(pid: u32) -> Result<Vec<String>> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline"))
        .with_context(|| format!("read command line for pid {pid}"))?;
    Ok(bytes
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect())
}

fn ping_cloud_hypervisor(socket_path: &str) -> bool {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let Ok(mut stream) = UnixStream::connect(socket_path) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .is_err()
    {
        return false;
    }
    if stream
        .write_all(b"GET /api/v1/vmm.ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }

    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status).is_ok()
        && (status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200"))
}

fn observed_bpf_vm(meta: VmMeta) -> ObservedBpfVm {
    ObservedBpfVm {
        vm_id: meta.vm_id,
        tenant_id: meta.tenant_id,
        ipv4: Ipv4Addr::from(meta.ipv4.to_ne_bytes()),
        mac: meta
            .mac
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

fn parse_tc_from_vm_attached(output: &str) -> Result<bool> {
    let filters: serde_json::Value =
        serde_json::from_str(output).context("parse tc filter JSON")?;
    let filters = filters
        .as_array()
        .ok_or_else(|| anyhow!("tc filter JSON must be an array"))?;
    Ok(filters.iter().any(|filter| {
        filter
            .pointer("/options/bpf_name")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| name == "from_vm")
            || filter
                .pointer("/options/prog/name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|name| name == "from_vm")
    }))
}

fn tc_from_vm_attached(dev: &str) -> Result<bool> {
    let mut command = Command::new("tc");
    command.args(["-j", "filter", "show", "dev", dev, "ingress"]);
    parse_tc_from_vm_attached(&command_stdout(
        command,
        &format!("observe TC ingress on {dev}"),
    )?)
}

fn observe_tap(
    name: String,
    vm_by_ifindex: Option<&BpfHashMap<MapData, u32, VmMeta>>,
) -> ObservedTap {
    let base = PathBuf::from("/sys/class/net").join(&name);
    let exists = base.exists();
    let ifindex = std::fs::read_to_string(base.join("ifindex"))
        .ok()
        .and_then(|value| value.trim().parse().ok());
    let bpf_vm = ifindex.and_then(|index| {
        vm_by_ifindex
            .and_then(|map| map.get(&index, 0).ok())
            .map(observed_bpf_vm)
    });
    let (tc_from_vm_attached, tc_observation_error) = if exists {
        match tc_from_vm_attached(&name) {
            Ok(attached) => (Some(attached), None),
            Err(error) => (None, Some(format!("{error:#}"))),
        }
    } else {
        (None, None)
    };
    ObservedTap {
        exists,
        ifindex,
        operstate: std::fs::read_to_string(base.join("operstate"))
            .ok()
            .map(|value| value.trim().to_owned()),
        bpf_vm,
        tc_from_vm_attached,
        tc_observation_error,
        name,
    }
}

fn observe_vms() -> Result<Vec<ObservedVm>> {
    let mut list = Command::new("systemctl");
    list.args([
        "list-units",
        "--all",
        "--type=service",
        "--no-legend",
        "--plain",
        "--no-pager",
        "iaas-vm-*.service",
    ]);
    let units = systemd_vm_units(&command_stdout(list, "systemctl list-units")?);
    let mut observed = Vec::with_capacity(units.len());
    let vm_by_ifindex: Option<BpfHashMap<MapData, u32, VmMeta>> = open_pinned("vm_by_ifindex").ok();

    for unit in units {
        let vm_id = unit
            .strip_prefix("iaas-vm-")
            .and_then(|value| value.strip_suffix(".service"))
            .unwrap_or(&unit)
            .to_owned();
        let mut show = Command::new("systemctl");
        show.args([
            "show",
            &unit,
            "--no-pager",
            "--property=ActiveState",
            "--property=SubState",
            "--property=MainPID",
        ]);
        let properties = match command_stdout(show, &format!("systemctl show {unit}")) {
            Ok(output) => systemd_properties(&output),
            Err(error) => {
                log::warn!("unit disappeared while observing: {unit}: {error:#}");
                continue;
            }
        };
        let active_state = properties.get("ActiveState").cloned().unwrap_or_default();
        let sub_state = properties.get("SubState").cloned().unwrap_or_default();
        let main_pid = properties
            .get("MainPID")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let args = if main_pid > 0 {
            process_args(main_pid).unwrap_or_default()
        } else {
            Vec::new()
        };
        let (api_socket, tap_names) = cloud_hypervisor_runtime(&args);
        let api_responding = api_socket.as_deref().is_some_and(ping_cloud_hypervisor);
        let taps: Vec<_> = tap_names
            .into_iter()
            .map(|tap| observe_tap(tap, vm_by_ifindex.as_ref()))
            .collect();

        let mut issues = Vec::new();
        if active_state != "active" || sub_state != "running" {
            issues.push(format!("unit state is {active_state}/{sub_state}"));
        }
        if main_pid == 0 {
            issues.push("unit has no main process".to_owned());
        }
        if api_socket.is_none() {
            issues.push("--api-socket is missing from the VMM command line".to_owned());
        } else if !api_responding {
            issues.push("Cloud Hypervisor API did not answer vmm.ping".to_owned());
        }
        if taps.is_empty() {
            issues.push("no TAP was found in --net arguments".to_owned());
        }
        for tap in &taps {
            if !tap.exists {
                issues.push(format!("TAP {} does not exist", tap.name));
            } else {
                if tap.bpf_vm.is_none() {
                    issues.push(format!(
                        "TAP {} is not registered in vm_by_ifindex",
                        tap.name
                    ));
                }
                if let Some(error) = &tap.tc_observation_error {
                    issues.push(format!(
                        "could not observe from_vm on TAP {}: {error}",
                        tap.name
                    ));
                } else if tap.tc_from_vm_attached == Some(false) {
                    issues.push(format!(
                        "TAP {} has no from_vm program on TC ingress",
                        tap.name
                    ));
                }
            }
        }

        observed.push(ObservedVm {
            vm_id,
            unit,
            active_state,
            sub_state,
            main_pid,
            api_socket,
            api_responding,
            taps,
            issues,
        });
    }

    Ok(observed)
}

fn parse_rublk_state(output: &str) -> ObservedVolumeState {
    if output.lines().any(|line| line.contains("state LIVE")) {
        ObservedVolumeState::Live
    } else if output.lines().any(|line| line.contains("state QUIESCED")) {
        ObservedVolumeState::Quiesced
    } else {
        ObservedVolumeState::Unknown
    }
}

fn observe_volume(expected: &DesiredVolume) -> ObservedVolume {
    let unit = format!("iaas-ublk-{}.service", expected.volume_id);
    let device = format!("/dev/ublkb{}", expected.device_id);
    let device_exists = std::fs::metadata(&device)
        .ok()
        .is_some_and(|metadata| metadata.file_type().is_block_device());
    let backing_metadata = std::fs::metadata(&expected.backing_file).ok();
    let backing_file_exists = backing_metadata.is_some();
    let backing_file_regular = backing_metadata.is_some_and(|metadata| metadata.is_file());

    let mut show = Command::new("systemctl");
    show.args([
        "show",
        &unit,
        "--no-pager",
        "--property=ActiveState",
        "--property=SubState",
        "--property=MainPID",
    ]);
    let properties = show
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|output| systemd_properties(&output))
        .unwrap_or_default();
    let active_state = properties
        .get("ActiveState")
        .cloned()
        .unwrap_or_else(|| "inactive".to_owned());
    let sub_state = properties
        .get("SubState")
        .cloned()
        .unwrap_or_else(|| "dead".to_owned());
    let main_pid = properties
        .get("MainPID")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);

    let state = if !device_exists {
        ObservedVolumeState::Missing
    } else {
        let mut list = Command::new(&expected.rublk);
        list.args(["list", "--number", &expected.device_id.to_string()]);
        list.output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map_or(ObservedVolumeState::Unknown, |output| {
                parse_rublk_state(&output)
            })
    };

    ObservedVolume {
        volume_id: expected.volume_id.clone(),
        unit,
        device_id: expected.device_id,
        device,
        device_exists,
        active_state,
        sub_state,
        main_pid,
        state,
        backing_file_exists,
        backing_file_regular,
    }
}

fn observe_volumes(expected: &[DesiredVolume]) -> Vec<ObservedVolume> {
    expected.iter().map(observe_volume).collect()
}

fn cmd_observe(json: bool, strict: bool) -> Result<()> {
    let observed = observe_vms()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&observed)?);
    } else if observed.is_empty() {
        println!("no IaaS VMs observed");
    } else {
        println!(
            "{:<16} {:<12} {:>7} {:<24} TAP",
            "vm_id", "state", "pid", "api",
        );
        for vm in &observed {
            let state = format!("{}/{}", vm.active_state, vm.sub_state);
            let api = if vm.api_responding {
                "responding"
            } else {
                "unavailable"
            };
            let taps = vm
                .taps
                .iter()
                .map(|tap| tap.name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            println!(
                "{:<16} {:<12} {:>7} {:<24} {}",
                vm.vm_id, state, vm.main_pid, api, taps
            );
            for issue in &vm.issues {
                println!("  ! {issue}");
            }
        }
    }

    if strict && observed.iter().any(|vm| !vm.healthy()) {
        return Err(anyhow!("one or more observed VMs are inconsistent"));
    }
    Ok(())
}

fn valid_vm_id(vm_id: &str) -> bool {
    let mut chars = vm_id.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn valid_tap_name(tap: &str) -> bool {
    !tap.is_empty()
        && tap.len() <= 15
        && tap
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn validate_desired_state(desired: &DesiredState) -> Result<()> {
    let mut volume_ids = std::collections::HashSet::new();
    let mut volume_device_ids = std::collections::HashSet::new();
    for volume in &desired.volumes {
        if !valid_vm_id(&volume.volume_id) {
            return Err(anyhow!("invalid desired volume_id: {}", volume.volume_id));
        }
        if !volume_ids.insert(&volume.volume_id) {
            return Err(anyhow!("duplicate desired volume_id: {}", volume.volume_id));
        }
        if !volume_device_ids.insert(volume.device_id) {
            return Err(anyhow!(
                "duplicate desired ublk device_id: {}",
                volume.device_id
            ));
        }
        if !volume.rublk.is_absolute() {
            return Err(anyhow!(
                "rublk must be an absolute path for volume {}",
                volume.volume_id
            ));
        }
        if !volume.backing_file.is_absolute() {
            return Err(anyhow!(
                "backing_file must be an absolute path for volume {}",
                volume.volume_id
            ));
        }
        if let Some(source_template) = &volume.source_template {
            if !source_template.is_absolute() {
                return Err(anyhow!(
                    "source_template must be an absolute path for volume {}",
                    volume.volume_id
                ));
            }
            if source_template == &volume.backing_file {
                return Err(anyhow!(
                    "source_template and backing_file must differ for volume {}",
                    volume.volume_id
                ));
            }
        }
        if volume
            .logical_block_size
            .is_some_and(|size| !matches!(size, 512 | 1024 | 2048 | 4096))
        {
            return Err(anyhow!(
                "logical_block_size must be 512, 1024, 2048, or 4096 for volume {}",
                volume.volume_id
            ));
        }
    }

    let mut vm_ids = std::collections::HashSet::new();
    let mut dataplane_ids = std::collections::HashSet::new();
    let mut taps = std::collections::HashSet::new();
    let mut ipv4s = std::collections::HashSet::new();
    let mut macs = std::collections::HashSet::new();
    for vm in &desired.vms {
        if !valid_vm_id(&vm.vm_id) {
            return Err(anyhow!("invalid desired vm_id: {}", vm.vm_id));
        }
        if !valid_tap_name(&vm.tap) {
            return Err(anyhow!("invalid desired TAP name: {}", vm.tap));
        }
        let mac = parse_mac(&vm.mac).with_context(|| format!("invalid MAC for {}", vm.vm_id))?;
        if !vm_ids.insert(&vm.vm_id) {
            return Err(anyhow!("duplicate desired vm_id: {}", vm.vm_id));
        }
        if !dataplane_ids.insert(vm.dataplane_vm_id) {
            return Err(anyhow!(
                "duplicate desired dataplane_vm_id: {}",
                vm.dataplane_vm_id
            ));
        }
        if !taps.insert(&vm.tap) {
            return Err(anyhow!("duplicate desired TAP: {}", vm.tap));
        }
        if !ipv4s.insert(vm.ipv4) {
            return Err(anyhow!("duplicate desired IPv4: {}", vm.ipv4));
        }
        if !macs.insert(mac) {
            return Err(anyhow!("duplicate desired MAC: {}", vm.mac));
        }
        for cidr in &vm.egress_allow {
            parse_sg_key(vm.dataplane_vm_id, cidr)
                .with_context(|| format!("invalid egress_allow for {}", vm.vm_id))?;
        }
        if let Some(launch) = &vm.launch {
            if !valid_tap_name(&launch.bridge) {
                return Err(anyhow!(
                    "invalid launch bridge for {}: {}",
                    vm.vm_id,
                    launch.bridge
                ));
            }
            if launch.cpus == 0 {
                return Err(anyhow!(
                    "launch cpus must be greater than zero for {}",
                    vm.vm_id
                ));
            }
            if launch.memory_mib < 128 {
                return Err(anyhow!(
                    "launch memory_mib must be at least 128 for {}",
                    vm.vm_id
                ));
            }
            if !launch.cloud_hypervisor.is_absolute() {
                return Err(anyhow!(
                    "cloud_hypervisor must be an absolute path for {}",
                    vm.vm_id
                ));
            }
            validate_launch_path(&vm.vm_id, "firmware", &launch.firmware)?;
            if launch.disks.is_empty() {
                return Err(anyhow!("launch disks must not be empty for {}", vm.vm_id));
            }
            for disk in &launch.disks {
                validate_launch_path(&vm.vm_id, "disk", &disk.path)?;
            }
        }
    }
    Ok(())
}

fn validate_launch_path(vm_id: &str, kind: &str, path: &std::path::Path) -> Result<()> {
    if !path.is_absolute() || path.to_string_lossy().contains(',') {
        return Err(anyhow!(
            "launch {kind} must be an absolute path without commas for {vm_id}: {}",
            path.display()
        ));
    }
    Ok(())
}

fn validate_launch_prerequisites(vm: &DesiredVm) -> Result<()> {
    validate_launch_prerequisites_allowing(vm, &std::collections::HashSet::new())
}

fn validate_launch_prerequisites_allowing(
    vm: &DesiredVm,
    allowed_missing_disks: &std::collections::HashSet<PathBuf>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let Some(launch) = &vm.launch else {
        return Ok(());
    };
    if !PathBuf::from("/sys/class/net")
        .join(&launch.bridge)
        .exists()
    {
        return Err(anyhow!(
            "launch bridge for {} does not exist: {}",
            vm.vm_id,
            launch.bridge
        ));
    }
    let vmm = std::fs::metadata(&launch.cloud_hypervisor).with_context(|| {
        format!(
            "stat Cloud Hypervisor for {}: {}",
            vm.vm_id,
            launch.cloud_hypervisor.display()
        )
    })?;
    if !vmm.is_file() || vmm.permissions().mode() & 0o111 == 0 {
        return Err(anyhow!(
            "cloud_hypervisor is not an executable file for {}: {}",
            vm.vm_id,
            launch.cloud_hypervisor.display()
        ));
    }
    let firmware = std::fs::metadata(&launch.firmware).with_context(|| {
        format!(
            "stat launch firmware for {}: {}",
            vm.vm_id,
            launch.firmware.display()
        )
    })?;
    if !firmware.is_file() {
        return Err(anyhow!(
            "launch firmware is not a regular file for {}: {}",
            vm.vm_id,
            launch.firmware.display()
        ));
    }
    for disk in &launch.disks {
        let metadata = match std::fs::metadata(&disk.path) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && allowed_missing_disks.contains(&disk.path) =>
            {
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("stat launch disk for {}: {}", vm.vm_id, disk.path.display())
                });
            }
        };
        if !metadata.is_file() && !metadata.file_type().is_block_device() {
            return Err(anyhow!(
                "launch disk is not a regular file or block device for {}: {}",
                vm.vm_id,
                disk.path.display()
            ));
        }
    }
    Ok(())
}

fn validate_all_launch_prerequisites(desired: &DesiredState) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for volume in &desired.volumes {
        let rublk = std::fs::metadata(&volume.rublk).with_context(|| {
            format!(
                "stat rublk for volume {}: {}",
                volume.volume_id,
                volume.rublk.display()
            )
        })?;
        if !rublk.is_file() || rublk.permissions().mode() & 0o111 == 0 {
            return Err(anyhow!(
                "rublk is not executable for volume {}: {}",
                volume.volume_id,
                volume.rublk.display()
            ));
        }
        match std::fs::metadata(&volume.backing_file) {
            Ok(backing) if backing.is_file() => {}
            Ok(_) => {
                return Err(anyhow!(
                    "backing_file is not a regular file for volume {}: {}",
                    volume.volume_id,
                    volume.backing_file.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let source = volume.source_template.as_ref().ok_or_else(|| {
                    anyhow!(
                        "backing_file is missing and source_template is not configured for volume {}: {}",
                        volume.volume_id,
                        volume.backing_file.display()
                    )
                })?;
                let source_metadata = std::fs::metadata(source).with_context(|| {
                    format!(
                        "stat source_template for volume {}: {}",
                        volume.volume_id,
                        source.display()
                    )
                })?;
                if !source_metadata.is_file() {
                    return Err(anyhow!(
                        "source_template is not a regular file for volume {}: {}",
                        volume.volume_id,
                        source.display()
                    ));
                }
                let parent = volume.backing_file.parent().ok_or_else(|| {
                    anyhow!(
                        "backing_file has no parent directory for volume {}: {}",
                        volume.volume_id,
                        volume.backing_file.display()
                    )
                })?;
                if !std::fs::metadata(parent)
                    .with_context(|| format!("stat volume directory {}", parent.display()))?
                    .is_dir()
                {
                    return Err(anyhow!(
                        "backing_file parent is not a directory for volume {}: {}",
                        volume.volume_id,
                        parent.display()
                    ));
                }
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "stat backing_file for volume {}: {}",
                        volume.volume_id,
                        volume.backing_file.display()
                    )
                });
            }
        }
    }
    let allowed_missing_disks = desired
        .volumes
        .iter()
        .map(|volume| PathBuf::from(format!("/dev/ublkb{}", volume.device_id)))
        .collect();
    for vm in &desired.vms {
        validate_launch_prerequisites_allowing(vm, &allowed_missing_disks)?;
    }
    Ok(())
}

fn run_checked(mut command: Command, description: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to run {description}"))?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn attach_from_vm(dev: &str) -> Result<()> {
    // cmd_attachはlegacy TC filterを永続化するためEbpfをforgetする。常駐agent内で
    // 直接呼ぶとFDを修復ごとに保持するので、短命な子プロセスへ分離する。
    let executable = std::env::current_exe().context("resolve vmswitch executable")?;
    let mut command = Command::new(executable);
    command.args(["attach", "--dev", dev]);
    run_checked(command, &format!("attach eBPF to {dev}"))
}

fn ensure_from_vm_attached(dev: &str) -> Result<()> {
    if tc_from_vm_attached(dev)? {
        return Ok(());
    }
    attach_from_vm(dev)
}

fn delete_tap(tap: &str) -> Result<()> {
    let mut command = Command::new("ip");
    command.args(["link", "del", tap]);
    run_checked(command, &format!("delete TAP {tap}"))
}

fn unregister_vm(ifindex: u32, ip: Ipv4Addr) -> Result<()> {
    let ip_be = u32::from_ne_bytes(ip.octets());
    let mut vm_by_ifindex: BpfHashMap<_, u32, VmMeta> = open_pinned("vm_by_ifindex")?;
    let mut ifindex_by_ip: BpfHashMap<_, u32, u32> = open_pinned("ifindex_by_ip")?;
    if vm_by_ifindex.get(&ifindex, 0).is_ok() {
        vm_by_ifindex.remove(&ifindex)?;
    }
    if ifindex_by_ip.get(&ip_be, 0).ok() == Some(ifindex) {
        ifindex_by_ip.remove(&ip_be)?;
    }
    Ok(())
}

fn remove_vm_sg(vm_id: u32, cidrs: &[String]) -> Result<()> {
    let map = Map::LpmTrie(pinned_map_data("sg_allow")?);
    let mut trie: LpmTrie<MapData, SgKeyBody, u8> = LpmTrie::try_from(map)?;
    for cidr in cidrs {
        let key = parse_sg_rule(cidr)?.key(vm_id);
        let _ = trie.remove(&key);
    }
    Ok(())
}

fn observe_sg_policies() -> Result<ObservedSgPolicies> {
    let map = Map::LpmTrie(pinned_map_data("sg_allow")?);
    let trie: LpmTrie<MapData, SgKeyBody, u8> = LpmTrie::try_from(map)?;
    let mut policies = ObservedSgPolicies::new();
    for key in trie.keys() {
        let key = key.context("iterate sg_allow keys")?;
        let total_prefix_len = key.prefix_len();
        if !(32..=64).contains(&total_prefix_len) {
            return Err(anyhow!(
                "invalid sg_allow prefix length {total_prefix_len}; expected 32..=64"
            ));
        }
        let data = key.data();
        policies.entry(data.vm_id).or_default().insert(SgRule {
            prefix_len: total_prefix_len - 32,
            addr: Ipv4Addr::from(data.addr.to_ne_bytes()),
        });
    }
    Ok(policies)
}

fn desired_sg_rules(vm: &DesiredVm) -> Result<std::collections::BTreeSet<SgRule>> {
    vm.egress_allow
        .iter()
        .map(|cidr| parse_sg_rule(cidr))
        .collect()
}

fn apply_sg_diff(vm_id: u32, additions: &[SgRule], removals: &[SgRule]) -> Result<()> {
    let map = Map::LpmTrie(pinned_map_data("sg_allow")?);
    let mut trie: LpmTrie<MapData, SgKeyBody, u8> = LpmTrie::try_from(map)?;

    // Allow-list更新は、途中失敗時にも許可を広げないよう削除を先に行う。
    for rule in removals {
        trie.remove(&rule.key(vm_id))?;
    }
    for rule in additions {
        trie.insert(&rule.key(vm_id), 1u8, 0)?;
    }
    Ok(())
}

fn format_sg_diff(additions: &[SgRule], removals: &[SgRule]) -> String {
    let additions = additions
        .iter()
        .map(|rule| rule.cidr())
        .collect::<Vec<_>>()
        .join(",");
    let removals = removals
        .iter()
        .map(|rule| rule.cidr())
        .collect::<Vec<_>>()
        .join(",");
    format!("add=[{additions}] remove=[{removals}]")
}

fn launch_vm(vm: &DesiredVm) -> Result<()> {
    validate_launch_prerequisites(vm)?;
    let launch = vm
        .launch
        .as_ref()
        .ok_or_else(|| anyhow!("VM {} has no launch specification", vm.vm_id))?;
    if PathBuf::from("/sys/class/net").join(&vm.tap).exists() {
        return Err(anyhow!(
            "refusing to reuse existing TAP {} for missing VM {}",
            vm.tap,
            vm.vm_id
        ));
    }

    let mut create = Command::new("ip");
    create.args(["tuntap", "add", "dev", &vm.tap, "mode", "tap"]);
    run_checked(create, &format!("create TAP {}", vm.tap))?;

    let mut registered_ifindex = None;
    let result = (|| -> Result<()> {
        let mut master = Command::new("ip");
        master.args(["link", "set", &vm.tap, "master", &launch.bridge]);
        run_checked(master, &format!("add TAP {} to {}", vm.tap, launch.bridge))?;
        let mut up = Command::new("ip");
        up.args(["link", "set", &vm.tap, "up"]);
        run_checked(up, &format!("set TAP {} up", vm.tap))?;

        attach_from_vm(&vm.tap)?;
        let ifindex = register_vm(&vm.tap, vm.dataplane_vm_id, vm.tenant_id, vm.ipv4, &vm.mac)?;
        registered_ifindex = Some(ifindex);
        for cidr in &vm.egress_allow {
            allow_vm(vm.dataplane_vm_id, cidr)?;
        }

        let api_directory = PathBuf::from("/run/iaas");
        std::fs::create_dir_all(&api_directory).context("create /run/iaas")?;
        let api_socket = api_directory.join(format!("{}.sock", vm.vm_id));
        if api_socket.exists() {
            std::fs::remove_file(&api_socket)
                .with_context(|| format!("remove stale API socket {}", api_socket.display()))?;
        }

        let mut start = Command::new("systemd-run");
        start
            .arg(format!("--unit=iaas-vm-{}.service", vm.vm_id))
            .arg("--slice=iaas.slice")
            .arg("--service-type=exec")
            .arg("--collect")
            .arg("--expand-environment=no")
            .arg("--property=Restart=no")
            .arg("--property=KillMode=mixed")
            .arg("--property=TimeoutStopSec=30s")
            .arg(format!("--description=IaaS VM {}", vm.vm_id))
            .arg("--")
            .arg(&launch.cloud_hypervisor)
            .arg("--api-socket")
            .arg(&api_socket)
            .arg("--firmware")
            .arg(&launch.firmware);
        for disk in &launch.disks {
            let mut value = format!("path={}", disk.path.display());
            if disk.readonly {
                value.push_str(",readonly=on");
            }
            start.arg("--disk").arg(value);
        }
        start
            .arg("--cpus")
            .arg(format!("boot={}", launch.cpus))
            .arg("--memory")
            .arg(format!("size={}M", launch.memory_mib))
            .arg("--net")
            .arg(format!("tap={},mac={}", vm.tap, vm.mac))
            .arg("--serial")
            .arg("tty")
            .arg("--console")
            .arg("off");

        run_checked(start, &format!("start VM {}", vm.vm_id))?;
        Ok(())
    })();

    if result.is_err() {
        if let Some(ifindex) = registered_ifindex {
            if let Err(error) = remove_vm_sg(vm.dataplane_vm_id, &vm.egress_allow) {
                log::warn!("failed to roll back VM {} SG state: {error:#}", vm.vm_id);
            }
            if let Err(error) = unregister_vm(ifindex, vm.ipv4) {
                log::warn!("failed to roll back VM {} BPF state: {error:#}", vm.vm_id);
            }
        }
        if let Err(error) = delete_tap(&vm.tap) {
            log::warn!("failed to roll back TAP {}: {error:#}", vm.tap);
        }
    }
    result
}

fn bpf_registration_matches(desired: &DesiredVm, actual: &ObservedBpfVm) -> Result<bool> {
    Ok(actual.vm_id == desired.dataplane_vm_id
        && actual.tenant_id == desired.tenant_id
        && actual.ipv4 == desired.ipv4
        && parse_mac(&actual.mac)? == parse_mac(&desired.mac)?)
}

fn wait_for_volume(expected: &DesiredVolume, wanted: ObservedVolumeState) -> bool {
    for _ in 0..50 {
        let observed = observe_volume(expected);
        if observed.state == wanted && observed.active_state == "active" && observed.main_pid > 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn provision_volume_backing(volume: &DesiredVolume) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if std::fs::symlink_metadata(&volume.backing_file).is_ok() {
        return Err(anyhow!(
            "refusing to overwrite existing backing_file for volume {}: {}",
            volume.volume_id,
            volume.backing_file.display()
        ));
    }
    validate_all_launch_prerequisites(&DesiredState {
        volumes: vec![DesiredVolume {
            volume_id: volume.volume_id.clone(),
            device_id: volume.device_id,
            rublk: volume.rublk.clone(),
            backing_file: volume.backing_file.clone(),
            source_template: volume.source_template.clone(),
            logical_block_size: volume.logical_block_size,
            buffered_io: volume.buffered_io,
        }],
        vms: Vec::new(),
    })?;
    let source = volume.source_template.as_ref().ok_or_else(|| {
        anyhow!(
            "volume {} has no source_template for provisioning",
            volume.volume_id
        )
    })?;
    let parent = volume.backing_file.parent().ok_or_else(|| {
        anyhow!(
            "backing_file has no parent directory: {}",
            volume.backing_file.display()
        )
    })?;
    let file_name = volume
        .backing_file
        .file_name()
        .ok_or_else(|| anyhow!("backing_file must have a file name"))?
        .to_string_lossy();

    let mut temporary_path = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{file_name}.provision.{}.{}",
            std::process::id(),
            attempt
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                drop(file);
                temporary_path = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("reserve temporary volume backing file"),
        }
    }
    let temporary_path = temporary_path
        .ok_or_else(|| anyhow!("could not allocate a temporary volume backing file"))?;

    let result = (|| -> Result<()> {
        let mut copy = Command::new("cp");
        copy.args([
            "--reflink=auto",
            "--sparse=always",
            "--no-preserve=mode,ownership,timestamps",
            "--",
        ])
        .arg(source)
        .arg(&temporary_path);
        run_checked(
            copy,
            &format!(
                "clone template {} for volume {}",
                source.display(),
                volume.volume_id
            ),
        )?;

        let source_len = std::fs::metadata(source)?.len();
        let copied = std::fs::metadata(&temporary_path)?;
        if !copied.is_file() || copied.len() != source_len {
            return Err(anyhow!(
                "provisioned backing file size mismatch for volume {}: expected {}, got {}",
                volume.volume_id,
                source_len,
                copied.len()
            ));
        }
        std::fs::set_permissions(&temporary_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temporary_path)?
            .sync_all()?;

        // hard_link publishes a fully synced inode atomically and refuses to replace an
        // existing target.  Both paths are in the same directory, so EXDEV is impossible.
        std::fs::hard_link(&temporary_path, &volume.backing_file).with_context(|| {
            format!(
                "publish provisioned backing file without overwriting {}",
                volume.backing_file.display()
            )
        })?;
        std::fs::File::open(parent)?.sync_all()?;
        std::fs::remove_file(&temporary_path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    result
}

fn start_volume(volume: &DesiredVolume) -> Result<()> {
    validate_all_launch_prerequisites(&DesiredState {
        volumes: vec![DesiredVolume {
            volume_id: volume.volume_id.clone(),
            device_id: volume.device_id,
            rublk: volume.rublk.clone(),
            backing_file: volume.backing_file.clone(),
            source_template: volume.source_template.clone(),
            logical_block_size: volume.logical_block_size,
            buffered_io: volume.buffered_io,
        }],
        vms: Vec::new(),
    })?;

    let unit = format!("iaas-ublk-{}.service", volume.volume_id);
    collect_systemd_unit(&unit)?;
    let mut start = Command::new("systemd-run");
    start
        .arg(format!("--unit={unit}"))
        .arg("--slice=iaas-storage.slice")
        .arg("--service-type=exec")
        .arg("--collect")
        .arg("--expand-environment=no")
        .arg("--property=Restart=no")
        .arg("--property=KillMode=mixed")
        .arg("--property=TimeoutStopSec=10s")
        .arg(format!(
            "--description=IaaS ublk volume {}",
            volume.volume_id
        ))
        .arg("--")
        .arg(&volume.rublk)
        .args(["add", "loop", "--number"])
        .arg(volume.device_id.to_string())
        .arg("--file")
        .arg(&volume.backing_file)
        .args(["--user-recovery", "--foreground"]);
    if let Some(size) = volume.logical_block_size {
        start.arg("--logical-block-size").arg(size.to_string());
    }
    if volume.buffered_io {
        start.arg("--buffered-io");
    }
    run_checked(start, &format!("start ublk volume {}", volume.volume_id))?;
    if !wait_for_volume(volume, ObservedVolumeState::Live) {
        return Err(anyhow!(
            "ublk volume {} did not become LIVE under systemd",
            volume.volume_id
        ));
    }
    Ok(())
}

fn systemd_unit_load_state(unit: &str) -> String {
    let mut show = Command::new("systemctl");
    show.args(["show", "--property=LoadState", "--value", unit]);
    show.output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|output| output.trim().to_owned())
        .unwrap_or_default()
}

fn collect_systemd_unit(unit: &str) -> Result<()> {
    for args in [["stop", unit], ["reset-failed", unit]] {
        let _ = Command::new("systemctl").args(args).output();
    }
    for _ in 0..50 {
        let load_state = systemd_unit_load_state(unit);
        if load_state.is_empty() || load_state == "not-found" {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(anyhow!("{unit} was not collected"))
}

fn recover_volume(volume: &DesiredVolume) -> Result<()> {
    let unit = format!("iaas-ublk-{}.service", volume.volume_id);
    collect_systemd_unit(&unit).context("collect failed ublk unit before recovery")?;

    let mut recover = Command::new("systemd-run");
    recover
        .arg(format!("--unit={unit}"))
        .arg("--slice=iaas-storage.slice")
        .arg("--service-type=forking")
        .arg("--collect")
        .arg("--expand-environment=no")
        .arg("--property=Restart=no")
        .arg("--property=KillMode=mixed")
        .arg("--property=TimeoutStartSec=10s")
        .arg("--property=TimeoutStopSec=10s")
        .arg(format!(
            "--description=Recovered IaaS ublk volume {}",
            volume.volume_id
        ))
        .arg("--")
        .arg(&volume.rublk)
        .args(["recover", "--number"])
        .arg(volume.device_id.to_string());
    run_checked(
        recover,
        &format!("recover ublk volume {}", volume.volume_id),
    )?;
    if !wait_for_volume(volume, ObservedVolumeState::Live) {
        return Err(anyhow!(
            "ublk volume {} did not return to LIVE under systemd",
            volume.volume_id
        ));
    }
    Ok(())
}

fn reconcile_volumes(
    desired: &[DesiredVolume],
    observed: &[ObservedVolume],
    apply: bool,
    report: &mut ReconcileReport,
) {
    let mut awaiting_observation = false;
    for expected in desired {
        let Some(actual) = observed
            .iter()
            .find(|volume| volume.volume_id == expected.volume_id)
        else {
            report.blockers.push(format!(
                "volume {} could not be observed",
                expected.volume_id
            ));
            continue;
        };
        if !actual.backing_file_exists {
            if actual.state != ObservedVolumeState::Missing
                || actual.device_exists
                || actual.active_state == "active"
                || actual.main_pid > 0
            {
                report.blockers.push(format!(
                    "volume {} backing_file is missing while its runtime still exists; refusing to provision replacement data: {}",
                    expected.volume_id,
                    expected.backing_file.display()
                ));
                continue;
            }
            let Some(source) = &expected.source_template else {
                report.blockers.push(format!(
                    "volume {} backing_file is missing and source_template is not configured: {}",
                    expected.volume_id,
                    expected.backing_file.display()
                ));
                continue;
            };
            let mut applied = false;
            if apply {
                match provision_volume_backing(expected) {
                    Ok(()) => {
                        applied = true;
                        awaiting_observation = true;
                    }
                    Err(error) => report.blockers.push(format!(
                        "failed to provision backing_file for volume {}: {error:#}",
                        expected.volume_id
                    )),
                }
            }
            report.volume_changes.push(VolumeReconcileChange {
                volume_id: expected.volume_id.clone(),
                resource: "volume_backing",
                device: expected.backing_file.display().to_string(),
                reason: format!(
                    "backing_file is missing; provision from {}",
                    source.display()
                ),
                applied,
            });
            continue;
        }
        if !actual.backing_file_regular {
            report.blockers.push(format!(
                "volume {} backing_file is not a regular file: {}",
                expected.volume_id,
                expected.backing_file.display()
            ));
            continue;
        }
        let mut planned = None;
        match actual.state {
            ObservedVolumeState::Missing => {
                if actual.active_state == "active" || actual.main_pid > 0 {
                    report.blockers.push(format!(
                        "volume {} unit is active but {} is missing",
                        expected.volume_id, actual.device
                    ));
                } else {
                    planned = Some(("systemd unit and block device are missing", false));
                }
            }
            ObservedVolumeState::Quiesced => {
                planned = Some(("ublk device is QUIESCED", true));
            }
            ObservedVolumeState::Live => {
                if actual.active_state != "active" || actual.main_pid == 0 {
                    report.blockers.push(format!(
                        "volume {} is LIVE but is not owned by an active systemd service",
                        expected.volume_id
                    ));
                }
            }
            ObservedVolumeState::Unknown => report.blockers.push(format!(
                "volume {} state could not be determined for {}",
                expected.volume_id, actual.device
            )),
        }

        if let Some((reason, recovery)) = planned {
            let mut applied = false;
            if apply {
                let result = if recovery {
                    recover_volume(expected)
                } else {
                    start_volume(expected)
                };
                match result {
                    Ok(()) => {
                        applied = true;
                        awaiting_observation = true;
                    }
                    Err(error) => report.blockers.push(format!(
                        "failed to reconcile volume {}: {error:#}",
                        expected.volume_id
                    )),
                }
            }
            report.volume_changes.push(VolumeReconcileChange {
                volume_id: expected.volume_id.clone(),
                resource: "volume_runtime",
                device: actual.device.clone(),
                reason: reason.to_owned(),
                applied,
            });
        }
    }
    report.converged = report.converged
        && !awaiting_observation
        && report.volume_changes.iter().all(|change| change.applied)
        && report.blockers.is_empty();
}

fn reconcile(
    desired: &DesiredState,
    observed: &[ObservedVm],
    observed_sg: &ObservedSgPolicies,
    apply: bool,
) -> ReconcileReport {
    let mut changes = Vec::new();
    let mut blockers = Vec::new();
    let mut awaiting_observation = false;
    let desired_ids: std::collections::HashSet<_> =
        desired.vms.iter().map(|vm| vm.vm_id.as_str()).collect();

    for actual in observed {
        if !desired_ids.contains(actual.vm_id.as_str()) {
            blockers.push(format!(
                "unexpected running VM {} requires an explicit delete decision",
                actual.vm_id
            ));
        }
    }

    for expected in &desired.vms {
        let Some(actual) = observed.iter().find(|vm| vm.vm_id == expected.vm_id) else {
            if expected.launch.is_some() {
                let mut applied = false;
                if apply {
                    match launch_vm(expected) {
                        Ok(()) => {
                            applied = true;
                            awaiting_observation = true;
                        }
                        Err(error) => blockers
                            .push(format!("failed to launch VM {}: {error:#}", expected.vm_id)),
                    }
                }
                changes.push(ReconcileChange {
                    vm_id: expected.vm_id.clone(),
                    resource: "vm_runtime",
                    tap: expected.tap.clone(),
                    reason: "systemd unit is missing; create TAP and start VM".to_owned(),
                    applied,
                });
            } else {
                blockers.push(format!(
                    "expected systemd unit iaas-vm-{}.service is not running and has no launch specification",
                    expected.vm_id
                ));
            }
            continue;
        };
        let blocker_count = blockers.len();
        if actual.active_state != "active" || actual.sub_state != "running" {
            blockers.push(format!(
                "VM {} unit state is {}/{}",
                expected.vm_id, actual.active_state, actual.sub_state
            ));
        }
        if !actual.api_responding {
            blockers.push(format!(
                "VM {} Cloud Hypervisor API is unavailable",
                expected.vm_id
            ));
        }
        let Some(tap) = actual.taps.iter().find(|tap| tap.name == expected.tap) else {
            blockers.push(format!(
                "VM {} process does not use expected TAP {}",
                expected.vm_id, expected.tap
            ));
            continue;
        };
        if !tap.exists {
            blockers.push(format!(
                "VM {} expected TAP {} does not exist",
                expected.vm_id, expected.tap
            ));
            continue;
        }

        let matches = tap
            .bpf_vm
            .as_ref()
            .is_some_and(|actual| bpf_registration_matches(expected, actual).unwrap_or(false));
        if !matches {
            let reason = match &tap.bpf_vm {
                Some(actual) => format!(
                    "registered as vm_id={} tenant={} ip={} mac={}",
                    actual.vm_id, actual.tenant_id, actual.ipv4, actual.mac
                ),
                None => "not registered in vm_by_ifindex".to_owned(),
            };
            let mut applied = false;
            if apply && blockers.len() == blocker_count {
                match register_vm(
                    &expected.tap,
                    expected.dataplane_vm_id,
                    expected.tenant_id,
                    expected.ipv4,
                    &expected.mac,
                ) {
                    Ok(_) => applied = true,
                    Err(error) => blockers.push(format!(
                        "failed to repair VM {} eBPF registration: {error:#}",
                        expected.vm_id
                    )),
                }
            }
            changes.push(ReconcileChange {
                vm_id: expected.vm_id.clone(),
                resource: "bpf_vm_registration",
                tap: expected.tap.clone(),
                reason,
                applied,
            });
        }

        match tap.tc_from_vm_attached {
            None => blockers.push(format!(
                "VM {} could not determine whether from_vm is attached to TAP {}: {}",
                expected.vm_id,
                expected.tap,
                tap.tc_observation_error
                    .as_deref()
                    .unwrap_or("TC observation unavailable")
            )),
            Some(false) => {
                let mut applied = false;
                if apply && blockers.len() == blocker_count {
                    match ensure_from_vm_attached(&expected.tap) {
                        Ok(()) => applied = true,
                        Err(error) => blockers.push(format!(
                            "failed to repair VM {} TC attachment: {error:#}",
                            expected.vm_id
                        )),
                    }
                }
                changes.push(ReconcileChange {
                    vm_id: expected.vm_id.clone(),
                    resource: "tc_attachment",
                    tap: expected.tap.clone(),
                    reason: "from_vm is not attached to TAP ingress".to_owned(),
                    applied,
                });
            }
            Some(true) => {}
        }

        let desired_rules = desired_sg_rules(expected).expect("validated desired SG rules");
        let actual_rules = observed_sg
            .get(&expected.dataplane_vm_id)
            .cloned()
            .unwrap_or_default();
        let additions: Vec<_> = desired_rules.difference(&actual_rules).copied().collect();
        let removals: Vec<_> = actual_rules.difference(&desired_rules).copied().collect();
        if !additions.is_empty() || !removals.is_empty() {
            let mut applied = false;
            if apply && blockers.len() == blocker_count {
                match apply_sg_diff(expected.dataplane_vm_id, &additions, &removals) {
                    Ok(()) => applied = true,
                    Err(error) => blockers.push(format!(
                        "failed to repair VM {} egress policy: {error:#}",
                        expected.vm_id
                    )),
                }
            }
            changes.push(ReconcileChange {
                vm_id: expected.vm_id.clone(),
                resource: "egress_policy",
                tap: expected.tap.clone(),
                reason: format_sg_diff(&additions, &removals),
                applied,
            });
        }
    }

    let converged =
        !awaiting_observation && blockers.is_empty() && changes.iter().all(|change| change.applied);
    ReconcileReport {
        apply,
        converged,
        changes,
        volume_changes: Vec::new(),
        blockers,
    }
}

fn load_desired_state(desired_path: &std::path::Path) -> Result<DesiredState> {
    let bytes = std::fs::read(desired_path)
        .with_context(|| format!("read desired state {}", desired_path.display()))?;
    let desired: DesiredState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse desired state {}", desired_path.display()))?;
    validate_desired_state(&desired)?;
    Ok(desired)
}

fn reconcile_from_path(desired_path: &std::path::Path, apply: bool) -> Result<ReconcileReport> {
    let desired = load_desired_state(desired_path)?;
    let observed_volumes = observe_volumes(&desired.volumes);
    let mut volume_report = ReconcileReport {
        apply,
        converged: true,
        changes: Vec::new(),
        volume_changes: Vec::new(),
        blockers: Vec::new(),
    };
    reconcile_volumes(
        &desired.volumes,
        &observed_volumes,
        apply,
        &mut volume_report,
    );

    // A VM may reference /dev/ublkbN.  After creating or recovering a volume,
    // defer VM work until the next observation cycle instead of racing udev or
    // launching with a stale pre-volume snapshot.
    if apply
        && volume_report
            .volume_changes
            .iter()
            .any(|change| change.applied)
    {
        return Ok(volume_report);
    }

    let observed = observe_vms()?;
    let observed_sg = if desired.vms.is_empty() {
        ObservedSgPolicies::new()
    } else {
        observe_sg_policies()?
    };
    let mut report = reconcile(&desired, &observed, &observed_sg, apply);
    report.volume_changes = volume_report.volume_changes;
    report.blockers.extend(volume_report.blockers);
    report.converged = report.converged && volume_report.converged && report.blockers.is_empty();
    Ok(report)
}

fn cmd_reconcile(desired_path: &std::path::Path, apply: bool, json: bool) -> Result<()> {
    let report = reconcile_from_path(desired_path, apply)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode = if apply { "apply" } else { "dry-run" };
        println!("reconcile mode={mode} converged={}", report.converged);
        for change in &report.changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: {} {} on {} ({})",
                change.vm_id, change.resource, change.tap, change.reason
            );
        }
        for change in &report.volume_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: volume {} {} on {} ({})",
                change.volume_id, change.resource, change.device, change.reason
            );
        }
        for blocker in &report.blockers {
            println!("  blocked: {blocker}");
        }
    }

    if report.blockers.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(
            "reconcile is blocked by unsafe or missing resources"
        ))
    }
}

fn atomic_write_desired(from: &std::path::Path, out: &std::path::Path) -> Result<()> {
    use std::io::Write;

    let desired = load_desired_state(from)?;
    validate_all_launch_prerequisites(&desired)?;
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_name = out
        .file_name()
        .ok_or_else(|| anyhow!("desired output must have a file name: {}", out.display()))?
        .to_string_lossy();
    let bytes = serde_json::to_vec_pretty(&desired)?;

    let mut temporary = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            attempt
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary desired state"),
        }
    }
    let (temporary_path, mut file) =
        temporary.ok_or_else(|| anyhow!("could not allocate a temporary desired-state file"))?;

    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary_path, out).with_context(|| {
            format!(
                "atomically replace {} with {}",
                out.display(),
                temporary_path.display()
            )
        })?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    result
}

fn cmd_write_desired(from: &std::path::Path, out: &std::path::Path) -> Result<()> {
    atomic_write_desired(from, out)?;
    println!("updated desired state {}", out.display());
    Ok(())
}

fn cmd_agent(
    desired_path: &std::path::Path,
    interval_ms: u64,
    iterations: Option<u64>,
    json: bool,
) -> Result<()> {
    use std::io::Write;

    if interval_ms == 0 {
        return Err(anyhow!("--interval-ms must be greater than zero"));
    }
    if iterations == Some(0) {
        return Err(anyhow!("--iterations must be greater than zero"));
    }

    let mut iteration = 0u64;
    loop {
        iteration += 1;
        let tick = match reconcile_from_path(desired_path, true) {
            Ok(report) => AgentTick {
                iteration,
                converged: report.converged,
                report: Some(report),
                error: None,
            },
            Err(error) => AgentTick {
                iteration,
                converged: false,
                report: None,
                error: Some(format!("{error:#}")),
            },
        };

        if json {
            println!("{}", serde_json::to_string(&tick)?);
        } else if let Some(error) = &tick.error {
            println!("iteration={} error={error}", tick.iteration);
        } else {
            let report = tick.report.as_ref().expect("report exists without error");
            println!(
                "iteration={} converged={} changes={} blockers={}",
                tick.iteration,
                tick.converged,
                report.changes.len() + report.volume_changes.len(),
                report.blockers.len()
            );
        }
        std::io::stdout().flush()?;

        if iterations.is_some_and(|limit| iteration >= limit) {
            break;
        }
        std::thread::sleep(Duration::from_millis(interval_ms));
    }
    Ok(())
}

fn ifindex_of(dev: &str) -> Result<u32> {
    let path = format!("/sys/class/net/{dev}/ifindex");
    let s = std::fs::read_to_string(&path).with_context(|| format!("no such device: {dev}"))?;
    Ok(s.trim().parse()?)
}

fn cmd_attach(
    devs: Vec<String>,
    vxlan: Option<String>,
    uplink: Option<String>,
    daemon: bool,
) -> Result<()> {
    std::fs::create_dir_all(PIN_PATH).ok();

    let vxlan_ifindex = match &vxlan {
        Some(d) => ifindex_of(d)?,
        None => 0u32,
    };
    let uplink_ifindex = match &uplink {
        Some(d) => ifindex_of(d)?,
        None => 0u32,
    };

    // ロード前に定数を注入する (BPF 側の volatile const)
    let mut ebpf = EbpfLoader::new()
        .map_pin_path(PIN_PATH)
        .set_global("cfg_vxlan_ifindex", &vxlan_ifindex, true)
        .set_global("cfg_uplink_ifindex", &uplink_ifindex, true)
        .load(BPF_OBJ)
        .context("failed to load BPF object")?;

    // VM 側デバイス: TC ingress に from_vm
    {
        let prog: &mut SchedClassifier = ebpf
            .program_mut("from_vm")
            .ok_or_else(|| anyhow!("program from_vm not found"))?
            .try_into()?;
        prog.load()?;
        for dev in &devs {
            let _ = tc::qdisc_add_clsact(dev);
            // aya 0.13 は kernel >= 6.6 で既定の TCX (FD-based link) を使う。
            // TCX はプロセス終了時に FD が閉じると外れるため、常駐しない
            // attach コマンドの永続性を保つ目的で legacy netlink を明示する。
            prog.attach_with_options(
                dev,
                TcAttachType::Ingress,
                TcAttachOptions::Netlink(NlOptions::default()),
            )
            .with_context(|| format!("attach from_vm to {dev}"))?;
            log::info!("attached from_vm to {dev} (ingress)");
        }
    }

    // vxlan デバイス: TC ingress に from_overlay
    if let Some(dev) = &vxlan {
        let prog: &mut SchedClassifier = ebpf
            .program_mut("from_overlay")
            .ok_or_else(|| anyhow!("program from_overlay not found"))?
            .try_into()?;
        prog.load()?;
        let _ = tc::qdisc_add_clsact(dev);
        prog.attach_with_options(
            dev,
            TcAttachType::Ingress,
            TcAttachOptions::Netlink(NlOptions::default()),
        )
        .with_context(|| format!("attach from_overlay to {dev}"))?;
        log::info!("attached from_overlay to {dev} (ingress)");
    }

    log::info!("maps pinned under {PIN_PATH}");

    if daemon {
        log::info!("running; stdin に何か入力すると detach します");
        let (tx, rx) = std::sync::mpsc::channel();
        ctrlc_handler(tx);
        let _ = rx.recv();
        log::info!("detaching");
    } else {
        // legacy netlink link は Drop 時に明示的にフィルタを削除するため、Ebpf を
        // 意図的にリークしてプロセス終了後も TC フィルタを維持する。マップは
        // pin 済みなので別プロセス (add-vm / allow / stats) から操作できる。
        log::info!("detached from process (filters remain attached)");
        std::mem::forget(ebpf);
    }
    Ok(())
}

fn ctrlc_handler(tx: std::sync::mpsc::Sender<()>) {
    // 依存を増やさないため signal handling は最小限
    std::thread::spawn(move || {
        let mut sig = [0u8; 1];
        // SIGINT を待つ代わりに stdin の EOF / 何らかの入力で終了する簡易実装
        use std::io::Read;
        let _ = std::io::stdin().read(&mut sig);
        let _ = tx.send(());
    });
}

fn pinned_map_data(name: &str) -> Result<MapData> {
    let path = PathBuf::from(PIN_PATH).join(name);
    MapData::from_pin(&path)
        .with_context(|| format!("open pinned map {}: attach していますか?", path.display()))
}

fn open_pinned<T: Pod, V: Pod>(name: &str) -> Result<BpfHashMap<MapData, T, V>> {
    let map = Map::HashMap(pinned_map_data(name)?);
    Ok(BpfHashMap::try_from(map)?)
}

fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(anyhow!("invalid mac: {s}"));
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).with_context(|| format!("invalid mac octet: {p}"))?;
    }
    Ok(out)
}

fn register_vm(dev: &str, vm_id: u32, tenant: u32, ip: Ipv4Addr, mac: &str) -> Result<u32> {
    let ifindex = ifindex_of(dev)?;
    let ip_be = u32::from_ne_bytes(ip.octets()); // network byte order のまま保持

    let meta = VmMeta {
        vm_id,
        tenant_id: tenant,
        ipv4: ip_be,
        mac: parse_mac(mac)?,
        pad: [0; 2],
        flags: 0,
    };

    let mut vm_by_ifindex: BpfHashMap<_, u32, VmMeta> = open_pinned("vm_by_ifindex")?;
    let mut ifindex_by_ip: BpfHashMap<_, u32, u32> = open_pinned("ifindex_by_ip")?;
    let old_meta = vm_by_ifindex.get(&ifindex, 0).ok();

    ifindex_by_ip.insert(ip_be, ifindex, 0)?;
    vm_by_ifindex.insert(ifindex, meta, 0)?;

    if let Some(old) = old_meta.filter(|old| old.ipv4 != ip_be) {
        if ifindex_by_ip.get(&old.ipv4, 0).ok() == Some(ifindex) {
            ifindex_by_ip.remove(&old.ipv4)?;
        }
    }

    Ok(ifindex)
}

fn cmd_add_vm(dev: &str, vm_id: u32, tenant: u32, ip: Ipv4Addr, mac: &str) -> Result<()> {
    let ifindex = register_vm(dev, vm_id, tenant, ip, mac)?;

    println!("registered vm_id={vm_id} tenant={tenant} ip={ip} dev={dev} ifindex={ifindex}");
    Ok(())
}

fn cmd_add_remote_vm(tenant: u32, ip: Ipv4Addr, vtep: Ipv4Addr) -> Result<()> {
    let ip_be = u32::from_ne_bytes(ip.octets());
    let meta = RemoteMeta {
        tenant_id: tenant,
        vtep_ipv4: u32::from_ne_bytes(vtep.octets()),
    };

    let mut remote_by_ip: BpfHashMap<_, u32, RemoteMeta> = open_pinned("remote_by_ip")?;
    remote_by_ip.insert(ip_be, meta, 0)?;

    println!("registered remote tenant={tenant} ip={ip} vtep={vtep}");
    Ok(())
}

fn cmd_allow(vm_id: u32, cidr: &str) -> Result<()> {
    allow_vm(vm_id, cidr)?;
    println!("allow vm_id={vm_id} {cidr}");
    Ok(())
}

fn parse_sg_rule(cidr: &str) -> Result<SgRule> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("cidr must be A.B.C.D/len"))?;
    let addr: Ipv4Addr = addr.parse()?;
    let prefix: u32 = prefix.parse()?;
    if prefix > 32 {
        return Err(anyhow!("prefix must be <= 32"));
    }

    Ok(SgRule {
        prefix_len: prefix,
        addr,
    })
}

fn parse_sg_key(vm_id: u32, cidr: &str) -> Result<LpmKey<SgKeyBody>> {
    Ok(parse_sg_rule(cidr)?.key(vm_id))
}

fn allow_vm(vm_id: u32, cidr: &str) -> Result<()> {
    let key = parse_sg_key(vm_id, cidr)?;
    let map = Map::LpmTrie(pinned_map_data("sg_allow")?);
    let mut trie: LpmTrie<MapData, SgKeyBody, u8> = LpmTrie::try_from(map)?;
    trie.insert(&key, 1u8, 0)?;
    Ok(())
}

fn cmd_stats() -> Result<()> {
    let map = Map::PerCpuArray(pinned_map_data("stats")?);
    let arr: PerCpuArray<MapData, u64> = PerCpuArray::try_from(map)?;

    println!("{:<20} packets", "counter");
    for (i, name) in STAT_NAMES.iter().enumerate() {
        let vals = arr.get(&(i as u32), 0)?;
        let sum: u64 = vals.iter().sum();
        println!("{:<20} {}", name, sum);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_directory(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vmswitch-{name}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn parses_mac_address() {
        assert_eq!(
            parse_mac("52:54:00:ab:cd:ef").unwrap(),
            [0x52, 0x54, 0x00, 0xab, 0xcd, 0xef]
        );
        assert!(parse_mac("52:54:00:00:00").is_err());
        assert!(parse_mac("52:54:00:00:00:gg").is_err());
    }

    #[test]
    fn local_vm_command_has_no_remote_vtep() {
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
    fn remote_vm_command_needs_only_overlay_metadata() {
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

        match cli.cmd {
            Cmd::AddRemoteVm { tenant, ip, vtep } => {
                assert_eq!(tenant, 7);
                assert_eq!(ip, "10.0.0.99".parse::<Ipv4Addr>().unwrap());
                assert_eq!(vtep, "192.168.1.20".parse::<Ipv4Addr>().unwrap());
            }
            _ => panic!("expected add-remote-vm"),
        }
    }

    #[test]
    fn parses_observe_command() {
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
    fn parses_systemd_units_and_properties() {
        let units = systemd_vm_units(
            "iaas-vm-one.service loaded active running VM one\nother.service loaded active running Other\niaas-vm-two.service loaded active running VM two\n",
        );
        assert_eq!(units, ["iaas-vm-one.service", "iaas-vm-two.service"]);

        let properties = systemd_properties("MainPID=42\nActiveState=active\nSubState=running\n");
        assert_eq!(properties["MainPID"], "42");
        assert_eq!(properties["ActiveState"], "active");
        assert_eq!(properties["SubState"], "running");
    }

    #[test]
    fn parses_rublk_device_states() {
        assert_eq!(
            parse_rublk_state("dev id 0 flags 0x2604a state LIVE\n"),
            ObservedVolumeState::Live
        );
        assert_eq!(
            parse_rublk_state("dev id 0 flags 0x2604a state QUIESCED\n"),
            ObservedVolumeState::Quiesced
        );
        assert_eq!(
            parse_rublk_state("dev id 0 state DEAD\n"),
            ObservedVolumeState::Unknown
        );
    }

    #[test]
    fn recovers_api_socket_and_taps_from_process_arguments() {
        let args = [
            "cloud-hypervisor",
            "--api-socket=/run/iaas/vm-1.sock",
            "--net",
            "tap=tap-vm1,mac=52:54:00:00:00:01",
            "--net=tap=tap-vm2,mac=52:54:00:00:00:02",
        ]
        .map(str::to_owned);

        let (api_socket, taps) = cloud_hypervisor_runtime(&args);
        assert_eq!(api_socket.as_deref(), Some("/run/iaas/vm-1.sock"));
        assert_eq!(taps, ["tap-vm1", "tap-vm2"]);
    }

    #[test]
    fn parses_tc_from_vm_attachment() {
        let filters = r#"[{"protocol":"all","pref":49152,"kind":"bpf","chain":0},{"protocol":"all","pref":49152,"kind":"bpf","chain":0,"options":{"handle":"0x1","bpf_name":"from_vm","direct-action":true,"prog":{"id":42,"name":"from_vm"}}}]"#;
        assert!(parse_tc_from_vm_attached(filters).unwrap());
        assert!(!parse_tc_from_vm_attached("[]").unwrap());
        assert!(parse_tc_from_vm_attached("{}").is_err());
    }

    #[test]
    fn renders_pinned_vm_metadata() {
        let observed = observed_bpf_vm(VmMeta {
            vm_id: 1,
            tenant_id: 7,
            ipv4: u32::from_ne_bytes([172, 30, 0, 11]),
            mac: [0x52, 0x54, 0, 0, 0, 0x11],
            pad: [0; 2],
            flags: 0,
        });
        assert_eq!(observed.vm_id, 1);
        assert_eq!(observed.tenant_id, 7);
        assert_eq!(observed.ipv4, Ipv4Addr::new(172, 30, 0, 11));
        assert_eq!(observed.mac, "52:54:00:00:00:11");
    }

    fn desired_fixture() -> DesiredState {
        DesiredState {
            volumes: Vec::new(),
            vms: vec![DesiredVm {
                vm_id: "vm001".to_owned(),
                dataplane_vm_id: 1,
                tenant_id: 7,
                ipv4: Ipv4Addr::new(172, 30, 0, 11),
                mac: "52:54:00:00:00:11".to_owned(),
                tap: "tap-vm001".to_owned(),
                egress_allow: Vec::new(),
                launch: None,
            }],
        }
    }

    fn desired_volume_fixture() -> DesiredVolume {
        DesiredVolume {
            volume_id: "root-volume".to_owned(),
            device_id: 0,
            rublk: PathBuf::from("/usr/local/bin/rublk"),
            backing_file: PathBuf::from("/var/lib/iaas/volumes/root.raw"),
            source_template: None,
            logical_block_size: None,
            buffered_io: false,
        }
    }

    fn observed_volume_fixture(state: ObservedVolumeState) -> ObservedVolume {
        let owned = state == ObservedVolumeState::Live;
        ObservedVolume {
            volume_id: "root-volume".to_owned(),
            unit: "iaas-ublk-root-volume.service".to_owned(),
            device_id: 0,
            device: "/dev/ublkb0".to_owned(),
            device_exists: state != ObservedVolumeState::Missing,
            active_state: if owned { "active" } else { "inactive" }.to_owned(),
            sub_state: if owned { "running" } else { "dead" }.to_owned(),
            main_pid: if owned { 42 } else { 0 },
            state,
            backing_file_exists: true,
            backing_file_regular: true,
        }
    }

    fn reconcile_volume_fixture(observed: ObservedVolume) -> ReconcileReport {
        let desired = DesiredState {
            volumes: vec![desired_volume_fixture()],
            vms: Vec::new(),
        };
        let mut report = reconcile(&desired, &[], &ObservedSgPolicies::new(), false);
        reconcile_volumes(&desired.volumes, &[observed], false, &mut report);
        report
    }

    #[test]
    fn reconcile_plans_missing_ublk_volume_start() {
        let report =
            reconcile_volume_fixture(observed_volume_fixture(ObservedVolumeState::Missing));
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.volume_changes.len(), 1);
        assert_eq!(report.volume_changes[0].resource, "volume_runtime");
        assert!(report.volume_changes[0].reason.contains("missing"));
        assert!(!report.volume_changes[0].applied);
    }

    #[test]
    fn reconcile_plans_missing_backing_file_provisioning_first() {
        let mut desired = desired_volume_fixture();
        desired.source_template = Some(PathBuf::from("/var/lib/iaas/templates/base.raw"));
        let mut observed = observed_volume_fixture(ObservedVolumeState::Missing);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let state = DesiredState {
            volumes: vec![desired],
            vms: Vec::new(),
        };
        let mut report = reconcile(&state, &[], &ObservedSgPolicies::new(), false);
        reconcile_volumes(&state.volumes, &[observed], false, &mut report);

        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.volume_changes.len(), 1);
        assert_eq!(report.volume_changes[0].resource, "volume_backing");
        assert!(report.volume_changes[0].reason.contains("base.raw"));
        assert!(!report.volume_changes[0].applied);
    }

    #[test]
    fn reconcile_blocks_missing_backing_without_template() {
        let state = DesiredState {
            volumes: vec![desired_volume_fixture()],
            vms: Vec::new(),
        };
        let mut observed = observed_volume_fixture(ObservedVolumeState::Missing);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let mut report = reconcile(&state, &[], &ObservedSgPolicies::new(), false);
        reconcile_volumes(&state.volumes, &[observed], false, &mut report);

        assert!(!report.converged);
        assert!(report.volume_changes.is_empty());
        assert_eq!(report.blockers.len(), 1);
        assert!(report.blockers[0].contains("source_template is not configured"));
    }

    #[test]
    fn reconcile_refuses_to_replace_missing_backing_for_live_volume() {
        let mut desired = desired_volume_fixture();
        desired.source_template = Some(PathBuf::from("/var/lib/iaas/templates/base.raw"));
        let state = DesiredState {
            volumes: vec![desired],
            vms: Vec::new(),
        };
        let mut observed = observed_volume_fixture(ObservedVolumeState::Live);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let mut report = reconcile(&state, &[], &ObservedSgPolicies::new(), false);
        reconcile_volumes(&state.volumes, &[observed], false, &mut report);

        assert!(!report.converged);
        assert!(report.volume_changes.is_empty());
        assert_eq!(report.blockers.len(), 1);
        assert!(report.blockers[0].contains("runtime still exists"));
    }

    #[test]
    fn reconcile_plans_quiesced_ublk_volume_recovery() {
        let report =
            reconcile_volume_fixture(observed_volume_fixture(ObservedVolumeState::Quiesced));
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.volume_changes.len(), 1);
        assert!(report.volume_changes[0].reason.contains("QUIESCED"));
    }

    #[test]
    fn reconcile_accepts_systemd_owned_live_ublk_volume() {
        let report = reconcile_volume_fixture(observed_volume_fixture(ObservedVolumeState::Live));
        assert!(report.converged);
        assert!(report.blockers.is_empty());
        assert!(report.volume_changes.is_empty());
    }

    #[test]
    fn reconcile_blocks_live_ublk_volume_without_systemd_owner() {
        let mut observed = observed_volume_fixture(ObservedVolumeState::Live);
        observed.active_state = "failed".to_owned();
        observed.sub_state = "failed".to_owned();
        observed.main_pid = 0;
        let report = reconcile_volume_fixture(observed);
        assert!(!report.converged);
        assert_eq!(report.blockers.len(), 1);
        assert!(report.blockers[0].contains("not owned"));
    }

    fn observed_fixture(tenant_id: u32) -> Vec<ObservedVm> {
        vec![ObservedVm {
            vm_id: "vm001".to_owned(),
            unit: "iaas-vm-vm001.service".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            main_pid: 42,
            api_socket: Some("/run/iaas/vm001.sock".to_owned()),
            api_responding: true,
            taps: vec![ObservedTap {
                name: "tap-vm001".to_owned(),
                exists: true,
                ifindex: Some(4),
                operstate: Some("unknown".to_owned()),
                bpf_vm: Some(ObservedBpfVm {
                    vm_id: 1,
                    tenant_id,
                    ipv4: Ipv4Addr::new(172, 30, 0, 11),
                    mac: "52:54:00:00:00:11".to_owned(),
                }),
                tc_from_vm_attached: Some(true),
                tc_observation_error: None,
            }],
            issues: Vec::new(),
        }]
    }

    #[test]
    fn reconcile_reports_converged_state() {
        let report = reconcile(
            &desired_fixture(),
            &observed_fixture(7),
            &ObservedSgPolicies::new(),
            false,
        );
        assert!(report.converged);
        assert!(report.changes.is_empty());
        assert!(report.blockers.is_empty());
    }

    #[test]
    fn reconcile_plans_repairable_bpf_drift() {
        let report = reconcile(
            &desired_fixture(),
            &observed_fixture(99),
            &ObservedSgPolicies::new(),
            false,
        );
        assert!(!report.converged);
        assert_eq!(report.changes.len(), 1);
        assert!(!report.changes[0].applied);
        assert!(report.blockers.is_empty());
        assert!(report.changes[0].reason.contains("tenant=99"));
    }

    #[test]
    fn reconcile_plans_missing_tc_attachment() {
        let mut observed = observed_fixture(7);
        observed[0].taps[0].tc_from_vm_attached = Some(false);

        let report = reconcile(
            &desired_fixture(),
            &observed,
            &ObservedSgPolicies::new(),
            false,
        );

        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, "tc_attachment");
        assert_eq!(
            report.changes[0].reason,
            "from_vm is not attached to TAP ingress"
        );
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn reconcile_blocks_when_expected_vm_is_missing() {
        let report = reconcile(&desired_fixture(), &[], &ObservedSgPolicies::new(), false);
        assert!(!report.converged);
        assert!(report.changes.is_empty());
        assert_eq!(report.blockers.len(), 1);
    }

    #[test]
    fn reconcile_plans_launch_for_missing_vm_with_explicit_spec() {
        let mut desired = desired_fixture();
        desired.vms[0].launch = Some(DesiredLaunch {
            cloud_hypervisor: PathBuf::from("/usr/bin/cloud-hypervisor"),
            firmware: PathBuf::from("/var/lib/iaas/firmware"),
            disks: vec![DesiredDisk {
                path: PathBuf::from("/var/lib/iaas/vm001.raw"),
                readonly: false,
            }],
            bridge: "br-iaas".to_owned(),
            cpus: 2,
            memory_mib: 1024,
        });
        assert!(validate_desired_state(&desired).is_ok());

        let report = reconcile(&desired, &[], &ObservedSgPolicies::new(), false);
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, "vm_runtime");
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn reconcile_keeps_other_vm_drift_repairable_when_one_is_missing() {
        let mut desired = desired_fixture();
        desired.vms.insert(
            0,
            DesiredVm {
                vm_id: "vm002".to_owned(),
                dataplane_vm_id: 2,
                tenant_id: 7,
                ipv4: Ipv4Addr::new(172, 30, 0, 12),
                mac: "52:54:00:00:00:12".to_owned(),
                tap: "tap-vm002".to_owned(),
                egress_allow: Vec::new(),
                launch: None,
            },
        );

        let report = reconcile(
            &desired,
            &observed_fixture(99),
            &ObservedSgPolicies::new(),
            false,
        );
        assert!(!report.converged);
        assert_eq!(report.blockers.len(), 1);
        assert!(report.blockers[0].contains("vm002"));
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].vm_id, "vm001");
        assert!(report.changes[0].reason.contains("tenant=99"));
    }

    #[test]
    fn reconcile_plans_missing_egress_rule() {
        let mut desired = desired_fixture();
        desired.vms[0].egress_allow = vec!["172.30.0.1/32".to_owned()];

        let report = reconcile(
            &desired,
            &observed_fixture(7),
            &ObservedSgPolicies::new(),
            false,
        );

        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, "egress_policy");
        assert_eq!(report.changes[0].reason, "add=[172.30.0.1/32] remove=[]");
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn reconcile_plans_stale_egress_rule_removal() {
        let mut observed_sg = ObservedSgPolicies::new();
        observed_sg
            .entry(1)
            .or_default()
            .insert(parse_sg_rule("10.0.0.0/8").unwrap());

        let report = reconcile(
            &desired_fixture(),
            &observed_fixture(7),
            &observed_sg,
            false,
        );

        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, "egress_policy");
        assert_eq!(report.changes[0].reason, "add=[] remove=[10.0.0.0/8]");
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn desired_state_rejects_duplicate_identity() {
        let mut desired = desired_fixture();
        desired.vms.push(DesiredVm {
            vm_id: "vm002".to_owned(),
            dataplane_vm_id: 1,
            tenant_id: 7,
            ipv4: Ipv4Addr::new(172, 30, 0, 12),
            mac: "52:54:00:00:00:12".to_owned(),
            tap: "tap-vm002".to_owned(),
            egress_allow: Vec::new(),
            launch: None,
        });
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn desired_state_rejects_duplicate_volume_identity() {
        let mut desired = desired_fixture();
        desired.volumes = vec![desired_volume_fixture(), desired_volume_fixture()];
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[1].volume_id = "data-volume".to_owned();
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[1].device_id = 1;
        assert!(validate_desired_state(&desired).is_ok());
    }

    #[test]
    fn desired_state_validates_volume_logical_block_size() {
        let mut desired = desired_fixture();
        desired.volumes = vec![desired_volume_fixture()];

        desired.volumes[0].logical_block_size = Some(512);
        assert!(validate_desired_state(&desired).is_ok());

        desired.volumes[0].logical_block_size = Some(256);
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn desired_state_validates_volume_source_template() {
        let mut desired = desired_fixture();
        desired.volumes = vec![desired_volume_fixture()];

        desired.volumes[0].source_template = Some(PathBuf::from("relative.raw"));
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[0].source_template = Some(desired.volumes[0].backing_file.clone());
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[0].source_template =
            Some(PathBuf::from("/var/lib/iaas/templates/base.raw"));
        assert!(validate_desired_state(&desired).is_ok());
    }

    #[test]
    fn provisions_volume_backing_without_overwriting() {
        use std::os::unix::fs::PermissionsExt;

        let directory = test_directory("volume-provision");
        std::fs::create_dir(&directory).unwrap();
        let rublk = directory.join("rublk");
        let source = directory.join("template.raw");
        let backing = directory.join("volume.raw");
        std::fs::write(&rublk, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rublk, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&source, b"immutable template data").unwrap();
        let volume = DesiredVolume {
            volume_id: "provisioned-root".to_owned(),
            device_id: 0,
            rublk,
            backing_file: backing.clone(),
            source_template: Some(source.clone()),
            logical_block_size: Some(512),
            buffered_io: false,
        };

        provision_volume_backing(&volume).unwrap();
        assert_eq!(std::fs::read(&backing).unwrap(), b"immutable template data");
        assert_eq!(
            std::fs::metadata(&backing).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&backing, b"guest changed data").unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), b"immutable template data");
        assert!(provision_volume_backing(&volume).is_err());
        assert_eq!(std::fs::read(&backing).unwrap(), b"guest changed data");
        assert!(!std::fs::read_dir(&directory)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains(".provision.")));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn desired_prerequisites_allow_future_ublk_launch_disk() {
        use std::os::unix::fs::PermissionsExt;

        let directory = test_directory("future-ublk-disk");
        std::fs::create_dir(&directory).unwrap();
        let rublk = directory.join("rublk");
        let vmm = directory.join("cloud-hypervisor");
        let firmware = directory.join("firmware.fd");
        let source = directory.join("template.raw");
        for executable in [&rublk, &vmm] {
            std::fs::write(executable, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::write(&firmware, b"firmware").unwrap();
        std::fs::write(&source, b"template").unwrap();
        let device_id = u32::MAX;
        let desired = DesiredState {
            volumes: vec![DesiredVolume {
                volume_id: "future-root".to_owned(),
                device_id,
                rublk,
                backing_file: directory.join("future.raw"),
                source_template: Some(source),
                logical_block_size: Some(512),
                buffered_io: false,
            }],
            vms: vec![DesiredVm {
                vm_id: "future-vm".to_owned(),
                dataplane_vm_id: 1,
                tenant_id: 7,
                ipv4: Ipv4Addr::new(172, 30, 0, 11),
                mac: "52:54:00:00:00:11".to_owned(),
                tap: "tap-future".to_owned(),
                egress_allow: Vec::new(),
                launch: Some(DesiredLaunch {
                    cloud_hypervisor: vmm,
                    firmware,
                    disks: vec![DesiredDisk {
                        path: PathBuf::from(format!("/dev/ublkb{device_id}")),
                        readonly: false,
                    }],
                    bridge: "lo".to_owned(),
                    cpus: 1,
                    memory_mib: 128,
                }),
            }],
        };

        validate_all_launch_prerequisites(&desired).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn desired_state_rejects_duplicate_network_identity() {
        let mut desired = desired_fixture();
        desired.vms.push(DesiredVm {
            vm_id: "vm002".to_owned(),
            dataplane_vm_id: 2,
            tenant_id: 7,
            ipv4: Ipv4Addr::new(172, 30, 0, 11),
            mac: "52:54:00:00:00:12".to_owned(),
            tap: "tap-vm002".to_owned(),
            egress_allow: Vec::new(),
            launch: None,
        });
        assert!(validate_desired_state(&desired).is_err());

        desired.vms[1].ipv4 = Ipv4Addr::new(172, 30, 0, 12);
        desired.vms[1].mac = "52:54:00:00:00:11".to_owned();
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn desired_state_rejects_invalid_egress_cidr() {
        let mut desired = desired_fixture();
        desired.vms[0].egress_allow = vec!["172.30.0.1/33".to_owned()];
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn desired_state_update_is_validated_and_atomic() {
        let directory = test_directory("atomic-desired");
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("source.json");
        let output = directory.join("desired.json");
        std::fs::write(
            &source,
            r#"{"vms":[{"vm_id":"vm001","dataplane_vm_id":1,"tenant_id":7,"ipv4":"172.30.0.11","mac":"52:54:00:00:00:11","tap":"tap-vm001"}]}"#,
        )
        .unwrap();

        atomic_write_desired(&source, &output).unwrap();
        let written: DesiredState =
            serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
        assert_eq!(written.vms.len(), 1);
        assert!(written.volumes.is_empty());

        std::fs::write(&source, b"not-json").unwrap();
        let before = std::fs::read(&output).unwrap();
        assert!(atomic_write_desired(&source, &output).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), before);

        std::fs::write(
            &source,
            r#"{"vms":[{"vm_id":"vm002","dataplane_vm_id":2,"tenant_id":7,"ipv4":"172.30.0.12","mac":"52:54:00:00:00:12","tap":"tap-vm002","launch":{"cloud_hypervisor":"/missing/cloud-hypervisor","firmware":"/missing/firmware","disks":[{"path":"/missing/disk"}],"bridge":"missing0","cpus":2,"memory_mib":1024}}]}"#,
        )
        .unwrap();
        assert!(atomic_write_desired(&source, &output).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), before);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn agent_rejects_zero_interval_before_observing() {
        assert!(cmd_agent(std::path::Path::new("/does/not/matter"), 0, None, false).is_err());
    }
}
