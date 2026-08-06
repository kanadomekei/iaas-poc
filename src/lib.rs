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

mod action;
mod app;
mod atomic_file;
mod cli;
mod command;
mod dataplane_config;
mod dataplane_manifest;
mod identity;
mod inventory;
mod model;
mod network;
mod node_runtime;
mod overlay;
mod reconcile_lock;
mod remote_endpoint;
mod runtime_journal;
mod systemd_unit;
mod volume;

use command::{
    checked as run_checked, collect_systemd_unit, stdout as command_stdout, systemd_properties,
};
use model::*;

use anyhow::{anyhow, Context, Result};
use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{HashMap as BpfHashMap, LpmTrie, Map, MapData, PerCpuArray};
use aya::programs::tc::{NlOptions, TcAttachOptions};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{EbpfLoader, Pod};

const VM_OWNERSHIP_SCHEMA_VERSION: u32 = 1;
const VM_OWNERSHIP_MANAGER: &str = "vmswitch";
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

/// Parses CLI arguments and executes one control-plane command.
pub fn run() -> Result<()> {
    app::run()
}

fn systemd_vm_units(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|unit| {
            unit.starts_with(node_runtime::VM_UNIT_PREFIX)
                && unit.ends_with(node_runtime::VM_UNIT_SUFFIX)
        })
        .map(str::to_owned)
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

#[derive(Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct VmOwnershipMetadata {
    schema_version: u32,
    managed_by: String,
    vm_id: String,
    unit: String,
    tap: String,
    tap_ifindex: u32,
    dataplane_vm_id: u32,
    tenant_id: u32,
    ipv4: Ipv4Addr,
    mac: String,
    api_socket: PathBuf,
}

impl VmOwnershipMetadata {
    fn new(vm: &DesiredVm, tap_ifindex: u32) -> Self {
        Self {
            schema_version: VM_OWNERSHIP_SCHEMA_VERSION,
            managed_by: VM_OWNERSHIP_MANAGER.to_owned(),
            vm_id: vm.vm_id.to_string(),
            unit: vm_unit(vm),
            tap: vm.tap.clone(),
            tap_ifindex,
            dataplane_vm_id: vm.dataplane_vm_id,
            tenant_id: vm.tenant_id,
            ipv4: vm.ipv4,
            mac: vm.mac.clone(),
            api_socket: vm_api_socket(vm),
        }
    }

    fn validate_for(&self, vm: &DesiredVm) -> Result<()> {
        if self.schema_version != VM_OWNERSHIP_SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported VM ownership schema_version {}",
                self.schema_version
            ));
        }
        if self.managed_by != VM_OWNERSHIP_MANAGER {
            return Err(anyhow!(
                "VM ownership metadata is not managed by {VM_OWNERSHIP_MANAGER}"
            ));
        }
        if self.vm_id != vm.vm_id.as_str()
            || self.unit != vm_unit(vm)
            || self.tap != vm.tap
            || self.dataplane_vm_id != vm.dataplane_vm_id
            || self.tenant_id != vm.tenant_id
            || self.ipv4 != vm.ipv4
            || parse_mac(&self.mac)? != parse_mac(&vm.mac)?
            || self.api_socket != vm_api_socket(vm)
        {
            return Err(anyhow!(
                "VM ownership metadata does not match desired identity for {}",
                vm.vm_id
            ));
        }
        Ok(())
    }
}

fn vm_unit(vm: &DesiredVm) -> String {
    node_runtime::vm_unit(&vm.vm_id)
}

fn vm_api_socket(vm: &DesiredVm) -> PathBuf {
    node_runtime::vm_api_socket(&vm.vm_id)
}

fn vm_ownership_path(vm: &DesiredVm) -> PathBuf {
    node_runtime::vm_ownership(&vm.vm_id)
}

fn read_vm_ownership(vm: &DesiredVm) -> Result<Option<VmOwnershipMetadata>> {
    let path = vm_ownership_path(vm);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read VM ownership metadata {}", path.display()))
        }
    };
    let metadata: VmOwnershipMetadata = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse VM ownership metadata {}", path.display()))?;
    metadata
        .validate_for(vm)
        .with_context(|| format!("validate VM ownership metadata {}", path.display()))?;
    Ok(Some(metadata))
}

fn write_vm_ownership(vm: &DesiredVm, tap_ifindex: u32) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = vm_ownership_path(vm);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(anyhow!(
            "refusing to replace existing VM ownership metadata: {}",
            path.display()
        ));
    }
    let parent = path.parent().expect("VM ownership path has a parent");
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create VM runtime directory {}", parent.display()))?;
    let metadata = VmOwnershipMetadata::new(vm, tap_ifindex);
    let mut temporary = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{}.owner.{}.{}",
            vm.vm_id,
            std::process::id(),
            attempt
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(mut file) => {
                let write_result = (|| -> Result<()> {
                    serde_json::to_writer_pretty(&mut file, &metadata)?;
                    file.write_all(b"\n")?;
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(error) = write_result {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(error).context("write temporary VM ownership metadata");
                }
                temporary = Some(candidate);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary VM ownership metadata"),
        }
    }
    let temporary = temporary.ok_or_else(|| anyhow!("could not reserve VM ownership metadata"))?;
    let mut published = false;
    let result = (|| -> Result<()> {
        std::fs::hard_link(&temporary, &path)
            .with_context(|| format!("publish VM ownership metadata {}", path.display()))?;
        published = true;
        std::fs::File::open(parent)?.sync_all()?;
        std::fs::remove_file(&temporary)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
        if published {
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::File::open(parent).and_then(|directory| directory.sync_all());
        }
    }
    result
}

fn remove_vm_ownership(vm: &DesiredVm) -> Result<()> {
    let path = vm_ownership_path(vm);
    match std::fs::remove_file(&path) {
        Ok(()) => {
            std::fs::File::open(path.parent().expect("VM ownership path has a parent"))?
                .sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("remove VM ownership metadata {}", path.display()))
        }
    }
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
        &format!(
            "{}*{}",
            node_runtime::VM_UNIT_PREFIX,
            node_runtime::VM_UNIT_SUFFIX
        ),
    ]);
    let units = systemd_vm_units(&command_stdout(list, "systemctl list-units")?);
    let mut observed = Vec::with_capacity(units.len());
    let vm_by_ifindex: Option<BpfHashMap<MapData, u32, VmMeta>> = open_pinned("vm_by_ifindex").ok();

    for unit in units {
        let vm_id = unit
            .strip_prefix(node_runtime::VM_UNIT_PREFIX)
            .and_then(|value| value.strip_suffix(node_runtime::VM_UNIT_SUFFIX))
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
            "--property=Description",
            "--property=Slice",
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
        let description = properties.get("Description").cloned().unwrap_or_default();
        let slice = properties.get("Slice").cloned().unwrap_or_default();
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
            description,
            slice,
            api_socket,
            api_responding,
            taps,
            issues,
        });
    }

    Ok(observed)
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

fn valid_tap_name(tap: &str) -> bool {
    !tap.is_empty()
        && tap.len() <= 15
        && tap
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn validate_desired_state(desired: &DesiredState) -> Result<()> {
    if desired.schema_version != CURRENT_DESIRED_SCHEMA_VERSION {
        return Err(anyhow!(
            "unsupported desired schema_version {}; expected {}",
            desired.schema_version,
            CURRENT_DESIRED_SCHEMA_VERSION
        ));
    }
    if desired.node.node_id.as_deref().is_some_and(|node_id| {
        node_id.is_empty()
            || node_id.len() > 128
            || !node_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    }) {
        return Err(anyhow!("invalid desired node_id"));
    }
    let mut network_ids = std::collections::HashSet::new();
    let mut network_bridges = std::collections::HashSet::new();
    for network in &desired.networks {
        network.validate()?;
        if !network_ids.insert(&network.network_id) {
            return Err(anyhow!(
                "duplicate desired network_id: {}",
                network.network_id
            ));
        }
        if !network_bridges.insert(&network.bridge) {
            return Err(anyhow!("duplicate desired bridge: {}", network.bridge));
        }
    }
    let absent_network_ids = desired
        .networks
        .iter()
        .filter(|network| !network.is_present())
        .map(|network| &network.network_id)
        .collect::<std::collections::HashSet<_>>();
    let absent_network_bridges = desired
        .networks
        .iter()
        .filter(|network| !network.is_present())
        .map(|network| network.bridge.as_str())
        .collect::<std::collections::HashSet<_>>();
    if let Some(overlay) = &desired.overlay {
        overlay.validate()?;
    }
    if let Some(remote_endpoints) = &desired.remote_endpoints {
        if !remote_endpoints.is_empty()
            && desired
                .overlay
                .as_ref()
                .is_some_and(|overlay| !overlay.is_present())
        {
            return Err(anyhow!(
                "remote endpoints cannot reference an overlay whose desired state is absent"
            ));
        }
        let local_vm_ips = desired
            .vms
            .iter()
            .filter(|vm| vm.is_present())
            .map(|vm| vm.ipv4)
            .collect::<std::collections::HashSet<_>>();
        let networks = desired
            .networks
            .iter()
            .map(|network| (&network.network_id, network))
            .collect::<std::collections::HashMap<_, _>>();
        let mut endpoint_ips = std::collections::HashSet::new();
        for endpoint in remote_endpoints {
            if !endpoint_ips.insert(endpoint.ipv4) {
                return Err(anyhow!(
                    "duplicate desired remote endpoint IPv4: {}",
                    endpoint.ipv4
                ));
            }
            if local_vm_ips.contains(&endpoint.ipv4) {
                return Err(anyhow!(
                    "remote endpoint IPv4 {} conflicts with a local VM",
                    endpoint.ipv4
                ));
            }
            let network = networks.get(&endpoint.network_ref).ok_or_else(|| {
                anyhow!(
                    "remote endpoint {} references unknown network {}",
                    endpoint.ipv4,
                    endpoint.network_ref
                )
            })?;
            if !network.is_present() {
                return Err(anyhow!(
                    "remote endpoint {} references absent network {}",
                    endpoint.ipv4,
                    endpoint.network_ref
                ));
            }
            if network.tenant_id.is_none() {
                return Err(anyhow!(
                    "remote endpoint {} requires tenant_id on network {}",
                    endpoint.ipv4,
                    endpoint.network_ref
                ));
            }
            if endpoint.ipv4.is_unspecified()
                || endpoint.ipv4.is_multicast()
                || endpoint.vtep.is_unspecified()
                || endpoint.vtep.is_multicast()
            {
                return Err(anyhow!(
                    "remote endpoint {} has an invalid unicast IPv4 or VTEP",
                    endpoint.ipv4
                ));
            }
        }
    }
    let mut volume_ids = std::collections::HashSet::new();
    let mut volume_device_ids = std::collections::HashSet::new();
    for volume in &desired.volumes {
        volume.validate()?;
        if !volume_ids.insert(&volume.volume_id) {
            return Err(anyhow!("duplicate desired volume_id: {}", volume.volume_id));
        }
        if !volume_device_ids.insert(volume.device_id) {
            return Err(anyhow!(
                "duplicate desired ublk device_id: {}",
                volume.device_id
            ));
        }
    }
    let absent_volume_devices = desired
        .volumes
        .iter()
        .filter(|volume| !volume.is_present())
        .map(volume::device_path)
        .collect::<std::collections::HashSet<_>>();

    let mut vm_ids = std::collections::HashSet::new();
    let mut dataplane_ids = std::collections::HashSet::new();
    let mut taps = std::collections::HashSet::new();
    let mut ipv4s = std::collections::HashSet::new();
    let mut macs = std::collections::HashSet::new();
    for vm in &desired.vms {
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
            if launch.bridge.is_some() == launch.network_ref.is_some() {
                return Err(anyhow!(
                    "launch for {} must specify exactly one of bridge or network_ref",
                    vm.vm_id
                ));
            }
            let bridge = launch.bridge_name().ok_or_else(|| {
                anyhow!(
                    "launch for {} references unknown network {}",
                    vm.vm_id,
                    launch
                        .network_ref
                        .as_ref()
                        .map_or("<missing>", |network_id| network_id.as_str())
                )
            })?;
            if !valid_tap_name(bridge) {
                return Err(anyhow!("invalid launch bridge for {}: {bridge}", vm.vm_id));
            }
            if launch
                .network_ref
                .as_ref()
                .is_some_and(|network_id| absent_network_ids.contains(network_id))
            {
                return Err(anyhow!(
                    "VM {} launch references a network whose desired state is absent",
                    vm.vm_id
                ));
            }
            if let Some(network_id) = &launch.network_ref {
                if let Some(tenant_id) = desired
                    .networks
                    .iter()
                    .find(|network| &network.network_id == network_id)
                    .and_then(|network| network.tenant_id)
                {
                    if tenant_id != vm.tenant_id {
                        return Err(anyhow!(
                            "VM {} tenant_id {} does not match network {} tenant_id {}",
                            vm.vm_id,
                            vm.tenant_id,
                            network_id,
                            tenant_id
                        ));
                    }
                }
            }
            if vm.is_present()
                && launch
                    .bridge
                    .as_deref()
                    .is_some_and(|bridge| absent_network_bridges.contains(bridge))
            {
                return Err(anyhow!(
                    "VM {} launch bridge belongs to a network whose desired state is absent",
                    vm.vm_id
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
                if disk.path.is_some() == disk.volume_ref.is_some() {
                    return Err(anyhow!(
                        "launch disk for {} must specify exactly one of path or volume_ref",
                        vm.vm_id
                    ));
                }
                let path = disk.effective_path().ok_or_else(|| {
                    anyhow!(
                        "launch disk for {} references unknown volume {}",
                        vm.vm_id,
                        disk.volume_ref
                            .as_ref()
                            .map_or("<missing>", |volume_id| volume_id.as_str())
                    )
                })?;
                validate_launch_path(&vm.vm_id, "disk", path)?;
                if vm.is_present() && absent_volume_devices.contains(path) {
                    return Err(anyhow!(
                        "VM {} launch disk references a volume whose desired state is absent: {}",
                        vm.vm_id,
                        path.display()
                    ));
                }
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
    validate_launch_prerequisites_allowing(
        vm,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
    )
}

fn validate_launch_prerequisites_allowing(
    vm: &DesiredVm,
    allowed_missing_disks: &std::collections::HashSet<PathBuf>,
    allowed_missing_bridges: &std::collections::HashSet<String>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let Some(launch) = &vm.launch else {
        return Ok(());
    };
    let bridge = launch
        .bridge_name()
        .ok_or_else(|| anyhow!("launch bridge for {} is unresolved", vm.vm_id))?;
    if !PathBuf::from("/sys/class/net").join(bridge).exists()
        && !allowed_missing_bridges.contains(bridge)
    {
        return Err(anyhow!(
            "launch bridge for {} does not exist: {}",
            vm.vm_id,
            bridge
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
        let path = disk
            .effective_path()
            .ok_or_else(|| anyhow!("launch disk for {} has no resolved path", vm.vm_id))?;
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && allowed_missing_disks.contains(path) =>
            {
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("stat launch disk for {}: {}", vm.vm_id, path.display())
                });
            }
        };
        if !metadata.is_file() && !metadata.file_type().is_block_device() {
            return Err(anyhow!(
                "launch disk is not a regular file or block device for {}: {}",
                vm.vm_id,
                path.display()
            ));
        }
    }
    Ok(())
}

fn validate_all_launch_prerequisites(desired: &DesiredState) -> Result<()> {
    for volume in desired.volumes.iter().filter(|volume| volume.is_present()) {
        volume::validate_prerequisites(volume)?;
    }
    let allowed_missing_disks = desired
        .volumes
        .iter()
        .filter(|volume| volume.is_present())
        .map(volume::device_path)
        .collect();
    let allowed_missing_bridges = desired
        .networks
        .iter()
        .filter(|network| network.is_present())
        .map(|network| network.bridge.clone())
        .collect();
    for vm in desired.vms.iter().filter(|vm| vm.is_present()) {
        validate_launch_prerequisites_allowing(
            vm,
            &allowed_missing_disks,
            &allowed_missing_bridges,
        )?;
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

fn should_observe_sg_policies(observed_vm_count: usize, sg_map_exists: bool) -> bool {
    observed_vm_count > 0 || sg_map_exists
}

fn pinned_map_exists(name: &str) -> Result<bool> {
    let path = node_runtime::bpf_pin_path(name);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("stat pinned map {}", path.display())),
    }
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
    if std::fs::symlink_metadata(vm_ownership_path(vm)).is_ok() {
        return Err(anyhow!(
            "VM {} has stale ownership metadata; refusing to launch over incomplete lifecycle state",
            vm.vm_id
        ));
    }

    let mut create = Command::new("ip");
    create.args(["tuntap", "add", "dev", &vm.tap, "mode", "tap"]);
    run_checked(create, &format!("create TAP {}", vm.tap))?;

    let mut registered_ifindex = None;
    let mut ownership_written = false;
    let result = (|| -> Result<()> {
        let bridge = launch
            .bridge_name()
            .ok_or_else(|| anyhow!("launch bridge for {} is unresolved", vm.vm_id))?;
        let mut master = Command::new("ip");
        master.args(["link", "set", &vm.tap, "master", bridge]);
        run_checked(master, &format!("add TAP {} to {bridge}", vm.tap))?;
        let mut up = Command::new("ip");
        up.args(["link", "set", &vm.tap, "up"]);
        run_checked(up, &format!("set TAP {} up", vm.tap))?;

        attach_from_vm(&vm.tap)?;
        let ifindex = register_vm(&vm.tap, vm.dataplane_vm_id, vm.tenant_id, vm.ipv4, &vm.mac)?;
        registered_ifindex = Some(ifindex);
        for cidr in &vm.egress_allow {
            allow_vm(vm.dataplane_vm_id, cidr)?;
        }

        let api_directory = PathBuf::from(node_runtime::RUNTIME_DIR);
        std::fs::create_dir_all(&api_directory)
            .with_context(|| format!("create {}", node_runtime::RUNTIME_DIR))?;
        let api_socket = vm_api_socket(vm);
        if api_socket.exists() {
            std::fs::remove_file(&api_socket)
                .with_context(|| format!("remove stale API socket {}", api_socket.display()))?;
        }
        write_vm_ownership(vm, ifindex)?;
        ownership_written = true;

        let mut start = Command::new("systemd-run");
        start
            .arg(format!("--unit={}", node_runtime::vm_unit(&vm.vm_id)))
            .arg("--slice=iaas.slice")
            .arg("--service-type=exec")
            .arg("--collect")
            .arg("--expand-environment=no")
            .arg("--property=Restart=no")
            .arg("--property=KillMode=mixed")
            .arg("--property=TimeoutStopSec=30s")
            .arg(format!("--description=IaaS VM {}", vm.vm_id));
        systemd_unit::harden(&mut start, "CAP_NET_ADMIN");
        start
            .arg("--")
            .arg(&launch.cloud_hypervisor)
            .arg("--api-socket")
            .arg(&api_socket)
            .arg("--firmware")
            .arg(&launch.firmware);
        for disk in &launch.disks {
            start.arg("--disk").arg(cloud_hypervisor_disk_arg(disk));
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
        if ownership_written {
            if let Err(error) = remove_vm_ownership(vm) {
                log::warn!(
                    "failed to roll back VM {} ownership metadata: {error:#}",
                    vm.vm_id
                );
            }
        }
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

fn cloud_hypervisor_disk_arg(disk: &DesiredDisk) -> String {
    let path = disk
        .effective_path()
        .expect("desired disk path must be validated before rendering");
    let mut value = format!("path={}", path.display());
    if let Some(image_type) = disk.image_type {
        value.push_str(",image_type=");
        value.push_str(image_type.as_str());
    }
    if disk.readonly {
        value.push_str(",readonly=on");
    }
    if disk.disable_io_uring {
        value.push_str(",_disable_io_uring=on");
    }
    if disk.disable_aio {
        value.push_str(",_disable_aio=on");
    }
    value
}

fn bpf_registration_matches(desired: &DesiredVm, actual: &ObservedBpfVm) -> Result<bool> {
    Ok(actual.vm_id == desired.dataplane_vm_id
        && actual.tenant_id == desired.tenant_id
        && actual.ipv4 == desired.ipv4
        && parse_mac(&actual.mac)? == parse_mac(&desired.mac)?)
}

fn validate_owned_vm_runtime(
    expected: &DesiredVm,
    actual: &ObservedVm,
    ownership: &VmOwnershipMetadata,
) -> Result<()> {
    if actual.unit != ownership.unit
        || actual.description != format!("IaaS VM {}", expected.vm_id)
        || actual.slice != "iaas.slice"
    {
        return Err(anyhow!(
            "VM {} systemd unit does not match vmswitch ownership",
            expected.vm_id
        ));
    }
    if actual.main_pid == 0 && actual.active_state != "active" {
        return Ok(());
    }
    if actual.active_state != "active" || actual.sub_state != "running" || actual.main_pid == 0 {
        return Err(anyhow!(
            "VM {} runtime state is {}/{} pid={}",
            expected.vm_id,
            actual.active_state,
            actual.sub_state,
            actual.main_pid
        ));
    }
    if actual.api_socket.as_deref() != Some(ownership.api_socket.to_string_lossy().as_ref()) {
        return Err(anyhow!(
            "VM {} process does not use its owned API socket",
            expected.vm_id
        ));
    }
    let tap = actual
        .taps
        .iter()
        .find(|tap| tap.name == ownership.tap)
        .ok_or_else(|| {
            anyhow!(
                "VM {} process does not use its owned TAP {}",
                expected.vm_id,
                ownership.tap
            )
        })?;
    if tap.ifindex != Some(ownership.tap_ifindex) {
        return Err(anyhow!(
            "VM {} TAP ifindex does not match ownership metadata",
            expected.vm_id
        ));
    }
    let registered = tap
        .bpf_vm
        .as_ref()
        .ok_or_else(|| anyhow!("VM {} TAP has no eBPF ownership identity", expected.vm_id))?;
    if !bpf_registration_matches(expected, registered)? {
        return Err(anyhow!(
            "VM {} TAP eBPF identity does not match desired state",
            expected.vm_id
        ));
    }
    Ok(())
}

fn cleanup_owned_vm(
    expected: &DesiredVm,
    ownership: &VmOwnershipMetadata,
    observed_sg: &ObservedSgPolicies,
) -> Result<()> {
    let tap_path = PathBuf::from("/sys/class/net").join(&expected.tap);
    let tap_exists = tap_path.exists();
    if tap_exists {
        let ifindex: u32 = std::fs::read_to_string(tap_path.join("ifindex"))
            .with_context(|| format!("read ifindex for owned TAP {}", expected.tap))?
            .trim()
            .parse()
            .with_context(|| format!("parse ifindex for owned TAP {}", expected.tap))?;
        if ifindex != ownership.tap_ifindex {
            return Err(anyhow!(
                "refusing to delete TAP {} with unexpected ifindex {} (owned {})",
                expected.tap,
                ifindex,
                ownership.tap_ifindex
            ));
        }
    }

    let vm_by_ifindex: BpfHashMap<_, u32, VmMeta> = open_pinned("vm_by_ifindex")?;
    match vm_by_ifindex.get(&ownership.tap_ifindex, 0) {
        Ok(actual) => {
            let actual = observed_bpf_vm(actual);
            if !bpf_registration_matches(expected, &actual)? {
                return Err(anyhow!(
                    "refusing to remove eBPF entry at ifindex {} with a different VM identity",
                    ownership.tap_ifindex
                ));
            }
        }
        Err(_) if tap_exists => {
            return Err(anyhow!(
                "refusing to delete TAP {} without its owned eBPF identity",
                expected.tap
            ));
        }
        Err(_) => {}
    }
    drop(vm_by_ifindex);

    let rules = observed_sg
        .get(&expected.dataplane_vm_id)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect::<Vec<_>>();
    apply_sg_diff(expected.dataplane_vm_id, &[], &rules)?;
    unregister_vm(ownership.tap_ifindex, expected.ipv4)?;
    if tap_exists {
        delete_tap(&expected.tap)?;
    }

    let api_socket = vm_api_socket(expected);
    match std::fs::symlink_metadata(&api_socket) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            std::fs::remove_file(&api_socket)
                .with_context(|| format!("remove VM API socket {}", api_socket.display()))?;
        }
        Ok(_) => {
            return Err(anyhow!(
                "refusing to remove non-socket VM API path {}",
                api_socket.display()
            ))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("stat VM API socket {}", api_socket.display()))
        }
    }
    remove_vm_ownership(expected)?;
    Ok(())
}

fn reconcile_absent_vm(
    expected: &DesiredVm,
    actual: Option<&ObservedVm>,
    observed_sg: &ObservedSgPolicies,
    apply: bool,
    changes: &mut Vec<ReconcileChange>,
    blockers: &mut Vec<String>,
) -> bool {
    let ownership = match read_vm_ownership(expected) {
        Ok(ownership) => ownership,
        Err(error) => {
            blockers.push(format!(
                "VM {} has invalid ownership metadata: {error:#}",
                expected.vm_id
            ));
            return false;
        }
    };

    if let Some(actual) = actual {
        let Some(ownership) = ownership.as_ref() else {
            blockers.push(format!(
                "VM {} runtime cannot be stopped without vmswitch ownership metadata",
                expected.vm_id
            ));
            return false;
        };
        if let Err(error) = validate_owned_vm_runtime(expected, actual, ownership) {
            blockers.push(format!(
                "VM {} runtime ownership could not be verified: {error:#}",
                expected.vm_id
            ));
            return false;
        }
        let mut applied = false;
        if apply {
            let result = (|| -> Result<()> {
                collect_systemd_unit(&ownership.unit)?;
                cleanup_owned_vm(expected, ownership, observed_sg)
            })();
            match result {
                Ok(()) => applied = true,
                Err(error) => {
                    blockers.push(format!("failed to remove VM {}: {error:#}", expected.vm_id))
                }
            }
        }
        changes.push(ReconcileChange {
            vm_id: expected.vm_id.clone(),
            resource: action::ResourceKind::VmRuntime,
            tap: expected.tap.clone(),
            reason: "desired VM state is absent; stop runtime and remove owned network resources"
                .to_owned(),
            applied,
        });
        return applied;
    }

    if let Some(ownership) = ownership.as_ref() {
        let mut applied = false;
        if apply {
            match cleanup_owned_vm(expected, ownership, observed_sg) {
                Ok(()) => applied = true,
                Err(error) => blockers.push(format!(
                    "failed to finish cleanup for VM {}: {error:#}",
                    expected.vm_id
                )),
            }
        }
        changes.push(ReconcileChange {
            vm_id: expected.vm_id.clone(),
            resource: action::ResourceKind::VmNetwork,
            tap: expected.tap.clone(),
            reason: "VM runtime is absent but owned cleanup metadata remains".to_owned(),
            applied,
        });
        return applied;
    }

    if PathBuf::from("/sys/class/net").join(&expected.tap).exists()
        || std::fs::symlink_metadata(vm_api_socket(expected)).is_ok()
    {
        blockers.push(format!(
            "VM {} runtime is absent but unowned TAP or API resources remain",
            expected.vm_id
        ));
    }
    false
}

#[cfg(test)]
fn reconcile(
    desired: &DesiredState,
    observed: &[ObservedVm],
    observed_sg: &ObservedSgPolicies,
    apply: bool,
) -> ReconcileReport {
    reconcile_with_deferred_vms(
        desired,
        observed,
        observed_sg,
        apply,
        &std::collections::HashSet::new(),
    )
}

fn reconcile_with_deferred_vms(
    desired: &DesiredState,
    observed: &[ObservedVm],
    observed_sg: &ObservedSgPolicies,
    apply: bool,
    deferred_vm_ids: &std::collections::HashSet<&str>,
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
        let actual = observed
            .iter()
            .find(|vm| vm.vm_id == expected.vm_id.as_str());
        if !expected.is_present() {
            awaiting_observation |= reconcile_absent_vm(
                expected,
                actual,
                observed_sg,
                apply,
                &mut changes,
                &mut blockers,
            );
            continue;
        }
        if deferred_vm_ids.contains(expected.vm_id.as_str()) {
            awaiting_observation = true;
            continue;
        }
        let Some(actual) = actual else {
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
                    resource: action::ResourceKind::VmRuntime,
                    tap: expected.tap.clone(),
                    reason: "systemd unit is missing; create TAP and start VM".to_owned(),
                    applied,
                });
            } else {
                blockers.push(format!(
                    "expected systemd unit {} is not running and has no launch specification",
                    node_runtime::vm_unit(&expected.vm_id)
                ));
            }
            continue;
        };
        if let Err(error) = read_vm_ownership(expected) {
            blockers.push(format!(
                "VM {} has invalid ownership metadata: {error:#}",
                expected.vm_id
            ));
            continue;
        }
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
                resource: action::ResourceKind::BpfVmRegistration,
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
                    resource: action::ResourceKind::TcAttachment,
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
                resource: action::ResourceKind::EgressPolicy,
                tap: expected.tap.clone(),
                reason: format_sg_diff(&additions, &removals),
                applied,
            });
        }
    }

    let converged =
        !awaiting_observation && blockers.is_empty() && changes.iter().all(|change| change.applied);
    let mut report = ReconcileReport {
        apply,
        converged,
        changes,
        volume_changes: Vec::new(),
        network_changes: Vec::new(),
        remote_endpoint_changes: Vec::new(),
        overlay_changes: Vec::new(),
        actions: Vec::new(),
        blockers,
    };
    report.actions = build_action_graph(desired, &report.changes, &[], &[], &[], &[], apply);
    report
}

fn build_action_graph(
    desired: &DesiredState,
    vm_changes: &[ReconcileChange],
    volume_changes: &[volume::ReconcileChange],
    network_changes: &[network::ReconcileChange],
    remote_endpoint_changes: &[remote_endpoint::ReconcileChange],
    overlay_changes: &[overlay::ReconcileChange],
    apply: bool,
) -> Vec<action::ActionNode> {
    use action::{ActionId, ActionNode, ActionState, ActionSubject, ResourceKind};

    let change_state = |applied: bool| {
        if applied {
            ActionState::Applied
        } else if apply {
            ActionState::Blocked
        } else {
            ActionState::Pending
        }
    };
    let mut states = volume_changes
        .iter()
        .map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Volume(change.volume_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        })
        .chain(vm_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Vm(change.vm_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .chain(network_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Network(change.network_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .chain(remote_endpoint_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::RemoteEndpoint(change.ipv4),
                    resource: ResourceKind::RemoteEndpoint,
                },
                change_state(change.applied),
            )
        }))
        .chain(overlay_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Overlay(change.overlay_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .collect::<std::collections::HashMap<_, _>>();

    let mut ids = Vec::new();
    for volume in &desired.volumes {
        for resource in [ResourceKind::VolumeBacking, ResourceKind::VolumeRuntime] {
            ids.push(ActionId {
                subject: ActionSubject::Volume(volume.volume_id.clone()),
                resource,
            });
        }
    }
    for network in &desired.networks {
        ids.push(ActionId {
            subject: ActionSubject::Network(network.network_id.clone()),
            resource: ResourceKind::NetworkBridge,
        });
    }
    if let Some(remote_endpoints) = &desired.remote_endpoints {
        ids.extend(remote_endpoints.iter().map(|endpoint| ActionId {
            subject: ActionSubject::RemoteEndpoint(endpoint.ipv4),
            resource: ResourceKind::RemoteEndpoint,
        }));
    }
    if let Some(overlay) = &desired.overlay {
        ids.push(ActionId {
            subject: ActionSubject::Overlay(overlay.overlay_id.clone()),
            resource: ResourceKind::OverlayRuntime,
        });
    }
    for vm in &desired.vms {
        ids.push(ActionId {
            subject: ActionSubject::Vm(vm.vm_id.clone()),
            resource: ResourceKind::VmRuntime,
        });
        if vm.is_present() {
            for resource in [
                ResourceKind::BpfVmRegistration,
                ResourceKind::TcAttachment,
                ResourceKind::EgressPolicy,
            ] {
                ids.push(ActionId {
                    subject: ActionSubject::Vm(vm.vm_id.clone()),
                    resource,
                });
            }
        }
    }
    ids.extend(states.keys().cloned());
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    let mut nodes = ids
        .into_iter()
        .map(|id| ActionNode {
            state: states.remove(&id).unwrap_or(ActionState::Satisfied),
            id,
            depends_on: Vec::new(),
        })
        .collect::<Vec<_>>();

    for node in &mut nodes {
        let candidates = match (&node.id.subject, node.id.resource) {
            (ActionSubject::Volume(volume_id), ResourceKind::VolumeRuntime) => vec![ActionId {
                subject: ActionSubject::Volume(volume_id.clone()),
                resource: ResourceKind::VolumeBacking,
            }],
            (ActionSubject::Vm(vm_id), ResourceKind::VmRuntime) => {
                let mut dependencies = Vec::new();
                if let Some(launch) = desired
                    .vms
                    .iter()
                    .find(|vm| &vm.vm_id == vm_id)
                    .and_then(|vm| vm.launch.as_ref())
                {
                    dependencies.extend(launch.disks.iter().filter_map(|disk| {
                        disk.volume_ref.clone().map(|volume_id| ActionId {
                            subject: ActionSubject::Volume(volume_id),
                            resource: ResourceKind::VolumeRuntime,
                        })
                    }));
                    if let Some(network_id) = launch.network_ref.clone() {
                        dependencies.push(ActionId {
                            subject: ActionSubject::Network(network_id),
                            resource: ResourceKind::NetworkBridge,
                        });
                    }
                }
                dependencies
            }
            (ActionSubject::Vm(vm_id), ResourceKind::VmNetwork) => vec![ActionId {
                subject: ActionSubject::Vm(vm_id.clone()),
                resource: ResourceKind::VmRuntime,
            }],
            (ActionSubject::RemoteEndpoint(ipv4), ResourceKind::RemoteEndpoint) => desired
                .remote_endpoints
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|endpoint| &endpoint.ipv4 == ipv4)
                .map(|endpoint| {
                    let mut dependencies = vec![ActionId {
                        subject: ActionSubject::Network(endpoint.network_ref.clone()),
                        resource: ResourceKind::NetworkBridge,
                    }];
                    if let Some(overlay) = &desired.overlay {
                        dependencies.push(ActionId {
                            subject: ActionSubject::Overlay(overlay.overlay_id.clone()),
                            resource: ResourceKind::OverlayRuntime,
                        });
                    }
                    dependencies
                })
                .unwrap_or_default(),
            (
                ActionSubject::Vm(vm_id),
                ResourceKind::BpfVmRegistration
                | ResourceKind::TcAttachment
                | ResourceKind::EgressPolicy,
            ) => {
                vec![ActionId {
                    subject: ActionSubject::Vm(vm_id.clone()),
                    resource: ResourceKind::VmRuntime,
                }]
            }
            _ => Vec::new(),
        };
        node.depends_on = candidates;
    }
    loop {
        let states = nodes
            .iter()
            .map(|node| (node.id.clone(), node.state))
            .collect::<std::collections::HashMap<_, _>>();
        let mut changed = false;
        for node in &mut nodes {
            if node.state == ActionState::Satisfied
                && node.depends_on.iter().any(|dependency| {
                    states.get(dependency).copied() != Some(ActionState::Satisfied)
                })
            {
                node.state = ActionState::Pending;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    debug_assert!(action::validate_graph(&nodes).is_ok());
    nodes
}

fn load_desired_state(desired_path: &std::path::Path) -> Result<DesiredState> {
    let bytes = std::fs::read(desired_path)
        .with_context(|| format!("read desired state {}", desired_path.display()))?;
    let mut desired: DesiredState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse desired state {}", desired_path.display()))?;
    desired.normalize();
    validate_desired_state(&desired)?;
    Ok(desired)
}

fn dependent_vm_ids<'a>(
    desired: &'a DesiredState,
    changed_volume_ids: &std::collections::HashSet<crate::identity::VolumeId>,
) -> std::collections::HashSet<&'a str> {
    let changed_volume_paths = desired
        .volumes
        .iter()
        .filter(|volume| changed_volume_ids.contains(&volume.volume_id))
        .map(volume::device_path)
        .collect::<std::collections::HashSet<_>>();
    desired
        .vms
        .iter()
        .filter(|vm| {
            vm.launch.as_ref().is_some_and(|launch| {
                launch.disks.iter().any(|disk| {
                    disk.volume_ref
                        .as_ref()
                        .is_some_and(|volume_id| changed_volume_ids.contains(volume_id))
                        || disk
                            .effective_path()
                            .is_some_and(|path| changed_volume_paths.contains(path))
                })
            })
        })
        .map(|vm| vm.vm_id.as_str())
        .collect()
}

fn network_dependent_vm_ids<'a>(
    desired: &'a DesiredState,
    changed_network_ids: &std::collections::HashSet<crate::identity::NetworkId>,
) -> std::collections::HashSet<&'a str> {
    let changed_bridges = desired
        .networks
        .iter()
        .filter(|network| changed_network_ids.contains(&network.network_id))
        .map(|network| network.bridge.as_str())
        .collect::<std::collections::HashSet<_>>();
    desired
        .vms
        .iter()
        .filter(|vm| {
            vm.launch.as_ref().is_some_and(|launch| {
                launch
                    .network_ref
                    .as_ref()
                    .is_some_and(|network_id| changed_network_ids.contains(network_id))
                    || launch
                        .bridge_name()
                        .is_some_and(|bridge| changed_bridges.contains(bridge))
            })
        })
        .map(|vm| vm.vm_id.as_str())
        .collect()
}

fn reconcile_from_path(
    desired_path: &std::path::Path,
    inventory_path: Option<&std::path::Path>,
    apply: bool,
) -> Result<ReconcileReport> {
    let _reconcile_guard = apply
        .then(|| reconcile_lock::Guard::acquire(&reconcile_lock::default_path()))
        .transpose()?;
    let desired = load_desired_state(desired_path)?;
    if apply {
        if let Some(expected_node_id) = desired.node.node_id.as_deref() {
            let local_node_id = inventory::local_node_id()?;
            if expected_node_id != local_node_id {
                return Err(anyhow!(
                    "desired state targets node {expected_node_id}, but local node is {local_node_id}"
                ));
            }
        }
        if let Some(inventory_path) = inventory_path {
            inventory::validate_existing(inventory_path, desired_path)?;
        }
    }
    let reconcile_journal = if apply {
        inventory_path
            .map(|inventory_path| runtime_journal::begin(inventory_path, desired_path))
            .transpose()?
    } else {
        None
    };
    let overlay_report = overlay::reconcile(desired.overlay.as_ref(), apply);
    let network_report = network::reconcile(&desired.networks, apply);
    let volume_report = volume::reconcile(&desired.volumes, apply);
    let deferred_remote_networks = network_report
        .changes
        .iter()
        .filter(|change| apply && !change.applied)
        .map(|change| change.network_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let overlay_ready = overlay_report.blockers.is_empty()
        && overlay_report.changes.iter().all(|change| change.applied);
    let remote_endpoint_report = if apply && !overlay_ready && desired.overlay.is_some() {
        remote_endpoint::reconcile(&desired, false, &deferred_remote_networks)
    } else {
        remote_endpoint::reconcile(&desired, apply, &deferred_remote_networks)
    };

    // A VM that references a volume changed in this cycle must wait for a new
    // observation. Unrelated VMs remain independently repairable.
    let changed_volume_ids = volume_report
        .changes
        .iter()
        .filter(|change| apply && change.applied)
        .map(|change| change.volume_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let changed_network_ids = network_report
        .changes
        .iter()
        .filter(|change| apply && change.applied)
        .map(|change| change.network_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let mut deferred_vm_ids = dependent_vm_ids(&desired, &changed_volume_ids);
    deferred_vm_ids.extend(network_dependent_vm_ids(&desired, &changed_network_ids));

    let observed = observe_vms()?;
    let observed_sg = if desired.vms.is_empty() {
        ObservedSgPolicies::new()
    } else {
        let sg_map_exists = pinned_map_exists("sg_allow")?;
        if should_observe_sg_policies(observed.len(), sg_map_exists) {
            observe_sg_policies()?
        } else {
            // An empty node has no pinned maps until launch_vm attaches the
            // datapath to its first TAP.  Treat that initial state as an empty
            // policy set, while still failing closed when a VM or stale map
            // already exists.
            ObservedSgPolicies::new()
        }
    };
    let mut report =
        reconcile_with_deferred_vms(&desired, &observed, &observed_sg, apply, &deferred_vm_ids);
    report.volume_changes = volume_report.changes;
    report.network_changes = network_report.changes;
    report.remote_endpoint_changes = remote_endpoint_report.changes;
    report.overlay_changes = overlay_report.changes;
    report.actions = build_action_graph(
        &desired,
        &report.changes,
        &report.volume_changes,
        &report.network_changes,
        &report.remote_endpoint_changes,
        &report.overlay_changes,
        apply,
    );
    report.blockers.extend(volume_report.blockers);
    report.blockers.extend(network_report.blockers);
    report.blockers.extend(remote_endpoint_report.blockers);
    report.blockers.extend(overlay_report.blockers);
    report.converged = report.converged
        && volume_report.converged
        && network_report.converged
        && remote_endpoint_report.converged
        && overlay_report.converged
        && report.blockers.is_empty();
    if apply && report.blockers.is_empty() {
        if let Some(inventory_path) = inventory_path {
            inventory::checkpoint(inventory_path, desired_path, &desired)?;
        }
    }
    if let Some(journal) = reconcile_journal {
        journal.finish(&report)?;
    }
    Ok(report)
}

fn cmd_reconcile(
    desired_path: &std::path::Path,
    inventory_path: Option<&std::path::Path>,
    apply: bool,
    json: bool,
) -> Result<()> {
    let report = reconcile_from_path(desired_path, inventory_path, apply)?;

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
        for change in &report.network_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: network {} {} on {} ({})",
                change.network_id, change.resource, change.bridge, change.reason
            );
        }
        for change in &report.remote_endpoint_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: remote endpoint {} ({})",
                change.ipv4, change.reason
            );
        }
        for change in &report.overlay_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: overlay {} {} on {} ({})",
                change.overlay_id, change.resource, change.device, change.reason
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
    let desired = load_desired_state(from)?;
    validate_all_launch_prerequisites(&desired)?;
    let bytes = serde_json::to_vec_pretty(&desired)?;
    atomic_file::replace_json(out, &bytes, false)
}

fn cmd_write_desired(from: &std::path::Path, out: &std::path::Path) -> Result<()> {
    atomic_write_desired(from, out)?;
    println!("updated desired state {}", out.display());
    Ok(())
}

fn cmd_agent(
    desired_path: &std::path::Path,
    inventory_path: Option<&std::path::Path>,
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
        let tick = match reconcile_from_path(desired_path, inventory_path, true) {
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
    if devs.is_empty() && vxlan.is_none() {
        return Err(anyhow!("attach requires at least one --dev or --vxlan"));
    }
    std::fs::create_dir_all(node_runtime::BPF_PIN_DIR).ok();
    dataplane_manifest::prepare(std::path::Path::new(node_runtime::BPF_PIN_DIR), BPF_OBJ)?;

    let mut ebpf = EbpfLoader::new()
        .map_pin_path(node_runtime::BPF_PIN_DIR)
        .load(BPF_OBJ)
        .context("failed to load BPF object")?;

    // 未指定フィールドは既存値を保持する。TC drift修復の `attach --dev`
    // がnode-wide VXLAN設定を0へ戻さないために必要。
    {
        let map = ebpf
            .map_mut("dataplane_config")
            .ok_or_else(|| anyhow!("map dataplane_config not found"))?;
        dataplane_config::update_loaded(
            map,
            vxlan.as_deref().map(ifindex_of).transpose()?,
            uplink.as_deref().map(ifindex_of).transpose()?,
        )?;
    }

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

    log::info!("maps pinned under {}", node_runtime::BPF_PIN_DIR);
    dataplane_manifest::activate(BPF_OBJ)?;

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
    dataplane_manifest::validate(std::path::Path::new(node_runtime::BPF_PIN_DIR), BPF_OBJ)?;
    let path = node_runtime::bpf_pin_path(name);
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
    remote_endpoint::register(tenant, ip, vtep)?;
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
    use crate::volume::DesiredVolume;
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
    fn parses_systemd_vm_units() {
        let units = systemd_vm_units(
            "iaas-vm-one.service loaded active running VM one\nother.service loaded active running Other\niaas-vm-two.service loaded active running VM two\n",
        );
        assert_eq!(units, ["iaas-vm-one.service", "iaas-vm-two.service"]);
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
            schema_version: CURRENT_DESIRED_SCHEMA_VERSION,
            node: DesiredNode::default(),
            networks: Vec::new(),
            overlay: None,
            remote_endpoints: None,
            volumes: Vec::new(),
            vms: vec![DesiredVm {
                vm_id: "vm001".parse().unwrap(),
                dataplane_vm_id: 1,
                tenant_id: 7,
                ipv4: Ipv4Addr::new(172, 30, 0, 11),
                mac: "52:54:00:00:00:11".to_owned(),
                tap: "tap-vm001".to_owned(),
                egress_allow: Vec::new(),
                launch: None,
                state: DesiredVmState::Present,
            }],
        }
    }

    fn desired_volume_fixture() -> DesiredVolume {
        DesiredVolume {
            volume_id: "root-volume".parse().unwrap(),
            device_id: 0,
            rublk: PathBuf::from("/usr/local/bin/rublk"),
            backing_file: PathBuf::from("/var/lib/iaas/volumes/root.raw"),
            source_template: None,
            capacity_bytes: None,
            logical_block_size: None,
            buffered_io: false,
            state: volume::DesiredVolumeState::Present,
            deletion_policy: volume::DeletionPolicy::Retain,
        }
    }

    fn observed_fixture(tenant_id: u32) -> Vec<ObservedVm> {
        vec![ObservedVm {
            vm_id: "vm001".to_owned(),
            unit: "iaas-vm-vm001.service".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            main_pid: 42,
            description: "IaaS VM vm001".to_owned(),
            slice: "iaas.slice".to_owned(),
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
    fn empty_node_does_not_require_sg_map_before_first_vm_launch() {
        assert!(!should_observe_sg_policies(0, false));
    }

    #[test]
    fn existing_vm_or_sg_map_requires_fail_closed_observation() {
        assert!(should_observe_sg_policies(1, false));
        assert!(should_observe_sg_policies(0, true));
    }

    #[test]
    fn vm_ownership_metadata_validates_desired_identity() {
        let desired = &desired_fixture().vms[0];
        let mut ownership = VmOwnershipMetadata::new(desired, 4);
        ownership.validate_for(desired).unwrap();
        ownership.tap = "another-tap".to_owned();
        assert!(ownership.validate_for(desired).is_err());
    }

    #[test]
    fn owned_vm_runtime_requires_expected_systemd_slice() {
        let desired = &desired_fixture().vms[0];
        let ownership = VmOwnershipMetadata::new(desired, 4);
        let mut observed = observed_fixture(7).remove(0);
        validate_owned_vm_runtime(desired, &observed, &ownership).unwrap();
        observed.slice = "system.slice".to_owned();
        assert!(validate_owned_vm_runtime(desired, &observed, &ownership).is_err());
    }

    #[test]
    fn absent_vm_without_runtime_or_owned_resources_converges() {
        let mut desired = desired_fixture();
        desired.vms[0].vm_id = format!("absent-unit-test-{}", std::process::id())
            .parse()
            .unwrap();
        desired.vms[0].tap = format!("tap-abs-{}", std::process::id() % 10000);
        desired.vms[0].state = DesiredVmState::Absent;
        let report = reconcile(&desired, &[], &ObservedSgPolicies::new(), false);
        assert!(report.converged);
        assert!(report.changes.is_empty());
        assert!(report.blockers.is_empty());
    }

    #[test]
    fn absent_running_vm_without_ownership_is_blocked() {
        let suffix = std::process::id() % 10000;
        let mut desired = desired_fixture();
        desired.vms[0].vm_id = format!("unowned-absent-{suffix}").parse().unwrap();
        desired.vms[0].tap = format!("tap-uno-{suffix}");
        desired.vms[0].state = DesiredVmState::Absent;
        let mut observed = observed_fixture(7).remove(0);
        observed.vm_id = desired.vms[0].vm_id.to_string();
        observed.unit = vm_unit(&desired.vms[0]);
        observed.description = format!("IaaS VM {}", desired.vms[0].vm_id);
        observed.api_socket = Some(vm_api_socket(&desired.vms[0]).display().to_string());
        observed.taps[0].name = desired.vms[0].tap.clone();
        let report = reconcile(&desired, &[observed], &ObservedSgPolicies::new(), false);
        assert!(!report.converged);
        assert!(report.changes.is_empty());
        assert!(report.blockers[0].contains("without vmswitch ownership"));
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
        assert_eq!(
            report.changes[0].resource,
            action::ResourceKind::TcAttachment
        );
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
                path: Some(PathBuf::from("/var/lib/iaas/vm001.raw")),
                volume_ref: None,
                resolved_path: None,
                image_type: None,
                readonly: false,
                disable_io_uring: false,
                disable_aio: false,
            }],
            bridge: Some("br-iaas".to_owned()),
            network_ref: None,
            resolved_bridge: None,
            cpus: 2,
            memory_mib: 1024,
        });
        assert!(validate_desired_state(&desired).is_ok());

        let report = reconcile(&desired, &[], &ObservedSgPolicies::new(), false);
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, action::ResourceKind::VmRuntime);
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn reconcile_keeps_other_vm_drift_repairable_when_one_is_missing() {
        let mut desired = desired_fixture();
        desired.vms.insert(
            0,
            DesiredVm {
                vm_id: "vm002".parse().unwrap(),
                dataplane_vm_id: 2,
                tenant_id: 7,
                ipv4: Ipv4Addr::new(172, 30, 0, 12),
                mac: "52:54:00:00:00:12".to_owned(),
                tap: "tap-vm002".to_owned(),
                egress_allow: Vec::new(),
                launch: None,
                state: DesiredVmState::Present,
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
        assert_eq!(report.changes[0].vm_id.as_str(), "vm001");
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
        assert_eq!(
            report.changes[0].resource,
            action::ResourceKind::EgressPolicy
        );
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
        assert_eq!(
            report.changes[0].resource,
            action::ResourceKind::EgressPolicy
        );
        assert_eq!(report.changes[0].reason, "add=[] remove=[10.0.0.0/8]");
        assert!(!report.changes[0].applied);
    }

    #[test]
    fn desired_state_rejects_duplicate_identity() {
        let mut desired = desired_fixture();
        desired.vms.push(DesiredVm {
            vm_id: "vm002".parse().unwrap(),
            dataplane_vm_id: 1,
            tenant_id: 7,
            ipv4: Ipv4Addr::new(172, 30, 0, 12),
            mac: "52:54:00:00:00:12".to_owned(),
            tap: "tap-vm002".to_owned(),
            egress_allow: Vec::new(),
            launch: None,
            state: DesiredVmState::Present,
        });
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn desired_state_rejects_duplicate_volume_identity() {
        let mut desired = desired_fixture();
        desired.volumes = vec![desired_volume_fixture(), desired_volume_fixture()];
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[1].volume_id = "data-volume".parse().unwrap();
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
    fn desired_state_validates_volume_capacity() {
        let mut desired = desired_fixture();
        desired.volumes = vec![desired_volume_fixture()];

        desired.volumes[0].capacity_bytes = Some(10 * 1024 * 1024 * 1024);
        assert!(validate_desired_state(&desired).is_ok());

        desired.volumes[0].capacity_bytes = Some(0);
        assert!(validate_desired_state(&desired).is_err());

        desired.volumes[0].capacity_bytes = Some(513);
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn renders_cloud_hypervisor_disk_backend_flags() {
        let disk = DesiredDisk {
            path: Some(PathBuf::from("/dev/ublkb0")),
            volume_ref: None,
            resolved_path: None,
            image_type: Some(model::DesiredDiskImageType::Raw),
            readonly: true,
            disable_io_uring: true,
            disable_aio: true,
        };
        assert_eq!(
            cloud_hypervisor_disk_arg(&disk),
            "path=/dev/ublkb0,image_type=raw,readonly=on,_disable_io_uring=on,_disable_aio=on"
        );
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
    fn desired_state_rejects_vm_reference_to_absent_volume() {
        let mut desired = desired_fixture();
        let mut volume = desired_volume_fixture();
        volume.state = volume::DesiredVolumeState::Absent;
        desired.volumes.push(volume);
        desired.vms[0].launch = Some(DesiredLaunch {
            cloud_hypervisor: PathBuf::from("/usr/bin/cloud-hypervisor"),
            firmware: PathBuf::from("/var/lib/iaas/firmware.fd"),
            disks: vec![DesiredDisk {
                path: Some(PathBuf::from("/dev/ublkb0")),
                volume_ref: None,
                resolved_path: None,
                image_type: None,
                readonly: false,
                disable_io_uring: false,
                disable_aio: false,
            }],
            bridge: Some("br-iaas".to_owned()),
            network_ref: None,
            resolved_bridge: None,
            cpus: 1,
            memory_mib: 512,
        });
        let error = validate_desired_state(&desired).unwrap_err();
        assert!(error.to_string().contains("desired state is absent"));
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
        let mut desired = DesiredState {
            schema_version: CURRENT_DESIRED_SCHEMA_VERSION,
            node: DesiredNode::default(),
            networks: Vec::new(),
            overlay: None,
            remote_endpoints: None,
            volumes: vec![DesiredVolume {
                volume_id: "future-root".parse().unwrap(),
                device_id,
                rublk,
                backing_file: directory.join("future.raw"),
                source_template: Some(source),
                capacity_bytes: None,
                logical_block_size: Some(512),
                buffered_io: false,
                state: volume::DesiredVolumeState::Present,
                deletion_policy: volume::DeletionPolicy::Retain,
            }],
            vms: vec![DesiredVm {
                vm_id: "future-vm".parse().unwrap(),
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
                        path: None,
                        volume_ref: Some("future-root".parse().unwrap()),
                        resolved_path: None,
                        image_type: None,
                        readonly: false,
                        disable_io_uring: false,
                        disable_aio: false,
                    }],
                    bridge: Some("lo".to_owned()),
                    network_ref: None,
                    resolved_bridge: None,
                    cpus: 1,
                    memory_mib: 128,
                }),
                state: DesiredVmState::Present,
            }],
        };

        desired.normalize();
        assert_eq!(
            desired.vms[0].launch.as_ref().unwrap().disks[0].effective_path(),
            Some(std::path::Path::new(&format!("/dev/ublkb{device_id}")))
        );
        validate_all_launch_prerequisites(&desired).unwrap();

        desired.vms[0].launch.as_mut().unwrap().disks[0].volume_ref =
            Some("missing-volume".parse().unwrap());
        desired.normalize();
        assert!(validate_desired_state(&desired).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn desired_state_rejects_duplicate_network_identity() {
        let mut desired = desired_fixture();
        desired.vms.push(DesiredVm {
            vm_id: "vm002".parse().unwrap(),
            dataplane_vm_id: 2,
            tenant_id: 7,
            ipv4: Ipv4Addr::new(172, 30, 0, 11),
            mac: "52:54:00:00:00:12".to_owned(),
            tap: "tap-vm002".to_owned(),
            egress_allow: Vec::new(),
            launch: None,
            state: DesiredVmState::Present,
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
        assert_eq!(written.schema_version, CURRENT_DESIRED_SCHEMA_VERSION);
        assert_eq!(written.node, DesiredNode::default());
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
    fn desired_state_rejects_unknown_schema_and_invalid_node_identity() {
        let mut desired = desired_fixture();
        desired.schema_version = CURRENT_DESIRED_SCHEMA_VERSION + 1;
        assert!(validate_desired_state(&desired).is_err());

        desired.schema_version = CURRENT_DESIRED_SCHEMA_VERSION;
        desired.node.node_id = Some("invalid/node".to_owned());
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn action_graph_orders_vm_dataplane_after_runtime() {
        let desired = desired_fixture();
        let changes = vec![
            ReconcileChange {
                vm_id: "vm001".parse().unwrap(),
                resource: action::ResourceKind::VmRuntime,
                tap: "tap-vm001".to_owned(),
                reason: "runtime".to_owned(),
                applied: true,
            },
            ReconcileChange {
                vm_id: "vm001".parse().unwrap(),
                resource: action::ResourceKind::TcAttachment,
                tap: "tap-vm001".to_owned(),
                reason: "dataplane".to_owned(),
                applied: false,
            },
        ];
        let graph = build_action_graph(&desired, &changes, &[], &[], &[], &[], true);
        assert!(action::validate_graph(&graph).is_ok());
        let runtime = graph
            .iter()
            .find(|node| node.id.resource == action::ResourceKind::VmRuntime)
            .unwrap();
        let tc = graph
            .iter()
            .find(|node| node.id.resource == action::ResourceKind::TcAttachment)
            .unwrap();
        assert_eq!(runtime.state, action::ActionState::Applied);
        assert_eq!(tc.state, action::ActionState::Blocked);
        assert_eq!(tc.depends_on, vec![runtime.id.clone()]);
    }

    #[test]
    fn deferred_volume_consumer_does_not_block_an_unrelated_vm_plan() {
        let mut desired = desired_fixture();
        let mut vm002 = desired.vms[0].clone();
        vm002.vm_id = "vm002".parse().unwrap();
        vm002.dataplane_vm_id = 2;
        vm002.ipv4 = Ipv4Addr::new(172, 30, 0, 12);
        vm002.mac = "52:54:00:00:00:12".to_owned();
        vm002.tap = "tap-vm002".to_owned();
        desired.vms.push(vm002);

        let vm001 = observed_fixture(7).remove(0);
        let mut vm002 = observed_fixture(8).remove(0);
        vm002.vm_id = "vm002".to_owned();
        vm002.unit = "iaas-vm-vm002.service".to_owned();
        vm002.description = "IaaS VM vm002".to_owned();
        vm002.api_socket = Some("/run/iaas/vm002.sock".to_owned());
        vm002.taps[0].name = "tap-vm002".to_owned();
        vm002.taps[0].bpf_vm.as_mut().unwrap().vm_id = 2;
        vm002.taps[0].bpf_vm.as_mut().unwrap().ipv4 = Ipv4Addr::new(172, 30, 0, 12);
        vm002.taps[0].bpf_vm.as_mut().unwrap().mac = "52:54:00:00:00:12".to_owned();

        let deferred = std::collections::HashSet::from(["vm001"]);
        let report = reconcile_with_deferred_vms(
            &desired,
            &[vm001, vm002],
            &ObservedSgPolicies::new(),
            false,
            &deferred,
        );
        assert!(report
            .changes
            .iter()
            .any(|change| change.vm_id.as_str() == "vm002"));
        assert!(report
            .changes
            .iter()
            .all(|change| change.vm_id.as_str() != "vm001"));
        assert!(!report.converged);
    }

    #[test]
    fn volume_dependency_matches_typed_and_legacy_disk_references() {
        let mut desired = desired_fixture();
        desired.volumes.push(desired_volume_fixture());
        desired.vms[0].launch = Some(DesiredLaunch {
            cloud_hypervisor: PathBuf::from("/vmm"),
            firmware: PathBuf::from("/firmware"),
            disks: vec![DesiredDisk {
                path: None,
                volume_ref: Some("root-volume".parse().unwrap()),
                resolved_path: None,
                image_type: None,
                readonly: false,
                disable_io_uring: false,
                disable_aio: false,
            }],
            bridge: Some("br-test".to_owned()),
            network_ref: None,
            resolved_bridge: None,
            cpus: 1,
            memory_mib: 128,
        });
        desired.normalize();
        let changed = std::collections::HashSet::from(["root-volume".parse().unwrap()]);
        assert_eq!(
            dependent_vm_ids(&desired, &changed),
            std::collections::HashSet::from(["vm001"])
        );

        let disk = &mut desired.vms[0].launch.as_mut().unwrap().disks[0];
        disk.path = Some(PathBuf::from("/dev/ublkb0"));
        disk.volume_ref = None;
        desired.normalize();
        assert_eq!(
            dependent_vm_ids(&desired, &changed),
            std::collections::HashSet::from(["vm001"])
        );
    }

    #[test]
    fn resolves_typed_network_reference_to_bridge() {
        let mut desired = desired_fixture();
        desired.networks.push(network::DesiredNetwork {
            network_id: "tenant-a".parse().unwrap(),
            bridge: "br-tenant-a".to_owned(),
            tenant_id: Some(7),
            mtu: Some(1500),
            state: network::DesiredNetworkState::Present,
        });
        desired.vms[0].launch = Some(DesiredLaunch {
            cloud_hypervisor: PathBuf::from("/vmm"),
            firmware: PathBuf::from("/firmware"),
            disks: vec![DesiredDisk {
                path: Some(PathBuf::from("/disk")),
                volume_ref: None,
                resolved_path: None,
                image_type: None,
                readonly: false,
                disable_io_uring: false,
                disable_aio: false,
            }],
            bridge: None,
            network_ref: Some("tenant-a".parse().unwrap()),
            resolved_bridge: None,
            cpus: 1,
            memory_mib: 128,
        });
        desired.normalize();
        assert_eq!(
            desired.vms[0].launch.as_ref().unwrap().bridge_name(),
            Some("br-tenant-a")
        );
        assert!(validate_desired_state(&desired).is_ok());

        desired.vms[0].launch.as_mut().unwrap().network_ref =
            Some("missing-network".parse().unwrap());
        desired.normalize();
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn validates_authoritative_remote_endpoints() {
        let mut desired = desired_fixture();
        desired.networks.push(network::DesiredNetwork {
            network_id: "tenant-a".parse().unwrap(),
            bridge: "br-tenant-a".to_owned(),
            tenant_id: Some(7),
            mtu: Some(1500),
            state: network::DesiredNetworkState::Present,
        });
        desired.remote_endpoints = Some(vec![remote_endpoint::DesiredRemoteEndpoint {
            network_ref: "tenant-a".parse().unwrap(),
            ipv4: Ipv4Addr::new(10, 0, 0, 99),
            vtep: Ipv4Addr::new(192, 0, 2, 20),
        }]);
        desired.normalize();
        assert!(validate_desired_state(&desired).is_ok());

        desired
            .remote_endpoints
            .as_mut()
            .unwrap()
            .push(remote_endpoint::DesiredRemoteEndpoint {
                network_ref: "tenant-a".parse().unwrap(),
                ipv4: Ipv4Addr::new(10, 0, 0, 99),
                vtep: Ipv4Addr::new(192, 0, 2, 21),
            });
        assert!(validate_desired_state(&desired).is_err());

        desired.remote_endpoints = Some(vec![remote_endpoint::DesiredRemoteEndpoint {
            network_ref: "tenant-a".parse().unwrap(),
            ipv4: Ipv4Addr::new(172, 30, 0, 11),
            vtep: Ipv4Addr::new(192, 0, 2, 20),
        }]);
        assert!(validate_desired_state(&desired).is_err());
    }

    #[test]
    fn agent_rejects_zero_interval_before_observing() {
        assert!(cmd_agent(
            std::path::Path::new("/does/not/matter"),
            None,
            0,
            None,
            false
        )
        .is_err());
    }
}
