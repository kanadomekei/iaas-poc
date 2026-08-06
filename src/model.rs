// SPDX-License-Identifier: Apache-2.0

use crate::action::ResourceKind;
use crate::identity::{NetworkId, VmId, VolumeId};
use crate::network::DesiredNetwork;
use crate::remote_endpoint::DesiredRemoteEndpoint;
use crate::volume::{DesiredVolume, ReconcileChange as VolumeReconcileChange};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;

pub(crate) const CURRENT_DESIRED_SCHEMA_VERSION: u32 = 2;

fn legacy_desired_schema_version() -> u32 {
    1
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredNode {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) node_id: Option<String>,
}

#[derive(Debug, PartialEq, Serialize)]
pub(crate) struct ObservedBpfVm {
    pub(crate) vm_id: u32,
    pub(crate) tenant_id: u32,
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) mac: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredState {
    #[serde(default = "legacy_desired_schema_version")]
    pub(crate) schema_version: u32,
    #[serde(default)]
    pub(crate) node: DesiredNode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) networks: Vec<DesiredNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) overlay: Option<crate::overlay::DesiredOverlay>,
    /// `None` preserves CLI-managed remote entries. `Some` makes the list
    /// authoritative, including `Some(vec![])` which removes every entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remote_endpoints: Option<Vec<DesiredRemoteEndpoint>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) volumes: Vec<DesiredVolume>,
    pub(crate) vms: Vec<DesiredVm>,
}

impl DesiredState {
    pub(crate) fn normalize(&mut self) {
        if self.schema_version == 1 {
            self.schema_version = CURRENT_DESIRED_SCHEMA_VERSION;
        }
        let volume_paths = self
            .volumes
            .iter()
            .map(|volume| (volume.volume_id.clone(), crate::volume::device_path(volume)))
            .collect::<std::collections::HashMap<_, _>>();
        let network_bridges = self
            .networks
            .iter()
            .map(|network| (network.network_id.clone(), network.bridge.clone()))
            .collect::<std::collections::HashMap<_, _>>();
        for disk in self
            .vms
            .iter_mut()
            .filter_map(|vm| vm.launch.as_mut())
            .flat_map(|launch| &mut launch.disks)
        {
            disk.resolved_path = disk
                .volume_ref
                .as_ref()
                .and_then(|volume_id| volume_paths.get(volume_id).cloned());
        }
        for launch in self.vms.iter_mut().filter_map(|vm| vm.launch.as_mut()) {
            launch.resolved_bridge = launch
                .network_ref
                .as_ref()
                .and_then(|network_id| network_bridges.get(network_id).cloned());
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredVm {
    pub(crate) vm_id: VmId,
    pub(crate) dataplane_vm_id: u32,
    pub(crate) tenant_id: u32,
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) mac: String,
    pub(crate) tap: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) egress_allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) launch: Option<DesiredLaunch>,
    #[serde(default, skip_serializing_if = "DesiredVmState::is_present")]
    pub(crate) state: DesiredVmState,
}

impl DesiredVm {
    pub(crate) fn is_present(&self) -> bool {
        self.state == DesiredVmState::Present
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesiredVmState {
    #[default]
    Present,
    Absent,
}

impl DesiredVmState {
    fn is_present(&self) -> bool {
        *self == Self::Present
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredLaunch {
    pub(crate) cloud_hypervisor: PathBuf,
    pub(crate) firmware: PathBuf,
    pub(crate) disks: Vec<DesiredDisk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bridge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) network_ref: Option<NetworkId>,
    #[serde(skip)]
    pub(crate) resolved_bridge: Option<String>,
    pub(crate) cpus: u16,
    pub(crate) memory_mib: u64,
}

impl DesiredLaunch {
    pub(crate) fn bridge_name(&self) -> Option<&str> {
        self.resolved_bridge.as_deref().or(self.bridge.as_deref())
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredDisk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) volume_ref: Option<VolumeId>,
    #[serde(skip)]
    pub(crate) resolved_path: Option<PathBuf>,
    #[serde(default)]
    pub(crate) image_type: Option<DesiredDiskImageType>,
    #[serde(default)]
    pub(crate) readonly: bool,
    #[serde(default)]
    pub(crate) disable_io_uring: bool,
    #[serde(default)]
    pub(crate) disable_aio: bool,
}

impl DesiredDisk {
    pub(crate) fn effective_path(&self) -> Option<&std::path::Path> {
        self.resolved_path.as_deref().or(self.path.as_deref())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum DesiredDiskImageType {
    Raw,
    Qcow2,
    Vhd,
    Vhdx,
}

impl DesiredDiskImageType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Qcow2 => "qcow2",
            Self::Vhd => "vhd",
            Self::Vhdx => "vhdx",
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileChange {
    pub(crate) vm_id: VmId,
    pub(crate) resource: ResourceKind,
    pub(crate) tap: String,
    pub(crate) reason: String,
    pub(crate) applied: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileReport {
    pub(crate) apply: bool,
    pub(crate) converged: bool,
    pub(crate) changes: Vec<ReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) volume_changes: Vec<VolumeReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) network_changes: Vec<crate::network::ReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) remote_endpoint_changes: Vec<crate::remote_endpoint::ReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) overlay_changes: Vec<crate::overlay::ReconcileChange>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) actions: Vec<crate::action::ActionNode>,
    pub(crate) blockers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AgentTick {
    pub(crate) iteration: u64,
    pub(crate) converged: bool,
    pub(crate) report: Option<ReconcileReport>,
    pub(crate) error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ObservedTap {
    pub(crate) name: String,
    pub(crate) exists: bool,
    pub(crate) ifindex: Option<u32>,
    pub(crate) operstate: Option<String>,
    pub(crate) bpf_vm: Option<ObservedBpfVm>,
    pub(crate) tc_from_vm_attached: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tc_observation_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ObservedVm {
    pub(crate) vm_id: String,
    pub(crate) unit: String,
    pub(crate) active_state: String,
    pub(crate) sub_state: String,
    pub(crate) main_pid: u32,
    pub(crate) description: String,
    pub(crate) slice: String,
    pub(crate) api_socket: Option<String>,
    pub(crate) api_responding: bool,
    pub(crate) taps: Vec<ObservedTap>,
    pub(crate) issues: Vec<String>,
}

impl ObservedVm {
    pub(crate) fn healthy(&self) -> bool {
        self.issues.is_empty()
    }
}
