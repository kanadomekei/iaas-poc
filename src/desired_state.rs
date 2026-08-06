// SPDX-License-Identifier: Apache-2.0

use crate::model::*;
use anyhow::{anyhow, Context, Result};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn valid_tap_name(tap: &str) -> bool {
    !tap.is_empty()
        && tap.len() <= 15
        && tap
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

pub(crate) fn validate(desired: &DesiredState) -> Result<()> {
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
    validate_remote_endpoints(desired)?;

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
        .map(crate::volume::device_path)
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
        let mac =
            crate::parse_mac(&vm.mac).with_context(|| format!("invalid MAC for {}", vm.vm_id))?;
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
            crate::parse_sg_key(vm.dataplane_vm_id, cidr)
                .with_context(|| format!("invalid egress_allow for {}", vm.vm_id))?;
        }
        validate_vm_launch(
            vm,
            desired,
            &absent_network_ids,
            &absent_network_bridges,
            &absent_volume_devices,
        )?;
    }
    Ok(())
}

fn validate_remote_endpoints(desired: &DesiredState) -> Result<()> {
    let Some(remote_endpoints) = &desired.remote_endpoints else {
        return Ok(());
    };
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
    Ok(())
}

fn validate_vm_launch(
    vm: &DesiredVm,
    desired: &DesiredState,
    absent_network_ids: &std::collections::HashSet<&crate::identity::NetworkId>,
    absent_network_bridges: &std::collections::HashSet<&str>,
    absent_volume_devices: &std::collections::HashSet<PathBuf>,
) -> Result<()> {
    let Some(launch) = &vm.launch else {
        return Ok(());
    };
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
    Ok(())
}

fn validate_launch_path(vm_id: &str, kind: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() || path.to_string_lossy().contains(',') {
        return Err(anyhow!(
            "launch {kind} must be an absolute path without commas for {vm_id}: {}",
            path.display()
        ));
    }
    Ok(())
}

pub(crate) fn validate_launch_prerequisites(vm: &DesiredVm) -> Result<()> {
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

pub(crate) fn validate_all_launch_prerequisites(desired: &DesiredState) -> Result<()> {
    for volume in desired.volumes.iter().filter(|volume| volume.is_present()) {
        crate::volume::validate_prerequisites(volume)?;
    }
    let allowed_missing_disks = desired
        .volumes
        .iter()
        .filter(|volume| volume.is_present())
        .map(crate::volume::device_path)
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

pub(crate) fn load(path: &Path) -> Result<DesiredState> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read desired state {}", path.display()))?;
    let mut desired: DesiredState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse desired state {}", path.display()))?;
    desired.normalize();
    validate(&desired)?;
    Ok(desired)
}
