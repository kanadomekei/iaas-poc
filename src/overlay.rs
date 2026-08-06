// SPDX-License-Identifier: Apache-2.0

use crate::action::ResourceKind;
use crate::command::{checked, stdout};
use crate::identity::OverlayId;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

const OWNERSHIP_SCHEMA_VERSION: u32 = 1;
const OWNERSHIP_MANAGER: &str = "vmswitch";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesiredOverlayState {
    #[default]
    Present,
    Absent,
}

impl DesiredOverlayState {
    fn is_present(&self) -> bool {
        *self == Self::Present
    }
}

fn default_destination_port() -> u16 {
    4789
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredOverlay {
    pub(crate) overlay_id: OverlayId,
    pub(crate) device: String,
    #[serde(default = "default_destination_port")]
    pub(crate) destination_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) local_vtep: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "DesiredOverlayState::is_present")]
    pub(crate) state: DesiredOverlayState,
}

impl DesiredOverlay {
    pub(crate) fn is_present(&self) -> bool {
        self.state == DesiredOverlayState::Present
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.device.is_empty()
            || self.device.len() > 15
            || !self
                .device
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(anyhow!(
                "invalid VXLAN device for overlay {}: {}",
                self.overlay_id,
                self.device
            ));
        }
        if self.destination_port == 0 {
            return Err(anyhow!(
                "overlay {} destination_port must be non-zero",
                self.overlay_id
            ));
        }
        if self.mtu.is_some_and(|mtu| !(576..=65_535).contains(&mtu)) {
            return Err(anyhow!(
                "overlay {} MTU must be between 576 and 65535",
                self.overlay_id
            ));
        }
        if self
            .local_vtep
            .is_some_and(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(anyhow!(
                "overlay {} has invalid local_vtep",
                self.overlay_id
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ownership {
    schema_version: u32,
    managed_by: String,
    overlay_id: OverlayId,
    device: String,
}

impl Ownership {
    fn validate(&self, desired: &DesiredOverlay) -> Result<()> {
        if self.schema_version != OWNERSHIP_SCHEMA_VERSION
            || self.managed_by != OWNERSHIP_MANAGER
            || self.overlay_id != desired.overlay_id
            || self.device != desired.device
        {
            return Err(anyhow!(
                "overlay ownership metadata does not match {}",
                desired.overlay_id
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileChange {
    pub(crate) overlay_id: OverlayId,
    pub(crate) resource: ResourceKind,
    pub(crate) device: String,
    pub(crate) reason: String,
    pub(crate) applied: bool,
}

pub(crate) struct ReconcileReport {
    pub(crate) converged: bool,
    pub(crate) changes: Vec<ReconcileChange>,
    pub(crate) blockers: Vec<String>,
}

fn ownership_path(desired: &DesiredOverlay) -> PathBuf {
    Path::new("/run/iaas").join(format!(
        "overlay-{}.vmswitch-owner.json",
        desired.overlay_id
    ))
}

fn read_ownership(desired: &DesiredOverlay) -> Result<Option<Ownership>> {
    let path = ownership_path(desired);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let ownership: Ownership = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse overlay ownership {}", path.display()))?;
    ownership.validate(desired)?;
    Ok(Some(ownership))
}

fn device_path(desired: &DesiredOverlay) -> PathBuf {
    Path::new("/sys/class/net").join(&desired.device)
}

fn ifindex(desired: &DesiredOverlay) -> Result<u32> {
    std::fs::read_to_string(device_path(desired).join("ifindex"))
        .with_context(|| format!("read {} ifindex", desired.device))?
        .trim()
        .parse()
        .context("parse VXLAN ifindex")
}

fn observed_mtu(desired: &DesiredOverlay) -> Option<u32> {
    std::fs::read_to_string(device_path(desired).join("mtu"))
        .ok()
        .and_then(|value| value.trim().parse().ok())
}

fn is_vxlan(desired: &DesiredOverlay) -> bool {
    std::fs::read_to_string(device_path(desired).join("uevent"))
        .is_ok_and(|uevent| uevent.lines().any(|line| line == "DEVTYPE=vxlan"))
}

fn parse_transport(output: &str) -> Result<(u16, Option<Ipv4Addr>)> {
    // Some iproute2 builds emit malformed JSON for collect-metadata VXLAN
    // (`"id":0fan-map`). The stable text tokens are safer to consume here.
    let tokens = output.split_whitespace().collect::<Vec<_>>();
    let value_after = |key: &str| {
        tokens
            .iter()
            .position(|token| *token == key)
            .and_then(|index| tokens.get(index + 1).copied())
    };
    let destination_port = value_after("dstport")
        .ok_or_else(|| anyhow!("ip link output has no VXLAN dstport"))?
        .parse()
        .context("parse VXLAN dstport")?;
    let local_vtep = value_after("local")
        .filter(|value| *value != "any")
        .map(str::parse)
        .transpose()
        .context("parse VXLAN local VTEP")?;
    Ok((destination_port, local_vtep))
}

fn observed_transport(desired: &DesiredOverlay) -> Result<(u16, Option<Ipv4Addr>)> {
    let mut command = Command::new("ip");
    command.args(["-d", "link", "show", "dev", &desired.device]);
    parse_transport(&stdout(
        command,
        &format!("observe VXLAN transport for {}", desired.device),
    )?)
}

fn tc_attached(desired: &DesiredOverlay) -> Result<bool> {
    let mut command = Command::new("tc");
    command.args(["-j", "filter", "show", "dev", &desired.device, "ingress"]);
    let filters: serde_json::Value = serde_json::from_str(&stdout(
        command,
        &format!("observe from_overlay on {}", desired.device),
    )?)?;
    let filters = filters
        .as_array()
        .ok_or_else(|| anyhow!("tc filter output is not an array"))?;
    Ok(filters.iter().any(|filter| {
        filter.pointer("/options/bpf_name").and_then(|v| v.as_str()) == Some("from_overlay")
            || filter.pointer("/options/name").and_then(|v| v.as_str()) == Some("from_overlay")
            || filter
                .pointer("/options/prog/name")
                .and_then(|v| v.as_str())
                == Some("from_overlay")
    }))
}

fn set_mtu(desired: &DesiredOverlay, mtu: u32) -> Result<()> {
    let mut command = Command::new("ip");
    command.args(["link", "set", &desired.device, "mtu", &mtu.to_string()]);
    checked(command, &format!("set VXLAN {} MTU", desired.device))
}

fn create_link(desired: &DesiredOverlay) -> Result<()> {
    let mut command = Command::new("ip");
    command.args([
        "link",
        "add",
        "name",
        &desired.device,
        "type",
        "vxlan",
        "external",
        "dstport",
        &desired.destination_port.to_string(),
    ]);
    if let Some(local_vtep) = desired.local_vtep {
        command.args(["local", &local_vtep.to_string()]);
    }
    checked(command, &format!("create VXLAN {}", desired.device))?;
    if let Some(mtu) = desired.mtu {
        set_mtu(desired, mtu)?;
    }
    let mut up = Command::new("ip");
    up.args(["link", "set", &desired.device, "up"]);
    checked(up, &format!("set VXLAN {} up", desired.device))
}

fn attach(desired: &DesiredOverlay) -> Result<()> {
    let executable = std::env::current_exe().context("resolve vmswitch executable")?;
    let mut command = Command::new(executable);
    command.args(["attach", "--vxlan", &desired.device]);
    checked(command, &format!("attach eBPF to VXLAN {}", desired.device))
}

fn write_ownership(desired: &DesiredOverlay) -> Result<()> {
    let ownership = Ownership {
        schema_version: OWNERSHIP_SCHEMA_VERSION,
        managed_by: OWNERSHIP_MANAGER.to_owned(),
        overlay_id: desired.overlay_id.clone(),
        device: desired.device.clone(),
    };
    crate::atomic_file::replace_json(
        &ownership_path(desired),
        &serde_json::to_vec_pretty(&ownership)?,
        true,
    )
}

fn delete_link(desired: &DesiredOverlay) -> Result<()> {
    let mut command = Command::new("ip");
    command.args(["link", "delete", &desired.device]);
    checked(command, &format!("delete VXLAN {}", desired.device))
}

fn config_matches(desired: &DesiredOverlay) -> bool {
    crate::dataplane_config::read()
        .is_ok_and(|config| ifindex(desired).is_ok_and(|index| config.vxlan_ifindex == index))
}

pub(crate) fn reconcile(desired: Option<&DesiredOverlay>, apply: bool) -> ReconcileReport {
    let Some(desired) = desired else {
        return ReconcileReport {
            converged: true,
            changes: Vec::new(),
            blockers: Vec::new(),
        };
    };
    let mut report = ReconcileReport {
        converged: true,
        changes: Vec::new(),
        blockers: Vec::new(),
    };
    let exists = device_path(desired).exists();
    let ownership = match read_ownership(desired) {
        Ok(ownership) => ownership,
        Err(error) => {
            report.blockers.push(format!(
                "overlay {} ownership is invalid: {error:#}",
                desired.overlay_id
            ));
            report.converged = false;
            return report;
        }
    };

    if !desired.is_present() {
        let config_is_set = if Path::new("/sys/fs/bpf/vmswitch/dataplane_config").exists() {
            match crate::dataplane_config::read() {
                Ok(config) => config.vxlan_ifindex != 0,
                Err(error) => {
                    report.blockers.push(format!(
                        "failed to observe dataplane config for overlay {}: {error:#}",
                        desired.overlay_id
                    ));
                    report.converged = false;
                    return report;
                }
            }
        } else {
            false
        };
        if exists && ownership.is_none() {
            report.blockers.push(format!(
                "refusing to delete unowned VXLAN {} for overlay {}",
                desired.device, desired.overlay_id
            ));
        } else if exists || ownership.is_some() || config_is_set {
            let mut applied = false;
            if apply {
                let result = (|| -> Result<()> {
                    if exists {
                        delete_link(desired)?;
                    }
                    if Path::new("/sys/fs/bpf/vmswitch/dataplane_config").exists() {
                        crate::dataplane_config::set_vxlan_ifindex(0)?;
                    }
                    if ownership.is_some() {
                        std::fs::remove_file(ownership_path(desired))?;
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => applied = true,
                    Err(error) => report.blockers.push(format!(
                        "failed to delete overlay {}: {error:#}",
                        desired.overlay_id
                    )),
                }
            }
            report.changes.push(ReconcileChange {
                overlay_id: desired.overlay_id.clone(),
                resource: ResourceKind::OverlayRuntime,
                device: desired.device.clone(),
                reason: "desired overlay state is absent".to_owned(),
                applied,
            });
        }
        report.converged =
            report.blockers.is_empty() && report.changes.iter().all(|change| change.applied);
        return report;
    }

    if exists && !is_vxlan(desired) {
        report.blockers.push(format!(
            "overlay {} interface {} exists but is not VXLAN",
            desired.overlay_id, desired.device
        ));
        report.converged = false;
        return report;
    }

    let mtu_differs = exists
        && desired
            .mtu
            .is_some_and(|expected| observed_mtu(desired) != Some(expected));
    let transport_differs = if exists {
        match observed_transport(desired) {
            Ok((destination_port, local_vtep)) => {
                destination_port != desired.destination_port || local_vtep != desired.local_vtep
            }
            Err(error) => {
                report.blockers.push(format!(
                    "failed to observe overlay {} transport: {error:#}",
                    desired.overlay_id
                ));
                report.converged = false;
                return report;
            }
        }
    } else {
        false
    };
    if (mtu_differs || transport_differs) && ownership.is_none() {
        report.blockers.push(format!(
            "refusing to change transport or MTU of unowned VXLAN {}",
            desired.device
        ));
        report.converged = false;
        return report;
    }
    let attachment_missing = !exists || !tc_attached(desired).unwrap_or(false);
    let config_differs = !exists || !config_matches(desired);
    if !exists || mtu_differs || transport_differs || attachment_missing || config_differs {
        let mut reasons = Vec::new();
        if !exists {
            reasons.push("VXLAN device is missing");
        }
        if mtu_differs {
            reasons.push("VXLAN MTU differs");
        }
        if transport_differs {
            reasons.push("VXLAN transport differs");
        }
        if attachment_missing {
            reasons.push("from_overlay is not attached");
        }
        if config_differs {
            reasons.push("dataplane VXLAN ifindex differs");
        }
        let mut applied = false;
        if apply {
            let result = (|| -> Result<()> {
                if transport_differs {
                    delete_link(desired)?;
                    create_link(desired)?;
                } else if !exists {
                    create_link(desired)?;
                } else if let Some(mtu) = desired.mtu.filter(|_| mtu_differs) {
                    set_mtu(desired, mtu)?;
                }
                if attachment_missing || config_differs || !exists || transport_differs {
                    attach(desired)?;
                }
                if ownership.is_none() && !exists {
                    write_ownership(desired)?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => applied = true,
                Err(error) => {
                    if !exists || transport_differs {
                        let _ = delete_link(desired);
                    }
                    report.blockers.push(format!(
                        "failed to reconcile overlay {}: {error:#}",
                        desired.overlay_id
                    ));
                }
            }
        }
        report.changes.push(ReconcileChange {
            overlay_id: desired.overlay_id.clone(),
            resource: ResourceKind::OverlayRuntime,
            device: desired.device.clone(),
            reason: reasons.join(", "),
            applied,
        });
    }
    report.converged =
        report.blockers.is_empty() && report.changes.iter().all(|change| change.applied);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_overlay_identity_and_transport() {
        let mut overlay = DesiredOverlay {
            overlay_id: "primary".parse().unwrap(),
            device: "vxlan0".to_owned(),
            destination_port: 4789,
            local_vtep: Some(Ipv4Addr::new(192, 0, 2, 10)),
            mtu: Some(1450),
            state: DesiredOverlayState::Present,
        };
        assert!(overlay.validate().is_ok());
        overlay.destination_port = 0;
        assert!(overlay.validate().is_err());
    }

    #[test]
    fn parses_iproute2_vxlan_transport() {
        let output = "vxlan id 0 local 192.0.2.10 dev eth0 dstport 4789";
        assert_eq!(
            parse_transport(output).unwrap(),
            (4789, Some(Ipv4Addr::new(192, 0, 2, 10)))
        );
        let any = "vxlan external local any dstport 8472";
        assert_eq!(parse_transport(any).unwrap(), (8472, None));
    }
}
