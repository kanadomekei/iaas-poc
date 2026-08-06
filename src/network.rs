// SPDX-License-Identifier: Apache-2.0

use crate::action::ResourceKind;
use crate::command::checked;
use crate::identity::NetworkId;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

const OWNERSHIP_SCHEMA_VERSION: u32 = 1;
const OWNERSHIP_MANAGER: &str = "vmswitch";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DesiredNetworkState {
    #[default]
    Present,
    Absent,
}

impl DesiredNetworkState {
    fn is_present(&self) -> bool {
        *self == Self::Present
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredNetwork {
    pub(crate) network_id: NetworkId,
    pub(crate) bridge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tenant_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "DesiredNetworkState::is_present")]
    pub(crate) state: DesiredNetworkState,
}

impl DesiredNetwork {
    pub(crate) fn is_present(&self) -> bool {
        self.state == DesiredNetworkState::Present
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.bridge.is_empty()
            || self.bridge.len() > 15
            || !self
                .bridge
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(anyhow!(
                "invalid bridge name for network {}: {}",
                self.network_id,
                self.bridge
            ));
        }
        if self.mtu.is_some_and(|mtu| !(576..=65_535).contains(&mtu)) {
            return Err(anyhow!(
                "network {} MTU must be between 576 and 65535",
                self.network_id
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
    network_id: NetworkId,
    bridge: String,
}

impl Ownership {
    fn validate(&self, desired: &DesiredNetwork) -> Result<()> {
        if self.schema_version != OWNERSHIP_SCHEMA_VERSION
            || self.managed_by != OWNERSHIP_MANAGER
            || self.network_id != desired.network_id
            || self.bridge != desired.bridge
        {
            return Err(anyhow!(
                "network ownership metadata does not match {}",
                desired.network_id
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileChange {
    pub(crate) network_id: NetworkId,
    pub(crate) resource: ResourceKind,
    pub(crate) bridge: String,
    pub(crate) reason: String,
    pub(crate) applied: bool,
}

pub(crate) struct ReconcileReport {
    pub(crate) converged: bool,
    pub(crate) changes: Vec<ReconcileChange>,
    pub(crate) blockers: Vec<String>,
}

fn ownership_path(network: &DesiredNetwork) -> PathBuf {
    PathBuf::from("/run/iaas").join(format!(
        "network-{}.vmswitch-owner.json",
        network.network_id
    ))
}

fn read_ownership(network: &DesiredNetwork) -> Result<Option<Ownership>> {
    let path = ownership_path(network);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let ownership: Ownership = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse network ownership {}", path.display()))?;
    ownership.validate(network)?;
    Ok(Some(ownership))
}

fn bridge_path(network: &DesiredNetwork) -> PathBuf {
    Path::new("/sys/class/net").join(&network.bridge)
}

fn observed_mtu(network: &DesiredNetwork) -> Option<u32> {
    std::fs::read_to_string(bridge_path(network).join("mtu"))
        .ok()
        .and_then(|mtu| mtu.trim().parse().ok())
}

fn create(network: &DesiredNetwork) -> Result<()> {
    let mut add = Command::new("ip");
    add.args(["link", "add", "name", &network.bridge, "type", "bridge"]);
    checked(add, &format!("create bridge {}", network.bridge))?;
    let result = (|| -> Result<()> {
        if let Some(mtu) = network.mtu {
            set_mtu(network, mtu)?;
        }
        let mut up = Command::new("ip");
        up.args(["link", "set", &network.bridge, "up"]);
        checked(up, &format!("set bridge {} up", network.bridge))?;
        let ownership = Ownership {
            schema_version: OWNERSHIP_SCHEMA_VERSION,
            managed_by: OWNERSHIP_MANAGER.to_owned(),
            network_id: network.network_id.clone(),
            bridge: network.bridge.clone(),
        };
        crate::atomic_file::replace_json(
            &ownership_path(network),
            &serde_json::to_vec_pretty(&ownership)?,
            true,
        )
    })();
    if result.is_err() {
        let _ = delete_bridge(network);
    }
    result
}

fn set_mtu(network: &DesiredNetwork, mtu: u32) -> Result<()> {
    let mut command = Command::new("ip");
    command.args(["link", "set", &network.bridge, "mtu", &mtu.to_string()]);
    checked(command, &format!("set bridge {} MTU", network.bridge))
}

fn delete_bridge(network: &DesiredNetwork) -> Result<()> {
    let mut command = Command::new("ip");
    command.args(["link", "delete", &network.bridge]);
    checked(command, &format!("delete bridge {}", network.bridge))
}

pub(crate) fn reconcile(desired: &[DesiredNetwork], apply: bool) -> ReconcileReport {
    let mut report = ReconcileReport {
        converged: true,
        changes: Vec::new(),
        blockers: Vec::new(),
    };
    for network in desired {
        let path = bridge_path(network);
        let exists = path.exists();
        let is_bridge = path.join("bridge").is_dir();
        let ownership = match read_ownership(network) {
            Ok(ownership) => ownership,
            Err(error) => {
                report.blockers.push(format!(
                    "network {} ownership is invalid: {error:#}",
                    network.network_id
                ));
                continue;
            }
        };

        if !network.is_present() {
            if !exists {
                if ownership.is_some() && apply {
                    let _ = std::fs::remove_file(ownership_path(network));
                }
                continue;
            }
            if ownership.is_none() {
                report.blockers.push(format!(
                    "refusing to delete unowned bridge {} for network {}",
                    network.bridge, network.network_id
                ));
                continue;
            }
            let mut applied = false;
            if apply {
                match delete_bridge(network).and_then(|()| {
                    std::fs::remove_file(ownership_path(network)).context("remove network owner")
                }) {
                    Ok(()) => applied = true,
                    Err(error) => report.blockers.push(format!(
                        "failed to delete network {}: {error:#}",
                        network.network_id
                    )),
                }
            }
            report.changes.push(ReconcileChange {
                network_id: network.network_id.clone(),
                resource: ResourceKind::NetworkBridge,
                bridge: network.bridge.clone(),
                reason: "desired network state is absent".to_owned(),
                applied,
            });
            continue;
        }

        if !exists {
            let mut applied = false;
            if apply {
                match create(network) {
                    Ok(()) => applied = true,
                    Err(error) => report.blockers.push(format!(
                        "failed to create network {}: {error:#}",
                        network.network_id
                    )),
                }
            }
            report.changes.push(ReconcileChange {
                network_id: network.network_id.clone(),
                resource: ResourceKind::NetworkBridge,
                bridge: network.bridge.clone(),
                reason: "bridge is missing".to_owned(),
                applied,
            });
            continue;
        }
        if !is_bridge {
            report.blockers.push(format!(
                "network {} interface {} exists but is not a bridge",
                network.network_id, network.bridge
            ));
            continue;
        }
        if let Some(expected_mtu) = network.mtu {
            if observed_mtu(network) != Some(expected_mtu) {
                if ownership.is_none() {
                    report.blockers.push(format!(
                        "refusing to change MTU of unowned bridge {}",
                        network.bridge
                    ));
                    continue;
                }
                let mut applied = false;
                if apply {
                    match set_mtu(network, expected_mtu) {
                        Ok(()) => applied = true,
                        Err(error) => report.blockers.push(format!(
                            "failed to update network {} MTU: {error:#}",
                            network.network_id
                        )),
                    }
                }
                report.changes.push(ReconcileChange {
                    network_id: network.network_id.clone(),
                    resource: ResourceKind::NetworkBridge,
                    bridge: network.bridge.clone(),
                    reason: format!("bridge MTU differs from {expected_mtu}"),
                    applied,
                });
            }
        }
    }
    report.converged =
        report.blockers.is_empty() && report.changes.iter().all(|change| change.applied);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bridge_identity_and_mtu() {
        let mut network = DesiredNetwork {
            network_id: "tenant-a".parse().unwrap(),
            bridge: "br-tenant-a".to_owned(),
            tenant_id: Some(7),
            mtu: Some(1500),
            state: DesiredNetworkState::Present,
        };
        assert!(network.validate().is_ok());
        network.bridge = "bridge-name-is-too-long".to_owned();
        assert!(network.validate().is_err());
        network.bridge = "br-a".to_owned();
        network.mtu = Some(100);
        assert!(network.validate().is_err());
    }

    #[test]
    fn plans_a_missing_bridge_without_mutating_host_state() {
        let network = DesiredNetwork {
            network_id: "dry-run".parse().unwrap(),
            bridge: format!("br-n{}", std::process::id() % 1_000_000),
            tenant_id: Some(7),
            mtu: Some(1500),
            state: DesiredNetworkState::Present,
        };
        let report = reconcile(&[network], false);
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes.len(), 1);
        assert_eq!(report.changes[0].resource, ResourceKind::NetworkBridge);
        assert!(!report.changes[0].applied);
    }
}
