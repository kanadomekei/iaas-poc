// SPDX-License-Identifier: Apache-2.0

use crate::model::DesiredState;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: u32 = 2;
const LEGACY_SCHEMA_VERSION: u32 = 1;
const MANAGER: &str = "vmswitch";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredCheckpoint {
    file: String,
    sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NodeInventory {
    schema_version: u32,
    managed_by: String,
    node_id: String,
    generation: u64,
    desired_path: PathBuf,
    updated_at_unix_secs: u64,
    desired_checkpoint: DesiredCheckpoint,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LegacyNodeInventory {
    schema_version: u32,
    managed_by: String,
    node_id: String,
    generation: u64,
    desired_path: PathBuf,
    updated_at_unix_secs: u64,
    desired: DesiredState,
}

struct LoadedInventory {
    generation: u64,
    desired: DesiredState,
    legacy: bool,
}

impl NodeInventory {
    fn validate(&self, node_id: &str, desired_path: &Path) -> Result<()> {
        validate_header(
            self.schema_version,
            &self.managed_by,
            &self.node_id,
            &self.desired_path,
            node_id,
            desired_path,
        )?;
        if self.desired_checkpoint.sha256.len() != 64
            || !self
                .desired_checkpoint
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(anyhow!("node inventory has an invalid checkpoint digest"));
        }
        Ok(())
    }
}

fn validate_header(
    schema_version: u32,
    managed_by: &str,
    inventory_node_id: &str,
    inventory_desired_path: &Path,
    node_id: &str,
    desired_path: &Path,
) -> Result<()> {
    if !matches!(schema_version, LEGACY_SCHEMA_VERSION | SCHEMA_VERSION) {
        return Err(anyhow!(
            "unsupported node inventory schema_version {schema_version}"
        ));
    }
    if managed_by != MANAGER {
        return Err(anyhow!("node inventory is not managed by {MANAGER}"));
    }
    if inventory_node_id != node_id {
        return Err(anyhow!(
            "node inventory belongs to another node: expected {node_id}, got {inventory_node_id}"
        ));
    }
    if inventory_desired_path != desired_path {
        return Err(anyhow!(
            "node inventory desired_path mismatch: expected {}, got {}",
            desired_path.display(),
            inventory_desired_path.display()
        ));
    }
    Ok(())
}

pub(crate) fn local_node_id() -> Result<String> {
    let node_id = std::fs::read_to_string("/etc/machine-id")
        .context("read node identity from /etc/machine-id")?
        .trim()
        .to_owned();
    if node_id.is_empty() || !node_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(anyhow!("invalid /etc/machine-id"));
    }
    Ok(node_id)
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn checkpoint_path(inventory_path: &Path, file: &str) -> Result<PathBuf> {
    let relative = Path::new(file);
    if relative.components().count() != 1
        || !matches!(relative.components().next(), Some(Component::Normal(_)))
    {
        return Err(anyhow!("invalid desired checkpoint file: {file}"));
    }
    let parent = inventory_path
        .parent()
        .ok_or_else(|| anyhow!("node inventory has no parent"))?;
    Ok(parent.join(relative))
}

fn read_checkpoint(inventory_path: &Path, checkpoint: &DesiredCheckpoint) -> Result<DesiredState> {
    let path = checkpoint_path(inventory_path, &checkpoint.file)?;
    let metadata = std::fs::symlink_metadata(&path)
        .with_context(|| format!("stat desired checkpoint {}", path.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(anyhow!(
            "desired checkpoint must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    let bytes = std::fs::read(&path)
        .with_context(|| format!("read desired checkpoint {}", path.display()))?;
    let actual_digest = sha256(&bytes);
    if actual_digest != checkpoint.sha256 {
        return Err(anyhow!(
            "desired checkpoint digest mismatch for {}",
            path.display()
        ));
    }
    let mut desired: DesiredState = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse desired checkpoint {}", path.display()))?;
    desired.normalize();
    Ok(desired)
}

fn read(path: &Path, node_id: &str, desired_path: &Path) -> Result<Option<LoadedInventory>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("read node inventory {}", path.display()))
        }
    };
    let schema_version = serde_json::from_slice::<serde_json::Value>(&bytes)
        .context("parse node inventory envelope")?
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| anyhow!("node inventory has no schema_version"))?;
    match schema_version as u32 {
        LEGACY_SCHEMA_VERSION => {
            let mut inventory: LegacyNodeInventory = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse legacy node inventory {}", path.display()))?;
            validate_header(
                inventory.schema_version,
                &inventory.managed_by,
                &inventory.node_id,
                &inventory.desired_path,
                node_id,
                desired_path,
            )?;
            inventory.desired.normalize();
            Ok(Some(LoadedInventory {
                generation: inventory.generation,
                desired: inventory.desired,
                legacy: true,
            }))
        }
        SCHEMA_VERSION => {
            let inventory: NodeInventory = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse node inventory {}", path.display()))?;
            inventory.validate(node_id, desired_path)?;
            let desired = read_checkpoint(path, &inventory.desired_checkpoint)?;
            Ok(Some(LoadedInventory {
                generation: inventory.generation,
                desired,
                legacy: false,
            }))
        }
        other => Err(anyhow!("unsupported node inventory schema_version {other}")),
    }
}

fn validate_paths(path: &Path, desired_path: &Path) -> Result<()> {
    if !path.is_absolute() || !desired_path.is_absolute() {
        return Err(anyhow!(
            "inventory and desired paths must be absolute: inventory={}, desired={}",
            path.display(),
            desired_path.display()
        ));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(anyhow!(
                "node inventory must be a regular non-symlink file: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn checkpoint(path: &Path, desired_path: &Path, desired: &DesiredState) -> Result<bool> {
    validate_paths(path, desired_path)?;
    let node_id = local_node_id()?;
    let previous = read(path, &node_id, desired_path)
        .with_context(|| format!("validate node inventory {}", path.display()))?;
    if previous
        .as_ref()
        .is_some_and(|previous| !previous.legacy && previous.desired == *desired)
    {
        return Ok(false);
    }

    let generation = previous
        .as_ref()
        .map_or(1, |inventory| inventory.generation.saturating_add(1));
    let inventory_name = path
        .file_name()
        .ok_or_else(|| anyhow!("node inventory has no file name"))?
        .to_string_lossy();
    let checkpoint_file = format!(".{inventory_name}.desired.{generation}.json");
    let checkpoint_path = checkpoint_path(path, &checkpoint_file)?;
    let desired_bytes = serde_json::to_vec_pretty(desired)?;
    crate::atomic_file::replace_json(&checkpoint_path, &desired_bytes, true)?;
    let checkpoint_bytes = std::fs::read(&checkpoint_path)?;

    let inventory = NodeInventory {
        schema_version: SCHEMA_VERSION,
        managed_by: MANAGER.to_owned(),
        node_id,
        generation,
        desired_path: desired_path.to_path_buf(),
        updated_at_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX epoch")?
            .as_secs(),
        desired_checkpoint: DesiredCheckpoint {
            file: checkpoint_file,
            sha256: sha256(&checkpoint_bytes),
        },
    };
    crate::atomic_file::replace_json(path, &serde_json::to_vec_pretty(&inventory)?, true)?;
    Ok(true)
}

pub(crate) fn validate_existing(path: &Path, desired_path: &Path) -> Result<()> {
    validate_paths(path, desired_path)?;
    let _ = read(path, &local_node_id()?, desired_path)
        .with_context(|| format!("validate node inventory {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DesiredNode, DesiredVm, DesiredVmState, CURRENT_DESIRED_SCHEMA_VERSION};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "vmswitch-inventory-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn empty_desired() -> DesiredState {
        DesiredState {
            schema_version: CURRENT_DESIRED_SCHEMA_VERSION,
            node: DesiredNode::default(),
            networks: Vec::new(),
            overlay: None,
            remote_endpoints: None,
            volumes: Vec::new(),
            vms: Vec::new(),
        }
    }

    #[test]
    fn publishes_generation_checkpoint_before_manifest() {
        let directory = test_directory();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        let mut desired = empty_desired();

        assert!(checkpoint(&path, &desired_path, &desired).unwrap());
        assert!(!checkpoint(&path, &desired_path, &desired).unwrap());
        let first: NodeInventory = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(first.generation, 1);
        assert!(checkpoint_path(&path, &first.desired_checkpoint.file)
            .unwrap()
            .is_file());

        desired.vms.push(DesiredVm {
            vm_id: "vm001".parse().unwrap(),
            dataplane_vm_id: 1,
            tenant_id: 7,
            ipv4: Ipv4Addr::new(172, 30, 0, 11),
            mac: "52:54:00:00:00:11".to_owned(),
            tap: "tap-vm001".to_owned(),
            egress_allow: Vec::new(),
            launch: None,
            state: DesiredVmState::Present,
        });
        assert!(checkpoint(&path, &desired_path, &desired).unwrap());
        let second: NodeInventory = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(second.generation, 2);
        assert_eq!(
            read_checkpoint(&path, &second.desired_checkpoint).unwrap(),
            desired
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn detects_checkpoint_tampering() {
        let directory = test_directory();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        checkpoint(&path, &desired_path, &empty_desired()).unwrap();
        let inventory: NodeInventory =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        std::fs::write(
            checkpoint_path(&path, &inventory.desired_checkpoint.file).unwrap(),
            b"{}\n",
        )
        .unwrap();
        assert!(validate_existing(&path, &desired_path).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn migrates_embedded_v1_inventory_to_checkpoint_manifest() {
        let directory = test_directory();
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        let desired = empty_desired();
        let legacy = LegacyNodeInventory {
            schema_version: LEGACY_SCHEMA_VERSION,
            managed_by: MANAGER.to_owned(),
            node_id: local_node_id().unwrap(),
            generation: 7,
            desired_path: desired_path.clone(),
            updated_at_unix_secs: 0,
            desired: desired.clone(),
        };
        std::fs::write(&path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

        assert!(checkpoint(&path, &desired_path, &desired).unwrap());
        let migrated: NodeInventory =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(migrated.schema_version, SCHEMA_VERSION);
        assert_eq!(migrated.generation, 8);
        assert_eq!(
            read_checkpoint(&path, &migrated.desired_checkpoint).unwrap(),
            desired
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn blocks_reusing_inventory_for_another_desired_path() {
        let directory = test_directory();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        checkpoint(&path, &desired_path, &empty_desired()).unwrap();
        assert!(checkpoint(
            &path,
            &directory.join("other-desired.json"),
            &empty_desired(),
        )
        .is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
