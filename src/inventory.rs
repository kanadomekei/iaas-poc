// SPDX-License-Identifier: Apache-2.0

use crate::model::DesiredState;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: u32 = 1;
const MANAGER: &str = "vmswitch";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NodeInventory {
    schema_version: u32,
    managed_by: String,
    node_id: String,
    generation: u64,
    desired_path: PathBuf,
    updated_at_unix_secs: u64,
    desired: DesiredState,
}

impl NodeInventory {
    fn validate(&self, node_id: &str, desired_path: &Path) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported node inventory schema_version {}",
                self.schema_version
            ));
        }
        if self.managed_by != MANAGER {
            return Err(anyhow!("node inventory is not managed by {MANAGER}"));
        }
        if self.node_id != node_id {
            return Err(anyhow!(
                "node inventory belongs to another node: expected {}, got {}",
                node_id,
                self.node_id
            ));
        }
        if self.desired_path != desired_path {
            return Err(anyhow!(
                "node inventory desired_path mismatch: expected {}, got {}",
                desired_path.display(),
                self.desired_path.display()
            ));
        }
        Ok(())
    }
}

fn node_id() -> Result<String> {
    let node_id = std::fs::read_to_string("/etc/machine-id")
        .context("read node identity from /etc/machine-id")?
        .trim()
        .to_owned();
    if node_id.is_empty() || !node_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(anyhow!("invalid /etc/machine-id"));
    }
    Ok(node_id)
}

fn read(path: &Path) -> Result<Option<NodeInventory>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("read node inventory {}", path.display()))
        }
    };
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse node inventory {}", path.display()))
        .map(Some)
}

pub(crate) fn checkpoint(path: &Path, desired_path: &Path, desired: &DesiredState) -> Result<bool> {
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

    let node_id = node_id()?;
    let previous = read(path)?;
    if let Some(previous) = &previous {
        previous
            .validate(&node_id, desired_path)
            .with_context(|| format!("validate node inventory {}", path.display()))?;
        if previous.desired == *desired {
            return Ok(false);
        }
    }

    let generation = previous
        .as_ref()
        .map_or(1, |inventory| inventory.generation.saturating_add(1));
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
        desired: desired.clone(),
    };
    atomic_write(path, &serde_json::to_vec_pretty(&inventory)?)?;
    Ok(true)
}

pub(crate) fn validate_existing(path: &Path, desired_path: &Path) -> Result<()> {
    if !path.is_absolute() || !desired_path.is_absolute() {
        return Err(anyhow!(
            "inventory and desired paths must be absolute: inventory={}, desired={}",
            path.display(),
            desired_path.display()
        ));
    }
    if let Some(inventory) = read(path)? {
        inventory
            .validate(&node_id()?, desired_path)
            .with_context(|| format!("validate node inventory {}", path.display()))?;
    }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("node inventory has no parent: {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create node inventory directory {}", parent.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("node inventory has no file name"))?
        .to_string_lossy();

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
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary node inventory"),
        }
    }
    let (temporary_path, mut file) =
        temporary.ok_or_else(|| anyhow!("could not reserve temporary node inventory"))?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary_path, path)
            .with_context(|| format!("publish node inventory {}", path.display()))?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DesiredVm, DesiredVmState};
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
            volumes: Vec::new(),
            vms: Vec::new(),
        }
    }

    #[test]
    fn checkpoints_only_when_desired_changes() {
        let directory = test_directory();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        let mut desired = empty_desired();

        assert!(checkpoint(&path, &desired_path, &desired).unwrap());
        assert!(!checkpoint(&path, &desired_path, &desired).unwrap());
        let first: NodeInventory = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(first.generation, 1);

        desired.vms.push(DesiredVm {
            vm_id: "vm001".to_owned(),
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
        assert_eq!(second.desired, desired);

        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn blocks_reusing_inventory_for_another_desired_path() {
        let directory = test_directory();
        let path = directory.join("node-inventory.json");
        let desired_path = directory.join("desired.json");
        checkpoint(&path, &desired_path, &empty_desired()).unwrap();

        let error = checkpoint(
            &path,
            &directory.join("other-desired.json"),
            &empty_desired(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("validate node inventory"));

        std::fs::remove_dir_all(directory).unwrap();
    }
}
