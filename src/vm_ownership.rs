// SPDX-License-Identifier: Apache-2.0

use crate::model::DesiredVm;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

const SCHEMA_VERSION: u32 = 1;
const MANAGER: &str = "vmswitch";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Metadata {
    pub(crate) schema_version: u32,
    pub(crate) managed_by: String,
    pub(crate) vm_id: String,
    pub(crate) unit: String,
    pub(crate) tap: String,
    pub(crate) tap_ifindex: u32,
    pub(crate) dataplane_vm_id: u32,
    pub(crate) tenant_id: u32,
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) mac: String,
    pub(crate) api_socket: PathBuf,
}

impl Metadata {
    pub(crate) fn new(vm: &DesiredVm, tap_ifindex: u32) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            managed_by: MANAGER.to_owned(),
            vm_id: vm.vm_id.to_string(),
            unit: unit(vm),
            tap: vm.tap.clone(),
            tap_ifindex,
            dataplane_vm_id: vm.dataplane_vm_id,
            tenant_id: vm.tenant_id,
            ipv4: vm.ipv4,
            mac: vm.mac.clone(),
            api_socket: api_socket(vm),
        }
    }

    pub(crate) fn validate_for(&self, vm: &DesiredVm) -> Result<()> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported VM ownership schema_version {}",
                self.schema_version
            ));
        }
        if self.managed_by != MANAGER {
            return Err(anyhow!("VM ownership metadata is not managed by {MANAGER}"));
        }
        if self.vm_id != vm.vm_id.as_str()
            || self.unit != unit(vm)
            || self.tap != vm.tap
            || self.dataplane_vm_id != vm.dataplane_vm_id
            || self.tenant_id != vm.tenant_id
            || self.ipv4 != vm.ipv4
            || crate::parse_mac(&self.mac)? != crate::parse_mac(&vm.mac)?
            || self.api_socket != api_socket(vm)
        {
            return Err(anyhow!(
                "VM ownership metadata does not match desired identity for {}",
                vm.vm_id
            ));
        }
        Ok(())
    }
}

pub(crate) fn unit(vm: &DesiredVm) -> String {
    crate::node_runtime::vm_unit(&vm.vm_id)
}

pub(crate) fn api_socket(vm: &DesiredVm) -> PathBuf {
    crate::node_runtime::vm_api_socket(&vm.vm_id)
}

pub(crate) fn path(vm: &DesiredVm) -> PathBuf {
    crate::node_runtime::vm_ownership(&vm.vm_id)
}

pub(crate) fn read(vm: &DesiredVm) -> Result<Option<Metadata>> {
    let path = path(vm);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read VM ownership metadata {}", path.display()))
        }
    };
    let metadata: Metadata = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse VM ownership metadata {}", path.display()))?;
    metadata
        .validate_for(vm)
        .with_context(|| format!("validate VM ownership metadata {}", path.display()))?;
    Ok(Some(metadata))
}

pub(crate) fn write(vm: &DesiredVm, tap_ifindex: u32) -> Result<()> {
    let path = path(vm);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(anyhow!(
            "refusing to replace existing VM ownership metadata: {}",
            path.display()
        ));
    }
    let parent = path.parent().expect("VM ownership path has a parent");
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create VM runtime directory {}", parent.display()))?;
    let metadata = Metadata::new(vm, tap_ifindex);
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

pub(crate) fn remove(vm: &DesiredVm) -> Result<()> {
    let path = path(vm);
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
