// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAP_ABI: &str = "vmswitch-map-abi-v2";
const MANAGER: &str = "vmswitch";
const KNOWN_MAPS: &[&str] = &[
    "vm_by_ifindex",
    "ifindex_by_ip",
    "remote_by_ip",
    "sg_allow",
    "stats",
    "dataplane_config",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Preparing,
    Active,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    managed_by: String,
    map_abi: String,
    object_sha256: String,
    phase: Phase,
}

fn path() -> PathBuf {
    crate::node_runtime::runtime_path("dataplane-manifest.json")
}

fn expected(object: &[u8], phase: Phase) -> Manifest {
    Manifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        managed_by: MANAGER.to_owned(),
        map_abi: MAP_ABI.to_owned(),
        object_sha256: format!("{:x}", Sha256::digest(object)),
        phase,
    }
}

fn read() -> Result<Option<Manifest>> {
    let path = path();
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse {}", path.display()))
        .map(Some)
}

fn has_pinned_maps(pin_path: &Path) -> bool {
    KNOWN_MAPS.iter().any(|name| pin_path.join(name).exists())
}

fn write(manifest: &Manifest) -> Result<()> {
    crate::atomic_file::replace_json(&path(), &serde_json::to_vec_pretty(manifest)?, true)
}

/// Marks an attach transaction as preparing. Existing pins are reusable only
/// when a manifest proves that their object and map ABI match this binary.
pub(crate) fn prepare(pin_path: &Path, object: &[u8]) -> Result<()> {
    let expected_active = expected(object, Phase::Active);
    let expected_preparing = expected(object, Phase::Preparing);
    if has_pinned_maps(pin_path) {
        let actual = read()?.ok_or_else(|| {
            anyhow!(
                "pinned BPF maps exist without {}; refusing unknown map ABI",
                path().display()
            )
        })?;
        if actual != expected_active && actual != expected_preparing {
            return Err(anyhow!(
                "pinned BPF runtime does not match this binary (expected ABI {MAP_ABI}, object {})",
                expected_active.object_sha256
            ));
        }
    }
    write(&expected_preparing)
}

pub(crate) fn activate(object: &[u8]) -> Result<()> {
    write(&expected(object, Phase::Active))
}

pub(crate) fn validate(pin_path: &Path, object: &[u8]) -> Result<()> {
    if !has_pinned_maps(pin_path) {
        return Ok(());
    }
    let actual = read()?.ok_or_else(|| {
        anyhow!(
            "pinned BPF maps exist without {}; refusing unknown map ABI",
            path().display()
        )
    })?;
    let expected = expected(object, Phase::Active);
    if actual != expected {
        return Err(anyhow!(
            "BPF runtime manifest is not active or does not match this binary"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_hash_and_phase_are_part_of_identity() {
        assert_ne!(
            expected(b"one", Phase::Active),
            expected(b"two", Phase::Active)
        );
        assert_ne!(
            expected(b"one", Phase::Active),
            expected(b"one", Phase::Preparing)
        );
    }

    #[test]
    fn map_abi_is_explicit_and_versioned() {
        let manifest = expected(b"object", Phase::Active);
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.map_abi, "vmswitch-map-abi-v2");
    }
}
