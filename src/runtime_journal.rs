// SPDX-License-Identifier: Apache-2.0

use crate::model::ReconcileReport;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA_VERSION: u32 = 1;
const MANAGER: &str = "vmswitch";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Applying,
    AwaitingObservation,
    Converged,
    Blocked,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    schema_version: u32,
    managed_by: String,
    node_id: String,
    desired_path: PathBuf,
    desired_sha256: String,
    recovery_attempt: u64,
    phase: Phase,
    started_at_unix_secs: u64,
    updated_at_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    actions: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blockers: Vec<String>,
}

pub(crate) struct Handle {
    path: PathBuf,
    journal: Journal,
    previous: Option<Journal>,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX epoch")?
        .as_secs())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn path_for(inventory_path: &Path) -> Result<PathBuf> {
    let parent = inventory_path
        .parent()
        .ok_or_else(|| anyhow!("node inventory has no parent"))?;
    let stem = inventory_path
        .file_stem()
        .ok_or_else(|| anyhow!("node inventory has no file stem"))?
        .to_string_lossy();
    Ok(parent.join(format!("{stem}.runtime.json")))
}

fn read(path: &Path) -> Result<Option<Journal>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let journal: Journal =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    if journal.schema_version != SCHEMA_VERSION || journal.managed_by != MANAGER {
        return Err(anyhow!("runtime journal has an unsupported identity"));
    }
    Ok(Some(journal))
}

fn write(path: &Path, journal: &Journal) -> Result<()> {
    crate::atomic_file::replace_json(path, &serde_json::to_vec_pretty(journal)?, true)
}

pub(crate) fn begin(inventory_path: &Path, desired_path: &Path) -> Result<Handle> {
    let path = path_for(inventory_path)?;
    let previous = read(&path)?;
    let desired_sha256 =
        digest(&std::fs::read(desired_path).with_context(|| {
            format!("read desired state for journal {}", desired_path.display())
        })?);
    let timestamp = now()?;
    let same_revision = previous
        .as_ref()
        .is_some_and(|journal| journal.desired_sha256 == desired_sha256);
    let recovery_attempt = if same_revision {
        previous
            .as_ref()
            .map_or(1, |journal| journal.recovery_attempt.saturating_add(1))
    } else {
        1
    };
    let started_at_unix_secs = if same_revision {
        previous
            .as_ref()
            .map_or(timestamp, |journal| journal.started_at_unix_secs)
    } else {
        timestamp
    };
    let journal = Journal {
        schema_version: SCHEMA_VERSION,
        managed_by: MANAGER.to_owned(),
        node_id: crate::inventory::local_node_id()?,
        desired_path: desired_path.to_path_buf(),
        desired_sha256,
        recovery_attempt,
        phase: Phase::Applying,
        started_at_unix_secs,
        updated_at_unix_secs: timestamp,
        actions: Vec::new(),
        blockers: Vec::new(),
    };

    // A converged or blocked unchanged revision is normally a no-op Agent
    // tick. Avoid an fsync every interval; finish() still records a changed
    // result when drift repair or external recovery occurs.
    let stable_previous = same_revision
        && previous
            .as_ref()
            .is_some_and(|journal| matches!(journal.phase, Phase::Converged | Phase::Blocked));
    if !stable_previous {
        write(&path, &journal)?;
    }
    Ok(Handle {
        path,
        journal,
        previous,
    })
}

impl Handle {
    pub(crate) fn finish(mut self, report: &ReconcileReport) -> Result<()> {
        let phase = if !report.blockers.is_empty() {
            Phase::Blocked
        } else if report.converged {
            Phase::Converged
        } else {
            Phase::AwaitingObservation
        };
        let actions = report
            .actions
            .iter()
            .map(serde_json::to_value)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        self.finish_values(phase, actions, report.blockers.clone())
    }

    fn finish_values(
        &mut self,
        phase: Phase,
        actions: Vec<serde_json::Value>,
        blockers: Vec<String>,
    ) -> Result<()> {
        self.journal.phase = phase;
        self.journal.actions = actions;
        self.journal.blockers = blockers;
        self.journal.updated_at_unix_secs = now()?;

        let unchanged = self.previous.as_ref().is_some_and(|previous| {
            previous.desired_sha256 == self.journal.desired_sha256
                && previous.phase == self.journal.phase
                && previous.actions == self.journal.actions
                && previous.blockers == self.journal.blockers
        });
        if !unchanged {
            write(&self.path, &self.journal)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn directory() -> PathBuf {
        std::env::temp_dir().join(format!(
            "vmswitch-runtime-journal-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn records_interrupted_apply_and_final_phase() {
        let directory = directory();
        std::fs::create_dir_all(&directory).unwrap();
        let inventory = directory.join("node-inventory.json");
        let desired = directory.join("desired.json");
        std::fs::write(&desired, b"{}\n").unwrap();

        let first = begin(&inventory, &desired).unwrap();
        let applying: Journal =
            serde_json::from_slice(&std::fs::read(path_for(&inventory).unwrap()).unwrap()).unwrap();
        assert_eq!(applying.phase, Phase::Applying);
        drop(first); // simulate a process crash before finish

        let mut recovered = begin(&inventory, &desired).unwrap();
        assert_eq!(recovered.journal.recovery_attempt, 2);
        recovered
            .finish_values(Phase::Converged, Vec::new(), Vec::new())
            .unwrap();
        let final_state: Journal =
            serde_json::from_slice(&std::fs::read(path_for(&inventory).unwrap()).unwrap()).unwrap();
        assert_eq!(final_state.phase, Phase::Converged);
        assert_eq!(final_state.recovery_attempt, 2);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn derives_sibling_path_from_inventory_name() {
        assert_eq!(
            path_for(Path::new("/var/lib/iaas-poc/node-inventory.json")).unwrap(),
            Path::new("/var/lib/iaas-poc/node-inventory.runtime.json")
        );
    }
}
