// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub(crate) fn default_path() -> std::path::PathBuf {
    crate::node_runtime::runtime_path("reconcile.lock")
}

pub(crate) struct Guard {
    _file: std::fs::File,
}

impl Guard {
    pub(crate) fn acquire(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("reconcile lock has no parent: {}", path.display()))?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create reconcile lock directory {}", parent.display()))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("open reconcile lock {}", path.display()))?;
        file.try_lock().map_err(|error| {
            anyhow!(
                "another reconcile --apply is already running (lock {}): {}",
                path.display(),
                error
            )
        })?;
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn excludes_a_second_reconcile() {
        let directory = std::env::temp_dir().join(format!(
            "vmswitch-reconcile-lock-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = directory.join("reconcile.lock");
        let first = Guard::acquire(&path).unwrap();
        assert!(Guard::acquire(&path).is_err());
        drop(first);
        assert!(Guard::acquire(&path).is_ok());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
