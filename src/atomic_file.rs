// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub(crate) fn replace_json(path: &Path, json: &[u8], create_parent: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if create_parent {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create atomic file directory {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("atomic output must have a file name: {}", path.display()))?
        .to_string_lossy();

    let (temporary_path, mut file) = reserve(parent, &file_name)?;
    let result = (|| -> Result<()> {
        file.write_all(json)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary_path, path).with_context(|| {
            format!(
                "atomically replace {} with {}",
                path.display(),
                temporary_path.display()
            )
        })?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }
    result
}

fn reserve(parent: &Path, file_name: &str) -> Result<(PathBuf, std::fs::File)> {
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
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("create temporary atomic file"),
        }
    }
    Err(anyhow!(
        "could not allocate temporary atomic file in {}",
        parent.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn replaces_json_and_syncs_parent() {
        let directory = std::env::temp_dir().join(format!(
            "vmswitch-atomic-file-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = directory.join("state.json");

        replace_json(&path, br#"{"generation":1}"#, true).unwrap();
        replace_json(&path, br#"{"generation":2}"#, false).unwrap();

        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"generation\":2}\n"
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
