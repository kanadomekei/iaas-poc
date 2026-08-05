// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

pub(crate) fn stdout(mut command: Command, description: &str) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("failed to run {description}"))?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).with_context(|| format!("{description} returned non-UTF-8"))
}

pub(crate) fn checked(mut command: Command, description: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("failed to run {description}"))?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

pub(crate) fn systemd_properties(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn systemd_unit_load_state(unit: &str) -> String {
    let mut show = Command::new("systemctl");
    show.args(["show", "--property=LoadState", "--value", unit]);
    show.output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|output| output.trim().to_owned())
        .unwrap_or_default()
}

pub(crate) fn collect_systemd_unit(unit: &str) -> Result<()> {
    for args in [["stop", unit], ["reset-failed", unit]] {
        let _ = Command::new("systemctl").args(args).output();
    }
    for _ in 0..50 {
        let load_state = systemd_unit_load_state(unit);
        if load_state.is_empty() || load_state == "not-found" {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(anyhow!("{unit} was not collected"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemd_properties() {
        let properties = systemd_properties("MainPID=42\nActiveState=active\nSubState=running\n");
        assert_eq!(properties["MainPID"], "42");
        assert_eq!(properties["ActiveState"], "active");
        assert_eq!(properties["SubState"], "running");
    }
}
