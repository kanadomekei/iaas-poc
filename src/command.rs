// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::process::Stdio;
use std::time::{Duration, Instant};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

pub(crate) fn stdout(command: Command, description: &str) -> Result<String> {
    stdout_timeout(command, description, DEFAULT_TIMEOUT)
}

pub(crate) fn stdout_timeout(
    command: Command,
    description: &str,
    timeout: Duration,
) -> Result<String> {
    let output = output_timeout(command, description, timeout)?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).with_context(|| format!("{description} returned non-UTF-8"))
}

pub(crate) fn checked(command: Command, description: &str) -> Result<()> {
    checked_timeout(command, description, DEFAULT_TIMEOUT)
}

pub(crate) fn checked_timeout(
    command: Command,
    description: &str,
    timeout: Duration,
) -> Result<()> {
    let output = output_timeout(command, description, timeout)?;
    if !output.status.success() {
        return Err(anyhow!(
            "{description} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn output_timeout(
    mut command: Command,
    description: &str,
    timeout: Duration,
) -> Result<std::process::Output> {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command
        .spawn()
        .with_context(|| format!("failed to run {description}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to capture stdout for {description}"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("failed to capture stderr for {description}"))?;
    let stdout_reader = std::thread::spawn(move || read_limited(stdout));
    let stderr_reader = std::thread::spawn(move || read_limited(stderr));
    let deadline = Instant::now() + timeout;

    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for {description}"))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            // The child is its own process-group leader. Kill the complete
            // group so descendants cannot keep the capture pipes open.
            // SAFETY: child.id() is a live PID created above, and a negative
            // PID targets only that child's process group.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.wait();
            let _ = stdout_reader.join();
            let _ = stderr_reader.join();
            return Err(anyhow!(
                "{description} timed out after {}ms",
                timeout.as_millis()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };

    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow!("stdout reader panicked for {description}"))??;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow!("stderr reader panicked for {description}"))??;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn read_limited(mut reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(captured);
        }
        let remaining = MAX_CAPTURE_BYTES.saturating_sub(captured.len());
        captured.extend_from_slice(&buffer[..read.min(remaining)]);
    }
}

pub(crate) fn systemd_properties(output: &str) -> HashMap<String, String> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn systemd_unit_load_state(unit: &str) -> Result<String> {
    let mut show = Command::new("systemctl");
    show.args(["show", "--property=LoadState", "--value", unit]);
    Ok(
        stdout(show, &format!("observe systemd load state for {unit}"))?
            .trim()
            .to_owned(),
    )
}

pub(crate) fn collect_systemd_unit(unit: &str) -> Result<()> {
    for args in [["stop", unit], ["reset-failed", unit]] {
        let mut command = Command::new("systemctl");
        command.args(args);
        let _ = checked(command, &format!("{} {unit}", args[0]));
    }
    for _ in 0..50 {
        let load_state = systemd_unit_load_state(unit)?;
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

    #[test]
    fn terminates_a_command_after_its_deadline() {
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 5"]);
        let error =
            checked_timeout(command, "slow test command", Duration::from_millis(50)).unwrap_err();
        assert!(error.to_string().contains("timed out"));
    }

    #[test]
    fn drains_output_while_enforcing_capture_limit() {
        let mut command = Command::new("sh");
        command.args(["-c", "yes x | head -c 1100000"]);
        let output = stdout_timeout(command, "large test output", Duration::from_secs(5)).unwrap();
        assert_eq!(output.len(), MAX_CAPTURE_BYTES);
    }
}
