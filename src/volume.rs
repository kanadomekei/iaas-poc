// SPDX-License-Identifier: Apache-2.0

use crate::command::{checked, collect_systemd_unit, systemd_properties};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const OWNERSHIP_SCHEMA_VERSION: u32 = 1;
const OWNERSHIP_MANAGER: &str = "vmswitch";
const OWNERSHIP_RESOURCE_TYPE: &str = "volume";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredVolume {
    pub(crate) volume_id: String,
    pub(crate) device_id: u32,
    pub(crate) rublk: PathBuf,
    pub(crate) backing_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_template: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) logical_block_size: Option<u32>,
    #[serde(default)]
    pub(crate) buffered_io: bool,
}

impl DesiredVolume {
    pub(crate) fn validate(&self) -> Result<()> {
        if !valid_id(&self.volume_id) {
            return Err(anyhow!("invalid desired volume_id: {}", self.volume_id));
        }
        if !self.rublk.is_absolute() {
            return Err(anyhow!(
                "rublk must be an absolute path for volume {}",
                self.volume_id
            ));
        }
        if !self.backing_file.is_absolute() {
            return Err(anyhow!(
                "backing_file must be an absolute path for volume {}",
                self.volume_id
            ));
        }
        if let Some(source_template) = &self.source_template {
            if !source_template.is_absolute() {
                return Err(anyhow!(
                    "source_template must be an absolute path for volume {}",
                    self.volume_id
                ));
            }
            if source_template == &self.backing_file {
                return Err(anyhow!(
                    "source_template and backing_file must differ for volume {}",
                    self.volume_id
                ));
            }
        }
        if self
            .logical_block_size
            .is_some_and(|size| !matches!(size, 512 | 1024 | 2048 | 4096))
        {
            return Err(anyhow!(
                "logical_block_size must be 512, 1024, 2048, or 4096 for volume {}",
                self.volume_id
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnershipMetadata {
    schema_version: u32,
    resource_type: String,
    managed_by: String,
    volume_id: String,
    backing_file: PathBuf,
    source_template: PathBuf,
    created_at_unix_secs: u64,
}

impl OwnershipMetadata {
    fn new(volume: &DesiredVolume, source_template: &Path) -> Result<Self> {
        let created_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX epoch")?
            .as_secs();
        Ok(Self {
            schema_version: OWNERSHIP_SCHEMA_VERSION,
            resource_type: OWNERSHIP_RESOURCE_TYPE.to_owned(),
            managed_by: OWNERSHIP_MANAGER.to_owned(),
            volume_id: volume.volume_id.clone(),
            backing_file: volume.backing_file.clone(),
            source_template: source_template.to_path_buf(),
            created_at_unix_secs,
        })
    }

    fn validate_for(&self, volume: &DesiredVolume) -> Result<()> {
        if self.schema_version != OWNERSHIP_SCHEMA_VERSION {
            return Err(anyhow!(
                "unsupported ownership metadata schema_version {}",
                self.schema_version
            ));
        }
        if self.resource_type != OWNERSHIP_RESOURCE_TYPE || self.managed_by != OWNERSHIP_MANAGER {
            return Err(anyhow!(
                "ownership metadata is not managed by {OWNERSHIP_MANAGER} as a volume"
            ));
        }
        if self.volume_id != volume.volume_id {
            return Err(anyhow!(
                "ownership metadata volume_id mismatch: expected {}, got {}",
                volume.volume_id,
                self.volume_id
            ));
        }
        if self.backing_file != volume.backing_file {
            return Err(anyhow!(
                "ownership metadata backing_file mismatch: expected {}, got {}",
                volume.backing_file.display(),
                self.backing_file.display()
            ));
        }
        Ok(())
    }
}

fn ownership_path(volume: &DesiredVolume) -> Result<PathBuf> {
    let parent = volume.backing_file.parent().ok_or_else(|| {
        anyhow!(
            "backing_file has no parent directory: {}",
            volume.backing_file.display()
        )
    })?;
    let mut name = volume
        .backing_file
        .file_name()
        .ok_or_else(|| anyhow!("backing_file must have a file name"))?
        .to_os_string();
    name.push(".vmswitch-owner.json");
    Ok(parent.join(name))
}

fn validate_ownership(volume: &DesiredVolume) -> Result<bool> {
    let path = ownership_path(volume)?;
    let contents = match std::fs::read(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("read ownership metadata {}", path.display()))
        }
    };
    let metadata: OwnershipMetadata = serde_json::from_slice(&contents)
        .with_context(|| format!("parse ownership metadata {}", path.display()))?;
    metadata
        .validate_for(volume)
        .with_context(|| format!("validate ownership metadata {}", path.display()))?;
    Ok(true)
}

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileChange {
    pub(crate) volume_id: String,
    pub(crate) resource: &'static str,
    pub(crate) device: String,
    pub(crate) reason: String,
    pub(crate) applied: bool,
}

pub(crate) struct ReconcileReport {
    pub(crate) converged: bool,
    pub(crate) changes: Vec<ReconcileChange>,
    pub(crate) blockers: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum State {
    Missing,
    Live,
    Quiesced,
    Unknown,
}

#[derive(Debug)]
struct ObservedVolume {
    volume_id: String,
    device: String,
    device_exists: bool,
    active_state: String,
    main_pid: u32,
    state: State,
    backing_file_exists: bool,
    backing_file_regular: bool,
}

pub(crate) fn device_path(volume: &DesiredVolume) -> PathBuf {
    PathBuf::from(format!("/dev/ublkb{}", volume.device_id))
}

fn valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn parse_state(output: &str) -> State {
    if output.lines().any(|line| line.contains("state LIVE")) {
        State::Live
    } else if output.lines().any(|line| line.contains("state QUIESCED")) {
        State::Quiesced
    } else {
        State::Unknown
    }
}

fn observe(expected: &DesiredVolume) -> ObservedVolume {
    use std::os::unix::fs::FileTypeExt;

    let unit = format!("iaas-ublk-{}.service", expected.volume_id);
    let device = device_path(expected).display().to_string();
    let device_exists = std::fs::metadata(&device)
        .ok()
        .is_some_and(|metadata| metadata.file_type().is_block_device());
    let backing_metadata = std::fs::metadata(&expected.backing_file).ok();
    let backing_file_exists = backing_metadata.is_some();
    let backing_file_regular = backing_metadata.is_some_and(|metadata| metadata.is_file());

    let mut show = Command::new("systemctl");
    show.args([
        "show",
        &unit,
        "--no-pager",
        "--property=ActiveState",
        "--property=SubState",
        "--property=MainPID",
    ]);
    let properties = show
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|output| systemd_properties(&output))
        .unwrap_or_default();
    let active_state = properties
        .get("ActiveState")
        .cloned()
        .unwrap_or_else(|| "inactive".to_owned());
    let main_pid = properties
        .get("MainPID")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);

    let state = if !device_exists {
        State::Missing
    } else {
        let mut list = Command::new(&expected.rublk);
        list.args(["list", "--number", &expected.device_id.to_string()]);
        list.output()
            .ok()
            .filter(|output| output.status.success())
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map_or(State::Unknown, |output| parse_state(&output))
    };

    ObservedVolume {
        volume_id: expected.volume_id.clone(),
        device,
        device_exists,
        active_state,
        main_pid,
        state,
        backing_file_exists,
        backing_file_regular,
    }
}

pub(crate) fn validate_prerequisites(volume: &DesiredVolume) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let rublk = std::fs::metadata(&volume.rublk).with_context(|| {
        format!(
            "stat rublk for volume {}: {}",
            volume.volume_id,
            volume.rublk.display()
        )
    })?;
    if !rublk.is_file() || rublk.permissions().mode() & 0o111 == 0 {
        return Err(anyhow!(
            "rublk is not executable for volume {}: {}",
            volume.volume_id,
            volume.rublk.display()
        ));
    }
    match std::fs::metadata(&volume.backing_file) {
        Ok(backing) if backing.is_file() => {
            validate_ownership(volume)?;
            Ok(())
        }
        Ok(_) => Err(anyhow!(
            "backing_file is not a regular file for volume {}: {}",
            volume.volume_id,
            volume.backing_file.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            validate_provisioning_source(volume)
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "stat backing_file for volume {}: {}",
                volume.volume_id,
                volume.backing_file.display()
            )
        }),
    }
}

fn validate_provisioning_source(volume: &DesiredVolume) -> Result<()> {
    let source = volume.source_template.as_ref().ok_or_else(|| {
        anyhow!(
            "backing_file is missing and source_template is not configured for volume {}: {}",
            volume.volume_id,
            volume.backing_file.display()
        )
    })?;
    let source_metadata = std::fs::metadata(source).with_context(|| {
        format!(
            "stat source_template for volume {}: {}",
            volume.volume_id,
            source.display()
        )
    })?;
    if !source_metadata.is_file() {
        return Err(anyhow!(
            "source_template is not a regular file for volume {}: {}",
            volume.volume_id,
            source.display()
        ));
    }
    let parent = volume.backing_file.parent().ok_or_else(|| {
        anyhow!(
            "backing_file has no parent directory for volume {}: {}",
            volume.volume_id,
            volume.backing_file.display()
        )
    })?;
    if !std::fs::metadata(parent)
        .with_context(|| format!("stat volume directory {}", parent.display()))?
        .is_dir()
    {
        return Err(anyhow!(
            "backing_file parent is not a directory for volume {}: {}",
            volume.volume_id,
            parent.display()
        ));
    }
    Ok(())
}

fn wait_for_state(expected: &DesiredVolume, wanted: State) -> bool {
    for _ in 0..50 {
        let observed = observe(expected);
        if observed.state == wanted && observed.active_state == "active" && observed.main_pid > 0 {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn reserve_temporary_file(
    parent: &Path,
    file_name: &str,
    purpose: &str,
) -> Result<(PathBuf, std::fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;

    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".{file_name}.{purpose}.{}.{}",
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
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("reserve temporary {purpose} file in {}", parent.display())
                })
            }
        }
    }
    Err(anyhow!(
        "could not allocate a temporary {purpose} file in {}",
        parent.display()
    ))
}

fn provision_backing(volume: &DesiredVolume) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if std::fs::symlink_metadata(&volume.backing_file).is_ok() {
        return Err(anyhow!(
            "refusing to overwrite existing backing_file for volume {}: {}",
            volume.volume_id,
            volume.backing_file.display()
        ));
    }
    let ownership = ownership_path(volume)?;
    if std::fs::symlink_metadata(&ownership).is_ok() {
        return Err(anyhow!(
            "refusing to replace existing ownership metadata for volume {}: {}",
            volume.volume_id,
            ownership.display()
        ));
    }
    validate_prerequisites(volume)?;
    let source = volume.source_template.as_ref().ok_or_else(|| {
        anyhow!(
            "volume {} has no source_template for provisioning",
            volume.volume_id
        )
    })?;
    let parent = volume.backing_file.parent().ok_or_else(|| {
        anyhow!(
            "backing_file has no parent directory: {}",
            volume.backing_file.display()
        )
    })?;
    let file_name = volume
        .backing_file
        .file_name()
        .ok_or_else(|| anyhow!("backing_file must have a file name"))?
        .to_string_lossy();

    let (temporary_path, temporary_file) = reserve_temporary_file(parent, &file_name, "provision")?;
    drop(temporary_file);
    let (ownership_temporary_path, mut ownership_temporary_file) =
        match reserve_temporary_file(parent, &file_name, "ownership") {
            Ok(value) => value,
            Err(error) => {
                let _ = std::fs::remove_file(&temporary_path);
                return Err(error);
            }
        };

    let result = (|| -> Result<()> {
        let metadata = OwnershipMetadata::new(volume, source)?;
        serde_json::to_writer_pretty(&mut ownership_temporary_file, &metadata)
            .context("serialize volume ownership metadata")?;
        ownership_temporary_file.write_all(b"\n")?;
        ownership_temporary_file.sync_all()?;
        drop(ownership_temporary_file);

        let mut copy = Command::new("cp");
        copy.args([
            "--reflink=auto",
            "--sparse=always",
            "--no-preserve=mode,ownership,timestamps",
            "--",
        ])
        .arg(source)
        .arg(&temporary_path);
        checked(
            copy,
            &format!(
                "clone template {} for volume {}",
                source.display(),
                volume.volume_id
            ),
        )?;

        let source_len = std::fs::metadata(source)?.len();
        let copied = std::fs::metadata(&temporary_path)?;
        if !copied.is_file() || copied.len() != source_len {
            return Err(anyhow!(
                "provisioned backing file size mismatch for volume {}: expected {}, got {}",
                volume.volume_id,
                source_len,
                copied.len()
            ));
        }
        std::fs::set_permissions(&temporary_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temporary_path)?
            .sync_all()?;
        std::fs::hard_link(&temporary_path, &volume.backing_file).with_context(|| {
            format!(
                "publish provisioned backing file without overwriting {}",
                volume.backing_file.display()
            )
        })?;
        if let Err(error) = std::fs::hard_link(&ownership_temporary_path, &ownership) {
            let _ = std::fs::remove_file(&volume.backing_file);
            return Err(error).with_context(|| {
                format!(
                    "publish ownership metadata without overwriting {}",
                    ownership.display()
                )
            });
        }
        std::fs::File::open(parent)?.sync_all()?;
        std::fs::remove_file(&temporary_path)?;
        std::fs::remove_file(&ownership_temporary_path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
        let _ = std::fs::remove_file(&ownership_temporary_path);
    }
    result
}

fn start(volume: &DesiredVolume) -> Result<()> {
    validate_prerequisites(volume)?;
    let unit = format!("iaas-ublk-{}.service", volume.volume_id);
    collect_systemd_unit(&unit)?;
    let mut start = Command::new("systemd-run");
    start
        .arg(format!("--unit={unit}"))
        .arg("--slice=iaas-storage.slice")
        .arg("--service-type=exec")
        .arg("--collect")
        .arg("--expand-environment=no")
        .arg("--property=Restart=no")
        .arg("--property=KillMode=mixed")
        .arg("--property=TimeoutStopSec=10s")
        .arg(format!(
            "--description=IaaS ublk volume {}",
            volume.volume_id
        ))
        .arg("--")
        .arg(&volume.rublk)
        .args(["add", "loop", "--number"])
        .arg(volume.device_id.to_string())
        .arg("--file")
        .arg(&volume.backing_file)
        .args(["--user-recovery", "--foreground"]);
    if let Some(size) = volume.logical_block_size {
        start.arg("--logical-block-size").arg(size.to_string());
    }
    if volume.buffered_io {
        start.arg("--buffered-io");
    }
    checked(start, &format!("start ublk volume {}", volume.volume_id))?;
    if !wait_for_state(volume, State::Live) {
        return Err(anyhow!(
            "ublk volume {} did not become LIVE under systemd",
            volume.volume_id
        ));
    }
    Ok(())
}

fn recover(volume: &DesiredVolume) -> Result<()> {
    let unit = format!("iaas-ublk-{}.service", volume.volume_id);
    collect_systemd_unit(&unit).context("collect failed ublk unit before recovery")?;
    let mut recover = Command::new("systemd-run");
    recover
        .arg(format!("--unit={unit}"))
        .arg("--slice=iaas-storage.slice")
        .arg("--service-type=forking")
        .arg("--collect")
        .arg("--expand-environment=no")
        .arg("--property=Restart=no")
        .arg("--property=KillMode=mixed")
        .arg("--property=TimeoutStartSec=10s")
        .arg("--property=TimeoutStopSec=10s")
        .arg(format!(
            "--description=Recovered IaaS ublk volume {}",
            volume.volume_id
        ))
        .arg("--")
        .arg(&volume.rublk)
        .args(["recover", "--number"])
        .arg(volume.device_id.to_string());
    checked(
        recover,
        &format!("recover ublk volume {}", volume.volume_id),
    )?;
    if !wait_for_state(volume, State::Live) {
        return Err(anyhow!(
            "ublk volume {} did not return to LIVE under systemd",
            volume.volume_id
        ));
    }
    Ok(())
}

pub(crate) fn reconcile(desired: &[DesiredVolume], apply: bool) -> ReconcileReport {
    let observed = desired.iter().map(observe).collect::<Vec<_>>();
    reconcile_observed(desired, &observed, apply)
}

fn reconcile_observed(
    desired: &[DesiredVolume],
    observed: &[ObservedVolume],
    apply: bool,
) -> ReconcileReport {
    let mut report = ReconcileReport {
        converged: true,
        changes: Vec::new(),
        blockers: Vec::new(),
    };
    let mut awaiting_observation = false;
    for expected in desired {
        let Some(actual) = observed
            .iter()
            .find(|volume| volume.volume_id == expected.volume_id)
        else {
            report.blockers.push(format!(
                "volume {} could not be observed",
                expected.volume_id
            ));
            continue;
        };
        if !actual.backing_file_exists {
            if actual.state != State::Missing
                || actual.device_exists
                || actual.active_state == "active"
                || actual.main_pid > 0
            {
                report.blockers.push(format!(
                    "volume {} backing_file is missing while its runtime still exists; refusing to provision replacement data: {}",
                    expected.volume_id,
                    expected.backing_file.display()
                ));
                continue;
            }
            match validate_ownership(expected) {
                Ok(true) => {
                    report.blockers.push(format!(
                        "volume {} ownership metadata exists while backing_file is missing; refusing to replace potentially lost data: {}",
                        expected.volume_id,
                        expected.backing_file.display()
                    ));
                    continue;
                }
                Ok(false) => {}
                Err(error) => {
                    report.blockers.push(format!(
                        "volume {} has invalid ownership metadata: {error:#}",
                        expected.volume_id
                    ));
                    continue;
                }
            }
            let Some(source) = &expected.source_template else {
                report.blockers.push(format!(
                    "volume {} backing_file is missing and source_template is not configured: {}",
                    expected.volume_id,
                    expected.backing_file.display()
                ));
                continue;
            };
            let mut applied = false;
            if apply {
                match provision_backing(expected) {
                    Ok(()) => {
                        applied = true;
                        awaiting_observation = true;
                    }
                    Err(error) => report.blockers.push(format!(
                        "failed to provision backing_file for volume {}: {error:#}",
                        expected.volume_id
                    )),
                }
            }
            report.changes.push(ReconcileChange {
                volume_id: expected.volume_id.clone(),
                resource: "volume_backing",
                device: expected.backing_file.display().to_string(),
                reason: format!(
                    "backing_file is missing; provision from {}",
                    source.display()
                ),
                applied,
            });
            continue;
        }
        if !actual.backing_file_regular {
            report.blockers.push(format!(
                "volume {} backing_file is not a regular file: {}",
                expected.volume_id,
                expected.backing_file.display()
            ));
            continue;
        }
        if let Err(error) = validate_ownership(expected) {
            report.blockers.push(format!(
                "volume {} has invalid ownership metadata: {error:#}",
                expected.volume_id
            ));
            continue;
        }

        let planned = match actual.state {
            State::Missing => {
                if actual.active_state == "active" || actual.main_pid > 0 {
                    report.blockers.push(format!(
                        "volume {} unit is active but {} is missing",
                        expected.volume_id, actual.device
                    ));
                    None
                } else {
                    Some(("systemd unit and block device are missing", false))
                }
            }
            State::Quiesced => Some(("ublk device is QUIESCED", true)),
            State::Live => {
                if actual.active_state != "active" || actual.main_pid == 0 {
                    report.blockers.push(format!(
                        "volume {} is LIVE but is not owned by an active systemd service",
                        expected.volume_id
                    ));
                }
                None
            }
            State::Unknown => {
                report.blockers.push(format!(
                    "volume {} state could not be determined for {}",
                    expected.volume_id, actual.device
                ));
                None
            }
        };

        if let Some((reason, recovery)) = planned {
            let mut applied = false;
            if apply {
                let result = if recovery {
                    recover(expected)
                } else {
                    start(expected)
                };
                match result {
                    Ok(()) => {
                        applied = true;
                        awaiting_observation = true;
                    }
                    Err(error) => report.blockers.push(format!(
                        "failed to reconcile volume {}: {error:#}",
                        expected.volume_id
                    )),
                }
            }
            report.changes.push(ReconcileChange {
                volume_id: expected.volume_id.clone(),
                resource: "volume_runtime",
                device: actual.device.clone(),
                reason: reason.to_owned(),
                applied,
            });
        }
    }
    report.converged = !awaiting_observation
        && report.changes.iter().all(|change| change.applied)
        && report.blockers.is_empty();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn test_directory(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "vmswitch-volume-{name}-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn desired_fixture() -> DesiredVolume {
        DesiredVolume {
            volume_id: "root-volume".to_owned(),
            device_id: 0,
            rublk: PathBuf::from("/usr/local/bin/rublk"),
            backing_file: PathBuf::from("/var/lib/iaas/volumes/root.raw"),
            source_template: None,
            logical_block_size: None,
            buffered_io: false,
        }
    }

    fn observed_fixture(state: State) -> ObservedVolume {
        let owned = state == State::Live;
        ObservedVolume {
            volume_id: "root-volume".to_owned(),
            device: "/dev/ublkb0".to_owned(),
            device_exists: state != State::Missing,
            active_state: if owned { "active" } else { "inactive" }.to_owned(),
            main_pid: if owned { 42 } else { 0 },
            state,
            backing_file_exists: true,
            backing_file_regular: true,
        }
    }

    fn report(desired: DesiredVolume, observed: ObservedVolume) -> ReconcileReport {
        reconcile_observed(&[desired], &[observed], false)
    }

    #[test]
    fn parses_rublk_states() {
        assert_eq!(parse_state("dev id 0 state LIVE\n"), State::Live);
        assert_eq!(parse_state("dev id 0 state QUIESCED\n"), State::Quiesced);
        assert_eq!(parse_state("dev id 0 state DEAD\n"), State::Unknown);
    }

    #[test]
    fn plans_missing_runtime_start() {
        let report = report(desired_fixture(), observed_fixture(State::Missing));
        assert!(!report.converged);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes[0].resource, "volume_runtime");
        assert!(report.changes[0].reason.contains("missing"));
    }

    #[test]
    fn plans_quiesced_recovery() {
        let report = report(desired_fixture(), observed_fixture(State::Quiesced));
        assert!(!report.converged);
        assert!(report.changes[0].reason.contains("QUIESCED"));
    }

    #[test]
    fn accepts_owned_live_volume() {
        let report = report(desired_fixture(), observed_fixture(State::Live));
        assert!(report.converged);
        assert!(report.changes.is_empty());
    }

    #[test]
    fn blocks_live_volume_without_owner() {
        let mut observed = observed_fixture(State::Live);
        observed.active_state = "failed".to_owned();
        observed.main_pid = 0;
        let report = report(desired_fixture(), observed);
        assert!(!report.converged);
        assert!(report.blockers[0].contains("not owned"));
    }

    #[test]
    fn plans_missing_backing_provisioning_first() {
        let mut desired = desired_fixture();
        desired.source_template = Some(PathBuf::from("/var/lib/iaas/templates/base.raw"));
        let mut observed = observed_fixture(State::Missing);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let report = report(desired, observed);
        assert!(report.blockers.is_empty());
        assert_eq!(report.changes[0].resource, "volume_backing");
    }

    #[test]
    fn blocks_missing_backing_without_template() {
        let mut observed = observed_fixture(State::Missing);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let report = report(desired_fixture(), observed);
        assert!(report.changes.is_empty());
        assert!(report.blockers[0].contains("source_template is not configured"));
    }

    #[test]
    fn refuses_to_replace_live_backing_path() {
        let mut desired = desired_fixture();
        desired.source_template = Some(PathBuf::from("/var/lib/iaas/templates/base.raw"));
        let mut observed = observed_fixture(State::Live);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;
        let report = report(desired, observed);
        assert!(report.changes.is_empty());
        assert!(report.blockers[0].contains("runtime still exists"));
    }

    #[test]
    fn provisions_without_overwriting() {
        use std::os::unix::fs::PermissionsExt;

        let directory = test_directory("provision");
        std::fs::create_dir(&directory).unwrap();
        let rublk = directory.join("rublk");
        let source = directory.join("template.raw");
        let backing = directory.join("volume.raw");
        std::fs::write(&rublk, b"#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&rublk, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&source, b"immutable template data").unwrap();
        let volume = DesiredVolume {
            volume_id: "provisioned-root".to_owned(),
            device_id: 0,
            rublk,
            backing_file: backing.clone(),
            source_template: Some(source.clone()),
            logical_block_size: Some(512),
            buffered_io: false,
        };

        provision_backing(&volume).unwrap();
        assert_eq!(std::fs::read(&backing).unwrap(), b"immutable template data");
        let ownership = ownership_path(&volume).unwrap();
        let metadata: OwnershipMetadata =
            serde_json::from_slice(&std::fs::read(&ownership).unwrap()).unwrap();
        assert_eq!(metadata.schema_version, OWNERSHIP_SCHEMA_VERSION);
        assert_eq!(metadata.managed_by, OWNERSHIP_MANAGER);
        assert_eq!(metadata.volume_id, volume.volume_id);
        assert_eq!(metadata.backing_file, backing);
        assert_eq!(metadata.source_template, source);
        assert!(validate_ownership(&volume).unwrap());
        std::fs::write(&backing, b"guest changed data").unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), b"immutable template data");
        assert!(provision_backing(&volume).is_err());
        assert_eq!(std::fs::read(&backing).unwrap(), b"guest changed data");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn blocks_mismatched_ownership_metadata() {
        let directory = test_directory("ownership-mismatch");
        std::fs::create_dir(&directory).unwrap();
        let backing = directory.join("volume.raw");
        let source = directory.join("template.raw");
        std::fs::write(&backing, b"volume data").unwrap();
        std::fs::write(&source, b"template data").unwrap();

        let mut desired = desired_fixture();
        desired.backing_file = backing;
        desired.source_template = Some(source.clone());
        let mut metadata = OwnershipMetadata::new(&desired, &source).unwrap();
        metadata.volume_id = "another-volume".to_owned();
        std::fs::write(
            ownership_path(&desired).unwrap(),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();

        let report = report(desired, observed_fixture(State::Missing));
        assert!(report.changes.is_empty());
        assert!(report.blockers[0].contains("volume_id mismatch"));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn blocks_orphaned_ownership_metadata_before_reprovisioning() {
        let directory = test_directory("orphaned-ownership");
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("template.raw");
        std::fs::write(&source, b"template data").unwrap();

        let mut desired = desired_fixture();
        desired.backing_file = directory.join("missing.raw");
        desired.source_template = Some(source.clone());
        let metadata = OwnershipMetadata::new(&desired, &source).unwrap();
        std::fs::write(
            ownership_path(&desired).unwrap(),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        let mut observed = observed_fixture(State::Missing);
        observed.backing_file_exists = false;
        observed.backing_file_regular = false;

        let report = report(desired, observed);
        assert!(report.changes.is_empty());
        assert!(report.blockers[0].contains("potentially lost data"));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
