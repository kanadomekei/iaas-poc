// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

pub(crate) const RUNTIME_DIR: &str = "/run/iaas";
pub(crate) const BPF_PIN_DIR: &str = "/sys/fs/bpf/vmswitch";
pub(crate) const VM_UNIT_PREFIX: &str = "iaas-vm-";
pub(crate) const VM_UNIT_SUFFIX: &str = ".service";

pub(crate) fn runtime_path(name: impl AsRef<Path>) -> PathBuf {
    Path::new(RUNTIME_DIR).join(name)
}

pub(crate) fn bpf_pin_path(name: impl AsRef<Path>) -> PathBuf {
    Path::new(BPF_PIN_DIR).join(name)
}

pub(crate) fn vm_unit(vm_id: impl std::fmt::Display) -> String {
    format!("{VM_UNIT_PREFIX}{vm_id}{VM_UNIT_SUFFIX}")
}

pub(crate) fn vm_api_socket(vm_id: impl std::fmt::Display) -> PathBuf {
    runtime_path(format!("{vm_id}.sock"))
}

pub(crate) fn vm_ownership(vm_id: impl std::fmt::Display) -> PathBuf {
    runtime_path(format!("{vm_id}.vmswitch-owner.json"))
}

pub(crate) fn network_ownership(network_id: impl std::fmt::Display) -> PathBuf {
    runtime_path(format!("network-{network_id}.vmswitch-owner.json"))
}

pub(crate) fn overlay_ownership(overlay_id: impl std::fmt::Display) -> PathBuf {
    runtime_path(format!("overlay-{overlay_id}.vmswitch-owner.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_all_runtime_resources_from_one_layout() {
        assert_eq!(vm_unit("vm001"), "iaas-vm-vm001.service");
        assert_eq!(vm_api_socket("vm001"), Path::new("/run/iaas/vm001.sock"));
        assert_eq!(
            vm_ownership("vm001"),
            Path::new("/run/iaas/vm001.vmswitch-owner.json")
        );
        assert_eq!(
            network_ownership("tenant7"),
            Path::new("/run/iaas/network-tenant7.vmswitch-owner.json")
        );
        assert_eq!(
            overlay_ownership("primary"),
            Path::new("/run/iaas/overlay-primary.vmswitch-owner.json")
        );
        assert_eq!(
            bpf_pin_path("vm_by_ifindex"),
            Path::new("/sys/fs/bpf/vmswitch/vm_by_ifindex")
        );
    }
}
