// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

const BASE_HARDENING: &[&str] = &[
    "NoNewPrivileges=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictSUIDSGID=yes",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "SystemCallArchitectures=native",
    "TasksMax=512",
    "LimitNOFILE=65536",
    "OOMPolicy=stop",
];

pub(crate) fn harden(command: &mut Command, capability_bounding_set: &str) {
    for property in BASE_HARDENING {
        command.arg(format!("--property={property}"));
    }
    command.arg(format!(
        "--property=CapabilityBoundingSet={capability_bounding_set}"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_bounded_transient_unit_defaults() {
        let mut command = Command::new("systemd-run");
        harden(&mut command, "CAP_NET_ADMIN");
        let args = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        for expected in [
            "--property=NoNewPrivileges=yes",
            "--property=RestrictNamespaces=yes",
            "--property=TasksMax=512",
            "--property=LimitNOFILE=65536",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
        ] {
            assert!(args.iter().any(|arg| arg == expected), "missing {expected}");
        }
    }
}
