// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResourceKind {
    VolumeBacking,
    VolumeRuntime,
    VmRuntime,
    VmNetwork,
    BpfVmRegistration,
    TcAttachment,
    EgressPolicy,
}

impl ResourceKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::VolumeBacking => "volume_backing",
            Self::VolumeRuntime => "volume_runtime",
            Self::VmRuntime => "vm_runtime",
            Self::VmNetwork => "vm_network",
            Self::BpfVmRegistration => "bpf_vm_registration",
            Self::TcAttachment => "tc_attachment",
            Self::EgressPolicy => "egress_policy",
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_kind_keeps_report_json_compatible() {
        assert_eq!(
            serde_json::to_string(&ResourceKind::BpfVmRegistration).unwrap(),
            r#""bpf_vm_registration""#
        );
    }
}
