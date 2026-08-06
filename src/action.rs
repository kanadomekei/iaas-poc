// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ResourceKind {
    VolumeBacking,
    VolumeRuntime,
    NetworkBridge,
    RemoteEndpoint,
    OverlayRuntime,
    VmRuntime,
    VmNetwork,
    BpfVmRegistration,
    TcAttachment,
    EgressPolicy,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub(crate) enum ActionSubject {
    Vm(crate::identity::VmId),
    Volume(crate::identity::VolumeId),
    Network(crate::identity::NetworkId),
    RemoteEndpoint(std::net::Ipv4Addr),
    Overlay(crate::identity::OverlayId),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub(crate) struct ActionId {
    pub(crate) subject: ActionSubject,
    pub(crate) resource: ResourceKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ActionState {
    Satisfied,
    Pending,
    Applied,
    Blocked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct ActionNode {
    pub(crate) id: ActionId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) depends_on: Vec<ActionId>,
    pub(crate) state: ActionState,
}

pub(crate) fn validate_graph(nodes: &[ActionNode]) -> Result<(), String> {
    let ids = nodes
        .iter()
        .map(|node| node.id.clone())
        .collect::<std::collections::HashSet<_>>();
    if ids.len() != nodes.len() {
        return Err("action graph contains duplicate IDs".to_owned());
    }
    if let Some(missing) = nodes
        .iter()
        .flat_map(|node| &node.depends_on)
        .find(|dependency| !ids.contains(*dependency))
    {
        return Err(format!(
            "action graph references missing dependency {missing:?}"
        ));
    }

    let mut resolved = std::collections::HashSet::new();
    while resolved.len() != nodes.len() {
        let before = resolved.len();
        for node in nodes {
            if !resolved.contains(&node.id)
                && node
                    .depends_on
                    .iter()
                    .all(|dependency| resolved.contains(dependency))
            {
                resolved.insert(node.id.clone());
            }
        }
        if resolved.len() == before {
            return Err("action graph contains a dependency cycle".to_owned());
        }
    }
    Ok(())
}

impl ResourceKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::VolumeBacking => "volume_backing",
            Self::VolumeRuntime => "volume_runtime",
            Self::NetworkBridge => "network_bridge",
            Self::RemoteEndpoint => "remote_endpoint",
            Self::OverlayRuntime => "overlay_runtime",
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

    #[test]
    fn graph_validation_rejects_missing_dependencies() {
        let missing = ActionId {
            subject: ActionSubject::Vm("vm-01".parse().unwrap()),
            resource: ResourceKind::VmRuntime,
        };
        let nodes = vec![ActionNode {
            id: ActionId {
                subject: ActionSubject::Vm("vm-01".parse().unwrap()),
                resource: ResourceKind::TcAttachment,
            },
            depends_on: vec![missing],
            state: ActionState::Pending,
        }];
        assert!(validate_graph(&nodes).is_err());
    }
}
