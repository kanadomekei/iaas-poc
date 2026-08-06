// SPDX-License-Identifier: Apache-2.0

use crate::identity::NetworkId;
use crate::model::DesiredState;
use anyhow::{anyhow, Context, Result};
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use aya::Pod;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;

const PIN_PATH: &str = "/sys/fs/bpf/vmswitch";
const MAP_NAME: &str = "remote_by_ip";

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesiredRemoteEndpoint {
    pub(crate) network_ref: NetworkId,
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) vtep: Ipv4Addr,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RemoteMeta {
    tenant_id: u32,
    vtep_ipv4: u32,
}
unsafe impl Pod for RemoteMeta {}
const _: () = assert!(std::mem::size_of::<RemoteMeta>() == 8);

#[derive(Debug, Serialize)]
pub(crate) struct ReconcileChange {
    pub(crate) ipv4: Ipv4Addr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) network_ref: Option<NetworkId>,
    pub(crate) reason: String,
    pub(crate) applied: bool,
}

pub(crate) struct ReconcileReport {
    pub(crate) converged: bool,
    pub(crate) changes: Vec<ReconcileChange>,
    pub(crate) blockers: Vec<String>,
}

fn open_map() -> Result<BpfHashMap<MapData, u32, RemoteMeta>> {
    crate::dataplane_manifest::validate(PathBuf::from(PIN_PATH).as_path(), crate::BPF_OBJ)?;
    let path = PathBuf::from(PIN_PATH).join(MAP_NAME);
    let map = Map::HashMap(
        MapData::from_pin(&path).with_context(|| format!("open pinned map {}", path.display()))?,
    );
    Ok(BpfHashMap::try_from(map)?)
}

pub(crate) fn register(tenant_id: u32, ipv4: Ipv4Addr, vtep: Ipv4Addr) -> Result<()> {
    open_map()?.insert(
        u32::from_ne_bytes(ipv4.octets()),
        RemoteMeta {
            tenant_id,
            vtep_ipv4: u32::from_ne_bytes(vtep.octets()),
        },
        0,
    )?;
    Ok(())
}

fn desired_entries(
    desired: &DesiredState,
) -> Result<Option<std::collections::BTreeMap<Ipv4Addr, (NetworkId, RemoteMeta)>>> {
    let Some(endpoints) = &desired.remote_endpoints else {
        return Ok(None);
    };
    let networks = desired
        .networks
        .iter()
        .map(|network| (&network.network_id, network))
        .collect::<std::collections::HashMap<_, _>>();
    endpoints
        .iter()
        .map(|endpoint| {
            let network = networks.get(&endpoint.network_ref).ok_or_else(|| {
                anyhow!(
                    "remote endpoint {} references unknown network {}",
                    endpoint.ipv4,
                    endpoint.network_ref
                )
            })?;
            let tenant_id = network.tenant_id.ok_or_else(|| {
                anyhow!(
                    "remote endpoint {} requires tenant_id on network {}",
                    endpoint.ipv4,
                    endpoint.network_ref
                )
            })?;
            Ok((
                endpoint.ipv4,
                (
                    endpoint.network_ref.clone(),
                    RemoteMeta {
                        tenant_id,
                        vtep_ipv4: u32::from_ne_bytes(endpoint.vtep.octets()),
                    },
                ),
            ))
        })
        .collect::<Result<_>>()
        .map(Some)
}

fn observe() -> Result<std::collections::BTreeMap<Ipv4Addr, RemoteMeta>> {
    open_map()?
        .iter()
        .map(|entry| {
            let (ipv4, meta) = entry.context("iterate remote_by_ip")?;
            Ok((Ipv4Addr::from(ipv4.to_ne_bytes()), meta))
        })
        .collect()
}

pub(crate) fn reconcile(
    desired: &DesiredState,
    apply: bool,
    deferred_networks: &std::collections::HashSet<NetworkId>,
) -> ReconcileReport {
    let desired_entries = match desired_entries(desired) {
        Ok(Some(entries)) => entries,
        Ok(None) => {
            return ReconcileReport {
                converged: true,
                changes: Vec::new(),
                blockers: Vec::new(),
            }
        }
        Err(error) => {
            return ReconcileReport {
                converged: false,
                changes: Vec::new(),
                blockers: vec![format!("invalid remote endpoints: {error:#}")],
            }
        }
    };

    if !PathBuf::from(PIN_PATH).join(MAP_NAME).exists() {
        return ReconcileReport {
            converged: desired_entries.is_empty(),
            changes: Vec::new(),
            blockers: if desired_entries.is_empty() {
                Vec::new()
            } else {
                vec!["remote endpoint map is missing; attach the BPF dataplane first".to_owned()]
            },
        };
    }
    let observed = match observe() {
        Ok(observed) => observed,
        Err(error) => {
            return ReconcileReport {
                converged: false,
                changes: Vec::new(),
                blockers: vec![format!("failed to observe remote endpoints: {error:#}")],
            }
        }
    };
    let ips = desired_entries
        .keys()
        .chain(observed.keys())
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let mut changes = Vec::new();
    let mut blockers = Vec::new();
    let mut map = if apply {
        match open_map() {
            Ok(map) => Some(map),
            Err(error) => {
                return ReconcileReport {
                    converged: false,
                    changes,
                    blockers: vec![format!("failed to open remote endpoint map: {error:#}")],
                }
            }
        }
    } else {
        None
    };

    for ipv4 in ips {
        let expected = desired_entries.get(&ipv4);
        let actual = observed.get(&ipv4);
        if expected.map(|(_, meta)| meta) == actual {
            continue;
        }
        if expected.is_some_and(|(network_id, _)| deferred_networks.contains(network_id)) {
            changes.push(ReconcileChange {
                ipv4,
                network_ref: expected.map(|(network_id, _)| network_id.clone()),
                reason: "network dependency is not ready".to_owned(),
                applied: false,
            });
            continue;
        }
        let reason = match (expected, actual) {
            (Some(_), None) => "remote endpoint is missing".to_owned(),
            (None, Some(_)) => "remote endpoint is not desired".to_owned(),
            (Some(_), Some(_)) => "remote endpoint metadata differs".to_owned(),
            (None, None) => unreachable!(),
        };
        let mut applied = false;
        if let Some(map) = map.as_mut() {
            let key = u32::from_ne_bytes(ipv4.octets());
            let result = (|| -> Result<()> {
                if actual.is_some() {
                    map.remove(&key)?;
                }
                if let Some((_, meta)) = expected {
                    map.insert(key, *meta, 0)?;
                }
                Ok(())
            })();
            match result {
                Ok(()) => applied = true,
                Err(error) => blockers.push(format!(
                    "failed to reconcile remote endpoint {ipv4}: {error:#}"
                )),
            }
        }
        changes.push(ReconcileChange {
            ipv4,
            network_ref: expected.map(|(network_id, _)| network_id.clone()),
            reason,
            applied,
        });
    }
    ReconcileReport {
        converged: blockers.is_empty() && changes.iter().all(|change| change.applied),
        changes,
        blockers,
    }
}
