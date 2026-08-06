// SPDX-License-Identifier: Apache-2.0

use crate::*;
#[cfg(test)]
pub(crate) fn reconcile(
    desired: &DesiredState,
    observed: &[ObservedVm],
    observed_sg: &ObservedSgPolicies,
    apply: bool,
) -> ReconcileReport {
    reconcile_with_deferred_vms(
        desired,
        observed,
        observed_sg,
        apply,
        &std::collections::HashSet::new(),
    )
}

pub(crate) fn reconcile_with_deferred_vms(
    desired: &DesiredState,
    observed: &[ObservedVm],
    observed_sg: &ObservedSgPolicies,
    apply: bool,
    deferred_vm_ids: &std::collections::HashSet<&str>,
) -> ReconcileReport {
    let mut changes = Vec::new();
    let mut blockers = Vec::new();
    let mut awaiting_observation = false;
    let desired_ids: std::collections::HashSet<_> =
        desired.vms.iter().map(|vm| vm.vm_id.as_str()).collect();

    for actual in observed {
        if !desired_ids.contains(actual.vm_id.as_str()) {
            blockers.push(format!(
                "unexpected running VM {} requires an explicit delete decision",
                actual.vm_id
            ));
        }
    }

    for expected in &desired.vms {
        let actual = observed
            .iter()
            .find(|vm| vm.vm_id == expected.vm_id.as_str());
        if !expected.is_present() {
            awaiting_observation |= reconcile_absent_vm(
                expected,
                actual,
                observed_sg,
                apply,
                &mut changes,
                &mut blockers,
            );
            continue;
        }
        if deferred_vm_ids.contains(expected.vm_id.as_str()) {
            awaiting_observation = true;
            continue;
        }
        let Some(actual) = actual else {
            if expected.launch.is_some() {
                let mut applied = false;
                if apply {
                    match launch_vm(expected) {
                        Ok(()) => {
                            applied = true;
                            awaiting_observation = true;
                        }
                        Err(error) => blockers
                            .push(format!("failed to launch VM {}: {error:#}", expected.vm_id)),
                    }
                }
                changes.push(ReconcileChange {
                    vm_id: expected.vm_id.clone(),
                    resource: action::ResourceKind::VmRuntime,
                    tap: expected.tap.clone(),
                    reason: "systemd unit is missing; create TAP and start VM".to_owned(),
                    applied,
                });
            } else {
                blockers.push(format!(
                    "expected systemd unit {} is not running and has no launch specification",
                    node_runtime::vm_unit(&expected.vm_id)
                ));
            }
            continue;
        };
        if let Err(error) = read_vm_ownership(expected) {
            blockers.push(format!(
                "VM {} has invalid ownership metadata: {error:#}",
                expected.vm_id
            ));
            continue;
        }
        let blocker_count = blockers.len();
        if actual.active_state != "active" || actual.sub_state != "running" {
            blockers.push(format!(
                "VM {} unit state is {}/{}",
                expected.vm_id, actual.active_state, actual.sub_state
            ));
        }
        if !actual.api_responding {
            blockers.push(format!(
                "VM {} Cloud Hypervisor API is unavailable",
                expected.vm_id
            ));
        }
        let Some(tap) = actual.taps.iter().find(|tap| tap.name == expected.tap) else {
            blockers.push(format!(
                "VM {} process does not use expected TAP {}",
                expected.vm_id, expected.tap
            ));
            continue;
        };
        if !tap.exists {
            blockers.push(format!(
                "VM {} expected TAP {} does not exist",
                expected.vm_id, expected.tap
            ));
            continue;
        }

        let matches = tap
            .bpf_vm
            .as_ref()
            .is_some_and(|actual| bpf_registration_matches(expected, actual).unwrap_or(false));
        if !matches {
            let reason = match &tap.bpf_vm {
                Some(actual) => format!(
                    "registered as vm_id={} tenant={} ip={} mac={}",
                    actual.vm_id, actual.tenant_id, actual.ipv4, actual.mac
                ),
                None => "not registered in vm_by_ifindex".to_owned(),
            };
            let mut applied = false;
            if apply && blockers.len() == blocker_count {
                match register_vm(
                    &expected.tap,
                    expected.dataplane_vm_id,
                    expected.tenant_id,
                    expected.ipv4,
                    &expected.mac,
                ) {
                    Ok(_) => applied = true,
                    Err(error) => blockers.push(format!(
                        "failed to repair VM {} eBPF registration: {error:#}",
                        expected.vm_id
                    )),
                }
            }
            changes.push(ReconcileChange {
                vm_id: expected.vm_id.clone(),
                resource: action::ResourceKind::BpfVmRegistration,
                tap: expected.tap.clone(),
                reason,
                applied,
            });
        }

        match tap.tc_from_vm_attached {
            None => blockers.push(format!(
                "VM {} could not determine whether from_vm is attached to TAP {}: {}",
                expected.vm_id,
                expected.tap,
                tap.tc_observation_error
                    .as_deref()
                    .unwrap_or("TC observation unavailable")
            )),
            Some(false) => {
                let mut applied = false;
                if apply && blockers.len() == blocker_count {
                    match ensure_from_vm_attached(&expected.tap) {
                        Ok(()) => applied = true,
                        Err(error) => blockers.push(format!(
                            "failed to repair VM {} TC attachment: {error:#}",
                            expected.vm_id
                        )),
                    }
                }
                changes.push(ReconcileChange {
                    vm_id: expected.vm_id.clone(),
                    resource: action::ResourceKind::TcAttachment,
                    tap: expected.tap.clone(),
                    reason: "from_vm is not attached to TAP ingress".to_owned(),
                    applied,
                });
            }
            Some(true) => {}
        }

        let desired_rules = desired_sg_rules(expected).expect("validated desired SG rules");
        let actual_rules = observed_sg
            .get(&expected.dataplane_vm_id)
            .cloned()
            .unwrap_or_default();
        let additions: Vec<_> = desired_rules.difference(&actual_rules).copied().collect();
        let removals: Vec<_> = actual_rules.difference(&desired_rules).copied().collect();
        if !additions.is_empty() || !removals.is_empty() {
            let mut applied = false;
            if apply && blockers.len() == blocker_count {
                match apply_sg_diff(expected.dataplane_vm_id, &additions, &removals) {
                    Ok(()) => applied = true,
                    Err(error) => blockers.push(format!(
                        "failed to repair VM {} egress policy: {error:#}",
                        expected.vm_id
                    )),
                }
            }
            changes.push(ReconcileChange {
                vm_id: expected.vm_id.clone(),
                resource: action::ResourceKind::EgressPolicy,
                tap: expected.tap.clone(),
                reason: format_sg_diff(&additions, &removals),
                applied,
            });
        }
    }

    let converged =
        !awaiting_observation && blockers.is_empty() && changes.iter().all(|change| change.applied);
    let mut report = ReconcileReport {
        apply,
        converged,
        changes,
        volume_changes: Vec::new(),
        network_changes: Vec::new(),
        remote_endpoint_changes: Vec::new(),
        overlay_changes: Vec::new(),
        actions: Vec::new(),
        blockers,
    };
    report.actions = build_action_graph(desired, &report.changes, &[], &[], &[], &[], apply);
    report
}

pub(crate) fn build_action_graph(
    desired: &DesiredState,
    vm_changes: &[ReconcileChange],
    volume_changes: &[volume::ReconcileChange],
    network_changes: &[network::ReconcileChange],
    remote_endpoint_changes: &[remote_endpoint::ReconcileChange],
    overlay_changes: &[overlay::ReconcileChange],
    apply: bool,
) -> Vec<action::ActionNode> {
    use action::{ActionId, ActionNode, ActionState, ActionSubject, ResourceKind};

    let change_state = |applied: bool| {
        if applied {
            ActionState::Applied
        } else if apply {
            ActionState::Blocked
        } else {
            ActionState::Pending
        }
    };
    let mut states = volume_changes
        .iter()
        .map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Volume(change.volume_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        })
        .chain(vm_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Vm(change.vm_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .chain(network_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Network(change.network_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .chain(remote_endpoint_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::RemoteEndpoint(change.ipv4),
                    resource: ResourceKind::RemoteEndpoint,
                },
                change_state(change.applied),
            )
        }))
        .chain(overlay_changes.iter().map(|change| {
            (
                ActionId {
                    subject: ActionSubject::Overlay(change.overlay_id.clone()),
                    resource: change.resource,
                },
                change_state(change.applied),
            )
        }))
        .collect::<std::collections::HashMap<_, _>>();

    let mut ids = Vec::new();
    for volume in &desired.volumes {
        for resource in [ResourceKind::VolumeBacking, ResourceKind::VolumeRuntime] {
            ids.push(ActionId {
                subject: ActionSubject::Volume(volume.volume_id.clone()),
                resource,
            });
        }
    }
    for network in &desired.networks {
        ids.push(ActionId {
            subject: ActionSubject::Network(network.network_id.clone()),
            resource: ResourceKind::NetworkBridge,
        });
    }
    if let Some(remote_endpoints) = &desired.remote_endpoints {
        ids.extend(remote_endpoints.iter().map(|endpoint| ActionId {
            subject: ActionSubject::RemoteEndpoint(endpoint.ipv4),
            resource: ResourceKind::RemoteEndpoint,
        }));
    }
    if let Some(overlay) = &desired.overlay {
        ids.push(ActionId {
            subject: ActionSubject::Overlay(overlay.overlay_id.clone()),
            resource: ResourceKind::OverlayRuntime,
        });
    }
    for vm in &desired.vms {
        ids.push(ActionId {
            subject: ActionSubject::Vm(vm.vm_id.clone()),
            resource: ResourceKind::VmRuntime,
        });
        if vm.is_present() {
            for resource in [
                ResourceKind::BpfVmRegistration,
                ResourceKind::TcAttachment,
                ResourceKind::EgressPolicy,
            ] {
                ids.push(ActionId {
                    subject: ActionSubject::Vm(vm.vm_id.clone()),
                    resource,
                });
            }
        }
    }
    ids.extend(states.keys().cloned());
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    let mut nodes = ids
        .into_iter()
        .map(|id| ActionNode {
            state: states.remove(&id).unwrap_or(ActionState::Satisfied),
            id,
            depends_on: Vec::new(),
        })
        .collect::<Vec<_>>();

    for node in &mut nodes {
        let candidates = match (&node.id.subject, node.id.resource) {
            (ActionSubject::Volume(volume_id), ResourceKind::VolumeRuntime) => vec![ActionId {
                subject: ActionSubject::Volume(volume_id.clone()),
                resource: ResourceKind::VolumeBacking,
            }],
            (ActionSubject::Vm(vm_id), ResourceKind::VmRuntime) => {
                let mut dependencies = Vec::new();
                if let Some(launch) = desired
                    .vms
                    .iter()
                    .find(|vm| &vm.vm_id == vm_id)
                    .and_then(|vm| vm.launch.as_ref())
                {
                    dependencies.extend(launch.disks.iter().filter_map(|disk| {
                        disk.volume_ref.clone().map(|volume_id| ActionId {
                            subject: ActionSubject::Volume(volume_id),
                            resource: ResourceKind::VolumeRuntime,
                        })
                    }));
                    if let Some(network_id) = launch.network_ref.clone() {
                        dependencies.push(ActionId {
                            subject: ActionSubject::Network(network_id),
                            resource: ResourceKind::NetworkBridge,
                        });
                    }
                }
                dependencies
            }
            (ActionSubject::Vm(vm_id), ResourceKind::VmNetwork) => vec![ActionId {
                subject: ActionSubject::Vm(vm_id.clone()),
                resource: ResourceKind::VmRuntime,
            }],
            (ActionSubject::RemoteEndpoint(ipv4), ResourceKind::RemoteEndpoint) => desired
                .remote_endpoints
                .as_deref()
                .unwrap_or_default()
                .iter()
                .find(|endpoint| &endpoint.ipv4 == ipv4)
                .map(|endpoint| {
                    let mut dependencies = vec![ActionId {
                        subject: ActionSubject::Network(endpoint.network_ref.clone()),
                        resource: ResourceKind::NetworkBridge,
                    }];
                    if let Some(overlay) = &desired.overlay {
                        dependencies.push(ActionId {
                            subject: ActionSubject::Overlay(overlay.overlay_id.clone()),
                            resource: ResourceKind::OverlayRuntime,
                        });
                    }
                    dependencies
                })
                .unwrap_or_default(),
            (
                ActionSubject::Vm(vm_id),
                ResourceKind::BpfVmRegistration
                | ResourceKind::TcAttachment
                | ResourceKind::EgressPolicy,
            ) => {
                vec![ActionId {
                    subject: ActionSubject::Vm(vm_id.clone()),
                    resource: ResourceKind::VmRuntime,
                }]
            }
            _ => Vec::new(),
        };
        node.depends_on = candidates;
    }
    loop {
        let states = nodes
            .iter()
            .map(|node| (node.id.clone(), node.state))
            .collect::<std::collections::HashMap<_, _>>();
        let mut changed = false;
        for node in &mut nodes {
            if node.state == ActionState::Satisfied
                && node.depends_on.iter().any(|dependency| {
                    states.get(dependency).copied() != Some(ActionState::Satisfied)
                })
            {
                node.state = ActionState::Pending;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    debug_assert!(action::validate_graph(&nodes).is_ok());
    nodes
}

pub(crate) fn dependent_vm_ids<'a>(
    desired: &'a DesiredState,
    changed_volume_ids: &std::collections::HashSet<crate::identity::VolumeId>,
) -> std::collections::HashSet<&'a str> {
    let changed_volume_paths = desired
        .volumes
        .iter()
        .filter(|volume| changed_volume_ids.contains(&volume.volume_id))
        .map(volume::device_path)
        .collect::<std::collections::HashSet<_>>();
    desired
        .vms
        .iter()
        .filter(|vm| {
            vm.launch.as_ref().is_some_and(|launch| {
                launch.disks.iter().any(|disk| {
                    disk.volume_ref
                        .as_ref()
                        .is_some_and(|volume_id| changed_volume_ids.contains(volume_id))
                        || disk
                            .effective_path()
                            .is_some_and(|path| changed_volume_paths.contains(path))
                })
            })
        })
        .map(|vm| vm.vm_id.as_str())
        .collect()
}

fn network_dependent_vm_ids<'a>(
    desired: &'a DesiredState,
    changed_network_ids: &std::collections::HashSet<crate::identity::NetworkId>,
) -> std::collections::HashSet<&'a str> {
    let changed_bridges = desired
        .networks
        .iter()
        .filter(|network| changed_network_ids.contains(&network.network_id))
        .map(|network| network.bridge.as_str())
        .collect::<std::collections::HashSet<_>>();
    desired
        .vms
        .iter()
        .filter(|vm| {
            vm.launch.as_ref().is_some_and(|launch| {
                launch
                    .network_ref
                    .as_ref()
                    .is_some_and(|network_id| changed_network_ids.contains(network_id))
                    || launch
                        .bridge_name()
                        .is_some_and(|bridge| changed_bridges.contains(bridge))
            })
        })
        .map(|vm| vm.vm_id.as_str())
        .collect()
}

pub(crate) fn reconcile_from_path(
    desired_path: &std::path::Path,
    inventory_path: Option<&std::path::Path>,
    apply: bool,
) -> Result<ReconcileReport> {
    let _reconcile_guard = apply
        .then(|| reconcile_lock::Guard::acquire(&reconcile_lock::default_path()))
        .transpose()?;
    let desired = load_desired_state(desired_path)?;
    if apply {
        if let Some(expected_node_id) = desired.node.node_id.as_deref() {
            let local_node_id = inventory::local_node_id()?;
            if expected_node_id != local_node_id {
                return Err(anyhow!(
                    "desired state targets node {expected_node_id}, but local node is {local_node_id}"
                ));
            }
        }
        if let Some(inventory_path) = inventory_path {
            inventory::validate_existing(inventory_path, desired_path)?;
        }
    }
    let reconcile_journal = if apply {
        inventory_path
            .map(|inventory_path| runtime_journal::begin(inventory_path, desired_path))
            .transpose()?
    } else {
        None
    };
    let overlay_report = overlay::reconcile(desired.overlay.as_ref(), apply);
    let network_report = network::reconcile(&desired.networks, apply);
    let volume_report = volume::reconcile(&desired.volumes, apply);
    let deferred_remote_networks = network_report
        .changes
        .iter()
        .filter(|change| apply && !change.applied)
        .map(|change| change.network_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let overlay_ready = overlay_report.blockers.is_empty()
        && overlay_report.changes.iter().all(|change| change.applied);
    let remote_endpoint_report = if apply && !overlay_ready && desired.overlay.is_some() {
        remote_endpoint::reconcile(&desired, false, &deferred_remote_networks)
    } else {
        remote_endpoint::reconcile(&desired, apply, &deferred_remote_networks)
    };

    // A VM that references a volume changed in this cycle must wait for a new
    // observation. Unrelated VMs remain independently repairable.
    let changed_volume_ids = volume_report
        .changes
        .iter()
        .filter(|change| apply && change.applied)
        .map(|change| change.volume_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let changed_network_ids = network_report
        .changes
        .iter()
        .filter(|change| apply && change.applied)
        .map(|change| change.network_id.clone())
        .collect::<std::collections::HashSet<_>>();
    let mut deferred_vm_ids = dependent_vm_ids(&desired, &changed_volume_ids);
    deferred_vm_ids.extend(network_dependent_vm_ids(&desired, &changed_network_ids));

    let observed = observe_vms()?;
    let observed_sg = if desired.vms.is_empty() {
        ObservedSgPolicies::new()
    } else {
        let sg_map_exists = pinned_map_exists("sg_allow")?;
        if should_observe_sg_policies(observed.len(), sg_map_exists) {
            observe_sg_policies()?
        } else {
            // An empty node has no pinned maps until launch_vm attaches the
            // datapath to its first TAP.  Treat that initial state as an empty
            // policy set, while still failing closed when a VM or stale map
            // already exists.
            ObservedSgPolicies::new()
        }
    };
    let mut report =
        reconcile_with_deferred_vms(&desired, &observed, &observed_sg, apply, &deferred_vm_ids);
    report.volume_changes = volume_report.changes;
    report.network_changes = network_report.changes;
    report.remote_endpoint_changes = remote_endpoint_report.changes;
    report.overlay_changes = overlay_report.changes;
    report.actions = build_action_graph(
        &desired,
        &report.changes,
        &report.volume_changes,
        &report.network_changes,
        &report.remote_endpoint_changes,
        &report.overlay_changes,
        apply,
    );
    report.blockers.extend(volume_report.blockers);
    report.blockers.extend(network_report.blockers);
    report.blockers.extend(remote_endpoint_report.blockers);
    report.blockers.extend(overlay_report.blockers);
    report.converged = report.converged
        && volume_report.converged
        && network_report.converged
        && remote_endpoint_report.converged
        && overlay_report.converged
        && report.blockers.is_empty();
    if apply && report.blockers.is_empty() {
        if let Some(inventory_path) = inventory_path {
            inventory::checkpoint(inventory_path, desired_path, &desired)?;
        }
    }
    if let Some(journal) = reconcile_journal {
        journal.finish(&report)?;
    }
    Ok(report)
}

pub(crate) fn cmd_reconcile(
    desired_path: &std::path::Path,
    inventory_path: Option<&std::path::Path>,
    apply: bool,
    json: bool,
) -> Result<()> {
    let report = reconcile_from_path(desired_path, inventory_path, apply)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mode = if apply { "apply" } else { "dry-run" };
        println!("reconcile mode={mode} converged={}", report.converged);
        for change in &report.changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: {} {} on {} ({})",
                change.vm_id, change.resource, change.tap, change.reason
            );
        }
        for change in &report.volume_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: volume {} {} on {} ({})",
                change.volume_id, change.resource, change.device, change.reason
            );
        }
        for change in &report.network_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: network {} {} on {} ({})",
                change.network_id, change.resource, change.bridge, change.reason
            );
        }
        for change in &report.remote_endpoint_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: remote endpoint {} ({})",
                change.ipv4, change.reason
            );
        }
        for change in &report.overlay_changes {
            let action = if change.applied { "applied" } else { "planned" };
            println!(
                "  {action}: overlay {} {} on {} ({})",
                change.overlay_id, change.resource, change.device, change.reason
            );
        }
        for blocker in &report.blockers {
            println!("  blocked: {blocker}");
        }
    }

    if report.blockers.is_empty() {
        Ok(())
    } else {
        Err(anyhow!(
            "reconcile is blocked by unsafe or missing resources"
        ))
    }
}
