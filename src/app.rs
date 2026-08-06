// SPDX-License-Identifier: Apache-2.0

use crate::cli::{Cli, Cmd};
use anyhow::Result;
use clap::Parser;

pub(crate) fn run() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();

    match cli.cmd {
        Cmd::Attach {
            devs,
            vxlan,
            uplink,
            daemon,
        } => crate::cmd_attach(devs, vxlan, uplink, daemon),
        Cmd::AddVm {
            dev,
            vm_id,
            tenant,
            ip,
            mac,
        } => crate::cmd_add_vm(&dev, vm_id, tenant, ip, &mac),
        Cmd::AddRemoteVm { tenant, ip, vtep } => crate::cmd_add_remote_vm(tenant, ip, vtep),
        Cmd::Allow { vm_id, cidr } => crate::cmd_allow(vm_id, &cidr),
        Cmd::Stats => crate::cmd_stats(),
        Cmd::Observe { json, strict } => crate::cmd_observe(json, strict),
        Cmd::Reconcile {
            desired,
            apply,
            json,
            inventory,
        } => crate::cmd_reconcile(&desired, inventory.as_deref(), apply, json),
        Cmd::WriteDesired { from, out } => crate::cmd_write_desired(&from, &out),
        Cmd::Agent {
            desired,
            inventory,
            interval_ms,
            iterations,
            json,
        } => crate::cmd_agent(
            &desired,
            inventory.as_deref(),
            interval_ms,
            iterations,
            json,
        ),
        Cmd::DumpObj { out } => {
            std::fs::write(&out, crate::BPF_OBJ)?;
            println!("wrote {} bytes to {out}", crate::BPF_OBJ.len());
            Ok(())
        }
    }
}
