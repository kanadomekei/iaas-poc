// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Context, Result};
use aya::maps::{Array, Map, MapData};
use aya::Pod;
use std::path::{Path, PathBuf};

const PIN_PATH: &str = "/sys/fs/bpf/vmswitch";
const MAP_NAME: &str = "dataplane_config";

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Config {
    pub(crate) schema_version: u32,
    pub(crate) vxlan_ifindex: u32,
    pub(crate) uplink_ifindex: u32,
    pub(crate) flags: u32,
}
unsafe impl Pod for Config {}
const _: () = assert!(std::mem::size_of::<Config>() == 16);

pub(crate) fn update_loaded(
    map: &mut Map,
    vxlan_ifindex: Option<u32>,
    uplink_ifindex: Option<u32>,
) -> Result<()> {
    let mut array: Array<_, Config> = Array::try_from(map)?;
    let mut config = array.get(&0, 0).unwrap_or_default();
    config.schema_version = 1;
    if let Some(ifindex) = vxlan_ifindex {
        config.vxlan_ifindex = ifindex;
    }
    if let Some(ifindex) = uplink_ifindex {
        config.uplink_ifindex = ifindex;
    }
    array.set(0, config, 0)?;
    Ok(())
}

fn open() -> Result<Array<MapData, Config>> {
    let pin_path = Path::new(PIN_PATH);
    crate::dataplane_manifest::validate(pin_path, crate::BPF_OBJ)?;
    let path = PathBuf::from(pin_path).join(MAP_NAME);
    let map = Map::Array(
        MapData::from_pin(&path).with_context(|| format!("open pinned map {}", path.display()))?,
    );
    Ok(Array::try_from(map)?)
}

pub(crate) fn read() -> Result<Config> {
    open()?.get(&0, 0).context("read dataplane config")
}

pub(crate) fn set_vxlan_ifindex(ifindex: u32) -> Result<()> {
    let mut map = open()?;
    let mut config = map.get(&0, 0).context("read dataplane config")?;
    if config.schema_version != 1 {
        return Err(anyhow!(
            "unsupported dataplane config schema {}",
            config.schema_version
        ));
    }
    config.vxlan_ifindex = ifindex;
    map.set(0, config, 0)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_layout_matches_bpf_abi() {
        assert_eq!(std::mem::size_of::<Config>(), 16);
        assert_eq!(Config::default().vxlan_ifindex, 0);
    }
}
