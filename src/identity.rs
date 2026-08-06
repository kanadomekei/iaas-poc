// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

fn valid(value: &str) -> bool {
    let mut chars = value.chars();
    !value.is_empty()
        && value.len() <= 128
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

macro_rules! resource_id {
    ($name:ident, $kind:literal) => {
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub(crate) struct $name(String);

        impl $name {
            pub(crate) fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = String;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                valid(value)
                    .then(|| Self(value.to_owned()))
                    .ok_or_else(|| format!("invalid {}: {value}", $kind))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                value.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

resource_id!(VmId, "vm_id");
resource_id!(VolumeId, "volume_id");
resource_id!(NetworkId, "network_id");
resource_id!(OverlayId, "overlay_id");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_validated_during_deserialization() {
        let vm: VmId = serde_json::from_str(r#""vm-01""#).unwrap();
        assert_eq!(vm.as_str(), "vm-01");
        assert_eq!(serde_json::to_string(&vm).unwrap(), r#""vm-01""#);
        assert!(serde_json::from_str::<VmId>(r#""bad/id""#).is_err());
        assert!(serde_json::from_str::<VolumeId>(r#""""#).is_err());
    }
}
