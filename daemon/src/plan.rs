//! What the app asks for.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::network::Kind;

/// How connections get from the apps to Xray.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The firewall hands them over as they are.
    #[default]
    Tproxy,
    /// BPF programs give them another destination.
    Bpf2socks,
    /// The app opens a VPN that ends in Xray.
    Vpn,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Networks {
    #[default]
    All,
    Wifi,
    Mobile,
}

impl Networks {
    /// None if nobody can tell without a network.
    pub fn include(self, kind: Option<Kind>) -> Option<bool> {
        match self {
            Self::All => Some(true),
            Self::Wifi => kind.map(|kind| kind != Kind::Mobile),
            Self::Mobile => kind.map(|kind| kind == Kind::Mobile),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    /// The app recognises its plan by this.
    #[serde(default)]
    pub id: String,
    /// Name of the server.
    pub name: String,
    /// Xray's config, complete but for what only the daemon knows.
    pub config: Value,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub networks: Networks,
    /// Package names, and whether they are the only apps that use the proxy or the only ones that do not.
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub only_apps: bool,
    #[serde(default)]
    pub hotspot: bool,
    pub ipv6: bool,
    pub quic: bool,
    /// TCP ports that never use the proxy.
    #[serde(default)]
    pub direct_ports: Vec<String>,
    /// Without the proxy there is no internet.
    #[serde(default)]
    pub strict: bool,
    /// Whether to go on after a restart of the phone.
    #[serde(default)]
    pub autostart: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_modes_include_what_their_name_says() {
        let answers = |networks: Networks| {
            [Some(Kind::Mobile), Some(Kind::Wifi), Some(Kind::Wired), None].map(|kind| networks.include(kind))
        };
        assert_eq!(answers(Networks::All), [Some(true); 4]);
        assert_eq!(answers(Networks::Wifi), [Some(false), Some(true), Some(true), None]);
        assert_eq!(answers(Networks::Mobile), [Some(true), Some(false), Some(false), None]);
    }
}
