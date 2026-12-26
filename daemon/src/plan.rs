//! What the app asks for.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::network::Kind;

/// Which program carries the connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Make {
    /// Our own core. Also for plans of versions that did not have it.
    #[default]
    Xes2ray,
    /// The way back.
    Xray,
}

impl fmt::Display for Make {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(if *self == Self::Xes2ray { "XES2Ray Core" } else { "Xray" })
    }
}

/// How connections get from the apps to the core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The firewall hands them over as they are.
    #[default]
    Tproxy,
    /// The same, but TCP over IPv4 gets another destination on its way.
    Redirect,
    /// They leave through a device from which Xray reads their packets. For our core another program does that.
    Tun,
    /// The other program also does that for Xray.
    Tun2socks,
    /// BPF programs give them another destination.
    Bpf2socks,
    /// The app opens a VPN that ends in the core.
    Vpn,
}

impl Mode {
    /// Whether packets go through a device of our own.
    pub fn uses_device(self) -> bool {
        matches!(self, Self::Tun | Self::Tun2socks)
    }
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
    #[serde(default)]
    pub core: Make,
    /// The config of the core, in the format of Xray, complete but for what only the daemon knows.
    pub config: Value,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub networks: Networks,
    /// Names of Wi-Fi networks that do without the proxy.
    #[serde(default)]
    pub direct_wifi: Vec<String>,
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

impl Plan {
    /// What the log is about, in the words of the config.
    pub fn log_level(&self) -> &str {
        self.config["log"]["loglevel"].as_str().unwrap_or_default()
    }
}

/// For the log. In the config there are secrets.
impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Plan")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("core", &self.core)
            .field("mode", &self.mode)
            .field("networks", &self.networks)
            .field("apps", &self.apps)
            .field("only_apps", &self.only_apps)
            .field("hotspot", &self.hotspot)
            .field("ipv6", &self.ipv6)
            .field("quic", &self.quic)
            .field("direct_ports", &self.direct_ports)
            .field("strict", &self.strict)
            .field("autostart", &self.autostart)
            .finish_non_exhaustive()
    }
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
