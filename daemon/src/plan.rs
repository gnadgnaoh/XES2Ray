//! What the app asks for.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::network::{Kind, Network};
use crate::other_vpn::Together;

/// How connections get from the apps to the core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The firewall hands them over as they are.
    #[default]
    Tproxy,
    /// The same, but TCP over IPv4 gets another destination on its way.
    Redirect,
    /// They leave through a device of the daemon, and the core reads their packets. When another program did that, there
    /// were two modes with a device.
    #[serde(alias = "tun2socks")]
    Tun,
    /// BPF programs give them another destination.
    Bpf2socks,
    /// The same, but the device is that of a VPN, which the app opens.
    Vpn,
}

impl Mode {
    pub fn has_device(self) -> bool {
        matches!(self, Self::Tun | Self::Vpn)
    }

    pub fn simpler(self) -> Option<Self> {
        match self {
            Self::Bpf2socks => Some(Self::Tproxy),
            Self::Tproxy => Some(Self::Redirect),
            Self::Redirect => Some(Self::Tun),
            Self::Tun | Self::Vpn => None,
        }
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

/// What is different in one network, as the user wants another server there.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Special {
    /// The mobile network, by the carrier of the SIM card.
    #[serde(default)]
    pub carrier: Option<String>,
    /// Or the name of the Wi-Fi.
    #[serde(default)]
    pub wifi: Option<String>,
    pub name: String,
    pub config: Value,
    pub ipv6: bool,
    pub quic: bool,
    #[serde(default)]
    pub strict: bool,
    /// Whether not even a VPN of someone else gets past the server.
    #[serde(default)]
    pub only: bool,
}

impl Special {
    fn is_for(&self, network: &Network) -> bool {
        let fits = |wanted: &Option<String>, found: &Option<String>| wanted.is_some() && wanted == found;
        fits(&self.wifi, &network.wifi) || fits(&self.carrier, &network.carrier)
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
    /// The config of the core, complete but for what only the daemon knows.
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
    /// Without the proxy there is no internet.
    #[serde(default)]
    pub strict: bool,
    /// Whether to go on after a restart of the phone.
    #[serde(default)]
    pub autostart: bool,
    /// How it gets along with a VPN of someone else.
    #[serde(default)]
    pub together: Together,
    /// What takes the place of the above in some networks.
    #[serde(default)]
    pub specials: Vec<Special>,
    /// Whether this is one of them where nothing gets past the server.
    #[serde(skip)]
    pub only: bool,
    /// Whether nothing goes anywhere yet, as this may be one of those networks.
    #[serde(skip)]
    pub waits: bool,
}

impl Plan {
    /// What it comes down to in `network`.
    pub fn at(&self, network: &Network) -> Self {
        let mut plan = Self { specials: Vec::new(), ..self.clone() };
        if let Some(special) = self.specials.iter().find(|special| special.is_for(network)) {
            let Special { name, config, ipv6, quic, strict, only, .. } = special.clone();
            plan = Self { name, config, ipv6, quic, strict, only, ..plan };
        } else if network.unsure && self.specials.iter().any(|special| special.carrier.is_some() && special.only) {
            plan = Self { strict: true, only: true, waits: true, ..plan };
        }
        plan
    }

    /// Whether it depends on the SIM card in use.
    pub fn needs_carrier(&self) -> bool {
        self.specials.iter().any(|special| special.carrier.is_some())
    }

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
            .field("mode", &self.mode)
            .field("networks", &self.networks)
            .field("apps", &self.apps)
            .field("only_apps", &self.only_apps)
            .field("hotspot", &self.hotspot)
            .field("ipv6", &self.ipv6)
            .field("quic", &self.quic)
            .field("strict", &self.strict)
            .field("autostart", &self.autostart)
            .field("together", &self.together)
            .field("only", &self.only)
            .field("waits", &self.waits)
            .field("specials", &self.specials)
            .finish_non_exhaustive()
    }
}

/// The same is true here.
impl fmt::Debug for Special {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Special")
            .field("carrier", &self.carrier)
            .field("wifi", &self.wifi)
            .field("name", &self.name)
            .field("ipv6", &self.ipv6)
            .field("quic", &self.quic)
            .field("strict", &self.strict)
            .field("only", &self.only)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_plan_is_another_one_where_the_user_wants_that() {
        let special = |key: &str, value: &str, name: &str| json!({ key: value, "name": name, "config": { "is": name }, "ipv6": false, "quic": false, "strict": true });
        let plan: Plan = serde_json::from_value(json!({
            "id": "1", "name": "usual", "config": { "is": "usual" }, "ipv6": true, "quic": true,
            "specials": [special("carrier", "45204", "one"), special("wifi", "Home", "two")],
        }))
        .unwrap();
        let name = |carrier: Option<&str>, wifi: Option<&str>| {
            let network =
                Network { carrier: carrier.map(Into::into), wifi: wifi.map(Into::into), ..Network::default() };
            let here = plan.at(&network);
            assert_eq!((&*here.id, here.config["is"].as_str().unwrap()), ("1", &*here.name));
            assert_eq!([here.ipv6, here.quic, !here.strict], [here.name == "usual"; 3]);
            here.name
        };
        assert!(plan.needs_carrier());
        assert_eq!(name(Some("45204"), None), "one");
        assert_eq!(name(Some("45202"), None), "usual");
        assert_eq!(name(None, Some("Home")), "two");
        assert_eq!(name(None, Some("Work")), "usual");
        assert_eq!(name(None, None), "usual");
    }

    #[test]
    fn nothing_gets_past_the_server_of_a_sim_card_that_nobody_knows_yet() {
        let plan = |only| -> Plan {
            let special = json!({ "carrier": "45204", "name": "one", "config": {}, "ipv6": false, "quic": false,
                "strict": only, "only": only });
            let home = json!({ "wifi": "Home", "name": "two", "config": {}, "ipv6": false, "quic": false });
            let plan =
                json!({ "name": "usual", "config": {}, "ipv6": true, "quic": true, "specials": [special, home] });
            serde_json::from_value(plan).unwrap()
        };
        let unsure = Network { unsure: true, ..Network::default() };
        let here = plan(true).at(&unsure);
        assert_eq!((&*here.name, here.strict, here.only, here.waits), ("usual", true, true, true));
        // Nobody has asked for that here.
        let here = plan(false).at(&unsure);
        assert_eq!((&*here.name, here.strict, here.only, here.waits), ("usual", false, false, false));
        // And here everything is clear.
        let other = Network { carrier: Some("45202".into()), ..Network::default() };
        assert!(!plan(true).at(&other).waits && !plan(true).at(&Network::default()).waits);
        let home = Network { wifi: Some("Home".into()), ..unsure };
        assert_eq!((plan(true).at(&home).waits, plan(true).at(&home).name), (false, "two".into()));
    }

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
