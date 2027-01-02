//! What the daemon needs to know about the phone's connections.

use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::firewall::PROTECTED;
use crate::netlink::Netlink;
use crate::other_vpn::{self, OtherVpn};
use crate::route::{self, Address, Family, Rule};
use crate::wifi;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Wifi,
    Mobile,
    Wired,
    Vpn,
}

/// Addresses that share their first `prefix` bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub address: IpAddr,
    pub prefix: u8,
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

const fn v4(a: u8, b: u8, prefix: u8) -> Range {
    Range { address: IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), prefix }
}

const fn v6(first: u16, prefix: u8) -> Range {
    Range { address: IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, 0)), prefix }
}

/// Ranges that never lead to the internet, with multicast and broadcast.
const PRIVATE: [Range; 9] = [
    v4(10, 0, 8),
    v4(100, 64, 10),
    v4(169, 254, 16),
    v4(172, 16, 12),
    v4(192, 168, 16),
    v4(224, 0, 3),
    v6(0xfc00, 7),
    v6(0xfe80, 10),
    v6(0xff00, 8),
];

impl Range {
    /// The directly connected neighbours of `address`.
    pub(crate) fn around(address: IpAddr, prefix: u8) -> Self {
        let address = match address {
            IpAddr::V4(v4) => {
                IpAddr::V4((v4.to_bits() & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)).into())
            }
            IpAddr::V6(v6) => {
                IpAddr::V6((v6.to_bits() & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)).into())
            }
        };
        Self { address, prefix }
    }

    fn contains(&self, address: IpAddr) -> bool {
        Family::of(&address) == Family::of(&self.address) && Self::around(address, self.prefix) == *self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Network {
    /// Interface that leads to the internet.
    pub interface: Option<String>,
    pub kind: Option<Kind>,
    /// What the Wi-Fi is called, if it is one. Without root only apps that may know where the phone is get
    /// to know that.
    pub wifi: Option<String>,
    /// Who has sold the SIM card, by the codes of the country and the carrier, if somebody wants to know that.
    pub carrier: Option<String>,
    /// Whether that may still turn out to be another one, as Android has not told yet.
    #[serde(skip)]
    pub unsure: bool,
    /// Android's number for this network.
    pub id: Option<u32>,
    /// Interfaces whose clients share the connection: hotspot, USB, Bluetooth.
    #[serde(skip)]
    pub tethered: Vec<String>,
    /// Directly connected subnets assigned to each tethered interface.
    #[serde(skip)]
    pub tethered_ranges: Vec<(String, Range)>,
    /// The numbers of the networks that they share, if the phone itself uses another one. Some carriers want that.
    #[serde(skip)]
    pub shared: Vec<u32>,
    /// Directly connected ranges that do not count as private.
    #[serde(skip)]
    pub connected: Vec<Range>,
    /// The phone's own addresses towards the internet.
    pub addresses: Vec<IpAddr>,
    /// Where its DNS servers take questions. With root there is another way to them.
    #[serde(deserialize_with = "resolvers")]
    pub dns: Vec<SocketAddr>,
    /// Those of others, which are on top of it.
    #[serde(skip)]
    pub vpns: Vec<OtherVpn>,
    /// The provider for private DNS, if Android finds that it does not answer in the VPN.
    pub silent: Option<String>,
}

/// What tells one network from another when the phone comes back to it.
pub type Place = (Option<Kind>, Option<String>);

impl Network {
    /// Where the phone is. SIM cards mostly get interfaces of their own.
    pub fn place(&self) -> Place {
        (self.kind, self.wifi.as_ref().or(self.carrier.as_ref()).or(self.interface.as_ref()).cloned())
    }

    /// The network that user `uid` has below any VPN. `rules` are the ones the kernel routes by.
    pub fn look(netlink: &mut Netlink, uid: u32, rules: &[Rule]) -> io::Result<Self> {
        let addresses = route::addresses(netlink)?;
        let mut way = |family| route::way_out(netlink, family, uid, PROTECTED);
        let ways = [way(Family::V4)?, way(Family::V6)?];
        let name = ways.into_iter().flatten().find_map(route::interface_name);
        let id = name.as_ref().and_then(|name| {
            let table = rules.iter().find_map(|rule| rule.table_of(name))?;
            rules.iter().find_map(|rule| rule.network_id(table))
        });
        // On networks without IPv4 it is translated by an interface of its own, named after the real one.
        let interface = name.map(real_interface);
        let (mut tethered, mut shared) = (Vec::new(), Vec::new());
        for (client, table) in rules.iter().filter_map(Rule::tethered) {
            tethered.push(client.to_owned());
            shared.extend(rules.iter().find_map(|rule| rule.network_id(table)).filter(|number| Some(*number) != id));
        }
        tethered.sort();
        tethered.dedup();
        shared.sort();
        shared.dedup();
        let kind = interface.as_deref().map(kind_of);

        let tethered_ranges = tethered_ranges(&tethered, &addresses, route::interface_name);
        Ok(Self {
            kind,
            wifi: interface.as_deref().filter(|_| kind == Some(Kind::Wifi)).and_then(wifi::name),
            interface,
            id,
            tethered,
            tethered_ranges,
            shared,
            connected: connected(&addresses),
            vpns: other_vpn::find(rules),
            addresses: Family::BOTH
                .into_iter()
                .zip(ways)
                .filter_map(|(family, way)| Some((family, way?)))
                .flat_map(|way| addresses.iter().filter(move |at| (Family::of(&at.address), at.interface) == way))
                .map(|address| address.address)
                .collect(),
            ..Self::default()
        })
    }

    /// Whether the phone has lost an address on the way to the `next` network, or left this one.
    pub fn has_lost(&self, next: &Self) -> bool {
        self.is_left(next) || self.addresses.iter().any(|address| !next.addresses.contains(address))
    }

    /// Whether the phone is in another one now. If Android does not say so, only the addresses tell.
    pub fn is_left(&self, next: &Self) -> bool {
        match (self.id, next.id) {
            (Some(id), Some(next)) => id != next,
            _ => self.addresses.iter().any(|address| !next.addresses.contains(address)),
        }
    }

    /// Whether a connection from `source` is of no use in the `next` network. Android binds each of them to the
    /// `number` of its network, if the kernel tells, and leads it nowhere when that is gone. This is also so if the
    /// phone has got the same address again.
    pub fn loses(&self, source: IpAddr, number: Option<u32>, next: &Self) -> bool {
        let is_bound = match (self.id, next.id) {
            (Some(id), Some(next)) => id != next && number.is_none_or(|number| number == id),
            _ => false,
        };
        self.addresses.contains(&source) && (is_bound || !next.addresses.contains(&source))
    }

    /// Whether the firewall rules would be identical for both networks.
    pub fn same_for_firewall(&self, other: &Self) -> bool {
        (
            self.id,
            self.kind,
            &self.tethered,
            &self.tethered_ranges,
            &self.shared,
            &self.connected,
            &self.vpns,
            &self.addresses,
        ) == (
            other.id,
            other.kind,
            &other.tethered,
            &other.tethered_ranges,
            &other.shared,
            &other.connected,
            &other.vpns,
            &other.addresses,
        )
    }

    /// Destinations that stay outside the proxy because they are nearby.
    pub fn local(&self, family: Family) -> impl Iterator<Item = &Range> {
        PRIVATE.iter().chain(&self.connected).filter(move |range| Family::of(&range.address) == family)
    }
}

/// Reads the addresses of DNS servers. Some only hold for one interface, whose number follows: `fe80::1%3`.
fn resolvers<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<SocketAddr>, D::Error> {
    let place = |address: String| format!("[{address}]:53").parse().or_else(|_| format!("{address}:53").parse());
    Vec::deserialize(from)?.into_iter().map(|address| place(address).map_err(de::Error::custom)).collect()
}

/// Destinations that are nearby on every network.
pub fn private(family: Family) -> impl Iterator<Item = &'static Range> {
    PRIVATE.iter().filter(move |range| Family::of(&range.address) == family)
}

fn tethered_ranges(
    tethered: &[String],
    addresses: &[Address],
    name_of: impl Fn(u32) -> Option<String>,
) -> Vec<(String, Range)> {
    let mut out = Vec::new();
    for Address { interface, address, prefix } in addresses {
        if address.is_loopback() {
            continue;
        }
        let Some(name) = name_of(*interface) else { continue };
        if tethered.iter().any(|it| it == &name) {
            let entry = (name, Range::around(*address, *prefix));
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out.sort_by(|a, b| (a.0.as_str(), a.1.address, a.1.prefix).cmp(&(b.0.as_str(), b.1.address, b.1.prefix)));
    out
}

fn connected(addresses: &[Address]) -> Vec<Range> {
    let mut ranges = Vec::new();
    for Address { address, prefix, .. } in addresses {
        let range = Range::around(*address, *prefix);
        let known = address.is_loopback() || PRIVATE.iter().any(|private| private.contains(*address));
        if !known && !ranges.contains(&range) {
            ranges.push(range);
        }
    }
    ranges.sort_by_key(|range| (range.address, range.prefix));
    ranges
}

fn real_interface(name: String) -> String {
    name.strip_prefix("v4-").map(String::from).unwrap_or(name)
}

fn kind_of(interface: &str) -> Kind {
    /// Modems that pose as network cards.
    const MODEMS: [&str; 5] = ["rmnet", "ccmni", "seth", "sipa", "wwan"];
    const ETHERNET: &str = "1";

    let device = Path::new("/sys/class/net").join(interface);
    if device.join("phy80211").exists() || device.join("wireless").exists() {
        return Kind::Wifi;
    }
    if device.join("tun_flags").exists() {
        return Kind::Vpn;
    }
    let ethernet = fs::read_to_string(device.join("type")).is_ok_and(|kind| kind.trim() == ETHERNET);
    if ethernet && !MODEMS.iter().any(|modem| interface.starts_with(modem)) { Kind::Wired } else { Kind::Mobile }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str, prefix: u8) -> Address {
        Address { interface: 9, address: address.parse().unwrap(), prefix }
    }

    #[test]
    fn only_public_neighbours_need_a_range_of_their_own() {
        let ranges = connected(&[
            at("127.0.0.1", 8),
            at("::1", 128),
            at("192.168.1.7", 24),
            at("100.71.2.3", 32),
            at("fe80::1", 64),
            at("203.0.113.70", 27),
            at("2001:db8:a:1:2:3:4:5", 64),
            at("2001:db8:a:1:9:9:9:9", 64),
        ]);
        let text: Vec<_> = ranges.iter().map(Range::to_string).collect();
        assert_eq!(text, ["203.0.113.64/27", "2001:db8:a:1::/64"]);
    }

    #[test]
    fn connections_end_with_their_network() {
        let network = |id, addresses: &[&str]| Network {
            id,
            addresses: addresses.iter().map(|address| address.parse().unwrap()).collect(),
            ..Network::default()
        };
        let (address, other) = ("10.0.2.15".parse().unwrap(), "10.0.2.16".parse().unwrap());
        let mobile = network(Some(100), &["10.0.2.15", "fec0::1"]);
        assert!(!mobile.is_left(&mobile) && !mobile.has_lost(&mobile));
        assert!(!mobile.loses(address, None, &mobile));

        // It takes a while until IPv6 is there again.
        let later = network(Some(100), &["10.0.2.15"]);
        assert!(mobile.has_lost(&later) && !later.has_lost(&mobile) && !mobile.is_left(&later));
        assert!(mobile.loses("fec0::1".parse().unwrap(), Some(100), &later));
        assert!(!mobile.loses(address, None, &later));

        let wifi = network(Some(101), &["10.0.2.16"]);
        assert!(mobile.is_left(&wifi));
        assert!(mobile.loses(address, Some(100), &wifi) && mobile.loses(address, Some(0), &wifi));
        assert!(!mobile.loses(other, Some(101), &wifi) && !mobile.loses(other, None, &wifi));

        let again = network(Some(103), &["10.0.2.15", "fec0::1"]);
        assert!(mobile.is_left(&again));
        assert!(mobile.loses(address, Some(100), &again) && mobile.loses(address, None, &again));
        // One of these has just been opened, and the other one is not bound.
        assert!(!mobile.loses(address, Some(103), &again) && !mobile.loses(address, Some(0), &again));

        // Without the rules of Android only the address tells.
        let plain = network(None, &["10.0.2.15"]);
        assert!(!plain.is_left(&again) && !plain.loses(address, None, &again));
        assert!(plain.is_left(&wifi) && plain.loses(address, None, &wifi));
        assert!(!again.loses(address, Some(103), &plain) && again.loses("fec0::1".parse().unwrap(), None, &plain));
    }

    #[test]
    fn ranges_know_what_they_contain() {
        let everything = Range::around("9.9.9.9".parse().unwrap(), 0);
        assert_eq!(everything.to_string(), "0.0.0.0/0");
        assert!(everything.contains("255.255.255.255".parse().unwrap()));
        assert!(!everything.contains("::".parse().unwrap()));
        assert!(PRIVATE[1].contains("100.127.255.255".parse().unwrap()));
        assert!(!PRIVATE[1].contains("100.128.0.0".parse().unwrap()));
        assert!(PRIVATE[5].contains("255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn same_for_firewall_detects_address_change() {
        let a = Network { id: Some(100), addresses: vec!["10.0.0.2".parse().unwrap()], ..Network::default() };
        let b = Network {
            id: Some(100),
            addresses: vec!["10.0.0.2".parse().unwrap(), "10.0.0.77".parse().unwrap()],
            ..Network::default()
        };
        assert!(a.same_for_firewall(&a));
        assert!(!a.same_for_firewall(&b));
    }
}
