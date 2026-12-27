//! What the daemon needs to know about the phone's connections.

use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::netlink::Netlink;
use crate::route::{self, Address, Family, Rule};
use crate::wifi;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    fn around(address: IpAddr, prefix: u8) -> Self {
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
    /// Android's number for this network.
    pub id: Option<u32>,
    /// Interfaces whose clients share the connection: hotspot, USB, Bluetooth.
    #[serde(skip)]
    pub tethered: Vec<String>,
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
    /// The provider for private DNS, if Android finds that it does not answer in the VPN.
    pub silent: Option<String>,
}

/// What tells one network from another when the phone comes back to it.
pub type Place = (Option<Kind>, Option<String>);

impl Network {
    /// Where the phone is. SIM cards mostly get interfaces of their own.
    pub fn place(&self) -> Place {
        (self.kind, self.wifi.as_ref().or(self.interface.as_ref()).cloned())
    }

    /// The network that user `uid` has. `rules` are the ones the kernel routes by.
    pub fn look(netlink: &mut Netlink, uid: u32, rules: &[Rule]) -> io::Result<Self> {
        let addresses = route::addresses(netlink)?;
        let ways = [route::way_out(netlink, Family::V4, uid)?, route::way_out(netlink, Family::V6, uid)?];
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

        Ok(Self {
            kind,
            wifi: interface.as_deref().filter(|_| kind == Some(Kind::Wifi)).and_then(wifi::name),
            interface,
            id,
            tethered,
            shared,
            connected: connected(&addresses),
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
    fn ranges_know_what_they_contain() {
        let everything = Range::around("9.9.9.9".parse().unwrap(), 0);
        assert_eq!(everything.to_string(), "0.0.0.0/0");
        assert!(everything.contains("255.255.255.255".parse().unwrap()));
        assert!(!everything.contains("::".parse().unwrap()));
        assert!(PRIVATE[1].contains("100.127.255.255".parse().unwrap()));
        assert!(!PRIVATE[1].contains("100.128.0.0".parse().unwrap()));
        assert!(PRIVATE[5].contains("255.255.255.255".parse().unwrap()));
    }
}
