//! Keeps the kernel in line with a policy: routes, firewall, hotspot shortcuts and TCP settings.

use std::collections::BTreeMap;
use std::{fs, io};

use anyhow::{Context, Result};

use crate::firewall::{self, Entrance, Policy};
use crate::netlink::Netlink;
use crate::network::Network;
use crate::route::{self, Family, Rule};
use crate::tether;
use crate::xray::USER;

pub struct Kernel {
    netlink: Netlink,
    current: Option<(Policy, Network)>,
    /// Whether the rules may be other than those for `current`. An earlier daemon can have left some.
    pub stale: bool,
    /// Interfaces of hotspots whose clients use the proxy, and whether they do so by way of bpf2socks.
    held: Vec<(String, bool)>,
    generation: u8,
    /// Why IPv6 cannot go through the proxy, if there is a reason.
    pub without_ipv6: Option<String>,
}

impl Kernel {
    pub fn open() -> io::Result<Self> {
        let netlink = Netlink::open(libc::NETLINK_ROUTE)?;
        Ok(Self { netlink, current: None, stale: true, held: Vec::new(), generation: 0, without_ipv6: None })
    }

    /// Whether a daemon that did not end well has left rules behind. Routes are set first and removed
    /// last, so it is enough to look for these.
    pub fn is_dirty(&mut self) -> bool {
        route::rules(&mut self.netlink, Family::V4).is_ok_and(|rules| rules.iter().any(Rule::is_ours))
    }

    /// Looks at the phone's connections.
    pub fn network(&mut self) -> io::Result<Network> {
        let mut rules = route::rules(&mut self.netlink, Family::V4)?;
        let rules6 = route::rules(&mut self.netlink, Family::V6).unwrap_or_default();
        // When netd restarts it removes the rules of everyone.
        let gone = |rules: &[Rule]| !rules.iter().any(Rule::is_ours);
        self.stale |= self.current.is_some() && (gone(&rules) || self.without_ipv6.is_none() && gone(&rules6));
        rules.extend(rules6);
        Network::look(&mut self.netlink, USER, &rules)
    }

    /// Makes the kernel follow `policy`. None removes every trace.
    pub fn follow(&mut self, policy: Option<(&Policy, &Network)>) -> Result<()> {
        if !self.stale && policy == self.current.as_ref().map(|(policy, network)| (policy, network)) {
            return Ok(());
        }
        self.stale = true;
        let held = policy.map_or_else(Vec::new, |(policy, network)| {
            let tethered = network.tethered.iter().filter(|_| policy.hotspot);
            tethered.map(|name| (name.clone(), policy.uses_bridge())).collect()
        });
        for (name, bridge) in self.held.extract_if(.., |interface| !held.contains(interface)) {
            tether::release(&mut self.netlink, &name, bridge).with_context(|| format!("cannot release {name}"))?;
        }
        match policy {
            Some((policy, network)) => {
                if self.current.as_ref().is_some_and(|(old, _)| !old.judges_like(policy)) {
                    self.generation = self.generation.wrapping_add(1);
                }
                self.enforce(Family::V4, policy, network)?;
                // Phones where IPv6 cannot be handed over still need a proxy, and IPv6 has to stay shut.
                if let Err(e) = self.enforce(Family::V6, policy, network) {
                    self.without_ipv6 = Some(format!("{e:#}"));
                    let closed = Policy { entrance: Entrance::Closed, ..policy.clone() };
                    let _ = self.enforce(Family::V6, &closed, network);
                }
            }
            None => {
                for family in Family::BOTH {
                    let removed = firewall::apply(family, None);
                    let removed = removed.and_then(|()| Ok(route::remove(&mut self.netlink, family)?));
                    if family == Family::V4 {
                        removed?;
                    }
                }
            }
        }
        self.held = held;
        for (name, bridge) in &self.held {
            tether::hold(&mut self.netlink, name, *bridge).with_context(|| format!("cannot take over {name}"))?;
        }
        self.current = policy.map(|(policy, network)| (policy.clone(), network.clone()));
        self.stale = false;
        Ok(())
    }

    fn enforce(&mut self, family: Family, policy: &Policy, network: &Network) -> Result<()> {
        route::add(&mut self.netlink, family).context("cannot set up routing")?;
        if family == Family::V6 && policy.uses_bridge() {
            route::add_tokens(&mut self.netlink).context("cannot set up routing for bpf2socks")?;
        }
        firewall::apply(family, Some((policy, network, self.generation)))
    }
}

const SETTINGS: [(&str, &str); 2] = [
    // Finds the right packet size on networks that swallow the messages about it.
    ("/proc/sys/net/ipv4/tcp_mtu_probing", "1"),
    // The shared connection to the server keeps its speed over short breaks.
    ("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0"),
];

/// Changes settings of the kernel in favour of the proxy, and adds their old values to `before`.
pub fn tune(before: &mut BTreeMap<String, String>) {
    for (path, wanted) in SETTINGS {
        // Not every kernel has all of them.
        if let Ok(value) = fs::read_to_string(path)
            && value.trim() != wanted
            && fs::write(path, wanted).is_ok()
        {
            before.entry(path.to_owned()).or_insert(value.trim().to_owned());
        }
    }
}

pub fn restore(before: &mut BTreeMap<String, String>) {
    for (path, value) in std::mem::take(before) {
        let _ = fs::write(path, value);
    }
}

/// The way in which connections to the server should find their speed, if the kernel would choose another
/// one. BBR does not slow down each time a packet gets lost on the air. Before Linux 4.13 it needs a
/// queue that phones do not have.
pub fn congestion_control() -> Option<&'static str> {
    let read = |name| fs::read_to_string(format!("/proc/sys/{name}")).unwrap_or_default();
    let offered = read("net/ipv4/tcp_available_congestion_control").split_whitespace().any(|name| name == "bbr");
    let usual = read("net/ipv4/tcp_congestion_control").starts_with("bbr");
    let release = read("kernel/osrelease");
    let version: Vec<u32> = release.split(|c: char| !c.is_ascii_digit()).map_while(|part| part.parse().ok()).collect();
    (offered && !usual && version >= vec![4, 13]).then_some("bbr")
}
