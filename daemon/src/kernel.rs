//! Keeps the kernel in line with a policy: routes, firewall, hotspot shortcuts and TCP settings.

use std::collections::BTreeMap;
use std::{fs, io};

use anyhow::{Context, Result};
use log::{debug, info, warn};

use crate::core::USER;
use crate::firewall::{self, Entrance, Policy};
use crate::netlink::Netlink;
use crate::network::Network;
use crate::other_vpn::OtherVpn;
use crate::permission;
use crate::route::{self, Family, Rule};
use crate::tun::DEVICE;
use crate::{names, other_vpn, sys, tether};

pub struct Kernel {
    netlink: Netlink,
    current: Option<(Policy, Network)>,
    /// Whether the rules may be other than those for `current`. An earlier daemon can have left some.
    pub stale: bool,
    /// Interfaces of hotspots whose clients use the proxy, and whether they do so by way of bpf2socks.
    held: Vec<(String, bool)>,
    /// The device that marked packets leave through, if any. None if nobody knows what an earlier daemon
    /// has done.
    device: Option<Option<u32>>,
    generation: u8,
    /// What the kernel has judged connections by. It remembers that even while there are no rules.
    judged: Option<(Policy, Vec<OtherVpn>)>,
    /// The apps that have the devices of other VPNs open. It takes a while to find out.
    owners: BTreeMap<String, u32>,
    /// Why IPv6 cannot go through the proxy, if there is a reason.
    pub without_ipv6: Option<String>,
}

impl Kernel {
    pub fn open() -> io::Result<Self> {
        let netlink = Netlink::open(libc::NETLINK_ROUTE)?;
        Ok(Self {
            netlink,
            current: None,
            stale: true,
            held: Vec::new(),
            device: None,
            generation: 0,
            judged: None,
            owners: BTreeMap::new(),
            without_ipv6: None,
        })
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
        if self.current.is_some() {
            // Android may have written its own again. If this does not work, `follow` has already said so.
            let _ = permission::grant(USER);
        }
        let mut network = Network::look(&mut self.netlink, USER, &rules)?;
        self.owners.retain(|name, _| network.vpns.iter().any(|vpn| vpn.interface == *name));
        for vpn in network.vpns.iter_mut().filter(|vpn| !vpn.in_kernel) {
            vpn.owner = self.owners.get(&vpn.interface).copied().or_else(|| other_vpn::owner(&vpn.interface));
            if let Some(owner) = vpn.owner {
                self.owners.insert(vpn.interface.clone(), owner);
            }
        }
        // Otherwise the names that the core needs would be asked for in the VPN, which may need the core.
        names::use_network(network.id.filter(|_| !network.vpns.is_empty()));
        Ok(network)
    }

    /// Makes the kernel follow `policy`. None removes every trace.
    pub fn follow(&mut self, policy: Option<(&Policy, &Network)>) -> Result<()> {
        if !self.stale && policy == self.current.as_ref().map(|(policy, network)| (policy, network)) {
            return Ok(());
        }
        info!("rules for {policy:?}");
        self.stale = true;
        let held = policy.map_or_else(Vec::new, |(policy, network)| {
            let tethered = network.tethered.iter().filter(|_| policy.hotspot);
            tethered.map(|name| (name.clone(), policy.uses_bridge())).collect()
        });
        for (name, bridge) in self.held.extract_if(.., |interface| !held.contains(interface)) {
            // It may be going away itself.
            if let Err(e) = tether::release(&mut self.netlink, &name, bridge) {
                warn!("cannot release {name}: {e}");
            }
        }
        match policy {
            Some((policy, network)) => {
                if let Err(e) = permission::grant(USER) {
                    warn!("the core cannot talk with everyone nearby: {e}");
                }
                let device = if policy.uses_device() { sys::index_of(DEVICE)? } else { None };
                if self.device != Some(device) {
                    for family in Family::BOTH {
                        let removed = route::remove_ways(&mut self.netlink, family);
                        if family == Family::V4 {
                            removed?;
                        }
                    }
                    self.device = Some(device);
                }
                let judged = self.judged.replace((policy.clone(), network.vpns.clone()));
                if judged.is_some_and(|(old, vpns)| !old.judges_like(policy) || vpns != network.vpns) {
                    self.generation = self.generation.wrapping_add(1);
                }
                self.enforce(Family::V4, policy, network)?;
                // Phones where IPv6 cannot be handed over still need a proxy, and IPv6 has to stay shut.
                if let Err(e) = self.enforce(Family::V6, policy, network) {
                    warn!("IPv6 cannot use the proxy: {e:#}");
                    self.without_ipv6 = Some(format!("{e:#}"));
                    let closed = Policy { entrance: Entrance::Closed, ..policy.clone() };
                    let _ = self.enforce(Family::V6, &closed, network);
                }
            }
            None => {
                let mut clean = |family| {
                    firewall::apply(family, None)?;
                    route::remove(&mut self.netlink, family).context("cannot remove the routing")
                };
                // Not every phone has it, and `is_dirty` only knows about the other one.
                let _ = clean(Family::V6);
                clean(Family::V4)?;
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
        let device = self.device.flatten();
        route::add(&mut self.netlink, family, device).context("cannot set up routing")?;
        if family == Family::V6 && policy.uses_bridge() {
            route::add_tokens(&mut self.netlink).context("cannot set up routing for bpf2socks")?;
        }
        firewall::apply(family, Some((policy, network, self.generation))).with_context(|| match policy.entrance {
            Entrance::Tproxy { .. } | Entrance::Redirect { .. } => {
                "the kernel refuses the rules, maybe because it lacks TPROXY"
            }
            _ => "the kernel refuses the rules",
        })
    }
}

/// With a device of ours the kernel must not mind packets from addresses that are not there. Android does
/// not set this.
const FOR_DEVICE: (&str, &str) = ("/proc/sys/net/ipv4/conf/all/rp_filter", "0");

const SETTINGS: [(&str, &str); 2] = [
    // Finds the right packet size on networks that swallow the messages about it.
    ("/proc/sys/net/ipv4/tcp_mtu_probing", "1"),
    // The shared connection to the server keeps its speed over short breaks.
    ("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0"),
];

/// Changes settings of the kernel in favour of the proxy, and adds their old values to `before`.
pub fn tune(before: &mut BTreeMap<String, String>, has_device: bool) {
    if let Some(value) = (!has_device).then(|| before.remove(FOR_DEVICE.0)).flatten() {
        let _ = fs::write(FOR_DEVICE.0, value);
    }
    for (path, wanted) in SETTINGS.into_iter().chain(has_device.then_some(FOR_DEVICE)) {
        // Not every kernel has all of them.
        if let Ok(value) = fs::read_to_string(path)
            && value.trim() != wanted
            && fs::write(path, wanted).is_ok()
        {
            debug!("{path} is now {wanted} instead of {}", value.trim());
            before.entry(path.to_owned()).or_insert(value.trim().to_owned());
        }
    }
}

pub fn restore(before: &mut BTreeMap<String, String>) {
    for (path, value) in std::mem::take(before) {
        debug!("{path} is {value} again");
        let _ = fs::write(path, value);
    }
}
