//! Keeps the kernel in line with a policy: routes, firewall, hotspot shortcuts and TCP settings.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::{fs, io};

use anyhow::{Context, Result};

use crate::firewall::{self, Policy};
use crate::netlink::Netlink;
use crate::network::Network;
use crate::route::{self, Family, Rule};
use crate::tether;
use crate::xray::USER;

pub struct Kernel {
    netlink: Netlink,
    current: Option<(Policy, Network)>,
    generation: u8,
    /// Why IPv6 cannot go through the proxy, if there is a reason.
    pub without_ipv6: Option<String>,
}

impl Kernel {
    pub fn open() -> io::Result<Self> {
        Ok(Self { netlink: Netlink::open(libc::NETLINK_ROUTE)?, current: None, generation: 0, without_ipv6: None })
    }

    /// Whether a daemon that did not end well has left rules behind. Routes are set first and removed
    /// last, so it is enough to look for these.
    pub fn is_dirty(&mut self) -> bool {
        route::rules(&mut self.netlink, Family::V4).is_ok_and(|rules| rules.iter().any(Rule::is_ours))
    }

    /// Looks at the phone's connections.
    pub fn network(&mut self) -> io::Result<Network> {
        let mut rules = route::rules(&mut self.netlink, Family::V4)?;
        if !rules.iter().any(Rule::is_ours) {
            // When netd restarts it removes the rules of everyone.
            self.current = None;
        }
        rules.extend(route::rules(&mut self.netlink, Family::V6).unwrap_or_default());
        Network::look(&mut self.netlink, USER, &rules)
    }

    /// Makes the kernel follow `policy`. None removes every trace.
    pub fn follow(&mut self, policy: Option<(&Policy, &Network)>) -> Result<()> {
        if policy == self.current.as_ref().map(|(policy, network)| (policy, network)) {
            return Ok(());
        }
        let released = self.current.take();
        match policy {
            Some((policy, network)) => {
                if released.as_ref().is_some_and(|(old, _)| !old.judges_like(policy)) {
                    self.generation = self.generation.wrapping_add(1);
                }
                self.enforce(Family::V4, policy, network)?;
                // Phones where IPv6 cannot be handed over still need a proxy, and IPv6 has to stay shut.
                if let Err(e) = self.enforce(Family::V6, policy, network) {
                    self.without_ipv6 = Some(format!("{e:#}"));
                    let _ = self.enforce(Family::V6, &Policy { port6: None, ..policy.clone() }, network);
                }
                self.hold_shortcuts(policy, network)?;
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
        for name in released.iter().flat_map(|(_, network)| &network.tethered) {
            if !policy.is_some_and(|(policy, network)| policy.hotspot && network.tethered.contains(name)) {
                self.on_interface(name, tether::release)?;
            }
        }
        self.current = policy.map(|(policy, network)| (policy.clone(), network.clone()));
        Ok(())
    }

    fn enforce(&mut self, family: Family, policy: &Policy, network: &Network) -> Result<()> {
        route::add(&mut self.netlink, family).context("cannot set up routing")?;
        firewall::apply(family, Some((policy, network, self.generation)))
    }

    fn hold_shortcuts(&mut self, policy: &Policy, network: &Network) -> Result<()> {
        for name in network.tethered.iter().filter(|_| policy.hotspot) {
            self.on_interface(name, tether::hold).with_context(|| format!("cannot take over {name}"))?;
        }
        Ok(())
    }

    /// Does nothing if the interface is gone.
    fn on_interface(&mut self, name: &str, action: fn(&mut Netlink, u32) -> io::Result<()>) -> io::Result<()> {
        let name = CString::new(name)?;
        match unsafe { libc::if_nametoindex(name.as_ptr()) } {
            0 => Ok(()),
            index => action(&mut self.netlink, index),
        }
    }
}

const SETTINGS: [(&str, &str); 2] = [
    // Finds the right packet size on networks that swallow the messages about it.
    ("/proc/sys/net/ipv4/tcp_mtu_probing", "1"),
    // The shared connection to the server keeps its speed over short breaks.
    ("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0"),
];

/// Changes settings of the kernel in favour of long connections, and adds their old values to `before`.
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
