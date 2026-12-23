//! The netfilter rules that pick out packets for the proxy.
//!
//! Every connection is judged once. The verdict is remembered in its connection mark, so later packets
//! only pass a handful of rules no matter how many apps are listed.

use std::fmt::Write;
use std::mem::discriminant;
use std::process::Command;
use std::time::Duration;

use anyhow::{Result, bail};
use log::{debug, warn};

use crate::bridge::tokens;
use crate::network::{Kind, Network};
use crate::process::GROUP;
use crate::route::{EXPLICIT, Family, NET_ID, TO_PROXY};
use crate::sys;
use crate::xray::{HIDDEN_ADDRESS, dns_port};

/// Mark of every packet Xray sends. Its sockets carry it until the very last packet, also after
/// Xray has closed them and nothing else tells whose they are.
pub const FROM_PROXY: u32 = 1 << 22;

/// Mark of packets that are turned away so that apps try something else at once.
const REFUSED: u32 = 1 << 23;

/// What a packet can only have from us.
const OUR_MARKS: u32 = TO_PROXY | REFUSED;

/// Android sets this for system services and VPN apps, whose traffic must not go through a VPN, and
/// for its own DNS queries.
pub const PROTECTED: u32 = 1 << 17;

/// Who tests whether a network leads to the internet: the system, and since Android 10 a module of its own.
const TESTERS: [u32; 2] = [1000, 1073];

/// The bits of a connection's mark that hold the verdict. Android keeps its data below them.
const VERDICT: u32 = 0xf << 20;

/// The one that is only set if the verdict is to go past the proxy.
const VERDICT_DIRECT: u32 = 1 << 20;

/// Android's translator for networks without IPv4. What it sends has been judged as IPv4 already.
const CLAT_USER: u32 = 1029;

/// Prefix of all our chains.
const OURS: &str = "XES_";

/// How connections get to Xray.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Entrance {
    /// The kernel hands them over at this port, and DNS at the one that belongs to it. Not every kernel
    /// can do that for IPv6.
    Tproxy { port: u16, ipv6: bool },
    /// bpf2socks takes them at this port before there is a packet. What still gets here has slipped
    /// through and is refused.
    Bridge { port: u16 },
    /// Not at all. They are refused.
    Closed,
}

/// What to do with whom.
#[derive(Clone, Debug, PartialEq)]
pub struct Policy {
    pub entrance: Entrance,
    /// Ranges of user IDs, and whether they are the only ones that use the proxy or the only ones that do not.
    pub users: Vec<(u32, u32)>,
    pub only_users: bool,
    pub hotspot: bool,
    /// If the server cannot reach IPv6, only DNS may use it. The rest is refused, and apps use IPv4.
    pub ipv6: bool,
    /// Without QUIC apps use TCP.
    pub quic: bool,
    /// TCP ports that never use the proxy, like `5228:5230`.
    pub direct_ports: Vec<String>,
}

impl Policy {
    /// The port for TPROXY.
    fn port(&self, family: Family) -> Option<u16> {
        match self.entrance {
            Entrance::Tproxy { port, ipv6 } if ipv6 || family == Family::V4 => Some(port),
            _ => None,
        }
    }

    pub fn uses_bridge(&self) -> bool {
        matches!(self.entrance, Entrance::Bridge { .. })
    }

    /// Whether only DNS may use the proxy.
    fn only_dns(&self, family: Family) -> bool {
        family == Family::V6 && !self.ipv6
    }

    /// Whether every connection would be treated the same as by `other`.
    pub fn judges_like(&self, other: &Self) -> bool {
        discriminant(&self.entrance) == discriminant(&other.entrance)
            && Self { entrance: other.entrance, ..self.clone() } == *other
    }
}

/// Makes the kernel follow `policy`. None removes every trace.
pub fn apply(family: Family, policy: Option<(&Policy, &Network, u8)>) -> Result<()> {
    let wanted = match policy {
        Some((policy, network, generation)) => tables(family, policy, network, generation),
        None => vec![Table::new("mangle"), Table::new("filter")],
    };
    let mut current = save(family)?;
    for _ in 0..10 {
        let script = script(&current, &wanted);
        debug!("{family:?} {script}");
        let result = sys::run(tool(family, "restore").args(["--noflush", "-w"]), script.as_bytes(), LIMIT);
        let Err(e) = result else { return Ok(()) };
        warn!("{e:#}");
        // If Android has changed something in the meantime, our changes may not fit any more.
        let now = save(family)?;
        if now == current {
            return Err(e);
        }
        current = now;
    }
    bail!("the firewall never stands still")
}

/// Other programs may hold the lock for a moment.
const LIMIT: Duration = Duration::from_secs(20);

/// The rules of everyone, without what always changes: the time and the counters of chains.
fn save(family: Family) -> Result<String> {
    let saved = sys::run(&mut tool(family, "save"), &[], LIMIT)?.stdout;
    Ok(tidy(&String::from_utf8_lossy(&saved)))
}

fn tidy(saved: &str) -> String {
    let lines = saved.lines().filter(|line| !line.starts_with('#'));
    lines.flat_map(|line| [if line.starts_with(':') { line.split('[').next().unwrap() } else { line }, "\n"]).collect()
}

fn tool(family: Family, action: &str) -> Command {
    Command::new(match family {
        Family::V4 => format!("iptables-{action}"),
        Family::V6 => format!("ip6tables-{action}"),
    })
}

struct Table {
    name: &'static str,
    chains: Vec<&'static str>,
    rules: String,
}

impl Table {
    fn new(name: &'static str) -> Self {
        Self { name, chains: Vec::new(), rules: String::new() }
    }

    fn chain(&mut self, name: &'static str, rules: &[&str]) {
        self.chains.push(name);
        for rule in rules {
            writeln!(self.rules, "-A {name} {rule}").unwrap();
        }
    }

    fn rule(&mut self, chain: &str, rule: std::fmt::Arguments) {
        writeln!(self.rules, "-A {chain} {rule}").unwrap();
    }

    /// Ahead of everything that is in a built-in chain already.
    fn enter(&mut self, chain: &str, rule: std::fmt::Arguments) {
        writeln!(self.rules, "-I {chain} {rule}").unwrap();
    }
}

/// Replaces our rules in `current` by `wanted`. Each table changes in one step, so there is never a
/// moment with half of the rules.
fn script(current: &str, wanted: &[Table]) -> String {
    let mut script = String::new();
    for table in wanted {
        writeln!(script, "*{}", table.name).unwrap();
        let mut old = Vec::new();
        for line in section(current, table.name) {
            if let Some(chain) = line.strip_prefix(':') {
                let name = chain.split(' ').next().unwrap_or_default();
                if name.starts_with(OURS) && !table.chains.contains(&name) {
                    old.push(name);
                }
            } else if let Some(rule) = line.strip_prefix("-A ")
                && !rule.starts_with(OURS)
                && (rule.contains(&format!(" -j {OURS}")) || rule.contains(&format!(" -g {OURS}")))
            {
                writeln!(script, "-D {rule}").unwrap();
            }
        }
        // Naming a chain empties it.
        for chain in old.iter().chain(&table.chains) {
            writeln!(script, ":{chain} - [0:0]").unwrap();
        }
        for chain in &old {
            writeln!(script, "-X {chain}").unwrap();
        }
        script += &table.rules;
        script += "COMMIT\n";
    }
    script
}

/// Lines of one table in what `iptables-save` printed.
fn section<'a>(saved: &'a str, table: &str) -> impl Iterator<Item = &'a str> {
    let title = format!("*{table}");
    saved.lines().skip_while(move |line| *line != title).skip(1).take_while(|line| *line != "COMMIT")
}

fn tables(family: Family, policy: &Policy, network: &Network, generation: u8) -> Vec<Table> {
    vec![mangle(family, policy, network, generation), filter(family, policy, network)]
}

fn mangle(family: Family, policy: &Policy, network: &Network, generation: u8) -> Table {
    // Numbers of an earlier generation mean nothing, so a changed policy also applies to
    // connections that exist already.
    let number = u32::from(generation % 7) * 2 + 1;
    let (direct, proxied) = (number << 20, (number + 1) << 20);
    let port = policy.port(family);
    let use_proxy = if port.is_some() { "XES_PROXY" } else { "XES_REFUSE" };
    let rest = if policy.only_dns(family) { "XES_REFUSE" } else { use_proxy };

    let mut table = Table::new("mangle");
    table.chain("XES_MARK", &[&format!("-j MARK --set-xmark {TO_PROXY:#x}/{:#x}", TO_PROXY | FROM_PROXY)]);
    table.chain("XES_UNMARK", &[&format!("-j MARK --set-xmark 0x0/{OUR_MARKS:#x}")]);
    table.chain("XES_REFUSE", &[&format!("-j MARK --set-xmark {REFUSED:#x}/{REFUSED:#x}")]);
    table.chain("XES_DIRECT", &[&format!("-j CONNMARK --set-xmark {direct:#x}/{VERDICT:#x}")]);
    table.chain("XES_PROXY", &[&format!("-j CONNMARK --set-xmark {proxied:#x}/{VERDICT:#x}"), "-j XES_MARK"]);

    // On Android the kernel answers with the mark of what it answers to. So when Xray says goodbye to
    // an app that is gone already, the answer has the mark of Xray. It is meant for Xray, and shows by
    // the verdict of its connection. Connections that Xray has opened do not have one.
    table.chain(
        "XES_XRAY",
        &["-o lo -j RETURN", &format!("-m connmark ! --mark 0x0/{VERDICT:#x} -g XES_MARK"), "-j RETURN"],
    );

    // Traffic of the phone itself.
    table.chain(
        "XES_OUT",
        &[
            &format!("-m mark --mark {FROM_PROXY:#x}/{FROM_PROXY:#x} -g XES_XRAY"),
            &format!("-m mark ! --mark 0x0/{OUR_MARKS:#x} -g XES_UNMARK"),
            "-o lo -j RETURN",
            &format!("-m connmark --mark {proxied:#x}/{VERDICT:#x} -g XES_MARK"),
            &format!("-m connmark --mark {direct:#x}/{VERDICT:#x} -j RETURN"),
            &format!("-m owner --gid-owner {GROUP} -g XES_DIRECT"),
        ],
    );
    if family == Family::V6 {
        table.rule("XES_OUT", format_args!("-m owner --uid-owner {CLAT_USER} -g XES_DIRECT"));
    }
    if let Some(id) = network.id {
        // Sockets that were tied to another network on purpose: MMS, calls, devices without internet. Android
        // also tests a network that the phone has just joined before we know of it. If there is no answer
        // without the proxy, the next packet may already find its way through it.
        let elsewhere = format!("-m mark --mark {EXPLICIT:#x}/{EXPLICIT:#x} -m mark ! --mark {id:#x}/{NET_ID:#x}");
        table.rule("XES_OUT", format_args!("{elsewhere} -m state --state ESTABLISHED -g XES_DIRECT"));
        table.rule("XES_OUT", format_args!("{elsewhere} -j RETURN"));
    }
    // The system asks DNS servers on behalf of all apps, also over TLS. When HTTP/3 gets lost on the way it
    // waits for half a minute each time, but if it is refused TLS takes over at once.
    let system = format!("-m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -m owner --uid-owner 0");
    table.rule("XES_OUT", format_args!("{system} -p udp --dport 443 -g XES_REFUSE"));
    table.rule("XES_OUT", format_args!("{system} -g {use_proxy}"));
    // Whoever has no data left gets a page of the carrier, unless they use the proxy. If Android sees that
    // page, it waits for the user to log in, and does not even try private DNS. On other networks there may
    // really be something to log in to.
    if network.kind == Some(Kind::Mobile) {
        let test = format!("-m mark --mark {0:#x}/{0:#x} -p tcp", PROTECTED | EXPLICIT);
        for (user, port) in TESTERS.into_iter().flat_map(|user| [(user, 80), (user, 443)]) {
            table.rule("XES_OUT", format_args!("{test} --dport {port} -m owner --uid-owner {user} -g {rest}"));
        }
    }
    let listed = if policy.only_users { "XES_APP" } else { "XES_DIRECT" };
    for (first, last) in &policy.users {
        table.rule("XES_OUT", format_args!("-m owner --uid-owner {first}-{last} -g {listed}"));
    }
    if !policy.only_users {
        table.rule("XES_OUT", format_args!("-m owner --socket-exists -g XES_APP"));
    }
    // Without an owner it is one of the last packets of a connection, which goes where the others went.
    table.rule(
        "XES_OUT",
        format_args!(
            "-m owner ! --socket-exists -m connmark ! --mark 0x0/{VERDICT:#x} \
             -m connmark --mark 0x0/{VERDICT_DIRECT:#x} -g XES_MARK"
        ),
    );

    // Traffic of an app that uses the proxy.
    table.chain("XES_APP", &[]);
    for protocol in ["udp", "tcp"] {
        table.rule("XES_APP", format_args!("-p {protocol} --dport 53 -g {use_proxy}"));
    }
    table.rule("XES_APP", format_args!("-m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -g XES_DIRECT"));
    for range in network.local(family) {
        table.rule("XES_APP", format_args!("-d {range} -g XES_DIRECT"));
    }
    for port in IPSEC {
        table.rule("XES_APP", format_args!("-p udp --dport {port} -g XES_DIRECT"));
    }
    for ports in &policy.direct_ports {
        table.rule("XES_APP", format_args!("-p tcp --dport {ports} -g XES_DIRECT"));
    }
    if !policy.quic {
        table.rule("XES_APP", format_args!("-p udp --dport 443 -g XES_REFUSE"));
    }
    for protocol in ["tcp", "udp"] {
        table.rule("XES_APP", format_args!("-p {protocol} -g {rest}"));
    }

    // Marked packets, back in through loopback. TPROXY also finds the sockets of connections that
    // are already open, so they need no rule of their own.
    table.chain("XES_IN", &[]);
    if let Some(port) = port {
        let address = loopback(family);
        for (packets, port) in [("tcp", port), ("udp --dport 53", dns_port(port)), ("udp", port)] {
            let target = format!("TPROXY --on-ip {address} --on-port {port} --tproxy-mark {TO_PROXY:#x}/{TO_PROXY:#x}");
            table.rule("XES_IN", format_args!("-p {packets} -j {target}"));
        }
    }
    table.chain("XES_GUARD", &["! -o lo -j DROP"]);
    table.enter("OUTPUT", format_args!("-j XES_OUT"));
    table.enter("PREROUTING", format_args!("-i lo -m mark --mark {TO_PROXY:#x}/{TO_PROXY:#x} -j XES_IN"));
    // Without this, marked packets would leave the phone when the routing rule is missing, or from
    // sockets that are tied to an interface.
    table.enter("POSTROUTING", format_args!("-m mark --mark {TO_PROXY:#x}/{TO_PROXY:#x} -j XES_GUARD"));

    if policy.hotspot && !network.tethered.is_empty() {
        table.chain("XES_TETHER", &[]);
        if policy.uses_bridge() {
            // The programs of bpf2socks have seen these already.
            table.rule("XES_TETHER", format_args!("-d {} -j RETURN", tokens(family)));
        }
        let use_proxy = if port.is_some() { "XES_IN" } else { "XES_REFUSE" };
        for protocol in ["udp", "tcp"] {
            table.rule("XES_TETHER", format_args!("-p {protocol} --dport 53 -g {use_proxy}"));
        }
        for range in network.local(family) {
            table.rule("XES_TETHER", format_args!("-d {range} -j RETURN"));
        }
        for port in IPSEC {
            table.rule("XES_TETHER", format_args!("-p udp --dport {port} -j RETURN"));
        }
        if !policy.quic {
            table.rule("XES_TETHER", format_args!("-p udp --dport 443 -g XES_REFUSE"));
        }
        let rest = if policy.only_dns(family) { "XES_REFUSE" } else { use_proxy };
        for protocol in ["tcp", "udp"] {
            table.rule("XES_TETHER", format_args!("-p {protocol} -g {rest}"));
        }
        for interface in &network.tethered {
            table.enter("PREROUTING", format_args!("-i {interface} -j XES_TETHER"));
        }
    }
    table
}

/// Ports of IPsec. Phones use it for calls over Wi-Fi, which only work from the network they are on.
const IPSEC: [u16; 2] = [500, 4500];

fn filter(family: Family, policy: &Policy, network: &Network) -> Table {
    let mut table = Table::new("filter");
    let unreachable = match family {
        Family::V4 => "icmp-port-unreachable",
        Family::V6 => "icmp6-port-unreachable",
    };
    table.chain(
        "XES_REJECT",
        &["-p tcp -j REJECT --reject-with tcp-reset", &format!("-j REJECT --reject-with {unreachable}")],
    );
    let refused = format!("-m mark --mark {REFUSED:#x}/{REFUSED:#x} -j XES_REJECT");
    table.enter("OUTPUT", format_args!("{refused}"));
    if policy.hotspot && !network.tethered.is_empty() {
        table.enter("FORWARD", format_args!("{refused}"));
    }
    // To everyone but those they are meant for, our ports look closed.
    for protocol in ["tcp", "udp"] {
        if let Some(port) = policy.port(family) {
            let ports = format!("{port}:{}", dns_port(port));
            let address = loopback(family);
            table.enter("OUTPUT", format_args!("-o lo -d {address} -p {protocol} --dport {ports} -j XES_REJECT"));
        }
        if let Entrance::Bridge { port } = policy.entrance {
            let others = format!("-p {protocol} --dport {port} ! -d {} -j XES_REJECT", tokens(family));
            table.enter("OUTPUT", format_args!("-o lo {others}"));
            table.enter("INPUT", format_args!("! -i lo {others}"));
        }
    }
    if family == Family::V4 {
        // Later packets of a connection may have no owner any more.
        for packets in ["-p tcp --syn", "-p udp"] {
            let others = format!("{packets} -m owner ! --gid-owner {GROUP}");
            table.enter("OUTPUT", format_args!("-o lo -d {HIDDEN_ADDRESS} {others} -j XES_REJECT"));
        }
    }
    table
}

fn loopback(family: Family) -> &'static str {
    match family {
        Family::V4 => "127.0.0.1",
        Family::V6 => "::1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETD: &str = "\
# Generated by iptables-save
*filter
:OUTPUT ACCEPT [0:0]
:fw_OUTPUT - [0:0]
-A OUTPUT -j fw_OUTPUT
COMMIT
*mangle
:OUTPUT ACCEPT [0:0]
:PREROUTING ACCEPT [0:0]
:XES_OLD - [0:0]
:XES_OUT - [0:0]
-A PREROUTING -i lo -m mark --mark 0x200000/0x200000 -j XES_OLD
-A OUTPUT -j XES_OUT
-A OUTPUT -j connmark_mangle_OUTPUT
-A XES_OUT -o lo -j RETURN
-A XES_OUT -p tcp -g XES_OLD
COMMIT
";

    #[test]
    fn old_rules_are_replaced_and_those_of_others_stay() {
        let mut table = Table::new("mangle");
        table.chain("XES_OUT", &["-j RETURN"]);
        table.enter("OUTPUT", format_args!("-j XES_OUT"));
        assert_eq!(
            script(&tidy(NETD), &[table, Table::new("filter")]),
            "\
*mangle
-D PREROUTING -i lo -m mark --mark 0x200000/0x200000 -j XES_OLD
-D OUTPUT -j XES_OUT
:XES_OLD - [0:0]
:XES_OUT - [0:0]
-X XES_OLD
-A XES_OUT -j RETURN
-I OUTPUT -j XES_OUT
COMMIT
*filter
COMMIT
"
        );
    }
}
