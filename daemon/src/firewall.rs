//! The netfilter rules that pick out packets for the proxy.
//!
//! Every connection is judged once. The verdict is remembered in its connection mark, so later packets
//! only pass a handful of rules no matter how many apps are listed.

use std::fmt::Write;
use std::mem::discriminant;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use log::{debug, warn};

use crate::bridge::tokens;
use crate::core::{HIDDEN_ADDRESS, dns_port};
use crate::network::{Kind, Network};
use crate::other_vpn::Together;
use crate::process::GROUP;
use crate::route::{EXPLICIT, Family, NET_ID, TO_PROXY};
use crate::sys;
use crate::tun::DEVICE;

/// Mark of every packet the core sends. Its sockets carry it until the very last packet, also after
/// the core has closed them and nothing else tells whose they are.
const FROM_PROXY: u32 = 1 << 22;

/// Mark of packets that are turned away so that apps try something else at once.
const REFUSED: u32 = 1 << 23;

/// Mark of packets that come in from our own device.
const FROM_DEVICE: u32 = 1 << 24;

/// What a packet can only have from us.
const OUR_MARKS: u32 = TO_PROXY | REFUSED;

/// Android sets this for system services and VPN apps, whose traffic must not go through a VPN, and
/// for its own DNS queries.
pub const PROTECTED: u32 = 1 << 17;

/// Who tests whether a network leads to the internet: the system, and since Android 10 a module of its own.
const TESTERS: [u32; 2] = [1000, 1073];

/// The whole mark of the core. A VPN of someone else must get neither what it opens itself, as that one may need the
/// proxy, nor its answers to clients of the hotspot.
pub const CORE: u32 = FROM_PROXY | PROTECTED;

/// The bits of a connection's mark that hold the verdict. Android keeps its data below bit 21.
const VERDICT_SHIFT: u32 = 25;
const VERDICT: u32 = 0xf << VERDICT_SHIFT;

/// The one that is only set if the verdict is to go past the proxy.
const VERDICT_DIRECT: u32 = 1 << VERDICT_SHIFT;

/// Android's translator for networks without IPv4. What it sends has been judged as IPv4 already.
const CLAT_USER: u32 = 1029;

/// Where questions to DNS servers seem to come from when they leave through our device, in place of the
/// phone. Nobody has this address.
///
/// Whoever reads from the device sends everything from one port where the first packet has gone, so an app
/// that gets the port of an earlier question would only talk to the DNS server.
const ASKER: &str = "192.0.0.8";

/// Prefix of all our chains.
const OURS: &str = "XES_";

const NAT: &str = "nat";

/// How connections get to the core.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Entrance {
    /// The kernel hands them over at this port, and DNS at the one that belongs to it. Not every kernel
    /// can do that for IPv6.
    Tproxy { port: u16, ipv6: bool },
    /// The same, but TCP over IPv4 gets this port as its new destination.
    Redirect { port: u16, ipv6: bool },
    /// They leave through a device of our own. Who reads from it leads them to the core.
    Device { ipv6: bool },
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
    /// What to do if there is a VPN of someone else, too.
    pub together: Together,
    /// Whether it may not get past the proxy.
    pub holds_vpns: bool,
}

impl Policy {
    /// The port at which the kernel hands them over.
    fn port(&self, family: Family) -> Option<u16> {
        match self.entrance {
            Entrance::Tproxy { port, ipv6 } | Entrance::Redirect { port, ipv6 } if ipv6 || family == Family::V4 => {
                Some(port)
            }
            _ => None,
        }
    }

    /// Whether TCP gets a new destination. Few kernels can do that for IPv6, but there is TPROXY.
    fn redirects(&self, family: Family) -> bool {
        family == Family::V4 && matches!(self.entrance, Entrance::Redirect { .. })
    }

    pub fn uses_device(&self) -> bool {
        matches!(self.entrance, Entrance::Device { .. })
    }

    /// Whether marked packets get to the core.
    fn leads(&self, family: Family) -> bool {
        let device = matches!(self.entrance, Entrance::Device { ipv6 } if ipv6 || family == Family::V4);
        device || self.port(family).is_some()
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

/// Whether iptables can ask the kernel about more than the state of a connection. Not all kernels of
/// Android can do that, and most of the rules do not need it.
static KNOWS_CONNECTIONS: AtomicBool = AtomicBool::new(true);

/// Makes the kernel follow `policy`. None removes every trace.
pub fn apply(family: Family, policy: Option<(&Policy, &Network, u8)>) -> Result<()> {
    let result = replace(family, policy);
    if result.is_ok() || policy.is_none() || !KNOWS_CONNECTIONS.swap(false, Ordering::Relaxed) {
        return result;
    }
    replace(family, policy).or_else(|_| {
        KNOWS_CONNECTIONS.store(true, Ordering::Relaxed);
        result
    })
}

fn replace(family: Family, policy: Option<(&Policy, &Network, u8)>) -> Result<()> {
    let mut wanted = match policy {
        Some((policy, network, generation)) => tables(family, policy, network, generation),
        None => vec![Table::new("mangle"), Table::new("filter")],
    };
    let mut current = save(family)?;
    // OnePlus / ColorOS Android 16 may block DNS of the core in fw_OUTPUT_oplus_dns.
    if let Some(filter) = wanted.iter_mut().find(|table| table.name == "filter")
        && section(&current, "filter").any(|line| line.starts_with(":fw_OUTPUT_oplus_dns "))
        && policy.is_some()
    {
        filter.enter("fw_OUTPUT_oplus_dns", format_args!("-m owner --gid-owner {GROUP} -j RETURN"));
    }
    // Not every kernel has this table for IPv6, so it is only touched when it matters.
    if !wanted.iter().any(|table| table.name == NAT)
        && section(&current, NAT).any(|line| line.starts_with(&format!(":{OURS}")))
    {
        wanted.push(Table::new(NAT));
    }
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
    text: String,
}

impl Table {
    fn new(name: &'static str) -> Self {
        Self { name, chains: Vec::new(), text: String::new() }
    }

    fn chain(&mut self, name: &'static str, rules: &[&str]) {
        self.chains.push(name);
        self.rules(name, rules);
    }

    fn rules(&mut self, chain: &str, rules: &[&str]) {
        for rule in rules {
            self.rule(chain, format_args!("{rule}"));
        }
    }

    fn rule(&mut self, chain: &str, rule: std::fmt::Arguments) {
        writeln!(self.text, "-A {chain} {rule}").unwrap();
    }

    /// Ahead of everything that is in a built-in chain already.
    fn enter(&mut self, chain: &str, rule: std::fmt::Arguments) {
        writeln!(self.text, "-I {chain} {rule}").unwrap();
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
                && (rule.contains(&format!(" -j {OURS}"))
                    || rule.contains(&format!(" -g {OURS}"))
                    || rule.starts_with("fw_OUTPUT_oplus_dns ")
                        && rule.contains(&format!("--gid-owner {GROUP} -j RETURN")))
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
        script += &table.text;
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
    let mut tables = vec![mangle(family, policy, network, generation), filter(family, policy, network)];
    tables.extend(nat(family, policy, network));
    tables
}

/// Gives connections other addresses. The kernel remembers the ones that they had before. Few kernels can
/// do that for IPv6.
fn nat(family: Family, policy: &Policy, network: &Network) -> Option<Table> {
    let mut table = Table::new(NAT);
    if family == Family::V4 && policy.uses_device() {
        table.chain("XES_ASKER", &[&format!("-j SNAT --to-source {ASKER}")]);
        table.enter("POSTROUTING", format_args!("-o {DEVICE} -p udp --dport 53 -j XES_ASKER"));
    } else if policy.redirects(family) {
        table.chain("XES_REDIRECT", &[&format!("-p tcp -j REDIRECT --to-ports {}", policy.port(family)?)]);
        let marked = format!("-p tcp -m mark --mark {TO_PROXY:#x}/{TO_PROXY:#x} -j XES_REDIRECT");
        table.enter("OUTPUT", format_args!("{marked}"));
        for interface in network.tethered.iter().filter(|_| policy.hotspot) {
            table.enter("PREROUTING", format_args!("-i {interface} {marked}"));
        }
    } else {
        return None;
    }
    Some(table)
}

fn mangle(family: Family, policy: &Policy, network: &Network, generation: u8) -> Table {
    // Numbers of an earlier generation mean nothing, so a changed policy also applies to
    // connections that exist already.
    let number = u32::from(generation % 7) * 2 + 1;
    let (direct, proxied) = (number << VERDICT_SHIFT, (number + 1) << VERDICT_SHIFT);
    let port = policy.port(family);
    let use_proxy = if policy.leads(family) { "XES_PROXY" } else { "XES_REFUSE" };
    let rest = if policy.only_dns(family) { "XES_REFUSE" } else { use_proxy };
    let device = if policy.uses_device() { DEVICE } else { "lo" };

    let mut table = Table::new("mangle");
    table.chain("XES_MARK", &[&format!("-j MARK --set-xmark {TO_PROXY:#x}/{:#x}", TO_PROXY | FROM_PROXY)]);
    // The kernel answers with the mark of what it answers to. Here it speaks for the core.
    let unmark = format!("-j MARK --set-xmark {FROM_PROXY:#x}/{:#x}", OUR_MARKS | FROM_PROXY);
    table.chain("XES_UNMARK", &[&unmark]);
    table.chain("XES_REFUSE", &[&format!("-j MARK --set-xmark {REFUSED:#x}/{REFUSED:#x}")]);
    table.chain("XES_DIRECT", &[&format!("-j CONNMARK --set-xmark {direct:#x}/{VERDICT:#x}")]);
    table.chain("XES_PROXY", &[&format!("-j CONNMARK --set-xmark {proxied:#x}/{VERDICT:#x}"), "-j XES_MARK"]);

    // When the core says goodbye to an app that is gone already, the kernel answers with the mark of the core, but
    // from no socket of it. That is meant for the core, and shows by the verdict of its connection, as those
    // that the core has opened do not have one. If the kernel has forgotten the connection by then, it either
    // takes the goodbye for the start of a new one, or does not know what to make of it.
    table.chain(
        "XES_CORE",
        &[
            "-o lo -j RETURN",
            &format!("-m owner --gid-owner {GROUP} -j RETURN"),
            &format!("-m connmark ! --mark 0x0/{VERDICT:#x} -g XES_MARK"),
        ],
    );
    for interface in &network.tethered {
        table.rule("XES_CORE", format_args!("-o {interface} -j RETURN"));
    }
    if KNOWS_CONNECTIONS.load(Ordering::Relaxed) {
        table.rules(
            "XES_CORE",
            &["-m conntrack --ctdir REPLY -g XES_MARK", "-m conntrack --ctstate INVALID -g XES_MARK"],
        );
    }

    // Traffic of the phone itself.
    table.chain(
        "XES_OUT",
        &[
            &format!("-m mark --mark {FROM_PROXY:#x}/{FROM_PROXY:#x} -g XES_CORE"),
            &format!("-m mark ! --mark 0x0/{OUR_MARKS:#x} -g XES_UNMARK"),
            "-o lo -j RETURN",
        ],
    );
    if policy.uses_device() {
        // What the kernel answers itself goes back to where the question came from.
        table.rule("XES_OUT", format_args!("-m mark --mark {FROM_DEVICE:#x}/{FROM_DEVICE:#x} -g XES_MARK"));
        table.chain("XES_DEVICE", &[&format!("-j MARK --set-xmark {FROM_DEVICE:#x}/{FROM_DEVICE:#x}")]);
        table.enter("PREROUTING", format_args!("-i {DEVICE} -j XES_DEVICE"));
    }
    if policy.redirects(family) {
        // The kernel knows where these go.
        table.rule("XES_OUT", format_args!("-p tcp -m conntrack --ctstate DNAT -j RETURN"));
    }
    table.rules(
        "XES_OUT",
        &[
            &format!("-m connmark --mark {proxied:#x}/{VERDICT:#x} -g XES_MARK"),
            &format!("-m connmark --mark {direct:#x}/{VERDICT:#x} -j RETURN"),
            &format!("-m owner --gid-owner {GROUP} -g XES_DIRECT"),
        ],
    );
    if family == Family::V6 {
        table.rule("XES_OUT", format_args!("-m owner --uid-owner {CLAT_USER} -g XES_DIRECT"));
    }
    if policy.hotspot && policy.uses_device() {
        // Android's DNS server for the hotspot asks where the clients would get their connection from.
        for id in &network.shared {
            let theirs = format!("-m mark --mark {:#x}/{:#x}", EXPLICIT | id, EXPLICIT | NET_ID);
            for protocol in ["udp", "tcp"] {
                table.rule("XES_OUT", format_args!("-p {protocol} --dport 53 {theirs} -g {use_proxy}"));
            }
        }
    }
    // By now the kernel has found the way that a packet would take.
    for vpn in &network.vpns {
        let into = format!("-o {}", vpn.interface);
        if policy.together != Together::Before {
            table.rule("XES_OUT", format_args!("{into} -g XES_DIRECT"));
            continue;
        }
        // Only the DNS servers of the VPN know what is behind it. But nobody can tell for which app the system asks,
        // and most of them must find names also when the VPN does not work.
        let target = if vpn.is_wide && !policy.only_users { use_proxy } else { "XES_DIRECT" };
        for (protocol, port) in [("udp", 53), ("tcp", 53), ("tcp", 853)] {
            let system = format!("-m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -p {protocol} --dport {port}");
            table.rule("XES_OUT", format_args!("{into} {system} -g {target}"));
            let root_dns = format!("-m owner --uid-owner 0 -p {protocol} --dport {port}");
            table.rule("XES_OUT", format_args!("{into} {root_dns} -g {target}"));
        }
    }
    if !network.vpns.is_empty() {
        table.chain("XES_VPN", &[]);
        for range in network.local(family) {
            table.rule("XES_VPN", format_args!("-d {range} -g XES_DIRECT"));
        }
        if policy.together == Together::Through {
            for protocol in ["udp", "tcp"] {
                table.rule("XES_VPN", format_args!("-p {protocol} --dport 53 -g {use_proxy}"));
            }
            for protocol in ["tcp", "udp"] {
                table.rule("XES_VPN", format_args!("-p {protocol} -g {rest}"));
            }
        } else {
            let target = if policy.holds_vpns { "XES_REFUSE" } else { "XES_DIRECT" };
            table.rule("XES_VPN", format_args!("-g {target}"));
        }
    }
    for vpn in &network.vpns {
        // What it sends itself.
        if vpn.in_kernel {
            let none = NET_ID | EXPLICIT | PROTECTED;
            table.rule("XES_OUT", format_args!("-p udp -m mark --mark {PROTECTED:#x}/{none:#x} -g XES_VPN"));
        }
        if let Some(owner) = vpn.owner {
            let theirs = format!("-m owner --uid-owner {owner}");
            if policy.together == Together::Through {
                table.rule("XES_OUT", format_args!("{theirs} -g XES_VPN"));
            } else {
                table.rule("XES_OUT", format_args!("{theirs} -m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -g XES_VPN"));
            }
        }
    }
    if let Some(id) = network.id {
        // Sockets that were tied to another network on purpose: MMS, calls, devices without internet. Android
        // also tests a network that the phone has just joined before we know of it. If there is no answer
        // without the proxy, the next packet may already find its way through it.
        let elsewhere = format!("-m mark --mark {EXPLICIT:#x}/{EXPLICIT:#x} -m mark ! --mark {id:#x}/{NET_ID:#x}");
        table.rule("XES_OUT", format_args!("{elsewhere} -m state --state ESTABLISHED -g XES_DIRECT"));
        table.rule("XES_OUT", format_args!("{elsewhere} -j RETURN"));
    }
    // When hotspot proxying is disabled, keep dnsmasq (uid 1052) upstream DNS direct so tether clients bypass proxy.
    if !policy.hotspot && !network.tethered.is_empty() {
        for protocol in ["udp", "tcp"] {
            table.rule("XES_OUT", format_args!("-m owner --uid-owner 1052 -p {protocol} --dport 53 -g XES_DIRECT"));
        }
    }
    // The system asks DNS servers on behalf of all apps, also over TLS. When HTTP/3 gets lost on the way it
    // waits for half a minute each time, but if it is refused TLS takes over at once.
    for uid in [0, 1051] {
        let system = format!("-m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -m owner --uid-owner {uid}");
        table.rule("XES_OUT", format_args!("{system} -p udp --dport 443 -g XES_REFUSE"));
        table.rule("XES_OUT", format_args!("{system} -g {use_proxy}"));
    }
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
    for range in network.local(family) {
        table.rule("XES_APP", format_args!("-d {range} -g XES_DIRECT"));
    }
    // Google Play Services marks its FCM socket as PROTECTED (0x20000) when binding to the active
    // network; let the core decide whether ports 5228-5230 go direct or through the proxy.
    table.rule("XES_APP", format_args!("-p tcp --dport 5228:5230 -g {rest}"));
    table.rule("XES_APP", format_args!("-m mark --mark {PROTECTED:#x}/{PROTECTED:#x} -g XES_DIRECT"));
    for port in IPSEC {
        table.rule("XES_APP", format_args!("-p udp --dport {port} -g XES_DIRECT"));
    }
    if !policy.quic {
        table.rule("XES_APP", format_args!("-p udp --dport 443 -g XES_REFUSE"));
    }
    for protocol in ["tcp", "udp"] {
        table.rule("XES_APP", format_args!("-p {protocol} -g {rest}"));
    }
    // The kernel tells the other end of a proxied connection that nobody is there any more.
    table.rule(
        "XES_APP",
        format_args!("-m connmark ! --mark 0x0/{VERDICT:#x} -m connmark --mark 0x0/{VERDICT_DIRECT:#x} -g XES_MARK"),
    );

    // Marked packets, back in through loopback. TPROXY also finds the sockets of connections that
    // are already open, so they need no rule of their own.
    table.chain("XES_IN", &[]);
    if let Some(port) = port {
        if family == Family::V6 && forgets_openings(&sys::kernel_version()) {
            table.rule("XES_IN", format_args!("-p tcp ! --syn -g XES_MARK"));
        }
        let address = loopback(family);
        let ways = [("tcp", port), ("udp --dport 53", dns_port(port)), ("udp", port)];
        for (packets, port) in ways.into_iter().skip(policy.redirects(family).into()) {
            let target = format!("TPROXY --on-ip {address} --on-port {port} --tproxy-mark {TO_PROXY:#x}/{TO_PROXY:#x}");
            table.rule("XES_IN", format_args!("-p {packets} -j {target}"));
        }
    }
    table.chain("XES_GUARD", &[&format!("! -o {device} -j DROP")]);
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
        let use_proxy = |protocol| match policy.entrance {
            _ if !policy.leads(family) => "XES_REFUSE",
            Entrance::Device { .. } => "XES_MARK",
            _ if protocol == "tcp" && policy.redirects(family) => "XES_MARK",
            _ => "XES_IN",
        };
        // What goes to an address of the phone cannot leave through a device. Then Android's DNS server
        // for the hotspot answers, and asks through the proxy.
        let dns_first = !policy.uses_device();
        let dns = |table: &mut Table| {
            for protocol in ["udp", "tcp"] {
                table.rule("XES_TETHER", format_args!("-p {protocol} --dport 53 -g {}", use_proxy(protocol)));
            }
        };
        if dns_first {
            dns(&mut table);
        }
        for range in network.local(family) {
            table.rule("XES_TETHER", format_args!("-d {range} -j RETURN"));
        }
        if !dns_first {
            dns(&mut table);
        }
        for port in IPSEC {
            table.rule("XES_TETHER", format_args!("-p udp --dport {port} -j RETURN"));
        }
        if !policy.quic {
            table.rule("XES_TETHER", format_args!("-p udp --dport 443 -g XES_REFUSE"));
        }
        for protocol in ["tcp", "udp"] {
            let rest = if policy.only_dns(family) { "XES_REFUSE" } else { use_proxy(protocol) };
            table.rule("XES_TETHER", format_args!("-p {protocol} -g {rest}"));
        }
        for interface in &network.tethered {
            if network.interface.as_deref() == Some(interface.as_str()) {
                let subnets: Vec<_> = network
                    .tethered_ranges
                    .iter()
                    .filter(|(iface, range)| iface == interface && Family::of(&range.address) == family)
                    .map(|(_, range)| range.to_string())
                    .collect();
                if subnets.is_empty() {
                    let subnet = if family == Family::V4 { "192.168.43.0/24" } else { "fe80::/10" };
                    table.enter("PREROUTING", format_args!("-i {interface} -s {subnet} -j XES_TETHER"));
                } else {
                    for subnet in subnets {
                        table.enter("PREROUTING", format_args!("-i {interface} -s {subnet} -j XES_TETHER"));
                    }
                }
            } else {
                table.enter("PREROUTING", format_args!("-i {interface} -j XES_TETHER"));
            }
        }
    }
    table
}

/// From Linux 4.4 to 4.8, TPROXY takes a connection over IPv6 that is just being opened for one of someone
/// else, and throws its packets away. All but the first one find their way without help there.
fn forgets_openings(kernel: &[u32]) -> bool {
    let version = (kernel.first().copied().unwrap_or(0), kernel.get(1).copied().unwrap_or(0));
    ((4, 4)..(4, 9)).contains(&version)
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
        if policy.uses_device() {
            // Android only lets clients of the hotspot through to networks that it knows.
            table.chain("XES_ACCEPT", &["-j ACCEPT"]);
            for interface in &network.tethered {
                table.enter("FORWARD", format_args!("-i {interface} -o {DEVICE} -j XES_ACCEPT"));
                table.enter("FORWARD", format_args!("-i {DEVICE} -o {interface} -j XES_ACCEPT"));
            }
        }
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
    if let Entrance::Redirect { port, .. } = policy.entrance {
        // For clients of the hotspot the core listens at every address, also at those of IPv6.
        let ours = format!("-p tcp --dport {port}");
        table.enter("OUTPUT", format_args!("-o lo {ours} -j XES_REJECT"));
        let marked = format!("--mark {TO_PROXY:#x}/{TO_PROXY:#x}");
        if policy.redirects(family) {
            table.enter("INPUT", format_args!("! -i lo {ours} -m conntrack ! --ctstate DNAT -j XES_REJECT"));
            // Only the first packet of a connection can get a new destination. What was on its way before
            // that would go nowhere, so apps have to start over.
            table.enter("INPUT", format_args!("-p tcp -m mark {marked} -m conntrack ! --ctstate DNAT -j XES_REJECT"));
        } else {
            table.enter("INPUT", format_args!("! -i lo {ours} -m mark ! {marked} -j XES_REJECT"));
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
    fn only_some_kernels_need_help_with_ipv6() {
        let with_help = [[3, 18, 91], [4, 3, 0], [4, 4, 124], [4, 8, 17], [4, 9, 0], [4, 14, 357], [6, 12, 69]];
        assert_eq!(with_help.map(|kernel| forgets_openings(&kernel)), [false, false, true, true, false, false, false]);
    }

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

    #[test]
    fn shared_hotspot_interface_uses_actual_interface_subnet() {
        let policy = Policy {
            entrance: Entrance::Tproxy { port: 12345, ipv6: true },
            users: Vec::new(),
            only_users: false,
            hotspot: true,
            ipv6: true,
            quic: true,
            together: Together::Through,
            holds_vpns: false,
        };
        let subnet = crate::network::Range::around("192.168.187.1".parse().unwrap(), 24);
        let network = Network {
            interface: Some("wlan0".into()),
            kind: Some(Kind::Wifi),
            tethered: vec!["wlan0".into()],
            tethered_ranges: vec![("wlan0".into(), subnet)],
            ..Network::default()
        };
        let table = mangle(Family::V4, &policy, &network, 1);
        assert!(table.text.contains("-I PREROUTING -i wlan0 -s 192.168.187.0/24 -j XES_TETHER"));
        assert!(!table.text.contains("192.168.43.0/24"));
    }
}
