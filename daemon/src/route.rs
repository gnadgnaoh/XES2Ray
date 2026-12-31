//! Policy routing: the rules and routes that lead marked packets to the proxy, and what netd's own
//! rules tell about the state of the network.

use std::io;
use std::net::IpAddr;

use crate::bridge::tokens;
use crate::netlink::{Message, Netlink, Request, attributes, number, u32_at};
use crate::network::Range;
use crate::sys;
use crate::tun::DEVICE;

/// Mark of packets on their way to the proxy. Android keeps its own data in the lower 21 bits.
pub const TO_PROXY: u32 = 1 << 21;

/// Rules of netd start at 10000.
const PRIORITY: u32 = 9000;
const TABLE: u32 = 100;

/// Where Android has the ways to clients of the hotspot. The number has never changed.
const CLIENTS: u32 = 97;

/// Tells our rules and routes from those of others.
const PROTOCOL: u8 = 86;

const LOOPBACK: u32 = 1;

/// Bits of Android's packet marks.
pub const NET_ID: u32 = 0xffff;
pub const EXPLICIT: u32 = 1 << 16;

const FR_ACT_TO_TBL: u8 = 1;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const RTA_MARK: u16 = 16;
const RTA_UID: u16 = 25;

/// Netlink groups that tell when rules or addresses change, for IPv4 and IPv6.
pub const CHANGES: [u32; 4] = [8, 19, 5, 9];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const BOTH: [Self; 2] = [Self::V4, Self::V6];

    pub fn number(self) -> u8 {
        match self {
            Self::V4 => libc::AF_INET as u8,
            Self::V6 => libc::AF_INET6 as u8,
        }
    }

    pub fn of(address: &IpAddr) -> Self {
        if address.is_ipv4() { Self::V4 } else { Self::V6 }
    }
}

/// `struct rtmsg`. `struct fib_rule_hdr` has the same layout.
fn header(family: Family, prefix: u8, table: u32, protocol: u8, scope: u8, kind: u8, flags: u32) -> [u8; 12] {
    let table = u8::try_from(table).unwrap_or(0);
    let mut bytes = [family.number(), prefix, 0, 0, table, protocol, scope, kind, 0, 0, 0, 0];
    bytes[8..].copy_from_slice(&flags.to_ne_bytes());
    bytes
}

fn proxy_rule(kind: u16, flags: i32, family: Family) -> Request {
    Request::new(kind, flags, &header(family, 0, TABLE, 0, 0, FR_ACT_TO_TBL, 0))
        .number(FRA_PRIORITY, PRIORITY)
        .number(FRA_FWMARK, TO_PROXY)
        .number(FRA_FWMASK, TO_PROXY)
        .number(FRA_TABLE, TABLE)
        .attribute(FRA_PROTOCOL, &[PROTOCOL])
}

/// What bpf2socks, a program of root, answers clients of the hotspot. It has no mark, so it would go to the VPN of
/// someone else.
fn answer_rule(kind: u16, flags: i32, family: Family) -> Request {
    Request::new(kind, flags, &header(family, 0, CLIENTS, 0, 0, FR_ACT_TO_TBL, 0))
        .number(FRA_PRIORITY, PRIORITY + 1)
        .number(FRA_TABLE, CLIENTS)
        .attribute(FRA_UID_RANGE, &[0; 8])
        .attribute(FRA_PROTOCOL, &[PROTOCOL])
}

/// Everything counts as an address of the phone, so marked packets come back in through loopback.
/// The way to the core: back into the phone, or out through a device.
fn proxy_route(kind: u16, flags: i32, family: Family, device: Option<u32>) -> Request {
    let Some(device) = device else { return local_route(kind, flags, family, 0, TABLE) };
    let header = header(family, 0, TABLE, PROTOCOL, libc::RT_SCOPE_LINK, libc::RTN_UNICAST, 0);
    Request::new(kind, flags, &header).number(libc::RTA_TABLE, TABLE).number(libc::RTA_OIF, device)
}

/// The addresses that bpf2socks makes up for IPv6. Those for IPv4 are on loopback anyway.
fn token_route(kind: u16, flags: i32) -> Request {
    let Range { address, prefix } = tokens(Family::V6);
    let route = local_route(kind, flags, Family::V6, prefix, libc::RT_TABLE_LOCAL.into());
    match address {
        IpAddr::V4(address) => route.attribute(libc::RTA_DST, &address.octets()),
        IpAddr::V6(address) => route.attribute(libc::RTA_DST, &address.octets()),
    }
}

fn local_route(kind: u16, flags: i32, family: Family, prefix: u8, table: u32) -> Request {
    let header = header(family, prefix, table, PROTOCOL, libc::RT_SCOPE_HOST, libc::RTN_LOCAL, 0);
    Request::new(kind, flags, &header).number(libc::RTA_TABLE, table).number(libc::RTA_OIF, LOOPBACK)
}

const CREATE: i32 = libc::NLM_F_CREATE | libc::NLM_F_EXCL;

fn create(netlink: &mut Netlink, request: Request) -> io::Result<()> {
    match netlink.change(request) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        result => result,
    }
}

pub fn add_tokens(netlink: &mut Netlink) -> io::Result<()> {
    create(netlink, token_route(libc::RTM_NEWROUTE, CREATE))
}

/// Sends marked packets to loopback, where TPROXY picks them up.
pub fn add(netlink: &mut Netlink, family: Family, device: Option<u32>) -> io::Result<()> {
    const OUR_BITS: u32 = 0xff << 21;
    if let Ok(existing) = rules(netlink, family) {
        for rule in existing {
            if !rule.is_ours() && !rule.is_for_answers() && (rule.mark & rule.mask) & OUR_BITS != 0 {
                log::warn!("external ip rule overlaps XES2Ray fwmark bits: {rule:?}");
            }
        }
    }
    create(netlink, proxy_route(libc::RTM_NEWROUTE, CREATE, family, device))?;
    // Old kernels take the same rule any number of times.
    if has_rule(netlink, family)? {
        return Ok(());
    }
    create(netlink, proxy_rule(libc::RTM_NEWRULE, CREATE, family))?;
    // They also ignore what they do not know instead of refusing it.
    if has_rule(netlink, family)? { Ok(()) } else { Err(io::Error::other("the kernel changed the routing rule")) }
}

/// Has the answers of bpf2socks find clients of the hotspot, or no longer.
pub fn lead_answers(netlink: &mut Netlink, family: Family, wanted: bool) -> io::Result<()> {
    let is_there = |netlink: &mut Netlink| Ok::<_, io::Error>(rules(netlink, family)?.iter().any(Rule::is_for_answers));
    if wanted {
        let rule = answer_rule(libc::RTM_NEWRULE, CREATE, family);
        return if is_there(netlink)? { Ok(()) } else { create(netlink, rule) };
    }
    while is_there(netlink)? {
        netlink.change(answer_rule(libc::RTM_DELRULE, 0, family))?;
    }
    Ok(())
}

fn has_rule(netlink: &mut Netlink, family: Family) -> io::Result<bool> {
    Ok(rules(netlink, family)?.iter().any(Rule::is_ours))
}

pub fn remove(netlink: &mut Netlink, family: Family) -> io::Result<()> {
    while has_rule(netlink, family)? {
        netlink.change(proxy_rule(libc::RTM_DELRULE, 0, family))?;
    }
    lead_answers(netlink, family, false)?;
    remove_ways(netlink, family)?;
    if family == Family::V6 {
        remove_route(netlink, token_route(libc::RTM_DELROUTE, 0))?;
    }
    Ok(())
}

/// Empties the table that [`add`] fills. It only has room for one way.
pub fn remove_ways(netlink: &mut Netlink, family: Family) -> io::Result<()> {
    remove_route(netlink, proxy_route(libc::RTM_DELROUTE, 0, family, None))?;
    // The one through a device goes away with it.
    if let Some(device) = sys::index_of(DEVICE)? {
        remove_route(netlink, proxy_route(libc::RTM_DELROUTE, 0, family, Some(device)))?;
    }
    Ok(())
}

fn remove_route(netlink: &mut Netlink, route: Request) -> io::Result<()> {
    match netlink.change(route) {
        // It is not there. For IPv6 the kernel may then come upon one of its own, and does not let go of that.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => Ok(()),
        result => result,
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Rule {
    pub priority: u32,
    pub mark: u32,
    pub mask: u32,
    pub table: u32,
    pub input: String,
    pub output: String,
    /// The first and the last user it is for, if it is not for everyone.
    pub users: Option<(u32, u32)>,
}

impl Rule {
    pub fn of(message: &Message) -> Self {
        let mut rule = Self::default();
        for (kind, value) in attributes(&message.body, 12) {
            match kind {
                FRA_PRIORITY => rule.priority = number(value),
                FRA_FWMARK => rule.mark = number(value),
                FRA_FWMASK => rule.mask = number(value),
                FRA_TABLE => rule.table = number(value),
                FRA_IIFNAME => rule.input = text(value),
                FRA_OIFNAME => rule.output = text(value),
                FRA_UID_RANGE if value.len() == 8 => rule.users = Some((number(value), number(&value[4..]))),
                _ => {}
            }
        }
        rule
    }

    pub fn is_ours(&self) -> bool {
        (self.priority, self.mark, self.mask, self.table) == (PRIORITY, TO_PROXY, TO_PROXY, TABLE)
    }

    fn is_for_answers(&self) -> bool {
        (self.priority, self.table) == (PRIORITY + 1, CLIENTS)
    }

    /// Interface whose clients share a connection of the phone, and the routing table of that one, if netd
    /// made this rule for tethering. VPNs have a rule for incoming packets too, but that one leads to a
    /// fixed table.
    pub fn tethered(&self) -> Option<(&str, u32)> {
        /// What modems by Qualcomm send through the phone's Wi-Fi comes in here. That is no hotspot.
        const MODEM: &str = "r_rmnet";
        let is_client = !self.input.is_empty() && self.input != "lo" && !self.input.starts_with(MODEM);
        (is_client && self.mask == 0 && self.table > 255).then_some((&self.input, self.table))
    }

    /// Routing table for packets that have to leave through `interface`. Each network has its own.
    pub fn table_of(&self, interface: &str) -> Option<u32> {
        (self.output == interface).then_some(self.table)
    }

    /// The other way round.
    pub fn interface_of(&self, table: u32) -> Option<&str> {
        (self.table == table && !self.output.is_empty()).then_some(&self.output)
    }

    /// Number that Android gave to the network with routing table `table`. Apps choose networks by it.
    pub fn network_id(&self, table: u32) -> Option<u32> {
        let chosen = self.mask & (NET_ID | EXPLICIT) == NET_ID | EXPLICIT && self.mark & EXPLICIT != 0;
        (chosen && self.table == table).then_some(self.mark & NET_ID)
    }
}

pub fn rules(netlink: &mut Netlink, family: Family) -> io::Result<Vec<Rule>> {
    let list = netlink.list(|| Request::new(libc::RTM_GETRULE, 0, &header(family, 0, 0, 0, 0, 0, 0)))?;
    Ok(list.iter().map(Rule::of).collect())
}

/// The interface through which packets of user `uid` with this `mark` get to the internet. None without a
/// connection.
pub fn way_out(netlink: &mut Netlink, family: Family, uid: u32, mark: u32) -> io::Result<Option<u32>> {
    let (address, prefix): (&[u8], u8) = match family {
        Family::V4 => (&[1, 1, 1, 1], 32),
        Family::V6 => (&[0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11], 128),
    };
    let request = Request::new(libc::RTM_GETROUTE, 0, &header(family, prefix, 0, 0, 0, 0, 0))
        .attribute(libc::RTA_DST, address)
        .number(RTA_MARK, mark)
        .number(RTA_UID, uid);
    let answer = match netlink.ask(request) {
        Ok(Some(answer)) => answer,
        Ok(None) => return Ok(None),
        // What the kernel says depends on whether netd put an "unreachable" rule or nothing at all, and
        // on whether there is IPv6 in the kernel.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EACCES | libc::EOPNOTSUPP)
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let interface =
        attributes(&answer.body, 12).find(|(kind, _)| *kind == libc::RTA_OIF).map(|(_, value)| number(value));
    Ok(interface.filter(|&interface| interface > LOOPBACK))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Address {
    pub interface: u32,
    pub address: IpAddr,
    pub prefix: u8,
}

pub fn addresses(netlink: &mut Netlink) -> io::Result<Vec<Address>> {
    let list = netlink.list(|| Request::new(libc::RTM_GETADDR, 0, &[0; 8]))?;
    Ok(list.iter().filter(|message| message.kind == libc::RTM_NEWADDR).filter_map(address_of).collect())
}

/// Reads a message with `struct ifaddrmsg`.
fn address_of(message: &Message) -> Option<Address> {
    let body = &message.body;
    let (mut own, mut other) = (None, None);
    for (kind, value) in attributes(body, 8) {
        match kind {
            // On point-to-point links the second one is the address of the other side.
            libc::IFA_LOCAL => own = ip(value),
            libc::IFA_ADDRESS => other = ip(value),
            _ => {}
        }
    }
    let address = own.or(other)?;
    Some(Address { interface: u32_at(body, 4), address, prefix: body[1] })
}

fn ip(value: &[u8]) -> Option<IpAddr> {
    if let Ok(bytes) = <[u8; 4]>::try_from(value) {
        return Some(bytes.into());
    }
    <[u8; 16]>::try_from(value).ok().map(IpAddr::from)
}

pub fn interface_name(index: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    (!found.is_null()).then(|| text(&name.map(|c| c as u8)))
}

fn text(value: &[u8]) -> String {
    let end = value.iter().position(|&byte| byte == 0).unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(mark: u32, mask: u32, table: u32, input: &str) -> Rule {
        Rule { priority: 21000, mark, mask, table, input: input.into(), output: String::new(), users: None }
    }

    #[test]
    fn netd_rules_show_who_is_tethered() {
        assert_eq!(rule(0, 0, 1015, "wlan2").tethered(), Some(("wlan2", 1015)));
        assert_eq!(rule(0, 0xffff, 1015, "lo").tethered(), None);
        assert_eq!(rule(0, 0, 97, "tun0").tethered(), None);
        assert_eq!(rule(0, 0, 1015, "").tethered(), None);
        assert_eq!(rule(0, 0, 1015, "r_rmnet_data0").tethered(), None);
    }

    #[test]
    fn netd_rules_show_the_number_of_a_network() {
        assert_eq!(rule(0x10064, 0x1ffff, 1015, "lo").network_id(1015), Some(100));
        assert_eq!(rule(0xd0064, 0xdffff, 1015, "lo").network_id(1015), Some(100));
        assert_eq!(rule(0x10064, 0x1ffff, 1015, "lo").network_id(1016), None);
        assert_eq!(rule(0, 0xffff, 1015, "lo").network_id(1015), None);
    }
}
