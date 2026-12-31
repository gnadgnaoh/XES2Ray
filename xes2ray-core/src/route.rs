//! Rules about where connections go.

use std::fmt::{self, Display};
use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use regex_lite::Regex;

/// Where a connection wants to go. There is always an address or a name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub ip: Option<IpAddr>,
    pub name: Option<Box<str>>,
    pub port: u16,
    /// The name is only for rules and for the log. The connection goes to the address.
    pub by_address: bool,
}

impl Target {
    pub fn at(ip: IpAddr, port: u16) -> Self {
        Self { ip: Some(ip), name: None, port, by_address: false }
    }

    /// A place of which only the name is known.
    pub fn named(name: &str, port: u16) -> Self {
        Self { ip: None, name: Some(name.into()), port, by_address: false }
    }

    /// The name that the server gets instead of the address.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref().filter(|_| !self.by_address || self.ip.is_none())
    }
}

impl Display for Target {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        match (&self.name, self.ip) {
            (Some(name), Some(ip)) if self.by_address => write!(out, "{name}:{} at {ip}", self.port),
            (Some(name), _) => write!(out, "{name}:{}", self.port),
            (None, Some(IpAddr::V6(ip))) => write!(out, "[{ip}]:{}", self.port),
            (None, Some(ip)) => write!(out, "{ip}:{}", self.port),
            _ => write!(out, "nowhere:{}", self.port),
        }
    }
}

/// A set of names stored in a compact contiguous arena.
#[derive(Default)]
pub struct Names {
    any: bool,
    /// Those without a dot.
    single: bool,
    arena: String,
    full: Vec<(u32, u32)>,
    /// Each with everything below it.
    below: Vec<(u32, u32)>,
    parts: Vec<(u32, u32)>,
    patterns: Vec<Regex>,
}

impl Names {
    pub fn read<'a>(list: impl Iterator<Item = &'a str>) -> Result<Self> {
        let mut names = Self::default();
        let mut push = |text: &str| {
            let start = names.arena.len() as u32;
            names.arena.push_str(&text.to_lowercase());
            (start, names.arena.len() as u32)
        };
        for text in list {
            let (kind, name) = text.split_once(':').unwrap_or(("keyword", text));
            match (kind, name) {
                // These two are in every config, and need no machinery.
                ("regexp", "." | ".*") => names.any = true,
                ("regexp", "^[^.]+$") => names.single = true,
                ("regexp", _) => {
                    names.patterns.push(Regex::new(name).with_context(|| format!("wrong pattern {name}"))?)
                }
                ("full", _) => {
                    let span = push(name);
                    names.full.push(span);
                }
                ("domain", _) => {
                    let span = push(name);
                    names.below.push(span);
                }
                ("keyword", _) => {
                    let span = push(name);
                    names.parts.push(span);
                }
                _ => bail!("names of the kind {kind} are not supported"),
            }
        }
        names.arena.shrink_to_fit();
        let arena = &names.arena;
        names.full.sort_unstable_by(|a, b| arena[a.0 as usize..a.1 as usize].cmp(&arena[b.0 as usize..b.1 as usize]));
        names.full.dedup_by(|a, b| arena[a.0 as usize..a.1 as usize] == arena[b.0 as usize..b.1 as usize]);
        names.below.sort_unstable_by(|a, b| arena[a.0 as usize..a.1 as usize].cmp(&arena[b.0 as usize..b.1 as usize]));
        names.below.dedup_by(|a, b| arena[a.0 as usize..a.1 as usize] == arena[b.0 as usize..b.1 as usize]);
        Ok(names)
    }

    fn contains_sorted(&self, list: &[(u32, u32)], name: &str) -> bool {
        list.binary_search_by(|&(s, e)| self.arena[s as usize..e as usize].cmp(name)).is_ok()
    }

    /// `name` has to be in small letters.
    pub fn has(&self, name: &str) -> bool {
        self.any && !name.is_empty()
            || self.single && !name.is_empty() && !name.contains('.')
            || self.contains_sorted(&self.full, name)
            || !self.below.is_empty() && above(name).any(|name| self.contains_sorted(&self.below, name))
            || self.parts.iter().any(|&(s, e)| name.contains(&self.arena[s as usize..e as usize]))
            || self.patterns.iter().any(|pattern| pattern.is_match(name))
    }
}

/// `name`, and everything it is below of.
fn above(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| name.split_once('.').map(|(_, rest)| rest))
}

/// Ranges of addresses.
pub struct Nets(Vec<(IpAddr, u8)>);

impl Nets {
    pub fn read<'a>(list: impl Iterator<Item = &'a str>) -> Result<Self> {
        let one = |text: &str| {
            let (address, bits) = text.split_once('/').unwrap_or((text, ""));
            let address: IpAddr =
                address.parse().ok().with_context(|| format!("the address {text} is not supported"))?;
            let most = if address.is_ipv4() { 32 } else { 128 };
            let bits =
                if bits.is_empty() { most } else { bits.parse().with_context(|| format!("wrong range {text}"))? };
            ensure!(bits <= most, "wrong range {text}");
            Ok((address, bits))
        };
        list.map(one).collect::<Result<_>>().map(Self)
    }

    pub fn has(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|(net, bits)| match (net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                (net.to_bits() ^ ip.to_bits()).checked_shr(32 - u32::from(*bits)).unwrap_or(0) == 0
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                (net.to_bits() ^ ip.to_bits()).checked_shr(128 - u32::from(*bits)).unwrap_or(0) == 0
            }
            _ => false,
        })
    }
}

/// What happens to a connection.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    /// Through the server that is in use.
    Proxy,
    /// Through this one of [Rules::chosen].
    Server(usize),
    Direct,
    /// Directly if somebody answers there, otherwise through the server that is in use.
    Either,
    /// It ends at once.
    Block,
    /// It stays quiet for a while.
    Silence,
    /// Its questions are answered here.
    Names,
    Metrics,
}

#[derive(Default)]
pub struct Rule {
    /// Tags of inbounds. Empty means all, here and below.
    pub doors: Vec<String>,
    /// Those who have logged in there.
    pub users: Vec<String>,
    pub tcp: bool,
    pub udp: bool,
    pub ports: Vec<(u16, u16)>,
    pub nets: Option<Nets>,
    pub names: Option<Names>,
}

impl Rule {
    fn has_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.iter().any(|(from, to)| (*from..=*to).contains(&port))
    }
}

#[derive(Default)]
pub struct Rules {
    pub list: Vec<(Rule, Way)>,
    /// Tags of servers that have rules of their own.
    pub chosen: Vec<String>,
}

impl Rules {
    /// Where a connection of `user` goes that has come in at `door`. Most users have no name.
    pub fn way(&self, door: &str, user: &str, udp: bool, target: &Target) -> Way {
        let fits = |rule: &Rule| {
            (if udp { rule.udp } else { rule.tcp })
                && (rule.doors.is_empty() || rule.doors.iter().any(|name| name == door))
                && (rule.users.is_empty() || rule.users.iter().any(|name| name == user))
                && rule.has_port(target.port)
                && rule.nets.as_ref().is_none_or(|nets| target.ip.is_some_and(|ip| nets.has(ip)))
                && rule.names.as_ref().is_none_or(|names| target.name.as_ref().is_some_and(|name| names.has(name)))
        };
        self.list.iter().find(|(rule, _)| fits(rule)).map_or(Way::Proxy, |(_, way)| *way)
    }

    /// Whether some rule asks for the address of a place that is only known by name.
    pub fn want_address(&self, target: &Target) -> bool {
        self.list.iter().any(|(rule, _)| rule.nets.is_some() && rule.has_port(target.port))
    }
}

/// Reads `53`, `5228-5230` and lists of them.
pub fn ports(text: &str) -> Result<Vec<(u16, u16)>> {
    let one = |text: &str| {
        let (from, to) = text.split_once('-').unwrap_or((text, text));
        Ok((from.trim().parse()?, to.trim().parse()?))
    };
    let parts = text.split(',').map(str::trim).filter(|part| !part.is_empty());
    parts.map(one).collect::<Result<_>>().with_context(|| format!("wrong ports {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_in_sets() {
        let has = |list: &str, name| Names::read(list.split(' ')).unwrap().has(name);
        assert!(has("full:a.b", "a.b") && !has("full:a.b", "x.a.b"));
        assert!(has("domain:a.B", "a.b") && has("domain:a.b", "x.a.b") && !has("domain:a.b", "xa.b"));
        assert!(has("oo", "foo.x") && has("keyword:oo", "foo.x") && !has("oo", "fo.x"));
        assert!(has("regexp:^[^.]+$", "router") && !has("regexp:^[^.]+$", "a.b") && !has("regexp:^[^.]+$", ""));
        assert!(has("regexp:.", "a.b") && !has("regexp:.", ""));
        assert!(has("regexp:^ads?\\.", "ad.x") && !has("regexp:^ads?\\.", "add.x"));
        assert!(Names::read(["geosite:cn"].into_iter()).is_err());
    }

    #[test]
    fn addresses_are_in_ranges() {
        let has = |list: &str, ip: &str| Nets::read(list.split(' ')).unwrap().has(ip.parse().unwrap());
        assert!(has("10.0.0.0/8", "10.1.2.3") && !has("10.0.0.0/8", "11.1.2.3") && !has("10.0.0.0/8", "a::1"));
        assert!(has("1.2.3.4", "1.2.3.4") && !has("1.2.3.4", "1.2.3.5") && has("0.0.0.0/0", "9.9.9.9"));
        assert!(has("fc00::/7", "fd00::1") && !has("fc00::/7", "2000::1") && has("::/0", "2000::1"));
        assert!(Nets::read(["geoip:cn"].into_iter()).is_err() && Nets::read(["1.1.1.1/40"].into_iter()).is_err());
    }

    #[test]
    fn the_first_rule_that_fits_counts() {
        let rule = |ports: &str, names: Option<&str>| Rule {
            tcp: true,
            udp: true,
            ports: ports_of(ports),
            names: names.map(|name| Names::read([name].into_iter()).unwrap()),
            ..Rule::default()
        };
        fn ports_of(text: &str) -> Vec<(u16, u16)> {
            ports(text).unwrap()
        }
        let push = Rule { tcp: true, ports: ports_of("5228-5230,80"), ..Rule::default() };
        let door = Rule { tcp: true, udp: true, doors: vec!["dns-direct".into()], ..Rule::default() };
        let rules = Rules {
            list: vec![
                (door, Way::Direct),
                (rule("53", None), Way::Names),
                (rule("853", Some("regexp:.")), Way::Proxy),
                (rule("853", None), Way::Block),
                (push, Way::Direct),
                (Rule { tcp: true, users: vec!["me".into()], ..Rule::default() }, Way::Server(0)),
            ],
            ..Rules::default()
        };
        let to =
            |name: Option<&str>, port| Target { name: name.map(Into::into), ..Target::at([1, 1, 1, 1].into(), port) };
        let way = |door: &str, udp, target| rules.way(door, "", udp, &target);
        assert_eq!(way("tproxy4", true, to(None, 53)), Way::Names);
        assert_eq!(way("dns-direct", true, to(None, 53)), Way::Direct);
        assert_eq!(way("tproxy4", false, to(None, 853)), Way::Block);
        assert_eq!(way("tproxy4", false, to(Some("dns.x"), 853)), Way::Proxy);
        assert_eq!(way("tproxy4", false, to(None, 5229)), Way::Direct);
        assert_eq!(way("tproxy4", true, to(None, 5229)), Way::Proxy);
        assert_eq!(way("door", false, to(None, 443)), Way::Proxy);
        assert_eq!(rules.way("door", "me", false, &to(None, 443)), Way::Server(0));
        assert_eq!(rules.way("door", "you", false, &to(None, 443)), Way::Proxy);
        assert!(!rules.want_address(&to(None, 9)));
        let net = |ports: &str| {
            (Rule { ports: ports_of(ports), nets: Some(Nets(Vec::new())), ..Rule::default() }, Way::Direct)
        };
        let rules = Rules { list: vec![net("9,80-90")], ..Rules::default() };
        assert!(rules.want_address(&to(None, 85)) && !rules.want_address(&to(None, 443)));
    }
}
