//! Finds the addresses of names: in the config, in what we remember, or by asking DNS servers.

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;

use anyhow::{Context, Result, anyhow, bail};
use ring::rand::SecureRandom;
use socket2::Socket;

use crate::config::{Action, Dns, Fixed, NameRule, NameServer, Options, Server, Site, Speech, Via};
use crate::core::{self, ASK, Core, LOOKUP, Timer};
use crate::dns::{self, FAILED};
use crate::flow::{Flow, Near, TCP, UDP};
use crate::keys::{self, Seek};
use crate::note;
use crate::rescue::stumble;
use crate::route::{self, Rules, Target, Way};
use crate::session::Back;
use crate::signs;
use crate::slab::Token;
use crate::sys::{self, Epoll, part};
use crate::{doh, log};

/// Milliseconds until the next server is asked as well, if the question went through the proxy.
const HURRY: u64 = 1_000;
/// How long to wait for the answer to a question that is only passed on.
const PATIENCE: u64 = 5_000;
/// How long to wait for whoever knows the key of a server.
const KEY_PATIENCE: u64 = 3_000;
/// How long it counts whether there is a way to addresses of IPv6.
const FRESH: u64 = 10_000;
/// A connection for questions is closed after that.
const UNUSED: u64 = 120_000;
/// More names are not remembered.
const MOST: usize = 2_000;
/// Seconds for which addresses from the config count, and for which old ones do.
const FIXED: u32 = 10;
const OLD: u32 = 1;
/// The longest time for which it is remembered that there is nothing.
const NOTHING: u32 = 300;

/// The outcome, the addresses, and for how many seconds this is true.
pub type Known = (u8, Rc<[IpAddr]>, u32);

/// Where a question has come from.
#[derive(Clone, Copy)]
pub enum Origin {
    /// A connection of an app.
    Stream(Token),
    /// A datagram of `client` to `server`.
    Datagram { back: Back, client: SocketAddr, server: SocketAddr },
}

/// Who wants to know the addresses of a name.
pub enum Waiter {
    Question(Origin, dns::Question, Vec<u8>),
    Flow(Token),
    Conn(Token),
    /// One of our DNS servers, which has only a name.
    Names(usize),
    /// A server, for the key that is published at the name.
    Key(Rc<Server>),
    /// The same for the place where it is.
    Sign(Rc<Server>),
}

/// Who may be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reach {
    All,
    /// Not through the proxy, as that needs the answer.
    Direct,
    /// Of those only the ones that have an address, as the others need the answer.
    Known,
}

/// Someone is asked for the addresses of a name.
pub struct Lookup {
    name: Rc<str>,
    kind: u16,
    reach: Reach,
    waiters: Vec<Waiter>,
    /// Numbers of the servers that can be asked, and how many of them were.
    order: Vec<usize>,
    next: usize,
    /// Questions without an answer: servers with the numbers of the questions.
    open: Vec<(usize, u16)>,
    until: u64,
    since: u64,
    repeated: bool,
    pub timer: Timer,
}

impl Lookup {
    /// Flows and connections that wait for the addresses.
    pub fn waiting(&self) -> impl Iterator<Item = Token> {
        self.waiters.iter().filter_map(|waiter| match waiter {
            Waiter::Flow(token) | Waiter::Conn(token) => Some(*token),
            Waiter::Question(..) | Waiter::Names(_) | Waiter::Key(_) | Waiter::Sign(_) => None,
        })
    }

    /// Whether nobody was asked yet.
    pub fn is_new(&self) -> bool {
        self.next == 0
    }
}

/// What the answer to a question is for.
#[derive(Clone, Copy)]
enum Purpose {
    Lookup(Token),
    /// An app gets it as it is, but with this number.
    Pass(Origin, u16),
}

/// A question that goes straight to a DNS server.
pub struct Ask {
    socket: Socket,
    /// The number of the server, or none if an app has chosen it.
    server: Option<usize>,
    id: u16,
    purpose: Purpose,
    /// Over TCP: what is not sent yet, and what has come in.
    stream: Option<(Vec<u8>, Vec<u8>)>,
    pub timer: Timer,
}

impl Ask {
    fn events(&self) -> u32 {
        if self.stream.is_some() { sys::IN | sys::OUT } else { sys::IN }
    }

    /// Lets epoll tell again what is there.
    pub fn watch_again(&self, epoll: &Epoll, token: Token) -> Result<()> {
        Ok(epoll.change(&self.socket, self.events(), token.pack(ASK))?)
    }
}

struct Memory {
    code: u8,
    addresses: Rc<[IpAddr]>,
    until: u64,
}

struct Ready {
    server: NameServer,
    way: Way,
    /// The flow for questions through the proxy.
    flow: Token,
    /// What it is for flows if it is asked over HTTPS.
    web: Option<Rc<Server>>,
    /// The address of one that has a name, and until when that counts. Questions wait for it with their numbers.
    address: Option<(SocketAddr, u64)>,
    waiting: Vec<(u16, Vec<u8>)>,
    /// How to get there, if that is different from other connections without the proxy.
    options: Option<Options>,
    /// What it is only asked for: the key of a server.
    label: Option<String>,
    srtt: u64,
    failures: u8,
    cool_until: u64,
    udp_broken: bool,
    doh_flows: Vec<(u16, Token)>,
}

impl Ready {
    fn new(server: NameServer, rules: &Rules) -> Result<Self> {
        let target = match &server.place {
            Site::Nowhere => None,
            Site::Address(address) => Some(Target::at(address.ip(), address.port())),
            Site::Name(name, port) => Some(Target::named(name, *port)),
        };
        let is_udp = server.speech == Speech::Datagrams;
        let way = target.map_or(Way::Block, |target| rules.way(&server.tag, "", is_udp, &target));
        let mut made = Self {
            server,
            way,
            flow: Token::default(),
            web: None,
            address: None,
            waiting: Vec::new(),
            options: None,
            label: None,
            srtt: 0,
            failures: 0,
            cool_until: 0,
            udp_broken: false,
            doh_flows: Vec::new(),
        };
        if way == Way::Proxy {
            made.connect(Via::Chosen, &Options::default())?;
        }
        Ok(made)
    }

    /// Gets ready for questions over HTTPS, if there will be any.
    fn connect(&mut self, via: Via, options: &Options) -> Result<()> {
        if let Speech::Web { path, is_secret } = &self.server.speech {
            self.web = Some(Rc::new(doh::server(&self.server.place, path, *is_secret, via, options)?));
        }
        Ok(())
    }
}

impl Display for Ready {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        let kind = match self.server.speech {
            Speech::Datagrams => "UDP",
            Speech::Stream => "TCP",
            Speech::Web { is_secret, .. } => {
                if is_secret {
                    "HTTPS"
                } else {
                    "H2C"
                }
            }
        };
        match &self.server.place {
            Site::Nowhere => write!(out, "nobody"),
            Site::Address(address) => write!(out, "{kind}:{address}"),
            Site::Name(name, port) => write!(out, "{kind}:{name}:{port}"),
        }
    }
}

pub struct Names {
    hosts: Vec<(route::Names, Fixed)>,
    servers: Vec<Ready>,
    /// Milliseconds.
    stale: u64,
    rules: Vec<NameRule>,
    /// What cannot be answered here goes through the proxy.
    passes_through: bool,
    memory: HashMap<(Rc<str>, u16), Memory>,
    running: HashMap<(Rc<str>, u16, Reach), Token>,
    asked: HashMap<(usize, u16), (Purpose, u64, u64)>,
    /// Whether there is a way to addresses of IPv6, and since when that is known.
    v6: (bool, u64),
    shows: bool,
}

impl Names {
    pub fn new(dns: Dns, rules: &Rules, direct: &Options, shows: bool) -> Result<Self> {
        let mut servers = Vec::with_capacity(dns.servers.len());
        for server in dns.servers {
            let mut ready = Ready::new(server, rules)?;
            if ready.way == Way::Direct {
                ready.connect(Via::Net, direct)?;
            }
            servers.push(ready);
        }
        Ok(Self {
            hosts: dns.hosts,
            servers,
            stale: dns.stale,
            rules: dns.rules,
            passes_through: dns.passes_through,
            memory: HashMap::new(),
            running: HashMap::new(),
            asked: HashMap::new(),
            v6: (false, 0),
            shows,
        })
    }

    /// Those that are asked over HTTPS.
    pub fn web_servers(&self) -> impl Iterator<Item = Rc<Server>> {
        self.servers.iter().filter_map(|ready| ready.web.clone())
    }

    /// Records an in-flight DoH flow so it can be cancelled if another upstream answers first.
    pub fn track_doh(&mut self, server: usize, id: u16, flow: Token) {
        if let Some(ready) = self.servers.get_mut(server) {
            ready.doh_flows.push((id, flow));
        }
    }

    pub fn reset_proxy_health(&mut self) {
        for r in &mut self.servers {
            if r.way == Way::Proxy {
                r.failures = 0;
                r.cool_until = 0;
                r.srtt = 0;
                r.udp_broken = false;
            }
        }
    }

    pub fn reset_all_health(&mut self) {
        for r in &mut self.servers {
            r.failures = 0;
            r.cool_until = 0;
            r.udp_broken = false;
        }
        self.v6 = (false, 0);
    }

    fn record_failure(&mut self, server: usize, now: u64, immediate: bool) {
        let Some(r) = self.servers.get_mut(server) else { return };
        r.failures = r.failures.saturating_add(1);
        if immediate || r.failures >= 2 {
            let cool = (15_000u64 << r.failures.saturating_sub(1).min(3)).min(120_000);
            r.cool_until = now.saturating_add(cool);
        }
    }

    /// The servers for a name in the order in which they are asked: first those that are for this name.
    fn order(&self, name: &str, reach: Reach, now: u64) -> Vec<usize> {
        let mut order = Vec::new();
        let can_ask = |ready: &Ready| {
            let is_known = !matches!(ready.server.place, Site::Name(..));
            match ready.way {
                Way::Direct => is_known || reach != Reach::Known,
                Way::Proxy => reach == Reach::All,
                _ => false,
            }
        };
        let sort_tier = |tier: &mut Vec<usize>| {
            tier.sort_by_key(|&at| {
                let r = &self.servers[at];
                let cooling = now < r.cool_until;
                let broken_udp = r.way == Way::Proxy && r.server.speech == Speech::Datagrams && r.udp_broken;
                let rtt = if r.srtt == 0 { 200 } else { r.srtt };
                (cooling, broken_udp, rtt)
            });
        };
        for special in [true, false] {
            let mut tier = Vec::new();
            for (at, ready) in self.servers.iter().enumerate() {
                let server = &ready.server;
                let fits = server.names.as_ref().is_some_and(|names| names.has(name));
                if if special { fits } else { !fits && !server.special } {
                    if can_ask(ready) {
                        tier.push(at);
                    }
                    if server.last {
                        sort_tier(&mut tier);
                        order.extend(tier);
                        return order;
                    }
                }
            }
            sort_tier(&mut tier);
            order.extend(tier);
        }
        order
    }

    /// Follows the hosts in the config. Returns the addresses there, or the name to look for.
    fn fixed(&self, name: &Rc<str>) -> (Rc<str>, Option<Rc<[IpAddr]>>) {
        let mut name = name.clone();
        for _ in 0..5 {
            match self.hosts.iter().find(|(names, _)| names.has(&name)) {
                None => break,
                Some((_, Fixed::Addresses(addresses))) => return (name, Some(addresses.clone())),
                Some((_, Fixed::Alias(alias))) => name = alias.clone(),
            }
        }
        (name, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn tell(
        &self,
        server: &dyn Display,
        how: &str,
        name: &str,
        kind: u16,
        code: u8,
        addresses: &[IpAddr],
        time: Option<u64>,
    ) {
        if !self.shows {
            return;
        }
        let mut found = String::new();
        for address in addresses {
            use std::fmt::Write as _;
            let _ = write!(found, "{}{address}", if found.is_empty() { "" } else { ", " });
        }
        let time = time.map(|time| format!(" {time}ms")).unwrap_or_default();
        let kind = match kind {
            dns::AAAA => "AAAA",
            dns::HTTPS => "HTTPS",
            dns::SRV => "SRV",
            dns::TXT => "TXT",
            _ => "A",
        };
        let problem = if code == 0 { String::new() } else { format!(" <code {code}>") };
        log::write(None, format_args!("{server} {how}: {name} {kind} -> [{found}]{time}{problem}"));
    }
}

impl Core {
    /// An app wants to know something, and has asked `server`.
    pub fn question(&mut self, origin: Origin, server: Option<SocketAddr>, message: Vec<u8>) {
        let Some(question) = dns::question(&message) else {
            note!(Info, "this is no question about a name: {} bytes", message.len());
            return;
        };
        let fits = |rule: &&NameRule| {
            (rule.kinds.is_empty() || rule.kinds.iter().any(|(from, to)| (*from..=*to).contains(&question.kind)))
                && rule.names.as_ref().is_none_or(|names| names.has(&question.name))
        };
        let usual = if matches!(question.kind, dns::A | dns::AAAA) { Action::Answer } else { Action::Refuse(0) };
        let action = self.names.rules.iter().find(fits).map_or(usual, |rule| rule.action);
        match action {
            Action::Answer if matches!(question.kind, dns::A | dns::AAAA) => {
                let (name, kind) = (Rc::<str>::from(&*question.name), question.kind);
                match self.known(&name, kind, Reach::All) {
                    Some(known) => self.answer(&origin, &question, &message, &known),
                    None => self.search(name, kind, Reach::All, Some(Waiter::Question(origin, question, message))),
                }
            }
            Action::Refuse(code) => {
                self.answer(&origin, &question, &message, &(code, Rc::new([]), OLD));
            }
            Action::Answer | Action::Pass => {
                if let Err(error) = self.pass(origin, server, question.id, message) {
                    note!(Info, "a question about {} gets lost: {error:#}", question.name);
                }
            }
            Action::Drop => {}
        }
    }

    fn answer(
        &mut self,
        origin: &Origin,
        question: &dns::Question,
        message: &[u8],
        (code, addresses, seconds): &Known,
    ) {
        let made = dns::answer(message, question, *code, addresses, *seconds);
        self.send_answer(origin, &made);
    }

    fn send_answer(&mut self, origin: &Origin, message: &[u8]) {
        match *origin {
            Origin::Stream(token) => self.answer_stream(token, message),
            Origin::Datagram { back, client, server } => self.speak(back, client, server, &[part(message)]),
        }
    }

    /// Looks for addresses. If it returns none, `waiter` will get them.
    pub fn look_up(&mut self, name: &Rc<str>, kind: u16, reach: Reach, waiter: Waiter) -> Option<Known> {
        let known = self.known(name, kind, reach);
        if known.is_none() {
            self.search(name.clone(), kind, reach, Some(waiter));
        }
        known
    }

    /// What we know without asking anyone. Something old is better than nothing, and will be renewed.
    fn known(&mut self, name: &Rc<str>, kind: u16, reach: Reach) -> Option<Known> {
        let (name, fixed) = self.names.fixed(name);
        if let Some(addresses) = fixed {
            let addresses: Rc<[IpAddr]> =
                addresses.iter().filter(|ip| ip.is_ipv4() == (kind == dns::A)).copied().collect();
            self.names.tell(&"config", "got answer", &name, kind, 0, &addresses, None);
            return Some((0, addresses, FIXED));
        }
        let now = sys::time();
        if let Some(memory) = self.names.memory.get(&(name.clone(), kind)) {
            let (code, addresses) = (memory.code, memory.addresses.clone());
            if now < memory.until {
                self.names.tell(&"memory", "cache HIT", &name, kind, code, &addresses, None);
                return Some((code, addresses, ((memory.until - now) / 1000).max(1) as u32));
            }
            if now < memory.until + self.names.stale {
                self.names.tell(&"memory", "cache OPTIMISTE", &name, kind, code, &addresses, None);
                self.search(name, kind, reach, None);
                return Some((code, addresses, OLD));
            }
        }
        // Nobody can use addresses that lead nowhere.
        let order = self.names.order(&name, reach, self.now);
        let is_wanted = |core: &mut Self, at: usize| {
            let server = &core.names.servers[at].server;
            if kind == dns::A { server.v4 } else { server.v6 && (!server.looks_for_ways || core.has_v6()) }
        };
        if !order.is_empty() && !order.iter().any(|at| is_wanted(self, *at)) {
            return Some((0, Rc::new([]), 60));
        }
        None
    }

    /// Whether there is a way to addresses of IPv6.
    fn has_v6(&mut self) -> bool {
        let (has, since) = self.names.v6;
        if since != 0 && self.now < since + FRESH {
            return has;
        }
        let far = SocketAddr::from(([0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888], 53));
        let has =
            core::datagram_socket(true, &self.direct_options).is_ok_and(|socket| socket.connect(&far.into()).is_ok());
        self.names.v6 = (has, self.now);
        has
    }

    /// Has someone look for the addresses of a name. This never calls back before it returns.
    fn search(&mut self, name: Rc<str>, kind: u16, reach: Reach, waiter: Option<Waiter>) {
        let name = self.names.fixed(&name).0;
        let key = (name.clone(), kind, reach);
        if let Some(lookup) = self.names.running.get(&key).and_then(|token| self.lookups.get(*token)) {
            lookup.waiters.extend(waiter);
            return;
        }
        let order = self.names.order(&name, reach, self.now);
        self.begin_search(key, order, waiter);
    }

    /// The same for the place of a server.
    pub fn search_place(&mut self, name: &Rc<str>, kind: u16, waiter: Waiter) {
        let Waiter::Sign(server) = &waiter else { return };
        let key = (name.clone(), kind, Reach::Direct);
        let running = self.names.running.get(&key).and_then(|token| self.lookups.get(*token));
        let is_same = |other: &Waiter| matches!(other, Waiter::Sign(other) if Rc::ptr_eq(other, server));
        if !running.is_some_and(|lookup| lookup.waiters.iter().any(is_same)) {
            self.search(name.clone(), kind, Reach::Direct, Some(waiter));
        }
    }

    /// The same for the key of a server, which is `seek`.
    pub fn search_key(&mut self, server: &Rc<Server>, seek: &Seek) {
        let key = (seek.name.clone(), dns::HTTPS, Reach::Direct);
        if let Some(lookup) = self.names.running.get(&key).and_then(|token| self.lookups.get(*token)) {
            let is_same = |waiter: &Waiter| matches!(waiter, Waiter::Key(other) if Rc::ptr_eq(other, server));
            if !lookup.waiters.iter().any(is_same) {
                lookup.waiters.push(Waiter::Key(server.clone()));
            }
            return;
        }
        // Whoever is asked gets a second chance.
        let order = match self.key_server(seek) {
            Ok(at) => vec![at; 2],
            Err(error) => {
                note!(Warning, "nobody can be asked for the key of {}: {error:#}", seek.name);
                Vec::new()
            }
        };
        self.begin_search(key, order, Some(Waiter::Key(server.clone())));
    }

    /// The number of the DNS server that knows the key of a server.
    fn key_server(&mut self, seek: &Seek) -> Result<usize> {
        let is_same = |ready: &Ready| ready.label.as_ref() == Some(&seek.label);
        if let Some(at) = self.names.servers.iter().position(is_same) {
            return Ok(at);
        }
        let server = NameServer {
            place: seek.place.clone(),
            speech: seek.speech.clone(),
            tag: String::new(),
            patience: KEY_PATIENCE,
            v4: true,
            v6: true,
            looks_for_ways: false,
            // It is not asked for anything else.
            names: None,
            special: true,
            last: false,
            keeps: false,
        };
        let mut ready = Ready::new(server, &Rules::default())?;
        (ready.way, ready.label, ready.options) = (Way::Direct, Some(seek.label.clone()), seek.options.clone());
        let options = ready.options.clone().unwrap_or_else(|| self.direct_options.clone());
        ready.connect(Via::Net, &options)?;
        self.names.servers.push(ready);
        Ok(self.names.servers.len() - 1)
    }

    fn begin_search(&mut self, key: (Rc<str>, u16, Reach), order: Vec<usize>, waiter: Option<Waiter>) {
        let token = self.lookups.reserve();
        let (name, kind, reach) = key.clone();
        let lookup = Lookup {
            name,
            kind,
            reach,
            waiters: waiter.into_iter().collect(),
            order,
            next: 0,
            open: Vec::new(),
            until: 0,
            since: self.now,
            repeated: false,
            timer: Timer::default(),
        };
        self.lookups.put(token, Box::new(lookup));
        self.names.running.insert(key, token);
        self.again.push((LOOKUP, token));
    }

    /// Asks the next server, or gives up if there is none.
    pub fn ask_next(&mut self, token: Token) {
        let Some(mut lookup) = self.lookups.take(token) else { return };
        stumble();
        while let Some(&server) = lookup.order.get(lookup.next) {
            lookup.next += 1;
            match self.ask(server, token, &lookup) {
                Ok(id) => {
                    lookup.open.push((server, id));
                    let ready = &self.names.servers[server];
                    let patience = ready.server.patience;
                    lookup.until = lookup.until.max(self.now + patience);
                    lookup.timer.wake = if lookup.next < lookup.order.len() {
                        let hedge = if ready.srtt > 0 {
                            (2 * ready.srtt + 150).clamp(250, 1_500)
                        } else if ready.way == Way::Proxy {
                            HURRY
                        } else {
                            patience.min(1_500)
                        };
                        self.now + patience.min(hedge)
                    } else {
                        lookup.until
                    };
                    self.arm(&mut lookup.timer, LOOKUP, token);
                    return self.lookups.put(token, lookup);
                }
                Err(error) => {
                    self.names.record_failure(server, self.now, true);
                    note!(Info, "{} cannot be asked for {}: {error:#}", self.names.servers[server], lookup.name)
                }
            }
        }
        if !lookup.open.is_empty() && self.now < lookup.until {
            lookup.timer.wake = lookup.until;
            self.arm(&mut lookup.timer, LOOKUP, token);
            return self.lookups.put(token, lookup);
        }
        for &(srv, _) in &lookup.open {
            self.names.record_failure(srv, self.now, false);
        }
        self.names.tell(&"nobody", "got answer", &lookup.name, lookup.kind, FAILED, &[], Some(self.now - lookup.since));
        self.conclude(token, *lookup, &(FAILED, Rc::new([]), OLD));
    }

    /// A number that no other open question to this server has.
    fn fresh_id(&self, server: usize) -> Result<u16> {
        for _ in 0..100 {
            let mut id = [0; 2];
            self.random.fill(&mut id).ok().context("no random numbers")?;
            let id = u16::from_ne_bytes(id);
            if !self.names.asked.contains_key(&(server, id)) {
                return Ok(id);
            }
        }
        bail!("too many questions are open")
    }

    fn ask(&mut self, server: usize, token: Token, lookup: &Lookup) -> Result<u16> {
        let id = self.fresh_id(server)?;
        // Over HTTPS the length would tell what the question is about.
        let is_web = matches!(self.names.servers[server].server.speech, Speech::Web { .. });
        let padding = is_web.then(|| 100 + (self.dice() % 201) as u16);
        let message = match self.names.servers[server].server.speech {
            Speech::Stream => dns::ask_tcp(id, &lookup.name, lookup.kind)?,
            _ => dns::ask(id, &lookup.name, lookup.kind, padding)?,
        };
        self.send_question(server, id, message)?;
        let patience = self.names.servers[server].server.patience;
        self.names.asked.insert((server, id), (Purpose::Lookup(token), self.now, self.now + patience));
        Ok(id)
    }

    /// Has one of our servers get a question with the number `id`.
    fn send_question(&mut self, server: usize, id: u16, message: Vec<u8>) -> Result<()> {
        let ready = &self.names.servers[server];
        if let Some(web) = ready.web.clone() {
            let patience = ready.server.patience;
            return self.ask_over_web(server, web, id, message, patience);
        }
        if ready.way == Way::Proxy {
            return self.ask_through(server, &message);
        }
        let name = match &ready.server.place {
            Site::Nowhere => bail!("it is nobody"),
            Site::Address(address) => return self.ask_at(server, *address, id, &message),
            Site::Name(name, _) => name.clone(),
        };
        if let Some((address, _)) = ready.address.filter(|(_, until)| self.now < *until) {
            return self.ask_at(server, address, id, &message);
        }
        match self.look_up(&name, dns::A, Reach::Known, Waiter::Names(server)) {
            Some(known) => {
                let address = self.name_server_found(server, &known).context("its name has no address")?;
                self.ask_at(server, address, id, &message)
            }
            None => {
                self.names.servers[server].waiting.push((id, message));
                Ok(())
            }
        }
    }

    fn ask_at(&mut self, server: usize, address: SocketAddr, id: u16, message: &[u8]) -> Result<()> {
        let ready = &self.names.servers[server];
        let (tcp, patience) = (ready.server.speech == Speech::Stream, ready.server.patience);
        // What it is for can be found by its number.
        self.ask_directly(Some(server), address, tcp, id, Purpose::Lookup(Token::default()), message, patience)
    }

    /// Notes the address of a DNS server.
    fn name_server_found(&mut self, server: usize, (_, addresses, seconds): &Known) -> Option<SocketAddr> {
        let ready = &mut self.names.servers[server];
        let Site::Name(_, port) = ready.server.place else { return None };
        let address = SocketAddr::new(*addresses.first()?, port);
        ready.address = Some((address, self.now + u64::from(*seconds) * 1000));
        Some(address)
    }

    /// Someone has found the address of a DNS server, or there is none.
    fn name_server_named(&mut self, server: usize, known: &Known) {
        let address = self.name_server_found(server, known);
        for (id, message) in mem::take(&mut self.names.servers[server].waiting) {
            let result = address.context("its name has no address");
            if let Err(error) = result.and_then(|address| self.ask_at(server, address, id, &message)) {
                note!(Info, "{} cannot be asked: {error:#}", self.names.servers[server]);
                self.fail(server, id);
            }
        }
    }

    /// Passes on a question that we cannot answer.
    fn pass(&mut self, origin: Origin, server: Option<SocketAddr>, id: u16, mut message: Vec<u8>) -> Result<()> {
        if !self.names.passes_through {
            let server = server.context("it is for nobody")?;
            let tcp = matches!(origin, Origin::Stream(_));
            return self.ask_directly(None, server, tcp, id, Purpose::Pass(origin, id), &message, PATIENCE);
        }
        let now = self.now;
        let server = self
            .names
            .servers
            .iter()
            .enumerate()
            .filter(|(_, ready)| ready.way == Way::Proxy)
            .min_by_key(|(_, r)| {
                (
                    now < r.cool_until,
                    r.server.speech == Speech::Datagrams && r.udp_broken,
                    if r.srtt == 0 { 200 } else { r.srtt },
                )
            })
            .map(|(at, _)| at)
            .context("no server for it")?;
        let new = self.fresh_id(server)?;
        message[..2].copy_from_slice(&new.to_be_bytes());
        self.send_question(server, new, message)?;
        self.names.asked.insert((server, new), (Purpose::Pass(origin, id), self.now, self.now + PATIENCE));
        self.keep_clean();
        Ok(())
    }

    /// Sends a question through the proxy.
    fn ask_through(&mut self, server: usize, message: &[u8]) -> Result<()> {
        let mut token = self.names.servers[server].flow;
        if self.flows.get(token).is_none() {
            let ready = &self.names.servers[server];
            let target = match &ready.server.place {
                Site::Nowhere => bail!("it is nobody"),
                Site::Address(address) => Target::at(address.ip(), address.port()),
                Site::Name(name, port) => Target::named(name, *port),
            };
            // Vision takes datagrams only together with addresses.
            let is_stream = ready.server.speech == Speech::Stream
                || self.chosen.as_ref().is_some_and(|server| server.vision.is_some());
            let (command, tag) = (if is_stream { TCP } else { UDP }, ready.server.tag.clone());
            token = self.flows.reserve();
            let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
            let mut flow = Flow::new(token, Near::Names(server), 0, nobody, target, self.now);
            if let Err(error) = self.send_to_server(&mut flow, command) {
                self.flows.release(token);
                return Err(error);
            }
            if log::shows_access() {
                let to = self.chosen.as_ref().map_or("nobody", |server| &server.tag);
                let network = if command == TCP { "tcp" } else { "udp" };
                log::write(None, format_args!("from DNS accepted {network}:{} [{tag} -> {to}]", flow.target));
            }
            self.flows.put(token, Box::new(flow));
            self.names.servers[server].flow = token;
            self.keep_clean();
        }
        self.enqueue(token, message.len() + 2, |queue| {
            queue.extend_from_slice(&(message.len() as u16).to_be_bytes());
            queue.extend_from_slice(message);
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn ask_directly(
        &mut self,
        server: Option<usize>,
        address: SocketAddr,
        tcp: bool,
        id: u16,
        purpose: Purpose,
        message: &[u8],
        patience: u64,
    ) -> Result<()> {
        let mut stream = None;
        let own = server.and_then(|at| self.names.servers[at].options.as_ref());
        let options = own.unwrap_or(&self.direct_options);
        let socket = if tcp {
            let out = [&(message.len() as u16).to_be_bytes()[..], message].concat();
            stream = Some((out, Vec::new()));
            core::connect(address, options)?
        } else {
            let socket = core::datagram_socket(address.is_ipv6(), options)?;
            socket.connect(&address.into())?;
            unsafe { sys::send(&socket, &[part(message)], 0) }?.context("there is no room for it")?;
            socket
        };
        let token = self.asks.reserve();
        let timer = Timer::until(self.now + patience);
        let mut ask = Ask { socket, server, id, purpose, stream, timer };
        if let Err(error) = self.epoll.add(&ask.socket, ask.events(), token.pack(ASK)) {
            self.asks.release(token);
            return Err(error.into());
        }
        self.arm(&mut ask.timer, ASK, token);
        self.asks.put(token, Box::new(ask));
        Ok(())
    }

    /// Something has happened to a question that went straight to a server.
    pub fn ask_ready(&mut self, token: Token) {
        let Some(mut ask) = self.asks.take(token) else { return };
        match ask.receive(&mut self.inbox[..sys::SLOT]) {
            Ok(None) => return self.asks.put(token, ask),
            Ok(Some(message)) => match (ask.server, ask.purpose) {
                (Some(server), _) => self.hear(server, &message),
                (None, Purpose::Pass(origin, _)) => self.send_answer(&origin, &message),
                _ => {}
            },
            Err(error) => {
                if let Some(server) = ask.server {
                    note!(Info, "{} does not answer: {error:#}", self.names.servers[server]);
                    self.fail(server, ask.id);
                }
            }
        }
        self.asks.release(token);
    }

    /// A DNS server has answered.
    pub fn hear(&mut self, server: usize, message: &[u8]) {
        let Some(id) = dns::id(message) else { return };
        let Some(&(purpose, sent_at, _)) = self.names.asked.get(&(server, id)) else { return };
        let token = match purpose {
            Purpose::Lookup(token) => token,
            Purpose::Pass(origin, own) => {
                self.names.asked.remove(&(server, id));
                let mut message = message.to_vec();
                message[..2].copy_from_slice(&own.to_be_bytes());
                return self.send_answer(&origin, &message);
            }
        };
        let (name, kind, since) = {
            let Some(lookup) = self.lookups.get(token) else { return };
            (lookup.name.clone(), lookup.kind, lookup.since)
        };
        if message.len() >= 3
            && message[2] & 2 != 0
            && self.names.servers[server].server.speech == Speech::Datagrams
            && self.names.servers[server].way == Way::Direct
        {
            let ready = &self.names.servers[server];
            let addr = match &ready.server.place {
                Site::Address(addr) => Some(*addr),
                Site::Name(..) => ready.address.map(|(a, _)| a),
                Site::Nowhere => None,
            };
            let patience = ready.server.patience;
            if let Some(addr) = addr
                && let Ok(new_id) = self.fresh_id(server)
                && let Ok(tcp_msg) = dns::ask_tcp(new_id, &name, kind)
                && self
                    .ask_directly(Some(server), addr, true, new_id, Purpose::Lookup(token), &tcp_msg, patience)
                    .is_ok()
            {
                self.names.asked.remove(&(server, id));
                self.names.asked.insert((server, new_id), (Purpose::Lookup(token), self.now, self.now + patience));
                if let Some(lookup) = self.lookups.get(token) {
                    lookup.open.retain(|open| *open != (server, id));
                    lookup.open.push((server, new_id));
                }
                return;
            }
        }
        let read = dns::read(message, &name, kind);
        let time = self.now - since;
        match read {
            // There is no such name, or this kind of address.
            Ok(answer) if matches!(answer.code, 0 | 3) => {
                let Some(lookup) = self.lookups.take(token) else { return };
                let addresses: Rc<[IpAddr]> = answer.addresses.into();
                for waiter in &lookup.waiters {
                    match waiter {
                        Waiter::Key(server) => keys::learn(server, answer.keys.as_deref(), answer.seconds),
                        Waiter::Sign(server) => signs::learn(server, &answer.places, answer.seconds, self.dice()),
                        _ => {}
                    }
                }
                let sample = self.now.saturating_sub(sent_at).max(1);
                let (is_proxy_udp, is_proxy_other) = {
                    let ready = &mut self.names.servers[server];
                    ready.srtt = if ready.srtt == 0 { sample } else { (ready.srtt * 7 + sample) / 8 };
                    ready.failures = 0;
                    ready.cool_until = 0;
                    let is_proxy_udp = ready.way == Way::Proxy && ready.server.speech == Speech::Datagrams;
                    let is_proxy_other = ready.way == Way::Proxy && ready.server.speech != Speech::Datagrams;
                    if is_proxy_udp {
                        ready.udp_broken = false;
                    }
                    (is_proxy_udp, is_proxy_other)
                };
                if is_proxy_other && !is_proxy_udp {
                    for &(other, _) in &lookup.open {
                        if other != server
                            && let Some(o) = self.names.servers.get_mut(other)
                            && o.way == Way::Proxy
                            && o.server.speech == Speech::Datagrams
                            && o.failures >= 2
                        {
                            o.udp_broken = true;
                        }
                    }
                }
                let ready = &self.names.servers[server];
                self.names.tell(ready, "got answer", &lookup.name, lookup.kind, answer.code, &addresses, Some(time));
                let seconds = if addresses.is_empty() { answer.seconds.min(NOTHING) } else { answer.seconds };
                if ready.server.keeps && seconds > 0 {
                    let until = sys::time() + u64::from(seconds) * 1000;
                    let memory = Memory { code: answer.code, addresses: addresses.clone(), until };
                    self.names.memory.insert((lookup.name.clone(), lookup.kind), memory);
                    self.keep_clean();
                }
                self.conclude(token, *lookup, &(answer.code, addresses, seconds));
            }
            other => {
                let problem = other.map_or_else(|error| error, |answer| anyhow!("code {}", answer.code));
                note!(Info, "{} has no answer: {problem:#}", self.names.servers[server]);
                self.fail(server, id);
            }
        }
    }

    /// A server will not answer this question. The next one is asked at once.
    fn fail(&mut self, server: usize, id: u16) {
        self.names.record_failure(server, self.now, false);
        if let Some(ready) = self.names.servers.get_mut(server) {
            ready.doh_flows.retain(|&(qid, _)| qid != id);
        }
        if let Some((Purpose::Lookup(token), ..)) = self.names.asked.remove(&(server, id))
            && let Some(lookup) = self.lookups.get(token)
        {
            lookup.open.retain(|open| *open != (server, id));
            self.ask_next(token);
        }
    }

    /// The connection for questions to a server has ended, and with it those that are open, or only the one with
    /// this number.
    pub fn ask_others(&mut self, server: usize, only: Option<u16>) {
        if let Some(only_id) = only {
            if let Some(ready) = self.names.servers.get_mut(server) {
                ready.doh_flows.retain(|&(qid, _)| qid != only_id);
            }
            if let Some(web) = self.names.servers.get(server).and_then(|r| r.web.clone()) {
                self.check_all(&web);
            }
        } else if let Some(ready) = self.names.servers.get_mut(server) {
            ready.doh_flows.clear();
        }
        let asked = self.names.asked.iter();
        let lost = asked.filter(|((at, id), _)| *at == server && only.is_none_or(|only| only == *id));
        let lost = lost.map(|((_, id), (purpose, ..))| (*id, *purpose));
        for (id, purpose) in lost.collect::<Vec<_>>() {
            if let Purpose::Lookup(token) = purpose
                && let Some(lookup) = self.lookups.get(token)
                && !mem::replace(&mut lookup.repeated, true)
            {
                // Perhaps only the connection was to blame.
                lookup.order.insert(lookup.next, server);
            }
            self.fail(server, id);
        }
    }

    /// Tells everyone who has waited for the addresses of a name.
    fn conclude(&mut self, token: Token, lookup: Lookup, known: &Known) {
        self.lookups.release(token);
        for &(srv, id) in &lookup.open {
            self.names.asked.remove(&(srv, id));
            let flow_tok = self.names.servers.get_mut(srv).and_then(|ready| {
                let pos = ready.doh_flows.iter().position(|&(qid, _)| qid == id)?;
                Some(ready.doh_flows.swap_remove(pos).1)
            });
            if let Some(flow_tok) = flow_tok {
                self.finish(flow_tok, "another DNS server answered first");
            }
        }
        self.names.running.remove(&(lookup.name, lookup.kind, lookup.reach));
        for waiter in lookup.waiters {
            match waiter {
                Waiter::Question(origin, question, message) => self.answer(&origin, &question, &message, known),
                Waiter::Flow(token) => self.flow_named(token, &known.1),
                Waiter::Conn(token) => self.conn_named(token, known),
                Waiter::Names(server) => self.name_server_named(server, known),
                Waiter::Key(server) => self.key_searched(&server),
                Waiter::Sign(server) => self.sign_is_read(&server),
            }
        }
    }

    pub fn close_idle_dns(&mut self) {
        let idle: Vec<_> = (0..self.names.servers.len())
            .filter(|&at| !self.names.asked.keys().any(|&(srv, _)| srv == at))
            .map(|at| self.names.servers[at].flow)
            .filter(|&tok| self.flows.get(tok).is_some())
            .collect();
        for tok in idle {
            self.finish(tok, "the network has changed");
        }
    }

    pub fn sweep_names(&mut self) {
        let now = self.now;
        self.names.asked.retain(|_, (purpose, _, until)| matches!(purpose, Purpose::Lookup(_)) || now < *until);
        for at in 0..self.names.servers.len() {
            let token = self.names.servers[at].flow;
            if self.flows.get(token).is_some_and(|flow| now - flow.last > UNUSED) {
                self.finish(token, "there are no questions");
            }
            let alive: Vec<_> = self.names.servers[at]
                .doh_flows
                .iter()
                .copied()
                .filter(|&(_, tok)| self.flows.get(tok).is_some())
                .collect();
            self.names.servers[at].doh_flows = alive;
        }
        let (time, stale) = (sys::time(), self.names.stale);
        self.names.memory.retain(|_, memory| time < memory.until + stale);
        if self.names.memory.len() > MOST {
            // Those that were asked for last are true for the longest time.
            let mut ends: Vec<_> = self.names.memory.values().map(|memory| memory.until).collect();
            ends.sort_unstable();
            let least = ends[ends.len() - MOST / 2];
            self.names.memory.retain(|_, memory| memory.until >= least);
        }
        if self.names.memory.len() * 4 < self.names.memory.capacity() {
            self.names.memory.shrink_to_fit();
        }
    }

    /// Whether there is something that will need another look.
    pub fn has_names(&mut self) -> bool {
        let flows: Vec<_> = self.names.servers.iter().map(|ready| ready.flow).collect();
        !self.names.asked.is_empty() || flows.into_iter().any(|flow| self.flows.get(flow).is_some())
    }
}

impl Ask {
    fn receive(&mut self, room: &mut [u8]) -> Result<Option<Vec<u8>>> {
        let Some((out, received)) = &mut self.stream else {
            return Ok(sys::receive(&self.socket, room)?.map(|count| room[..count].to_vec()));
        };
        if let Some(error) = self.socket.take_error()? {
            return Err(error.into());
        }
        while !out.is_empty() {
            match unsafe { sys::send(&self.socket, &[part(out)], 0) } {
                Ok(Some(count)) => drop(out.drain(..count)),
                Ok(None) => return Ok(None),
                Err(error) if error.kind() == io::ErrorKind::NotConnected => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        while let Some(count) = sys::receive(&self.socket, room)? {
            if count == 0 {
                bail!("the connection has ended");
            }
            received.extend_from_slice(&room[..count]);
            if let Some((size, message)) = received.split_first_chunk() {
                let size = usize::from(u16::from_be_bytes(*size));
                if let Some(message) = message.get(..size) {
                    return Ok(Some(message.to_vec()));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ready(ip: [u8; 4], speech: Speech, way: Way, special: bool, last: bool, domain: Option<&str>) -> Ready {
        let names = domain.map(|d| route::Names::read([d].into_iter()).unwrap());
        let server = NameServer {
            place: Site::Address(SocketAddr::from((ip, 53))),
            speech,
            tag: String::new(),
            patience: 3_000,
            v4: true,
            v6: true,
            looks_for_ways: false,
            names,
            special,
            last,
            keeps: true,
        };
        Ready {
            server,
            way,
            flow: Token::default(),
            web: None,
            address: None,
            waiting: Vec::new(),
            options: None,
            label: None,
            srtt: 0,
            failures: 0,
            cool_until: 0,
            udp_broken: false,
            doh_flows: Vec::new(),
        }
    }

    #[test]
    fn order_ranks_by_rtt_and_cooldown_within_tiers() {
        let mut s0 = test_ready([1, 1, 1, 1], Speech::Datagrams, Way::Direct, true, false, Some("domain:local.test"));
        s0.srtt = 180;
        let mut s1 = test_ready([1, 0, 0, 1], Speech::Datagrams, Way::Direct, true, true, Some("domain:local.test"));
        s1.srtt = 40;
        let mut s2 = test_ready([8, 8, 8, 8], Speech::Datagrams, Way::Direct, false, false, None);
        s2.srtt = 25;
        s2.cool_until = 50_000;
        let mut s3 = test_ready([9, 9, 9, 9], Speech::Datagrams, Way::Direct, false, false, None);
        s3.srtt = 120;
        let names = Names {
            hosts: Vec::new(),
            servers: vec![s0, s1, s2, s3],
            stale: 0,
            rules: Vec::new(),
            passes_through: false,
            memory: HashMap::new(),
            running: HashMap::new(),
            asked: HashMap::new(),
            v6: (false, 0),
            shows: false,
        };
        // Special tier stops at s1 (`last = true`) and sorts faster srtt first.
        assert_eq!(names.order("a.local.test", Reach::All, 1_000), vec![1, 0]);
        // General tier puts healthy s3 ahead of cooling s2.
        assert_eq!(names.order("example.com", Reach::All, 1_000), vec![3, 2]);
        // After cooldown expires, faster s2 returns ahead of s3.
        assert_eq!(names.order("example.com", Reach::All, 60_000), vec![2, 3]);
    }

    #[test]
    fn broken_proxy_udp_is_deprioritized_behind_tcp() {
        let mut udp = test_ready([1, 1, 1, 1], Speech::Datagrams, Way::Proxy, false, false, None);
        udp.srtt = 30;
        udp.udp_broken = true;
        let mut tcp = test_ready([8, 8, 8, 8], Speech::Stream, Way::Proxy, false, false, None);
        tcp.srtt = 150;
        let names = Names {
            hosts: Vec::new(),
            servers: vec![udp, tcp],
            stale: 0,
            rules: Vec::new(),
            passes_through: false,
            memory: HashMap::new(),
            running: HashMap::new(),
            asked: HashMap::new(),
            v6: (false, 0),
            shows: false,
        };
        assert_eq!(names.order("example.com", Reach::All, 1_000), vec![1, 0]);
    }
}
