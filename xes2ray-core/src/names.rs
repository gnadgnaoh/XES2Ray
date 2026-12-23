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

use crate::config::{Action, Dns, Fixed, NameRule, NameServer};
use crate::core::{self, ASK, Core, LOOKUP, Timer};
use crate::dns::{self, FAILED};
use crate::flow::{Flow, Near, TCP, UDP};
use crate::log;
use crate::note;
use crate::rescue::stumble;
use crate::route::{self, Rules, Target, Way};
use crate::session::Back;
use crate::slab::Token;
use crate::sys::{self, Epoll, part};

/// Milliseconds until the next server is asked as well, if the question went through the proxy.
const HURRY: u64 = 1_000;
/// How long to wait for the answer to a question that is only passed on.
const PATIENCE: u64 = 5_000;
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
}

/// Someone is asked for the addresses of a name.
pub struct Lookup {
    name: Rc<str>,
    kind: u16,
    /// Only servers that can be asked without the proxy.
    direct: bool,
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
            Waiter::Question(..) => None,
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
}

impl Display for Ready {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        match self.server.address {
            Some(address) => write!(out, "{}:{address}", if self.server.tcp { "TCP" } else { "UDP" }),
            None => write!(out, "nobody"),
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
    running: HashMap<(Rc<str>, u16, bool), Token>,
    asked: HashMap<(usize, u16), (Purpose, u64)>,
    /// Whether there is a way to addresses of IPv6, and since when that is known.
    v6: (bool, u64),
    shows: bool,
}

impl Names {
    pub fn new(dns: Dns, rules: &Rules, shows: bool) -> Self {
        let ready = |server: NameServer| {
            let way = server.address.map(|address| {
                let target = Target { ip: Some(address.ip()), name: None, port: address.port() };
                rules.way(&server.tag, !server.tcp, &target)
            });
            Ready { server, way: way.unwrap_or(Way::Block), flow: Token::default() }
        };
        Self {
            hosts: dns.hosts,
            servers: dns.servers.into_iter().map(ready).collect(),
            stale: dns.stale,
            rules: dns.rules,
            passes_through: dns.passes_through,
            memory: HashMap::new(),
            running: HashMap::new(),
            asked: HashMap::new(),
            v6: (false, 0),
            shows,
        }
    }

    /// The servers for a name in the order in which they are asked: first those that are for this name.
    fn order(&self, name: &str, direct: bool) -> Vec<usize> {
        let mut order = Vec::new();
        let can_ask = |ready: &Ready| ready.way == Way::Direct || ready.way == Way::Proxy && !direct;
        for special in [true, false] {
            for (at, ready) in self.servers.iter().enumerate() {
                let server = &ready.server;
                let fits = server.names.as_ref().is_some_and(|names| names.has(name));
                if if special { fits } else { !fits && !server.special } {
                    if can_ask(ready) {
                        order.push(at);
                    }
                    if server.last {
                        return order;
                    }
                }
            }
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
        let kind = if kind == dns::AAAA { "AAAA" } else { "A" };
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
                match self.known(&name, kind, false) {
                    Some(known) => self.answer(&origin, &question, &message, &known),
                    None => self.search(name, kind, false, Some(Waiter::Question(origin, question, message))),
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
    pub fn look_up(&mut self, name: &Rc<str>, kind: u16, waiter: Waiter) -> Option<Known> {
        // What leads to the server must not need it.
        let direct = matches!(waiter, Waiter::Conn(_));
        let known = self.known(name, kind, direct);
        if known.is_none() {
            self.search(name.clone(), kind, direct, Some(waiter));
        }
        known
    }

    /// What we know without asking anyone. Something old is better than nothing, and will be renewed.
    fn known(&mut self, name: &Rc<str>, kind: u16, direct: bool) -> Option<Known> {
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
                self.search(name, kind, direct, None);
                return Some((code, addresses, OLD));
            }
        }
        // Nobody can use addresses that lead nowhere.
        let order = self.names.order(&name, direct);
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
    fn search(&mut self, name: Rc<str>, kind: u16, direct: bool, waiter: Option<Waiter>) {
        let name = self.names.fixed(&name).0;
        let key = (name.clone(), kind, direct);
        if let Some(lookup) = self.names.running.get(&key).and_then(|token| self.lookups.get(*token)) {
            lookup.waiters.extend(waiter);
            return;
        }
        let order = self.names.order(&name, direct);
        let token = self.lookups.reserve();
        let lookup = Lookup {
            name,
            kind,
            direct,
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
                    lookup.timer.wake = match (lookup.next < lookup.order.len(), ready.way) {
                        (true, Way::Proxy) => self.now + patience.min(HURRY),
                        (true, _) => self.now + patience,
                        _ => lookup.until,
                    };
                    self.arm(&mut lookup.timer, LOOKUP, token);
                    return self.lookups.put(token, lookup);
                }
                Err(error) => {
                    note!(Info, "{} cannot be asked for {}: {error:#}", self.names.servers[server], lookup.name)
                }
            }
        }
        if !lookup.open.is_empty() && self.now < lookup.until {
            lookup.timer.wake = lookup.until;
            self.arm(&mut lookup.timer, LOOKUP, token);
            return self.lookups.put(token, lookup);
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
        let message = dns::ask(id, &lookup.name, lookup.kind)?;
        let ready = &self.names.servers[server];
        let (address, tcp, patience) =
            (ready.server.address.context("it is nobody")?, ready.server.tcp, ready.server.patience);
        let purpose = Purpose::Lookup(token);
        if ready.way == Way::Proxy {
            self.ask_through(server, &message)?;
        } else {
            self.ask_directly(Some(server), address, tcp, id, purpose, &message, patience)?;
        }
        self.names.asked.insert((server, id), (purpose, self.now + patience));
        Ok(id)
    }

    /// Passes on a question that we cannot answer.
    fn pass(&mut self, origin: Origin, server: Option<SocketAddr>, id: u16, mut message: Vec<u8>) -> Result<()> {
        if !self.names.passes_through {
            let server = server.context("it is for nobody")?;
            let tcp = matches!(origin, Origin::Stream(_));
            return self.ask_directly(None, server, tcp, id, Purpose::Pass(origin, id), &message, PATIENCE);
        }
        let server = self.names.servers.iter().position(|ready| ready.way == Way::Proxy).context("no server for it")?;
        let new = self.fresh_id(server)?;
        message[..2].copy_from_slice(&new.to_be_bytes());
        self.ask_through(server, &message)?;
        self.names.asked.insert((server, new), (Purpose::Pass(origin, id), self.now + PATIENCE));
        self.keep_clean();
        Ok(())
    }

    /// Sends a question through the proxy.
    fn ask_through(&mut self, server: usize, message: &[u8]) -> Result<()> {
        let mut token = self.names.servers[server].flow;
        if self.flows.get(token).is_none() {
            let ready = &self.names.servers[server];
            let address = ready.server.address.context("it is nobody")?;
            // Vision takes datagrams only together with addresses.
            let is_stream = ready.server.tcp || self.chosen.as_ref().is_some_and(|server| server.vision.is_some());
            let (command, tag) = (if is_stream { TCP } else { UDP }, ready.server.tag.clone());
            token = self.flows.reserve();
            let target = Target { ip: Some(address.ip()), name: None, port: address.port() };
            let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
            let mut flow = Flow::new(token, Near::Names(server), 0, nobody, target, self.now);
            if let Err(error) = self.send_to_server(&mut flow, command) {
                self.flows.release(token);
                return Err(error);
            }
            if log::shows_access() {
                let to = self.chosen.as_ref().map_or("nobody", |server| &server.tag);
                let network = if command == TCP { "tcp" } else { "udp" };
                log::write(None, format_args!("from DNS accepted {network}:{address} [{tag} -> {to}]"));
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
        let socket = if tcp {
            let out = [&(message.len() as u16).to_be_bytes()[..], message].concat();
            stream = Some((out, Vec::new()));
            core::connect(address, &self.direct_options)?
        } else {
            let socket = core::datagram_socket(address.is_ipv6(), &self.direct_options)?;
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
        let Some(&(purpose, _)) = self.names.asked.get(&(server, id)) else { return };
        let token = match purpose {
            Purpose::Lookup(token) => token,
            Purpose::Pass(origin, own) => {
                self.names.asked.remove(&(server, id));
                let mut message = message.to_vec();
                message[..2].copy_from_slice(&own.to_be_bytes());
                return self.send_answer(&origin, &message);
            }
        };
        let Some(lookup) = self.lookups.get(token) else { return };
        let read = dns::read(message, &lookup.name, lookup.kind);
        let time = self.now - lookup.since;
        match read {
            // There is no such name, or this kind of address.
            Ok(answer) if matches!(answer.code, 0 | 3) => {
                let Some(lookup) = self.lookups.take(token) else { return };
                let addresses: Rc<[IpAddr]> = answer.addresses.into();
                let ready = &self.names.servers[server];
                self.names.tell(ready, "got answer", &lookup.name, lookup.kind, answer.code, &addresses, Some(time));
                let seconds = if addresses.is_empty() { answer.seconds.min(NOTHING) } else { answer.seconds };
                if ready.server.keeps && seconds > 0 {
                    let until = sys::time() + u64::from(seconds) * 1000;
                    let memory = Memory { code: answer.code, addresses: addresses.clone(), until };
                    self.names.memory.insert((lookup.name.clone(), lookup.kind), memory);
                    self.keep_clean();
                }
                self.conclude(token, *lookup, &(answer.code, addresses, seconds.max(1)));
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
        if let Some((Purpose::Lookup(token), _)) = self.names.asked.remove(&(server, id))
            && let Some(lookup) = self.lookups.get(token)
        {
            lookup.open.retain(|open| *open != (server, id));
            self.ask_next(token);
        }
    }

    /// The connection for questions to a server has ended, and with it those that are open.
    pub fn ask_others(&mut self, server: usize) {
        let lost =
            self.names.asked.iter().filter(|((at, _), _)| *at == server).map(|((_, id), (purpose, _))| (*id, *purpose));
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
        for open in &lookup.open {
            self.names.asked.remove(open);
        }
        self.names.running.remove(&(lookup.name, lookup.kind, lookup.direct));
        for waiter in lookup.waiters {
            match waiter {
                Waiter::Question(origin, question, message) => self.answer(&origin, &question, &message, known),
                Waiter::Flow(token) => self.flow_named(token, &known.1),
                Waiter::Conn(token) => self.conn_named(token, &known.1),
            }
        }
    }

    pub fn sweep_names(&mut self) {
        let now = self.now;
        self.names.asked.retain(|_, (purpose, until)| matches!(purpose, Purpose::Lookup(_)) || now < *until);
        for at in 0..self.names.servers.len() {
            let token = self.names.servers[at].flow;
            if self.flows.get(token).is_some_and(|flow| now - flow.last > UNUSED) {
                self.finish(token, "there are no questions");
            }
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
