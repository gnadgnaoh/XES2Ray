//! Lets those who read names on the way find another one first. A hello that names another site goes out in front of
//! ours, in a way that the server never makes anything of it:
//!
//! - With the rights of root, as a packet of its own that the server throws away. It repeats a place in the connection
//!   which is already over, is older than what came before, or confirms something from long ago. Then the server says
//!   so, and we know that it has gone all the way. Or it has a signature that nobody has asked for, or a wrong sum.
//!   Nobody says anything about those.
//! - Without them, as the first bytes of the connection itself, in a packet that ends its way before the server. For
//!   the kernel these are lost, so it sends them again, and by then our own words stand in the same memory.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use anyhow::{Context, Result, ensure};
use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};

use crate::browsers::Look;
use crate::config::{Options, list, number, only, text};
use crate::handshake;
use crate::hello::{Hello, Wish};
use crate::sys::{self, About};
use crate::{ip, tls};

/// How many routers there may be on the way to a server.
const FARTHEST: u8 = 28;
/// So many routers before the server our packet ends, as the way is not always the same.
const MARGIN: u8 = 2;
/// Nearer than this there is no room for more than one.
const NEAR: u8 = 6;
/// Our packet ends after so many if nobody finds out how far the server is.
const GUESS: u8 = 7;
/// Few servers are farther away than this. It only looks like that if answers got lost.
const USUAL: u8 = 14;
/// On a network where answers take more milliseconds than this, no distance is sure at once.
const SLOW: u64 = 400;
/// Milliseconds for the first answer, which takes long on a bad network.
const FIRST: u64 = 1_000;
/// And for all of them.
const LONGEST: u64 = 1_500;
/// How many connections ask at once for how far it is.
const PROBES: u8 = 6;
/// How often a packet of its own goes out if nobody says that it has arrived.
const TRIES: u8 = 3;
/// For so many milliseconds a server says no second time that something is from long ago.
const QUOTA: u64 = 520;
/// How often one goes out about which nobody says anything, and the milliseconds after each of them.
const COPIES: u8 = 2;
const PAUSE: u64 = 5;
/// Milliseconds for the network card to be done with a packet that the kernel has given to it. The kernel does not
/// send anything again before 200.
const SETTLE: u64 = 15;
/// How long that may take at most, and how long we wait on a bad network for it to be sent again.
const STUCK: u64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    /// With a packet for a place that is over.
    Past,
    /// With one that does not get there.
    Short,
    /// With one from long ago.
    Stale,
    /// With one that has a signature.
    Signed,
    /// With one that confirms something from before the connection. RFC 5961 wants an answer to that.
    Behind,
    /// With one that has a wrong sum.
    Broken,
    /// With a packet that carries data without the ACK flag (zapret `datanoack`).
    NoAck,
    /// With a connection of its own that the server gets to see. Only QUIC can do that.
    Whole,
}

const WAYS: [(&str, Way); 8] = [
    ("sequence", Way::Past),
    ("ttl", Way::Short),
    ("timestamp", Way::Stale),
    ("md5", Way::Signed),
    ("ack", Way::Behind),
    ("checksum", Way::Broken),
    ("datanoack", Way::NoAck),
    ("full", Way::Whole),
];

impl Way {
    /// Reads one of those that are possible.
    pub fn read(text: &str, possible: &[Self]) -> Option<Self> {
        WAYS.iter().find(|(name, way)| *name == text && possible.contains(way)).map(|(_, way)| *way)
    }

    pub fn name(self) -> &'static str {
        WAYS.iter().find(|(_, way)| *way == self).map_or("", |(name, _)| name)
    }

    /// Whether the server says that it has got such a packet.
    fn is_answered(self) -> bool {
        matches!(self, Self::Past | Self::Stale | Self::Behind)
    }
}

/// What the user wants.
pub struct Plan {
    pub name: String,
    pub way: Way,
    /// After so many routers our packet ends, if that does not have to be found out.
    pub hops: Option<u8>,
}

impl Plan {
    /// Looks for it among what is done to connections of TCP. It does not get along with anything else there.
    pub fn find(value: &Value) -> Result<Option<Self>> {
        let is_ours = |value: &Value| text(&value["type"], "").eq_ignore_ascii_case("fakehello");
        let Some(own) = list(value).find(|value| is_ours(value)) else { return Ok(None) };
        ensure!(list(value).count() == 1, "fakehello must be the only one in finalmask.tcp");
        only(own, "finalmask.tcp", &["type", "settings"])?;
        Self::read(&own["settings"]).map(Some)
    }

    pub fn read(value: &Value) -> Result<Self> {
        only(value, "fakehello", &["sni", "way", "ttl"])?;
        let name = text(&value["sni"], "").trim_end_matches('.');
        ensure!(crate::sniff::is_name(name), "fakehello.sni must be the name of a site");
        let wanted = text(&value["way"], "ttl");
        let possible = [Way::Past, Way::Short, Way::Stale, Way::Signed, Way::Behind, Way::Broken, Way::NoAck];
        let way = Way::read(wanted, &possible).with_context(|| format!("fakehello.way {wanted} does not exist"))?;
        let hops = number(&value["ttl"], 0)?;
        ensure!(hops < 256, "fakehello.ttl is at most 255");
        Ok(Self { name: name.to_owned(), way, hops: (hops > 0).then_some(hops as u8) })
    }

    /// A hello that names the other site, in a record of its own.
    fn hello(&self) -> Result<Vec<u8>> {
        let protocols = ["h2".to_owned(), "http/1.1".to_owned()];
        let wish = Wish { name: Some(&self.name), protocols: &protocols, is_small: true, is_modest: true };
        let look = Look::find("chrome", false)?;
        let mut out = Vec::new();
        handshake::record(&mut out, 1, &Hello::new(&look, wish, None)?.0.write(None)?);
        Ok(out)
    }
}

/// Finds out how many routers there are on the way to a server: whoever asks with too few gets no answer.
pub struct Search {
    own: SocketAddr,
    peer: SocketAddr,
    /// The nearest number that was enough, and the farthest one that was not.
    enough: Option<u8>,
    short: u8,
    asked: Vec<(u8, Socket)>,
    round: Vec<u8>,
    began: u64,
    until: u64,
    is_checked: bool,
    /// When this has to be over.
    end: Option<u64>,
}

impl Search {
    pub fn new(own: SocketAddr, peer: SocketAddr) -> Self {
        let (asked, round) = (Vec::new(), Vec::new());
        Self { own, peer, enough: None, short: 0, asked, round, began: 0, until: 0, is_checked: false, end: None }
    }

    fn ask(&self, hops: u8, options: &Options) -> Result<Socket> {
        let kind = Type::STREAM.nonblocking().cloexec();
        let socket = Socket::new(Domain::for_address(self.peer), kind, Some(Protocol::TCP))?;
        options.mark(&socket)?;
        socket.bind(&SocketAddr::new(self.own.ip(), 0).into())?;
        limit(&socket, self.peer.is_ipv6(), hops.into())?;
        // Nobody has to wait for the end of these.
        let _ = socket.set_linger(Some(std::time::Duration::ZERO));
        match socket.connect(&self.peer.into()) {
            Err(error) if error.raw_os_error() != Some(libc::EINPROGRESS) => Err(error.into()),
            _ => Ok(socket),
        }
    }

    /// After how many routers a packet ends shortly before the server. 0 if that is too near, None if nobody knows.
    pub fn found(&self) -> Option<u8> {
        self.enough.map(|enough| enough.saturating_sub(if enough < NEAR { 1 } else { MARGIN }))
    }

    /// Goes on. Returns whether everything is known, and how it is then in `enough`.
    pub fn step(&mut self, options: &Options, patience: u64, now: u64) -> Result<bool> {
        if now >= *self.end.get_or_insert(now + LONGEST) {
            // What is known until now may be too far.
            self.enough = None;
            return Ok(true);
        }
        let mut answered = None;
        self.asked.retain(|(hops, socket)| {
            if socket.peer_addr().is_ok() {
                answered = Some(answered.unwrap_or(*hops).min(*hops));
                return false;
            }
            // A router may say that this was the end of its way; a closed port still reached the server.
            match socket.take_error() {
                Ok(None) => true,
                Ok(Some(error)) if matches!(error.raw_os_error(), Some(libc::ECONNREFUSED | libc::ECONNRESET)) => {
                    answered = Some(answered.unwrap_or(*hops).min(*hops));
                    false
                }
                _ => false,
            }
        });
        if let Some(hops) = answered {
            self.enough = Some(self.enough.unwrap_or(hops).min(hops));
            // The others would need no longer than this one.
            self.until = self.until.min(self.began + 2 * (now - self.began) + 60);
            self.asked.retain(|(other, _)| *other < hops);
        }
        if !self.asked.is_empty() && now < self.until {
            return Ok(false);
        }
        if self.until > 0 {
            let Some(enough) = self.enough else { return Ok(true) };
            self.short = self.round.iter().copied().filter(|hops| *hops < enough).fold(self.short, u8::max);
        }
        let most = self.enough.unwrap_or(FARTHEST + 1);
        (self.asked, self.round) = (Vec::new(), Vec::new());
        if most <= self.short + 1 {
            if self.is_checked || most <= USUAL && patience < SLOW {
                return Ok(true);
            }
            (self.is_checked, self.short) = (true, 0);
        }
        let steps = u16::from(most - self.short);
        let mut last = self.short;
        for at in 1..=u16::from(PROBES) {
            let hops = self.short + (steps * at).div_ceil(u16::from(PROBES) + 1) as u8;
            if hops > last && hops < most {
                self.asked.push((hops, self.ask(hops, options)?));
                self.round.push(hops);
                last = hops;
            }
        }
        let patience = if self.enough.is_none() { patience.max(FIRST) } else { patience };
        (self.began, self.until) = (now, now + patience);
        Ok(false)
    }
}

/// Memory that the kernel reads when it sends something, and not before.
struct Page(*mut u8, usize);

impl Page {
    fn new(data: &[u8]) -> io::Result<Self> {
        let size = data.len().next_multiple_of(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize);
        let (rights, kind) = (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_ANONYMOUS);
        let room = unsafe { libc::mmap(ptr::null_mut(), size, rights, kind, -1, 0) };
        if room == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let page = Self(room.cast(), size);
        page.write(data);
        Ok(page)
    }

    fn write(&self, data: &[u8]) {
        assert!(data.len() <= self.1);
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), self.0, data.len()) };
    }

    /// Gives so much of it to a connection, without a copy.
    fn send(&self, socket: &Socket, size: usize) -> io::Result<()> {
        let mut ends = [0; 2];
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let [out, into] = ends.map(|end| unsafe { OwnedFd::from_raw_fd(end) });
        let what = libc::iovec { iov_base: self.0.cast(), iov_len: size };
        let count = unsafe { libc::vmsplice(into.as_raw_fd(), &what, 1, libc::SPLICE_F_NONBLOCK) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let (from, to) = (out.as_raw_fd(), socket.as_raw_fd());
        let none = ptr::null_mut();
        let sent = unsafe { libc::splice(from, none, to, none, size, libc::SPLICE_F_NONBLOCK) };
        match sent {
            sent if sent < 0 => Err(io::Error::last_os_error()),
            sent if sent as usize != size => Err(io::ErrorKind::WriteZero.into()),
            _ => Ok(()),
        }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        // What the kernel still has to send stays there for it.
        unsafe { libc::munmap(self.0.cast(), self.1) };
    }
}

enum Step {
    /// Nothing has happened yet.
    Begin,
    /// Our packet is on its way. So many of the server count as an answer, if there is any.
    Said {
        packet: Vec<u8>,
        enough: Option<u32>,
        until: u64,
        tries: u8,
    },
    Search(Search),
    /// The same for one that will not arrive: the memory where it is, and since when the kernel is done with it.
    Lost {
        page: Page,
        size: usize,
        since: Option<u64>,
        hops: i32,
        begun: u64,
        /// As it may get lost too early, it goes out until so many were sent again.
        again: u32,
    },
}

/// What to do next.
pub enum Next {
    /// Come back at this time.
    Wait(u64),
    /// Send this, and everything that follows.
    Go(Vec<u8>),
}

pub type DistanceEntry = (IpAddr, IpAddr, u8);

/// How far servers are away, by both ends of a connection, and until when that is known.
pub struct Distances {
    list: Vec<((IpAddr, IpAddr), Option<u8>, u64)>,
    wrong: Vec<((IpAddr, IpAddr), u64)>,
    /// What to take for a distance that nobody knows.
    guess: u8,
    /// More were too many, per pair of addresses, with expiry.
    most: Vec<((IpAddr, IpAddr), u8, u64)>,
    /// How many consecutive times distance search returned None per endpoint pair.
    unknown_tries: Vec<((IpAddr, IpAddr), u8)>,
    dirty: bool,
}

impl Default for Distances {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            wrong: Vec::new(),
            guess: GUESS,
            most: Vec::new(),
            unknown_tries: Vec::new(),
            dirty: false,
        }
    }
}

/// Milliseconds for which a distance is good.
const FRESH: u64 = 3_600_000;
/// The same if nobody has found out (base for exponential backoff).
const UNKNOWN: u64 = 30_000;
const UNKNOWN_MAX: u64 = 1_800_000;

impl Distances {
    pub fn get(&mut self, ends: (IpAddr, IpAddr), now: u64) -> Option<Option<u8>> {
        self.list.retain(|&(_, _, until)| now < until);
        self.list.iter().find(|(other, ..)| *other == ends).map(|(_, hops, _)| *hops)
    }

    pub fn put(&mut self, ends: (IpAddr, IpAddr), hops: Option<u8>, now: u64) {
        self.list.retain(|(other, ..)| *other != ends);
        let until = match hops {
            Some(hops) => {
                self.unknown_tries.retain(|&(other, _)| other != ends);
                // On another day the way there is about as long.
                if hops > 0 && hops <= USUAL {
                    self.guess = hops;
                }
                self.dirty = true;
                now.saturating_add(FRESH)
            }
            None => {
                let tries = match self.unknown_tries.iter().position(|&(other, _)| other == ends) {
                    Some(at) => {
                        let (_, prev) = self.unknown_tries.remove(at);
                        prev
                    }
                    None => 0,
                };
                let ttl = (UNKNOWN.saturating_mul(1u64 << tries.min(6))).min(UNKNOWN_MAX);
                if self.unknown_tries.len() >= 64 {
                    self.unknown_tries.remove(0);
                }
                self.unknown_tries.push((ends, tries.saturating_add(1)));
                now.saturating_add(ttl)
            }
        };
        self.list.push((ends, hops, until));
    }

    /// Whether the user-specified or cached distance was doubted for this endpoint pair.
    pub fn is_wrong(&mut self, ends: (IpAddr, IpAddr), now: u64) -> bool {
        self.wrong.retain(|&(_, until)| now < until);
        self.wrong.iter().any(|&(other, _)| other == ends)
    }

    /// After how many routers our packet ends.
    pub fn choose(&mut self, ends: (IpAddr, IpAddr), known: Option<u8>, now: u64) -> u8 {
        self.most.retain(|&(_, _, until)| now < until);
        let limit = self.most.iter().find(|&&(other, _, _)| other == ends).map_or(u8::MAX, |&(_, most, _)| most);
        known.unwrap_or(self.guess).min(limit)
    }

    /// Perhaps our packet has reached the server, so nothing of what is known about it is sure, not even what the
    /// user says.
    pub fn doubt(&mut self, ends: (IpAddr, IpAddr), now: u64) {
        self.list.retain(|(other, ..)| *other != ends);
        self.wrong.retain(|&(other, _)| other != ends);
        self.wrong.push((ends, now.saturating_add(FRESH)));
    }

    /// It has done so after so many routers.
    pub fn is_too_far(&mut self, ends: (IpAddr, IpAddr), hops: u8, now: u64) {
        self.doubt(ends, now);
        self.most.retain(|&(other, _, _)| other != ends);
        self.most.push((ends, hops.saturating_sub(1), now.saturating_add(FRESH)));
    }

    /// Nudges the TTL guess up by 1 hop after a silent timeout, staying within any known upper bound.
    pub fn nudge_up(&mut self, ends: (IpAddr, IpAddr), hops: u8, now: u64) {
        self.most.retain(|&(_, _, until)| now < until);
        let limit = self.most.iter().find(|&&(other, _, _)| other == ends).map_or(u8::MAX, |&(_, most, _)| most);
        if hops < USUAL && hops < limit {
            self.put(ends, Some(hops + 1), now);
        }
    }

    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    pub fn snapshot(&self, now: u64) -> (u8, Vec<DistanceEntry>) {
        let entries = self
            .list
            .iter()
            .filter_map(|&((own, peer), hops, until)| {
                let hops = hops?;
                (now < until && hops > 0 && hops <= FARTHEST).then_some((own, peer, hops))
            })
            .take(64)
            .collect();
        (self.guess, entries)
    }

    pub fn restore(&mut self, guess: u8, entries: &[DistanceEntry], now: u64) {
        if (1..=USUAL).contains(&guess) {
            self.guess = guess;
        }
        for &(own, peer, hops) in entries.iter().take(64) {
            if !(1..=FARTHEST).contains(&hops) {
                continue;
            }
            let ends = (own, peer);
            if !self.list.iter().any(|&(other, ..)| other == ends) {
                self.list.push((ends, Some(hops), now.saturating_add(FRESH)));
            }
        }
    }
}

/// Does it for one connection.
pub struct Bait {
    /// Our own first words.
    hello: Vec<u8>,
    own: SocketAddr,
    peer: SocketAddr,
    step: Step,
    /// After how many routers the packet ends, if it is one like that.
    pub hops: Option<u8>,
}

impl Bait {
    pub fn new(hello: Vec<u8>, socket: &Socket) -> Result<Self> {
        let own = socket.local_addr()?.as_socket().context("there is no address")?;
        let peer = socket.peer_addr()?.as_socket().context("there is no address")?;
        Ok(Self { hello, own, peer, step: Step::Begin, hops: None })
    }

    pub fn ends(&self) -> (IpAddr, IpAddr) {
        (self.own.ip(), self.peer.ip())
    }

    /// Goes on. After an error the connection is of no use, as the real name does not go out without the other one.
    pub fn go_on(
        &mut self,
        plan: &Plan,
        socket: &Socket,
        options: &Options,
        distances: &mut Distances,
        now: u64,
    ) -> Result<Next> {
        let about = About::of(socket)?;
        let trip = u64::from(about.trip / 1000);
        let patience = 2 * trip + 60;
        match &mut self.step {
            Step::Begin => {
                if plan.way == Way::Short {
                    return self.stop_short(plan, socket, distances, now);
                }
                self.say(plan, socket, options, now)
            }
            Step::Said { packet, enough, until, tries } => {
                if enough.is_some_and(|enough| about.came >= enough) {
                    return Ok(self.finish());
                }
                if now < *until {
                    return Ok(Next::Wait(if enough.is_some() { now + 2 } else { *until }));
                }
                let (most, pause) = match enough {
                    // If only the answer got lost, there is no other one before.
                    Some(_) if plan.way == Way::Behind => (TRIES, patience.max(QUOTA)),
                    Some(_) => (TRIES, patience),
                    None => (COPIES, PAUSE),
                };
                if *tries < most {
                    (*until, *tries) = (now + pause, *tries + 1);
                    let packet = packet.clone();
                    self.throw(&packet, options)?;
                    return Ok(Next::Wait(now + pause.min(2)));
                }
                let way = plan.way.name();
                ensure!(enough.is_none(), "the fake name by {way} does not get through this network");
                Ok(self.finish())
            }
            Step::Search(search) => match search.step(options, patience, now) {
                Ok(false) => Ok(Next::Wait(now + 3)),
                Ok(true) => {
                    let boot = sys::time();
                    let hops = search.found();
                    let ends = self.ends();
                    distances.put(ends, hops, boot);
                    let chosen = distances.choose(ends, hops, boot);
                    self.shorten(plan, socket, chosen, now)
                }
                Err(error) => Err(error.context("asking how far the server is")),
            },
            Step::Lost { page, size, since, hops, begun, again } => {
                let is_gone = about.unsent == 0 && sys::on_the_way(socket) == 0;
                if !is_gone {
                    // With the real name in it, it must not go out any more.
                    ensure!(now < *begun + STUCK, "the fake name does not leave the phone");
                    return Ok(Next::Wait(now + 1));
                }
                if about.again < *again && now < *begun + STUCK {
                    return Ok(Next::Wait(now + 5));
                }
                let end = *since.get_or_insert(now) + SETTLE;
                if now < end {
                    return Ok(Next::Wait(end));
                }
                page.write(&self.hello[..*size]);
                limit(socket, self.peer.is_ipv6(), *hops)?;
                // The kernel notices what was lost as soon as the server has got what comes after it.
                let rest = self.hello.split_off(*size);
                Ok(Next::Go(rest))
            }
        }
    }

    fn finish(&mut self) -> Next {
        Next::Go(std::mem::take(&mut self.hello))
    }

    /// Sends a packet of our own.
    fn say(&mut self, plan: &Plan, socket: &Socket, options: &Options, now: u64) -> Result<Next> {
        let about = About::of(socket)?;
        let trip = u64::from(about.trip / 1000);
        let way = plan.way.name();
        let hello = plan.hello()?;
        let make = || -> Result<_> {
            // Whoever may not do this gets to know it here, when nothing has happened yet.
            drop(raw(self.peer)?);
            let repair = sys::Repair::begin(socket)?;
            Ok((self.packet(plan.way, &hello, socket, repair.places()?)?, repair))
        };
        let (packet, repair) = make().with_context(|| format!("a fake name by {way} is not possible here"))?;
        self.throw(&packet, options)?;
        // An older kernel asks for an answer now. A server says only once in half a second that something is from long
        // ago, so our packet has to be the first one. All others get their own answer.
        let is_quiet = repair.end()?;
        let extra = u32::from(!is_quiet && plan.way != Way::Behind);
        let enough = plan.way.is_answered().then_some(about.came + 1 + extra);
        let (wake, until) = if enough.is_some() { ((trip / 2).max(1), 2 * trip + 60) } else { (PAUSE, PAUSE) };
        self.step = Step::Said { packet, enough, until: now + until, tries: 1 };
        Ok(Next::Wait(now + wake))
    }

    /// Does it with a packet that ends its way before the server, once it is known how far that is.
    fn stop_short(&mut self, plan: &Plan, socket: &Socket, distances: &mut Distances, now: u64) -> Result<Next> {
        let boot = sys::time();
        let ends = self.ends();
        let wrong = distances.is_wrong(ends, boot);
        match plan.hops.filter(|_| !wrong).map(Some).or_else(|| distances.get(ends, boot)) {
            Some(hops) => {
                let chosen = distances.choose(ends, hops, boot);
                self.shorten(plan, socket, chosen, now)
            }
            None => {
                self.step = Step::Search(Search::new(self.own, self.peer));
                Ok(Next::Wait(now))
            }
        }
    }

    /// Sends the first bytes of the connection so that they do not arrive.
    fn shorten(&mut self, plan: &Plan, socket: &Socket, hops: u8, now: u64) -> Result<Next> {
        ensure!(hops > 0, "the server, or someone who speaks for it, is too near for a fake name by ttl");
        let fake = plan.hello()?;
        let hello = cut(&self.hello, fake.len()).context("the fake name is too long for our first words")?;
        let is_v6 = self.peer.is_ipv6();
        let usual = limit_of(socket, is_v6)?;
        let page = Page::new(&fake)?;
        limit(socket, is_v6, hops.into())?;
        if let Err(error) = page.send(socket, fake.len()) {
            limit(socket, is_v6, usual)?;
            return Err(error).context("sending the fake name");
        }
        self.hello = hello;
        self.hops = Some(hops);
        let about = About::of(socket)?;
        let is_bad = about.again > 0 || 2 * u64::from(about.trip / 1000) + 60 >= SLOW;
        let again = about.again + u32::from(is_bad);
        self.step = Step::Lost { page, size: fake.len(), since: None, hops: usual, begun: now, again };
        Ok(Next::Wait(now + 1))
    }

    /// A packet that the server has to throw away. `sent` and `heard` are the next places in both directions.
    fn packet(&self, way: Way, hello: &[u8], socket: &Socket, (sent, heard): (u32, u32)) -> Result<Vec<u8>> {
        let time = sys::time_of(socket)?;
        ensure!(way != Way::Stale || time.is_some(), "the server does not look at the time");
        let mut extras = Vec::new();
        if way == Way::Signed {
            extras.extend_from_slice(&[1, 1, 19, 18]);
            extras.extend_from_slice(&handshake::random::<16>()?);
        }
        if let Some(time) = time {
            // Once both ends have agreed on it, every packet has to say the time, or nobody looks at it. An old one is
            // ten minutes old, for a server that remembers how old the last one was.
            let time = if way == Way::Stale { time.wrapping_sub(600_000) } else { time };
            extras.extend_from_slice(&[1, 1, 8, 10]);
            extras.extend_from_slice(&time.to_be_bytes());
            extras.extend_from_slice(&[0; 4]);
        }
        // Whoever keeps track of the connection takes all of them for old bytes well outside the window.
        let place = if way == Way::Past { sent.wrapping_sub(hello.len() as u32 + 10_000) } else { sent };
        // No server has a window that is this large at the start, so it does not take this for a late packet.
        let confirmed = if way == Way::Behind { heard.wrapping_sub(1 << 24) } else { heard };
        let mut segment = Vec::with_capacity(20 + extras.len() + hello.len());
        segment.extend_from_slice(&self.own.port().to_be_bytes());
        segment.extend_from_slice(&self.peer.port().to_be_bytes());
        segment.extend_from_slice(&place.to_be_bytes());
        segment.extend_from_slice(&confirmed.to_be_bytes());
        // It has data and confirms what has come. A server may take data without a look at the rest if the window is
        // the same as before, and this one hardly ever is.
        let flags = if way == Way::NoAck { 0x08 } else { 0x18 };
        segment.extend_from_slice(&[((20 + extras.len()) as u8 / 4) << 4, flags, 0xff, 0xfe, 0, 0, 0, 0]);
        segment.extend_from_slice(&extras);
        segment.extend_from_slice(hello);
        let (from, to) = self.ends();
        let sum = !ip::fold(ip::sum(&segment) + ip::sum_of_ends(from, to, ip::TCP, segment.len()));
        let sum = if way == Way::Broken { sum ^ 0x5555 } else { sum };
        segment[16..18].copy_from_slice(&sum.to_ne_bytes());

        let mut head = [0; ip::HEAD];
        let size = ip::write(&mut head, from, to, ip::TCP, segment.len(), 0);
        let hops = limit_of(socket, to.is_ipv6())?.clamp(1, 255) as u8;
        if to.is_ipv6() {
            head[7] = hops;
        } else {
            // Nobody may cut it. The kernel sums up this part itself.
            (head[6], head[8]) = (0x40, hops);
        }
        let mut packet = head[..size].to_vec();
        packet.append(&mut segment);
        Ok(packet)
    }

    fn throw(&self, packet: &[u8], options: &Options) -> Result<()> {
        let send = || -> Result<()> {
            let socket = raw(self.peer)?;
            options.mark(&socket)?;
            socket.bind(&SocketAddr::new(self.own.ip(), 0).into())?;
            // It has no ports, and the one of IPv6 insists on that.
            let place = SocketAddr::new(self.peer.ip(), 0).into();
            sys::send_cut(&socket, packet, packet.len(), Some(&place))?.context("there is no room for it")?;
            Ok(())
        };
        send().context("sending the fake name")
    }
}

/// Sends a datagram with a wrong sum, which nobody but those on the way reads.
pub fn throw_datagram(own: SocketAddr, peer: SocketAddr, data: &[u8], options: &Options) -> Result<()> {
    let socket = raw(peer)?;
    options.mark(&socket)?;
    if !own.ip().is_unspecified() {
        socket.bind(&SocketAddr::new(own.ip(), 0).into())?;
    }
    let size = 8 + data.len();
    let mut datagram = Vec::with_capacity(size);
    for number in [own.port(), peer.port(), u16::try_from(size)?, 0] {
        datagram.extend_from_slice(&number.to_be_bytes());
    }
    datagram.extend_from_slice(data);
    let (from, to) = (own.ip(), peer.ip());
    let sum = !ip::fold(ip::sum(&datagram) + ip::sum_of_ends(from, to, ip::UDP, size)) ^ 0x5555;
    // 0 would mean that there is none.
    datagram[6..8].copy_from_slice(&(if sum == 0 { 0x1111 } else { sum }).to_ne_bytes());
    let mut head = [0; ip::HEAD];
    let length = ip::write(&mut head, from, to, ip::UDP, size, 0);
    if !to.is_ipv6() {
        head[6] = 0x40;
    }
    let packet = [&head[..length], &datagram].concat();
    sys::send_cut(&socket, &packet, packet.len(), Some(&SocketAddr::new(to, 0).into()))?
        .context("there is no room for it")?;
    Ok(())
}

/// A socket for whole packets.
fn raw(peer: SocketAddr) -> io::Result<Socket> {
    let kind = Type::RAW.nonblocking().cloexec();
    let socket = Socket::new(Domain::for_address(peer), kind, Some(Protocol::from(libc::IPPROTO_RAW)))?;
    // Best-effort flags matching zapret: prevent kernel fragmentation and allow binding during network switches.
    const IP_NODEFRAG: libc::c_int = 22;
    let one: libc::c_int = 1;
    if peer.is_ipv6() {
        let _ = sys::set(&socket, libc::SOL_IPV6, libc::IPV6_FREEBIND, &one);
    } else {
        let _ = sys::set(&socket, libc::SOL_IP, IP_NODEFRAG, &one);
        let _ = sys::set(&socket, libc::SOL_IP, libc::IP_FREEBIND, &one);
    }
    Ok(socket)
}

/// Sets how many routers hand on what a connection sends.
fn limit(socket: &Socket, is_v6: bool, hops: i32) -> io::Result<()> {
    let (level, name) = if is_v6 { (libc::SOL_IPV6, libc::IPV6_UNICAST_HOPS) } else { (libc::SOL_IP, libc::IP_TTL) };
    sys::set(socket, level, name, &hops)
}

fn limit_of(socket: &Socket, is_v6: bool) -> io::Result<i32> {
    let (level, name) = if is_v6 { (libc::SOL_IPV6, libc::IPV6_UNICAST_HOPS) } else { (libc::SOL_IP, libc::IP_TTL) };
    sys::get(socket, level, name)
}

/// Makes two records of a hello, the first of which has this length. None if it is too short for that.
fn cut(hello: &[u8], size: usize) -> Option<Vec<u8>> {
    let (head, message) = hello.split_at_checked(tls::HEAD)?;
    let (first, rest) = message.split_at_checked(size.checked_sub(tls::HEAD)?)?;
    if first.is_empty() || rest.is_empty() || usize::from(head[3]) * 256 + usize::from(head[4]) != message.len() {
        return None;
    }
    let mut out = Vec::with_capacity(hello.len() + tls::HEAD);
    for part in [first, rest] {
        out.extend_from_slice(&[head[0], head[1], head[2], (part.len() >> 8) as u8, part.len() as u8]);
        out.extend_from_slice(part);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    use serde_json::json;

    use super::*;

    #[test]
    fn it_stands_alone() {
        let find = |value: Value| Plan::find(&value);
        assert!(find(json!([{"type": "fragment"}])).unwrap().is_none());
        let plan =
            find(json!([{"type": "FakeHello", "settings": {"sni": "a.example.com.", "ttl": 5}}])).unwrap().unwrap();
        assert_eq!((&*plan.name, plan.way, plan.hops), ("a.example.com", Way::Short, Some(5)));
        for wrong in [
            json!([{"type": "fakehello"}]),
            json!([{"type": "fakehello", "settings": {"sni": "192.0.2.1"}}]),
            json!([{"type": "fakehello", "settings": {"sni": "a.example.com", "ttl": 256}}]),
            json!([{"type": "fakehello", "settings": {"sni": "a.example.com", "way": "nonsense"}}]),
            json!([{"type": "fakehello", "settings": {"sni": "a.example.com", "nonsense": 1}}]),
            json!([{"type": "fragment"}, {"type": "fakehello", "settings": {"sni": "a.example.com"}}]),
        ] {
            assert!(find(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_hello_becomes_two_records() {
        let hello = b"\x16\x03\x01\x00\x06abcdef";
        assert_eq!(cut(hello, 9).unwrap(), b"\x16\x03\x01\x00\x04abcd\x16\x03\x01\x00\x02ef");
        for size in [0, 4, 5, 11, 12] {
            assert!(cut(hello, size).is_none(), "{size}");
        }
        assert!(cut(b"GET / HTTP/1.1", 9).is_none());
    }

    #[test]
    fn a_name_is_in_the_hello() {
        let settings = json!({"sni": "a.example.com"});
        let hello = Plan::read(&settings).unwrap().hello().unwrap();
        assert!(hello.windows(13).any(|part| part == b"a.example.com"));
        // More does not fit into one packet everywhere.
        assert!(hello.len() < 1200, "{}", hello.len());
    }

    /// With the rights of root there is a packet in front of them, without those the real name does not go out.
    #[test]
    fn the_server_only_gets_our_own_words() {
        let ways = ["sequence", "timestamp", "md5", "ack", "checksum", "datanoack"];
        for (place, way) in ["127.0.0.1:0", "[::1]:0"].into_iter().flat_map(|place| ways.map(|way| (place, way))) {
            let Ok(listener) = TcpListener::bind(place) else { continue };
            let socket = Socket::from(std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());
            let (mut server, _) = listener.accept().unwrap();
            let plan = Plan::read(&json!({"sni": "a.example.com", "way": way})).unwrap();
            let (options, mut distances) = (Options::default(), Distances::default());
            let mut bait = Bait::new(b"our own words".to_vec(), &socket).unwrap();
            let words = (0..2000).find_map(|now| {
                let next = bait.go_on(&plan, &socket, &options, &mut distances, now);
                match next {
                    Ok(Next::Go(words)) => Some(Ok(words)),
                    Ok(Next::Wait(_)) => {
                        std::thread::sleep(Duration::from_millis(1));
                        None
                    }
                    Err(error) => Some(Err(error)),
                }
            });
            let words = words.unwrap();
            let is_root = unsafe { libc::geteuid() } == 0;
            assert_eq!(words.is_ok(), is_root, "{place} {way}: {words:?}");
            let Ok(words) = words else { continue };
            (&socket).write_all(&words).unwrap();
            drop(socket);
            let mut got = Vec::new();
            server.read_to_end(&mut got).unwrap();
            assert_eq!(got, b"our own words", "{place} {way}");
        }
    }

    #[test]
    fn a_datagram_with_a_wrong_sum_is_lost() {
        for place in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(server) = std::net::UdpSocket::bind(place) else { continue };
            server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let client = std::net::UdpSocket::bind(place).unwrap();
            let (own, peer) = (client.local_addr().unwrap(), server.local_addr().unwrap());
            let is_root = unsafe { libc::geteuid() } == 0;
            assert_eq!(throw_datagram(own, peer, b"fake", &Options::default()).is_ok(), is_root, "{place}");
            client.send_to(b"real", peer).unwrap();
            let mut data = [0; 9];
            assert_eq!(server.recv(&mut data).unwrap(), 4);
            assert_eq!(&data[..4], b"real", "{place}");
        }
    }

    #[test]
    fn nobody_has_to_know_how_far_it_is() {
        let ends = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let other = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 3]));
        let mut distances = Distances::default();
        distances.put(ends, None, 0);
        assert_eq!((distances.get(ends, 0), distances.choose(ends, None, 0)), (Some(None), GUESS));
        // Soon someone asks again.
        assert_eq!(distances.get(ends, UNKNOWN), None);
        distances.put(ends, Some(9), 0);
        assert_eq!((distances.get(ends, UNKNOWN), distances.choose(ends, None, UNKNOWN)), (Some(Some(9)), 9));
        // What cannot be right is no example for others, and a guess that went too far is not made again for it.
        distances.put(ends, Some(24), 0);
        assert_eq!(distances.choose(ends, None, 0), 9);
        distances.is_too_far(ends, 9, 0);
        assert_eq!(
            (distances.get(ends, 0), distances.choose(ends, None, 0), distances.choose(ends, Some(9), 0)),
            (None, 8, 8)
        );
        assert_eq!(distances.choose(other, Some(12), 0), 12);
    }

    #[test]
    fn unknown_backoff_wrong_scope_and_nudge_up() {
        let ends = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let other = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 3]));
        let mut distances = Distances::default();
        // Exponential backoff on repeated None results: 30s -> 60s -> 120s.
        distances.put(ends, None, 0);
        assert_eq!(distances.get(ends, UNKNOWN), None);
        distances.put(ends, None, UNKNOWN);
        assert_eq!(distances.get(ends, UNKNOWN + UNKNOWN - 1), Some(None));
        assert_eq!(distances.get(ends, UNKNOWN + 2 * UNKNOWN), None);

        // `is_wrong` is scoped per endpoint pair and expires after FRESH.
        distances.doubt(ends, 1_000);
        assert!(distances.is_wrong(ends, 2_000));
        assert!(!distances.is_wrong(other, 2_000));
        assert!(!distances.is_wrong(ends, 1_000 + FRESH));

        // `nudge_up` steps up by 1 but respects `most`.
        distances.nudge_up(ends, 7, 2_000);
        assert_eq!(distances.get(ends, 2_000), Some(Some(8)));
        distances.is_too_far(ends, 9, 3_000);
        distances.nudge_up(ends, 8, 3_000);
        assert_eq!(distances.get(ends, 3_000), None);
    }
}
