//! Connections to servers: how they begin, who uses them, and how they end.

use std::collections::VecDeque;
use std::io::{self, Write as _};
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail, ensure};
use quinn_proto::Event;
use socket2::{Domain, Socket, Type};

use crate::config::{Carrier, Host, Http, Mode, Server, Transport, Via};
use crate::core::{self, CONN, Core, FLOW, Timer};
use crate::crypt::Refused;
use crate::fake::{Bait, Next};
use crate::flow::{Answer, Flow, Near, TCP};
use crate::h1::Web;
use crate::h3::H3;
use crate::handshake::{self, Exchange};
use crate::hpack::{Decoder, Kept};
use crate::line::Line;
use crate::mask::{Dice, Masks};
use crate::names::{Known, Reach, Waiter};
use crate::quic::{CANCELLED, Quic};
use crate::rescue::stumble;
use crate::route::Target;
use crate::side::Side;
use crate::slab::Token;
use crate::sys::{self, About, Epoll, part};
use crate::tls::{self, Keys};
use crate::upload::{LEAST_ROOM, RECORDS, STEP};
use crate::vision::Vision;
use crate::{dns, h2, log, note, ws};

/// Streams of one connection until the server has said how many it allows.
pub const STREAMS: usize = 100;
/// Among those is some room for uploads.
const SPARE: usize = 10;

/// Milliseconds until a connection is ready.
const SETUP: u64 = 15_000;
/// If a server says nothing for so long, someone on the way may not like how large our first words are.
const STUCK: u64 = 4_000;
/// How long that is remembered.
const SMALL: u64 = 3_600_000;
/// How often a connection begins again because its fake name was too far.
const TOO_FAR: u8 = 4;
/// A connection without requests is closed after that. Nobody on the way remembers one over UDP for long.
const UNUSED: u64 = 300_000;
const UNUSED_QUIC: u64 = 30_000;
/// Over HTTP/1.1 there are many of them, and nobody can ask whether they are still good.
const UNUSED_WEB: u64 = 60_000;
/// Flows that follow each other this fast get a connection in advance, which is there for them so long.
/// Servers of Xray wait for a request for 4 seconds.
const BURST: u64 = 3_000;
const ADVANCE: u64 = 3_000;
/// After so much silence the server has to show that it is still there, so long after it was asked.
const SILENCE: u64 = 10_000;
const SIGN_OF_LIFE: u64 = 7_000;
/// After so much silence nothing new is sent before that. Someone on the way may have forgotten the
/// connection, so there will soon be another one.
const LONG_SILENCE: u64 = 120_000;
/// Periodic HTTP/2 PING interval while a stream is open, keeping 4G CGNAT and server idle timers alive.
const H2_BEAT: u64 = 240_000;
const NAT_UDP_DEFAULT: u64 = 15_000;
const NAT_UDP_MIN: u64 = 10_000;
const NAT_UDP_MAX: u64 = 55_000;
const NAT_UDP_STEP: u64 = 5_000;
const NAT_TCP_MIN: u64 = 30_000;
const NAT_TCP_MAX: u64 = 300_000;
const NAT_TCP_STEP: u64 = 30_000;
const NAT_CAP: usize = 32;
/// So many good rounds of 3 pings, and a ceiling is tried again.
const NAT_HELD: u8 = 100;
const QUIC_CACHE_TTL: u64 = 1_800_000;
const QUIC_CACHE_CAP: usize = 32;
const BEST_IP_TTL: u64 = 600_000;
const BAD_IP_TTL: u64 = 60_000;
const BAD_IP_CAP: usize = 16;

pub type NatSnapshot = (IpAddr, bool, u64, Option<u64>, u64);

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

struct NatState {
    interval_ms: u64,
    good_pings: u8,
    ceiling_ms: Option<u64>,
    /// Good rounds in a row that the ceiling has held back.
    held: u8,
    short_drop: Option<u64>,
    updated_s: u64,
}

/// Per-local-IP AIMD learner for UDP (QUIC) and TCP (HTTP/2) NAT idle lifetimes.
#[derive(Default)]
pub struct NatLearner {
    entries: Vec<(IpAddr, bool, NatState)>,
    dirty: bool,
}

impl NatLearner {
    fn bounds(is_udp: bool) -> (u64, u64, u64, u64) {
        if is_udp {
            (NAT_UDP_DEFAULT, NAT_UDP_MIN, NAT_UDP_MAX, NAT_UDP_STEP)
        } else {
            (H2_BEAT, NAT_TCP_MIN, NAT_TCP_MAX, NAT_TCP_STEP)
        }
    }

    pub fn interval(&self, own: Option<IpAddr>, is_udp: bool) -> u64 {
        let (default, ..) = Self::bounds(is_udp);
        let Some(ip) = own else { return default };
        self.entries
            .iter()
            .find(|&&(k_ip, k_udp, _)| k_ip == ip && k_udp == is_udp)
            .map_or(default, |(_, _, s)| s.interval_ms)
    }

    pub fn record_ok(&mut self, own: Option<IpAddr>, is_udp: bool) {
        let Some(ip) = own else { return };
        let (default, _, max, step) = Self::bounds(is_udp);
        let now_s = unix_secs();
        let state = match self.entries.iter().position(|&(k_ip, k_udp, _)| k_ip == ip && k_udp == is_udp) {
            Some(at) => &mut self.entries[at].2,
            None => {
                if self.entries.len() >= NAT_CAP {
                    self.entries.remove(0);
                }
                let initial = NatState {
                    interval_ms: default,
                    good_pings: 0,
                    held: 0,
                    ceiling_ms: None,
                    short_drop: None,
                    updated_s: now_s,
                };
                self.entries.push((ip, is_udp, initial));
                &mut self.entries.last_mut().unwrap().2
            }
        };
        state.updated_s = now_s;
        state.short_drop = None;
        if state.ceiling_ms.is_some_and(|ceil| state.interval_ms >= ceil) {
            state.ceiling_ms = None;
            self.dirty = true;
        }
        state.good_pings = state.good_pings.saturating_add(1);
        if state.good_pings >= 3 {
            state.good_pings = 0;
            let next = state.interval_ms.saturating_add(step).min(max);
            let chosen = match state.ceiling_ms {
                Some(ceil) if next >= ceil => {
                    if ceil > state.interval_ms.saturating_add(step / 2) {
                        (state.interval_ms + ceil) / 2
                    } else {
                        state.interval_ms
                    }
                }
                _ => next,
            };
            if chosen != state.interval_ms {
                state.interval_ms = chosen;
                state.held = 0;
                self.dirty = true;
            } else if state.ceiling_ms.is_some() {
                // One bad moment must not hold it back for ever.
                state.held += 1;
                if state.held >= NAT_HELD {
                    state.held = 0;
                    state.ceiling_ms = None;
                    self.dirty = true;
                }
            }
        }
    }

    pub fn record_drop(&mut self, own: Option<IpAddr>, is_udp: bool, silence_ms: u64) {
        let Some(ip) = own else { return };
        let (default, min, max, _) = Self::bounds(is_udp);
        if !(min..=360_000).contains(&silence_ms) {
            return;
        }
        let now_s = unix_secs();
        let pos = self.entries.iter().position(|&(k_ip, k_udp, _)| k_ip == ip && k_udp == is_udp);
        let current = pos.map_or(default, |at| self.entries[at].2.interval_ms);
        let effective = if silence_ms < current / 2 {
            match pos.and_then(|at| self.entries[at].2.short_drop) {
                Some(prev) => prev.min(silence_ms),
                None => {
                    match pos {
                        Some(at) => {
                            let state = &mut self.entries[at].2;
                            state.short_drop = Some(silence_ms);
                            state.updated_s = now_s;
                        }
                        None => {
                            if self.entries.len() >= NAT_CAP {
                                self.entries.remove(0);
                            }
                            let state = NatState {
                                interval_ms: default,
                                good_pings: 0,
                                held: 0,
                                ceiling_ms: None,
                                short_drop: Some(silence_ms),
                                updated_s: now_s,
                            };
                            self.entries.push((ip, is_udp, state));
                        }
                    }
                    return;
                }
            }
        } else {
            silence_ms
        };
        let proposed = (effective * 75 / 100).clamp(min, max);
        let new_ceiling = (effective > proposed).then_some(effective);
        match pos {
            Some(at) => {
                let state = &mut self.entries[at].2;
                state.short_drop = None;
                state.ceiling_ms = match (state.ceiling_ms, new_ceiling) {
                    (Some(old), Some(new)) => Some(old.min(new)).filter(|&c| c > proposed),
                    (None, Some(new)) => Some(new),
                    (old, None) => old.filter(|&c| c > proposed),
                };
                state.interval_ms = proposed;
                state.good_pings = 0;
                state.held = 0;
                state.updated_s = now_s;
            }
            None => {
                if self.entries.len() >= NAT_CAP {
                    self.entries.remove(0);
                }
                let state = NatState {
                    interval_ms: proposed,
                    good_pings: 0,
                    held: 0,
                    ceiling_ms: new_ceiling,
                    short_drop: None,
                    updated_s: now_s,
                };
                self.entries.push((ip, is_udp, state));
            }
        }
        self.dirty = true;
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn take_dirty(&mut self) -> bool {
        mem::take(&mut self.dirty)
    }

    pub fn snapshot(&self) -> Vec<NatSnapshot> {
        self.entries.iter().map(|&(ip, is_udp, ref s)| (ip, is_udp, s.interval_ms, s.ceiling_ms, s.updated_s)).collect()
    }

    pub fn restore(&mut self, entries: Vec<NatSnapshot>, now_s: u64) {
        const MAX_AGE_SECS: u64 = 7 * 86_400;
        for (ip, is_udp, interval_ms, ceiling_ms, updated_s) in entries {
            if updated_s > 0 && now_s.saturating_sub(updated_s) > MAX_AGE_SECS {
                continue;
            }
            let (_, min, max, _) = Self::bounds(is_udp);
            let interval_ms = interval_ms.clamp(min, max);
            let ceiling_ms = ceiling_ms.map(|c| c.clamp(min, 360_000)).filter(|&c| c > interval_ms);
            if let Some(pos) = self.entries.iter().position(|&(k_ip, k_udp, _)| k_ip == ip && k_udp == is_udp) {
                self.entries.remove(pos);
            }
            if self.entries.len() >= NAT_CAP {
                self.entries.remove(0);
            }
            let state = NatState { interval_ms, good_pings: 0, held: 0, ceiling_ms, short_drop: None, updated_s };
            self.entries.push((ip, is_udp, state));
        }
        self.dirty = false;
    }
}

/// Whether a connection is busy enough (or distant enough) to open another one in parallel.
fn is_saturated(distance: u8, load: u64) -> bool {
    load > u64::from(distance == 0)
}

/// Effective pre-warm pool size, throttling unused spares during quiet trickle and recovering on traffic bursts.
fn prewarm_target(ready: usize, used: u32, expired: u32, is_recent: bool) -> usize {
    let burst_ok = !(expired >= 4 && used < expired);
    let ready_target = if expired >= 6 && used.saturating_mul(2) < expired {
        0
    } else if expired >= 4 && used < expired {
        ready.min(1)
    } else {
        ready
    };
    ready_target.max(usize::from(burst_ok && is_recent))
}

fn save_quic_cache(server: &Server, quic: &Quic) {
    let Some((ends, rtt, mtu)) = quic.stats() else { return };
    if rtt == 0 {
        return;
    }
    let boot = sys::time();
    let mut cache = server.quic_cache.borrow_mut();
    cache.retain(|&(_, _, _, at)| boot.saturating_sub(at) < QUIC_CACHE_TTL);
    if let Some(entry) = cache.iter_mut().find(|(k, ..)| *k == ends) {
        entry.1 = if entry.1 == 0 { rtt } else { (entry.1 * 3 + rtt) / 4 };
        entry.2 = mtu;
        entry.3 = boot;
    } else {
        if cache.len() >= QUIC_CACHE_CAP {
            cache.remove(0);
        }
        cache.push((ends, rtt, mtu, boot));
    }
}
const QUICK_SIGN: u64 = 1_500;
const HURRY: u64 = 400;
/// How often a connection over QUIC that seems to be gone looks for a better one.
const LOOK_AGAIN: u64 = 2_000;
/// After that it is most likely gone.
const TOO_LONG: u64 = 600_000;
/// On a slow network the sign may come late if the kernel of the server has shown up. This is the limit.
const SLOWEST_SIGN: u64 = 30_000;
/// How much the kernel takes that it cannot send yet. What is urgent waits behind that.
const UNSENT: u32 = 128 << 10;
/// How many streams a server of Hysteria usually allows.
pub const PLAIN_STREAMS: usize = 1024;
/// So many servers may carry each other.
const LONGEST_CHAIN: usize = 8;
/// How often a flow may look for another connection, how long it waits before that, and how long it tries.
pub const MOVES: u8 = 5;
/// The same if servers say that they have not looked at what it has said.
pub const PATIENT: u8 = 15;
pub const PAUSE: u64 = 200;
const PATIENCE: u64 = 5_000;
/// If nobody answers, an address is tried again so long after the last try, or after three times what it took to reach
/// the server lately. What asks for a connection may be lost, or there was no network. The kernel only asks again after
/// one second, and then waits for two, four and eight. QUIC does the same.
const AGAIN: [u64; 3] = [300, 5_000, 4_000];

/// An address of the server that is tried.
pub struct Try {
    address: SocketAddr,
    began: u64,
    way: Way,
}

enum Way {
    /// Some of these are connected at once.
    Tcp(Socket, bool),
    Quic(Box<Quic>),
}

pub enum Phase {
    /// Someone looks for the addresses of the server.
    Naming,
    /// The first of these that is connected wins.
    Connecting(Vec<Try>),
    /// The masks say what comes before everything else.
    Disguise,
    /// Someone looks for the key that hides the name of the server.
    Seeking,
    Handshake(Box<Exchange>),
    /// The server looks whether it knows our password.
    Login,
    /// There is no flow for it yet.
    Ready,
    Open,
}

/// What a stream is for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Role {
    /// It brings what the server says.
    Answer,
    /// It takes one part of an upload, or all of it.
    Upload,
    Long,
    /// It does both.
    Both,
}

/// The requests on a connection that may have several at once.
#[derive(Default)]
pub struct Streams {
    /// In the order of their numbers.
    pub list: Vec<(u32, Token, Role)>,
    /// The next number, and how far it is to the one after it.
    next: u32,
    step: u32,
    /// How many the server allows.
    pub most: usize,
    /// How many requests and flows there were.
    requests: u64,
    flows: u64,
    /// The most of them, and the milliseconds for which the connection is used.
    limits: (u64, u64, u64),
}

impl Streams {
    fn new(step: u32, limits: (u64, u64, u64)) -> Self {
        Self { next: 1, step, most: STREAMS, limits, ..Self::default() }
    }

    /// The server takes as many at once as it did before, unless it says something else.
    fn of(server: &Server, step: u32, limits: (u64, u64, u64)) -> Self {
        Self { most: server.most.get(), ..Self::new(step, limits) }
    }

    fn open(&mut self, flow: Token, role: Role) -> u32 {
        let stream = self.next;
        self.next += self.step;
        self.requests += 1;
        self.list.push((stream, flow, role));
        stream
    }

    fn at(&self, stream: u32) -> Option<usize> {
        self.list.binary_search_by_key(&stream, |entry| entry.0).ok()
    }

    pub fn find(&self, stream: u32) -> Option<(Token, Role)> {
        self.at(stream).map(|at| (self.list[at].1, self.list[at].2))
    }

    fn remove(&mut self, stream: u32) -> Option<(Token, Role)> {
        self.at(stream).map(|at| self.list.remove(at)).map(|(_, flow, role)| (flow, role))
    }
}

pub struct H2 {
    pub frames: h2::Frames,
    pub decoder: Decoder,
    pub kept: Kept,
    /// Fields that go on in the next frame.
    pub fields: Option<(u8, Vec<u8>)>,
    /// How much the server takes on the connection, and on a new stream.
    pub window: i64,
    pub initial: i64,
    /// It has told so itself.
    pub is_known: bool,
    /// What has come in, but the server does not know yet.
    pub arrived: u32,
    /// Advertised initial stream receive window matching the browser preface.
    pub stream_window: u32,
    /// Advertised connection receive window matching the browser preface.
    pub conn_window: u32,
}

impl H2 {
    fn new() -> Self {
        Self {
            frames: h2::Frames::default(),
            decoder: Decoder::default(),
            kept: Kept::default(),
            fields: None,
            window: h2::INITIAL_WINDOW.into(),
            initial: h2::INITIAL_WINDOW.into(),
            is_known: false,
            arrived: 0,
            stream_window: h2::STREAM_WINDOW,
            conn_window: h2::CONNECTION_WINDOW,
        }
    }
}

pub enum Kind {
    /// It has one request at a time.
    H1(Box<Web>),
    H2(Box<H2>),
    /// This one has a socket of its own.
    H3(Box<H3>),
    /// These belong to one flow.
    Ws(ws::Frames),
    Raw,
}

/// A connection to a server.
pub struct Conn {
    pub token: Token,
    pub server: Rc<Server>,
    pub socket: Option<Socket>,
    /// What stands between it and the network, as long as there is something.
    masks: Option<Box<Masks>>,
    pub phase: Phase,
    /// Someone else's name goes first, after how many routers it has ended if it must not arrive, and how often it has.
    bait: Option<Box<Bait>>,
    fooled: u8,
    too_far: u8,
    /// Addresses that were not tried yet, how many questions about more of them are open, and the one that
    /// has answered first.
    addresses: VecDeque<IpAddr>,
    questions: u8,
    /// How often an address was tried again.
    repeats: usize,
    /// It cannot begin without the key that hides the name of the server.
    needs_key: bool,
    /// Nobody has answered one of them.
    unknown: bool,
    address: Option<IpAddr>,
    /// When it is time for the next address, for other first words, for another connection instead of this
    /// one, or for a sign of life.
    pub then: u64,
    /// Whether this connection already retried once after learning newer ECH `retry_configs`.
    retried_ech: bool,
    /// Our first words are as short as possible.
    small: bool,
    /// None if there is no TLS.
    pub keys: Option<Box<Keys>>,
    pub vision: Option<Box<Vision>>,
    pub kind: Kind,
    pub streams: Streams,
    /// The only flow of a connection without streams.
    pub flow: Token,
    /// What the server says to the request for another protocol, as long as that is not complete, and
    /// whether nothing can be sent before that.
    pub answer: Option<Vec<u8>>,
    /// Expected `Sec-WebSocket-Accept` value for an in-flight WebSocket upgrade.
    pub ws_accept: Option<String>,
    pub awaits: bool,
    pub readable: bool,
    pub writable: bool,
    pub hangup: bool,
    pub failed: bool,
    /// The app does not take what is there. Nothing more is read.
    pub stopped: bool,
    /// The start of a record.
    pub tail: Vec<u8>,
    pub least: i32,
    /// Frames for the server that go out at the end of the turn.
    pub control: Vec<u8>,
    pub dirty: bool,
    /// The end of the handshake, which goes out together with what follows.
    ahead: Vec<u8>,
    /// Records that the kernel had no room for, and how many it takes at once.
    pub out: Vec<u8>,
    pub room: usize,
    /// Flows that go on when the server takes more. The first ones are urgent.
    pub waiting: [VecDeque<Token>; 2],
    /// Takes no new requests, and closes when the last one has ended.
    pub leaving: bool,
    /// The server has said that this was all.
    pub ended: bool,
    /// The server that carries this connection has lost it.
    pub is_cut: bool,
    /// Why nothing more can be sent. What the server has said before that can still be read, and then comes the end.
    fate: Option<anyhow::Error>,
    /// Its flows must not go elsewhere.
    pub is_final: bool,
    pub broken: Option<anyhow::Error>,
    /// When the server has sent something, also counting the time that the phone has slept.
    pub heard: u64,
    /// It has to show that it is still there, was asked for that at this time, and gets nothing new before.
    checking: bool,
    asked: u64,
    pub held: bool,
    /// How much was moved lately, and since when that counts.
    recent: (u64, u64),
    since: u64,
    pub timer: Timer,
}

impl Conn {
    fn new(token: Token, server: Rc<Server>, kind: Kind, streams: Streams, flow: Token, now: u64) -> Self {
        // With an encryption of its own each flow has that.
        let vision = server
            .vision
            .filter(|_| server.crypt.is_none())
            .map(|vision| Box::new(Vision::new(server.id, vision.seed)));
        Self {
            token,
            server,
            socket: None,
            masks: None,
            phase: Phase::Naming,
            bait: None,
            fooled: 0,
            too_far: 0,
            addresses: VecDeque::new(),
            questions: 0,
            repeats: 0,
            needs_key: false,
            unknown: false,
            address: None,
            then: 0,
            small: false,
            keys: None,
            vision,
            kind,
            streams,
            flow,
            answer: None,
            ws_accept: None,
            awaits: false,
            readable: false,
            writable: false,
            hangup: false,
            failed: false,
            stopped: false,
            tail: Vec::new(),
            least: 1,
            control: Vec::new(),
            dirty: false,
            ahead: Vec::new(),
            out: Vec::new(),
            room: LEAST_ROOM,
            waiting: Default::default(),
            leaving: false,
            ended: false,
            is_cut: false,
            fate: None,
            is_final: false,
            broken: None,
            heard: 0,
            checking: false,
            asked: 0,
            held: false,
            recent: (0, now),
            retried_ech: false,
            since: now,
            timer: Timer::until(now + SETUP),
        }
    }

    pub fn socket(&self) -> Result<&Socket> {
        self.socket.as_ref().context("there is no connection yet")
    }

    pub fn own_ip(&self) -> Option<IpAddr> {
        if let Kind::H3(h3) = &self.kind {
            h3.quic.as_ref().and_then(|q| q.line.own_ip())
        } else {
            self.socket.as_ref().and_then(|s| s.local_addr().ok()).and_then(|a| a.as_socket()).map(|a| a.ip())
        }
    }

    pub fn h2(&mut self) -> &mut H2 {
        match &mut self.kind {
            Kind::H2(h2) => h2,
            _ => unreachable!("this connection does not speak HTTP/2"),
        }
    }

    pub fn h3(&mut self) -> &mut H3 {
        match &mut self.kind {
            Kind::H3(h3) => h3,
            _ => unreachable!("this connection does not speak HTTP/3"),
        }
    }

    /// Whether it has requests, which may be from several flows.
    fn is_shared(&self) -> bool {
        matches!(self.kind, Kind::H1(_) | Kind::H2(_) | Kind::H3(_))
    }

    /// Whether the server takes one more request now.
    pub fn may_open(&mut self) -> bool {
        match &mut self.kind {
            Kind::H1(_) => self.streams.list.is_empty() && !self.leaving,
            Kind::H3(h3) => h3.may_open(),
            _ => self.streams.list.len() < self.streams.most,
        }
    }

    /// Whether it takes no more requests until one of those ends that may take long. HTTP/1.1 is always like that.
    pub fn is_full(&mut self) -> bool {
        let is_short = |(.., role): &(u32, Token, Role)| *role == Role::Upload;
        let list = &self.streams.list;
        !matches!(self.kind, Kind::H1(_)) && !list.is_empty() && !list.iter().any(is_short) && !self.may_open()
    }

    /// How many requests it gets at most.
    fn limit(&self, http: &Http) -> usize {
        let most = self.streams.most;
        match self.kind {
            Kind::H1(_) => 1,
            _ => (most - SPARE.min(most / 2)).min(http.streams),
        }
    }

    /// Whether anybody can use it at once.
    fn is_free(&self) -> bool {
        self.is_open() && !self.leaving && self.broken.is_none() && self.users() == 0
    }

    /// Returns the number of a new request, which is still to be sent.
    pub fn open(&mut self, flow: &Flow, role: Role) -> u32 {
        let stream = self.streams.open(flow.token, role);
        if let Kind::H3(h3) = &mut self.kind {
            h3.open(stream, flow.is_urgent());
        }
        stream
    }

    /// The same for a request that belongs to nobody.
    pub fn open_own(&mut self) -> u32 {
        let stream = self.streams.open(Token::default(), Role::Upload);
        self.h3().open(stream, true);
        stream
    }

    /// The server has said everything about a request.
    pub fn remove(&mut self, stream: u32) -> Option<(Token, Role)> {
        if let Kind::H3(h3) = &mut self.kind {
            h3.remove(stream);
        }
        self.streams.remove(stream)
    }

    /// Sends nothing more with a request.
    pub fn reset(&mut self, stream: u32) {
        match &mut self.kind {
            // The server still waits for the rest.
            Kind::H1(_) => self.leaving = true,
            Kind::H2(_) => h2::reset(&mut self.control, stream),
            Kind::H3(h3) => h3.reset(stream, CANCELLED),
            _ => {}
        }
    }

    /// Ends a request before its time if it belongs to `flow`.
    pub fn cancel(&mut self, stream: u32, flow: Token) {
        if self.streams.find(stream).is_none_or(|found| found.0 != flow) {
            return;
        }
        self.streams.remove(stream);
        match &mut self.kind {
            Kind::H1(_) => drop(self.broken.get_or_insert_with(|| anyhow!("nobody needs its answer any more"))),
            Kind::H2(_) => h2::reset(&mut self.control, stream),
            Kind::H3(h3) => h3.cancel(stream),
            _ => {}
        }
    }

    /// Whether there is something for the server that goes out at the end of the turn.
    fn has_news(&self) -> bool {
        let quic = if let Kind::H3(h3) = &self.kind { h3.quic.as_ref() } else { None };
        !self.control.is_empty() || quic.is_some_and(|quic| quic.changed)
    }

    /// Whether data can be sent.
    pub fn is_open(&self) -> bool {
        matches!(self.phase, Phase::Open) && !self.awaits
    }

    /// Whether the server has let us in, as far as anyone has asked for that.
    fn has_begun(&self) -> bool {
        matches!(self.phase, Phase::Ready | Phase::Open) && self.answer.is_none()
    }

    /// Whether what comes is not encrypted, or not any more.
    pub fn is_bare(&self) -> bool {
        self.keys.is_none() || self.vision.as_ref().is_some_and(|vision| vision.is_bare_down)
    }

    pub fn has_masks(&self) -> bool {
        self.masks.is_some()
    }

    pub fn has_waiting(&self) -> bool {
        self.waiting.iter().any(|list| !list.is_empty())
    }

    /// Goes on with this flow when the server takes more.
    pub fn wait(&mut self, flow: &mut Flow) {
        let list = &mut self.waiting[usize::from(!flow.is_urgent())];
        // It may wait at two connections if its answer comes from another one.
        let is_known =
            if flow.lane == self.token { mem::replace(&mut flow.waiting, true) } else { list.contains(&flow.token) };
        if !is_known {
            list.push_back(flow.token);
        }
    }

    /// Lets epoll tell again what is there.
    pub fn watch_again(&mut self, epoll: &Epoll) -> Result<()> {
        let data = self.token.pack(CONN);
        for one in if let Phase::Connecting(tries) = &mut self.phase { &mut tries[..] } else { &mut [] } {
            match &mut one.way {
                Way::Tcp(socket, _) => epoll.change(socket, sys::IN | sys::OUT, data)?,
                Way::Quic(quic) => quic.watch(epoll, data, true)?,
            }
        }
        if let Some(socket) = &self.socket {
            epoll.change(socket, sys::IN | sys::OUT, data)?;
        }
        if let Kind::H3(h3) = &mut self.kind
            && let Some(quic) = &mut h3.quic
        {
            quic.watch(epoll, data, true)?;
        }
        Ok(())
    }

    /// A flow needs nothing more from this connection. If it `moves`, nothing of it may be left.
    pub fn forget(&mut self, flow: &Flow, moves: bool) {
        for list in self.waiting.iter_mut().filter(|_| flow.waiting || flow.stream == 0) {
            list.retain(|token| *token != flow.token);
        }
        if self.is_shared() {
            if let Kind::H3(h3) = &mut self.kind
                && flow.leaves
                && flow.lane == self.token
            {
                h3.leave(flow.upload);
            }
            for (conn, stream) in [(flow.conn, flow.stream), (flow.lane, flow.upload)] {
                if conn == self.token {
                    self.cancel(stream, flow.token);
                }
            }
            // Over HTTP/2 all parts of an upload are on their way already.
            let is_useful = moves || matches!(self.kind, Kind::H3(_)) && !flow.leaves;
            for (conn, stream) in flow.posts.iter().filter_map(|post| post.place).filter(|_| is_useful) {
                if conn == self.token {
                    self.cancel(stream, flow.token);
                }
            }
        } else if self.flow == flow.token {
            // It may be somewhere else already when this connection ends.
            self.flow = Token::default();
            self.broken.get_or_insert_with(|| anyhow!("its flow has ended"));
        }
    }

    /// The same as [`sys::read`], but without what the masks have added.
    ///
    /// # Safety
    /// All parts must be there, and nobody else may use them.
    pub unsafe fn read(&mut self, parts: &[libc::iovec]) -> Result<Option<usize>> {
        let socket = self.socket.as_ref().context("there is no connection yet")?;
        let result = if let Some(masks) = &mut self.masks {
            let result = unsafe { masks.read(socket, parts) };
            self.hangup |= masks.has_ended();
            result
        } else {
            unsafe { sys::read(socket, parts) }.map_err(Into::into)
        };
        if self.fate.is_none() || matches!(result, Ok(Some(1..))) {
            return result;
        }
        // The kernel tells only once that somebody has cut it off. After a proper end it says something else.
        let is_over = |error: &io::Error| error.kind() == io::ErrorKind::BrokenPipe;
        let fate = self.fate.take().filter(|fate| !fate.downcast_ref().is_some_and(is_over));
        fate.map_or(result, Err)
    }

    /// Whether nothing is in the way of a flow that has something to say, if there are no streams.
    #[cfg(any(test, feature = "mistakes"))]
    pub fn takes_more(&self) -> bool {
        self.is_open() && !self.held && self.out.is_empty() && !self.is_deaf()
    }

    /// Whether nobody hears us any more.
    pub fn is_deaf(&self) -> bool {
        self.fate.is_some()
    }

    /// Whether raw bytes from an app socket can be spliced straight into this connection.
    pub fn can_splice(&self) -> bool {
        self.vision.as_ref().is_some_and(|v| v.is_bare_up)
            && matches!(self.kind, Kind::Raw)
            && self.masks.as_deref().is_none_or(Masks::is_over)
            && self.out.is_empty()
            && self.ahead.is_empty()
            && self.control.is_empty()
            && self.fate.is_none()
            && self.writable
            && self.socket.is_some()
    }

    pub fn give_up(&mut self, error: anyhow::Error) {
        self.fate.get_or_insert(error.context("sending"));
        (self.readable, self.hangup, self.leaving, self.writable) = (true, true, true, false);
        self.out = Vec::new();
        if let Some(masks) = &mut self.masks {
            masks.stop();
        }
    }

    /// Sends something, or keeps what the kernel does not take.
    pub fn push(&mut self, data: &[u8]) {
        let mut ahead = mem::take(&mut self.ahead);
        if self.fate.is_some() {
            return;
        }
        if let Some(masks) = &mut self.masks {
            ahead.extend_from_slice(data);
            let is_first = self.out.is_empty();
            masks.write(ahead, &mut self.out);
            // Flows may wait behind what is there already. They are told when it is gone, but not from here.
            if is_first {
                self.flush();
            }
            return;
        }
        let all = ahead.len() + data.len();
        let mut done = 0;
        if self.out.is_empty() && self.writable && all > 0 {
            let parts = [part(&ahead), part(data)];
            let sent = self
                .socket()
                .and_then(|socket| Ok(unsafe { sys::send(socket, &parts[usize::from(ahead.is_empty())..], 0) }?));
            match sent {
                Ok(count) => done = count.unwrap_or(0),
                Err(error) => return self.give_up(error),
            }
        }
        if done < all {
            self.writable = false;
            self.room = (self.room / 2).max(LEAST_ROOM);
            self.out.extend_from_slice(&ahead[done.min(ahead.len())..]);
            self.out.extend_from_slice(&data[done.saturating_sub(ahead.len())..]);
        } else if all >= LEAST_ROOM * STEP {
            self.room = (self.room + 1).min(RECORDS);
        }
    }

    /// The same for something that is not encrypted yet, if it has to be.
    pub fn say(&mut self, plain: &[u8]) -> Result<()> {
        let Some(keys) = &mut self.keys else {
            self.push(plain);
            return Ok(());
        };
        let mut out = Vec::with_capacity(plain.len() + (plain.len() / tls::LARGEST + 1) * (tls::HEAD + tls::TAG + 8));
        for part in plain.chunks(tls::LARGEST) {
            keys.put(tls::DATA, part, &mut out);
        }
        if keys.is_used_up() {
            keys.renew(&mut out)?;
        }
        self.push(&out);
        Ok(())
    }

    /// Sends what was kept.
    fn flush(&mut self) {
        if let Err(error) = self.send_kept() {
            self.give_up(error);
        }
    }

    fn send_kept(&mut self) -> Result<()> {
        if let Some(masks) = &mut self.masks {
            let socket = self.socket.as_ref().context("there is no connection yet")?;
            self.writable = self.writable && masks.send(socket, &mut self.out)?;
            if self.out.is_empty() && masks.is_over() {
                self.masks = None;
            }
            return Ok(());
        }
        while !self.out.is_empty() && self.writable {
            let Some(count) = unsafe { sys::send(self.socket()?, &[part(&self.out)], 0) }? else {
                self.writable = false;
                return Ok(());
            };
            if count == self.out.len() {
                self.out = Vec::new();
            } else {
                self.out.drain(..count);
            }
        }
        Ok(())
    }

    /// Tells the server that the app has taken something, or stops reading if it does not.
    pub fn credit(&mut self, flow: &mut Flow) {
        match &mut self.kind {
            Kind::H2(h2) => {
                let cur = if flow.h2_window == 0 { h2.stream_window } else { flow.h2_window };
                if flow.taken >= i64::from(cur / 2) && !flow.downloaded {
                    let mut grant = mem::take(&mut flow.taken) as u32;
                    if flow.pending.is_empty() && cur < h2::STREAM_WINDOW && flow.down >= u64::from(cur) {
                        let next = (cur * 4).min(h2::STREAM_WINDOW);
                        grant = grant.saturating_add(next - cur);
                        flow.h2_window = next;
                    }
                    h2::allow(&mut self.control, flow.stream, grant.min(0x7fff_ffff));
                }
            }
            Kind::H3(h3) => {
                flow.taken = 0;
                h3.hold(flow.stream, !flow.pending.is_empty());
            }
            // It may belong to somebody else by now.
            Kind::H1(_) if self.streams.find(flow.stream).is_none_or(|found| found.0 != flow.token) => {}
            _ => {
                flow.taken = 0;
                self.stopped = !flow.pending.is_empty();
            }
        }
    }

    /// Each stream counts, and each flow that waits for one.
    pub fn users(&self) -> usize {
        self.streams.list.len() + self.waiting.iter().map(VecDeque::len).sum::<usize>()
    }

    /// How busy it is, also with what was moved during the last seconds.
    fn load(&self, now: u64) -> u64 {
        let (amount, since) = self.recent;
        self.users() as u64 + (amount >> ((now - since) / 1000).min(63) >> 16)
    }

    pub fn note_amount(&mut self, count: usize, now: u64) {
        let (amount, since) = self.recent;
        let seconds = (now - since) / 1000;
        self.recent = ((amount >> seconds.min(63)) + count as u64, since + seconds * 1000);
    }

    /// How far it is from being of use. Less is better. `time` also counts when the phone has slept.
    fn distance(&self, time: u64) -> u8 {
        match self.phase {
            Phase::Open if self.held => 3,
            Phase::Open => u8::from(time.saturating_sub(self.heard) > LONG_SILENCE),
            Phase::Disguise | Phase::Seeking | Phase::Handshake(_) | Phase::Login | Phase::Ready => 1,
            Phase::Naming | Phase::Connecting(_) => 2,
        }
    }

    /// Adds addresses of the server. Both families take turns, with learned best/bad IP ordering.
    fn add_addresses(&mut self, more: &[IpAddr]) {
        let all: Vec<_> = self.addresses.drain(..).chain(more.iter().copied()).collect();
        let is_first = |ip: &IpAddr| ip.is_ipv6() == self.server.prefers_v6;
        let (mut first, mut second): (VecDeque<_>, VecDeque<_>) = all.into_iter().partition(is_first);
        while !first.is_empty() || !second.is_empty() {
            self.addresses.extend(first.pop_front());
            self.addresses.extend(second.pop_front());
        }
        let boot = sys::time();
        let mut bad = self.server.bad_ips.borrow_mut();
        bad.retain(|&(_, at)| boot.saturating_sub(at) < BAD_IP_TTL);
        if !bad.is_empty() {
            let (mut good, mut cooled): (VecDeque<_>, VecDeque<_>) =
                self.addresses.drain(..).partition(|ip| !bad.iter().any(|&(b, _)| b == *ip));
            good.append(&mut cooled);
            self.addresses = good;
        }
        if let Some((best, at)) = self.server.best_ip.get()
            && boot.saturating_sub(at) < BEST_IP_TTL
            && !bad.iter().any(|&(b, _)| b == best)
            && let Some(pos) = self.addresses.iter().position(|&ip| ip == best)
        {
            self.addresses.remove(pos);
            self.addresses.push_front(best);
        }
    }

    /// Whether the server does not confirm what it gets. Over QUIC it does so at once.
    pub fn is_strange(&self, now: Instant) -> bool {
        let Kind::H3(h3) = &self.kind else { return false };
        h3.quic.as_ref().and_then(|quic| quic.doubt()).is_some_and(|at| now >= at)
    }

    /// The reason for its end when its time is over.
    fn why_so_slow(&self) -> anyhow::Error {
        match self.phase {
            Phase::Naming => anyhow!("the address of the server was not found in time"),
            Phase::Connecting(_) => anyhow!("the server does not answer"),
            Phase::Disguise => anyhow!("the server does not answer to finalmask"),
            Phase::Seeking => {
                anyhow!("the key that hides the name of the server (echConfigList) was not found in time")
            }
            Phase::Handshake(_) => anyhow!("the server has stopped to answer during the handshake"),
            Phase::Login => anyhow!("the server does not answer to our password"),
            Phase::Ready => anyhow!("nobody has needed it"),
            Phase::Open if self.awaits => anyhow!("the server does not answer the first request"),
            Phase::Open if self.checking => anyhow!("the server does not answer any more"),
            Phase::Open => anyhow!("nobody needs it any more"),
        }
    }

    /// Tells the server that this is the end, if it can still understand that.
    fn say_goodbye(&mut self) {
        if let Kind::H3(h3) = &mut self.kind {
            if let Some(quic) = &mut h3.quic {
                quic.say_goodbye(Instant::now());
            }
            return;
        }
        let is_bare = self.vision.as_ref().is_some_and(|vision| vision.is_bare_up);
        if !matches!(self.phase, Phase::Ready | Phase::Open) || !self.out.is_empty() || !self.writable || is_bare {
            return;
        }
        let mut last = mem::take(&mut self.control);
        if matches!(self.kind, Kind::Ws(_)) && self.is_open() {
            let key = crate::handshake::random::<4>().unwrap_or([5, 6, 7, 8]);
            ws::head(&mut last, ws::CLOSE, 2, key);
            // 1000: everything is done.
            let mut code = [3, 232];
            ws::mask(&mut code, key, 0);
            last.extend_from_slice(&code);
        }
        if let Some(keys) = &mut self.keys {
            let content = mem::take(&mut last);
            if !content.is_empty() {
                keys.put(tls::DATA, &content, &mut last);
            }
            // Chrome and modern browsers do not emit TLS close_notify on close (Xray #7661).
            let send_alert = self.server.tls.as_ref().is_some_and(|tls| tls.look.is_plain());
            if send_alert {
                keys.put(tls::ALERT, &[1, 0], &mut last);
            }
        }
        if self.masks.is_some() {
            self.push(&last);
        } else if let Some(socket) = self.socket.as_ref().filter(|_| !last.is_empty()) {
            let _ = unsafe { sys::send(socket, &[part(&last)], 0) };
        }
    }
}

/// Where a connection begins and where it ends.
fn ends_of(socket: &Socket) -> Option<(IpAddr, IpAddr)> {
    let [own, peer] = [socket.local_addr(), socket.peer_addr()].map(|end| end.ok()?.as_socket());
    Some((own?.ip(), peer?.ip()))
}

/// What did not work, for a message.
fn connecting(server: &Server, address: SocketAddr) -> String {
    match server.place() {
        (Host::Name(name), port) if server.is_far => format!("connecting to {name}:{port}"),
        _ => format!("connecting to {address}"),
    }
}

impl Core {
    /// Works with a connection to a server, and then with whatever has become of it.
    pub fn on(&mut self, token: Token, work: impl FnOnce(&mut Self, &mut Conn) -> Result<()>) {
        let Some(mut conn) = self.conns.take(token) else { return };
        stumble();
        let (has_masks, was_lost) = (conn.masks.is_some(), conn.fate.is_some());
        if let Err(error) = work(self, &mut conn) {
            conn.broken.get_or_insert(error);
        }
        if has_masks || conn.masks.is_some() {
            // They may have to wait before they say more.
            let next = conn.masks.as_ref().and_then(|masks| masks.next()).map_or(0, |at| self.time_of(at));
            conn.timer.wake = [conn.then, next].into_iter().filter(|at| *at > 0).min().unwrap_or(0);
            self.arm(&mut conn.timer, CONN, token);
        }
        self.parts.clear();
        self.receiver = Token::default();
        if let Some(error) = conn.broken.take() {
            return self.lose(*conn, &error);
        }
        if conn.is_deaf() && !was_lost {
            self.again.push((CONN, token));
        }
        let is_idle = conn.is_shared() && conn.users() == 0;
        if is_idle && conn.is_open() {
            if conn.leaving {
                return self.lose(*conn, &anyhow!("it was used enough"));
            }
            if conn.timer.deadline == 0 {
                let time = match conn.kind {
                    Kind::H1(_) => UNUSED_WEB,
                    Kind::H3(_) => (self.nat.interval(conn.own_ip(), true) * 2).clamp(UNUSED_QUIC, 120_000),
                    _ => UNUSED,
                };
                conn.timer.deadline = self.now + time;
                self.arm(&mut conn.timer, CONN, token);
            }
        } else if conn.is_open() && !conn.checking {
            conn.timer.deadline = 0;
        }
        if conn.has_news() && !conn.dirty {
            conn.dirty = true;
            self.dirty.push(token);
        }
        self.conns.put(token, conn);
    }

    /// Works with a flow while its connection to the server is taken out.
    pub fn serve(
        &mut self,
        conn: &mut Conn,
        token: Token,
        work: impl FnOnce(&mut Self, &mut Conn, &mut Flow) -> Result<()>,
    ) {
        let Some(mut flow) = self.flows.take(token) else { return };
        stumble();
        match work(self, conn, &mut flow) {
            Ok(()) => self.flows.put(token, flow),
            Err(error) if error.is::<Refused>() => match flow.crypt.as_mut().and_then(|crypt| crypt.words.take()) {
                Some(words) => self.say_again(conn, flow, words, &error),
                None => self.end(Some(conn), *flow, &error),
            },
            Err(error) => self.end(Some(conn), *flow, &error),
        }
    }

    // Who uses which connection

    /// Finds a connection for what a flow sends, or starts one. If there is none, it tries again later.
    pub fn find_lane(&mut self, flow: &mut Flow) -> Result<()> {
        flow.waiting = false;
        self.find_conns(flow).or_else(|error| self.pause(flow).then_some(()).ok_or(error))
    }

    /// The same for a flow that has a connection, which is of no use for it.
    pub fn look_elsewhere(&mut self, flow: &mut Flow) -> Result<()> {
        self.find_lane(flow)?;
        self.again.push((FLOW, flow.token));
        Ok(())
    }

    fn find_conns(&mut self, flow: &mut Flow) -> Result<()> {
        let server = flow.server.clone().context("there is no server")?;
        // Over HTTP/1.1 no connection can have both.
        let is_split = server.down.is_some()
            || server.old_web.get() && server.transport.http().is_some_and(|http| http.is_split());
        if is_split && flow.stream == 0 && (flow.conn == flow.lane || !self.conns.is_known(flow.conn)) {
            self.find_answer(flow)?;
        }
        flow.lane = self.find_conn(&server, flow)?;
        // If it fails, the flow has to hear about that, and the next one has to see that this one is there.
        self.on(flow.lane, |_, conn| {
            if !conn.is_open() {
                conn.wait(flow);
            }
            Ok(())
        });
        // Once something was sent, the answer comes where that went.
        if !is_split && (flow.conn == Token::default() || !flow.started) {
            flow.conn = flow.lane;
        }
        Ok(())
    }

    /// Finds a connection for the answer alone, where the flow waits for its turn.
    pub fn find_answer(&mut self, flow: &mut Flow) -> Result<()> {
        let server = flow.server.clone().context("there is no server")?;
        flow.conn = self.find_conn(server.down.as_ref().unwrap_or(&server), flow)?;
        let (token, rank) = (flow.token, usize::from(!flow.is_urgent()));
        self.on(flow.conn, |_, conn| {
            conn.waiting[rank].push_back(token);
            Ok(())
        });
        ensure!(self.conns.is_known(flow.conn), "the connection has just ended");
        // It may be ready already.
        self.again.push((FLOW, token));
        Ok(())
    }

    fn find_conn(&mut self, server: &Rc<Server>, flow: &Flow) -> Result<Token> {
        if flow.is_probe() {
            return self.new_conn(server, flow.token);
        }
        let flow = flow.token;
        let mut pool = server.pool.take();
        let found = match server.transport.http() {
            Some(http) => self.pick(server, http, &mut pool),
            None => self.own_conn(server, flow, &mut pool),
        };
        server.pool.replace(pool);
        found
    }

    /// Whoever wants to know whether a server works needs a new connection, as the others may be gone.
    fn new_conn(&mut self, server: &Rc<Server>, flow: Token) -> Result<Token> {
        let is_shared = server.transport.http().is_some();
        let token = self.start(server, if is_shared { Token::default() } else { flow })?;
        if is_shared {
            server.pool.borrow_mut().push(token);
            if let Some(conn) = self.conns.get(token) {
                conn.streams.flows += 1;
            }
        }
        Ok(token)
    }

    /// Whether there is a connection to this server that has nothing to do.
    pub fn has_free(&mut self, server: &Server) -> bool {
        server.pool.borrow().iter().any(|token| self.conns.get(*token).is_some_and(|conn| conn.is_free()))
    }

    /// Has a flow look for a connection again in a moment. It may be that there is no network right now.
    fn pause(&mut self, flow: &mut Flow) -> bool {
        if flow.is_probe() || flow.started || flow.moves >= MOVES || self.now > flow.since + PATIENCE {
            return false;
        }
        flow.moves += 1;
        (flow.conn, flow.lane) = (Token::default(), Token::default());
        flow.next = self.now + PAUSE * u64::from(flow.moves);
        flow.timer.wake = flow.next;
        self.arm(&mut flow.timer, FLOW, flow.token);
        true
    }

    /// A flow has a connection of its own. If flows follow each other, one is opened in advance.
    fn own_conn(&mut self, server: &Rc<Server>, flow: Token, pool: &mut Vec<Token>) -> Result<Token> {
        let mut found = None;
        while found.is_none() && !pool.is_empty() {
            // If none of them is ready, the first one that is so gets the flow.
            let is_ready =
                |token: &Token| self.conns.get(*token).is_some_and(|conn| matches!(conn.phase, Phase::Ready));
            let token = pool.remove(pool.iter().position(is_ready).unwrap_or(0));
            if let Some(conn) = self.conns.get(token) {
                if matches!(conn.phase, Phase::Ready) {
                    server.pre_used.set(server.pre_used.get().saturating_add(1));
                }
                conn.flow = flow;
                conn.timer.deadline = self.now + SETUP;
                self.again.push((CONN, token));
                found = Some(token);
            }
        }
        let last = server.last.replace(self.now);
        let token = match found {
            Some(token) => token,
            None => self.start(server, flow)?,
        };
        let (mut used, mut expired) = (server.pre_used.get(), server.pre_expired.get());
        if used.saturating_add(expired) >= 16 {
            used /= 2;
            expired /= 2;
            server.pre_used.set(used);
            server.pre_expired.set(expired);
        }
        let is_recent = last != 0 && self.now.saturating_sub(last) < BURST;
        if is_recent && expired > 0 {
            expired = expired.saturating_sub(1);
            server.pre_expired.set(expired);
        }
        let target = prewarm_target(server.ready, used, expired, is_recent);
        while pool.len() < target
            && let Ok(spare) = self.start(server, Token::default())
        {
            pool.push(spare);
        }
        Ok(token)
    }

    /// The least busy connection gets a flow. If all have something to do, there will be one more, but
    /// nobody waits for it while others are ready.
    fn pick(&mut self, server: &Rc<Server>, http: &Http, pool: &mut Vec<Token>) -> Result<Token> {
        self.asleep = sys::asleep();
        let (now, time) = (self.now, self.now + self.asleep);
        let wall = time;
        pool.retain(|token| {
            // Someone may work with it right now.
            let Some(conn) = self.conns.get(*token) else { return self.conns.is_known(*token) };
            let (age, streams) = (now - conn.since, &conn.streams);
            let (requests, flows, time) = streams.limits;
            if streams.requests >= requests || streams.flows >= flows || age >= time || streams.next >= 1 << 30 {
                conn.leaving = true;
                // If nobody uses it any more, it ends now.
                self.again.push((CONN, *token));
            } else if http.mode == Mode::Packets
                && matches!(conn.kind, Kind::H2(_) | Kind::H3(_))
                && conn.users() == 0
                && conn.heard > 0
                && wall.saturating_sub(conn.heard) > 30_000
            {
                // Skip idle H2/H3 carriers >30s for packet-up so stale NAT entries do not stall the first POST.
                conn.leaving = true;
                self.again.push((CONN, *token));
            }
            // One that is broken ends within this turn. Whoever took it now would wait for nothing.
            !conn.leaving && conn.broken.is_none()
        });
        let mut problem = None;
        for is_last in [false, true] {
            let mut best: Option<((u8, u64), Token, bool, bool)> = None;
            for &token in pool.iter() {
                let Some(conn) = self.conns.get(token) else { continue };
                let is_web = matches!(conn.kind, Kind::H1(_));
                // Those that are not needed any more can end if always the same ones are used.
                let load = if is_web { time.saturating_sub(conn.heard) } else { conn.load(now) };
                let distance = conn.distance(time);
                let rank = (distance, load);
                let saturated = is_saturated(distance, load);
                if conn.users() < conn.limit(http) && best.is_none_or(|(least, ..)| rank < least) {
                    best = Some((rank, token, is_web, saturated));
                }
            }
            let one_more = match best {
                None => true,
                Some((_, _, true, _)) => false,
                // If the number is not limited, only open more when the best connection is saturated.
                Some((_, _, false, saturated)) => {
                    http.connections != usize::MAX && pool.len() < http.connections && saturated
                }
            };
            if one_more && !is_last {
                match self.start(server, Token::default()) {
                    Ok(token) => pool.push(token),
                    Err(error) => problem = Some(error),
                }
                continue;
            }
            if let Some((_, token, _, _)) = best {
                self.on(token, |core, conn| {
                    conn.streams.flows += 1;
                    if !conn.is_open() {
                        conn.timer.deadline = conn.timer.deadline.max(core.now + SETUP);
                    }
                    core.check(conn);
                    Ok(())
                });
                if self.conns.is_known(token) {
                    return Ok(token);
                }
                // It has just ended.
                return self.pick(server, http, pool);
            }
        }
        Err(problem.unwrap_or_else(|| anyhow!("there is no connection")))
    }

    /// Asks the server for a sign of life if it was quiet for long.
    pub fn check(&mut self, conn: &mut Conn) {
        if let Kind::H1(_) = conn.kind {
            // There is no way to ask.
            return;
        }
        // With QUIC nobody else tells us when a server does not know the connection any more.
        let is_strange = conn.is_strange(Instant::now());
        self.ask_for_sign(conn, is_strange, SILENCE);
    }

    /// Asks all connections to a server for a sign of life, as it does not answer to others.
    pub fn check_all(&mut self, server: &Rc<Server>) {
        self.asleep = sys::asleep();
        for token in self.conns.tokens() {
            self.on(token, |core, conn| {
                let is_its = |one: &Rc<Server>| Rc::ptr_eq(&conn.server, one);
                let is_one = is_its(server) || server.down.as_ref().is_some_and(is_its);
                if is_one && matches!(conn.kind, Kind::H2(_) | Kind::H3(_)) {
                    core.ask_for_sign(conn, false, 0);
                    if conn.checking {
                        conn.timer.deadline = conn.timer.deadline.min(core.now + SIGN_OF_LIFE);
                        core.arm(&mut conn.timer, CONN, token);
                    }
                }
                Ok(())
            });
        }
    }

    /// The same if there was nothing for `least`, or if the connection `is_strange`.
    fn ask_for_sign(&mut self, conn: &mut Conn, is_strange: bool, least: u64) {
        let silence = (self.now + self.asleep).saturating_sub(conn.heard);
        let is_fine = if is_strange { conn.held } else { conn.checking || silence < least };
        if is_fine || !matches!(conn.phase, Phase::Open) {
            return;
        }
        if is_strange {
            note!(Debug, "{} says nothing any more. If it answers to somebody else, this is over", conn.server.tag);
        }
        let mut patience = if is_strange { SLOWEST_SIGN } else { SIGN_OF_LIFE };
        if is_strange || silence > LONG_SILENCE {
            conn.held = true;
            conn.then = self.now + if is_strange || silence > TOO_LONG { 1 } else { HURRY };
            conn.timer.wake = conn.then;
            if conn.streams.list.is_empty() {
                patience = QUICK_SIGN;
            }
        }
        if !mem::replace(&mut conn.checking, true) {
            conn.asked = self.now;
            conn.timer.deadline = self.now + patience;
        }
        self.arm(&mut conn.timer, CONN, conn.token);
        match &mut conn.kind {
            Kind::H3(h3) => h3.ask(),
            _ => h2::put(&mut conn.control, h2::PING, 0, 0, &[0; 8]),
        }
    }

    /// The server does not confirm what it gets.
    pub fn suspect(&mut self, conn: &mut Conn) -> Result<()> {
        // If nobody uses the connection, nobody misses it.
        ensure!(conn.users() > 0, "the server does not answer any more");
        self.check(conn);
        Ok(())
    }

    /// The server has sent something.
    pub fn hear_from(&mut self, conn: &mut Conn, count: usize) {
        let time = self.now + self.asleep;
        conn.heard = time;
        conn.note_amount(count, self.now);
        let own = conn.own_ip();
        let is_h2 = matches!(conn.kind, Kind::H2(_));
        if let Kind::H3(h3) = &mut conn.kind
            && mem::take(&mut h3.beat_pending)
            && time.saturating_sub(h3.beaten) <= 10_000
        {
            self.nat.record_ok(own, true);
        }
        if mem::take(&mut conn.checking) {
            if is_h2 {
                self.nat.record_ok(own, false);
            }
            conn.timer.deadline = 0;
            if mem::take(&mut conn.held) {
                if is_h2 && !conn.streams.list.is_empty() {
                    conn.then = self.now + self.nat.interval(own, false);
                    conn.timer.wake = conn.then;
                    self.arm(&mut conn.timer, CONN, conn.token);
                } else {
                    (conn.then, conn.timer.wake) = (0, 0);
                }
                self.resume(conn);
            }
        } else if is_h2 && conn.is_open() && !conn.streams.list.is_empty() && conn.then == 0 {
            conn.then = self.now + self.nat.interval(own, false);
            conn.timer.wake = conn.then;
            self.arm(&mut conn.timer, CONN, conn.token);
        }
    }

    /// Flows that wait at a connection which may be gone, or is far from being ready, get this one.
    fn take_over(&mut self, conn: &mut Conn) {
        let others = conn.server.pool.borrow().clone();
        let time = self.now + self.asleep;
        for &token in &others {
            let Some(other) = self.conns.get(token).filter(|other| other.distance(time) >= 2) else { continue };
            for (own, others) in conn.waiting.iter_mut().zip(&mut other.waiting) {
                others.retain(|one| {
                    let Some(flow) = self.flows.get(*one) else { return false };
                    let is_for_answer = flow.conn == token && flow.stream == 0;
                    let moves = !flow.started || is_for_answer;
                    if is_for_answer {
                        flow.conn = conn.token;
                    }
                    if moves && flow.lane == token {
                        flow.lane = conn.token;
                    }
                    if moves {
                        own.push_back(*one);
                    }
                    !moves
                });
            }
        }
        for token in others {
            if self.conns.get(token).is_some_and(|other| other.held && matches!(other.kind, Kind::H3(_))) {
                self.on(token, |core, other| {
                    // Now it can be compared with this one.
                    other.then = core.now + 1;
                    other.timer.wake = other.then;
                    core.arm(&mut other.timer, CONN, token);
                    Ok(())
                });
            }
        }
    }

    /// A connection that was opened in advance is ready. If a flow still waits for one that is not, they swap.
    fn swap(&mut self, conn: &mut Conn) {
        let is_behind = |other: &Conn| {
            let is_same = Rc::ptr_eq(&other.server, &conn.server) && other.flow != Token::default();
            is_same && !matches!(other.phase, Phase::Ready | Phase::Open)
        };
        let mut others: Vec<_> = self.conns.tokens();
        others.retain(|token| self.conns.get(*token).is_some_and(|other| is_behind(other)));
        // Those that began first have waited for the longest time.
        others.sort_by_key(|token| self.conns.get(*token).map_or(0, |other| other.since));
        for token in others {
            self.on(token, |core, other| {
                // Who wants to know whether the server works has to see how this one ends.
                let Some(flow) = core.flows.get(other.flow).filter(|flow| !flow.is_probe()) else { return Ok(()) };
                if conn.flow != Token::default() || (flow.conn, flow.lane) != (token, token) {
                    return Ok(());
                }
                (flow.conn, flow.lane) = (conn.token, conn.token);
                conn.flow = mem::take(&mut other.flow);
                conn.timer.deadline = core.now + SETUP;
                for (own, others) in conn.waiting.iter_mut().zip(&mut other.waiting) {
                    own.append(others);
                }
                other.timer.deadline = core.now + ADVANCE;
                core.arm(&mut other.timer, CONN, token);
                let mut pool = conn.server.pool.borrow_mut();
                pool.retain(|one| *one != conn.token);
                pool.push(token);
                Ok(())
            });
        }
    }

    /// Finds out whether the server is there, but does not know this connection over QUIC any more.
    fn compare(&mut self, conn: &mut Conn, others: &[Token]) -> Result<()> {
        let (now, asked, is_first) = (Instant::now(), conn.asked + self.asleep, self.now < conn.asked + HURRY);
        let (mut is_there, mut time) = (false, LOOK_AGAIN);
        for token in others {
            self.on(*token, |core, other| {
                if !other.is_open() || other.held {
                    return Ok(());
                }
                if other.heard > asked {
                    is_there = true;
                } else if is_first {
                    time = time.min(other.h3().quic()?.answer().clamp(HURRY, 1000));
                    other.h3().ask();
                } else {
                    // Perhaps the server has forgotten this one, too. Then it takes a new one to find out.
                    core.ask_for_sign(other, true, 0);
                }
                Ok(())
            });
        }
        // This may go on for a while, in which another one may fail.
        conn.then = self.now + time;
        if is_there {
            self.give_away(conn);
            let quic = conn.h3().quic()?;
            let patience = quic.patience(now);
            quic.ping();
            conn.timer.deadline = conn.timer.deadline.min(self.now + patience);
        }
        conn.timer.wake = conn.then;
        self.arm(&mut conn.timer, CONN, conn.token);
        Ok(())
    }

    /// Has flows say their first words to somebody else, as the server does not answer here.
    fn give_away(&mut self, conn: &mut Conn) {
        let mut tokens: Vec<_> = conn.streams.list.iter().map(|(_, token, _)| *token).collect();
        while let Some(token) = tokens.pop() {
            tokens.retain(|one| *one != token);
            let Some(flow) = self.flows.take(token) else { continue };
            if !flow.may_move(conn, false) {
                self.flows.put(token, flow);
                continue;
            }
            conn.forget(&flow, true);
            self.go_elsewhere(flow, conn, false, &anyhow!("the server does not answer"));
        }
    }

    // How connections begin

    fn start(&mut self, server: &Rc<Server>, flow: Token) -> Result<Token> {
        let (kind, streams) = match &server.transport {
            Transport::Http(http) => {
                let mut between =
                    |(from, to): (u64, u64)| if to == u64::MAX { to } else { from + self.dice() % (to - from + 1) };
                let limits = (between(http.requests), between(http.flows), between(http.age));
                match &http.carrier {
                    Some(carrier) => (Kind::H3(Box::new(H3::new(carrier))), Streams::of(server, 1, limits)),
                    None if server.old_web.get() => (Kind::H1(Box::default()), Streams::new(1, limits)),
                    None => {
                        let mut streams = Streams::of(server, 2, limits);
                        if http.browser == "firefox" {
                            streams.next = 3;
                        }
                        (Kind::H2(Box::new(H2::new())), streams)
                    }
                }
            }
            Transport::WebSocket(_) => (Kind::Ws(ws::Frames::default()), Streams::default()),
            Transport::Raw | Transport::Mimic(_) | Transport::Upgrade(_) => (Kind::Raw, Streams::default()),
        };
        let token = self.conns.reserve();
        let mut conn = Conn::new(token, server.clone(), kind, streams, flow, self.now);
        if flow == Token::default() && !conn.is_shared() {
            conn.timer.deadline = self.now + ADVANCE;
        }
        let is_quic = matches!(conn.kind, Kind::H3(_));
        // Over QUIC the key is needed right away, otherwise there is some time to look for it.
        conn.needs_key = !self.find_key(server, if is_quic { token } else { Token::default() }) && is_quic;
        if self.read_sign(server, token) {
            self.find_addresses(&mut conn);
        } else {
            conn.questions += 1;
        }
        if let Err(error) = self.next_try(&mut conn) {
            self.conns.release(token);
            return Err(error);
        }
        self.arm(&mut conn.timer, CONN, token);
        self.conns.put(token, Box::new(conn));
        Ok(token)
    }

    /// There are addresses of a server, or none.
    fn find_addresses(&mut self, conn: &mut Conn) {
        let server = conn.server.clone();
        match server.place().0 {
            Host::Address(ip) => conn.addresses.push_back(ip),
            // It is looked up at the other end.
            Host::Name(_) if server.is_far => conn.addresses.push_back(Ipv4Addr::UNSPECIFIED.into()),
            Host::Name(name) => {
                // What leads to the server must not need it.
                let is_question = server.transport.http().is_some_and(|http| http.is_question);
                let reach = if is_question { Reach::Known } else { Reach::Direct };
                for (kind, wanted) in [(dns::A, server.v4), (dns::AAAA, server.v6)] {
                    if wanted {
                        match self.look_up(&name, kind, reach, Waiter::Conn(conn.token)) {
                            Some((code, addresses, _)) => {
                                conn.unknown |= code == dns::FAILED;
                                conn.add_addresses(&addresses);
                            }
                            None => conn.questions += 1,
                        }
                    }
                }
            }
        }
    }

    /// Somebody has said where the server is, or nobody will.
    pub fn conn_placed(&mut self, conn: &mut Conn) -> Result<()> {
        conn.questions = conn.questions.saturating_sub(1);
        self.find_addresses(conn);
        self.next_try(conn)
    }

    pub fn conn_named(&mut self, token: Token, (code, addresses, _): &Known) {
        self.on(token, |core, conn| {
            conn.questions = conn.questions.saturating_sub(1);
            conn.unknown |= *code == dns::FAILED;
            conn.add_addresses(addresses);
            if matches!(conn.phase, Phase::Naming | Phase::Connecting(_)) { core.next_try(conn) } else { Ok(()) }
        });
    }

    /// Tries the next address of the server if it is its turn.
    fn next_try(&mut self, conn: &mut Conn) -> Result<()> {
        if conn.needs_key {
            return Ok(());
        }
        if matches!(conn.phase, Phase::Naming) && !conn.addresses.is_empty() {
            conn.phase = Phase::Connecting(Vec::new());
        }
        let mut problem = None;
        while let Phase::Connecting(tries) = &mut conn.phase {
            if !tries.is_empty() && self.now < conn.then {
                break;
            }
            let Some(ip) = conn.addresses.pop_front() else { break };
            let address = SocketAddr::new(ip, conn.server.place().1);
            let is_only = tries.is_empty() && conn.addresses.is_empty() && conn.questions == 0;
            match self.try_address(&conn.server, address, conn.token, is_only) {
                Ok(way) => {
                    tries.push(Try { address, began: self.now, way });
                    let stagger = if conn.server.delay_explicit {
                        conn.server.delay
                    } else if conn.server.time.get() > 0 {
                        (conn.server.time.get() * 3 / 2).clamp(100, 600)
                    } else {
                        conn.server.delay
                    };
                    conn.then = self.now + stagger;
                }
                Err(error) => problem = Some(error.context(connecting(&conn.server, address))),
            }
        }
        let is_trying = matches!(&conn.phase, Phase::Connecting(tries) if !tries.is_empty());
        if !is_trying && conn.questions == 0 {
            let has_failed = if conn.unknown { "no DNS server knows the server" } else { "the server has no address" };
            return Err(problem.unwrap_or_else(|| anyhow!(has_failed)));
        }
        if let Phase::Connecting(tries) = &conn.phase
            && let (Some(last), Some(&pause)) = (tries.last(), AGAIN.get(conn.repeats))
            && conn.addresses.is_empty()
            && conn.questions == 0
            && conn.server.via == Via::Net
            && conn.server.kcp.is_none()
        {
            conn.then = last.began + pause.max(3 * conn.server.time.get());
            conn.addresses.push_back(tries[conn.repeats % tries.len()].address.ip());
            conn.repeats += 1;
        }
        let mut next = if is_trying && !conn.addresses.is_empty() { conn.then } else { 0 };
        if let Phase::Connecting(tries) = &mut conn.phase {
            for one in tries {
                if let Way::Quic(quic) = &mut one.way
                    && let Some(at) = quic.deadline()
                {
                    let at = self.time_of(at);
                    next = if next == 0 { at } else { next.min(at) };
                }
            }
        }
        if next != 0 {
            conn.timer.wake = next;
            self.arm(&mut conn.timer, CONN, conn.token);
        }
        Ok(())
    }

    fn try_address(&mut self, server: &Server, address: SocketAddr, token: Token, is_only: bool) -> Result<Way> {
        let data = token.pack(CONN);
        if let Some(carrier) = server.transport.http().and_then(|http| http.carrier.as_ref()) {
            let config = server.tls.as_ref().context("there is no HTTP/3 without TLS")?;
            let line = self.open_line(server, address, true)?;
            let cached = line.own_ip().and_then(|own| {
                let boot = sys::time();
                let mut cache = server.quic_cache.borrow_mut();
                cache.retain(|&(_, _, _, at)| boot.saturating_sub(at) < QUIC_CACHE_TTL);
                cache.iter().find(|&&(k, ..)| k == (own, address.ip())).map(|&(_, rtt, mtu, _)| (rtt, mtu))
            });
            let mut quic = Quic::open(line, config, carrier, cached, Instant::now())?;
            quic.watch(&self.epoll, data, false)?;
            return Ok(Way::Quic(Box::new(quic)));
        }
        if let Some(plan) = &server.kcp {
            let socket = self.open_kcp(server, plan, address, token)?;
            self.epoll.add(&socket, sys::IN | sys::OUT, data)?;
            return Ok(Way::Tcp(socket, true));
        }
        if server.via != Via::Net {
            return self.go_through(server, address, token);
        }
        let (socket, is_there) = core::connect_fast(address, &server.options, is_only)?;
        self.epoll.add(&socket, sys::IN | sys::OUT, data)?;
        Ok(Way::Tcp(socket, is_there))
    }

    /// The server that carries the connections of another one.
    fn next_way(&self, server: &Server) -> Result<Option<Rc<Server>>> {
        match &server.via {
            Via::Net => Ok(None),
            Via::Chosen => self.chosen.clone().map(Some).context("there is no server"),
            Via::Tag(tag) => {
                let found = self.servers.iter().find(|server| server.tag == *tag);
                Ok(Some(found.with_context(|| format!("there is no server {tag} (dialerProxy)"))?.clone()))
            }
        }
    }

    /// The server that carries what goes to another one, and where that goes.
    fn way_through(&self, server: &Server, address: SocketAddr) -> Result<(Rc<Server>, Target)> {
        let next = self.next_way(server)?.context("there is no other server")?;
        let mut end = next.clone();
        for step in 0.. {
            let Some(next) = self.next_way(&end)? else { break };
            ensure!(step < LONGEST_CHAIN, "there are too many servers one behind the other");
            end = next;
        }
        let target = match server.place() {
            (Host::Name(name), port) if server.is_far => Target::named(&name, port),
            _ => Target::at(address.ip(), address.port()),
        };
        if log::shows_access() && server.via == Via::Chosen {
            log::write(None, format_args!("from DNS accepted tcp:{target} [{} -> {}]", server.tag, next.tag));
        } else {
            note!(Debug, "{} goes through {} to {target}", server.tag, next.tag);
        }
        Ok((next, target))
    }

    /// Opens a way for datagrams to a server.
    pub fn open_line(&mut self, server: &Server, address: SocketAddr, is_quic: bool) -> Result<Line> {
        let (plan, seed) = (server.veils.as_ref(), self.dice());
        if server.via == Via::Net {
            let mut line = Line::open(address, &server.options, plan, is_quic, seed, Instant::now())?;
            line.set_rtt_hint(server.time.get());
            return Ok(line);
        }
        let (next, target) = self.way_through(server, address)?;
        Ok(Line::inside(address, self.carry_datagrams(next, target)?, plan, seed))
    }

    /// Has another server carry a connection. It has one end of a pair of sockets, and a flow the other one, for
    /// which that looks like an app.
    fn go_through(&mut self, server: &Server, address: SocketAddr, owner: Token) -> Result<Way> {
        let (next, target) = self.way_through(server, address)?;
        let (own, other) = Socket::pair(Domain::UNIX, Type::STREAM.nonblocking().cloexec(), None)?;
        let token = self.flows.reserve();
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let result = self
            .epoll
            .add(&other, sys::IN, token.pack(FLOW))
            .and_then(|()| self.epoll.add(&own, sys::IN | sys::OUT, owner.pack(CONN)));
        let mut flow = Flow::new(token, Near::App(Side::Socket(other.into())), 0, nobody, target, self.now);
        (flow.owner, flow.server) = (owner, Some(next));
        let result = result.map_err(Into::into).and_then(|()| self.send_to_server(&mut flow, TCP));
        if let Err(error) = result {
            self.flows.release(token);
            return Err(error);
        }
        self.flows.put(token, Box::new(flow));
        self.keep_clean();
        Ok(Way::Tcp(own, true))
    }

    /// Goes on with the handshake of QUIC. Returns whether it is done.
    fn meet(&mut self, quic: &mut Quic, token: Token) -> Result<bool> {
        let now = Instant::now();
        if self.hear_quic(quic, now)?.is_more {
            self.again.push((CONN, token));
        }
        quic.tick(now);
        while let Some(event) = quic.next() {
            match event {
                Event::Connected => return Ok(true),
                Event::ConnectionLost { reason } => return Err(quic.explain(reason)),
                _ => {}
            }
        }
        if quic.flush(now, &mut self.front)? {
            self.again.push((CONN, token));
        }
        quic.watch(&self.epoll, token.pack(CONN), false)?;
        Ok(false)
    }

    /// Looks whether the server has answered at one of its addresses.
    fn race(&mut self, conn: &mut Conn) -> Result<()> {
        let Phase::Connecting(tries) = &mut conn.phase else { return Ok(()) };
        let mut problem = None;
        let mut at = 0;
        while at < tries.len() {
            let Try { address, way, .. } = &mut tries[at];
            let address = *address;
            let is_there = match way {
                Way::Tcp(socket, is_there) => match socket.take_error()? {
                    Some(error) => Err(error.into()),
                    None => Ok(*is_there || socket.peer_addr().is_ok()),
                },
                Way::Quic(quic) => self.meet(quic, conn.token),
            };
            match is_there {
                Ok(false) => at += 1,
                Ok(true) => {
                    if conn.server.via == Via::Net {
                        let time = self.now - conn.since;
                        note!(Debug, "connected to {address} for {} after {time} ms", conn.server.tag);
                    }
                    let won = tries.swap_remove(at);
                    let boot = sys::time();
                    conn.server.best_ip.set(Some((address.ip(), boot)));
                    if let Some(down) = &conn.server.down
                        && matches!(
                            (&conn.server.host, &down.host),
                            (Host::Name(a), Host::Name(b)) if a == b
                        )
                    {
                        down.best_ip.set(Some((address.ip(), boot)));
                    }
                    conn.server.bad_ips.borrow_mut().retain(|&(ip, _)| ip != address.ip());
                    if !matches!(won.way, Way::Tcp(_, true)) {
                        let sample = self.now.saturating_sub(won.began).max(1);
                        let prev = conn.server.time.get();
                        conn.server.time.set(if prev == 0 { sample } else { (prev * 3 + sample) / 4 });
                    }
                    conn.address = Some(address.ip());
                    // That was enough.
                    conn.addresses.retain(|ip| *ip != address.ip());
                    conn.repeats = 0;
                    (conn.readable, conn.writable) = (true, true);
                    (conn.then, conn.timer.wake) = (0, 0);
                    match won.way {
                        Way::Tcp(socket, _) => {
                            sys::limit_unsent(&socket, UNSENT);
                            conn.socket = Some(socket);
                            return self.connected(conn);
                        }
                        Way::Quic(quic) => {
                            let server = conn.server.clone();
                            let carrier = server.transport.http().and_then(|http| http.carrier.as_ref());
                            conn.streams.most = quic.streams().clamp(1, carrier.map_or(STREAMS, Carrier::most));
                            server.most.set(conn.streams.most);
                            conn.h3().begin(quic)?;
                            return match carrier.and_then(|carrier| carrier.login.as_ref()) {
                                Some(login) => self.log_in(conn, login),
                                None => self.secured(conn),
                            };
                        }
                    }
                }
                Err(error) => {
                    // The words of the server speak for themselves.
                    let is_ours = error.is::<std::io::Error>();
                    problem = Some(if is_ours { error.context(connecting(&conn.server, address)) } else { error });
                    let failed_try = tries.remove(at);
                    if let Way::Quic(quic) = failed_try.way
                        && quic.has_mixed_up()
                    {
                        quic.line.fake_too_far();
                    }
                    let boot = sys::time();
                    {
                        let mut bad = conn.server.bad_ips.borrow_mut();
                        bad.retain(|&(ip, at)| ip != address.ip() && boot.saturating_sub(at) < BAD_IP_TTL);
                        if bad.len() >= BAD_IP_CAP {
                            bad.remove(0);
                        }
                        bad.push((address.ip(), boot));
                    }
                    if conn.server.best_ip.get().is_some_and(|(ip, _)| ip == address.ip()) {
                        conn.server.best_ip.set(None);
                    }
                    // Who says no does not have to be asked again.
                    conn.addresses.retain(|ip| *ip != address.ip());
                    if conn.repeats == 0 {
                        conn.then = self.now;
                    }
                }
            }
        }
        let is_over = tries.is_empty();
        match (self.next_try(conn), problem) {
            (Err(_), Some(problem)) if is_over => Err(problem),
            (result, _) => result,
        }
    }

    /// The server has taken the connection.
    fn connected(&mut self, conn: &mut Conn) -> Result<()> {
        let server = conn.server.clone();
        if server.masks.is_empty() {
            return self.show_name(conn);
        }
        // Through another server it has no address of its own.
        let own = conn.socket()?.local_addr()?.as_socket();
        let own = own.unwrap_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
        let peer = SocketAddr::new(conn.address.context("the server has no address")?, server.place().1);
        conn.masks = Some(Box::new(Masks::new(&server.masks, own, peer, self.dice())));
        conn.phase = Phase::Disguise;
        self.disguise(conn)
    }

    /// Goes on with what the masks say before everything else.
    fn disguise(&mut self, conn: &mut Conn) -> Result<()> {
        let Some(masks) = &mut conn.masks else { return Ok(()) };
        let is_done = masks.begin(&mut conn.out)?;
        conn.flush();
        if is_done { self.show_name(conn) } else { Ok(()) }
    }

    /// The search for the key that hides the name of the server is over.
    pub fn unlock(&mut self, conn: &mut Conn, is_there: bool) -> Result<()> {
        let is_waiting = mem::take(&mut conn.needs_key);
        if !is_waiting && !matches!(conn.phase, Phase::Seeking) {
            return Ok(());
        }
        ensure!(is_there, "nobody knows the key that hides the name of the server (echConfigList)");
        if is_waiting { self.next_try(conn) } else { self.show_name(conn) }
    }

    /// Begins with TLS, if there is any.
    fn show_name(&mut self, conn: &mut Conn) -> Result<()> {
        let server = conn.server.clone();
        let Some(config) = &server.tls else { return self.secured(conn) };
        if !self.find_key(&server, conn.token) {
            conn.phase = Phase::Seeking;
            return Ok(());
        }
        conn.small |= self.now < server.small.get();
        let mut hello = Vec::new();
        let exchange = Exchange::new(config, conn.small, &mut hello)?;
        conn.phase = Phase::Handshake(Box::new(exchange));
        conn.fooled = 0;
        // Whoever carries our connection to the server gets to see all of it anyway.
        if server.fake.is_some() && server.via == Via::Net {
            conn.bait = Some(Box::new(Bait::new(hello, conn.socket()?)?));
            return self.fool(conn);
        }
        conn.push(&hello);
        self.expect(conn);
        Ok(())
    }

    /// Goes on with the name that others are to read. Our own first words come after it.
    fn fool(&mut self, conn: &mut Conn) -> Result<()> {
        let server = conn.server.clone();
        let (Some(bait), Some(plan), Some(socket)) = (&mut conn.bait, &server.fake, &conn.socket) else {
            return Ok(());
        };
        let next = bait.go_on(plan, socket, &server.options, &mut server.distances.borrow_mut(), self.now)?;
        match next {
            Next::Wait(at) => {
                (conn.then, conn.timer.wake) = (at, at);
                self.arm(&mut conn.timer, CONN, conn.token);
            }
            Next::Go(hello) => {
                conn.fooled = bait.hops.unwrap_or(0);
                let (time, way) = (self.now - conn.since, plan.way.name());
                let hops = bait.hops.map(|hops| format!(" {hops}")).unwrap_or_default();
                note!(Debug, "{} was shown as {} after {time} ms, by {way}{hops}", server.tag, plan.name);
                conn.bait = None;
                conn.push(&hello);
                self.expect(conn);
            }
        }
        Ok(())
    }

    /// The server has said something for the first time, or nothing. If our fake name has reached it, that makes no
    /// sense to anyone, and the next one must not go so far. Returns whether there is another connection for that.
    fn is_too_far(&mut self, conn: &mut Conn) -> Result<bool> {
        let server = conn.server.clone();
        let Some(socket) = &conn.socket else { return Ok(false) };
        // A server that is near answers before our own words are on their way, and then it can only mean the fake name.
        let hops = conn.bait.as_ref().map_or(conn.fooled, |bait| bait.hops.unwrap_or(0));
        // Kernels before 4.6 do not tell enough about a connection, so nobody may ask who has no fake name.
        if hops == 0 || conn.heard != 0 || conn.bait.is_none() && About::of(socket)?.again > 0 {
            return Ok(false);
        }
        let Some(ends) = ends_of(socket) else { return Ok(false) };
        note!(Debug, "{} has got the fake name, so there is another connection", server.tag);
        server.distances.borrow_mut().is_too_far(ends, hops, sys::time());
        conn.too_far += 1;
        ensure!(conn.too_far < TOO_FAR, "every fake name reaches the server");
        self.start_over(conn)?;
        Ok(true)
    }

    /// Takes another connection to the same address.
    fn start_over(&mut self, conn: &mut Conn) -> Result<()> {
        (conn.socket, conn.masks, conn.out, conn.bait) = (None, None, Vec::new(), None);
        conn.addresses.extend(conn.address);
        conn.phase = Phase::Connecting(Vec::new());
        self.next_try(conn)
    }

    /// If the server says nothing to our first words, there will be others.
    fn expect(&mut self, conn: &mut Conn) {
        (conn.then, conn.timer.wake) = (0, 0);
        let is_reality = conn.server.tls.as_ref().is_some_and(|config| config.is_reality());
        if !conn.small && !is_reality {
            // What gets lost on a slow network takes a while to come again.
            let trip =
                conn.socket.as_ref().and_then(|socket| About::of(socket).ok()).map_or(0, |about| about.trip / 1000);
            let patience = (8 * u64::from(trip)).clamp(STUCK, 2 * STUCK);
            conn.then = self.now + patience + conn.masks.as_ref().map_or(0, |masks| masks.time());
            conn.timer.wake = conn.then;
            self.arm(&mut conn.timer, CONN, conn.token);
        }
    }

    /// Goes on with the handshake of TLS.
    fn shake(&mut self, conn: &mut Conn) -> Result<()> {
        let Phase::Handshake(exchange) = &mut conn.phase else { return Ok(()) };
        let mut out = Vec::new();
        if !exchange.step(&mut out)? {
            if !out.is_empty() {
                conn.push(&out);
            }
            return Ok(());
        }
        let Phase::Handshake(exchange) = mem::replace(&mut conn.phase, Phase::Ready) else { return Ok(()) };
        let done = match exchange.finish() {
            Ok(done) => done,
            Err(err) if !conn.retried_ech && err.to_string().contains("The next connection takes that one") => {
                conn.retried_ech = true;
                return self.start_over(conn);
            }
            Err(err) => return Err(err),
        };
        self.agree(conn, done.protocol.as_deref())?;
        ensure!(conn.vision.is_none() || !done.keys.is_old(), "Vision needs TLS 1.3, which the server does not know");
        note!(Debug, "TLS with {} is ready after {} ms", conn.server.tag, self.now - conn.since);
        conn.keys = Some(Box::new(done.keys));
        conn.ahead = out;
        self.secured(conn)?;
        conn.push(&[]);
        let mut rest = done.rest;
        let filled = rest.len();
        if filled > 0 { self.open(conn, &mut rest, filled) } else { Ok(()) }
    }

    /// The server has chosen a version of HTTP.
    fn agree(&mut self, conn: &mut Conn, protocol: Option<&str>) -> Result<()> {
        let server = conn.server.clone();
        let Some(http) = server.transport.http().filter(|http| http.carrier.is_none()) else { return Ok(()) };
        let is_grpc = http.mode == Mode::Grpc;
        let is_old = match protocol {
            // Those with REALITY take it for granted.
            _ if server.tls.as_ref().is_some_and(|config| config.is_reality()) => false,
            Some("h2") => false,
            Some("http/1.1") if !is_grpc => true,
            Some(other) => bail!("the server speaks only {other}"),
            // Some servers do not say what they speak.
            None => !is_grpc,
        };
        server.old_web.set(is_old);
        if is_old == matches!(conn.kind, Kind::H1(_)) {
            return Ok(());
        }
        let limits = conn.streams.limits;
        if !is_old {
            (conn.kind, conn.streams) = (Kind::H2(Box::new(H2::new())), Streams::of(&server, 2, limits));
            return Ok(());
        }
        (conn.kind, conn.streams) = (Kind::H1(Box::default()), Streams::new(1, limits));
        // Now each of those that wait here needs one or two connections for itself.
        self.send_away(conn);
        Ok(())
    }

    /// From now on nobody else can read what we send.
    pub fn secured(&mut self, conn: &mut Conn) -> Result<()> {
        (conn.phase, conn.then, conn.timer.wake) = (Phase::Ready, 0, 0);
        conn.heard = self.now + self.asleep;
        if let Kind::H3(h3) = &conn.kind
            && let Some(quic) = &h3.quic
        {
            save_quic_cache(&conn.server, quic);
        }
        if conn.is_shared() {
            conn.phase = Phase::Open;
            let own = conn.own_ip();
            match &mut conn.kind {
                Kind::H1(_) => self.offer(conn),
                Kind::H2(h2) => {
                    let family = conn.server.tls.as_ref().map_or("chrome", |tls| tls.look.family);
                    h2.stream_window = h2::stream_window_for(family);
                    h2.conn_window = h2::conn_window_for(family);
                    h2::preface_for(&mut conn.control, family);
                    self.take_over(conn);
                    if !conn.streams.list.is_empty() {
                        conn.then = self.now + self.nat.interval(own, false);
                        conn.timer.wake = conn.then;
                        self.arm(&mut conn.timer, CONN, conn.token);
                    }
                }
                _ => self.take_over(conn),
            }
            self.resume(conn);
            return self.flush_control(conn);
        }
        if conn.flow == Token::default() {
            self.swap(conn);
        }
        if conn.flow != Token::default() { self.begin(conn) } else { Ok(()) }
    }

    /// A connection without streams has got its flow.
    fn begin(&mut self, conn: &mut Conn) -> Result<()> {
        conn.phase = Phase::Open;
        let server = conn.server.clone();
        if let Transport::WebSocket(upgrade) | Transport::Upgrade(upgrade) = &server.transport {
            let is_web = matches!(conn.kind, Kind::Ws(_));
            let key = base64(&handshake::random::<16>()?, false);
            if is_web {
                let mut accept_in = String::with_capacity(key.len() + 36);
                accept_in.push_str(&key);
                accept_in.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, accept_in.as_bytes());
                conn.ws_accept = Some(base64(digest.as_ref(), false));
            }
            write!(conn.control, "{}{key}\r\n", upgrade.request)?;
            if is_web && upgrade.early > 0 {
                let (mut early, flow) = (Vec::new(), conn.flow);
                self.serve(conn, flow, |core, _, flow| {
                    let room = match &flow.crypt {
                        Some(crypt) if crypt.is_ready() => crypt.fit(upgrade.early, 0),
                        Some(_) => 0,
                        None => upgrade.early,
                    };
                    if flow.head.len() < room {
                        let start = flow.head.len();
                        early = mem::take(&mut flow.head);
                        early.resize(room, 0);
                        let count = if flow.readable {
                            unsafe { flow.fetch(&[sys::room(&mut early[start..])]) }?
                        } else {
                            None
                        };
                        early.truncate(start + count.unwrap_or(0));
                        flow.uploaded = count == Some(0);
                        core.has_sent(flow, &early[start..], early.len() - start);
                        if let Some(crypt) = &mut flow.crypt {
                            early = crypt.write(early[..start].to_vec(), &early[start..], || core.dice());
                        }
                    }
                    Ok(())
                });
                if !early.is_empty() {
                    write!(conn.control, "Sec-WebSocket-Protocol: {}\r\n", base64(&early, true))?;
                }
            }
            conn.control.extend_from_slice(b"\r\n");
            conn.answer = Some(Vec::new());
            // Without a WebSocket the data simply follows.
            conn.awaits = is_web || upgrade.early == 0;
            if upgrade.beat > 0 && is_web {
                conn.then = self.now + upgrade.beat;
                conn.timer.wake = conn.then;
                self.arm(&mut conn.timer, CONN, conn.token);
            }
        } else if let Transport::Mimic(mimic) = &server.transport {
            conn.control.extend_from_slice(mimic.make(&mut Dice::new(self.dice())).as_bytes());
            conn.answer = Some(Vec::new());
        }
        self.resume(conn);
        self.flush_control(conn)
    }

    /// Goes on with a connection for which something has changed.
    pub fn advance(&mut self, conn: &mut Conn) -> Result<()> {
        if conn.broken.is_some() {
            return Ok(());
        }
        if matches!(conn.phase, Phase::Connecting(_)) {
            self.race(conn)?;
        }
        if matches!(conn.phase, Phase::Naming | Phase::Connecting(_)) {
            return Ok(());
        }
        if mem::take(&mut conn.failed) {
            match &mut conn.kind {
                Kind::H3(h3) => h3.quic()?.check()?,
                // Reading tells what has happened, but first what the server has said before.
                _ => (conn.readable, conn.hangup) = (true, true),
            }
        }
        if conn.then != 0 && self.now >= conn.then {
            conn.then = 0;
            self.is_time(conn)?;
        }
        if let Kind::H3(_) = &conn.kind {
            return self.advance_quic(conn);
        }
        if matches!(conn.phase, Phase::Ready) && conn.flow != Token::default() {
            self.begin(conn)?;
        }
        if conn.writable {
            conn.flush();
            if conn.out.is_empty() {
                self.resume(conn);
            }
        }
        while conn.readable && conn.broken.is_none() && matches!(conn.phase, Phase::Disguise) {
            let (Some(masks), Some(socket)) = (&mut conn.masks, &conn.socket) else { break };
            conn.readable = masks.listen(socket)?;
            ensure!(!masks.has_ended(), "the server has closed the connection instead of an answer to finalmask");
            self.disguise(conn)?;
        }
        while conn.readable && conn.broken.is_none() && matches!(conn.phase, Phase::Handshake(_)) {
            let Some(count) = (unsafe { conn.read(&[sys::room(&mut self.inbox)]) })? else {
                conn.readable = false;
                break;
            };
            if self.is_too_far(conn)? {
                break;
            }
            ensure!(count > 0, "the server has closed the connection during the handshake");
            conn.heard = self.now + self.asleep;
            let Phase::Handshake(exchange) = &mut conn.phase else { break };
            exchange.incoming.extend_from_slice(&self.inbox[..count]);
            if let Err(error) = self.shake(conn) {
                // Perhaps the server speaks to the one with the fake name.
                if conn.fooled > 0
                    && let Some(ends) = conn.socket.as_ref().and_then(ends_of)
                {
                    conn.server.distances.borrow_mut().doubt(ends, sys::time());
                }
                return Err(error);
            }
        }
        if conn.readable && !conn.stopped && conn.broken.is_none() && matches!(conn.phase, Phase::Ready | Phase::Open) {
            let mut inbox = mem::take(&mut self.inbox);
            let result = self.receive(conn, &mut inbox);
            self.inbox = inbox;
            result?;
        }
        // In this phase nobody reads.
        match conn.fate.take_if(|_| !conn.readable || matches!(conn.phase, Phase::Seeking)) {
            Some(fate) => Err(fate),
            None => Ok(()),
        }
    }

    /// The moment has come for which a connection has waited.
    fn is_time(&mut self, conn: &mut Conn) -> Result<()> {
        match conn.phase {
            Phase::Handshake(_) if conn.bait.is_some() => self.fool(conn),
            Phase::Handshake(_) if conn.fooled > 0 && conn.heard == 0 => {
                if let Some(ends) = conn.socket.as_ref().and_then(ends_of) {
                    conn.server.distances.borrow_mut().nudge_up(ends, conn.fooled, sys::time());
                }
                bail!("the server says nothing after a fake name")
            }
            Phase::Handshake(_) if conn.heard == 0 && !conn.addresses.is_empty() => {
                if let Some(ip) = conn.address.take() {
                    let boot = sys::time();
                    let mut bad = conn.server.bad_ips.borrow_mut();
                    bad.retain(|&(other, at)| other != ip && boot.saturating_sub(at) < BAD_IP_TTL);
                    if bad.len() >= BAD_IP_CAP {
                        bad.remove(0);
                    }
                    bad.push((ip, boot));
                }
                note!(Info, "{} handshake stalled, rotating to next address", conn.server.tag);
                self.start_over(conn)
            }
            Phase::Handshake(_) if conn.heard == 0 && !conn.small => {
                note!(
                    Info,
                    "{} says nothing. Perhaps our first words are too long for someone, so there are shorter ones",
                    conn.server.tag
                );
                conn.small = true;
                conn.server.small.set(self.now + SMALL);
                self.start_over(conn)
            }
            Phase::Open if conn.held => {
                let server = conn.server.clone();
                let others = server.pool.borrow().clone();
                if matches!(conn.kind, Kind::H3(_)) {
                    self.compare(conn, &others)?;
                }
                if others.iter().all(|token| self.conns.get(*token).is_none_or(|other| other.held)) {
                    if let Ok(token) = self.start(&server, Token::default()) {
                        server.pool.borrow_mut().push(token);
                    }
                    return Ok(());
                }
                // There is another one by now. Whoever has not begun here goes there.
                for list in &mut conn.waiting {
                    list.retain(|token| {
                        let Some(flow) = self.flows.get(*token) else { return false };
                        if !flow.started {
                            (flow.conn, flow.lane, flow.waiting) = (Token::default(), Token::default(), false);
                            self.again.push((FLOW, *token));
                        }
                        flow.started
                    });
                }
                Ok(())
            }
            Phase::Open => {
                let server = conn.server.clone();
                if let Transport::WebSocket(upgrade) = &server.transport {
                    if conn.is_open() {
                        let key = (self.dice() as u32).to_ne_bytes();
                        ws::head(&mut conn.control, ws::PING, 0, key);
                    }
                    conn.then = self.now + upgrade.beat;
                    conn.timer.wake = conn.then;
                    self.arm(&mut conn.timer, CONN, conn.token);
                } else if matches!(conn.kind, Kind::H2(_)) {
                    let silent = (self.now + self.asleep).saturating_sub(conn.heard);
                    let beat = self.nat.interval(conn.own_ip(), false);
                    if conn.is_open() && !conn.streams.list.is_empty() {
                        if !conn.checking && silent >= beat {
                            conn.checking = true;
                            conn.asked = self.now;
                            conn.timer.deadline = self.now + SIGN_OF_LIFE;
                            h2::put(&mut conn.control, h2::PING, 0, 0, &[0; 8]);
                            let _ = self.flush_control(conn);
                        }
                        conn.then = self.now + beat;
                        conn.timer.wake = conn.then;
                        self.arm(&mut conn.timer, CONN, conn.token);
                    } else {
                        conn.timer.wake = 0;
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    // How they end

    /// The time of a connection is over.
    pub fn too_late(&mut self, conn: &mut Conn) -> Result<()> {
        let is_there = conn.socket.as_ref().and_then(sys::last_sign).is_some_and(|time| time < SIGN_OF_LIFE / 2);
        if conn.checking && is_there && self.now < conn.asked + SLOWEST_SIGN {
            conn.timer.deadline = self.now + SIGN_OF_LIFE;
            self.arm(&mut conn.timer, CONN, conn.token);
            return Ok(());
        }
        Err(conn.why_so_slow())
    }

    /// The connection is gone. Its flows go elsewhere if nothing is lost with it.
    fn lose(&mut self, mut conn: Conn, why: &anyhow::Error) {
        let time = (self.now - conn.since) as f32 / 1000.0;
        if conn.has_begun() {
            note!(Debug, "a connection to {} ends after {time:.1} s: {why:#}", conn.server.tag);
        } else {
            note!(Warning, "no connection to {} after {time:.1} s: {why:#}", conn.server.tag);
            // Then it makes no sense to open more of them in advance.
            conn.server.last.set(0);
        }
        if !conn.is_shared() && conn.flow == Token::default() && matches!(conn.phase, Phase::Ready) {
            conn.server.pre_expired.set(conn.server.pre_expired.get().saturating_add(1));
        }
        if conn.has_begun() {
            if let Kind::H3(h3) = &conn.kind
                && let Some(quic) = &h3.quic
            {
                save_quic_cache(&conn.server, quic);
            }
            if !conn.ended && conn.heard > 0 {
                let is_udp = matches!(conn.kind, Kind::H3(_));
                if conn.checking || (is_udp && !conn.streams.list.is_empty()) {
                    let silence = (self.now + self.asleep).saturating_sub(conn.heard);
                    self.nat.record_drop(conn.own_ip(), is_udp, silence);
                }
            }
        }
        if !conn.has_begun() {
            self.doubt(&conn.server, conn.since, true);
        } else if conn.checking {
            self.doubt(&conn.server, conn.heard.saturating_sub(self.asleep), false);
        }
        if !matches!(conn.phase, Phase::Ready | Phase::Open) {
            if conn.small {
                conn.server.small.set(0);
            }
            if let (Phase::Handshake(_), Some(config)) = (&conn.phase, &conn.server.tls) {
                config.forget();
            }
        }
        conn.say_goodbye();
        self.conns.release(conn.token);
        conn.server.pool.borrow_mut().retain(|token| *token != conn.token);
        let refused = |error: &io::Error| error.kind() == io::ErrorKind::ConnectionRefused;
        let is_refused = why.downcast_ref().is_some_and(refused);
        if (conn.users() > 0 || is_refused) && conn.has_begun() && matches!(conn.kind, Kind::H3(_)) {
            // Nobody else may have noticed yet that the server is not there, or does not know us any more.
            let asked = if is_refused { u64::MAX } else { conn.asked + self.asleep };
            let port = conn.server.place().1;
            for token in self.conns.tokens() {
                self.on(token, |core, other| {
                    let is_same = (other.address, other.server.place().1) == (conn.address, port);
                    if is_same && matches!(other.kind, Kind::H3(_)) && other.heard <= asked {
                        core.ask_for_sign(other, true, 0);
                    }
                    Ok(())
                });
            }
        }
        // What was sent there is lost, except for what we can say again.
        let mut web = if let Kind::H1(web) = &mut conn.kind { mem::take(web) } else { Box::default() };
        conn.ended &= !web.was_too_late();
        let waiting = mem::take(&mut conn.waiting);
        let streams =
            if conn.is_shared() { mem::take(&mut conn.streams.list) } else { vec![(0, conn.flow, Role::Both)] };
        let mut seen = Vec::new();
        for (stream, token, role) in streams {
            // A flow may have several streams, but ends or moves only once.
            if seen.contains(&token) {
                continue;
            }
            seen.push(token);
            let Some(mut flow) = self.flows.take(token) else { continue };
            if conn.ended && matches!(flow.answer, Answer::Left(0)) && matches!(conn.kind, Kind::Raw | Kind::Ws(_)) {
                // A server has no other way to say that this is the end.
                (flow.conn, flow.lane) = (Token::default(), Token::default());
                match self.all_received(&mut flow) {
                    Ok(()) => self.flows.put(token, flow),
                    Err(error) => self.end(None, *flow, &error),
                }
                continue;
            }
            if !conn.is_final {
                match self.save(&mut flow, &mut web, (conn.token, stream), role) {
                    Ok(true) => {
                        self.flows.put(token, flow);
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        self.end(None, *flow, &error);
                        continue;
                    }
                }
            }
            self.go_elsewhere(flow, &conn, false, why);
        }
        for token in waiting.into_iter().flatten() {
            let Some(mut flow) = self.flows.take(token) else { continue };
            let is_for_answer = flow.conn == conn.token && flow.stream == 0;
            if flow.lane != conn.token && !is_for_answer {
                // It is somewhere else already.
                self.flows.put(token, flow);
            } else if flow.started && !is_for_answer && !conn.is_final && flow.moves < MOVES {
                // Only the next part of its upload would have gone here.
                (flow.lane, flow.waiting) = (Token::default(), false);
                if conn.has_begun() {
                    self.again.push((FLOW, token));
                } else {
                    flow.moves += 1;
                    flow.next = self.now + PAUSE * u64::from(flow.moves);
                    flow.timer.wake = flow.next;
                    self.arm(&mut flow.timer, FLOW, token);
                }
                self.flows.put(token, flow);
            } else {
                self.go_elsewhere(flow, &conn, false, why);
            }
        }
    }

    /// The connection of a flow is gone, or the server `is_deaf` to it. If nobody can have noticed anything of it, it
    /// starts again.
    pub fn go_elsewhere(&mut self, mut flow: Box<Flow>, conn: &Conn, is_deaf: bool, why: &anyhow::Error) {
        let token = flow.token;
        if flow.may_move(conn, is_deaf)
            && let Some(sent) = flow.sent.take()
        {
            self.withdraw(&flow, conn.token, true);
            if is_deaf {
                (flow.uploaded, flow.timer.deadline) = (false, 0);
            }
            let result = self.start_again(&mut flow, sent.words).and_then(|()| {
                if conn.has_begun() {
                    flow.moves += 1;
                    self.find_lane(&mut flow)
                } else {
                    // The next try would end in the same way right now.
                    ensure!(self.pause(&mut flow), "it does not work");
                    Ok(())
                }
            });
            if result.is_ok() {
                self.flows.put(token, flow);
                return self.again.push((FLOW, token));
            }
        }
        self.end(None, *flow, why);
    }

    /// Ends all connections to a server.
    pub fn leave(&mut self, server: &Rc<Server>) {
        self.stop_buses(server);
        for token in self.conns.tokens() {
            let is_one = |conn: &mut Conn| {
                Rc::ptr_eq(&conn.server, server)
                    || server.down.as_ref().is_some_and(|down| Rc::ptr_eq(&conn.server, down))
            };
            if self.conns.get(token).is_some_and(is_one) {
                self.on(token, |_, conn| {
                    conn.is_final = true;
                    bail!("another server has taken its place")
                });
            }
        }
    }
}

/// Writes bytes as letters: the usual ones, or those for addresses, which have nothing at the end.
pub fn base64(data: &[u8], is_plain: bool) -> String {
    const LETTERS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let last = if is_plain { ['-', '_'] } else { ['+', '/'] };
    let mut out = String::with_capacity(data.len() / 3 * 4 + 4);
    for part in data.chunks(3) {
        let bits = part.iter().fold(0u32, |bits, byte| bits << 8 | u32::from(*byte)) << (8 * (3 - part.len()));
        for at in 0..4 {
            let value = (bits >> (18 - 6 * at) & 63) as usize;
            match (at <= part.len(), LETTERS.get(value)) {
                (true, Some(letter)) => out.push(char::from(*letter)),
                (true, None) => out.push(last[value - 62]),
                (false, _) if is_plain => {}
                (false, _) => out.push('='),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use serde_json::json;

    use super::*;

    #[test]
    fn a_bad_moment_does_not_hold_the_beat_back_for_ever() {
        let own = Some(IpAddr::from([10, 0, 0, 2]));
        for (is_udp, drops) in
            [(true, vec![12_000]), (true, vec![20_000]), (false, vec![35_000, 35_000]), (false, vec![130_000])]
        {
            let (mut learner, mut steady) = (NatLearner::default(), NatLearner::default());
            drops.iter().for_each(|&silence| learner.record_drop(own, is_udp, silence));
            assert!(learner.interval(own, is_udp) < learner_default(is_udp) || drops == [20_000]);
            for _ in 0..1000 {
                learner.record_ok(own, is_udp);
                steady.record_ok(own, is_udp);
            }
            assert_eq!(learner.interval(own, is_udp), steady.interval(own, is_udp), "{drops:?}");
        }
    }

    fn learner_default(is_udp: bool) -> u64 {
        NatLearner::bounds(is_udp).0
    }

    #[test]
    fn a_short_nat_is_still_respected() {
        // The NAT forgets after 50 s: count how often a connection is lost in 2000 beats.
        let own = Some(IpAddr::from([10, 0, 0, 3]));
        let (mut learner, mut lost) = (NatLearner::default(), 0);
        for _ in 0..2000 {
            let beat = learner.interval(own, true);
            if beat > 50_000 {
                lost += 1;
                learner.record_drop(own, true, beat);
            } else {
                learner.record_ok(own, true);
            }
        }
        println!("lost {lost} of 2000, beat {}", learner.interval(own, true));
        assert!(lost < 20, "{lost}");
    }

    #[test]
    fn bytes_have_letters() {
        assert_eq!(base64(b"the sample nonce", false), "dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(base64(b"abc", false), "YWJj");
        assert_eq!(base64(&[251, 255, 191, 0], false), "+/+/AA==");
        assert_eq!(base64(&[251, 255, 191, 0], true), "-_-_AA");
    }

    #[test]
    fn who_waits_behind_a_pause_is_not_forgotten() {
        let settings = json!({ "packets": "1-1", "length": 2, "delay": 5 });
        let masks = json!({ "tcp": [{ "type": "fragment", "settings": settings }] });
        let server = Rc::new(crate::config::test_server(json!({ "network": "raw", "finalmask": masks })));
        let (own, mut peer) = UnixStream::pair().unwrap();
        own.set_nonblocking(true).unwrap();
        let place = "192.0.2.1:80".parse().unwrap();
        let streams = Streams::of(&server, 2, (9, 9, 9));
        let mut conn = Conn::new(Token::default(), server.clone(), Kind::Raw, streams, Token::default(), 1);
        conn.masks = Some(Box::new(Masks::new(&server.masks, place, place, 1)));
        conn.socket = Some(Socket::from(OwnedFd::from(own)));
        (conn.phase, conn.writable) = (Phase::Open, true);

        conn.push(b"one");
        assert!(!conn.takes_more());
        std::thread::sleep(Duration::from_millis(9));
        // The pause is over, but only `advance` tells the others about it.
        conn.push(b"");
        assert!(!conn.takes_more());
        conn.flush();
        std::thread::sleep(Duration::from_millis(9));
        conn.flush();
        assert!(conn.takes_more());
        let mut said = [0; 9];
        assert_eq!((peer.read(&mut said).unwrap(), &said[..3]), (3, &b"one"[..]));
    }

    #[test]
    fn streams_have_owners() {
        let (one, other) = (Token::fixed(1), Token::fixed(2));
        for step in [1, 2] {
            let mut streams = Streams::new(step, (9, 9, 9));
            let numbers = [(one, Role::Answer), (other, Role::Both), (one, Role::Upload)]
                .map(|(flow, role)| streams.open(flow, role));
            assert_eq!(numbers, [1, 1 + step, 1 + 2 * step]);
            assert_eq!(streams.find(1 + step), Some((other, Role::Both)));
            assert_eq!(streams.remove(1 + step), Some((other, Role::Both)));
            assert_eq!((streams.find(1 + step), streams.remove(1 + step), streams.find(0)), (None, None, None));
            assert_eq!(streams.find(1 + 2 * step), Some((one, Role::Upload)));
        }
    }

    #[test]
    fn nat_learner_adapts_udp_and_tcp_lifetimes() {
        let mut nat = NatLearner::default();
        let ip = Some(IpAddr::from([10, 1, 2, 3]));
        assert_eq!(nat.interval(ip, true), NAT_UDP_DEFAULT);
        assert_eq!(nat.interval(ip, false), H2_BEAT);

        // 3 good pings ramp UDP up by 5s.
        nat.record_ok(ip, true);
        nat.record_ok(ip, true);
        assert_eq!(nat.interval(ip, true), NAT_UDP_DEFAULT);
        nat.record_ok(ip, true);
        assert_eq!(nat.interval(ip, true), NAT_UDP_DEFAULT + NAT_UDP_STEP);

        // Drop at 40s sets ceiling=40s and cuts interval to 75% (30s).
        nat.record_drop(ip, true, 40_000);
        assert_eq!(nat.interval(ip, true), 30_000);

        // Ramping stays strictly below the 40s ceiling.
        for _ in 0..9 {
            nat.record_ok(ip, true);
        }
        assert!(nat.interval(ip, true) < 40_000);

        // Network change clears learned state back to defaults.
        nat.clear();
        assert_eq!(nat.interval(ip, true), NAT_UDP_DEFAULT);
    }

    #[test]
    fn nat_learner_ignores_single_short_drop_and_clears_stale_ceiling() {
        let mut nat = NatLearner::default();
        let ip = IpAddr::from([10, 9, 8, 7]);
        // Brief outage below TCP minimum is ignored.
        nat.record_drop(Some(ip), false, 12_000);
        assert_eq!(nat.interval(Some(ip), false), H2_BEAT);

        // Single drop below half current interval does not ratchet down; record_ok clears it.
        nat.record_drop(Some(ip), false, 60_000);
        assert_eq!(nat.interval(Some(ip), false), H2_BEAT);
        nat.record_ok(Some(ip), false);
        nat.record_drop(Some(ip), false, 60_000);
        assert_eq!(nat.interval(Some(ip), false), H2_BEAT);

        // Two consecutive short drops tighten to 75% of the minimum (60s).
        nat.record_drop(Some(ip), false, 80_000);
        assert_eq!(nat.interval(Some(ip), false), 45_000);

        // Restoring a stale ceiling <= interval ignores it and allows ramping back up.
        let now_s = unix_secs();
        nat.clear();
        nat.restore(vec![(ip, false, 30_000, Some(12_000), now_s)], now_s);
        for _ in 0..3 {
            nat.record_ok(Some(ip), false);
        }
        assert_eq!(nat.interval(Some(ip), false), 60_000);
    }

    #[test]
    fn nat_learner_snapshot_and_restore_clamps_and_filters_stale() {
        let now_s = 1_700_000_000;
        let mut nat = NatLearner::default();
        let ip = IpAddr::from([10, 2, 3, 4]);
        let old_ip = IpAddr::from([10, 2, 3, 5]);
        nat.restore(
            vec![(ip, true, 35_000, Some(45_000), now_s - 60), (old_ip, true, 25_000, None, now_s - 8 * 86_400)],
            now_s,
        );
        assert_eq!(nat.interval(Some(ip), true), 35_000);
        assert_eq!(nat.interval(Some(old_ip), true), NAT_UDP_DEFAULT);
        assert!(!nat.take_dirty());
        assert_eq!(nat.snapshot().len(), 1);
    }

    #[test]
    fn prewarm_target_throttles_unused_spares_and_recovers_on_burst() {
        assert_eq!(prewarm_target(2, 4, 2, false), 2);
        assert_eq!(prewarm_target(2, 4, 2, true), 2);
        assert_eq!(prewarm_target(0, 0, 0, true), 1);
        assert_eq!(prewarm_target(2, 3, 4, true), 1);
        assert_eq!(prewarm_target(2, 2, 6, false), 0);
        assert_eq!(prewarm_target(2, 2, 6, true), 0);
        assert_eq!(prewarm_target(2, 3, 6, false), 1);
    }

    #[test]
    fn pick_marks_busy_or_distant_connection_saturated() {
        assert!(!is_saturated(0, 0));
        assert!(!is_saturated(0, 1));
        assert!(is_saturated(0, 2));
        assert!(!is_saturated(1, 0));
        assert!(is_saturated(1, 1));
    }
}
