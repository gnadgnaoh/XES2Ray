//! Connections to servers: how they begin, who uses them, and how they end.

use std::collections::VecDeque;
use std::io::Write as _;
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use socket2::Socket;

use crate::config::{Host, Http, Server, Transport};
use crate::core::{self, CONN, Core, FLOW, Timer};
use crate::flow::{Answer, Flow, Near};
use crate::handshake::{self, Exchange};
use crate::hpack::{Decoder, Kept};
use crate::names::Waiter;
use crate::rescue::stumble;
use crate::slab::Token;
use crate::sys::{self, Epoll, part};
use crate::tls::{self, Keys};
use crate::upload::{LEAST_ROOM, RECORDS, STEP};
use crate::vision::Vision;
use crate::{dns, h2, note, ws};

/// Streams of one connection until the server has said how many it allows.
const STREAMS: usize = 100;
/// Among those is some room for uploads.
const SPARE: usize = 10;

/// Milliseconds until a connection is ready.
const SETUP: u64 = 15_000;
/// If a server says nothing for so long, someone on the way may not like how large our first words are.
const STUCK: u64 = 4_000;
/// How long that is remembered.
const SMALL: u64 = 3_600_000;
/// A connection without requests is closed after that.
const UNUSED: u64 = 300_000;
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
const QUICK_SIGN: u64 = 1_500;
const HURRY: u64 = 400;
/// After that it is most likely gone.
const TOO_LONG: u64 = 600_000;
/// On a slow network the sign may come late if the kernel of the server has shown up. This is the limit.
const SLOWEST_SIGN: u64 = 30_000;
/// How much the kernel takes that it cannot send yet. What is urgent waits behind that.
const UNSENT: u32 = 128 << 10;
/// How often a flow may look for another connection, how long it waits before that, and how long it tries.
const MOVES: u8 = 5;
const PAUSE: u64 = 200;
const PATIENCE: u64 = 5_000;

pub enum Phase {
    /// Someone looks for the addresses of the server.
    Naming,
    /// The first of these sockets that is connected wins. Some are at once.
    Connecting(Vec<(Socket, SocketAddr, bool)>),
    Handshake(Box<Exchange>),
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

pub struct H2 {
    pub frames: h2::Frames,
    pub decoder: Decoder,
    pub kept: Kept,
    /// Fields that go on in the next frame.
    pub fields: Option<(u8, Vec<u8>)>,
    /// In the order of their numbers.
    pub streams: Vec<(u32, Token, Role)>,
    next: u32,
    /// How much the server takes on the connection, and on a new stream.
    pub window: i64,
    pub initial: i64,
    pub most: usize,
    /// What has come in, but the server does not know yet.
    pub arrived: u32,
    /// How many requests and flows there were.
    requests: u64,
    flows: u64,
    /// The most of them, and the milliseconds for which the connection is used.
    limits: (u64, u64, u64),
}

impl H2 {
    fn new(limits: (u64, u64, u64)) -> Self {
        Self {
            frames: h2::Frames::default(),
            decoder: Decoder::default(),
            kept: Kept::default(),
            fields: None,
            streams: Vec::new(),
            next: 1,
            window: h2::INITIAL_WINDOW.into(),
            initial: h2::INITIAL_WINDOW.into(),
            most: STREAMS,
            arrived: 0,
            requests: 0,
            flows: 0,
            limits,
        }
    }

    pub fn may_open(&self) -> bool {
        self.streams.len() < self.most
    }

    pub fn open(&mut self, flow: Token, role: Role) -> u32 {
        let stream = self.next;
        self.next += 2;
        self.requests += 1;
        self.streams.push((stream, flow, role));
        stream
    }

    fn at(&self, stream: u32) -> Option<usize> {
        self.streams.binary_search_by_key(&stream, |entry| entry.0).ok()
    }

    /// Whose stream this is, and what for.
    pub fn find(&self, stream: u32) -> Option<(Token, Role)> {
        self.at(stream).map(|at| (self.streams[at].1, self.streams[at].2))
    }

    pub fn remove(&mut self, stream: u32) -> Option<(Token, Role)> {
        self.at(stream).map(|at| self.streams.remove(at)).map(|(_, flow, role)| (flow, role))
    }

    /// Ends a stream before its time if it belongs to `flow`.
    pub fn cancel(&mut self, stream: u32, flow: Token, control: &mut Vec<u8>) {
        if stream != 0 && self.find(stream).is_some_and(|found| found.0 == flow) {
            self.remove(stream);
            h2::reset(control, stream);
        }
    }
}

pub enum Kind {
    H2(Box<H2>),
    /// These belong to one flow.
    Ws(ws::Frames),
    Raw,
}

/// A connection to a server.
pub struct Conn {
    pub token: Token,
    pub server: Rc<Server>,
    pub socket: Option<Socket>,
    pub phase: Phase,
    /// Addresses that were not tried yet, how many questions about more of them are open, and the one that
    /// has answered first.
    addresses: VecDeque<IpAddr>,
    questions: u8,
    address: Option<IpAddr>,
    /// When it is time for the next address, for other first words, for another connection instead of this
    /// one, or for a sign of life.
    then: u64,
    /// Our first words are as short as possible.
    small: bool,
    /// None if there is no TLS.
    pub keys: Option<Box<Keys>>,
    pub vision: Option<Box<Vision>>,
    pub kind: Kind,
    /// The only flow of a connection without streams.
    pub flow: Token,
    /// What the server says to the request for another protocol, as long as that is not complete, and
    /// whether nothing can be sent before that.
    pub answer: Option<Vec<u8>>,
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
    /// Its flows must not go elsewhere.
    is_final: bool,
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
    fn new(token: Token, server: Rc<Server>, kind: Kind, flow: Token, now: u64) -> Self {
        let vision = server.vision.map(|_| Box::new(Vision::new(server.id)));
        Self {
            token,
            server,
            socket: None,
            phase: Phase::Naming,
            addresses: VecDeque::new(),
            questions: 0,
            address: None,
            then: 0,
            small: false,
            keys: None,
            vision,
            kind,
            flow,
            answer: None,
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
            is_final: false,
            broken: None,
            heard: 0,
            checking: false,
            asked: 0,
            held: false,
            recent: (0, now),
            since: now,
            timer: Timer::until(now + SETUP),
        }
    }

    pub fn socket(&self) -> Result<&Socket> {
        self.socket.as_ref().context("there is no connection yet")
    }

    pub fn h2(&mut self) -> &mut H2 {
        match &mut self.kind {
            Kind::H2(h2) => h2,
            _ => unreachable!("this connection has no streams"),
        }
    }

    /// Whether data can be sent.
    pub fn is_open(&self) -> bool {
        matches!(self.phase, Phase::Open) && !self.awaits
    }

    /// Whether what comes is not encrypted, or not any more.
    pub fn is_bare(&self) -> bool {
        self.keys.is_none() || self.vision.as_ref().is_some_and(|vision| vision.is_bare_down)
    }

    pub fn has_waiting(&self) -> bool {
        self.waiting.iter().any(|list| !list.is_empty())
    }

    /// Goes on with this flow when the server takes more.
    pub fn wait(&mut self, flow: &mut Flow) {
        if !flow.waiting {
            flow.waiting = true;
            let is_urgent = !matches!(flow.near, Near::App(_));
            self.waiting[usize::from(!is_urgent)].push_back(flow.token);
        }
    }

    /// Lets epoll tell again what is there.
    pub fn watch_again(&self, epoll: &Epoll) -> Result<()> {
        let tries = if let Phase::Connecting(tries) = &self.phase { &tries[..] } else { &[] };
        for socket in tries.iter().map(|(socket, ..)| socket).chain(&self.socket) {
            epoll.change(socket, sys::IN | sys::OUT, self.token.pack(CONN))?;
        }
        Ok(())
    }

    /// A flow needs nothing more from this connection.
    pub fn forget(&mut self, flow: &Flow) {
        for list in self.waiting.iter_mut().filter(|_| flow.waiting) {
            list.retain(|token| *token != flow.token);
        }
        match &mut self.kind {
            Kind::H2(h2) => {
                for stream in [flow.stream, flow.upload] {
                    h2.cancel(stream, flow.token, &mut self.control);
                }
            }
            _ if self.flow == flow.token => drop(self.broken.get_or_insert_with(|| anyhow!("its flow has ended"))),
            _ => {}
        }
    }

    /// Sends something, or keeps what the kernel does not take.
    pub fn push(&mut self, data: &[u8]) {
        let ahead = mem::take(&mut self.ahead);
        let all = ahead.len() + data.len();
        let mut done = 0;
        if self.out.is_empty() && self.writable && all > 0 {
            let parts = [part(&ahead), part(data)];
            let sent = self
                .socket()
                .and_then(|socket| Ok(unsafe { sys::send(socket, &parts[usize::from(ahead.is_empty())..], 0) }?));
            match sent {
                Ok(count) => done = count.unwrap_or(0),
                Err(error) => drop(self.broken.get_or_insert(error.context("sending"))),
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

    /// Sends what was kept.
    fn flush(&mut self) -> Result<()> {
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
        if let Kind::H2(_) = &self.kind {
            if flow.taken >= h2::STREAM_WINDOW / 2 && !flow.downloaded {
                h2::allow(&mut self.control, flow.stream, mem::take(&mut flow.taken));
            }
        } else {
            flow.taken = 0;
            self.stopped = !flow.pending.is_empty();
        }
    }

    /// Each stream counts, and each flow that waits for one.
    fn users(&self) -> usize {
        let streams = if let Kind::H2(h2) = &self.kind { h2.streams.len() } else { 0 };
        streams + self.waiting.iter().map(VecDeque::len).sum::<usize>()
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
            Phase::Handshake(_) | Phase::Ready => 1,
            Phase::Naming | Phase::Connecting(_) => 2,
        }
    }

    /// Adds addresses of the server. Both families take turns.
    fn add_addresses(&mut self, more: &[IpAddr]) {
        let all: Vec<_> = self.addresses.drain(..).chain(more.iter().copied()).collect();
        let is_first = |ip: &IpAddr| ip.is_ipv6() == self.server.prefers_v6;
        let (mut first, mut second): (VecDeque<_>, VecDeque<_>) = all.into_iter().partition(is_first);
        while !first.is_empty() || !second.is_empty() {
            self.addresses.extend(first.pop_front());
            self.addresses.extend(second.pop_front());
        }
    }

    /// The reason for its end when its time is over.
    fn why_so_slow(&self) -> anyhow::Error {
        match self.phase {
            Phase::Naming => anyhow!("the address of the server was not found in time"),
            Phase::Connecting(_) => anyhow!("the server does not answer"),
            Phase::Handshake(_) => anyhow!("the server has stopped to answer during the handshake"),
            Phase::Ready => anyhow!("nobody has needed it"),
            Phase::Open if self.awaits => anyhow!("the server does not answer the first request"),
            Phase::Open if self.checking => anyhow!("the server does not answer any more"),
            Phase::Open => anyhow!("nobody needs it any more"),
        }
    }

    /// Tells the server that this is the end, if it can still understand that.
    fn say_goodbye(&mut self) {
        let is_bare = self.vision.as_ref().is_some_and(|vision| vision.is_bare_up);
        if !matches!(self.phase, Phase::Ready | Phase::Open) || !self.out.is_empty() || !self.writable || is_bare {
            return;
        }
        let mut last = mem::take(&mut self.control);
        if matches!(self.kind, Kind::Ws(_)) && self.is_open() {
            let key = [5, 6, 7, 8];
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
            keys.put(tls::ALERT, &[1, 0], &mut last);
        }
        if let Some(socket) = self.socket.as_ref().filter(|_| !last.is_empty()) {
            let _ = unsafe { sys::send(socket, &[part(&last)], 0) };
        }
    }
}

impl Core {
    /// Works with a connection to a server, and then with whatever has become of it.
    pub fn on(&mut self, token: Token, work: impl FnOnce(&mut Self, &mut Conn) -> Result<()>) {
        let Some(mut conn) = self.conns.take(token) else { return };
        stumble();
        if let Err(error) = work(self, &mut conn) {
            conn.broken.get_or_insert(error);
        }
        self.parts.clear();
        self.receiver = Token::default();
        if let Some(error) = conn.broken.take() {
            return self.lose(*conn, &error);
        }
        let is_idle = matches!(conn.kind, Kind::H2(_)) && conn.users() == 0;
        if is_idle && conn.is_open() {
            if conn.leaving {
                return self.lose(*conn, &anyhow!("it was used enough"));
            }
            if conn.timer.deadline == 0 {
                conn.timer.deadline = self.now + UNUSED;
                self.arm(&mut conn.timer, CONN, token);
            }
        } else if conn.is_open() && !conn.checking {
            conn.timer.deadline = 0;
        }
        if !conn.control.is_empty() && !conn.dirty {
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
            Err(error) => self.end(Some(conn), *flow, &error),
        }
    }

    // Who uses which connection

    /// Finds a connection for what a flow sends, or starts one. If there is none, it tries again later.
    pub fn find_lane(&mut self, flow: &mut Flow) -> Result<()> {
        let server = flow.server.clone().context("there is no server")?;
        // Once something was sent, the answer comes where that went.
        let is_new = flow.conn == Token::default() || !flow.started;
        flow.waiting = false;
        let mut pool = server.pool.take();
        let found = match server.transport.http() {
            Some(http) => self.pick(&server, http, &mut pool),
            None => self.own_conn(&server, flow.token, &mut pool),
        };
        server.pool.replace(pool);
        match found {
            Ok(lane) => {
                flow.lane = lane;
                if is_new {
                    flow.conn = lane;
                }
                Ok(())
            }
            Err(error) => self.pause(flow).then_some(()).ok_or(error),
        }
    }

    /// Has a flow look for a connection again in a moment. It may be that there is no network right now.
    fn pause(&mut self, flow: &mut Flow) -> bool {
        if flow.started || flow.moves >= MOVES || self.now > flow.since + PATIENCE {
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
        while found.is_none()
            && let Some(token) = pool.pop()
        {
            if let Some(conn) = self.conns.get(token) {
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
        if last != 0
            && self.now - last < BURST
            && pool.is_empty()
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
        pool.retain(|token| {
            // Someone may work with it right now.
            let Some(conn) = self.conns.get(*token) else { return self.conns.is_known(*token) };
            let age = now - conn.since;
            let h2 = conn.h2();
            let (requests, flows, time) = h2.limits;
            if h2.requests >= requests || h2.flows >= flows || age >= time || h2.next >= 1 << 30 {
                conn.leaving = true;
                // If nobody uses it any more, it ends now.
                self.again.push((CONN, *token));
            }
            !conn.leaving
        });
        let mut problem = None;
        for is_last in [false, true] {
            let mut best: Option<((u8, u64), Token)> = None;
            for &token in pool.iter() {
                let Some(conn) = self.conns.get(token) else { continue };
                let (rank, users) = ((conn.distance(time), conn.load(now)), conn.users());
                if users < conn.h2().most.saturating_sub(SPARE).min(http.streams)
                    && best.is_none_or(|(least, _)| rank < least)
                {
                    best = Some((rank, token));
                }
            }
            let one_more = match best {
                None => true,
                // If the number is not limited, there is only as much as needed.
                Some(((distance, load), _)) => {
                    http.connections != usize::MAX && pool.len() < http.connections && load > u64::from(distance == 0)
                }
            };
            if one_more && !is_last {
                match self.start(server, Token::default()) {
                    Ok(token) => pool.push(token),
                    Err(error) => problem = Some(error),
                }
                continue;
            }
            if let Some((_, token)) = best {
                self.on(token, |core, conn| {
                    conn.h2().flows += 1;
                    core.check(conn);
                    Ok(())
                });
                return Ok(token);
            }
        }
        Err(problem.unwrap_or_else(|| anyhow!("there is no connection")))
    }

    /// Asks the server for a sign of life if it was quiet for long.
    pub fn check(&mut self, conn: &mut Conn) {
        let silence = (self.now + self.asleep).saturating_sub(conn.heard);
        if conn.checking || !matches!(conn.phase, Phase::Open) || silence < SILENCE {
            return;
        }
        (conn.checking, conn.asked) = (true, self.now);
        let mut patience = SIGN_OF_LIFE;
        if silence > LONG_SILENCE {
            conn.held = true;
            conn.then = self.now + if silence > TOO_LONG { 1 } else { HURRY };
            conn.timer.wake = conn.then;
            if conn.h2().streams.is_empty() {
                patience = QUICK_SIGN;
            }
        }
        conn.timer.deadline = self.now + patience;
        self.arm(&mut conn.timer, CONN, conn.token);
        h2::put(&mut conn.control, h2::PING, 0, 0, &[0; 8]);
    }

    /// The server has sent something.
    pub fn hear_from(&mut self, conn: &mut Conn, count: usize) {
        conn.heard = self.now + self.asleep;
        conn.note_amount(count, self.now);
        if mem::take(&mut conn.checking) {
            conn.timer.deadline = 0;
            if mem::take(&mut conn.held) {
                (conn.then, conn.timer.wake) = (0, 0);
                self.resume(conn);
            }
        }
    }

    /// Flows that wait at a connection which may be gone, or is far from being ready, get this one.
    fn take_over(&mut self, conn: &mut Conn) {
        let others = conn.server.pool.borrow().clone();
        let time = self.now + self.asleep;
        for token in others {
            let Some(other) = self.conns.get(token).filter(|other| other.distance(time) >= 2) else { continue };
            for (own, others) in conn.waiting.iter_mut().zip(&mut other.waiting) {
                others.retain(|token| {
                    let Some(flow) = self.flows.get(*token) else { return false };
                    if !flow.started {
                        (flow.conn, flow.lane) = (conn.token, conn.token);
                        own.push_back(*token);
                    }
                    flow.started
                });
            }
        }
    }

    // How connections begin

    fn start(&mut self, server: &Rc<Server>, flow: Token) -> Result<Token> {
        let kind = match &server.transport {
            Transport::Http(http) => {
                let mut between =
                    |(from, to): (u64, u64)| if to == u64::MAX { to } else { from + self.dice() % (to - from + 1) };
                Kind::H2(Box::new(H2::new((between(http.requests), between(http.flows), between(http.age)))))
            }
            Transport::WebSocket(_) => Kind::Ws(ws::Frames::default()),
            Transport::Raw | Transport::Upgrade(_) => Kind::Raw,
        };
        let is_spare = flow == Token::default() && !matches!(kind, Kind::H2(_));
        let token = self.conns.reserve();
        let mut conn = Conn::new(token, server.clone(), kind, flow, self.now);
        if is_spare {
            conn.timer.deadline = self.now + ADVANCE;
        }
        match &server.host {
            Host::Address(ip) => conn.addresses.push_back(*ip),
            Host::Name(name) => {
                for (kind, wanted) in [(dns::A, server.v4), (dns::AAAA, server.v6)] {
                    if wanted {
                        match self.look_up(name, kind, Waiter::Conn(token)) {
                            Some((_, addresses, _)) => conn.add_addresses(&addresses),
                            None => conn.questions += 1,
                        }
                    }
                }
            }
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
    pub fn conn_named(&mut self, token: Token, addresses: &[IpAddr]) {
        self.on(token, |core, conn| {
            conn.questions = conn.questions.saturating_sub(1);
            conn.add_addresses(addresses);
            if matches!(conn.phase, Phase::Naming | Phase::Connecting(_)) { core.next_try(conn) } else { Ok(()) }
        });
    }

    /// Tries the next address of the server if it is its turn.
    fn next_try(&mut self, conn: &mut Conn) -> Result<()> {
        if matches!(conn.phase, Phase::Naming) && !conn.addresses.is_empty() {
            conn.phase = Phase::Connecting(Vec::new());
        }
        let mut problem = None;
        while let Phase::Connecting(tries) = &mut conn.phase {
            if !tries.is_empty() && self.now < conn.then {
                break;
            }
            let Some(ip) = conn.addresses.pop_front() else { break };
            let address = SocketAddr::new(ip, conn.server.port);
            let is_only = tries.is_empty() && conn.addresses.is_empty() && conn.questions == 0;
            let made = core::connect_fast(address, &conn.server.options, is_only);
            match made.and_then(|(socket, is_there)| {
                self.epoll.add(&socket, sys::IN | sys::OUT, conn.token.pack(CONN))?;
                Ok((socket, address, is_there))
            }) {
                Ok(new) => {
                    tries.push(new);
                    conn.then = self.now + conn.server.delay;
                }
                Err(error) => problem = Some(error.context(format!("connecting to {address}"))),
            }
        }
        let is_trying = matches!(&conn.phase, Phase::Connecting(tries) if !tries.is_empty());
        if !is_trying && conn.questions == 0 {
            return Err(problem.unwrap_or_else(|| anyhow!("the server has no address")));
        }
        if is_trying && !conn.addresses.is_empty() {
            conn.timer.wake = conn.then;
            self.arm(&mut conn.timer, CONN, conn.token);
        }
        Ok(())
    }

    /// Looks whether the server has answered at one of its addresses.
    fn race(&mut self, conn: &mut Conn) -> Result<()> {
        let Phase::Connecting(tries) = &mut conn.phase else { return Ok(()) };
        let mut problem = None;
        let mut at = 0;
        while at < tries.len() {
            let (socket, address, is_there) = &tries[at];
            if let Some(error) = socket.take_error()? {
                problem = Some(anyhow!(error).context(format!("connecting to {address}")));
                tries.remove(at);
                conn.then = self.now;
            } else if *is_there || socket.peer_addr().is_ok() {
                let (socket, address, _) = tries.swap_remove(at);
                note!(Debug, "connected to {address} for {} after {} ms", conn.server.tag, self.now - conn.since);
                sys::limit_unsent(&socket, UNSENT);
                (conn.socket, conn.address) = (Some(socket), Some(address.ip()));
                (conn.readable, conn.writable) = (true, true);
                (conn.then, conn.timer.wake) = (0, 0);
                return self.connected(conn);
            } else {
                at += 1;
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
        let Some(config) = &server.tls else { return self.secured(conn) };
        conn.small |= self.now < server.small.get();
        let mut hello = Vec::new();
        conn.phase = Phase::Handshake(Box::new(Exchange::new(config, conn.small, &mut hello)?));
        conn.push(&hello);
        if !conn.small && !config.is_reality() {
            conn.then = self.now + STUCK;
            conn.timer.wake = conn.then;
            self.arm(&mut conn.timer, CONN, conn.token);
        }
        Ok(())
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
        let done = exchange.finish()?;
        let is_real = conn.server.tls.as_ref().is_some_and(|config| config.is_reality());
        if matches!(conn.kind, Kind::H2(_)) && !is_real {
            // Some servers do not say what they speak.
            let other = done.protocol.filter(|protocol| protocol != "h2");
            ensure!(other.is_none(), "the server speaks only {}", other.unwrap_or_default());
        }
        note!(Debug, "TLS with {} is ready after {} ms", conn.server.tag, self.now - conn.since);
        conn.keys = Some(Box::new(done.keys));
        conn.ahead = out;
        self.secured(conn)?;
        conn.push(&[]);
        let mut rest = done.rest;
        let filled = rest.len();
        if filled > 0 { self.open(conn, &mut rest, filled) } else { Ok(()) }
    }

    /// From now on nobody else can read what we send.
    fn secured(&mut self, conn: &mut Conn) -> Result<()> {
        (conn.phase, conn.then, conn.timer.wake) = (Phase::Ready, 0, 0);
        conn.heard = self.now + self.asleep;
        if let Kind::H2(_) = &conn.kind {
            conn.phase = Phase::Open;
            h2::preface(&mut conn.control);
            self.take_over(conn);
            self.resume(conn);
            self.flush_control(conn)
        } else if conn.flow != Token::default() {
            self.begin(conn)
        } else {
            Ok(())
        }
    }

    /// A connection without streams has got its flow.
    fn begin(&mut self, conn: &mut Conn) -> Result<()> {
        conn.phase = Phase::Open;
        let server = conn.server.clone();
        if let Transport::WebSocket(upgrade) | Transport::Upgrade(upgrade) = &server.transport {
            let is_web = matches!(conn.kind, Kind::Ws(_));
            write!(conn.control, "{}{}\r\n", upgrade.request, base64(&handshake::random::<16>()?, false))?;
            if is_web && upgrade.early > 0 {
                let (mut early, flow) = (Vec::new(), conn.flow);
                self.serve(conn, flow, |core, _, flow| {
                    if flow.head.len() < upgrade.early {
                        let start = flow.head.len();
                        early = mem::take(&mut flow.head);
                        early.resize(upgrade.early, 0);
                        let count = if flow.readable { unsafe { flow.fetch(&[part(&early[start..])]) }? } else { None };
                        early.truncate(start + count.unwrap_or(0));
                        flow.uploaded = count == Some(0);
                        core.has_sent(flow, &early[start..], early.len() - start);
                    }
                    Ok(())
                });
                if !early.is_empty() {
                    write!(conn.control, "Sec-WebSocket-Protocol: {}\r\n", base64(&early, true))?;
                }
            }
            conn.control.extend_from_slice(b"\r\n");
            conn.answer = Some(Vec::new());
            conn.awaits = is_web || upgrade.early == 0;
            if upgrade.beat > 0 && is_web {
                conn.then = self.now + upgrade.beat;
                conn.timer.wake = conn.then;
                self.arm(&mut conn.timer, CONN, conn.token);
            }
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
        if mem::take(&mut conn.failed)
            && let Some(error) = conn.socket()?.take_error()?
        {
            return Err(error.into());
        }
        if conn.then != 0 && self.now >= conn.then {
            conn.then = 0;
            self.is_time(conn)?;
        }
        if matches!(conn.phase, Phase::Ready) && conn.flow != Token::default() {
            self.begin(conn)?;
        }
        if conn.writable {
            conn.flush()?;
            if conn.out.is_empty() {
                self.resume(conn);
            }
        }
        while conn.readable && conn.broken.is_none() && matches!(conn.phase, Phase::Handshake(_)) {
            let Some(count) = sys::receive(conn.socket()?, &mut self.inbox)? else {
                conn.readable = false;
                break;
            };
            ensure!(count > 0, "the server has closed the connection during the handshake");
            conn.heard = self.now + self.asleep;
            let Phase::Handshake(exchange) = &mut conn.phase else { break };
            exchange.incoming.extend_from_slice(&self.inbox[..count]);
            self.shake(conn)?;
        }
        if conn.readable && !conn.stopped && conn.broken.is_none() && matches!(conn.phase, Phase::Ready | Phase::Open) {
            let mut inbox = mem::take(&mut self.inbox);
            let result = self.receive(conn, &mut inbox);
            self.inbox = inbox;
            result?;
        }
        Ok(())
    }

    /// The moment has come for which a connection has waited.
    fn is_time(&mut self, conn: &mut Conn) -> Result<()> {
        match conn.phase {
            Phase::Handshake(_) if conn.heard == 0 && !conn.small => {
                note!(
                    Info,
                    "{} says nothing. Perhaps our first words are too long for someone, so there are shorter ones",
                    conn.server.tag
                );
                conn.small = true;
                conn.server.small.set(self.now + SMALL);
                conn.socket = None;
                conn.addresses.extend(conn.address);
                conn.out = Vec::new();
                conn.phase = Phase::Connecting(Vec::new());
                self.next_try(conn)
            }
            Phase::Open if conn.held => {
                let server = conn.server.clone();
                let others = server.pool.borrow().clone();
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
                        ws::head(&mut conn.control, ws::PING, 0, [9, 8, 7, 6]);
                    }
                    conn.then = self.now + upgrade.beat;
                    conn.timer.wake = conn.then;
                    self.arm(&mut conn.timer, CONN, conn.token);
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
        if matches!(conn.phase, Phase::Ready | Phase::Open) {
            note!(Debug, "a connection to {} ends after {time:.1} s: {why:#}", conn.server.tag);
        } else {
            note!(Warning, "no connection to {} after {time:.1} s: {why:#}", conn.server.tag);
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
        // What was sent there is lost.
        let waiting = mem::take(&mut conn.waiting);
        let streams = if let Kind::H2(h2) = &mut conn.kind {
            mem::take(&mut h2.streams)
        } else {
            vec![(0, conn.flow, Role::Both)]
        };
        let mut seen = Vec::new();
        for (_, token, _) in streams {
            // A flow may have several streams, but ends or moves only once.
            let Some(mut flow) = self.flows.take(token).filter(|_| !seen.contains(&token)) else { continue };
            seen.push(token);
            if conn.ended && matches!(flow.answer, Answer::Left(0)) && matches!(conn.kind, Kind::Raw | Kind::Ws(_)) {
                // A server has no other way to say that this is the end.
                (flow.conn, flow.lane) = (Token::default(), Token::default());
                match self.all_received(&mut flow) {
                    Ok(()) => self.flows.put(token, flow),
                    Err(error) => self.end(None, *flow, &error),
                }
                continue;
            }
            self.go_elsewhere(flow, &conn, why);
        }
        for token in waiting.into_iter().flatten() {
            let Some(mut flow) = self.flows.take(token) else { continue };
            if flow.lane != conn.token {
                // It is somewhere else already.
                self.flows.put(token, flow);
            } else if flow.started && flow.conn != conn.token && !conn.is_final {
                // Only the next part of its upload would have gone here.
                (flow.lane, flow.waiting) = (Token::default(), false);
                self.flows.put(token, flow);
                self.again.push((FLOW, token));
            } else {
                self.go_elsewhere(flow, &conn, why);
            }
        }
    }

    /// The connection of a flow is gone. If nobody can have noticed anything of it, it starts again.
    pub fn go_elsewhere(&mut self, mut flow: Box<Flow>, conn: &Conn, why: &anyhow::Error) {
        let token = flow.token;
        // The server may have closed the connection because of what was sent.
        let may_move = |sent: &Vec<u8>| flow.moves < MOVES && (sent.is_empty() || flow.moves == 0 && !conn.ended);
        let is_over = conn.is_final || flow.uploaded || flow.downloaded || !flow.sent.as_ref().is_some_and(may_move);
        if !is_over && let Some(sent) = flow.sent.take() {
            let result = self.start_again(&mut flow, sent).and_then(|()| {
                if matches!(conn.phase, Phase::Ready | Phase::Open) {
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
        for token in self.conns.tokens() {
            if self.conns.get(token).is_some_and(|conn| Rc::ptr_eq(&conn.server, server)) {
                self.on(token, |_, conn| {
                    conn.is_final = true;
                    bail!("another server has taken its place")
                });
            }
        }
    }
}

/// Writes bytes as letters: the usual ones, or those for addresses, which have nothing at the end.
fn base64(data: &[u8], is_plain: bool) -> String {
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
    use super::*;

    #[test]
    fn bytes_have_letters() {
        assert_eq!(base64(b"the sample nonce", false), "dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(base64(b"abc", false), "YWJj");
        assert_eq!(base64(&[251, 255, 191, 0], false), "+/+/AA==");
        assert_eq!(base64(&[251, 255, 191, 0], true), "-_-_AA");
    }

    #[test]
    fn streams_have_owners() {
        let mut h2 = H2::new((9, 9, 9));
        let (one, other) = (Token::fixed(1), Token::fixed(2));
        assert_eq!((h2.open(one, Role::Answer), h2.open(other, Role::Both), h2.open(one, Role::Upload)), (1, 3, 5));
        let mut control = Vec::new();
        // The same number on another connection means something else.
        h2.cancel(3, one, &mut control);
        h2.cancel(0, one, &mut control);
        assert!(control.is_empty());
        h2.cancel(3, other, &mut control);
        assert_eq!((control.len(), h2.find(3), h2.find(5)), (13, None, Some((one, Role::Upload))));
    }
}
