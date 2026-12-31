//! Datagrams of apps: where they go, and how the answers come back.
//!
//! All datagrams from one socket of an app are a session. What it sends to one place is a course: each has
//! a way of its own, because the rules may differ. Calls and games go together through one flow, so that
//! the server gives them one port and others can answer. QUIC has a flow for each place.

use std::collections::HashMap;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use ring::rand::SecureRandom;
use socket2::{Domain, Protocol, SockRef, Socket, Type};

use crate::config::Server;
use crate::core::{self, Core, FLOW, RELAY, SESSION4, SESSION6, Timer};
use crate::flow::{Flow, Near, SHARED, UDP, read_socks_address, socks_address, write_address};
use crate::mux;
use crate::names::Origin;
use crate::note;
use crate::rescue::stumble;
use crate::route::{Target, Way};
use crate::side::Side;
use crate::slab::Token;
use crate::sniff::{self, Found, Quic};
use crate::sys::{self, part};

/// What a server does not take at once is kept up to this. The rest gets lost, as anywhere else.
const LONGEST_QUEUE: usize = 256 << 10;
/// The largest datagram that travels with its address. Servers read no more of it.
const LARGEST: usize = 8192 - 666;
/// Milliseconds to wait for a name in the first datagrams of QUIC, and how many of them there may be.
const PATIENCE: u64 = 200;
const HELD: usize = 8;
const MAX_COURSES: usize = 64;
/// Milliseconds after which something quiet ends: a session, a flow for one place, and a voice.
const QUIET: u64 = 300_000;
const QUIET_FLOW: u64 = 180_000;
const QUIET_UNANSWERED: u64 = 20_000;
const QUIET_SHORT: u64 = 45_000;
const QUIET_QUIC: u64 = 75_000;
const QUIET_SESSION_UNANSWERED: u64 = 30_000;
const QUIET_VOICE: u64 = 60_000;
/// More of them at once are too many.
const SESSIONS: usize = 4096;
const VOICES: usize = 1024;
/// What our own datagrams may take on their way to the server that carries them.
const HELD_INSIDE: i32 = 1 << 20;

// What a frame of a shared flow says about its session.
const NEW: u8 = 1;
const KEEP: u8 = 2;
const ALIVE: u8 = 4;

/// How answers get back to an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Back {
    /// From a socket that has the address of whoever answers. It needs this mark.
    Voice(u32),
    /// Through the socket of an association of SOCKS.
    Relay(Token),
    /// As a packet that seems to come from whoever answers.
    Device,
}

impl Back {
    /// Where the address of an app counts.
    pub fn place(self) -> Token {
        match self {
            Self::Voice(_) | Self::Device => Token::default(),
            Self::Relay(token) => token,
        }
    }
}

/// A socket that speaks for someone else.
pub struct Voice {
    socket: Socket,
    last: u64,
}

/// An association of SOCKS.
pub struct Relay {
    socket: Socket,
    door: usize,
    /// If the app had to log in, only the first one that comes here may stay.
    client: Option<SocketAddr>,
    is_private: bool,
    /// Its datagrams are our own ones for another server, which this one carries.
    pub line: Option<(Rc<Server>, Target)>,
}

/// The first datagrams of a connection over QUIC wait until it is clear which name they are for.
struct Look {
    target: Target,
    quic: Quic,
    held: Vec<Vec<u8>>,
    until: u64,
}

#[derive(Clone, Copy)]
enum Road {
    Look,
    Proxy,
    Direct(SocketAddr),
    Nowhere,
}

/// What an app sends to one place.
struct Course {
    road: Road,
    /// Where the datagrams go, with the name that they have told.
    target: Target,
    /// The flow that carries them.
    flow: Token,
    last: u64,
    answered: bool,
    packets: u32,
}

fn course_timeout(course: &Course) -> u64 {
    if !course.answered {
        QUIET_UNANSWERED
    } else if course.target.port == 443 {
        QUIET_QUIC
    } else if course.packets <= 4 {
        QUIET_SHORT
    } else if matches!(course.road, Road::Proxy) {
        QUIET_FLOW
    } else {
        QUIET
    }
}

/// What comes from one socket of an app.
pub struct Session {
    door: usize,
    back: Back,
    client: SocketAddr,
    /// If it has to be another one than all others have.
    server: Option<Rc<Server>>,
    courses: HashMap<Target, Course>,
    looks: Vec<Look>,
    /// The flow that several courses share, and what the server knows this session by. With that it finds
    /// the same port again when the connection was lost.
    shared: Token,
    id: [u8; 8],
    /// For what does not go through the server.
    v4: Option<Socket>,
    v6: Option<Socket>,
    tos_v4: u8,
    tos_v6: u8,
    last: u64,
    answered: bool,
    pub timer: Timer,
}

impl AsRawFd for Relay {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

/// Writes a datagram with its address. The first one opens the session `id`.
fn write_frame(out: &mut Vec<u8>, target: &Target, id: Option<&[u8; 8]>, data: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, if id.is_some() { NEW } else { KEEP }, 1, 2]);
    write_address(out, target);
    out.extend_from_slice(id.map_or(&[], |id| id));
    let size = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// How large the frame is that begins with `data`, as far as that is known. If it is more than there is,
/// the frame is not complete.
fn frame_size(data: &[u8], shared: bool) -> Result<usize> {
    let number = |at: usize| data.get(at..at + 2).map(|size| usize::from(u16::from_be_bytes([size[0], size[1]])));
    let Some(first) = number(0) else { return Ok(2) };
    if !shared {
        return Ok(2 + first);
    }
    ensure!(first >= 4, "the server has ended the session");
    match data.get(5) {
        None => Ok(2 + first),
        // Without this bit nothing follows.
        Some(options) if options & 1 == 0 => Ok(2 + first),
        Some(_) => Ok(number(2 + first).map_or(4 + first, |size| 4 + first + size)),
    }
}

/// Reads a complete frame: who has sent the datagram, if that is said, and the datagram.
fn read_frame(frame: &[u8], shared: bool) -> Result<Option<(Option<SocketAddr>, &[u8])>> {
    if !shared {
        return Ok(Some((None, &frame[2..])));
    }
    let size = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
    let (head, rest) = frame[2..].split_at(size);
    match head[2] {
        KEEP | NEW => {}
        ALIVE => return Ok(None),
        _ => bail!("the server has ended the session"),
    }
    if head[3] & 1 == 0 {
        return Ok(None);
    }
    let mut from = None;
    if let Some([2, high, low, kind, address @ ..]) = head.get(4..) {
        let ip = match kind {
            1 => address.first_chunk::<4>().map(|ip| IpAddr::from(*ip)),
            3 => address.first_chunk::<16>().map(|ip| IpAddr::from(*ip).to_canonical()),
            _ => None,
        };
        from = ip.map(|ip| SocketAddr::new(ip, u16::from_be_bytes([*high, *low])));
    }
    Ok(Some((from, &rest[2..])))
}

/// Whether a server is not for datagrams to this port.
fn refuses(server: &Server, port: u16) -> bool {
    port == 443
        && match server.mux.as_ref().map(|plan| plan.quic) {
            Some(mux::Quic::Refused) => true,
            Some(mux::Quic::Together) => false,
            _ => server.vision.is_some_and(|vision| !vision.takes_quic),
        }
}

impl Core {
    // From the apps

    /// A datagram of `client` that wants to go to `target`.
    pub fn datagram(&mut self, door: usize, back: Back, client: SocketAddr, target: Target, data: &[u8]) {
        let key = (back.place(), client);
        let known = self.clients.get(&key).copied().filter(|token| self.sessions.get(*token).is_some());
        let is_new = known
            .and_then(|token| self.sessions.get(token))
            .is_none_or(|session| !session.courses.contains_key(&target));
        if is_new && self.rules.way(&self.doors[door].tag, "", true, &target) == Way::Names {
            // There is one answer to a question. It needs no session.
            self.tell("udp", client, &target, door, Way::Names);
            let server = SocketAddr::new(target.ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()), target.port);
            let asked = target.ip.map(|_| server);
            return self.question(Origin::Datagram { back, client, server }, asked, data.to_vec());
        }
        let Some(token) = known.or_else(|| self.open_session(door, back, client)) else { return };
        let Some(mut session) = self.sessions.take(token) else { return };
        session.last = self.now;
        let road = match session.courses.get_mut(&target) {
            Some(course) => {
                course.last = self.now;
                course.packets = course.packets.saturating_add(1);
                course.road
            }
            None => self.set_out(&mut session, &target, data),
        };
        self.travel(token, &mut session, &target, road, data);
        self.sessions.put(token, session);
    }

    fn open_session(&mut self, door: usize, back: Back, client: SocketAddr) -> Option<Token> {
        if self.sessions.len() >= SESSIONS {
            self.sweep_sessions();
        }
        if self.sessions.len() >= SESSIONS {
            let victim = self
                .sessions
                .tokens()
                .into_iter()
                .filter_map(|tok| self.sessions.get(tok).map(|s| (s.answered, s.last, tok)))
                .min()
                .map(|(_, _, tok)| tok);
            if let Some(victim) = victim {
                self.end_session(victim, "making room for another app");
            }
        }
        let mut id = [0; 8];
        if self.sessions.len() >= SESSIONS || self.random.fill(&mut id).is_err() {
            note!(Warning, "too many apps send datagrams, one of {client} gets lost");
            return None;
        }
        let token = self.sessions.reserve();
        let session = Session {
            door,
            back,
            client,
            server: None,
            courses: HashMap::new(),
            looks: Vec::new(),
            shared: Token::default(),
            id,
            v4: None,
            v6: None,
            tos_v4: 0,
            tos_v6: 0,
            last: self.now,
            answered: false,
            timer: Timer::default(),
        };
        self.sessions.put(token, Box::new(session));
        self.clients.insert((back.place(), client), token);
        self.keep_clean();
        Some(token)
    }

    /// The first datagram for a new place.
    fn set_out(&mut self, session: &mut Session, target: &Target, data: &[u8]) -> Road {
        let looks = self.doors[session.door].sniffs && target.name.is_none() && sniff::is_quic(data);
        let road = if looks {
            let until = self.now + PATIENCE;
            session.looks.push(Look { target: target.clone(), quic: Quic::default(), held: Vec::new(), until });
            Road::Look
        } else {
            self.find_road(session, target)
        };
        let course = Course {
            road,
            target: target.clone(),
            flow: Token::default(),
            last: self.now,
            answered: false,
            packets: 1,
        };
        if session.courses.len() >= MAX_COURSES
            && let Some(victim_key) =
                session.courses.iter().min_by_key(|(_, c)| (c.answered, c.last)).map(|(k, _)| k.clone())
            && let Some(evicted) = session.courses.remove(&victim_key)
            && evicted.flow != Token::default()
            && evicted.flow != session.shared
        {
            self.finish(evicted.flow, "too many UDP destinations in one session");
        }
        session.courses.insert(target.clone(), course);
        road
    }

    fn find_road(&mut self, session: &Session, target: &Target) -> Road {
        let mut way = self.rules.way(&self.doors[session.door].tag, "", true, target);
        if way == Way::Proxy && self.chosen.as_ref().is_some_and(|server| refuses(server, target.port)) {
            way = Way::Block;
        }
        self.tell("udp", session.client, target, session.door, way);
        match (way, target.ip) {
            (Way::Proxy, _) => Road::Proxy,
            (Way::Direct | Way::Either, Some(ip)) => Road::Direct(SocketAddr::new(ip, target.port)),
            _ => Road::Nowhere,
        }
    }

    fn travel(&mut self, token: Token, session: &mut Session, target: &Target, road: Road, data: &[u8]) {
        let result = match road {
            Road::Look => return self.look_closer(token, session, target, data),
            Road::Proxy => self.send_through(token, session, target, data),
            Road::Direct(address) => self.send_directly(token, session, address, data),
            Road::Nowhere => {
                self.turn_away(session, target, data);
                Ok(())
            }
        };
        if let Err(error) = result {
            note!(Info, "a datagram of {} to {target} gets lost: {error:#}", session.client);
        }
    }

    /// Looks for a name in the first datagrams of a connection.
    fn look_closer(&mut self, token: Token, session: &mut Session, target: &Target, data: &[u8]) {
        let Some(at) = session.looks.iter().position(|look| look.target == *target) else { return };
        let look = &mut session.looks[at];
        let found = look.quic.add(data);
        look.held.push(data.to_vec());
        if found == Found::More && look.held.len() < HELD {
            session.timer.wake = session.looks.iter().map(|look| look.until).min().unwrap_or(0);
            return self.arm(&mut session.timer, SESSION4, token);
        }
        self.go_on(token, session, at, found);
    }

    /// It is clear what a connection is for, or it will never be.
    fn go_on(&mut self, token: Token, session: &mut Session, at: usize, found: Found) {
        let Look { target, held, .. } = session.looks.swap_remove(at);
        let mut named = target.clone();
        if let Found::Name(name) = found {
            named.by_address = self.doors[session.door].by_address || sniff::is_front(&name);
            named.name = Some(name);
        }
        let road = self.find_road(session, &named);
        if let Some(course) = session.courses.get_mut(&target) {
            (course.road, course.target) = (road, named);
        }
        for data in held {
            self.travel(token, session, &target, road, &data);
        }
    }

    /// Someone has not told a name in time.
    pub fn stop_looking(&mut self, token: Token) {
        let Some(mut session) = self.sessions.take(token) else { return };
        while let Some(at) = session.looks.iter().position(|look| look.until <= self.now) {
            self.go_on(token, &mut session, at, Found::Nothing);
        }
        if let Some(next) = session.looks.iter().map(|look| look.until).min() {
            session.timer.wake = next;
            self.arm(&mut session.timer, SESSION4, token);
        }
        self.sessions.put(token, session);
    }

    /// Tells an app at once that it cannot use QUIC, so that it takes TCP. Others hear nothing.
    fn turn_away(&mut self, session: &Session, target: &Target, data: &[u8]) {
        let own = self.dice().to_be_bytes();
        if let Some(ip) = target.ip
            && let Some(answer) = sniff::refuse(data, own)
        {
            note!(Debug, "{} is told that {target} takes no QUIC", session.client);
            self.speak(session.back, session.client, SocketAddr::new(ip, target.port), &[part(&answer)]);
        }
    }

    fn send_through(&mut self, token: Token, session: &mut Session, target: &Target, data: &[u8]) -> Result<()> {
        let course = session.courses.get_mut(target).context("nobody knows it")?;
        let (mut flow, mut id) = (course.flow, None);
        if self.flows.get(flow).is_none() {
            let server = session.server.clone().or_else(|| self.chosen.clone()).context("there is no server")?;
            let mut goal = course.target.clone();
            goal.by_address |= goal.ip.is_some_and(|ip| server.finds.as_ref().is_some_and(|finds| finds.fits(ip)));
            let is_alone = target.port == 53
                || match &server.mux {
                    Some(plan) => target.port == 443 && plan.quic == mux::Quic::Alone,
                    None => server.vision.is_none() && target.port == 443,
                };
            flow = if is_alone {
                // The server must not take it for a part of the session.
                id = Some([0; 8]);
                self.open_flow(token, session, goal, if server.vision.is_none() { UDP } else { SHARED }, true)?
            } else if self.flows.get(session.shared).is_some() {
                session.shared
            } else {
                id = Some(session.id);
                session.shared = self.open_flow(token, session, goal, SHARED, false)?;
                session.shared
            };
            let course = session.courses.get_mut(target).context("nobody knows it")?;
            course.flow = flow;
        }
        let course = session.courses.get_mut(target).context("nobody knows it")?;
        if self.flows.get(flow).is_some_and(|flow| flow.is_shared()) {
            ensure!(data.len() <= LARGEST, "it is too large: {} bytes", data.len());
            // Answers come from an address, so a name would not help the app.
            let name = course.target.name.clone().filter(|_| course.target.ip.is_none());
            let place = Target { name, ..course.target };
            self.enqueue(flow, data.len(), |queue| write_frame(queue, &place, id.as_ref(), data))
        } else {
            self.enqueue(flow, data.len(), |queue| {
                queue.extend_from_slice(&(data.len() as u16).to_be_bytes());
                queue.extend_from_slice(data);
            })
        }
    }

    fn open_flow(&mut self, near: Token, session: &Session, target: Target, command: u8, alone: bool) -> Result<Token> {
        let token = self.flows.reserve();
        let mut flow = Flow::new(token, Near::Session(near), session.door, session.client, target, self.now);
        (flow.alone, flow.server) = (alone, session.server.clone());
        if let Err(error) = self.send_to_server(&mut flow, command) {
            self.flows.release(token);
            return Err(error);
        }
        self.flows.put(token, Box::new(flow));
        Ok(token)
    }

    /// Has a flow send what `add` puts into its queue.
    pub fn enqueue(&mut self, token: Token, size: usize, add: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        let flow = self.flows.get(token).context("its flow is gone")?;
        ensure!(flow.queue.len() + size <= LONGEST_QUEUE, "the server is too slow");
        add(&mut flow.queue);
        flow.readable = true;
        if !mem::replace(&mut flow.queued, true) {
            self.again.push((FLOW, token));
        }
        Ok(())
    }

    /// Updates the DSCP/TOS value on the direct UDP socket for this session.
    pub fn note_tos(&mut self, token: Token, is_v6: bool, tos: u8) {
        if tos == 0 {
            return;
        }
        let Some(session) = self.sessions.get(token) else { return };
        let (slot, socket) =
            if is_v6 { (&mut session.tos_v6, &session.v6) } else { (&mut session.tos_v4, &session.v4) };
        if *slot != tos {
            *slot = tos;
            if let Some(socket) = socket {
                let val = i32::from(tos);
                let _ = if is_v6 {
                    sys::set(socket, libc::SOL_IPV6, libc::IPV6_TCLASS, &val)
                } else {
                    sys::set(socket, libc::SOL_IP, libc::IP_TOS, &val)
                };
            }
        }
    }

    fn send_directly(&mut self, token: Token, session: &mut Session, address: SocketAddr, data: &[u8]) -> Result<()> {
        let v6 = address.is_ipv6();
        let place = if v6 { &mut session.v6 } else { &mut session.v4 };
        if place.is_none() {
            let socket = core::datagram_socket(v6, &self.direct_options)?;
            let tos = if v6 { session.tos_v6 } else { session.tos_v4 };
            if tos != 0 {
                let val = i32::from(tos);
                let _ = if v6 {
                    sys::set(&socket, libc::SOL_IPV6, libc::IPV6_TCLASS, &val)
                } else {
                    sys::set(&socket, libc::SOL_IP, libc::IP_TOS, &val)
                };
            }
            self.epoll.add(&socket, sys::WHILE_IN, token.pack(if v6 { SESSION6 } else { SESSION4 }))?;
            *place = Some(socket);
        }
        place.as_ref().context("it has no socket")?.send_to(data, &address.into())?;
        self.direct.add(data.len(), 0);
        Ok(())
    }

    // Back to the apps

    /// The server has sent something for a session.
    pub fn datagrams(&mut self, flow: &mut Flow, session: Token, parts: &[libc::iovec]) -> Result<()> {
        let session = self.sessions.get(session).context("nobody waits for it")?;
        session.last = self.now;
        session.answered = true;
        let (back, client, shared) = (session.back, session.client, flow.is_shared());
        // Frames that are cut are put together. They have to stay where they are until they are sent.
        let mut cut: Vec<Vec<u8>> = Vec::new();
        let mut found = Vec::new();
        let usual = SocketAddr::new(flow.target.ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()), flow.target.port);
        let mut add = |frame: &[u8]| -> Result<()> {
            if let Some((from, data)) = read_frame(frame, shared)?.filter(|(_, data)| !data.is_empty()) {
                let addr = from.unwrap_or(usual);
                for course in session.courses.values_mut() {
                    if course.target.port == addr.port()
                        && (course.target.ip.is_none() || course.target.ip == Some(addr.ip()))
                    {
                        course.answered = true;
                        course.packets = course.packets.saturating_add(1);
                    }
                }
                found.push((addr, part(data)));
            }
            Ok(())
        };
        for piece in parts {
            let mut data = unsafe { sys::slice(piece) };
            while !flow.kept.is_empty() && !data.is_empty() {
                let size = frame_size(&flow.kept, shared)?;
                let count = (size - flow.kept.len()).min(data.len());
                flow.kept.extend_from_slice(&data[..count]);
                data = &data[count..];
                if frame_size(&flow.kept, shared)? == flow.kept.len() {
                    cut.push(mem::take(&mut flow.kept));
                    add(&cut[cut.len() - 1])?;
                }
            }
            while !data.is_empty() {
                let size = frame_size(data, shared)?;
                if size > data.len() {
                    flow.kept.extend_from_slice(data);
                    break;
                }
                add(&data[..size])?;
                data = &data[size..];
            }
        }
        self.hand_out(back, client, &found);
        Ok(())
    }

    /// Something has come in that did not go through the server.
    pub fn answered_directly(&mut self, token: Token, v6: bool) {
        let Some(mut session) = self.sessions.take(token) else { return };
        let place = if v6 { &mut session.v6 } else { &mut session.v4 };
        if let Some(socket) = place {
            let mut inbox = mem::take(&mut self.inbox);
            let mut batch = self.take_batch();
            stumble();
            match batch.receive(socket, &mut inbox, sys::SLOT) {
                Ok(count) => {
                    session.last = self.now;
                    session.answered = true;
                    let slots = (0..count).filter_map(|slot| batch.get(slot).map(|datagram| (slot, datagram)));
                    let found: Vec<_> = slots
                        .map(|(slot, datagram)| {
                            for course in session.courses.values_mut() {
                                if course.target.port == datagram.from.port()
                                    && (course.target.ip.is_none() || course.target.ip == Some(datagram.from.ip()))
                                {
                                    course.answered = true;
                                    course.packets = course.packets.saturating_add(1);
                                }
                            }
                            (datagram.from, part(&inbox[slot * sys::SLOT..][..datagram.size]))
                        })
                        .collect();
                    self.direct.add(0, found.iter().map(|(_, data)| data.iov_len).sum());
                    self.hand_out(session.back, session.client, &found);
                }
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ECONNREFUSED | libc::EMSGSIZE | libc::EHOSTUNREACH | libc::ENETUNREACH)
                    ) =>
                {
                    note!(Debug, "ignoring transient ICMP error for {}: {error}", session.client);
                }
                Err(error) => {
                    note!(Info, "no more answers for {}: {error}", session.client);
                    // The next datagram gets another one.
                    *place = None;
                }
            }
            self.batch = Some(batch);
            self.inbox = inbox;
        }
        self.sessions.put(token, session);
    }

    /// Gives datagrams to an app, those from the same place at once.
    fn hand_out(&mut self, back: Back, client: SocketAddr, mut found: &[(SocketAddr, libc::iovec)]) {
        while let Some((from, _)) = found.first() {
            let count = found.iter().take_while(|(other, _)| other == from).count();
            let (same, others) = found.split_at(count);
            let datagrams: Vec<_> = same.iter().map(|(_, data)| *data).collect();
            self.speak(back, client, *from, &datagrams);
            found = others;
        }
    }

    /// Sends datagrams to an app that come from `from`.
    pub fn speak(&mut self, back: Back, client: SocketAddr, from: SocketAddr, datagrams: &[libc::iovec]) {
        let result = match back {
            Back::Voice(mark) => self.voice(from, mark).and_then(|voice| {
                let datagrams: Vec<_> = datagrams.iter().map(|data| [*data, part(&[])]).collect();
                Ok(unsafe { sys::send_datagrams(&voice.socket, client, &datagrams) }?)
            }),
            Back::Relay(token) => self.relays.get(token).context("its socket is gone").and_then(|relay| {
                let head = if relay.line.is_some() { Vec::new() } else { socks_address([0; 3], from) };
                let datagrams: Vec<_> = datagrams.iter().map(|data| [part(&head), *data]).collect();
                Ok(unsafe { sys::send_datagrams(&relay.socket, client, &datagrams) }?)
            }),
            Back::Device => self
                .device
                .as_ref()
                .context("there is no device")
                .and_then(|device| device.speak_many(from, client, datagrams)),
        };
        if let Err(error) = result {
            note!(Info, "an answer of {from} to {client} gets lost: {error:#}");
        }
    }

    /// A socket that has the address `from`, which is not ours.
    fn voice(&mut self, from: SocketAddr, mark: u32) -> Result<&Voice> {
        if !self.voices.contains_key(&from) {
            if self.voices.len() >= VOICES {
                let mut times: Vec<_> = self.voices.values().map(|voice| voice.last).collect();
                times.sort_unstable();
                let middle = times[times.len() / 2];
                self.voices.retain(|_, voice| voice.last > middle);
            }
            let socket =
                Socket::new(Domain::for_address(from), Type::DGRAM.nonblocking().cloexec(), Some(Protocol::UDP))?;
            // Another process of ours may have the same one.
            socket.set_reuse_address(true)?;
            let _ = sys::set(&socket, libc::SOL_SOCKET, libc::SO_REUSEPORT, &1i32);
            sys::transparent(&socket, from.is_ipv6(), false)?;
            if mark != 0 {
                sys::set(&socket, libc::SOL_SOCKET, libc::SO_MARK, &mark)?;
            }
            socket.bind(&from.into())?;
            self.voices.insert(from, Voice { socket, last: self.now });
            self.keep_clean();
        }
        let now = self.now;
        let voice = self.voices.get_mut(&from).context("it is gone")?;
        voice.last = now;
        Ok(voice)
    }

    // Associations of SOCKS

    /// Opens a socket for the datagrams of an app that has asked for it over the connection `flow`.
    pub fn open_relay(&mut self, flow: &Flow) -> Result<(Token, SocketAddr)> {
        let Side::Socket(own) = flow.side()? else { bail!("it has no socket") };
        let own = SockRef::from(own).local_addr()?.as_socket().context("it has no address")?;
        let socket = Socket::new(Domain::for_address(own), Type::DGRAM.nonblocking().cloexec(), Some(Protocol::UDP))?;
        self.doors[flow.door].options.mark(&socket)?;
        // Nobody else may get the same port.
        socket.bind(&SocketAddr::new(own.ip(), 0).into())?;
        let _ = socket.set_recv_buffer_size(1 << 20);
        let address = socket.local_addr()?.as_socket().context("it has no address")?;
        let token = self.relays.reserve();
        if let Err(error) = self.epoll.add(&socket, sys::WHILE_IN, token.pack(RELAY)) {
            self.relays.release(token);
            return Err(error.into());
        }
        let is_private = !self.doors[flow.door].accounts.is_empty();
        let relay = Relay { socket, door: flow.door, client: None, is_private, line: None };
        self.relays.put(token, Box::new(relay));
        Ok((token, address))
    }

    /// Has a server carry datagrams of our own to `target`. They go into the socket that this returns.
    pub fn carry_datagrams(&mut self, server: Rc<Server>, target: Target) -> Result<Socket> {
        ensure!(!refuses(&server, target.port), "{} takes no datagrams to port {}", server.tag, target.port);
        let (own, socket) = Socket::pair(Domain::UNIX, Type::SEQPACKET.nonblocking().cloexec(), None)?;
        for end in [&own, &socket] {
            sys::hold_more(end, HELD_INSIDE);
        }
        let token = self.relays.reserve();
        if let Err(error) = self.epoll.add(&socket, sys::WHILE_IN, token.pack(RELAY)) {
            self.relays.release(token);
            return Err(error.into());
        }
        let line = Some((server, target));
        self.relays.put(token, Box::new(Relay { socket, door: 0, client: None, is_private: false, line }));
        self.keep_clean();
        Ok(own)
    }

    /// Sends a datagram of our own through the server that is there for it.
    fn carry(&mut self, relay: Token, server: &Rc<Server>, target: &Target, data: &[u8]) {
        let (back, nobody) = (Back::Relay(relay), SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
        let known = self.clients.get(&(relay, nobody)).copied().filter(|token| self.sessions.get(*token).is_some());
        let Some(token) = known.or_else(|| self.open_session(0, back, nobody)) else { return };
        let Some(mut session) = self.sessions.take(token) else { return };
        session.last = self.now;
        session.server.get_or_insert_with(|| server.clone());
        let new = || Course {
            road: Road::Proxy,
            target: target.clone(),
            flow: Token::default(),
            last: 0,
            answered: false,
            packets: 1,
        };
        session.courses.entry(target.clone()).or_insert_with(new).last = self.now;
        self.travel(token, &mut session, target, Road::Proxy, data);
        self.sessions.put(token, session);
    }

    /// Datagrams have come in at the socket of an association.
    pub fn relay(&mut self, token: Token) {
        let mut batch = self.take_batch();
        let mut inbox = mem::take(&mut self.inbox);
        let Some(relay) = self.relays.get(token) else {
            (self.batch, self.inbox) = (Some(batch), inbox);
            return;
        };
        let (door, line) = (relay.door, relay.line.clone());
        let count = batch.receive(relay, &mut inbox, sys::SLOT).unwrap_or_else(|error| {
            if line.is_none() {
                note!(Info, "datagrams of an association: {error}");
            }
            0
        });
        for slot in 0..count {
            if let Some((server, target)) = &line {
                match batch.measure(slot) {
                    // Nobody is at the other end any more.
                    Some((0, _)) => {
                        self.close_relay(token);
                        break;
                    }
                    Some((size, _)) => self.carry(token, server, target, &inbox[slot * sys::SLOT..][..size]),
                    None => {}
                }
                continue;
            }
            let Some(datagram) = batch.get(slot) else { continue };
            let Some(relay) = self.relays.get(token) else { break };
            if relay.is_private && *relay.client.get_or_insert(datagram.from) != datagram.from {
                continue;
            }
            let data = &inbox[slot * sys::SLOT..][..datagram.size];
            // Parts of datagrams that somebody has cut are of no use.
            let [0, 0, 0, rest @ ..] = data else { continue };
            if let Ok(Some((target, size))) = read_socks_address(rest) {
                self.datagram(door, Back::Relay(token), datagram.from, target, &rest[size..]);
            }
        }
        self.batch = Some(batch);
        self.inbox = inbox;
    }

    /// The app does not need an association any more.
    pub fn close_relay(&mut self, token: Token) {
        self.relays.release(token);
        let sessions: Vec<_> =
            self.clients.iter().filter(|((place, _), _)| *place == token).map(|(_, session)| *session).collect();
        for session in sessions {
            self.end_session(session, "the app needs it no more");
        }
    }

    // The end

    fn end_session(&mut self, token: Token, why: &'static str) {
        let Some(session) = self.sessions.take(token) else { return };
        self.sessions.release(token);
        self.clients.remove(&(session.back.place(), session.client));
        for flow in session.courses.values().map(|course| course.flow).chain([session.shared]) {
            self.finish(flow, why);
        }
    }

    /// Whether any session is still waiting for its first answer.
    pub fn has_unanswered_sessions(&mut self) -> bool {
        self.sessions.tokens().into_iter().any(|tok| self.sessions.get(tok).is_some_and(|s| !s.answered))
    }

    /// Ends what was quiet for long.
    pub fn sweep_sessions(&mut self) {
        let now = self.now;
        for token in self.sessions.tokens() {
            let Some(mut session) = self.sessions.take(token) else { continue };
            let mut last = session.last;
            let mut quiet = Vec::new();
            session.courses.retain(|_, course| {
                let mut used = course.last;
                if let Some(flow) = self.flows.get(course.flow) {
                    last = last.max(flow.last);
                    if !flow.is_shared() {
                        used = used.max(flow.last);
                    }
                }
                let stays = now - used < course_timeout(course);
                if !stays && course.flow != session.shared {
                    quiet.push(course.flow);
                }
                stays
            });
            let session_limit = if session.answered { QUIET } else { QUIET_SESSION_UNANSWERED };
            self.sessions.put(token, session);
            for flow in quiet {
                self.finish(flow, "it was quiet for too long");
            }
            if now - last > session_limit {
                self.end_session(token, "it was quiet for too long");
            }
        }
        self.voices.retain(|_, voice| now - voice.last < QUIET_VOICE);
        self.voices.shrink_to(64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_have_addresses() {
        let to = |ip: IpAddr| Target::at(ip, 443);
        let mut out = Vec::new();
        write_frame(&mut out, &to([1, 2, 3, 4].into()), Some(&[9; 8]), b"abc");
        assert_eq!(
            out,
            *b"\x00\x14\x00\x00\x01\x01\x02\x01\xbb\x01\x01\x02\x03\x04\x09\x09\x09\x09\x09\x09\x09\x09\x00\x03abc"
        );
        out.clear();
        write_frame(&mut out, &to([1, 2, 3, 4].into()), None, b"abc");
        assert_eq!(out, *b"\x00\x0c\x00\x00\x02\x01\x02\x01\xbb\x01\x01\x02\x03\x04\x00\x03abc");
        for end in 0..out.len() {
            assert!(frame_size(&out[..end], true).unwrap() > end, "{end}");
        }
        assert_eq!(frame_size(&[&out[..], b"more"].concat(), true).unwrap(), out.len());
        let (from, data) = read_frame(&out, true).unwrap().unwrap();
        assert_eq!((from, data), (Some("1.2.3.4:443".parse().unwrap()), &b"abc"[..]));

        let mapped: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        out.clear();
        write_frame(&mut out, &to(mapped), None, b"");
        assert_eq!(read_frame(&out, true).unwrap().unwrap().0, Some("1.2.3.4:443".parse().unwrap()));
    }

    #[test]
    fn frames_have_other_uses() {
        // Without an address, only a sign of life, one without a datagram, and the end.
        assert_eq!(read_frame(b"\x00\x04\x00\x00\x02\x01\x00\x01x", true).unwrap(), Some((None, &b"x"[..])));
        assert_eq!(read_frame(b"\x00\x04\x00\x00\x04\x01\x00\x01x", true).unwrap(), None);
        assert_eq!(frame_size(b"\x00\x04\x00\x00\x04\x00\x00\x01x", true).unwrap(), 6);
        assert_eq!(read_frame(b"\x00\x04\x00\x00\x04\x00", true).unwrap(), None);
        assert!(read_frame(b"\x00\x04\x00\x00\x03\x00", true).is_err());
        assert!(frame_size(b"\x00\x03", true).is_err());
        assert_eq!(frame_size(b"\x00", false).unwrap(), 2);
        assert_eq!(frame_size(b"\x00\x03ab", false).unwrap(), 5);
        assert_eq!(read_frame(b"\x00\x03abc", false).unwrap(), Some((None, &b"abc"[..])));
    }

    #[test]
    fn course_timeouts_adapt_to_traffic() {
        let make = |port, road, answered, packets| Course {
            road,
            target: Target::at(Ipv4Addr::new(1, 1, 1, 1).into(), port),
            flow: Token::default(),
            last: 0,
            answered,
            packets,
        };
        assert_eq!(course_timeout(&make(1234, Road::Proxy, false, 1)), QUIET_UNANSWERED);
        assert_eq!(course_timeout(&make(443, Road::Proxy, true, 10)), QUIET_QUIC);
        assert_eq!(course_timeout(&make(53, Road::Proxy, true, 2)), QUIET_SHORT);
        assert_eq!(course_timeout(&make(3478, Road::Proxy, true, 10)), QUIET_FLOW);
        assert_eq!(
            course_timeout(&make(3478, Road::Direct(SocketAddr::from((Ipv4Addr::LOCALHOST, 3478))), true, 10)),
            QUIET
        );
    }
}
