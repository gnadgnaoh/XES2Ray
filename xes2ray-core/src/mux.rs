//! Many connections of apps in one of VLESS, as mux.cool does it.
//!
//! What the server sees is a bus: a flow of our own that takes others along. Each rider is a flow of an app or of a
//! session, and has a seat with a number. What it says goes into frames with that number.
//!
//! There is no way to tell a server that it should wait with the data for one rider only. If an app takes nothing,
//! the whole bus has to wait for it. New flows take another bus then, and if it lasts too long, that app loses its
//! connection.

use std::collections::{HashMap, VecDeque};
use std::mem;
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use crate::config::{Server, number, only};
use crate::core::{BUS, Core, FLOW, Timer};
use crate::flow::{Flow, Near, SHARED, TCP, write_address};
use crate::note;
use crate::rescue::stumble;
use crate::route::Target;
use crate::slab::Token;
use crate::sys::{self, part};
use crate::upload::AFTER_UPLOAD;

/// So much of an upload goes into one frame, and so much gets on before it is the turn of somebody else.
const FRAME: usize = 8 << 10;
const TURN: usize = 4 * FRAME;
/// Nobody gets on while so much waits already.
const QUEUE: usize = 64 << 10;
/// What an app does not take is kept up to this. Then the bus waits.
const HELD: usize = 256 << 10;
/// Milliseconds that it waits for an app that takes nothing while others are behind it. Many of them give up after
/// ten seconds.
const BLOCKED: u64 = 8_000;
/// Milliseconds that it goes on without riders.
const EMPTY: u64 = 24_000;
/// No head of a frame is longer.
const LONGEST: usize = 512;

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const ALIVE: u8 = 4;
/// What the options of a frame say.
const DATA: u8 = 1;
const FAILED: u8 = 2;

const GONE: &str = "the connection that it shares with others is gone";

/// Which flows go together, and how many of them.
#[derive(Clone, Debug, PartialEq)]
pub struct Plan {
    tcp: Option<Size>,
    /// For datagrams. Without this they go along with the others.
    udp: Option<Size>,
    pub quic: Quic,
}

/// How many flows go together at once, and one after the other.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Size {
    seats: usize,
    rides: usize,
}

/// What happens to datagrams for HTTPS.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Quic {
    Refused,
    Together,
    Alone,
}

impl Plan {
    /// Reads `multiplex`. None if everybody goes alone.
    pub fn read(value: &Value) -> Result<Option<Self>> {
        let known = ["maxInnerConns", "xudpMaxInnerConns", "xudpProxyUDP443", "maxReuseTimes", "xudpMaxReuseTimes"];
        only(value, "multiplex", &known)?;
        let size = |seats: &str, rides: &str| -> Result<_> {
            let read = |name: &str| number(&value[name], 0).with_context(|| format!("multiplex.{name}"));
            let (seats, rides) = (read(seats)?, read(rides)?);
            // Nobody gets a number twice, and there are not more of them.
            let rides = if rides == 0 { 1024 } else { rides.min(u64::from(u16::MAX)) };
            Ok((seats > 0).then_some(Size { seats: seats as usize, rides: rides as usize }))
        };
        let (tcp, udp) = (size("maxInnerConns", "maxReuseTimes")?, size("xudpMaxInnerConns", "xudpMaxReuseTimes")?);
        let quic = match value["xudpProxyUDP443"].as_str().unwrap_or_default() {
            "" | "reject" => Quic::Refused,
            "allow" => Quic::Together,
            "skip" => Quic::Alone,
            other => bail!("multiplex.xudpProxyUDP443: nobody knows what {other} is"),
        };
        Ok((tcp.is_some() || udp.is_some()).then_some(Self { tcp, udp, quic }))
    }

    /// Whether connections of TCP go together.
    pub fn takes_streams(&self) -> bool {
        self.tcp.is_some()
    }

    fn size(&self, command: u8) -> Option<Size> {
        match command {
            TCP => self.tcp,
            SHARED => self.udp.or(self.tcp),
            _ => None,
        }
    }
}

/// A flow that takes others along.
pub struct Bus {
    server: Rc<Server>,
    size: Size,
    /// Whether it is only for datagrams.
    is_for_datagrams: bool,
    flow: Token,
    riders: HashMap<u16, Token>,
    /// The seat that was given last.
    last: u16,
    /// What the flow sends next. As long as that is too much, riders wait in a line.
    queue: Vec<u8>,
    /// Whether the flow will come soon to fetch that.
    queued: bool,
    line: VecDeque<Token>,
    frames: Frames,
    /// The rider for which it has to wait.
    blocked: Option<Token>,
    is_over: bool,
    pub timer: Timer,
}

impl Bus {
    pub fn timer(&mut self) -> &mut Timer {
        &mut self.timer
    }
}

/// Whether a flow goes to its server together with others.
pub fn is_rider(flow: &Flow, server: &Server) -> bool {
    !flow.alone && server.mux.as_ref().is_some_and(|plan| plan.size(flow.command).is_some())
}

/// Takes frames apart, wherever they are cut.
#[derive(Default)]
struct Frames {
    /// The head of a frame that is not complete.
    head: Vec<u8>,
    /// For whom the next bytes are, and how many.
    seat: u16,
    left: usize,
}

#[derive(Debug, PartialEq)]
enum News<'a> {
    /// Data for this rider comes next. This is what was in front of it.
    Head(u16, Vec<u8>),
    Data(u16, &'a [u8]),
    /// Nothing more comes for it, perhaps because something went wrong.
    End(u16, bool),
}

impl Frames {
    /// Reads the next piece. None if there is no more.
    fn next<'a>(&mut self, data: &mut &'a [u8]) -> Result<Option<News<'a>>> {
        while !data.is_empty() {
            if self.left > 0 {
                let (piece, rest) = data.split_at(self.left.min(data.len()));
                (*data, self.left) = (rest, self.left - piece.len());
                return Ok(Some(News::Data(self.seat, piece)));
            }
            let number = |head: &[u8], at: usize| usize::from(u16::from_be_bytes([head[at], head[at + 1]]));
            let mut size = 2;
            if self.head.len() >= 2 {
                size += number(&self.head, 0);
                ensure!((6..=2 + LONGEST).contains(&size), "a frame with a head of {} bytes", size - 2);
                if self.head.len() >= size && self.head[5] & DATA != 0 {
                    size += 2;
                }
            }
            if self.head.len() < size {
                let (piece, rest) = data.split_at((size - self.head.len()).min(data.len()));
                self.head.extend_from_slice(piece);
                *data = rest;
            }
            if self.head.len() < 6 || self.head.len() < 2 + number(&self.head, 0) {
                continue;
            }
            let has_data = self.head[5] & DATA != 0;
            let end = 2 + number(&self.head, 0);
            if has_data && self.head.len() < end + 2 {
                continue;
            }
            let head = mem::take(&mut self.head);
            let (seat, kind, options) = (number(&head, 2) as u16, head[4], head[5]);
            self.left = if has_data { number(&head, end) } else { 0 };
            // What is for nobody is left out.
            self.seat = if kind == KEEP { seat } else { 0 };
            match kind {
                KEEP if has_data => return Ok(Some(News::Head(seat, head))),
                END => return Ok(Some(News::End(seat, options & FAILED != 0))),
                NEW | KEEP | ALIVE => {}
                _ => bail!("an unknown kind of frame: {kind}"),
            }
        }
        Ok(None)
    }
}

/// Writes the head of a frame. The first one of a rider says where it goes.
fn write_head(out: &mut Vec<u8>, seat: u16, kind: u8, options: u8, target: Option<&Target>) {
    let start = out.len();
    let [high, low] = seat.to_be_bytes();
    out.extend_from_slice(&[0, 0, high, low, kind, options]);
    if let Some(target) = target {
        out.push(TCP);
        write_address(out, target);
    }
    let size = (out.len() - start - 2) as u16;
    out[start..start + 2].copy_from_slice(&size.to_be_bytes());
}

/// Puts what an app says into frames.
fn write_data(out: &mut Vec<u8>, seat: u16, first: Option<&Target>, data: &[u8]) {
    let mut first = first;
    if data.is_empty() && first.is_some() {
        return write_head(out, seat, NEW, 0, first);
    }
    for piece in data.chunks(FRAME) {
        let target = first.take();
        write_head(out, seat, if target.is_some() { NEW } else { KEEP }, DATA, target);
        out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
        out.extend_from_slice(piece);
    }
}

/// Puts the number of a seat into the frames of a session, which are complete and know nothing of it.
fn number_frames(mut frames: &mut [u8], seat: u16) {
    while let [first, second, high, low, ..] = frames {
        [*high, *low] = seat.to_be_bytes();
        let end = 2 + usize::from(u16::from_be_bytes([*first, *second]));
        let size = usize::from(u16::from_be_bytes([frames[end], frames[end + 1]]));
        frames = &mut frames[end + 2 + size..];
    }
}

impl Core {
    /// Finds a seat for a flow. If every bus is full, there will be one more.
    pub fn board(&mut self, flow: &mut Flow) -> Result<()> {
        let server = flow.server.clone().context("there is no server")?;
        let plan = server.mux.as_ref().context("it goes alone")?;
        let size = plan.size(flow.command).context("it goes alone")?;
        let is_for_datagrams = flow.command == SHARED && plan.udp.is_some();
        let has_room = |bus: &Bus| {
            Rc::ptr_eq(&bus.server, &server)
                && bus.is_for_datagrams == is_for_datagrams
                && bus.riders.len() < size.seats
                && usize::from(bus.last) < size.rides
                && bus.blocked.is_none()
                && !bus.is_over
        };
        let found = self
            .buses
            .tokens()
            .into_iter()
            .filter_map(|token| {
                let bus = self.buses.get(token)?;
                has_room(bus).then_some(((bus.queue.len() / 8192, bus.riders.len(), bus.last), token))
            })
            .min_by_key(|&(key, _)| key)
            .map(|(_, token)| token);
        let token = match found {
            Some(token) => token,
            None => self.open_bus(flow, &server, size, is_for_datagrams)?,
        };
        let bus = self.buses.get(token).context(GONE)?;
        bus.last += 1;
        bus.riders.insert(bus.last, flow.token);
        bus.timer.deadline = 0;
        (flow.bus, flow.seat) = (token, bus.last);
        Ok(())
    }

    fn open_bus(&mut self, first: &Flow, server: &Rc<Server>, size: Size, is_for_datagrams: bool) -> Result<Token> {
        let token = self.buses.reserve();
        let own = self.flows.reserve();
        // The usual name of such a connection.
        let target = Target::named("v1.mux.cool", 9527);
        let mut flow = Flow::new(own, Near::Bus(token, is_for_datagrams), first.door, first.client, target, self.now);
        (flow.server, flow.alone) = (Some(server.clone()), true);
        if let Err(error) = self.send_to_server(&mut flow, SHARED) {
            self.flows.release(own);
            self.buses.release(token);
            return Err(error);
        }
        self.flows.put(own, Box::new(flow));
        let bus = Bus {
            server: server.clone(),
            size,
            is_for_datagrams,
            flow: own,
            riders: HashMap::new(),
            last: 0,
            queue: Vec::new(),
            queued: false,
            line: VecDeque::new(),
            frames: Frames::default(),
            blocked: None,
            is_over: false,
            timer: Timer::default(),
        };
        self.buses.put(token, Box::new(bus));
        Ok(token)
    }

    /// Another server has taken the place of this one. Nobody gets on any more, nor changes to another bus.
    pub fn stop_buses(&mut self, server: &Rc<Server>) {
        for token in self.buses.tokens() {
            if let Some(bus) = self.buses.get(token).filter(|bus| Rc::ptr_eq(&bus.server, server)) {
                bus.is_over = true;
            }
        }
    }

    fn start_clock(&mut self, token: Token) {
        let Some(mut timer) = self.buses.get(token).map(|bus| mem::take(&mut bus.timer)) else { return };
        self.arm(&mut timer, BUS, token);
        if let Some(bus) = self.buses.get(token) {
            bus.timer = timer;
        }
    }

    /// Goes on with a rider for which something has changed.
    pub fn ride(&mut self, token: Token) {
        let Some(mut flow) = self.flows.take(token) else { return };
        stumble();
        match self.get_on(&mut flow) {
            Ok(()) => {
                let bus = flow.bus;
                self.flows.put(token, flow);
                // Only now, because it may be the next one itself.
                self.let_in(bus);
            }
            Err(error) => self.end(None, *flow, &error),
        }
    }

    fn get_on(&mut self, flow: &mut Flow) -> Result<()> {
        flow.queued = false;
        if flow.writable && !flow.pending.is_empty() {
            self.give(flow, &[])?;
            flow.last = self.now;
            if flow.held <= HELD / 2 {
                self.unblock(flow);
            }
        }
        if flow.bus == Token::default() {
            self.board(flow)?;
        }
        let mut said = 0;
        while !flow.uploaded && !flow.waiting {
            let bus = self.buses.get(flow.bus).context(GONE)?;
            if bus.queue.len() >= QUEUE || said >= TURN && !bus.line.is_empty() {
                flow.waiting = true;
                bus.line.push_back(flow.token);
                break;
            }
            if flow.is_shared() {
                // Whole frames with datagrams are ready.
                flow.readable = false;
                let mut frames = mem::take(&mut flow.queue);
                if !frames.is_empty() {
                    number_frames(&mut frames, flow.seat);
                    bus.queue.extend_from_slice(&frames);
                    self.depart(flow.bus);
                    self.note_sent(flow, &frames, frames.len());
                }
                break;
            }
            let mut count = None;
            if flow.readable {
                count = unsafe { flow.fetch(&[sys::room(&mut self.wire[..TURN])]) }?;
            }
            if count.is_none() && (flow.started || self.is_too_early(flow)) {
                break;
            }
            flow.uploaded = count == Some(0);
            let count = count.unwrap_or(0);
            let bus = self.buses.get(flow.bus).context(GONE)?;
            let first = (!flow.started).then_some(&flow.target);
            write_data(&mut bus.queue, flow.seat, first, &self.wire[..count]);
            self.depart(flow.bus);
            let wire = mem::take(&mut self.wire);
            self.note_sent(flow, &wire[..count], count);
            self.wire = wire;
            said += count;
        }
        Ok(())
    }

    /// The flow of a bus has something to send.
    fn depart(&mut self, token: Token) {
        if let Some(bus) = self.buses.get(token).filter(|bus| !bus.queued && !bus.queue.is_empty()) {
            bus.queued = true;
            self.again.push((FLOW, bus.flow));
        }
    }

    /// The flow of a bus has sent everything that it had. Perhaps there is more for it.
    pub fn has_left(&mut self, flow: &Flow) {
        if let Near::Bus(bus, _) = flow.near
            && flow.queue.is_empty()
            && self.buses.get(bus).is_some_and(|bus| !bus.queue.is_empty() || !bus.line.is_empty())
        {
            self.again.push((FLOW, flow.token));
        }
    }

    /// Gives the flow of a bus what it sends next, if it has nothing.
    pub fn load(&mut self, token: Token) {
        let Some(flow) = self.flows.get(token) else { return };
        let Near::Bus(token, _) = flow.near else { return };
        let Some(bus) = self.buses.get(token) else { return };
        bus.queued = false;
        // Otherwise it comes here again when it has sent what it has.
        if flow.queue.is_empty() {
            if !bus.queue.is_empty() {
                (flow.queue, flow.readable) = (mem::take(&mut bus.queue), true);
            }
            self.let_in(token);
        }
    }

    /// The first one in the line gets on, if there is room.
    fn let_in(&mut self, token: Token) {
        let Some(bus) = self.buses.get(token) else { return };
        while bus.queue.len() < QUEUE
            && let Some(rider) = bus.line.pop_front()
        {
            if let Some(flow) = self.flows.get(rider).filter(|flow| flow.bus == token) {
                flow.waiting = false;
                return self.again.push((FLOW, rider));
            }
        }
    }

    /// The bus does not wait for this rider any more.
    fn unblock(&mut self, rider: &Flow) {
        if let Some(bus) = self.buses.get(rider.bus).filter(|bus| bus.blocked == Some(rider.token)) {
            (bus.blocked, bus.timer.wake) = (None, 0);
            if let Some(flow) = self.flows.get(bus.flow) {
                flow.writable = true;
                self.again.push((FLOW, bus.flow));
            }
        }
    }

    /// A flow does not need its seat any more. The server hears that, unless it said so itself.
    pub fn get_off(&mut self, flow: &Flow) {
        self.unblock(flow);
        let Some(bus) = self.buses.get(flow.bus) else { return };
        if bus.riders.remove(&flow.seat).is_none() {
            return;
        }
        if flow.started {
            write_head(&mut bus.queue, flow.seat, END, if flow.uploaded { 0 } else { FAILED }, None);
        }
        if bus.riders.is_empty() {
            let is_over = bus.is_over || usize::from(bus.last) >= bus.size.rides;
            bus.timer.deadline = self.now + if is_over { 1 } else { EMPTY };
            self.start_clock(flow.bus);
        }
        self.depart(flow.bus);
        self.let_in(flow.bus);
    }

    /// Takes apart what comes from the server, and gives everyone their part. If somebody is full, the rest waits.
    pub fn unload(&mut self, flow: &mut Flow, token: Token, parts: &[libc::iovec]) -> Result<()> {
        if self.buses.get(token).context(GONE)?.blocked.is_some() {
            parts.iter().for_each(|part| flow.keep(unsafe { sys::slice(part) }));
            flow.writable = false;
            return Ok(());
        }
        let kept = flow.take_pending();
        let parts = parts.iter().map(|part| unsafe { sys::slice(part) });
        // What is for one of them, as long as it is only for that one.
        let (mut seat, mut found, mut heads) = (0, Vec::new(), Vec::new());
        for piece in kept.iter().map(|data| &data[..]).chain(parts) {
            let mut data = piece;
            while !data.is_empty() {
                let bus = self.buses.get(token).context(GONE)?;
                if bus.blocked.is_some() {
                    break;
                }
                let Some(news) = bus.frames.next(&mut data)? else { break };
                let (News::Head(next, _) | News::Data(next, _) | News::End(next, _)) = news;
                if next != seat {
                    self.hand_round(token, seat, &mem::take(&mut found));
                    seat = next;
                }
                match news {
                    News::Data(_, data) => found.push(part(data)),
                    News::Head(_, head) => {
                        // Where a datagram comes from is said there.
                        if self.is_session(token, seat) {
                            found.push(part(&head));
                            heads.push(head);
                        }
                    }
                    News::End(_, is_failed) => {
                        self.hand_round(token, seat, &mem::take(&mut found));
                        self.drop_off(token, seat, is_failed);
                    }
                }
            }
            flow.taken += (piece.len() - data.len()) as i64;
            if !data.is_empty() {
                flow.keep(data);
            }
        }
        self.hand_round(token, seat, &found);
        flow.writable = self.buses.get(token).is_none_or(|bus| bus.blocked.is_none());
        Ok(())
    }

    fn rider(&mut self, bus: Token, seat: u16) -> Option<Token> {
        self.buses.get(bus)?.riders.get(&seat).copied()
    }

    fn is_session(&mut self, bus: Token, seat: u16) -> bool {
        let rider = self.rider(bus, seat).and_then(|rider| self.flows.get(rider));
        rider.is_some_and(|flow| matches!(flow.near, Near::Session(_)))
    }

    /// Gives something to a rider.
    fn hand_round(&mut self, token: Token, seat: u16, parts: &[libc::iovec]) {
        if parts.is_empty() {
            return;
        }
        let Some(rider) = self.rider(token, seat) else { return };
        let Some(mut flow) = self.flows.take(rider) else { return };
        // Now it is too late to start again.
        flow.sent = None;
        flow.last = self.now;
        let size = sys::size(parts);
        flow.down += size as u64;
        if size > 0 {
            self.push_heard(&mut flow);
        }
        if flow.timer.deadline != 0 {
            flow.timer.deadline = self.now + AFTER_UPLOAD;
        }
        if let Err(error) = self.hand_in(&mut flow, parts) {
            return self.end(None, *flow, &error);
        }
        if flow.held > HELD
            && let Some(bus) = self.buses.get(token)
        {
            bus.blocked = Some(rider);
            bus.timer.wake = self.now + BLOCKED;
            self.start_clock(token);
        }
        self.flows.put(rider, flow);
    }

    /// The server has said everything to a rider.
    fn drop_off(&mut self, token: Token, seat: u16, is_failed: bool) {
        let Some(rider) = self.rider(token, seat) else { return };
        let Some(mut flow) = self.flows.take(rider) else { return };
        // The server knows it already.
        flow.started = false;
        self.get_off(&flow);
        (flow.bus, flow.rides, flow.waiting) = (Token::default(), false, false);
        let result = if is_failed {
            Err(anyhow::anyhow!("the server has lost the connection to there"))
        } else {
            (flow.downloaded, flow.uploaded) = (true, true);
            flow.queue = Vec::new();
            if flow.pending.is_empty() { self.complete(&mut flow) } else { Ok(()) }
        };
        match result {
            Ok(()) => self.flows.put(rider, flow),
            Err(error) => self.end(None, *flow, &error),
        }
    }

    /// It is time to see whether a bus is of use.
    pub fn look_after(&mut self, token: Token) {
        let Some(bus) = self.buses.get(token) else { return };
        if let Some(rider) = bus.blocked {
            if bus.riders.len() > 1 {
                note!(Warning, "an app does not take its data, and others wait behind it");
                self.abandon(rider);
            } else {
                bus.timer.wake = self.now + BLOCKED;
                self.start_clock(token);
            }
        } else if bus.riders.is_empty() {
            let flow = bus.flow;
            self.finish(flow, "nobody shares it any more");
        }
    }

    /// The flow of a bus has ended. Riders of whom the server knows nothing yet take another one.
    pub fn break_down(&mut self, token: Token, flow: Option<&Flow>, why: &anyhow::Error) {
        let Some(bus) = self.buses.take(token) else { return };
        self.buses.release(token);
        let is_new = bus.is_over || flow.is_none_or(|flow| !flow.started);
        let is_refused = flow.is_some_and(|flow| flow.downloaded);
        for rider in bus.riders.into_values() {
            let Some(mut rider) = self.flows.take(rider) else { continue };
            (rider.bus, rider.waiting) = (Token::default(), false);
            if !is_new && rider.begins_again(is_refused) {
                note!(Debug, "{} takes another connection: {why:#}", rider.target);
                self.again.push((FLOW, rider.token));
                self.flows.put(rider.token, rider);
            } else {
                self.end(None, *rider, why);
            }
        }
    }

    /// After a mistake some riders may be lost, or a whole bus.
    pub fn recover_buses(&mut self) {
        for token in self.buses.tokens() {
            let Some(bus) = self.buses.get(token) else { continue };
            let lost: Vec<_> =
                bus.riders.iter().filter(|(_, rider)| !self.flows.is_known(**rider)).map(|(seat, _)| *seat).collect();
            for seat in lost {
                bus.riders.remove(&seat);
                write_head(&mut bus.queue, seat, END, FAILED, None);
            }
            bus.line.retain(|rider| self.flows.is_known(*rider));
            bus.blocked = bus.blocked.filter(|rider| self.flows.is_known(*rider));
            let is_free = bus.blocked.is_none();
            if bus.riders.is_empty() && bus.timer.deadline == 0 {
                bus.timer.deadline = self.now + EMPTY;
            }
            match self.flows.get(bus.flow) {
                Some(flow) => flow.writable |= is_free,
                None => self.break_down(token, None, &anyhow::anyhow!(GONE)),
            }
        }
        for token in self.flows.tokens() {
            let Some(flow) = self.flows.get(token) else { continue };
            if flow.bus != Token::default() && !self.buses.is_known(flow.bus) {
                self.abandon(token);
            }
        }
    }

    /// Whom an app has to thank for it that `bus` keeps so much.
    pub fn culprit(&mut self, bus: Token) -> Option<Token> {
        self.buses.get(bus)?.blocked
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn flows_go_together_if_somebody_wants_that() {
        assert_eq!(Plan::read(&Value::Null).unwrap(), None);
        assert_eq!(Plan::read(&json!({ "maxInnerConns": 0, "xudpProxyUDP443": "allow" })).unwrap(), None);
        let plan = Plan::read(&json!({ "maxInnerConns": 8, "maxReuseTimes": 0 })).unwrap().unwrap();
        let size = Size { seats: 8, rides: 1024 };
        assert_eq!((plan.size(TCP), plan.size(SHARED), plan.size(2)), (Some(size), Some(size), None));
        assert_eq!(plan.quic, Quic::Refused);
        let own = json!({ "xudpMaxInnerConns": "4", "xudpMaxReuseTimes": 90_000, "xudpProxyUDP443": "skip" });
        let plan = Plan::read(&own).unwrap().unwrap();
        assert_eq!((plan.size(TCP), plan.size(SHARED)), (None, Some(Size { seats: 4, rides: 65535 })));
        assert_eq!(plan.quic, Quic::Alone);
        assert!(Plan::read(&json!({ "maxInnerConns": 1, "xudpProxyUDP443": "maybe" })).is_err());
        assert!(Plan::read(&json!({ "maxInnerConns": 1, "concurrency": 8 })).is_err());
    }

    /// Everything that `frames` finds, with neighbours put together.
    fn read(pieces: &[&[u8]]) -> Result<Vec<(u16, Vec<u8>)>> {
        let (mut frames, mut out) = (Frames::default(), Vec::<(u16, Vec<u8>)>::new());
        for piece in pieces {
            let mut data = *piece;
            while let Some(news) = frames.next(&mut data)? {
                match news {
                    News::Head(seat, head) => out.push((seat, vec![head[4]])),
                    News::Data(seat, data) => match out.last_mut().filter(|last| last.0 == seat) {
                        Some(last) => last.1.extend_from_slice(data),
                        None => out.push((seat, data.to_vec())),
                    },
                    News::End(seat, failed) => out.push((seat, vec![END, failed.into()])),
                }
            }
        }
        Ok(out)
    }

    #[test]
    fn frames_can_be_cut_anywhere() {
        let mut all = Vec::new();
        write_data(&mut all, 7, None, b"one");
        // A sign of life with data that is for nobody.
        write_head(&mut all, 9, ALIVE, DATA, None);
        all.extend_from_slice(b"\0\x02xx");
        write_data(&mut all, 258, None, b"two");
        write_head(&mut all, 7, KEEP, 0, None);
        write_head(&mut all, 7, END, FAILED, None);
        write_head(&mut all, 258, END, 0, None);
        let wanted = vec![
            (7, b"\x02one".to_vec()),
            (0, b"xx".to_vec()),
            (258, b"\x02two".to_vec()),
            (7, vec![END, 1]),
            (258, vec![END, 0]),
        ];
        for cut in 0..=all.len() {
            assert_eq!(read(&[&all[..cut], &all[cut..]]).unwrap(), wanted, "{cut}");
        }
        assert_eq!(read(&all.chunks(1).collect::<Vec<_>>()).unwrap(), wanted);
        assert!(read(&[&[0, 3, 0, 1, 2, 0]]).is_err());
        assert!(read(&[&[3, 0, 0, 1, 2, 0]]).is_err());
        assert!(read(&[&[0, 4, 0, 1, 9, 0]]).is_err());
    }

    #[test]
    fn the_first_frame_says_where_it_goes() {
        let target = Target::named("a.test", 443);
        let mut out = Vec::new();
        write_data(&mut out, 3, Some(&target), b"hello");
        assert_eq!(out, *b"\x00\x0f\x00\x03\x01\x01\x01\x01\xbb\x02\x06a.test\x00\x05hello");
        out.clear();
        write_data(&mut out, 3, Some(&target), b"");
        assert_eq!(out, *b"\x00\x0f\x00\x03\x01\x00\x01\x01\xbb\x02\x06a.test");
        out.clear();
        write_data(&mut out, 3, Some(&target), &[1; FRAME + 1]);
        assert_eq!(out.len(), 17 + 2 + FRAME + 6 + 2 + 1);
        assert_eq!(out[19 + FRAME..], *b"\x00\x04\x00\x03\x02\x01\x00\x01\x01");
        out.clear();
        write_data(&mut out, 3, None, b"");
        assert!(out.is_empty());
    }

    #[test]
    fn datagrams_get_the_number_of_their_seat() {
        let mut out = b"\x00\x04\x00\x00\x02\x01\x00\x03abc\x00\x05\x00\x00\x02\x01x\x00\x00".to_vec();
        number_frames(&mut out, 0x1234);
        assert_eq!(out, *b"\x00\x04\x12\x34\x02\x01\x00\x03abc\x00\x05\x12\x34\x02\x01x\x00\x00");
    }

    #[test]
    fn nonsense_is_no_problem() {
        let mut all = Vec::new();
        write_data(&mut all, 7, None, b"one");
        write_head(&mut all, 9, ALIVE, DATA, None);
        all.extend_from_slice(b"\0\x02xx");
        write_head(&mut all, 7, END, FAILED, None);
        // An answer to a datagram with the place it comes from.
        all.extend_from_slice(b"\0\x0c\0\x07\x02\x01\x02\0\x35\x01\x01\x01\x01\x01\0\x03abc");
        crate::nonsense::feed(20_000, &[&all], |data| {
            for size in [1, 7, 1000] {
                let _ = read(&data.chunks(size).collect::<Vec<_>>());
            }
        });
    }
}
