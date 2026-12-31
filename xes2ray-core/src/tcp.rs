//! The other end of connections that apps open through a [device](crate::device). This is as much of TCP as it
//! takes: apps always come to us, and at the other end is mostly the kernel of this phone.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::iter;
use std::mem;
use std::net::SocketAddr;
use std::ops::Range;
use std::rc::Rc;
use std::thread;

use crate::core::Timer;
use crate::device::Device;
use crate::ip;
use crate::slab::Token;
use crate::sys;

// What a segment is for.
pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
const PSH: u8 = 8;
pub const ACK: u8 = 16;

/// How long its header can be, and where that has the checksum.
pub const HEAD: usize = 60;
const SUM: usize = 16;

/// How much an app may say before somebody listens, and how much of that if there is a lot from others.
pub const WINDOW: usize = 256 << 10;
pub const NARROW: usize = 16 << 10;
/// An app that says more than this within so many milliseconds is a [talker](Device::window).
const MUCH: usize = 32 << 10;
pub const PERIOD: u64 = 100;
/// That is told in units of so many bits.
const SCALE: u8 = 3;
/// The same for what is on its way to an app.
const MOST: usize = 1 << 20;
const MODEST: usize = 64 << 10;
/// So much goes out before we know how fast that arrives.
const START: usize = 64 << 10;
/// Milliseconds after which something is said once more: at first, and later at least and at most.
const FIRST: u64 = 1_000;
const SHORTEST: u64 = 300;
const LONGEST: u64 = 60_000;
/// How often that happens without a sign of the app.
const TRIES: u8 = 8;
/// What nobody needs any more ends after so long: if the app does not take the rest, and if it only does not close it.
const LAST_WORDS: u64 = 300_000;
const FAREWELL: u64 = 60_000;
/// So many gaps there may be in what an app says, or hears.
const GAPS: usize = 64;

// What epoll would say.
const IN: u32 = libc::EPOLLIN as u32;
const OUT: u32 = libc::EPOLLOUT as u32;
const END: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
const GONE: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32;

pub struct Segment<'a> {
    number: u32,
    confirms: u32,
    pub flags: u8,
    window: u16,
    options: &'a [u8],
    data: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Returns also the ports.
    pub fn read(content: &'a [u8]) -> Option<(u16, u16, Self)> {
        let head: &[u8; 20] = content.first_chunk()?;
        let short = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
        let long = |at: usize| u32::from(short(at)) << 16 | u32::from(short(at + 2));
        let size = usize::from(head[12] >> 4) * 4;
        let (options, data) = (content.get(20..size)?, &content[size..]);
        let flags = head[13] & (FIN | SYN | RST | ACK);
        Some((short(0), short(2), Self { number: long(4), confirms: long(8), flags, window: short(14), options, data }))
    }

    fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// How many numbers it takes.
    fn size(&self) -> u32 {
        self.data.len() as u32 + u32::from(self.is(FIN)) + u32::from(self.is(SYN))
    }
}

/// What an app says about itself at first.
#[derive(Debug, PartialEq)]
struct Wishes {
    mss: Option<u16>,
    scale: Option<u8>,
    /// It wants to know what is there behind a gap.
    gaps: bool,
}

fn wishes(options: &[u8]) -> Wishes {
    let mut wishes = Wishes { mss: None, scale: None, gaps: false };
    for option in each(options) {
        match option {
            [2, 4, high, low] => wishes.mss = Some(u16::from_be_bytes([*high, *low])),
            [3, 3, scale] => wishes.scale = Some(*scale.min(&14)),
            [4, 2] => wishes.gaps = true,
            _ => {}
        }
    }
    wishes
}

/// What there is in the options of a segment.
fn each(mut options: &[u8]) -> impl Iterator<Item = &[u8]> {
    iter::from_fn(move || {
        while let [1, rest @ ..] = options {
            options = rest;
        }
        let size = usize::from(*options.get(1).filter(|_| options[0] != 0)?);
        let option = options.get(..size).filter(|option| option.len() >= 2)?;
        options = &options[size..];
        Some(option)
    })
}

/// How far one number is behind another one. After the largest they begin again.
fn after(one: u32, other: u32) -> i32 {
    one.wrapping_sub(other) as i32
}

/// The header of a segment without its checksum. Returns how long it is.
fn write(room: &mut [u8; HEAD], ports: [u16; 2], numbers: [u32; 2], flags: u8, window: u16, options: &[u8]) -> usize {
    let size = (20 + options.len()).next_multiple_of(4);
    room[..2].copy_from_slice(&ports[0].to_be_bytes());
    room[2..4].copy_from_slice(&ports[1].to_be_bytes());
    room[4..8].copy_from_slice(&numbers[0].to_be_bytes());
    room[8..12].copy_from_slice(&numbers[1].to_be_bytes());
    (room[12], room[13]) = ((size as u8 / 4) << 4, flags);
    room[14..16].copy_from_slice(&window.to_be_bytes());
    room[16..20].fill(0);
    // What is left over means nothing.
    room[20..size].fill(1);
    room[20..20 + options.len()].copy_from_slice(options);
    size
}

/// Tells an app that nobody knows its connection.
pub fn refuse(device: &Device, app: SocketAddr, other: SocketAddr, segment: &Segment) {
    if segment.is(RST) {
        return;
    }
    let (flags, numbers) = if segment.is(ACK) {
        (RST, [segment.confirms, 0])
    } else {
        (RST | ACK, [0, segment.number.wrapping_add(segment.size())])
    };
    let mut head = [0; HEAD];
    let size = write(&mut head, [other.port(), app.port()], numbers, flags, 0, &[]);
    device.write(other.ip(), app.ip(), ip::TCP, &head[..size], SUM, &[], usize::MAX);
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stage {
    /// The app has not confirmed yet that it hears us.
    Opening,
    Open,
    /// Nobody here needs it any more, but the app does not know everything yet.
    Left,
    Over,
}

/// What there is to tell about a stream.
#[derive(Debug, PartialEq)]
pub enum News {
    Nothing,
    /// An app has opened a connection, and somebody has to take it.
    Open,
    /// Epoll would say this to the one with this number.
    Events(u64, u32),
}

pub struct Stream {
    device: Rc<Device>,
    token: Token,
    pub app: SocketAddr,
    pub other: SocketAddr,
    /// When something has to be said once more, and when nobody waits any longer.
    pub timer: Timer,
    stage: Stage,
    /// Who hears from it, and what that is.
    owner: Option<u64>,
    news: u32,
    /// It has something to do at the end of this turn.
    is_busy: bool,
    /// The app hears a reset instead of an end.
    is_cut: bool,
    /// The app is gone, and why if nobody knows that yet.
    is_dead: bool,
    fate: Option<i32>,
    /// It is just being changed, and a mistake has cost it its owner.
    is_torn: bool,
    is_lost: bool,

    // What the app says
    /// The number that comes next, and the first one that is too many.
    next: u32,
    edge: u32,
    /// In which units the app hears that.
    own_scale: u8,
    /// What nobody has read yet, and what comes after a gap. Nothing of that is there twice.
    incoming: VecDeque<u8>,
    pieces: Vec<(u32, Vec<u8>)>,
    /// The number of the last one that has come there.
    latest: u32,
    /// The number of the end, if something before it is missing.
    last: Option<u32>,
    has_ended: bool,
    must_confirm: bool,
    /// How much there was in the last [`PERIOD`] in which it has said something, and which one that was.
    lately: (u64, usize),
    /// The app understands what we say about gaps.
    tells_gaps: bool,

    // What it hears
    /// The first number that it has not confirmed, the one that comes next, and the highest that there was.
    first: u32,
    sent: u32,
    highest: u32,
    /// Everything that it has not confirmed.
    kept: VecDeque<u8>,
    /// How much it wants to hear, in which units it says that, and in which segment that was.
    window: usize,
    scale: u8,
    told: u32,
    /// The most in one packet on its way, and what the device takes at once.
    mss: usize,
    largest: usize,
    clean_writes: u16,
    /// How much may be on its way so that nothing gets lost, and from where on this grows slowly.
    pace: usize,
    limit: usize,
    /// How often it has confirmed the same, and until where something had to be said once more because of that.
    repeats: u8,
    recovers: Option<u32>,
    /// What it has got behind a gap, from the first to the last, and until where gaps were filled since then.
    there: Vec<(u32, u32)>,
    filled: u32,
    /// Until where everything is said once more, because nothing was confirmed for too long.
    again: Option<u32>,
    /// How long it takes until something is confirmed: the last time, on average, and how much that differs.
    took: u64,
    min_took: u64,
    delay: Option<(u64, u64)>,
    timed: Option<(u32, u64)>,
    patience: u64,
    /// How often something was said once more since the last progress, and since the last sign of the app.
    tries: u8,
    silence: u8,
    /// Somebody has more for it.
    wants_room: bool,
    /// Nothing more comes, and the app knows that.
    ends: bool,
    is_known: bool,
    /// How much of what the device holds is from here.
    counted: usize,
    /// RFC 5961 §7 challenge ACK window start (ms) and burst count.
    challenge_ack: (u64, u8),
}

impl Stream {
    /// An app wants to have a connection. `first` is any number.
    pub fn new(
        device: Rc<Device>,
        token: Token,
        app: SocketAddr,
        other: SocketAddr,
        segment: &Segment,
        first: u32,
    ) -> Self {
        let wishes = wishes(segment.options);
        let (next, sent) = (segment.number.wrapping_add(1), first.wrapping_add(1));
        let mss = usize::from(wishes.mss.unwrap_or(if app.is_ipv4() { 536 } else { 1220 })).max(88);
        let mss = mss.min(device.mss(app.is_ipv6()));
        let mut stream = Self {
            token,
            app,
            other,
            timer: Timer::default(),
            stage: Stage::Opening,
            owner: None,
            news: 0,
            is_busy: false,
            is_cut: false,
            is_dead: false,
            fate: None,
            is_torn: false,
            is_lost: false,
            next,
            edge: next.wrapping_add(0xffff),
            own_scale: if wishes.scale.is_some() { SCALE } else { 0 },
            incoming: VecDeque::new(),
            pieces: Vec::new(),
            latest: 0,
            last: None,
            has_ended: false,
            must_confirm: false,
            lately: (0, 0),
            tells_gaps: wishes.gaps,
            first: sent,
            sent,
            highest: sent,
            kept: VecDeque::new(),
            window: segment.window.into(),
            scale: wishes.scale.unwrap_or(0),
            told: segment.number,
            mss,
            largest: device.largest(mss),
            clean_writes: 0,
            pace: START.max(10 * mss),
            limit: MOST,
            repeats: 0,
            recovers: None,
            there: Vec::new(),
            filled: sent,
            again: None,
            took: 0,
            min_took: u64::MAX,
            delay: None,
            timed: Some((sent, device.now.get())),
            patience: FIRST,
            tries: 0,
            silence: 0,
            wants_room: false,
            ends: false,
            is_known: false,
            counted: 0,
            challenge_ack: (0, 0),
            device,
        };
        stream.greet();
        stream.mark();
        stream
    }

    fn now(&self) -> u64 {
        self.device.now.get()
    }

    /// Has the device give it a turn before we wait for something new.
    fn mark(&mut self) {
        if !mem::replace(&mut self.is_busy, true) {
            self.device.busy.borrow_mut().push(self.token);
        }
    }

    fn tell(&mut self, news: u32) {
        if self.news == 0 {
            self.device.heard.borrow_mut().push(self.token);
        }
        self.news |= news;
    }

    /// What has happened since the last time.
    pub fn news(&mut self) -> News {
        let news = mem::take(&mut self.news);
        match (self.stage, self.owner) {
            (Stage::Open, None) if self.is_dead => {
                // It was gone before anybody has seen it.
                self.stage = Stage::Over;
                self.mark();
                News::Nothing
            }
            (Stage::Open, None) => News::Open,
            (Stage::Open, Some(owner)) => News::Events(owner, news),
            _ => News::Nothing,
        }
    }

    // To the app

    /// Answers the first segment.
    fn greet(&mut self) {
        let mss = (self.device.mss(self.app.is_ipv6()) as u16).to_be_bytes();
        let mut options = vec![2, 4, mss[0], mss[1]];
        if self.own_scale > 0 {
            options.extend([1, 3, 3, self.own_scale]);
        }
        if self.tells_gaps {
            options.extend([1, 1, 4, 2]);
        }
        self.write(SYN | ACK, self.first.wrapping_sub(1), 0xffff, &options, 0..0);
        self.timer.wake = self.now() + (FIRST << self.tries);
    }

    /// Sends a segment with a part of what is kept. Returns whether the kernel has taken it.
    fn write(&mut self, flags: u8, number: u32, window: u16, options: &[u8], data: Range<usize>) -> bool {
        let mut head = [0; HEAD];
        let ports = [self.other.port(), self.app.port()];
        let size = write(&mut head, ports, [number, self.next], flags, window, options);
        let (front, back) = self.kept.as_slices();
        let is_front = data.start.min(front.len())..data.end.min(front.len());
        let is_back = data.start.max(front.len()) - front.len()..data.end.max(front.len()) - front.len();
        let parts = [&front[is_front], &back[is_back]];
        self.device.write(self.other.ip(), self.app.ip(), ip::TCP, &head[..size], SUM, &parts, self.mss)
    }

    /// The same, which also confirms what the app has said, and tells how much more that may be.
    fn say(&mut self, flags: u8, number: u32, data: Range<usize>) -> bool {
        let (edge, step) = (self.next_edge(), self.mss.min(self.widest() / 2));
        let grown = after(edge, self.edge);
        // What was allowed stays allowed. Small steps would have the app send small segments.
        if grown >= step as i32 || grown > 0 && self.incoming.is_empty() {
            self.edge = edge;
        }
        let window = (after(self.edge, self.next).max(0) >> self.own_scale).min(0xffff) as u16;
        let tells_gaps = self.tells_gaps && !self.pieces.is_empty() && data.is_empty();
        let options = if tells_gaps { self.gaps() } else { Vec::new() };
        self.must_confirm = false;
        self.write(flags | ACK, number, window, &options, data)
    }

    /// How much the app may say if nothing of it waits.
    fn widest(&self) -> usize {
        self.device.window().min(0xffff << self.own_scale)
    }

    /// Until where the app could go on now.
    fn next_edge(&self) -> u32 {
        let room = self.widest().saturating_sub(self.incoming.len()) >> self.own_scale << self.own_scale;
        self.next.wrapping_add(room as u32)
    }

    /// Tells which parts are there already, first of all the one that has grown last.
    fn gaps(&self) -> Vec<u8> {
        let is_latest = |(start, data): &&(u32, Vec<u8>)| self.latest.wrapping_sub(*start) < data.len() as u32;
        let (first, others): (Vec<_>, Vec<_>) = self.pieces.iter().partition(is_latest);
        let mut options = vec![1, 1, 5, 0];
        for (start, data) in first.into_iter().chain(others).take(4) {
            options.extend(start.to_be_bytes());
            options.extend(start.wrapping_add(data.len() as u32).to_be_bytes());
        }
        options[3] = options.len() as u8 - 2;
        options
    }

    /// How much is on its way, or was lost there. The end counts, too.
    fn flight(&self) -> usize {
        self.sent.wrapping_sub(self.first) as usize
    }

    /// How much more it can hear, if that is worth it.
    fn room(&self) -> usize {
        let most = self.window.min(self.pace).min(if self.device.is_full() { MODEST } else { MOST });
        let room = most.saturating_sub(self.kept.len());
        if self.kept.is_empty() || room >= self.mss.max(most / 2) { room } else { 0 }
    }

    /// Says what may be on its way by now. Without `everything` only as much at once as the device takes.
    fn push(&mut self, everything: bool) {
        loop {
            let done = self.flight();
            let left = self.kept.len().saturating_sub(done);
            let count = left.min(self.window.min(self.pace).saturating_sub(done)).min(self.largest);
            let is_enough = if everything { count == left || count >= self.mss || done == 0 } else { false };
            // Kernels before 6.16 throw away an end for which they have no room.
            let is_last = self.ends && !self.is_known && done + count == self.kept.len() && self.window > done;
            if !is_last && (count == 0 || !is_enough && count < self.largest) {
                return;
            }
            let flags = if is_last { FIN } else { 0 } | if count > 0 && count == left { PSH } else { 0 };
            if !self.say(flags, self.sent, done..done + count) && count > self.mss {
                // The kernel has no piece of memory of that size, but it has smaller ones.
                self.largest = self.mss;
                self.clean_writes = 0;
                continue;
            }
            let max_largest = self.device.largest(self.mss);
            if count >= self.largest && self.largest < max_largest {
                self.clean_writes = self.clean_writes.saturating_add(1);
                if self.clean_writes >= 16 {
                    self.largest = (self.largest * 2).min(max_largest);
                    self.clean_writes = 0;
                }
            }
            self.sent = self.sent.wrapping_add(count as u32 + u32::from(is_last));
            if after(self.sent, self.highest) > 0 {
                self.highest = self.sent;
                // What was said twice does not tell how long it takes.
                let now = self.now();
                self.timed.get_or_insert((self.sent, now));
            }
        }
    }

    /// Says the first segment once more that was not confirmed.
    fn repeat(&mut self) {
        self.timed = None;
        let count = self.kept.len().min(self.mss);
        let is_last = self.flight() > self.kept.len() && count == self.kept.len();
        self.say(if is_last { FIN } else { 0 } | if count > 0 { PSH } else { 0 }, self.first, 0..count);
    }

    // From the app

    /// Whether a segment is for this stream, and not for one that comes after it.
    pub fn takes(&self, segment: &Segment) -> bool {
        let is_new = segment.flags == SYN && segment.number.wrapping_add(1) != self.next;
        !self.is_dead && self.stage != Stage::Over && (!is_new || self.stage == Stage::Open)
    }

    /// Another one takes its place.
    pub fn give_way(&mut self) {
        if self.stage != Stage::Open {
            self.stage = Stage::Over;
            self.mark();
        }
    }

    fn challenge_ack(&mut self) {
        let now = self.now();
        if self.challenge_ack.0 == 0 || now.saturating_sub(self.challenge_ack.0) >= 1_000 {
            self.challenge_ack = (now, 1);
            self.must_confirm = true;
        } else if self.challenge_ack.1 < 10 {
            self.challenge_ack.1 += 1;
            self.must_confirm = true;
        }
    }

    pub fn hear(&mut self, segment: &Segment) {
        self.mark();
        let place = after(segment.number, self.next);
        let is_early = place > 0 && after(segment.number, self.edge) > 0;
        if segment.is(RST) {
            // Only the app knows the right number.
            return if place == 0 {
                self.fail(libc::ECONNRESET)
            } else if place > 0 && !is_early {
                self.challenge_ack();
            };
        }
        if segment.is(SYN) {
            return if self.stage == Stage::Opening { self.greet() } else { self.challenge_ack() };
        }
        if !segment.is(ACK) {
            return;
        }
        if self.stage == Stage::Opening {
            if segment.confirms != self.first {
                return refuse(&self.device, self.app, self.other, segment);
            }
            if place != 0 {
                self.must_confirm = true;
                return;
            }
            if let Some((_, since)) = self.timed.take().filter(|_| self.tries == 0) {
                self.measure(self.now() - since);
            }
            (self.stage, self.timer.wake, self.tries) = (Stage::Open, 0, 0);
            self.tell(OUT);
        }
        if is_early || after(segment.confirms, self.highest) > 0 {
            self.must_confirm = true;
            return;
        }
        self.silence = 0;
        self.confirmed(segment);
        if segment.size() > 0 {
            self.take(segment.number, segment.data, segment.is(FIN));
        } else if place != 0 {
            // It only wants to know whether we are still there.
            self.must_confirm = true;
        }
    }

    /// The app tells what it has heard, and how much more it wants to hear.
    fn confirmed(&mut self, segment: &Segment) {
        let now = self.now();
        let count = after(segment.confirms, self.first);
        let window = usize::from(segment.window) << self.scale;
        let arrived = self.learn(segment, count.max(0) as u32);
        if count > 0 {
            let count = count as usize;
            let data = count.min(self.kept.len());
            self.kept.drain(..data);
            // The end is the last number of all.
            self.is_known |= count > data;
            self.first = segment.confirms;
            if after(self.first, self.sent) > 0 {
                self.sent = self.first;
            }
            self.again = self.again.filter(|end| after(self.first, *end) < 0);
            if let Some((_, since)) = self.timed.take_if(|(number, _)| after(segment.confirms, *number) >= 0) {
                self.measure(now - since);
            }
            self.speed_up(count, arrived);
            (self.tries, self.timer.wake) = (0, 0);
            if self.stage == Stage::Left {
                self.set_deadline();
            }
        } else if count == 0 && self.flight() > 0 && (arrived > 0 || segment.size() == 0 && window == self.window) {
            self.slow_down(arrived);
        }
        if count >= 0 && after(segment.number, self.told) >= 0 {
            if self.window == 0 && window > 0 && self.flight() == 0 {
                // Until now we have only asked for room, and less and less often.
                (self.tries, self.timer.wake) = (0, 0);
            }
            (self.window, self.told) = (window, segment.number);
        }
        if self.wants_room && self.room() > 0 {
            self.wants_room = false;
            self.tell(OUT);
        }
    }

    /// Finds out what has arrived behind gaps, if the app confirms `count` more. Returns how much there is altogether that
    /// we did not know.
    fn learn(&mut self, segment: &Segment, count: u32) -> usize {
        if self.there.is_empty() && segment.options.is_empty() {
            return count as usize;
        }
        let (known, first) = (self.arrived(), self.first.wrapping_add(count));
        self.there.retain(|(start, _)| after(*start, first) > 0);
        for option in each(segment.options).filter(|option| option[0] == 5) {
            for place in option[2..].as_chunks::<8>().0 {
                let both = u64::from_be_bytes(*place);
                let (mut start, mut end) = ((both >> 32) as u32, both as u32);
                // It may be an old one, or say what has come twice.
                let [from, to, all] = [start, end, self.highest].map(|place| place.wrapping_sub(first));
                if from == 0 || from >= to || to > all {
                    continue;
                }
                self.there.retain(|(other, last)| {
                    let is_apart = after(*other, end) > 0 || after(start, *last) > 0;
                    if !is_apart {
                        start = if after(*other, start) < 0 { *other } else { start };
                        end = if after(*last, end) > 0 { *last } else { end };
                    }
                    is_apart
                });
                let at = self.there.partition_point(|(other, _)| after(*other, start) < 0);
                if self.there.len() < GAPS {
                    self.there.insert(at, (start, end));
                }
            }
        }
        (count as usize + self.arrived()).saturating_sub(known)
    }

    /// How much there is behind gaps.
    fn arrived(&self) -> usize {
        self.there.iter().map(|(start, end)| end.wrapping_sub(*start) as usize).sum()
    }

    /// The next segment that is missing in front of something that has arrived.
    fn gap(&self) -> Option<(u32, usize)> {
        let mut start = if after(self.filled, self.first) > 0 { self.filled } else { self.first };
        for (there, end) in &self.there {
            match after(*there, start) {
                missing @ 1.. => return Some((start, self.mss.min(missing as usize))),
                _ if after(*end, start) > 0 => start = *end,
                _ => {}
            }
        }
        None
    }

    /// Learns how long the app takes to confirm something, as in RFC 6298.
    fn measure(&mut self, time: u64) {
        self.took = time;
        self.min_took = self.min_took.min(time);
        // Eighths and quarters of a millisecond.
        let (delay, differs) = match self.delay {
            None => (8 * time, 2 * time),
            Some((delay, differs)) => (delay - delay / 8 + time, differs - differs / 4 + (delay / 8).abs_diff(time)),
        };
        self.delay = Some((delay, differs));
        self.patience = (delay / 8 + differs).clamp(SHORTEST, LONGEST);
    }

    /// So much more is confirmed, and so much has `arrived` that we did not know.
    fn speed_up(&mut self, count: usize, arrived: usize) {
        let late = if self.min_took == u64::MAX { 60 } else { (2 * self.min_took + 25).max(60) };
        let stalled = self.pace > 4 * self.mss && self.took > late;
        match self.recovers {
            Some(end) if after(self.first, end) < 0 => {
                self.pace = self.pace.saturating_sub(count).max(self.limit.max(2 * self.mss));
                // Without gaps we know about each of them when something has come after it.
                return self.mend(if self.there.is_empty() { 0 } else { arrived });
            }
            Some(_) => (self.pace, self.recovers) = (self.limit, None),
            // It says nothing about the way if there was not much on it.
            None if self.flight() + count < self.pace / 2 || stalled => {}
            None if self.pace < self.limit => self.pace += count,
            None => self.pace += (self.mss * count / self.pace).max(1),
        }
        (self.repeats, self.pace) = (0, self.pace.min(MOST));
    }

    /// The app confirms the same as before, because something has come after a gap. So much of that is new.
    fn slow_down(&mut self, arrived: usize) {
        if self.recovers.is_some() {
            return self.mend(arrived);
        }
        if self.again.is_some() {
            // It gets some things twice.
            return;
        }
        self.repeats = self.repeats.saturating_add(1);
        let there = self.arrived();
        // If only one is missing, nothing more tells us.
        if self.repeats >= 3 || there >= 3 * self.mss || there > 0 && there + self.mss >= self.flight() {
            self.limit = (self.flight() / 2).max(2 * self.mss);
            (self.recovers, self.filled) = (Some(self.highest), self.first);
            self.pace = if there > 0 { self.flight() } else { self.limit + 2 * self.mss };
            self.mend(there);
        }
    }

    /// Something was lost. For all that has arrived since the last time half as much goes out, and first of all what is
    /// missing.
    fn mend(&mut self, arrived: usize) {
        let mut room = self.mss.max(arrived / 2);
        if self.there.is_empty() && after(self.filled, self.first) <= 0 {
            // The app does not tell what is missing, but that begins here.
            self.repeat();
            self.filled = self.first.wrapping_add(self.mss as u32);
        }
        while room > 0
            && let Some((start, count)) = self.gap()
        {
            let at = start.wrapping_sub(self.first) as usize;
            self.timed = None;
            self.say(PSH, start, at..at + count);
            self.filled = start.wrapping_add(count as u32);
            room = room.saturating_sub(count);
        }
        self.pace = (self.pace + room).min(MOST);
    }

    /// Takes what comes next, and keeps what comes after a gap.
    fn take(&mut self, number: u32, data: &[u8], is_last: bool) {
        self.must_confirm = true;
        let known = after(self.next, number).max(0) as usize;
        if self.has_ended || known > data.len() || known == data.len() && !is_last {
            return;
        }
        let (number, data) = (number.wrapping_add(known as u32), &data[known..]);
        let room = after(self.edge, number).max(0) as usize;
        let (data, is_last) = if room < data.len() { (&data[..room], false) } else { (data, is_last) };
        if self.stage == Stage::Left && !data.is_empty() {
            // Nobody will ever read this.
            self.say(RST, self.highest, 0..0);
            return self.stage = Stage::Over;
        }
        if is_last {
            self.last = Some(number.wrapping_add(data.len() as u32));
        }
        if number != self.next {
            self.keep(number, data);
            // From this the app finds out what is missing, and that has to be soon.
            self.say(0, self.highest, 0..0);
            return;
        }
        self.add(data);
        while let Some(at) = self.pieces.iter().position(|(start, _)| after(*start, self.next) <= 0) {
            let (start, piece) = self.pieces.swap_remove(at);
            let known = self.next.wrapping_sub(start) as usize;
            self.add(piece.get(known..).unwrap_or_default());
        }
        if self.last == Some(self.next) {
            (self.has_ended, self.next) = (true, self.next.wrapping_add(1));
            self.tell(END);
        }
    }

    fn add(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.incoming.is_empty() {
            self.device.lend(&mut self.incoming);
        }
        self.incoming.extend(data);
        self.next = self.next.wrapping_add(data.len() as u32);
        self.tell(IN);
        let period = self.now() / PERIOD;
        let before = if self.lately.0 == period { self.lately.1 } else { 0 };
        self.lately = (period, before + data.len());
        if before < MUCH && self.lately.1 >= MUCH {
            self.device.hear_talker();
        }
    }

    /// Keeps what comes after a gap, trimming partial overlaps.
    fn keep(&mut self, mut number: u32, mut data: &[u8]) {
        self.latest = number;
        if let Some(last) = self.last {
            let max_len = after(last, number).max(0) as usize;
            if max_len < data.len() {
                data = &data[..max_len];
            }
        }
        if data.is_empty() {
            return;
        }
        let end_of = |start: u32, piece: &[u8]| start.wrapping_add(piece.len() as u32);
        let full_end = number.wrapping_add(data.len() as u32);
        // Drop any existing OOO pieces completely covered by the incoming segment.
        self.pieces
            .retain(|(start, piece)| !(after(*start, number) >= 0 && after(full_end, end_of(*start, piece)) >= 0));
        for &(start, ref piece) in &self.pieces {
            let piece_end = end_of(start, piece);
            let end = number.wrapping_add(data.len() as u32);
            if after(start, end) >= 0 || after(number, piece_end) >= 0 {
                continue;
            }
            if after(number, start) >= 0 && after(piece_end, end) >= 0 {
                return;
            }
            if after(number, start) >= 0 {
                let skip = piece_end.wrapping_sub(number) as usize;
                if skip >= data.len() {
                    return;
                }
                number = piece_end;
                data = &data[skip..];
            } else if after(end, piece_end) <= 0 {
                let keep = start.wrapping_sub(number) as usize;
                if keep == 0 {
                    return;
                }
                data = &data[..keep];
            } else {
                return;
            }
        }
        if data.is_empty() {
            return;
        }
        if let Some((_, piece)) = self.pieces.iter_mut().find(|(start, piece)| end_of(*start, piece) == number) {
            piece.extend_from_slice(data);
        } else if self.pieces.len() < GAPS {
            self.pieces.push((number, data.to_vec()));
        }
    }

    // Time

    /// Something was not confirmed in time, or nobody waits any longer.
    pub fn tick(&mut self) {
        let now = self.now();
        self.mark();
        if self.timer.deadline != 0 && now >= self.timer.deadline {
            if !self.is_known {
                self.say(RST, self.highest, 0..0);
            }
            return self.stage = Stage::Over;
        }
        if self.timer.wake == 0 || now < self.timer.wake || self.stage == Stage::Over {
            return;
        }
        // If there is still something to wait for, this begins again at the end of the turn.
        self.timer.wake = 0;
        (self.tries, self.silence) = (self.tries.saturating_add(1), self.silence.saturating_add(1));
        match self.stage {
            Stage::Opening if self.tries > 3 => self.stage = Stage::Over,
            Stage::Opening => self.greet(),
            _ if self.silence > TRIES => self.fail(libc::ETIMEDOUT),
            _ => {
                if self.flight() > 0 {
                    // Perhaps everything is lost, or it was too large.
                    self.limit = (self.flight() / 2).max(2 * self.mss);
                    (self.pace, self.largest) = (self.mss, self.device.largest_again(self.mss));
                    self.clean_writes = 0;
                    // RFC 6298 §5.7: clear RTT estimate after repeated RTOs so we don't stay stuck stalled.
                    if self.tries >= 3 {
                        self.delay = None;
                        self.min_took = u64::MAX;
                    }
                }
                (self.recovers, self.repeats, self.timed) = (None, 0, None);
                // An app may forget what comes after a gap.
                self.there.clear();
                self.again = Some(self.highest).filter(|end| after(self.first, *end) < 0);
                self.sent = self.first;
                self.push(true);
                if self.flight() == 0 {
                    // This has the app tell how much it wants to hear by now.
                    self.say(0, self.first.wrapping_sub(1), 0..0);
                }
            }
        }
    }

    /// How long to wait for an app when nobody here needs the stream any more.
    fn set_deadline(&mut self) {
        self.timer.deadline = self.now() + if self.is_known { FAREWELL } else { LAST_WORDS };
    }

    /// It cannot go on.
    fn fail(&mut self, why: i32) {
        (self.is_dead, self.fate, self.timer.wake) = (true, Some(why), 0);
        (self.kept, self.pieces, self.sent) = (VecDeque::new(), Vec::new(), self.first);
        if self.stage == Stage::Open {
            self.tell(GONE);
        } else {
            self.stage = Stage::Over;
        }
    }

    /// Does what can wait until everything else is done, so that it needs few packets. Returns whether it goes on.
    pub fn settle(&mut self) -> bool {
        self.is_busy = false;
        if matches!(self.stage, Stage::Open | Stage::Left) && !self.is_dead {
            self.push(true);
        }
        for buffer in [&mut self.incoming, &mut self.kept] {
            if buffer.is_empty() {
                self.device.take_back(buffer);
            }
        }
        let is_wider = {
            let (grown, left) = (after(self.next_edge(), self.edge), after(self.edge, self.next));
            let is_much = grown >= (2 * self.mss).min(self.widest() / 2) as i32;
            let is_little = left < (self.widest() / 5).max(2 * self.mss) as i32;
            is_much && is_little && self.stage == Stage::Open && !self.has_ended
        };
        if !self.is_dead && (self.must_confirm || is_wider) {
            self.say(0, self.highest, 0..0);
        }
        if self.stage == Stage::Left && self.has_ended && self.is_known {
            self.stage = Stage::Over;
        }
        let pieces: usize = self.pieces.iter().map(|(_, piece)| piece.len()).sum();
        let held = self.incoming.len() + self.kept.len() + pieces;
        self.device.held.set(self.device.held.get() + held - self.counted);
        self.counted = held;
        let has_more = !self.kept.is_empty() || self.wants_room || self.ends && !self.is_known;
        if self.timer.wake == 0 && !self.is_dead && (self.flight() > 0 || has_more) {
            self.timer.wake = self.now() + (self.patience << self.tries.min(8)).min(LONGEST);
        }
        self.stage != Stage::Over
    }

    // For its owner

    /// Has `owner` hear from now on what happens, and also what is there already.
    fn watch(&mut self, owner: u64) {
        self.owner = Some(owner);
        let has_room = self.room() > 0;
        self.wants_room |= !has_room && !self.is_dead;
        self.mark();
        let all = [(has_room, OUT), (!self.incoming.is_empty(), IN), (self.has_ended, END), (self.is_dead, GONE)];
        let news = all.into_iter().filter(|(is_so, _)| *is_so).fold(0, |all, (_, news)| all | news);
        if news != 0 {
            self.tell(news);
        }
    }

    /// Copies what is there into `parts`. `Some(0)` is the end.
    unsafe fn copy(&mut self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        if self.incoming.is_empty() {
            return match self.fate.take() {
                Some(why) => Err(io::Error::from_raw_os_error(why)),
                None => Ok((self.has_ended || self.is_dead).then_some(0)),
            };
        }
        let (front, back) = self.incoming.as_slices();
        let mut done = 0;
        for part in parts {
            let (mut to, mut left) = (part.iov_base.cast::<u8>(), part.iov_len);
            while left > 0 && done < self.incoming.len() {
                let from = if done < front.len() { &front[done..] } else { &back[done - front.len()..] };
                let count = from.len().min(left);
                unsafe {
                    std::ptr::copy_nonoverlapping(from.as_ptr(), to, count);
                    to = to.add(count);
                }
                (done, left) = (done + count, left - count);
            }
        }
        Ok(Some(done))
    }

    fn skip(&mut self, count: usize) {
        self.incoming.drain(..count.min(self.incoming.len()));
        self.mark();
    }

    /// Takes as much of `parts` as the app can hear. None if that is nothing.
    unsafe fn send(&mut self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        if self.is_dead || self.ends {
            return Err(io::Error::from_raw_os_error(self.fate.take().unwrap_or(libc::EPIPE)));
        }
        self.mark();
        let (room, mut done) = (self.room(), 0);
        if self.kept.is_empty() && room > 0 {
            self.device.lend(&mut self.kept);
        }
        for part in parts {
            let data = unsafe { sys::slice(part) };
            let count = data.len().min(room - done);
            self.kept.extend(&data[..count]);
            done += count;
        }
        self.wants_room |= done < sys::size(parts);
        self.push(false);
        Ok(Some(done).filter(|done| *done > 0))
    }

    /// Nothing more comes from us.
    fn end(&mut self) {
        self.mark();
        self.ends |= !self.is_dead;
    }

    /// Nobody here needs it any more.
    fn leave(&mut self) {
        self.mark();
        (self.owner, self.wants_room) = (None, false);
        if self.is_dead {
            self.stage = Stage::Over;
        } else if self.is_cut || !self.incoming.is_empty() || !self.pieces.is_empty() {
            // What was said until now still arrives.
            self.push(true);
            self.say(RST, self.highest, 0..0);
            self.stage = Stage::Over;
        } else {
            self.stage = Stage::Left;
            self.end();
            self.set_deadline();
        }
    }

    /// Has the app know that we are gone.
    pub fn say_goodbye(&mut self) {
        if !self.is_dead && self.stage != Stage::Over {
            self.say(RST, self.highest, 0..0);
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.device.held.set(self.device.held.get() - self.counted);
    }
}

/// A stream that the device and its owner have.
#[derive(Clone)]
pub struct Shared(Rc<RefCell<Stream>>);

impl Shared {
    pub fn new(stream: Stream) -> Self {
        Self(Rc::new(RefCell::new(stream)))
    }

    /// Lets something happen to it. After a mistake there nobody trusts it any more.
    pub fn change<T>(&self, what: impl FnOnce(&mut Stream) -> T) -> T {
        let mut stream = self.0.borrow_mut();
        stream.is_torn = true;
        let result = what(&mut stream);
        stream.is_torn = false;
        result
    }

    /// Goes on after a mistake, here or somewhere else.
    pub fn begin_again(&self) {
        let stream = &mut *self.0.borrow_mut();
        (stream.news, stream.is_busy, stream.timer) = (0, false, mem::take(&mut stream.timer).begin());
        stream.mark();
        if mem::take(&mut stream.is_torn) {
            stream.say(RST, stream.highest, 0..0);
            stream.fail(libc::ECONNABORTED);
        }
        if mem::take(&mut stream.is_lost) {
            stream.is_cut = true;
            stream.leave();
        } else if stream.stage == Stage::Open && stream.owner.is_none() {
            stream.tell(OUT);
        }
    }
}

/// How the owner of a stream has it. Without this it ends.
pub struct Handle(Shared);

impl Handle {
    pub fn new(stream: Shared) -> Self {
        Self(stream)
    }

    pub fn watch(&self, owner: u64) {
        self.0.change(|stream| stream.watch(owner));
    }

    pub fn peek(&self, room: &mut [u8]) -> io::Result<Option<usize>> {
        self.0.change(|stream| unsafe { stream.copy(&[sys::room(room)]) })
    }

    pub fn skip(&self, count: usize) {
        self.0.change(|stream| stream.skip(count));
    }

    /// # Safety
    /// The parts must be writable.
    pub unsafe fn read(&self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        self.0.change(|stream| {
            let count = unsafe { stream.copy(parts) }?;
            stream.skip(count.unwrap_or(0));
            Ok(count)
        })
    }

    /// # Safety
    /// The parts must be readable.
    pub unsafe fn send(&self, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
        self.0.change(|stream| unsafe { stream.send(parts) })
    }

    pub fn available(&self) -> usize {
        self.0.0.borrow().incoming.len()
    }

    pub fn end(&self) {
        self.0.change(Stream::end);
    }

    pub fn cut(&self) {
        self.0.change(|stream| stream.is_cut = true);
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !thread::panicking() {
            self.0.change(Stream::leave);
        } else if let Ok(mut stream) = self.0.0.try_borrow_mut() {
            // One mistake is enough. The rest comes when everything begins again.
            stream.is_lost = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

    use socket2::{Domain, Socket, Type};

    use super::*;
    use crate::mask::Dice;
    use crate::nonsense;

    const APP: &str = "10.0.0.2:5000";
    const OTHER: &str = "1.1.1.1:443";
    /// What Linux says first: 1460 bytes at once, gaps are fine, its units have 7 bits.
    const USUAL: [u8; 12] = [2, 4, 5, 180, 1, 3, 3, 7, 1, 1, 4, 2];

    /// What comes out of the device.
    #[derive(Clone, Debug, PartialEq)]
    struct Heard {
        number: u32,
        confirms: u32,
        flags: u8,
        window: u16,
        options: Vec<u8>,
        data: Vec<u8>,
    }

    impl Heard {
        fn segment(&self) -> Segment<'_> {
            let Self { number, confirms, flags, window, options, data } = self;
            Segment { number: *number, confirms: *confirms, flags: *flags, window: *window, options, data }
        }
    }

    fn device(cuts: bool) -> (Rc<Device>, Socket) {
        let (own, other) = Socket::pair(Domain::UNIX, Type::SEQPACKET.nonblocking(), None).unwrap();
        sys::hold_more(&own, 8 << 20);
        (Rc::new(Device::new(OwnedFd::from(own), 0, 1500, cuts)), other)
    }

    fn read_all(file: &Socket, cuts: bool) -> Vec<Heard> {
        let mut room = vec![0; 70_000];
        let mut all = Vec::new();
        while let Some(count) = sys::receive(file, &mut room).unwrap() {
            let packet = &room[if cuts { 10 } else { 0 }..count];
            let head = ip::read(packet).unwrap();
            assert_eq!(head.end, packet.len());
            let content = &packet[head.start..];
            let ends = ip::sum_of_ends(head.from, head.to, ip::TCP, content.len());
            let (.., segment) = Segment::read(content).unwrap();
            if cuts {
                assert_eq!((room[0], u16::from_ne_bytes([content[16], content[17]])), (1, ip::fold(ends)));
                assert_eq!(room[1] != 0, segment.data.len() > 1460);
            } else {
                assert_eq!(ip::fold(ends + ip::sum(content)), 0xffff);
            }
            let Segment { number, confirms, flags, window, options, data } = segment;
            let (options, data) = (options.to_vec(), data.to_vec());
            all.push(Heard { number, confirms, flags, window, options, data });
        }
        all
    }

    /// An app that has just opened a connection. It has said 1000, and we have said 5000.
    struct App {
        device: Rc<Device>,
        file: Socket,
        stream: Shared,
        handle: Option<Handle>,
    }

    impl App {
        fn new() -> Self {
            Self::with(&USUAL, 500)
        }

        fn with(options: &[u8], window: u16) -> Self {
            let (device, file) = device(false);
            let syn = Segment { number: 999, confirms: 0, flags: SYN, window: 65535, options, data: &[] };
            let (app, other) = (APP.parse().unwrap(), OTHER.parse().unwrap());
            let stream = Shared::new(Stream::new(device.clone(), Token::fixed(0), app, other, &syn, 4999));
            let greeting = read_all(&file, false);
            assert_eq!((greeting[0].flags, greeting[0].number, greeting[0].confirms), (SYN | ACK, 4999, 1000));
            let mut app = Self { device, file, stream, handle: None };
            app.say_with(ACK, 1000, 5000, window, &[]);
            assert_eq!(app.stream.change(Stream::news), News::Open);
            let handle = Handle::new(app.stream.clone());
            handle.watch(7);
            assert_eq!(app.news(), OUT);
            app.handle = Some(handle);
            assert!(app.settle().is_empty());
            app
        }

        /// Nobody needs its connection any more.
        fn leave(mut self) -> Self {
            self.handle = None;
            self
        }

        fn say_with(&self, flags: u8, number: u32, confirms: u32, window: u16, data: &[u8]) {
            let segment = Segment { number, confirms, flags, window, options: &[], data };
            assert!(self.stream.change(|stream| stream.takes(&segment)));
            self.stream.change(|stream| stream.hear(&segment));
        }

        fn say(&self, number: u32, confirms: u32, data: &[u8]) {
            self.say_with(ACK, number, confirms, 500, data);
        }

        /// Confirms something, and tells what has come after it.
        fn miss(&self, confirms: u32, there: &[(u32, u32)]) {
            let mut options = vec![1, 1, 5, 2 + 8 * there.len() as u8];
            options.extend(there.iter().flat_map(|(start, end)| [start.to_be_bytes(), end.to_be_bytes()]).flatten());
            let segment = Segment { number: 1000, confirms, flags: ACK, window: 500, options: &options, data: &[] };
            self.stream.change(|stream| stream.hear(&segment));
        }

        fn news(&self) -> u32 {
            self.device.heard.borrow_mut().clear();
            match self.stream.change(Stream::news) {
                News::Events(7, news) => news,
                news => panic!("{news:?}"),
            }
        }

        fn settle(&self) -> Vec<Heard> {
            self.device.busy.borrow_mut().clear();
            assert!(self.stream.change(Stream::settle));
            read_all(&self.file, false)
        }

        /// It is over, and this was the last thing that we have said.
        fn ends(&self) -> Vec<Heard> {
            assert!(!self.stream.change(Stream::settle));
            read_all(&self.file, false)
        }

        fn wait(&self, time: u64) {
            self.device.now.set(self.device.now.get() + time);
            self.stream.change(Stream::tick);
        }

        fn write(&self, data: &[u8]) -> Option<usize> {
            unsafe { self.handle.as_ref().unwrap().send(&[sys::part(data)]) }.unwrap()
        }

        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            let mut room = vec![0; 300_000];
            let count = unsafe { self.handle.as_ref().unwrap().read(&[sys::room(&mut room)]) }?;
            Ok(count.map(|count| room[..count].to_vec()))
        }
    }

    fn short(heard: &[Heard]) -> Vec<(u8, u32, u32, usize)> {
        heard.iter().map(|heard| (heard.flags, heard.number, heard.confirms, heard.data.len())).collect()
    }

    #[test]
    fn the_end_waits_for_room() {
        let app = App::with(&USUAL, 1);
        assert_eq!(app.write(&[7; 128]), Some(128));
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1000, 128)]);
        // The app does not read that now, and nothing more comes for it.
        app.say_with(ACK, 1000, 5128, 0, &[]);
        let app = app.leave();
        assert_eq!(app.settle(), []);
        for _ in 0..6 {
            app.wait(10_000);
            assert_eq!(short(&app.settle()), [(ACK, 5127, 1000, 0)]);
            app.say_with(ACK, 1000, 5128, 0, &[]);
        }
        // When it does, it hears at once that this was all, and soon once more if that gets lost.
        app.say_with(ACK, 1000, 5128, 500, &[]);
        assert_eq!(short(&app.settle()), [(FIN | ACK, 5128, 1000, 0)]);
        app.wait(SHORTEST);
        assert_eq!(short(&app.settle()), [(FIN | ACK, 5128, 1000, 0)]);
        app.say_with(FIN | ACK, 1000, 5129, 500, &[]);
        assert_eq!(short(&app.ends()), [(ACK, 5129, 1001, 0)]);
    }

    #[test]
    fn all_gaps_are_filled_soon() {
        let (app, mss) = (App::new(), 1460);
        let at = |count: u32| 5000 + count * mss;
        assert_eq!(app.write(&vec![7; 30 * mss as usize]), Some(30 * mss as usize));
        app.settle();
        // One is late, or it is missing.
        app.miss(5000, &[(at(2), at(3))]);
        assert_eq!(app.settle(), []);
        // Four are missing, and perhaps some at the end.
        app.miss(5000, &[(at(7), at(20)), (at(2), at(5))]);
        let one = |count: u32| (ACK, at(count), 1000, 1460);
        assert_eq!(short(&app.settle()), [one(0), one(1), one(5), one(6)]);
        // What has arrived is not said again.
        app.miss(at(5), &[(at(7), at(20))]);
        app.miss(at(5), &[(at(7), at(24)), (at(26), at(27))]);
        assert_eq!(short(&app.settle()), [one(24), one(25)]);
        app.miss(at(27), &[]);
        assert_eq!(short(&app.settle()), [one(27)]);
        app.say(1000, at(30), &[]);
        assert_eq!(app.settle(), []);
        app.stream.change(|stream| {
            assert_eq!((stream.recovers, stream.pace, stream.there.len()), (None, 15 * mss as usize, 0));
        });
    }

    #[test]
    fn nothing_more_tells_that_the_last_one_but_one_is_missing() {
        let app = App::new();
        app.write(&[7; 2000]);
        app.settle();
        app.miss(5000, &[(6460, 7000)]);
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1000, 1460)]);
        app.say(1000, 7000, &[]);
        assert_eq!(app.settle(), []);
        // After a long silence some things are said twice, and that has the app repeat itself.
        assert_eq!(app.write(&[7; 20_000]), Some(2920));
        app.settle();
        app.wait(1_000);
        assert_eq!(short(&app.settle()), [(ACK, 7000, 1000, 1460)]);
        for _ in 0..5 {
            app.say(1000, 7000, &[]);
        }
        assert_eq!(app.settle(), []);
        app.say(1000, 9920, &[]);
        app.stream.change(|stream| assert_eq!((stream.again, stream.repeats), (None, 0)));
    }

    #[test]
    fn strange_gaps_are_no_problem() {
        let app = App::new();
        app.write(&[7; 20_000]);
        app.settle();
        let strange = [(4000, 6000), (6000, 5500), (5000, 5000), (5000, 6000), (20_000, 25_001), (9, 3_000_000_000)];
        app.miss(5000, &strange);
        app.stream.change(|stream| assert_eq!(stream.there, []));
        app.miss(5000, &[(9000, 9500), (8000, 8500), (8400, 9000), (12_000, 25_000), (7000, 7001)]);
        app.stream.change(|stream| assert_eq!(stream.there, [(7000, 7001), (8000, 9500), (12_000, 25_000)]));
        nonsense::feed(3_000, &[&[1, 1, 5, 18, 0, 0, 0x20, 0, 0, 0, 0x21, 0, 0, 0, 0x30, 0, 0, 0, 0x31, 0]], |data| {
            let segment = Segment { number: 1000, confirms: 5000, flags: ACK, window: 500, options: data, data: &[] };
            app.stream.change(|stream| {
                stream.hear(&segment);
                let mut last = stream.first;
                for (start, end) in &stream.there {
                    assert!(after(*start, last) > 0 && after(*end, *start) > 0 && after(*end, stream.highest) <= 0);
                    last = *end;
                }
            });
            app.settle();
        });
    }

    #[test]
    fn wishes_are_read() {
        assert_eq!(wishes(&USUAL), Wishes { mss: Some(1460), scale: Some(7), gaps: true });
        assert_eq!(wishes(&[1, 1, 3, 3, 99, 0, 4, 2]), Wishes { mss: None, scale: Some(14), gaps: false });
        for strange in [&[][..], &[2], &[2, 0], &[2, 9, 1], &[1, 1, 2, 4, 5], &[8, 1, 1]] {
            assert_eq!(wishes(strange), Wishes { mss: None, scale: None, gaps: false });
        }
        nonsense::feed(10_000, &[&USUAL], |data| _ = wishes(data));
    }

    #[test]
    fn an_app_says_hello() {
        let (device, file) = device(true);
        let options = [&USUAL[..], &[8, 10, 0, 0, 0, 1, 0, 0, 0, 0]].concat();
        let syn = Segment { number: 999, confirms: 0, flags: SYN, window: 1, options: &options, data: &[] };
        let (app, other) = (APP.parse().unwrap(), OTHER.parse().unwrap());
        let stream = Shared::new(Stream::new(device.clone(), Token::fixed(0), app, other, &syn, u32::MAX));
        let options = vec![2, 4, 5, 180, 1, 3, 3, 3, 1, 1, 4, 2];
        let answer =
            [Heard { number: u32::MAX, confirms: 1000, flags: SYN | ACK, window: 0xffff, options, data: Vec::new() }];
        assert_eq!(read_all(&file, true), answer);
        // It has not heard that, or we have not heard it.
        stream.change(|stream| stream.hear(&syn));
        assert_eq!(read_all(&file, true), answer);
        device.now.set(2_000);
        stream.change(Stream::tick);
        assert_eq!(read_all(&file, true), answer);
        // Someone else says that. Then the same app begins again.
        let ack = Segment { number: 1000, confirms: 5, flags: ACK, window: 1, options: &[], data: &[] };
        stream.change(|stream| stream.hear(&ack));
        assert_eq!(short(&read_all(&file, true)), [(RST, 5, 0, 0)]);
        assert!(stream.change(|stream| stream.takes(&syn)));
        let other_syn = Segment { number: 998, ..syn };
        assert!(!stream.change(|stream| stream.takes(&other_syn)));
        for time in [5_000, 10_000, 20_000] {
            assert!(stream.change(Stream::settle));
            device.now.set(time);
            stream.change(Stream::tick);
        }
        assert!(!stream.change(Stream::settle));
    }

    #[test]
    fn nobody_knows_a_connection() {
        let (device, file) = device(false);
        let (app, other) = (APP.parse().unwrap(), OTHER.parse().unwrap());
        for (flags, data, answer) in [
            (ACK, &b"abc"[..], vec![(RST, 77, 0, 0)]),
            (SYN | ACK, b"", vec![(RST, 77, 0, 0)]),
            (FIN, b"abc", vec![(RST | ACK, 0, 9, 0)]),
            (RST, b"", vec![]),
        ] {
            let segment = Segment { number: 5, confirms: 77, flags, window: 1, options: &[], data };
            refuse(&device, app, other, &segment);
            assert_eq!(short(&read_all(&file, false)), answer);
        }
    }

    #[test]
    fn both_sides_talk() {
        let app = App::new();
        app.say(1000, 5000, b"hello");
        app.say(1005, 5000, b" world");
        assert_eq!(app.news(), IN);
        let mut room = [0; 5];
        assert_eq!(app.handle.as_ref().unwrap().peek(&mut room).unwrap(), Some(5));
        assert_eq!((app.read().unwrap().unwrap(), app.read().unwrap()), (b"hello world".to_vec(), None));
        // One answer is enough, and now it has more room than at first.
        let answer = app.settle();
        assert_eq!((short(&answer), answer[0].window), (vec![(ACK, 5000, 1011, 0)], 32768));
        assert!(app.settle().is_empty());

        assert_eq!(app.write(&[1; 3000]), Some(3000));
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1011, 3000)]);
        app.say(1011, 6460, b"");
        app.say(1011, 8000, b"");
        assert!(app.settle().is_empty() && app.stream.0.borrow().kept.capacity() == 0);

        // The app has said everything, but still listens.
        app.say_with(ACK | FIN, 1011, 8000, 500, b"bye");
        assert_eq!((app.news(), app.read().unwrap(), app.read().unwrap()), (END, Some(b"bye".to_vec()), Some(vec![])));
        assert_eq!(short(&app.settle()), [(ACK, 8000, 1015, 0)]);
        assert_eq!(app.write(b"last"), Some(4));
        app.handle.as_ref().unwrap().end();
        assert!(unsafe { app.handle.as_ref().unwrap().send(&[]) }.is_err());
        assert_eq!(short(&app.settle()), [(ACK | FIN, 8000, 1015, 4)]);
        app.say(1015, 8005, b"");
        assert!(app.settle().is_empty());
        let app = app.leave();
        assert!(app.ends().is_empty());
    }

    #[test]
    fn what_comes_after_a_gap_is_kept() {
        let app = App::new();
        app.say(1010, 5000, b"cc");
        app.say(1020, 5000, b"ff");
        app.say(1012, 5000, b"dd");
        let answers = read_all(&app.file, false);
        let gaps = |numbers: &[u32]| {
            let size = 2 + numbers.len() as u8 * 4;
            [&[1, 1, 5, size][..], &numbers.iter().flat_map(|number| number.to_be_bytes()).collect::<Vec<_>>()].concat()
        };
        assert_eq!(short(&answers), [(ACK, 5000, 1000, 0); 3]);
        assert_eq!(answers[0].options, gaps(&[1010, 1012]));
        assert_eq!(answers[1].options, gaps(&[1020, 1022, 1010, 1012]));
        assert_eq!(answers[2].options, gaps(&[1010, 1014, 1020, 1022]));
        assert_eq!((app.device.heard.borrow().len(), app.read().unwrap()), (0, None));
        // Something was there already, and something is new twice.
        app.say(1000, 5000, b"aaaaaaaaaaccdde");
        assert_eq!(app.read().unwrap().unwrap(), b"aaaaaaaaaaccdde");
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1015, 0)]);
        app.say_with(ACK | FIN, 1022, 5000, 500, b"");
        app.say(1015, 5000, b"eeeee");
        assert_eq!(app.news() & END, END);
        assert_eq!((app.read().unwrap().unwrap(), app.read().unwrap()), (b"eeeeeff".to_vec(), Some(vec![])));
        assert_eq!(app.settle().last().unwrap().confirms, 1023);
    }

    #[test]
    fn what_is_lost_is_said_again() {
        let app = App::new();
        for part in 0..5 {
            assert_eq!(app.write(&[part; 1460]), Some(1460));
        }
        app.settle();
        // The second and the fourth are missing.
        for _ in 0..3 {
            assert!(read_all(&app.file, false).is_empty());
            app.say(1000, 6460, b"");
        }
        assert!(read_all(&app.file, false).is_empty());
        app.say(1000, 6460, b"");
        let again = read_all(&app.file, false);
        assert_eq!((short(&again), again[0].data[0]), (vec![(ACK, 6460, 1000, 1460)], 1));
        app.say(1000, 9380, b"");
        let again = read_all(&app.file, false);
        assert_eq!((short(&again), again[0].data[0]), (vec![(ACK, 9380, 1000, 1460)], 3));
        app.say(1000, 12300, b"");
        assert!(app.settle().is_empty());

        // If nobody says anything, it takes longer and longer.
        assert_eq!(app.write(&[9; 100]), Some(100));
        app.handle.as_ref().unwrap().end();
        assert_eq!(app.settle().len(), 1);
        app.wait(SHORTEST - 1);
        assert!(app.settle().is_empty());
        app.wait(1);
        assert_eq!(short(&app.settle()), [(ACK | FIN, 12300, 1000, 100)]);
        app.wait(2 * SHORTEST - 1);
        assert!(app.settle().is_empty());
        app.wait(1);
        assert_eq!(app.settle().len(), 1);
        for _ in 0..TRIES {
            app.wait(LONGEST);
            app.settle();
        }
        assert_eq!(app.news(), GONE);
        assert_eq!(app.read().unwrap_err().raw_os_error(), Some(libc::ETIMEDOUT));
        assert_eq!(app.read().unwrap(), Some(vec![]));
        let app = app.leave();
        assert!(app.ends().is_empty());
    }

    #[test]
    fn an_app_takes_its_time() {
        let app = App::new();
        // It has room for 64,000.
        assert_eq!(app.write(&[1; 100_000]), Some(64_000));
        assert_eq!(app.write(&[1; 100_000]), None);
        assert_eq!(app.settle().iter().map(|heard| heard.data.len()).sum::<usize>(), 64_000);
        app.say_with(ACK, 1000, 69_000, 0, b"");
        assert!(app.settle().is_empty() && app.write(b"more").is_none());
        // Whoever has more finds out by asking.
        for time in [SHORTEST, 2 * SHORTEST, 4 * SHORTEST] {
            app.wait(time - 1);
            assert!(app.settle().is_empty());
            app.wait(1);
            assert_eq!(short(&app.settle()), [(ACK, 68_999, 1000, 0)]);
            app.say_with(ACK, 1000, 69_000, 0, b"");
        }
        assert_eq!(app.device.heard.borrow().len(), 0);
        app.say_with(ACK, 1000, 69_000, 10, b"");
        assert_eq!((app.news(), app.write(&[2; 5000])), (OUT, Some(1280)));
        app.settle();
        app.say_with(ACK, 1000, 70_280, 500, b"");
        assert_eq!(app.news(), OUT);
        app.settle();
        app.wait(100_000);
        assert!(app.settle().is_empty());
    }

    #[test]
    fn we_take_our_time() {
        let app = App::new();
        let part = [1; 1000];
        let mut number = 1000;
        for _ in 0..70 {
            app.say(number, 5000, &part);
            number += 1000;
        }
        // At first it was allowed to say 65,535, and there was no answer in between.
        let answer = app.settle().pop().unwrap();
        assert_eq!((answer.confirms, usize::from(answer.window) << SCALE), (66_535, WINDOW - 65_535 - 1));
        number = answer.confirms;
        while after(number, answer.confirms) < 300_000 {
            app.say(number, 5000, &part);
            number += 1000;
        }
        let answer = app.settle().pop().unwrap();
        assert_eq!((answer.confirms, answer.window), (1000 + WINDOW as u32 - 1, 0));
        // It asks from time to time.
        app.say(answer.confirms - 1, 5000, b"");
        assert_eq!(short(&app.settle()), [(ACK, 5000, answer.confirms, 0)]);
        assert_eq!(app.read().unwrap().unwrap().len(), WINDOW - 1);
        assert_eq!(app.settle()[0].window, 32768);
        assert!(app.settle().is_empty());
    }

    #[test]
    fn all_who_say_a_lot_share_the_queue() {
        let app = App::new();
        for part in 0..40 {
            assert_eq!(app.device.window(), WINDOW);
            app.say(1000 + part * 1000, 5000, &[1; 1000]);
        }
        app.read().unwrap();
        app.settle();
        // It was alone with that until now.
        (0..7).for_each(|_| app.device.hear_talker());
        assert_eq!(app.device.window(), 75_000);
        let allowed = 41_000 + WINDOW as u32;
        for part in 40..227 {
            app.say(1000 + part * 1000, 5000, &[1; 1000]);
            app.read().unwrap();
            // What was allowed stays allowed.
            app.settle()
                .iter()
                .for_each(|answer| assert_eq!(answer.confirms + (u32::from(answer.window) << SCALE), allowed));
        }
        app.say(228_000, 5000, &[1; 1000]);
        app.read().unwrap();
        let answer = app.settle().pop().unwrap();
        assert_eq!((answer.confirms, usize::from(answer.window) << SCALE), (229_000, 75_000));
        // The others are silent for a while.
        app.wait(PERIOD);
        assert_eq!(app.device.window(), 75_000);
        app.wait(PERIOD);
        assert_eq!(app.device.window(), WINDOW);
        (0..100).for_each(|_| app.device.hear_talker());
        assert_eq!(app.device.window(), NARROW);
        // Someone else cuts what waits there.
        let (device, _file) = device(true);
        (0..100).for_each(|_| device.hear_talker());
        assert_eq!(device.window(), WINDOW);
    }

    #[test]
    fn everyone_is_modest_if_there_is_much() {
        let app = App::new();
        app.device.held.set(100 << 20);
        app.stream.change(|stream| stream.mss = 9_000);
        for part in 0..4 {
            app.say(1000 + part * 16_384, 5000, &[1; 16_384]);
        }
        // What was allowed at first stays allowed. After that it is little, but the app hears of it.
        assert_eq!(app.settle()[0].window, 0);
        assert_eq!(app.read().unwrap().unwrap().len(), 0xffff);
        assert_eq!(app.settle()[0].window, 2048);
        app.say(1000 + 0xffff, 5000, &[1; 8_000]);
        assert_eq!(app.settle()[0].window, 1048);
        app.read().unwrap();
        assert!(app.settle().is_empty());
        app.say(1000 + 0xffff + 8_000, 5000, &[1; 8_000]);
        app.read().unwrap();
        assert_eq!(app.settle()[0].window, 2048);
        assert_eq!(app.write(&[1; 100_000]), Some(64_000));
    }

    #[test]
    fn small_pieces_of_memory_are_enough() {
        let app = App::new();
        assert_eq!(app.write(&[1; 20_000]), Some(20_000));
        assert_eq!(app.write(&[1; 20_000]), Some(20_000));
        // Whole packets do not wait, but the rest may become larger until the end of the turn.
        let heard = read_all(&app.file, false);
        assert_eq!(heard.iter().map(|heard| heard.data.len()).collect::<Vec<_>>(), [32_000]);
        assert_eq!(app.settle()[0].data.len(), 8_000);
        app.say(1000, 45_000, b"");
        app.settle();
        // The kernel has no large ones, and not many small ones.
        let file = unsafe { BorrowedFd::borrow_raw(app.device.as_raw_fd()) };
        socket2::SockRef::from(&file).set_send_buffer_size(1000).unwrap();
        assert_eq!(app.write(&[1; 7000]), Some(7000));
        let mut next = 45_000;
        for _ in 0..10 {
            for heard in app.settle() {
                assert!(heard.data.len() <= 1460);
                next += if heard.number == next { heard.data.len() as u32 } else { 0 };
            }
            app.say(1000, next, b"");
            app.wait(SHORTEST);
        }
        assert_eq!(next, 52_000);
    }

    #[test]
    fn a_reset_needs_the_right_number() {
        let app = App::new();
        app.say(1000, 5000, b"abc");
        app.settle();
        for number in [999, 1002, 1_000_000] {
            app.say_with(RST, number, 0, 0, b"");
            assert!(app.settle().is_empty());
        }
        app.say_with(RST, 1004, 0, 0, b"");
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1003, 0)]);
        app.say_with(SYN, 77, 0, 0, b"");
        assert_eq!(short(&app.settle()), [(ACK, 5000, 1003, 0)]);
        app.news();
        app.say_with(RST, 1003, 0, 0, b"");
        assert_eq!((app.news(), app.read().unwrap().unwrap()), (GONE, b"abc".to_vec()));
        assert_eq!(app.read().unwrap_err().raw_os_error(), Some(libc::ECONNRESET));
        assert_eq!(app.read().unwrap(), Some(vec![]));
        let error = unsafe { app.handle.as_ref().unwrap().send(&[sys::part(b"x")]) }.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPIPE));
        assert!(app.leave().ends().is_empty());
    }

    #[test]
    fn nobody_needs_it_any_more() {
        // Something was said for nothing.
        let app = App::new();
        app.say(1000, 5000, b"abc");
        app.settle();
        assert_eq!(short(&app.leave().ends()), [(RST | ACK, 5000, 1003, 0)]);
        // Somebody has cut it.
        let app = App::new();
        app.write(b"abc");
        app.handle.as_ref().unwrap().cut();
        let app = app.leave();
        assert_eq!(short(&app.ends()), [(ACK, 5000, 1000, 3), (RST | ACK, 5003, 1000, 0)]);
        // The app gets everything, and says something for which it is too late.
        let app = App::new();
        app.write(b"abc");
        let app = app.leave();
        assert_eq!(short(&app.settle()), [(ACK | FIN, 5000, 1000, 3)]);
        app.say(1000, 5004, b"abc");
        assert_eq!(short(&app.ends()), [(RST | ACK, 5004, 1000, 0)]);
        // It does not close it.
        let app = App::new().leave();
        app.settle();
        app.say(1000, 5001, b"");
        assert!(app.settle().is_empty());
        app.wait(FAREWELL - 1);
        assert!(app.settle().is_empty());
        app.wait(1);
        assert!(app.ends().is_empty());
        // It does not even take the rest.
        let app = App::new();
        app.write(b"abc");
        let app = app.leave();
        app.settle();
        for _ in 0..4 {
            app.say_with(ACK, 1000, 5000, 0, b"");
            app.wait(LONGEST);
            app.settle();
        }
        app.wait(LONGEST);
        assert_eq!(short(&app.ends()).last(), Some(&(RST | ACK, 5004, 1000, 0)));
    }

    #[test]
    fn a_mistake_ends_only_one() {
        let app = App::new();
        app.say(1000, 5000, b"abc");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _handle = app.handle.as_ref();
            app.stream.change(|_| panic!("a mistake"));
        }));
        assert!(result.is_err());
        app.stream.begin_again();
        assert_eq!(short(&app.settle()), [(RST | ACK, 5000, 1003, 0)]);
        assert_eq!(app.news(), GONE);
        // The owner of this one is gone, but it was fine.
        let mut app = App::new();
        app.write(b"abc");
        app.settle();
        let handle = app.handle.take();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _handle = handle;
            panic!("a mistake");
        }));
        assert!(result.is_err() && read_all(&app.file, false).is_empty());
        app.stream.begin_again();
        assert_eq!(short(&app.ends()), [(RST | ACK, 5003, 1000, 0)]);
    }

    /// One end of a connection in which both ends are ours, what it has to say, and what it has heard.
    struct Side {
        device: Rc<Device>,
        file: Socket,
        stream: Shared,
        handle: Option<Handle>,
        text: Vec<u8>,
        said: usize,
        heard: Vec<u8>,
        is_over: bool,
        way: Vec<Heard>,
    }

    /// Has two ends talk over a way on which so many of a thousand packets get lost, come twice, or late.
    fn talk(seed: u64, [lost, twice, late]: [u64; 3], cuts: bool) -> u64 {
        let mut dice = Dice::new(seed);
        let chance = |dice: &mut Dice, share: u64| dice.between((0, 999)) < share;
        let sides = [APP, OTHER].map(|address| address.parse::<SocketAddr>().unwrap());
        let firsts = [dice.roll() as u32, dice.roll() as u32];
        let options = if chance(&mut dice, 200) { &USUAL[..4] } else { &USUAL };
        let syn = |number| Segment { number, confirms: 0, flags: SYN, window: 65535, options, data: &[] };
        let mut ends = [0, 1].map(|at| {
            let (device, file) = device(cuts);
            let (app, other) = (sides[at], sides[1 - at]);
            let stream = Stream::new(device.clone(), Token::fixed(0), app, other, &syn(firsts[at]), firsts[1 - at]);
            let mut text = vec![0; dice.between((0, 600_000)) as usize];
            dice.fill(&mut text);
            read_all(&file, cuts);
            let stream = Shared::new(stream);
            stream.change(|stream| {
                stream.stage = Stage::Open;
                stream.timer.wake = 0;
            });
            let handle = Some(Handle::new(stream.clone()));
            Side { device, file, stream, handle, text, said: 0, heard: Vec::new(), is_over: false, way: Vec::new() }
        });
        let texts = [ends[1].text.clone(), ends[0].text.clone()];
        for now in 1.. {
            assert!(now < 20_000_000, "it hangs with {seed}");
            for (at, end) in ends.iter_mut().enumerate() {
                end.device.now.set(now);
                end.stream.change(|stream| {
                    let is_due = |time| time != 0 && time <= now;
                    if is_due(stream.timer.wake) || is_due(stream.timer.deadline) {
                        stream.tick();
                    }
                });
                if let Some(handle) = &end.handle {
                    if end.said < end.text.len() && chance(&mut dice, 300) {
                        let count = (dice.between((1, 100_000)) as usize).min(end.text.len() - end.said);
                        let part = sys::part(&end.text[end.said..][..count]);
                        end.said += unsafe { handle.send(&[part]) }.unwrap().unwrap_or(0);
                    } else if end.said == end.text.len() {
                        handle.end();
                    }
                    // Sometimes nobody listens for a while.
                    if chance(&mut dice, if now % 4096 < 1024 { 2 } else { 200 }) {
                        let mut room = vec![0; dice.between((1, 200_000)) as usize];
                        match unsafe { handle.read(&[sys::room(&mut room)]) }.unwrap() {
                            Some(0) => end.is_over = true,
                            count => end.heard.extend(&room[..count.unwrap_or(0)]),
                        }
                    }
                    assert!(texts[at].starts_with(&end.heard), "it hears something else with {seed}");
                    if end.is_over && end.said == end.text.len() {
                        end.handle = None;
                    }
                }
                end.stream.change(Stream::settle);
                for heard in read_all(&end.file, cuts) {
                    if !chance(&mut dice, lost) {
                        if chance(&mut dice, twice) {
                            end.way.push(heard.clone());
                        }
                        end.way.push(heard);
                    }
                }
            }
            for at in [0, 1] {
                while !ends[at].way.is_empty() && chance(&mut dice, 900) {
                    let count = ends[at].way.len() as u64;
                    let next = if chance(&mut dice, late) { dice.between((0, count - 1)) } else { 0 };
                    let heard = ends[at].way.remove(next as usize);
                    let segment = heard.segment();
                    ends[1 - at].stream.change(|stream| {
                        if stream.takes(&segment) {
                            stream.hear(&segment);
                        }
                    });
                }
            }
            if ends.iter().all(|end| end.handle.is_none()) {
                for (end, text) in ends.iter().zip(&texts) {
                    assert!(end.heard == *text, "something is missing with {seed}");
                }
                return now;
            }
        }
        unreachable!()
    }

    #[test]
    fn nothing_is_missing_after_a_bad_way() {
        for seed in 1..60 {
            for (at, way) in [[0, 0, 0], [20, 0, 0], [0, 100, 300], [100, 50, 100]].into_iter().enumerate() {
                talk(seed * 4 + at as u64, way, seed % 2 == 0);
            }
        }
    }

    #[test]
    fn nonsense_does_no_harm() {
        let mut head = [0; HEAD];
        let size = write(&mut head, [5000, 443], [1000, 5000], ACK | PSH, 500, &USUAL);
        let usual = [&head[..size], b"hello"].concat();
        let app = App::new();
        nonsense::feed(50_000, &[&usual], |data| {
            if let Some((.., segment)) = Segment::read(data)
                && app.stream.change(|stream| stream.takes(&segment))
            {
                app.stream.change(|stream| stream.hear(&segment));
                app.stream.change(Stream::news);
                app.stream.change(Stream::settle);
                app.device.heard.borrow_mut().clear();
                app.device.busy.borrow_mut().clear();
            }
            read_all(&app.file, false);
        });
    }

    #[test]
    fn delayed_ack_does_not_stall_low_pace_and_largest_recovers() {
        let app = App::new();
        app.stream.change(|stream| {
            stream.pace = 4 * stream.mss;
            stream.limit = 32 * stream.mss;
            stream.min_took = 5;
            stream.took = 45;
            stream.first = 1000;
            stream.sent = 1000 + (stream.pace / 2) as u32;
            let before = stream.pace;
            stream.speed_up(stream.mss, 0);
            assert!(stream.pace > before);

            // Above 4*mss, 45ms is still under late=60 so pace grows; 80ms stalls.
            stream.pace = 8 * stream.mss;
            stream.sent = 1000 + (stream.pace / 2) as u32;
            let before = stream.pace;
            stream.speed_up(stream.mss, 0);
            assert!(stream.pace > before);

            stream.took = 80;
            let before = stream.pace;
            stream.speed_up(stream.mss, 0);
            assert_eq!(stream.pace, before);

            // Verify clean_writes doubles largest back after 16 clean bursts.
            let max_largest = stream.device.largest(stream.mss);
            stream.largest = stream.mss;
            stream.clean_writes = 0;
            stream.kept = VecDeque::from(vec![1u8; max_largest * 2]);
            stream.window = max_largest * 2;
            stream.pace = max_largest * 2;
            stream.first = stream.sent;
            for _ in 0..16 {
                stream.kept.resize(stream.kept.len() + stream.mss, 1);
                stream.push(true);
                stream.first = stream.sent;
            }
            assert!(stream.largest > stream.mss && stream.largest <= max_largest);
        });
    }

    #[test]
    fn keep_replaces_fully_covered_ooo_piece() {
        let app = App::new();
        app.stream.change(|stream| {
            stream.next = 1000;
            stream.edge = 2000;
            stream.keep(1012, b"cdef");
            assert_eq!(stream.pieces.len(), 1);
            stream.keep(1010, b"abcdefghij");
            assert_eq!(stream.pieces.len(), 1);
            assert_eq!(stream.pieces[0], (1010, b"abcdefghij".to_vec()));
            stream.take(1000, b"0123456789", false);
            assert!(stream.pieces.is_empty());
            assert_eq!(stream.next, 1020);
        });
    }

    #[test]
    fn fast_recovery_floors_pace_to_limit() {
        let app = App::new();
        app.stream.change(|stream| {
            stream.first = 1000;
            stream.highest = 5000;
            stream.limit = 4 * stream.mss;
            stream.pace = 4 * stream.mss;
            stream.recovers = Some(5000);
            stream.speed_up(4 * stream.mss, 0);
            assert!(stream.pace >= stream.limit);
        });
    }
}
