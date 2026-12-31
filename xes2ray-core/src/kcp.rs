//! mKCP: a stream over datagrams, which are sent again until they arrive.
//!
//! A stream has one end of a pair of sockets, and the connection to a server has the other one. To the connection
//! that looks like TCP.

use std::collections::VecDeque;
use std::mem;
use std::net::{Shutdown, SocketAddr};
use std::rc::Rc;
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes, BytesMut};
use serde_json::Value;
use socket2::{Domain, Socket, Type};

use crate::config::{Server, number, only};
use crate::core::{Core, KCP, KCP_END, Timer};
use crate::line::{CUT, Line, is_harmless};
use crate::note;
use crate::rescue::stumble;
use crate::slab::Token;
use crate::sys::{self, Epoll, part};

/// The sizes of what is in front of data, of what tells which data has come, and of signs.
const DATA_HEAD: usize = 18;
const ACK_HEAD: usize = 17;
const SIGN: usize = 16;
/// What a segment is.
const ACK: u8 = 0;
const DATA: u8 = 1;
const OVER: u8 = 2;
const ALIVE: u8 = 3;
/// Whoever sends this waits for nothing more.
const CLOSES: u8 = 1;

/// The most that goes to the kernel as one, and how many segments a server acknowledges at once.
const MOST: usize = 60_000;
const NUMBERS: usize = 128;
/// Milliseconds: without a word of the server a stream is over, at the beginning sooner. It hears something of us
/// at least so often, and sooner if we have to say something anyway.
const SILENCE: u64 = 30_000;
const FIRST_SILENCE: u64 = 8_000;
const QUIET: u64 = 10_000;
const NEARLY_QUIET: u64 = 7_000;
/// How long an answer takes if nobody knows it yet, and the most that is believed.
const USUAL: u64 = 120;
const LONGEST: u64 = 10_000;
/// The time for what is still on its way when nobody needs the stream any more.
const FAREWELL: u64 = 15_000;
/// Datagrams that arrive later than others that were sent after them are not older than this.
const LATEST: u64 = 2_000;
/// Servers of Xray may take five seconds until they say that a stream is over, but not if somebody sends them
/// something. So when nothing more comes for this long, there is a question about that, unless TLS has told it.
const PAUSE: u64 = 200;
/// A server that has begun again does not know what the one before has got. If there is no answer to our first words for
/// this long, it is asked as well.
const DOUBT: u64 = 1_000;
/// When a server is told that a stream is over. After the last time it is forgotten.
const GOODBYES: [u64; 4] = [0, 300, 900, 1200];
/// Pieces of data that go to the connection at once.
const PIECES: usize = 64;

/// How the streams to a server work.
pub struct Plan {
    /// The largest datagram.
    mtu: usize,
    /// The milliseconds of a round.
    round: u64,
    /// How many segments go out in a round, how many may come in until they are read, and how many may wait.
    ours: u32,
    theirs: u32,
    most: usize,
}

impl Plan {
    pub fn read(settings: &Value) -> Result<Self> {
        let known = [
            "mtu",
            "tti",
            "uplinkCapacity",
            "downlinkCapacity",
            "cwndMultiplier",
            "maxSendingWindow",
            // Masks for datagrams have replaced these, so they do nothing.
            "header",
            "seed",
        ];
        only(settings, "kcpSettings", &known)?;
        let amount = |name: &str, or: u64| number(&settings[name], or);
        let (mtu, round) = (amount("mtu", 1350)?, amount("tti", 50)?);
        ensure!((21..=8192).contains(&mtu), "kcpSettings.mtu must be between 21 and 8192");
        ensure!((10..=1000).contains(&round), "kcpSettings.tti must be between 10 and 1000");
        let times = amount("cwndMultiplier", 1)?;
        ensure!(times > 0, "kcpSettings.cwndMultiplier must be at least 1");
        let most = amount("maxSendingWindow", 2 << 20)? / mtu;
        ensure!(most > 0, "kcpSettings.maxSendingWindow must be at least {mtu}");
        // Megabytes in a second, as so many segments in a round.
        let count = |megabytes: u64| ((megabytes.min(4095) << 20) / mtu / (1000 / round)).max(8);
        Ok(Self {
            mtu: mtu as usize,
            round,
            ours: (count(amount("uplinkCapacity", 5)?) * times).min(1 << 20) as u32,
            theirs: count(amount("downlinkCapacity", 20)?).min(1 << 20) as u32,
            most: most.min(1 << 20) as usize,
        })
    }

    /// A round has several steps, so that not everything goes out at once.
    fn step(&self) -> u64 {
        (self.round / 4).max(5)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// We need it no more, but some of what we have said is still on its way.
    Closing,
    /// The other side needs it no more, but some of what it has said is still on its way.
    Deaf,
    /// The other side is told that it is over.
    Ending,
    /// It has told us that.
    Ended,
    Over,
}

/// Something that we send.
struct Segment {
    data: Bytes,
    /// The other side has it.
    is_there: bool,
    /// How often it was sent, when that was, and when it is time to do it again.
    times: u32,
    at: u64,
    due: u64,
}

impl Segment {
    fn new(data: Bytes) -> Self {
        Self { data, is_there: false, times: 0, at: 0, due: 0 }
    }
}

/// Something that has come. The other side hears about it until it says that it knows.
struct News {
    number: u32,
    /// The time that the segment told.
    time: u32,
    next: u64,
    patience: u64,
}

/// Datagrams that go out together. All are as long as the first one, except for the last one.
struct Bundle<'a> {
    data: Vec<u8>,
    /// How large the first ones are, where the last one begins, and the largest that there may be.
    each: usize,
    last: usize,
    mtu: usize,
    /// Returns whether there is room for more.
    send: &'a mut dyn FnMut(&[u8], usize) -> bool,
    is_full: bool,
}

impl Bundle<'_> {
    /// Room for one more segment, in the last datagram if it fits there.
    fn room(&mut self, size: usize) -> &mut Vec<u8> {
        if self.data.len() - self.last + size > self.mtu {
            self.close();
        }
        &mut self.data
    }

    fn close(&mut self) {
        let size = self.data.len() - self.last;
        if size == 0 {
            return;
        }
        if self.last == 0 {
            self.each = size;
        } else if size > self.each {
            // It does not belong to those before it.
            self.is_full |= !(self.send)(&self.data[..self.last], self.each);
            self.data.drain(..self.last);
            self.each = size;
        }
        self.last = self.data.len();
        if size < self.each || self.last + self.each > MOST || self.last >= CUT * self.each {
            self.send_all();
        }
    }

    fn send_all(&mut self) {
        if !self.data.is_empty() {
            self.is_full |= !(self.send)(&self.data, self.each);
            self.data.clear();
        }
        self.last = 0;
    }
}

/// Whether `one` comes behind `other`. Numbers begin again after the last one.
fn is_after(one: u32, other: u32) -> bool {
    one.wrapping_sub(other) as i32 > 0
}

/// What the two sides of a stream say to each other. All times are milliseconds since its beginning.
struct Talk {
    plan: Rc<Plan>,
    mtu: usize,
    emsgsize: u8,
    /// Both sides know the stream by this number.
    number: u16,
    state: State,
    since: u64,
    /// When the other side has said something, and when it has heard something. None if there was nothing yet.
    heard: Option<u64>,
    said: Option<u64>,

    /// What we send, from the first segment that the other side has not got, and its number.
    out: VecDeque<Segment>,
    first: u32,
    /// How many of them have been sent at least once, and how many of these are not there yet.
    sent: usize,
    flying: u32,
    /// The other side has no room for this number and those behind it.
    limit: u32,
    /// How many segments the network takes in a round.
    control: u32,
    /// Since when a step of a round lasts, and how many segments may still be sent in it.
    step: u64,
    left: u32,
    /// When the last round was judged. Since then so many segments were sent, and so many of them once more.
    judged: u64,
    tried: u32,
    again: u32,
    /// Something that we have sent at this time has arrived.
    reached: u64,
    /// The other side does not know our first number.
    is_unknown: bool,
    /// Since when it knows about something that we have sent. If it knows nothing later, it has begun again since,
    /// and will never take what we say.
    known: Option<u64>,
    is_forgotten: bool,

    /// What has come, from the first segment that is missing or was not read, and its number.
    parts: VecDeque<Option<BytesMut>>,
    wanted: u32,
    news: Vec<News>,
    /// When the other side has heard about some, and the first number of which it knows that we have room.
    told: u64,
    shown: u32,
    /// The number with which the other side has ended.
    end: Option<u32>,
    /// When it is asked about that, if it is to be asked at all.
    question: Option<u64>,
    asks: bool,
    has_doubted: bool,

    /// How long an answer takes, how different that is, when it was measured, and how long to wait for one.
    time: u64,
    spread: u64,
    measured: Option<u64>,
    patience: u64,
    goodbyes: usize,
}

impl Talk {
    fn new(plan: &Rc<Plan>, number: u16) -> Self {
        Self {
            number,
            mtu: plan.mtu,
            emsgsize: 0,
            state: State::Open,
            since: 0,
            heard: None,
            said: None,
            out: VecDeque::new(),
            first: 0,
            sent: 0,
            flying: 0,
            limit: 32,
            control: plan.ours,
            step: 0,
            left: (u64::from(plan.ours) * plan.step()).div_ceil(plan.round) as u32,
            judged: 0,
            tried: 0,
            again: 0,
            reached: 0,
            is_unknown: false,
            known: None,
            is_forgotten: false,
            parts: VecDeque::new(),
            wanted: 0,
            news: Vec::new(),
            told: 0,
            shown: plan.theirs,
            end: None,
            question: None,
            asks: false,
            has_doubted: false,
            time: 0,
            spread: 0,
            measured: None,
            patience: USUAL,
            goodbyes: 0,
            plan: plan.clone(),
        }
    }

    fn turn(&mut self, state: State, now: u64) {
        (self.state, self.since, self.goodbyes) = (state, now, 0);
        if matches!(state, State::Deaf | State::Ending | State::Ended | State::Over) {
            // Nobody takes it any more.
            self.first = self.first.wrapping_add(self.out.len() as u32);
            self.out = VecDeque::new();
            (self.sent, self.flying) = (0, 0);
        }
    }

    /// We need the stream no more. What was said before still goes out.
    fn close(&mut self, now: u64) {
        match self.state {
            State::Open if self.out.is_empty() => self.turn(State::Ending, now),
            State::Open => self.turn(State::Closing, now),
            State::Deaf => self.turn(State::Ending, now),
            State::Ended => self.turn(State::Over, now),
            _ => {}
        }
    }

    // What the other side says

    fn hear(&mut self, mut data: BytesMut, now: u64) {
        while data.len() >= 4 && data[..2] == self.number.to_be_bytes() {
            let (kind, closes) = (data[2], data[3] == CLOSES);
            data.advance(4);
            let size = match kind {
                DATA => DATA_HEAD - 4,
                ACK => ACK_HEAD - 4,
                _ => SIGN - 4,
            };
            if data.len() < size {
                return;
            }
            let mut head = data.split_to(size);
            let words = [head.get_u32(), head.get_u32(), head.get_u32()];
            // Nothing of it counts if something is missing.
            let rest = match kind {
                DATA => usize::from(head.get_u16()),
                ACK => 4 * usize::from(head.get_u8()),
                _ => 0,
            };
            if data.len() < rest {
                return;
            }
            let rest = data.split_to(rest);
            self.heard = Some(now);
            if closes {
                match self.state {
                    State::Open => self.turn(State::Deaf, now),
                    State::Closing => self.turn(State::Ending, now),
                    _ => {}
                }
            }
            match (kind, words) {
                (DATA, [time, number, first]) => {
                    self.forget_news(first);
                    self.take_in(number, time, rest, now);
                }
                (ACK, [limit, next, time]) => self.arrived(limit, next, time, &rest, now),
                (_, [first, next, patience]) => {
                    if kind == OVER {
                        self.hear_goodbye(first, now);
                    }
                    self.arrived_until(next, now);
                    self.forget_news(first);
                    // Whoever sends more knows it better.
                    if self.measured.is_none_or(|at| now - at > 3000) {
                        self.patience = u64::from(patience).clamp(self.plan.round, LONGEST);
                    }
                }
            }
        }
    }

    fn hear_goodbye(&mut self, first: u32, now: u64) {
        self.end = Some(first);
        match self.state {
            State::Open | State::Deaf => self.turn(State::Ended, now),
            State::Closing => self.turn(State::Ending, now),
            State::Ending => self.turn(State::Over, now),
            // It has not heard our answer.
            State::Ended => self.goodbyes = 0,
            State::Over => {}
        }
    }

    fn size(&self) -> usize {
        self.mtu.saturating_sub(DATA_HEAD).max(1)
    }

    fn note_emsgsize(&mut self) {
        self.emsgsize = self.emsgsize.saturating_add(1);
        if self.emsgsize >= 2 {
            self.mtu = self.mtu.saturating_sub(64).max(576);
        }
    }

    /// Has the other side show at this time whether it still knows the stream, unless something else tells it before.
    fn ask(&mut self, at: u64) {
        if self.mtu >= DATA_HEAD + SIGN {
            self.question = Some(self.question.map_or(at, |other| other.min(at)));
        }
    }

    /// The other side knows that everything before `first` has come.
    fn forget_news(&mut self, first: u32) {
        if self.news.first().is_some_and(|news| is_after(first, news.number)) {
            self.news.retain(|news| !is_after(first, news.number));
        }
    }

    fn take_in(&mut self, number: u32, time: u32, data: BytesMut, now: u64) {
        let at = number.wrapping_sub(self.wanted);
        // Not everyone says one after the other what has come, but some together.
        let next = now.max(self.told + self.plan.round * 2 / 5);
        let is_old = is_after(self.wanted, number);
        if !is_old && at >= self.plan.theirs {
            return;
        }
        let is_known = is_old || self.parts.get(at as usize).is_some_and(Option::is_some);
        let known = self.news.iter_mut().find(|news| is_known && news.number == number);
        if let Some(news) = known {
            // The other side has not heard that yet.
            (news.time, news.next) = (time, news.next.min(next));
        } else {
            self.news.push(News { number, time, next, patience: self.patience });
        }
        if !is_known {
            let at = at as usize;
            if at >= self.parts.len() {
                self.parts.resize_with(at + 1, || None);
            }
            self.parts[at] = Some(data);
            self.question = None;
            if self.asks {
                self.ask(now + PAUSE);
            }
        }
    }

    /// The other side has room up to `limit`, and got everything before `next` and those with these numbers. One
    /// of them was sent at `time`.
    fn arrived(&mut self, limit: u32, next: u32, time: u32, numbers: &[u8], now: u64) {
        if is_after(limit, self.limit) {
            self.limit = limit;
        }
        let mut is_new = self.arrived_until(next, now);
        for number in numbers.as_chunks::<4>().0 {
            let at = number.iter().fold(0, |sum, byte| sum << 8 | u32::from(*byte)).wrapping_sub(self.first) as usize;
            is_new |= at < self.sent && self.has_arrived(at);
        }
        self.leave_out(now);
        if numbers.is_empty() {
            return;
        }
        if !is_new {
            // It goes on saying that until it knows that we have heard it.
            self.is_unknown = true;
            return;
        }
        let time = u64::from((now as u32).wrapping_sub(time));
        if time <= LONGEST.min(now) {
            self.is_forgotten |= self.has_begun_again(next) && self.known.is_some_and(|known| now - time > known);
            self.reached = self.reached.max(now - time);
            self.measure(time, now);
        }
    }

    /// The other side has got everything before `next`.
    fn arrived_until(&mut self, next: u32, now: u64) -> bool {
        if next != 0 {
            self.known.get_or_insert(now);
        }
        self.is_forgotten |= self.has_begun_again(next) && self.known.is_some_and(|known| now - known > LATEST);
        let count = next.wrapping_sub(self.first) as usize;
        let mut is_new = false;
        if count <= self.sent {
            for at in 0..count {
                is_new |= self.has_arrived(at);
            }
            self.leave_out(now);
        }
        is_new
    }

    /// Whether the other side waits for the very first number, although we have sent more.
    fn has_begun_again(&self, next: u32) -> bool {
        next == 0 && is_after(self.first, 0)
    }

    fn has_arrived(&mut self, at: usize) -> bool {
        let segment = &mut self.out[at];
        if segment.is_there {
            return false;
        }
        (segment.is_there, segment.data) = (true, Bytes::new());
        self.flying -= 1;
        true
    }

    /// Forgets what is there, if nothing before it is missing.
    fn leave_out(&mut self, now: u64) {
        let is_all = !self.out.is_empty() && self.out.iter().all(|segment| segment.is_there);
        if is_all && self.wanted == 0 && self.parts.is_empty() && !mem::replace(&mut self.has_doubted, true) {
            self.ask(now + DOUBT);
        }
        while self.out.front().is_some_and(|segment| segment.is_there) {
            self.out.pop_front();
            (self.first, self.sent, self.is_unknown) = (self.first.wrapping_add(1), self.sent - 1, true);
        }
    }

    fn measure(&mut self, time: u64, now: u64) {
        if self.measured.is_none() {
            (self.time, self.spread) = (time, time / 2);
        } else {
            self.spread = (3 * self.spread + time.abs_diff(self.time)).div_ceil(4);
            self.time = (7 * self.time + time).div_ceil(8);
        }
        self.measured = Some(now);
        // Others may answer only once in a round.
        self.patience = ((self.time + (4 * self.spread).max(self.plan.round)) * 5 / 4).min(LONGEST);
    }

    // What has come

    /// The next pieces of data, one after the other.
    fn ready(&self) -> impl Iterator<Item = &BytesMut> {
        self.parts.iter().map_while(Option::as_ref)
    }

    /// Someone has taken so many bytes of them.
    fn taken(&mut self, mut count: usize) {
        while let Some(Some(part)) = self.parts.front_mut() {
            if part.len() > count {
                return part.advance(count);
            }
            count -= part.len();
            self.parts.pop_front();
            self.wanted = self.wanted.wrapping_add(1);
        }
    }

    /// Whether there will be nothing more to read. An error if something is missing.
    fn has_ended(&self) -> Result<bool> {
        if !matches!(self.state, State::Ended | State::Over) || self.ready().next().is_some() {
            return Ok(false);
        }
        let is_whole = self.parts.is_empty() && self.end == Some(self.wanted);
        ensure!(is_whole, "the server has ended the stream in the middle");
        Ok(true)
    }

    // What we say

    /// How many bytes it takes now. More would only wait here.
    fn room(&self) -> usize {
        let waiting = self.out.len() - self.sent;
        let most =
            (2 * self.window() as usize).saturating_sub(waiting).min(self.plan.most.saturating_sub(self.out.len()));
        if self.state == State::Open || self.state == State::Closing { most * self.size() } else { usize::MAX }
    }

    fn push(&mut self, mut data: Bytes) {
        if self.state != State::Open {
            return;
        }
        while !data.is_empty() {
            let data = data.split_to(data.len().min(self.size()));
            self.out.push_back(Segment::new(data));
        }
    }

    /// How many segments may be sent in a round.
    fn window(&self) -> u32 {
        self.control.min(self.plan.ours)
    }

    fn write(&self, kind: u8, words: [u32; 3], out: &mut Vec<u8>) {
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&[kind, u8::from(self.state == State::Closing) * CLOSES]);
        words.iter().for_each(|word| out.extend_from_slice(&word.to_be_bytes()));
    }

    fn sign(&mut self, kind: u8, bundle: &mut Bundle) {
        self.write(kind, [self.first, self.wanted, self.patience as u32], bundle.room(SIGN));
        self.is_unknown = false;
    }

    /// Says everything that has to be said now. `send` gets datagrams that are so long, and tells whether there is
    /// room for more.
    fn speak(&mut self, now: u64, room: Vec<u8>, send: &mut dyn FnMut(&[u8], usize) -> bool) -> Vec<u8> {
        let mut bundle = Bundle { data: room, each: 0, last: 0, mtu: self.mtu, send, is_full: false };
        bundle.data.clear();
        if self.state == State::Closing && (self.out.is_empty() || now - self.since > FAREWELL) {
            self.turn(State::Ending, now);
        }
        match self.state {
            State::Open | State::Closing | State::Deaf => {
                if self.has_news(now) {
                    if self.state == State::Deaf {
                        // Nobody reads this, but then it sees at once whether it has said everything.
                        self.write(DATA, [now as u32, self.first, self.first], bundle.room(DATA_HEAD + 1));
                        bundle.data.extend_from_slice(&[0, 1, 0]);
                    }
                    self.tell_news(now, &mut bundle);
                }
                if self.question.is_some_and(|at| at <= now) {
                    self.question = None;
                    if self.state == State::Open && self.out.is_empty() {
                        if is_after(self.first, 0) {
                            // By now somebody must have read what is there.
                            self.known.get_or_insert(now.saturating_sub(1));
                        }
                        // This takes a number like anything else, but there is nothing in it.
                        self.out.push_back(Segment::new(Bytes::new()));
                    }
                }
                self.send_data(now, &mut bundle);
                let last = self.said.map_or(0, |at| now - at);
                let is_time = last >= QUIET || last >= NEARLY_QUIET && self.heard == Some(now);
                if is_time || self.is_unknown && self.first_is_due() <= now {
                    self.sign(ALIVE, &mut bundle);
                }
            }
            // The other side waits for that.
            State::Ended if mem::replace(&mut self.goodbyes, 1) == 0 => self.sign(OVER, &mut bundle),
            State::Ended => {}
            State::Ending => {
                if GOODBYES.get(self.goodbyes).is_some_and(|time| now >= self.since + time) {
                    self.goodbyes += 1;
                    if self.goodbyes == GOODBYES.len() {
                        self.state = State::Over;
                    } else {
                        self.sign(OVER, &mut bundle);
                    }
                }
            }
            State::Over => {}
        }
        bundle.close();
        bundle.send_all();
        if bundle.each > 0 {
            self.said = Some(now);
        }
        bundle.data
    }

    /// When the other side has to hear our first number, if nothing else tells it.
    fn first_is_due(&self) -> u64 {
        self.said.map_or(0, |at| at + self.plan.round * 2 / 5)
    }

    /// Whether the other side has to hear what has come, or that there is much more room.
    fn has_news(&self, now: u64) -> bool {
        let has_moved = self.wanted.wrapping_add(self.plan.theirs).wrapping_sub(self.shown) >= self.plan.theirs / 4;
        has_moved || self.news.iter().any(|news| news.next <= now)
    }

    fn tell_news(&mut self, now: u64, bundle: &mut Bundle) {
        let most = NUMBERS.min((self.mtu - ACK_HEAD) / 4).max(1);
        let mut due: Vec<usize> = (0..self.news.len()).filter(|at| self.news[*at].next <= now).collect();
        // The last ones may have got lost, so they fill up what is empty.
        let more = (most - due.len() % most) % most;
        due.extend((0..self.news.len()).rev().filter(|at| self.news[*at].next > now).take(more));
        self.shown = self.wanted.wrapping_add(self.plan.theirs);
        self.told = now;
        let mut rest = &due[..];
        loop {
            let (these, others) = rest.split_at(rest.len().min(most));
            let mut next = self.wanted;
            let mut time = None;
            for news in these.iter().map(|at| &self.news[*at]) {
                // The other side only learns how long this took from numbers that it does not leave out before.
                if is_after(next, news.number) {
                    next = news.number;
                }
                time = Some(time.map_or(news.time, |other| if is_after(news.time, other) { news.time } else { other }));
            }
            let out = bundle.room(ACK_HEAD + 4 * these.len());
            self.write(ACK, [self.shown, next, time.unwrap_or(0)], out);
            out.push(these.len() as u8);
            for at in these {
                let news = &mut self.news[*at];
                out.extend_from_slice(&news.number.to_be_bytes());
                if news.next <= now {
                    news.next = now + news.patience.max(self.patience);
                    news.patience = (news.patience * 2).min(LONGEST);
                }
            }
            rest = others;
            if rest.is_empty() {
                return;
            }
        }
    }

    /// Whether a segment that was sent at this time must have been lost, because later ones have arrived.
    fn is_lost(&self, at: u64) -> bool {
        at + (self.time / 4).max(self.spread).max(10) < self.reached
    }

    /// Whether nobody answers any more. Then most of what is sent would only cost power.
    fn is_silent(&self, now: u64) -> bool {
        self.flying > 0 && self.heard.is_some_and(|at| now - at > (4 * self.patience).max(1000))
    }

    /// The first segments go out at once, and then as many as the user and the network want in each step.
    fn begin_step(&mut self, now: u64) {
        if now >= self.judged + self.plan.round && self.tried > 0 {
            let rate = self.again * 100 / self.tried.max(1);
            if rate >= 15 {
                self.control = (self.control * 3 / 4).max(4);
            } else if rate <= 5 {
                self.control = (self.control + (self.control / 4).max(1)).min(self.plan.ours);
            }
            (self.judged, self.tried, self.again) = (now, 0, 0);
        }
        let length = self.step_length(now);
        if self.left == 0 && now >= self.step + length || now >= self.step + self.plan.round {
            self.step = now;
            self.left = if self.is_silent(now) {
                2
            } else {
                (u64::from(self.window()) * length).div_ceil(self.plan.round) as u32
            };
        }
    }

    fn step_length(&self, now: u64) -> u64 {
        if self.is_silent(now) { self.patience.max(500) } else { self.plan.step() }
    }

    fn send_data(&mut self, now: u64, bundle: &mut Bundle) {
        if self.out.is_empty() {
            return;
        }
        self.begin_step(now);
        for at in 0..self.out.len() {
            if self.left == 0 || bundle.is_full {
                break;
            }
            let number = self.first.wrapping_add(at as u32);
            let segment = &self.out[at];
            if at < self.sent {
                if segment.is_there || segment.due > now && !self.is_lost(segment.at) {
                    continue;
                }
                self.again += 1;
            } else {
                // If there is no room, one of them finds out whether there is some again.
                if !is_after(self.limit, number) && self.flying > 0 {
                    break;
                }
                (self.sent, self.flying) = (at + 1, self.flying + 1);
            }
            (self.left, self.tried, self.is_unknown) = (self.left - 1, self.tried + 1, false);
            let is_question = self.out[at].data.is_empty();
            let out = bundle.room(DATA_HEAD + if is_question { SIGN } else { self.out[at].data.len() });
            self.write(DATA, [now as u32, number, self.first], out);
            let patience = self.patience;
            let segment = &mut self.out[at];
            out.extend_from_slice(&(segment.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&segment.data);
            segment.times += 1;
            // It waits a little longer each time, but not much.
            let wait = patience * u64::from((segment.times + 1).min(8)) / 2;
            (segment.at, segment.due) = (now, now + wait);
            if is_question {
                // Nobody takes a segment without data if it is the last one of a datagram.
                self.sign(ALIVE, bundle);
            }
        }
    }

    /// When there is something to do again if nothing happens. `is_free` tells whether something can be sent.
    fn deadline(&self, now: u64, is_free: bool) -> u64 {
        let end = self.heard.map_or(self.said.map_or(SILENCE, |_| FIRST_SILENCE), |at| at + SILENCE);
        match self.state {
            State::Over => return now,
            // Somebody still reads what has come.
            State::Ended => return if self.goodbyes == 0 { now } else { now + FAREWELL },
            State::Ending => return GOODBYES.get(self.goodbyes).map_or(now, |time| self.since + time),
            _ if !is_free => return end,
            _ => {}
        }
        let mut next = end.min(self.said.map_or(end, |at| at + QUIET));
        if self.is_unknown {
            next = next.min(self.first_is_due());
        }
        if self.state == State::Closing {
            next = next.min(self.since + FAREWELL + 1);
        }
        for at in self.news.iter().map(|news| news.next).chain(self.question) {
            next = next.min(at);
        }
        let sent = self.out.iter().take(self.sent).filter(|segment| !segment.is_there);
        let again = sent.map(|segment| if self.is_lost(segment.at) { now } else { segment.due }).min();
        let new = self.out.len() > self.sent
            && (self.flying == 0 || is_after(self.limit, self.first.wrapping_add(self.sent as u32)));
        if let Some(due) = [again, new.then_some(now)].into_iter().flatten().min() {
            let step = if self.left == 0 { self.step + self.step_length(now) } else { 0 };
            next = next.min(due.max(step));
        }
        next
    }
}

/// A stream with its sockets.
pub struct Kcp {
    talk: Talk,
    line: Line,
    /// The connection has the other end, and nobody else.
    end: Socket,
    pub owner: Token,
    /// When it began, and when the server has said something, in our milliseconds and in real ones.
    start: u64,
    heard: u64,
    /// Something has come in at the line or at our end, or there is room at our end.
    comes_in: bool,
    readable: bool,
    writable: bool,
    /// The connection says nothing more, and it does not listen, either.
    is_done: bool,
    is_alone: bool,
    /// The connection knows that there will be nothing more.
    is_shut: bool,
    pub timer: Timer,
}

impl Kcp {
    /// What epoll has told, about our end or about the line.
    pub fn notice(&mut self, is_end: bool, events: u32) {
        if is_end {
            self.readable |= events & (sys::IN | sys::HANGUP) != 0;
            self.writable |= events & sys::OUT != 0;
            self.is_alone |= events & sys::GONE != 0;
        } else {
            self.comes_in = true;
        }
    }

    /// After a mistake nobody knows what has been told before.
    pub fn watch_again(&mut self, epoll: &Epoll, token: Token) -> Result<()> {
        self.line.watch(epoll, token.pack(KCP), true)?;
        epoll.change(&self.end, sys::IN | sys::OUT, token.pack(KCP_END))?;
        self.comes_in = true;
        Ok(())
    }

    /// Gives the connection what has come.
    fn deliver(&mut self) -> Result<()> {
        while self.writable || self.is_alone {
            let parts: Vec<_> = self.talk.ready().take(PIECES).map(|data| part(data)).collect();
            if parts.is_empty() {
                break;
            }
            let all = parts.iter().map(|part| part.iov_len).sum();
            // What is empty has to be left out, too.
            let sent =
                if self.is_alone || all == 0 { Ok(Some(all)) } else { unsafe { sys::send(&self.end, &parts, 0) } };
            match sent {
                Ok(Some(count)) => self.talk.taken(count),
                Ok(None) => self.writable = false,
                Err(_) => self.is_alone = true,
            }
        }
        if !self.is_shut && !self.is_alone && self.talk.has_ended()? {
            self.is_shut = true;
            let _ = self.end.shutdown(Shutdown::Write);
        }
        Ok(())
    }

    /// Takes what the connection wants to say.
    fn collect(&mut self, inbox: &mut [u8], now: u64) {
        while self.readable && !self.is_done {
            let room = self.talk.room().min(inbox.len());
            if room == 0 {
                return;
            }
            match sys::receive(&self.end, &mut inbox[..room]) {
                Ok(Some(0)) => self.is_done = true,
                Ok(Some(count)) => self.talk.push(Bytes::copy_from_slice(&inbox[..count])),
                Ok(None) => self.readable = false,
                Err(_) => (self.is_done, self.is_alone) = (true, true),
            }
        }
        if self.is_done && self.is_alone {
            self.talk.close(now);
        }
    }
}

impl Core {
    /// Opens a stream to a server for the connection `owner`, which gets the other end of it.
    pub fn open_kcp(&mut self, server: &Server, plan: &Rc<Plan>, place: SocketAddr, owner: Token) -> Result<Socket> {
        let line = self.open_line(server, place, false)?;
        let (own, end) = Socket::pair(Domain::UNIX, Type::STREAM.nonblocking().cloexec(), None)?;
        let token = self.kcps.reserve();
        // Salamander takes datagrams that begin with a larger number for QUIC and cuts them. Servers mix the parts
        // up if some get lost, and nobody would notice that here.
        let mut talk = Talk::new(plan, self.dice() as u16 & 0x7fff);
        talk.asks = server.tls.is_none();
        let mut kcp = Kcp {
            talk,
            line,
            end,
            owner,
            start: self.now,
            heard: self.now + self.asleep,
            comes_in: false,
            readable: false,
            writable: false,
            is_done: false,
            is_alone: false,
            is_shut: false,
            timer: Timer::default(),
        };
        let watched = kcp
            .line
            .watch(&self.epoll, token.pack(KCP), false)
            .and_then(|()| self.epoll.add(&kcp.end, sys::IN | sys::OUT, token.pack(KCP_END)));
        if let Err(error) = watched {
            self.kcps.release(token);
            return Err(error.into());
        }
        self.kcps.put(token, Box::new(kcp));
        Ok(own)
    }

    /// Something has happened to a stream, or it is time for something.
    pub fn carry_on(&mut self, token: Token) {
        let Some(mut kcp) = self.kcps.take(token) else { return };
        let result = self.serve_kcp(&mut kcp, token);
        if matches!(result, Ok(true)) {
            return self.kcps.put(token, kcp);
        }
        self.kcps.release(token);
        let Some(why) = result.err().filter(|_| !kcp.is_alone) else { return };
        let server = self.conns.get(kcp.owner).map(|conn| conn.server.clone());
        self.on(kcp.owner, |_, _| Err(why));
        if !kcp.talk.is_forgotten {
            return;
        }
        // The others may have lost their server as well, but do not hear about it as long as they say nothing.
        for token in self.kcps.tokens() {
            if let Some(other) = self.kcps.get(token).filter(|other| other.line.address == kcp.line.address) {
                other.talk.ask(self.now - other.start);
                self.again.push((KCP, token));
            }
        }
        // Nobody has to wait for that if nobody uses them yet.
        let spares = server.map_or(Vec::new(), |server| server.pool.borrow().clone());
        for spare in spares {
            self.on(spare, |_, conn| {
                ensure!(conn.flow != Token::default(), "another connection has lost the server");
                Ok(())
            });
        }
    }

    /// Returns whether it goes on.
    fn serve_kcp(&mut self, kcp: &mut Kcp, token: Token) -> Result<bool> {
        stumble();
        let (moment, now, time) = (Instant::now(), self.now - kcp.start, self.now + self.asleep);
        let (talk, line) = (&mut kcp.talk, &mut kcp.line);
        if mem::take(&mut kcp.comes_in) {
            let (mut inbox, mut batch) = (mem::take(&mut self.inbox), self.take_batch());
            let heard = line.receive(&mut batch, &mut inbox, moment, |data| talk.hear(data, now));
            (self.inbox, self.batch) = (inbox, Some(batch));
            // After an error the kernel may have something more.
            kcp.comes_in = match heard {
                Ok((_, is_more)) => is_more,
                Err(error) if is_harmless(&error, line, talk.heard.is_some()) => true,
                Err(error) => return Err(error).context("mKCP"),
            };
            if kcp.comes_in {
                self.again.push((KCP, token));
            }
            if talk.heard == Some(now) {
                kcp.heard = time;
            }
        }
        if talk.said.is_none() {
            // Nobody has asked it for anything.
            kcp.heard = time;
        }
        let silence = if talk.heard.is_some() { SILENCE } else { FIRST_SILENCE };
        ensure!(!talk.is_forgotten, "the server does not know the stream any more");
        let is_silent = talk.state != State::Ended && time - kcp.heard >= silence;
        ensure!(!is_silent, "the server says nothing over mKCP");
        line.tick(moment);
        kcp.deliver()?;
        let mut inbox = mem::take(&mut self.inbox);
        kcp.collect(&mut inbox, now);
        self.inbox = inbox;

        let (talk, line) = (&mut kcp.talk, &mut kcp.line);
        let (mut problem, mut emsgsize) = (None, false);
        let mut judge = |result: std::io::Result<bool>, line: &mut Line, is_known: bool| match result {
            Ok(is_free) => is_free,
            Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                line.disable_cuts();
                emsgsize = true;
                true
            }
            Err(error) if is_harmless(&error, line, is_known) => true,
            Err(error) => {
                problem = Some(error);
                false
            }
        };
        let is_known = talk.heard.is_some();
        let sent = line.flush(moment);
        let mut is_free = judge(sent, line, is_known);
        if is_free {
            self.front = talk.speak(now, mem::take(&mut self.front), &mut |data, each| {
                let sent = line.send(data, each, moment);
                is_free = judge(sent, line, is_known);
                is_free
            });
        }
        if emsgsize {
            talk.note_emsgsize();
        }
        if let Some(problem) = problem {
            return Err(problem).context("mKCP");
        }
        if talk.state == State::Over {
            note!(Debug, "a stream over mKCP to {} is over", line.address);
            return Ok(false);
        }
        line.watch(&self.epoll, token.pack(KCP), false)?;
        let next = kcp.start + talk.deadline(now, is_free).max(now + 1);
        let line = line.deadline().map(|at| self.time_of(at));
        kcp.timer.wake = line.map_or(next, |at| at.min(next));
        self.arm(&mut kcp.timer, KCP, token);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mask::Dice;
    use serde_json::json;

    /// Two sides, and datagrams on their way between them with the time of their arrival.
    struct Pair {
        sides: [Talk; 2],
        ways: [Vec<(u64, Vec<u8>)>; 2],
        now: u64,
        dice: Dice,
        /// Of a hundred datagrams so many get lost, and so long the others take.
        loss: u64,
        delay: (u64, u64),
        count: usize,
    }

    impl Pair {
        fn new(settings: Value, loss: u64, delay: (u64, u64)) -> Self {
            let plan = Rc::new(Plan::read(&settings).unwrap());
            Self {
                sides: [Talk::new(&plan, 7), Talk::new(&plan, 7)],
                ways: [Vec::new(), Vec::new()],
                now: 0,
                dice: Dice::new(9),
                loss,
                delay,
                count: 0,
            }
        }

        fn step(&mut self) {
            for side in [0, 1] {
                let (come, wait) = mem::take(&mut self.ways[1 - side]).into_iter().partition(|(at, _)| *at <= self.now);
                self.ways[1 - side] = wait;
                for (_, data) in come {
                    self.sides[side].hear(BytesMut::from(&data[..]), self.now);
                }
                let (way, dice, count) = (&mut self.ways[side], &mut self.dice, &mut self.count);
                let (loss, delay, now) = (self.loss, self.delay, self.now);
                self.sides[side].speak(now, Vec::new(), &mut |data, each| {
                    for datagram in data.chunks(each) {
                        *count += 1;
                        if dice.between((1, 100)) > loss {
                            way.push((now + dice.between(delay), datagram.to_vec()));
                        }
                    }
                    true
                });
            }
            let next = |side: usize| self.sides[side].deadline(self.now, true);
            let come = self.ways.iter().flatten().map(|(at, _)| *at);
            self.now = come.chain([next(0), next(1)]).min().unwrap().max(self.now + 1);
        }

        /// Reads what a side has got.
        fn read(&mut self, side: usize) -> Vec<u8> {
            let talk = &mut self.sides[side];
            let data = talk.ready().flat_map(|data| data.iter().copied()).collect::<Vec<_>>();
            talk.taken(data.len());
            data
        }
    }

    fn some(count: usize) -> Vec<u8> {
        (0..count).map(|at| (at * 7 + at / 251) as u8).collect()
    }

    #[test]
    fn data_arrives_whatever_gets_lost() {
        for (loss, delay) in [(0, (1, 1)), (0, (40, 60)), (10, (20, 80)), (40, (5, 200))] {
            let mut pair = Pair::new(json!({}), loss, delay);
            let all = [some(1_500_000), some(400_000)];
            let (mut put, mut got) = ([0; 2], [Vec::new(), Vec::new()]);
            while got[0].len() < all[1].len() || got[1].len() < all[0].len() {
                assert!(pair.now < 120_000, "{loss} {delay:?}: {} {}", got[0].len(), got[1].len());
                for side in [0, 1] {
                    let count = pair.sides[side].room().min(all[side].len() - put[side]).min(50_000);
                    pair.sides[side].push(Bytes::copy_from_slice(&all[side][put[side]..][..count]));
                    put[side] += count;
                    let read = pair.read(side);
                    got[side].extend_from_slice(&read);
                }
                pair.step();
            }
            assert!(got[0] == all[1] && got[1] == all[0]);
            println!("loss {loss}, delay {delay:?}: {} ms, {} datagrams", pair.now, pair.count);
            let needed = 1_900_000 / 1332;
            let most = if loss == 0 { needed * 5 / 4 } else { needed * 4 };
            assert!(pair.count < most, "loss {loss}: {} datagrams", pair.count);
        }
    }

    #[test]
    fn both_sides_learn_about_the_end() {
        for loss in [0, 30] {
            let mut pair = Pair::new(json!({}), loss, (30, 40));
            pair.sides[0].push(Bytes::from(some(100_000)));
            pair.sides[0].close(0);
            let mut got = Vec::new();
            while !pair.sides[1].has_ended().unwrap() {
                pair.step();
                got.extend(pair.read(1));
                assert!(pair.now < 20_000);
            }
            assert!(got == some(100_000));
            let now = pair.now;
            pair.sides[1].close(now);
            assert_eq!(pair.sides[1].state, State::Over);
            while pair.sides[0].state != State::Over {
                pair.step();
                assert!(pair.now < now + 2000);
            }
        }
    }

    #[test]
    fn whoever_wants_to_end_is_asked() {
        let mut pair = Pair::new(json!({}), 0, (30, 40));
        pair.sides[0].asks = true;
        pair.sides[1].push(Bytes::from(some(5000)));
        let mut got = Vec::new();
        while pair.now < 1000 {
            pair.step();
            got.extend(pair.read(0));
        }
        assert!(got == some(5000));
        // Nobody reads anything of the question, and it is over.
        assert_eq!((pair.sides[0].first, pair.sides[1].wanted, pair.sides[1].parts.len()), (1, 0, 1));
        assert!(pair.read(1).is_empty() && pair.sides[1].wanted == 1);
        assert!(pair.sides[0].out.is_empty() && pair.sides[0].question.is_none());
    }

    #[test]
    fn a_server_that_has_begun_again_is_noticed() {
        let mut pair = Pair::new(json!({}), 0, (30, 40));
        for _ in 0..3 {
            pair.sides[0].push(Bytes::from(some(5000)));
            for _ in 0..40 {
                pair.step();
                pair.read(1);
            }
        }
        assert!(!pair.sides[0].is_forgotten);
        let plan = pair.sides[1].plan.clone();
        pair.sides[1] = Talk::new(&plan, 7);
        pair.sides[1].since = pair.now;
        let began = pair.now;
        pair.sides[0].push(Bytes::from(some(5000)));
        while !pair.sides[0].is_forgotten {
            pair.step();
            assert!(pair.now < began + 3000);
        }
    }

    #[test]
    fn a_server_that_begins_again_before_its_first_word_is_noticed() {
        // Only with the second one it is known that somebody reads.
        for times in [1, 2] {
            let mut pair = Pair::new(json!({}), 0, (30, 40));
            for _ in 0..times {
                pair.sides[0].push(Bytes::from(some(500)));
                while !pair.sides[0].out.is_empty() {
                    pair.step();
                    pair.read(1);
                }
            }
            assert_eq!(pair.sides[0].known.is_some(), times == 2);
            let plan = pair.sides[1].plan.clone();
            pair.sides[1] = Talk::new(&plan, 7);
            pair.sides[1].since = pair.now;
            let began = pair.now;
            while !pair.sides[0].is_forgotten {
                pair.step();
                assert!(pair.now < began + DOUBT + 200);
            }
        }
        // Whoever gets an answer in time does not ask.
        let mut pair = Pair::new(json!({}), 0, (30, 40));
        pair.sides[0].push(Bytes::from(some(500)));
        while pair.sides[1].parts.is_empty() {
            pair.step();
        }
        pair.sides[1].push(Bytes::from(some(500)));
        while pair.now < 3000 {
            pair.step();
            pair.read(0);
        }
        assert_eq!((pair.sides[0].first, pair.sides[0].question), (1, None));
    }

    #[test]
    fn a_quiet_stream_costs_little() {
        let mut pair = Pair::new(json!({}), 0, (30, 40));
        pair.sides[0].push(Bytes::from_static(b"hello"));
        while pair.now < 3000 {
            pair.step();
            pair.read(1);
        }
        let count = pair.count;
        // Two of them are a question and what it is answered with, as there was no other answer.
        assert!(count < 8, "{count}");
        while pair.now < 63_000 {
            pair.step();
        }
        assert!(pair.count - count <= 14, "{}", pair.count - count);
        assert!(pair.sides.iter().all(|side| side.state == State::Open && side.news.is_empty()));
    }

    #[test]
    fn whoever_reads_nothing_gets_no_more() {
        let mut pair = Pair::new(json!({"downlinkCapacity": 1}), 0, (10, 10));
        let room = pair.sides[0].room();
        pair.sides[0].push(Bytes::from(some(room)));
        while pair.now < 5000 {
            pair.step();
        }
        // It has got what it has room for, and now and then somebody asks for more.
        assert_eq!(pair.sides[1].parts.len(), 38);
        let count = pair.count;
        assert!(count < 150, "{count}");
        let mut got = Vec::new();
        while got.len() < room {
            got.extend(pair.read(1));
            pair.step();
            assert!(pair.now < 8000);
        }
        assert!(got == some(room));
    }

    #[test]
    fn nobody_shouts_into_the_dark() {
        let mut pair = Pair::new(json!({}), 0, (10, 10));
        pair.sides[0].push(Bytes::from(some(10_000)));
        while pair.now < 1000 {
            pair.step();
            pair.read(1);
        }
        pair.loss = 100;
        let room = pair.sides[0].room();
        pair.sides[0].push(Bytes::from(some(room)));
        while pair.now < 3000 {
            pair.step();
        }
        let count = pair.count;
        while pair.now < 20_000 {
            pair.step();
        }
        assert!(pair.count - count < 90, "{}", pair.count - count);
        // As soon as somebody hears it, everything goes on.
        pair.loss = 0;
        let mut got = 0;
        while got < room {
            pair.step();
            got += pair.read(1).len();
            assert!(pair.now < 23_000, "{got} of {room}");
        }
    }

    #[test]
    fn segments_look_like_those_of_others() {
        let plan = Rc::new(Plan::read(&json!({})).unwrap());
        assert_eq!((plan.ours, plan.theirs, plan.most), (194, 776, 1553));
        let mut talk = Talk::new(&plan, 0x0102);
        let mut out = Vec::new();
        let mut speak = |talk: &mut Talk, now| {
            out.clear();
            talk.speak(now, Vec::new(), &mut |data, _| {
                out.extend_from_slice(data);
                true
            });
            out.clone()
        };
        talk.push(Bytes::from_static(b"hello"));
        assert_eq!(speak(&mut talk, 3), b"\x01\x02\x01\0\0\0\0\x03\0\0\0\0\0\0\0\0\0\x05hello");
        // It has arrived, there is an answer, and nothing more to say than that.
        talk.hear(BytesMut::from(&b"\x01\x02\0\0\0\0\x03\x09\0\0\0\x01\0\0\0\x03\x01\0\0\0\0"[..]), 90);
        assert!(talk.out.is_empty() && talk.time == 87);
        talk.hear(BytesMut::from(&b"\x01\x02\x01\0\0\0\0\x50\0\0\0\0\0\0\0\0\0\x02hi"[..]), 90);
        assert_eq!(
            speak(&mut talk, 91),
            b"\x01\x02\0\0\0\0\x03\x08\0\0\0\0\0\0\0\x50\x01\0\0\0\0\x01\x02\x03\0\0\0\0\x01\0\0\0\0\0\0\x01\x43"
        );
        assert_eq!(talk.ready().next().unwrap(), &b"hi"[..]);
        // Another stream, and one that is cut.
        talk.hear(BytesMut::from(&b"\x01\x03\x02\0\0\0\0\0\0\0\0\0\0\0\0\0"[..]), 95);
        talk.hear(BytesMut::from(&b"\x01\x02\x02\0\0\0\0\0\0\0\0\0\0\0\0"[..]), 95);
        assert_eq!(talk.state, State::Open);
        talk.hear(BytesMut::from(&b"\x01\x02\x02\0\0\0\0\x05\0\0\0\x01\0\0\0\x09"[..]), 95);
        assert_eq!(talk.state, State::Ended);
        talk.taken(2);
        assert!(talk.has_ended().is_err());
    }

    #[test]
    fn nonsense_is_no_problem() {
        let plan = Rc::new(Plan::read(&json!({})).unwrap());
        // What a server says after it has got something.
        let mut pair = Pair::new(json!({}), 0, (1, 1));
        pair.sides[0].push(some(9000).into());
        pair.sides[1].push(some(5000).into());
        let mut usual = Vec::new();
        for _ in 0..12 {
            pair.step();
            usual.extend(pair.ways[1].iter().map(|(_, data)| data.clone()));
        }
        assert!(usual.len() > 3);
        let usual: Vec<_> = usual.iter().map(|data| &data[..]).collect();
        let fresh = || {
            let mut talk = Talk::new(&plan, 7);
            talk.push(some(9000).into());
            talk
        };
        let (mut talk, mut now) = (fresh(), 0);
        crate::nonsense::feed(20_000, &usual, |data| {
            now += 7;
            talk.hear(BytesMut::from(data), now);
            talk.speak(now, Vec::new(), &mut |_, _| true);
            talk.deadline(now, true);
            let count = talk.ready().map(|data| data.len()).sum();
            talk.taken(count);
            if now % 700 == 0 {
                (talk, now) = (fresh(), 0);
            }
        });
    }
}
