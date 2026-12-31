//! HTTP/3 (RFC 9114), as far as a client needs it. Each request has a stream of QUIC, so what one of them
//! waits for does not hold up the others.

use std::mem;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use quinn_proto::{ConnectionError, Dir, Event, Side, StreamEvent, StreamId};

use crate::config::{Carrier, Login};
use crate::conn::{Conn, Phase, Role};
use crate::core::{CONN, Core};
use crate::hpack::Outcome;
use crate::qpack;
use crate::quic::{CANCELLED, DONE, End, Heard, Quic, REJECTED};
use crate::slab::Token;
use crate::sniff::Reader;

// Frames, and streams that are not for a request. Some of the numbers are the same.
pub const DATA: u64 = 0;
pub const HEADERS: u64 = 1;
const SETTINGS: u64 = 4;
const GOAWAY: u64 = 7;
const CONTROL: u64 = 0;
const PUSH: u64 = 1;
/// Both sides may have one of these for their tables of fields.
const TABLES: [u64; 2] = [2, 3];

/// A frame that means nothing. The type is one of those that are for this.
const FILLER: [u8; 42] = {
    let mut frame = [0; 42];
    (frame[0], frame[1]) = (0x21, 40);
    frame
};
/// Some servers do not read them, and only have room for so many.
const MOST_FILLERS: u16 = 1000;

/// Tells a server that nobody reads a stream of an unknown type.
const UNKNOWN_STREAM: u64 = 0x103;
/// The most fields of an answer, as Chrome allows it.
const FIELDS: usize = 256 << 10;
/// Whether a server of Hysteria lets us in, and how fast it can take something.
const WELCOME: u16 = 233;
const THEIR_SPEED: &str = "hysteria-cc-rx";
/// In front of a stream for a server of Hysteria.
pub const PLAIN: [u8; 2] = [0x44, 0x01];
const GONE: &str = "there is no connection";
/// What is read from one stream before the others have their turn.
const PART: usize = 256 << 10;
/// Room for what apps do not take, besides the usual window.
const MOST_HELD: u64 = 64 << 20;

// Frames

/// Writes a number as QUIC does.
fn number(out: &mut Vec<u8>, value: u64) {
    let size: usize = match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    };
    let start = out.len();
    out.extend_from_slice(&value.to_be_bytes()[8 - size..]);
    out[start] |= (size.ilog2() as u8) << 6;
}

/// In front of what a frame carries.
pub fn head(out: &mut Vec<u8>, kind: u64, size: usize) {
    number(out, kind);
    number(out, size as u64);
}

#[derive(Debug, PartialEq)]
enum Frame<'a> {
    /// A part of what a stream carries.
    Data(&'a [u8]),
    Fields(Vec<u8>),
    Settings,
    /// The server takes no requests on this stream and all after it.
    Goaway(u64),
}

/// Finds the frames in what comes in, however it is cut.
#[derive(Default)]
struct Frames {
    /// The start of a frame until its type and its length are known, and how much that is.
    head: [u8; 16],
    have: usize,
    /// What it is, and how much of it is still to come.
    current: Option<(u64, u64)>,
    body: Vec<u8>,
}

impl Frames {
    fn next<'i>(&mut self, input: &mut &'i [u8]) -> Result<Option<Frame<'i>>> {
        loop {
            let Some((kind, left)) = self.current else {
                let Some((&byte, rest)) = input.split_first() else { return Ok(None) };
                *input = rest;
                self.head[self.have] = byte;
                self.have += 1;
                let mut head = Reader(&self.head[..self.have]);
                if let (Some(kind), Some(size)) = (head.variable(), head.variable()) {
                    // The others are of HTTP/2, or for something that nobody has asked for.
                    ensure!(![2, 5, 6, 8, 9].contains(&kind), "a frame that nobody has asked for");
                    ensure!(
                        ![HEADERS, SETTINGS, GOAWAY].contains(&kind) || size < FIELDS as u64,
                        "a frame is too large"
                    );
                    (self.current, self.have) = (Some((kind, size)), 0);
                }
                continue;
            };
            let count = usize::try_from(left).unwrap_or(usize::MAX).min(input.len());
            let (part, rest) = input.split_at(count);
            *input = rest;
            let left = left - count as u64;
            self.current = (left > 0).then_some((kind, left));
            match kind {
                DATA if count > 0 => return Ok(Some(Frame::Data(part))),
                HEADERS | SETTINGS | GOAWAY => {
                    self.body.extend_from_slice(part);
                    if left == 0 {
                        let body = mem::take(&mut self.body);
                        return Ok(Some(match kind {
                            HEADERS => Frame::Fields(body),
                            SETTINGS => Frame::Settings,
                            _ => Frame::Goaway(Reader(&body).variable().context("a frame is too short")?),
                        }));
                    }
                }
                _ => {}
            }
            if left > 0 {
                return Ok(None);
            }
        }
    }

    /// Whether this may be the end.
    fn is_between(&self) -> bool {
        self.have == 0 && self.current.is_none()
    }
}

// Streams

struct Request {
    number: u32,
    frames: Frames,
    /// What there was no room for, and whether nothing more follows it. After that it is finished.
    rest: Bytes,
    is_last: bool,
    is_finished: bool,
    /// The app does not take what is there.
    is_held: bool,
    /// There are no frames, but only data.
    is_plain: bool,
}

/// A stream that the server has opened, and what it is for as soon as that is known.
struct Other {
    id: StreamId,
    head: Vec<u8>,
    kind: Option<u64>,
    frames: Frames,
}

/// What a connection has over HTTP/3.
pub struct H3 {
    /// None until the server has answered.
    pub quic: Option<Box<Quic>>,
    /// The next stream, which has no request yet.
    ready: Option<StreamId>,
    /// In the order of their numbers.
    requests: Vec<Request>,
    others: Vec<Other>,
    /// Requests for which something has come in, and whether there is something else.
    readable: Vec<u32>,
    hears: bool,
    /// How long it may be quiet as long as there are requests, and when the server was asked for a sign of
    /// life for the last time.
    pub beat: u64,
    pub beat_explicit: bool,
    pub beaten: u64,
    pub beat_pending: bool,
    /// How many [fillers](FILLER) the server has got, and what there was no room for of the last one.
    fillers: u16,
    filler: Bytes,
    /// How much the server may send on all streams and on one of them before somebody takes it.
    windows: (u64, u64),
    /// There are no requests any more. New streams carry only what somebody says.
    pub is_plain: bool,
}

/// Our requests have numbers from 1 on.
fn stream(number: u32) -> StreamId {
    StreamId::new(Side::Client, Dir::Bi, u64::from(number) - 1)
}

fn number_of(id: StreamId) -> Option<u32> {
    u32::try_from(id.index() + 1).ok().filter(|_| id.initiator() == Side::Client && id.dir() == Dir::Bi)
}

impl H3 {
    pub fn new(carrier: &Carrier) -> Self {
        Self {
            quic: None,
            ready: None,
            requests: Vec::new(),
            others: Vec::new(),
            readable: Vec::new(),
            hears: false,
            beat: carrier.beat,
            beat_explicit: carrier.beat_explicit,
            beaten: 0,
            beat_pending: false,
            fillers: 0,
            filler: Bytes::new(),
            windows: carrier.windows,
            is_plain: false,
        }
    }

    /// The server has taken the connection.
    pub fn begin(&mut self, mut quic: Box<Quic>) -> Result<()> {
        let id = quic.open_stream(Dir::Uni).context("the server does not let us speak HTTP/3")?;
        let mut first = Vec::new();
        number(&mut first, CONTROL);
        // 6: how large the fields of an answer may be.
        let mut settings = Vec::new();
        number(&mut settings, 6);
        number(&mut settings, FIELDS as u64);
        head(&mut first, SETTINGS, settings.len());
        first.append(&mut settings);
        quic.hurry(id);
        ensure!(quic.write(id, &mut first.into()), "the server does not take our settings");
        if quic.idle() > 0 {
            self.beat = self.beat.min((quic.idle() / 2).max(1));
        }
        self.quic = Some(quic);
        Ok(())
    }

    /// Makes a question larger. A server that has begun again only tells us that it does not know the connection if that
    /// takes less than what it has got from us.
    fn fill(&mut self) {
        let Some(quic) = self.quic.as_mut().filter(|_| self.fillers < MOST_FILLERS) else { return };
        if self.filler.is_empty() {
            self.filler = Bytes::from_static(&FILLER);
            self.fillers += 1;
        }
        // Our stream for settings, which is the first one.
        quic.write(StreamId::new(Side::Client, Dir::Uni, 0), &mut self.filler);
    }

    /// Asks the server for a sign of life, or for one that it does not know the connection.
    pub fn ask(&mut self) {
        self.fill();
        if let Some(quic) = &mut self.quic {
            quic.ping();
        }
    }

    pub fn quic(&mut self) -> Result<&mut Quic> {
        self.quic.as_deref_mut().context(GONE)
    }

    fn find(&mut self, number: u32) -> Option<&mut Request> {
        self.requests.binary_search_by_key(&number, |request| request.number).ok().map(|at| &mut self.requests[at])
    }

    /// Whether the server takes one more request now.
    pub fn may_open(&mut self) -> bool {
        if self.ready.is_none() {
            self.ready = self.quic.as_mut().and_then(|quic| quic.open_stream(Dir::Bi));
        }
        self.ready.is_some()
    }

    /// There is a request with this number. One that is urgent goes before the others.
    pub fn open(&mut self, number: u32, is_urgent: bool) {
        let id = self.ready.take();
        debug_assert_eq!(id, Some(stream(number)));
        if let Some(quic) = self.quic.as_mut().filter(|_| is_urgent) {
            quic.hurry(stream(number));
        }
        self.requests.push(Request {
            number,
            frames: Frames::default(),
            rest: Bytes::new(),
            is_last: false,
            is_finished: false,
            is_held: false,
            is_plain: self.is_plain,
        });
    }

    /// Requests that have [something](Self::write) for which there was no room yet.
    pub fn blocked(&self) -> impl Iterator<Item = u32> {
        self.requests.iter().filter(|request| !request.rest.is_empty()).map(|request| request.number)
    }

    /// Sends something with a request. If there is no room for all of it, the rest follows later.
    pub fn write(&mut self, number: u32, data: impl Into<Bytes>, is_last: bool) {
        let Some(request) = self.find(number) else { return };
        debug_assert!(request.rest.is_empty() && !request.is_last);
        (request.rest, request.is_last) = (data.into(), is_last);
        self.go_on(number);
    }

    /// Returns whether everything has found room.
    fn go_on(&mut self, number: u32) -> bool {
        let Ok(at) = self.requests.binary_search_by_key(&number, |request| request.number) else { return true };
        let request = &mut self.requests[at];
        let Some(quic) = &mut self.quic else { return true };
        if !quic.write(stream(number), &mut request.rest) {
            return false;
        }
        if request.is_last && !request.is_finished {
            request.is_finished = true;
            quic.finish(stream(number));
        }
        true
    }

    /// Nothing more is sent with a request, because the server does not want it or nobody needs the answer.
    pub fn reset(&mut self, number: u32, code: u64) {
        if let Some(request) = self.find(number) {
            (request.rest, request.is_last, request.is_finished) = (Bytes::new(), true, true);
        }
        if let Some(quic) = &mut self.quic {
            quic.reset(stream(number), code);
        }
    }

    /// The app has left, but what it has said last still counts.
    pub fn leave(&mut self, number: u32) {
        let Some(request) = self.find(number).filter(|request| request.rest.is_empty()) else { return };
        let was_finished = mem::replace(&mut request.is_finished, true);
        self.remove(number);
        if let Some(quic) = &mut self.quic {
            if !was_finished {
                quic.finish(stream(number));
            }
            quic.stop(stream(number), CANCELLED);
        }
    }

    /// Nobody needs a request any more.
    pub fn cancel(&mut self, number: u32) {
        if self.find(number).is_none() {
            return;
        }
        self.remove(number);
        if let Some(quic) = &mut self.quic {
            quic.reset(stream(number), CANCELLED);
            quic.stop(stream(number), CANCELLED);
        }
    }

    /// The answer is complete. What was not sent before that is of no use.
    pub fn remove(&mut self, number: u32) {
        let Ok(at) = self.requests.binary_search_by_key(&number, |request| request.number) else { return };
        let request = self.requests.remove(at);
        if let Some(quic) = self.quic.as_mut().filter(|_| !request.is_finished) {
            quic.reset(stream(number), CANCELLED);
        }
        if request.is_held {
            self.make_room();
        }
    }

    /// Reads nothing more of an answer as long as its app does not take what is there.
    pub fn hold(&mut self, number: u32, is_held: bool) {
        let Some(request) = self.find(number).filter(|request| request.is_held != is_held) else { return };
        request.is_held = is_held;
        if !is_held {
            self.notice(number);
        }
        self.make_room();
    }

    /// What waits for some apps must not take the room of the others.
    fn make_room(&mut self) {
        let held = self.requests.iter().filter(|request| request.is_held).count() as u64;
        if let Some(quic) = &mut self.quic {
            let (all, each) = self.windows;
            quic.allow(all + (held * each).min(MOST_HELD));
        }
    }

    fn notice(&mut self, number: u32) {
        if !self.readable.contains(&number) {
            self.readable.push(number);
        }
    }

    /// Whether something is there that can be read.
    pub fn is_readable(&self) -> bool {
        !self.readable.is_empty()
    }
}

/// One of 62 letters and digits.
fn letter(dice: u64) -> char {
    char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[(dice % 62) as usize])
}

impl Core {
    /// Goes on with a connection over QUIC.
    pub fn advance_quic(&mut self, conn: &mut Conn) -> Result<()> {
        let now = Instant::now();
        if conn.readable {
            let heard = self.hear_quic(conn.h3().quic()?, now)?;
            conn.readable = heard.is_more;
            if heard.is_more {
                self.again.push((CONN, conn.token));
            }
            if heard.is_real {
                self.hear_from(conn, heard.size);
            }
        }
        if !conn.readable && conn.is_open() && conn.is_strange(now) {
            self.suspect(conn)?;
        }
        let (mut lost, mut is_free, mut free) = (None, false, Vec::new());
        let h3 = conn.h3();
        if h3.quic()?.is_late(now) {
            // The library is about to ask.
            h3.fill();
        }
        let quic = h3.quic.as_mut().context(GONE)?;
        quic.tick(now);
        // It may have told us something that leads to an answer.
        quic.changed = true;
        while let Some(event) = quic.next() {
            match event {
                Event::ConnectionLost { reason } => lost = Some(reason),
                Event::Stream(StreamEvent::Opened { .. }) => {
                    while let Some(id) = quic.accept() {
                        h3.others.push(Other { id, head: Vec::new(), kind: None, frames: Frames::default() });
                    }
                    h3.hears = true;
                }
                Event::Stream(StreamEvent::Readable { id }) => match number_of(id) {
                    Some(number) if !h3.readable.contains(&number) => h3.readable.push(number),
                    Some(_) => {}
                    None => h3.hears = true,
                },
                Event::Stream(StreamEvent::Writable { id }) => free.extend(number_of(id).map(|number| (number, None))),
                Event::Stream(StreamEvent::Stopped { id, error_code }) => {
                    free.extend(number_of(id).map(|number| (number, Some(error_code.into_inner()))));
                }
                Event::Stream(StreamEvent::Available { .. }) => is_free = true,
                _ => {}
            }
        }
        if mem::take(&mut conn.h3().hears) {
            self.read_others(conn)?;
        }
        self.read_requests(conn)?;
        if let Some(reason) = lost {
            // What has come in before that still counts.
            while conn.h3().is_readable() {
                self.read_requests(conn)?;
            }
            conn.ended = matches!(reason, ConnectionError::ConnectionClosed(_) | ConnectionError::ApplicationClosed(_));
            return Err(conn.h3().quic()?.explain(reason));
        }
        for (number, code) in free {
            let found = conn.streams.find(number);
            if let Some(code) = code {
                conn.h3().reset(number, code);
                is_free = true;
                if let Some((flow, Role::Long | Role::Both)) = found.filter(|_| code != REJECTED) {
                    // The server does not listen any more. Its answer may still go on.
                    self.serve(conn, flow, |core, _, flow| {
                        if !flow.uploaded {
                            core.all_sent(flow);
                        }
                        Ok(())
                    });
                }
            } else if conn.h3().go_on(number)
                && let Some((flow, _)) = found
            {
                self.serve(conn, flow, Self::upload);
            }
        }
        if is_free {
            self.resume(conn);
        }
        Ok(())
    }

    /// Tells a server of Hysteria who we are. Before it has answered, it takes nothing else.
    pub fn log_in(&mut self, conn: &mut Conn, login: &Login) -> Result<()> {
        conn.phase = Phase::Login;
        ensure!(conn.may_open(), "the server allows no streams");
        let padding: String = (0..256 + self.dice() % 1792).map(|_| letter(self.dice())).collect();
        let down = login.down.to_string();
        let mut fields = qpack::BEGIN.to_vec();
        qpack::known(&mut fields, qpack::POST);
        qpack::known(&mut fields, qpack::HTTPS);
        let own = [
            (":authority", "hysteria"),
            ("hysteria-auth", &login.auth),
            (THEIR_SPEED, &down),
            ("hysteria-padding", &padding),
        ];
        qpack::field(&mut fields, qpack::PATH, b"/auth");
        fields.extend(qpack::fields(&own));
        let mut out = Vec::with_capacity(fields.len() + 16);
        head(&mut out, HEADERS, fields.len());
        out.append(&mut fields);
        let number = conn.open_own();
        conn.h3().write(number, out, true);
        Ok(())
    }

    fn logged_in(&mut self, conn: &mut Conn, number: u32, fields: &[u8]) -> Result<()> {
        let status = qpack::status(fields)?;
        if status < 200 {
            return Ok(());
        }
        ensure!(status == WELCOME, "the server does not let us in (hysteriaSettings.auth), it answers with {status}");
        conn.cancel(number, Token::default());
        let server = conn.server.clone();
        let login = server.transport.http().and_then(|http| http.carrier.as_ref()?.login.as_ref());
        let up = login.map_or(0, |login| login.up);
        let theirs = qpack::find(fields, THEIR_SPEED)?;
        let h3 = conn.h3();
        h3.is_plain = true;
        if let Some(pace) = h3.quic()?.pace.as_ref().filter(|_| up > 0) {
            pace.set(if theirs > 0 { up.min(theirs) } else { up });
        }
        self.secured(conn)
    }

    fn read_requests(&mut self, conn: &mut Conn) -> Result<()> {
        for number in mem::take(&mut conn.h3().readable) {
            self.read_request(conn, number)?;
        }
        if conn.h3().is_readable() {
            self.again.push((CONN, conn.token));
        }
        Ok(())
    }

    /// Reads what has come in for a request.
    fn read_request(&mut self, conn: &mut Conn, number: u32) -> Result<()> {
        let h3 = conn.h3();
        let Some(request) = h3.find(number).filter(|request| !request.is_held) else { return Ok(()) };
        let (mut frames, mut parts, is_plain) = (mem::take(&mut request.frames), Vec::new(), request.is_plain);
        let end = h3.quic()?.read(stream(number), PART, &mut parts);
        for data in &parts {
            let mut data = &data[..];
            if is_plain {
                self.body(conn, number, data);
                continue;
            }
            while let Some(frame) = frames.next(&mut data)? {
                match frame {
                    Frame::Data(data) => self.body(conn, number, data),
                    Frame::Fields(fields) if matches!(conn.phase, Phase::Login) => {
                        self.logged_in(conn, number, &fields)?;
                    }
                    Frame::Fields(fields) => {
                        self.deliver(conn);
                        self.judge(conn, number, Outcome { status: qpack::status(&fields)?, code: None }, false);
                    }
                    Frame::Settings | Frame::Goaway(_) => bail!("a frame that does not belong to a request"),
                }
            }
        }
        // After this the data is gone.
        self.deliver(conn);
        let is_between = frames.is_between();
        // Its app may have gone away by now.
        let Some(request) = conn.h3().find(number) else { return Ok(()) };
        request.frames = frames;
        match end {
            End::Later => {}
            End::More => conn.h3().notice(number),
            End::Done if is_between => self.ended(conn, number),
            End::Done | End::Gone => self.broken_off(conn, number, false, "the answer is not complete"),
            End::Reset(REJECTED) => self.refused(conn, number),
            End::Reset(code) => {
                self.broken_off(conn, number, code == DONE, &format!("the server has ended a request, code {code:#x}"));
            }
        }
        Ok(())
    }

    /// Reads what a server says that is not for a request.
    fn read_others(&mut self, conn: &mut Conn) -> Result<()> {
        let token = conn.token;
        let h3 = conn.h3();
        let quic = h3.quic.as_mut().context(GONE)?;
        let (mut at, mut last) = (0, None);
        while at < h3.others.len() {
            let other = &mut h3.others[at];
            let mut parts = Vec::new();
            let end = quic.read(other.id, PART, &mut parts);
            for data in &parts {
                let mut data = &data[..];
                while other.kind.is_none()
                    && let Some((byte, rest)) = data.split_first()
                {
                    other.head.push(*byte);
                    other.kind = Reader(&other.head).variable();
                    data = rest;
                }
                while other.kind == Some(CONTROL)
                    && let Some(frame) = other.frames.next(&mut data)?
                {
                    match frame {
                        Frame::Settings => {}
                        Frame::Goaway(first) => last = Some(first / 4),
                        Frame::Data(_) | Frame::Fields(_) => bail!("a frame that belongs to a request"),
                    }
                }
            }
            let is_over = matches!(end, End::Done | End::Reset(_) | End::Gone);
            match other.kind {
                Some(PUSH) => bail!("the server sends something that nobody has asked for"),
                Some(CONTROL) => ensure!(!is_over, "the server does not go on with HTTP/3"),
                Some(kind) if !is_over && !TABLES.contains(&kind) => {
                    quic.stop(other.id, UNKNOWN_STREAM);
                    h3.others.swap_remove(at);
                    continue;
                }
                _ if is_over => {
                    h3.others.swap_remove(at);
                    continue;
                }
                _ => {}
            }
            if end == End::More {
                h3.hears = true;
                self.again.push((CONN, token));
            }
            at += 1;
        }
        if let Some(last) = last {
            self.takes_no_more(conn, u32::try_from(last).unwrap_or(u32::MAX));
        }
        Ok(())
    }

    /// Sends what is ready, and finds out when there is something to do again.
    pub fn flush_quic(&mut self, conn: &mut Conn) -> Result<()> {
        let (now, time, token) = (Instant::now(), self.now + self.asleep, conn.token);
        let (is_used, heard, then) = (!conn.streams.list.is_empty(), conn.heard, conn.then);
        let is_sure = !conn.held && conn.is_open();
        let own_ip = conn.own_ip();
        let learned_beat = self.nat.interval(own_ip, true);
        let h3 = conn.h3();
        if !h3.beat_explicit {
            let server_idle = h3.quic.as_ref().map_or(0, |q| q.idle());
            h3.beat = if server_idle > 0 { learned_beat.min((server_idle / 2).max(1)) } else { learned_beat };
        }
        let is_quiet = is_used && time >= heard.max(h3.beaten) + h3.beat;
        let quic = h3.quic.as_mut().context(GONE)?;
        if is_quiet {
            // Whoever is on the way must not forget the connection.
            quic.ping();
            h3.beaten = time;
            h3.beat_pending = true;
        }
        if quic.flush(now, &mut self.front)? {
            self.again.push((CONN, token));
        }
        quic.watch(&self.epoll, token.pack(CONN), false)?;
        let next = quic.deadline().map(|at| self.time_of(at));
        let beat = is_used.then(|| heard.max(h3.beaten) + h3.beat - self.asleep);
        let doubt = quic.doubt().filter(|_| is_sure).map(|at| self.time_of(at));
        let times = [next, beat, doubt, Some(then)];
        conn.timer.wake = times.into_iter().flatten().filter(|at| *at > 0).min().unwrap_or(0);
        self.arm(&mut conn.timer, CONN, token);
        Ok(())
    }

    /// Reads once what a server has sent.
    pub fn hear_quic(&mut self, quic: &mut Quic, now: Instant) -> Result<Heard> {
        let (mut inbox, mut batch) = (mem::take(&mut self.inbox), self.take_batch());
        let result = quic.receive(&mut batch, &mut inbox, now);
        (self.inbox, self.batch) = (inbox, Some(batch));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_as_short_as_possible() {
        // The examples of RFC 9000, A.1.
        for (value, written) in [
            (37, &b"\x25"[..]),
            (15293, b"\x7b\xbd"),
            (494_878_333, b"\x9d\x7f\x3e\x7d"),
            (151_288_809_941_952_652, b"\xc2\x19\x7c\x5e\xff\x14\xe8\x8c"),
        ] {
            let mut out = Vec::new();
            number(&mut out, value);
            assert_eq!(out, written);
            assert_eq!(Reader(&out).variable(), Some(value));
        }
    }

    #[test]
    fn frames_are_found_however_they_are_cut() {
        let mut all = Vec::new();
        for (kind, body) in
            [(SETTINGS, &b"\x06\x05"[..]), (0x21, b"grease"), (HEADERS, b"\x00\x00\xd9"), (DATA, b""), (DATA, b"abcde")]
        {
            head(&mut all, kind, body.len());
            all.extend_from_slice(body);
        }
        head(&mut all, GOAWAY, 2);
        number(&mut all, 400);
        for size in 1..=all.len() {
            let (mut frames, mut found, mut data) = (Frames::default(), Vec::new(), Vec::new());
            for mut part in all.chunks(size) {
                while let Some(frame) = frames.next(&mut part).unwrap() {
                    match frame {
                        Frame::Data(part) => data.extend_from_slice(part),
                        frame => found.push(format!("{frame:?}")),
                    }
                }
                assert!(part.is_empty());
            }
            assert!(frames.is_between());
            assert_eq!((data, found.join(" ")), (b"abcde".to_vec(), "Settings Fields([0, 0, 217]) Goaway(400)".into()));
        }
    }

    #[test]
    fn a_filler_means_nothing() {
        let (mut frames, all) = (Frames::default(), [&FILLER[..], &FILLER, &[0, 1, 7]].concat());
        let mut rest = &all[..];
        assert_eq!(frames.next(&mut rest).unwrap(), Some(Frame::Data(&[7])));
        assert!(frames.is_between() && rest.is_empty());
    }

    #[test]
    fn frames_that_do_not_belong_there_are_refused() {
        for wrong in [&b"\x05\x01\x00"[..], b"\x08\x04\x00\x00\x00\x01", b"\x01\x80\x04\x00\x00"] {
            assert!(Frames::default().next(&mut &wrong[..]).is_err());
        }
        let mut frames = Frames::default();
        assert_eq!(frames.next(&mut &b"\x00\x02a"[..]).unwrap(), Some(Frame::Data(b"a")));
        assert!(!frames.is_between());
        assert_eq!(frames.next(&mut &b"b\x40"[..]).unwrap(), Some(Frame::Data(b"b")));
    }

    #[test]
    fn streams_have_the_numbers_of_requests() {
        assert_eq!((stream(1).index(), number_of(stream(1)), number_of(stream(7))), (0, Some(1), Some(7)));
        assert_eq!(number_of(StreamId::new(Side::Server, Dir::Uni, 0)), None);
    }

    #[test]
    fn nonsense_is_no_problem() {
        let mut all = Vec::new();
        for (kind, body) in
            [(SETTINGS, &b"\x06\x05"[..]), (0x21, b"grease"), (HEADERS, b"\x00\x00\xd9"), (DATA, b"abcde")]
        {
            head(&mut all, kind, body.len());
            all.extend_from_slice(body);
        }
        head(&mut all, GOAWAY, 2);
        number(&mut all, 400);
        crate::nonsense::feed(20_000, &[&all], |data| {
            for size in [1, 7, 1000] {
                let mut frames = Frames::default();
                let _ = data.chunks(size).try_for_each(|mut part| {
                    while frames.next(&mut part)?.is_some() {}
                    anyhow::Ok(())
                });
            }
        });
    }
}
