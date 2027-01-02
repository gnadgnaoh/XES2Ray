//! What apps say, on its way to a server.
//!
//! It is read straight into the place from which it is sent, and encrypted there.

use std::io::Write as _;
use std::mem;

use anyhow::{Result, bail, ensure};
use bytes::Bytes;

use crate::ask;
use crate::config::{Carrier, Http, Mode};
use crate::conn::{Conn, Kind, Phase, Role};
use crate::core::{Core, FLOW};
use crate::flow::{Flow, Near};
use crate::h1::LANES;
use crate::hpack;
use crate::keep::Words;
use crate::side::Side;
use crate::sys::{self, Spliced, part};
use crate::{grpc, h2, h3, qpack, tls, ws};

/// Records that are sent at once at most, and at least if the server does not take so much.
pub const RECORDS: usize = 16;
pub const LEAST_ROOM: usize = 4;
/// Room in the first record in front of the data: for the fields of a request, and for the headers of
/// VLESS and of a frame, or only for the latter.
const FRONT: usize = 2400;
const SMALL_FRONT: usize = 32;
const _: () = assert!(SMALL_FRONT >= h2::HEAD + grpc::HEAD && SMALL_FRONT >= ws::HEAD);
/// From the start of one record to the next.
pub const STEP: usize = tls::HEAD + tls::LARGEST + 1 + tls::TAG;
/// Room for everything that is sent at once.
pub const WIRE: usize = RECORDS * STEP;
/// So much is handled for one connection before the others have their turn.
pub const TURNS: usize = 4;
/// What is read at once as long as Vision hides the sizes, and what goes into one frame over QUIC.
const PADDED: usize = 16 << 10;
const PART: usize = 64 << 10;

/// Parts of an upload since the first one that the server has not confirmed. It keeps at most 30 that are not in order.
const UPLOADS: usize = 24;
/// Nothing has to wait for more if it is so much. The window of an app may be full with that.
const MUCH: usize = 32 << 10;
/// Milliseconds between two uploads with datagrams.
const DATAGRAM_PAUSE: u64 = 10;
/// The server hears about a connection only after that if the app says nothing.
const SILENT_APP: u64 = 100;
/// How long the server may be quiet after the app has said everything.
pub const AFTER_UPLOAD: u64 = 20_000;
/// The first words of TLS are kept up to this length until there is an answer. They can be said again.
const FIRST_WORDS: usize = 4096;

static PADDING: [u8; 1000] = [b'X'; 1000];

/// What a request uploads. The data itself is only here if it may have to go among the fields.
#[derive(Clone, Copy)]
struct Upload<'a> {
    size: usize,
    body: &'a [u8],
}

/// How data lies in the buffer from which it is sent.
#[derive(Clone, Copy)]
struct Layout {
    /// It has to be cut into records of TLS.
    sealed: bool,
    /// Room in front of the data in the first record, and in each other one.
    front: usize,
    gap: usize,
}

impl Layout {
    fn new(conn: &Conn, is_more: bool) -> Self {
        Self {
            sealed: conn.keys.is_some() && !conn.vision.as_ref().is_some_and(|vision| vision.is_bare_up),
            front: if is_more || !conn.control.is_empty() { FRONT } else { SMALL_FRONT },
            gap: if matches!(conn.kind, Kind::H2(_)) { h2::HEAD } else { 0 },
        }
    }

    /// Whether the data goes into pieces that have a size of their own.
    fn is_cut(self) -> bool {
        self.sealed || self.gap > 0
    }

    /// Where the data of a record begins, and how much there may be.
    fn place(self, record: usize) -> (usize, usize) {
        match record {
            0 if self.is_cut() => (tls::HEAD + self.front, tls::LARGEST - self.front),
            0 => (tls::HEAD + self.front, WIRE - tls::HEAD - self.front),
            _ => (record * STEP + tls::HEAD + self.gap, tls::LARGEST - self.gap),
        }
    }

    /// How much data fits into so many records.
    fn room(self, records: usize) -> usize {
        let first = self.place(0).1;
        match (self.sealed, self.is_cut()) {
            (true, _) => first + (records - 1) * (tls::LARGEST - self.gap),
            // Without records there would be gaps in what is sent.
            (false, true) => first,
            (false, false) => first.min(records * tls::LARGEST),
        }
    }
}

impl Core {
    /// Sends what the app has written, as far as the server takes it.
    pub fn upload(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<()> {
        let server = conn.server.clone();
        let http = server.transport.http();
        if let Some(http) = http
            && flow.conn == conn.token
            && flow.stream == 0
            && http.is_split()
            && !self.ask_for_answer(conn, flow, http)?
        {
            return Ok(());
        }
        if flow.lane != conn.token || flow.uploaded && flow.lost().is_none() {
            return Ok(());
        }
        let packets = http.is_some_and(|http| http.mode == Mode::Packets);
        if http.is_some() && conn.is_open() {
            self.check(conn);
            if (packets || flow.upload == 0) && (conn.leaving || conn.is_full()) {
                return self.look_elsewhere(flow);
            }
        }
        if !conn.is_open() || conn.held && !flow.started {
            conn.wait(flow);
            return Ok(());
        }
        if !self.repeat(conn, flow, http)? {
            return Ok(());
        }
        let is_web = matches!(conn.kind, Kind::H1(_));
        for _ in 0..TURNS {
            if flow.uploaded || !flow.readable && flow.head.is_empty() {
                return Ok(());
            }
            if !conn.out.is_empty() || conn.is_deaf() {
                conn.wait(flow);
                return Ok(());
            }
            if is_web && (packets || flow.upload == 0) && !conn.may_open() {
                // Another connection may take this one, unless it will not be faster.
                let has_place = flow.posts.len() < LANES;
                let is_long = conn.streams.list.iter().any(|(.., role)| *role != Role::Upload);
                if !packets || is_long || has_place && (flow.available() >= MUCH || self.has_free(&server)) {
                    return self.look_elsewhere(flow);
                }
                conn.wait(flow);
                return Ok(());
            }
            if flow.crypt.as_ref().is_some_and(|crypt| !crypt.is_ready()) {
                if self.shake_hands(conn, flow, http)? {
                    continue;
                }
                return Ok(());
            }
            if packets && !flow.posts.is_empty() && !flow.is_urgent() && self.said.is_full() {
                // It goes on when the server has confirmed one of them.
                conn.wait(flow);
                return Ok(());
            }
            if packets && self.now < flow.next {
                let most = http.map_or(MUCH, |http| http.most);
                let bypass = if flow.posts.len() >= 12 {
                    (MUCH * 4).min(most)
                } else if flow.posts.len() >= 4 {
                    (MUCH * 2).min(most)
                } else {
                    MUCH
                };
                if flow.available() < bypass {
                    flow.timer.wake = flow.next;
                    self.arm(&mut flow.timer, FLOW, flow.token);
                    return Ok(());
                }
            }
            let carrier = http.and_then(|http| Some((http, http.carrier.as_ref()?)));
            let is_copied = is_web
                || http.is_some_and(|http| !http.is_usual)
                || conn.keys.as_ref().is_some_and(|keys| keys.is_old())
                || flow.crypt.as_ref().is_some_and(|crypt| !crypt.is_bare_up());
            let sent = if let Some((http, carrier)) = carrier {
                self.send_over_quic(conn, flow, http, carrier)?
            } else if is_copied {
                self.send_copied(conn, flow, http)?
            } else if conn.vision.as_ref().is_some_and(|vision| vision.pads()) {
                self.send_padded(conn, flow)?
            } else if let Some(sent) = self.send_spliced(conn, flow)? {
                sent
            } else {
                self.send_some(conn, flow, http)?
            };
            if !sent {
                return Ok(());
            }
        }
        self.again.push((FLOW, flow.token));
        Ok(())
    }

    /// Asks for the answer of a flow, which comes in a request of its own. Returns whether that is done.
    fn ask_for_answer(&mut self, conn: &mut Conn, flow: &mut Flow, http: &Http) -> Result<bool> {
        if conn.is_open() {
            self.check(conn);
            if conn.leaving || conn.is_full() || matches!(conn.kind, Kind::H1(_)) && !conn.may_open() {
                if flow.lane == conn.token {
                    self.look_elsewhere(flow)?
                } else {
                    self.find_answer(flow)?
                }
                return Ok(false);
            }
        }
        if !conn.is_open() || conn.held || !conn.may_open() {
            conn.wait(flow);
            return Ok(false);
        }
        if flow.lane != conn.token {
            conn.waiting.iter_mut().for_each(|list| list.retain(|token| *token != flow.token));
        }
        flow.started = true;
        flow.stream = conn.open(flow, Role::Answer);
        if let Kind::H1(_) = conn.kind {
            self.ask_web(conn, flow, http)?;
            self.send_away(conn);
        } else if let Some(carrier) = &http.carrier {
            let fields = self.fields(http, carrier, flow, Role::Answer, None);
            let mut out = Vec::with_capacity(fields.len() + 8);
            h3::head(&mut out, h3::HEADERS, fields.len());
            out.extend_from_slice(&fields);
            conn.h3().write(flow.stream, out, true);
        } else {
            let mut control = mem::take(&mut conn.control);
            self.request(conn, http, &mut control, flow, (flow.stream, Role::Answer), None);
            conn.control = control;
        }
        Ok(true)
    }

    /// Says the parts of an upload again that the server has not got. It does not mind if it gets one twice. Returns
    /// whether that is done.
    fn repeat(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>) -> Result<bool> {
        while let Some((number, size)) = flow.lost() {
            if matches!(conn.kind, Kind::H1(_)) && !conn.may_open() {
                return self.look_elsewhere(flow).map(|()| false);
            }
            let has_room = if let Kind::H2(h2) = &conn.kind {
                ensure!(!h2.is_known || size as i64 <= h2.initial, "the server takes only smaller parts now");
                size as i64 <= h2.window.min(h2.initial)
            } else {
                !is_full(conn, flow)
            };
            if !has_room || !conn.out.is_empty() || !conn.may_open() {
                conn.wait(flow);
                return Ok(false);
            }
            let words = flow.recall(number);
            let next = mem::replace(&mut flow.number, number);
            let result = self.send_body(conn, flow, http, words);
            flow.number = next;
            result?;
        }
        Ok(true)
    }

    /// Whether to wait a moment for the app. What it says will probably follow at once, and can go together
    /// with the header.
    pub fn is_too_early(&mut self, flow: &mut Flow) -> bool {
        if matches!(flow.near, Near::App(_)) && self.is_quiet_port(flow.target.port) {
            return false;
        }
        let end = flow.since + SILENT_APP;
        if self.now < end {
            flow.timer.wake = end;
            self.arm(&mut flow.timer, FLOW, flow.token);
        }
        self.now < end
    }

    /// Zero-copy upload for XTLS-Vision direct (bare) TCP streams when no framing or buffering is active.
    fn send_spliced(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<Option<bool>> {
        if !conn.can_splice() || flow.crypt.is_some() || !flow.head.is_empty() || flow.sent.is_some() || !flow.readable
        {
            return Ok(None);
        }
        let (Some(pipe), Near::App(Side::Socket(from)), Some(to)) = (&self.splice, &flow.near, &conn.socket) else {
            return Ok(None);
        };
        match pipe.transfer(from, to, WIRE)? {
            Spliced::Blocked => {
                flow.readable = false;
                Ok(Some(false))
            }
            Spliced::Eof => {
                flow.uploaded = true;
                self.has_sent(flow, &[], 0);
                Ok(Some(false))
            }
            Spliced::Unsupported => {
                self.splice = None;
                Ok(None)
            }
            Spliced::Moved { total, leftover } => {
                if total < WIRE && !flow.hangup {
                    flow.readable = false;
                }
                self.has_sent(flow, &[], total);
                conn.note_amount(total, self.now);
                if !leftover.is_empty() {
                    conn.writable = false;
                    conn.room = (conn.room / 2).max(LEAST_ROOM);
                    conn.out = leftover;
                }
                Ok(Some(true))
            }
            Spliced::WriteError { total, error } => {
                self.has_sent(flow, &[], total);
                conn.give_up(error.into());
                Ok(Some(false))
            }
        }
    }

    /// Sends as much as possible at once. Returns whether there may be more.
    fn send_some(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>) -> Result<bool> {
        let packets = http.is_some_and(|http| http.mode == Mode::Packets);
        let is_stream = http.is_some() && !packets;
        // Whether it goes into another request.
        let is_new = packets || is_stream && flow.upload == 0;
        let layout = Layout::new(conn, is_new || !flow.head.is_empty());
        let room = layout.room(if conn.has_waiting() { LEAST_ROOM } else { conn.room });
        let Some((room, is_short)) = space(conn, flow, http, room, flow.head.len()) else {
            conn.wait(flow);
            return Ok(false);
        };

        let mut count = None;
        if flow.readable {
            let mut parts = [part(&[]); RECORDS];
            let (mut used, mut left) = (0, room);
            while left > 0 && used < RECORDS {
                let (start, size) = layout.place(used);
                let size = size.min(left);
                parts[used] = sys::room(&mut self.wire[start..start + size]);
                left -= size;
                used += 1;
            }
            count = unsafe { flow.fetch(&parts[..used]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = flow.is_all(count);
        let count = count.unwrap_or(0);
        // Only streams can tell that this was all.
        let is_something = count > 0 || !flow.head.is_empty() || flow.uploaded && is_stream;
        // What may have to be said again will be encrypted right where it lies.
        let may_repeat = packets || flow.sent.is_some() && self.begun.has_room(count);
        let words = if may_repeat { self.gather(layout, count) } else { Vec::new() };
        self.has_sent(flow, &words, count);
        if is_something {
            let words = if packets && !flow.head.is_empty() { [&flow.head[..], &words].concat() } else { words };
            self.send(conn, flow, http, count, layout)?;
            if packets {
                flow.remember(Words::keep(words.into(), &self.said));
            }
        }
        if let Some(http) = http.filter(|_| packets && count > 0) {
            // A small window must not make an upload slow.
            flow.next = if is_short { self.now } else { self.now + pause(http, flow) };
        }
        Ok(!flow.uploaded)
    }

    /// A copy of the `count` bytes that were read into the places of records.
    fn gather(&self, layout: Layout, count: usize) -> Vec<u8> {
        let mut words = self.said.buffer(count);
        let mut record = 0;
        while words.len() < count {
            let (start, size) = layout.place(record);
            words.extend_from_slice(&self.wire[start..start + size.min(count - words.len())]);
            record += 1;
        }
        words
    }

    /// Sends the first words of the encryption of VLESS when it is time for them. Returns whether there may be more.
    fn shake_hands(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>) -> Result<bool> {
        let Some(crypt) = &mut flow.crypt else { return Ok(false) };
        ensure!(!crypt.is_late(self.now), "the server does not answer to the encryption of VLESS");
        let at = crypt.next_time(self.now);
        if self.now < at {
            flow.timer.wake = at;
            self.arm(&mut flow.timer, FLOW, flow.token);
            return Ok(false);
        }
        let Some((room, _)) = space(conn, flow, http, PART, 0) else {
            conn.wait(flow);
            return Ok(false);
        };
        let words = flow.crypt.as_mut().map(|crypt| crypt.next_part(self.now, room)).unwrap_or_default();
        (flow.started, flow.last) = (true, self.now);
        self.send_body(conn, flow, http, words.into())?;
        Ok(true)
    }

    /// The same for everything that has more around it than TLS 1.3 and frames. It is copied on its way.
    fn send_copied(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>) -> Result<bool> {
        let packets = http.is_some_and(|http| http.mode == Mode::Packets);
        let room = if conn.has_waiting() { LEAST_ROOM } else { conn.room } * tls::LARGEST;
        let front = flow.head.len();
        let space = space(conn, flow, http, room, 0).map(|(room, is_short)| {
            let room = flow.crypt.as_ref().map_or(room.saturating_sub(front), |crypt| crypt.fit(room, front));
            (room.min(WIRE), is_short)
        });
        // A question goes out as a whole, as its length stands in front of it.
        let least = if flow.is_question() { flow.queue.len() } else { 1 };
        let Some((room, is_short)) = space.filter(|(room, _)| *room >= least) else {
            conn.wait(flow);
            return Ok(false);
        };
        let mut count = None;
        if flow.readable {
            count = unsafe { flow.fetch(&[sys::room(&mut self.wire[..room])]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = flow.is_all(count);
        let count = count.unwrap_or(0);
        let wire = mem::take(&mut self.wire);
        self.has_sent(flow, &wire[..count], count);
        let body = self.wrap(flow, &wire[..count]);
        self.wire = wire;
        // Only streams can tell that this was all.
        if !body.is_empty() || flow.uploaded && http.is_some() && !packets {
            self.send_body(conn, flow, http, body.into())?;
        }
        if let Some(http) = http.filter(|_| packets && count > 0) {
            flow.next = if is_short { self.now } else { self.now + pause(http, flow) };
        }
        Ok(!flow.uploaded)
    }

    /// What really goes to the server for `data` of an app: also its header, if that is still to be sent, and
    /// the encryption of VLESS.
    fn wrap(&mut self, flow: &mut Flow, data: &[u8]) -> Vec<u8> {
        let mut front = mem::take(&mut flow.head);
        match &mut flow.crypt {
            None if front.is_empty() => {
                let mut body = self.said.buffer(data.len());
                body.extend_from_slice(data);
                body
            }
            Some(crypt) if !crypt.is_bare_up() => crypt.write(front, data, || self.dice()),
            _ => {
                front.extend_from_slice(data);
                front
            }
        }
    }

    /// Sends `body` with everything that has to be around it.
    fn send_body(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>, body: Bytes) -> Result<()> {
        if let Some((http, carrier)) = http.and_then(|http| Some((http, http.carrier.as_ref()?))) {
            self.put_over_quic(conn, flow, http, carrier, [&body, &[]]);
            return Ok(());
        }
        if let (Some(http), Kind::H1(_)) = (http, &conn.kind) {
            self.send_web(conn, flow, http, &body)?;
            self.keep(flow, http, body);
            return Ok(());
        }
        let mut out = mem::take(&mut conn.control);
        match http {
            None if matches!(conn.kind, Kind::Ws(_)) => {
                let key = (self.dice() as u32).to_ne_bytes();
                ws::head(&mut out, ws::BINARY, body.len(), key);
                let start = out.len();
                out.extend_from_slice(&body);
                ws::mask(&mut out[start..], key, 0);
            }
            None => out.extend_from_slice(&body),
            Some(http) => {
                let mut message = Vec::with_capacity(grpc::HEAD + body.len());
                if http.mode == Mode::Grpc && !body.is_empty() {
                    grpc::head(&mut message, body.len());
                }
                message.extend_from_slice(&body);
                let stream = self.upload_stream(conn, flow, http, &mut out, Upload { size: body.len(), body: &body });
                if http.is_hidden() {
                    message.clear();
                }
                conn.h2().window -= message.len() as i64;
                flow.window -= message.len() as i64;
                let is_last = http.mode == Mode::Packets || flow.uploaded;
                let mut done = usize::from(http.is_hidden());
                let max_frame = if http.browser == "safari" { 16_374 } else { tls::LARGEST };
                while done == 0 || done < message.len() {
                    let size = (message.len() - done).min(max_frame);
                    let flags = if is_last && done + size == message.len() { h2::END_STREAM } else { 0 };
                    out.extend_from_slice(&h2::head(size, h2::DATA, flags, stream));
                    out.extend_from_slice(&message[done..done + size]);
                    done += size.max(1);
                }
            }
        }
        conn.note_amount(body.len(), self.now);
        conn.say(&out)?;
        if let Some(http) = http {
            self.keep(flow, http, body);
        }
        Ok(())
    }

    /// Keeps a part of an upload that is on its way.
    fn keep(&self, flow: &mut Flow, http: &Http, body: Bytes) {
        if http.mode == Mode::Packets {
            flow.remember(Words::keep(body, &self.said));
        }
    }

    /// The request that takes the next part of an upload. The fields of a new one are added to `out`.
    fn upload_stream(
        &mut self,
        conn: &mut Conn,
        flow: &mut Flow,
        http: &Http,
        out: &mut Vec<u8>,
        upload: Upload,
    ) -> u32 {
        let packets = http.mode == Mode::Packets;
        if !packets && flow.upload != 0 {
            return flow.upload;
        }
        let role = upload_role(http.mode);
        let stream = conn.open(flow, role);
        self.request(conn, http, out, flow, (stream, role), (packets || http.is_question).then_some(upload));
        if packets {
            flow.posted(conn.token, stream, self.now);
        } else {
            (flow.upload, flow.window) = (stream, conn.h2().initial);
            if role == Role::Both {
                flow.stream = stream;
            }
        }
        stream
    }

    /// The same over QUIC, which looks after records and windows. It keeps what it has got until the server has
    /// confirmed that.
    fn send_over_quic(&mut self, conn: &mut Conn, flow: &mut Flow, http: &Http, carrier: &Carrier) -> Result<bool> {
        let packets = http.mode == Mode::Packets;
        let is_new = packets || flow.upload == 0;
        if is_new && carrier.login.is_some() && !conn.may_open() {
            // There may be a new stream only when one of the others ends, and nobody knows when that is.
            conn.streams.most = conn.streams.list.len();
            self.look_elsewhere(flow)?;
            return Ok(false);
        }
        if is_full(conn, flow) || packets && flow.posts.len() >= UPLOADS || is_new && !conn.may_open() {
            conn.wait(flow);
            return Ok(false);
        }

        let most = if packets { http.most.min(WIRE) } else { PART };
        let front = flow.head.len();
        let most = flow.crypt.as_ref().map_or(most.saturating_sub(front), |crypt| crypt.fit(most, front));
        let mut count = None;
        if flow.readable {
            count = unsafe { flow.fetch(&[sys::room(&mut self.wire[..most])]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = count == Some(0);
        let count = count.unwrap_or(0);
        let wire = mem::take(&mut self.wire);
        self.has_sent(flow, &wire[..count], count);
        let is_copied = flow.crypt.as_ref().is_some_and(|crypt| !crypt.is_bare_up());
        let (head, data) = if is_copied {
            (self.wrap(flow, &wire[..count]), &[][..])
        } else {
            (mem::take(&mut flow.head), &wire[..count])
        };
        // Only streams can tell that this was all.
        if head.len() + data.len() > 0 || flow.uploaded && !packets {
            self.put_over_quic(conn, flow, http, carrier, [&head, data]);
        }
        self.wire = wire;
        if packets && count > 0 {
            let interval = pause(http, flow);
            flow.next = if flow.next > 0 {
                flow.next.max(self.now.saturating_sub(interval)) + interval
            } else {
                self.now + interval
            };
        }
        Ok(!flow.uploaded)
    }

    /// Hands over to QUIC what is to be sent, with everything that has to be in front of it.
    fn put_over_quic(&mut self, conn: &mut Conn, flow: &mut Flow, http: &Http, carrier: &Carrier, parts: [&[u8]; 2]) {
        let packets = http.mode == Mode::Packets;
        let is_new = packets || flow.upload == 0;
        let size = parts[0].len() + parts[1].len();
        let all = if http.is_hidden() { 0 } else { size };
        let (mut stream, mut fields) = (flow.upload, Vec::new());
        if is_new {
            let role = upload_role(http.mode);
            stream = conn.open(flow, role);
            if carrier.login.is_none() {
                // Only then somebody wants to have it as a whole.
                let body = if http.is_usual { Vec::new() } else { parts.concat() };
                fields = self.fields(http, carrier, flow, role, packets.then_some(Upload { size, body: &body }));
            }
            if packets {
                flow.posted(conn.token, stream, self.now);
            } else {
                flow.upload = stream;
                if role == Role::Both {
                    flow.stream = stream;
                }
            }
        }
        let mut out = self.said.buffer(fields.len() + all + 16);
        if is_new && carrier.login.is_some() {
            out.extend_from_slice(&h3::PLAIN);
        } else if is_new {
            h3::head(&mut out, h3::HEADERS, fields.len());
            out.extend_from_slice(&fields);
        }
        if all > 0 {
            if carrier.login.is_none() {
                h3::head(&mut out, h3::DATA, all);
            }
            parts.iter().for_each(|part| out.extend_from_slice(part));
        }
        let out = Bytes::from(out);
        self.keep(flow, http, if all > 0 { out.slice(out.len() - all..) } else { parts.concat().into() });
        conn.h3().write(stream, out, packets || flow.uploaded);
        conn.note_amount(size, self.now);
    }

    /// The same as long as Vision hides the sizes.
    fn send_padded(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<bool> {
        let mut count = None;
        if flow.readable {
            count = unsafe { flow.fetch(&[sys::room(&mut self.wire[..PADDED])]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = count == Some(0);
        let wire = mem::take(&mut self.wire);
        let result = self.pad(conn, flow, &wire[..count.unwrap_or(0)]);
        self.wire = wire;
        result.map(|()| !flow.uploaded)
    }

    fn pad(&mut self, conn: &mut Conn, flow: &mut Flow, data: &[u8]) -> Result<()> {
        self.has_sent(flow, data, data.len());
        let mut front = mem::take(&mut flow.head);
        if front.is_empty() && data.is_empty() {
            return Ok(());
        }
        let (Some(vision), Some(keys)) = (&mut conn.vision, &mut conn.keys) else { bail!("Vision needs TLS") };
        let done = vision.write(data, &mut front, || self.dice());
        let mut out = Vec::with_capacity(front.len() + data.len() + 200);
        for part in front.chunks(tls::LARGEST) {
            keys.put(tls::DATA, part, &mut out);
        }
        if vision.is_bare_up {
            out.extend_from_slice(&data[done..]);
        } else {
            for part in data[done..].chunks(tls::LARGEST) {
                keys.put(tls::DATA, part, &mut out);
            }
        }
        conn.push(&out);
        Ok(())
    }

    /// Notes that an app has said `count` bytes more, or that this was all. `words` is empty if there is no room for
    /// that.
    pub fn has_sent(&mut self, flow: &mut Flow, words: &[u8], count: usize) {
        if let Some(server) = &flow.server {
            server.counter.add(count, 0);
        }
        self.note_sent(flow, words, count);
        self.has_left(flow);
    }

    /// The same for a flow that only shares a connection.
    pub fn note_sent(&mut self, flow: &mut Flow, words: &[u8], count: usize) {
        flow.up += count as u64;
        if count > 0 && flow.down == 0 && matches!(flow.near, Near::App(_)) {
            self.note_client_first(flow.target.port);
        }
        (flow.started, flow.last) = (true, self.now);
        if count > 0
            && let Some(mut sent) = flow.sent.take()
        {
            // Whoever hears a hello of TLS twice does not mind, nor a DNS server.
            let is_harmless = match flow.near {
                Near::App(_) => count <= FIRST_WORDS && words.first() == Some(&tls::HANDSHAKE),
                Near::Question(..) | Near::Probe => true,
                _ => false,
            };
            sent.is_harmless = is_harmless && sent.words.is_empty();
            if words.len() == count && (sent.is_harmless || flow.is_long()) && sent.add(words) {
                flow.sent = Some(sent);
            }
        }
        if flow.uploaded {
            self.all_sent(flow);
        }
    }

    /// The app has said everything, or the server wants to hear no more.
    pub fn all_sent(&mut self, flow: &mut Flow) {
        flow.uploaded = true;
        flow.timer.deadline = self.now + AFTER_UPLOAD;
        self.arm(&mut flow.timer, FLOW, flow.token);
    }

    /// Puts headers in front of the `count` bytes that lie in `wire`, encrypts them and sends them.
    fn send(
        &mut self,
        conn: &mut Conn,
        flow: &mut Flow,
        http: Option<&Http>,
        count: usize,
        layout: Layout,
    ) -> Result<()> {
        let mut front = mem::take(&mut self.front);
        front.clear();
        // It may be the request with which everything begins.
        front.append(&mut conn.control);
        let head = mem::take(&mut flow.head);
        let all = head.len() + count;
        let first = count.min(layout.place(0).1);
        let (mut key, mut stream, mut is_last) = (None, 0, false);
        if http.is_none() && front.len() + ws::HEAD + head.len() > layout.front {
            mem::swap(&mut conn.control, &mut front);
            self.flush_control(conn)?;
        }
        if let Kind::Ws(_) = conn.kind {
            let new = (self.dice() as u32).to_ne_bytes();
            ws::head(&mut front, ws::BINARY, all, new);
            key = Some(new);
        }
        if let Some(http) = http {
            let packets = http.mode == Mode::Packets;
            is_last = packets || flow.uploaded;
            let mut message = Vec::new();
            if http.mode == Mode::Grpc && all > 0 {
                grpc::head(&mut message, all);
            }
            stream = self.upload_stream(conn, flow, http, &mut front, Upload { size: all, body: &[] });
            let size = message.len() + all;
            conn.h2().window -= size as i64;
            flow.window -= size as i64;
            if front.len() + h2::HEAD + message.len() + head.len() > layout.front {
                mem::swap(&mut conn.control, &mut front);
                self.flush_control(conn)?;
            }
            let flags = if is_last && first == count { h2::END_STREAM } else { 0 };
            front.extend_from_slice(&h2::head(message.len() + head.len() + first, h2::DATA, flags, stream));
            front.extend_from_slice(&message);
        }
        let covered = front.len();
        front.extend_from_slice(&head);
        if let Some(key) = key {
            ws::mask(&mut front[covered..], key, 0);
        }

        let start = layout.place(0).0 - front.len();
        self.wire[start..start + front.len()].copy_from_slice(&front);
        self.front = front;
        let (mut record, mut done, mut end) = (0, 0, 0);
        while record == 0 || done < count {
            let (at, size) = layout.place(record);
            let size = size.min(count - done);
            if let Some(key) = key {
                ws::mask(&mut self.wire[at..at + size], key, head.len() + done);
            }
            let begin = if record == 0 { start } else { at - layout.gap };
            if record > 0 && layout.gap > 0 {
                let flags = if is_last && done + size == count { h2::END_STREAM } else { 0 };
                self.wire[begin..at].copy_from_slice(&h2::head(size, h2::DATA, flags, stream));
            }
            end = at + size;
            if let Some(keys) = conn.keys.as_mut().filter(|_| layout.sealed) {
                end += 1 + tls::TAG;
                keys.seal(tls::DATA, &mut self.wire[begin - tls::HEAD..end]);
            }
            done += size;
            record += 1;
        }
        conn.note_amount(all, self.now);
        conn.push(&self.wire[start - if layout.sealed { tls::HEAD } else { 0 }..end]);
        if let Some(keys) = conn.keys.as_mut().filter(|keys| layout.sealed && keys.is_used_up()) {
            let mut out = Vec::new();
            keys.renew(&mut out)?;
            conn.push(&out);
        }
        Ok(())
    }

    /// Adds the fields of a request, and what it uploads if that is known.
    fn request(
        &mut self,
        conn: &mut Conn,
        http: &Http,
        out: &mut Vec<u8>,
        flow: &Flow,
        (stream, role): (u32, Role),
        upload: Option<Upload>,
    ) {
        let is_get = role == Role::Answer;
        if !http.is_usual {
            // Those who speak with DNS servers without TLS say that somebody else looks after that.
            let is_secret = conn.keys.is_some() || http.is_question;
            let is_last = is_get || upload.is_some() && http.is_hidden();
            let ask = ask::make(http, flow, role, upload.map(|upload| upload.body), is_secret, || self.dice());
            let mut block = Vec::new();
            conn.h2().kept.begin(&mut block);
            conn.h2().kept.end();
            block.append(&mut ask.packed(&http.origin, is_secret, http.browser));
            return h2::put_fields(out, stream, &block, is_last);
        }
        let begin = out.len();
        out.extend_from_slice(&[0; h2::HEAD]);
        let is_secret = conn.keys.is_some();
        let kept = &mut conn.h2().kept;
        kept.begin(out);
        match http.browser {
            "firefox" => {
                hpack::known(out, if is_get { hpack::GET } else { hpack::POST });
                hpack::field(out, hpack::PATH, &path(http, flow, role));
                kept.put(out, &http.authority);
                hpack::known(out, if is_secret { hpack::HTTPS } else { hpack::HTTP });
            }
            "safari" => {
                hpack::known(out, if is_get { hpack::GET } else { hpack::POST });
                hpack::known(out, if is_secret { hpack::HTTPS } else { hpack::HTTP });
                hpack::field(out, hpack::PATH, &path(http, flow, role));
                kept.put(out, &http.authority);
            }
            _ => {
                hpack::known(out, if is_get { hpack::GET } else { hpack::POST });
                kept.put(out, &http.authority);
                hpack::known(out, if is_secret { hpack::HTTPS } else { hpack::HTTP });
                hpack::field(out, hpack::PATH, &path(http, flow, role));
            }
        }
        kept.put(out, &http.constant);
        kept.end();
        if http.mode != Mode::Grpc {
            hpack::field(out, hpack::REFERER, &self.referer(http));
            if let Some(upload) = upload {
                hpack::field(out, hpack::CONTENT_LENGTH, upload.size.to_string().as_bytes());
            } else if !is_get && http.grpc {
                hpack::field(out, hpack::CONTENT_TYPE, b"application/grpc");
            }
            if http.browser == "firefox" {
                out.push(0);
                hpack::string(out, b"te");
                hpack::string(out, b"trailers");
            }
        }
        let flags = h2::END_HEADERS | if is_get { h2::END_STREAM } else { 0 };
        let head = h2::head(out.len() - begin - h2::HEAD, h2::HEADERS, flags, stream);
        out[begin..begin + h2::HEAD].copy_from_slice(&head);
    }

    /// The same fields, as they are written over QUIC.
    fn fields(&mut self, http: &Http, carrier: &Carrier, flow: &Flow, role: Role, upload: Option<Upload>) -> Vec<u8> {
        let is_get = role == Role::Answer;
        if !http.is_usual {
            let ask = ask::make(http, flow, role, upload.map(|upload| upload.body), true, || self.dice());
            return ask.packed_for_quic(&http.origin, http.browser);
        }
        let mut out = qpack::BEGIN.to_vec();
        qpack::known(&mut out, if is_get { qpack::GET } else { qpack::POST });
        out.extend_from_slice(&carrier.authority);
        qpack::known(&mut out, qpack::HTTPS);
        qpack::field(&mut out, qpack::PATH, &path(http, flow, role));
        out.extend_from_slice(&carrier.constant);
        qpack::field(&mut out, qpack::REFERER, &self.referer(http));
        if let Some(upload) = upload {
            qpack::field(&mut out, qpack::CONTENT_LENGTH, upload.size.to_string().as_bytes());
        } else if !is_get && http.grpc {
            qpack::field(&mut out, qpack::CONTENT_TYPE, b"application/grpc");
        }
        out
    }

    /// Where a request pretends to come from. Its only purpose is to hide how long the request is.
    fn referer(&mut self, http: &Http) -> Vec<u8> {
        let padding = (http.padding.0 + self.dice() % (http.padding.1 - http.padding.0 + 1)) as usize;
        [b"https://", http.origin.as_bytes(), http.path.as_bytes(), b"?x_padding=", &PADDING[..padding]].concat()
    }

    /// Goes on with the flows that wait for the server. Whoever sends something stands behind the others
    /// after that.
    pub fn resume(&mut self, conn: &mut Conn) {
        for rank in 0..conn.waiting.len() {
            let mut list = mem::take(&mut conn.waiting[rank]);
            while conn.is_open()
                && conn.out.is_empty()
                && conn.broken.is_none()
                && let Some(token) = list.pop_front()
            {
                self.serve(conn, token, |core, conn, flow| {
                    if flow.lane == conn.token {
                        flow.waiting = false;
                    }
                    core.upload(conn, flow)
                });
            }
            list.append(&mut conn.waiting[rank]);
            conn.waiting[rank] = list;
        }
    }

    /// Sends the frames that are not for a flow.
    pub fn flush(&mut self, token: crate::slab::Token) {
        self.on(token, |core, conn| {
            conn.dirty = false;
            core.flush_control(conn)
        });
    }

    pub fn flush_control(&mut self, conn: &mut Conn) -> Result<()> {
        if let Kind::H3(h3) = &conn.kind {
            return if h3.quic.is_some() { self.flush_quic(conn) } else { Ok(()) };
        }
        if conn.control.is_empty() || !matches!(conn.phase, Phase::Open) {
            return Ok(());
        }
        let control = mem::take(&mut conn.control);
        conn.say(&control)
    }
}

/// How much of `room` the server takes from a flow behind `front`, and whether it could be more. None if the flow has
/// to wait.
fn space(conn: &mut Conn, flow: &Flow, http: Option<&Http>, room: usize, front: usize) -> Option<(usize, bool)> {
    let Some(http) = http else { return Some((room, false)) };
    let packets = http.mode == Mode::Packets;
    let is_new = packets || flow.upload == 0;
    let most = if matches!(conn.kind, Kind::H1(_)) { LANES } else { UPLOADS };
    if is_full(conn, flow) || packets && flow.posts.len() >= most || is_new && !conn.may_open() {
        return None;
    }
    let front = front + if http.mode == Mode::Grpc { grpc::HEAD } else { 0 };
    let room = room.min(http.most.saturating_sub(front));
    let Kind::H2(h2) = &conn.kind else { return Some((room, false)) };
    let window = h2.window.min(if is_new { h2.initial } else { flow.window }) - front as i64;
    (window > 0).then(|| (room.min(window as usize), window < room as i64))
}

/// Whether QUIC has no room yet for what this flow has sent before, and so none for more.
fn is_full(conn: &Conn, flow: &Flow) -> bool {
    let is_own = |number| conn.streams.find(number).is_some_and(|it| it.0 == flow.token);
    matches!(&conn.kind, Kind::H3(h3) if h3.blocked().any(is_own))
}

/// What a request with an upload is for.
pub fn upload_role(mode: Mode) -> Role {
    match mode {
        Mode::Packets => Role::Upload,
        Mode::Halves => Role::Long,
        Mode::Both | Mode::Grpc => Role::Both,
    }
}

/// Computes packet-up batching pause, tightening slightly on fast low-RTT links and widening under load.
fn adaptive_pause(base: u64, in_flight: usize, post_rtt: u64) -> u64 {
    if base == 0 || in_flight == 0 {
        return 0;
    }
    let in_flight = in_flight as u64;
    let max_pause = base.saturating_mul(3);
    let scaled = if in_flight >= 8 {
        base.saturating_mul(1 + (in_flight - 7) / 4).min(max_pause)
    } else if post_rtt > 0 && post_rtt < base && in_flight < 4 {
        post_rtt.max((base / 2).max(1))
    } else {
        base
    };
    if post_rtt > 0 { scaled.max((post_rtt / 2).min(max_pause)) } else { scaled }
}

/// How long to wait before the next part of an upload, so that more goes together.
fn pause(http: &Http, flow: &Flow) -> u64 {
    let base = match flow.near {
        Near::Names(_) | Near::Question(..) | Near::Probe => return 0,
        Near::Session(_) | Near::Bus(_, true) => http.pause.min(DATAGRAM_PAUSE),
        Near::App(_) | Near::Bus(_, false) => http.pause,
    };
    adaptive_pause(base, flow.posts.len(), flow.post_rtt)
}

/// The path of a request: the one in the config, a UUID, and a number.
fn path(http: &Http, flow: &Flow, role: Role) -> Vec<u8> {
    let mut out = Vec::with_capacity(http.path.len() + http.query.len() + 48);
    out.extend_from_slice(http.path.as_bytes());
    if matches!(http.mode, Mode::Packets | Mode::Halves) {
        let id = u128::from_be_bytes(flow.session);
        let _ = write!(
            out,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            id >> 96,
            id >> 80 & 0xffff,
            id >> 64 & 0xffff,
            id >> 48 & 0xffff,
            id & 0xffff_ffff_ffff
        );
    }
    if role == Role::Upload {
        let _ = write!(out, "/{}", flow.number);
    }
    out.extend_from_slice(http.query.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_do_not_overlap() {
        for (gap, front) in [(0, FRONT), (h2::HEAD, FRONT), (0, SMALL_FRONT), (h2::HEAD, SMALL_FRONT)] {
            let layout = Layout { sealed: true, front, gap };
            for record in 0..RECORDS {
                let (start, size) = layout.place(record);
                assert_eq!(start + size + 1 + tls::TAG, (record + 1) * STEP);
                assert!(start - tls::HEAD >= record * STEP);
            }
            assert_eq!((0..RECORDS).map(|record| layout.place(record).1).sum::<usize>(), layout.room(RECORDS));
        }
        let layout = Layout { sealed: false, front: SMALL_FRONT, gap: 0 };
        let (start, size) = layout.place(0);
        assert_eq!((start + size, layout.room(4)), (WIRE, 4 * tls::LARGEST));
        // Frames without records around them go out one by one.
        let layout = Layout { sealed: false, front: SMALL_FRONT, gap: h2::HEAD };
        assert_eq!((layout.room(16), layout.place(0).1), (tls::LARGEST - SMALL_FRONT, tls::LARGEST - SMALL_FRONT));
    }

    #[test]
    fn adaptive_pause_tightens_on_low_rtt_and_widens_under_load() {
        assert_eq!(adaptive_pause(30, 0, 10), 0);
        assert_eq!(adaptive_pause(0, 4, 10), 0);
        assert_eq!(adaptive_pause(30, 2, 10), 15);
        assert_eq!(adaptive_pause(30, 2, 22), 22);
        assert_eq!(adaptive_pause(30, 12, 20), 60);
        assert_eq!(adaptive_pause(30, 2, 120), 60);
        assert_eq!(adaptive_pause(30, 2, 500), 90);
    }

    #[test]
    fn after_upload_allows_weak_signal_tail() {
        assert_eq!(AFTER_UPLOAD, 20_000);
    }
}
