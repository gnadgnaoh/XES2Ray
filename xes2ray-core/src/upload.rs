//! What apps say, on its way to a server.
//!
//! It is read straight into the place from which it is sent, and encrypted there.

use std::io::Write as _;
use std::mem;

use anyhow::{Result, bail};

use crate::config::{Carrier, Http, Mode};
use crate::conn::{Conn, Kind, Phase, Role};
use crate::core::{Core, FLOW};
use crate::flow::{Flow, Near};
use crate::h3::H3;
use crate::hpack;
use crate::sys::part;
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
pub const AFTER_UPLOAD: u64 = 5_000;
/// The first words of TLS are kept up to this length until there is an answer. They can be said again.
const FIRST_WORDS: usize = 4096;

static PADDING: [u8; 1000] = [b'X'; 1000];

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
        if flow.lane != conn.token || flow.uploaded {
            return Ok(());
        }
        let server = conn.server.clone();
        let http = server.transport.http();
        let packets = http.is_some_and(|http| http.mode == Mode::Packets);
        if http.is_some() && conn.is_open() {
            self.check(conn);
            if conn.leaving && (packets || !flow.started) {
                self.find_lane(flow)?;
                self.again.push((FLOW, flow.token));
                return Ok(());
            }
        }
        if !conn.is_open() || conn.held && !flow.started {
            conn.wait(flow);
            return Ok(());
        }
        if let Some(http) = http
            && flow.stream == 0
            && matches!(http.mode, Mode::Packets | Mode::Halves)
        {
            if !conn.may_open() {
                conn.wait(flow);
                return Ok(());
            }
            flow.started = true;
            flow.stream = conn.open(flow, Role::Answer);
            if let Some(carrier) = &http.carrier {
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
        }
        for _ in 0..TURNS {
            if flow.uploaded || !flow.readable && flow.head.is_empty() {
                return Ok(());
            }
            if !conn.out.is_empty() {
                conn.wait(flow);
                return Ok(());
            }
            if packets && self.now < flow.next && flow.available() < MUCH {
                flow.timer.wake = flow.next;
                self.arm(&mut flow.timer, FLOW, flow.token);
                return Ok(());
            }
            let carrier = http.and_then(|http| Some((http, http.carrier.as_ref()?)));
            let sent = if let Some((http, carrier)) = carrier {
                self.send_over_quic(conn, flow, http, carrier)?
            } else if conn.vision.as_ref().is_some_and(|vision| vision.pads()) {
                self.send_padded(conn, flow)?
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

    /// Whether to wait a moment for the app. What it says will probably follow at once, and can go together
    /// with the header.
    fn is_too_early(&mut self, flow: &mut Flow) -> bool {
        let end = flow.since + SILENT_APP;
        if self.now < end {
            flow.timer.wake = end;
            self.arm(&mut flow.timer, FLOW, flow.token);
        }
        self.now < end
    }

    /// Sends as much as possible at once. Returns whether there may be more.
    fn send_some(&mut self, conn: &mut Conn, flow: &mut Flow, http: Option<&Http>) -> Result<bool> {
        let packets = http.is_some_and(|http| http.mode == Mode::Packets);
        let is_stream = http.is_some() && !packets;
        // Whether it goes into another request.
        let is_new = packets || is_stream && flow.upload == 0;
        let layout = Layout::new(conn, is_new || !flow.head.is_empty());
        let mut room = layout.room(if conn.has_waiting() { LEAST_ROOM } else { conn.room });
        let mut is_short = false;
        if let Some(http) = http {
            let own = flow.window;
            let may_open = conn.may_open();
            let h2 = conn.h2();
            let front = flow.head.len() + if http.mode == Mode::Grpc { grpc::HEAD } else { 0 };
            let window = h2.window.min(if is_new { h2.initial } else { own }) - front as i64;
            if is_new && !may_open || packets && flow.posts.len() >= UPLOADS || window <= 0 {
                conn.wait(flow);
                return Ok(false);
            }
            room = room.min(http.most.saturating_sub(front));
            is_short = window < room as i64;
            room = room.min(window as usize);
        }

        let mut count = None;
        if flow.readable {
            let mut parts = [part(&[]); RECORDS];
            let (mut used, mut left) = (0, room);
            while left > 0 && used < RECORDS {
                let (start, size) = layout.place(used);
                let size = size.min(left);
                parts[used] = part(&self.wire[start..start + size]);
                left -= size;
                used += 1;
            }
            count = unsafe { flow.fetch(&parts[..used]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = count == Some(0);
        let count = count.unwrap_or(0);
        // Only streams can tell that this was all.
        let is_something = count > 0 || !flow.head.is_empty() || flow.uploaded && is_stream;
        let (start, size) = layout.place(0);
        let wire = mem::take(&mut self.wire);
        self.has_sent(flow, &wire[start..start + count.min(size)], count);
        self.wire = wire;
        if is_something {
            self.send(conn, flow, http, count, layout)?;
        }
        if let Some(http) = http.filter(|_| packets && count > 0) {
            // A small window must not make an upload slow.
            flow.next = if is_short { self.now } else { self.now + pause(http, flow) };
        }
        Ok(!flow.uploaded)
    }

    /// The same over QUIC, which looks after records and windows. It keeps what it has got until the server has
    /// confirmed that.
    fn send_over_quic(&mut self, conn: &mut Conn, flow: &mut Flow, http: &Http, carrier: &Carrier) -> Result<bool> {
        let packets = http.mode == Mode::Packets;
        let is_new = packets || flow.upload == 0;
        // As long as there is no room for what it has sent, there is none for more.
        let streams = &conn.streams;
        let is_full = |h3: &H3| h3.blocked().any(|number| streams.find(number).is_some_and(|it| it.0 == flow.token));
        let has_room = !matches!(&conn.kind, Kind::H3(h3) if is_full(h3)) && (!packets || flow.posts.len() < UPLOADS);
        if !has_room || is_new && !conn.may_open() {
            conn.wait(flow);
            return Ok(false);
        }

        let most = if packets { http.most.min(WIRE) } else { PART };
        let mut count = None;
        if flow.readable {
            count = unsafe { flow.fetch(&[part(&self.wire[..most.saturating_sub(flow.head.len())])]) }?;
        }
        if count.is_none() && (flow.head.is_empty() || self.is_too_early(flow)) {
            return Ok(false);
        }
        flow.uploaded = count == Some(0);
        let count = count.unwrap_or(0);
        let wire = mem::take(&mut self.wire);
        self.has_sent(flow, &wire[..count], count);
        let head = mem::take(&mut flow.head);
        let all = head.len() + count;
        // Only streams can tell that this was all.
        if all > 0 || flow.uploaded && !packets {
            let (mut stream, mut fields) = (flow.upload, Vec::new());
            if is_new {
                let role = upload_role(http.mode);
                stream = conn.open(flow, role);
                fields = self.fields(http, carrier, flow, role, packets.then_some(all));
                if packets {
                    flow.number += 1;
                    flow.posts.push_back(Some((conn.token, stream)));
                } else {
                    flow.upload = stream;
                    if role == Role::Both {
                        flow.stream = stream;
                    }
                }
            }
            let mut out = Vec::with_capacity(fields.len() + all + 16);
            if is_new {
                h3::head(&mut out, h3::HEADERS, fields.len());
                out.extend_from_slice(&fields);
            }
            if all > 0 {
                h3::head(&mut out, h3::DATA, all);
                out.extend_from_slice(&head);
                out.extend_from_slice(&wire[..count]);
            }
            conn.h3().write(stream, out, packets || flow.uploaded);
            conn.note_amount(all, self.now);
        }
        self.wire = wire;
        if packets && count > 0 {
            flow.next = self.now + pause(http, flow);
        }
        Ok(!flow.uploaded)
    }

    /// The same as long as Vision hides the sizes.
    fn send_padded(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<bool> {
        let mut count = None;
        if flow.readable {
            count = unsafe { flow.fetch(&[part(&self.wire[..PADDED])]) }?;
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

    /// Notes that an app has said `count` bytes more, which begin with `first`, or that this was all.
    pub fn has_sent(&mut self, flow: &mut Flow, first: &[u8], count: usize) {
        flow.up += count as u64;
        if let Some(server) = &flow.server {
            server.counter.add(count, 0);
        }
        (flow.started, flow.last) = (true, self.now);
        if count > 0 {
            // Whoever hears a hello of TLS twice does not mind.
            let is_hello = matches!(flow.near, Near::App(_))
                && count <= FIRST_WORDS.min(first.len())
                && first[0] == tls::HANDSHAKE;
            flow.sent = flow.sent.take().filter(|sent| sent.is_empty() && is_hello).map(|_| first.to_vec());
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
        let head = mem::take(&mut flow.head);
        let all = head.len() + count;
        let first = count.min(layout.place(0).1);
        let (mut key, mut stream, mut is_last) = (None, 0, false);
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
            front.append(&mut conn.control);
            stream = flow.upload;
            if packets || stream == 0 {
                let role = upload_role(http.mode);
                stream = conn.open(flow, role);
                self.request(conn, http, &mut front, flow, (stream, role), packets.then_some(all));
                if packets {
                    flow.number += 1;
                    flow.posts.push_back(Some((conn.token, stream)));
                } else {
                    (flow.upload, flow.window) = (stream, conn.h2().initial);
                    if role == Role::Both {
                        flow.stream = stream;
                    }
                }
            }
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

    /// Adds the fields of a request. `size` is what it uploads, if that is known.
    fn request(
        &mut self,
        conn: &mut Conn,
        http: &Http,
        out: &mut Vec<u8>,
        flow: &Flow,
        (stream, role): (u32, Role),
        size: Option<usize>,
    ) {
        let is_get = role == Role::Answer;
        let begin = out.len();
        out.extend_from_slice(&[0; h2::HEAD]);
        let is_secret = conn.keys.is_some();
        let kept = &mut conn.h2().kept;
        kept.begin(out);
        hpack::known(out, if is_get { hpack::GET } else { hpack::POST });
        kept.put(out, &http.authority);
        hpack::known(out, if is_secret { hpack::HTTPS } else { hpack::HTTP });
        hpack::field(out, hpack::PATH, &path(http, flow, role));
        kept.put(out, &http.constant);
        kept.end();
        if http.mode != Mode::Grpc {
            hpack::field(out, hpack::REFERER, &self.referer(http));
            if let Some(size) = size {
                hpack::field(out, hpack::CONTENT_LENGTH, size.to_string().as_bytes());
            } else if !is_get && http.grpc {
                hpack::field(out, hpack::CONTENT_TYPE, b"application/grpc");
            }
        }
        let flags = h2::END_HEADERS | if is_get { h2::END_STREAM } else { 0 };
        let head = h2::head(out.len() - begin - h2::HEAD, h2::HEADERS, flags, stream);
        out[begin..begin + h2::HEAD].copy_from_slice(&head);
    }

    /// The same fields, as they are written over QUIC.
    fn fields(&mut self, http: &Http, carrier: &Carrier, flow: &Flow, role: Role, size: Option<usize>) -> Vec<u8> {
        let is_get = role == Role::Answer;
        let mut out = qpack::BEGIN.to_vec();
        qpack::known(&mut out, if is_get { qpack::GET } else { qpack::POST });
        out.extend_from_slice(&carrier.authority);
        qpack::known(&mut out, qpack::HTTPS);
        qpack::field(&mut out, qpack::PATH, &path(http, flow, role));
        out.extend_from_slice(&carrier.constant);
        qpack::field(&mut out, qpack::REFERER, &self.referer(http));
        if let Some(size) = size {
            qpack::field(&mut out, qpack::CONTENT_LENGTH, size.to_string().as_bytes());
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
        let mut control = mem::take(&mut conn.control);
        if let Some(keys) = &mut conn.keys {
            let mut out = Vec::with_capacity(control.len() + 100);
            for part in control.chunks(tls::LARGEST) {
                keys.put(tls::DATA, part, &mut out);
            }
            control = out;
        }
        conn.push(&control);
        Ok(())
    }
}

/// What a request with an upload is for.
fn upload_role(mode: Mode) -> Role {
    match mode {
        Mode::Packets => Role::Upload,
        Mode::Halves => Role::Long,
        Mode::Both | Mode::Grpc => Role::Both,
    }
}

/// How long to wait before the next part of an upload, so that more goes together.
fn pause(http: &Http, flow: &Flow) -> u64 {
    match flow.near {
        Near::App(_) => http.pause,
        Near::Session(_) => http.pause.min(DATAGRAM_PAUSE),
        Near::Names(_) => 0,
    }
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
}
