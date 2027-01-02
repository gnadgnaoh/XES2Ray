//! What servers say, on its way to the apps.
//!
//! It is decrypted where it has come in, and written to the apps from there. Only what an app does not
//! take, or what is not complete yet, is copied.

use std::mem;

use anyhow::{Context, Result, anyhow, bail, ensure};

use crate::config::Transport;
use crate::conn::{Conn, Kind, PATIENT, Role};
use crate::core::{CONN, Core, FLOW};
use crate::crypt::Found;
use crate::flow::{Answer, Flow, Near};
use crate::h2::{self, Frame};
use crate::hpack::Outcome;
use crate::slab::Token;
use crate::sys::{self, part, room};
use crate::upload::{AFTER_UPLOAD, TURNS};
use crate::vision::Tail;
use crate::{note, tls, ws};

/// The longest answer to a request for another protocol.
const LONGEST_ANSWER: usize = 16 << 10;
/// The most fields of an answer.
const FIELDS: usize = 256 << 10;

/// Whether enough bytes have been consumed on an HTTP/2 connection to send a connection-level WINDOW_UPDATE.
fn should_allow_conn(arrived: u32, conn_window: u32) -> bool {
    arrived >= conn_window / 2
}

/// Leaves out the header in front of the answer. Returns the first part with something else.
fn skip(answer: &mut Answer, parts: &mut [libc::iovec]) -> Result<usize> {
    for (at, part) in parts.iter_mut().enumerate() {
        while part.iov_len > 0 {
            let byte = unsafe { *part.iov_base.cast::<u8>() };
            let count = match *answer {
                Answer::Left(0) => return Ok(at),
                Answer::Version => {
                    ensure!(byte == 0, "the server does not answer with VLESS");
                    *answer = Answer::Length;
                    1
                }
                Answer::Length => {
                    *answer = Answer::Left(byte.into());
                    1
                }
                Answer::Left(left) => {
                    let count = left.min(part.iov_len);
                    *answer = Answer::Left(left - count);
                    count
                }
            };
            part.iov_base = unsafe { part.iov_base.cast::<u8>().add(count).cast() };
            part.iov_len -= count;
        }
    }
    Ok(parts.len())
}

impl Core {
    /// Reads what has come in from a server.
    pub fn receive(&mut self, conn: &mut Conn, inbox: &mut [u8]) -> Result<()> {
        for _ in 0..TURNS {
            let is_more =
                if conn.is_bare() { self.receive_bare(conn, inbox)? } else { self.receive_records(conn, inbox)? };
            if !is_more || conn.stopped || conn.broken.is_some() {
                return Ok(());
            }
        }
        self.again.push((CONN, conn.token));
        Ok(())
    }

    /// Reads once. Returns whether there may be more.
    fn receive_bare(&mut self, conn: &mut Conn, inbox: &mut [u8]) -> Result<bool> {
        let start = conn.tail.len();
        let Some(count) = (unsafe { conn.read(&[room(&mut inbox[start..])]) })? else {
            conn.readable = false;
            return Ok(false);
        };
        let kept = mem::take(&mut conn.tail);
        inbox[..start].copy_from_slice(&kept);
        if count == 0 {
            // What was kept is not the start of a record then.
            self.content(conn, &inbox[..start])?;
            self.deliver(conn);
            self.close_web(conn);
            conn.ended = !conn.is_cut;
            bail!("the server has closed the connection");
        }
        self.hear_from(conn, count);
        self.bare(conn, &inbox[..start + count])?;
        if mem::replace(&mut conn.least, 1) != 1 {
            // That was for records.
            sys::least(conn.socket()?, 1);
        }
        if start + count < inbox.len() && !conn.hangup {
            conn.readable = false;
        }
        Ok(conn.readable)
    }

    /// Handles what is not encrypted by us.
    fn bare(&mut self, conn: &mut Conn, mut data: &[u8]) -> Result<()> {
        let mut is_last = false;
        if let Some(vision) = &mut conn.vision {
            let tail = match vision.tail(data, conn.keys.as_deref_mut()) {
                Tail::Hold(size) => size,
                Tail::Last => {
                    is_last = true;
                    crate::vision::LAST_SIZE
                }
            };
            let (now, later) = data.split_at(data.len() - tail);
            if !is_last {
                conn.tail = later.to_vec();
            }
            data = now;
        }
        self.content(conn, data)?;
        self.deliver(conn);
        if is_last {
            conn.ended = true;
            bail!("the server has said everything");
        }
        Ok(())
    }

    /// Reads once, and opens the records. Returns whether there may be more.
    fn receive_records(&mut self, conn: &mut Conn, inbox: &mut [u8]) -> Result<bool> {
        // The rest of a record goes where its beginning is, and only what follows it to the inbox.
        let old = conn.tail.len();
        let missing = if old < tls::HEAD { 0 } else { tls::size(&conn.tail)? - old };
        let start = if missing == 0 { old } else { 0 };
        inbox[..start].copy_from_slice(&conn.tail[..start]);
        conn.tail.reserve_exact(missing);
        let rest = libc::iovec { iov_base: conn.tail.spare_capacity_mut().as_mut_ptr().cast(), iov_len: missing };
        let parts = [rest, room(&mut inbox[start..])];
        let capacity = missing + inbox.len() - start;
        let Some(count) = unsafe { conn.read(&parts[usize::from(missing == 0)..]) }? else {
            conn.readable = false;
            return Ok(false);
        };
        if count == 0 {
            // In the middle of a record someone else has cut it off.
            conn.ended = old == 0 && !conn.is_cut;
            bail!("the server has closed the connection");
        }
        self.hear_from(conn, count);
        let first = count.min(missing);
        let mut record = Vec::new();
        if missing > 0 {
            unsafe { conn.tail.set_len(old + first) };
            if first == missing {
                // It lives until everything is delivered.
                record = mem::take(&mut conn.tail);
                self.record(conn, &mut record)?;
            }
        } else {
            conn.tail.clear();
        }
        if missing == 0 || count > missing {
            self.open(conn, inbox, start + count - first)?;
        } else {
            self.deliver(conn);
        }
        drop(record);
        if count < capacity && !conn.hangup {
            conn.readable = false;
            // A part of a record is of no use, so there is no need to wake up for it.
            let is_known = conn.tail.len() >= tls::HEAD && !conn.is_bare() && !conn.has_masks();
            let missing = if is_known { tls::size(&conn.tail)? - conn.tail.len() } else { 0 };
            let least = if missing >= 4096 { missing as i32 } else { 1 };
            if least != conn.least {
                conn.least = least;
                sys::least(conn.socket()?, least);
            }
        }
        Ok(conn.readable)
    }

    /// Opens the records in `inbox`, and keeps the start of the last one.
    pub fn open(&mut self, conn: &mut Conn, inbox: &mut [u8], filled: usize) -> Result<()> {
        let mut at = 0;
        while !conn.is_bare() && filled - at >= tls::HEAD {
            let size = tls::size(&inbox[at..])?;
            if filled - at < size {
                break;
            }
            self.record(conn, &mut inbox[at..at + size])?;
            at += size;
        }
        self.deliver(conn);
        if at == filled {
            return Ok(());
        }
        if conn.is_bare() {
            return self.bare(conn, &inbox[at..filled]);
        }
        conn.tail = Vec::new();
        if filled - at >= tls::HEAD {
            conn.tail.reserve_exact(tls::size(&inbox[at..])?);
        }
        conn.tail.extend_from_slice(&inbox[at..filled]);
        Ok(())
    }

    fn record(&mut self, conn: &mut Conn, record: &mut [u8]) -> Result<()> {
        let Some(keys) = &mut conn.keys else { bail!("a record before the handshake") };
        let (kind, size) = keys.open(record)?;
        let content = &record[tls::HEAD..tls::HEAD + size];
        match kind {
            tls::DATA => {
                self.content(conn, content)?;
                if conn.vision.as_ref().is_some_and(|vision| vision.reads()) {
                    // It may say that nothing is encrypted after this.
                    self.deliver(conn);
                }
                Ok(())
            }
            tls::HANDSHAKE => {
                let mut out = Vec::new();
                keys.handshake(content, &mut out)?;
                // After this nobody would understand an answer.
                if !out.is_empty() && !conn.vision.as_ref().is_some_and(|vision| vision.is_bare_up) {
                    conn.push(&out);
                }
                Ok(())
            }
            tls::ALERT => {
                self.deliver(conn);
                conn.ended = content.last() == Some(&0);
                if conn.ended {
                    self.close_web(conn);
                }
                Err(tls::alert(content))
            }
            _ => bail!("a record of an unknown type"),
        }
    }

    /// What the server has sent, after TLS. It must stay where it is until it is [delivered](Self::deliver).
    fn content(&mut self, conn: &mut Conn, mut data: &[u8]) -> Result<()> {
        if let Some(answer) = &mut conn.answer {
            let old = answer.len();
            answer.extend_from_slice(data);
            let Some(end) = answer.windows(4).position(|part| part == b"\r\n\r\n") else {
                ensure!(answer.len() < LONGEST_ANSWER, "the first answer of the server is too long");
                return Ok(());
            };
            let first = String::from_utf8_lossy(answer.split(|byte| *byte == b'\r').next().unwrap_or_default());
            if let Transport::Mimic(_) = conn.server.transport {
                // It may be anything the user of the server likes.
                note!(Debug, "{} says {first}", conn.server.tag);
            } else {
                let status = first.strip_prefix("HTTP/1.1 ").and_then(|rest| rest.split(' ').next());
                let status = status.context("the server does not speak HTTP")?;
                if status != "101" {
                    // Whoever does not know the path will not know it the next time either.
                    conn.is_final = status.starts_with('4');
                    bail!("the server answers with {status}");
                }
                if let Some(expected) = conn.ws_accept.take() {
                    let headers = String::from_utf8_lossy(&answer[..end]);
                    let found = headers.lines().skip(1).find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim().eq_ignore_ascii_case("sec-websocket-accept").then(|| value.trim())
                    });
                    ensure!(found == Some(expected.as_str()), "the server does not confirm WebSocket");
                }
            }
            data = &data[end + 4 - old..];
            (conn.answer, conn.awaits) = (None, false);
            self.resume(conn);
        }
        if data.is_empty() {
            return Ok(());
        }
        match &mut conn.kind {
            Kind::Raw => {
                self.receiver = conn.flow;
                self.parts.push(part(data));
                Ok(())
            }
            Kind::H3(_) => bail!("this belongs to no request"),
            Kind::H1(_) => self.hear_web(conn, data),
            Kind::H2(h2) => {
                let mut frames = mem::take(&mut h2.frames);
                let mut result = Ok(());
                while result.is_ok() {
                    result = match frames.next(&mut data) {
                        Ok(None) => break,
                        Ok(Some(frame)) => self.frame(conn, frame),
                        Err(error) => Err(error),
                    };
                }
                conn.h2().frames = frames;
                result
            }
            Kind::Ws(frames) => {
                self.receiver = conn.flow;
                while let Some(found) = frames.next(&mut data)? {
                    match found {
                        ws::Part::Data(data) => self.parts.push(part(data)),
                        ws::Part::Ping(body) => {
                            let key = (self.dice() as u32).to_ne_bytes();
                            ws::head(&mut conn.control, ws::PONG, body.len(), key);
                            let start = conn.control.len();
                            conn.control.extend_from_slice(body);
                            ws::mask(&mut conn.control[start..], key, 0);
                        }
                        ws::Part::Close => {
                            self.deliver(conn);
                            conn.ended = true;
                            bail!("the server has closed the WebSocket");
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Gives what has come in to the flow `receiver`.
    pub fn deliver(&mut self, conn: &mut Conn) {
        let token = mem::take(&mut self.receiver);
        if self.parts.is_empty() {
            return;
        }
        let (mut parts, mut found) = (mem::take(&mut self.parts), mem::take(&mut self.found));
        self.serve(conn, token, |core, conn, flow| core.hand_over(conn, flow, &mut parts, &mut found));
        parts.clear();
        found.clear();
        (self.parts, self.found) = (parts, found);
    }

    /// Takes off what is around the data in `parts`, and gives the rest to the app.
    fn hand_over(
        &mut self,
        conn: &mut Conn,
        flow: &mut Flow,
        parts: &mut Vec<libc::iovec>,
        found: &mut Vec<libc::iovec>,
    ) -> Result<()> {
        let all = sys::size(parts);
        // Now it is too late to start again.
        flow.sent = None;
        if let Some(messages) = &mut flow.messages {
            unsafe { messages.read(parts, found) }?;
            mem::swap(parts, found);
        }
        // It lives until the app has it.
        let mut plain = Vec::new();
        let mut first = 0;
        if flow.crypt.as_ref().is_some_and(|crypt| !crypt.is_bare_down()) {
            found.clear();
            self.decrypt(flow, parts, found, &mut plain)?;
            mem::swap(parts, found);
        } else {
            first = skip(&mut flow.answer, parts)?;
        }
        if let Some(vision) = conn.vision.as_mut().filter(|vision| vision.looks()) {
            found.clear();
            unsafe { vision.read(&parts[first..], found) }?;
            mem::swap(parts, found);
            first = 0;
        }
        let rest = &parts[first..];
        let size = sys::size(rest);
        if size > 0 && flow.up == 0 && matches!(flow.near, Near::App(_)) {
            self.note_server_first(flow.target.port);
        }
        flow.down += size as u64;
        if let Some(server) = &flow.server {
            server.counter.add(0, size);
            if size > 0 {
                server.good.set(self.now);
            }
        }
        flow.last = self.now;
        if size > 0 {
            self.push_heard(flow);
        }
        // The rest counts when the app has it.
        flow.taken += all as i64 - size as i64;
        self.hand_in(flow, rest)?;
        if flow.timer.deadline != 0 {
            flow.timer.deadline = self.now + AFTER_UPLOAD;
        }
        conn.credit(flow);
        Ok(())
    }

    /// Gives data to those for whom it is.
    pub fn hand_in(&mut self, flow: &mut Flow, rest: &[libc::iovec]) -> Result<()> {
        let size = sys::size(rest);
        match flow.near {
            Near::App(_) | Near::Bus(..) => self.give(flow, rest)?,
            Near::Probe => ensure!(size == 0, "it works"),
            Near::Session(session) => {
                flow.taken += size as i64;
                self.datagrams(flow, session, rest)?;
            }
            Near::Names(server) => {
                flow.taken += size as i64;
                for part in rest {
                    flow.kept.extend_from_slice(unsafe { sys::slice(part) });
                }
                while let Some((size, message)) = flow.kept.split_first_chunk() {
                    let size = usize::from(u16::from_be_bytes(*size));
                    let Some(message) = message.get(..size) else { break };
                    self.heard.push((server, message.to_vec()));
                    flow.kept.drain(..2 + size);
                }
            }
            Near::Question(..) => {
                flow.taken += size as i64;
                ensure!(flow.kept.len() + size <= usize::from(u16::MAX), "this is too long for an answer");
                for part in rest {
                    flow.kept.extend_from_slice(unsafe { sys::slice(part) });
                }
            }
        }
        Ok(())
    }

    /// Takes off the encryption of VLESS, and everything under it. `plain` holds what `found` is about.
    fn decrypt(
        &mut self,
        flow: &mut Flow,
        parts: &[libc::iovec],
        found: &mut Vec<libc::iovec>,
        plain: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        let Some(crypt) = &mut flow.crypt else { return Ok(()) };
        for piece in parts {
            let mut data = unsafe { sys::slice(piece) };
            while !data.is_empty() {
                let mut one = [part(data)];
                let made = if crypt.vision.as_ref().is_some_and(|vision| vision.is_bare_down) {
                    crypt.unveil(mem::take(&mut data))
                } else {
                    match crypt.read(&mut data)? {
                        Some(Found::Data(made)) => Some(made),
                        Some(Found::Ready) => {
                            self.again.push((FLOW, flow.token));
                            continue;
                        }
                        None => break,
                    }
                };
                if let Some(made) = made {
                    one = [part(&made)];
                    plain.push(made);
                }
                let first = skip(&mut flow.answer, &mut one)?;
                match crypt.vision.as_mut().filter(|vision| vision.looks()) {
                    Some(vision) => unsafe { vision.read(&one[first..], found) }?,
                    None => found.extend_from_slice(&one[first..]),
                }
            }
        }
        Ok(())
    }

    // HTTP/2

    fn frame(&mut self, conn: &mut Conn, frame: Frame) -> Result<()> {
        let (kind, flags, stream, body) = match frame {
            Frame::Data { stream, part: data, counted, last } => {
                let h2 = conn.h2();
                h2.arrived += counted;
                if should_allow_conn(h2.arrived, h2.conn_window) {
                    let arrived = mem::take(&mut h2.arrived);
                    h2::allow(&mut conn.control, 0, arrived);
                }
                self.body(conn, stream, data);
                if last {
                    self.deliver(conn);
                    self.ended(conn, stream);
                }
                return Ok(());
            }
            Frame::Other { kind, flags, stream, body } => (kind, flags, stream, body),
        };
        ensure!((kind == h2::CONTINUATION) == conn.h2().fields.is_some(), "a frame between fields");
        match kind {
            h2::HEADERS => {
                let fields = h2::fields(flags, body)?;
                if flags & h2::END_HEADERS == 0 {
                    conn.h2().fields = Some((flags, fields.to_vec()));
                } else {
                    self.answered(conn, stream, flags, fields)?;
                }
            }
            h2::CONTINUATION => {
                let (first, mut fields) = conn.h2().fields.take().context("fields without a beginning")?;
                fields.extend_from_slice(body);
                ensure!(fields.len() < FIELDS, "an answer with too many fields");
                if flags & h2::END_HEADERS == 0 {
                    conn.h2().fields = Some((first, fields));
                } else {
                    self.answered(conn, stream, first, &fields)?;
                }
            }
            h2::RESET => match u32::from_be_bytes(body.try_into()?) {
                h2::REFUSED => self.refused(conn, stream),
                code => {
                    let why = format!("the server has ended a request, code {code}");
                    self.broken_off(conn, stream, code == 0, &why);
                }
            },
            h2::SETTINGS if flags & h2::ACK == 0 => {
                let server = conn.server.clone();
                let http = server.transport.http().context("nobody speaks HTTP/2 here")?;
                for [a, b, value @ ..] in body.as_chunks::<6>().0 {
                    let value = u32::from_be_bytes(*value);
                    let h2 = conn.h2();
                    match u16::from_be_bytes([*a, *b]) {
                        1 => h2.kept.limit(value as usize, &[&http.authority, &http.constant]),
                        3 => {
                            conn.streams.most = value as usize;
                            server.most.set(conn.streams.most.max(1));
                        }
                        4 => {
                            let more = i64::from(value) - h2.initial;
                            h2.initial = value.into();
                            for (_, flow, role) in &conn.streams.list {
                                if matches!(role, Role::Both | Role::Long)
                                    && let Some(flow) = self.flows.get(*flow)
                                {
                                    flow.window += more;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                conn.h2().is_known = true;
                h2::put(&mut conn.control, h2::SETTINGS, h2::ACK, 0, &[]);
                self.resume(conn);
            }
            h2::PING if flags & h2::ACK == 0 => h2::put(&mut conn.control, h2::PING, h2::ACK, 0, body),
            h2::GOAWAY => {
                let last = u32::from_be_bytes(*body.first_chunk().context("a frame is too short")?);
                self.takes_no_more(conn, last & 0x7fff_ffff);
            }
            h2::WINDOW => {
                let more = i64::from(u32::from_be_bytes(body.try_into()?) & 0x7fff_ffff);
                if stream == 0 {
                    conn.h2().window += more;
                    self.resume(conn);
                } else if let Some((flow, Role::Both | Role::Long)) = conn.streams.find(stream) {
                    self.serve(conn, flow, |core, conn, flow| {
                        flow.is_heard();
                        flow.window += more;
                        core.upload(conn, flow)
                    });
                }
            }
            h2::PUSH => bail!("the server sends something that nobody has asked for"),
            _ => {}
        }
        Ok(())
    }

    /// The server has sent the fields of an answer, or those at its end.
    fn answered(&mut self, conn: &mut Conn, stream: u32, flags: u8, fields: &[u8]) -> Result<()> {
        let outcome = conn.h2().decoder.read(fields)?;
        self.judge(conn, stream, outcome, flags & h2::END_STREAM != 0);
        Ok(())
    }

    // Requests, over any version of HTTP

    /// A part of an answer has come in. It must stay where it is until it is [delivered](Self::deliver).
    pub fn body(&mut self, conn: &mut Conn, stream: u32, data: &[u8]) {
        // What a server says to an upload is only there to keep it alive.
        if let Some((flow, Role::Answer | Role::Both)) = conn.streams.find(stream)
            && !data.is_empty()
        {
            if self.receiver != flow {
                self.deliver(conn);
                self.receiver = flow;
            }
            self.parts.push(part(data));
        }
    }

    /// The server tells whether it does what it was asked for.
    pub fn judge(&mut self, conn: &mut Conn, stream: u32, outcome: Outcome, is_last: bool) {
        let Some((flow, role)) = conn.streams.find(stream) else { return };
        // 1xx are not the answer yet. Fields at the end have no status, which counts as 0.
        if outcome.status > 200 {
            self.serve(conn, flow, |_, _, _| bail!("the server answers with {}", outcome.status));
        } else if let Some(code) = outcome.code.filter(|code| *code != 0) {
            self.deliver(conn);
            self.serve(conn, flow, |_, _, _| bail!("the server ends it with the code {code} of gRPC"));
        } else if is_last {
            self.deliver(conn);
            self.ended(conn, stream);
        } else if let Some(flow) = self.flows.get(flow).filter(|_| matches!(role, Role::Both | Role::Long)) {
            flow.is_heard();
        }
    }

    /// The server has ended a request before its time. It may do so with an upload that it has understood.
    pub fn broken_off(&mut self, conn: &mut Conn, stream: u32, is_fine: bool, why: &str) {
        let Some((flow, role)) = conn.streams.find(stream) else { return };
        self.deliver(conn);
        if is_fine && matches!(role, Role::Upload | Role::Long) {
            self.ended(conn, stream);
        } else {
            conn.remove(stream);
            self.serve(conn, flow, |_, _, _| bail!("{why}"));
        }
        self.resume(conn);
    }

    /// The server has not looked at a request, perhaps because there are too many of them.
    pub fn refused(&mut self, conn: &mut Conn, stream: u32) {
        self.deliver(conn);
        let Some((flow, role)) = conn.remove(stream) else { return };
        conn.streams.most = conn.streams.most.min(conn.streams.list.len()).max(1);
        self.unheard(conn, (stream, flow, role), "the server refuses a request");
        self.resume(conn);
    }

    /// The server takes no new requests. It has not looked at those after `last`, so they can go elsewhere.
    pub fn takes_no_more(&mut self, conn: &mut Conn, last: u32) {
        conn.leaving = true;
        conn.server.pool.borrow_mut().retain(|token| *token != conn.token);
        self.deliver(conn);
        let first = conn.streams.list.partition_point(|entry| entry.0 <= last);
        let lost: Vec<_> = conn.streams.list[first..].to_vec();
        for (stream, ..) in &lost {
            conn.remove(*stream);
        }
        let mut seen = Vec::new();
        for entry in lost {
            // A flow may have several streams, but moves only once.
            if !seen.contains(&entry.1) && !self.unheard(conn, entry, "the server takes no more requests") {
                seen.push(entry.1);
            }
        }
        // Those that have not begun find another connection.
        self.resume(conn);
    }

    /// The server has not looked at a request, which is removed already. If its flow cannot begin again as a whole, it
    /// says only this once more. Returns whether everything else of it stays where it is.
    fn unheard(&mut self, conn: &mut Conn, (stream, token, role): (u32, Token, Role), why: &'static str) -> bool {
        let Some(mut flow) = self.flows.take(token) else { return false };
        let stays = !flow.may_move(conn, true)
            && match role {
                Role::Upload => flow.lose(conn.token, stream, PATIENT),
                Role::Answer if flow.moves < PATIENT => {
                    (flow.moves, flow.stream) = (flow.moves + 1, 0);
                    self.find_answer(&mut flow).is_ok()
                }
                _ => false,
            };
        if stays {
            self.flows.put(token, flow);
            self.again.push((FLOW, token));
        } else {
            conn.forget(&flow, true);
            self.go_elsewhere(flow, conn, true, &anyhow!(why));
        }
        stays
    }

    /// The server has said everything on this stream.
    pub fn ended(&mut self, conn: &mut Conn, stream: u32) {
        let Some((flow, role)) = conn.remove(stream) else { return };
        self.serve(conn, flow, |core, conn, flow| match role {
            Role::Upload => {
                flow.confirm(conn.token, stream, core.now);
                if flow.waiting && flow.lane != conn.token {
                    core.again.push((FLOW, flow.token));
                }
                Ok(())
            }
            Role::Long => {
                if !flow.uploaded {
                    conn.reset(stream);
                    core.all_sent(flow);
                }
                Ok(())
            }
            Role::Answer | Role::Both => {
                // The server does not listen any more.
                if !flow.uploaded && role == Role::Both {
                    conn.reset(stream);
                } else if flow.lane == conn.token {
                    conn.cancel(flow.upload, flow.token);
                }
                core.all_received(flow)
            }
        });
        if conn.has_waiting() {
            self.resume(conn);
        }
    }

    // The end

    /// The app takes more of what we have kept.
    pub fn drain(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<()> {
        self.give(flow, &[])?;
        flow.last = self.now;
        let stopped = conn.stopped;
        conn.credit(flow);
        if stopped && !conn.stopped || matches!(&conn.kind, Kind::H3(h3) if h3.is_readable()) {
            self.again.push((CONN, conn.token));
        }
        if flow.pending.is_empty() && flow.downloaded { self.complete(flow) } else { Ok(()) }
    }

    /// The server has said everything, and does not listen any more.
    pub fn all_received(&mut self, flow: &mut Flow) -> Result<()> {
        ensure!(matches!(flow.answer, Answer::Left(0)), "the server ends it without an answer");
        if !(flow.hangup || flow.leaves) {
            flow.server_ended = true;
            if flow.push_heard > 0 && flow.push_silent == 0 {
                flow.push_silent = sys::time().saturating_sub(flow.push_heard);
            }
        }
        (flow.downloaded, flow.uploaded) = (true, true);
        (flow.head, flow.queue) = (Vec::new(), Vec::new());
        if flow.pending.is_empty() { self.complete(flow) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_in_front_is_left_out() {
        let data = b"\x00\x02abcdef";
        for cut in 0..=data.len() {
            let mut answer = Answer::Version;
            let mut parts = [part(&data[..cut]), part(&data[cut..])];
            let first = skip(&mut answer, &mut parts).unwrap();
            let rest: Vec<u8> = parts[first..].iter().flat_map(|part| unsafe { sys::slice(part) }.to_vec()).collect();
            assert_eq!(rest, b"cdef", "{cut}");
        }
        assert!(skip(&mut Answer::Version, &mut [part(b"HTTP")]).is_err());
    }

    #[test]
    fn h2_connection_window_updates_regardless_of_other_streams() {
        assert!(!should_allow_conn(65_535, 131_072));
        assert!(should_allow_conn(65_536, 131_072));
        assert!(should_allow_conn(100_000, 131_072));
    }
}
