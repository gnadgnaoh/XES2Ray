//! HTTP/1.1, for servers that know nothing newer. A connection has one request at a time, and can be used again when
//! its answer is complete.

use std::fmt::Write as _;
use std::mem;

use anyhow::{Context, Result, bail, ensure};

use crate::ask;
use crate::config::{Http, Mode};
use crate::conn::{Conn, Kind, MOVES, Role};
use crate::core::{Core, FLOW};
use crate::flow::{Flow, Repeat};
use crate::hpack::Outcome;
use crate::slab::Token;
use crate::upload::upload_role;

/// How many parts of an upload are on their way at once, each on a connection of its own, and how often one is said.
pub const LANES: usize = 6;
const TRIES: u8 = 3;
/// The most that is in front of an answer, or behind it.
const LONGEST: usize = 64 << 10;

/// What comes next.
#[derive(Default)]
enum Stage {
    #[default]
    Head,
    /// So much of the answer is left.
    Length(u64),
    /// The line with the size of a part, and so much of that part.
    Size,
    Chunk(u64),
    /// The end of a part, or of the answer with some fields.
    Line,
    Trailer,
    /// The answer goes on until the server closes the connection.
    Rest,
}

#[derive(Debug, PartialEq)]
pub enum Part<'a> {
    Status(u16),
    Data(&'a [u8]),
    End,
}

/// The answers on one connection.
#[derive(Default)]
pub struct Web {
    stage: Stage,
    line: Vec<u8>,
    /// The connection is of no use after this answer.
    pub is_last: bool,
    /// How many answers there were.
    pub answers: u32,
    /// A part of an upload with everything around it, until the server shows that it has got it, and how often it
    /// was said before.
    pub said: Option<(Vec<u8>, u8)>,
}

impl Web {
    /// Reads up to and including `end`. None if there is more to come.
    fn until(&mut self, data: &mut &[u8], end: &[u8]) -> Result<Option<Vec<u8>>> {
        while let Some((byte, rest)) = data.split_first() {
            self.line.push(*byte);
            *data = rest;
            if self.line.ends_with(end) {
                return Ok(Some(mem::take(&mut self.line)));
            }
        }
        ensure!(self.line.len() < LONGEST, "the answer of the server is too long");
        Ok(None)
    }

    /// The next part of an answer. None if there is nothing more yet.
    pub fn next<'a>(&mut self, data: &mut &'a [u8]) -> Result<Option<Part<'a>>> {
        loop {
            let mut most = u64::MAX;
            let (left, next) = match &mut self.stage {
                Stage::Head => {
                    let Some(head) = self.until(data, b"\r\n\r\n")? else { return Ok(None) };
                    return self.begin(&head).map(Some);
                }
                Stage::Size => {
                    let Some(line) = self.until(data, b"\r\n")? else { return Ok(None) };
                    let line = String::from_utf8_lossy(&line);
                    let size = line.split(';').next().unwrap_or_default().trim();
                    let size = u64::from_str_radix(size, 16).context("the server sends a part without a size")?;
                    self.stage = if size == 0 { Stage::Trailer } else { Stage::Chunk(size) };
                    continue;
                }
                Stage::Line => {
                    let Some(line) = self.until(data, b"\r\n")? else { return Ok(None) };
                    ensure!(line == b"\r\n", "a part of the answer has a wrong size");
                    self.stage = Stage::Size;
                    continue;
                }
                Stage::Trailer => {
                    let Some(line) = self.until(data, b"\r\n")? else { return Ok(None) };
                    if line == b"\r\n" {
                        return Ok(Some(self.end()));
                    }
                    continue;
                }
                Stage::Length(0) => return Ok(Some(self.end())),
                Stage::Length(left) => (left, None),
                Stage::Chunk(left) => (left, Some(Stage::Line)),
                Stage::Rest => (&mut most, None),
            };
            if data.is_empty() {
                return Ok(None);
            }
            let (part, rest) = data.split_at(data.len().min(usize::try_from(*left).unwrap_or(usize::MAX)));
            *left -= part.len() as u64;
            *data = rest;
            if *left == 0
                && let Some(next) = next
            {
                self.stage = next;
            }
            return Ok(Some(Part::Data(part)));
        }
    }

    fn begin(&mut self, head: &[u8]) -> Result<Part<'static>> {
        let head = String::from_utf8_lossy(head);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or_default();
        let status = first.strip_prefix("HTTP/1.").and_then(|rest| rest.split(' ').nth(1));
        let status: u16 = status.and_then(|status| status.parse().ok()).context("the server does not speak HTTP")?;
        self.said = None;
        if status < 200 {
            // The answer is still to come.
            return Ok(Part::Status(status));
        }
        let (mut size, mut is_chunked) = (None, false);
        self.is_last |= first.starts_with("HTTP/1.0");
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            let has = |word: &str| value.split(',').any(|part| part.trim().eq_ignore_ascii_case(word));
            match name.to_ascii_lowercase().as_str() {
                "content-length" => size = Some(value.trim().parse().context("the server sends a wrong length")?),
                "transfer-encoding" => is_chunked = has("chunked"),
                "connection" => self.is_last |= has("close"),
                _ => {}
            }
        }
        self.stage = match size {
            _ if is_chunked => Stage::Size,
            _ if matches!(status, 204 | 304) => Stage::Length(0),
            Some(size) => Stage::Length(size),
            None => {
                self.is_last = true;
                Stage::Rest
            }
        };
        Ok(Part::Status(status))
    }

    fn end(&mut self) -> Part<'static> {
        self.stage = Stage::Head;
        self.answers += 1;
        Part::End
    }

    /// Whether the end of the connection is also that of the answer.
    pub fn ends_with_it(&self) -> bool {
        matches!(self.stage, Stage::Rest)
    }

    /// Whether the server has closed a connection that nobody has used for a while, just when somebody wanted to.
    pub fn was_too_late(&self) -> bool {
        self.answers > 0 && matches!(self.stage, Stage::Head) && self.line.is_empty()
    }
}

/// The start of a request, up to the empty line.
pub fn head(method: &str, path: &str, host: &str, fields: &[(String, String)]) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in fields {
        let _ = write!(out, "{name}: {value}\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// Puts a part of an upload without a known length into `out`. An empty one is the end.
pub fn chunk(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
    out.extend_from_slice(part);
    out.extend_from_slice(b"\r\n");
}

impl Core {
    /// Asks for the answer of a flow.
    pub fn ask_web(&mut self, conn: &mut Conn, flow: &Flow, http: &Http) -> Result<()> {
        let ask = ask::make(http, flow, Role::Answer, None, conn.keys.is_some(), || self.dice());
        conn.say(&head(&ask.method, &ask.path, &http.origin, &ask.fields))
    }

    /// Sends `body` in a request of its own, or as the next part of one.
    pub fn send_web(&mut self, conn: &mut Conn, flow: &mut Flow, http: &Http, body: &[u8]) -> Result<()> {
        let packets = http.mode == Mode::Packets;
        let mut out = Vec::new();
        if packets || flow.upload == 0 {
            let role = upload_role(http.mode);
            let stream = conn.open(flow, role);
            let is_whole = packets || http.is_question;
            let mut ask = ask::make(http, flow, role, is_whole.then_some(body), conn.keys.is_some(), || self.dice());
            if packets {
                flow.number += 1;
                flow.posts.push_back(Some((conn.token, stream)));
            } else {
                if !is_whole {
                    // Only then servers written in Go answer before they have heard everything.
                    ask.fields.push(("Connection".into(), "close".into()));
                    ask.fields.push(("Transfer-Encoding".into(), "chunked".into()));
                    conn.leaving = true;
                }
                flow.upload = stream;
                if role == Role::Both {
                    flow.stream = stream;
                }
                self.send_away(conn);
            }
            out = head(&ask.method, &ask.path, &http.origin, &ask.fields);
        }
        if packets || http.is_question {
            if !http.is_hidden() {
                out.extend_from_slice(body);
            }
        } else {
            if !body.is_empty() {
                chunk(&mut out, body);
            }
            if flow.uploaded {
                chunk(&mut out, b"");
            }
        }
        conn.note_amount(body.len(), self.now);
        conn.say(&out)?;
        if let Kind::H1(web) = &mut conn.kind
            && packets
        {
            web.said = Some((out, 0));
        }
        Ok(())
    }

    /// Says the parts of an upload again of which nobody knows whether the server has got them. It does not mind if it
    /// gets one twice.
    pub fn repeat(&mut self, conn: &mut Conn, flow: &mut Flow) -> Result<()> {
        while let Some(last) = flow.repeat.pop() {
            if !conn.may_open() {
                flow.repeat.push(last);
                return self.look_elsewhere(flow);
            }
            let stream = conn.open(flow, Role::Upload);
            if let Some(post) = flow.posts.iter_mut().find(|post| **post == Some(last.post)) {
                *post = Some((conn.token, stream));
            }
            conn.say(&last.words)?;
            let Kind::H1(web) = &mut conn.kind else { bail!("the server speaks another version of HTTP now") };
            web.said = Some((last.words, last.tries));
        }
        self.again.push((FLOW, flow.token));
        Ok(())
    }

    /// The connection of a request is gone, but perhaps nothing is lost with it. Returns whether the flow goes on.
    pub fn save(&mut self, flow: &mut Flow, web: &mut Web, (conn, stream): (Token, u32), role: Role) -> Result<bool> {
        match role {
            Role::Upload => {
                let Some((words, tries)) = web.said.take().filter(|said| said.1 < TRIES) else { return Ok(false) };
                flow.repeat.push(Repeat { post: (conn, stream), words, tries: tries + 1 });
                if flow.lane == conn {
                    (flow.lane, flow.waiting) = (Token::default(), false);
                }
                self.again.push((FLOW, flow.token));
                Ok(true)
            }
            Role::Answer if web.was_too_late() && flow.moves < MOVES => {
                flow.moves += 1;
                flow.stream = 0;
                self.find_answer(flow).map(|()| true)
            }
            _ => Ok(false),
        }
    }

    /// Reads what the server says.
    pub fn hear_web(&mut self, conn: &mut Conn, mut data: &[u8]) -> Result<()> {
        while conn.broken.is_none() {
            let Kind::H1(web) = &mut conn.kind else { return Ok(()) };
            let Some(part) = web.next(&mut data)? else { return Ok(()) };
            let stream = conn.streams.list.first().context("the server says something that nobody has asked for")?.0;
            match part {
                Part::Status(status) => self.judge(conn, stream, Outcome { status, code: None }, false),
                Part::Data(data) => self.body(conn, stream, data),
                Part::End => {
                    self.deliver(conn);
                    self.end_web(conn, stream);
                }
            }
        }
        Ok(())
    }

    /// The server has said everything about a request, so the connection is free for the next one.
    fn end_web(&mut self, conn: &mut Conn, stream: u32) {
        if let Kind::H1(web) = &conn.kind {
            conn.leaving |= web.is_last;
        }
        conn.stopped = false;
        self.ended(conn, stream);
        self.offer(conn);
    }

    /// The server has closed the connection, which may be the end of its answer.
    pub fn close_web(&mut self, conn: &mut Conn) {
        if let Kind::H1(web) = &conn.kind
            && web.ends_with_it()
            && let Some((stream, ..)) = conn.streams.list.first().copied()
        {
            self.end_web(conn, stream);
        }
    }

    /// The connection cannot be shared, or a request that may take long has begun. Whoever waits for it has to look
    /// for another one.
    pub fn send_away(&mut self, conn: &mut Conn) {
        for token in mem::take(&mut conn.waiting).into_iter().flatten() {
            let Some(mut flow) = self.flows.take(token) else { continue };
            let result = if flow.lane == conn.token {
                self.look_elsewhere(&mut flow)
            } else if flow.conn == conn.token && flow.stream == 0 {
                self.find_answer(&mut flow)
            } else {
                Ok(())
            };
            match result {
                Ok(()) => self.flows.put(token, flow),
                Err(error) => self.end(None, *flow, &error),
            }
        }
    }

    /// Gives a connection that has nothing to do to somebody who waits for another one.
    pub fn offer(&mut self, conn: &mut Conn) {
        if conn.leaving || conn.users() > 0 || conn.broken.is_some() {
            return;
        }
        let others = conn.server.pool.borrow().clone();
        for token in others {
            let Some(other) = self.conns.get(token) else { continue };
            for (own, others) in conn.waiting.iter_mut().zip(&mut other.waiting) {
                for at in 0..others.len() {
                    let Some(flow) = self.flows.get(others[at]) else { continue };
                    // Some only wait until more of a request that has begun fits in there.
                    let is_for_answer = flow.conn == token && flow.stream == 0;
                    let is_lane = flow.lane == token && flow.upload == 0;
                    if is_for_answer {
                        flow.conn = conn.token;
                    }
                    if is_lane {
                        flow.lane = conn.token;
                    }
                    if is_for_answer || is_lane {
                        own.extend(others.remove(at));
                        return self.resume(conn);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads in parts of `size` bytes, and puts together what belongs together.
    fn read(all: &[u8], size: usize) -> Result<(Vec<u16>, Vec<Vec<u8>>, Web)> {
        let (mut web, mut codes, mut bodies, mut body) = (Web::default(), Vec::new(), Vec::new(), Vec::new());
        for mut data in all.chunks(size) {
            while let Some(part) = web.next(&mut data)? {
                match part {
                    Part::Status(code) => codes.push(code),
                    Part::Data(data) => body.extend_from_slice(data),
                    Part::End => bodies.push(mem::take(&mut body)),
                }
            }
        }
        if web.ends_with_it() {
            bodies.push(body);
        }
        Ok((codes, bodies, web))
    }

    #[test]
    fn answers_end_in_several_ways() {
        let mut all = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        all.extend_from_slice(b"5\r\nhello\r\nb;x=1\r\n0123456789a\r\n0\r\nA: b\r\n\r\n");
        all.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc");
        all.extend_from_slice(b"HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        all.extend_from_slice(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nup to the end");
        for size in [1, 2, 7, 1000] {
            let (codes, bodies, web) = read(&all, size).unwrap();
            assert_eq!(codes, [100, 200, 200, 204, 400, 200]);
            assert_eq!(bodies, [&b"hello0123456789a"[..], b"abc", b"", b"", b"up to the end"]);
            assert!(web.is_last && web.answers == 4);
        }
        assert!(!read(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nabc", 9).unwrap().2.is_last);
    }

    #[test]
    fn wrong_answers_are_noticed() {
        for wrong in [
            &b"SSH-2.0\r\n\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nxyz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        ] {
            assert!(read(wrong, 100).is_err());
        }
        assert!(read(&[b'x'; LONGEST + 1], LONGEST + 1).is_err());
    }

    #[test]
    fn uploads_can_have_parts() {
        let mut out = head("POST", "/x", "a.test", &[("A".into(), "b".into())]);
        chunk(&mut out, &[b'z'; 18]);
        chunk(&mut out, b"");
        assert_eq!(out, b"POST /x HTTP/1.1\r\nHost: a.test\r\nA: b\r\n\r\n12\r\nzzzzzzzzzzzzzzzzzz\r\n0\r\n\r\n");
    }

    #[test]
    fn nonsense_is_no_problem() {
        let several = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb;x=1\r\n0123456789a\r\n0\r\nA: b\r\n\r\n";
        let other = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nConnection: close\r\n\r\nabcHTTP/1.1 204\r\n\r\n";
        crate::nonsense::feed(20_000, &[several, other], |data| {
            for size in [1, 9, 1000] {
                let _ = read(data, size);
            }
        });
    }
}
