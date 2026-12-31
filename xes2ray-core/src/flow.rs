//! What an app and a server have to say to each other.

use std::collections::VecDeque;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;

use crate::config::{Finds, Mode, Server};
use crate::conn::{Conn, MOVES, PATIENT};
use crate::core::{CONN, Core, FLOW, Timer};
use crate::crypt::Crypt;
use crate::keep::{Post, Sent, Words};
use crate::log::{self, Level};
use crate::names::{Origin, Reach, Waiter};
use crate::rescue::stumble;
use crate::route::{Target, Way};
use crate::side::Side;
use crate::slab::Token;
use crate::sniff::{self, Found, Reader};
use crate::sys::{self, Epoll, part};
use crate::upload::AFTER_UPLOAD;
use crate::vision::Vision;
use crate::{dns, grpc, handshake, mux, note, vision};

/// Milliseconds that an app has to say something from which we learn a name.
const PATIENCE: u64 = 200;
/// Where the server speaks first, so that nobody has to wait for the name: FTP, SSH, Telnet, mail, news,
/// MySQL, VNC.
pub const QUIET_PORTS: [u16; 11] = [21, 22, 23, 25, 110, 119, 143, 587, 2222, 3306, 5900];
/// How long an app may go on after the server has ended.
const AFTER_DOWNLOAD: u64 = 2_000;
/// The most that an app may have said right before it has reset its connection.
const LAST_WORDS: usize = 16 << 10;

/// Commands of VLESS.
pub const TCP: u8 = 1;
pub const UDP: u8 = 2;
pub const SHARED: u8 = 3;

/// Whose data this is.
pub enum Near {
    /// A connection of an app.
    App(Side),
    /// Datagrams of an app.
    Session(Token),
    /// Our own questions to a DNS server.
    Names(usize),
    /// One of them with its number, for a server over HTTPS.
    Question(usize, u16),
    /// Flows that share this one, and whether that is only for datagrams.
    Bus(Token, bool),
    /// Nobody. It only finds out whether a server works.
    Probe,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Stage {
    /// The app talks SOCKS.
    Greeting,
    Login,
    Request,
    /// It talks HTTP.
    Command,
    /// It may say a name first.
    Look,
    /// Someone looks for the address it wants to go to.
    Naming,
    /// It asks for names, and gets the answers from us.
    Questions,
    /// As long as it is open, there is this socket for datagrams.
    Relay(Token),
    Open,
    /// The server has ended, and the app has got everything.
    Closing,
}

/// Where we are in the header in front of the answer: a version, a length, and so many bytes.
#[derive(Clone, Copy)]
pub enum Answer {
    Version,
    Length,
    Left(usize),
}

pub struct Flow {
    pub token: Token,
    pub near: Near,
    pub stage: Stage,
    pub door: usize,
    /// Which of the accounts of the door it has.
    user: usize,
    pub client: SocketAddr,
    pub target: Target,
    /// How many kinds of addresses were looked for, for the rules and for the server.
    looked: usize,
    sought: usize,
    /// What the rules say about it, as soon as that is clear.
    way: Option<Way>,
    pub server: Option<Rc<Server>>,
    /// The connection to another server that this flow carries.
    pub owner: Token,
    /// It never shares a connection, or it does so right now: which bus it takes, and which seat it has.
    pub alone: bool,
    pub rides: bool,
    pub bus: Token,
    pub seat: u16,
    /// What VLESS is asked for, and its header until that is sent.
    pub command: u8,
    pub head: Vec<u8>,
    /// What waits to be sent, unless it is still in the socket of an app.
    pub queue: Vec<u8>,
    pub queued: bool,
    /// Everything that was sent, as long as it may be sent once more.
    pub sent: Option<Sent>,
    pub started: bool,
    /// How often it has changed the connection because that was lost.
    pub moves: u8,
    /// The connection from which the answer comes, and the one that takes the upload.
    pub conn: Token,
    pub lane: Token,
    /// The stream with the answer, or with both directions, and the one with an upload that is not in parts.
    pub stream: u32,
    pub upload: u32,
    /// There is something to send, and the app takes something.
    pub readable: bool,
    pub writable: bool,
    /// The app has ended its direction, or the connection.
    pub hangup: bool,
    /// The app has reset its connection.
    pub leaves: bool,
    /// Epoll tells us when the app takes more.
    watched: bool,
    pub waiting: bool,
    pub uploaded: bool,
    pub downloaded: bool,
    pub answer: Answer,
    pub messages: Option<Box<grpc::Messages>>,
    /// The encryption of VLESS itself.
    pub crypt: Option<Box<Crypt>>,
    /// What the app does not take yet, how much of the first part it has, and how much it is in total.
    pub pending: VecDeque<Vec<u8>>,
    offset: usize,
    pub held: usize,
    /// The start of a datagram or of an answer.
    pub kept: Vec<u8>,
    /// What the app has taken, but the server does not know yet. It is less than nothing if the app gets
    /// something for which the server was told so before.
    pub taken: i64,
    /// How much the server takes on the stream with the upload.
    pub window: i64,
    /// Current HTTP/2 stream receive window for BDP auto-tuning (0 = connection default).
    pub h2_window: u32,
    pub session: [u8; 16],
    /// The number of the next part of the upload, if that goes in requests of their own, and those before it.
    pub number: u32,
    pub posts: VecDeque<Post>,
    pub post_rtt: u64,
    pub next: u64,
    pub since: u64,
    pub last: u64,
    pub push_heard: u64,
    pub push_notified: u64,
    pub push_silent: u64,
    pub server_ended: bool,
    pub up: u64,
    pub down: u64,
    pub timer: Timer,
}

impl Flow {
    /// Lets epoll tell again what is there.
    pub fn watch_again(&self, epoll: &Epoll) -> Result<()> {
        if let Near::App(side) = &self.near {
            side.watch(epoll, if self.watched { sys::IN | sys::OUT } else { sys::IN }, self.token.pack(FLOW))?;
        }
        Ok(())
    }

    pub fn new(token: Token, near: Near, door: usize, client: SocketAddr, target: Target, now: u64) -> Self {
        Self {
            token,
            near,
            stage: Stage::Open,
            door,
            client,
            target,
            user: 0,
            looked: 0,
            sought: 0,
            way: None,
            server: None,
            owner: Token::default(),
            alone: false,
            rides: false,
            bus: Token::default(),
            seat: 0,
            command: TCP,
            head: Vec::new(),
            queue: Vec::new(),
            queued: false,
            sent: None,
            started: false,
            moves: 0,
            conn: Token::default(),
            lane: Token::default(),
            stream: 0,
            upload: 0,
            readable: false,
            writable: true,
            hangup: false,
            leaves: false,
            watched: false,
            waiting: false,
            uploaded: false,
            downloaded: false,
            answer: Answer::Version,
            messages: None,
            crypt: None,
            pending: VecDeque::new(),
            offset: 0,
            held: 0,
            kept: Vec::new(),
            taken: 0,
            window: 0,
            h2_window: 0,
            session: [0; 16],
            number: 0,
            posts: VecDeque::new(),
            post_rtt: 0,
            next: 0,
            since: now,
            last: now,
            push_heard: 0,
            push_notified: 0,
            push_silent: 0,
            server_ended: false,
            up: 0,
            down: 0,
            timer: Timer::default(),
        }
    }

    /// One that only finds out whether a server works. It never shares anything with others.
    pub fn probe(token: Token, server: Rc<Server>, target: Target, question: &[u8], now: u64) -> Self {
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let mut flow = Self::new(token, Near::Probe, 0, nobody, target, now);
        (flow.server, flow.alone, flow.queue) = (Some(server), true, question.to_vec());
        flow
    }

    pub fn is_probe(&self) -> bool {
        matches!(self.near, Near::Probe)
    }

    /// Whether it has no answer yet from this server, which it did not choose itself.
    pub fn waits_at(&self, server: &Rc<Server>) -> bool {
        let is_there = self.server.as_ref().is_some_and(|own| Rc::ptr_eq(own, server));
        let is_free = !self.is_probe() && !matches!(self.way, Some(Way::Server(_)));
        is_there && is_free && self.stage == Stage::Open && self.down == 0
    }

    /// As long as it has not begun, it can go to a server that has taken the place of another one.
    pub fn turn_to(&mut self, old: &Rc<Server>, new: &Rc<Server>) {
        let is_there = self.server.as_ref().is_some_and(|own| Rc::ptr_eq(own, old));
        if is_there && self.way == Some(Way::Proxy) && self.stage == Stage::Naming {
            (self.server, self.sought) = (Some(new.clone()), 0);
        }
    }

    /// Words that a server has heard for nothing come before those that still wait.
    pub fn put_back(&mut self, mut words: Vec<u8>) {
        if !words.is_empty() {
            words.append(&mut self.queue);
            self.queue = words;
        }
    }

    /// Where the app is, if there is one.
    pub fn side(&self) -> Result<&Side> {
        match &self.near {
            Near::App(side) => Ok(side),
            _ => bail!("it has no app"),
        }
    }

    /// The server has got a part of the upload.
    pub fn confirm(&mut self, conn: Token, stream: u32, now: u64) {
        let sent_at = if let Some(post) = self.post_at(conn, stream) {
            let sent_at = post.sent_at;
            (post.place, post.words) = (None, None);
            sent_at
        } else {
            0
        };
        if sent_at > 0 {
            let rtt = now.saturating_sub(sent_at).clamp(1, 5_000);
            self.post_rtt = if self.post_rtt == 0 { rtt } else { (self.post_rtt * 3 + rtt) / 4 };
        }
        while self.posts.front().is_some_and(Post::is_done) {
            self.posts.pop_front();
        }
        if self.sent.is_none() {
            // It cannot start again, but its next part may have to look for a connection.
            self.moves = 0;
        }
    }

    fn post_at(&mut self, conn: Token, stream: u32) -> Option<&mut Post> {
        self.posts.iter_mut().find(|post| post.place == Some((conn, stream)))
    }

    /// The next part of the upload is on its way, or an earlier one once more.
    pub fn posted(&mut self, conn: Token, stream: u32, now: u64) {
        let (number, place) = (self.number, Some((conn, stream)));
        match self.posts.iter_mut().find(|post| post.number == number) {
            Some(post) => {
                post.place = place;
                post.sent_at = now;
            }
            None => self.posts.push_back(Post { number, place, words: None, tries: 0, sent_at: now }),
        }
        self.number += 1;
    }

    /// Keeps what the part has said that is on its way since just now.
    pub fn remember(&mut self, words: Words) {
        let last = self.number.wrapping_sub(1);
        if let Some(post) = self.posts.iter_mut().rev().find(|post| post.number == last) {
            post.words = Some(words);
        }
    }

    /// The server has not got a part of the upload. Returns whether that can be said again, which happens `most` times.
    pub fn lose(&mut self, conn: Token, stream: u32, most: u8) -> bool {
        let Some(post) = self.post_at(conn, stream) else { return false };
        (post.place, post.tries) = (None, post.tries + 1);
        post.words.is_some() && post.tries <= most
    }

    /// The first part of the upload that has to be said again, and how long it is.
    pub fn lost(&self) -> Option<(u32, usize)> {
        self.posts.iter().find_map(|post| Some((post.number, post.lost()?)))
    }

    /// What a part of the upload has said.
    pub fn recall(&mut self, number: u32) -> Bytes {
        self.posts.iter_mut().find(|post| post.number == number).map(Post::recall).unwrap_or_default()
    }

    /// Whether it may begin once more on another connection, as nobody can have noticed anything of it. If the server
    /// says that it `is_unheard`, that is sure.
    pub fn may_move(&self, conn: &Conn, is_unheard: bool) -> bool {
        // The server may have closed the connection because of what was sent.
        // If it has two connections, both may be of no use.
        let has_two = self.server.as_ref().is_some_and(|server| server.down.is_some() || server.old_web.get());
        let most = if has_two { 2 } else { 1 };
        let is_fine = |sent: &Sent| sent.is_harmless && self.moves < most && !conn.ended;
        let is_good = |sent: &Sent| {
            is_unheard && self.moves < PATIENT || self.moves < MOVES && sent.words.is_empty() || is_fine(sent)
        };
        // An app tells once more that this was all.
        let is_over = self.downloaded || self.uploaded && !self.is_question() && !is_unheard;
        !(conn.is_final || is_over) && self.sent.as_ref().is_some_and(is_good)
    }

    /// The server has looked at what it has got.
    pub fn is_heard(&mut self) {
        self.sent = self.sent.take().filter(|sent| sent.is_harmless);
    }

    /// Whether all its words go into one long request, and the server can say that it has not looked at that.
    pub fn is_long(&self) -> bool {
        let Some(server) = self.server.as_ref().filter(|server| !self.rides && !server.old_web.get()) else {
            return false;
        };
        server.transport.http().is_some_and(|http| http.mode != Mode::Packets)
    }

    /// Whether it is a single question for a DNS server.
    pub fn is_question(&self) -> bool {
        matches!(self.near, Near::Question(..))
    }

    /// Whether nothing follows after `count` bytes were fetched.
    pub fn is_all(&self, count: Option<usize>) -> bool {
        count == Some(0) || self.is_question() && self.queue.is_empty()
    }

    /// Whether it goes before what apps say in their connections: a question, or something in datagrams.
    pub fn is_urgent(&self) -> bool {
        !matches!(self.near, Near::App(_) | Near::Bus(_, false))
    }

    /// Whether it can begin again after what it shared with others has ended. Then it is ready for that. If the server
    /// has ended it, that may have been because of what was said.
    pub fn begins_again(&mut self, is_refused: bool) -> bool {
        let moves = self.moves;
        let most = |sent: &Sent| if sent.words.is_empty() { MOVES } else { u8::from(sent.is_harmless && !is_refused) };
        if self.downloaded || self.uploaded || self.sent.as_ref().is_none_or(|sent| moves >= most(sent)) {
            return false;
        }
        let words = self.sent.as_mut().map(Sent::take).unwrap_or_default();
        self.put_back(words);
        (self.started, self.waiting, self.readable) = (false, false, true);
        self.moves += 1;
        true
    }

    /// Its datagrams go to several places. The first of them is different.
    pub fn is_shared(&self) -> bool {
        self.command == SHARED
    }

    /// How much waits to be sent.
    pub fn available(&self) -> usize {
        self.queue.len() + if let Near::App(side) = &self.near { side.available() } else { 0 }
    }

    /// Whether an app that has reset its connection has said something before that. The server gets it if it is
    /// short, and then the flow finds out what has happened.
    pub fn has_last_words(&self) -> bool {
        self.started && matches!(self.near, Near::App(_)) && (1..=LAST_WORDS).contains(&self.available())
    }

    /// Reads what is to be sent into `parts`. `Some(0)` is the end.
    ///
    /// # Safety
    /// The parts must be writable.
    pub unsafe fn fetch(&mut self, parts: &[libc::iovec]) -> Result<Option<usize>> {
        if let Near::App(side) = &self.near
            && self.queue.is_empty()
        {
            let count = unsafe { side.read(parts) }?;
            // If it was less than possible, there is no more. Epoll tells if something comes, but not twice
            // that the app has closed the connection.
            if count.is_none_or(|count| count < sys::size(parts) && !self.hangup) {
                self.readable = false;
            }
            return Ok(count);
        }
        let mut done = 0;
        for part in parts {
            let count = part.iov_len.min(self.queue.len() - done);
            unsafe { std::ptr::copy_nonoverlapping(self.queue[done..].as_ptr(), part.iov_base.cast(), count) };
            done += count;
        }
        if done == self.queue.len() {
            self.queue = Vec::new();
            self.readable = matches!(self.near, Near::App(_));
        } else {
            self.queue.drain(..done);
        }
        Ok(Some(done).filter(|done| *done > 0))
    }

    /// Everything that was kept.
    pub fn take_pending(&mut self) -> VecDeque<Vec<u8>> {
        self.held = 0;
        mem::take(&mut self.pending)
    }

    /// Keeps something that has to wait.
    pub fn keep(&mut self, data: &[u8]) {
        self.held += data.len();
        self.pending.push_back(data.to_vec());
    }

    /// Writes to the app, and keeps what it does not take.
    pub fn give(&mut self, epoll: &Epoll, parts: &[libc::iovec]) -> Result<()> {
        while self.writable && !self.pending.is_empty() {
            let mut kept: Vec<_> = self.pending.iter().take(64).map(|data| part(data)).collect();
            kept[0] = part(&self.pending[0][self.offset..]);
            let all = sys::size(&kept);
            let mut count = unsafe { self.side()?.send(&kept) }?.unwrap_or(0);
            self.taken += count as i64;
            self.held -= count;
            self.writable = count == all;
            while let Some(first) = self.pending.front() {
                let left = first.len() - self.offset;
                if count < left {
                    self.offset += count;
                    break;
                }
                count -= left;
                self.offset = 0;
                self.pending.pop_front();
            }
        }
        if self.pending.is_empty() {
            self.pending = VecDeque::new();
        }
        let (mut done, all) = (0, sys::size(parts));
        while self.writable && done < all {
            // More than 1024 parts are not taken at once.
            let (at, offset) = position(parts, done);
            let mut first = parts[at];
            first.iov_base = unsafe { first.iov_base.cast::<u8>().add(offset).cast() };
            first.iov_len -= offset;
            let parts = if offset == 0 { &parts[at..] } else { std::slice::from_ref(&first) };
            let count = unsafe { self.side()?.send(parts) }?;
            self.writable = count.is_some();
            done += count.unwrap_or(0);
            self.taken += count.unwrap_or(0) as i64;
        }
        if done < all {
            let (at, offset) = position(parts, done);
            let mut kept = Vec::with_capacity(all - done);
            for (number, part) in parts[at..].iter().enumerate() {
                let data = unsafe { sys::slice(part) };
                kept.extend_from_slice(if number == 0 { &data[offset..] } else { data });
            }
            self.held += kept.len();
            self.pending.push_back(kept);
        }
        if !self.writable && !self.watched {
            self.watched = true;
            self.side()?.watch(epoll, sys::IN | sys::OUT, self.token.pack(FLOW))?;
        }
        Ok(())
    }
}

/// The part in which byte `done` is, and where.
fn position(parts: &[libc::iovec], mut done: usize) -> (usize, usize) {
    for (at, part) in parts.iter().enumerate() {
        if done < part.iov_len {
            return (at, done);
        }
        done -= part.iov_len;
    }
    (parts.len(), 0)
}

/// Writes an address with its port in front, as VLESS wants it.
pub fn write_address(out: &mut Vec<u8>, target: &Target) {
    out.extend_from_slice(&target.port.to_be_bytes());
    match (target.name(), target.ip) {
        (Some(name), _) => {
            out.extend_from_slice(&[2, name.len() as u8]);
            out.extend_from_slice(name.as_bytes());
        }
        (None, Some(IpAddr::V6(ip))) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        (None, ip) => {
            out.push(1);
            let ip = if let Some(IpAddr::V4(ip)) = ip { ip.octets() } else { [0; 4] };
            out.extend_from_slice(&ip);
        }
    }
}

/// What VLESS sends first.
fn header(server: &Server, command: u8, target: &Target) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(0);
    out.extend_from_slice(&server.id);
    let more = if server.vision.is_some() { vision::NAME } else { &[] };
    out.push(more.len() as u8);
    out.extend_from_slice(more);
    out.push(command);
    // Datagrams for several places have their addresses with them.
    if command != SHARED {
        write_address(&mut out, target);
    }
    out
}

fn reply(flow: &Flow, data: &[u8]) -> Result<()> {
    let count = unsafe { flow.side()?.send(&[part(data)]) }?;
    ensure!(count == Some(data.len()), "the app does not take an answer");
    Ok(())
}

/// The name and the password of someone who logs in, if they are complete.
fn read_login(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut reader = Reader(data.get(1..)?);
    Some((reader.sized(1)?, reader.sized(1)?))
}

/// The start of a message of SOCKS with this address.
pub fn socks_address(head: [u8; 3], address: SocketAddr) -> Vec<u8> {
    let mut out = head.to_vec();
    match address.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
    out
}

/// Reads an address of SOCKS. Returns it, and how long it is. None if it is not complete.
pub fn read_socks_address(data: &[u8]) -> Result<Option<(Target, usize)>> {
    let (Some(kind), Some(first)) = (data.first(), data.get(1)) else { return Ok(None) };
    let (start, size) = match kind {
        1 => (1, 4),
        3 => (2, usize::from(*first)),
        4 => (1, 16),
        _ => bail!("an unknown kind of address"),
    };
    let Some(&[ref address @ .., high, low]) = data.get(start..start + size + 2) else { return Ok(None) };
    let (mut ip, mut name) = (None, None);
    match kind {
        1 => ip = <[u8; 4]>::try_from(address).ok().map(IpAddr::from),
        4 => ip = <[u8; 16]>::try_from(address).ok().map(IpAddr::from),
        _ => {
            let text = std::str::from_utf8(address).context("a name that is no text")?;
            ensure!(!text.is_empty() && !text.contains(char::is_control), "the app says no name");
            match text.parse() {
                Ok(found) => ip = Some(found),
                Err(_) => name = Some(text.to_lowercase().into_boxed_str()),
            }
        }
    }
    let port = u16::from_be_bytes([high, low]);
    Ok(Some((Target { ip, name, port, by_address: false }, start + size + 2)))
}

impl Core {
    /// Goes on with a flow for which something has changed.
    pub fn flow_ready(&mut self, token: Token) {
        let Some(flow) = self.flows.get(token) else { return };
        if flow.stage != Stage::Open {
            let Some(mut flow) = self.flows.take(token) else { return };
            stumble();
            match self.prepare(&mut flow) {
                Ok(true) => self.place(flow),
                Ok(false) => return self.flows.put(token, flow),
                Err(error) => return self.end(None, *flow, &error),
            }
        }
        let Some(flow) = self.flows.get(token).filter(|flow| flow.stage == Stage::Open) else { return };
        if flow.rides {
            return self.ride(token);
        }
        self.load(token);
        let Some(flow) = self.flows.get(token) else { return };
        flow.queued = false;
        if flow.writable && !flow.pending.is_empty() {
            let conn = flow.conn;
            if self.conns.get(conn).is_some() {
                self.on(conn, |core, conn| {
                    core.serve(conn, token, Self::drain);
                    Ok(())
                });
            } else if let Some(mut flow) = self.flows.take(token) {
                // The server has gone after it had said everything.
                let result = self
                    .give(&mut flow, &[])
                    .and_then(|()| if flow.pending.is_empty() { self.complete(&mut flow) } else { Ok(()) });
                match result {
                    Ok(()) => self.flows.put(token, flow),
                    Err(error) => self.end(None, *flow, &error),
                }
            }
        }
        let other = self.flows.get(token).filter(|flow| flow.stream == 0 && flow.conn != flow.lane);
        if let Some(conn) = other.map(|flow| flow.conn) {
            // The answer comes from another connection, where nobody has asked for it yet.
            self.on(conn, |core, conn| {
                core.serve(conn, token, Self::upload);
                Ok(())
            });
        }
        let is_waiting = |flow: &&mut Flow| {
            let has_more = !flow.uploaded && (flow.readable || !flow.head.is_empty());
            flow.stage == Stage::Open && (has_more || flow.lost().is_some())
        };
        let Some(flow) = self.flows.get(token).filter(is_waiting) else { return };
        let lane = flow.lane;
        if self.conns.get(lane).is_some() {
            return self.on(lane, |core, conn| {
                core.serve(conn, token, Self::upload);
                Ok(())
            });
        }
        // There is no connection yet, or not any more.
        if !flow.started && self.now < flow.next {
            return;
        }
        let (conn, is_begun) = (flow.conn, flow.started);
        if is_begun && self.conns.get(conn).is_none() {
            return self.abandon(token);
        }
        let Some(mut flow) = self.flows.take(token) else { return };
        match self.find_lane(&mut flow) {
            Ok(()) => {
                self.flows.put(token, flow);
                self.again.push((FLOW, token));
            }
            Err(error) => self.end(None, *flow, &error),
        }
    }

    /// What comes before the first byte for the server, and after the last one. Returns whether it is known
    /// now where the flow goes.
    fn prepare(&mut self, flow: &mut Flow) -> Result<bool> {
        if matches!(flow.stage, Stage::Greeting | Stage::Login | Stage::Request | Stage::Command) {
            if flow.stage == Stage::Command { self.obey(flow) } else { self.greet(flow) }?;
        }
        match flow.stage {
            Stage::Look if !self.doors[flow.door].sniffs => Ok(true),
            Stage::Look => self.look(flow),
            Stage::Questions => self.take_questions(flow).map(|()| false),
            Stage::Relay(_) | Stage::Closing => {
                // Nobody wants to hear that any more.
                while flow.readable {
                    match flow.side()?.receive(&mut self.inbox)? {
                        Some(0) => bail!("both sides have ended it"),
                        Some(_) => {}
                        None => flow.readable = false,
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    /// Finds out the name that a connection is for.
    fn look(&mut self, flow: &mut Flow) -> Result<bool> {
        if self.is_quiet_port(flow.target.port) {
            return Ok(true);
        }
        let late = self.now >= flow.since + PATIENCE;
        if flow.readable {
            let room = &mut self.inbox[..16 << 10];
            match flow.side()?.peek(room)? {
                None => flow.readable = false,
                Some(0) => bail!("the app has said nothing"),
                Some(count) => match sniff::stream(&room[..count]) {
                    // The next part tells itself when it has come.
                    Found::More if !late && !flow.hangup && count < room.len() => {}
                    Found::Name(name) => {
                        flow.target.by_address = self.doors[flow.door].by_address || sniff::is_front(&name);
                        flow.target.name = Some(name);
                        return Ok(true);
                    }
                    _ => return Ok(true),
                },
            }
        }
        if !late {
            flow.timer.wake = flow.since + PATIENCE;
            self.arm(&mut flow.timer, FLOW, flow.token);
        }
        Ok(late)
    }

    /// The SOCKS server.
    fn greet(&mut self, flow: &mut Flow) -> Result<()> {
        while flow.readable && matches!(flow.stage, Stage::Greeting | Stage::Login | Stage::Request) {
            let mut room = [0; 600];
            // What follows the request belongs to the connection, and stays where it is.
            let Some(count) = flow.side()?.peek(&mut room)? else {
                flow.readable = false;
                return Ok(());
            };
            ensure!(count > 0, "the app has closed the connection");
            let data = &room[..count];
            ensure!(data[0] == if flow.stage == Stage::Login { 1 } else { 5 }, "this is not SOCKS5");
            let done = match flow.stage {
                Stage::Greeting => data.get(1).map(|count| 2 + usize::from(*count)).filter(|size| data.len() >= *size),
                Stage::Login => read_login(data).map(|(name, word)| 3 + name.len() + word.len()),
                _ => read_socks_address(&data[3.min(count)..])?.map(|(target, size)| {
                    flow.target = target;
                    3 + size
                }),
            };
            // The rest will come.
            let Some(done) = done else {
                flow.readable = false;
                ensure!(!flow.hangup, "the app has closed the connection");
                return Ok(());
            };
            flow.side()?.skip(done)?;
            let accounts = &self.doors[flow.door].accounts;
            match (flow.stage, data[1]) {
                (Stage::Greeting, _) => {
                    let (method, next) = if accounts.is_empty() { (0, Stage::Request) } else { (2, Stage::Login) };
                    let is_offered = data[2..done].contains(&method);
                    reply(flow, &[5, if is_offered { method } else { 255 }])?;
                    ensure!(is_offered, "the app does not log in in the way it should");
                    flow.stage = next;
                }
                (Stage::Login, _) => {
                    let user = read_login(data).and_then(|(name, word)| {
                        accounts.iter().position(|(user, password)| {
                            crate::tls::same(user.as_bytes(), name) && crate::tls::same(password.as_bytes(), word)
                        })
                    });
                    reply(flow, &[1, u8::from(user.is_none())])?;
                    flow.user =
                        user.with_context(|| format!("someone without the right password is at {}", flow.client))?;
                    flow.stage = Stage::Request;
                }
                (_, 1) => {
                    reply(flow, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
                    flow.stage = Stage::Look;
                    flow.since = self.now;
                }
                (_, 3) => {
                    let (relay, address) = self.open_relay(flow)?;
                    flow.stage = Stage::Relay(relay);
                    reply(flow, &socks_address([5, 0, 0], address))?;
                }
                (_, command) => {
                    reply(flow, &[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
                    bail!("the app wants something unusual: {command}");
                }
            }
        }
        Ok(())
    }

    /// The HTTP server. It only knows the command that opens a connection to somewhere else.
    fn obey(&mut self, flow: &mut Flow) -> Result<()> {
        if !flow.readable {
            return Ok(());
        }
        let mut room = [0; 2048];
        let Some(count) = flow.side()?.peek(&mut room)? else {
            flow.readable = false;
            return Ok(());
        };
        ensure!(count > 0, "the app has closed the connection");
        let Some(end) = room[..count].windows(4).position(|end| end == b"\r\n\r\n") else {
            ensure!(!flow.hangup && count < room.len(), "this is not HTTP");
            flow.readable = false;
            return Ok(());
        };
        let text = std::str::from_utf8(&room[..end]).context("this is not HTTP")?;
        let mut lines = text.split("\r\n");
        let mut words = lines.next().unwrap_or_default().split(' ');
        ensure!(words.next() == Some("CONNECT"), "the app wants something unusual");
        let place = words.next().unwrap_or_default();
        let (host, port) = place.rsplit_once(':').context("the app does not say where to go")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        ensure!(!host.is_empty() && host.len() < 256, "the app says no name");
        let ip = host.parse().ok();
        let name = ip.is_none().then(|| host.to_lowercase().into_boxed_str());
        let port = port.parse().context("the app says no port")?;
        flow.target = Target { ip, name, port, by_address: false };
        let accounts = &self.doors[flow.door].accounts;
        if !accounts.is_empty() {
            let login = lines.filter_map(|line| line.split_once(':')).find_map(|(name, value)| {
                name.eq_ignore_ascii_case("proxy-authorization").then(|| value.trim().strip_prefix("Basic "))?
            });
            let is_same = |(user, word): &(String, String)| {
                Some(&*crate::conn::base64(format!("{user}:{word}").as_bytes(), false)) == login
            };
            flow.user = accounts.iter().position(is_same).context("someone without the right password")?;
        }
        flow.side()?.skip(end + 4)?;
        reply(flow, b"HTTP/1.1 200 Connection established\r\n\r\n")?;
        (flow.stage, flow.since) = (Stage::Look, self.now);
        Ok(())
    }

    /// Reads questions about names that come over TCP.
    fn take_questions(&mut self, flow: &mut Flow) -> Result<()> {
        while flow.readable {
            match flow.side()?.receive(&mut self.inbox[..4096])? {
                None => flow.readable = false,
                Some(0) => {
                    // It may still wait for an answer.
                    flow.readable = false;
                    if flow.timer.deadline == 0 {
                        flow.timer.deadline = self.now + AFTER_UPLOAD;
                        self.arm(&mut flow.timer, FLOW, flow.token);
                    }
                }
                Some(count) => flow.kept.extend_from_slice(&self.inbox[..count]),
            }
        }
        flow.last = self.now;
        if flow.writable && !flow.pending.is_empty() {
            self.give(flow, &[])?;
        }
        while let Some((size, rest)) = flow.kept.split_first_chunk() {
            let size = usize::from(u16::from_be_bytes(*size));
            if rest.len() < size {
                break;
            }
            let message: Vec<u8> = flow.kept.drain(..2 + size).skip(2).collect();
            let server = flow.target.ip.map(|ip| SocketAddr::new(ip, flow.target.port));
            // The answer may be there at once, and needs this flow.
            self.questions.push((Origin::Stream(flow.token), server, message));
        }
        Ok(())
    }

    /// Looks for the address of a flow that has only a name. Returns whether it has to wait for that.
    fn find_address(&mut self, flow: &mut Flow) -> bool {
        while flow.target.ip.is_none()
            && let Some(kind) = [dns::A, dns::AAAA].get(flow.looked)
            && let Some(name) = &flow.target.name
        {
            flow.looked += 1;
            match self.look_up(&Rc::from(&**name), *kind, Reach::All, Waiter::Flow(flow.token)) {
                Some((_, addresses, _)) => flow.target.ip = addresses.first().copied(),
                None => {
                    flow.stage = Stage::Naming;
                    return true;
                }
            }
        }
        false
    }

    /// The same for a server that wants addresses instead of names.
    fn find_target(&mut self, flow: &mut Flow, finds: &Finds) -> Result<bool> {
        let Some(name) = flow.target.name.as_deref().map(Rc::<str>::from) else { return Ok(false) };
        loop {
            // Perhaps the rules know one already. Later it is what the last search has found.
            let wanted = finds.kinds[flow.sought.saturating_sub(1)];
            flow.target.by_address = flow.target.ip.is_some_and(|ip| ip.is_ipv6() == (wanted == dns::AAAA));
            let Some(kind) = finds.kinds.get(flow.sought).filter(|_| !flow.target.by_address) else { break };
            flow.sought += 1;
            match self.look_up(&name, *kind, Reach::All, Waiter::Flow(flow.token)) {
                Some((_, addresses, _)) => flow.target.ip = addresses.first().copied(),
                None => {
                    flow.stage = Stage::Naming;
                    return Ok(true);
                }
            }
        }
        ensure!(flow.target.by_address || !finds.must, "its name has no address");
        Ok(false)
    }

    /// Sends a flow on its way.
    fn place(&mut self, mut flow: Box<Flow>) {
        let token = flow.token;
        if flow.way.is_none() {
            if self.rules.want_address(&flow.target) && self.find_address(&mut flow) {
                return self.flows.put(token, flow);
            }
            let door = &self.doors[flow.door];
            let user = door.accounts.get(flow.user).map_or("", |(name, _)| name);
            let mut way = self.rules.way(&door.tag, user, false, &flow.target);
            if way == Way::Either && self.direct_mem.should_detour(&flow.target, self.now) {
                way = Way::Proxy;
            }
            if matches!(way, Way::Direct | Way::Either) && self.find_address(&mut flow) {
                return self.flows.put(token, flow);
            }
            if way == Way::Either && flow.target.ip.is_none() {
                way = Way::Proxy;
            }
            let server = match way {
                Way::Proxy => self.chosen.clone(),
                Way::Server(at) => self.servers.iter().find(|server| server.tag == self.rules.chosen[at]).cloned(),
                _ => None,
            };
            (flow.way, flow.server) = (Some(way), flow.server.or(server));
        }
        let way = flow.way.unwrap_or(Way::Block);
        if let Some(finds) = flow.server.clone().as_ref().and_then(|server| server.finds.as_ref()) {
            match self.find_target(&mut flow, finds) {
                Ok(true) => return self.flows.put(token, flow),
                Ok(false) => {}
                Err(error) => return self.end(None, *flow, &error),
            }
        }
        self.tell("tcp", flow.client, &flow.target, flow.door, way);
        let result = match (way, flow.target.ip) {
            (Way::Proxy | Way::Server(_), _) => self.send_to_server(&mut flow, TCP),
            (Way::Names, _) => {
                flow.stage = Stage::Questions;
                self.take_questions(&mut flow)
            }
            (Way::Direct | Way::Either, Some(ip)) => return self.open_pipe(flow, ip, way == Way::Either),
            (Way::Direct | Way::Either, None) => Err(anyhow!("its name has no address")),
            (Way::Block | Way::Silence | Way::Metrics, _) => Err(anyhow!("a rule forbids it")),
        };
        match result {
            Ok(()) => self.flows.put(token, flow),
            Err(error) => self.end(None, *flow, &error),
        }
    }

    /// Has a flow use the server in place of the way that it has tried. `side` is the one of the app.
    pub fn place_again(&mut self, mut flow: Box<Flow>, side: Side) {
        let token = self.flows.reserve();
        (flow.token, flow.near, flow.timer) = (token, Near::App(side), Timer::default());
        (flow.way, flow.server, flow.readable) = (Some(Way::Proxy), self.chosen.clone(), true);
        if let Err(error) = flow.watch_again(&self.epoll) {
            return self.end(None, *flow, &error);
        }
        self.place(flow);
        self.again.push((FLOW, token));
    }

    /// Someone has found the address where a flow wants to go, or there is none.
    pub fn flow_named(&mut self, token: Token, addresses: &[IpAddr]) {
        let Some(mut flow) = self.flows.take(token) else { return };
        flow.target.ip = addresses.first().copied();
        self.place(flow);
        // What the app has said since then waits.
        self.again.push((FLOW, token));
    }

    /// Has a flow go through its server. Without one of its own that is the one in use.
    pub fn send_to_server(&mut self, flow: &mut Flow, command: u8) -> Result<()> {
        let server = flow.server.take().or_else(|| self.chosen.clone()).context("there is no server")?;
        self.expect_answer(&server);
        flow.server = Some(server);
        (flow.stage, flow.command, flow.since) = (Stage::Open, command, self.now);
        if flow.server.as_ref().is_some_and(|server| mux::is_rider(flow, server)) {
            (flow.rides, flow.readable, flow.sent) = (true, true, Some(Sent::new(&self.begun)));
            return self.board(flow);
        }
        self.start_again(flow, Vec::new())?;
        self.find_lane(flow)
    }

    /// Has a flow begin once more, or for the first time. `sent` are the words that a server that is gone
    /// has heard already.
    pub fn start_again(&mut self, flow: &mut Flow, sent: Vec<u8>) -> Result<()> {
        let server = flow.server.clone().context("there is no server")?;
        flow.head = if flow.is_question() { Vec::new() } else { header(&server, flow.command, &flow.target) };
        flow.put_back(sent);
        flow.sent = Some(Sent::new(&self.begun));
        flow.session = handshake::random()?;
        // The same as in a random UUID.
        flow.session[6] = flow.session[6] & 15 | 64;
        flow.session[8] = flow.session[8] & 63 | 128;
        let is_grpc = server.transport.http().is_some_and(|http| http.mode == Mode::Grpc);
        flow.messages = is_grpc.then(Box::default);
        flow.answer = Answer::Version;
        if flow.is_question() {
            // There is nothing around it.
            (flow.answer, flow.uploaded) = (Answer::Left(0), false);
            flow.kept.clear();
        }
        flow.crypt = match &server.crypt {
            Some(config) => {
                let vision = server.vision.map(|vision| Box::new(Vision::new(server.id, vision.seed)));
                Some(Box::new(Crypt::new(config, vision, || self.dice())?))
            }
            None => None,
        };
        (flow.conn, flow.lane) = (Token::default(), Token::default());
        (flow.started, flow.waiting, flow.readable) = (false, false, true);
        (flow.stream, flow.upload, flow.window, flow.h2_window, flow.taken) = (0, 0, 0, 0, 0);
        (flow.number, flow.next) = (0, 0);
        flow.posts.clear();
        Ok(())
    }

    /// The server has understood nothing of what it got from a flow. It hears everything once more.
    pub fn say_again(&mut self, conn: &mut Conn, mut flow: Box<Flow>, words: Vec<u8>, why: &anyhow::Error) {
        let token = flow.token;
        note!(Debug, "{} begins once more: {why:#}", flow.target);
        conn.forget(&flow, true);
        self.withdraw(&flow, conn.token, true);
        let result = self.start_again(&mut flow, words).and_then(|()| {
            flow.moves += 1;
            (flow.uploaded, flow.timer.deadline) = (false, 0);
            self.find_lane(&mut flow)
        });
        match result {
            Ok(()) => {
                self.flows.put(token, flow);
                self.again.push((FLOW, token));
            }
            Err(error) => self.end(None, *flow, &error),
        }
    }

    /// Ends a flow in good order.
    pub fn finish(&mut self, token: Token, why: &'static str) {
        if let Some(flow) = self.flows.take(token) {
            self.end(None, *flow, &anyhow!(why));
        }
    }

    /// Nothing has come from the server for a while after the app has said everything.
    pub fn is_late(&mut self, token: Token) {
        let Some(flow) = self.flows.get(token) else { return };
        let (lane, is_closing) = (flow.lane, flow.stage == Stage::Closing);
        // The last words of the app may still be on their way.
        if !is_closing && self.conns.get(lane).is_some_and(|conn| !conn.out.is_empty() && conn.is_open()) {
            let Some(mut flow) = self.flows.take(token) else { return };
            self.all_sent(&mut flow);
            return self.flows.put(token, flow);
        }
        self.finish(token, if is_closing { "the app does not close it" } else { "nothing more comes" });
    }

    /// The app is gone, or its server.
    pub fn abandon(&mut self, token: Token) {
        if let Some(flow) = self.flows.get(token) {
            flow.downloaded = false;
            self.finish(token, "the app or the server is gone");
        }
    }

    /// A flow needs nothing more from all its connections but `own`, or it `moves` to another one.
    pub fn withdraw(&mut self, flow: &Flow, own: Token, moves: bool) {
        let mut seen = vec![own];
        let posts = flow.posts.iter().filter_map(|post| post.place);
        for token in [flow.conn, flow.lane].into_iter().chain(posts.map(|place| place.0)) {
            if !seen.contains(&token) {
                seen.push(token);
                if let Some(conn) = self.conns.get(token) {
                    conn.forget(flow, moves);
                    self.again.push((CONN, token));
                }
            }
        }
    }

    /// The last thing that happens to a flow. `conn` is a connection that is taken out.
    pub fn end(&mut self, conn: Option<&mut Conn>, flow: Flow, why: &anyhow::Error) {
        let time = (self.now - flow.since) as f32 / 1000.0;
        let server = flow.server.as_ref().map_or("", |server| &server.tag);
        let through = if server.is_empty() { "" } else { " through " };
        let level = if flow.is_question() || flow.is_probe() { Level::Debug } else { Level::Info };
        if log::shows(level) {
            let (target, up, down) = (&flow.target, flow.up, flow.down);
            log::write(
                Some(level),
                format_args!(
                    "{target}{through}{server} ends after {time:.1} s with {up} bytes up, {down} down: {why:#}"
                ),
            );
        }
        self.held -= flow.held;
        let mut own = Token::default();
        if let Some(conn) = conn {
            own = conn.token;
            conn.forget(&flow, false);
        }
        self.withdraw(&flow, own, false);
        self.get_off(&flow);
        match (&flow.near, flow.stage) {
            (Near::App(_), Stage::Relay(relay)) => self.close_relay(relay),
            (Near::App(side), stage) => {
                if !flow.downloaded && stage != Stage::Questions {
                    // The app has to know that this was not the end of the data.
                    side.cut();
                }
            }
            // It finds out when it wants to send something.
            (Near::Session(_), _) => {}
            (Near::Bus(bus, _), _) => self.break_down(*bus, Some(&flow), why),
            (Near::Names(server), _) => self.cut_off.push((*server, None)),
            (Near::Question(server, id), _) => {
                if !flow.downloaded {
                    self.cut_off.push((*server, Some(*id)));
                }
            }
            (Near::Probe, _) => self.probed(flow.token, flow.down > 0),
        }
        if let Some(server) = &flow.server
            // If the app has gone away, that says nothing about the server.
            && !(flow.leaves || flow.hangup)
            && flow.waits_at(server)
        {
            self.doubt(server, flow.since, false);
        }
        self.flows.release(flow.token);
        self.push_ended(&flow);
        if !flow.downloaded
            && let Some(conn) = self.conns.get(flow.owner)
        {
            // All that it will see is an end.
            conn.is_cut = true;
            self.again.push((CONN, flow.owner));
        }
    }

    // From the server to the app

    /// Writes to an app, and counts what it does not take.
    pub fn give(&mut self, flow: &mut Flow, parts: &[libc::iovec]) -> Result<()> {
        let before = flow.held;
        let result = match flow.near {
            Near::Bus(bus, _) => self.unload(flow, bus, parts),
            _ => flow.give(&self.epoll, parts),
        };
        self.held = self.held + flow.held - before;
        result
    }

    /// The app has everything that the server had for it. Now it can say goodbye.
    pub fn complete(&mut self, flow: &mut Flow) -> Result<()> {
        if let Near::Question(server, id) = flow.near {
            let mut message = mem::take(&mut flow.kept);
            if let Some(number) = message.first_chunk_mut() {
                *number = id.to_be_bytes();
            }
            self.heard.push((server, message));
            bail!("it has its answer");
        }
        let Near::App(side) = &flow.near else { bail!("the server has ended it") };
        side.end();
        flow.stage = Stage::Closing;
        flow.readable = true;
        flow.timer.deadline = self.now + AFTER_DOWNLOAD;
        self.arm(&mut flow.timer, FLOW, flow.token);
        self.again.push((FLOW, flow.token));
        Ok(())
    }

    /// Apps leave too much to us. The one that is worst has to go. Returns whether that helps at once.
    pub fn relieve(&mut self) -> bool {
        let sizes =
            self.flows.tokens().into_iter().map(|token| (self.flows.get(token).map_or(0, |flow| flow.held), token));
        if let Some((size, token)) = sizes.max_by_key(|(size, _)| *size) {
            note!(Warning, "an app does not take {size} bytes, and there is no more room for them");
            let culprit = match self.flows.get(token).map(|flow| &flow.near) {
                Some(&Near::Bus(bus, _)) => self.culprit(bus),
                _ => None,
            };
            self.abandon(culprit.unwrap_or(token));
            return culprit.is_none();
        }
        false
    }

    /// Writes an answer to an app that asks over TCP.
    pub fn answer_stream(&mut self, token: Token, message: &[u8]) {
        let Some(mut flow) = self.flows.take(token) else { return };
        let size = (message.len() as u16).to_be_bytes();
        match self.give(&mut flow, &[part(&size), part(message)]) {
            Ok(()) => self.flows.put(token, flow),
            Err(error) => self.end(None, *flow, &error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_that_a_server_has_not_looked_at_are_said_again() {
        let nobody = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let target = Target { ip: None, name: None, port: 0, by_address: false };
        let mut flow = Flow::new(Token::default(), Near::Names(0), 0, nobody, target, 0);
        let (one, other, store) = (Token::fixed(1), Token::fixed(2), Rc::default());
        for (stream, words) in [(1, "first"), (3, "second"), (5, "third")] {
            flow.posted(one, stream, 0);
            flow.remember(Words::keep(words.into(), &store));
        }
        assert_eq!((flow.number, flow.lost()), (3, None));

        // Those behind it stay where they are, and may be confirmed before it is said again.
        assert!(flow.lose(one, 3, 2) && !flow.lose(one, 3, 2));
        flow.confirm(one, 1, 0);
        flow.confirm(one, 5, 0);
        assert_eq!((flow.lost(), flow.posts.len()), (Some((1, 6)), 2));
        for (conn, stream) in [(other, 1), (one, 7)] {
            assert_eq!((&flow.recall(1)[..], flow.lost()), (&b"second"[..], None));
            let next = mem::replace(&mut flow.number, 1);
            flow.posted(conn, stream, 0);
            flow.remember(Words::keep("second".into(), &store));
            flow.number = next;
            let is_last = conn == one;
            assert_eq!((flow.posts[0].place, flow.lose(conn, stream, 2)), (Some((conn, stream)), !is_last));
        }
        // Nobody knows of that one.
        assert!(!flow.lose(one, 9, 2));
    }
}
