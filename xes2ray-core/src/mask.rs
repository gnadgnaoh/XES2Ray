//! What connections look like from outside. Between TLS and the network their bytes are cut into pieces, or
//! turned into something else.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};
use std::{mem, slice};

use anyhow::{Result, bail, ensure};
use serde_json::Value;
use socket2::Socket;

use crate::config::{list, only};
use crate::cut::{self, Cutter};
use crate::sudoku::{Coder, Sudoku};
use crate::sys::{self, part};
use crate::words::{Speech, Talk};

/// What is read at once.
const ROOM: usize = 32 << 10;
/// What was sent stays in front of the rest until it is so much.
const SENT: usize = 64 << 10;

/// Something that is written at once, and the milliseconds to wait after it.
pub type Piece = (Vec<u8>, u64);

/// Numbers for what only has to look different each time.
pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub fn roll(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    pub fn between(&mut self, (from, to): (u64, u64)) -> u64 {
        // Nobody can choose from everything there is, but somebody may write that down.
        from + self.roll() % (to.max(from) - from).saturating_add(1)
    }

    pub fn fill(&mut self, data: &mut [u8]) {
        for part in data.chunks_mut(4) {
            let number = (self.roll() as u32).to_ne_bytes();
            part.copy_from_slice(&number[..part.len()]);
        }
    }
}

/// What the user wants.
pub enum Mask {
    Cut(Rc<cut::Plan>),
    Words(Rc<Speech>),
    Sudoku(Rc<Sudoku>),
    /// Tells someone in front of the server where a connection comes from, in this version.
    Origin(u64),
}

impl Mask {
    /// Reads what connections of TCP look like. The first mask is closest to the data.
    pub fn read(value: &Value) -> Result<Rc<[Self]>> {
        list(value).map(Self::one).collect()
    }

    fn one(value: &Value) -> Result<Self> {
        only(value, "finalmask.tcp", &["type", "settings"])?;
        let settings = &value["settings"];
        Ok(match value["type"].as_str().unwrap_or_default().to_lowercase().as_str() {
            "fragment" => Self::Cut(Rc::new(cut::Plan::read(settings)?)),
            "header-custom" => Self::Words(Rc::new(Speech::read(settings)?)),
            "sudoku" => Self::Sudoku(Rc::new(Sudoku::read(settings)?)),
            "proxy-protocol" => {
                only(settings, "proxy-protocol", &["version"])?;
                let version = settings["version"].as_u64().filter(|version| *version > 0).unwrap_or(2);
                ensure!(version < 3, "proxy-protocol.version {version} does not exist");
                Self::Origin(version)
            }
            other => bail!("finalmask.tcp {other} is not supported"),
        })
    }
}

enum Layer {
    Cut(Cutter),
    Words(Talk),
    Sudoku(Coder),
    Origin(u64),
}

/// All masks of one connection.
pub struct Masks {
    layers: Vec<Layer>,
    /// How many of them have said what comes before everything else. The last one begins.
    ready: usize,
    own: SocketAddr,
    peer: SocketAddr,
    /// How long the pieces are that are still to be sent, and how long to wait after each of them.
    pieces: VecDeque<(usize, u64)>,
    /// When it is time for the next one.
    at: Option<Instant>,
    /// How much of what is to be sent the kernel has already.
    done: usize,
    /// What the server has said. So much of it was taken.
    heard: Vec<u8>,
    taken: usize,
    ended: bool,
    /// What went wrong after that.
    fate: Option<anyhow::Error>,
    dice: Dice,
}

impl Masks {
    pub fn new(masks: &[Mask], own: SocketAddr, peer: SocketAddr, seed: u64) -> Self {
        let mut dice = Dice::new(seed);
        let layer = |mask: &Mask| match mask {
            Mask::Cut(plan) => Layer::Cut(Cutter::new(plan)),
            Mask::Words(speech) => Layer::Words(Talk::new(speech, own, peer)),
            Mask::Sudoku(sudoku) => Layer::Sudoku(Coder::new(sudoku, &mut dice)),
            Mask::Origin(version) => Layer::Origin(*version),
        };
        Self {
            layers: masks.iter().map(layer).collect(),
            ready: 0,
            own,
            peer,
            pieces: VecDeque::new(),
            at: None,
            done: 0,
            heard: Vec::new(),
            taken: 0,
            ended: false,
            fate: None,
            dice,
        }
    }

    /// Whether everything goes out as it is from now on.
    pub fn is_over(&self) -> bool {
        self.ready == self.layers.len()
            && self.layers.iter().all(|layer| match layer {
                Layer::Cut(cutter) => cutter.is_over(),
                Layer::Sudoku(_) => false,
                Layer::Words(_) | Layer::Origin(_) => true,
            })
    }

    /// Whether raw bytes can be spliced straight to the socket after all initial layers finish.
    pub fn can_splice(&self) -> bool {
        self.pieces.is_empty() && self.is_over()
    }

    /// Goes on with what the masks say before everything else. Returns whether that was all.
    pub fn begin(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        while self.ready < self.layers.len() {
            let at = self.layers.len() - 1 - self.ready;
            let (mut words, mut rest, mut is_done) = (Vec::new(), Vec::new(), true);
            match &mut self.layers[at] {
                Layer::Origin(version) => words.push((origin(*version, self.own, self.peer), 0)),
                Layer::Words(talk) => {
                    is_done = talk.go_on(&mut self.dice, &mut words)?;
                    if is_done {
                        rest = mem::take(&mut talk.incoming);
                    }
                }
                Layer::Cut(_) | Layer::Sudoku(_) => {}
            }
            self.pass(at + 1, words, out);
            if !is_done {
                return Ok(false);
            }
            self.ready += 1;
            self.hear(at, rest)?;
        }
        Ok(true)
    }

    /// Sends pieces through the layers from `at` on.
    fn pass(&mut self, at: usize, mut pieces: Vec<Piece>, out: &mut Vec<u8>) {
        for layer in &mut self.layers[at..] {
            match layer {
                Layer::Cut(cutter) => {
                    let mut smaller = Vec::with_capacity(pieces.len());
                    for piece in pieces {
                        cutter.cut(piece, &mut self.dice, &mut smaller);
                    }
                    pieces = smaller;
                }
                Layer::Sudoku(coder) => {
                    for (data, _) in &mut pieces {
                        *data = coder.write(data, &mut self.dice);
                    }
                }
                Layer::Words(_) | Layer::Origin(_) => {}
            }
        }
        for (data, pause) in pieces {
            out.extend_from_slice(&data);
            self.pieces.push_back((data.len(), pause));
        }
    }

    /// Gives what has come in to the layers in front of `at`.
    fn hear(&mut self, at: usize, mut data: Vec<u8>) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let waiting = self.layers.len() - self.ready;
        for (at, layer) in self.layers[..at].iter_mut().enumerate().rev() {
            match layer {
                Layer::Words(talk) if at < waiting => {
                    talk.incoming.append(&mut data);
                    return Ok(());
                }
                Layer::Sudoku(coder) => data = coder.read(&data),
                _ => {}
            }
        }
        if self.heard.is_empty() {
            self.heard = data;
        } else {
            self.heard.append(&mut data);
        }
        Ok(())
    }

    /// Adds what is written to `out`, which holds everything that is still to be sent.
    pub fn write(&mut self, data: Vec<u8>, out: &mut Vec<u8>) {
        if !data.is_empty() {
            self.pass(0, vec![(data, 0)], out);
        }
    }

    /// Sends what is due. Returns whether the kernel takes more.
    pub fn send(&mut self, socket: &Socket, out: &mut Vec<u8>) -> Result<bool> {
        while let Some((length, pause)) = self.pieces.front_mut() {
            if self.at.is_some_and(|at| Instant::now() < at) {
                return Ok(true);
            }
            self.at = None;
            if *length > 0 {
                let Some(count) = unsafe { sys::send(socket, &[part(&out[self.done..self.done + *length])], 0) }?
                else {
                    return Ok(false);
                };
                *length -= count;
                self.done += count;
            }
            if *length == 0 {
                self.at = (*pause > 0).then(|| Instant::now() + Duration::from_millis(*pause));
                self.pieces.pop_front();
            }
            if self.done == out.len() {
                *out = Vec::new();
                self.done = 0;
            } else if self.done >= SENT {
                out.drain(..self.done);
                self.done = 0;
            }
        }
        Ok(true)
    }

    /// Nobody hears us any more, so nothing of what was still to be sent is there now.
    pub fn stop(&mut self) {
        self.pieces.clear();
        (self.at, self.done) = (None, 0);
    }

    /// When there is something to do again.
    pub fn next(&self) -> Option<Instant> {
        self.at.filter(|_| !self.pieces.is_empty())
    }

    /// How long the pauses are that are still to come.
    pub fn time(&self) -> u64 {
        self.pieces.iter().map(|piece| piece.1).sum()
    }

    /// Takes in what the server says while the masks are not ready. Returns whether there was something.
    pub fn listen(&mut self, socket: &Socket) -> Result<bool> {
        let mut data = Vec::with_capacity(ROOM);
        let room = data.spare_capacity_mut();
        let room = unsafe { slice::from_raw_parts_mut(room.as_mut_ptr().cast(), room.len()) };
        let Some(count) = sys::receive(socket, room)? else { return Ok(false) };
        unsafe { data.set_len(count) };
        self.ended |= count == 0;
        self.hear(self.layers.len(), data)?;
        Ok(true)
    }

    /// Whether nothing more comes from the server.
    pub fn has_ended(&self) -> bool {
        self.ended || self.fate.is_some()
    }

    /// Whether what comes in only has to be read.
    fn is_plain(&self) -> bool {
        self.heard.is_empty() && !self.has_ended() && !self.layers.iter().any(|layer| matches!(layer, Layer::Sudoku(_)))
    }

    /// The same as [`sys::read`], but it goes on until there is nothing more or everything is full.
    ///
    /// # Safety
    /// All parts must be there, and nobody else may use them.
    pub unsafe fn read(&mut self, socket: &Socket, parts: &[libc::iovec]) -> Result<Option<usize>> {
        if self.is_plain() {
            return Ok(unsafe { sys::read(socket, parts) }?);
        }
        let room = sys::size(parts);
        while !self.has_ended() && self.heard.len() - self.taken < room {
            match self.listen(socket) {
                Ok(true) => {}
                Ok(false) => break,
                // First comes what was fine.
                Err(error) => self.fate = Some(error),
            }
        }
        let mut count = 0;
        for part in parts {
            let rest = &self.heard[self.taken..];
            let size = rest.len().min(part.iov_len);
            unsafe { std::ptr::copy_nonoverlapping(rest.as_ptr(), part.iov_base.cast(), size) };
            self.taken += size;
            count += size;
        }
        if self.taken == self.heard.len() {
            (self.heard, self.taken) = (Vec::new(), 0);
        }
        match self.fate.take_if(|_| count == 0) {
            Some(fate) => Err(fate),
            None => Ok((count > 0 || self.ended).then_some(count)),
        }
    }

    /// Whether everything goes its way without them from now on.
    pub fn is_over(&self) -> bool {
        let is_over = |layer: &Layer| match layer {
            Layer::Cut(cutter) => cutter.is_over(),
            Layer::Words(_) | Layer::Origin(_) => true,
            Layer::Sudoku(_) => false,
        };
        let is_done = self.pieces.is_empty() && self.at.is_none() && self.is_plain();
        is_done && self.ready == self.layers.len() && self.layers.iter().all(is_over)
    }
}

/// The PROXY protocol: where a connection comes from, and where it goes.
fn origin(version: u64, own: SocketAddr, peer: SocketAddr) -> Vec<u8> {
    if version == 1 {
        let family = if own.is_ipv4() { 4 } else { 6 };
        return format!("PROXY TCP{family} {} {} {} {}\r\n", own.ip(), peer.ip(), own.port(), peer.port()).into_bytes();
    }
    let mut out = b"\r\n\r\n\0\r\nQUIT\n\x21".to_vec();
    match (own, peer) {
        (SocketAddr::V4(own), SocketAddr::V4(peer)) => {
            out.extend_from_slice(&[0x11, 0, 12]);
            out.extend([own.ip().octets(), peer.ip().octets()].concat());
        }
        (own, peer) => {
            let six = |address: SocketAddr| match address.ip() {
                std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                std::net::IpAddr::V6(ip) => ip.octets(),
            };
            out.extend_from_slice(&[0x21, 0, 36]);
            out.extend([six(own), six(peer)].concat());
        }
    }
    out.extend([own.port().to_be_bytes(), peer.port().to_be_bytes()].concat());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    fn masks(value: &Value) -> (Masks, Socket, UnixStream) {
        let (own, peer) = UnixStream::pair().unwrap();
        own.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let (from, to) = ("10.0.0.2:1234".parse().unwrap(), "192.0.2.1:443".parse().unwrap());
        (Masks::new(&Mask::read(value).unwrap(), from, to, 9), Socket::from(std::os::fd::OwnedFd::from(own)), peer)
    }

    fn said(peer: &mut UnixStream) -> Vec<u8> {
        let mut data = vec![0; 4096];
        let count = peer.read(&mut data).unwrap_or(0);
        data.truncate(count);
        data
    }

    #[test]
    fn a_connection_tells_where_it_comes_from() {
        let (mut masks, socket, mut peer) = masks(&json!([{ "type": "proxy-protocol" }]));
        let mut out = Vec::new();
        assert!(masks.begin(&mut out).unwrap());
        masks.write(b"hello".to_vec(), &mut out);
        assert!(masks.send(&socket, &mut out).unwrap() && masks.is_over());
        let mut wanted = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
        wanted.extend([10, 0, 0, 2, 192, 0, 2, 1, 4, 210, 1, 187]);
        wanted.extend(b"hello");
        assert_eq!(said(&mut peer), wanted);
        let v6 = "[2001:db8::1]:5".parse().unwrap();
        assert_eq!(origin(1, v6, v6), b"PROXY TCP6 2001:db8::1 2001:db8::1 5 5\r\n");
        assert_eq!(origin(2, v6, v6).len(), 16 + 36);
    }

    #[test]
    fn nothing_is_left_when_nobody_listens() {
        for list in [
            json!([{ "type": "sudoku", "settings": { "password": "secret" } }]),
            json!([
                { "type": "fragment", "settings": { "packets": "1-3", "length": 7, "delay": 30 } }
            ]),
        ] {
            let (mut masks, socket, peer) = masks(&list);
            let mut out = Vec::new();
            assert!(masks.begin(&mut out).unwrap());
            drop(peer);
            masks.write(vec![1; 2000], &mut out);
            assert!(masks.send(&socket, &mut out).is_err() && masks.next().is_none());
            // What was to be sent is thrown away together with the places of its pieces.
            out = Vec::new();
            masks.stop();
            assert!(masks.send(&socket, &mut out).unwrap() && masks.time() == 0);
        }
    }

    #[test]
    fn masks_lie_over_each_other() {
        // The words go through the scissors, but nothing of what follows is cut.
        let list = json!([
            { "type": "header-custom", "settings": {
                "clients": [[{ "type": "str", "packet": "knock" }], [{ "type": "str", "packet": "thanks" }]],
                "servers": [[{ "type": "str", "packet": "who?" }]],
            } },
            { "type": "fragment", "settings": { "packets": "1-1", "length": 2, "delay": 30 } },
        ]);
        let (mut masks, socket, mut peer) = masks(&list);
        let mut out = Vec::new();
        assert!(!masks.begin(&mut out).unwrap());
        for (word, is_more) in [("kn", true), ("oc", true), ("k", false)] {
            assert!(masks.send(&socket, &mut out).unwrap());
            assert_eq!((said(&mut peer), said(&mut peer).len()), (word.as_bytes().to_vec(), 0));
            assert_eq!(masks.next().is_some(), is_more);
            std::thread::sleep(Duration::from_millis(35));
        }
        assert!(!masks.listen(&socket).unwrap());
        peer.write_all(b"who?and more").unwrap();
        assert!(masks.listen(&socket).unwrap() && masks.begin(&mut out).unwrap());
        masks.write(b"data".to_vec(), &mut out);
        assert!(masks.send(&socket, &mut out).unwrap());
        assert_eq!(said(&mut peer), b"thanksdata");
        let mut room = [0; 5];
        for (count, wanted) in [(Some(5), &b"and m"[..]), (Some(3), b"ore"), (None, b"")] {
            assert_eq!(unsafe { masks.read(&socket, &[sys::room(&mut room)]) }.unwrap(), count);
            assert_eq!(&room[..wanted.len()], wanted);
        }
        assert!(masks.is_over());
        drop(peer);
        assert_eq!(unsafe { masks.read(&socket, &[sys::room(&mut room)]) }.unwrap(), Some(0));
    }
}
