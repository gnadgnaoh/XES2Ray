//! XTLS Vision: the first records of a connection get a padding, so that nobody sees from their sizes that
//! there is TLS inside of TLS. If it is TLS 1.3 inside, the rest is not encrypted a second time.

use anyhow::{Result, ensure};

use crate::sniff::Reader;
use crate::sys::{self, part};
use crate::tls::{self, Keys};

/// What the server is told about it: a field of a message, and the name.
pub const NAME: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// In front of a block with padding: what follows it, and the sizes of what it holds and of the padding.
const HEAD: usize = 5;
/// The identity in front of the first block, and the head.
const FIRST: usize = 16 + HEAD;
/// No block is larger, because other programs have so much room.
const BLOCK: usize = 8192;
/// The most that a block holds.
const LARGEST: usize = BLOCK - FIRST;
/// Pieces of data in which a handshake is looked for.
const PIECES: i32 = 8;
/// No server needs more for a hello, even with the largest keys.
const LONGEST_HELLO: usize = 4096;

// What follows a block: another one, what is encrypted as before, or what is not.
const MORE: u8 = 0;
const END: u8 = 1;
const BARE: u8 = 2;

/// In front of the last record of TLS. It is as long as each other one with two bytes in it.
const LAST: [u8; 5] = [23, 3, 3, 0, 19];
pub const LAST_SIZE: usize = 24;

/// Finds out what travels in a connection from the first words of both sides.
struct Filter {
    /// So many pieces are still looked at in each direction.
    left_up: i32,
    left_down: i32,
    /// The server's hello, as long as a part of it is missing.
    hello: Vec<u8>,
    /// Small client prefix buffer so fragmented ClientHellos (<6B first read) still match.
    up_buf: [u8; 6],
    up_len: usize,
    is_tls: bool,
    /// The server has answered with TLS 1.2 or later.
    is_new: bool,
    /// It is TLS 1.3, and strong enough to be alone.
    is_enough: bool,
}

impl Filter {
    /// The app says something.
    fn look_up(&mut self, data: &[u8]) {
        if self.left_up <= 0 {
            return;
        }
        self.left_up -= 1;
        if data.is_empty() {
            return;
        }
        if self.up_len == 0 && data.len() >= 6 {
            self.is_tls |= matches!(data, [tls::HANDSHAKE, 3, _, _, _, 1, ..]);
            return;
        }
        let need = self.up_buf.len() - self.up_len;
        let take = need.min(data.len());
        self.up_buf[self.up_len..self.up_len + take].copy_from_slice(&data[..take]);
        self.up_len += take;
        if self.up_len >= 6 {
            self.is_tls |= matches!(self.up_buf, [tls::HANDSHAKE, 3, _, _, _, 1]);
            self.up_len = 0;
        } else if self.up_buf[0] != tls::HANDSHAKE || self.up_len >= 2 && self.up_buf[1] != 3 {
            self.up_len = 0;
        }
    }

    /// So does the server. Its hello may come in parts.
    fn look_down(&mut self, data: &[u8]) {
        if self.left_down <= 0 {
            return;
        }
        self.hello.extend_from_slice(&data[..data.len().min(LONGEST_HELLO - self.hello.len())]);
        let hello = &self.hello[..];
        if !hello.iter().zip([tls::HANDSHAKE, 3, 3]).all(|(byte, start)| *byte == start)
            || hello.get(5).is_some_and(|kind| *kind != 2)
        {
            self.left_down -= 1;
            self.hello.clear();
        } else if hello.len() > 5 {
            (self.is_tls, self.is_new) = (true, true);
            let strong = is_strong(hello);
            if strong.is_some() || hello.len() == LONGEST_HELLO {
                self.is_enough = strong == Some(true);
                (self.left_down, self.hello) = (0, Vec::new());
            }
        }
    }
}

/// Whether a server's hello chooses TLS 1.3 and a cipher that is strong enough to be alone. None if a part
/// of it is missing. Deframes consecutive TLS handshake records in case the ServerHello spans records.
fn is_strong(hello: &[u8]) -> Option<bool> {
    let mut deframed = Vec::new();
    let mut rest = hello;
    while rest.len() >= tls::HEAD {
        if rest[0] != tls::HANDSHAKE || rest[1] != 3 {
            break;
        }
        let len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let Some(body) = rest.get(tls::HEAD..tls::HEAD + len) else {
            deframed.extend_from_slice(&rest[tls::HEAD..]);
            break;
        };
        deframed.extend_from_slice(body);
        rest = &rest[tls::HEAD + len..];
    }
    if deframed.first().copied()? != 2 {
        return Some(false);
    }
    let mut message = Reader(Reader(deframed.get(1..)?).sized(3)?);
    let mut read = || {
        message.take(2 + 32)?;
        message.sized(1)?;
        let cipher = message.number(2)?;
        message.take(1)?;
        let mut extensions = Reader(message.sized(2)?);
        while let Some(kind) = extensions.number(2) {
            let body = extensions.sized(2)?;
            if kind == 43 {
                return Some(body == [3, 4] && matches!(cipher, 0x1301..=0x1304));
            }
        }
        None
    };
    Some(read().unwrap_or(false))
}

/// Where we are in a stream of records that may be cut anywhere.
#[derive(Clone, Copy, Default)]
struct Records {
    /// The rest of the last one, and its type.
    left: usize,
    kind: u8,
    /// A partial TLS record header left over from the end of the last write.
    head: [u8; tls::HEAD],
    have: usize,
}

impl Records {
    /// Looks for the end of the last complete record with data. There is none if a handshake goes on, or if
    /// these are no records.
    fn end(&mut self, data: &[u8]) -> usize {
        let (mut at, mut kind) = (self.left, self.kind);
        let (mut held, mut have) = (self.head, self.have);
        let mut shakes = at > 0 && kind == tls::HANDSHAKE;
        let mut end = if at > 0 && kind == tls::DATA && at <= data.len() { at } else { 0 };
        *self = Self::default();
        if have > 0 {
            let need = tls::HEAD - have;
            let take = need.min(data.len());
            held[have..have + take].copy_from_slice(&data[..take]);
            have += take;
            if have < tls::HEAD {
                self.head = held;
                self.have = have;
                return 0;
            }
            kind = held[0];
            if !(tls::CHANGE..=tls::DATA).contains(&kind) || held[1] != 3 {
                return 0;
            }
            shakes |= kind == tls::HANDSHAKE;
            at = take + usize::from(u16::from_be_bytes([held[3], held[4]]));
            if kind == tls::DATA && at <= data.len() {
                end = at;
            }
        }
        while let Some(head) = data.get(at..at + tls::HEAD) {
            kind = head[0];
            if !(tls::CHANGE..=tls::DATA).contains(&kind) || head[1] != 3 {
                return 0;
            }
            shakes |= kind == tls::HANDSHAKE;
            at += tls::HEAD + usize::from(u16::from_be_bytes([head[3], head[4]]));
            if kind == tls::DATA && at <= data.len() {
                end = at;
            }
        }
        if at < data.len() {
            let tail = &data[at..];
            self.head[..tail.len()].copy_from_slice(tail);
            self.have = tail.len();
        } else if at > data.len() {
            *self = Self { left: at - data.len(), kind, head: [0; tls::HEAD], have: 0 };
        }
        if shakes { 0 } else { end }
    }
}

/// What the end of some data without a second encryption can be.
#[derive(Debug, PartialEq)]
pub enum Tail {
    /// So many bytes may be the start of the server's last record.
    Hold(usize),
    /// That record is here, and was for us.
    Last,
}

pub struct Vision {
    id: [u8; 16],
    /// How much it fills up, as `config::Vision` says it.
    seed: [usize; 4],
    filter: Filter,
    /// What we send gets a padding.
    pads: bool,
    is_first: bool,
    up: Records,
    /// Nothing of what we send is encrypted a second time any more.
    pub is_bare_up: bool,
    /// The same for what comes, which first has blocks too.
    reads: bool,
    is_begun: bool,
    first_buf: [u8; FIRST],
    first_len: usize,
    pub is_bare_down: bool,
    head: [u8; HEAD],
    have: usize,
    content: usize,
    padding: usize,
    /// How far it is to the next record, if we know that.
    next: Option<usize>,
}

impl Vision {
    pub fn new(id: [u8; 16], seed: [usize; 4]) -> Self {
        Self {
            id,
            seed,
            filter: Filter {
                left_up: PIECES,
                left_down: PIECES,
                hello: Vec::new(),
                up_buf: [0; 6],
                up_len: 0,
                is_tls: false,
                is_new: false,
                is_enough: false,
            },
            pads: true,
            is_first: true,
            up: Records::default(),
            is_bare_up: false,
            reads: true,
            is_begun: false,
            first_buf: [0; FIRST],
            first_len: 0,
            is_bare_down: false,
            head: [0; HEAD],
            have: 0,
            content: 0,
            padding: 0,
            next: Some(0),
        }
    }

    pub fn pads(&self) -> bool {
        self.pads
    }

    /// Whether what comes has blocks.
    pub fn reads(&self) -> bool {
        self.reads
    }

    /// Whether it is still of interest what comes.
    pub fn looks(&self) -> bool {
        self.reads || self.filter.left_down > 0
    }

    fn block(&mut self, out: &mut Vec<u8>, data: &[u8], next: u8, is_long: bool, dice: u64) {
        if std::mem::take(&mut self.is_first) {
            out.extend_from_slice(&self.id);
        }
        let [short, most, least, few] = self.seed;
        let padding = if data.len() < short && is_long {
            (dice as usize % most + least).saturating_sub(data.len())
        } else {
            dice as usize % few
        };
        let padding = padding.min(LARGEST - data.len());
        out.push(next);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(data);
        out.resize(out.len() + padding, 0);
    }

    /// Puts `data` of the app into blocks. Returns how much of it. The rest follows as it is.
    pub fn write(&mut self, data: &[u8], out: &mut Vec<u8>, mut dice: impl FnMut() -> u64) -> usize {
        for piece in data.chunks(BLOCK) {
            self.filter.look_up(piece);
        }
        if data.is_empty() {
            // Nobody has to know how short the header in front of this is.
            self.block(out, data, MORE, true, dice());
            return 0;
        }
        let end = self.up.end(data);
        let is_complete = self.filter.is_tls && self.filter.is_new && end > 0;
        let size = if is_complete { end } else { data.len() };
        let mut done = 0;
        for piece in data[..size].chunks(LARGEST) {
            done += piece.len();
            let mut next = MORE;
            if is_complete {
                if done == size {
                    next = if self.filter.is_enough { BARE } else { END };
                }
            } else if !self.filter.is_new && self.filter.left_up <= 1 {
                // It is something else.
                next = END;
            }
            self.block(out, piece, next, self.filter.is_tls, dice());
            if next != MORE {
                self.pads = false;
                self.is_bare_up = next == BARE;
                break;
            }
        }
        done
    }

    /// Finds what the server has said in `parts`, and adds it to `out`. After [`Vision::is_bare_down`] is
    /// set, only what was decrypted already may come here.
    ///
    /// # Safety
    /// The parts must still be there.
    pub unsafe fn read(&mut self, parts: &[libc::iovec], out: &mut Vec<libc::iovec>) -> Result<()> {
        for piece in parts {
            let mut data = unsafe { sys::slice(piece) };
            if data.is_empty() {
                continue;
            }
            if self.reads && !self.is_begun {
                if self.first_len == 0 && data.len() >= FIRST {
                    self.is_begun = true;
                    if data[..16] == self.id {
                        data = &data[16..];
                    } else {
                        self.reads = false;
                    }
                } else {
                    let take = (FIRST - self.first_len).min(data.len());
                    self.first_buf[self.first_len..self.first_len + take].copy_from_slice(&data[..take]);
                    self.first_len += take;
                    data = &data[take..];
                    if self.first_len < FIRST {
                        continue;
                    }
                    self.is_begun = true;
                    if self.first_buf[..16] == self.id {
                        let rest = &self.first_buf[16..FIRST];
                        self.head = rest.try_into().expect("head size");
                        self.have = HEAD;
                        let [next, sizes @ ..] = self.head;
                        ensure!(next <= BARE, "the server pads in an unknown way: {next}");
                        self.content = usize::from(u16::from_be_bytes([sizes[0], sizes[1]]));
                        self.padding = usize::from(u16::from_be_bytes([sizes[2], sizes[3]]));
                        if self.content == 0 && self.padding == 0 {
                            self.have = 0;
                            self.reads = next == MORE;
                            self.is_bare_down = next == BARE;
                        }
                    } else {
                        self.reads = false;
                        self.filter.look_down(&self.first_buf[..FIRST]);
                        out.push(part(&self.first_buf[..FIRST]));
                    }
                }
            }
            while self.reads && !data.is_empty() {
                if self.have < HEAD {
                    self.head[self.have] = data[0];
                    self.have += 1;
                    data = &data[1..];
                    if self.have < HEAD {
                        continue;
                    }
                    let [next, sizes @ ..] = self.head;
                    ensure!(next <= BARE, "the server pads in an unknown way: {next}");
                    self.content = usize::from(u16::from_be_bytes([sizes[0], sizes[1]]));
                    self.padding = usize::from(u16::from_be_bytes([sizes[2], sizes[3]]));
                }
                let (content, rest) = data.split_at(self.content.min(data.len()));
                self.content -= content.len();
                if !content.is_empty() {
                    self.pass(content, out);
                }
                let skipped = if self.content == 0 { self.padding.min(rest.len()) } else { 0 };
                self.padding -= skipped;
                data = &rest[skipped..];
                if self.content == 0 && self.padding == 0 {
                    self.have = 0;
                    self.reads = self.head[0] == MORE;
                    self.is_bare_down = self.head[0] == BARE;
                }
            }
            if !data.is_empty() {
                self.pass(data, out);
            }
        }
        Ok(())
    }

    fn pass(&mut self, data: &[u8], out: &mut Vec<libc::iovec>) {
        self.filter.look_down(data);
        out.push(part(data));
    }

    /// Looks whether `data`, which the server has not encrypted a second time, ends with its last record.
    /// Older servers send it, and it is not for the app.
    pub fn tail(&mut self, data: &[u8], keys: Option<&mut Keys>) -> Tail {
        let start = data.len().saturating_sub(LAST_SIZE);
        if data[start..].starts_with(&LAST)
            && data.len() - start == LAST_SIZE
            && keys.is_some_and(|keys| keys.is_end(&data[start..]))
        {
            return Tail::Last;
        }
        let Some(mut at) = self.next.take() else { return Tail::Hold(0) };
        while at < data.len() {
            let (head, left) = (&data[at..data.len().min(at + tls::HEAD)], data.len() - at);
            if !(tls::CHANGE..=tls::DATA).contains(&head[0]) || head.get(1).is_some_and(|version| *version != 3) {
                // These are no records.
                return Tail::Hold(0);
            }
            // Nobody can do anything with a part of a head either.
            if left < tls::HEAD || left < LAST_SIZE && *head == LAST {
                self.next = Some(0);
                return Tail::Hold(left);
            }
            at += tls::HEAD + usize::from(u16::from_be_bytes([head[3], head[4]]));
        }
        self.next = Some(at - data.len());
        Tail::Hold(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = *b"0123456789abcdef";
    const SEED: [usize; 4] = crate::config::Vision::SEED;

    fn record(kind: u8, size: usize) -> Vec<u8> {
        [&[kind, 3, 3, (size >> 8) as u8, size as u8][..], &vec![7; size]].concat()
    }

    fn client_hello() -> Vec<u8> {
        let mut hello = record(22, 600);
        (hello[2], hello[5]) = (1, 1);
        hello
    }

    fn server_hello(cipher: u16, version: bool) -> Vec<u8> {
        let mut message = [&[2, 0, 0, 0, 3, 3][..], &[7; 32], &[32], &[8; 32], &cipher.to_be_bytes(), &[0]].concat();
        if version {
            message.extend_from_slice(&[0, 13, 0, 51, 0, 3, 1, 1, 1, 0, 43, 0, 2, 3, 4]);
        }
        message[3] = message.len() as u8 - 4;
        [&[22, 3, 3, 0, message.len() as u8][..], &message].concat()
    }

    /// The other side, which has found out the same.
    fn server(is_enough: bool) -> Vision {
        let mut vision = Vision::new(ID, SEED);
        vision.filter = Filter {
            left_up: 0,
            left_down: 0,
            hello: Vec::new(),
            up_buf: [0; 6],
            up_len: 0,
            is_tls: true,
            is_new: true,
            is_enough,
        };
        vision
    }

    /// Reads what the other side has written, cut into pieces of `size`.
    fn read(vision: &mut Vision, data: &[u8], size: usize) -> Vec<u8> {
        let mut all = Vec::new();
        for piece in data.chunks(size) {
            let mut out = Vec::new();
            unsafe { vision.read(&[part(piece)], &mut out) }.unwrap();
            all.extend(out.iter().flat_map(|piece| unsafe { sys::slice(piece) }.to_vec()));
        }
        all
    }

    fn write(vision: &mut Vision, data: &[u8]) -> (Vec<u8>, usize) {
        let mut out = Vec::new();
        let mut number = 0;
        let done = vision.write(data, &mut out, || {
            number += 77;
            number
        });
        (out, done)
    }

    #[test]
    fn tls_1_3_goes_alone() {
        for size in [21, 100, 9000] {
            let (mut client, mut server) = (Vision::new(ID, SEED), server(true));
            let hello = client_hello();
            let (out, done) = write(&mut client, &hello);
            assert_eq!((done, &out[..21]), (605, &b"0123456789abcdef\x00\x02\x5d\x01\x74"[..]));
            assert_eq!(read(&mut server, &out, size), hello);

            let answer = [server_hello(0x1301, true), record(20, 1), record(23, 3000)].concat();
            let (out, done) = write(&mut server, &answer);
            // The handshake goes on.
            assert_eq!(done, answer.len());
            assert_eq!(read(&mut client, &out, size), answer);
            assert!(client.filter.is_enough && client.pads() && server.pads());

            let more = [record(20, 1), record(23, 53), record(23, 90), record(23, 5000)[..70].to_vec()].concat();
            let (out, done) = write(&mut client, &more);
            assert_eq!(done, 6 + 58 + 95);
            assert!(!client.pads() && client.is_bare_up);
            assert_eq!(read(&mut server, &out, size), more[..done]);
            assert!(server.is_bare_down && !server.reads());

            let (out, done) = write(&mut server, &record(23, 40));
            assert_eq!(done, 45);
            assert!(read(&mut client, &out, size) == record(23, 40) && client.is_bare_down && server.is_bare_up);
        }
    }

    #[test]
    fn others_stay_encrypted() {
        // TLS 1.2, a cipher that is too weak, and something that is no TLS at all.
        for answer in [server_hello(0xc02f, false), server_hello(0x1305, true)] {
            let (mut client, mut server) = (Vision::new(ID, SEED), server(false));
            read(&mut server, &write(&mut client, &client_hello()).0, 9000);
            read(&mut client, &write(&mut server, &answer).0, 9000);
            assert!(client.filter.is_new && !client.filter.is_enough);
            let (out, done) = write(&mut client, &record(23, 10));
            assert_eq!((done, out[0], client.pads(), client.is_bare_up), (15, END, false, false));
            assert_eq!(read(&mut server, &out, 9000), record(23, 10));
            assert!(!server.reads() && !server.is_bare_down);
        }
        let (mut client, mut server) = (Vision::new(ID, SEED), Vision::new(ID, SEED));
        let mut count = 0;
        while client.pads() {
            let (out, done) = write(&mut client, b"GET / HTTP/1.1");
            assert_eq!((done, read(&mut server, &out, 30)), (14, b"GET / HTTP/1.1".to_vec()));
            count += 1;
        }
        assert_eq!((count, client.is_bare_up, server.is_bare_down, server.reads()), (7, false, false, false));
        assert_eq!(read(&mut server, b"more", 3), b"more");
    }

    #[test]
    fn large_data_is_cut() {
        let mut client = Vision::new(ID, SEED);
        let data = vec![5; 40_000];
        let (out, done) = write(&mut client, &data);
        assert_eq!((done, read(&mut Vision::new(ID, SEED), &out, 5000)), (40_000, data));
        // Nothing yet from the app.
        let mut client = Vision::new(ID, SEED);
        let (out, done) = write(&mut client, b"");
        assert!(done == 0 && out.len() >= 921 && client.pads());
        assert!(read(&mut Vision::new(ID, SEED), &out, 9000).is_empty());
        // A server that does not take part.
        assert_eq!(read(&mut Vision::new(ID, SEED), b"no blocks here, but long", 9000), b"no blocks here, but long");
    }

    #[test]
    fn records_are_followed() {
        let mut records = Records::default();
        let data = [record(23, 10), record(23, 100)].concat();
        assert_eq!(records.end(&data[..50]), 15);
        assert_eq!((records.left, records.kind), (70, 23));
        assert_eq!(records.end(&data[50..]), 70);
        assert_eq!(records.left, 0);
        assert_eq!(records.end(&[record(22, 9), record(23, 9)].concat()), 0);
        assert_eq!(records.end(&record(23, 9)[..3]), 0);
        assert_eq!(records.end(b"GET / HTTP/1.1"), 0);
    }

    #[test]
    fn the_last_record_is_held() {
        let mut vision = Vision::new(ID, SEED);
        let data = [record(23, 100), record(23, 19)].concat();
        for end in 0..=data.len() {
            vision.next = Some(0);
            let held = match end {
                1..5 => end,
                0 | 5..=105 | 129 => 0,
                _ => end - 105,
            };
            assert_eq!(vision.tail(&data[..end], None), Tail::Hold(held), "{end}");
        }
        vision.next = Some(0);
        vision.tail(&data[..50], None);
        assert_eq!(vision.next, Some(55));
        assert_eq!(vision.tail(&data[50..], None), Tail::Hold(0));
        // Data that ends like the start of a record.
        vision.next = Some(0);
        let mut data = record(23, 100);
        data[104] = 23;
        assert_eq!(vision.tail(&data, None), Tail::Hold(0));
        // What cannot be a record.
        assert_eq!(vision.tail(b"hello, world", None), Tail::Hold(0));
        assert_eq!(vision.next, None);
    }

    #[test]
    fn nonsense_is_no_problem() {
        let (mut other, hello) = (server(true), server_hello(0x1301, true));
        let mut all = write(&mut other, &hello).0;
        all.extend(write(&mut other, &record(23, 40)).0);
        crate::nonsense::feed(20_000, &[&all, &hello], |data| {
            for size in [1, 30, 1000] {
                let mut vision = Vision::new(ID, SEED);
                for piece in data.chunks(size) {
                    let mut out = Vec::new();
                    if unsafe { vision.read(&[part(piece)], &mut out) }.is_err() {
                        break;
                    }
                }
                write(&mut Vision::new(ID, SEED), data);
            }
        });
    }

    #[test]
    fn fragmented_empty_bare_first_block_switches_mode() {
        let mut vision = Vision::new(ID, SEED);
        let mut block = Vec::with_capacity(FIRST);
        block.extend_from_slice(&ID);
        block.extend_from_slice(&[BARE, 0, 0, 0, 0]);
        let mut out = Vec::new();
        unsafe {
            vision.read(&[part(&block[..10])], &mut out).unwrap();
            assert!(!vision.is_bare_down);
            vision.read(&[part(&block[10..])], &mut out).unwrap();
        }
        assert!(vision.is_bare_down);
        assert!(!vision.reads());
    }

    #[test]
    fn strong_tls13_hello_spanning_two_records_is_recognized() {
        let hello = server_hello(0x1301, true);
        let hs = &hello[tls::HEAD..];
        let split = hs.len() / 2;
        let mut records = Vec::new();
        for chunk in [&hs[..split], &hs[split..]] {
            records.extend_from_slice(&[tls::HANDSHAKE, 3, 3, (chunk.len() >> 8) as u8, chunk.len() as u8]);
            records.extend_from_slice(chunk);
        }
        assert_eq!(is_strong(&records), Some(true));
    }
}
