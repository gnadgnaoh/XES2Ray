//! The encryption of VLESS itself (`mlkem768x25519plus`). With it nobody on the way can read anything, not even a
//! server of someone else that ends TLS for us, and there are keys for each connection that nobody can find out
//! later. The first connection needs a round trip for that. After it the server's ticket saves that.
//!
//! Records look like those of TLS 1.3. In the way `random` even their headers look like noise.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::{self, Display};
use std::mem;
use std::rc::Rc;

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use anyhow::{Context, Result, bail, ensure};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey};
use ring::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

use crate::config::base64;
use crate::handshake::random;
use crate::hello::{exchange, public};
use crate::tls::{DATA, HEAD, TAG};
use crate::vision::Vision;
use crate::{blake3, sys};

/// Sizes of what belongs to ML-KEM-768 and X25519.
const KEM_KEY: usize = 1184;
const KEM_TEXT: usize = 1088;
const KEY: usize = 32;
const TICKET: usize = 16;
/// Something that is encrypted and tells a length.
const LENGTH: usize = 2 + TAG;
/// Both public keys of ours, and both answers of the server.
const OURS: usize = KEM_KEY + KEY;
const THEIRS: usize = KEM_TEXT + KEY;

/// What Xray puts into one record, and the most that it takes.
const PART: usize = 8192;
const LARGEST: usize = 16640;
/// Around each record.
const AROUND: usize = HEAD + TAG;
/// What was said with a ticket is kept up to this length. If the server does not know the ticket any more, it has
/// not understood anything of it, and hears it again.
const WORDS: usize = 64 << 10;
/// How long the server has for its answer, in milliseconds.
const PATIENCE: u64 = 15_000;

/// How much of it looks like noise.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// The keys and the headers are what they are.
    Native,
    /// The keys look like noise,
    Keys,
    /// and the headers too.
    Random,
}

/// A key of a server that is always the same.
struct Fixed {
    bytes: Vec<u8>,
    hash: [u8; 32],
    /// None if it is one of X25519.
    kem: Option<Box<EncapsulationKey>>,
}

struct Ticket {
    secret: [u8; 2 * KEY],
    ticket: [u8; TICKET],
    until: u64,
}

/// A number that is used so often, in percent, and its limits.
type Choice = [u64; 3];

/// What the settings of a server say about it.
pub struct Config {
    /// If there are several, the last one is the server's, and those before it belong to others on the way.
    keys: Vec<Fixed>,
    way: Way,
    /// Whether to use tickets.
    keeps: bool,
    /// How much noise follows the first message, in how many parts, and the pauses between them.
    lengths: Vec<Choice>,
    gaps: Vec<Choice>,
    ticket: RefCell<Option<Ticket>>,
}

impl Config {
    /// Reads something like `mlkem768x25519plus.native.0rtt.<numbers>.<keys>`.
    pub fn read(text: &str) -> Result<Self> {
        let parts: Vec<_> = text.split('.').collect();
        let [name, way, trip, rest @ ..] = &parts[..] else { bail!("it has too few parts") };
        ensure!(*name == "mlkem768x25519plus", "{name} is unknown");
        let way = match *way {
            "native" => Way::Native,
            "xorpub" => Way::Keys,
            "random" => Way::Random,
            _ => bail!("the way {way} is unknown"),
        };
        ensure!(matches!(*trip, "0rtt" | "1rtt"), "{trip} is neither 0rtt nor 1rtt");
        let first = rest.iter().position(|part| part.len() >= 20).context("there is no key")?;
        let (mut lengths, mut gaps) = (Vec::new(), Vec::new());
        for (at, part) in rest[..first].iter().enumerate() {
            let numbers: Vec<u64> = part
                .split('-')
                .map(str::parse)
                .collect::<Result<_, _>>()
                .with_context(|| format!("{part} is wrong"))?;
            let choice = *numbers.first_chunk::<3>().with_context(|| format!("{part} has not three numbers"))?;
            let is_enough = choice[0] >= 100 && choice[1].min(choice[2]) >= (LENGTH + 17) as u64;
            ensure!(at > 0 || is_enough, "the first length must not be less than 35");
            if at % 2 == 0 { &mut lengths } else { &mut gaps }.push(choice);
        }
        let most: u64 = lengths.iter().map(|[_, from, to]| from.max(to)).sum();
        ensure!(most <= (LENGTH + 65535) as u64, "the lengths are more than 65553 in total");
        if lengths.is_empty() {
            (lengths, gaps) = (vec![[100, 111, 1111], [50, 0, 3333]], vec![[75, 0, 111]]);
        }
        let key = |text: &&str| {
            let bytes = base64(text).filter(|key| matches!(key.len(), KEY | KEM_KEY)).context("a key is wrong")?;
            let kem = match bytes[..].try_into() {
                Ok(encoded) => Some(Box::new(EncapsulationKey::new(encoded).ok().context("a key is wrong")?)),
                Err(_) => None,
            };
            Ok(Fixed { hash: blake3::hash(&bytes), bytes, kem })
        };
        let keys = rest[first..].iter().map(key).collect::<Result<_>>()?;
        Ok(Self { keys, way, keeps: *trip == "0rtt", lengths, gaps, ticket: RefCell::default() })
    }
}

/// AES in the way that makes noise out of numbers.
struct Noise {
    key: Aes256,
    number: u128,
    block: [u8; 16],
    left: usize,
}

impl Noise {
    fn new(key: &[u8], start: &[u8; 16]) -> Self {
        let key = Aes256::new(&blake3::derive(b"VLESS", key).into());
        Self { key, number: u128::from_be_bytes(*start), block: [0; 16], left: 0 }
    }

    fn apply(&mut self, mut data: &mut [u8]) {
        if self.left > 0 {
            let take = self.left.min(data.len());
            let start = 16 - self.left;
            for (byte, mask) in data[..take].iter_mut().zip(&self.block[start..]) {
                *byte ^= *mask;
            }
            self.left -= take;
            data = &mut data[take..];
        }
        let (chunks, tail) = data.as_chunks_mut::<16>();
        for chunk in chunks {
            let mut mask = self.number.to_be_bytes();
            self.key.encrypt_block((&mut mask).into());
            self.number = self.number.wrapping_add(1);
            *chunk = (u128::from_ne_bytes(*chunk) ^ u128::from_ne_bytes(mask)).to_ne_bytes();
        }
        if !tail.is_empty() {
            self.block = self.number.to_be_bytes();
            self.key.encrypt_block((&mut self.block).into());
            self.number = self.number.wrapping_add(1);
            for (byte, mask) in tail.iter_mut().zip(&self.block) {
                *byte ^= *mask;
            }
            self.left = 16 - tail.len();
        }
    }
}

/// Hides the headers of records, also of those that are not ours, which may be cut anywhere.
struct Veil {
    noise: Noise,
    /// The rest of a record, and the start of a header.
    skip: usize,
    head: [u8; HEAD],
    have: usize,
}

impl Veil {
    fn new(noise: Noise) -> Self {
        Self { noise, skip: 0, head: [0; HEAD], have: 0 }
    }

    /// Hides them, or shows them again.
    fn pass(&mut self, mut data: &mut [u8], hides: bool) {
        while !data.is_empty() {
            let count = self.skip.min(data.len());
            self.skip -= count;
            data = &mut data[count..];
            let count = data.len().min(HEAD - self.have);
            let (part, rest) = data.split_at_mut(count);
            if hides {
                self.head[self.have..self.have + count].copy_from_slice(part);
            }
            self.noise.apply(part);
            if !hides {
                self.head[self.have..self.have + count].copy_from_slice(part);
            }
            self.have += count;
            if self.have == HEAD {
                (self.skip, self.have) = (size(&self.head).unwrap_or_else(|size| size), 0);
            }
            data = rest;
        }
    }
}

/// How much a record carries. If that is impossible, it is an error, but both sides have to mean the same by it.
fn size(head: &[u8; HEAD]) -> Result<usize, usize> {
    let size = usize::from(u16::from_be_bytes([head[3], head[4]]));
    match head[..3] {
        [DATA, 3, 3] if (TAG + 1..=LARGEST).contains(&size) => Ok(size),
        [DATA, 3, 3] => Err(size),
        _ => Err(0),
    }
}

/// The key of one direction.
struct Half {
    key: LessSafeKey,
    number: u128,
}

impl Half {
    fn new(context: &[u8], secret: &[u8]) -> Self {
        // Servers find out what it is.
        let cipher = if is_fast_with_aes() { &AES_256_GCM } else { &CHACHA20_POLY1305 };
        let key = UnboundKey::new(cipher, &blake3::derive(context, secret)).expect("a key of 32 bytes");
        Self { key: LessSafeKey::new(key), number: 0 }
    }

    fn nonce(&mut self) -> Nonce {
        self.number += 1;
        nonce(self.number)
    }

    /// Encrypts what is in `out` since `start`.
    fn seal(&mut self, around: &[u8], out: &mut Vec<u8>, start: usize) {
        let nonce = self.nonce();
        // This fails only for more than 64 GB.
        let tag = self.key.seal_in_place_separate_tag(nonce, Aad::from(around), &mut out[start..]).expect("sealing");
        out.extend_from_slice(tag.as_ref());
    }

    /// Adds something encrypted.
    fn put(&mut self, content: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(content);
        self.seal(&[], out, start);
    }

    fn open(&mut self, around: &[u8], data: &mut Vec<u8>) -> Result<()> {
        let nonce = self.nonce();
        open(&self.key, nonce, around, data)
    }
}

fn nonce(number: u128) -> Nonce {
    let mut out = [0; 12];
    out.copy_from_slice(&number.to_be_bytes()[4..]);
    Nonce::assume_unique_for_key(out)
}

fn open(key: &LessSafeKey, nonce: Nonce, around: &[u8], data: &mut Vec<u8>) -> Result<()> {
    let plain = key.open_in_place(nonce, Aad::from(around), data);
    let size = plain.ok().context("the server has another key for the encryption of VLESS")?.len();
    data.truncate(size);
    Ok(())
}

/// Whether the processor does it by itself.
fn is_fast_with_aes() -> bool {
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    return std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("pclmulqdq");
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "x86")))]
    return false;
}

/// What comes next from the server.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stage {
    /// Its keys,
    Keys,
    /// a ticket and a length,
    Ticket,
    /// and so much noise.
    Padding(usize),
    /// With a ticket of ours only some random bytes.
    Random,
    Head,
    Body([u8; HEAD]),
}

/// What the server gets only without a ticket.
struct Opening {
    kem: Box<DecapsulationKey>,
    secret: [u8; KEY],
    public: Vec<u8>,
    half: Half,
}

pub enum Found {
    /// Now we can send what we want.
    Ready,
    Data(Vec<u8>),
}

/// The server does not know the ticket any more, so it has not understood anything.
#[derive(Debug)]
pub struct Refused;

impl Display for Refused {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        out.write_str("the server has forgotten the ticket for the encryption of VLESS")
    }
}

impl std::error::Error for Refused {}

/// The encryption of one flow.
pub struct Crypt {
    config: Rc<Config>,
    pub vision: Option<Box<Vision>>,
    start: [u8; 16],
    /// Both secrets of this connection: the one that nobody finds out later, and the one with the key of the server.
    secret: Vec<u8>,
    /// Parts of the first message, each with the pause after it.
    parts: VecDeque<(Vec<u8>, u64)>,
    opening: Option<Box<Opening>>,
    /// When the next part goes out, and until when the server has to answer.
    next: u64,
    until: u64,
    /// What goes in front of the first record.
    before: Vec<u8>,
    seal: Option<Half>,
    open: Option<Half>,
    veils: [Option<Box<Veil>>; 2],
    stage: Stage,
    kept: Vec<u8>,
    /// Everything that was said with a ticket until the server shows that it knows it.
    pub words: Option<Vec<u8>>,
}

fn number(value: usize) -> [u8; 2] {
    (value as u16).to_be_bytes()
}

fn choose([often, from, to]: Choice, dice: &mut impl FnMut() -> u64) -> u64 {
    let (from, to) = (from.min(to), from.max(to));
    if often >= dice() % 101 { from + dice() % (to - from + 1) } else { 0 }
}

impl Crypt {
    pub fn new(config: &Rc<Config>, vision: Option<Box<Vision>>, mut dice: impl FnMut() -> u64) -> Result<Self> {
        let start = random::<16>()?;
        let mut hello = start.to_vec();
        let (mut secret, mut chain) = ([0; KEY], None::<Noise>);
        for (at, key) in config.keys.iter().enumerate() {
            let begin = hello.len();
            secret = if let Some(kem) = &key.kem {
                let (text, secret) = kem.encapsulate_deterministic(&random::<KEY>()?.into());
                hello.extend_from_slice(&text);
                secret.into()
            } else {
                let own = random()?;
                hello.extend_from_slice(&public(own));
                exchange(own, &key.bytes)?
            };
            if config.way != Way::Native {
                Noise::new(&key.bytes, &start).apply(&mut hello[begin..]);
            }
            if let Some(chain) = &mut chain {
                chain.apply(&mut hello[begin..begin + 32]);
            }
            if let Some(next) = config.keys.get(at + 1) {
                let mut noise = Noise::new(&secret, &start);
                let begin = hello.len();
                hello.extend_from_slice(&next.hash);
                noise.apply(&mut hello[begin..]);
                chain = Some(noise);
            }
        }
        let mut half = Half::new(&start, &secret);
        let mut made = Self {
            config: config.clone(),
            vision,
            start,
            secret: secret.to_vec(),
            parts: VecDeque::new(),
            opening: None,
            next: 0,
            until: 0,
            before: Vec::new(),
            seal: None,
            open: None,
            veils: [None, None],
            stage: Stage::Random,
            kept: Vec::new(),
            words: None,
        };
        let known = config.ticket.borrow();
        if let Some(known) = known.as_ref().filter(|known| config.keeps && sys::time() < known.until) {
            made.secret = [&known.secret[..], &secret].concat();
            half.put(&number(TICKET + TAG), &mut hello);
            let begin = hello.len();
            half.put(&known.ticket, &mut hello);
            made.seal = Some(Half::new(&hello[begin..], &made.secret));
            made.hide(0, &start);
            (made.before, made.words) = (hello, Some(Vec::new()));
            return Ok(made);
        }
        let kem = Box::new(DecapsulationKey::from_seed(random::<64>()?.into()));
        let own = random()?;
        let public = [&kem.encapsulation_key().to_bytes()[..], &public(own)].concat();
        half.put(&number(OURS + TAG), &mut hello);
        half.put(&public, &mut hello);
        let mut sizes: Vec<_> = config.lengths.iter().map(|choice| choose(*choice, &mut dice) as usize).collect();
        let noise = sizes.iter().sum::<usize>() - LENGTH;
        sizes[0] += hello.len();
        half.put(&number(noise), &mut hello);
        half.put(&vec![0; noise - TAG], &mut hello);
        for (at, size) in sizes.into_iter().enumerate() {
            let rest = hello.split_off(size);
            let pause = config.gaps.get(at).map_or(0, |choice| choose(*choice, &mut dice));
            made.parts.push_back((mem::replace(&mut hello, rest), pause));
        }
        made.opening = Some(Box::new(Opening { kem, secret: own, public, half }));
        made.stage = Stage::Keys;
        Ok(made)
    }

    /// From now on headers look like noise, if the user wants that.
    fn hide(&mut self, side: usize, start: &[u8; 16]) {
        if self.config.way == Way::Random {
            self.veils[side] = Some(Box::new(Veil::new(Noise::new(&self.secret, start))));
        }
    }

    /// Whether we can send something of an app.
    pub fn is_ready(&self) -> bool {
        self.seal.is_some() && self.parts.is_empty()
    }

    /// Whether what we send, or what comes, is not touched here any more.
    pub fn is_bare_up(&self) -> bool {
        self.veils[0].is_none() && self.vision.as_ref().is_some_and(|vision| vision.is_bare_up)
    }

    pub fn is_bare_down(&self) -> bool {
        self.veils[1].is_none() && self.vision.as_ref().is_some_and(|vision| vision.is_bare_down && !vision.looks())
    }

    /// When it is time for the next part of the first message, or if there is none, to wonder about the server.
    pub fn next_time(&mut self, now: u64) -> u64 {
        if self.until == 0 {
            self.until = now + PATIENCE;
        }
        if self.parts.is_empty() { self.until } else { self.next }
    }

    /// Whether the server does not answer.
    pub fn is_late(&self, now: u64) -> bool {
        self.seal.is_none() && self.until != 0 && now >= self.until
    }

    /// Takes at most `room` bytes of that part.
    pub fn next_part(&mut self, now: u64, room: usize) -> Vec<u8> {
        let Some((part, pause)) = self.parts.front_mut() else { return Vec::new() };
        let rest = part.split_off(room.min(part.len()));
        if !rest.is_empty() {
            return mem::replace(part, rest);
        }
        self.next = now + *pause;
        self.parts.pop_front().map_or_else(Vec::new, |(part, _)| part)
    }

    /// How many bytes of an app fit into `room` behind `front`, with everything that is around them.
    pub fn fit(&self, room: usize, front: usize) -> usize {
        // Vision puts blocks around it, and noise behind the last one.
        let (more, around) =
            if self.vision.as_ref().is_some_and(|vision| vision.pads()) { (1700, AROUND + 6) } else { (0, AROUND) };
        let room = room.saturating_sub(self.before.len() + more);
        let (full, rest) = (room / (PART + around), room % (PART + around));
        (full * PART + rest.saturating_sub(around)).saturating_sub(front)
    }

    /// Encrypts `data` of an app behind `front`.
    pub fn write(&mut self, mut front: Vec<u8>, data: &[u8], dice: impl FnMut() -> u64) -> Vec<u8> {
        match &mut self.words {
            Some(words) if words.len() + data.len() <= WORDS => words.extend_from_slice(data),
            words => *words = None,
        }
        let mut out = mem::take(&mut self.before);
        let mut rest = data;
        let mut is_bare = false;
        if let Some(vision) = &mut self.vision {
            if vision.pads() && !(front.is_empty() && data.is_empty()) {
                let done = vision.write(data, &mut front, dice);
                rest = &data[done..];
                self.seal(&front, &[], &mut out);
                front.clear();
            }
            is_bare = self.vision.as_ref().is_some_and(|vision| vision.is_bare_up);
        }
        if !is_bare {
            self.seal(&front, rest, &mut out);
            return out;
        }
        let start = out.len();
        out.extend_from_slice(rest);
        if let Some(veil) = &mut self.veils[0] {
            veil.pass(&mut out[start..], true);
        }
        out
    }

    /// Adds records with what is in `first` and `second`.
    fn seal(&mut self, mut first: &[u8], mut second: &[u8], out: &mut Vec<u8>) {
        let Some(half) = &mut self.seal else { return };
        let all = first.len() + second.len();
        out.reserve(all + all.div_ceil(PART) * AROUND);
        while !first.is_empty() || !second.is_empty() {
            let (one, rest) = first.split_at(first.len().min(PART));
            let (other, end) = second.split_at(second.len().min(PART - one.len()));
            (first, second) = (rest, end);
            let mut head = [DATA, 3, 3, 0, 0];
            head[3..].copy_from_slice(&number(one.len() + other.len() + TAG));
            let start = out.len();
            out.extend_from_slice(&head);
            out.extend_from_slice(one);
            out.extend_from_slice(other);
            half.seal(&head, out, start + HEAD);
            if let Some(veil) = &mut self.veils[0] {
                veil.noise.apply(&mut out[start..start + HEAD]);
            }
        }
    }

    /// Takes a part of what the server has sent, until there is something in it. None if more is needed.
    pub fn read(&mut self, data: &mut &[u8]) -> Result<Option<Found>> {
        loop {
            let wanted = match self.stage {
                Stage::Keys => THEIRS + TAG,
                Stage::Ticket => TICKET + TAG + LENGTH,
                Stage::Padding(size) => size,
                Stage::Random => 16,
                Stage::Head => HEAD,
                Stage::Body(head) => size(&head).unwrap_or_else(|size| size),
            };
            let (part, rest) = data.split_at(data.len().min(wanted - self.kept.len()));
            self.kept.reserve_exact(wanted - self.kept.len());
            self.kept.extend_from_slice(part);
            *data = rest;
            if self.kept.len() < wanted {
                return Ok(None);
            }
            let kept = mem::take(&mut self.kept);
            if let Some(found) = self.take(kept)? {
                return Ok(Some(found));
            }
        }
    }

    fn take(&mut self, mut kept: Vec<u8>) -> Result<Option<Found>> {
        match self.stage {
            Stage::Keys => {
                let opening = self.opening.take().context("nobody has asked for keys")?;
                // It is the only message with this number.
                let last = Nonce::assume_unique_for_key([0xff; 12]);
                open(&opening.half.key, last, &[], &mut kept)?;
                let (text, key) = kept.split_at(KEM_TEXT);
                let first = opening.kem.decapsulate_slice(text).ok().context("the server sends a wrong key")?;
                self.secret = [&first[..], &exchange(opening.secret, key)?, &self.secret].concat();
                self.seal = Some(Half::new(&opening.public, &self.secret));
                self.open = Some(Half::new(&kept, &self.secret));
                self.stage = Stage::Ticket;
            }
            Stage::Ticket => {
                let half = self.open.as_mut().context("there is no key")?;
                let mut length = kept.split_off(TICKET + TAG);
                half.open(&[], &mut kept)?;
                half.open(&[], &mut length)?;
                let ticket: [u8; TICKET] = kept[..].try_into()?;
                let seconds = u16::from_be_bytes([ticket[0], ticket[1]]);
                if self.config.keeps && seconds > 0 {
                    let secret = self.secret[..2 * KEY].try_into()?;
                    let until = sys::time() + u64::from(seconds) * 1000;
                    *self.config.ticket.borrow_mut() = Some(Ticket { secret, ticket, until });
                }
                let start = self.start;
                self.hide(0, &start);
                self.hide(1, &ticket);
                self.stage = Stage::Padding(usize::from(u16::from_be_bytes([length[0], length[1]])));
                return Ok(Some(Found::Ready));
            }
            Stage::Padding(_) => {
                self.open.as_mut().context("there is no key")?.open(&[], &mut kept)?;
                self.stage = Stage::Head;
            }
            Stage::Random => {
                self.open = Some(Half::new(&kept, &self.secret));
                self.hide(1, &kept[..].try_into()?);
                self.stage = Stage::Head;
            }
            Stage::Head => {
                if let Some(veil) = &mut self.veils[1] {
                    veil.noise.apply(&mut kept);
                }
                let head = kept[..].try_into()?;
                if size(&head).is_err() {
                    ensure!(self.words.is_some() || self.is_with_ticket(), "the server sends a wrong record");
                    let mut known = self.config.ticket.borrow_mut();
                    if known.as_ref().is_some_and(|known| self.secret.starts_with(&known.secret)) {
                        *known = None;
                    }
                    return Err(Refused.into());
                }
                self.stage = Stage::Body(head);
            }
            Stage::Body(head) => {
                self.open.as_mut().context("there is no key")?.open(&head, &mut kept)?;
                self.words = None;
                self.stage = Stage::Head;
                return Ok(Some(Found::Data(kept)));
            }
        }
        Ok(None)
    }

    /// Whether the server has to show that it knows our ticket.
    fn is_with_ticket(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.number == 0)
    }

    /// Shows what the server sends without this encryption. None if there is nothing to do for that.
    pub fn unveil(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let veil = self.veils[1].as_mut()?;
        let mut data = data.to_vec();
        veil.pass(&mut data, false);
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number_of(text: &str) -> usize {
        Config::read(text).map_or(0, |config| config.keys.len())
    }

    #[test]
    fn settings_are_understood() {
        let plain = "a".repeat(43);
        let kem =
            crate::conn::base64(&DecapsulationKey::from_seed([7; 64].into()).encapsulation_key().to_bytes(), true);
        assert_eq!(number_of(&format!("mlkem768x25519plus.native.0rtt.{plain}")), 1);
        assert_eq!(number_of(&format!("mlkem768x25519plus.random.1rtt.100-35-50.75-0-111.{plain}.{kem}")), 2);
        for wrong in ["", ".100-34-50", ".99-111-222", ".100-1", ".100-111-65600", ".x-1-2"] {
            let text = if wrong.is_empty() {
                "mlkem768x25519plus.native.0rtt".into()
            } else {
                format!("mlkem768x25519plus.native.0rtt{wrong}.{plain}")
            };
            assert!(Config::read(&text).is_err(), "{text}");
        }
        assert!(Config::read(&format!("mlkem768x25519plus.native.2rtt.{plain}")).is_err());
        assert!(Config::read(&format!("mlkem768x25519plus.other.0rtt.{plain}")).is_err());
        assert!(Config::read(&format!("mlkem768x25519plus.native.0rtt.{plain}.abc")).is_err());
    }

    fn made(way: &str) -> Crypt {
        let text = format!("mlkem768x25519plus.{way}.0rtt.{}", crate::conn::base64(&public([5; 32]), true));
        Crypt::new(&Rc::new(Config::read(&text).unwrap()), None, || 3).unwrap()
    }

    #[test]
    fn the_first_message_has_parts() {
        let mut crypt = made("native");
        let all: usize = crypt.parts.iter().map(|(part, _)| part.len()).sum();
        // The start, a key, a length, our keys, and the noise.
        let front = 16 + KEY + LENGTH + OURS + TAG;
        assert!((front + 111..=front + 1111 + 3333).contains(&all), "{all}");
        assert!(!crypt.is_ready());
        assert_eq!(crypt.next_time(5), 0);
        let (first, pause) = crypt.parts[0].clone();
        let parts = [crypt.next_part(5, 1000), crypt.next_part(5, 100_000)];
        assert_eq!((parts[0].len(), parts.concat()), (1000, first));
        assert_eq!(crypt.next_time(5), 5 + pause);
    }

    #[test]
    fn records_fit_into_their_room() {
        let ready = || Crypt { before: vec![1; 98], seal: Some(Half::new(b"1", b"2")), ..made("native") };
        for room in [200, 8000, 8300, 8400, 100_000] {
            let mut crypt = ready();
            let size = crypt.fit(room, 30);
            let made = crypt.write(vec![0; 30], &vec![0; size], || 0).len();
            assert!(made <= room && made + AROUND + 1 >= room, "{made} {room}");
        }
        // Also with Vision, whatever it does with something that looks like TLS or not.
        for start in [&b"GET /"[..], &[DATA, 3, 3, 0x40, 0], &[22, 3, 1, 2, 0, 1]] {
            for room in [2000, 8000, 17_000, 17_300, 250_000] {
                let mut crypt =
                    Crypt { vision: Some(Box::new(Vision::new([7; 16], crate::config::Vision::SEED))), ..ready() };
                let mut data = vec![0; crypt.fit(room, 30)];
                let count = data.len().min(start.len());
                data[..count].copy_from_slice(&start[..count]);
                let made = crypt.write(vec![0; 30], &data, || 499).len();
                assert!(made <= room && made + 2000 >= room, "{made} {room}");
            }
        }
    }

    /// Both sides of the encryption, with the keys of the other side.
    #[test]
    fn records_survive_also_with_a_veil() {
        for way in [Way::Native, Way::Random] {
            let secret = [9; 96];
            let side = |ours: &[u8], theirs: &[u8]| {
                let mut side = made(if way == Way::Random { "random" } else { "native" });
                (side.secret, side.parts, side.opening) = (secret.to_vec(), VecDeque::new(), None);
                (side.seal, side.open) = (Some(Half::new(ours, &secret)), Some(Half::new(theirs, &secret)));
                side.hide(0, ours.first_chunk().unwrap());
                side.hide(1, theirs.first_chunk().unwrap());
                side.stage = Stage::Head;
                side
            };
            let (mut client, mut server) = (side(&[1; 16], &[2; 16]), side(&[2; 16], &[1; 16]));
            let data: Vec<u8> = (0..20_000).map(|at| (at % 251) as u8).collect();
            let sent = client.write(b"front".to_vec(), &data, || 0);
            assert_eq!(sent.len(), 20_005 + 3 * AROUND);
            assert_eq!(sent.starts_with(&[DATA, 3, 3]), way == Way::Native);
            let mut heard = Vec::new();
            for part in sent.chunks(777) {
                let mut part = part;
                while let Some(found) = server.read(&mut part).unwrap() {
                    let Found::Data(data) = found else { panic!() };
                    heard.extend_from_slice(&data);
                }
            }
            assert_eq!(heard, [b"front", &data[..]].concat());
        }
    }

    /// What follows without this encryption are records of an app, cut anywhere.
    #[test]
    fn a_veil_finds_the_headers_of_others() {
        let data = [&[DATA, 3, 3, 0, 20][..], &[7; 20], &[DATA, 3, 3, 0, 3], &[8; 3], b"GET / HTTP/1.1"].concat();
        let veil = || Veil::new(Noise::new(&[1; 32], &[2; 16]));
        for size in [1, 3, 5, 7, 100] {
            let (mut hides, mut shows) = (veil(), veil());
            let mut all = data.clone();
            all.chunks_mut(size).for_each(|part| hides.pass(part, true));
            assert_eq!(all[5..25], data[5..25]);
            assert_eq!(all[30..33], data[30..33]);
            assert!(all[..5] != data[..5] && all[25..30] != data[25..30]);
            all.chunks_mut(size + 1).for_each(|part| shows.pass(part, false));
            assert_eq!(all, data);
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        let config = |way: &str| {
            let text = format!("mlkem768x25519plus.{way}.0rtt.{}", crate::conn::base64(&public([5; 32]), true));
            Rc::new(Config::read(&text).unwrap())
        };
        // What a server says comes with keys. Only the heads of its records can be changed unnoticed.
        for config in [config("native"), config("random")] {
            let mut half = Half::new(b"1", b"2");
            let mut all = Vec::new();
            for text in [&b"hello"[..], b"world"] {
                let start = all.len();
                let head = [&[DATA, 3, 3][..], &number(text.len() + TAG)].concat();
                all.extend_from_slice(&head);
                all.extend_from_slice(text);
                half.seal(&head, &mut all, start + HEAD);
            }
            crate::nonsense::feed(300, &[&all], |data| {
                let mut crypt = Crypt::new(&config, None, || 3).unwrap();
                (crypt.stage, crypt.open) = (Stage::Head, Some(Half::new(b"1", b"2")));
                let mut data = data;
                while let Ok(Some(_)) = crypt.read(&mut data) {}
            });
        }
    }
}
