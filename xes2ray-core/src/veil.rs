//! What datagrams look like from outside. Each mask turns them into something else, or adds some of its own.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::mem;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::digest::{SHA256, digest};
use serde_json::Value;

use crate::blake2;
use crate::config::{hex, list, number, only, range, text};
use crate::fake::{Distances, Way};
use crate::handshake::random;
use crate::line::Hop;
use crate::mask::{Dice, Piece};
use crate::sniff;
use crate::sudoku::Sudoku;
use crate::tls::TAG;
use crate::words::{self, Item, Memory, bytes};

/// What a password is mixed with in front of each datagram.
const SALT: usize = 8;
/// In front of a part of a datagram, how long somebody waits for the others, and of how many datagrams there may
/// be parts.
const HEAD: usize = 5;
const LATE: Duration = Duration::from_secs(8);
const OPEN: usize = 8;
/// A greeting without an answer is said again after that. One with an answer counts for so long.
const AGAIN: Duration = Duration::from_secs(1);
const GREETED: Duration = Duration::from_secs(5);
/// How many datagrams wait for the answer.
const HELD: usize = 128;
/// So many of our own words are remembered, as the answers to them are still on their way.
const RECENT: usize = 64;
/// The most that goes out as one.
const MOST: usize = 60_000;

/// In front of the data, so that it looks like another protocol.
enum Head {
    /// Up to the end of a question. The first two bytes are its number.
    Dns(Vec<u8>),
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

impl Head {
    fn read(name: &str, value: &str) -> Result<Self> {
        Ok(match name {
            "dns" => {
                let mut question = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                for label in (if value.is_empty() { "www.baidu.com" } else { value }).split('.') {
                    ensure!(label.len() < 64, "mkcp-legacy.value is no name");
                    question.push(label.len() as u8);
                    question.extend_from_slice(label.as_bytes());
                }
                ensure!(question.len() < 256, "mkcp-legacy.value is too long");
                question.extend_from_slice(&[0, 0, 1, 0, 1]);
                Self::Dns(question)
            }
            "dtls" => Self::Dtls,
            "srtp" => Self::Srtp,
            "utp" => Self::Utp,
            "wechat" => Self::Wechat,
            "wireguard" => Self::Wireguard,
            _ => bail!("mkcp-legacy.header {name} does not exist"),
        })
    }

    fn size(&self) -> usize {
        match self {
            Self::Dns(question) => question.len(),
            Self::Dtls | Self::Wechat => 13,
            Self::Srtp | Self::Utp | Self::Wireguard => 4,
        }
    }

    /// Writes the one for the datagram with this number, which begins with 0. Its length is only a claim.
    fn write(&self, (number, length): &mut (u32, u16), dice: &mut Dice, out: &mut Vec<u8>) {
        match self {
            Self::Dns(question) => {
                out.extend_from_slice(&(dice.roll() as u16).to_be_bytes());
                out.extend_from_slice(&question[2..]);
            }
            Self::Dtls => {
                out.extend_from_slice(&[23, 254, 253, 0, 0, 0, 0]);
                out.extend_from_slice(&number.to_be_bytes());
                out.extend_from_slice(&length.to_be_bytes());
                *length = if *length > 83 { *length - 33 } else { *length + 17 };
            }
            Self::Srtp => {
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&(number.wrapping_add(1) as u16).to_be_bytes());
            }
            Self::Utp => out.extend_from_slice(&[0; 4]),
            Self::Wechat => {
                out.extend_from_slice(&[0xa1, 8]);
                out.extend_from_slice(&number.wrapping_add(1).to_be_bytes());
                out.extend_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Wireguard => out.extend_from_slice(&[4, 0, 0, 0]),
        }
        *number = number.wrapping_add(1);
    }
}

/// A part of what noise says.
enum Bit {
    Fixed(Vec<u8>),
    /// So many bytes: any, or letters, or digits.
    Random((u64, u64), (u64, u64)),
    Letters((u64, u64)),
    Digits((u64, u64)),
    /// Seconds since 1970, how many of these there were, and a number that nobody can foretell.
    Time,
    Count,
    Nonce,
}

/// Something that is sent before the first datagram, and the milliseconds to wait after it.
struct Noise {
    bits: Vec<Bit>,
    pause: (u64, u64),
}

impl Noise {
    fn read(value: &Value) -> Result<Self> {
        only(value, "noise", &["rand", "randRange", "type", "packet", "delay"])?;
        let ordered = |(from, to): (u64, u64)| (from.min(to), from.max(to));
        let (size, packet) = (ordered(range(&value["rand"], (0, 0))?), &value["packet"]);
        let bits = if text(&value["type"], "").eq_ignore_ascii_case("exp") {
            Self::expression(packet.as_str().context("noise.packet must be a text")?).context("noise.packet")?
        } else if size.1 > 0 {
            ensure!(packet.is_null() && size.1 <= 9000, "noise.rand is for something without a packet, up to 9000");
            let numbers = ordered(range(&value["randRange"], (0, 255))?);
            ensure!(numbers.1 < 256, "noise.randRange ends with 255");
            vec![Bit::Random(size, numbers)]
        } else {
            vec![Bit::Fixed(bytes(packet, &value["type"])?)]
        };
        let pause = ordered(range(&value["delay"], (0, 0))?);
        Ok(Self { bits, pause: (pause.0.min(60_000), pause.1.min(60_000)) })
    }

    /// Reads something like `<b 0x1234><r 10-20>`.
    fn expression(text: &str) -> Result<Vec<Bit>> {
        let (mut bits, mut rest) = (Vec::new(), text.trim());
        while !rest.is_empty() {
            let (one, after) = rest
                .strip_prefix('<')
                .and_then(|rest| rest.split_once('>'))
                .with_context(|| format!("nobody knows what {rest} is"))?;
            let one = one.trim();
            let (key, value) = one.split_once(char::is_whitespace).unwrap_or((one, ""));
            let size = || -> Result<_> {
                let (from, to) = range(&value.trim().into(), (0, 0))?;
                ensure!(from <= to && to > 0 && to <= 9000, "<{one}> needs a size up to 9000");
                Ok((from, to))
            };
            bits.push(match key {
                "b" => {
                    let digits: String = value.split_whitespace().collect();
                    let digits = digits.trim_start_matches("0x").trim_start_matches("0X");
                    ensure!(!digits.is_empty(), "<b> needs bytes");
                    Bit::Fixed(hex(digits)?)
                }
                "r" => Bit::Random(size()?, (0, 255)),
                "rc" => Bit::Letters(size()?),
                "rd" => Bit::Digits(size()?),
                "t" if value.is_empty() => Bit::Time,
                "c" if value.is_empty() => Bit::Count,
                "n" if value.is_empty() => Bit::Nonce,
                _ => bail!("nobody knows what <{one}> is"),
            });
            rest = after.trim_start();
        }
        ensure!(!bits.is_empty(), "there is nothing in it");
        Ok(bits)
    }

    fn make(&self, count: &mut u32, dice: &mut Dice) -> Piece {
        let mut out = Vec::new();
        for bit in &self.bits {
            let mut many = |size, make: &dyn Fn(&mut Dice) -> u8| {
                for _ in 0..dice.between(size) {
                    out.push(make(dice));
                }
            };
            match bit {
                Bit::Fixed(data) => out.extend_from_slice(data),
                Bit::Random(size, numbers) => many(*size, &|dice| dice.between(*numbers) as u8),
                Bit::Letters(size) => many(*size, &|dice| {
                    let letter = dice.between((0, 51)) as u8;
                    if letter < 26 { b'a' + letter } else { b'A' + letter - 26 }
                }),
                Bit::Digits(size) => many(*size, &|dice| b'0' + dice.between((0, 9)) as u8),
                Bit::Time => {
                    let time = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
                    out.extend_from_slice(&(time.as_secs() as u32).to_be_bytes());
                }
                Bit::Count => {
                    *count = count.wrapping_add(1);
                    out.extend_from_slice(&count.to_be_bytes());
                }
                Bit::Nonce => many((8, 8), &|dice| dice.roll() as u8),
            }
        }
        (out, dice.between(self.pause))
    }
}

enum Veil {
    Head(Head),
    /// A checksum and the length in front of it all, hidden by what is before each byte.
    Sum,
    Key(Box<LessSafeKey>),
    /// A password. If there are sizes, datagrams with a long header of QUIC go out in parts that are so long.
    Salt(Vec<u8>, Option<(u64, u64)>),
    Sudoku(Box<Sudoku>),
    /// What we say in front of each datagram, and what the server says there.
    Words(Vec<Item>, Vec<Item>),
    /// The same as datagrams of their own, before all others.
    Greeting(Vec<Item>, Vec<Item>),
    /// It is sent once more if there was nothing for so many seconds.
    Noise(Vec<Noise>, (u64, u64)),
}

/// First packets of QUIC with another name, for those on the way who only look at the first one.
pub struct Fake {
    pub name: String,
    pub count: u64,
    pub way: Way,
    /// How many routers hand them on, if that does not have to be found out.
    pub hops: Option<u8>,
    /// The milliseconds between them and the first real datagram.
    pub pause: (u64, u64),
    /// How far the servers are away.
    pub known: RefCell<Distances>,
}

impl Fake {
    fn read(settings: &Value) -> Result<Self> {
        only(settings, "fakequic", &["sni", "way", "count", "ttl", "delay"])?;
        let name = text(&settings["sni"], "").trim_end_matches('.').to_ascii_lowercase();
        ensure!(sniff::is_name(&name), "fakequic.sni must be the name of a site");
        let (count, hops) = (number(&settings["count"], 1)?, number(&settings["ttl"], 0)?);
        ensure!((1..=16).contains(&count), "fakequic.count must be between 1 and 16");
        let hops = u8::try_from(hops).ok().context("fakequic.ttl must be between 1 and 255")?;
        let (from, to) = range(&settings["delay"], (0, 0))?;
        ensure!(from <= to && to <= 1000, "fakequic.delay must be at most 1000");
        let wanted = text(&settings["way"], "ttl");
        let way = Way::read(wanted, &[Way::Whole, Way::Short, Way::Broken]);
        let way = way.with_context(|| format!("fakequic.way {wanted} does not exist"))?;
        let hops = (hops > 0).then_some(hops);
        Ok(Self { name, way, count, hops, pause: (from, to), known: RefCell::default() })
    }
}

/// All masks of a server. The first one is closest to the data.
pub struct Plan {
    veils: Vec<Veil>,
    /// What is said before everything else. No mask changes that.
    pub fake: Option<Fake>,
    /// Where the datagrams go, if that changes.
    pub hop: Option<Hop>,
}

impl Plan {
    /// None if they look like what they are.
    pub fn read(value: &Value) -> Result<Option<Rc<Self>>> {
        let mut made = Self { veils: Vec::new(), fake: None, hop: None };
        for one in list(value) {
            only(one, "finalmask.udp", &["type", "settings"])?;
            ensure!(made.hop.is_none(), "finalmask.udp: udphop must be the last one");
            let settings = &one["settings"];
            match one["type"].as_str().unwrap_or_default().to_lowercase().as_str() {
                "udphop" => made.hop = Some(Hop::read(settings)?),
                _ if made.fake.is_some() => bail!("finalmask.udp: only udphop can come after fakequic"),
                "fakequic" => made.fake = Some(Fake::read(settings)?),
                name => made.veils.push(Veil::read(name, settings)?),
            }
        }
        Ok((!made.veils.is_empty() || made.fake.is_some() || made.hop.is_some()).then(|| Rc::new(made)))
    }

    /// How much longer a datagram gets. None if that is not always the same.
    pub fn growth(&self) -> Option<usize> {
        self.veils.iter().map(Veil::growth).sum()
    }
}

impl Veil {
    fn read(name: &str, settings: &Value) -> Result<Self> {
        Ok(match name {
            "mkcp-legacy" => {
                only(settings, name, &["header", "value"])?;
                let value = text(&settings["value"], "");
                match text(&settings["header"], "").to_lowercase().as_str() {
                    "" if value.is_empty() => Self::Sum,
                    "" => {
                        let key = digest(&SHA256, value.as_bytes());
                        let key = UnboundKey::new(&AES_128_GCM, &key.as_ref()[..16]);
                        Self::Key(Box::new(LessSafeKey::new(key.expect("a key of the right size"))))
                    }
                    header => Self::Head(Head::read(header, value)?),
                }
            }
            "salamander" => {
                only(settings, name, &["password", "packetSize"])?;
                let password = text(&settings["password"], "").as_bytes().to_vec();
                ensure!(password.len() >= 4, "salamander.password needs at least 4 bytes");
                let sizes = range(&settings["packetSize"], (0, 0))?;
                let is_right = sizes.1 == 0 || 0 < sizes.0 && sizes.0 <= sizes.1 && sizes.1 <= 2048;
                ensure!(is_right, "salamander.packetSize must be between 1 and 2048");
                Self::Salt(password, (sizes.1 > 0).then_some(sizes))
            }
            "sudoku" => Self::Sudoku(Box::new(Sudoku::read(settings)?)),
            "header-custom" => {
                only(settings, name, &["mode", "client", "server"])?;
                let side =
                    |name: &str| -> Result<Vec<_>> { list(&settings[name]).map(Item::read).collect::<Result<_>>() };
                let (ours, theirs) = (side("client")?, side("server")?);
                match text(&settings["mode"], "").to_lowercase().as_str() {
                    "" | "prefix" => Self::Words(ours, theirs),
                    "standalone" => Self::Greeting(ours, theirs),
                    mode => bail!("header-custom.mode {mode} does not exist"),
                }
            }
            "noise" => {
                only(settings, name, &["noise", "reset", "script"])?;
                ensure!(text(&settings["script"], "").is_empty(), "noise.script is not supported");
                let all = list(&settings["noise"]).map(Noise::read).collect::<Result<_>>()?;
                Self::Noise(all, range(&settings["reset"], (0, 0))?)
            }
            other => bail!("finalmask.udp {other} is not supported"),
        })
    }

    fn growth(&self) -> Option<usize> {
        match self {
            Self::Head(head) => Some(head.size()),
            Self::Sum => Some(6),
            Self::Key(_) => Some(NONCE_LEN + TAG),
            Self::Salt(..) => Some(SALT),
            Self::Sudoku(_) => None,
            Self::Words(ours, _) => words::length(ours),
            Self::Greeting(..) | Self::Noise(..) => Some(0),
        }
    }
}

/// Parts of a datagram, as far as they have come.
struct Parts {
    number: u8,
    all: Vec<Option<BytesMut>>,
    until: Instant,
}

/// What has to be remembered for a mask.
enum Layer {
    Plain,
    /// How many datagrams there were, and how long the next one claims to be.
    Count((u32, u16)),
    Parts(u8, Vec<Parts>),
    /// What was said in front of the last datagrams, the latest first.
    Words(VecDeque<Memory>),
    Greeting(Box<Greeting>),
    /// When it is time for new noise, and how often something in it was counted.
    Noise(Option<Instant>, u32),
}

/// Words that need an answer before anything else is sent.
struct Greeting {
    memory: Memory,
    /// When it was said, if nobody has answered yet, and when somebody has.
    asked: Option<Instant>,
    answered: Option<Instant>,
    waiting: Vec<Piece>,
}

/// Turns `data` into something else, or back.
fn turn(password: &[u8], salt: &[u8], data: &mut [u8]) {
    let total = password.len() + salt.len();
    let key = if total <= 256 {
        let mut buf = [0u8; 256];
        buf[..password.len()].copy_from_slice(password);
        buf[password.len()..total].copy_from_slice(salt);
        blake2::hash(&buf[..total])
    } else {
        blake2::hash(&[password, salt].concat())
    };
    for part in data.chunks_mut(key.len()) {
        let len = part.len();
        let (chunks, tail) = part.as_chunks_mut::<8>();
        let (kchunks, ktail) = key[..len].as_chunks::<8>();
        for (dst, src) in chunks.iter_mut().zip(kchunks) {
            *dst = (u64::from_ne_bytes(*dst) ^ u64::from_ne_bytes(*src)).to_ne_bytes();
        }
        for (dst, src) in tail.iter_mut().zip(ktail) {
            *dst ^= *src;
        }
    }
}

/// FNV-1a.
fn sum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5, |sum, byte| (sum ^ u32::from(*byte)).wrapping_mul(0x0100_0193))
}

/// Cuts a datagram into parts for which the server waits.
fn cut(data: &[u8], number: u8, sizes: (u64, u64), dice: &mut Dice) -> Vec<Vec<u8>> {
    let count = dice.between((2, 8)) as usize;
    let each = data.len() / count;
    let part = |at: usize| {
        let part = if at + 1 == count { &data[at * each..] } else { &data[at * each..(at + 1) * each] };
        let least = (SALT + HEAD + part.len()) as u64;
        // Together with everything around it the size is one of those that somebody wants.
        let extra = if least > sizes.1 { 0 } else { dice.between((sizes.0.max(least), sizes.1)) - least };
        let mut out = vec![0x80, number, (at << 4 | count) as u8, (extra >> 8) as u8, extra as u8];
        out.resize(HEAD + extra as usize, 0);
        dice.fill(&mut out[HEAD..]);
        out.extend_from_slice(part);
        out
    };
    (0..count).map(part).collect()
}

impl Layer {
    fn new(veil: &Veil, own: SocketAddr, peer: SocketAddr) -> Self {
        match veil {
            Veil::Head(_) => Self::Count((0, 0)),
            Veil::Salt(_, Some(_)) => Self::Parts(0, Vec::new()),
            Veil::Words(..) => Self::Words([Memory::new(own, peer)].into()),
            Veil::Greeting(..) => Self::Greeting(Box::new(Greeting {
                memory: Memory::new(own, peer),
                asked: None,
                answered: None,
                waiting: Vec::new(),
            })),
            Veil::Noise(..) => Self::Noise(None, 0),
            Veil::Sum | Veil::Key(_) | Veil::Salt(_, None) | Veil::Sudoku(_) => Self::Plain,
        }
    }

    /// Adds what becomes of a datagram to `out`. `None` if it gets lost, or waits.
    fn hide(&mut self, veil: &Veil, data: Vec<u8>, now: Instant, dice: &mut Dice, out: &mut Vec<Piece>) -> Option<()> {
        let with = |front: usize| {
            let mut out = Vec::with_capacity(front + data.len() + TAG);
            out.resize(front, 0);
            out.extend_from_slice(&data);
            out
        };
        let made = match (veil, self) {
            (Veil::Head(head), Self::Count(count)) => {
                let mut made = Vec::with_capacity(head.size() + data.len());
                head.write(count, dice, &mut made);
                made.extend_from_slice(&data);
                made
            }
            (Veil::Sum, _) => {
                let mut made = with(6);
                made[4..6].copy_from_slice(&(data.len() as u16).to_be_bytes());
                let sum = sum(&made[4..]);
                made[..4].copy_from_slice(&sum.to_be_bytes());
                for at in 4..made.len() {
                    made[at] ^= made[at - 4];
                }
                made
            }
            (Veil::Key(key), _) => {
                let (mut made, nonce) = (with(NONCE_LEN), random::<NONCE_LEN>().ok()?);
                made[..NONCE_LEN].copy_from_slice(&nonce);
                let nonce = Nonce::assume_unique_for_key(nonce);
                let tag = key.seal_in_place_separate_tag(nonce, Aad::empty(), &mut made[NONCE_LEN..]).ok()?;
                made.extend_from_slice(tag.as_ref());
                made
            }
            (Veil::Salt(password, sizes), layer) => {
                let mut salted = |mut data: Vec<u8>, dice: &mut Dice| {
                    let mut salt = [0; SALT];
                    dice.fill(&mut salt);
                    turn(password, &salt, &mut data);
                    data.splice(0..0, salt);
                    out.push((data, 0));
                };
                if let (Some(sizes), Self::Parts(number, _)) = (sizes, layer)
                    && data.first().is_some_and(|first| first & 0x80 != 0)
                {
                    *number = number.wrapping_add(1);
                    for part in cut(&data, *number, *sizes, dice) {
                        salted(part, dice);
                    }
                } else {
                    salted(data, dice);
                }
                return Some(());
            }
            (Veil::Sudoku(sudoku), _) => sudoku.hide(&data, dice),
            (Veil::Words(ours, _), Self::Words(recent)) => {
                let mut memory = recent.front()?.clone();
                let mut made = words::say(ours, &mut memory, dice).ok()?;
                if words::remembers(ours) {
                    recent.push_front(memory);
                    recent.truncate(RECENT);
                }
                made.extend_from_slice(&data);
                made
            }
            (Veil::Greeting(ours, _), Self::Greeting(greeting)) => {
                greeting.greet(ours, now, dice, out);
                if greeting.answered.is_none() {
                    if greeting.waiting.len() < HELD {
                        greeting.waiting.push((data, 0));
                    }
                    return None;
                }
                data
            }
            (Veil::Noise(all, reset), Self::Noise(until, count)) => {
                if until.is_none_or(|until| reset.1 > 0 && now > until) {
                    out.extend(all.iter().map(|noise| noise.make(count, dice)));
                }
                *until = Some(now + Duration::from_secs(dice.between(*reset).min(1 << 20)));
                data
            }
            _ => return None,
        };
        out.push((made, 0));
        Some(())
    }

    /// Finds what is in a datagram of the server. None if nothing is, or something is still missing.
    fn show(&mut self, veil: &Veil, mut data: BytesMut, now: Instant) -> Option<BytesMut> {
        match (veil, self) {
            (Veil::Head(head), _) => (data.len() >= head.size()).then(|| data.split_off(head.size())),
            (Veil::Sum, _) => {
                for at in (4..data.len()).rev() {
                    data[at] ^= data[at - 4];
                }
                let (told, rest) = data.split_first_chunk()?;
                let size = usize::from(u16::from_be_bytes(*rest.first_chunk()?));
                (sum(rest) == u32::from_be_bytes(*told) && rest.len() == size + 2).then(|| data.split_off(6))
            }
            (Veil::Key(key), _) => {
                let nonce = Nonce::assume_unique_for_key(*data.first_chunk()?);
                let mut data = data.split_off(NONCE_LEN);
                let size = key.open_in_place(nonce, Aad::empty(), &mut data).ok()?.len();
                data.truncate(size);
                Some(data)
            }
            (Veil::Salt(password, _), layer) => {
                if data.len() < SALT {
                    return None;
                }
                let salt = data.split_to(SALT);
                turn(password, &salt, &mut data);
                match layer {
                    Self::Parts(_, open) if data.first().is_some_and(|first| first & 0x80 != 0) => {
                        join(open, data, now)
                    }
                    _ => Some(data),
                }
            }
            (Veil::Sudoku(sudoku), _) => sudoku.show(&data).map(|data| BytesMut::from(&data[..])),
            (Veil::Words(_, theirs), Self::Words(recent)) => {
                // It may be the answer to something that was said some time ago.
                let (size, memory) = recent.iter().find_map(|memory| {
                    let mut memory = memory.clone();
                    words::hear(theirs, &data, &mut memory).map(|size| (size, memory))
                })?;
                recent.front_mut()?.learn(&memory, theirs);
                Some(data.split_off(size))
            }
            (Veil::Greeting(_, theirs), Self::Greeting(greeting)) => {
                let mut memory = greeting.memory.clone();
                if words::hear(theirs, &data, &mut memory) != Some(data.len()) {
                    return Some(data);
                }
                // Another answer to the same words is not for us, either.
                (greeting.memory, greeting.answered, greeting.asked) = (memory, Some(now), None);
                None
            }
            _ => Some(data),
        }
    }
}

impl Greeting {
    /// Says it if that is necessary.
    fn greet(&mut self, ours: &[Item], now: Instant, dice: &mut Dice, out: &mut Vec<Piece>) {
        let is_old = self.answered.is_none_or(|at| now >= at + GREETED);
        if is_old
            && self.asked.is_none_or(|at| now >= at + AGAIN)
            && let Ok(words) = words::say(ours, &mut self.memory, dice)
        {
            out.push((words, 0));
            self.asked = Some(now);
        }
    }
}

/// Takes one more part of a datagram. Returns the whole one if that was the last.
fn join(open: &mut Vec<Parts>, mut data: BytesMut, now: Instant) -> Option<BytesMut> {
    let head: [u8; HEAD] = *data.first_chunk()?;
    let (number, at, count) = (head[1], usize::from(head[2] >> 4), usize::from(head[2] & 15));
    let extra = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if !(2..=8).contains(&count) || at >= count || data.len() < HEAD + extra {
        return None;
    }
    let data = data.split_off(HEAD + extra);
    open.retain(|parts| parts.until > now);
    let found = open.iter().position(|parts| parts.number == number).unwrap_or_else(|| {
        if open.len() >= OPEN
            && let Some(oldest) = open.iter().enumerate().min_by_key(|(_, p)| p.until).map(|(i, _)| i)
        {
            open.swap_remove(oldest);
        }
        open.push(Parts { number, all: vec![None; count], until: now + LATE });
        open.len() - 1
    });
    let parts = &mut open[found].all;
    if parts.len() != count || parts[at].is_some() {
        return None;
    }
    parts[at] = Some(data);
    if parts.iter().any(Option::is_none) {
        return None;
    }
    let all: Vec<_> = open.swap_remove(found).all.into_iter().flatten().collect();
    Some(BytesMut::from(&all.concat()[..]))
}

/// The masks of one line, and what waits to go out.
pub struct Veils {
    plan: Rc<Plan>,
    layers: Vec<Layer>,
    queue: VecDeque<Piece>,
    dice: Dice,
}

impl Veils {
    pub fn new(plan: &Rc<Plan>, own: SocketAddr, peer: SocketAddr, seed: u64) -> Self {
        Self {
            layers: plan.veils.iter().map(|veil| Layer::new(veil, own, peer)).collect(),
            plan: plan.clone(),
            queue: VecDeque::new(),
            dice: Dice::new(seed),
        }
    }

    /// Sends datagrams through the layers from `at` on.
    fn pass(&mut self, at: usize, mut pieces: Vec<Piece>, now: Instant) {
        for (veil, layer) in self.plan.veils.iter().zip(&mut self.layers).skip(at) {
            let mut next = Vec::with_capacity(pieces.len());
            for (data, pause) in pieces {
                if layer.hide(veil, data, now, &mut self.dice, &mut next).is_some()
                    && let Some(last) = next.last_mut()
                {
                    last.1 += pause;
                }
            }
            pieces = next;
        }
        self.queue.extend(pieces);
    }

    /// Takes a datagram that is to be sent.
    pub fn hide(&mut self, data: Vec<u8>, now: Instant) {
        self.pass(0, vec![(data, 0)], now);
    }

    /// Finds the one that is in what the server has sent, if there is one.
    pub fn show(&mut self, mut data: BytesMut, now: Instant) -> Option<BytesMut> {
        let plan = self.plan.clone();
        for (at, veil) in plan.veils.iter().enumerate().rev() {
            let shown = self.layers[at].show(veil, data, now);
            if let Layer::Greeting(greeting) = &mut self.layers[at]
                && greeting.answered.is_some()
                && !greeting.waiting.is_empty()
            {
                let waiting = mem::take(&mut greeting.waiting);
                self.pass(at + 1, waiting, now);
            }
            data = shown?;
        }
        Some(data)
    }

    /// The next ones that go out, how long each of them is, and the milliseconds to wait after them. Those of the
    /// same size go together, up to `most`.
    pub fn next(&mut self, most: usize) -> Option<(Vec<u8>, usize, u64)> {
        let (mut data, mut pause) = self.queue.pop_front()?;
        let (each, mut count) = (data.len(), 1);
        while pause == 0
            && count < most
            && each > 0
            && data.len() == count * each
            && let Some((next, _)) = self.queue.front()
            && (1..=each).contains(&next.len())
            && data.len() + next.len() <= MOST
        {
            let (next, after) = self.queue.pop_front()?;
            data.extend_from_slice(&next);
            (pause, count) = (after, count + 1);
        }
        Some((data, each, pause))
    }

    pub fn plan(&self) -> Rc<Plan> {
        self.plan.clone()
    }

    /// How long to wait after what is said before everything else.
    pub fn pause(&mut self) -> u64 {
        self.plan.fake.as_ref().map_or(0, |fake| self.dice.between(fake.pause))
    }

    /// The datagram that goes out next.
    pub fn first(&self) -> Option<&[u8]> {
        self.queue.front().map(|(data, _)| &data[..])
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// When somebody has to say something again.
    pub fn deadline(&self) -> Option<Instant> {
        let asked = |layer: &Layer| match layer {
            Layer::Greeting(greeting) if !greeting.waiting.is_empty() => greeting.asked.map(|at| at + AGAIN),
            _ => None,
        };
        self.layers.iter().filter_map(asked).min()
    }

    pub fn tick(&mut self, now: Instant) {
        if self.deadline().is_none_or(|at| at > now) {
            return;
        }
        let plan = self.plan.clone();
        for (at, veil) in plan.veils.iter().enumerate() {
            if let (Veil::Greeting(ours, _), Layer::Greeting(greeting)) = (veil, &mut self.layers[at]) {
                let mut out = Vec::new();
                greeting.greet(ours, now, &mut self.dice, &mut out);
                self.pass(at + 1, out, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonsense::feed;
    use serde_json::json;

    fn veils(plan: &Value) -> Veils {
        let place = "127.0.0.1:1".parse().unwrap();
        Veils::new(&Plan::read(plan).unwrap().unwrap(), place, place, 7)
    }

    fn all(veils: &mut Veils) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| veils.next(1)).map(|(data, ..)| data).collect()
    }

    fn mask(kind: &str, settings: Value) -> Value {
        json!([{"type": kind, "settings": settings}])
    }

    #[test]
    fn what_is_hidden_can_be_shown_again() {
        let plans = [
            mask("mkcp-legacy", json!({})),
            mask("mkcp-legacy", json!({"value": "a password"})),
            mask("mkcp-legacy", json!({"header": "dns", "value": "example.com"})),
            mask("mkcp-legacy", json!({"header": "wechat"})),
            mask("salamander", json!({"password": "a password"})),
            mask("salamander", json!({"password": "a password", "packetSize": "512-1200"})),
            mask("sudoku", json!({"password": "a password"})),
            json!([
                {"type": "salamander", "settings": {"password": "a password"}},
                {"type": "mkcp-legacy", "settings": {"header": "srtp"}},
                {"type": "mkcp-legacy"},
            ]),
        ];
        let now = Instant::now();
        for plan in plans {
            let (mut one, mut other) = (veils(&plan), veils(&plan));
            for size in [1, 3, 4, 5, 40, 1200] {
                for first in [0x40, 0xc0] {
                    let data: Vec<_> = (0..size).map(|at| first ^ at as u8).collect();
                    one.hide(data.clone(), now);
                    let made = all(&mut one);
                    if let Some(growth) = one.plan.growth().filter(|_| made.len() == 1) {
                        assert_eq!(made[0].len(), size + growth, "{plan}");
                    }
                    let shown: Vec<_> =
                        made.iter().filter_map(|made| other.show(BytesMut::from(&made[..]), now)).collect();
                    assert_eq!(shown, [data], "{plan}");
                }
            }
            // An empty one stays empty there.
            let is_empty = plan[0]["type"] == "sudoku";
            assert_eq!(other.show(BytesMut::new(), now).is_some(), is_empty, "{plan}");
        }
    }

    #[test]
    fn a_header_looks_like_the_old_one() {
        let heads = [
            ("dtls", "17fefd00000000000000010011", 2),
            // 0, 17, 34, 51, 68, 85, 52, 69, 86, 53
            ("dtls", "17fefd00000000000000090035", 10),
            ("srtp", "00000002", 2),
            ("wechat", "a1080000000200101118302230", 2),
            ("wireguard", "04000000", 1),
            ("utp", "00000000", 1),
        ];
        for (name, wanted, times) in heads {
            let mut veils = veils(&mask("mkcp-legacy", json!({"header": name})));
            let made = (0..times).map(|_| {
                veils.hide(vec![0xff], Instant::now());
                all(&mut veils).concat()
            });
            let made: String = made.last().unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(made.starts_with(wanted), "{name}: {made}");
        }
    }

    #[test]
    fn long_headers_go_out_in_parts() {
        let plan = mask("salamander", json!({"password": "a password", "packetSize": "600-700"}));
        let (mut one, mut other) = (veils(&plan), veils(&plan));
        let now = Instant::now();
        for size in [1200, 1300, 7] {
            let data = vec![0xc3; size];
            one.hide(data.clone(), now);
            let mut made = all(&mut one);
            assert!((2..=8).contains(&made.len()));
            assert!(size == 1300 || made.iter().all(|made| (600..=700).contains(&made.len())));
            // They may come in any order, and more than once.
            made.reverse();
            let shown: Vec<_> = made
                .iter()
                .flat_map(|made| [made, made])
                .filter_map(|made| other.show(BytesMut::from(&made[..]), now))
                .collect();
            assert_eq!(shown, [data]);
        }
    }

    #[test]
    fn noise_comes_first() {
        let mut veils = veils(&mask(
            "noise",
            json!({"reset": 1, "noise": [
                {"rand": "5-9", "randRange": "1-2", "delay": 7},
                {"type": "str", "packet": "hello"},
                {"type": "exp", "packet": "<b 0x01 02> <c><rd 3-3><rc 2><t><n>"},
            ]}),
        ));
        let now = Instant::now();
        veils.hide(b"data".to_vec(), now);
        let (first, _, pause) = veils.next(9).unwrap();
        assert!((5..=9).contains(&first.len()) && first.iter().all(|byte| (1..=2).contains(byte)) && pause == 7);
        assert_eq!(veils.next(1).unwrap(), (b"hello".to_vec(), 5, 0));
        let third = veils.next(1).unwrap().0;
        assert_eq!((third.len(), &third[..6]), (2 + 4 + 3 + 2 + 4 + 8, &[1, 2, 0, 0, 0, 1][..]));
        assert!(third[6..9].iter().all(u8::is_ascii_digit) && third[9..11].iter().all(u8::is_ascii_alphabetic));
        assert_eq!(all(&mut veils), [b"data"]);
        // After a second without anything it comes once more.
        veils.hide(b"data".to_vec(), now + Duration::from_millis(900));
        assert_eq!(all(&mut veils).len(), 1);
        veils.hide(b"data".to_vec(), now + Duration::from_millis(2000));
        assert_eq!(all(&mut veils).len(), 4);
        for wrong in ["<b 1>", "<x>", "<r>", "abc", "", "<t 1>"] {
            assert!(Noise::expression(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn answers_may_be_late() {
        let plan = |ours: &str, theirs: &str| {
            mask(
                "header-custom",
                json!({ours: [{"rand": 2, "capture": "id"}, {"packet": [1, 0]}],
                    theirs: [{"reuse": "id"}, {"packet": [129, 128]}]}),
            )
        };
        let (mut one, mut other) = (veils(&plan("client", "server")), veils(&plan("server", "client")));
        let now = Instant::now();
        assert_eq!(one.plan.growth(), Some(4));
        for data in [b"one", b"two"] {
            one.hide(data.to_vec(), now);
        }
        let made = all(&mut one);
        // The other side answers to the first one, but we have said the second one already.
        let mut answer = made[0][..2].to_vec();
        answer.extend_from_slice(&[129, 128, 5]);
        assert_eq!(one.show(BytesMut::from(&answer[..]), now).unwrap(), &[5][..]);
        answer[0] ^= 1;
        assert!(one.show(BytesMut::from(&answer[..]), now).is_none());
        assert_eq!(other.show(BytesMut::from(&made[0][..]), now).unwrap(), &b"one"[..]);
    }

    #[test]
    fn a_greeting_needs_an_answer() {
        let settings = json!({"mode": "standalone", "client": [{"packet": [1]}, {"rand": 1, "capture": "x"}],
            "server": [{"packet": [2]}, {"reuse": "x"}]});
        let mut veils = veils(&mask("header-custom", settings));
        let mut now = Instant::now();
        veils.hide(b"data".to_vec(), now);
        let first = all(&mut veils);
        assert!(first.len() == 1 && first[0].len() == 2 && first[0][0] == 1);
        // It gets lost, so there is another one.
        assert_eq!(veils.deadline(), Some(now + AGAIN));
        now += AGAIN;
        veils.tick(now);
        let second = all(&mut veils);
        assert_eq!(second.len(), 1);
        // Something else is no answer.
        assert!(veils.show(BytesMut::from(&[2, !second[0][1]][..]), now).is_some());
        assert!(veils.is_empty());
        assert!(veils.show(BytesMut::from(&[2, second[0][1]][..]), now).is_none());
        assert_eq!(all(&mut veils), [b"data"]);
        assert_eq!(veils.deadline(), None);
        // Later it is said again, but nobody has to wait for that.
        veils.hide(b"more".to_vec(), now + GREETED);
        assert_eq!(all(&mut veils).len(), 2);
    }

    #[test]
    fn a_fake_is_outside_of_everything() {
        let fake = json!({"type": "fakequic", "settings": {"sni": "Www.Example.com."}});
        let other = json!({"type": "noise"});
        let hop = json!({"type": "udphop", "settings": {"mode": "intervalLocal"}});
        let plan = Plan::read(&json!([other, fake, hop])).unwrap().unwrap();
        let made = plan.fake.as_ref().unwrap();
        assert_eq!((&made.name[..], made.count, made.hops, made.pause), ("www.example.com", 1, None, (0, 0)));
        assert_eq!(plan.growth(), Some(0));
        assert!(Plan::read(&json!([fake, other])).is_err() && Plan::read(&json!([fake, fake])).is_err());
        for wrong in [
            json!({}),
            json!({"sni": "1.2.3.4"}),
            json!({"sni": "a b"}),
            json!({"sni": "a.b", "count": 0}),
            json!({"sni": "a.b", "count": 17}),
            json!({"sni": "a.b", "ttl": 256}),
            json!({"sni": "a.b", "way": "sequence"}),
            json!({"sni": "a.b", "delay": 1001}),
            json!({"sni": "a.b", "name": "a.b"}),
        ] {
            assert!(Plan::read(&mask("fakequic", wrong.clone())).is_err(), "{wrong}");
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        let greeting =
            json!({"mode": "standalone", "client": [{"packet": [1, 2]}], "server": [{"rand": 3, "capture": "id"}]});
        let plans = [
            mask("mkcp-legacy", json!({})),
            mask("mkcp-legacy", json!({"value": "a password"})),
            mask("mkcp-legacy", json!({"header": "dns", "value": "example.com"})),
            mask("salamander", json!({"password": "a password"})),
            mask("salamander", json!({"password": "a password", "packetSize": "100-200"})),
            mask("sudoku", json!({"password": "a password"})),
            mask("header-custom", greeting),
        ];
        let now = Instant::now();
        for plan in plans {
            let (mut one, mut other) = (veils(&plan), veils(&plan));
            one.hide(vec![0xc3; 300], now);
            let made = all(&mut one);
            let made: Vec<_> = made.iter().map(|made| &made[..]).collect();
            if !made.is_empty() {
                feed(3000, &made, |data| drop(other.show(BytesMut::from(data), now)));
            }
        }
    }

    #[test]
    fn wrong_settings_are_refused_politely() {
        let head = json!({"client": [{"rand": 2, "randRange": "1-9", "capture": "id"}, {"packet": [1, 0]}, {"type": "hex", "packet": "00ff"}],
            "server": [{"reuse": "id"}, {"transform": {"op": "be16", "args": [{"metadata": "local_port"}]}}]});
        let noise = json!({"reset": "1-9", "noise": [{"rand": "5-9", "randRange": "1-2", "delay": 7},
            {"type": "exp", "packet": "<b 0x01 02> <c><rd 3-3><rc 2><t><n>"}]});
        let hop = json!({"mode": "perConnRemote,intervalLocal", "remoteIPs": ["10.1.0.0/16", "::1"], "remotePorts": "5,7-8", "interval": "5-9"});
        let sudoku = json!({"password": "a", "ascii": "prefer_entropy", "customTables": ["xpxvvpvv"], "paddingMin": 1, "paddingMax": 5});
        let kinds = [
            ("header-custom", head),
            ("noise", noise),
            ("udphop", hop),
            ("sudoku", sudoku),
            ("salamander", json!({"password": "a password", "packetSize": "512-1200"})),
            ("mkcp-legacy", json!({"header": "dns", "value": "a.b"})),
            ("fakequic", json!({"sni": "a.b", "count": 2, "ttl": 5, "delay": "1-9"})),
        ];
        let kinds: Vec<_> = kinds.into_iter().map(|(kind, settings)| mask(kind, settings)).collect();
        for kind in &kinds {
            Plan::read(kind).unwrap();
        }
        let place = "127.0.0.1:1".parse().unwrap();
        let try_it = |kind: &Value| {
            if let Ok(Some(plan)) = Plan::read(kind) {
                plan.growth();
                let mut veils = Veils::new(&plan, place, place, 7);
                veils.hide(vec![0xc3; 1200], Instant::now());
                for data in all(&mut veils) {
                    veils.show(BytesMut::from(&data[..]), Instant::now());
                }
            }
        };
        // Tables for a sudoku take a while.
        let (slow, fast): (Vec<_>, Vec<_>) = kinds.into_iter().partition(|kind| kind[0]["type"] == "sudoku");
        crate::nonsense::feed_settings(40, &slow, try_it);
        crate::nonsense::feed_settings(4000, &fast, try_it);
    }
}
