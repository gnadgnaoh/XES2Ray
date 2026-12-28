//! Finds out which name a connection is for, from the first thing that the app says.

use std::net::IpAddr;

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

/// Names that do not tell where a connection has to go. Whoever hides the name that he really wants shows the first
/// one (ECH). No DNS server knows the second one, which things of Xiaomi say.
const FRONTS: [&str; 2] = ["cloudflare-ech.com", "dlg.io.mi.com"];

#[derive(Debug, PartialEq)]
pub enum Found {
    Name(Box<str>),
    /// It will not say one.
    Nothing,
    /// It has not said enough yet.
    More,
}

/// What an app writes first into a connection over TCP.
pub fn stream(data: &[u8]) -> Found {
    match data.first() {
        None => Found::More,
        Some(22) => tls(data),
        Some(first) if first.is_ascii_uppercase() => http(data),
        _ => Found::Nothing,
    }
}

/// Whether a name does not tell where a connection has to go, so that only the address does.
pub fn is_front(name: &str) -> bool {
    FRONTS.contains(&name)
}

/// Whether TLS can say this name.
pub fn is_name(text: &str) -> bool {
    matches!(name(text.as_bytes()), Found::Name(_))
}

fn name(text: &[u8]) -> Found {
    let is_letter = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_.".contains(byte);
    match std::str::from_utf8(text).map(|name| name.trim_end_matches('.')) {
        Ok(name)
            if !name.is_empty()
                && name.len() < 254
                && text.iter().all(is_letter)
                && name.parse::<IpAddr>().is_err() =>
        {
            Found::Name(name.to_ascii_lowercase().into())
        }
        _ => Found::Nothing,
    }
}

fn http(data: &[u8]) -> Found {
    const METHODS: [&[u8]; 9] =
        [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
    if !METHODS.iter().any(|method| method.iter().zip(data).all(|(a, b)| a == b)) {
        return Found::Nothing;
    }
    let mut lines = data.split_inclusive(|byte| *byte == b'\n').skip(1);
    while let Some(line) = lines.next().filter(|line| line.ends_with(b"\n")) {
        let line = line.trim_ascii();
        if line.is_empty() {
            return Found::Nothing;
        }
        if let Some((field, value)) = line.split_at_checked(5)
            && field.eq_ignore_ascii_case(b"host:")
        {
            let value = value.trim_ascii();
            let end = value.iter().position(|byte| *byte == b':').unwrap_or(value.len());
            return name(&value[..end]);
        }
    }
    Found::More
}

fn tls(mut data: &[u8]) -> Found {
    let mut message = Vec::new();
    loop {
        let Some((head, rest)) = data.split_first_chunk::<5>() else { return Found::More };
        let size = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if head[0] != 22 || head[1] != 3 || size == 0 || size > 16640 {
            return Found::Nothing;
        }
        message.extend_from_slice(&rest[..size.min(rest.len())]);
        match hello(&message) {
            Found::More if rest.len() >= size => data = &rest[size..],
            found => return found,
        }
    }
}

/// Reads the parts of a message one after the other.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(part)
    }

    /// A number of so many bytes.
    pub fn number(&mut self, size: usize) -> Option<usize> {
        self.take(size).map(|bytes| bytes.iter().fold(0, |sum, byte| sum << 8 | usize::from(*byte)))
    }

    /// Something with its length in front, which has so many bytes.
    pub fn sized(&mut self, size: usize) -> Option<&'a [u8]> {
        let size = self.number(size)?;
        self.take(size)
    }

    /// A number as QUIC writes it.
    pub fn variable(&mut self) -> Option<u64> {
        let size = 1 << (*self.0.first()? >> 6);
        let number = self.take(size)?.iter().fold(0, |sum, byte| sum << 8 | u64::from(*byte));
        Some(number & ((1 << (8 * size - 2)) - 1))
    }

    /// The same, for the length of something.
    pub fn length(&mut self) -> Option<usize> {
        usize::try_from(self.variable()?).ok()
    }
}

/// The first message of TLS, or the start of it.
fn hello(message: &[u8]) -> Found {
    let mut all = Reader(message);
    let found = || -> Option<Found> {
        if all.number(1)? != 1 {
            return Some(Found::Nothing);
        }
        let size = all.number(3)?;
        let complete = all.0.len() >= size;
        let mut rest = Reader(&all.0[..size.min(all.0.len())]);
        let mut find = || {
            rest.take(2 + 32)?;
            rest.sized(1)?;
            rest.sized(2)?;
            rest.sized(1)?;
            rest.number(2)?;
            loop {
                let kind = rest.number(2)?;
                let mut body = Reader(rest.sized(2)?);
                if kind == 0 {
                    let mut names = Reader(body.sized(2)?);
                    return Some(if names.number(1)? == 0 { name(names.sized(2)?) } else { Found::Nothing });
                }
            }
        };
        find().or_else(|| complete.then_some(Found::Nothing))
    }();
    found.unwrap_or(Found::More)
}

/// What the versions of QUIC have of their own: where the first keys come from, their names, and the
/// number of the first kind of packet.
struct Version {
    salt: [u8; 20],
    names: [&'static str; 3],
    initial: u8,
}

/// Where the first keys of version 1 come from.
pub const SALT: [u8; 20] = *b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";

impl Version {
    fn find(version: usize) -> Option<Self> {
        match version {
            1 => Some(Self { salt: SALT, names: ["quic key", "quic iv", "quic hp"], initial: 0 }),
            0x6b33_43cf => Some(Self {
                salt: *b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
                names: ["quicv2 key", "quicv2 iv", "quicv2 hp"],
                initial: 1,
            }),
            _ => None,
        }
    }
}

/// Whether this can be the first datagram of a connection over QUIC.
pub fn is_quic(datagram: &[u8]) -> bool {
    let mut all = Reader(datagram);
    let first = all.number(1).unwrap_or(0);
    let version = all.number(4).and_then(Version::find);
    first & 0xc0 == 0xc0 && version.is_some_and(|version| first >> 4 & 3 == usize::from(version.initial))
}

/// The answer to the first datagram of a connection over QUIC that tells the app at once that nobody will
/// take it. Without that it would wait for seconds. `own` is a number for a connection that never exists.
pub fn refuse(datagram: &[u8], own: [u8; 8]) -> Option<Vec<u8>> {
    let mut all = Reader(datagram);
    let first = all.number(1)?;
    let version = all.take(4)?;
    let Version { salt, names, initial } =
        Version::find(version.iter().fold(0, |sum, byte| sum << 8 | usize::from(*byte)))?;
    let (server, client) = (all.sized(1)?, all.sized(1)?);
    if first & 0xc0 != 0xc0 || first >> 4 & 3 != usize::from(initial) || client.len() > 20 {
        return None;
    }
    let secret = Salt::new(HKDF_SHA256, &salt).extract(server);
    let secret = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&secret, "server in")?);
    // Packet number 0 in one byte, no token, and so many bytes: the number, the frame and the tag.
    let mut packet = [&[0xc0 | initial << 4], version, &[client.len() as u8], client, &[8], &own, &[0, 21]].concat();
    let start = packet.len();
    packet.push(0);
    // CONNECTION_CLOSE with CONNECTION_REFUSED, because of no frame in particular, and without words.
    let mut body = vec![0x1c, 2, 0, 0];
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &expand::<16>(&secret, names[0])?).ok()?);
    let nonce = Nonce::assume_unique_for_key(expand::<12>(&secret, names[1])?);
    key.seal_in_place_append_tag(nonce, Aad::from(&packet), &mut body).ok()?;
    packet.extend_from_slice(&body);
    let protection = HeaderProtectionKey::new(&AES_128, &expand::<16>(&secret, names[2])?).ok()?;
    let mask = protection.new_mask(&packet[start + 4..start + 20]).ok()?;
    packet[0] ^= mask[0] & 15;
    packet[start] ^= mask[1];
    Some(packet)
}

/// The first datagrams of a connection over QUIC. Their keys follow from what everyone can see.
#[derive(Default)]
pub struct Quic {
    /// Pieces of the first message of TLS, and where they belong.
    pieces: Vec<(usize, Vec<u8>)>,
}

/// More is not kept.
const LONGEST_HELLO: usize = 16 << 10;

impl Quic {
    pub fn add(&mut self, datagram: &[u8]) -> Found {
        let mut rest = datagram;
        let mut useful = false;
        while let Some((packet, more)) = self.packet(rest) {
            useful |= packet;
            rest = more;
        }
        if !useful {
            return Found::Nothing;
        }
        self.pieces.sort_unstable_by_key(|piece| piece.0);
        let mut message = Vec::new();
        for (start, piece) in &self.pieces {
            if *start > message.len() {
                break;
            }
            if let Some(new) = piece.get(message.len() - start..) {
                message.extend_from_slice(new);
            }
        }
        if message.is_empty() { Found::More } else { hello(&message) }
    }

    /// Opens the first packet. Returns whether it is of use, and what follows it.
    fn packet<'a>(&mut self, data: &'a [u8]) -> Option<(bool, &'a [u8])> {
        let mut all = Reader(data);
        let first = all.number(1)?;
        let version = all.number(4)?;
        // Without the bit for a long header there are only packets of a connection that is open already.
        if first & 0x80 == 0 {
            return None;
        }
        let Version { salt, names, initial } = Version::find(version)?;
        let server = all.sized(1)?;
        all.sized(1)?;
        if first >> 4 & 3 != usize::from(initial) {
            return None;
        }
        let token = all.length()?;
        all.take(token)?;
        let size = all.length()?;
        let start = data.len() - all.0.len();
        all.take(size)?;
        let useful = self.open(&data[..start + size], start, server, salt, names).is_some();
        Some((useful, all.0))
    }

    fn open(&mut self, packet: &[u8], start: usize, server: &[u8], salt: [u8; 20], names: [&str; 3]) -> Option<()> {
        let secret = Salt::new(HKDF_SHA256, &salt).extract(server);
        let client = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&secret, "client in")?);
        let protection = HeaderProtectionKey::new(&AES_128, &expand::<16>(&client, names[2])?).ok()?;
        let mask = protection.new_mask(packet.get(start + 4..start + 20)?).ok()?;
        let mut packet = packet.to_vec();
        packet[0] ^= mask[0] & 15;
        let count = usize::from(packet[0] & 3) + 1;
        let mut iv = expand::<12>(&client, names[1])?;
        for (at, (byte, mask)) in packet[start..start + count].iter_mut().zip(&mask[1..]).enumerate() {
            *byte ^= mask;
            iv[12 - count + at] ^= *byte;
        }
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &expand::<16>(&client, names[0])?).ok()?);
        let (head, body) = packet.split_at_mut(start + count);
        let plain = key.open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(&*head), body).ok()?;
        self.collect(plain);
        Some(())
    }

    /// Keeps what belongs to the first message. Whatever else is in there does not matter.
    fn collect(&mut self, frames: &[u8]) -> Option<()> {
        let mut frames = Reader(frames);
        while !frames.0.is_empty() {
            match frames.number(1)? {
                // Nothing, and a ping.
                0 | 1 => {}
                // What has arrived.
                kind @ (2 | 3) => {
                    frames.variable()?;
                    frames.variable()?;
                    let ranges = frames.length()?;
                    frames.variable()?;
                    for _ in 0..ranges.checked_mul(2)? + if kind == 3 { 3 } else { 0 } {
                        frames.variable()?;
                    }
                }
                6 => {
                    let start = frames.length()?;
                    let size = frames.length()?;
                    let piece = frames.take(size)?;
                    if start.saturating_add(size) <= LONGEST_HELLO && self.pieces.len() < 64 {
                        self.pieces.push((start, piece.to_vec()));
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
}

struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label of TLS 1.3.
fn expand<const SIZE: usize>(secret: &Prk, label: &str) -> Option<[u8; SIZE]> {
    let head = [0, SIZE as u8, 6 + label.len() as u8];
    let mut out = [0; SIZE];
    secret.expand(&[&head, b"tls13 ", label.as_bytes(), &[0]], Length(SIZE)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonsense::feed;

    fn named(name: &str) -> Found {
        Found::Name(name.into())
    }

    fn hello_for(name: &str) -> Vec<u8> {
        let server = [&[0, (name.len() + 3) as u8, 0, 0, name.len() as u8], name.as_bytes()].concat();
        let extensions = [&[0x0a, 0x0a, 0, 1, 0, 0, 0, 0, server.len() as u8], &server[..], &[0, 23, 0, 0]].concat();
        let body =
            [&[3, 3][..], &[7; 32], &[2, 1, 1], &[0, 2, 0x13, 1], &[1, 0], &[0, extensions.len() as u8], &extensions]
                .concat();
        [&[1, 0, 0, body.len() as u8], &body[..]].concat()
    }

    #[test]
    fn http_says_the_name() {
        assert_eq!(stream(b"GET / HTTP/1.1\r\nA: b\r\nHOST: Example.com:8080\r\n\r\n"), named("example.com"));
        assert_eq!(stream(b"GET / HTTP/1.1\r\nHost: exam"), Found::More);
        assert_eq!(stream(b"GE"), Found::More);
        assert_eq!(stream(b"GET / HTTP/1.0\r\n\r\n"), Found::Nothing);
        assert_eq!(stream(b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n"), Found::Nothing);
        assert_eq!(stream(b"SSH-2.0-x\r\n"), Found::Nothing);
        assert_eq!(stream(b""), Found::More);
    }

    #[test]
    fn tls_says_the_name() {
        let hello = hello_for("www.Example.com");
        let record = [&[22, 3, 1, 0, hello.len() as u8], &hello[..]].concat();
        assert_eq!(stream(&record), named("www.example.com"));
        for end in 1..60 {
            assert_eq!(stream(&record[..end]), Found::More, "{end}");
        }
        let (a, b) = hello.split_at(50);
        let cut = [&[22, 3, 1, 0, 50], a, &[22, 3, 1, 0, b.len() as u8], b].concat();
        assert_eq!(stream(&cut), named("www.example.com"));
        assert_eq!(stream(&[22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3]), Found::Nothing);
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> =
            text.bytes().filter_map(|byte| (byte as char).to_digit(16)).map(|digit| digit as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    /// What a client says first, packed as in RFC 9001, A.2.
    fn packed(mut plain: Vec<u8>) -> Vec<u8> {
        let head = hex("c300000001088394c8f03e5157080000449e00000002");
        let secret =
            Salt::new(HKDF_SHA256, &hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")).extract(&hex("8394c8f03e515708"));
        let client = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&secret, "client in").unwrap());
        assert_eq!(expand::<16>(&client, "quic key").unwrap().to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        let mut iv = expand::<12>(&client, "quic iv").unwrap();
        iv[11] ^= 2;
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &expand::<16>(&client, "quic key").unwrap()).unwrap());
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(&head), &mut plain).unwrap();
        let mut packet = [head, plain].concat();
        let mask = hex("437b9aec36");
        packet[0] ^= mask[0] & 15;
        packet[18..22].iter_mut().zip(&mask[1..]).for_each(|(byte, mask)| *byte ^= mask);
        packet
    }

    /// The packet of a client in RFC 9001, A.2.
    #[test]
    fn some_names_tell_nothing() {
        assert!(is_front("cloudflare-ech.com") && is_front("dlg.io.mi.com") && !is_front("www.mi.com"));
        // This is no name at all, but others of these things say it.
        assert_eq!(name(b"Mijia Cloud"), Found::Nothing);
    }

    #[test]
    fn quic_says_the_name() {
        let mut plain = hex(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
             616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f5
             0f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801
             10010480007530090110 0f088394c8f03e51570806048000ffff",
        );
        plain.resize(1162, 0);
        let packet = packed(plain);
        assert_eq!(packet[22..38], hex("d1b1c98dd7689fb8ec11d242b123dc9b"));
        assert_eq!(Quic::default().add(&packet), named("example.com"));
        assert_eq!(Quic::default().add(&packet[..500]), Found::Nothing);
        assert_eq!(Quic::default().add(b"something else"), Found::Nothing);
    }
    /// Opens what a server says to a client that has chosen `name` for it.
    fn opened(packet: &[u8], name: &[u8]) -> Option<Vec<u8>> {
        let Version { salt, names, .. } = Version::find(u32::from_be_bytes(packet[1..5].try_into().unwrap()) as usize)?;
        let secret = Salt::new(HKDF_SHA256, &salt).extract(name);
        let secret = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&secret, "server in")?);
        let mut all = Reader(&packet[5..]);
        all.sized(1)?;
        all.sized(1)?;
        assert_eq!(all.length(), Some(0));
        let size = all.length()?;
        assert_eq!(size, all.0.len());
        let start = packet.len() - size;
        let protection = HeaderProtectionKey::new(&AES_128, &expand::<16>(&secret, names[2])?).ok()?;
        let mask = protection.new_mask(&packet[start + 4..start + 20]).ok()?;
        let mut packet = packet.to_vec();
        packet[0] ^= mask[0] & 15;
        packet[start] ^= mask[1];
        assert_eq!((packet[0] & 15, packet[start]), (0, 0));
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &expand::<16>(&secret, names[0])?).ok()?);
        let (head, body) = packet.split_at_mut(start + 1);
        let nonce = Nonce::assume_unique_for_key(expand::<12>(&secret, names[1])?);
        key.open_in_place(nonce, Aad::from(&*head), body).ok().map(|plain| plain.to_vec())
    }

    #[test]
    fn quic_is_refused() {
        // The keys of the server in RFC 9001, A.1.
        let secret =
            Salt::new(HKDF_SHA256, &hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")).extract(&hex("8394c8f03e515708"));
        let server = Prk::new_less_safe(HKDF_SHA256, &expand::<32>(&secret, "server in").unwrap());
        assert_eq!(expand::<16>(&server, "quic key").unwrap().to_vec(), hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(expand::<16>(&server, "quic hp").unwrap().to_vec(), hex("c206b8d9b9f0f37644430b490eeaa314"));
        for (first, version) in [("c3", "00000001"), ("d1", "6b3343cf")] {
            let packet = hex(&format!("{first}{version}088394c8f03e515708 03a1b2c3 00449e00000002"));
            let answer = refuse(&packet, [7; 8]).unwrap();
            assert_eq!(answer[1..5], packet[1..5]);
            // Both names change their places.
            assert_eq!(answer[5..18], [3, 0xa1, 0xb2, 0xc3, 8, 7, 7, 7, 7, 7, 7, 7, 7]);
            assert_eq!(opened(&answer, &hex("8394c8f03e515708")), Some(vec![0x1c, 2, 0, 0]));
        }
        assert!(
            is_quic(&hex("c300000001"))
                && is_quic(&hex("d16b3343cf"))
                && !is_quic(&hex("d100000001"))
                && !is_quic(b"\xc3")
        );
        assert_eq!(refuse(&hex("c3000000020883"), [7; 8]), None);
        assert_eq!(refuse(&hex("e300000001088394c8f03e5157080000"), [7; 8]), None);
        assert_eq!(refuse(b"hello", [7; 8]), None);
        assert_eq!(refuse(b"", [7; 8]), None);
    }

    #[test]
    fn nonsense_is_no_problem() {
        let hello = hello_for("www.example.com");
        let record = [&[22, 3, 1, 0, hello.len() as u8], &hello[..]].concat();
        let start = hex("c300000001088394c8f03e515708 03a1b2c3 00449e00000002");
        feed(20_000, &[&record, b"POST /x HTTP/1.1\r\nA: b\r\nHost: a.test:80\r\n\r\n", &start], |data| {
            stream(data);
            is_quic(data);
            refuse(data, [7; 8]);
            Quic::default().add(data);
        });
        // The same words, but in the right cover.
        let frames = [&[1, 0, 6, 0, 0x40, hello.len() as u8][..], &hello, &[2, 1, 2, 0, 1, 6, 5, 3, 1, 2, 3]].concat();
        feed(1000, &[&frames], |data| {
            let mut plain = data.to_vec();
            plain.resize(1162, 0);
            Quic::default().add(&packed(plain));
        });
    }
}
