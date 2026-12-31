//! Messages of DNS (RFC 1035), as far as questions about addresses need them.

use std::net::IpAddr;

use anyhow::{Context, Result, ensure};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
/// What clients of a web server need to know before they connect (RFC 9460).
pub const HTTPS: u16 = 65;
/// Records that say where something is.
pub const SRV: u16 = 33;
pub const TXT: u16 = 16;
const SOA: u16 = 6;
const OPT: u16 = 41;
/// An option without a meaning (RFC 7830).
const PADDING: u16 = 12;
/// The parameter of HTTPS with the keys that hide the names of servers.
const KEYS: u16 = 5;

pub const FAILED: u8 = 2;

/// Seconds for which it counts that there is nothing, if the server does not say.
const NOTHING: u32 = 60;
/// More addresses would not fit into a small datagram.
const MOST: usize = 16;

pub struct Question {
    pub id: u16,
    pub kind: u16,
    /// In small letters, without a dot at the end.
    pub name: Box<str>,
    /// Where it ends in the message.
    end: usize,
    /// Whether whoever asks knows about more than the first version of DNS.
    extended: bool,
}

fn number(message: &[u8], at: usize) -> Option<u16> {
    message.get(at..at + 2).map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Reads the name at `at`. Returns it, and where it ends.
fn name(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let (mut name, mut end) = (String::new(), None);
    for _ in 0..128 {
        match *message.get(at)? {
            0 => return Some((name, end.unwrap_or(at + 1))),
            size @ 1..64 => {
                if !name.is_empty() {
                    name.push('.');
                }
                let label = message.get(at + 1..at + 1 + usize::from(size))?;
                name.extend(label.iter().map(|byte| byte.to_ascii_lowercase() as char));
                at += 1 + usize::from(size);
            }
            192.. => {
                end.get_or_insert(at + 2);
                at = usize::from(number(message, at)? & 0x3fff);
            }
            _ => return None,
        }
    }
    None
}

/// The only question of a message.
pub fn question(message: &[u8]) -> Option<Question> {
    let (id, flags, count) = (number(message, 0)?, number(message, 2)?, number(message, 4)?);
    if flags & 0xf800 != 0 || count != 1 {
        return None;
    }
    let (name, end) = name(message, 12)?;
    let kind = number(message, end)?;
    let end = end + 4;
    let extended = number(message, 10)? > 0 && message.get(end..end + 3).is_some_and(|head| head == [0, 0, OPT as u8]);
    (message.len() >= end).then(|| Question { id, kind, name: name.into(), end, extended })
}

/// An answer to the `question` in `message`.
pub fn answer(message: &[u8], question: &Question, code: u8, addresses: &[IpAddr], seconds: u32) -> Vec<u8> {
    let addresses = &addresses[..addresses.len().min(MOST)];
    let mut out = Vec::with_capacity(question.end + 28 * addresses.len() + 11);
    out.extend_from_slice(&question.id.to_be_bytes());
    // An answer to a question that may be passed on, by someone who does so.
    out.extend_from_slice(&[0x80 | message[2] & 1, 0x80 | code]);
    out.extend_from_slice(&[0, 1, 0, addresses.len() as u8, 0, 0, 0, question.extended.into()]);
    out.extend_from_slice(&message[12..question.end]);
    for address in addresses {
        // The name is the one in the question.
        out.extend_from_slice(&[192, 12]);
        out.extend_from_slice(&question.kind.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&seconds.to_be_bytes());
        match address {
            IpAddr::V4(address) => {
                out.extend_from_slice(&[0, 4]);
                out.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                out.extend_from_slice(&[0, 16]);
                out.extend_from_slice(&address.octets());
            }
        }
    }
    if question.extended {
        out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    out
}

/// A question of our own, which may be made longer.
pub fn ask(id: u16, name: &str, kind: u16, padding: Option<u16>) -> Result<Vec<u8>> {
    ensure!(!name.is_empty() && name.len() < 254, "this is no name: {name}");
    let mut out = Vec::with_capacity(name.len() + 33 + usize::from(padding.unwrap_or(0)));
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.') {
        ensure!((1..64).contains(&label.len()), "this is no name: {name}");
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    // The answer may be larger than 512 bytes.
    out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0]);
    out.extend_from_slice(&padding.map_or(0, |size| size + 4).to_be_bytes());
    if let Some(size) = padding {
        out.extend_from_slice(&PADDING.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
        out.resize(out.len() + usize::from(size), 0);
    }
    Ok(out)
}

/// A TCP DNS question including EDNS0 TCP Keepalive (RFC 7828, option code 11).
pub fn ask_tcp(id: u16, name: &str, kind: u16) -> Result<Vec<u8>> {
    ensure!(!name.is_empty() && name.len() < 254, "this is no name: {name}");
    let mut out = Vec::with_capacity(name.len() + 37);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.') {
        ensure!((1..64).contains(&label.len()), "this is no name: {name}");
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    // OPT record with EDNS0 TCP Keepalive option (code 11, length 0).
    out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0, 0, 4, 0, 11, 0, 0]);
    Ok(out)
}

pub struct Answer {
    pub code: u8,
    pub addresses: Vec<IpAddr>,
    /// The keys that hide the name, if the question was about that.
    pub keys: Option<Vec<u8>>,
    /// The same for places.
    pub places: Vec<Place>,
    pub seconds: u32,
}

/// Where something is.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    /// The smallest one comes first. Several with the same rank share the work.
    pub rank: u16,
    pub share: u16,
    pub port: u16,
    pub name: String,
}

/// The place in a record of the kind SRV, which begins at `at`.
fn service(message: &[u8], at: usize) -> Option<Place> {
    let number = |at| number(message, at);
    Some(Place { rank: number(at)?, share: number(at + 2)?, port: number(at + 4)?, name: name(message, at + 6)?.0 })
}

/// The place in a record of the kind TXT, like `example.com:443`.
fn written(mut body: &[u8]) -> Option<Place> {
    let mut text = Vec::new();
    while let Some((size, rest)) = body.split_first() {
        let (part, rest) = rest.split_at_checked(usize::from(*size))?;
        text.extend_from_slice(part);
        body = rest;
    }
    let text = String::from_utf8(text).ok()?;
    let (name, port) = text.trim().rsplit_once(':')?;
    let inner = name.strip_prefix('[').and_then(|name| name.strip_suffix(']'));
    let is_clear = inner.is_some() || !name.contains(':');
    let port = port.parse().ok().filter(|port| *port > 0 && is_clear)?;
    Some(Place { rank: 0, share: 0, port, name: inner.unwrap_or(name).to_lowercase() })
}

/// The keys in a record of the kind HTTPS.
fn keys(body: &[u8]) -> Option<Vec<u8>> {
    // Zero in front only tells another name.
    number(body, 0).filter(|priority| *priority > 0)?;
    let mut at = name(body, 2)?.1;
    while let Some(kind) = number(body, at) {
        let size = usize::from(number(body, at + 2)?);
        let value = body.get(at + 4..at + 4 + size)?;
        if kind == KEYS {
            return Some(value.to_vec());
        }
        at += 4 + size;
    }
    None
}

/// The number of the question that a message answers.
pub fn id(message: &[u8]) -> Option<u16> {
    number(message, 0).filter(|_| message.get(2).is_some_and(|flags| flags & 0x80 != 0))
}

/// Reads the answer to a question about `name`.
pub fn read(message: &[u8], asked: &str, kind: u16) -> Result<Answer> {
    let cut = "an answer that is cut";
    let code = message.get(3).context(cut)? & 15;
    let (mut at, questions) = (12, number(message, 4).context(cut)?);
    ensure!(questions > 0, "an answer without a question");
    for _ in 0..questions {
        let (name, end) = name(message, at).context(cut)?;
        ensure!(
            name == asked && number(message, end) == Some(kind) && number(message, end + 2) == Some(1),
            "an answer to another question"
        );
        at = end + 4;
    }
    let (answers, authorities) = (number(message, 6).context(cut)?, number(message, 8).context(cut)?);
    let additionals = number(message, 10).unwrap_or(0);
    let (mut addresses, mut seconds, mut found_keys, mut places) = (Vec::new(), u32::MAX, None, Vec::new());
    let mut nothing = NOTHING;
    for number_ in 0..answers.saturating_add(authorities).saturating_add(additionals) {
        let read = || {
            let (_, end) = name(message, at)?;
            let life = message.get(end + 4..end + 8)?;
            let size = usize::from(number(message, end + 8)?);
            let body = message.get(end + 10..end + 10 + size)?;
            let ttl = u32::from_be_bytes(life.try_into().ok()?);
            Some((number(message, end)?, ttl, body, end + 10))
        };
        let Some((found, raw_life, body, begin)) = read() else {
            // It is enough to know some of the addresses.
            ensure!(!addresses.is_empty() || found_keys.is_some() || !places.is_empty(), cut);
            break;
        };
        at = begin + body.len();
        let life = if raw_life >= 0x8000_0000 { 0 } else { raw_life };
        if number_ < answers {
            let address = match (found, body.len()) {
                _ if found != kind => None,
                (A, 4) => <[u8; 4]>::try_from(body).ok().map(IpAddr::from),
                (AAAA, 16) => <[u8; 16]>::try_from(body).ok().map(IpAddr::from),
                (HTTPS, _) => {
                    found_keys = found_keys.or_else(|| keys(body));
                    None
                }
                (SRV, _) => {
                    places.extend(service(message, begin));
                    None
                }
                (TXT, _) => {
                    places.extend(written(body));
                    None
                }
                _ => None,
            };
            seconds = seconds.min(life);
            addresses.extend(address);
        } else if number_ < answers.saturating_add(authorities) {
            if found == SOA && body.len() >= 4 {
                let least = body.last_chunk().map_or(NOTHING, |bytes| u32::from_be_bytes(*bytes));
                nothing = nothing.min(life).min(least);
            }
        } else if found == 41 {
            let ext = (raw_life >> 24) as u8;
            ensure!(ext == 0, "DNS extended error {}", u16::from(code) | (u16::from(ext) << 4));
        }
    }
    // Whoever says that there was no room for more may have found something.
    let is_nothing = addresses.is_empty() && found_keys.is_none() && places.is_empty();
    ensure!(!is_nothing || message[2] & 2 == 0, "there was no room for the answer");
    let seconds = if is_nothing { nothing } else { seconds };
    Ok(Answer { code, addresses, keys: found_keys, places, seconds })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonsense::feed;

    #[test]
    fn questions_get_answers() {
        let message = ask(7, "www.example.com", A, None).unwrap();
        let asked = question(&message).unwrap();
        assert_eq!((asked.id, asked.kind, &*asked.name, asked.extended), (7, A, "www.example.com", true));
        let found = [IpAddr::from([1, 2, 3, 4]), IpAddr::from([5, 6, 7, 8])];
        let made = answer(&message, &asked, 0, &found, 33);
        assert_eq!(id(&made), Some(7));
        let read = |name, kind| super::read(&made, name, kind);
        let answer = read("www.example.com", A).unwrap();
        assert_eq!((answer.code, &answer.addresses[..], answer.seconds), (0, &found[..], 33));
        assert!(read("example.com", A).is_err() && read("www.example.com", AAAA).is_err());
        assert!(id(&message).is_none() && question(&made).is_none());
        assert!(ask(1, "a..b", A, None).is_err() && ask(1, "", A, None).is_err());
        let longer = ask(7, "www.example.com", A, Some(100)).unwrap();
        assert_eq!(longer.len(), message.len() + 104);
        assert!(question(&longer).is_some_and(|asked| asked.extended));
    }

    #[test]
    fn keys_are_published_at_names() {
        let mut message = ask(1, "a.b", HTTPS, None).unwrap();
        message.truncate(message.len() - 11);
        (message[2], message[3], message[7], message[11]) = (0x81, 0x80, 2, 0);
        // One that points elsewhere, and one with a list of protocols and with keys.
        message.extend_from_slice(&[192, 12, 0, 65, 0, 1, 0, 0, 1, 0, 0, 5, 0, 0, 1, b'c', 0]);
        let body = [0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 5, 0, 4, 9, 8, 7, 6];
        message.extend_from_slice(&[192, 12, 0, 65, 0, 1, 0, 0, 0, 90, 0, body.len() as u8]);
        message.extend_from_slice(&body);
        let answer = read(&message, "a.b", HTTPS).unwrap();
        assert_eq!((answer.keys, answer.seconds), (Some(vec![9, 8, 7, 6]), 90));
        // Without the last one there are none.
        message.truncate(message.len() - 6);
        assert!(read(&message, "a.b", HTTPS).is_err());
        assert_eq!(keys(&body[..10]), None);
    }

    #[test]
    fn records_say_where_something_is() {
        let made = |kind: u16, bodies: &[&[u8]]| {
            let mut message = ask(1, "a.b", kind, None).unwrap();
            message.truncate(message.len() - 11);
            (message[2], message[3], message[7], message[11]) = (0x81, 0x80, bodies.len() as u8, 0);
            for body in bodies {
                message.extend_from_slice(&[192, 12, 0, kind as u8, 0, 1, 0, 0, 0, 90, 0, body.len() as u8]);
                message.extend_from_slice(body);
            }
            read(&message, "a.b", kind).unwrap()
        };
        let answer = made(SRV, &[&[0, 1, 0, 2, 1, 187, 1, b'C', 192, 14], &[0, 3, 0, 4, 0, 53, 0]]);
        let place = |rank, share, port, name: &str| Place { rank, share, port, name: name.into() };
        assert_eq!((answer.places, answer.seconds), (vec![place(1, 2, 443, "c.b"), place(3, 4, 53, "")], 90));
        let answer =
            made(TXT, &[b"\x05hello", b"\x07c.d:443", b"\x05[::1]\x03:53", b"\x05::1:5", b"\x04:444", b"\x09a"]);
        assert_eq!(answer.places, [place(0, 0, 443, "c.d"), place(0, 0, 53, "::1"), place(0, 0, 444, "")]);
    }

    #[test]
    fn names_may_point_to_others() {
        // An alias, and the address of what it stands for.
        let mut message = ask(1, "a.b", A, None).unwrap();
        message.truncate(message.len() - 11);
        message[2] = 0x81;
        message[3] = 0x80;
        message[7] = 2;
        message[11] = 0;
        message.extend_from_slice(&[192, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'c', 192, 14]);
        message.extend_from_slice(&[1, b'c', 192, 14, 0, 1, 0, 1, 0, 0, 0, 90, 0, 4, 9, 9, 9, 9]);
        let answer = read(&message, "a.b", A).unwrap();
        assert_eq!((answer.addresses, answer.seconds), (vec![IpAddr::from([9, 9, 9, 9])], 9));
        assert!(name(&[192, 0], 0).is_none());
    }

    #[test]
    fn nothing_is_an_answer() {
        let mut message = ask(1, "a.b", AAAA, None).unwrap();
        let asked = question(&message).unwrap();
        let none = answer(&message, &asked, 3, &[], 1);
        assert_eq!(none[3] & 15, 3);
        let read = super::read(&none, "a.b", AAAA).unwrap();
        assert_eq!((read.code, read.addresses.len(), read.seconds), (3, 0, NOTHING));
        let mut cut = none.clone();
        cut[2] |= 2;
        assert!(super::read(&cut, "a.b", AAAA).is_err());
        // The server says how long this is true.
        message.truncate(message.len() - 11);
        message[2] = 0x81;
        message[9] = 1;
        message[11] = 0;
        let body = [&[0, 0][..], &[0; 16], &[0, 0, 0, 20]].concat();
        message.extend_from_slice(&[192, 12, 0, 6, 0, 1, 0, 0, 1, 0, 0, body.len() as u8]);
        message.extend_from_slice(&body);
        assert_eq!(super::read(&message, "a.b", AAAA).unwrap().seconds, 20);
    }

    #[test]
    fn nonsense_is_no_problem() {
        let asked = question(&ask(7, "a.b", A, None).unwrap()).unwrap();
        let usual = answer(&ask(7, "a.b", A, None).unwrap(), &asked, 0, &[[1, 2, 3, 4].into(), [5; 4].into()], 33);
        let other = |kind: u8, body: &[u8]| {
            let mut message = ask(1, "a.b", kind.into(), None).unwrap();
            message.truncate(message.len() - 11);
            (message[2], message[3], message[7], message[11]) = (0x81, 0x80, 2, 0);
            message.extend_from_slice(&[192, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 4, 1, b'c', 192, 14]);
            message.extend_from_slice(&[1, b'c', 192, 14, 0, kind, 0, 1, 0, 0, 0, 90, 0, body.len() as u8]);
            [&message, body].concat()
        };
        let all = [
            (A, usual),
            (AAAA, other(28, &[7; 16])),
            (HTTPS, other(65, &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 5, 0, 4, 9, 8, 7, 6])),
            (SRV, other(33, &[0, 1, 0, 2, 1, 187, 1, b'C', 192, 14])),
            (TXT, other(16, b"\x05hello\x07c.d:443")),
        ];
        for (kind, message) in all {
            assert!(read(&message, "a.b", kind).is_ok());
            feed(5000, &[&message, &ask(7, "a.b", kind, Some(20)).unwrap()], |data| {
                let _ = read(data, "a.b", kind);
                id(data);
                if let Some(asked) = question(data) {
                    answer(data, &asked, 2, &[[1; 4].into(), [2; 16].into()], 60);
                }
            });
        }
    }

    #[test]
    fn rejects_empty_question_and_clamps_negative_ttl() {
        let mut no_q = [0u8; 12];
        no_q[2] = 0x81;
        no_q[3] = 0x80;
        assert!(read(&no_q, "a.b", A).is_err());

        let mut msg = ask(1, "a.b", A, None).unwrap();
        msg.truncate(msg.len() - 11);
        (msg[2], msg[3], msg[7], msg[11]) = (0x81, 0x80, 1, 0);
        // TTL = 0x8000_003c must be treated as 0 per RFC 2181 §8.
        msg.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0x80, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        let ans = read(&msg, "a.b", A).unwrap();
        assert_eq!(ans.seconds, 0);
        assert_eq!(ans.addresses, vec![IpAddr::from([1, 2, 3, 4])]);
    }
}
