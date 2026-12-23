//! Messages of DNS (RFC 1035), as far as questions about addresses need them.

use std::net::IpAddr;

use anyhow::{Context, Result, ensure};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
const SOA: u16 = 6;
const OPT: u16 = 41;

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
    let extended = number(message, 10)? > 0 && message.get(end..end + 3)? == [0, 0, OPT as u8];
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
            IpAddr::V4(address) => out.extend_from_slice(&[&[0, 4][..], &address.octets()].concat()),
            IpAddr::V6(address) => out.extend_from_slice(&[&[0, 16][..], &address.octets()].concat()),
        }
    }
    if question.extended {
        out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    out
}

/// A question of our own.
pub fn ask(id: u16, name: &str, kind: u16) -> Result<Vec<u8>> {
    ensure!(!name.is_empty() && name.len() < 254, "this is no name: {name}");
    let mut out = Vec::with_capacity(name.len() + 29);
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
    out.extend_from_slice(&[0, 0, OPT as u8, 4, 208, 0, 0, 0, 0, 0, 0]);
    Ok(out)
}

pub struct Answer {
    pub code: u8,
    pub addresses: Vec<IpAddr>,
    pub seconds: u32,
}

/// The number of the question that a message answers.
pub fn id(message: &[u8]) -> Option<u16> {
    number(message, 0).filter(|_| message.get(2).is_some_and(|flags| flags & 0x80 != 0))
}

/// Reads the answer to a question about the addresses of `name`.
pub fn read(message: &[u8], asked: &str, kind: u16) -> Result<Answer> {
    let cut = "an answer that is cut";
    let code = message.get(3).context(cut)? & 15;
    let (mut at, questions) = (12, number(message, 4).context(cut)?);
    for _ in 0..questions {
        let (name, end) = name(message, at).context(cut)?;
        ensure!(name == asked && number(message, end) == Some(kind), "an answer to another question");
        at = end + 4;
    }
    let (answers, authorities) = (number(message, 6).context(cut)?, number(message, 8).context(cut)?);
    let (mut addresses, mut seconds) = (Vec::new(), u32::MAX);
    let mut nothing = NOTHING;
    for number_ in 0..answers.saturating_add(authorities) {
        let read = || {
            let (_, end) = name(message, at)?;
            let life = message.get(end + 4..end + 8)?;
            let size = usize::from(number(message, end + 8)?);
            let body = message.get(end + 10..end + 10 + size)?;
            Some((number(message, end)?, u32::from_be_bytes(life.try_into().ok()?), body, end + 10 + size))
        };
        let Some((found, life, body, end)) = read() else {
            // It is enough to know some of the addresses.
            ensure!(!addresses.is_empty(), cut);
            break;
        };
        at = end;
        if number_ < answers {
            let address = match (found, body.len()) {
                _ if found != kind => None,
                (A, 4) => <[u8; 4]>::try_from(body).ok().map(IpAddr::from),
                (AAAA, 16) => <[u8; 16]>::try_from(body).ok().map(IpAddr::from),
                _ => None,
            };
            seconds = seconds.min(life);
            addresses.extend(address);
        } else if found == SOA && body.len() >= 4 {
            let least = body.last_chunk().map_or(NOTHING, |bytes| u32::from_be_bytes(*bytes));
            nothing = nothing.min(life).min(least);
        }
    }
    // Whoever says that there was no room for more may have found something.
    ensure!(!addresses.is_empty() || message[2] & 2 == 0, "there was no room for the answer");
    let seconds = if addresses.is_empty() { nothing } else { seconds };
    Ok(Answer { code, addresses, seconds })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn questions_get_answers() {
        let message = ask(7, "www.example.com", A).unwrap();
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
        assert!(ask(1, "a..b", A).is_err() && ask(1, "", A).is_err());
    }

    #[test]
    fn names_may_point_to_others() {
        // An alias, and the address of what it stands for.
        let mut message = ask(1, "a.b", A).unwrap();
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
        let mut message = ask(1, "a.b", AAAA).unwrap();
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
}
