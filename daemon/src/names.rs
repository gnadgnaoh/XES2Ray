//! Asks Android for the addresses of names.
//!
//! Xray has to find its server before anything can go through the proxy. Where the user has chosen a
//! provider for private DNS, Android asks only this one, and it does so through the proxy. For what has
//! to work before that, Android itself asks the DNS servers of the network. We do the same for Xray, as
//! a DNS server that passes its questions on to Android.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use crate::android;
use crate::sys::{self, Poll};
use crate::xray::HIDDEN_ADDRESS;

/// Where Android takes questions from everyone on the phone.
const ANDROID: &str = "/dev/socket/dnsproxyd";

/// Added to the number of a network it leads past private DNS, for those who have the right to. Android
/// calls it `NETID_USE_LOCAL_NAMESERVERS`.
const PAST_PRIVATE_DNS: u32 = 1 << 31;

/// Who answers.
#[derive(Clone, Copy, PartialEq)]
pub enum Source {
    /// The same as for apps.
    Usual,
    /// The DNS servers of the network, even if the user has chosen another one for apps.
    Network,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    V4,
    V6,
}

/// What Android has found out.
#[derive(Debug, PartialEq)]
pub enum Answer {
    /// There are none if nobody has this name.
    Addresses(Vec<IpAddr>),
    /// The one who should know has not answered.
    Nothing,
}

/// Asks Android for the addresses of `name` on the network that apps use. The answer comes later.
pub fn ask(name: &str, kind: Kind, source: Source) -> io::Result<UnixStream> {
    let family = if kind == Kind::V4 { libc::AF_INET } else { libc::AF_INET6 };
    let network = if source == Source::Network && android::has_private_dns() { PAST_PRIVATE_DNS } else { 0 };
    let mut android = UnixStream::connect(ANDROID)?;
    // For any service and without further wishes. Naming a protocol has each address appear just once.
    let question = format!("getaddrinfo {name} ^ 0 {family} {} {} {network}\0", libc::SOCK_STREAM, libc::IPPROTO_TCP);
    // Android does not wait for the rest if only a part arrives.
    android.write_all(question.as_bytes())?;
    Ok(android)
}

/// Whether Android finds an address before `end`.
pub fn is_found(mut android: UnixStream, end: Instant) -> bool {
    let (mut heard, mut chunk) = (Vec::new(), [0; 1024]);
    loop {
        if let Some(answer) = understand(&heard) {
            return matches!(answer, Answer::Addresses(found) if !found.is_empty());
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || android.set_read_timeout(Some(left)).is_err() {
            return false;
        }
        match android.read(&mut chunk) {
            Ok(count) if count > 0 => heard.extend_from_slice(&chunk[..count]),
            _ => return false,
        }
    }
}

/// Reads an answer of Android. None if there is more to come.
fn understand(mut heard: &[u8]) -> Option<Answer> {
    const FOUND: &[u8] = b"222\0";
    const FAILED: &[u8] = b"401\0";
    /// Android's C library calls them `EAI_NODATA` and `EAI_NONAME`.
    const NOBODY: [i32; 2] = [7, 8];

    let heard = &mut heard;
    match take(heard, 4)? {
        FOUND => {}
        FAILED => {
            let _length = number(heard)?;
            let reason = i32::from_ne_bytes(*take(heard, 4)?.first_chunk()?);
            return Some(if NOBODY.contains(&reason) { Answer::Addresses(Vec::new()) } else { Answer::Nothing });
        }
        _ => return Some(Answer::Nothing),
    }
    let mut found = Vec::new();
    while number(heard)? != 0 {
        let [_flags, family, _type, _protocol, length] = [(); 5].map(|()| number(heard));
        // The structure that the kernel has for an address and a port.
        let place = take(heard, length? as usize)?;
        let _name = number(heard).and_then(|length| take(heard, length as usize))?;
        match family? as libc::c_int {
            libc::AF_INET => found.push(IpAddr::from(*place.get(4..)?.first_chunk::<4>()?)),
            libc::AF_INET6 => found.push(IpAddr::from(*place.get(8..)?.first_chunk::<16>()?)),
            _ => {}
        }
    }
    Some(Answer::Addresses(found))
}

fn take<'a>(from: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (taken, rest) = from.split_at_checked(count)?;
    *from = rest;
    Some(taken)
}

fn number(from: &mut &[u8]) -> Option<u32> {
    take(from, 4)?.first_chunk().map(|bytes| u32::from_be_bytes(*bytes))
}

/// The DNS server for Xray, which ends together with this.
pub struct Names {
    pub address: SocketAddr,
    /// The other end tells the thread when this one is closed.
    _end: UnixStream,
}

impl Names {
    pub fn serve() -> io::Result<Self> {
        let socket = UdpSocket::bind((HIDDEN_ADDRESS, 0))?;
        socket.set_nonblocking(true)?;
        let address = socket.local_addr()?;
        let (ours, end) = UnixStream::pair()?;
        let poll = Poll::new()?;
        poll.add(&socket, QUESTIONS)?;
        poll.add(&end, END)?;
        // A thread of its own answers also while the engine has something else to do.
        thread::Builder::new().name("names".into()).spawn(move || {
            Desk { socket, poll, waiting: BTreeMap::new(), newest: END }.work();
            drop(end);
        })?;
        Ok(Self { address, _end: ours })
    }
}

/// Numbers in [`Poll`]. Higher ones belong to questions that Android has not answered yet.
const QUESTIONS: u64 = 1;
const END: u64 = 2;

struct Desk {
    socket: UdpSocket,
    poll: Poll,
    waiting: BTreeMap<u64, Waiting>,
    newest: u64,
}

struct Waiting {
    question: Question,
    from: SocketAddr,
    until: Instant,
    android: UnixStream,
    heard: Vec<u8>,
}

impl Desk {
    /// Xray does not wait this long.
    const PATIENCE: Duration = Duration::from_secs(15);

    /// Should there ever be more, the oldest ones are given up.
    const MOST: usize = 64;

    fn work(&mut self) {
        loop {
            let next = self.waiting.first_key_value().map(|(_, waiting)| waiting.until);
            let Ok(events) = self.poll.wait(next) else { return };
            for number in events {
                match number {
                    END => return,
                    QUESTIONS => self.take_questions(),
                    number => self.hear(number),
                }
            }
            let now = Instant::now();
            while self.waiting.first_key_value().is_some_and(|(_, waiting)| waiting.until <= now) {
                self.waiting.pop_first();
            }
        }
    }

    fn take_questions(&mut self) {
        let mut packet = [0; 1024];
        while let Ok((count, from)) = self.socket.recv_from(&mut packet) {
            let Some(question) = Question::read(&packet[..count]) else { continue };
            match question.kind.filter(|_| question.is_simple()) {
                None => self.answer(&question, &Answer::Addresses(Vec::new()), from),
                Some(kind) if self.pass_on(&question, kind, from).is_err() => {
                    self.answer(&question, &Answer::Nothing, from);
                }
                Some(_) => {}
            }
        }
    }

    fn pass_on(&mut self, question: &Question, kind: Kind, from: SocketAddr) -> io::Result<()> {
        let android = ask(&question.name, kind, Source::Network)?;
        android.set_nonblocking(true)?;
        self.newest += 1;
        self.poll.add(&android, self.newest)?;
        if self.waiting.len() >= Self::MOST {
            self.waiting.pop_first();
        }
        let until = Instant::now() + Self::PATIENCE;
        let waiting = Waiting { question: question.clone(), from, until, android, heard: Vec::new() };
        self.waiting.insert(self.newest, waiting);
        Ok(())
    }

    fn hear(&mut self, number: u64) {
        let Some(waiting) = self.waiting.get_mut(&number) else { return };
        let goes_on = sys::read_available(&waiting.android, &mut waiting.heard).is_ok_and(|count| count > 0);
        let answer = match understand(&waiting.heard) {
            Some(answer) => answer,
            None if goes_on => return,
            None => Answer::Nothing,
        };
        if let Some(Waiting { question, from, .. }) = self.waiting.remove(&number) {
            self.answer(&question, &answer, from);
        }
    }

    fn answer(&self, question: &Question, answer: &Answer, to: SocketAddr) {
        // Whoever has asked asks again if this gets lost.
        let _ = self.socket.send_to(&question.answer(answer), to);
    }
}

/// What a DNS server is asked.
#[derive(Clone, Debug, PartialEq)]
struct Question {
    /// The part of the packet that is also in the answer.
    head: Vec<u8>,
    name: String,
    /// None if it is not about addresses.
    kind: Option<Kind>,
}

impl Question {
    const HEADER: usize = 12;

    fn read(packet: &[u8]) -> Option<Self> {
        let mut rest = packet.get(Self::HEADER..)?;
        let mut parts = Vec::new();
        loop {
            let length = usize::from(take(&mut rest, 1)?[0]);
            if length == 0 {
                break;
            }
            parts.push(String::from_utf8_lossy(take(&mut rest, length)?));
        }
        let kind = match take(&mut rest, 4)? {
            [0, 1, ..] => Some(Kind::V4),
            [0, 28, ..] => Some(Kind::V6),
            _ => None,
        };
        Some(Self { head: packet[..packet.len() - rest.len()].to_vec(), name: parts.join("."), kind })
    }

    /// Whether the name can be a part of a line of text for Android.
    fn is_simple(&self) -> bool {
        let simple = |letter: u8| letter.is_ascii_alphanumeric() || b"-_.".contains(&letter);
        (1..256).contains(&self.name.len()) && self.name.bytes().all(simple)
    }

    fn answer(&self, answer: &Answer) -> Vec<u8> {
        /// Android does not tell for how long, but it will know.
        const SECONDS: [u8; 4] = [0, 0, 0, 60];
        /// More would not fit into a packet of the usual size.
        const MOST: usize = 14;
        const FAILURE: u8 = 2;

        let (found, code) = match answer {
            Answer::Addresses(found) => (&found[..found.len().min(MOST)], 0),
            Answer::Nothing => (&[][..], FAILURE),
        };
        let mut packet = self.head.clone();
        packet[2..Self::HEADER].copy_from_slice(&[0x81, 0x80 | code, 0, 1, 0, found.len() as u8, 0, 0, 0, 0]);
        for address in found {
            let (kind, bytes) = match address {
                IpAddr::V4(address) => (1, address.octets().to_vec()),
                IpAddr::V6(address) => (28, address.octets().to_vec()),
            };
            // The name is the one at the start of the question.
            packet.extend([0xc0, Self::HEADER as u8, 0, kind, 0, 1]);
            packet.extend(SECONDS);
            packet.extend([0, bytes.len() as u8]);
            packet.extend(bytes);
        }
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entry of an address in an answer of Android.
    fn entry(family: u32, place: &[u8]) -> Vec<u8> {
        let mut entry: Vec<u8> =
            [1, 0, family, 1, 6, place.len() as u32].iter().flat_map(|n| n.to_be_bytes()).collect();
        entry.extend(place);
        // The name, too, comes with its length.
        entry.extend(*b"\0\0\0\x02a\0");
        entry
    }

    #[test]
    fn android_lists_addresses() {
        let mut heard = b"222\0".to_vec();
        heard.extend(entry(2, &[2, 0, 0, 0, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0]));
        let mut place = [0; 28];
        (place[8], place[9], place[23]) = (0x20, 0x01, 7);
        heard.extend(entry(10, &place));
        assert_eq!(understand(&heard), None);
        heard.extend([0; 4]);
        for count in 0..heard.len() {
            assert_eq!(understand(&heard[..count]), None);
        }
        let expected = ["203.0.113.7", "2001::7"].map(|address| address.parse().unwrap());
        assert_eq!(understand(&heard), Some(Answer::Addresses(expected.into())));
    }

    #[test]
    fn android_says_why_there_is_no_address() {
        let failure = |reason: i32| [&b"401\0\0\0\0\x04"[..], &reason.to_ne_bytes()].concat();
        assert_eq!(understand(&failure(7)), Some(Answer::Addresses(Vec::new())));
        assert_eq!(understand(&failure(2)), Some(Answer::Nothing));
        assert_eq!(understand(b"501 Invalid number of arguments\0"), Some(Answer::Nothing));
    }

    #[test]
    fn questions_come_back_with_the_answer() {
        let mut packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x01a\x03org\x00\x00\x01\x00\x01".to_vec();
        let end = packet.len();
        // More can follow, like an address that the question is about.
        packet.extend(*b"\x00\x00\x29\x05\x00\x00\x00\x00\x00\x00\x00");
        let question = Question::read(&packet).unwrap();
        assert_eq!((question.name.as_str(), question.kind), ("a.org", Some(Kind::V4)));
        assert!(question.is_simple());

        let answer = question.answer(&Answer::Addresses(vec!["203.0.113.7".parse().unwrap()]));
        assert_eq!(answer[..end], *b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x03org\x00\x00\x01\x00\x01");
        assert_eq!(answer[end..], *b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x07");
        assert_eq!(question.answer(&Answer::Nothing)[2..8], [0x81, 0x82, 0, 1, 0, 0]);
    }

    #[test]
    fn strange_questions_do_no_harm() {
        for packet in [&b""[..], &[0; 12], b"............\x3fa", b"............\x01a\x00\x00"] {
            assert_eq!(Question::read(packet), None);
        }
        let question = |name: &str| Question { head: Vec::new(), name: name.into(), kind: None };
        for name in ["", "a b", "a\0", "a\n", "\"", &"a".repeat(256)] {
            assert!(!question(name).is_simple(), "{name}");
        }
    }
}
