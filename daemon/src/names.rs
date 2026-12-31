//! Asks Android for the addresses of names.
//!
//! The core has to find its server before anything can go through the proxy. Where the user has chosen a
//! provider for private DNS, Android asks only this one, and it does so through the proxy. For what has
//! to work before that, Android itself asks the DNS servers of the network. We do the same for the core, as
//! a DNS server that passes its questions on to Android.
//!
//! On a weak network an answer may get lost, and Android only asks again after five seconds. Without the
//! server everything has to wait for that, so an address that was right before has to do.

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use log::{debug, warn};

use crate::android;
use crate::core::HIDDEN_ADDRESS;
use crate::sys::{self, Poll};

/// Where Android takes questions from everyone on the phone.
const ANDROID: &str = "/dev/socket/dnsproxyd";

/// Added to the number of a network it leads past private DNS, for those who have the right to. Android
/// calls it `NETID_USE_LOCAL_NAMESERVERS`.
const PAST_PRIVATE_DNS: u32 = 1 << 31;

/// Android's number of the network to ask in, or zero for the usual one.
static NETWORK: AtomicU32 = AtomicU32::new(0);

/// Has everything be asked in `network`, or as usual.
pub fn use_network(network: Option<u32>) {
    NETWORK.store(network.unwrap_or(0), Ordering::Relaxed);
}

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
    let past = if source == Source::Network && android::has_private_dns() { PAST_PRIVATE_DNS } else { 0 };
    let network = NETWORK.load(Ordering::Relaxed) | past;
    let mut android = UnixStream::connect(ANDROID)?;
    // For any service and without further wishes. Naming a protocol has each address appear just once.
    let question = format!("getaddrinfo {name} ^ 0 {family} {} {} {network}\0", libc::SOCK_STREAM, libc::IPPROTO_TCP);
    // Android does not wait for the rest if only a part arrives.
    android.write_all(question.as_bytes())?;
    Ok(android)
}

/// The addresses that Android finds before `end`.
pub fn found(android: &UnixStream, end: Instant) -> Vec<IpAddr> {
    let (mut heard, mut chunk) = (Vec::new(), [0; 1024]);
    loop {
        match understand(&heard) {
            Some(Answer::Addresses(found)) => return found,
            Some(Answer::Nothing) => return Vec::new(),
            None => {}
        }
        match sys::read_until(android, &mut chunk, end) {
            Ok(count) if count > 0 => heard.extend_from_slice(&chunk[..count]),
            _ => return Vec::new(),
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

/// The DNS server for the core, which ends together with this.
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
            Desk {
                socket,
                poll,
                waiting: BTreeMap::new(),
                newest: END,
                memory: Memory::default(),
                srtt_ms: 0,
                rttvar_ms: 0,
            }
            .work();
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
    memory: Memory,
    srtt_ms: u64,
    rttvar_ms: u64,
}

impl Desk {
    fn usual(&self) -> Duration {
        usual_from_rtt(self.srtt_ms, self.rttvar_ms)
    }

    fn note_rtt(&mut self, sample_ms: u64) {
        let sample_ms = sample_ms.max(1);
        if self.srtt_ms == 0 {
            self.srtt_ms = sample_ms;
            self.rttvar_ms = sample_ms / 2;
        } else {
            let diff = self.srtt_ms.abs_diff(sample_ms);
            self.rttvar_ms = (3 * self.rttvar_ms + diff) / 4;
            self.srtt_ms = (7 * self.srtt_ms + sample_ms) / 8;
        }
    }
}

fn usual_from_rtt(srtt_ms: u64, rttvar_ms: u64) -> Duration {
    if srtt_ms == 0 {
        Waiting::USUAL
    } else {
        Duration::from_millis(srtt_ms.saturating_add(4 * rttvar_ms).clamp(350, 2_500))
    }
}

/// A question that Android has not answered yet.
struct Waiting {
    question: Question,
    kind: Kind,
    /// None if the answer was one from memory. What Android finds is of use all the same.
    from: Option<SocketAddr>,
    since: Instant,
    usual: Duration,
    /// Whether it takes longer than usual.
    late: bool,
    android: UnixStream,
    heard: Vec<u8>,
}

impl Waiting {
    const USUAL: Duration = Duration::from_secs(1);

    /// The core does not wait this long.
    const LONGEST: Duration = Duration::from_secs(15);

    /// When something has to happen without an answer of Android.
    fn due(&self) -> Instant {
        self.since + if self.late { Self::LONGEST } else { self.usual }
    }
}

impl Desk {
    /// Should there ever be more, the oldest ones are given up.
    const MOST: usize = 64;

    fn work(&mut self) {
        loop {
            let next = self.waiting.values().map(Waiting::due).min();
            let Ok(events) = self.poll.wait(next) else { return };
            for number in events {
                match number {
                    END => return,
                    QUESTIONS => self.take_questions(),
                    number => self.hear(number),
                }
            }
            let now = Instant::now();
            let due = self.waiting.iter().filter(|(_, waiting)| waiting.due() <= now);
            for number in due.map(|(&number, _)| number).collect::<Vec<_>>() {
                self.go_on_without(number);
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
        // Android would have this one wait for the answer to the other.
        let is_same =
            |waiting: &Waiting| waiting.late && waiting.kind == kind && waiting.question.name == question.name;
        if self.waiting.values().any(is_same)
            && let Some(known) = self.memory.recall(&question.name, kind)
        {
            self.answer(question, &Answer::Addresses(known), from);
            return Ok(());
        }
        let android = ask(&question.name, kind, Source::Network)?;
        android.set_nonblocking(true)?;
        self.newest += 1;
        self.poll.add(&android, self.newest)?;
        if self.waiting.len() >= Self::MOST {
            self.waiting.pop_first();
        }
        let (question, from, since) = (question.clone(), Some(from), Instant::now());
        let usual = self.usual();
        let waiting = Waiting { question, kind, from, since, usual, late: false, android, heard: Vec::new() };
        self.waiting.insert(self.newest, waiting);
        Ok(())
    }

    /// Android has not answered in time.
    fn go_on_without(&mut self, number: u64) {
        let Some(mut waiting) = self.waiting.remove(&number) else { return };
        let (name, kind) = (&waiting.question.name, waiting.kind);
        if waiting.late {
            return warn!("Android has not found {name} ({kind:?}) after {:?}", waiting.since.elapsed());
        }
        debug!("Android needs time for {name} ({kind:?}). Known is {:?}", self.memory.recall(name, kind));
        waiting.late = true;
        if let Some(known) = self.memory.recall(&waiting.question.name, waiting.kind)
            && let Some(from) = waiting.from.take()
        {
            self.answer(&waiting.question, &Answer::Addresses(known), from);
        }
        self.waiting.insert(number, waiting);
    }

    fn hear(&mut self, number: u64) {
        let Some(waiting) = self.waiting.get_mut(&number) else { return };
        let goes_on = sys::read_available(&waiting.android, &mut waiting.heard).is_ok_and(|count| count > 0);
        let mut answer = match understand(&waiting.heard) {
            Some(answer) => answer,
            None if goes_on => return,
            None => Answer::Nothing,
        };
        let Some(Waiting { question, kind, from, since, .. }) = self.waiting.remove(&number) else { return };
        let elapsed = since.elapsed();
        debug!("Android says about {} ({kind:?}) after {elapsed:?}: {answer:?}", question.name);
        match &answer {
            Answer::Addresses(found) if !found.is_empty() => {
                self.note_rtt(elapsed.as_millis() as u64);
                self.memory.keep(&question.name, kind, found);
            }
            // Some versions of Android do not tell whether anybody has answered.
            _ => answer = self.memory.recall(&question.name, kind).map_or(answer, Answer::Addresses),
        }
        if let Some(from) = from {
            self.answer(&question, &answer, from);
        }
    }

    fn answer(&self, question: &Question, answer: &Answer, to: SocketAddr) {
        // Whoever has asked asks again if this gets lost.
        let _ = self.socket.send_to(&question.answer(answer), to);
    }
}

/// The addresses that Android has found last, on whatever network.
#[derive(Default)]
struct Memory(VecDeque<(String, Kind, Vec<IpAddr>)>);

impl Memory {
    /// Names of servers are asked for all the time, so it is never them who have to make room.
    const MOST: usize = 256;

    fn keep(&mut self, name: &str, kind: Kind, found: &[IpAddr]) {
        self.0.retain(|(known, of, _)| known != name || *of != kind);
        self.0.push_back((name.to_owned(), kind, found.to_vec()));
        if self.0.len() > Self::MOST {
            self.0.pop_front();
        }
    }

    /// If there were only addresses of the other kind, there are none.
    fn recall(&self, name: &str, kind: Kind) -> Option<Vec<IpAddr>> {
        let mut known = self.0.iter().filter(|(known, ..)| known == name).peekable();
        known.peek()?;
        Some(known.find(|(_, of, _)| *of == kind).map_or_else(Vec::new, |(.., found)| found.clone()))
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
    fn what_was_found_last_is_remembered() {
        let [old, new, v6] = ["203.0.113.7", "203.0.113.8", "2001::7"].map(|address| [address.parse().unwrap()]);
        let mut memory = Memory::default();
        assert_eq!(memory.recall("a.org", Kind::V4), None);
        memory.keep("a.org", Kind::V4, &old);
        memory.keep("a.org", Kind::V4, &new);
        memory.keep("b.org", Kind::V6, &v6);
        assert_eq!(memory.recall("a.org", Kind::V4), Some(new.to_vec()));
        assert_eq!(memory.recall("a.org", Kind::V6), Some(Vec::new()));
        assert_eq!(memory.recall("b.org", Kind::V6), Some(v6.to_vec()));

        for number in 0..Memory::MOST - 1 {
            memory.keep("a.org", Kind::V4, &new);
            memory.keep(&number.to_string(), Kind::V4, &old);
        }
        assert_eq!(memory.recall("a.org", Kind::V4), Some(new.to_vec()));
        assert_eq!(memory.recall("b.org", Kind::V6), None);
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

    #[test]
    fn usual_deadline_clamps_ewma_rtt() {
        assert_eq!(usual_from_rtt(0, 0), Waiting::USUAL);
        assert_eq!(usual_from_rtt(20, 10), Duration::from_millis(350));
        assert_eq!(usual_from_rtt(200, 100), Duration::from_millis(600));
        assert_eq!(usual_from_rtt(1_000, 500), Duration::from_millis(2_500));
    }
}
