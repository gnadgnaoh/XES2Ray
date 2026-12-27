//! Apps, and what they notice.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;
use std::{fs, thread};

use socket2::{Domain, Protocol, Socket, Type};

use crate::world::{NAMES, QUESTION, inside, name_of};
use crate::{DIRECT, ENDED, HOST, HOST6, LOST, REFUSED};

/// Kinds of DNS records.
pub const ADDRESS: u16 = 1;
pub const TEXT: u16 = 16;

#[derive(Clone, Copy)]
pub struct App {
    pub uid: u32,
    pub mark: u32,
    /// Where its UDP packets come from, if that matters.
    pub port: u16,
    /// How long it waits for a connection or an answer.
    pub patience: Duration,
}

impl App {
    pub const fn of(uid: u32) -> Self {
        Self { uid, mark: 0, port: 0, patience: Duration::from_secs(3) }
    }

    /// Runs `action` as this app. The firewall goes by the user who made a socket, which is the one for
    /// file access, and BPF programs by the real one.
    pub fn acts<T>(self, action: impl FnOnce() -> T) -> T {
        const SAME: libc::uid_t = libc::uid_t::MAX;
        // The C library would do this for all threads.
        let set_real = |user: libc::uid_t| unsafe {
            assert_eq!(libc::syscall(libc::SYS_setresuid, user, SAME, SAME), 0);
        };
        set_real(self.uid);
        unsafe { libc::setfsuid(self.uid) };
        let result = action();
        // Root only gets its rights to all files back if this comes first.
        unsafe { libc::setfsuid(0) };
        set_real(0);
        result
    }

    pub fn socket(self, to: SocketAddr, kind: Type) -> io::Result<Socket> {
        self.acts(|| {
            let socket = Socket::new(Domain::for_address(to), kind, None)?;
            if self.mark != 0 {
                socket.set_mark(self.mark)?;
            }
            if kind == Type::DGRAM {
                let any = if to.is_ipv4() { IpAddr::from([0; 4]) } else { IpAddr::from([0; 16]) };
                let port = if self.port == 0 { fresh_port() } else { self.port };
                socket.bind(&SocketAddr::new(any, port).into())?;
            }
            socket.set_read_timeout(Some(self.patience))?;
            socket.connect_timeout(&to.into(), self.patience)?;
            Ok(socket)
        })
    }

    /// Asks a host from where this app's connections come.
    pub fn asks(self, host: &str, port: u16, kind: Type) -> String {
        let to = SocketAddr::new(host.parse().unwrap(), port);
        let ask = || -> io::Result<String> {
            let mut socket = self.socket(to, kind)?;
            let mut answer = [0; 8];
            socket.write_all(&QUESTION)?;
            socket.read_exact(&mut answer)?;
            Ok(String::from_utf8_lossy(&answer).trim().to_owned())
        };
        ask().unwrap_or_else(describe)
    }

    /// Wants to open a connection with QUIC, like a browser. This is the hello in appendix A of RFC 9001. Who
    /// does not want it answers with a packet of the same kind.
    pub fn says_hello(self, host: &str) -> String {
        const HELLO: &[u8] = include_bytes!("quic.bin");
        let ask = || -> io::Result<String> {
            let mut socket = self.socket(SocketAddr::new(host.parse().unwrap(), 443), Type::DGRAM)?;
            let mut answer = [0; 1500];
            socket.write_all(HELLO)?;
            let count = socket.read(&mut answer)?;
            let is_no = answer[0] & 0xf0 == 0xc0 && answer[1..5] == [0, 0, 0, 1] && count < 100;
            Ok(if is_no { crate::REFUSED.into() } else { format!("{:?}", &answer[..count.min(8)]) })
        };
        ask().unwrap_or_else(describe)
    }

    /// Asks a host like a browser that wants to see the website `name`, which nobody else has heard of.
    pub fn visits(self, name: &str, host: &str) -> String {
        let ask = || -> io::Result<String> {
            let mut socket = self.socket(SocketAddr::new(host.parse().unwrap(), 80), Type::STREAM)?;
            let mut answer = [0; 8];
            write!(socket, "GET / HTTP/1.1\r\nHost: {name}\r\n\r\n")?;
            socket.read_exact(&mut answer)?;
            Ok(String::from_utf8_lossy(&answer).trim().to_owned())
        };
        ask().unwrap_or_else(describe)
    }

    /// Tries to reach a host for as long as Android would. Tells why that has ended.
    pub fn waits_for(self, host: &str, port: u16) -> String {
        let to = SocketAddr::new(host.parse().unwrap(), port);
        App { patience: Duration::from_secs(20), ..self }
            .socket(to, Type::STREAM)
            .map_or_else(describe, |_| "open".into())
    }

    /// Asks a DNS server for the address of a name that only the core knows.
    pub fn resolves(self, server: &str) -> String {
        self.looks_up("xes2ray.test", ADDRESS, server)
    }

    /// Asks a DNS server for something about a name. This tells which way the question went, unless the
    /// answer comes from the core.
    pub fn looks_up(self, name: &str, kind: u16, server: &str) -> String {
        let question = question_about(name, kind);
        match self.asks_dns(&question, server.parse().unwrap()) {
            Ok(answer) if answer.len() > question.len() => describe_address(*answer.last_chunk().unwrap()),
            Ok(answer) => String::from_utf8_lossy(&answer).trim().to_owned(),
            Err(e) => describe(e),
        }
    }

    pub fn asks_dns(self, question: &[u8], server: IpAddr) -> io::Result<Vec<u8>> {
        let mut socket = self.socket(SocketAddr::new(server, 53), Type::DGRAM)?;
        let mut answer = vec![0; 512];
        socket.write_all(question)?;
        let count = socket.read(&mut answer)?;
        answer.truncate(count);
        Ok(answer)
    }

    /// The same with a single packet. The answer has to come from the address it was sent to.
    pub fn sends(self, host: &str, port: u16) -> String {
        let to = SocketAddr::new(host.parse().unwrap(), port);
        let ask = || -> io::Result<String> {
            let socket = UdpSocket::bind(("0.0.0.0", fresh_port()))?;
            socket.set_read_timeout(Some(self.patience))?;
            socket.send_to(&QUESTION, to)?;
            let mut answer = [0; 8];
            let (_, from) = socket.recv_from(&mut answer)?;
            Ok(if from == to { String::from_utf8_lossy(&answer).trim().to_owned() } else { from.to_string() })
        };
        self.acts(ask).unwrap_or_else(describe)
    }

    /// Talks SOCKS with someone, and logs in with a wrong password if that is wanted. Returns the last answer.
    pub fn greets(self, host: &str, port: u16, methods: &[u8]) -> [u8; 2] {
        let ask = || -> io::Result<[u8; 2]> {
            let mut socket = self.socket(SocketAddr::new(host.parse().unwrap(), port), Type::STREAM)?;
            let mut answer = [0; 2];
            socket.write_all(&[&[5, methods.len() as u8], methods].concat())?;
            socket.read_exact(&mut answer)?;
            if answer == [5, 2] {
                socket.write_all(b"\x01\x07xes2ray\x04nope")?;
                socket.read_exact(&mut answer)?;
            }
            Ok(answer)
        };
        ask().unwrap_or_default()
    }

    /// Looks where the daemon opens its ports for one that takes connections.
    pub fn finds_port(self, host: &str) -> Option<u16> {
        let host = host.parse().unwrap();
        (10_000..30_000).find(|&port| self.socket(SocketAddr::new(host, port), Type::STREAM).is_ok())
    }
}

/// What a DNS server gets.
pub fn question_about(name: &str, kind: u16) -> Vec<u8> {
    const HEAD: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    [HEAD, &encoded(name), &[0, kind as u8, 0, 1]].concat()
}

/// The way names are in questions.
pub fn encoded(name: &str) -> Vec<u8> {
    name.split('.').flat_map(|part| [&[part.len() as u8], part.as_bytes()].concat()).chain([0]).collect()
}

/// The one who has asked for it, if the address tells.
pub fn describe_address(address: [u8; 4]) -> String {
    let from = IpAddr::from(address);
    if address.starts_with(&NAMES) { name_of(from).trim().to_owned() } else { from.to_string() }
}

/// A name on the internet that nobody has asked for yet, so that no cache knows it.
pub fn fresh_name() -> String {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    format!("name-{}.example.org", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// A port that has not been used before. For some time the core sends all UDP packets from one port the
/// same way.
pub fn fresh_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    1024 + NEXT.fetch_add(1, Ordering::Relaxed) % 8192
}

pub fn describe(e: io::Error) -> String {
    match e.kind() {
        // For UDP the kernel says so even before the packet is sent.
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::PermissionDenied
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable => REFUSED.into(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => LOST.into(),
        io::ErrorKind::ConnectionAborted => ENDED.into(),
        _ => e.to_string(),
    }
}

/// A connection that stays open.
pub struct Line(io::Result<Socket>);

impl Line {
    pub fn open(app: App, port: u16, kind: Type) -> Self {
        let mut line = Self(app.socket(SocketAddr::new(HOST.parse().unwrap(), port), kind));
        line.ask();
        line
    }

    /// The app does not say anything yet.
    pub fn silent(app: App, port: u16) -> Self {
        Self(app.socket(SocketAddr::new(HOST.parse().unwrap(), port), Type::STREAM))
    }

    pub fn ask(&mut self) -> String {
        let ask = |socket: &mut Socket| -> io::Result<String> {
            let mut answer = [0; 8];
            socket.write_all(&QUESTION)?;
            socket.read_exact(&mut answer)?;
            Ok(String::from_utf8_lossy(&answer).trim().to_owned())
        };
        match &mut self.0 {
            Ok(socket) => ask(socket).unwrap_or_else(describe),
            Err(e) => e.to_string(),
        }
    }

    /// Whether the app hears that the connection is over, without having to say something first.
    pub fn ends(&mut self) -> bool {
        match &mut self.0 {
            Ok(socket) => socket.read(&mut [0; 8]).map_or_else(|e| describe(e) != LOST, |count| count == 0),
            Err(_) => true,
        }
    }

    /// Nobody in a call notices when a packet is lost.
    pub fn keep_asking(&mut self) -> String {
        (0..3).map(|_| self.ask()).find(|answer| answer != LOST).unwrap_or_else(|| LOST.into())
    }
}

/// Sees all packets on the internet.
pub struct Sniffer(Socket, Vec<String>);

impl Sniffer {
    pub fn new() -> Self {
        let all = Protocol::from(i32::from((libc::ETH_P_ALL as u16).to_be()));
        let socket = inside("internet", || Socket::new(Domain::PACKET, Type::DGRAM, Some(all))).unwrap();
        socket.set_nonblocking(true).unwrap();
        Self(socket, Vec::new())
    }

    /// Those that have reached the host, but do not come from the proxy server.
    pub fn strays(&mut self) -> &[String] {
        let mut packet = [0; 2000];
        while self.0.read(&mut packet).is_ok() {
            let (from, to, protocol) = if packet[0] >> 4 == 4 {
                let address = |at: usize| IpAddr::from(*packet[at..].first_chunk::<4>().unwrap());
                (address(12), address(16), packet[9])
            } else {
                let address = |at: usize| IpAddr::from(*packet[at..].first_chunk::<16>().unwrap());
                (address(8), address(24), packet[6])
            };
            if [HOST, HOST6].contains(&to.to_string().as_str()) && name_of(from).trim() == DIRECT {
                self.1.push(format!("{from} protocol {protocol}"));
            }
        }
        &self.1
    }
}

/// TCP connections that are closed on one side only: both ends, the state, and whose they are.
pub fn closing() -> Vec<String> {
    let lists = ["/proc/net/tcp", "/proc/net/tcp6"].map(|list| fs::read_to_string(list).unwrap_or_default());
    let lines = lists.iter().flat_map(|list| list.lines().skip(1)).map(|line| line.split_whitespace().collect());
    // Some kernels of Android use the first digit of the state for something else.
    let closing = lines.filter(|line: &Vec<_>| line[3].ends_with(['4', '5', '8', '9', 'B']));
    closing.map(|line| format!("{} {} {} {}", line[1], line[2], line[3], line[7])).collect()
}

/// Opens one connection after the other during `action`. Returns which ways they went.
pub fn meanwhile(app: App, action: impl FnOnce()) -> BTreeMap<String, usize> {
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        let walker = scope.spawn(|| {
            let mut ways = BTreeMap::new();
            while !done.load(Ordering::Relaxed) {
                *ways.entry(app.asks(HOST, 80, Type::STREAM)).or_default() += 1;
                *ways.entry(app.asks(HOST, 4000, Type::DGRAM)).or_default() += 1;
                thread::sleep(Duration::from_millis(1));
            }
            ways
        });
        thread::sleep(Duration::from_millis(50));
        action();
        thread::sleep(Duration::from_millis(50));
        done.store(true, Ordering::Relaxed);
        walker.join().unwrap()
    })
}
