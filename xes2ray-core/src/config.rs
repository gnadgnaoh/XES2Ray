//! Reads the configuration, which is written in the language of Xray, and refuses what this core does not
//! have: a setting that is ignored would surprise whoever has made it.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Error, Result, bail, ensure};
use quinn_proto::congestion::{BbrConfig, ControllerFactory, NewRenoConfig};
use quinn_proto::{MtuDiscoveryConfig, TransportConfig, VarInt};
use ring::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::{Value, json};
use socket2::{Socket, TcpKeepalive};

use crate::agent::{AGENT, BRANDS};
use crate::ask::{self, Habits, Spot};
use crate::conn::{PLAIN_STREAMS, STREAMS};
use crate::group::Watch;
use crate::hpack::Constant;
use crate::keys::Seek;
use crate::log::Level;
use crate::mask::Mask;
use crate::mimic::Mimic;
use crate::quic::LEAST_ROOM;
use crate::route::{self, Names, Nets, Rule, Rules, Way};
use crate::security::{protocols, reality, tls};
use crate::signs::Sign;
use crate::slab::Token;
use crate::{crypt, dns, fake, group, handshake, mux};
use crate::{h2, kcp, pace, qpack, sys, veil};

/// Where the settings of QUIC are.
const QUIC: &str = "finalmask.quicParams";

pub struct Config {
    pub level: Level,
    /// Whether there is a line for each connection, and for each name.
    pub access: bool,
    pub log_names: bool,
    /// Where commands come in.
    pub api: Option<(PathBuf, u32)>,
    pub inbounds: Vec<Inbound>,
    pub servers: Vec<Server>,
    /// Those that stand in for each other, the best one first. There are none if only the daemon decides.
    pub members: Vec<usize>,
    /// Which of them it begins with.
    pub used: usize,
    /// Why some others have been left out.
    pub complaints: Vec<Error>,
    pub watch: Watch,
    /// For connections that do not go through a server.
    pub direct: Options,
    pub rules: Rules,
    pub dns: Dns,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// The firewall hands over connections as they are.
    Tproxy {
        tcp: bool,
        udp: bool,
    },
    /// It gives them another destination.
    Redirect,
    Socks,
    /// HTTP, but only the command that opens a connection to somewhere else.
    Http,
    /// Whoever comes here wants to see numbers.
    Metrics,
    /// Everything comes in packets.
    Device,
    /// Somebody wants us to end.
    End,
}

pub enum Place {
    Port(SocketAddr),
    File(PathBuf, u32),
    /// A file of whoever has started us, the size of packets, and whether the kernel cuts them for us.
    Device(Option<i32>, usize, bool),
}

pub struct Inbound {
    pub tag: Rc<str>,
    pub kind: Kind,
    pub place: Place,
    /// Whether to find out the names that connections are for.
    pub sniffs: bool,
    /// Whether they go to the address that the app has found, whatever name they are for.
    pub by_address: bool,
    /// Who may come in, with their passwords. Nobody has to say that if there is no one here.
    pub accounts: Vec<(String, String)>,
    pub options: Options,
}

/// Options of sockets.
#[derive(Clone, Default)]
pub struct Options {
    pub mark: u32,
    /// Sends the first data together with the request for a connection, if the server has allowed that.
    pub fast: bool,
    /// Uses several networks at once if the server can do that.
    pub several: bool,
    device: Option<String>,
    window: Option<u32>,
    segment: Option<u32>,
    congestion: Option<String>,
    idle: Option<u32>,
    interval: Option<u32>,
    patience: Option<u32>,
    /// The addresses that it may have at our end: one, or all with these bits in front.
    from: Option<(IpAddr, u8)>,
    /// The kind of socket, level, name and value, just as the config has them.
    more: Vec<(String, i32, i32, Vec<u8>)>,
}

impl Options {
    /// For sockets of any kind.
    pub fn mark(&self, socket: &impl AsRawFd) -> Result<()> {
        if self.mark != 0 {
            sys::set(socket, libc::SOL_SOCKET, libc::SO_MARK, &self.mark).context("marking a socket")?;
        }
        if let Some(name) = &self.device {
            sys::set_bytes(socket, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, name.as_bytes())
                .with_context(|| format!("using the interface {name}"))?;
        }
        if !self.more.is_empty() {
            let kind = sys::kind(socket)?;
            for (_, level, name, value) in self.more.iter().filter(|(wanted, ..)| kind.starts_with(&**wanted)) {
                sys::set_bytes(socket, *level, *name, value)
                    .with_context(|| format!("setting the option {name} of a socket"))?;
            }
        }
        Ok(())
    }

    /// Gives a socket the address that it has to have at our end, if there is one.
    pub fn settle(&self, socket: &Socket, v6: bool) -> Result<()> {
        let Some((ip, bits)) = self.from else { return Ok(()) };
        ensure!(ip.is_ipv6() == v6, "it may only be sent from {ip}");
        let ip = if bits == 0 { ip } else { any_of(ip, bits, u128::from_ne_bytes(crate::handshake::random()?)) };
        // The kernel chooses the port when it knows where the connection goes.
        let _ = sys::set(socket, libc::SOL_IP, libc::IP_BIND_ADDRESS_NO_PORT, &1i32);
        socket.bind(&SocketAddr::new(ip, 0).into()).with_context(|| format!("sending from {ip}"))
    }

    /// For connections that we open.
    pub fn apply(&self, socket: &Socket) -> Result<()> {
        self.mark(socket)?;
        socket.set_tcp_nodelay(true)?;
        if let Some(name) = &self.congestion {
            // It is only a wish.
            let _ = sys::set_bytes(socket, libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_bytes());
        }
        if let Some(window) = self.window {
            sys::set(socket, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, &window)?;
        }
        if let Some(segment) = self.segment {
            sys::set(socket, libc::IPPROTO_TCP, libc::TCP_MAXSEG, &segment)?;
        }
        if self.idle.is_some() || self.interval.is_some() {
            let mut keepalive = TcpKeepalive::new();
            if let Some(idle) = self.idle {
                keepalive = keepalive.with_time(Duration::from_secs(idle.into()));
            }
            if let Some(interval) = self.interval {
                keepalive = keepalive.with_interval(Duration::from_secs(interval.into()));
            }
            socket.set_tcp_keepalive(&keepalive)?;
        }
        if let Some(patience) = self.patience {
            let _ = sys::set(socket, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, &patience);
        }
        Ok(())
    }
}

/// What went through an outbound.
#[derive(Default)]
pub struct Counter {
    pub up: Cell<u64>,
    pub down: Cell<u64>,
}

impl Counter {
    pub fn add(&self, up: usize, down: usize) {
        self.up.set(self.up.get() + up as u64);
        self.down.set(self.down.get() + down as u64);
    }
}

#[derive(Clone)]
pub enum Host {
    Address(IpAddr),
    Name(Rc<str>),
}

impl fmt::Display for Host {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Address(IpAddr::V6(ip)) => write!(out, "[{ip}]"),
            Self::Address(ip) => ip.fmt(out),
            Self::Name(name) => name.fmt(out),
        }
    }
}

/// How an app's data gets into requests of HTTP/2 or HTTP/3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    /// One request brings the answer, and each part of an upload has a request of its own.
    Packets,
    /// One request brings the answer, and another one takes the whole upload.
    Halves,
    /// One request carries both directions.
    Both,
    /// The same as messages of gRPC.
    Grpc,
}

/// Parameters used to rebuild a `quinn_proto::TransportConfig` when cached RTT/MTU values exist.
struct TransportSpec {
    all: u32,
    each: u32,
    idle: Duration,
    gso: bool,
    mtu_upper: Option<u16>,
    congestion: Arc<dyn ControllerFactory + Send + Sync>,
}

impl TransportSpec {
    fn build(&self, initial_rtt: Duration, initial_mtu: Option<u16>) -> Result<Arc<TransportConfig>> {
        let mut made = TransportConfig::default();
        made.max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(103u32.into())
            .stream_receive_window(VarInt::from_u32(self.each))
            .receive_window(VarInt::from_u32(self.all))
            .send_window(LEAST_ROOM)
            .max_idle_timeout(Some(self.idle.try_into()?))
            .initial_rtt(initial_rtt)
            .allow_spin(false)
            .datagram_receive_buffer_size(None)
            .enable_segmentation_offload(self.gso);
        if let Some(mtu) = initial_mtu {
            made.initial_mtu(mtu);
        }
        made.mtu_discovery_config(self.mtu_upper.map(|upper| {
            let mut looks = MtuDiscoveryConfig::default();
            looks.upper_bound(upper);
            looks
        }));
        made.congestion_controller_factory(self.congestion.clone());
        Ok(Arc::new(made))
    }
}

/// What requests need that go over HTTP/3.
pub struct Carrier {
    pub transport: Arc<TransportConfig>,
    spec: TransportSpec,
    /// After this time without a word a connection is over.
    pub idle: Duration,
    /// Milliseconds for which a connection with requests may be quiet.
    pub beat: u64,
    pub beat_explicit: bool,
    /// How much the server may send on all streams and on one of them before somebody takes it.
    pub windows: (u64, u64),
    /// The name of the host, and the fields that are the same in all requests.
    pub authority: Vec<u8>,
    pub constant: Vec<u8>,
    /// Only for a server of Hysteria, which has streams instead of requests.
    pub login: Option<Login>,
}

impl Carrier {
    /// How many requests a connection gets at once. After a login one is for all, as the speed counts for everything
    /// together.
    pub fn most(&self) -> usize {
        if self.login.is_some() { PLAIN_STREAMS } else { STREAMS }
    }

    /// Returns a `TransportConfig` seeded with cached `(rtt_ms, mtu)` when available.
    pub fn transport_for(&self, cached: Option<(u64, u16)>) -> Arc<TransportConfig> {
        let Some((rtt_ms, mtu)) = cached else { return self.transport.clone() };
        let rtt = Duration::from_millis(rtt_ms.clamp(20, 1_000));
        let max_mtu = self.spec.mtu_upper.unwrap_or(1452);
        let mtu = mtu.clamp(1200, max_mtu.max(1200));
        self.spec.build(rtt, Some(mtu)).unwrap_or_else(|_| self.transport.clone())
    }
}

/// What a server of Hysteria hears first.
pub struct Login {
    pub auth: String,
    /// How many bytes we want to send and to receive in a second. 0 leaves it to the network.
    pub up: u64,
    pub down: u64,
}

/// XHTTP and gRPC.
pub struct Http {
    pub mode: Mode,
    pub origin: String,
    /// Up to the session, and what is behind it.
    pub path: String,
    pub query: String,
    pub authority: Constant,
    pub constant: Constant,
    pub carrier: Option<Carrier>,
    /// How requests are made, and whether that is the usual way, for which there is a faster one.
    pub habits: Habits,
    pub is_usual: bool,
    /// A flow is only one request, with a question for a DNS server.
    pub is_question: bool,
    /// Whether an upload pretends to be gRPC.
    pub grpc: bool,
    /// Browser HTTP/2 fingerprint family ("chrome", "firefox", or "safari").
    pub browser: &'static str,
    pub padding: (u64, u64),
    /// The most that one request uploads, and the time between two of them in milliseconds.
    pub most: usize,
    pub pause: u64,
    /// How many connections there are, and how many requests each of them takes at once.
    pub connections: usize,
    pub streams: usize,
    /// How many requests and flows a connection takes in total, and for how many milliseconds.
    pub requests: (u64, u64),
    pub flows: (u64, u64),
    pub age: (u64, u64),
}

/// A request that turns a connection into something else.
pub struct Upgrade {
    /// Up to the key.
    pub request: String,
    /// How many bytes may be sent together with it.
    pub early: usize,
    /// Milliseconds between two signs of life.
    pub beat: u64,
}

pub enum Transport {
    Raw,
    WebSocket(Upgrade),
    /// The same request, but after it come the data without frames.
    Upgrade(Upgrade),
    /// There is a request in front of the data, and an answer that nobody needs.
    Mimic(Mimic),
    Http(Box<Http>),
}

impl Http {
    /// Whether the answer comes in a request of its own.
    pub fn is_split(&self) -> bool {
        matches!(self.mode, Mode::Packets | Mode::Halves)
    }

    /// Whether what an upload says is among the fields of its request.
    pub fn is_hidden(&self) -> bool {
        self.mode == Mode::Packets && self.habits.data.is_some()
    }
}

impl Transport {
    pub fn http(&self) -> Option<&Http> {
        if let Self::Http(http) = self { Some(http) } else { None }
    }
}

/// XTLS Vision.
#[derive(Clone, Copy)]
pub struct Vision {
    /// Whether datagrams for HTTPS may go through it.
    pub takes_quic: bool,
    /// What is shorter than the first number is filled up to between the third and that plus the second, and
    /// everything else gets less than the last.
    pub seed: [usize; 4],
}

impl Vision {
    pub const SEED: [usize; 4] = [900, 500, 900, 256];
}

/// How names become addresses before the server hears of them.
#[derive(Clone, Debug, PartialEq)]
pub struct Finds {
    /// Kinds of addresses in the order in which they are tried.
    pub kinds: Vec<u16>,
    /// Without an address the server does not get the name instead.
    pub must: bool,
}

impl Finds {
    /// Reads a strategy like `UseIPv4`. None if names stay names.
    fn read(text: &str) -> Result<Option<Self>> {
        let text = text.to_lowercase();
        let (must, families) = match (text.strip_prefix("forceip"), text.strip_prefix("useip")) {
            (Some(rest), _) => (true, rest),
            (_, Some(rest)) => (false, rest),
            _ if text.is_empty() || text == "asis" => return Ok(None),
            _ => bail!("nobody knows what {text} is"),
        };
        let kinds = match families {
            "" | "v4v6" => vec![dns::A, dns::AAAA],
            "v6v4" => vec![dns::AAAA, dns::A],
            "v4" => vec![dns::A],
            "v6" => vec![dns::AAAA],
            _ => bail!("nobody knows what {text} is"),
        };
        Ok(Some(Self { kinds, must }))
    }

    /// Whether this is an address that somebody wants.
    pub fn fits(&self, ip: IpAddr) -> bool {
        self.kinds.contains(&if ip.is_ipv6() { dns::AAAA } else { dns::A })
    }
}

/// Who carries the connections to a server.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Via {
    #[default]
    Net,
    /// The server with this tag.
    Tag(String),
    /// The one that is in use.
    Chosen,
}

pub type QuicCacheEntry = ((IpAddr, IpAddr), u64, u16, u64);

/// An outbound that leads to a server.
pub struct Server {
    pub tag: String,
    /// Where it is, unless DNS says something else.
    pub host: Host,
    pub port: u16,
    pub sign: Option<Sign>,
    pub id: [u8; 16],
    pub vision: Option<Vision>,
    /// The encryption of VLESS itself.
    pub crypt: Option<Rc<crypt::Config>>,
    /// Which flows share a connection.
    pub mux: Option<mux::Plan>,
    /// Whether it gets addresses instead of names.
    pub finds: Option<Finds>,
    /// How many connections are ready for new flows as long as there are some.
    pub ready: usize,
    pub transport: Transport,
    /// How streams over datagrams work, if TCP is not used.
    pub kcp: Option<Rc<kcp::Plan>>,
    /// What connections of TCP look like from outside, and what datagrams do.
    pub masks: Rc<[Mask]>,
    pub veils: Option<Rc<veil::Plan>>,
    /// The name that others get to read first, and how far addresses are away for that.
    pub fake: Option<fake::Plan>,
    pub distances: RefCell<fake::Distances>,
    /// Where answers come from, if that is another server.
    pub down: Option<Rc<Server>>,
    /// The server speaks only HTTP/1.1.
    pub old_web: Cell<bool>,
    pub tls: Option<Rc<handshake::Config>>,
    /// Who knows the key that hides its name.
    pub seek: Option<Seek>,
    pub options: Options,
    pub via: Via,
    /// Its name is only looked up at the other end of that.
    pub is_far: bool,
    pub v4: bool,
    pub v6: bool,
    pub prefers_v6: bool,
    /// Milliseconds until the next address of the server is tried as well.
    pub delay: u64,
    pub counter: Rc<Counter>,
    /// Connections that take new requests, or have nothing to do yet.
    pub pool: RefCell<Vec<Token>>,
    /// Until then it gets only small hellos, and when a connection was needed for the last time.
    pub small: Cell<u64>,
    pub last: Cell<u64>,
    /// When a flow has got something from it for the last time.
    pub good: Cell<u64>,
    /// How many requests it takes at once on one connection, as it has said before.
    pub most: Cell<usize>,
    /// How many milliseconds it took to reach it for the last time.
    pub time: Cell<u64>,
    pub best_ip: Cell<Option<(IpAddr, u64)>>,
    pub bad_ips: RefCell<Vec<(IpAddr, u64)>>,
    pub delay_explicit: bool,
    pub pre_used: Cell<u32>,
    pub pre_expired: Cell<u32>,
    pub quic_cache: RefCell<Vec<QuicCacheEntry>>,
    /// Consecutive unheard H3 failures and deadline (ms) for temporary `h3` -> `h2` fallback.
    pub h3_fails: Cell<u8>,
    pub h3_fallback_until: Cell<u64>,
}

/// Where a DNS server is.
#[derive(Clone)]
pub enum Site {
    /// Nobody can be asked.
    Nowhere,
    Address(SocketAddr),
    Name(Rc<str>, u16),
}

/// How a DNS server wants to be asked.
#[derive(Clone, Debug, PartialEq)]
pub enum Speech {
    Datagrams,
    Stream,
    /// In requests to this path. Without `is_secret` there is no TLS.
    Web {
        path: String,
        is_secret: bool,
    },
}

pub struct NameServer {
    pub place: Site,
    pub speech: Speech,
    pub tag: String,
    /// Milliseconds.
    pub patience: u64,
    pub v4: bool,
    /// Asks for IPv6 only if there is a way to it.
    pub v6: bool,
    pub looks_for_ways: bool,
    /// Names that it is asked for first.
    pub names: Option<Names>,
    /// It is not asked for other names.
    pub special: bool,
    /// Nobody else is asked after it.
    pub last: bool,
    pub keeps: bool,
}

#[derive(Clone)]
pub enum Fixed {
    Addresses(Rc<[IpAddr]>),
    Alias(Rc<str>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Action {
    /// We find out the addresses.
    Answer,
    /// It gets an answer without anything in it.
    Refuse(u8),
    /// The server that was asked gets the question.
    Pass,
    Drop,
}

pub struct Dns {
    pub hosts: Vec<(Names, Fixed)>,
    pub servers: Vec<NameServer>,
    /// Whether and for how many milliseconds an old answer is better than none.
    pub stale: u64,
    pub rules: Vec<NameRule>,
    /// Questions that cannot be answered here go to one of our own servers.
    pub passes_through: bool,
}

/// What happens to a question of an app, by kind and name. No kinds means all.
pub struct NameRule {
    pub kinds: Vec<(u16, u16)>,
    pub names: Option<Names>,
    pub action: Action,
}

/// Refuses settings that are not `known`, unless they are switched off.
pub fn only(value: &Value, place: &str, known: &[&str]) -> Result<()> {
    for (name, value) in value.as_object().into_iter().flatten() {
        let is_off = match value {
            Value::Null | Value::Bool(false) => true,
            Value::Number(number) => number.as_f64() == Some(0.0),
            Value::String(text) => text.is_empty(),
            Value::Array(list) => list.is_empty(),
            Value::Object(parts) => parts.is_empty() || parts.get("enabled") == Some(&Value::Bool(false)),
            Value::Bool(true) => false,
        };
        ensure!(is_off || known.contains(&name.as_str()), "{place}.{name} is not supported");
    }
    Ok(())
}

pub fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// Several texts, or a single one.
pub fn texts(value: &Value) -> impl Iterator<Item = &str> {
    value.as_str().into_iter().chain(list(value).filter_map(Value::as_str))
}

pub fn text<'a>(value: &'a Value, or: &'a str) -> &'a str {
    value.as_str().filter(|text| !text.is_empty()).unwrap_or(or)
}

pub fn number(value: &Value, or: u64) -> Result<u64> {
    match value {
        Value::Null => Ok(or),
        Value::String(text) => text.trim().parse().with_context(|| format!("{text} is no number")),
        value => value.as_u64().with_context(|| format!("{value} is no number")),
    }
}

/// A number, or a range like `100-1000`.
pub fn range(value: &Value, or: (u64, u64)) -> Result<(u64, u64)> {
    match value.as_str().and_then(|text| text.split_once('-')) {
        Some((from, to)) => Ok((from.trim().parse()?, to.trim().parse()?)),
        None if value.is_null() || value == "" => Ok(or),
        None => number(value, 0).map(|number| (number, number)),
    }
}

fn port(value: &Value) -> Result<u16> {
    u16::try_from(number(value, 0)?).ok().filter(|port| *port > 0).with_context(|| format!("{value} is no port"))
}

/// The UUID of a user, or what stands for a short name.
fn user(text: &str) -> Result<[u8; 16]> {
    if (1..=30).contains(&text.len()) {
        let made = digest::digest(&SHA1_FOR_LEGACY_USE_ONLY, &[&[0; 16], text.as_bytes()].concat());
        let mut id: [u8; 16] = made.as_ref()[..16].try_into()?;
        (id[6], id[8]) = (id[6] & 0x0f | 0x50, id[8] & 0x3f | 0x80);
        return Ok(id);
    }
    hex(text)?.try_into().ok().context("this is no UUID")
}

pub fn hex(text: &str) -> Result<Vec<u8>> {
    let digits = text
        .chars()
        .filter(|letter| *letter != '-' && *letter != ':')
        .map(|letter| letter.to_digit(16).map(|digit| digit as u8));
    let digits: Vec<u8> = digits.collect::<Option<_>>().context("this is no hexadecimal number")?;
    ensure!(digits.len().is_multiple_of(2), "this is no hexadecimal number");
    Ok(digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect())
}

/// A path with its rights, like `/a/b.sock,0600`.
fn file(text: &str) -> Result<(PathBuf, u32)> {
    let (path, rights) = text.split_once(',').unwrap_or((text, "0600"));
    Ok((path.into(), u32::from_str_radix(rights, 8).with_context(|| format!("wrong rights of {path}"))?))
}

pub fn read(text: &[u8]) -> Result<Config> {
    let all: Value = serde_json::from_slice(text).context("the config is no JSON")?;
    only(&all, "config", &["log", "api", "metrics", "stats", "policy", "dns", "inbounds", "outbounds", "routing"])?;
    let log = &all["log"];
    let level = match text_of(&log["loglevel"], "warning") {
        "none" => Level::None,
        "error" => Level::Error,
        "warning" => Level::Warning,
        "info" => Level::Info,
        _ => Level::Debug,
    };
    let api = all["api"]["listen"].as_str().map(file).transpose()?;
    let inbounds = list(&all["inbounds"]).map(inbound).collect::<Result<_>>()?;
    let (servers, complaints) = team(&all)?;
    let mut ways = vec![(all["metrics"]["tag"].as_str().unwrap_or("metrics").to_owned(), Way::Metrics)];
    let (mut direct, mut answers, mut detour) = (Options::default(), Vec::new(), "");
    for outbound in list(&all["outbounds"]) {
        let tag = outbound["tag"].as_str().unwrap_or_default();
        let way = match outbound["protocol"].as_str().unwrap_or_default() {
            "vless" => continue,
            "freedom" => {
                only(outbound, tag, &["tag", "protocol", "settings", "streamSettings"])?;
                only(&outbound["settings"], tag, &["firewall"])?;
                only(&outbound["streamSettings"], tag, &["sockopt"])?;
                let rules: Vec<_> = list(&outbound["settings"]["firewall"]).collect();
                match rules[..] {
                    [] => {
                        direct = options(&outbound["streamSettings"]["sockopt"], tag)?;
                        Way::Direct
                    }
                    [rule] if rule["action"] == "block" => {
                        if rule["delay"] == 0 {
                            Way::Block
                        } else {
                            Way::Silence
                        }
                    }
                    _ => bail!("{tag}.settings.firewall is not supported"),
                }
            }
            "dns" => {
                // Another address only matters for questions that take a detour, and then we choose it.
                only(&outbound["settings"], tag, &["userLevel", "rules", "rewriteAddress"])?;
                only(&outbound["streamSettings"], tag, &["sockopt"])?;
                answers = list(&outbound["settings"]["rules"]).map(answer).collect::<Result<_>>()?;
                detour = outbound["streamSettings"]["sockopt"]["dialerProxy"].as_str().unwrap_or_default();
                Way::Names
            }
            // Only questions take this one.
            "loopback" => continue,
            protocol => bail!("the outbound {protocol} is not supported"),
        };
        ways.push((tag.to_owned(), way));
    }

    let passes_through = !detour.is_empty();
    let is_loop = |outbound: &Value| outbound["protocol"] == "loopback" && outbound["tag"] == detour;
    ensure!(
        !passes_through || self::list(&all["outbounds"]).any(is_loop),
        "the detour {detour} for questions is not supported"
    );

    let routing = &all["routing"];
    only(routing, "routing", &["domainStrategy", "balancers", "rules"])?;
    let (members, used, watch) = group(&routing["balancers"][0], &servers)?;
    // Rules may name servers. All others mean the one that is in use.
    let mut chosen = Vec::new();
    for value in self::list(&routing["rules"]) {
        if let Some(server) = servers.iter().find(|server| value["outboundTag"] == *server.tag) {
            ways.push((server.tag.clone(), Way::Server(chosen.len())));
            chosen.push(server.tag.clone());
        }
    }
    let list = self::list(&routing["rules"]).map(|value| rule(value, &ways)).collect::<Result<_>>()?;
    Ok(Config {
        level,
        access: log["access"] != "none",
        log_names: log["dnsLog"] == true,
        api,
        inbounds,
        servers,
        members,
        used,
        complaints,
        watch,
        direct,
        rules: Rules { list, chosen },
        dns: dns(&all["dns"], answers, passes_through)?,
    })
}

/// All servers in the config `all`. If some of them stand in for the first one, it works without those that are
/// wrong, and there are complaints about them.
fn team(all: &Value) -> Result<(Vec<Server>, Vec<Error>)> {
    let is_group = all["routing"]["balancers"][0]["strategy"]["type"] == "failover";
    let (mut servers, mut complaints) = (Vec::new(), Vec::new());
    for one in read_servers(all) {
        match one {
            Err(error) if is_group && !servers.is_empty() => complaints.push(error),
            one => servers.push(one?),
        }
    }
    let ways: Vec<_> = servers.iter().map(|server| check_way(server, &servers)).collect();
    let mut kept = Vec::new();
    for (server, way) in servers.into_iter().zip(ways) {
        match way {
            Ok(()) => kept.push(server),
            Err(error) if is_group && !kept.is_empty() => complaints.push(error),
            Err(error) => {
                // The complaints may tell the reason.
                let all: Vec<_> = [error].iter().chain(&complaints).map(|error| format!("{error:#}")).collect();
                bail!("{}", all.join("; "));
            }
        }
    }
    Ok((kept, complaints))
}

/// It must be possible to get to a server that is behind others.
fn check_way(server: &Server, all: &[Server]) -> Result<()> {
    let mut next = server;
    for step in 0.. {
        let Via::Tag(tag) = &next.via else { break };
        ensure!(step < all.len(), "{}: sockopt.dialerProxy leads in a circle", server.tag);
        let found = all.iter().find(|server| server.tag == *tag);
        next = found.with_context(|| format!("{}: there is no server {tag} for sockopt.dialerProxy", server.tag))?;
    }
    Ok(())
}

/// Which servers may be in use, if we decide that, with which of them it begins, and how to find out whether they
/// work.
fn group(balancer: &Value, servers: &[Server]) -> Result<(Vec<usize>, usize, Watch)> {
    only(balancer, "routing.balancers", &["tag", "selector", "strategy"])?;
    let strategy = &balancer["strategy"];
    only(strategy, "routing.balancers.strategy", &["type", "settings"])?;
    let settings = &strategy["settings"];
    only(settings, "routing.balancers.strategy.settings", &["url", "back", "used"])?;
    let members: Vec<_> = match text(&strategy["type"], "random") {
        "failover" => {
            let starts: Vec<_> = texts(&balancer["selector"]).collect();
            let is_one = |server: &Server| starts.iter().any(|start| server.tag.starts_with(start));
            (0..servers.len()).filter(|at| is_one(&servers[*at])).collect()
        }
        // It does not matter as long as there is only one.
        "random" => Vec::new(),
        other => bail!("the strategy {other} is not supported"),
    };
    let used = members.iter().position(|at| settings["used"] == *servers[*at].tag).unwrap_or(0);
    let back = settings["back"].as_u64().map(|seconds| seconds.saturating_mul(1000));
    Ok((members, used, Watch::new(text(&settings["url"], group::USUAL), back)?))
}

fn text_of<'a>(value: &'a Value, or: &'a str) -> &'a str {
    text(value, or)
}

fn accounts(settings: &Value) -> Result<Vec<(String, String)>> {
    let account = |one: &Value| Some((one["user"].as_str()?.to_owned(), one["pass"].as_str()?.to_owned()));
    list(&settings["accounts"]).map(account).collect::<Option<_>>().context("an account without a password")
}

fn inbound(value: &Value) -> Result<Inbound> {
    let tag = value["tag"].as_str().unwrap_or_default();
    only(value, tag, &["tag", "listen", "port", "protocol", "settings", "sniffing", "streamSettings"])?;
    let (settings, stream) = (&value["settings"], &value["streamSettings"]);
    only(stream, tag, &["sockopt"])?;
    let listen = value["listen"].as_str().unwrap_or("127.0.0.1");
    let mut accounts = Vec::new();
    let kind = match (value["protocol"].as_str().unwrap_or_default(), stream["sockopt"]["tproxy"].as_str()) {
        ("tunnel" | "dokodemo-door", way) => {
            only(settings, tag, &["allowedNetwork", "network", "followRedirect", "rewriteAddress", "rewritePort"])?;
            let networks = settings["allowedNetwork"].as_str().unwrap_or("tcp");
            let has = |name| networks.split(',').any(|network| network.trim() == name);
            match way {
                Some("tproxy") => Kind::Tproxy { tcp: has("tcp"), udp: has("udp") },
                Some("redirect") => Kind::Redirect,
                _ if listen.starts_with('/') => Kind::Metrics,
                _ => bail!("the inbound {tag} is not supported"),
            }
        }
        ("socks", _) => {
            only(settings, tag, &["auth", "accounts", "udp"])?;
            if text(&settings["auth"], "noauth") != "noauth" {
                accounts = self::accounts(settings)?;
                ensure!(!accounts.is_empty(), "{tag} has no accounts");
            }
            Kind::Socks
        }
        ("http", _) => {
            only(settings, tag, &["accounts"])?;
            accounts = self::accounts(settings)?;
            Kind::Http
        }
        // Xray opens a device itself. Ours has only what the daemon knows.
        ("tun", _) => {
            only(settings, tag, &["file", "mtu", "offload"])?;
            Kind::Device
        }
        (protocol, _) => bail!("the inbound {protocol} is not supported"),
    };
    let sniffing = &value["sniffing"];
    only(sniffing, tag, &["enabled", "destOverride", "routeOnly"])?;
    let (sniffs, by_address) = (sniffing["enabled"] == true, sniffing["routeOnly"] == true);
    let place = if kind == Kind::Device {
        // Only whoever starts us knows the number of its file.
        let file = match &settings["file"] {
            Value::Null => None,
            file => Some(file.as_i64().and_then(|file| file.try_into().ok()).context("the device is not a file")?),
        };
        let mtu = number(&settings["mtu"], 1500)?;
        ensure!((1280..=65_000).contains(&mtu), "{tag} cannot have packets of {mtu} bytes");
        Place::Device(file, mtu as usize, settings["offload"] == true)
    } else if listen.starts_with('/') {
        let (path, rights) = file(listen)?;
        Place::File(path, rights)
    } else {
        let address = listen.parse().with_context(|| format!("wrong address {listen}"))?;
        Place::Port(SocketAddr::new(address, port(&value["port"])?))
    };
    let mut sockets = stream["sockopt"].clone();
    if let Some(sockets) = sockets.as_object_mut() {
        sockets.remove("tproxy");
    }
    let options = options(&sockets, tag)?;
    Ok(Inbound { tag: tag.into(), kind, place, sniffs, by_address, accounts, options })
}

pub fn options(value: &Value, place: &str) -> Result<Options> {
    let known = [
        "mark",
        "tcpCongestion",
        "tcpKeepAliveIdle",
        "tcpKeepAliveInterval",
        "tcpUserTimeout",
        "customSockopt",
        "domainStrategy",
        "happyEyeballs",
        "tcpFastOpen",
        "tcpMptcp",
        "tcpWindowClamp",
        "tcpMaxSeg",
        "interface",
        // Whether these are also for the server with the answers.
        "penetrate",
    ];
    only(value, place, &known)?;
    let amount = |name: &str| value[name].as_u64().map(|number| number as u32).filter(|number| *number > 0);
    let one = |value: &Value| -> Result<_> {
        let read = |name: &str, or| text(&value[name], or).parse().with_context(|| format!("wrong option {value}"));
        let bytes = match value["type"].as_str() {
            Some("int") => read("value", "0").map(|number: i32| number.to_ne_bytes().to_vec())?,
            _ => value["value"].as_str().unwrap_or_default().as_bytes().to_vec(),
        };
        // 6 is TCP.
        Ok((read("level", "6")?, read("opt", "")?, bytes))
    };
    let mut more = Vec::new();
    for option in list(&value["customSockopt"]) {
        only(option, "customSockopt", &["system", "network", "level", "opt", "type", "value"])?;
        // Some are only for other systems.
        if ["android", "linux"].contains(&text(&option["system"], "android")) {
            let (level, name, value) = one(option)?;
            more.push((text(&option["network"], "").to_owned(), level, name, value));
        }
    }
    let disabled = value["tcpKeepAliveIdle"].as_i64().is_some_and(|v| v < 0);
    Ok(Options {
        mark: number(&value["mark"], 0)? as u32,
        fast: value["tcpFastOpen"] == true || value["tcpFastOpen"].as_i64().is_some_and(|size| size > 0),
        several: value["tcpMptcp"] == true,
        device: value["interface"].as_str().filter(|name| !name.is_empty()).map(str::to_owned),
        window: amount("tcpWindowClamp"),
        segment: amount("tcpMaxSeg"),
        congestion: value["tcpCongestion"].as_str().filter(|name| !name.is_empty()).map(str::to_owned),
        idle: if disabled { None } else { amount("tcpKeepAliveIdle").or(Some(270)) },
        interval: if disabled { None } else { amount("tcpKeepAliveInterval").or(Some(60)) },
        patience: if disabled { None } else { amount("tcpUserTimeout").or(Some(30_000)) },
        from: None,
        more,
    })
}

/// The outbounds in `config` that lead to a server.
pub fn servers(config: &Value) -> Result<Vec<Server>> {
    read_servers(config).collect()
}

fn read_servers(config: &Value) -> impl Iterator<Item = Result<Server>> {
    let servers = list(&config["outbounds"]).filter(|outbound| outbound["protocol"] == "vless");
    servers.map(|outbound| server(outbound).with_context(|| text(&outbound["tag"], "the server").to_owned()))
}

fn server(outbound: &Value) -> Result<Server> {
    only(outbound, "outbound", &["tag", "protocol", "settings", "streamSettings", "sendThrough", "targetStrategy"])?;
    let (settings, stream) = (&outbound["settings"], &outbound["streamSettings"]);
    let fallback_settings;
    let settings = if settings["vnext"].is_array()
        && let Some(first) = settings["vnext"][0].as_object()
        && let Some(user) =
            first.get("users").and_then(Value::as_array).and_then(|u| u.first()).and_then(Value::as_object)
    {
        let mut flat = serde_json::Map::new();
        for (k, v) in first {
            if k != "users" {
                flat.insert(k.clone(), v.clone());
            }
        }
        for (k, v) in user {
            flat.insert(k.clone(), v.clone());
        }
        fallback_settings = Value::Object(flat);
        &fallback_settings
    } else {
        settings
    };
    let known = ["address", "port", "id", "encryption", "flow", "level", "email", "multiplex", "testpre", "testseed"];
    only(settings, "settings", &known)?;
    let crypt = match text(&settings["encryption"], "none") {
        "none" => None,
        text => Some(Rc::new(crypt::Config::read(text).context("settings.encryption")?)),
    };
    let known = [
        "network",
        "method",
        "security",
        "tlsSettings",
        "realitySettings",
        "rawSettings",
        "tcpSettings",
        "wsSettings",
        "httpupgradeSettings",
        "grpcSettings",
        "xhttpSettings",
        "splithttpSettings",
        "kcpSettings",
        "hysteriaSettings",
        "finalmask",
        "sockopt",
    ];
    only(stream, "streamSettings", &known)?;
    only(&stream["finalmask"], "finalmask", &["quicParams", "tcp", "udp"])?;
    let address =
        settings["address"].as_str().context("there is no address")?.trim_start_matches('[').trim_end_matches(']');
    let host = address.parse().map_or_else(|_| Host::Name(address.to_lowercase().into()), Host::Address);
    let port = port(&settings["port"])?;

    let security = text(&stream["security"], "none");
    let (is_real, own) = match security {
        "none" => (false, &Value::Null),
        "tls" => (false, &stream["tlsSettings"]),
        "reality" => (true, &stream["realitySettings"]),
        _ => bail!("streamSettings.security {security} is not supported"),
    };
    let is_secure = security != "none";
    let name = text(&own["serverName"], address);
    let mut sockets = stream["sockopt"].clone();
    let via = match sockets.as_object_mut().and_then(|parts| parts.remove("dialerProxy")) {
        Some(Value::String(tag)) if !tag.is_empty() => Via::Tag(tag),
        _ => Via::Net,
    };
    let wanted = sockets.as_object_mut().and_then(|parts| parts.remove("addressPortStrategy")).unwrap_or_default();
    let sign = Sign::read(text(&wanted, ""), &host)?;
    let sockets = &sockets;
    // Those for the other protocol do not matter, but wrong ones are wrong.
    let veils = veil::Plan::read(&stream["finalmask"]["udp"])?;
    // How much longer datagrams get, if somebody can find out how long they may be.
    let growth = veils.as_ref().map_or(Some(0), |plan| plan.growth()).filter(|_| via == Via::Net);
    let network = text(&stream["network"], text(&stream["method"], "raw"));
    let mut down = None;
    // Mistakes count even where there is no QUIC.
    quic((&stream["finalmask"]["quicParams"], None), (!matches!(network, "xhttp" | "splithttp")).then_some(""))?;
    let transport = match network {
        "raw" | "tcp" => {
            let own = &stream[if stream["rawSettings"].is_object() { "rawSettings" } else { "tcpSettings" }];
            only(own, "rawSettings", &["header"])?;
            match text(&own["header"]["type"], "none") {
                "none" => Transport::Raw,
                "http" => Transport::Mimic(Mimic::read(&own["header"])?),
                other => bail!("rawSettings.header.type {other} is not supported"),
            }
        }
        "kcp" | "mkcp" if !is_real => Transport::Raw,
        "ws" | "websocket" if !is_real => {
            let own = &stream["wsSettings"];
            only(own, "wsSettings", &["path", "host", "headers", "heartbeatPeriod"])?;
            Transport::WebSocket(upgrade(own, name, true)?)
        }
        "httpupgrade" if !is_real => {
            let own = &stream["httpupgradeSettings"];
            only(own, "httpupgradeSettings", &["path", "host", "headers"])?;
            Transport::Upgrade(upgrade(own, name, false)?)
        }
        "grpc" | "gun" => {
            let place = format!("{address}:{port}");
            Transport::Http(Box::new(grpc(&stream["grpcSettings"], if is_real { &place } else { name })?))
        }
        "xhttp" | "splithttp" => {
            // Only then Xray takes HTTP/3, too.
            let is_quic = !is_real && protocols(own) == ["h3"];
            let family = if is_secure { text(&own["fingerprint"], "") } else { "" };
            let params = is_quic.then_some((&stream["finalmask"]["quicParams"], growth));
            let own = if stream["xhttpSettings"].is_object() {
                &stream["xhttpSettings"]
            } else {
                &stream["splithttpSettings"]
            };
            let own = whole(own);
            if own["downloadSettings"].is_object() {
                down = Some(Rc::new(other_server(outbound, &own["downloadSettings"], &stream["sockopt"])?));
            }
            Transport::Http(Box::new(http_for(&own, name, is_real, params, family)?))
        }
        "hysteria" if security == "tls" => {
            let params = (&stream["finalmask"]["quicParams"], growth);
            Transport::Http(Box::new(hysteria(&stream["hysteriaSettings"], params)?))
        }
        _ => bail!("streamSettings.network {network} with the security {security} is not supported"),
    };
    let kcp = matches!(network, "kcp" | "mkcp").then(|| kcp::Plan::read(&stream["kcpSettings"])).transpose()?;
    let flow = text(&settings["flow"], "");
    let vision = match (flow, &transport) {
        ("", _) => None,
        ("xtls-rprx-vision" | "xtls-rprx-vision-udp443", transport)
            if crypt.is_some() || is_secure && kcp.is_none() && matches!(transport, Transport::Raw) =>
        {
            let seed: Vec<_> = list(&settings["testseed"])
                .map(|one| number(one, 0).map(|one| one as usize))
                .collect::<Result<_>>()
                .context("settings.testseed")?;
            let seed = seed.first_chunk().copied().unwrap_or(Vision::SEED);
            ensure!(seed[1] > 0 && seed[3] > 0, "settings.testseed: the second and the last number cannot be 0");
            ensure!(seed[2] >= seed[0], "settings.testseed: the third number must be >= the first");
            Some(Vision { takes_quic: flow.ends_with("-udp443"), seed })
        }
        _ => bail!("settings.flow {flow} over {network} is not supported"),
    };
    let mux = mux::Plan::read(&settings["multiplex"]).context("settings")?;
    let is_too_much = vision.is_some() && mux.as_ref().is_some_and(mux::Plan::takes_streams);
    ensure!(!is_too_much, "settings.multiplex.maxInnerConns: with Vision only datagrams can go together");
    let tls = is_secure.then(|| if is_real { reality(own, name) } else { tls(own, name, &transport) }).transpose()?;

    // It may be different, which shows when the first connection is there.
    let is_old = !is_secure || protocols(own) == ["http/1.1"] && text(&own["fingerprint"], "") == "unsafe";
    let old_web = is_old && transport.http().is_some_and(|http| http.mode != Mode::Grpc && http.carrier.is_none());

    let families = text(&sockets["domainStrategy"], "AsIs").to_lowercase();
    let eyes = &sockets["happyEyeballs"];
    only(eyes, "sockopt.happyEyeballs", &["prioritizeIPv6", "interleave", "tryDelayMs", "maxConcurrentTry"])?;
    let carrier = transport.http().and_then(|http| http.carrier.as_ref());
    let (is_quic, most) = (carrier.is_some(), carrier.map_or(STREAMS, Carrier::most));
    let is_tcp = !is_quic && kcp.is_none();
    let (fake, masks) = match fake::Plan::find(&stream["finalmask"]["tcp"])? {
        Some(fake) => (Some(fake), Rc::default()),
        None => (None, Mask::read(&stream["finalmask"]["tcp"])?),
    };
    // Otherwise the real name would go out alone.
    let is_faked = veils.as_ref().is_some_and(|plan| plan.fake.is_some());
    ensure!(is_tcp || is_faked || fake.is_none(), "over UDP the fake name has to be fakequic in finalmask.udp");
    ensure!(!is_tcp || !is_faked || fake.is_some(), "over TCP the fake name has to be fakehello in finalmask.tcp");
    let (fake, masks) = if is_tcp { (fake, masks) } else { (None, Rc::default()) };
    let mut options = options(sockets, "sockopt")?;
    if fake.is_some() {
        ensure!(tls.is_some(), "fakehello is for TLS or REALITY");
        // Nothing may go out before it, or another way.
        (options.fast, options.several) = (false, false);
    }
    options.from = match text(&outbound["sendThrough"], "") {
        "" => None,
        text => Some(own_addresses(text).with_context(|| format!("sendThrough {text}"))?),
    };
    Ok(Server {
        tag: outbound["tag"].as_str().unwrap_or_default().to_owned(),
        host,
        port,
        sign,
        id: user(settings["id"].as_str().context("there is no id")?).context("settings.id")?,
        vision,
        crypt,
        mux,
        finds: Finds::read(text(&outbound["targetStrategy"], "")).context("targetStrategy")?,
        ready: number(&settings["testpre"], 0)?.min(32) as usize,
        transport,
        kcp: kcp.map(Rc::new),
        masks,
        veils,
        fake,
        distances: RefCell::default(),
        down,
        old_web: Cell::new(old_web),
        tls: tls.map(Rc::new),
        seek: if security == "tls" { Seek::read(own, name)? } else { None },
        options,
        is_far: via != Via::Net && families == "asis",
        via,
        v4: !families.ends_with("ipv6"),
        v6: !families.ends_with("ipv4"),
        prefers_v6: families.ends_with("v6v4") || eyes["prioritizeIPv6"] == true,
        delay: number(&eyes["tryDelayMs"], 250)?.max(50),
        counter: Rc::default(),
        pool: RefCell::default(),
        small: Cell::default(),
        last: Cell::default(),
        good: Cell::default(),
        most: Cell::new(most),
        time: Cell::default(),
        best_ip: Cell::default(),
        bad_ips: RefCell::default(),
        delay_explicit: !eyes["tryDelayMs"].is_null(),
        pre_used: Cell::default(),
        pre_expired: Cell::default(),
        quic_cache: RefCell::default(),
        h3_fails: Cell::default(),
        h3_fallback_until: Cell::default(),
    })
}

/// Reads an address of this phone, or a range of them.
fn own_addresses(text: &str) -> Result<(IpAddr, u8)> {
    let (address, bits) = text.split_once('/').unwrap_or((text, "0"));
    // Those of the app that asks would be `origin` and `srcip`, but a phone has only its own ones.
    let (ip, bits): (IpAddr, u8) = (address.parse().context("this is no address")?, bits.parse()?);
    ensure!(bits <= if ip.is_ipv6() { 128 } else { 32 }, "there are not so many bits");
    Ok((ip, bits))
}

/// An address with the same first `bits` as `ip`. The others come from `dice`.
pub fn any_of(ip: IpAddr, bits: u8, dice: u128) -> IpAddr {
    let mask = |all: u32| u128::MAX.checked_shl(all - u32::from(bits)).unwrap_or(0);
    match ip {
        IpAddr::V4(ip) => {
            let mask = mask(32) as u32;
            Ipv4Addr::from_bits(ip.to_bits() & mask | dice as u32 & !mask).into()
        }
        IpAddr::V6(ip) => {
            let mask = mask(128);
            Ipv6Addr::from_bits(ip.to_bits() & mask | dice & !mask).into()
        }
    }
}

/// The server from which answers come if it is another one.
fn other_server(outbound: &Value, settings: &Value, sockets: &Value) -> Result<Server> {
    let mut stream = settings.clone();
    let place = stream.as_object_mut().context("downloadSettings is wrong")?;
    // It may be the same server, only seen from another side.
    let mut or_same =
        |name: &str| place.remove(name).filter(|value| *value != "").unwrap_or(outbound["settings"][name].clone());
    let (address, port) = (or_same("address"), or_same("port"));
    if sockets["penetrate"] == true {
        place.insert("sockopt".into(), sockets.clone());
    }
    let id = &outbound["settings"]["id"];
    let made = json!({
        "protocol": "vless", "tag": outbound["tag"], "streamSettings": stream,
        "settings": { "address": address, "port": port, "id": id, "encryption": "none" },
    });
    let mut made = server(&made).context("downloadSettings")?;
    match &mut made.transport {
        Transport::Http(http) if http.mode != Mode::Grpc && made.down.is_none() => http.mode = Mode::Packets,
        _ => bail!("downloadSettings.network must be xhttp"),
    }
    Ok(made)
}

/// Reads base64 as it is used in links.
pub fn base64(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for letter in text.trim_end_matches('=').bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        (bits, count) = (bits << 6 | u32::from(value), count + 6);
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// Fields that Chrome sends with a request, and those the user wants, which take their place.
fn fields<'a>(own: &'a Value, usual: &[(&'a str, &'a str)]) -> Vec<(String, String)> {
    let mut fields: Vec<_> = usual.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
    for (name, value) in own.as_object().into_iter().flatten() {
        fields.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
        if !name.eq_ignore_ascii_case("host") {
            fields.push((name.clone(), value.as_str().unwrap_or_default().to_owned()));
        }
    }
    fields
}

/// The same as browsers write them in HTTP/1.1.
fn old_names(fields: &[(String, String)]) -> Vec<(String, String)> {
    let old = |name: &str| match name {
        "dnt" => "DNT".into(),
        name if name.starts_with("sec-ch-") || name.contains(char::is_uppercase) => name.to_owned(),
        name => {
            let parts =
                name.split('-').map(|part| part[..part.len().min(1)].to_uppercase() + part.get(1..).unwrap_or(""));
            parts.collect::<Vec<_>>().join("-")
        }
    };
    fields.iter().filter(|(name, _)| name != "priority").map(|(name, value)| (old(name), value.clone())).collect()
}

/// The name of the host in the config, or among the fields.
fn host_of<'a>(settings: &'a Value, or: &'a str) -> &'a str {
    let field =
        settings["headers"].as_object().into_iter().flatten().find(|(name, _)| name.eq_ignore_ascii_case("host"));
    text(&settings["host"], field.and_then(|(_, value)| value.as_str()).unwrap_or(or))
}

/// A path, which begins with a slash, and what follows it.
fn path_of(settings: &Value) -> Result<(String, String)> {
    let path = settings["path"].as_str().unwrap_or_default();
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    ensure!(!query.contains(|letter| letter == ' ' || char::is_control(letter)), "the path has a wrong end");
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok((format!("{slash}{path}"), query.to_owned()))
}

/// What of it can be said at once.
const LONGEST: usize = 600;

/// The request for a WebSocket, or for something that begins like one.
fn upgrade(settings: &Value, name: &str, is_web: bool) -> Result<Upgrade> {
    let (path, query) = path_of(settings)?;
    let (mut rest, mut early) = (Vec::new(), 0);
    for part in query.split('&').filter(|part| !part.is_empty()) {
        // This is only for the client. No server takes much more.
        match part.strip_prefix("ed=").map(str::parse::<usize>) {
            Some(Ok(size)) => early = size.min(4096),
            _ => rest.push(part),
        }
    }
    let rest = if rest.is_empty() { String::new() } else { format!("?{}", rest.join("&")) };
    // Without a WebSocket Xray takes everything as the path.
    let path = if is_web { escape(&path, "/;,!'()*[]%") + &rest } else { escape(&(path + &rest), "/;,") };
    ensure!(path.len() < LONGEST, "the path is too long");
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n", host_of(settings, name));
    let usual = [
        ("User-Agent", AGENT.as_str()),
        ("Accept", "*/*"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Cache-Control", "no-cache"),
        ("Pragma", "no-cache"),
        ("Sec-Fetch-Dest", "empty"),
        ("Sec-Fetch-Mode", "websocket"),
        ("Sec-Fetch-Site", "same-origin"),
    ];
    for (name, value) in fields(&settings["headers"], &usual) {
        write!(request, "{name}: {value}\r\n")?;
    }
    request.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ");
    Ok(Upgrade { request, early, beat: number(&settings["heartbeatPeriod"], 0)?.saturating_mul(1000) })
}

/// Escapes what cannot be in a part of a path, except for the letters in `more`.
fn escape(text: &str, more: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+:=@".contains(&byte) || more.as_bytes().contains(&byte) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The path of the service, which may have names of its own for what it does.
fn service(name: &str, several: bool) -> String {
    let Some(own) = name.strip_prefix('/') else {
        return format!("/{}/{}", escape(name, ""), if several { "TunMulti" } else { "Tun" });
    };
    let (front, last) = own.rsplit_once('/').unwrap_or(("", own));
    let (one, more) = last.split_once('|').unwrap_or((last, last));
    let more = more.split('|').next().unwrap_or_default();
    let front: Vec<_> = front.split('/').map(|part| escape(part, "")).collect();
    format!("/{}/{}", front.join("/"), escape(if several { more } else { one }, ""))
}

fn grpc(settings: &Value, name: &str) -> Result<Http> {
    // The others tell how the connection is kept. We look after it in our own way.
    let known = [
        "serviceName",
        "authority",
        "multiMode",
        "user_agent",
        "idle_timeout",
        "health_check_timeout",
        "permit_without_stream",
        "initial_windows_size",
    ];
    only(settings, "grpcSettings", &known)?;
    let path = service(settings["serviceName"].as_str().unwrap_or_default(), settings["multiMode"] == true);
    ensure!(path.len() < LONGEST, "grpcSettings.serviceName is too long");
    let origin = text(&settings["authority"], name).to_owned();
    let fields = [
        ("content-type", "application/grpc"),
        ("user-agent", text(&settings["user_agent"], &AGENT)),
        ("te", "trailers"),
    ];
    Ok(Http {
        mode: Mode::Grpc,
        habits: Habits::default(),
        is_usual: true,
        is_question: false,
        authority: Constant::new(&[(":authority", &origin)], fields.len()),
        constant: Constant::new(&fields, 0),
        carrier: None,
        origin,
        path,
        query: String::new(),
        grpc: true,
        browser: "chrome",
        padding: (0, 0),
        most: usize::MAX,
        pause: 0,
        connections: 3,
        streams: usize::MAX,
        requests: (u64::MAX, u64::MAX),
        flows: (u64::MAX, u64::MAX),
        age: (u64::MAX, u64::MAX),
    })
}

/// How connections over QUIC work, with what the user wants to have otherwise. Datagrams get longer by `growth`
/// on their way, if that is known.
fn quic((params, growth): (&Value, Option<usize>), auth: Option<&str>) -> Result<Carrier> {
    let known = [
        "congestion",
        "brutalUp",
        "brutalDown",
        "brutalDisableLossCompensation",
        "bbrProfile",
        "debug",
        "initStreamReceiveWindow",
        "maxStreamReceiveWindow",
        "initConnectionReceiveWindow",
        "maxConnectionReceiveWindow",
        "maxIdleTimeout",
        "keepAlivePeriod",
        "disablePathMTUDiscovery",
        "disableGSO",
        // Our packets do not look like those of Chrome in any case.
        "disableChromeParrot",
        // Only of interest for a server.
        "maxIncomingStreams",
        "disableStatelessReset",
    ];
    only(params, QUIC, &known)?;
    let (up, down) = (speed(&params["brutalUp"], "brutalUp")?, speed(&params["brutalDown"], "brutalDown")?);
    let is_plain = auth.is_some();
    let way = text(&params["congestion"], "").to_lowercase();
    // How fast it is from the beginning, and how fast it gets if the server agrees.
    let (first, then) = match way.as_str() {
        "bbr" | "reno" => (0, 0),
        "" | "brutal" if is_plain => (0, up),
        "" => (0, 0),
        "force-brutal" => {
            ensure!(up > 0, "{QUIC}: force-brutal needs brutalUp");
            (up, 0)
        }
        "brutal" => bail!("{QUIC}.congestion: brutal is only for hysteria. Here it is force-brutal, bbr or reno"),
        other => bail!("{QUIC}.congestion {other} does not exist"),
    };
    // Zero leaves it to us.
    let amount = |name: &str, or: u64| number(&params[name], 0).map(|number| if number == 0 { or } else { number });
    let window = |first: &str, last: &str, or: u32| -> Result<u32> {
        Ok(amount(last, amount(first, or.into())?)?.clamp(16 << 10, 1 << 30) as u32)
    };
    let usual = if is_plain { (20 << 20, 8 << 20) } else { (h2::CONNECTION_WINDOW, h2::STREAM_WINDOW) };
    let all = window("initConnectionReceiveWindow", "maxConnectionReceiveWindow", usual.0)?;
    let each = window("initStreamReceiveWindow", "maxStreamReceiveWindow", usual.1)?;
    let idle = amount("maxIdleTimeout", if is_plain { 30 } else { 300 })?.clamp(4, 600);
    let idle = Duration::from_secs(idle);
    let usual: Arc<dyn ControllerFactory + Send + Sync> = if way == "reno" {
        Arc::new(NewRenoConfig::default())
    } else {
        // Others take every lost packet for a full queue, which makes them slow in mobile networks. The usual
        // beginning is too much for a slow one of them.
        let mut bbr = BbrConfig::default();
        bbr.initial_window(64 * 1200);
        Arc::new(bbr)
    };
    let makes_up = params["brutalDisableLossCompensation"] != true;
    let congestion: Arc<dyn ControllerFactory + Send + Sync> =
        if first.max(then) > 0 { Arc::new(pace::Factory { usual, wanted: first, makes_up }) } else { usual };
    let mtu_upper = growth
        .filter(|_| params["disablePathMTUDiscovery"] != true)
        .map(|growth| 1452usize.saturating_sub(growth).max(1200) as u16);
    let spec = TransportSpec { all, each, idle, gso: params["disableGSO"] != true, mtu_upper, congestion };
    let transport = spec.build(Duration::from_millis(100), None)?;
    let beat_explicit = number(&params["keepAlivePeriod"], 0)? > 0;
    Ok(Carrier {
        transport,
        spec,
        idle,
        beat: amount("keepAlivePeriod", 10)?.clamp(2, 60) * 1000,
        beat_explicit,
        windows: (all.into(), each.into()),
        authority: Vec::new(),
        constant: Vec::new(),
        login: auth.map(|auth| Login { auth: auth.to_owned(), up: then, down }),
    })
}

/// Bytes in a second from something like "100 mbps", which means bits.
fn speed(value: &Value, name: &str) -> Result<u64> {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => text.trim().to_lowercase(),
        other => other.to_string(),
    };
    if text.is_empty() {
        return Ok(0);
    }
    let (amount, unit) =
        text.split_at(text.find(|letter: char| !letter.is_ascii_digit() && letter != '.').unwrap_or(text.len()));
    let times = match unit.trim() {
        "" | "b" | "bps" => 1u64,
        "k" | "kb" | "kbps" => 1 << 10,
        "m" | "mb" | "mbps" => 1 << 20,
        "g" | "gb" | "gbps" => 1 << 30,
        "t" | "tb" | "tbps" => 1 << 40,
        unit => bail!("{QUIC}.{name}: nobody knows the unit {unit}"),
    };
    let amount: f64 = amount.parse().with_context(|| format!("{QUIC}.{name} is not a speed"))?;
    let speed = (amount * times as f64) as u64 / 8;
    ensure!(speed == 0 || speed >= 65_536, "{QUIC}.{name} must be at least 65536 bytes per second");
    Ok(speed)
}

/// A connection to which a server of Hysteria lets us in, and then streams with nothing around what they carry.
fn hysteria(settings: &Value, params: (&Value, Option<usize>)) -> Result<Http> {
    // The time for datagrams is for another protocol, and the masquerade for servers.
    only(settings, "hysteriaSettings", &["version", "auth", "udpIdleTimeout", "masquerade"])?;
    ensure!(number(&settings["version"], 0)? == 2, "hysteriaSettings.version must be 2");
    let auth = text(&settings["auth"], "");
    ensure!(auth.len() < 4096 && !auth.contains(['\r', '\n', '\0']), "hysteriaSettings.auth is not possible");
    let usual = json!({ "mode": "stream-one", "xmux": { "maxConnections": 1 } });
    Ok(Http { carrier: Some(quic(params, Some(auth))?), ..http(&usual, "hysteria", false, None)? })
}

/// The settings of XHTTP. Those in `extra` come from elsewhere, and take the place of nearly all the others.
fn whole(settings: &Value) -> Value {
    let mut own = settings.clone();
    if settings["extra"].is_object() {
        own = settings["extra"].clone();
        for name in ["host", "path", "mode"] {
            own[name] = settings[name].clone();
        }
    }
    own
}

/// Where the requests of XHTTP have what, and whether that is as usual.
fn habits(settings: &Value, fields: Vec<(String, String)>) -> Result<(Habits, bool)> {
    let own = |name: &str, or: &str| text(&settings[name], or).to_owned();
    let place = |kind: &str, key: &str, usual: [&str; 2]| {
        let kind = own(kind, "path");
        let usual = if kind == "header" { usual[0] } else { usual[1] };
        Spot::read(&kind, own(key, usual))
    };
    let session =
        place("sessionIDPlacement", "sessionIDKey", ["X-Session", "x_session"]).context("sessionIDPlacement")?;
    let number = place("seqPlacement", "seqKey", ["X-Seq", "x_seq"]).context("seqPlacement")?;
    let is_hidden = settings["xPaddingObfsMode"] == true;
    let (key, field) = (own("xPaddingKey", "x_padding"), own("xPaddingHeader", "X-Padding"));
    let padding = match own("xPaddingPlacement", "queryInHeader").as_str() {
        _ if !is_hidden => Spot::Inside("Referer".into(), "x_padding".into()),
        "queryInHeader" => Spot::Inside(field, key),
        "header" => Spot::Header(field),
        kind @ ("cookie" | "query") => Spot::read(kind, key)?,
        kind => bail!("xPaddingPlacement {kind} is unknown"),
    };
    let is_wordy = is_hidden && settings["xPaddingMethod"] == "tokenish";
    let data = match own("uplinkDataPlacement", "auto").as_str() {
        "auto" | "body" => None,
        kind @ ("header" | "cookie") => {
            ensure!(settings["mode"] == "packet-up", "uplinkDataPlacement {kind} is only for the mode packet-up");
            let (key, usual) = if kind == "header" { ("X-Data", (3000, 4000)) } else { ("x_data", (2048, 3072)) };
            let (from, to) = range(&settings["uplinkChunkSize"], usual)?;
            let sizes = if to == 0 { usual } else { (from.max(64), to.max(from).max(64)) };
            Some((Spot::read(kind, own("uplinkDataKey", key))?, sizes))
        }
        kind => bail!("uplinkDataPlacement {kind} is unknown"),
    };
    let method = own("uplinkHTTPMethod", "POST").to_uppercase();
    ensure!(method.bytes().all(|byte| byte.is_ascii_uppercase()), "uplinkHTTPMethod {method} is wrong");
    let takes_get = settings["mode"] == "packet-up";
    ensure!(method != "GET" || takes_get, "uplinkHTTPMethod GET is only for the mode packet-up");
    let length = range(&settings["sessionIDLength"], (0, 0))?;
    let letters = match text(&settings["sessionIDTable"], "") {
        "" => Vec::new(),
        table => ask::letters(table, length)?,
    };
    let is_usual = session == Spot::Path && number == Spot::Path && !is_hidden && data.is_none() && method == "POST";
    let is_usual = is_usual && letters.is_empty();
    Ok((Habits { method, fields, padding, is_wordy, session, number, data, letters, length }, is_usual))
}

pub fn http(settings: &Value, name: &str, is_real: bool, params: Option<(&Value, Option<usize>)>) -> Result<Http> {
    http_for(settings, name, is_real, params, "chrome")
}

/// Requests of XHTTP, aligned with the TLS fingerprint `family`. `params` are for QUIC, if they go over that.
fn http_for(
    settings: &Value,
    name: &str,
    is_real: bool,
    params: Option<(&Value, Option<usize>)>,
    family: &str,
) -> Result<Http> {
    let known = [
        "host",
        "path",
        "mode",
        "headers",
        "xPaddingBytes",
        "noGRPCHeader",
        "scMaxEachPostBytes",
        "scMinPostsIntervalMs",
        "xmux",
        "xPaddingObfsMode",
        "xPaddingPlacement",
        "xPaddingKey",
        "xPaddingHeader",
        "xPaddingMethod",
        "sessionIDPlacement",
        "sessionIDKey",
        "sessionIDTable",
        "sessionIDLength",
        "seqPlacement",
        "seqKey",
        "uplinkDataPlacement",
        "uplinkDataKey",
        "uplinkChunkSize",
        "uplinkHTTPMethod",
        "downloadSettings",
        // These are for the library that Xray uses.
        "h2Params",
        // Only of interest for a server.
        "noSSEHeader",
        "scMaxBufferedPosts",
        "scStreamUpServerSecs",
        "serverMaxHeaderBytes",
    ];
    only(settings, "xhttpSettings", &known)?;
    let has_other = settings["downloadSettings"].is_object();
    let mode = match text(&settings["mode"], "auto") {
        "auto" if is_real && has_other => Mode::Halves,
        "auto" if is_real => Mode::Both,
        "auto" | "packet-up" => Mode::Packets,
        "stream-up" => Mode::Halves,
        "stream-one" => Mode::Both,
        mode => bail!("xhttpSettings.mode {mode} is unknown"),
    };
    ensure!(!has_other || mode != Mode::Both, "downloadSettings are not for the mode stream-one");
    let shared = &settings["xmux"];
    // The last one tells how often a server that is quiet is asked whether it is still there.
    let known = [
        "maxConcurrency",
        "maxConnections",
        "cMaxReuseTimes",
        "hMaxRequestTimes",
        "hMaxReusableSecs",
        "hKeepAlivePeriod",
    ];
    only(shared, "xhttpSettings.xmux", &known)?;
    let is_usual = shared.as_object().is_none_or(|parts| parts.is_empty());
    // Zero means that there is no limit.
    let limit = |name: &str, or: (u64, u64)| -> Result<(u64, u64)> {
        let (from, to) = range(&shared[name], if is_usual { or } else { (0, 0) })?;
        ensure!(from <= to, "wrong range in xhttpSettings.xmux.{name}");
        Ok(if to == 0 { (u64::MAX, u64::MAX) } else { (from.max(1), to) })
    };
    let (connections, streams) = (limit("maxConnections", (3, 3))?.1, limit("maxConcurrency", (0, 0))?.1);
    let has_both = [connections, streams].iter().all(|most| *most != u64::MAX);
    ensure!(!has_both, "xhttpSettings.xmux: there can be maxConnections or maxConcurrency, not both");
    let seconds = limit("hMaxReusableSecs", (1800, 3000))?;

    let (path, query) = path_of(settings)?;
    let mut path = escape(&path, "/;,");
    let is_in_path = |name: &str| text(&settings[name], "path") == "path";
    if !path.ends_with('/') && (is_in_path("sessionIDPlacement") || is_in_path("seqPlacement")) {
        path.push('/');
    }
    ensure!(path.len() + query.len() < LONGEST, "xhttpSettings.path is too long");
    let family = family.to_ascii_lowercase();
    let chrome_usual = [
        ("sec-ch-ua", BRANDS.as_str()),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("dnt", "1"),
        ("user-agent", AGENT.as_str()),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=1, i"),
    ];
    let firefox_usual = [
        ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:148.0) Gecko/20100101 Firefox/148.0"),
        ("accept-language", "en-US,en;q=0.5"),
        ("dnt", "1"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=4"),
    ];
    let safari_usual = [
        (
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 \
             Safari/605.1.15",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=3, i"),
    ];
    let ios_usual = [
        (
            "user-agent",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
             Version/26.3 Mobile/15E148 Safari/604.1",
        ),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=3, i"),
    ];
    let browser = if family.starts_with("firefox") {
        "firefox"
    } else if family.starts_with("safari") || family.starts_with("ios") {
        "safari"
    } else {
        "chrome"
    };
    let usual: &[(&str, &str)] = if browser == "firefox" {
        &firefox_usual
    } else if family.starts_with("ios") {
        &ios_usual
    } else if browser == "safari" {
        &safari_usual
    } else {
        &chrome_usual
    };
    let fields = fields(&settings["headers"], usual);
    let size: usize = fields.iter().map(|(name, value)| name.len() + value.len() + 8).sum();
    ensure!(size < 12_000, "xhttpSettings.headers are too long");
    let (habits, is_usual) = habits(settings, old_names(&fields))?;
    let lower: Vec<_> = fields.iter().map(|(name, value)| (name.to_lowercase(), value)).collect();
    let fields: Vec<_> = lower.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let origin = host_of(settings, name).to_owned();
    let padding = range(&settings["xPaddingBytes"], (100, 1000))?;
    ensure!(padding.0 <= padding.1 && padding.1 <= 4000, "xhttpSettings.xPaddingBytes is wrong or too much");
    let most = range(&settings["scMaxEachPostBytes"], (1_000_000, 1_000_000))?;
    let carrier = params.map(|params| quic(params, None)).transpose()?.map(|carrier| Carrier {
        authority: qpack::fields(&[(":authority", &origin)]),
        constant: qpack::fields(&fields),
        ..carrier
    });
    // Servers take only so much in front of the body.
    let room = number(&settings["serverMaxHeaderBytes"], 8192)?.clamp(4096, 14_000) as usize;
    let largest = if habits.data.is_some() { room / 2 } else { 64 << 20 };
    Ok(Http {
        mode,
        habits,
        is_usual: is_usual && size < 1200 && padding.1 <= 1000,
        is_question: false,
        authority: Constant::new(&[(":authority", &origin)], fields.len()),
        constant: Constant::new(&fields, 0),
        carrier,
        origin,
        path,
        query: if query.is_empty() { query } else { format!("?{query}") },
        grpc: settings["noGRPCHeader"] != true,
        browser,
        padding,
        // Something of an upload must fit behind the header of VLESS.
        most: most.1.clamp(2048, largest as u64) as usize,
        pause: range(&settings["scMinPostsIntervalMs"], (30, 30))?.0.min(10_000),
        connections: usize::try_from(connections).unwrap_or(usize::MAX),
        streams: usize::try_from(streams).unwrap_or(usize::MAX),
        requests: limit("hMaxRequestTimes", (600, 900))?,
        flows: limit("cMaxReuseTimes", (0, 0))?,
        age: (seconds.0.saturating_mul(1000), seconds.1.saturating_mul(1000)),
    })
}

fn rule(value: &Value, ways: &[(String, Way)]) -> Result<(Rule, Way)> {
    let known =
        ["type", "inboundTag", "user", "ip", "port", "domain", "network", "outboundTag", "balancerTag", "otherwise"];
    only(value, "rule", &known)?;
    let mut way = match value["outboundTag"].as_str() {
        None => Way::Proxy,
        Some(tag) => ways
            .iter()
            .find(|(known, _)| known == tag)
            .map(|(_, way)| *way)
            .with_context(|| format!("there is no outbound {tag}"))?,
    };
    let users: Vec<_> = texts(&value["user"]).map(str::to_owned).collect();
    ensure!(
        !matches!(way, Way::Server(_)) || !users.is_empty(),
        "a rule about one of several servers is not supported"
    );
    let networks = value["network"].as_str().unwrap_or("tcp,udp");
    let has = |name| networks.split(',').any(|network| network.trim() == name);
    let is_set = |name: &str| texts(&value[name]).next().is_some();
    let ports = match &value["port"] {
        Value::Null => Vec::new(),
        Value::Number(port) => route::ports(&port.to_string())?,
        port => route::ports(port.as_str().unwrap_or_default())?,
    };
    let rule = Rule {
        doors: texts(&value["inboundTag"]).map(str::to_owned).collect(),
        users,
        tcp: has("tcp"),
        udp: has("udp"),
        ports,
        nets: is_set("ip").then(|| Nets::read(texts(&value["ip"]))).transpose()?,
        names: is_set("domain").then(|| Names::read(texts(&value["domain"]))).transpose()?,
    };
    // Only Xray does not know this one. The other way is always the proxy.
    if !value["otherwise"].is_null() {
        ensure!(way == Way::Direct && rule.tcp && !rule.udp, "only connections that go directly have another way");
        way = Way::Either;
    }
    Ok((rule, way))
}

fn answer(value: &Value) -> Result<NameRule> {
    only(value, "dns.rules", &["action", "qType", "domain", "rCode"])?;
    let kinds = match &value["qType"] {
        Value::Null => Vec::new(),
        Value::Number(kind) => route::ports(&kind.to_string())?,
        kinds => route::ports(kinds.as_str().unwrap_or_default())?,
    };
    let names = texts(&value["domain"]).next().is_some().then(|| Names::read(texts(&value["domain"]))).transpose()?;
    let action = match value["action"].as_str() {
        Some("hijack") => Action::Answer,
        Some("return") => Action::Refuse(number(&value["rCode"], 0)? as u8),
        Some("direct") => Action::Pass,
        Some("drop") => Action::Drop,
        action => bail!("the DNS action {action:?} is not supported"),
    };
    Ok(NameRule { kinds, names, action })
}

fn dns(value: &Value, rules: Vec<NameRule>, passes_through: bool) -> Result<Dns> {
    only(value, "dns", &["tag", "hosts", "servers", "serveStale", "serveExpiredTTL", "queryStrategy"])?;
    let tag = value["tag"].as_str().unwrap_or("dns");
    let mut hosts = Vec::new();
    for (name, fixed) in value["hosts"].as_object().into_iter().flatten() {
        // Here a name alone means only this one.
        let name = if name.contains(':') { name.clone() } else { format!("full:{name}") };
        let addresses: Vec<IpAddr> = texts(fixed).filter_map(|text| text.parse().ok()).collect();
        let fixed = match texts(fixed).next() {
            Some(alias) if addresses.is_empty() => Fixed::Alias(alias.to_lowercase().into()),
            _ => Fixed::Addresses(addresses.into()),
        };
        hosts.push((Names::read([name.as_str()].into_iter())?, fixed));
    }
    let servers = list(&value["servers"]).map(|server| name_server(server, tag)).collect::<Result<_>>()?;
    let stale =
        if value["serveStale"] == true { number(&value["serveExpiredTTL"], 0)?.saturating_mul(1000) } else { 0 };
    Ok(Dns { hosts, servers, stale, rules, passes_through })
}

/// Where a DNS server is, and how it is asked: `1.1.1.1`, `tcp://a.b:53`, `https://a.b/dns-query`.
pub fn dns_place(place: &str, port: u16) -> Result<(Site, Speech)> {
    let (kind, rest) = place.split_once("://").unwrap_or(("udp", place));
    let (speech, rest, usual) = match kind.to_lowercase().as_str() {
        "udp" => (Speech::Datagrams, rest, port),
        "tcp" => (Speech::Stream, rest, port),
        kind @ ("https" | "h2c") => {
            let (rest, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
            let slash = if path.starts_with('/') { "" } else { "/" };
            (Speech::Web { path: format!("{slash}{path}"), is_secret: kind == "https" }, rest, 443)
        }
        _ => bail!("the DNS server {place} is not supported"),
    };
    let rest = rest.trim_end_matches('/');
    if rest == "localhost" && !matches!(speech, Speech::Web { .. }) {
        return Ok((Site::Nowhere, speech));
    }
    // An address may only hold for one interface: fe80::1%3.
    let v6 = || format!("[{}]:{usual}", rest.trim_start_matches('[').trim_end_matches(']')).parse();
    if let Ok(address) = rest.parse().or_else(|_| v6()).or_else(|_| format!("{rest}:{usual}").parse()) {
        return Ok((Site::Address(address), speech));
    }
    let (name, port) = match rest.split_once(':') {
        Some((name, port)) => (name, port.parse().ok().filter(|port| *port > 0)),
        None => (rest, Some(usual)),
    };
    let is_label = |label: &str| {
        (1..64).contains(&label.len())
            && label.chars().all(|letter| letter.is_alphanumeric() || letter == '-' || letter == '_')
    };
    let port = port.filter(|_| name.len() < 254 && name.trim_end_matches('.').split('.').all(is_label));
    let port = port.with_context(|| format!("the DNS server {place} is neither an address nor a name"))?;
    Ok((Site::Name(name.trim_end_matches('.').to_lowercase().into(), port), speech))
}

fn name_server(value: &Value, tag: &str) -> Result<NameServer> {
    let known = [
        "tag",
        "address",
        "port",
        "timeoutMs",
        "queryStrategy",
        "domains",
        "skipFallback",
        "finalQuery",
        "disableCache",
    ];
    only(value, "dns.servers", &known)?;
    let place = value["address"].as_str().or(value.as_str()).context("a DNS server without an address")?;
    let (place, speech) = dns_place(place, number(&value["port"], 53)? as u16)?;
    if let Speech::Web { path, is_secret } = &speech {
        // Mistakes have to show now.
        crate::doh::server(&place, path, *is_secret, Via::Net, &Options::default())?;
    }
    let strategy = text(&value["queryStrategy"], "UseIP");
    let is = |name: &str| strategy.eq_ignore_ascii_case(name);
    ensure!(
        ["UseIP", "UseIPv4", "UseIPv6", "UseSystem"].iter().any(|name| is(name)),
        "dns.queryStrategy {strategy} is not supported"
    );
    let names: HashSet<&str> = texts(&value["domains"]).collect();
    Ok(NameServer {
        place,
        speech,
        tag: text(&value["tag"], tag).to_owned(),
        patience: number(&value["timeoutMs"], 4000)?.max(100),
        v4: !is("UseIPv6"),
        v6: !is("UseIPv4"),
        looks_for_ways: is("UseSystem"),
        names: if names.is_empty() { None } else { Some(Names::read(names.into_iter())?) },
        special: value["skipFallback"] == true,
        last: value["finalQuery"] == true,
        keeps: value["disableCache"] != true,
    })
}

/// A server for the tests of other modules.
#[cfg(test)]
pub fn test_server(stream: Value) -> Server {
    let settings = json!({ "address": "x.test", "port": 80, "id": "a", "encryption": "none" });
    server(&json!({ "protocol": "vless", "settings": settings, "streamSettings": stream })).unwrap()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::route::Target;

    /// An outbound with these settings for its connection.
    fn with(stream: Value) -> Value {
        let settings = json!({ "address": "example.com", "port": 443, "id": "a", "encryption": "none" });
        json!({ "tag": "px", "protocol": "vless", "settings": settings, "streamSettings": stream })
    }

    fn request(network: &str, path: &str) -> String {
        let stream =
            json!({ "network": network, "wsSettings": { "path": path }, "httpupgradeSettings": { "path": path } });
        match server(&with(stream)).unwrap().transport {
            Transport::WebSocket(upgrade) | Transport::Upgrade(upgrade) => {
                let first = upgrade.request.split_once(" HTTP/1.1\r\nHost: example.com\r\n").unwrap().0;
                format!("{first} {}", upgrade.early)
            }
            _ => panic!(),
        }
    }

    #[test]
    fn a_fake_name_fits_what_carries_it() {
        let fake = |kind: &str, more: Value| {
            let mut settings = json!({ "sni": "www.example.com" });
            settings.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            json!([{ "type": kind, "settings": settings }])
        };
        let read = |stream: Value, masks: Value| {
            let mut stream = stream;
            stream["finalmask"] = masks;
            server(&with(stream))
        };
        let web =
            |protocols: Value| json!({ "network": "xhttp", "security": "tls", "tlsSettings": { "alpn": protocols } });
        let (h2, h3) = (web(json!(["h3", "h2"])), web(json!(["h3"])));
        for way in ["sequence", "ttl", "timestamp", "md5", "ack", "checksum"] {
            let made = read(h2.clone(), json!({ "tcp": fake("fakehello", json!({ "way": way, "ttl": 5 })) })).unwrap();
            let plan = made.fake.unwrap();
            assert_eq!((&*plan.name, plan.way.name(), plan.hops), ("www.example.com", way, Some(5)));
            // Nothing may go out before it.
            assert!(!made.options.fast && !made.options.several);
        }
        for way in ["full", "ttl", "checksum"] {
            let more = json!({ "way": way, "ttl": 5, "count": 3, "delay": "2-4" });
            let made = read(h3.clone(), json!({ "udp": fake("fakequic", more) })).unwrap().veils.unwrap();
            let plan = made.fake.as_ref().unwrap();
            let wanted = ("www.example.com", way, Some(5), 3, (2, 4));
            assert_eq!((&*plan.name, plan.way.name(), plan.hops, plan.count, plan.pause), wanted);
        }
        let (hello, quic) = (fake("fakehello", json!({})), fake("fakequic", json!({})));
        let both = json!({ "tcp": hello, "udp": quic });
        let (over_tcp, over_udp) = (read(h2.clone(), both.clone()).unwrap(), read(h3.clone(), both).unwrap());
        assert_eq!(over_tcp.fake.unwrap().way.name(), "ttl");
        assert!(over_udp.fake.is_none() && over_udp.veils.unwrap().fake.as_ref().unwrap().way.name() == "ttl");
        // The real name would go out alone.
        let wrong = |stream, masks| format!("{:#}", read(stream, masks).err().unwrap());
        assert!(wrong(h2, json!({ "udp": quic })).starts_with("over TCP"));
        assert!(wrong(h3, json!({ "tcp": hello })).starts_with("over UDP"));
        assert!(wrong(json!({}), json!({ "tcp": hello })).contains("for TLS or REALITY"));
    }

    #[test]
    fn servers_stand_in_for_each_other() {
        let read = |strategy: Value| {
            let named = |tag: &str| {
                let mut one = with(json!({}));
                one["tag"] = tag.into();
                one
            };
            let outbounds = ["px-a", "px-b", "hop-c", "px-d"].map(named);
            let balancer = json!({ "tag": "proxy", "selector": ["px-"], "strategy": strategy });
            read(json!({ "outbounds": outbounds, "routing": { "balancers": [balancer] } }).to_string().as_bytes())
        };
        assert!(read(json!(null)).unwrap().members.is_empty());
        let config = read(json!({ "type": "failover", "settings": { "back": 7 } })).unwrap();
        assert_eq!((config.members, config.used, config.watch.back.0), (vec![0, 1, 3], 0, 7_000));
        let begins = |used: &str| read(json!({ "type": "failover", "settings": { "used": used } })).unwrap().used;
        assert_eq!([begins("px-d"), begins("hop-c")], [2, 0]);
        assert_eq!(config.watch.place, Target::named("www.gstatic.com", 80));
        assert!(read(json!({ "type": "leastPing" })).is_err());
    }

    #[test]
    fn a_mistake_in_one_that_stands_in_does_no_harm() {
        let named = |tag: &str, via: &str| {
            let mut one = with(json!({ "sockopt": { "dialerProxy": via } }));
            one["tag"] = tag.into();
            one
        };
        let mut wrong = named("px-b", "");
        wrong["settings"]["flow"] = "nonsense".into();
        let mut hop = named("hop-e", "");
        hop["settings"]["port"] = 0.into();
        let read = |first: Value, strategy: &str| {
            let others = [wrong.clone(), named("px-c", "hop-e"), hop.clone(), named("px-d", "")];
            let outbounds: Vec<_> = [first].into_iter().chain(others).collect();
            let balancer = json!({ "tag": "proxy", "selector": ["px-"], "strategy": { "type": strategy } });
            read(json!({ "outbounds": outbounds, "routing": { "balancers": [balancer] } }).to_string().as_bytes())
        };
        let config = read(named("px-a", ""), "failover").unwrap();
        assert_eq!(config.servers.iter().map(|server| &*server.tag).collect::<Vec<_>>(), ["px-a", "px-d"]);
        assert_eq!((config.members, config.complaints.len()), (vec![0, 1], 3));
        // Nobody can do without the first one.
        assert!(read(wrong.clone(), "failover").is_err() && read(named("px-a", ""), "random").is_err());
        let error = read(named("px-a", "hop-e"), "failover").map(drop).unwrap_err();
        assert!(format!("{error:#}").contains("there is no server hop-e"));
    }

    #[test]
    fn a_device_has_packets() {
        let read = |settings: Value| {
            let inbound =
                json!({ "tag": "tun", "protocol": "tun", "settings": settings, "sniffing": { "enabled": true } });
            read(json!({ "inbounds": [inbound] }).to_string().as_bytes()).map(|config| {
                let Place::Device(file, mtu, cuts) = config.inbounds[0].place else { panic!() };
                assert!(config.inbounds[0].kind == Kind::Device && config.inbounds[0].sniffs);
                (file, mtu, cuts)
            })
        };
        assert_eq!(read(json!({})).unwrap(), (None, 1500, false));
        assert_eq!(read(json!({ "file": 7, "mtu": 9000, "offload": true })).unwrap(), (Some(7), 9000, true));
        for wrong in [json!({ "file": "7" }), json!({ "file": 7, "mtu": 1000 }), json!({ "name": "xray0" })] {
            assert!(read(wrong).is_err());
        }
    }

    #[test]
    fn users_may_have_short_names() {
        // The example in the standard for this: https://github.com/XTLS/Xray-core/issues/158
        let id = hex("5783a3e7-e373-51cd-8642-c83782b807c5").unwrap();
        assert_eq!(user("我爱🍉老师1314").unwrap().to_vec(), id);
        assert_eq!(user("5783a3e7-e373-51cd-8642-c83782b807c5").unwrap().to_vec(), id);
        assert_eq!(user("5783a3e7e37351cd8642c83782b807c5").unwrap().to_vec(), id);
        assert!(user("").is_err() && user("5783a3e7-e373-51cd-8642-c83782b807").is_err());
        assert!(user("5783a3e7-e373-51cd-8642-c83782b807cx").is_err());
    }

    #[test]
    fn paths_are_said_like_xray_says_them() {
        assert_eq!(request("ws", ""), "GET / 0");
        assert_eq!(request("ws", "a/b%20c?ed=2048"), "GET /a/b%20c 2048");
        assert_eq!(request("ws", "/a b(ä)?x=1&ed=9999&y"), "GET /a%20b(%C3%A4)?x=1&y 4096");
        assert_eq!(request("httpupgrade", "/a%20(b)?ed=0&x=1"), "GET /a%2520%28b%29%3Fx=1 0");
        let stream = |path| json!({ "network": "xhttp", "security": "tls", "xhttpSettings": { "path": path } });
        let path = |path| server(&with(stream(path))).map(|server| server.transport.http().unwrap().path.clone());
        assert_eq!(path("a;b/%2F").unwrap(), "/a;b/%252F/");
        assert_eq!(path("/a/?x=1").unwrap(), "/a/");
        assert!(path("/?x=1\r\ny").is_err() && path(&"a".repeat(600)).is_err());
        assert_eq!((service("a/b", false), service("/a b/c|d", true)), ("/a%2Fb/Tun".into(), "/a%20b/d".into()));
    }

    #[test]
    fn what_this_core_does_not_have_is_refused() {
        let tls = |settings: Value| json!({ "network": "raw", "security": "tls", "tlsSettings": settings });
        for stream in [
            json!({ "network": "kcp", "security": "reality" }),
            json!({ "network": "hysteria", "hysteriaSettings": { "version": 2 } }),
            json!({ "network": "ws", "security": "reality" }),
            json!({ "network": "raw", "rawSettings": { "header": { "type": "srtp" } } }),
            json!({ "network": "raw", "finalmask": { "tcp": [{ "type": "xmc" }] } }),
            tls(json!({ "echConfigList": "quic://1.1.1.1" })),
        ] {
            let error = server(&with(stream.clone())).err().map(|error| format!("{error:#}")).unwrap_or_default();
            assert!(error.contains("is not supported"), "{stream}: {error}");
        }
        // What is switched off does not matter.
        let stream = json!({ "network": "raw", "sockopt": { "dialerProxy": "", "acceptProxyProtocol": false } });
        assert!(server(&with(stream)).is_ok());
    }

    #[test]
    fn a_server_can_have_wishes_of_its_own() {
        let made = |part: &str, value: Value| {
            let mut outbound = with(json!({ "network": "raw", "security": "tls" }));
            let place = part.split('.').fold(&mut outbound, |place, name| &mut place[name]);
            *place = value;
            server(&outbound)
        };
        let finds = |text: &str| made("targetStrategy", json!(text)).unwrap().finds.map(|it| (it.kinds, it.must));
        assert_eq!((finds(""), finds("AsIs")), (None, None));
        assert_eq!(finds("UseIP"), Some((vec![dns::A, dns::AAAA], false)));
        assert_eq!(finds("ForceIPv6v4"), Some((vec![dns::AAAA, dns::A], true)));
        assert_eq!(finds("useipv6"), Some((vec![dns::AAAA], false)));
        assert!(made("targetStrategy", json!("UseIPv5")).is_err());

        let from = |text: &str| made("sendThrough", json!(text)).map(|server| server.options.from);
        assert_eq!(from("").unwrap(), None);
        assert_eq!(from("10.1.2.3").unwrap(), Some(("10.1.2.3".parse().unwrap(), 0)));
        assert_eq!(from("2001:db8::/64").unwrap(), Some(("2001:db8::".parse().unwrap(), 64)));
        assert!(from("10.1.2.3/33").is_err() && from("a.test").is_err());

        assert_eq!(made("settings.testpre", json!(3)).unwrap().ready, 3);
        assert!(made("settings.multiplex", json!({ "maxInnerConns": 8 })).unwrap().mux.is_some());
        assert!(made("settings.multiplex", json!({ "xudpProxyUDP443": "skip" })).unwrap().mux.is_none());
    }

    #[test]
    fn vision_fills_up_as_somebody_wants() {
        let made = |settings: Value| {
            let mut outbound = with(json!({ "network": "raw", "security": "tls" }));
            outbound["settings"]["flow"] = json!("xtls-rprx-vision");
            for (name, value) in settings.as_object().unwrap() {
                outbound["settings"][name] = value.clone();
            }
            server(&outbound).map(|server| (server.vision.unwrap().seed, server.mux.is_some()))
        };
        assert_eq!(made(json!({})).unwrap(), (Vision::SEED, false));
        // Without all four they do not count.
        assert_eq!(made(json!({ "testseed": [1, 2, 3] })).unwrap().0, Vision::SEED);
        assert_eq!(made(json!({ "testseed": [1, 2, 3, 4] })).unwrap().0, [1, 2, 3, 4]);
        assert!(made(json!({ "testseed": [1, 0, 3, 4] })).is_err());
        // Its server takes only datagrams that go together.
        assert!(made(json!({ "multiplex": { "xudpMaxInnerConns": 8 } })).unwrap().1);
        assert!(made(json!({ "multiplex": { "maxInnerConns": 8 } })).is_err());
    }

    #[test]
    fn an_address_can_come_from_a_range() {
        let any = |text: &str, bits, dice| any_of(text.parse().unwrap(), bits, dice).to_string();
        assert_eq!(any("10.1.2.3", 24, 0xffff_ff09), "10.1.2.9");
        assert_eq!(any("10.1.2.3", 32, 9), "10.1.2.3");
        assert_eq!(any("2001:db8::1", 64, u128::MAX), "2001:db8::ffff:ffff:ffff:ffff");
        assert_eq!(any("2001:db8::1", 128, 9), "2001:db8::1");
    }

    #[test]
    fn a_server_can_be_behind_another_one() {
        let chain = |ways: &[&str]| {
            let made = ways.iter().enumerate().map(|(at, way)| {
                let mut one = with(json!({ "network": "raw", "sockopt": { "dialerProxy": way } }));
                one["tag"] = json!(format!("px-{at}"));
                one
            });
            read(json!({ "outbounds": made.collect::<Vec<_>>() }).to_string().as_bytes())
        };
        let made = chain(&["px-1", "px-2", ""]).unwrap();
        let ways: Vec<_> =
            made.servers.iter().map(|server| (matches!(server.via, Via::Tag(_)), server.is_far)).collect();
        assert_eq!(ways, [(true, true), (true, true), (false, false)]);
        for (ways, why) in
            [(&["px-1", "px-0"][..], "in a circle"), (&["px-0"], "in a circle"), (&["px-7"], "there is no server px-7")]
        {
            let error = format!("{:#}", chain(ways).err().unwrap());
            assert!(error.contains(why) && error.starts_with("px-0: "), "{error}");
        }
    }

    #[test]
    fn answers_can_come_from_somebody_else() {
        let other = json!({
            "address": "down.test", "port": "8443", "network": "xhttp", "security": "tls",
            "xhttpSettings": { "path": "/d", "mode": "stream-one" },
        });
        let with_mode = |mode: &str, other: &Value| {
            let extra = json!({ "downloadSettings": other });
            let own = json!({ "path": "/u", "mode": mode, "extra": extra });
            server(&with(
                json!({ "network": "xhttp", "sockopt": { "penetrate": true, "mark": 7 }, "xhttpSettings": own }),
            ))
        };
        let made = with_mode("auto", &other).unwrap();
        assert!(made.old_web.get());
        let down = made.down.unwrap();
        assert!((down.port, down.options.mark, down.old_web.get()) == (8443, 7, false));
        assert!(down.transport.http().is_some_and(|http| http.path == "/d/" && http.is_split()));
        assert!(with_mode("stream-one", &other).is_err());
        for (name, value) in [("network", json!("ws")), ("address", Value::Null), ("port", json!(0))] {
            let mut other = other.clone();
            other[name] = value;
            assert!(with_mode("auto", &other).is_err(), "{name}");
        }
    }

    #[test]
    fn http3_is_for_those_who_want_nothing_else() {
        let made = |protocols: Value, params: Value| {
            let stream = json!({
                "network": "xhttp", "security": "tls", "tlsSettings": { "alpn": protocols },
                "finalmask": { "quicParams": params },
            });
            server(&with(stream))
        };
        let beat = |protocols, params| {
            let http = made(protocols, params).unwrap().transport;
            http.http().unwrap().carrier.as_ref().map(|carrier| carrier.beat)
        };
        assert_eq!(beat(json!(["h3"]), Value::Null), Some(10_000));
        assert_eq!(
            beat(json!("h3"), json!({ "keepAlivePeriod": 30, "congestion": "reno", "bbrProfile": "" })),
            Some(30_000)
        );
        assert_eq!(beat(json!(["h3", "h2"]), json!({ "congestion": "bbr" })), None);
        assert!(made(json!(["h3"]), json!({ "congestion": "Force-Brutal", "brutalUp": "10 mbps" })).is_ok());
        for params in [
            json!({ "congestion": "force-brutal" }),
            json!({ "congestion": "brutal", "brutalUp": "10 mbps" }),
            json!({ "brutalDown": "500 kbps" }),
            json!({ "maxIdleTimeout": "x" }),
        ] {
            assert!(made(json!(["h3"]), params.clone()).is_err(), "{params}");
        }
    }

    #[test]
    fn hysteria_begins_with_a_login() {
        let made = |settings: Value, params: Value| {
            let stream = json!({
                "network": "hysteria", "security": "tls",
                "hysteriaSettings": settings, "finalmask": { "quicParams": params },
            });
            server(&with(stream))
        };
        let of = |params| {
            let made = made(json!({ "version": 2, "auth": "word" }), params).unwrap();
            let carrier = made.transport.http().unwrap().carrier.as_ref().unwrap();
            let login = carrier.login.as_ref().unwrap();
            assert!(login.auth == "word" && !made.old_web.get());
            (login.up, login.down, carrier.idle.as_secs(), carrier.windows)
        };
        assert_eq!(of(Value::Null), (0, 0, 30, (20 << 20, 8 << 20)));
        let speeds = json!({ "brutalUp": "100 mbps", "brutalDown": "1.5gb", "maxIdleTimeout": 60 });
        assert_eq!(of(speeds), (100 << 17, 3 << 26, 60, (20 << 20, 8 << 20)));
        // These are up to us alone, so the server is not asked.
        assert_eq!(of(json!({ "congestion": "force-brutal", "brutalUp": 800_000 })).0, 0);
        assert_eq!(of(json!({ "congestion": "bbr", "brutalUp": "1 tbps" })).0, 0);
        assert!(made(json!({ "version": 1 }), Value::Null).is_err());
        assert!(made(json!({ "version": 2, "auth": "a\r\nb" }), Value::Null).is_err());
        assert!(made(json!({ "version": 2 }), json!({ "brutalUp": "1 mile" })).is_err());
    }

    #[test]
    fn options_are_for_us_or_for_others() {
        let custom = json!([
            { "opt": "1", "type": "int", "value": "2" },
            { "level": "1", "opt": "3", "type": "str", "value": "abc", "network": "tcp", "system": "linux" },
            { "opt": "4", "system": "windows" },
            { "opt": "5", "network": "udp" },
        ]);
        let options = options(&json!({ "customSockopt": custom }), "sockopt").unwrap();
        let of = |network: &str, level, name, value: &[u8]| (network.to_owned(), level, name, value.to_vec());
        let wanted = [of("", 6, 1, &2i32.to_ne_bytes()), of("tcp", 1, 3, b"abc"), of("udp", 6, 5, b"")];
        assert_eq!(options.more, wanted);
        assert!(super::options(&json!({ "customSockopt": [{ "level": "1" }] }), "sockopt").is_err());
    }

    #[test]
    fn only_direct_connections_have_another_way() {
        let ways = [("direct".to_owned(), Way::Direct), ("block".to_owned(), Way::Block)];
        let made = |target: &str, network: &str| {
            let rule = json!({ "outboundTag": target, "network": network, "port": "5228-5230", "otherwise": "proxy" });
            super::rule(&rule, &ways).map(|(_, way)| way)
        };
        assert_eq!(made("direct", "tcp").unwrap(), Way::Either);
        assert!(made("direct", "tcp,udp").is_err() && made("direct", "udp").is_err() && made("block", "tcp").is_err());
        let rule = json!({ "outboundTag": "direct", "network": "tcp" });
        assert_eq!(super::rule(&rule, &ways).unwrap().1, Way::Direct);
    }

    #[test]
    fn wrong_settings_are_refused_politely() {
        let tls = json!({"serverName": "a.test", "alpn": ["h2"], "fingerprint": "chrome", "pinnedPeerCertSha256": "ab".repeat(32),
            "verifyPeerCertByName": "b.test", "minVersion": "1.2", "echConfigList": "udp://1.1.1.1"});
        let real =
            json!({"serverName": "a.test", "password": "A".repeat(43), "shortId": "0123", "fingerprint": "firefox"});
        let xhttp = json!({"path": "/a?b=c", "host": "a.test", "mode": "packet-up", "headers": {"A": "b"}, "xPaddingBytes": "10-20",
            "scMaxEachPostBytes": "1000-2000", "scMinPostsIntervalMs": 30, "xmux": {"maxConnections": "1-3", "cMaxReuseTimes": 9, "hMaxRequestTimes": "600-900", "hKeepAlivePeriod": -1},
            "xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingMethod": "tokenish", "sessionIDPlacement": "query", "sessionIDTable": "HEX", "sessionIDLength": "20-30",
            "seqPlacement": "header", "uplinkDataPlacement": "cookie", "uplinkChunkSize": "100-200", "uplinkHTTPMethod": "GET",
            "downloadSettings": {"address": "b.test", "port": 443, "network": "xhttp", "security": "tls", "tlsSettings": {"alpn": ["h3"]}, "xhttpSettings": {"path": "/a"}}});
        let quic = json!({"congestion": "force-brutal", "brutalUp": "10 mbps", "maxIdleTimeout": 30, "initStreamReceiveWindow": 1_000_000});
        let sockets = json!({"mark": 1, "tcpFastOpen": 5, "tcpCongestion": "bbr", "tcpKeepAliveIdle": 240, "domainStrategy": "ForceIP", "addressPortStrategy": "SrvPortOnly",
            "happyEyeballs": {"tryDelayMs": 250, "interleave": 1}, "customSockopt": [{"type": "str", "level": "6", "opt": "13", "value": "bbr"}], "tcpMaxSeg": 1300});
        let mask =
            json!([{"type": "fragment", "settings": {"packets": "tlshello", "length": "10-20", "delay": "1-2"}}]);
        let settings = json!({ "address": "example.com", "port": 443, "id": "a", "encryption": "none", "flow": "xtls-rprx-vision", "testseed": [1, 2, 3, 4], "testpre": 2 });
        let login = json!({ "version": 2, "auth": "secret" });
        let mut all: Vec<_> = [
            json!({"network": "xhttp", "security": "tls", "tlsSettings": tls, "xhttpSettings": xhttp, "sockopt": sockets, "finalmask": {"tcp": mask}}),
            json!({"network": "raw", "security": "reality", "realitySettings": real, "rawSettings": {"header": {"type": "http", "request": {"path": ["/"], "headers": {"Host": ["a", "b"]}}}}}),
            json!({"network": "ws", "wsSettings": {"path": "/a?ed=2048", "host": "a", "headers": {"A": "b"}, "heartbeatPeriod": 5}}),
            json!({"network": "httpupgrade", "httpupgradeSettings": {"path": "/é", "headers": {"A": "b"}}}),
            json!({"network": "grpc", "grpcSettings": {"serviceName": "/a/b|c", "authority": "a", "multiMode": true, "initial_windows_size": 9}}),
            json!({"network": "kcp", "kcpSettings": {"mtu": 1000, "tti": 20, "uplinkCapacity": 5, "maxSendingWindow": 100_000}}),
            json!({"network": "hysteria", "security": "tls", "tlsSettings": {"alpn": ["h3"]}, "hysteriaSettings": login, "finalmask": {"quicParams": quic}}),
        ]
        .into_iter()
        .map(with)
        .collect();
        assert!(
            all.iter().all(|one| server(one).is_ok()),
            "{:?}",
            all.iter().filter_map(|one| server(one).err()).collect::<Vec<_>>()
        );
        all[1]["settings"] = settings;
        all[2]["settings"]["multiplex"] =
            json!({ "maxInnerConns": 8, "maxReuseTimes": "1-9", "xudpProxyUDP443": "skip" });
        crate::nonsense::feed_settings(5000, &all, |one| drop(server(one)));
        // And everything around that, as the app writes it.
        let plans: Value = serde_json::from_str(include_str!("../../daemon/tests/plans/tproxy.json")).unwrap();
        let whole = plans["a"]["config"].clone();
        if let Err(error) = read(whole.to_string().as_bytes()) {
            panic!("{error:#}");
        }
        crate::nonsense::feed_settings(2000, &[whole], |whole| drop(read(whole.to_string().as_bytes())));
    }
}
