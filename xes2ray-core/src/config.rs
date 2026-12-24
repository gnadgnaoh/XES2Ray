//! Reads what this core understands from a configuration of Xray, and refuses the rest: a setting that is
//! ignored would surprise whoever has made it.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use quinn_proto::congestion::{BbrConfig, NewRenoConfig};
use quinn_proto::{TransportConfig, VarInt};
use ring::digest::{self, SHA1_FOR_LEGACY_USE_ONLY};
use serde_json::Value;
use socket2::{Socket, TcpKeepalive};

use crate::handshake::{self, Trust};
use crate::hpack::Constant;
use crate::log::Level;
use crate::quic::LEAST_ROOM;
use crate::route::{self, Names, Nets, Rule, Rules, Way};
use crate::slab::Token;
use crate::{h2, qpack, sys};

/// Where the settings of QUIC are.
const QUIC: &str = "finalmask.quicParams";

/// What Chrome says about itself, as Xray does.
pub const AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";

pub struct Config {
    pub level: Level,
    /// Whether there is a line for each connection, and for each name.
    pub access: bool,
    pub log_names: bool,
    /// Where commands come in.
    pub api: Option<(PathBuf, u32)>,
    pub inbounds: Vec<Inbound>,
    pub servers: Vec<Server>,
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
}

pub enum Place {
    Port(SocketAddr),
    File(PathBuf, u32),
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
    /// Level, name and value, just as the config has them.
    more: Vec<(i32, i32, Vec<u8>)>,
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
        for (level, name, value) in &self.more {
            sys::set_bytes(socket, *level, *name, value)
                .with_context(|| format!("setting the option {name} of a socket"))?;
        }
        Ok(())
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

pub enum Host {
    Address(IpAddr),
    Name(Rc<str>),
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

/// What requests need that go over HTTP/3.
pub struct Carrier {
    pub transport: Arc<TransportConfig>,
    /// After this time without a word a connection is over.
    pub idle: Duration,
    /// Milliseconds for which a connection with requests may be quiet.
    pub beat: u64,
    /// The name of the host, and the fields that are the same in all requests.
    pub authority: Vec<u8>,
    pub constant: Vec<u8>,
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
    /// Whether an upload pretends to be gRPC.
    pub grpc: bool,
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
    Http(Box<Http>),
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
}

/// An outbound that leads to a server.
pub struct Server {
    pub tag: String,
    pub host: Host,
    pub port: u16,
    pub id: [u8; 16],
    pub vision: Option<Vision>,
    pub transport: Transport,
    pub tls: Option<Rc<handshake::Config>>,
    pub options: Options,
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
}

pub struct NameServer {
    /// None if nobody can be asked.
    pub address: Option<SocketAddr>,
    pub tcp: bool,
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
fn only(value: &Value, place: &str, known: &[&str]) -> Result<()> {
    for (name, value) in value.as_object().into_iter().flatten() {
        let is_off = match value {
            Value::Null | Value::Bool(false) => true,
            Value::Number(number) => number.as_f64() == Some(0.0),
            Value::String(text) => text.is_empty(),
            Value::Array(list) => list.is_empty(),
            Value::Object(parts) => parts.is_empty() || parts.get("enabled") == Some(&Value::Bool(false)),
            Value::Bool(true) => false,
        };
        ensure!(is_off || known.contains(&name.as_str()), "{place}.{name} needs Xray");
    }
    Ok(())
}

/// Refuses a setting that is none of the usual ones.
fn usual(value: &Value, place: &str, name: &str, known: &[&str]) -> Result<()> {
    let found = text(&value[name], known[0]);
    ensure!(known.iter().any(|known| found.eq_ignore_ascii_case(known)), "{place}.{name} {found} needs Xray");
    Ok(())
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// Several texts, or a single one.
fn texts(value: &Value) -> impl Iterator<Item = &str> {
    value.as_str().into_iter().chain(list(value).filter_map(Value::as_str))
}

fn text<'a>(value: &'a Value, or: &'a str) -> &'a str {
    value.as_str().filter(|text| !text.is_empty()).unwrap_or(or)
}

fn number(value: &Value, or: u64) -> Result<u64> {
    match value {
        Value::Null => Ok(or),
        Value::String(text) => text.trim().parse().with_context(|| format!("{text} is no number")),
        value => value.as_u64().with_context(|| format!("{value} is no number")),
    }
}

/// A number, or a range like `100-1000`.
fn range(value: &Value, or: (u64, u64)) -> Result<(u64, u64)> {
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

fn hex(text: &str) -> Result<Vec<u8>> {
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
    let servers = servers(&all)?;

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
                    _ => bail!("{tag}.settings.firewall needs Xray"),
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
            protocol => bail!("the outbound {protocol} needs Xray"),
        };
        ways.push((tag.to_owned(), way));
    }

    let passes_through = !detour.is_empty();
    let is_loop = |outbound: &Value| outbound["protocol"] == "loopback" && outbound["tag"] == detour;
    ensure!(
        !passes_through || self::list(&all["outbounds"]).any(is_loop),
        "the detour {detour} for questions needs Xray"
    );

    let routing = &all["routing"];
    only(routing, "routing", &["domainStrategy", "balancers", "rules"])?;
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
        direct,
        rules: Rules { list, chosen },
        dns: dns(&all["dns"], answers, passes_through)?,
    })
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
                _ => bail!("the inbound {tag} needs Xray"),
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
        (protocol, _) => bail!("the inbound {protocol} needs Xray"),
    };
    let sniffing = &value["sniffing"];
    only(sniffing, tag, &["enabled", "destOverride", "routeOnly"])?;
    let (sniffs, by_address) = (sniffing["enabled"] == true, sniffing["routeOnly"] == true);
    let place = if listen.starts_with('/') {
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

fn options(value: &Value, place: &str) -> Result<Options> {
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
        // Some are only for other systems, or for datagrams.
        if ["android", "linux"].contains(&text(&option["system"], "android")) && option["network"] != "udp" {
            usual(option, "customSockopt", "network", &["tcp"])?;
            more.push(one(option)?);
        }
    }
    Ok(Options {
        mark: number(&value["mark"], 0)? as u32,
        fast: value["tcpFastOpen"] == true || value["tcpFastOpen"].as_i64().is_some_and(|size| size > 0),
        several: value["tcpMptcp"] == true,
        device: value["interface"].as_str().filter(|name| !name.is_empty()).map(str::to_owned),
        window: amount("tcpWindowClamp"),
        segment: amount("tcpMaxSeg"),
        congestion: value["tcpCongestion"].as_str().filter(|name| !name.is_empty()).map(str::to_owned),
        idle: amount("tcpKeepAliveIdle"),
        interval: amount("tcpKeepAliveInterval"),
        patience: amount("tcpUserTimeout"),
        more,
    })
}

/// The outbounds in `config` that lead to a server.
pub fn servers(config: &Value) -> Result<Vec<Server>> {
    let servers = list(&config["outbounds"]).filter(|outbound| outbound["protocol"] == "vless");
    servers.map(|outbound| server(outbound).with_context(|| text(&outbound["tag"], "the server").to_owned())).collect()
}

fn server(outbound: &Value) -> Result<Server> {
    only(outbound, "outbound", &["tag", "protocol", "settings", "streamSettings"])?;
    let (settings, stream) = (&outbound["settings"], &outbound["streamSettings"]);
    only(settings, "settings", &["address", "port", "id", "encryption", "flow", "level", "email"])?;
    usual(settings, "settings", "encryption", &["none"])?;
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
        "finalmask",
        "sockopt",
    ];
    only(stream, "streamSettings", &known)?;
    only(&stream["finalmask"], "finalmask", &["quicParams"])?;
    let address =
        settings["address"].as_str().context("there is no address")?.trim_start_matches('[').trim_end_matches(']');
    let host = address.parse().map_or_else(|_| Host::Name(address.to_lowercase().into()), Host::Address);
    let port = port(&settings["port"])?;

    let security = text(&stream["security"], "none");
    let (is_real, own) = match security {
        "none" => (false, &Value::Null),
        "tls" => (false, &stream["tlsSettings"]),
        "reality" => (true, &stream["realitySettings"]),
        _ => bail!("streamSettings.security {security} needs Xray"),
    };
    let is_secure = security != "none";
    let name = text(&own["serverName"], address);
    let network = text(&stream["network"], text(&stream["method"], "raw"));
    let transport = match network {
        "raw" | "tcp" => {
            for settings in [&stream["rawSettings"], &stream["tcpSettings"]] {
                only(settings, "rawSettings", &["header"])?;
                usual(&settings["header"], "rawSettings.header", "type", &["none"])?;
            }
            Transport::Raw
        }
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
        "xhttp" | "splithttp" if is_secure => {
            // Only then Xray takes HTTP/3, too.
            let is_quic = !is_real && protocols(own) == ["h3"];
            let params = is_quic.then(|| &stream["finalmask"]["quicParams"]);
            let own = if stream["xhttpSettings"].is_object() {
                &stream["xhttpSettings"]
            } else {
                &stream["splithttpSettings"]
            };
            Transport::Http(Box::new(http(own, name, is_real, params)?))
        }
        _ => bail!("streamSettings.network {network} with the security {security} needs Xray"),
    };
    let flow = text(&settings["flow"], "");
    let vision = match (flow, &transport) {
        ("", _) => None,
        ("xtls-rprx-vision", Transport::Raw) if is_secure => Some(Vision { takes_quic: false }),
        ("xtls-rprx-vision-udp443", Transport::Raw) if is_secure => Some(Vision { takes_quic: true }),
        _ => bail!("settings.flow {flow} over {network} needs Xray"),
    };
    let tls = is_secure.then(|| if is_real { reality(own, name) } else { tls(own, name, &transport) }).transpose()?;

    let sockets = &stream["sockopt"];
    let families = text(&sockets["domainStrategy"], "AsIs").to_lowercase();
    let eyes = &sockets["happyEyeballs"];
    only(eyes, "sockopt.happyEyeballs", &["prioritizeIPv6", "interleave", "tryDelayMs", "maxConcurrentTry"])?;
    let is_quic = transport.http().is_some_and(|http| http.carrier.is_some());
    ensure!(
        !is_quic || list(&sockets["customSockopt"]).next().is_none(),
        "sockopt.customSockopt over HTTP/3 needs Xray"
    );
    Ok(Server {
        tag: outbound["tag"].as_str().unwrap_or_default().to_owned(),
        host,
        port,
        id: user(settings["id"].as_str().context("there is no id")?).context("settings.id")?,
        vision,
        transport,
        tls: tls.map(Rc::new),
        options: options(sockets, "sockopt")?,
        v4: !families.ends_with("ipv6"),
        v6: !families.ends_with("ipv4"),
        prefers_v6: families.ends_with("v6v4") || eyes["prioritizeIPv6"] == true,
        delay: number(&eyes["tryDelayMs"], 250)?.max(50),
        counter: Rc::default(),
        pool: RefCell::default(),
        small: Cell::default(),
        last: Cell::default(),
    })
}

/// The hello looks like the one of Chrome. Whoever wants to look like something else needs Xray.
fn looks_like_chrome(settings: &Value, place: &str) -> Result<()> {
    usual(settings, place, "fingerprint", &["chrome", "random", "unsafe"])
}

/// What the user wants to speak with the server. Nothing leaves it to us.
fn protocols(settings: &Value) -> Vec<&str> {
    let names = texts(&settings["alpn"]).flat_map(|names| names.split(','));
    names.map(str::trim).filter(|name| !name.is_empty()).collect()
}

fn tls(settings: &Value, name: &str, transport: &Transport) -> Result<handshake::Config> {
    let known = [
        "serverName",
        "alpn",
        "fingerprint",
        "pinnedPeerCertSha256",
        "verifyPeerCertByName",
        "enableSessionResumption",
        "minVersion",
        "maxVersion",
    ];
    only(settings, "tlsSettings", &known)?;
    looks_like_chrome(settings, "tlsSettings")?;
    usual(settings, "tlsSettings", "maxVersion", &["1.3"])?;
    let wanted = protocols(settings);
    let protocols = match transport {
        Transport::Http(http) if http.carrier.is_some() => wanted,
        Transport::Raw if !wanted.is_empty() => wanted,
        Transport::WebSocket(_) | Transport::Upgrade(_) => vec!["http/1.1"],
        Transport::Http(http) if http.mode != Mode::Grpc && wanted.len() == 1 && wanted != ["h2"] => {
            bail!("xhttp over {} needs Xray", wanted[0]);
        }
        _ => vec!["h2", "http/1.1"],
    };
    let several = |name: &str| {
        texts(&settings[name])
            .flat_map(|text| text.split([',', '~']))
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .collect()
    };
    let pins: Vec<&str> = several("pinnedPeerCertSha256");
    let pins =
        pins.into_iter().map(|pin| hex(pin)?.try_into().ok().context("a wrong SHA-256")).collect::<Result<_>>()?;
    let mut names: Vec<&str> = several("verifyPeerCertByName");
    if names.is_empty() {
        names.push(name);
    }
    let names = names.into_iter().map(str::to_owned).collect();
    Ok(handshake::Config::new(name, Trust::Names { names, pins }, protocols.into_iter().map(str::to_owned).collect()))
}

fn reality(settings: &Value, name: &str) -> Result<handshake::Config> {
    only(
        settings,
        "realitySettings",
        &["serverName", "fingerprint", "password", "publicKey", "shortId", "spiderX", "show", "masterKeyLog"],
    )?;
    looks_like_chrome(settings, "realitySettings")?;
    let key = base64(text(&settings["password"], text(&settings["publicKey"], ""))).and_then(|key| key.try_into().ok());
    let mut id = hex(text(&settings["shortId"], ""))?;
    ensure!(id.len() <= 8, "realitySettings.shortId is too long");
    id.resize(8, 0);
    let trust = Trust::Reality {
        key: key.context("realitySettings.password is no key")?,
        id: id.try_into().ok().context("realitySettings.shortId is wrong")?,
    };
    Ok(handshake::Config::new(name, trust, vec!["h2".into(), "http/1.1".into()]))
}

/// Reads base64 as it is used in links.
fn base64(text: &str) -> Option<Vec<u8>> {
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
        ("User-Agent", AGENT),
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
        ("user-agent", text(&settings["user_agent"], AGENT)),
        ("te", "trailers"),
    ];
    Ok(Http {
        mode: Mode::Grpc,
        authority: Constant::new(&[(":authority", &origin)], fields.len()),
        constant: Constant::new(&fields, 0),
        carrier: None,
        origin,
        path,
        query: String::new(),
        grpc: true,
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

/// How connections over QUIC work, with what the user wants to have otherwise.
fn quic(params: &Value) -> Result<(TransportConfig, Duration, u64)> {
    let known = [
        "congestion",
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
    usual(params, QUIC, "congestion", &["bbr", "reno"])?;
    // Zero leaves it to us.
    let amount = |name: &str, or: u64| number(&params[name], 0).map(|number| if number == 0 { or } else { number });
    let window = |first: &str, last: &str, or: u32| -> Result<VarInt> {
        let size = amount(last, amount(first, or.into())?)?.clamp(16 << 10, 1 << 30);
        Ok(VarInt::from_u32(size as u32))
    };
    let idle = Duration::from_secs(amount("maxIdleTimeout", 300)?.clamp(4, 600));
    let mut made = TransportConfig::default();
    made.max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(103u32.into())
        .stream_receive_window(window("initStreamReceiveWindow", "maxStreamReceiveWindow", h2::STREAM_WINDOW)?)
        .receive_window(window("initConnectionReceiveWindow", "maxConnectionReceiveWindow", h2::CONNECTION_WINDOW)?)
        .send_window(LEAST_ROOM)
        .max_idle_timeout(Some(idle.try_into()?))
        // Until it is known, as in Chrome. If the first packet is lost, it is sent again after three times that.
        .initial_rtt(Duration::from_millis(100))
        .allow_spin(false)
        .datagram_receive_buffer_size(None)
        .enable_segmentation_offload(params["disableGSO"] != true);
    if params["disablePathMTUDiscovery"] == true {
        made.mtu_discovery_config(None);
    }
    if text(&params["congestion"], "bbr").eq_ignore_ascii_case("reno") {
        made.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
    } else {
        // Others take every lost packet for a full queue, which makes them slow in mobile networks. The usual
        // beginning is too much for a slow one of them.
        let mut bbr = BbrConfig::default();
        bbr.initial_window(64 * 1200);
        made.congestion_controller_factory(Arc::new(bbr));
    }
    Ok((made, idle, amount("keepAlivePeriod", 10)?.clamp(2, 60) * 1000))
}

/// Requests of XHTTP. `params` are for QUIC, if they go over that.
fn http(settings: &Value, name: &str, is_real: bool, params: Option<&Value>) -> Result<Http> {
    // These come from elsewhere, and take the place of all the others.
    let mut own = settings.clone();
    if settings["extra"].is_object() {
        own = settings["extra"].clone();
        for name in ["host", "path", "mode"] {
            own[name] = settings[name].clone();
        }
    }
    let settings = &own;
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
        // Only of interest for a server.
        "noSSEHeader",
        "scMaxBufferedPosts",
        "scStreamUpServerSecs",
        "serverMaxHeaderBytes",
        "uplinkHTTPMethod",
    ];
    only(settings, "xhttpSettings", &known)?;
    usual(settings, "xhttpSettings", "uplinkHTTPMethod", &["POST"])?;
    let mode = match text(&settings["mode"], "auto") {
        "auto" if is_real => Mode::Both,
        "auto" | "packet-up" => Mode::Packets,
        "stream-up" => Mode::Halves,
        "stream-one" => Mode::Both,
        mode => bail!("xhttpSettings.mode {mode} needs Xray"),
    };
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
    let seconds = limit("hMaxReusableSecs", (1800, 3000))?;

    let (path, query) = path_of(settings)?;
    let mut path = escape(&path, "/;,");
    if !path.ends_with('/') {
        path.push('/');
    }
    ensure!(path.len() + query.len() < LONGEST, "xhttpSettings.path is too long");
    let usual = [
        ("sec-ch-ua", "\"Chromium\";v=\"149\", \"Google Chrome\";v=\"149\", \"Not)A;Brand\";v=\"24\""),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("dnt", "1"),
        ("user-agent", AGENT),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=1, i"),
    ];
    let fields = fields(&settings["headers"], &usual);
    ensure!(
        fields.iter().map(|(name, value)| name.len() + value.len() + 8).sum::<usize>() < 1200,
        "xhttpSettings.headers needs Xray"
    );
    let lower: Vec<_> = fields.iter().map(|(name, value)| (name.to_lowercase(), value)).collect();
    let fields: Vec<_> = lower.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let origin = host_of(settings, name).to_owned();
    let padding = range(&settings["xPaddingBytes"], (100, 1000))?;
    ensure!(padding.0 <= padding.1 && padding.1 <= 1000, "xhttpSettings.xPaddingBytes needs Xray");
    let most = range(&settings["scMaxEachPostBytes"], (1_000_000, 1_000_000))?;
    let carrier = params.map(quic).transpose()?.map(|(transport, idle, beat)| Carrier {
        transport: Arc::new(transport),
        idle,
        beat,
        authority: qpack::fields(&[(":authority", &origin)]),
        constant: qpack::fields(&fields),
    });
    Ok(Http {
        mode,
        authority: Constant::new(&[(":authority", &origin)], fields.len()),
        constant: Constant::new(&fields, 0),
        carrier,
        origin,
        path,
        query: if query.is_empty() { query } else { format!("?{query}") },
        grpc: settings["noGRPCHeader"] != true,
        padding,
        // Something of an upload must fit behind the header of VLESS.
        most: most.1.clamp(4096, 64 << 20) as usize,
        pause: range(&settings["scMinPostsIntervalMs"], (30, 30))?.0.min(10_000),
        connections: usize::try_from(connections).unwrap_or(usize::MAX),
        streams: usize::try_from(streams).unwrap_or(usize::MAX),
        requests: limit("hMaxRequestTimes", (600, 900))?,
        flows: limit("cMaxReuseTimes", (0, 0))?,
        age: (seconds.0.saturating_mul(1000), seconds.1.saturating_mul(1000)),
    })
}

fn rule(value: &Value, ways: &[(String, Way)]) -> Result<(Rule, Way)> {
    let known = ["type", "inboundTag", "user", "ip", "port", "domain", "network", "outboundTag", "balancerTag"];
    only(value, "rule", &known)?;
    let way = match value["outboundTag"].as_str() {
        None => Way::Proxy,
        Some(tag) => ways
            .iter()
            .find(|(known, _)| known == tag)
            .map(|(_, way)| *way)
            .with_context(|| format!("the outbound {tag} needs Xray"))?,
    };
    let users: Vec<_> = texts(&value["user"]).map(str::to_owned).collect();
    ensure!(!matches!(way, Way::Server(_)) || !users.is_empty(), "a rule about one of several servers needs Xray");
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
        action => bail!("the DNS action {action:?} needs Xray"),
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
    let (tcp, rest) = match place.split_once("://") {
        None => (false, place),
        Some(("tcp", rest)) => (true, rest),
        Some(("udp", rest)) => (false, rest),
        Some(_) => bail!("the DNS server {place} needs Xray"),
    };
    let address = if rest == "localhost" {
        None
    } else {
        let usual = number(&value["port"], 53)? as u16;
        // An address may only hold for one interface: fe80::1%3.
        let v6 = || format!("[{}]:{usual}", rest.trim_start_matches('[').trim_end_matches(']')).parse();
        let place = rest.parse().or_else(|_| v6()).or_else(|_| format!("{rest}:{usual}").parse());
        Some(place.map_err(|_| anyhow!("the DNS server {rest} needs Xray"))?)
    };
    let strategy = text(&value["queryStrategy"], "UseIP");
    let is = |name: &str| strategy.eq_ignore_ascii_case(name);
    ensure!(
        ["UseIP", "UseIPv4", "UseIPv6", "UseSystem"].iter().any(|name| is(name)),
        "dns.queryStrategy {strategy} needs Xray"
    );
    let names: HashSet<&str> = texts(&value["domains"]).collect();
    Ok(NameServer {
        address,
        tcp,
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
    fn what_only_xray_can_do_is_refused() {
        let tls = |settings: Value| json!({ "network": "raw", "security": "tls", "tlsSettings": settings });
        for stream in [
            json!({ "network": "kcp" }),
            json!({ "network": "ws", "security": "reality" }),
            json!({ "network": "xhttp" }),
            json!({ "network": "raw", "rawSettings": { "header": { "type": "http" } } }),
            json!({ "network": "raw", "finalmask": { "tcp": [{ "type": "fragment" }] } }),
            json!({ "network": "raw", "sockopt": { "dialerProxy": "other" } }),
            json!({ "network": "raw", "sockopt": { "customSockopt": [{ "opt": "1", "network": "tcp4" }] } }),
            tls(json!({ "fingerprint": "firefox" })),
            tls(json!({ "echConfigList": "abc" })),
            tls(json!({ "maxVersion": "1.2" })),
        ] {
            let error = server(&with(stream.clone())).err().map(|error| format!("{error:#}")).unwrap_or_default();
            assert!(error.contains("needs Xray"), "{stream}: {error}");
        }
        // What is switched off does not matter.
        let stream = json!({ "network": "raw", "sockopt": { "dialerProxy": "", "acceptProxyProtocol": false } });
        assert!(server(&with(stream)).is_ok());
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
        for params in [json!({ "congestion": "force-brutal" }), json!({ "brutalUp": "10 mbps" })] {
            let error = made(json!(["h3"]), params).err().unwrap();
            assert!(format!("{error:#}").contains("needs Xray"), "{error:#}");
        }
        assert!(made(json!(["h3"]), json!({ "maxIdleTimeout": "x" })).is_err());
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
        assert_eq!(options.more, [(6, 1, 2i32.to_ne_bytes().to_vec()), (1, 3, b"abc".to_vec())]);
        assert!(super::options(&json!({ "customSockopt": [{ "level": "1" }] }), "sockopt").is_err());
    }
}
