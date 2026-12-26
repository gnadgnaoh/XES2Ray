//! The process that carries the connections, which is our own core or Xray, and its control sockets.

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::AddAssign;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use log::{debug, info};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bpf::{self, Question};
use crate::diag::{self, Connection};
use crate::firewall::FROM_PROXY;
use crate::journal;
use crate::plan::{Make, Plan};
use crate::process::{self, GROUP, Process, Program, Rights, free_port, listeners};
use crate::route::Family;
use crate::{probe, sys};

/// User of the process. Android keeps no firewall rules for it because it is below 10000, and
/// does not count it as part of an app.
pub const USER: u32 = GROUP;

/// Binding to the original port, transparent sockets, socket marks.
const CAPABILITIES: [u32; 3] = [10, 12, 13];

/// Tags of the inbounds that take connections, by the way these get there.
const TPROXY4: &str = "tproxy4";
const TPROXY6: &str = "tproxy6";
const REDIRECT4: &str = "redirect4";
const SOCKS: &str = "socks";
const TUN: &str = "tun";

/// Xray sends all packets from one port of an app where the first of them went. Soon after a DNS query
/// that port may belong to another app, so DNS has inbounds of its own.
const DNS4: &str = "dns4";
const DNS6: &str = "dns6";

/// Where they are if the others are at `port`.
pub const fn dns_port(port: u16) -> u16 {
    port + 1
}

/// Where the core talks SOCKS, and where we answer its questions. An address of its own lets the firewall
/// tell what goes there, also the packets for ports that are opened later. To everyone else it is closed.
pub const HIDDEN_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 86, 0, 1);

/// Outbounds that belong to a server have one of these at the start of their tag.
const SERVER_TAGS: [&str; 2] = ["px-", "hop-"];

/// Where XHTTP describes a second connection for downloads.
const DOWNLOAD: &str = "/streamSettings/xhttpSettings/downloadSettings";

/// Balancer that everything for the proxy goes to.
const BALANCER: &str = "proxy";

/// The programs that can do this work.
pub struct Cores {
    xes2ray: Rc<Program>,
    /// Only for those who have chosen it. An app without it works as well.
    xray: Option<Rc<Program>>,
}

impl Cores {
    pub fn open(directory: &Path) -> Result<Self> {
        let open = |name| Program::open(directory, name, &journal::CORE).map(Rc::new);
        Ok(Self { xes2ray: open("xes2ray-core")?, xray: open("xray").ok() })
    }

    fn program(&self, make: Make) -> Result<Rc<Program>> {
        match make {
            Make::Xes2ray => Ok(self.xes2ray.clone()),
            Make::Xray => self.xray.clone().context("this app has come without Xray"),
        }
    }

    /// Whether our core can work with `plan`, before anything changes. Xray takes too long to say that.
    pub fn check(&self, plan: &Plan) -> Result<()> {
        if plan.core == Make::Xray {
            return Ok(());
        }
        let mut config = plan.config.clone();
        replace_device(&mut config);
        let mut command = self.xes2ray.command();
        command.args(["run", "-test", "-c", "stdin:"]);
        if let Err(e) = sys::run(&mut command, &serde_json::to_vec(&config)?, Duration::from_secs(10)) {
            let text = format!("{e:#}");
            let reason = text.rsplit_once("Failed to start: ").map_or(text.as_str(), |(_, reason)| reason);
            bail!("{}: {reason}", plan.core);
        }
        Ok(())
    }
}

/// How connections get into the core.
pub enum Inlet<'a> {
    /// At this port on loopback, next to a process that is there already, or at any that is free.
    Ports(Option<u16>),
    /// The same for those who know the password. There is no root then, and nothing else keeps others out.
    Login(Option<(u16, Login)>),
    /// As packets from a device.
    Device(BorrowedFd<'a>),
    /// As packets from the device of a VPN, without root.
    Vpn(BorrowedFd<'a>),
}

/// What someone who wants to use the core has to say.
#[derive(Clone, PartialEq)]
pub struct Login {
    pub user: String,
    pub password: String,
}

pub struct Core {
    pub make: Make,
    program: Rc<Program>,
    pub process: Process,
    /// None if it has no rights at all.
    pub user: Option<u32>,
    /// Working directory, the only place it can write to.
    directory: PathBuf,
    /// Where it takes connections, unless they come from a device.
    pub port: u16,
    pub login: Option<Login>,
    /// Whether it reads packets from a device. What another one reads from there is lost for it.
    pub has_device: bool,
    /// Without IPv6 support in the kernel it only listens on IPv4.
    pub ipv6: bool,
    config: Value,
    /// The DNS servers that it asks in place of Android.
    resolvers: Vec<SocketAddr>,
    /// Tags of the outbounds of the current server.
    server: Vec<String>,
    changes: u32,
}

impl Core {
    /// Starts a core and waits until it takes connections. If there is another one at the same port, all
    /// new ones go to this one from then on. It asks `resolvers` where the config wants it to ask
    /// Android, unless there are none.
    pub fn start(
        cores: &Cores,
        make: Make,
        config: &Value,
        directory: PathBuf,
        inlet: Inlet,
        resolvers: Vec<SocketAddr>,
    ) -> Result<Self> {
        let user = match inlet {
            // Without ambient capabilities only root can use transparent sockets.
            Inlet::Ports(_) | Inlet::Device(_) => Some(if process::ambient_capabilities() { USER } else { 0 }),
            Inlet::Login(_) | Inlet::Vpn(_) => None,
        };
        make_private(&directory, user)?;

        let program = cores.program(make)?;
        let mut command = program.command();
        command.args(["run", "-c", "stdin:"]).current_dir(&directory);
        for variable in ["HOME", "TMPDIR", "XRAY_LOCATION_ASSET"] {
            command.env(variable, HERE);
        }
        let is_ours = make == Make::Xes2ray;
        let mut complete = config.clone();
        if is_ours {
            replace_device(&mut complete);
        }
        prepare_outbounds(&mut complete, user.is_some(), congestion_control());
        // Xray cannot use addresses that only hold for one interface.
        let usable: Vec<_> =
            resolvers.iter().copied().filter(|resolver| is_ours || scope(resolver).is_none()).collect();
        prepare_names(&mut complete, &usable);
        let ipv6 = process::has_ipv6();
        let (mut port, mut login, mut has_device, mut shares_ports) = (0, None, false, true);
        match inlet {
            Inlet::Ports(taken) => {
                port = taken.map_or_else(|| free_port(ipv6), Ok)?;
                prepare_ports(&mut complete, port, ipv6);
                prepare_test(&mut complete);
                // Ours does not take a port twice unless the config says so.
                shares_ports = !keep_ports_apart(&mut complete) || is_ours;
                // Those that come later join the group of the first one.
                if listeners("tcp", port) == 0 {
                    lead_to_newest(&mut complete, &mut command);
                }
            }
            Inlet::Login(known) => {
                let (at, known) = known.map_or_else(|| Ok((free_port(ipv6)?, Login::new()?)), anyhow::Ok)?;
                port = at;
                prepare_ports(&mut complete, port, ipv6);
                protect(&mut complete, &known)?;
                login = Some(known);
            }
            Inlet::Device(device) | Inlet::Vpn(device) => {
                has_device = true;
                use_device(&mut complete, &mut command, device)?;
            }
        }

        // Sockets for every address may be in the list for IPv6, although they also take IPv4.
        let waiting = |(protocol, port)| listeners(protocol, port) + listeners(&format!("{protocol}6"), port);
        // Ours opens the last socket when all others are there. Without root nobody can see those.
        let mut entrances = if is_ours { BTreeMap::new() } else { entrances(&complete, port) };
        for (at, sockets) in &mut entrances {
            *sockets += waiting(*at);
        }
        let ready = || {
            entrances.iter().all(|(at, sockets)| waiting(*at) >= *sockets)
                // Nothing shows that it reads from a device, but its inbounds start right after one another.
                && UnixStream::connect(directory.join(METRICS)).is_ok()
        };
        let rights = Rights { user, capabilities: &CAPABILITIES, last_signal: libc::SIGKILL, shares_ports };
        let mut process = Process::start(&program, command, &serde_json::to_vec(&complete)?, rights)?;
        process.wait_until(ready)?;

        let server = tags(&complete);
        info!(
            "{make} takes connections at port {port}, with IPv6: {ipv6}. It asks {resolvers:?} for names, and uses {server:?}"
        );
        Ok(Self {
            make,
            program,
            process,
            user,
            directory,
            port,
            login,
            has_device,
            ipv6,
            config: config.clone(),
            resolvers,
            server,
            changes: 0,
        })
    }

    /// Whether all DNS servers that it asks are gone when there are only `resolvers`.
    pub fn is_cut_off(&self, resolvers: &[SocketAddr]) -> bool {
        self.resolvers != resolvers && !self.resolvers.iter().any(|resolver| resolvers.contains(resolver))
    }

    /// Whether `config` only differs in the server, so that it can be swapped in place.
    pub fn can_become(&self, config: &Value) -> bool {
        without_server(&self.config) == without_server(config)
    }

    pub fn is(&self, config: &Value) -> bool {
        self.config == *config
    }

    /// Moves new connections to the server in `config`. Open ones stay with the old one until
    /// [`Self::forget`] gets what this returns.
    pub fn change_server(&mut self, config: &Value) -> Result<Vec<String>> {
        self.changes += 1;
        let mut complete = config.clone();
        prepare_outbounds(&mut complete, self.user.is_some(), congestion_control());
        // The same server can come back with other settings, so its tags have to be new ones.
        rename(&mut complete, &format!("~{}", self.changes));
        let new = tags(&complete);
        let first = new.iter().find(|tag| tag.starts_with(SERVER_TAGS[0])).context("the config has no server")?.clone();
        let outbounds: Vec<_> =
            outbounds(&complete).filter(|outbound| new.iter().any(|name| tag(outbound) == name)).collect();

        info!("{} gets another server: {new:?} instead of {:?}", self.make, self.server);
        self.api("ado", &[], &serde_json::to_vec(&json!({ "outbounds": outbounds }))?)?;
        self.api("bo", &["-b", BALANCER, &first], &[])?;
        self.config = config.clone();
        Ok(std::mem::replace(&mut self.server, new))
    }

    /// Closes everything that still goes through an old server.
    pub fn forget(&self, old: &[String]) -> Result<()> {
        debug!("connections through {old:?} end");
        let tags: Vec<_> = old.iter().map(String::as_str).collect();
        self.api("rmo", &tags, &[])
    }

    /// Closes connections that start from one of `addresses`.
    pub fn close_connections(&self, addresses: &[IpAddr]) -> io::Result<()> {
        if self.user != Some(USER) {
            return Err(io::Error::other("other programs have the same user"));
        }
        let is_left = |connection: &Connection| connection.uid == USER && addresses.contains(&connection.source);
        diag::close(is_left)?;
        // Without this, QUIC finds out by itself, only later.
        if let Err(e) = diag::close_udp(is_left) {
            debug!("this kernel cannot close connections over UDP: {e}");
        }
        Ok(())
    }

    fn api(&self, action: &str, arguments: &[&str], input: &[u8]) -> Result<()> {
        let socket = format!("unix:{}", self.directory.join(API).display());
        let mut command = self.program.command();
        command.args(["api", action, "-s", &socket]).args(arguments);
        sys::run(&mut command, input, Duration::from_secs(10)).map(drop)
    }

    pub fn traffic(&self) -> Result<Traffic> {
        let mut socket = UnixStream::connect(self.directory.join(METRICS))?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(b"GET /debug/vars HTTP/1.0\r\n\r\n")?;
        let mut answer = BufReader::new(socket);
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            if answer.read_line(&mut line)? == 0 {
                bail!("{} gave no answer", self.make);
            }
        }
        // The connection may stay open for a while, so the end of the answer is where the JSON ends.
        let numbers = Value::deserialize(&mut serde_json::Deserializer::from_reader(answer))?;
        Ok(Traffic::of(&numbers["stats"]["outbound"]))
    }
}

/// Bytes that went through the proxy and past it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Traffic {
    up: u64,
    down: u64,
    direct_up: u64,
    direct_down: u64,
}

impl Traffic {
    fn of(outbounds: &Value) -> Self {
        let mut sum = Self::default();
        for (tag, numbers) in outbounds.as_object().into_iter().flatten() {
            let number = |name| numbers[name].as_u64().unwrap_or(0);
            // What goes through several servers is only counted at the one next to the destination.
            if tag.starts_with(SERVER_TAGS[0]) {
                sum.up += number("uplink");
                sum.down += number("downlink");
            } else if tag == "direct" {
                sum.direct_up += number("uplink");
                sum.direct_down += number("downlink");
            }
        }
        sum
    }
}

impl AddAssign for Traffic {
    fn add_assign(&mut self, other: Self) {
        self.up += other.up;
        self.down += other.down;
        self.direct_up += other.direct_up;
        self.direct_down += other.direct_down;
    }
}

/// The working directory, seen from inside. Its real path leads through directories of others.
const HERE: &str = "/proc/self/cwd";

/// Names that the config gives to sockets in there.
const API: &str = "api.sock";
const METRICS: &str = "metrics.sock";

/// Has the core listen at `port`. Its packets to apps carry the mark that keeps them out of the proxy.
fn prepare_ports(config: &mut Value, port: u16, ipv6: bool) {
    let Some(inbounds) = config["inbounds"].as_array_mut() else { return };
    inbounds.retain(|inbound| ipv6 || inbound["listen"] != "::1");
    for inbound in inbounds {
        match tag(inbound) {
            TPROXY4 | TPROXY6 | REDIRECT4 => inbound["port"] = port.into(),
            DNS4 | DNS6 => inbound["port"] = dns_port(port).into(),
            SOCKS => {
                inbound["listen"] = HIDDEN_ADDRESS.to_string().into();
                inbound["port"] = port.into();
                continue;
            }
            _ => continue,
        }
        choose(&mut inbound["streamSettings"], "mark", FROM_PROXY);
    }
}

/// Our core does not read packets. Another program does that, and passes them on as SOCKS.
fn replace_device(config: &mut Value) {
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    if let Some(tunnel) = inbounds.find(|inbound| tag(inbound) == TUN) {
        *tunnel = json!({
            "tag": SOCKS,
            "listen": HIDDEN_ADDRESS.to_string(),
            "port": 1,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true },
            "sniffing": tunnel["sniffing"],
        });
    }
}

impl Login {
    /// One that nobody knows yet.
    fn new() -> Result<Self> {
        let mut secret = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut secret)?;
        let password = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self { user: "xes2ray".to_owned(), password })
    }
}

/// Lets only those talk SOCKS with the core who know `login`.
fn protect(config: &mut Value, login: &Login) -> Result<()> {
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    let socks = inbounds.find(|inbound| tag(inbound) == SOCKS).context("the config has no way in")?;
    let account = json!({ "user": login.user, "pass": login.password });
    socks["settings"] = json!({ "auth": "password", "accounts": [account], "udp": true });
    Ok(())
}

/// Has the core also answer the test for UDP at a port that is not the one of DNS.
fn prepare_test(config: &mut Value) {
    let addresses = Family::BOTH.map(|family| probe::address(family).to_string());
    if let Some(rules) = config["routing"]["rules"].as_array_mut() {
        rules.insert(0, json!({ "network": "udp", "ip": addresses, "port": probe::PORT, "outboundTag": "dns" }));
    }
}

/// Has the core ask `resolvers`, one after the other, instead of Android. For apps Android may only know a
/// private DNS provider, which cannot help to find the server that leads to it.
fn prepare_names(config: &mut Value, resolvers: &[SocketAddr]) {
    let Some(servers) = config["dns"]["servers"].as_array_mut().filter(|_| !resolvers.is_empty()) else { return };
    let ours = resolvers.iter().all(|resolver| resolver.ip() == HIDDEN_ADDRESS);
    // Answers may get lost. Android then asks again by itself, but the core sends each question only once.
    let rounds: &[u64] = if ours { &[8000] } else { &[1500, 4000] };
    for server in std::mem::take(servers) {
        if server["address"] != "localhost" {
            servers.push(server);
            continue;
        }
        for &patience in rounds {
            for resolver in resolvers {
                let mut server = server.clone();
                let ip = resolver.ip();
                server["address"] =
                    scope(resolver).map_or_else(|| ip.to_string(), |number| format!("{ip}%{number}")).into();
                server["port"] = resolver.port().into();
                server["timeoutMs"] = patience.into();
                // Android has a memory of its own, and another one for each network.
                server["disableCache"] = ours.into();
                server["finalQuery"] = false.into();
                servers.push(server);
            }
        }
        // After this one the core gives up.
        servers.last_mut().unwrap()["finalQuery"] = true.into();
    }
}

/// The number of the only interface for which an address holds.
fn scope(address: &SocketAddr) -> Option<u32> {
    let SocketAddr::V6(v6) = address else { return None };
    Some(v6.scope_id()).filter(|&number| number != 0)
}

/// Has Xray read packets from `device` instead of making one of its own.
fn use_device(config: &mut Value, command: &mut Command, device: BorrowedFd) -> Result<()> {
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    let tunnel = inbounds.find(|inbound| tag(inbound) == TUN).context("the config has no tunnel")?;
    tunnel["settings"]["name"] = sys::device_name(&device).context("this is no tunnel")?.into();
    command.env("XRAY_TUN_FD", device.as_raw_fd().to_string());
    sys::pass_on(command, device.as_raw_fd());
    Ok(())
}

/// Gives the core's own connections the mark that keeps them out of the proxy, which takes root, and those
/// to the server what the kernel has to offer.
fn prepare_outbounds(config: &mut Value, marked: bool, congestion: Option<&str>) {
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        let congestion = congestion.filter(|_| is_server(outbound));
        let complete = |stream: &mut Value| {
            if marked {
                choose(stream, "mark", FROM_PROXY);
                // Whoever finds out how to hide the name of the server can have options of its own.
                if let Some(own) = stream.pointer_mut("/tlsSettings/echSockopt").and_then(Value::as_object_mut) {
                    own.entry("mark").or_insert(FROM_PROXY.into());
                }
            }
            if let Some(name) = congestion {
                choose(stream, "tcpCongestion", name);
            }
        };
        complete(&mut outbound["streamSettings"]);
        outbound.pointer_mut(DOWNLOAD).map(complete);
    }
}

/// Sets an option for the sockets of `stream`, unless the config has it already.
fn choose(stream: &mut Value, option: &str, value: impl Into<Value>) {
    let chosen = &mut stream["sockopt"][option];
    if chosen.is_null() {
        *chosen = value.into();
    }
}

/// How connections to the server should find their speed, if the kernel would do it another way. BBR
/// does not slow down each time a packet gets lost on the air. Before Linux 4.13 it needs a queue that
/// phones do not have.
fn congestion_control() -> Option<&'static str> {
    const BBR: &str = "bbr";
    let socket = sys::owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) }).ok()?;
    let (socket, mut usual) = (socket.as_raw_fd(), [0u8; 16]);
    let mut size = usual.len() as libc::socklen_t;
    let (level, option) = (libc::IPPROTO_TCP, libc::TCP_CONGESTION);
    unsafe { libc::getsockopt(socket, level, option, usual.as_mut_ptr().cast(), &mut size) };
    let offered = unsafe { libc::setsockopt(socket, level, option, BBR.as_ptr().cast(), BBR.len() as _) } == 0;
    (offered && !usual.starts_with(BBR.as_bytes()) && sys::kernel_version() >= vec![4, 13]).then_some(BBR)
}

/// With SOCKS each UDP connection of an app gets its own port, which the kernel picks. Xray allows it to
/// take one that is in use, and then two connections lose packets to each other. [`Rights`] can take that
/// permission away, but a new process still has to share the ports in the config with the old one. A value
/// that is longer than needed gets through. Returns whether there is SOCKS.
fn keep_ports_apart(config: &mut Value) -> bool {
    let Some(inbounds) = config["inbounds"].as_array_mut() else { return false };
    let has_socks = inbounds.iter().any(|inbound| tag(inbound) == SOCKS);
    for inbound in inbounds.iter_mut().filter(|inbound| has_socks && inbound["port"].is_number()) {
        let shared = socket_option(libc::SO_REUSEPORT, "str", "\u{1}\0\0\0\0");
        inbound["streamSettings"]["sockopt"]["customSockopt"] = json!([shared]);
    }
    has_socks
}

/// Lets a new process take over from an old one at the port for SOCKS. As long as both listen there,
/// the kernel leads new connections to the one that came last.
fn lead_to_newest(config: &mut Value, command: &mut Command) {
    const SO_ATTACH_REUSEPORT_EBPF: libc::c_int = 52;
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    let Some(socks) = inbounds.find(|inbound| tag(inbound) == SOCKS) else { return };
    // The kernel counts them from 0, and makes its own choice if there is no second one. Without
    // programs bpf2socks does not work either, and can say what is missing.
    let Ok(second) = bpf::always(Question::Socket, 1) else { return };
    if let Some(options) = socks["streamSettings"]["sockopt"]["customSockopt"].as_array_mut() {
        options.push(socket_option(SO_ATTACH_REUSEPORT_EBPF, "int", &second.as_raw_fd().to_string()));
        sys::pass_on(command, second);
    }
}

fn socket_option(name: libc::c_int, kind: &str, value: &str) -> Value {
    json!({ "level": libc::SOL_SOCKET.to_string(), "opt": name.to_string(), "type": kind, "value": value })
}

/// The protocols and ports at which the core takes connections, and how many sockets it has there.
fn entrances(config: &Value, port: u16) -> BTreeMap<(&'static str, u16), usize> {
    let of = |inbound: &Value| match tag(inbound) {
        TPROXY4 if inbound["settings"]["allowedNetwork"] == "udp" => vec![("udp", port)],
        TPROXY4 | TPROXY6 => vec![("tcp", port), ("udp", port)],
        REDIRECT4 | SOCKS => vec![("tcp", port)],
        DNS4 | DNS6 => vec![("udp", dns_port(port))],
        _ => vec![],
    };
    let mut entrances = BTreeMap::new();
    for entrance in config["inbounds"].as_array().into_iter().flatten().flat_map(of) {
        *entrances.entry(entrance).or_default() += 1;
    }
    entrances
}

fn outbounds(config: &Value) -> impl Iterator<Item = &Value> {
    config["outbounds"].as_array().into_iter().flatten()
}

fn tag(part: &Value) -> &str {
    part["tag"].as_str().unwrap_or_default()
}

fn is_server(outbound: &Value) -> bool {
    SERVER_TAGS.iter().any(|start| tag(outbound).starts_with(start))
}

/// Tags of the outbounds that belong to the server.
fn tags(config: &Value) -> Vec<String> {
    outbounds(config).filter(|outbound| is_server(outbound)).map(|outbound| tag(outbound).to_owned()).collect()
}

fn without_server(config: &Value) -> Value {
    let mut rest = config.clone();
    if let Some(outbounds) = rest["outbounds"].as_array_mut() {
        outbounds.retain(|outbound| !is_server(outbound));
    }
    rest
}

/// Adds `end` to the tags of the server's outbounds, also where they refer to each other.
fn rename(config: &mut Value, end: &str) {
    let names = tags(config);
    let new = |name: &mut Value| {
        if let Some(text) = name.as_str().filter(|text| names.iter().any(|known| known == text)) {
            *name = format!("{text}{end}").into();
        }
    };
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        for path in ["/tag", "/streamSettings/sockopt/dialerProxy", &format!("{DOWNLOAD}/sockopt/dialerProxy")] {
            outbound.pointer_mut(path).map(new);
        }
    }
}

/// Creates `directory` for `user` alone, without anything left from before.
fn make_private(directory: &Path, user: Option<u32>) -> Result<()> {
    if directory.exists() {
        fs::remove_dir_all(directory)?;
    }
    fs::create_dir(directory)?;
    fs::set_permissions(directory, Permissions::from_mode(0o700))?;
    if user.is_some() {
        std::os::unix::fs::chown(directory, user, Some(GROUP))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server: &str) -> Value {
        json!({
            "inbounds": [
                { "tag": "tproxy4", "listen": "127.0.0.1" }, { "tag": "dns4", "listen": "127.0.0.1" },
                { "tag": "tproxy6", "listen": "::1" }, { "tag": "metrics" },
            ],
            "outbounds": [
                { "tag": format!("px-{server}"), "streamSettings": {
                    "sockopt": { "dialerProxy": "hop-x" },
                    "xhttpSettings": { "downloadSettings": { "sockopt": { "dialerProxy": "hop-x" } } },
                } },
                { "tag": "hop-x", "streamSettings": { "sockopt": { "mark": 7 } } },
                { "tag": "direct" },
            ],
        })
    }

    #[test]
    fn sockets_get_the_mark_of_the_proxy() {
        let mut config = config("a");
        config["outbounds"][0]["streamSettings"]["tlsSettings"] = json!({ "echSockopt": { "tcpFastOpen": true } });
        prepare_ports(&mut config, 12345, true);
        prepare_outbounds(&mut config, true, None);
        assert_eq!(config["inbounds"][0]["port"], 12345);
        assert_eq!(config["inbounds"][1]["port"], 12346);
        assert_eq!(config["inbounds"][2]["streamSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(config["inbounds"][3], json!({ "tag": "metrics" }));
        assert_eq!(
            entrances(&config, 12345),
            BTreeMap::from([(("tcp", 12345), 2), (("udp", 12345), 2), (("udp", 12346), 1)])
        );
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(stream["tlsSettings"]["echSockopt"], json!({ "tcpFastOpen": true, "mark": FROM_PROXY }));
        assert_eq!(config["outbounds"][1]["streamSettings"], json!({ "sockopt": { "mark": 7 } }));
        assert_eq!(config["outbounds"][2]["streamSettings"], json!({ "sockopt": { "mark": FROM_PROXY } }));
    }

    #[test]
    fn connections_to_the_server_use_what_the_kernel_offers() {
        let mut config = config("a");
        config["outbounds"][1]["streamSettings"]["sockopt"]["tcpCongestion"] = "cubic".into();
        prepare_outbounds(&mut config, false, Some("bbr"));
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["tcpCongestion"], "bbr");
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["tcpCongestion"], "bbr");
        assert_eq!(config["outbounds"][1]["streamSettings"]["sockopt"]["tcpCongestion"], "cubic");
        assert!(config["outbounds"][2]["streamSettings"].is_null());
    }

    #[test]
    fn names_are_asked_at_the_servers_of_the_network() {
        let android = json!({ "address": "localhost", "domains": ["full:a.org"], "finalQuery": true });
        let mut config = json!({ "dns": { "servers": [android, { "address": "1.1.1.1" }] } });
        let before = config.clone();
        prepare_names(&mut config, &[]);
        assert_eq!(config, before);

        let resolvers = ["192.168.1.1:53", "[fe80::1%3]:53"].map(|address| address.parse().unwrap());
        let mut both = config.clone();
        prepare_names(&mut both, &resolvers);
        let ask = |address: &str, port: u16, patience: u64, last: bool, ours: bool| {
            json!({
                "address": address, "port": port, "domains": ["full:a.org"],
                "timeoutMs": patience, "finalQuery": last, "disableCache": ours,
            })
        };
        let (v4, v6, last) = ("192.168.1.1", "fe80::1%3", json!({ "address": "1.1.1.1" }));
        let short = [v4, v6].map(|address| ask(address, 53, 1500, false, false));
        let long = [ask(v4, 53, 4000, false, false), ask(v6, 53, 4000, true, false)];
        assert_eq!(both["dns"]["servers"], json!([short[0], short[1], long[0], long[1], last]));
        prepare_names(&mut config, &[(HIDDEN_ADDRESS, 999).into()]);
        assert_eq!(config["dns"]["servers"], json!([ask("127.86.0.1", 999, 8000, true, true), last]));
    }

    #[test]
    fn a_kernel_without_ipv6_gets_no_listener_for_it() {
        let mut config = config("a");
        prepare_ports(&mut config, 12345, false);
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn renamed_outbounds_still_find_each_other() {
        let mut config = config("a");
        rename(&mut config, "~2");
        assert_eq!(tags(&config), ["px-a~2", "hop-x~2"]);
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["dialerProxy"], "hop-x~2");
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["dialerProxy"], "hop-x~2");
        assert_eq!(config["outbounds"][2]["tag"], "direct");
    }

    #[test]
    fn our_core_gets_connections_instead_of_packets() {
        let sniffing = json!({ "enabled": true });
        let mut config = json!({ "inbounds": [
            { "tag": "tun", "protocol": "tun", "settings": { "name": "tun0" }, "sniffing": sniffing }, { "tag": "metrics" },
        ] });
        replace_device(&mut config);
        prepare_ports(&mut config, 12345, true);
        let login = Login::new().unwrap();
        assert_eq!(login.password.len(), 32);
        protect(&mut config, &login).unwrap();
        let account = json!({ "user": "xes2ray", "pass": login.password });
        let settings = json!({ "auth": "password", "accounts": [account], "udp": true });
        let socks = json!({
            "tag": "socks", "listen": "127.86.0.1", "port": 12345, "protocol": "socks", "settings": settings, "sniffing": sniffing,
        });
        assert_eq!(config["inbounds"], json!([socks, { "tag": "metrics" }]));
        assert_ne!(Login::new().unwrap().password, login.password);
    }

    #[test]
    fn only_the_server_may_differ_for_a_change_in_place() {
        let mut other = config("b");
        assert_eq!(without_server(&config("a")), without_server(&other));
        other["dns"] = json!({});
        assert_ne!(without_server(&config("a")), without_server(&other));
    }

    #[test]
    fn traffic_is_counted_once() {
        let numbers = |up, down| json!({ "uplink": up, "downlink": down });
        let outbounds = json!({ "px-a": numbers(1, 10), "px-b~1": numbers(2, 20), "hop-c": numbers(5, 50), "direct": numbers(3, 30) });
        assert_eq!(Traffic::of(&outbounds), Traffic { up: 3, down: 30, direct_up: 3, direct_down: 30 });
        assert_eq!(Traffic::of(&Value::Null), Traffic::default());
    }
}
