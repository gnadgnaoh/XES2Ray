//! The process that carries the connections, and its control sockets.

use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::AddAssign;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use log::{debug, info};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

use crate::bpf::{self, Question};
use crate::diag::{self, Connection};
use crate::firewall::CORE;
use crate::journal;
use crate::plan::Plan;
use crate::process::{self, GROUP, Process, Program, Rights, free_port, listeners};
use crate::route::Family;
use crate::tun::Packets;
use crate::{probe, sys};

/// User of the process. Android keeps no firewall rules for it because it is below 10000, and
/// does not count it as part of an app. It gives this number to nobody. `permission` needs one near that of the shell.
pub const USER: u32 = 1842;

/// Binding to the original port, transparent sockets, socket marks.
const CAPABILITIES: [u32; 3] = [10, 12, 13];

/// Tags of the inbounds that take connections, by the way these get there.
const TPROXY4: &str = "tproxy4";
const TPROXY6: &str = "tproxy6";
const REDIRECT4: &str = "redirect4";
const SOCKS: &str = "socks";
const TUN: &str = "tun";

/// All packets from one port of an app go where the first of them went. Soon after a DNS query that port may
/// belong to another app, so DNS has inbounds of its own.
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

/// What the app calls the program.
const NAME: &str = "XES2Ray Core";

/// `programs` is the directory with the program.
pub fn open(programs: &Path) -> Result<Rc<Program>> {
    Program::open(programs, "xes2ray-core", &journal::CORE).map(Rc::new)
}

/// Whether `program` can work with `plan`, before anything changes.
pub fn check(program: &Program, plan: &Plan) -> Result<()> {
    let mut command = program.command();
    command.args(["run", "-test", "-c", "stdin:"]);
    if let Err(e) = sys::run(&mut command, &serde_json::to_vec(&plan.config)?, Duration::from_secs(10)) {
        let text = format!("{e:#}");
        let reason = text.rsplit_once("Failed to start: ").map_or(text.as_str(), |(_, reason)| reason);
        bail!("{NAME}: {reason}");
    }
    Ok(())
}

/// In plans of older versions another program reads the packets of a device, and passes them on as SOCKS. Long before
/// that the core did, but that was another one.
pub fn renew(plan: &mut Plan) {
    let mut inbounds = plan.config["inbounds"].as_array_mut().into_iter().flatten();
    if let Some(inbound) = inbounds.find(|inbound| plan.mode.has_device() && [SOCKS, TUN].contains(&tag(inbound))) {
        *inbound = json!({ "tag": TUN, "protocol": "tun", "settings": {}, "sniffing": inbound["sniffing"] });
    }
}

/// Rewrites `plan` inbounds to match a simpler root `mode` while preserving `metrics` and `sniffing`.
pub fn adapt_mode(plan: &mut Plan, mode: crate::plan::Mode) {
    use crate::plan::Mode;
    let Some(inbounds) = plan.config["inbounds"].as_array_mut() else { return };
    let sniffing = inbounds
        .iter()
        .find_map(|inbound| inbound.get("sniffing").filter(|v| !v.is_null()).cloned())
        .unwrap_or_else(|| json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] }));
    let metrics: Vec<Value> = inbounds.iter().filter(|inbound| tag(inbound) == "metrics").cloned().collect();
    let handed = |name: &str, address: &str, networks: &str, way: &str| {
        let mut obj = json!({
            "tag": name, "listen": address, "port": 1, "protocol": "tunnel",
            "settings": { "allowedNetwork": networks, "followRedirect": true },
            "streamSettings": { "sockopt": { "tproxy": way } },
        });
        if !name.starts_with("dns") {
            obj["sniffing"] = sniffing.clone();
        }
        obj
    };
    let mut next = match mode {
        Mode::Tproxy => vec![
            handed(TPROXY4, "127.0.0.1", "tcp,udp", "tproxy"),
            handed(DNS4, "127.0.0.1", "udp", "tproxy"),
            handed(TPROXY6, "::1", "tcp,udp", "tproxy"),
            handed(DNS6, "::1", "udp", "tproxy"),
        ],
        Mode::Redirect => vec![
            handed(REDIRECT4, if plan.hotspot { "0.0.0.0" } else { "127.0.0.1" }, "tcp", "redirect"),
            handed(TPROXY4, "127.0.0.1", "udp", "tproxy"),
            handed(DNS4, "127.0.0.1", "udp", "tproxy"),
            handed(TPROXY6, "::1", "tcp,udp", "tproxy"),
            handed(DNS6, "::1", "udp", "tproxy"),
        ],
        Mode::Tun | Mode::Vpn => vec![json!({ "tag": TUN, "protocol": "tun", "settings": {}, "sniffing": sniffing })],
        Mode::Bpf2socks => vec![json!({
            "tag": SOCKS, "listen": "127.0.0.1", "port": 1, "protocol": "socks",
            "settings": { "auth": "noauth", "udp": true }, "sniffing": sniffing,
        })],
    };
    next.extend(metrics);
    *inbounds = next;
    plan.mode = mode;
}

/// How connections get into the core.
pub enum Inlet {
    /// It takes them at loopback: at this port next to a process that is there already, or at any that is free.
    Ports(Option<u16>),
    /// It reads their packets. Two of them cannot do that for the same device.
    Device(Packets),
}

pub struct Core {
    program: Rc<Program>,
    pub process: Process,
    /// None if it has no rights at all.
    pub user: Option<u32>,
    /// Working directory, the only place it can write to.
    directory: PathBuf,
    /// Where it takes connections. None if it reads packets.
    pub port: Option<u16>,
    /// Without IPv6 support in the kernel it only listens on IPv4.
    pub ipv6: bool,
    config: Value,
    /// The DNS servers that it asks in place of Android.
    resolvers: Vec<SocketAddr>,
    /// What it has of servers: the one in use, or several that stand in for each other.
    servers: Vec<Outbound>,
    changes: u32,
}

/// Something that leads to a server.
#[derive(Clone, Debug, PartialEq)]
struct Outbound {
    /// Its name in the plan.
    name: String,
    /// What the core calls it.
    tag: String,
    /// All of it, with the names of the plan.
    content: Value,
}

impl Core {
    /// Starts a core and waits until it takes connections. If there is another one at the same port, all
    /// new ones go to this one from then on. It asks `resolvers` where the config wants it to ask
    /// Android, unless there are none. If there are several servers it begins with the one called `used`.
    pub fn start(
        program: Rc<Program>,
        config: &Value,
        directory: PathBuf,
        inlet: Inlet,
        resolvers: Vec<SocketAddr>,
        used: Option<&str>,
        push: Option<(OwnedFd, u64)>,
    ) -> Result<Self> {
        // Without root there is nobody else, and without ambient capabilities only root can use transparent sockets.
        let user = sys::is_root().then(|| if process::ambient_capabilities() { USER } else { 0 });
        make_private(&directory, user)?;

        let mut command = program.command();
        command.args(["run", "-c", "stdin:"]).current_dir(&directory);
        if let Some((fd, generation)) = push {
            command.env("XES_PUSH_FD", fd.as_raw_fd().to_string()).env("XES_PUSH_GEN", generation.to_string());
            sys::pass_on(&mut command, fd);
        }
        if let Ok(cache_fd) = open_cache_dir(user) {
            command.env("XES_CACHE_FD", cache_fd.as_raw_fd().to_string());
            sys::pass_on(&mut command, cache_fd);
        }
        let mut complete = config.clone();
        prepare_outbounds(&mut complete, user.is_some(), congestion_control());
        let servers = servers(&complete);
        begin_with(&mut complete, used);
        prepare_names(&mut complete, &resolvers);
        let ipv6 = process::has_ipv6();
        let port = match inlet {
            Inlet::Ports(taken) => {
                let port = taken.map_or_else(|| free_port(ipv6), Ok)?;
                prepare_ports(&mut complete, port, ipv6);
                prepare_test(&mut complete);
                share_ports(&mut complete);
                // Those that come later join the group of the first one.
                if listeners("tcp", port) == 0 {
                    lead_to_newest(&mut complete, &mut command);
                }
                Some(port)
            }
            Inlet::Device(packets) => {
                prepare_device(&mut complete, &packets)?;
                sys::pass_on(&mut command, packets.file);
                None
            }
        };

        let rights = Rights { user, capabilities: &CAPABILITIES, last_signal: libc::SIGKILL };
        let mut process = Process::start(&program, command, &serde_json::to_vec(&complete)?, rights)?;
        // It opens this one when all others are there.
        process.wait_until(|| UnixStream::connect(directory.join(METRICS)).is_ok())?;

        let tags = tags(&servers);
        info!(
            "{NAME} takes connections at {port:?}, with IPv6: {ipv6}. It asks {resolvers:?} for names, and uses {tags:?}, \
             first of all {used:?}"
        );
        Ok(Self {
            program,
            process,
            user,
            directory,
            port,
            ipv6,
            config: config.clone(),
            resolvers,
            servers,
            changes: 0,
        })
    }

    /// Whether it reads the packets of a device.
    pub fn has_device(&self) -> bool {
        self.port.is_none()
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

    /// Moves new connections to the server in `config`, or to those that stand in for each other. Open ones
    /// stay with the old ones until [`Self::forget`] gets what this returns.
    pub fn change_server(&mut self, config: &Value) -> Result<Vec<String>> {
        self.changes += 1;
        let mut complete = config.clone();
        prepare_outbounds(&mut complete, self.user.is_some(), congestion_control());
        // The same server can come back with other settings, so its tags have to be new ones.
        let mut servers = servers(&complete);
        let new = take_over(&self.servers, &mut servers, &format!("~{}", self.changes));
        let choice = choice(&servers);
        ensure!(!choice.is_empty(), "the config has no server");
        // The user has picked another one, or the one in use may go on.
        let used = if best(&self.config) == best(config) { self.used() } else { None };

        info!("{NAME} gets other servers: {:?} instead of {:?}", tags(&servers), tags(&self.servers));
        if !new.is_empty() {
            self.api("ado", &[], &serde_json::to_vec(&json!({ "outbounds": new }))?)?;
        }
        self.choose(&choice, used.as_deref())?;
        self.config = config.clone();
        let old = std::mem::replace(&mut self.servers, servers);
        Ok(tags(&old).into_iter().filter(|tag| self.servers.iter().all(|server| server.tag != *tag)).collect())
    }

    /// Has new connections go to the first one in `choice` or to the one called `used`, for which the
    /// others may stand in.
    fn choose(&self, choice: &[&Outbound], used: Option<&str>) -> Result<()> {
        let mut arguments = vec!["-b", BALANCER];
        if let Some(server) = choice.iter().find(|server| Some(&*server.name) == used) {
            arguments.extend(["-u", &server.tag]);
        }
        arguments.extend(choice.iter().map(|server| &*server.tag));
        self.api("bo", &arguments, &[])
    }

    /// Goes on with the server called `name`, which has worked best where the phone is now.
    pub fn go_on_with(&self, name: &str) -> Result<()> {
        let choice = choice(&self.servers);
        if choice.iter().all(|server| server.name != name) || self.used().as_deref() == Some(name) {
            return Ok(());
        }
        info!("{NAME} goes on with {name}, which was in use here before");
        self.choose(&choice, Some(name))
    }

    /// The name of the server in use, if there are several.
    pub fn used(&self) -> Option<String> {
        if choice(&self.servers).len() < 2 {
            return None;
        }
        self.numbers().inspect_err(|e| debug!("nobody knows which server is in use: {e:#}")).ok()?.1
    }

    /// Closes everything that still goes through an old server.
    pub fn forget(&self, old: &[String]) -> Result<()> {
        debug!("connections through {old:?} end");
        let tags: Vec<_> = old.iter().map(String::as_str).collect();
        self.api("rmo", &tags, &[])
    }

    /// Tells the core that the phone moved to a different network.
    pub fn on_network_change(&self) -> Result<()> {
        self.api("net", &[], &[])
    }

    /// Closes its connections that are `lost`.
    pub fn close_connections(&self, lost: impl Fn(&Connection) -> bool) -> io::Result<()> {
        if self.user != Some(USER) {
            return Err(io::Error::other("other programs have the same user"));
        }
        let is_lost = |connection: &Connection| connection.uid == USER && lost(connection);
        diag::close(is_lost)?;
        // Without this, QUIC finds out by itself, only later.
        if let Err(e) = diag::close_udp(is_lost) {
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

    /// What went through it, and the name of the server in use if it tells that.
    pub fn numbers(&self) -> Result<(Traffic, Option<String>)> {
        let mut socket = UnixStream::connect(self.directory.join(METRICS))?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(b"GET /debug/vars HTTP/1.0\r\n\r\n")?;
        let mut answer = BufReader::new(socket);
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            if answer.read_line(&mut line)? == 0 {
                bail!("{NAME} gave no answer");
            }
        }
        // The connection may stay open for a while, so the end of the answer is where the JSON ends.
        let numbers = Value::deserialize(&mut serde_json::Deserializer::from_reader(answer))?;
        let used = self.servers.iter().find(|server| numbers["used"] == *server.tag);
        Ok((Traffic::of(&numbers["stats"]["outbound"]), used.map(|server| server.name.clone())))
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

/// Names that the config gives to sockets in the working directory.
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
        choose(&mut inbound["streamSettings"], "mark", CORE);
    }
}

/// Has the core read `packets`.
fn prepare_device(config: &mut Value, packets: &Packets) -> Result<()> {
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    let device = inbounds.find(|inbound| tag(inbound) == TUN).context("the config has no way in")?;
    device["settings"] = json!({ "file": packets.file.as_raw_fd(), "mtu": packets.mtu, "offload": packets.offload });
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

/// Gives the core's own connections the mark that keeps them out of the proxy, which takes root, and those
/// to the server what the kernel has to offer.
fn prepare_outbounds(config: &mut Value, marked: bool, congestion: Option<&str>) {
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        let congestion = congestion.filter(|_| is_server(outbound));
        let complete = |stream: &mut Value| {
            if marked {
                choose(stream, "mark", CORE);
                // Whoever finds out how to hide the name of the server can have options of its own.
                if let Some(own) = stream.pointer_mut("/tlsSettings/echSockopt").and_then(Value::as_object_mut) {
                    own.entry("mark").or_insert(CORE.into());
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

/// Lets a new process listen where an old one still does, if someone only knows that port.
fn share_ports(config: &mut Value) {
    let Some(inbounds) = config["inbounds"].as_array_mut() else { return };
    let has_socks = inbounds.iter().any(|inbound| tag(inbound) == SOCKS);
    for inbound in inbounds.iter_mut().filter(|inbound| has_socks && inbound["port"].is_number()) {
        let shared = socket_option(libc::SO_REUSEPORT, "1");
        inbound["streamSettings"]["sockopt"]["customSockopt"] = json!([shared]);
    }
}

const SO_ATTACH_REUSEPORT_EBPF: libc::c_int = 52;

/// Lets a new process take over from an old one at the port for SOCKS. As long as both listen there,
/// the kernel leads new connections to the one that came last.
fn lead_to_newest(config: &mut Value, command: &mut Command) {
    let mut inbounds = config["inbounds"].as_array_mut().into_iter().flatten();
    let Some(socks) = inbounds.find(|inbound| tag(inbound) == SOCKS) else { return };
    // The kernel counts them from 0, and makes its own choice if there is no second one. Without
    // programs bpf2socks does not work either, and can say what is missing.
    let Some(second) = bpf::always(Question::Socket, 1).ok().filter(may_choose) else { return };
    if let Some(options) = socks["streamSettings"]["sockopt"]["customSockopt"].as_array_mut() {
        options.push(socket_option(SO_ATTACH_REUSEPORT_EBPF, &second.as_raw_fd().to_string()));
        sys::pass_on(command, second);
    }
}

/// Whether a program may choose one of the sockets at a port. Linux 4.4 has programs, but not for that.
fn may_choose(program: &OwnedFd) -> bool {
    let Ok(socket) = Socket::new(Domain::IPV4, Type::STREAM, None) else { return false };
    let (number, level) = (program.as_raw_fd(), libc::SOL_SOCKET);
    let (value, size) = ((&raw const number).cast(), size_of_val(&number) as libc::socklen_t);
    socket.set_reuse_port(true).is_ok()
        && unsafe { libc::setsockopt(socket.as_raw_fd(), level, SO_ATTACH_REUSEPORT_EBPF, value, size) } == 0
}

fn socket_option(name: libc::c_int, value: &str) -> Value {
    json!({ "level": libc::SOL_SOCKET.to_string(), "opt": name.to_string(), "type": "int", "value": value })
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

/// The outbounds that belong to servers.
fn servers(config: &Value) -> Vec<Outbound> {
    let known = |outbound: &Value| {
        let name = tag(outbound).to_owned();
        Outbound { tag: name.clone(), name, content: outbound.clone() }
    };
    outbounds(config).filter(|outbound| is_server(outbound)).map(known).collect()
}

fn tags(servers: &[Outbound]) -> Vec<String> {
    servers.iter().map(|server| server.tag.clone()).collect()
}

/// What the app calls a server that has this `name` in the config.
pub fn id(name: &str) -> &str {
    name.strip_prefix(SERVER_TAGS[0]).unwrap_or(name)
}

/// The name of the server that the user wants. Others only stand in for it.
pub fn best(config: &Value) -> Option<&str> {
    outbounds(config).map(tag).find(|tag| tag.starts_with(SERVER_TAGS[0]))
}

/// Those that connections can go to, the best one first. The others are only on the way to them.
fn choice(servers: &[Outbound]) -> Vec<&Outbound> {
    servers.iter().filter(|server| server.name.starts_with(SERVER_TAGS[0])).collect()
}

fn without_server(config: &Value) -> Value {
    let mut rest = config.clone();
    if let Some(outbounds) = rest["outbounds"].as_array_mut() {
        outbounds.retain(|outbound| !is_server(outbound));
    }
    rest
}

/// Where an outbound says through which other one it goes.
fn links() -> [String; 2] {
    ["/streamSettings", DOWNLOAD].map(|stream| format!("{stream}/sockopt/dialerProxy"))
}

/// Lets `servers` keep the tags of those among `old` that are just the same, and gives the others new ones
/// with this `end`. Returns those as the core has to know them.
fn take_over(old: &[Outbound], servers: &mut [Outbound], end: &str) -> Vec<Value> {
    let links = links();
    for server in servers.iter_mut() {
        let same = old.iter().find(|one| (&one.name, &one.content) == (&server.name, &server.content));
        server.tag = same.map_or_else(|| format!("{}{end}", server.name), |one| one.tag.clone());
    }
    // Who goes through a new one has to be new as well.
    let is_behind = |server: &Outbound, all: &[Outbound]| {
        let is_new = |name: &Value| all.iter().any(|other| *name == *other.name && other.tag.ends_with(end));
        links.iter().filter_map(|link| server.content.pointer(link)).any(is_new)
    };
    while let Some(at) = servers.iter().position(|server| !server.tag.ends_with(end) && is_behind(server, servers)) {
        servers[at].tag = format!("{}{end}", servers[at].name);
    }
    let complete = |server: &Outbound| {
        let mut outbound = server.content.clone();
        outbound["tag"] = server.tag.clone().into();
        for link in &links {
            if let Some(name) = outbound.pointer_mut(link)
                && let Some(other) = servers.iter().find(|other| *name == *other.name)
            {
                *name = other.tag.clone().into();
            }
        }
        outbound
    };
    servers.iter().filter(|server| server.tag.ends_with(end)).map(complete).collect()
}

/// Has a core that chooses among several servers begin with the one called `used`.
fn begin_with(config: &mut Value, used: Option<&str>) {
    let used = used.filter(|used| outbounds(config).any(|outbound| tag(outbound) == *used));
    if let Some(used) = used
        && let Some(strategy) = config.pointer_mut("/routing/balancers/0/strategy")
    {
        strategy["settings"]["used"] = used.into();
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

/// Opens the persistent cache directory shared across core restarts as an `O_DIRECTORY` fd.
fn open_cache_dir(user: Option<u32>) -> Result<OwnedFd> {
    let cache = Path::new("cache");
    if !cache.exists() {
        fs::create_dir(cache)?;
    }
    fs::set_permissions(cache, Permissions::from_mode(0o700))?;
    if user.is_some() {
        std::os::unix::fs::chown(cache, user, Some(GROUP))?;
        let _ = std::os::unix::fs::chown(cache.join("learned.json"), user, Some(GROUP));
    }
    sys::owned(unsafe { libc::open(c"cache".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })
        .context("cannot open core cache directory")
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
        assert_eq!(config["inbounds"][2]["streamSettings"]["sockopt"]["mark"], CORE);
        assert_eq!(config["inbounds"][3], json!({ "tag": "metrics" }));
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["mark"], CORE);
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["mark"], CORE);
        assert_eq!(stream["tlsSettings"]["echSockopt"], json!({ "tcpFastOpen": true, "mark": CORE }));
        assert_eq!(config["outbounds"][1]["streamSettings"], json!({ "sockopt": { "mark": 7 } }));
        assert_eq!(config["outbounds"][2]["streamSettings"], json!({ "sockopt": { "mark": CORE } }));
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
        let (old, mut new) = (servers(&config("a")), servers(&config("b")));
        // The one on the way is the same.
        let added = take_over(&old, &mut new, "~2");
        assert_eq!((tags(&new), added.len()), (vec!["px-b~2".to_owned(), "hop-x".to_owned()], 1));
        let stream = &added[0]["streamSettings"];
        assert_eq!((&added[0]["tag"], &stream["sockopt"]["dialerProxy"]), (&json!("px-b~2"), &json!("hop-x")));

        // Now it is another one, so what goes through it is no longer the same either.
        let mut last = new.clone();
        last[1].content["settings"] = json!({ "port": 5 });
        let added = take_over(&new, &mut last, "~3");
        assert_eq!((tags(&last), added.len()), (vec!["px-b~3".to_owned(), "hop-x~3".to_owned()], 2));
        let stream = &added[0]["streamSettings"];
        assert_eq!(stream["sockopt"]["dialerProxy"], "hop-x~3");
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["dialerProxy"], "hop-x~3");
        assert_eq!(last[0].content["tag"], "px-b");
    }

    #[test]
    fn only_other_servers_are_replaced() {
        let server = |id: &str, port: u16| {
            let content = json!({ "tag": id, "settings": { "port": port } });
            Outbound { name: id.into(), tag: id.into(), content }
        };
        let mut old = vec![server("px-a", 1), server("px-b", 2)];
        // Another order, a change, and a new one.
        let mut new = vec![server("px-b", 2), server("px-a", 3), server("px-c", 4)];
        let added = take_over(&old, &mut new, "~1");
        assert_eq!(tags(&new), ["px-b", "px-a~1", "px-c~1"]);
        assert_eq!(added.iter().map(tag).collect::<Vec<_>>(), ["px-a~1", "px-c~1"]);
        old = new.clone();
        assert!(take_over(&old, &mut new, "~2").is_empty() && new == old);
        assert_eq!(choice(&new)[0].name, "px-b");
    }

    #[test]
    fn it_begins_with_the_server_that_has_worked_here() {
        let mut config = json!({
            "outbounds": [{ "tag": "px-a" }, { "tag": "px-b" }],
            "routing": { "balancers": [{ "strategy": { "type": "failover" } }] },
        });
        begin_with(&mut config, Some("px-c"));
        begin_with(&mut config, None);
        assert_eq!(config["routing"]["balancers"][0]["strategy"], json!({ "type": "failover" }));
        begin_with(&mut config, Some("px-b"));
        assert_eq!(config["routing"]["balancers"][0]["strategy"]["settings"]["used"], "px-b");
        // Where there is only one, nobody has to choose.
        let mut config = json!({ "outbounds": [{ "tag": "px-a" }], "routing": { "balancers": [{ "tag": "proxy" }] } });
        begin_with(&mut config, Some("px-a"));
        assert_eq!(config["routing"]["balancers"], json!([{ "tag": "proxy" }]));
    }

    #[test]
    fn plans_of_older_versions_still_work() {
        let sniffing = json!({ "enabled": true });
        let socks = json!({ "tag": "socks", "protocol": "socks", "settings": { "udp": true }, "sniffing": sniffing });
        let first = json!({ "tag": "tun", "protocol": "tun", "settings": { "name": "tun0" }, "sniffing": sniffing });
        let plan = |mode: &str, inbound: &Value| {
            let config = json!({ "inbounds": [inbound, { "tag": "metrics" }] });
            let mut plan: Plan = serde_json::from_value(
                json!({ "name": "a", "config": config, "mode": mode, "ipv6": true, "quic": true }),
            )
            .unwrap();
            renew(&mut plan);
            plan.config
        };
        let now = json!({ "tag": "tun", "protocol": "tun", "settings": {}, "sniffing": sniffing });
        let good = json!({ "inbounds": [now, { "tag": "metrics" }] });
        for (mode, inbound) in [("tun2socks", &socks), ("vpn", &socks), ("vpn", &first), ("tun", &first), ("tun", &now)]
        {
            assert_eq!(plan(mode, inbound), good, "{mode}");
        }
        assert_eq!(plan("bpf2socks", &socks)["inbounds"][0], socks);

        let packets = Packets { file: std::fs::File::open("/dev/null").unwrap().into(), mtu: 9000, offload: false };
        let mut config = good;
        prepare_device(&mut config, &packets).unwrap();
        let settings = json!({ "file": packets.file.as_raw_fd(), "mtu": 9000, "offload": false });
        assert_eq!(config["inbounds"][0]["settings"], settings);
        assert!(prepare_device(&mut json!({ "inbounds": [socks] }), &packets).is_err());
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

    #[test]
    fn adapt_mode_rewrites_inbounds_through_fallback_chain() {
        use crate::plan::Mode;
        let sniffing = json!({ "enabled": true, "destOverride": ["tls"] });
        let config = json!({
            "inbounds": [
                { "tag": "socks", "protocol": "socks", "sniffing": sniffing },
                { "tag": "metrics", "protocol": "tunnel" },
            ]
        });
        let mut plan: Plan = serde_json::from_value(
            json!({ "name": "a", "config": config, "mode": "bpf2socks", "ipv6": true, "quic": true, "hotspot": true }),
        )
        .unwrap();
        adapt_mode(&mut plan, Mode::Tproxy);
        assert_eq!(plan.mode, Mode::Tproxy);
        let tags: Vec<_> = plan.config["inbounds"].as_array().unwrap().iter().map(tag).collect();
        assert_eq!(tags, ["tproxy4", "dns4", "tproxy6", "dns6", "metrics"]);
        assert_eq!(plan.config["inbounds"][0]["sniffing"], sniffing);

        adapt_mode(&mut plan, Mode::Redirect);
        assert_eq!(plan.mode, Mode::Redirect);
        assert_eq!(plan.config["inbounds"][0]["listen"], "0.0.0.0");

        adapt_mode(&mut plan, Mode::Tun);
        assert_eq!(plan.mode, Mode::Tun);
        let tags: Vec<_> = plan.config["inbounds"].as_array().unwrap().iter().map(tag).collect();
        assert_eq!(tags, ["tun", "metrics"]);
        assert_eq!(plan.config["inbounds"][0]["sniffing"], sniffing);
    }
}
