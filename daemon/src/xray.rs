//! The Xray process and its control sockets.

use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::AddAssign;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::bpf::{self, Question};
use crate::firewall::FROM_PROXY;
use crate::kernel::congestion_control;
use crate::process::{self, GROUP, Process, Program, Rights, free_port, listeners};
use crate::{diag, sys};

/// User of the Xray process. Android keeps no firewall rules for it because it is below 10000, and
/// does not count it as part of an app.
pub const USER: u32 = GROUP;

/// Binding to the original port, transparent sockets, socket marks.
const CAPABILITIES: [u32; 3] = [10, 12, 13];

/// Tags of the inbounds that take connections, by the way these get there.
const TPROXY4: &str = "tproxy4";
const TPROXY6: &str = "tproxy6";
const SOCKS: &str = "socks";

/// Xray sends all packets from one port of an app where the first of them went. Soon after a DNS query
/// that port may belong to another app, so DNS has inbounds of its own.
const DNS4: &str = "dns4";
const DNS6: &str = "dns6";

/// Where they are if the others are at `port`.
pub const fn dns_port(port: u16) -> u16 {
    port + 1
}

/// Where Xray talks SOCKS. An address of its own lets the firewall tell what goes there, also the
/// packets for ports that Xray opens later.
pub const SOCKS_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 86, 0, 1);

/// Outbounds that belong to a server have one of these at the start of their tag.
const SERVER_TAGS: [&str; 2] = ["px-", "hop-"];

/// Where XHTTP describes a second connection for downloads.
const DOWNLOAD: &str = "/streamSettings/xhttpSettings/downloadSettings";

/// Balancer that everything for the proxy goes to.
const BALANCER: &str = "proxy";

pub struct Xray {
    pub process: Process,
    user: u32,
    /// Working directory, the only place it can write to.
    directory: PathBuf,
    /// Where it takes connections, on loopback.
    pub port: u16,
    /// Without IPv6 support in the kernel it only listens on IPv4.
    pub ipv6: bool,
    config: Value,
    /// Tags of the outbounds of the current server.
    server: Vec<String>,
    changes: u32,
}

impl Xray {
    /// Starts Xray and waits until it takes connections. With `port` it listens next to another one,
    /// and gets all new connections from then on. `log` gets what it prints.
    pub fn start(
        program: &Program,
        config: &Value,
        directory: PathBuf,
        port: Option<u16>,
        log: &mut dyn FnMut(&[u8]),
    ) -> Result<Self> {
        let ipv6 = process::has_ipv6();
        let port = match port {
            Some(port) => port,
            None => free_port(ipv6)?,
        };
        let mut complete = config.clone();
        prepare(&mut complete, port, ipv6, congestion_control());

        // Without ambient capabilities only root can use transparent sockets.
        let user = if process::ambient_capabilities() { USER } else { 0 };
        make_private(&directory, user)?;

        let mut command = program.command();
        command.args(["run", "-c", "stdin:"]).current_dir(&directory);
        for variable in ["HOME", "TMPDIR", "XRAY_LOCATION_ASSET"] {
            command.env(variable, HERE);
        }
        // Those that come later join the group of the first one.
        if listeners("tcp", port) == 0 {
            lead_to_newest(&mut complete, &mut command);
        }
        let entrances: Vec<_> =
            entrances(&complete, port).into_iter().map(|(table, port)| (table, port, listeners(table, port))).collect();
        let rights = Rights { user, capabilities: &CAPABILITIES, last_signal: libc::SIGKILL };
        let mut process = Process::start(program, command, &serde_json::to_vec(&complete)?, rights)?;
        process.wait_until(|| entrances.iter().all(|&(table, port, before)| listeners(table, port) > before), log)?;

        let server = tags(&complete);
        Ok(Self { process, user, directory, port, ipv6, config: config.clone(), server, changes: 0 })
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
    pub fn change_server(&mut self, program: &Program, config: &Value) -> Result<Vec<String>> {
        self.changes += 1;
        let mut complete = config.clone();
        prepare(&mut complete, self.port, self.ipv6, congestion_control());
        // The same server can come back with other settings, so its tags have to be new ones.
        rename(&mut complete, &format!("~{}", self.changes));
        let new = tags(&complete);
        let first = new.iter().find(|tag| tag.starts_with(SERVER_TAGS[0])).context("the config has no server")?.clone();
        let outbounds: Vec<_> =
            outbounds(&complete).filter(|outbound| new.iter().any(|name| tag(outbound) == name)).collect();

        self.api(program, "ado", &[], &serde_json::to_vec(&json!({ "outbounds": outbounds }))?)?;
        self.api(program, "bo", &["-b", BALANCER, &first], &[])?;
        self.config = config.clone();
        Ok(std::mem::replace(&mut self.server, new))
    }

    /// Closes everything that still goes through an old server.
    pub fn forget(&self, program: &Program, old: &[String]) -> Result<()> {
        let tags: Vec<_> = old.iter().map(String::as_str).collect();
        self.api(program, "rmo", &tags, &[])
    }

    /// Closes connections that start from one of `addresses`.
    pub fn close_connections(&self, addresses: &[IpAddr]) -> io::Result<()> {
        if self.user == USER {
            diag::close(USER, addresses)
        } else {
            Err(io::Error::other("other programs have the same user"))
        }
    }

    fn api(&self, program: &Program, action: &str, arguments: &[&str], input: &[u8]) -> Result<()> {
        let socket = format!("unix:{}", self.directory.join("api.sock").display());
        let mut command = program.command();
        command.args(["api", action, "-s", &socket]).args(arguments);
        sys::run(&mut command, input, Duration::from_secs(10)).map(drop)
    }

    pub fn traffic(&self) -> Result<Traffic> {
        let mut socket = UnixStream::connect(self.directory.join("metrics.sock"))?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(b"GET /debug/vars HTTP/1.0\r\n\r\n")?;
        let mut answer = BufReader::new(socket);
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            if answer.read_line(&mut line)? == 0 {
                bail!("Xray gave no answer");
            }
        }
        // Xray keeps the connection open for a while, so the end of the answer is where the JSON ends.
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

/// The working directory, seen from inside. Its real path leads through directories of root.
const HERE: &str = "/proc/self/cwd";

/// Fills in what only this side knows: where to listen, the mark that keeps Xray's own packets out of
/// the proxy, and what the kernel has to offer for connections to the server.
fn prepare(config: &mut Value, port: u16, ipv6: bool, congestion: Option<&str>) {
    let choose = |stream: &mut Value, option: &str, value: Value| {
        let chosen = &mut stream["sockopt"][option];
        if chosen.is_null() {
            *chosen = value;
        }
    };
    let mark = |stream: &mut Value| choose(stream, "mark", FROM_PROXY.into());
    if let Some(inbounds) = config["inbounds"].as_array_mut() {
        inbounds.retain(|inbound| ipv6 || inbound["listen"] != "::1");
        for inbound in inbounds {
            match tag(inbound) {
                TPROXY4 | TPROXY6 => inbound["port"] = port.into(),
                DNS4 | DNS6 => inbound["port"] = dns_port(port).into(),
                SOCKS => {
                    inbound["listen"] = SOCKS_ADDRESS.to_string().into();
                    inbound["port"] = port.into();
                    continue;
                }
                _ => continue,
            }
            mark(&mut inbound["streamSettings"]);
        }
    }
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        let congestion = congestion.filter(|_| is_server(outbound));
        let complete = |stream: &mut Value| {
            mark(stream);
            if let Some(name) = congestion {
                choose(stream, "tcpCongestion", name.into());
            }
        };
        complete(&mut outbound["streamSettings"]);
        outbound.pointer_mut(DOWNLOAD).map(complete);
    }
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
    let option = |name: libc::c_int, value: libc::c_int| {
        let [level, name, value] = [libc::SOL_SOCKET, name, value].map(|number| number.to_string());
        json!({ "network": "tcp", "level": level, "opt": name, "value": value, "type": "int" })
    };
    socks["streamSettings"]["sockopt"]["customSockopt"] =
        json!([option(libc::SO_REUSEPORT, 1), option(SO_ATTACH_REUSEPORT_EBPF, second.as_raw_fd())]);
    // Xray gets the program under the same number.
    unsafe { command.pre_exec(move || sys::check(libc::fcntl(second.as_raw_fd(), libc::F_SETFD, 0)).map(drop)) };
}

/// The ports at which Xray takes connections, and the kernel's lists in which they show up.
fn entrances(config: &Value, port: u16) -> Vec<(&'static str, u16)> {
    let of = |inbound| match tag(inbound) {
        TPROXY4 => vec![("tcp", port), ("udp", port)],
        TPROXY6 => vec![("tcp6", port), ("udp6", port)],
        DNS4 => vec![("udp", dns_port(port))],
        DNS6 => vec![("udp6", dns_port(port))],
        SOCKS => vec![("tcp", port)],
        _ => vec![],
    };
    config["inbounds"].as_array().into_iter().flatten().flat_map(of).collect()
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
fn make_private(directory: &Path, user: u32) -> Result<()> {
    if directory.exists() {
        fs::remove_dir_all(directory)?;
    }
    fs::create_dir(directory)?;
    fs::set_permissions(directory, Permissions::from_mode(0o700))?;
    std::os::unix::fs::chown(directory, Some(user), Some(GROUP))?;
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
        prepare(&mut config, 12345, true, None);
        assert_eq!(config["inbounds"][0]["port"], 12345);
        assert_eq!(config["inbounds"][1]["port"], 12346);
        assert_eq!(config["inbounds"][2]["streamSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(config["inbounds"][3], json!({ "tag": "metrics" }));
        assert_eq!(
            entrances(&config, 12345),
            [("tcp", 12345), ("udp", 12345), ("udp", 12346), ("tcp6", 12345), ("udp6", 12345)]
        );
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(config["outbounds"][1]["streamSettings"], json!({ "sockopt": { "mark": 7 } }));
        assert_eq!(config["outbounds"][2]["streamSettings"], json!({ "sockopt": { "mark": FROM_PROXY } }));
    }

    #[test]
    fn connections_to_the_server_use_what_the_kernel_offers() {
        let mut config = config("a");
        config["outbounds"][1]["streamSettings"]["sockopt"]["tcpCongestion"] = "cubic".into();
        prepare(&mut config, 12345, true, Some("bbr"));
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["tcpCongestion"], "bbr");
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["tcpCongestion"], "bbr");
        assert_eq!(config["outbounds"][1]["streamSettings"]["sockopt"]["tcpCongestion"], "cubic");
        assert!(config["outbounds"][2]["streamSettings"]["sockopt"]["tcpCongestion"].is_null());
    }

    #[test]
    fn a_kernel_without_ipv6_gets_no_listener_for_it() {
        let mut config = config("a");
        prepare(&mut config, 12345, false, None);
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
