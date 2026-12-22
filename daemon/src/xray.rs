//! The Xray process and its control sockets.

use std::fs::{self, File, Permissions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::ops::AddAssign;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, io};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::firewall::FROM_PROXY;
use crate::sys::{self, check};

/// User and group of the Xray process. Android gives this number to nobody, keeps no firewall rules
/// for it because it is below 10000, and does not count it as part of an app.
pub const USER: u32 = 8642;
pub const GROUP: u32 = USER;

/// Old Android kernels only let this group use the network.
const INTERNET_GROUP: u32 = 3003;

/// Binding to the original port, transparent sockets, socket marks.
const CAPABILITIES: [u32; 3] = [10, 12, 13];

const OPEN_FILES: u64 = 65536;

/// Outbounds that belong to a server have one of these at the start of their tag.
const SERVER_TAGS: [&str; 2] = ["px-", "hop-"];

/// Where XHTTP describes a second connection for downloads.
const DOWNLOAD: &str = "/streamSettings/xhttpSettings/downloadSettings";

/// Balancer that everything for the proxy goes to.
const BALANCER: &str = "proxy";

/// The Xray program. It stays open, so it can be started again after an update has replaced the file.
pub struct Program(File);

impl Program {
    pub fn open(path: &Path) -> Result<Self> {
        File::open(path).map(Self).with_context(|| format!("cannot open {}", path.display()))
    }

    fn command(&self) -> Command {
        let mut command = Command::new(format!("/proc/self/fd/{}", self.0.as_raw_fd()));
        command.arg0("xray");
        command
    }
}

pub struct Xray {
    child: Child,
    output: OwnedFd,
    /// Working directory, the only place it can write to.
    directory: PathBuf,
    pub port: u16,
    /// Without IPv6 support in the kernel it only listens on IPv4.
    pub ipv6: bool,
    pub started: Instant,
    config: Value,
    /// Tags of the outbounds of the current server.
    server: Vec<String>,
    changes: u32,
}

impl AsRawFd for Xray {
    /// Becomes readable when there is something for the log.
    fn as_raw_fd(&self) -> RawFd {
        self.output.as_raw_fd()
    }
}

impl Xray {
    /// Starts Xray and waits until it takes connections. `log` gets what it prints.
    pub fn start(program: &Program, config: &Value, directory: PathBuf, log: &mut dyn FnMut(&[u8])) -> Result<Self> {
        let ipv6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
        let port = free_port(ipv6)?;
        let mut complete = config.clone();
        prepare(&mut complete, port, ipv6);

        // Without ambient capabilities only root can use transparent sockets.
        let user = if ambient_capabilities() { USER } else { 0 };
        make_private(&directory, user)?;

        let (output, input) = pipe()?;
        let parent = std::process::id();
        let memory = memory_limit();
        let mut command = program.command();
        command
            .args(["run", "-c", "stdin:"])
            .current_dir(&directory)
            .env_clear()
            .envs(env::vars_os().filter(|(name, _)| name.to_string_lossy().starts_with("ANDROID_")))
            .env("PATH", env::var_os("PATH").unwrap_or_default())
            .env("HOME", HERE)
            .env("TMPDIR", HERE)
            .env("XRAY_LOCATION_ASSET", HERE)
            .stdin(in_memory(&serde_json::to_vec(&complete)?)?)
            .stdout(input.try_clone()?)
            .stderr(input);
        unsafe { command.pre_exec(move || confine(user, memory, parent)) };
        let child = command.spawn().context("cannot run Xray")?;
        // It holds the other end of the pipe, and would keep us from noticing that Xray is gone.
        drop(command);

        let server = tags(&complete);
        let mut xray = Self {
            child,
            output,
            directory,
            port,
            ipv6,
            started: Instant::now(),
            config: config.clone(),
            server,
            changes: 0,
        };
        xray.wait_until_ready(log)?;
        Ok(xray)
    }

    fn wait_until_ready(&mut self, log: &mut dyn FnMut(&[u8])) -> Result<()> {
        const LIMIT: Duration = Duration::from_secs(20);
        let mut printed = Vec::new();
        loop {
            let ready = is_listening(self.port, self.ipv6);
            let before = printed.len();
            let alive = self.read_output(&mut printed);
            log(&printed[before..]);
            if ready && alive {
                return Ok(());
            }
            if !alive || self.started.elapsed() > LIMIT {
                let end = self.stop();
                bail!("{}", reason(&printed).unwrap_or(end));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Returns whether there can be more. The output ends together with the process.
    pub fn read_output(&self, into: &mut Vec<u8>) -> bool {
        match sys::read_available(&self.output, into) {
            Ok(count) => count > 0,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        }
    }

    /// Makes sure that the process ends, and tells how it did.
    pub fn stop(&mut self) -> String {
        const LIMIT: Duration = Duration::from_secs(2);
        let asked = Instant::now();
        // The number of a process that has ended may belong to another one by now.
        if matches!(self.child.try_wait(), Ok(None)) {
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        }
        loop {
            match self.child.try_wait() {
                Ok(None) if asked.elapsed() > LIMIT => {
                    let _ = self.child.kill();
                }
                Ok(None) => {}
                Ok(Some(status)) => return format!("Xray ended with {status}"),
                Err(e) => return format!("Xray is lost: {e}"),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Whether `config` only differs in the server, so that it can be swapped in place.
    pub fn can_become(&self, config: &Value) -> bool {
        without_server(&self.config) == without_server(config)
    }

    pub fn is(&self, config: &Value) -> bool {
        self.config == *config
    }

    /// Moves new connections to the server in `config`. Open ones stay with the old one.
    pub fn change_server(&mut self, program: &Program, config: &Value) -> Result<()> {
        self.changes += 1;
        let mut complete = config.clone();
        prepare(&mut complete, self.port, self.ipv6);
        // The same server can come back with other settings, so its tags have to be new ones.
        rename(&mut complete, &format!("~{}", self.changes));
        let new = tags(&complete);
        let first = new.iter().find(|tag| tag.starts_with(SERVER_TAGS[0])).context("the config has no server")?.clone();
        let outbounds: Vec<_> =
            outbounds(&complete).filter(|outbound| new.iter().any(|name| tag(outbound) == name)).collect();

        self.api(program, "ado", &[], &serde_json::to_vec(&json!({ "outbounds": outbounds }))?)?;
        self.api(program, "bo", &["-b", BALANCER, &first], &[])?;
        let old = std::mem::replace(&mut self.server, new);
        self.config = config.clone();
        let old: Vec<_> = old.iter().map(String::as_str).collect();
        self.api(program, "rmo", &old, &[])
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

impl Drop for Xray {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The working directory, seen from inside. Its real path leads through directories of root.
const HERE: &str = "/proc/self/cwd";

/// Fills in what only this side knows: where to listen, and the mark that keeps Xray's own packets
/// out of the proxy.
fn prepare(config: &mut Value, port: u16, ipv6: bool) {
    fn mark(stream: &mut Value) {
        let mark = &mut stream["sockopt"]["mark"];
        if mark.is_null() {
            *mark = FROM_PROXY.into();
        }
    }
    if let Some(inbounds) = config["inbounds"].as_array_mut() {
        inbounds.retain(|inbound| ipv6 || inbound["listen"] != "::1");
        for inbound in inbounds {
            if tag(inbound).starts_with("tproxy") {
                inbound["port"] = port.into();
                mark(&mut inbound["streamSettings"]);
            }
        }
    }
    for outbound in config["outbounds"].as_array_mut().into_iter().flatten() {
        mark(&mut outbound["streamSettings"]);
        outbound.pointer_mut(DOWNLOAD).map(mark);
    }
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

/// The last thing Xray said, without the time in front.
fn reason(printed: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(printed);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    Some(line.trim().trim_start_matches("Failed to start: ").to_owned())
}

/// A port on loopback that nothing uses. Below the range from which connections get theirs.
fn free_port(ipv6: bool) -> Result<u16> {
    use std::hash::{BuildHasher, Hasher, RandomState};
    use std::net::{TcpListener, UdpSocket};
    for _ in 0..100 {
        let port = 10_000 + (RandomState::new().build_hasher().finish() % 20_000) as u16;
        let free =
            |address: &str| TcpListener::bind((address, port)).is_ok() && UdpSocket::bind((address, port)).is_ok();
        if free("127.0.0.1") && (!ipv6 || free("::1")) {
            return Ok(port);
        }
    }
    bail!("no free port")
}

/// Whether something takes TCP connections and UDP packets at `port`.
fn is_listening(port: u16, ipv6: bool) -> bool {
    /// States of listening TCP sockets and of UDP sockets without a peer.
    const TCP: (&str, &str) = ("tcp", "0A");
    const UDP: (&str, &str) = ("udp", "07");
    let end = format!(":{port:04X}");
    let open = |(protocol, state): (&str, &str), version: &str| {
        fs::read_to_string(format!("/proc/net/{protocol}{version}")).is_ok_and(|table| {
            table.lines().any(|line| {
                let mut fields = line.split_ascii_whitespace().skip(1);
                fields.next().is_some_and(|local| local.ends_with(&end)) && fields.nth(1) == Some(state)
            })
        })
    };
    [TCP, UDP].iter().all(|&protocol| open(protocol, "") && (!ipv6 || open(protocol, "6")))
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

/// A file that only exists in memory, so secrets of the config are not written anywhere.
fn in_memory(content: &[u8]) -> io::Result<Stdio> {
    // Called by number because the C library of old Android versions does not have it.
    let fd =
        sys::owned(unsafe { libc::syscall(libc::SYS_memfd_create, c"config".as_ptr(), libc::MFD_CLOEXEC) } as i32)?;
    let mut file = File::from(fd);
    file.write_all(content)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file.into())
}

/// A pipe whose reading end never blocks.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read, write) = io::pipe()?;
    sys::set_nonblocking(&read)?;
    Ok((read.into(), write.into()))
}

fn ambient_capabilities() -> bool {
    let result = unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_IS_SET, CAPABILITIES[0], 0, 0) };
    result >= 0
}

/// Xray may take an eighth of the memory. Without a limit a slow server could fill all of it with
/// uploads that wait to be sent.
fn memory_limit() -> u64 {
    const MIB: u64 = 1 << 20;
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) }.max(0) as u64;
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64;
    (pages * size / 8).clamp(256 * MIB, 1024 * MIB)
}

/// Gives up everything Xray does not need. Runs in the new process, where only plain system calls
/// are allowed.
fn confine(user: u32, memory: u64, parent: u32) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Sets {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION: u32 = 0x2008_0522;

    unsafe {
        // The daemon blocks the signals it reads from a descriptor, and a new process would, too.
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        check(libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()))?;
        for (limit, value) in [(libc::RLIMIT_NOFILE, OPEN_FILES), (libc::RLIMIT_DATA, memory), (libc::RLIMIT_CORE, 0)] {
            let value = libc::rlimit { rlim_cur: value as _, rlim_max: value as _ };
            // Not everyone may raise a limit. Xray works with less, too.
            libc::setrlimit(limit, &value);
        }
        for capability in (0..64).filter(|number| !CAPABILITIES.contains(number)) {
            // Fails for numbers the kernel does not know.
            libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0);
        }
        check(libc::setgroups(1, &INTERNET_GROUP))?;
        check(libc::setresgid(GROUP, GROUP, GROUP))?;
        if user != 0 {
            check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
            check(libc::setresuid(user, user, user))?;
            let mask = CAPABILITIES.iter().fold(0, |mask, number| mask | 1 << number);
            let sets = [
                Sets { effective: mask, permitted: mask, inheritable: mask },
                Sets { effective: 0, permitted: 0, inheritable: 0 },
            ];
            check(libc::syscall(libc::SYS_capset, &Header { version: VERSION, pid: 0 }, &sets) as i32)?;
            for capability in CAPABILITIES {
                check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, capability, 0, 0))?;
            }
        }
        // Xray must not outlive the daemon. Changing the user clears this, so it comes last.
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL))?;
        if libc::getppid() as u32 != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server: &str) -> Value {
        json!({
            "inbounds": [{ "tag": "tproxy4", "listen": "127.0.0.1" }, { "tag": "tproxy6", "listen": "::1" }, { "tag": "metrics" }],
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
        prepare(&mut config, 12345, true);
        assert_eq!(config["inbounds"][0]["port"], 12345);
        assert_eq!(config["inbounds"][1]["streamSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(config["inbounds"][2], json!({ "tag": "metrics" }));
        let stream = &config["outbounds"][0]["streamSettings"];
        assert_eq!(stream["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(stream["xhttpSettings"]["downloadSettings"]["sockopt"]["mark"], FROM_PROXY);
        assert_eq!(config["outbounds"][1]["streamSettings"], json!({ "sockopt": { "mark": 7 } }));
        assert_eq!(config["outbounds"][2]["streamSettings"], json!({ "sockopt": { "mark": FROM_PROXY } }));
    }

    #[test]
    fn a_kernel_without_ipv6_gets_no_listener_for_it() {
        let mut config = config("a");
        prepare(&mut config, 12345, false);
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 2);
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

    #[test]
    fn the_reason_is_the_last_line() {
        let printed = b"Xray 26\nFailed to start: main: no port\n\n";
        assert_eq!(reason(printed).unwrap(), "main: no port");
        assert_eq!(reason(b"\n"), None);
    }
}
