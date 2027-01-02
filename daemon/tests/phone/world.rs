//! The phone and what is around it, made of network namespaces.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use std::{io, thread};

use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

use crate::app::{App, encoded};
use crate::daemon::xray;
use crate::netd::{self, DNS_OVER_TLS};
use crate::{A, B, DIRECT, EXPLICIT, HOST, HOST6, MOBILE, PACKAGES, PROTECTED, SHIELDED, VPN, WIFI, has_device};

/// Where the plans expect the proxy server. One of them only knows its name.
pub const SERVER: &str = "10.77.0.1";
pub const SERVER_NAME: &str = "server.lab.internal";
pub const ID: &str = "00000000-0000-4000-8000-000000000001";
/// Where server a speaks HTTP/3, too. Apps cannot reach anybody there with QUIC.
pub const QUIC_PORT: u16 = 443;
/// What others believe the server to be.
pub const FAKE_NAME: &str = "fake.lab";

/// A proxy server. Its connections to the internet come from addresses that end with `exit`.
pub fn server_config(port: u16, exit: u16) -> Value {
    let outbound = |tag: &str, address: String| {
        // Servers normally refuse to connect to special addresses like those of this test.
        let settings = json!({ "firewall": [{ "action": "allow" }] });
        json!({ "tag": tag, "protocol": "freedom", "sendThrough": address, "settings": settings })
    };
    let (v4, v6) = (format!("203.0.113.{exit}"), format!("2001:db8:ff::{exit}"));
    // The core tells the server the name of the provider for private DNS, which nobody knows here.
    let mut provider = outbound("provider", v4.clone());
    provider["settings"]["redirect"] = format!("{HOST}:{DNS_OVER_TLS}").into();
    json!({
        "log": { "loglevel": "warning", "access": "none" },
        "inbounds": [{
            "listen": SERVER, "port": port, "protocol": "vless",
            "settings": { "clients": [{ "id": ID }], "decryption": "none" },
        }],
        "outbounds": [outbound("v4", v4), outbound("v6", v6), provider],
        "routing": { "rules": [
            { "port": DNS_OVER_TLS, "outboundTag": "provider" },
            { "ip": ["::/0"], "outboundTag": "v6" },
        ] },
    })
}

/// Has the server also speak HTTP/3, and HTTP/2 with TLS.
fn speak_quic(config: &mut Value) {
    let made = output(&format!("{} tls cert -domain=quic.lab -json", xray().display()));
    let certificate: Value = serde_json::from_str(&made).unwrap();
    let lines: Vec<_> = certificate["certificate"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    fs::write("/run/quic.pem", lines.join("\n") + "\n").unwrap();
    let inbounds = config["inbounds"].as_array_mut().unwrap();
    let mut quic = inbounds[0].clone();
    quic["port"] = QUIC_PORT.into();
    quic["streamSettings"] = json!({
        "network": "xhttp",
        "xhttpSettings": { "path": "/quic" },
        "security": "tls",
        "tlsSettings": { "alpn": ["h3"], "certificates": [certificate] },
    });
    let mut web = quic.clone();
    web["streamSettings"]["tlsSettings"]["alpn"] = json!(["h2"]);
    inbounds.extend([quic, web]);
}

/// What a client needs to know for that.
pub fn over_quic() -> Value {
    let hashes = output(&format!("{} tls hash --cert /run/quic.pem", xray().display()));
    let hash = hashes.split_whitespace().find(|word| word.len() == 64).unwrap();
    json!({
        "network": "xhttp",
        "xhttpSettings": { "path": "/quic", "host": "quic.lab" },
        "security": "tls",
        "tlsSettings": { "serverName": "quic.lab", "alpn": ["h3"], "pinnedPeerCertSha256": hash },
    })
}

/// The name of the server where it speaks TLS and QUIC.
pub const REAL_NAME: &str = "quic.lab";

/// The same where others get to read another name first, over TCP or QUIC.
pub fn with_a_fake_name(is_quic: bool, way: &str, more: Value) -> Value {
    let mut settings = over_quic();
    let mut fake = json!({ "sni": FAKE_NAME, "way": way });
    fake.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    if is_quic {
        settings["finalmask"] = json!({ "udp": [{ "type": "fakequic", "settings": fake }] });
    } else {
        settings["tlsSettings"]["alpn"] = json!(["h2"]);
        settings["finalmask"] = json!({ "tcp": [{ "type": "fakehello", "settings": fake }] });
    }
    settings
}

/// Whether root can ask a connection for the numbers of its bytes. Some kernels for phones take every option of TCP for
/// another one.
pub fn tells_numbers() -> bool {
    const TCP_REPAIR: i32 = 19;
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let (mut value, mut size) = (1i32, size_of::<i32>() as libc::socklen_t);
    let at = (&raw mut value).cast();
    unsafe {
        libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, TCP_REPAIR, at, size) == 0
            && libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, TCP_REPAIR, at, &mut size) == 0
            && value == 1
    }
}

/// So many routers seem to be on the way to the server.
pub const DISTANCE: u8 = 10;

/// Has packets get lost that end their way before the server, or no longer. Nobody tells the phone about it.
pub fn server_is_far(far: bool) {
    let action = if far { "-I" } else { "-D" };
    for protocol in ["tcp", "udp"] {
        let rule = format!("INPUT -d {SERVER} -p {protocol} -m ttl --ttl-lt {DISTANCE} -j DROP");
        run(&format!("ip netns exec internet iptables -w {action} {rule}"));
    }
}

/// Processes of the proxy servers a and b.
static SERVERS: OnceLock<[u32; 2]> = OnceLock::new();

/// Has server a stop answering, or go on.
pub fn freeze_server(frozen: bool) {
    let (signal, server) = (if frozen { "STOP" } else { "CONT" }, SERVERS.get().unwrap()[0]);
    run(&format!("kill -{signal} {server}"));
    // The others go on until the first of its threads has noticed that.
    let is_frozen = || {
        let mut threads = fs::read_dir(format!("/proc/{server}/task")).unwrap().flatten();
        threads.all(|thread| fs::read_to_string(thread.path().join("stat")).is_ok_and(|stat| stat.contains(") T ")))
    };
    while frozen && !is_frozen() {
        thread::sleep(Duration::from_millis(1));
    }
}

/// Two control groups, for the phone and for everyone else.
pub struct Groups(pub PathBuf);

/// Takes the threads of everyone else.
pub static OTHERS: OnceLock<File> = OnceLock::new();

impl Groups {
    pub const VARIABLE: &str = "PHONE_GROUPS";

    /// None if the kernel is too old for them.
    pub fn new(mode: &str) -> Option<Self> {
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        let mut mounts = mounts.lines().filter(|line| line.contains(" - cgroup2 "));
        let root = mounts.find_map(|line| line.split(' ').nth(4).filter(|root| Path::new(root).exists()))?;
        let groups = Self(Path::new(root).join(format!("xes2ray-{}-{mode}", std::process::id())));
        for name in ["phone", "others"] {
            fs::create_dir_all(groups.0.join(name)).ok()?;
            // Only in groups of this type can the threads of a process be apart.
            fs::write(groups.0.join(name).join("cgroup.type"), "threaded").ok()?;
        }
        Some(groups)
    }
}

impl Drop for Groups {
    fn drop(&mut self) {
        for group in [self.0.join("phone"), self.0.join("others"), self.0.clone()] {
            // The last processes need a moment to go.
            for _ in 0..100 {
                if fs::remove_dir(&group).is_ok() || !group.exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

pub struct Phone;

impl Phone {
    #[expect(clippy::zombie_processes, reason = "the proxy servers end together with the phone")]
    pub fn build() {
        fs::create_dir_all("/data").unwrap();
        for private in ["/data", "/run"] {
            run(&format!("mount -t tmpfs phone {private}"));
        }
        let groups = std::env::var(Groups::VARIABLE);
        if let Ok(groups) = &groups {
            OTHERS.set(File::options().write(true).open(format!("{groups}/others/cgroup.threads")).unwrap()).unwrap();
            fs::create_dir("/run/phone").unwrap();
            run(&format!("mount --bind {groups}/phone /run/phone"));
        }
        run("mount -t sysfs sys /sys");
        if groups.is_ok() {
            run("mount --move /run/phone /sys/fs/cgroup");
            run("mount -t bpf bpf /sys/fs/bpf");
            Permissions::build();
            fs::write("/sys/fs/cgroup/cgroup.procs", "0").unwrap();
        }
        fs::create_dir_all("/data/adb").unwrap();
        fs::create_dir_all("/data/system").unwrap();
        fs::create_dir_all("/data/user/0").unwrap();
        packages(&PACKAGES);

        let trust_addresses = || run6("sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0");
        for name in ["internet", "laptop"] {
            run(&format!("ip netns add {name}"));
            inside(name, trust_addresses);
            run(&format!("ip -n {name} link set lo up"));
        }
        trust_addresses();
        // Before Linux 4.15 this is the same for all networks, and BBR is not going to be the usual one.
        let _ = fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "reno");
        // If it is a module, only root can load it.
        offers_bbr();
        run("ip link set lo up");
        run("ip link add rmnet0 type veth peer name mobile netns internet");
        run("ip link add wlan0 type veth peer name wifi netns internet");
        run("ip link add wlan1 type veth peer name wlan0 netns laptop");
        for (phone, other, there, number, v6) in [
            ("rmnet0", "mobile", "internet", "10.0.0", "2001:db8:a:"),
            ("wlan0", "wifi", "internet", "10.1.0", "2001:db8:b:"),
            ("wlan1", "wlan0", "laptop", "192.168.43", "2001:db8:43:"),
        ] {
            // The phone has .2 in the networks it joins and .1 in its own.
            let (mine, theirs) = if there == "laptop" { (1, 2) } else { (2, 1) };
            run(&format!("ip addr add {number}.{mine}/24 dev {phone}"));
            run6(&format!("ip addr add {v6}:{mine}/64 dev {phone}"));
            run(&format!("ip link set {phone} up"));
            run(&format!("ip -n {there} addr add {number}.{theirs}/24 dev {other}"));
            run6(&format!("ip -n {there} addr add {v6}:{theirs}/64 dev {other}"));
            run6(&format!("ip -n {there} addr add fe80::{theirs}/64 dev {other}"));
            run(&format!("ip -n {there} link set {other} up"));
        }
        run(&format!("ip -n internet addr add {SERVER}/32 dev lo"));
        for server in DNS_SERVERS {
            run(&format!("ip -n internet addr add {server}/32 dev lo"));
        }
        for last in [10, 11, 101, 102] {
            run(&format!("ip -n internet addr add 203.0.113.{last}/32 dev lo"));
            run6(&format!("ip -n internet addr add 2001:db8:ff::{last}/128 dev lo"));
        }
        inside("internet", || run(&format!("iptables -A INPUT -d {SHIELDED} ! -i lo -j DROP")));
        run("ip -n internet route add 192.168.43.0/24 via 10.0.0.2");
        run6("ip -n internet route add 2001:db8:43::/64 via 2001:db8:a::2");
        run("ip -n laptop route add default via 192.168.43.1");
        run6("ip -n laptop route add default via 2001:db8:43::1");
        // As on Android.
        run("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.tcp_fwmark_accept=1 net.ipv4.fwmark_reflect=1");
        // Some that are not from Google also mind where packets come from.
        let filter = if has_device() { 2 } else { 0 };
        run(&format!("sysctl -qw net.ipv4.conf.all.rp_filter={filter} net.ipv4.conf.default.rp_filter=0"));
        run6("sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.fwmark_reflect=1");
        vendor_starts();
        netd_starts();
        default_network("rmnet0");
        netd::serve();
        serve_hotspot();

        inside("internet", || {
            for host in [HOST, HOST6, "10.0.0.1", "2001:db8:a::1", "10.1.0.1"].into_iter().chain(DNS_SERVERS) {
                let host: IpAddr = host.parse().unwrap();
                if host.is_ipv6() && !has_ipv6() {
                    continue;
                }
                serve_names(host);
                for port in [80, 443, 5228] {
                    serve_echo((host, port));
                }
                for port in [443, 4000] {
                    let socket = UdpSocket::bind((host, port)).unwrap();
                    thread::spawn(move || {
                        let mut packet = [0; 2000];
                        while let Ok((_, from)) = socket.recv_from(&mut packet) {
                            let _ = socket.send_to(name_of(from.ip()).as_bytes(), from);
                        }
                    });
                }
            }
            serve_echo((SHIELDED, 80));
            let provider = TcpListener::bind((HOST, DNS_OVER_TLS)).unwrap();
            thread::spawn(move || {
                for client in provider.incoming().flatten() {
                    thread::spawn(|| netd::answer_for_provider(client));
                }
            });
            let mut servers = [server_config(8001, 101), server_config(8002, 102)];
            speak_quic(&mut servers[0]);
            let servers = servers.map(|config| {
                let mut command = Command::new(xray());
                let mut xray = command.args(["run", "-c", "stdin:"]).stdin(Stdio::piped()).spawn().expect("Xray");
                xray.stdin.take().unwrap().write_all(config.to_string().as_bytes()).unwrap();
                xray.id()
            });
            SERVERS.set(servers).unwrap();
        });
    }
}

/// What users may do, as netd remembers it since Android 17. Nine of them share a word, and 128 words are one value.
pub struct Permissions(OwnedFd);

impl Permissions {
    const TABLE: &str = "/sys/fs/bpf/netd_shared/map_netd_uid_permission_chunk_map";

    /// Someone who has a few of them, and shares a word with the core.
    pub const NEIGHBOUR: u32 = 1840;
    pub const FEW: u64 = 0b10;
    /// The key of both.
    pub const SHARED: u32 = 1;

    /// Everything that the kernel is told here are numbers with 64 bits, sometimes two in one.
    fn bpf(command: libc::c_int, attributes: &[u64]) -> io::Result<libc::c_int> {
        let result = unsafe { libc::syscall(libc::SYS_bpf, command, attributes.as_ptr(), size_of_val(attributes)) };
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result as libc::c_int) }
    }

    fn build() {
        const CREATE: [u64; 3] = [1 | 4 << 32, 1024 | 900 << 32, 0];
        // Before Linux 5.11 such a table counts as locked memory.
        let unlimited = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) };
        fs::create_dir(Path::new(Self::TABLE).parent().unwrap()).unwrap();
        let table = unsafe { OwnedFd::from_raw_fd(Self::bpf(0, &CREATE).unwrap()) };
        let path = CString::new(Self::TABLE).unwrap();
        Self::bpf(6, &[path.as_ptr() as u64, table.as_raw_fd() as u64]).unwrap();
        let table = Self(table);
        table.remember();
        // Older versions of the daemon have left this.
        table.write(8642, 0b011_0001);
    }

    /// The value has nothing for anyone else.
    fn write(&self, user: u32, permissions: u64) {
        let mut words = [0_u64; 128];
        words[user as usize / 9 % 128] = permissions << (user % 9 * 7);
        let key = user / 1152;
        Self::bpf(2, &[self.0.as_raw_fd() as u64, &raw const key as u64, words.as_ptr() as u64, 0]).unwrap();
    }

    pub fn remember(&self) {
        self.write(Self::NEIGHBOUR, Self::FEW);
    }

    pub fn forget(&self) {
        let key = Self::SHARED;
        Self::bpf(3, &[self.0.as_raw_fd() as u64, &raw const key as u64]).unwrap();
    }

    pub fn keys(&self) -> Vec<u32> {
        let mut keys: Vec<u32> = Vec::new();
        let mut next = 0_u32;
        loop {
            let last = keys.last().map_or(0, |key| &raw const *key as u64);
            if Self::bpf(4, &[self.0.as_raw_fd() as u64, last, &raw mut next as u64]).is_err() {
                return keys;
            }
            keys.push(next);
        }
    }

    /// None if the kernel is too old for that.
    pub fn open() -> Option<Self> {
        let path = CString::new(Self::TABLE).unwrap();
        let table = Self::bpf(7, &[path.as_ptr() as u64, 0]).ok()?;
        Some(Self(unsafe { OwnedFd::from_raw_fd(table) }))
    }

    pub fn of(&self, user: u32) -> u64 {
        let (key, mut words) = (user / 1152, [0_u64; 128]);
        Self::bpf(1, &[self.0.as_raw_fd() as u64, &raw const key as u64, words.as_mut_ptr() as u64, 0]).unwrap();
        words[user as usize / 9 % 128] >> (user % 9 * 7) & 0x7f
    }
}

/// Android's DNS server for devices in the hotspot asks the one of the network.
fn serve_hotspot() {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    // As the real one does. Otherwise nobody could answer in its place.
    socket.set_reuse_address(true).unwrap();
    socket.bind(&SocketAddr::from(([192, 168, 43, 1], 53)).into()).unwrap();
    let socket = UdpSocket::from(socket);
    let android = App { mark: EXPLICIT | PROTECTED | MOBILE, ..App::of(1052) };
    thread::spawn(move || {
        let mut packet = [0; 2000];
        while let Ok((length, from)) = socket.recv_from(&mut packet) {
            let mut network = android.socket("10.0.0.1:53".parse().unwrap(), Type::DGRAM).unwrap();
            if network.write_all(&packet[..length]).is_ok()
                && let Ok(length) = network.read(&mut packet)
            {
                let _ = socket.send_to(&packet[..length], from);
            }
        }
    });
}

/// Those that the core asks if the user has not chosen others.
const DNS_SERVERS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];

/// Answers of DNS servers start with this. The last number tells who has asked.
pub const NAMES: [u8; 3] = [10, 9, 9];

fn serve_names(server: IpAddr) {
    let socket = UdpSocket::bind((server, 53)).unwrap();
    thread::spawn(move || {
        let mut question = [0; 512];
        while let Ok((count, from)) = socket.recv_from(&mut question) {
            let _ = socket.send_to(&find(&question[..count], from.ip()), from);
        }
    });
    let listener = TcpListener::bind((server, 53)).unwrap();
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            thread::spawn(|| netd::answer_questions(client));
        }
    });
}

/// Every name has an IPv4 address, whatever was asked for.
pub fn find(question: &[u8], from: IpAddr) -> Vec<u8> {
    let end = 12 + question[12..].iter().position(|&length| length == 0).unwrap() + 5;
    let mut answer = question[..end].to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    let known = [(SERVER_NAME, SERVER), (netd::FRIENDLY, HOST), (netd::SILENT, HOST)];
    if let Some((_, place)) = known.iter().find(|(name, _)| question[12..].starts_with(&encoded(name))) {
        answer.extend(place.parse::<Ipv4Addr>().unwrap().octets());
        return answer;
    }
    answer.extend(NAMES);
    // As in the addresses of the proxy servers.
    answer.push(match name_of(from).trim() {
        A => 101,
        B => 102,
        VPN => 103,
        _ => 0,
    });
    answer
}

/// With less than this the core would wait for more, to find out what kind of traffic it is.
pub const QUESTION: [u8; 32] = [b'?'; 32];

fn serve_echo(address: impl ToSocketAddrs) {
    let listener = TcpListener::bind(address).unwrap();
    thread::spawn(move || listener.incoming().flatten().for_each(|client| drop(thread::spawn(|| echo(client)))));
}

/// After so much of it the server ends connections for notifications.
pub const SILENCE: Duration = Duration::from_secs(36);

/// Tells the client who it is, again for each question.
pub fn echo(mut client: TcpStream) {
    let mut question = QUESTION;
    let Ok(from) = client.peer_addr() else { return };
    if client.local_addr().is_ok_and(|own| own.port() == 5228) {
        client.set_read_timeout(Some(SILENCE)).unwrap();
    }
    while client.read_exact(&mut question).is_ok() {
        if client.write_all(name_of(from.ip()).as_bytes()).is_err() {
            return;
        }
    }
}

pub fn name_of(address: IpAddr) -> String {
    let text = address.to_string();
    match text.rsplit([':', '.']).next() {
        Some("101") => format!("{A:<8}"),
        Some("102") => format!("{B:<8}"),
        Some("103") => format!("{VPN:<8}"),
        _ => format!("{DIRECT:<8}"),
    }
}

pub const NETWORKS: [(&str, u32, u32, &str, &str); 2] =
    [("rmnet0", MOBILE, 1005, "10.0.0", "2001:db8:a:"), ("wlan0", WIFI, 1006, "10.1.0", "2001:db8:b:")];

/// What makers of phones do with marks. All of this has been seen on real ones.
fn vendor_starts() {
    let rules = [
        // HyperOS, for games.
        "OUTPUT -j MARK --and-mark 0x9fffffff",
        // Qualcomm, for a modem that shares the connection of Wi-Fi.
        "PREROUTING -i wlan0 -j CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0xffffffff",
        "PREROUTING -i wlan0 -j CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff",
        // The same for mobile data.
        "POSTROUTING -o rmnet0 -j MARK --set-xmark 0x0/0xffffffff",
    ];
    for tool in ["iptables", "ip6tables"].into_iter().take(families().len()) {
        for rule in rules {
            run(&format!("{tool} -w -t mangle -A {rule}"));
        }
    }
}

/// The rules of Android 12 and newer, as far as they matter here. At first there is nothing else in the
/// chains to which it adds them.
pub fn netd_starts() {
    for &family in families() {
        let local = if family == "-4" { "192.168.43.0/24" } else { "2001:db8:43::/64" };
        // Only priority 0 stays, the one for the phone's own addresses.
        for rule in output(&format!("ip {family} rule show")).lines() {
            let priority = rule.split(':').next().unwrap();
            if priority != "0" {
                run(&format!("ip {family} rule del pref {priority}"));
            }
        }
        for (interface, id, table, v4, v6) in NETWORKS {
            let (net, gate) = match family {
                "-4" => (format!("{v4}.0/24"), format!("{v4}.1")),
                _ => (format!("{v6}:/64"), "fe80::1".to_owned()),
            };
            run(&format!("ip {family} rule add pref 16000 fwmark {:#x}/0x1ffff iif lo lookup {table}", EXPLICIT | id));
            run(&format!("ip {family} rule add pref 17000 iif lo oif {interface} lookup {table}"));
            run(&format!("ip {family} rule add pref 23000 fwmark {id:#x}/0x1ffff iif lo lookup {table}"));
            // Old kernels look for the gateway with the rules.
            run(&format!("ip {family} route replace {net} dev {interface} table {table}"));
            run(&format!("ip {family} route replace default via {gate} dev {interface} table {table}"));
        }
        let tool = if family == "-4" { "iptables" } else { "ip6tables" };
        for chain in ["-t mangle -F OUTPUT", "-t mangle -F INPUT", "-t mangle -F FORWARD", "-F INPUT", "-F FORWARD"] {
            run(&format!("{tool} -w {chain}"));
        }
        for chain in ["OUTPUT", "INPUT"] {
            let save = "CONNMARK --save-mark --nfmask 0xfffff --ctmask 0xfffff";
            run(&format!("{tool} -w -t mangle -A {chain} -m connmark --mark 0x0/0xfffff -j {save}"));
        }
        for (interface, id, ..) in NETWORKS {
            let mark = EXPLICIT | PROTECTED | id;
            run(&format!("{tool} -w -t mangle -A INPUT -i {interface} -j MARK --set-xmark {mark:#x}/0x7fefffff"));
        }
        if family == "-4" {
            for chain in ["PREROUTING", "POSTROUTING"] {
                run(&format!("{tool} -w -t nat -F {chain}"));
            }
            for (interface, ..) in NETWORKS {
                run(&format!("{tool} -w -t nat -A POSTROUTING -o {interface} -j MASQUERADE"));
            }
        }
        // Clients of the hotspot only get to networks that Android knows.
        for (interface, ..) in NETWORKS {
            run(&format!("{tool} -w -A FORWARD -i wlan1 -o {interface} -j ACCEPT"));
            run(&format!("{tool} -w -A FORWARD -i {interface} -o wlan1 -j ACCEPT"));
        }
        run(&format!("{tool} -w -A FORWARD -j DROP"));
        run(&format!("ip {family} route replace {local} dev wlan1 table 97"));
        run(&format!("ip {family} rule add pref 20000 fwmark 0x0/0x10000 lookup 97"));
        run(&format!("ip {family} rule add pref 32000 unreachable"));
    }
}

/// Which of the networks apps use.
static CURRENT: AtomicUsize = AtomicUsize::new(0);

/// Its number, and its DNS server.
pub fn current_network() -> (u32, IpAddr) {
    let (_, id, _, v4, _) = NETWORKS[CURRENT.load(Ordering::Relaxed)];
    (id, format!("{v4}.1").parse().unwrap())
}

/// The rule for everyone who does not ask for a certain network.
const DEFAULT: &str = "pref 31000 fwmark 0x0/0xffff iif lo";

pub fn default_network(name: &str) {
    let current = NETWORKS.iter().position(|network| network.0 == name).unwrap();
    CURRENT.store(current, Ordering::Relaxed);
    share_network(name);
    lead(DEFAULT, name);
}

/// The network behind `name` is set up once more, with another number. In between there is none at all, but never
/// only the one with IPv6, as that would mean that the phone has lost its other address.
pub fn renumber(name: &str, old: u32, new: u32) {
    let table = NETWORKS.iter().find(|network| network.0 == name).unwrap().2;
    families().iter().rev().for_each(|family| leave_network(family));
    for family in families() {
        for (preference, chosen) in [(16000, EXPLICIT), (23000, 0)] {
            let rule = |id| format!("pref {preference} fwmark {:#x}/0x1ffff iif lo lookup {table}", chosen | id);
            run(&format!("ip {family} rule del {}", rule(old)));
            run(&format!("ip {family} rule add {}", rule(new)));
        }
    }
    default_network(name);
}

/// IPv4 and IPv6 do not always move at the same time.
pub fn leave_network(family: &str) {
    run(&format!("ip {family} rule del {DEFAULT}"));
}

/// Which of them clients of the hotspot use. Mostly it is the same.
pub fn share_network(name: &str) {
    lead("pref 21000 iif wlan1", name);
}

fn lead(rule: &str, name: &str) {
    let table = NETWORKS.iter().find(|network| network.0 == name).unwrap().2;
    for family in families() {
        let _ = Command::new("ip").args([family, "rule", "del"]).args(rule.split(' ')).stderr(Stdio::null()).status();
        run(&format!("ip {family} rule add {rule} lookup {table}"));
    }
}

pub fn packages(list: &[(&str, u32)]) {
    let line = |(name, uid): &(&str, u32)| format!("{name} {uid} 0 /data/user/0/{name} default none 0 0 1 @null\n");
    fs::write("/data/system/packages.new", list.iter().map(line).collect::<String>()).unwrap();
    fs::rename("/data/system/packages.new", "/data/system/packages.list").unwrap();
}

/// Everything the daemon could leave behind.
pub fn traces() -> BTreeSet<String> {
    let mut commands = vec!["iptables-save", "ip -4 rule", "ip -4 route show table all"];
    if has_ipv6() {
        commands.extend(["ip6tables-save", "ip -6 rule", "ip -6 route show table all"]);
    }
    let all: String = commands.into_iter().map(output).collect();
    let mut lines: BTreeSet<String> = all
        .lines()
        .filter(|line| !line.starts_with(['#', '*', ':']) && *line != "COMMIT")
        // Counters change all the time.
        .map(|line| line.split('[').next().unwrap().trim().to_owned())
        .collect();
    let settings = ["tcp_mtu_probing", "tcp_slow_start_after_idle", "conf/wlan1/route_localnet", "conf/all/rp_filter"];
    for setting in settings {
        let value = fs::read_to_string(format!("/proc/sys/net/ipv4/{setting}")).unwrap_or_default();
        lines.insert(format!("{setting} {}", value.trim()));
    }
    if Path::new("/sys/class/net/xes0").exists() {
        lines.insert("the device".into());
    }
    for entry in fs::read_dir("/data/settings").into_iter().flatten().flatten() {
        let value = fs::read_to_string(entry.path()).unwrap_or_default();
        lines.insert(format!("{} {}", entry.file_name().display(), value.trim()));
    }
    for directory in ["/sys/fs/bpf", "/data/adb/xes2ray"] {
        for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
            let name = entry.file_name().into_string().unwrap();
            lines.extend((name.contains("xes2ray") || name.contains("bpf2socks")).then_some(name));
        }
    }
    lines
}

pub fn has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

pub fn families() -> &'static [&'static str] {
    if has_ipv6() { &["-4", "-6"] } else { &["-4"] }
}

pub fn kernel() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").unwrap().trim().to_owned()
}

/// Whether the kernel is of this version, or a later one.
pub fn is_since(major: u32, minor: u32) -> bool {
    let numbers: Vec<_> = kernel().split('.').map_while(|number| number.parse().ok()).collect();
    numbers >= vec![major, minor]
}

/// Runs `action` outside of the phone.
pub fn inside<T: Send>(namespace: &str, action: impl FnOnce() -> T + Send) -> T {
    let namespace = File::open(format!("/run/netns/{namespace}")).unwrap();
    thread::scope(|scope| {
        let run = scope.spawn(move || {
            assert_eq!(
                unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) },
                0,
                "{}",
                io::Error::last_os_error()
            );
            if let Some(mut others) = OTHERS.get() {
                others.write_all(b"0").unwrap();
            }
            action()
        });
        run.join().unwrap()
    })
}

/// Before Linux 4.13 it needs a queue that phones do not have. Not every kernel has a list of what it
/// offers in each network, so there is only one way to find out.
pub fn offers_bbr() -> bool {
    let version: Vec<u32> = kernel().split('.').take(2).map(|part| part.parse().unwrap()).collect();
    version >= vec![4, 13] && Socket::new(Domain::IPV4, Type::STREAM, None).unwrap().set_tcp_congestion(b"bbr").is_ok()
}

pub fn output(command: &str) -> String {
    let mut words = command.split(' ');
    let output = Command::new(words.next().unwrap()).args(words).output().unwrap_or_else(|e| panic!("{command}: {e}"));
    assert!(output.status.success(), "{command}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn run(command: &str) {
    output(command);
}

pub fn run6(command: &str) {
    if has_ipv6() {
        run(command);
    }
}
