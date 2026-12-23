//! The phone and what is around it, made of network namespaces.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;
use std::{io, thread};

use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

use crate::daemon::xray;
use crate::{A, B, DIRECT, EXPLICIT, HOST, HOST6, MOBILE, PACKAGES, WIFI};

/// Where the plans expect the proxy server.
pub const SERVER: &str = "10.77.0.1";
pub const ID: &str = "00000000-0000-4000-8000-000000000001";

/// A proxy server. Its connections to the internet come from addresses that end with `exit`.
pub fn server_config(port: u16, exit: u16) -> Value {
    let outbound = |tag: &str, address: String| {
        // Servers normally refuse to connect to special addresses like those of this test.
        let settings = json!({ "firewall": [{ "action": "allow" }] });
        json!({ "tag": tag, "protocol": "freedom", "sendThrough": address, "settings": settings })
    };
    json!({
        "log": { "loglevel": "warning", "access": "none" },
        "inbounds": [{
            "listen": SERVER, "port": port, "protocol": "vless",
            "settings": { "clients": [{ "id": ID }], "decryption": "none" },
        }],
        "outbounds": [outbound("v4", format!("203.0.113.{exit}")), outbound("v6", format!("2001:db8:ff::{exit}"))],
        "routing": { "rules": [{ "ip": ["::/0"], "outboundTag": "v6" }] },
    })
}

/// Processes of the proxy servers a and b.
static SERVERS: OnceLock<[u32; 2]> = OnceLock::new();

/// Has server a stop answering, or go on.
pub fn freeze_server(frozen: bool) {
    let signal = if frozen { "STOP" } else { "CONT" };
    run(&format!("kill -{signal} {}", SERVERS.get().unwrap()[0]));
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
        for last in [10, 101, 102] {
            run(&format!("ip -n internet addr add 203.0.113.{last}/32 dev lo"));
            run6(&format!("ip -n internet addr add 2001:db8:ff::{last}/128 dev lo"));
        }
        run("ip -n internet route add 192.168.43.0/24 via 10.0.0.2");
        run6("ip -n internet route add 2001:db8:43::/64 via 2001:db8:a::2");
        run("ip -n laptop route add default via 192.168.43.1");
        run6("ip -n laptop route add default via 2001:db8:43::1");
        // As on Android.
        run("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.tcp_fwmark_accept=1 net.ipv4.fwmark_reflect=1");
        run("sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0");
        run6("sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.fwmark_reflect=1");
        netd_starts();
        default_network("rmnet0");

        inside("internet", || {
            for host in [HOST, HOST6, "10.0.0.1", "2001:db8:a::1", "10.1.0.1"].into_iter().chain(DNS_SERVERS) {
                let host: IpAddr = host.parse().unwrap();
                if host.is_ipv6() && !has_ipv6() {
                    continue;
                }
                serve_names(host);
                for port in [80, 443, 5228] {
                    let listener = TcpListener::bind((host, port)).unwrap();
                    thread::spawn(move || {
                        listener.incoming().flatten().for_each(|client| drop(thread::spawn(|| echo(client))))
                    });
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
            let servers = [server_config(8001, 101), server_config(8002, 102)].map(|config| {
                let mut command = Command::new(xray());
                let mut xray = command.args(["run", "-c", "stdin:"]).stdin(Stdio::piped()).spawn().expect("Xray");
                xray.stdin.take().unwrap().write_all(config.to_string().as_bytes()).unwrap();
                xray.id()
            });
            SERVERS.set(servers).unwrap();
        });
    }
}

/// Those that Xray asks if the user has not chosen others.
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
        for mut client in listener.incoming().flatten() {
            thread::spawn(move || -> io::Result<()> {
                let from = client.peer_addr()?.ip();
                let mut length = [0; 2];
                loop {
                    client.read_exact(&mut length)?;
                    let mut question = vec![0; u16::from_be_bytes(length).into()];
                    client.read_exact(&mut question)?;
                    let answer = find(&question, from);
                    client.write_all(&[&(answer.len() as u16).to_be_bytes(), &answer[..]].concat())?;
                }
            });
        }
    });
}

/// Every name has an IPv4 address, whatever was asked for.
fn find(question: &[u8], from: IpAddr) -> Vec<u8> {
    let end = 12 + question[12..].iter().position(|&length| length == 0).unwrap() + 5;
    let mut answer = question[..end].to_vec();
    answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    answer.extend(NAMES);
    // As in the addresses of the proxy servers.
    answer.push(match name_of(from).trim() {
        A => 101,
        B => 102,
        _ => 0,
    });
    answer
}

/// With less than this Xray would wait for more, to find out what kind of traffic it is.
pub const QUESTION: [u8; 32] = [b'?'; 32];

/// Tells the client who it is, again for each question.
pub fn echo(mut client: TcpStream) {
    let mut question = QUESTION;
    let Ok(from) = client.peer_addr() else { return };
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
        _ => format!("{DIRECT:<8}"),
    }
}

pub const NETWORKS: [(&str, u32, u32, &str, &str); 2] =
    [("rmnet0", MOBILE, 1005, "10.0.0", "2001:db8:a:"), ("wlan0", WIFI, 1006, "10.1.0", "2001:db8:b:")];

/// The rules of Android 12 and newer, as far as they matter here.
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
        run(&format!("ip {family} route replace {local} dev wlan1 table 97"));
        run(&format!("ip {family} rule add pref 20000 fwmark 0x0/0x10000 lookup 97"));
        run(&format!("ip {family} rule add pref 32000 unreachable"));
    }
}

pub fn default_network(name: &str) {
    let table = NETWORKS.iter().find(|network| network.0 == name).unwrap().2;
    for family in families() {
        for rule in ["pref 21000 iif wlan1", "pref 31000 fwmark 0x0/0xffff iif lo"] {
            let _ =
                Command::new("ip").args([family, "rule", "del"]).args(rule.split(' ')).stderr(Stdio::null()).status();
            run(&format!("ip {family} rule add {rule} lookup {table}"));
        }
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
    for setting in ["tcp_mtu_probing", "tcp_slow_start_after_idle", "conf/wlan1/route_localnet"] {
        let value = fs::read_to_string(format!("/proc/sys/net/ipv4/{setting}")).unwrap_or_default();
        lines.insert(format!("{setting} {}", value.trim()));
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

/// Not every kernel has a list of them for each network, so there is only one way to find out.
pub fn offers_bbr() -> bool {
    Socket::new(Domain::IPV4, Type::STREAM, None).unwrap().set_tcp_congestion(b"bbr").is_ok()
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
