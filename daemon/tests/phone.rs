//! Runs the daemon and Xray for real, on a phone made of network namespaces with the routing rules
//! that Android's netd sets up. Needs root, `iptables` and an Xray for this machine:
//!
//!     ../xray/build.sh host && cargo test --test phone
//!
//! Behind the phone's mobile network and Wi-Fi there is an "internet" where a second Xray plays the
//! proxy server. A host there tells everyone from which address they came, so each connection shows
//! whether it went through the proxy. Without IPv6 in the kernel only IPv4 is tested.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use socket2::{Domain, Socket, Type};

/// Addresses the proxy server connects from, for the two servers a and b.
const A: &str = "a";
const B: &str = "b";
const DIRECT: &str = "direct";
const REFUSED: &str = "refused";
const LOST: &str = "lost";

const HOST: &str = "203.0.113.10";
const HOST6: &str = "2001:db8:ff::10";

/// Not an answer of a real DNS server, but the one in Xray's config.
const PROXY_DNS: &str = "10.9.8.7";

const BROWSER: App = App::of(10123);
const BANK: App = App::of(10200);
const SYSTEM: App = App::of(0);
const PACKAGES: [(&str, u32); 2] = [("com.bank", BANK.uid), ("io.github.gnadgnaoh.xes2ray", 10099)];

/// Marks that Android puts on sockets.
const EXPLICIT: u32 = 1 << 16;
const PROTECTED: u32 = 1 << 17;
const MOBILE: u32 = 100;
const WIFI: u32 = 101;

fn main() -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        println!("skipped: only root can build a phone");
        return ExitCode::SUCCESS;
    }
    // PID 1 of its own world, so that nothing can stay behind.
    if std::process::id() != 1 {
        let me = std::env::current_exe().unwrap();
        let status = Command::new("unshare")
            .args(["--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc"])
            .arg(me)
            .status()
            .expect("unshare");
        return if status.success() { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    let mut test = Test::default();
    Phone::build();
    everything(&mut test);
    println!("\n{} on Linux {}", if test.failed.is_empty() { "all good" } else { "FAILED" }, kernel());
    for name in &test.failed {
        println!("  {name}");
    }
    if test.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn everything(test: &mut Test) {
    let untouched = traces();
    let daemon = &mut Daemon::connect();
    test.section("off", || {
        vec![expect("a new daemon does nothing", daemon.status()["state"] == "off"), all_go(BROWSER, DIRECT)]
    });
    test.section("on", || on(daemon));
    test.section("DNS", dns);
    test.section("only some apps", || only_some_apps(daemon));
    test.section("without QUIC and IPv6", || without_quic_and_ipv6(daemon));
    test.section("hotspot", || hotspot(daemon));
    test.section("another server", || another_server(daemon));
    test.section("another config", || another_config(daemon));
    test.section("a config that Xray refuses", || bad_config(daemon));
    test.section("apps come and go", || apps_come_and_go(daemon));
    test.section("another network", || another_network(daemon));
    test.section("only on Wi-Fi", || only_on_wifi(daemon));
    test.section("netd restarts", || netd_restarts(daemon));
    test.section("Xray crashes", || xray_crashes(daemon));
    test.section("the daemon crashes", || daemon_crashes(daemon));
    test.section("off again", || off_again(daemon, &untouched));
}

fn on(daemon: &mut Daemon) -> Vec<Check> {
    let began = Instant::now();
    let result = daemon.start(plan(A));
    let status = daemon.status();
    vec![
        expect(format!("it starts in {:?}: {result:?}", began.elapsed()), result.is_ok()),
        expect(format!("the status is on: {status}"), status["state"] == "on" && status["problem"].is_null()),
        expect("the network is known", status["interface"] == "rmnet0" && status["kind"] == "mobile"),
        expect("IPv6 works if the kernel has it", status["withoutIpv6"].is_null() == has_ipv6()),
        all_go(BROWSER, A),
        all_go(BROWSER, A),
        all_go(BANK, DIRECT),
        goes("a system service", SYSTEM, HOST, A),
        goes("a VPN app's own connection", App { mark: PROTECTED, ..BROWSER }, HOST, DIRECT),
        goes("an app that insists on Wi-Fi", App { mark: EXPLICIT | WIFI, ..BROWSER }, HOST, DIRECT),
        goes("an app that insists on the default network", App { mark: EXPLICIT | MOBILE, ..BROWSER }, HOST, A),
        goes("the local network", BROWSER, "10.0.0.1", DIRECT),
        arrives("push messages", BROWSER.asks(HOST, 5228, Type::STREAM), DIRECT),
        expect("the port of Xray looks closed", (10_000..30_000).all(|port| !BROWSER.reaches(port))),
        counts(daemon, 100),
    ]
}

fn counts(daemon: &mut Daemon, least: u64) -> Check {
    let traffic = daemon.call("traffic", Value::Null);
    let enough = traffic.as_ref().is_ok_and(|traffic| traffic["down"].as_u64() > Some(least));
    expect(format!("Xray counts traffic: {traffic:?}"), enough)
}

fn dns() -> Vec<Check> {
    let netd = App { uid: 0, mark: EXPLICIT | PROTECTED | MOBILE };
    let mut checks = vec![
        arrives("the system asks for an app", netd.resolves("10.0.0.1"), PROXY_DNS),
        arrives("an app asks by itself", BROWSER.resolves("10.0.0.1"), PROXY_DNS),
        arrives("an excluded app asks by itself", BANK.resolves("10.0.0.1"), DIRECT),
        arrives(
            "the system asks on Wi-Fi",
            App { mark: EXPLICIT | PROTECTED | WIFI, ..netd }.resolves("10.1.0.1"),
            DIRECT,
        ),
    ];
    if has_ipv6() {
        checks.push(arrives("the system asks over IPv6", netd.resolves("2001:db8:a::1"), PROXY_DNS));
    }
    checks
}

fn only_some_apps(daemon: &mut Daemon) -> Vec<Check> {
    let result = daemon.start(with(plan(A), json!({ "onlyApps": true })));
    vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        all_go(BANK, A),
        all_go(BROWSER, DIRECT),
        goes("a system service", SYSTEM, HOST, DIRECT),
    ]
}

fn without_quic_and_ipv6(daemon: &mut Daemon) -> Vec<Check> {
    let result = daemon.start(with(plan(A), json!({ "quic": false, "ipv6": false })));
    let began = Instant::now();
    let quic = BROWSER.asks(HOST, 443, Type::DGRAM);
    let took = began.elapsed();
    let mut checks = vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        arrives("QUIC", quic, REFUSED),
        expect(format!("the refusal takes {took:?}"), took < Duration::from_millis(100)),
        arrives("other UDP", BROWSER.asks(HOST, 4000, Type::DGRAM), A),
        arrives("TCP", BROWSER.asks(HOST, 443, Type::STREAM), A),
        all_go(BANK, DIRECT),
    ];
    if has_ipv6() {
        checks.extend([
            goes("IPv6", BROWSER, HOST6, REFUSED),
            arrives("DNS over IPv6", BROWSER.resolves("2001:db8:a::1"), PROXY_DNS),
        ]);
    }
    checks
}

fn hotspot(daemon: &mut Daemon) -> Vec<Check> {
    run("tc qdisc add dev wlan1 clsact");
    let shortcuts = || output("tc filter show dev wlan1 ingress").contains("xes2ray");
    let laptop = |way: &str| {
        let (text, holds) = inside("laptop", || all_go(SYSTEM, way));
        (format!("laptop, {text}"), holds)
    };
    let mut checks = vec![laptop(DIRECT)];

    let result = daemon.start(with(plan(A), json!({ "hotspot": true })));
    checks.extend([
        expect(format!("it changes: {result:?}"), result.is_ok()),
        laptop(A),
        laptop(A),
        arrives(
            "the laptop asks the phone for a name",
            inside("laptop", || SYSTEM.resolves("192.168.43.1")),
            PROXY_DNS,
        ),
        arrives("the laptop asks someone else", inside("laptop", || SYSTEM.resolves(HOST)), PROXY_DNS),
        expect("Android's shortcut is held", shortcuts()),
        all_go(BROWSER, A),
    ]);

    let result = daemon.start(with(plan(A), json!({ "hotspot": true, "quic": false, "ipv6": false })));
    checks.extend([
        expect(format!("it changes: {result:?}"), result.is_ok()),
        arrives("QUIC", inside("laptop", || SYSTEM.asks(HOST, 443, Type::DGRAM)), REFUSED),
        arrives("other UDP", inside("laptop", || SYSTEM.asks(HOST, 4000, Type::DGRAM)), A),
        arrives("TCP", inside("laptop", || SYSTEM.asks(HOST, 80, Type::STREAM)), A),
    ]);
    if has_ipv6() {
        checks.push(arrives("IPv6", inside("laptop", || SYSTEM.asks(HOST6, 80, Type::STREAM)), REFUSED));
    }

    let result = daemon.start(plan(A));
    checks.extend([
        expect(format!("it changes: {result:?}"), result.is_ok()),
        laptop(DIRECT),
        expect("Android's shortcut is free again", !shortcuts()),
    ]);
    checks
}

fn another_server(daemon: &mut Daemon) -> Vec<Check> {
    let before = processes("libxray.so");
    let mut download = Line::open(BROWSER, HOST);
    let began = Instant::now();
    let mut took = Duration::ZERO;
    let ways = meanwhile(BROWSER, || {
        let result = daemon.start(plan(B));
        took = began.elapsed();
        result.unwrap();
    });
    vec![
        expect(format!("it changes in {took:?} in the same process"), processes("libxray.so") == before),
        expect(format!("connections opened during the change: {ways:?}"), ways.keys().all(|way| way == A || way == B)),
        all_go(BROWSER, B),
        arrives("an open connection stays", download.ask(), A),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
        counts(daemon, 1000),
    ]
}

fn another_config(daemon: &mut Daemon) -> Vec<Check> {
    let before = processes("libxray.so");
    let mut config = config(B);
    config["log"]["loglevel"] = "error".into();
    let mut took = Duration::ZERO;
    let ways = meanwhile(BROWSER, || {
        let began = Instant::now();
        let result = daemon.start(with(plan(B), json!({ "config": config })));
        took = began.elapsed();
        result.unwrap();
    });
    vec![
        expect(format!("it changes in {took:?} with a new process"), processes("libxray.so") != before),
        expect("there is only one process", processes("libxray.so").len() == before.len()),
        expect(format!("connections opened during the change: {ways:?}"), ways.keys().all(|way| way == A || way == B)),
        all_go(BROWSER, B),
        expect("back again", daemon.start(plan(A)).is_ok()),
    ]
}

fn bad_config(daemon: &mut Daemon) -> Vec<Check> {
    let mut config = config(B);
    config["outbounds"][0]["protocol"] = "nonsense".into();
    config["dns"] = json!({});
    let result = daemon.start(with(plan(B), json!({ "config": config })));
    vec![
        expect(format!("it says why: {result:?}"), result.is_err_and(|e| e.contains("nonsense"))),
        expect("the old server stays", daemon.status()["name"] == A),
        all_go(BROWSER, A),
    ]
}

fn apps_come_and_go(daemon: &mut Daemon) -> Vec<Check> {
    let mut install = |list: &[(&str, u32)]| {
        packages(list);
        // It does one thing after the other, so with an answer to this it knows about the apps, too.
        let _ = daemon.call("log", Value::Null);
    };
    install(&[("com.browser", BROWSER.uid), ("io.github.gnadgnaoh.xes2ray", 10099)]);
    let gone = all_go(BANK, A);
    install(&[("com.browser", BROWSER.uid), ("com.bank", 10201), ("io.github.gnadgnaoh.xes2ray", 10099)]);
    let back = all_go(App::of(10201), DIRECT);
    install(&PACKAGES);
    vec![gone, back, all_go(BANK, DIRECT), all_go(App::of(10099), DIRECT)]
}

fn another_network(daemon: &mut Daemon) -> Vec<Check> {
    let mut old = Line::open(BROWSER, HOST);
    default_network("wlan0");
    thread::sleep(Duration::from_millis(300));
    let status = daemon.status();
    let checks = vec![
        expect(format!("the status shows it: {status}"), status["interface"] == "wlan0"),
        expect("connections to the server do not stay behind", old.ask() != A),
        all_go(BROWSER, A),
        goes("an app that insists on mobile data", App { mark: EXPLICIT | MOBILE, ..BROWSER }, HOST, DIRECT),
        goes("an app that insists on Wi-Fi", App { mark: EXPLICIT | WIFI, ..BROWSER }, HOST, A),
    ];
    default_network("rmnet0");
    thread::sleep(Duration::from_millis(300));
    checks
}

fn only_on_wifi(daemon: &mut Daemon) -> Vec<Check> {
    // There is no way to make a virtual cable look like Wi-Fi, but every cable counts as one.
    let result = daemon.start(with(plan(A), json!({ "networks": "wifi" })));
    let mut checks = vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        expect("it pauses", daemon.status()["state"] == "paused"),
        all_go(BROWSER, DIRECT),
    ];
    default_network("wlan0");
    thread::sleep(Duration::from_millis(300));
    checks.extend([expect("it goes on", daemon.status()["state"] == "on"), all_go(BROWSER, A)]);
    default_network("rmnet0");
    checks.push(expect("back again", daemon.start(plan(A)).is_ok()));
    checks
}

fn netd_restarts(daemon: &mut Daemon) -> Vec<Check> {
    for tool in ["iptables", "ip6tables"].into_iter().take(families().len()) {
        for chain in ["-t mangle -F OUTPUT", "-t mangle -F INPUT", "-t mangle -F FORWARD", "-F INPUT", "-F FORWARD"] {
            run(&format!("{tool} -w {chain}"));
        }
    }
    netd_starts();
    default_network("rmnet0");
    thread::sleep(Duration::from_millis(400));
    let rules = output("iptables-save -t mangle").matches("-j XES_OUT").count();
    vec![
        expect(format!("{rules} way into our rules"), rules == 1),
        all_go(BROWSER, A),
        expect("still on", daemon.status()["state"] == "on"),
    ]
}

fn xray_crashes(daemon: &mut Daemon) -> Vec<Check> {
    let log = daemon.call("log", json!({ "follow": true })).unwrap();
    let crash = |daemon: &mut Daemon| {
        run(&format!("kill -9 {}", processes("libxray.so")[0]));
        thread::sleep(Duration::from_millis(300));
        daemon.status()
    };
    let first = crash(daemon);
    let mut checks = vec![
        expect("the log tells how it began", log.as_str().unwrap().contains("Xray 26")),
        expect(format!("a new one takes over: {first}"), first["state"] == "on"),
        all_go(BROWSER, A),
        expect(
            "the log goes on",
            daemon.events.iter().any(|event| event["data"].as_str().unwrap().contains("signal: 9")),
        ),
    ];
    crash(daemon);
    let third = crash(daemon);
    checks.extend([
        expect(
            format!("after three times it gives up: {third}"),
            third["state"] == "down" && third["problem"].is_string(),
        ),
        all_go(BROWSER, DIRECT),
    ]);
    let result = daemon.start(with(plan(A), json!({ "strict": true })));
    checks.extend([expect(format!("the user starts it again: {result:?}"), result.is_ok()), all_go(BROWSER, A)]);
    for _ in 0..3 {
        crash(daemon);
    }
    checks.extend([
        all_go(BROWSER, REFUSED),
        all_go(BANK, DIRECT),
        goes("the local network", BROWSER, "10.0.0.1", DIRECT),
    ]);
    thread::sleep(Duration::from_secs(5));
    checks.extend([expect("later it tries again", daemon.status()["state"] == "on"), all_go(BROWSER, A)]);
    checks
}

fn daemon_crashes(daemon: &mut Daemon) -> Vec<Check> {
    let worker = processes("libxes2rayd.so work")[0];
    run(&format!("kill -9 {worker}"));
    let _ = daemon.process.wait();
    *daemon = Daemon::connect();
    vec![
        expect("there is a new one", processes("libxes2rayd.so work")[0] != worker),
        expect(format!("it goes on: {}", daemon.status()), daemon.status()["state"] == "on"),
        expect("the old Xray is gone", processes("libxray.so").len() == 1),
        all_go(BROWSER, A),
    ]
}

fn off_again(daemon: &mut Daemon, untouched: &BTreeSet<String>) -> Vec<Check> {
    let mut line = Line::open(BROWSER, HOST);
    let began = Instant::now();
    let result = daemon.call("stop", Value::Null);
    let took = began.elapsed();
    let left: Vec<_> = traces().symmetric_difference(untouched).cloned().collect();
    let mut checks = vec![
        expect(format!("it stops in {took:?}: {result:?}"), result.is_ok()),
        expect("the status is off", daemon.status()["state"] == "off"),
        all_go(BROWSER, DIRECT),
        expect("connections through the proxy end", line.ask() != A),
        expect(format!("nothing is left behind: {left:?}"), left.is_empty()),
        expect("Xray is gone", processes("libxray.so").is_empty()),
        expect("the daemon stays while the app is open", !processes("libxes2rayd.so work").is_empty()),
    ];
    let _ = daemon.process.kill();
    thread::sleep(Duration::from_secs(6));
    checks.push(expect("then it ends", processes("libxes2rayd.so").is_empty()));
    checks
}

/// What the app would ask for.
fn plan(server: &str) -> Value {
    json!({
        "name": server,
        "config": config(server),
        "apps": ["com.bank"],
        "ipv6": true,
        "quic": true,
        "directPorts": ["5228:5230"],
    })
}

fn with(mut plan: Value, changes: Value) -> Value {
    for (name, value) in changes.as_object().unwrap() {
        plan[name] = value.clone();
    }
    plan
}

/// Shaped like the configs of the app.
fn config(server: &str) -> Value {
    let port = if server == A { 8001 } else { 8002 };
    let sniffing = json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] });
    let tproxy = |tag: &str, listen: &str| {
        json!({
            "tag": tag, "listen": listen, "port": 1, "protocol": "tunnel", "sniffing": sniffing,
            "settings": { "allowedNetwork": "tcp,udp", "followRedirect": true },
            "streamSettings": { "sockopt": { "tproxy": "tproxy" } },
        })
    };
    json!({
        "log": { "loglevel": "warning", "access": "none" },
        "stats": {},
        "policy": { "system": { "statsOutboundUplink": true, "statsOutboundDownlink": true } },
        "api": { "tag": "api", "listen": "/proc/self/cwd/api.sock,0600", "services": ["HandlerService", "RoutingService"] },
        "metrics": { "tag": "metrics" },
        "dns": { "tag": "dns-remote", "hosts": { "xes2ray.test": "10.9.8.7" }, "servers": ["1.1.1.1"] },
        "inbounds": [
            { "tag": "metrics-in", "listen": "/proc/self/cwd/metrics.sock,0600", "protocol": "tunnel",
              "settings": { "address": "127.0.0.1", "port": 80, "network": "tcp" } },
            tproxy("tproxy4", "127.0.0.1"),
            tproxy("tproxy6", "::1"),
        ],
        "outbounds": [
            { "tag": format!("px-{server}"), "protocol": "vless",
              "settings": { "address": SERVER, "port": port, "id": ID, "encryption": "none" } },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
            { "tag": "dns", "protocol": "dns", "settings": { "rules": [
                { "action": "hijack", "qType": "1,28" }, { "action": "return", "qType": "64-65" }, { "action": "direct" }] } },
        ],
        "routing": {
            "balancers": [{ "tag": "proxy", "selector": ["px-"] }],
            "rules": [
                { "inboundTag": ["metrics-in"], "outboundTag": "metrics" },
                { "ip": ["192.0.2.1", "2001:db8::1"], "port": 9, "outboundTag": "block" },
                { "port": 53, "outboundTag": "dns" },
                { "network": "tcp,udp", "balancerTag": "proxy" },
            ],
        },
    })
}

/// Xray only talks to private addresses without encryption.
const SERVER: &str = "10.77.0.1";
const ID: &str = "00000000-0000-4000-8000-000000000001";

/// The proxy server. Each of its two doors has an exit of its own.
fn server_config() -> Value {
    let inbound = |tag: &str, port: u16| {
        json!({ "tag": tag, "listen": SERVER, "port": port, "protocol": "vless",
                "settings": { "clients": [{ "id": ID }], "decryption": "none" } })
    };
    let outbound = |tag: &str, address: &str| {
        // Servers normally refuse to connect to special addresses like those of this test.
        let settings = json!({ "finalRules": [{ "action": "allow" }] });
        json!({ "tag": tag, "protocol": "freedom", "sendThrough": address, "settings": settings })
    };
    let rule = |from: &str, range: &str, to: &str| json!({ "inboundTag": [from], "ip": [range], "outboundTag": to });
    json!({
        "log": { "loglevel": "warning", "access": "none" },
        "inbounds": [inbound(A, 8001), inbound(B, 8002)],
        "outbounds": [
            outbound("a4", "203.0.113.101"), outbound("a6", "2001:db8:ff::101"),
            outbound("b4", "203.0.113.102"), outbound("b6", "2001:db8:ff::102"),
        ],
        "routing": { "rules": [
            rule(A, "0.0.0.0/0", "a4"), rule(A, "::/0", "a6"), rule(B, "0.0.0.0/0", "b4"), rule(B, "::/0", "b6"),
        ] },
    })
}

struct Phone;

impl Phone {
    #[expect(clippy::zombie_processes, reason = "the proxy server ends together with the phone")]
    fn build() {
        run("mount -t sysfs sys /sys");
        fs::create_dir_all("/data").unwrap();
        for private in ["/data", "/run"] {
            run(&format!("mount -t tmpfs phone {private}"));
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
            run(&format!("ip -n {there} link set {other} up"));
        }
        run(&format!("ip -n internet addr add {SERVER}/32 dev lo"));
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
        run6("sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.fwmark_reflect=1");
        netd_starts();
        default_network("rmnet0");

        inside("internet", || {
            for host in [HOST, HOST6, "10.0.0.1", "2001:db8:a::1", "10.1.0.1"] {
                let host: IpAddr = host.parse().unwrap();
                if host.is_ipv6() && !has_ipv6() {
                    continue;
                }
                for port in [80, 443, 5228] {
                    let listener = TcpListener::bind((host, port)).unwrap();
                    thread::spawn(move || {
                        listener.incoming().flatten().for_each(|client| drop(thread::spawn(|| echo(client))))
                    });
                }
                for port in [53, 443, 4000] {
                    let socket = UdpSocket::bind((host, port)).unwrap();
                    thread::spawn(move || {
                        let mut packet = [0; 2000];
                        while let Ok((_, from)) = socket.recv_from(&mut packet) {
                            let _ = socket.send_to(name_of(from.ip()).as_bytes(), from);
                        }
                    });
                }
            }
            let mut xray =
                Command::new(xray()).args(["run", "-c", "stdin:"]).stdin(Stdio::piped()).spawn().expect("Xray");
            xray.stdin.take().unwrap().write_all(server_config().to_string().as_bytes()).unwrap();
        });
    }
}

/// With less than this Xray would wait for more, to find out what kind of traffic it is.
const QUESTION: [u8; 32] = [b'?'; 32];

/// Tells the client who it is, again for each question.
fn echo(mut client: TcpStream) {
    let mut question = QUESTION;
    let Ok(from) = client.peer_addr() else { return };
    while client.read_exact(&mut question).is_ok() {
        if client.write_all(name_of(from.ip()).as_bytes()).is_err() {
            return;
        }
    }
}

fn name_of(address: IpAddr) -> String {
    let text = address.to_string();
    match text.rsplit([':', '.']).next() {
        Some("101") => format!("{A:<8}"),
        Some("102") => format!("{B:<8}"),
        _ => format!("{DIRECT:<8}"),
    }
}

const NETWORKS: [(&str, u32, u32, &str, &str); 2] =
    [("rmnet0", MOBILE, 1005, "10.0.0", "2001:db8:a:"), ("wlan0", WIFI, 1006, "10.1.0", "2001:db8:b:")];

/// The rules of Android 12 and newer, as far as they matter here.
fn netd_starts() {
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
                _ => (format!("{v6}:/64"), format!("{v6}:1")),
            };
            run(&format!("ip {family} route replace {net} dev {interface} table {table}"));
            run(&format!("ip {family} route replace default via {gate} dev {interface} table {table}"));
            run(&format!("ip {family} rule add pref 16000 fwmark {:#x}/0x1ffff iif lo lookup {table}", EXPLICIT | id));
            run(&format!("ip {family} rule add pref 17000 iif lo oif {interface} lookup {table}"));
            run(&format!("ip {family} rule add pref 23000 fwmark {id:#x}/0x1ffff iif lo lookup {table}"));
        }
        run(&format!("ip {family} route replace {local} dev wlan1 table 97"));
        run(&format!("ip {family} rule add pref 20000 fwmark 0x0/0x10000 lookup 97"));
        run(&format!("ip {family} rule add pref 32000 unreachable"));
    }
}

fn default_network(name: &str) {
    let table = NETWORKS.iter().find(|network| network.0 == name).unwrap().2;
    for family in families() {
        for rule in ["pref 21000 iif wlan1", "pref 31000 fwmark 0x0/0xffff iif lo"] {
            let _ =
                Command::new("ip").args([family, "rule", "del"]).args(rule.split(' ')).stderr(Stdio::null()).status();
            run(&format!("ip {family} rule add {rule} lookup {table}"));
        }
    }
}

fn packages(list: &[(&str, u32)]) {
    let line = |(name, uid): &(&str, u32)| format!("{name} {uid} 0 /data/user/0/{name} default none 0 0 1 @null\n");
    fs::write("/data/system/packages.new", list.iter().map(line).collect::<String>()).unwrap();
    fs::rename("/data/system/packages.new", "/data/system/packages.list").unwrap();
}

/// Everything the daemon could leave behind.
fn traces() -> BTreeSet<String> {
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
    for setting in ["tcp_mtu_probing", "tcp_slow_start_after_idle"] {
        let value = fs::read_to_string(format!("/proc/sys/net/ipv4/{setting}")).unwrap_or_default();
        lines.insert(format!("{setting} {}", value.trim()));
    }
    lines
}

#[derive(Clone, Copy)]
struct App {
    uid: u32,
    mark: u32,
}

impl App {
    const fn of(uid: u32) -> Self {
        Self { uid, mark: 0 }
    }

    fn socket(self, to: SocketAddr, kind: Type) -> io::Result<Socket> {
        // As far as the kernel's rules are concerned, a socket belongs to the user who made it.
        unsafe { libc::setfsuid(self.uid) };
        let socket = Socket::new(Domain::for_address(to), kind, None);
        unsafe { libc::setfsuid(0) };
        let socket = socket?;
        if self.mark != 0 {
            socket.set_mark(self.mark)?;
        }
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.connect_timeout(&to.into(), Duration::from_secs(3))?;
        Ok(socket)
    }

    /// Asks a host from where this app's connections come.
    fn asks(self, host: &str, port: u16, kind: Type) -> String {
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

    /// Asks a DNS server for the address of a name that only Xray knows.
    fn resolves(self, server: &str) -> String {
        const NAME: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07xes2ray\x04test\x00\x00\x01\x00\x01";
        let ask = || -> io::Result<String> {
            let mut socket = self.socket(SocketAddr::new(server.parse().unwrap(), 53), Type::DGRAM)?;
            let mut answer = [0; 512];
            socket.write_all(NAME)?;
            let count = socket.read(&mut answer)?;
            Ok(match answer[..count].last_chunk::<4>() {
                Some(address) if count > NAME.len() => IpAddr::from(*address).to_string(),
                _ => String::from_utf8_lossy(&answer[..count]).trim().to_owned(),
            })
        };
        ask().unwrap_or_else(describe)
    }

    /// Whether something on the phone itself answers at `port`.
    fn reaches(self, port: u16) -> bool {
        self.socket(SocketAddr::new("127.0.0.1".parse().unwrap(), port), Type::STREAM).is_ok()
    }
}

fn describe(e: io::Error) -> String {
    match e.kind() {
        // For UDP the kernel says so even before the packet is sent.
        io::ErrorKind::ConnectionRefused | io::ErrorKind::PermissionDenied => REFUSED.into(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => LOST.into(),
        _ => e.to_string(),
    }
}

/// A connection that stays open.
struct Line(io::Result<Socket>);

impl Line {
    fn open(app: App, host: &str) -> Self {
        let mut line = Self(app.socket(SocketAddr::new(host.parse().unwrap(), 80), Type::STREAM));
        line.ask();
        line
    }

    fn ask(&mut self) -> String {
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
}

/// Opens one connection after the other during `action`. Returns which ways they went.
fn meanwhile(app: App, action: impl FnOnce()) -> BTreeMap<String, usize> {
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

/// Processes with `name` in their command line, but not those of the "internet".
fn processes(name: &str) -> Vec<u32> {
    let real_xray = xray().canonicalize().unwrap();
    let mut found: Vec<u32> = fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().to_str()?.parse().ok())
        .filter(|process: &u32| {
            let exe = fs::read_link(format!("/proc/{process}/exe")).unwrap_or_default();
            let line = fs::read(format!("/proc/{process}/cmdline")).unwrap_or_default();
            let line = String::from_utf8_lossy(&line).replace('\0', " ");
            // Xray calls itself just that, and the daemon runs through a link.
            let program = if exe == real_xray { "libxray.so".as_ref() } else { exe.file_name().unwrap_or_default() };
            let arguments = line.split_once(' ').map_or("", |(_, rest)| rest);
            let called = format!("{} {arguments}", program.to_string_lossy());
            called.contains(name) && !line.starts_with(xray().to_str().unwrap())
        })
        .collect();
    found.sort_unstable();
    found
}

type Check = (String, bool);

fn expect(name: impl Into<String>, holds: bool) -> Check {
    (name.into(), holds)
}

fn arrives(name: &str, found: String, way: &str) -> Check {
    (format!("{name}: {found}, should be {way}"), found == way)
}

fn goes(name: &str, app: App, host: &str, way: &str) -> Check {
    let (tcp, udp) = (app.asks(host, 80, Type::STREAM), app.asks(host, 4000, Type::DGRAM));
    (format!("{name}: TCP {tcp}, UDP {udp}, should be {way}"), tcp == way && udp == way)
}

/// Checks every kind of connection that an app can open.
fn all_go(app: App, way: &str) -> Check {
    let mut ways = Vec::new();
    for (host, end) in [(HOST, ""), (HOST6, "6")].into_iter().take(families().len()) {
        ways.push((format!("TCP{end}"), app.asks(host, 80, Type::STREAM)));
        ways.push((format!("UDP{end}"), app.asks(host, 443, Type::DGRAM)));
    }
    let found: Vec<_> = ways.iter().map(|(kind, found)| format!("{kind} {found}")).collect();
    (format!("user {}: {}, should be {way}", app.uid, found.join(", ")), ways.iter().all(|(_, found)| found == way))
}

#[derive(Default)]
struct Test {
    failed: Vec<String>,
}

impl Test {
    fn section(&mut self, name: &str, steps: impl FnOnce() -> Vec<Check>) {
        println!("{name}");
        for (text, holds) in steps() {
            println!("  {} {text}", if holds { "ok  " } else { "FAIL" });
            if !holds {
                self.failed.push(format!("{name}: {text}"));
            }
        }
    }
}

/// The app's side of `su -c "xes2rayd ctl"`.
struct Daemon {
    process: Child,
    input: ChildStdin,
    messages: Receiver<Value>,
    status: Value,
    events: Vec<Value>,
    calls: u64,
}

impl Daemon {
    fn connect() -> Self {
        let directory = Path::new("/data/app/lib");
        if !directory.exists() {
            fs::create_dir_all(directory).unwrap();
            fs::copy(daemon(), directory.join("libxes2rayd.so")).unwrap();
            std::os::unix::fs::symlink(xray(), directory.join("libxray.so")).unwrap();
        }
        let mut process = Command::new(directory.join("libxes2rayd.so"))
            .arg("ctl")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (input, mut output) = (process.stdin.take().unwrap(), process.stdout.take().unwrap());
        let (sender, messages) = mpsc::channel();
        thread::spawn(move || {
            let mut length = [0; 4];
            while output.read_exact(&mut length).is_ok() {
                let mut message = vec![0; u32::from_be_bytes(length) as usize];
                output.read_exact(&mut message).unwrap();
                if sender.send(serde_json::from_slice(&message).unwrap()).is_err() {
                    return;
                }
            }
        });
        let mut daemon = Self { process, input, messages, status: Value::Null, events: Vec::new(), calls: 0 };
        while daemon.status.is_null() {
            daemon.hear(Duration::from_secs(20)).expect("no word from the daemon");
        }
        daemon
    }

    fn hear(&mut self, limit: Duration) -> Option<Value> {
        let message = self.messages.recv_timeout(limit).ok()?;
        if message["event"] == "status" {
            self.status = message["data"].clone();
        } else if !message["event"].is_null() {
            self.events.push(message.clone());
        }
        Some(message)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.calls += 1;
        let text = json!({ "id": self.calls, "method": method, "params": params }).to_string();
        self.input.write_all(&(text.len() as u32).to_be_bytes()).unwrap();
        self.input.write_all(text.as_bytes()).unwrap();
        loop {
            let mut message = self.hear(Duration::from_secs(60)).ok_or("no answer")?;
            if message["id"] == self.calls {
                return match message["error"].as_str() {
                    Some(error) => Err(error.into()),
                    None => Ok(message["result"].take()),
                };
            }
        }
    }

    fn start(&mut self, plan: Value) -> Result<Value, String> {
        self.call("start", plan)
    }

    fn status(&mut self) -> Value {
        while self.hear(Duration::from_millis(20)).is_some() {}
        self.status.clone()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn daemon() -> PathBuf {
    std::env::var_os("XES2RAYD").map_or_else(|| env!("CARGO_BIN_EXE_xes2rayd").into(), PathBuf::from)
}

fn xray() -> PathBuf {
    std::env::var_os("XRAY")
        .map_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../xray/out/host/xray").into(), PathBuf::from)
}

fn has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

fn families() -> &'static [&'static str] {
    if has_ipv6() { &["-4", "-6"] } else { &["-4"] }
}

fn kernel() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").unwrap().trim().to_owned()
}

/// Runs `action` in another network namespace.
fn inside<T: Send>(namespace: &str, action: impl FnOnce() -> T + Send) -> T {
    let namespace = File::open(format!("/run/netns/{namespace}")).unwrap();
    thread::scope(|scope| {
        let run = scope.spawn(move || {
            assert_eq!(
                unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) },
                0,
                "{}",
                io::Error::last_os_error()
            );
            action()
        });
        run.join().unwrap()
    })
}

fn output(command: &str) -> String {
    let mut words = command.split(' ');
    let output = Command::new(words.next().unwrap()).args(words).output().unwrap_or_else(|e| panic!("{command}: {e}"));
    assert!(output.status.success(), "{command}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run(command: &str) {
    output(command);
}

fn run6(command: &str) {
    if has_ipv6() {
        run(command);
    }
}
