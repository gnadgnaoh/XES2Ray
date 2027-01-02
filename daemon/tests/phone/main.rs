//! Runs the daemon, its core and bpf2socks for real, on a phone made of network namespaces with the
//! routing rules that Android's netd sets up. Needs root, `iptables` and programs for this machine:
//!
//!     for part in xray xes2ray-core bpf2socks; do ../$part/build.sh host; done && cargo test --test phone
//!
//! Behind the phone's mobile network and Wi-Fi there is an "internet" where Xray plays the proxy
//! server. A host there tells everyone from which address they came, so each connection shows
//! whether it went through the proxy. Without IPv6 in the kernel only IPv4 is tested.
//!
//! With the name of a mode as argument only this one is tested.
//!
//! BPF programs apply to processes instead of network namespaces, so the phone also has a control
//! group of its own, and everyone else is in another one.

mod app;
mod daemon;
mod netd;
mod other;
mod vpn;
mod world;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

use serde_json::{Value, json};
use socket2::Type;

use app::{ADDRESS, App, Line, Seen, Sniffer, TEXT, closing, fresh_name, meanwhile};
use daemon::{Daemon, breaks_core, processes};
use world::{
    DISTANCE, FAKE_NAME, Groups, Permissions, Phone, QUESTION, QUIC_PORT, REAL_NAME, SERVER, default_network, families,
    freeze_server, has_ipv6, inside, is_since, kernel, leave_network, netd_starts, offers_bbr, output, over_quic,
    packages, renumber, run, server_is_far, share_network, tells_numbers, traces, with_a_fake_name,
};

/// Addresses the proxy server connects from, for the two servers a and b.
const A: &str = "a";
const B: &str = "b";
/// What comes out of the VPN of someone else.
const VPN: &str = "vpn";
const DIRECT: &str = "direct";
const REFUSED: &str = "refused";
const LOST: &str = "lost";
/// Someone else has closed the connection.
const ENDED: &str = "ended";

const HOST: &str = "203.0.113.10";
const HOST6: &str = "2001:db8:ff::10";

/// The proxy server gets through to this host, but not the phone.
const SHIELDED: &str = "203.0.113.11";

/// The other side of the mobile network. Its IPv6 address is a public one.
const NEIGHBOUR: &str = "10.0.0.1";
const NEIGHBOUR6: &str = "2001:db8:a::1";

/// Where the core talks SOCKS.
const HIDDEN: &str = "127.86.0.1";

/// Not an answer of a real DNS server, but the one in the config of the core.
const PROXY_DNS: &str = "10.9.8.7";

const BROWSER: App = App::of(10123);
const BANK: App = App::of(10200);
const SYSTEM: App = App::of(0);
const PACKAGES: [(&str, u32); 3] =
    [("com.bank", BANK.uid), ("io.github.gnadgnaoh.xes2ray", OURS), ("com.google.android.gms", 10212)];

/// The user that our app is.
const OURS: u32 = 10099;

/// Marks that Android puts on sockets.
const EXPLICIT: u32 = 1 << 16;
const PROTECTED: u32 = 1 << 17;
const MOBILE: u32 = 100;
const WIFI: u32 = 101;
/// The number that the mobile network gets the next time.
const LATER: u32 = 102;

/// The user that the core is.
const CORE_USER: u32 = 1842;

/// How connections get from the apps to the core. There is a phone for each.
const MODES: [&str; 5] = ["tproxy", "redirect", "tun", "bpf2socks", "vpn"];
const MODE: &str = "PHONE_MODE";

/// Names of the only sections that shall run, with commas in between.
const PARTS: &str = "PHONE_PARTS";

/// The program that carries the connections. What only tells it something runs for a moment and does not count.
const CORE: &str = "libxes2ray-core.so run -c";

fn mode() -> &'static str {
    static NAME: LazyLock<String> = LazyLock::new(|| env::var(MODE).unwrap());
    &NAME
}

fn bridge() -> bool {
    mode() == "bpf2socks"
}

fn in_vpn() -> bool {
    mode() == "vpn"
}

/// Whether the core reads the packets of a device.
fn has_device() -> bool {
    mode() == "tun" || in_vpn()
}

/// The program between the kernel and the core, if this phone needs it.
const HELPER: &str = "bpf2socks";

/// Whether there is as much of it as there has to be.
fn helper_is_right() -> bool {
    processes(HELPER).len() == usize::from(bridge())
}

fn main() -> ExitCode {
    if let Ok(app) = env::var(other::APP) {
        other::carry(&app);
    }
    if unsafe { libc::geteuid() } != 0 {
        println!("skipped: only root can build a phone");
        return ExitCode::SUCCESS;
    }
    if env::var_os(MODE).is_none() {
        let good = match env::args().nth(1) {
            Some(mode) => in_a_world_of_its_own(&mode, |test| test.status().unwrap().success()),
            None => all_at_once(),
        };
        return if good { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    // Without this the phone would outlive a test that gets cancelled.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    Phone::build();
    if in_vpn() {
        vpn::serve();
    }
    let mut test = Test { daemon: Daemon::connect(), failed: Vec::new(), mistakes: HashSet::new() };
    everything(&mut test);
    println!("\n{} on Linux {}", if test.failed.is_empty() { "all good" } else { "FAILED" }, kernel());
    for name in &test.failed {
        println!("  {name}");
    }
    if test.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn all_at_once() -> bool {
    let test = |mode| in_a_world_of_its_own(mode, |test| test.output().unwrap());
    let mut good = true;
    // More of them would only wait for each other.
    for modes in MODES.chunks(3) {
        let phones: Vec<_> = modes.iter().map(|&mode| (mode, thread::spawn(move || test(mode)))).collect();
        for (mode, phone) in phones {
            let output = phone.join().unwrap();
            let (text, errors) = (String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            println!("== {mode} ==\n{text}{errors}");
            good &= output.status.success();
        }
    }
    good
}

/// Prepares this test for a mode. It is PID 1 there, so that nothing can stay behind.
fn in_a_world_of_its_own<T>(mode: &str, run: impl FnOnce(&mut Command) -> T) -> T {
    let groups = Groups::new(mode);
    let mut command = Command::new("unshare");
    command.args(["--net", "--mount", "--pid", "--fork", "--mount-proc"]);
    command.arg(env::current_exe().unwrap()).env(MODE, mode);
    command.envs(groups.iter().map(|groups| (Groups::VARIABLE, &groups.0)));
    run(&mut command)
}

fn everything(test: &mut Test) {
    let untouched = traces();
    test.section("off", |daemon| {
        vec![expect("a new daemon does nothing", daemon.status()["state"] == "off"), all_go(BROWSER, DIRECT)]
    });
    let start = if in_vpn() && !vpn::is_possible() {
        Err("this kernel cannot tell apps apart, unless it is one of Android".into())
    } else {
        test.daemon.start(plan(A))
    };
    if let Some(why) = start.err().filter(|why| why.contains("this kernel ")) {
        println!("  skipped: {why}");
        let can_skip = env::var_os("CI").is_none();
        test.section("not possible", |_| vec![expect("that is fine here", can_skip), all_go(BROWSER, DIRECT)]);
        return test.section("off again", |daemon| off_again(daemon, &untouched));
    }
    let _ = test.daemon.call("stop", Value::Null);
    test.section("on", on);
    if in_vpn() {
        test.section("DNS", |_| dns_in_vpn());
        test.section("private DNS", private_dns_in_vpn);
        test.section("the user says no", user_says_no);
    } else {
        test.section("DNS", |_| dns());
        test.section("private DNS", private_dns);
        test.section("apps close connections", apps_close_connections);
        test.section("hotspot", hotspot);
        test.section("apps come and go", apps_come_and_go);
        test.section("netd restarts", netd_restarts);
        test.section("notifications", notifications);
    }
    test.section("many calls at once", |_| many_calls());
    test.section("only some apps", only_some_apps);
    test.section("without QUIC and IPv6", without_quic_and_ipv6);
    test.section("another server", another_server);
    test.section("the server is dead", server_is_dead);
    test.section("servers stand in for each other", servers_stand_in);
    test.section("only the server can be reached", only_the_server);
    test.section("a config that the core does not know", bad_config);
    test.section("a plan of an older version", old_plan);
    test.section("a server over QUIC", server_over_quic);
    test.section("a fake name", fake_name);
    test.section("another config", another_config);
    test.section("another network", another_network);
    if !in_vpn() {
        test.section("another network with the same address", same_address);
    }
    test.section("only on Wi-Fi", only_on_wifi);
    test.section("another server for a SIM card", server_for_sim_card);
    if !in_vpn() {
        test.section("Android does not know the SIM card yet", sim_card_is_unknown);
        test.section("another SIM card", another_sim_card);
        test.section("the server of a SIM card is dead", server_of_sim_card_is_dead);
        test.section("hotspot with another server for a SIM card", hotspot_of_sim_card);
        test.section("the same server with another rule", same_server_elsewhere);
    }
    test.section("the core crashes", core_crashes);
    if bridge() {
        test.section(&format!("{HELPER} crashes"), helper_crashes);
    }
    if !in_vpn() {
        if vpn::is_possible() {
            test.section("the VPN of another app", |daemon| other_vpn(daemon, other::Kind::App));
            let mut kinds = vec![other::Kind::App, other::Kind::OtherApp];
            if other::has_wireguard() {
                test.section("WireGuard in the kernel", |daemon| other_vpn(daemon, other::Kind::Kernel));
                kinds.push(other::Kind::Kernel);
            } else {
                println!("skipped: this machine has no WireGuard");
            }
            test.section("VPNs come and go", |daemon| vpns_come_and_go(daemon, &kinds));
        } else {
            println!("skipped: on this kernel nobody can have a VPN for some of the apps");
        }
        test.section("other modes", other_modes);
    }
    test.section("the daemon crashes", daemon_crashes);
    if !in_vpn() {
        test.section("the daemon comes back without a core", core_does_not_come_back);
    }
    if in_vpn() {
        test.section("the app ends", service_ends);
    }
    test.section("the log", log_tells_everything);
    test.section("off again", |daemon| off_again(daemon, &untouched));
}

fn on(daemon: &mut Daemon) -> Vec<Check> {
    let began = Instant::now();
    let result = daemon.start(plan(A));
    let took = began.elapsed();
    let status = daemon.status();
    // No VPN can change what Android sees of the network below it. It tests private DNS inside the VPN.
    let tested = if in_vpn() { DIRECT } else { A };
    let mut checks = vec![
        expect(format!("it starts in {took:?}: {result:?}"), result.is_ok()),
        expect(format!("the status is on: {status}"), status["state"] == "on" && status["problem"].is_null()),
        expect("the network is known", status["interface"] == "rmnet0" && status["kind"] == "mobile"),
        // For a VPN Android does all of this.
        expect("IPv6 works if the kernel has it", status["withoutIpv6"].is_null() == (has_ipv6() || in_vpn())),
        all_go(BROWSER, A),
        all_go(BROWSER, A),
        all_go(BANK, DIRECT),
        goes("a system service", SYSTEM, HOST, A),
        // bpf2socks does not know about these.
        goes("a VPN app's own connection", App { mark: PROTECTED, ..BROWSER }, HOST, if bridge() { A } else { DIRECT }),
        arrives("Android's test of the network", tester(MOBILE).asks(HOST, 80, Type::STREAM), tested),
        arrives("the same over TLS", tester(MOBILE).asks(HOST, 443, Type::STREAM), tested),
        goes("the local network", BROWSER, NEIGHBOUR, DIRECT),
        expect("connections to the server use BBR if there is one", uses_bbr() == offers_bbr()),
        arrives("push messages", BROWSER.asks(HOST, 5228, Type::STREAM), DIRECT),
        arrives("packets without a connection", BROWSER.sends(HOST, 4000), A),
        no_port("the port of the core looks closed", || BROWSER.finds_port("127.0.0.1")),
        no_port("also from outside", || inside("internet", || SYSTEM.finds_port("10.0.0.2"))),
        no_port("its port for SOCKS as well", || BROWSER.finds_port(HIDDEN)),
        counts(daemon, 50),
    ];
    if !in_vpn() {
        // Android does not let apps leave a VPN.
        checks.extend([
            goes("an app that insists on Wi-Fi", App { mark: EXPLICIT | WIFI, ..BROWSER }, HOST, DIRECT),
            goes("an app that insists on the default network", App { mark: EXPLICIT | MOBILE, ..BROWSER }, HOST, A),
        ]);
    }
    if has_ipv6() {
        checks.push(goes("the local network over IPv6", BROWSER, NEIGHBOUR6, DIRECT));
    }
    checks
}

fn uses_bbr() -> bool {
    output(&format!("ss -tinH dst {SERVER}")).contains("bbr")
}

fn no_port(name: &str, find: impl FnOnce() -> Option<u16>) -> Check {
    let found = find();
    (format!("{name}: {found:?}"), found.is_none())
}

fn counts(daemon: &mut Daemon, least: u64) -> Check {
    let traffic = daemon.call("traffic", Value::Null);
    let enough = traffic.as_ref().is_ok_and(|traffic| traffic["down"].as_u64() > Some(least));
    expect(format!("the core counts traffic: {traffic:?}"), enough)
}

fn dns() -> Vec<Check> {
    let netd = App { mark: EXPLICIT | PROTECTED | MOBILE, ..App::of(0) };
    // Soon after a DNS query an app may get the same port, which the core still remembers.
    let next = App { port: 45678, ..BROWSER };
    let mut checks = vec![
        arrives("the system asks for an app", netd.resolves("10.0.0.1"), PROXY_DNS),
        arrives("an app asks by itself", BROWSER.resolves("10.0.0.1"), PROXY_DNS),
        arrives("an excluded app asks by itself", BANK.resolves("10.0.0.1"), DIRECT),
        arrives("a name on the internet", netd.looks_up(&fresh_name(), ADDRESS, "10.0.0.1"), A),
        // The core only looks for addresses itself.
        arrives("something else about it", netd.looks_up(&fresh_name(), TEXT, "10.0.0.1"), DIRECT),
        arrives("an app asks from a port", next.resolves("10.0.0.1"), PROXY_DNS),
        arrives("the port is used for something else", (soon(), next.asks(HOST, 4000, Type::DGRAM)).1, A),
        arrives(
            "the system asks on Wi-Fi",
            App { mark: EXPLICIT | PROTECTED | WIFI, ..netd }.resolves("10.1.0.1"),
            DIRECT,
        ),
    ];
    if has_ipv6() {
        checks.push(arrives("the system asks over IPv6", netd.resolves("2001:db8:a::1"), PROXY_DNS));
    }
    // The core would ask Android for them, and so itself.
    for name in ["printer", "nas.lan", "a.localdomain", "a.internal", "a.example", "a.invalid", "fritz.box"] {
        checks.push(arrives(&format!("{name} is something nearby"), netd.looks_up(name, ADDRESS, "10.0.0.1"), DIRECT));
    }
    checks
}

/// The core is the only DNS server that a VPN has.
fn dns_in_vpn() -> Vec<Check> {
    let began = Instant::now();
    let answer = BROWSER.resolves(vpn::DNS);
    let took = began.elapsed();
    vec![
        arrives("an app asks", answer, PROXY_DNS),
        expect(format!("that takes {took:?}"), took < Duration::from_millis(200)),
        arrives("an app asks someone else", BROWSER.resolves(HOST), PROXY_DNS),
        arrives("a name on the internet", BROWSER.looks_up(&fresh_name(), ADDRESS, vpn::DNS), A),
        arrives("something else about it", BROWSER.looks_up(&fresh_name(), TEXT, vpn::DNS), A),
        arrives("an excluded app asks the network", BANK.resolves("10.0.0.1"), DIRECT),
    ]
}

/// The user has chosen a provider that only the proxy gets through to. The proxy itself does not know the
/// address of its server.
fn private_dns(daemon: &mut Daemon) -> Vec<Check> {
    let name = || netd::finds(&fresh_name());
    let stop = |daemon: &mut Daemon| daemon.call("stop", Value::Null).unwrap();
    let silent = |daemon: &mut Daemon| daemon.status()["silentProvider"].as_str().map(String::from);

    let asks = |app: App, host, port, kind| app.asks(host, port, kind);
    let netd = App { mark: EXPLICIT | PROTECTED | MOBILE, ..App::of(0) };
    let began = Instant::now();
    let refused = asks(netd, NEIGHBOUR, 853, Type::STREAM);
    let took = began.elapsed();
    let mut checks = vec![
        expect(
            format!("in the automatic mode Android hears a no after {took:?}: {refused}"),
            took < Duration::from_secs(1),
        ),
        // Otherwise it would wait for answers over QUIC that get lost.
        arrives("the system does not use QUIC", asks(netd, HOST, 443, Type::DGRAM), if bridge() { A } else { REFUSED }),
    ];

    stop(daemon);
    netd::use_provider(Some(netd::FRIENDLY));
    checks.push(arrives("without the proxy there are no names", name(), "nothing"));
    // It would only find out after a minute or two that nobody answers there, and then do without the provider.
    let began = Instant::now();
    let early = thread::spawn(move || (netd.waits_for(SHIELDED, netd::DNS_OVER_TLS), began.elapsed()));
    let mut open = Line::silent(netd, netd::DNS_OVER_TLS);
    let on_wifi = App { mark: EXPLICIT | PROTECTED | WIFI, patience: Duration::from_millis(500), ..netd };
    let mut elsewhere = Line::silent(on_wifi, netd::DNS_OVER_TLS);
    let phone = App { mark: EXPLICIT | WIFI, ..App::of(1001) };
    let call = thread::spawn(move || phone.asks(SHIELDED, 5060, Type::STREAM));
    // The kernel only remembers these, and before Linux 6.1 it lets nobody end them.
    (0..20).for_each(|_| drop(Line::silent(netd, netd::DNS_OVER_TLS)));
    let result = daemon.start(plan("named"));
    let (end, took) = early.join().unwrap();
    let ends = end == ENDED || end == REFUSED;
    // Older kernels do not end the connections of others.
    if is_since(4, 5) {
        checks.push(expect(format!("what Android has tried without the proxy ends after {took:?}: {end}"), ends));
        checks.push(expect("so does what was open", open.ends()));
    }
    checks.push(expect("a try in another network goes on", !elsewhere.ends()));
    checks.push(arrives("so does a call that waits for an answer there", call.join().unwrap(), LOST));
    let began = Instant::now();
    checks.extend([
        expect(format!("the proxy starts: {result:?}"), result.is_ok()),
        all_go(BROWSER, A),
        // For a moment there is no private DNS, and they do so without it.
        expect("apps find names", eventually(|| netd::is_strict() && name() == A && netd::is_strict())),
        expect(format!("that takes {:?}", began.elapsed()), began.elapsed() < Duration::from_secs(8)),
        expect("the app does not hear of any trouble", silent(daemon).is_none()),
        // The provider has told where that is, and the server need not know the name.
        arrives("a website", BROWSER.visits("only.the.provider.knows.it", HOST), A),
        arrives(
            "where the core asks for names",
            asks(BROWSER, "127.86.0.1", netd::hidden_port().unwrap(), Type::DGRAM),
            REFUSED,
        ),
    ]);

    netd::LOSES_ANSWERS.store(true, Ordering::Relaxed);
    let began = Instant::now();
    checks.extend([
        arrives("answers of the network get lost", BROWSER.asks(HOST, 80, Type::STREAM), A),
        expect(format!("that takes {:?}", began.elapsed()), began.elapsed() < Duration::from_secs(2)),
        all_go(BROWSER, A),
    ]);
    stop(daemon);
    daemon.start(plan("named")).unwrap();
    checks.push(expect(
        "a new daemon waits for them",
        eventually(|| BROWSER.asks(HOST, 80, Type::STREAM) == A && BROWSER.asks(HOST, 80, Type::STREAM) == A),
    ));
    netd::LOSES_ANSWERS.store(false, Ordering::Relaxed);

    netd::loses_provider();
    let mut hangs = Line::silent(netd, netd::DNS_OVER_TLS).says(&netd::hello(netd::SILENT));
    checks.extend([
        arrives("Android does not notice that the provider is back", name(), "nothing"),
        expect("the user chooses the server again", daemon.start(plan("named")).is_ok()),
        expect("that makes Android start over", eventually(|| netd::is_strict() && name() == A && netd::is_strict())),
        expect("a try from before that does not go on", !is_since(4, 5) || hangs.ends()),
    ]);

    stop(daemon);
    netd::use_provider(Some(netd::SILENT));
    let tries = netd::tries();
    daemon.start(plan("named")).unwrap();
    let heard = eventually(|| silent(daemon).as_deref() == Some(netd::SILENT));
    checks.extend([
        expect("the app hears about a provider that does not answer", heard),
        expect("nobody has disturbed Android because of that", netd::tries() == tries),
        all_go(BROWSER, A),
    ]);
    stop(daemon);
    checks.extend([
        expect("then Android starts over without the proxy", eventually(|| netd::tries() > tries)),
        expect("private DNS is on again", netd::is_strict()),
        expect("there is no trouble while it is off", silent(daemon).is_none()),
    ]);

    netd::use_provider(Some(netd::FRIENDLY));
    daemon.start(plan("named")).unwrap();
    let between = eventually(|| !netd::is_strict());
    let is_kept = netd::is_kept();
    run(&format!("kill -9 {}", processes(worker())[0]));
    checks.extend([
        expect("a crash comes while private DNS is off", between && !netd::is_strict()),
        expect("it is switched on all the same", eventually(netd::is_strict)),
        expect("until then there is a note about it", is_kept && eventually(|| !netd::is_kept())),
    ]);
    netd::use_provider(None);
    let _ = daemon.process.wait();
    *daemon = Daemon::connect();
    stop(daemon);
    netd::doubts();
    checks.extend([
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
        expect("Android looks at the network again without private DNS, too", eventually(netd::works)),
    ]);
    checks
}

/// Only Android itself could switch private DNS off and on, but the app knows how things are.
fn private_dns_in_vpn(daemon: &mut Daemon) -> Vec<Check> {
    let mobile = |daemon: &mut Daemon, dns: &[&str], silent| {
        daemon.hears_from_android("rmnet0", dns, silent);
        daemon.status()["silentProvider"].as_str().map(String::from)
    };
    let before = processes(CORE);
    let heard = mobile(daemon, &[NEIGHBOUR], None);
    let mut checks = vec![
        expect("the app says that Android does not find names", heard.is_none()),
        expect("the core has nobody to ask any more, so there is a new one", processes(CORE) != before),
        all_go(BROWSER, A),
    ];
    let result = daemon.start(plan("named"));
    let (before, vpn) = (processes(CORE), vpn::device());
    let heard = mobile(daemon, &[NEIGHBOUR, HOST], Some(netd::SILENT));
    checks.extend([
        expect(format!("the server is found by its name: {result:?}"), result.is_ok()),
        all_go(BROWSER, A),
        expect("the provider does not answer", heard.as_deref() == Some(netd::SILENT)),
        expect("that does not disturb anybody", processes(CORE) == before && vpn::device() == vpn),
    ]);
    let result = daemon.start(plan(B));
    checks.extend([
        expect(format!("the user tries another server: {result:?}"), result.is_ok()),
        expect("in another VPN Android asks it at once", vpn::device() != vpn),
        expect("nobody knows yet whether it answers", daemon.status()["silentProvider"].is_null()),
        all_go(BROWSER, B),
    ]);
    mobile(daemon, &[], None);
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

fn user_says_no(daemon: &mut Daemon) -> Vec<Check> {
    daemon.call("stop", Value::Null).unwrap();
    vpn::ALLOWED.store(false, Ordering::Relaxed);
    let result = daemon.start(plan(A));
    let mut checks = vec![
        expect(format!("the app hears about it: {result:?}"), result.is_err_and(|e| e.contains("not allowed"))),
        expect("it is off", daemon.status()["state"] == "off"),
        all_go(BROWSER, DIRECT),
    ];
    vpn::ALLOWED.store(true, Ordering::Relaxed);
    checks.extend([expect("then the user says yes", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// bpf2socks takes a moment to notice that an app has closed a port.
fn soon() {
    thread::sleep(Duration::from_millis(20));
}

/// The kernel speaks for apps that have closed their end. If that does not go to the core, it tells the
/// host the address of the phone, and the core waits for it in vain.
fn apps_close_connections(daemon: &mut Daemon) -> Vec<Check> {
    let all_end = |name| {
        // Behind a device nobody says goodbye to a connection that was closing when the core was replaced,
        // and with an older kernel neither after a crash. The kernel forgets it after a minute or two.
        // The daemon closes the connection of its own test at once, and the core resets it at the same time. One of
        // some thousand times the kernel does not notice that, also without any rules.
        let is_forgotten = |line: &String| {
            has_device() && line.ends_with(" 05 0")
                || !is_since(4, 5) && line.ends_with(" 09 0")
                || line.ends_with(":0009 05 0")
        };
        let left = || closing().into_iter().filter(|line| !is_forgotten(line)).collect::<Vec<_>>();
        let end = eventually(|| left().is_empty());
        expect(format!("{name}: {:?}", left()), end)
    };
    let mut checks = vec![all_end("earlier connections end")];
    let mut sniffer = Sniffer::new();
    checks.push(all_go(BROWSER, A));
    for host in [HOST, HOST6].into_iter().take(families().len()) {
        let question = BROWSER.socket(SocketAddr::new(host.parse().unwrap(), 4000), Type::DGRAM);
        checks.push(expect("nobody waits for the answer", question.unwrap().write_all(&QUESTION).is_ok()));
    }
    let line = Line::open(BROWSER, 80, Type::STREAM);
    let result = daemon.start(with(plan(A), json!({ "quic": false })));
    drop(line);
    checks.extend([
        expect(format!("the rules change in between: {result:?}"), result.is_ok()),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_end("no connection is left half open"),
        expect(format!("nothing has gone straight to the host: {:?}", sniffer.strays()), sniffer.strays().is_empty()),
    ]);
    checks
}

/// None of them gets what belongs to another one.
fn many_calls() -> Vec<Check> {
    const PORTS: &str = "/proc/sys/net/ipv4/ip_local_port_range";
    let usual = fs::read_to_string(PORTS).unwrap();
    // With so few of them the kernel would often pick the same one twice, if somebody allowed that.
    fs::write(PORTS, "40000 40511").unwrap();
    let mut calls: Vec<_> = (0..100).map(|_| Line::open(BROWSER, 4000, Type::DGRAM)).collect();
    let mut ways = BTreeMap::<_, usize>::new();
    for call in &mut calls {
        *ways.entry(call.ask()).or_default() += 1;
    }
    fs::write(PORTS, usual).unwrap();
    vec![expect(format!("they go this way: {ways:?}"), ways.keys().eq([A]))]
}

fn only_some_apps(daemon: &mut Daemon) -> Vec<Check> {
    let result = daemon.start(with(plan(A), json!({ "onlyApps": true })));
    vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        all_go(BANK, A),
        all_go(BROWSER, DIRECT),
        // bpf2socks cannot tell it from the system asking DNS servers for an app.
        goes("a system service", SYSTEM, HOST, if bridge() { A } else { DIRECT }),
    ]
}

/// What becomes of UDP at the port of QUIC when that is switched off. The firewall can say no at once, but
/// otherwise only the core is left to do something about it.
fn no_quic() -> &'static str {
    if bridge() || in_vpn() { LOST } else { REFUSED }
}

fn without_quic_and_ipv6(daemon: &mut Daemon) -> Vec<Check> {
    let result = daemon.start(plan(CAREFUL));
    let began = Instant::now();
    let quic = BROWSER.asks(HOST, 443, Type::DGRAM);
    let took = began.elapsed();
    let mut checks = vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        arrives("QUIC", quic, no_quic()),
        expect(format!("that takes {took:?}"), no_quic() == LOST || took < Duration::from_millis(100)),
        // It turns to TCP when it hears that there is no QUIC. The core says that in its language.
        arrives("a browser", BROWSER.says_hello(HOST), REFUSED),
        arrives("other UDP", BROWSER.asks(HOST, 4000, Type::DGRAM), A),
        arrives("TCP", BROWSER.asks(HOST, 443, Type::STREAM), A),
        all_go(BANK, DIRECT),
    ];
    if has_ipv6() {
        checks.push(goes("IPv6", BROWSER, HOST6, REFUSED));
        if !in_vpn() {
            checks.push(arrives("DNS over IPv6", BROWSER.resolves("2001:db8:a::1"), PROXY_DNS));
        }
    }
    checks
}

/// The plan for a phone that shares its connection.
fn shared(name: &str) -> Value {
    let mut plan = with(plan(name), json!({ "hotspot": true }));
    for inbound in plan["config"]["inbounds"].as_array_mut().unwrap() {
        if inbound["tag"] == "redirect4" {
            inbound["listen"] = "0.0.0.0".into();
        }
    }
    plan
}

fn hotspot(daemon: &mut Daemon) -> Vec<Check> {
    // The place for Android's shortcut. Kernels before 4.5 do not have it.
    let place = "qdisc replace dev wlan1 clsact".split(' ');
    let possible = Command::new("tc").args(place).stderr(Stdio::null()).status().unwrap().success();
    let shortcuts = || possible && output("tc filter show dev wlan1 ingress").contains("xes2ray");
    let laptop = |way: &str| {
        let (text, holds) = inside("laptop", || all_go(SYSTEM, way));
        (format!("laptop, {text}"), holds)
    };
    let mut checks = vec![laptop(DIRECT)];

    let result = daemon.start(shared(A));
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
        expect("Android's shortcut is held", shortcuts() == possible),
        all_go(BROWSER, A),
        no_port("our ports look closed to it", || inside("laptop", || SYSTEM.finds_port("192.168.43.1"))),
        no_port("and to apps", || BROWSER.finds_port("192.168.43.1")),
    ]);
    if let Some(permissions) = Permissions::open() {
        // Since Android 17 it needs the first one for that. The others are for loopback since Android 18.
        let ours = permissions.of(CORE_USER);
        checks.push(expect(format!("the core may talk with neighbours: {ours:#b}"), ours == 0b011_0001));
        let others = permissions.of(Permissions::NEIGHBOUR);
        checks.push(expect("nobody else may do more or less than before", others == Permissions::FEW));
        // Android ends when it finds one that is not its own.
        let keys = permissions.keys();
        checks.push(expect(format!("there are only Android's keys: {keys:?}"), keys == [Permissions::SHARED]));
        permissions.forget();
    }
    if has_ipv6() {
        checks.extend([
            no_port("also over IPv6", || inside("laptop", || SYSTEM.finds_port("2001:db8:43::1"))),
            no_port("and to apps", || BROWSER.finds_port("2001:db8:43::1")),
        ]);
    }

    // Some carriers want the hotspot to use a network of its own. Android's DNS server uses that one, too.
    move_to(daemon, "wlan0");
    share_network("rmnet0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "wlan0");
    let name = || inside("laptop", || SYSTEM.resolves("192.168.43.1"));
    checks.extend([
        expect("with a network of its own the laptop asks the phone for a name", eventually(|| name() == PROXY_DNS)),
        laptop(A),
    ]);
    if let Some(permissions) = Permissions::open() {
        let keys = permissions.keys();
        checks.push(expect(format!("no key comes back that Android has removed: {keys:?}"), keys.is_empty()));
        permissions.remember();
    }
    move_to(daemon, "rmnet0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    if let Some(permissions) = Permissions::open() {
        let may = eventually(|| permissions.of(CORE_USER) == 0b011_0001);
        checks.push(expect("the core may talk with neighbours when Android has the key again", may));
    }

    let result = daemon.start(shared(CAREFUL));
    checks.extend([
        expect(format!("it changes: {result:?}"), result.is_ok()),
        arrives("QUIC", inside("laptop", || SYSTEM.asks(HOST, 443, Type::DGRAM)), no_quic()),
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
    daemon.start(plan(A)).unwrap();
    eventually(|| processes(CORE).len() == 1);
    let before = processes(CORE);
    let mut download = Line::open(BROWSER, 80, Type::STREAM);
    let mut call = Line::open(BROWSER, 4000, Type::DGRAM);
    let mut took = Duration::ZERO;
    let ways = meanwhile(BROWSER, || {
        let began = Instant::now();
        let result = daemon.start(plan(B));
        took = began.elapsed();
        result.unwrap();
    });
    vec![
        expect(format!("it changes in {took:?} in the same process"), processes(CORE) == before),
        expect(format!("connections opened during the change: {ways:?}"), ways.keys().all(|way| way == A || way == B)),
        all_go(BROWSER, B),
        arrives("an open connection has time to finish", download.ask(), A),
        expect("then it is closed", eventually(|| download.ask() != A)),
        arrives("a call goes on", call.keep_asking(), B),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
        counts(daemon, 1000),
    ]
}

/// People choose another server because the one they have does not work.
fn server_is_dead(daemon: &mut Daemon) -> Vec<Check> {
    let dns = if in_vpn() { vpn::DNS } else { "10.0.0.1" };
    let name = || BROWSER.looks_up(&fresh_name(), ADDRESS, dns);
    // The last answers may still come through the other one.
    let mut checks = vec![expect("names are found", eventually(|| name() == A))];
    freeze_server(true);
    checks.push(arrives("nobody answers", BROWSER.asks(HOST, 80, Type::STREAM), LOST));
    let result = daemon.start(plan(B));
    let began = Instant::now();
    let works = eventually(|| name() == B);
    let took = began.elapsed();
    checks.extend([
        expect(format!("another server: {result:?}"), result.is_ok()),
        expect(format!("names are found after {took:?}"), works && took < Duration::from_secs(4)),
        all_go(BROWSER, B),
    ]);
    freeze_server(false);
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// If a server does not answer, another one takes its place, and nobody has to ask for that.
fn servers_stand_in(daemon: &mut Daemon) -> Vec<Check> {
    let mut pair = plan("pair");
    let settings = json!({ "url": format!("http://{HOST}/"), "back": 3 });
    pair["config"]["routing"]["balancers"][0]["strategy"]["settings"] = settings;
    let way = || BROWSER.asks(HOST, 80, Type::STREAM);
    let used = |daemon: &mut Daemon| daemon.call("traffic", Value::Null).unwrap()["server"].take();
    let result = daemon.start(pair.clone());
    let mut checks = vec![expect(format!("it starts: {result:?}"), result.is_ok()), all_go(BROWSER, A)];
    checks.push(expect("the app hears which one is in use", used(daemon) == A));

    freeze_server(true);
    let began = Instant::now();
    let moves = eventually(|| way() == B);
    checks.extend([
        expect(format!("another one is in use after {:?}", began.elapsed()), moves),
        expect("the app hears about it", used(daemon) == B),
        all_go(BROWSER, B),
        arrives("a name", BROWSER.looks_up(&fresh_name(), ADDRESS, if in_vpn() { vpn::DNS } else { "10.0.0.1" }), B),
    ]);

    // Another setting may need another process, which does not have to find out again either.
    let before = processes(CORE);
    pair["config"]["log"]["loglevel"] = "info".into();
    let result = daemon.start(pair.clone());
    checks.extend([
        expect(format!("a new process takes over: {result:?}"), result.is_ok() && processes(CORE) != before),
        all_go(BROWSER, B),
    ]);
    if has_ipv6() && !in_vpn() {
        leave_network("-4");
        daemon.catch_up();
        thread::sleep(Duration::from_millis(600));
    }
    move_to(daemon, "wlan0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "wlan0");
    checks.push(all_go(BROWSER, B));
    freeze_server(false);
    checks.push(expect("the first one is back", eventually(|| way() == A)));

    // Where the phone has been before, it need not find out again who works there.
    freeze_server(true);
    move_to(daemon, "rmnet0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    checks.push(all_go(BROWSER, B));
    freeze_server(false);
    checks.push(expect("the first one is back here, too", eventually(|| way() == A)));

    // A change of one server does not disturb those who use the other.
    let mut download = Line::open(BROWSER, 80, Type::STREAM);
    pair["config"]["outbounds"][1]["settings"]["email"] = "b@lab".into();
    let before = processes(CORE);
    let result = daemon.start(pair);
    thread::sleep(Duration::from_secs(2));
    checks.extend([
        expect(format!("one of them changes: {result:?}"), result.is_ok() && processes(CORE) == before),
        arrives("an open connection goes on", download.ask(), A),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
    ]);
    checks
}

fn another_config(daemon: &mut Daemon) -> Vec<Check> {
    let before = processes(CORE);
    let mut config = config(B);
    config["log"]["loglevel"] = "error".into();
    let mut download = Line::open(BROWSER, 80, Type::STREAM);
    let mut call = Line::open(BROWSER, 4000, Type::DGRAM);
    let mut took = Duration::ZERO;
    let ways = meanwhile(BROWSER, || {
        let began = Instant::now();
        let result = daemon.start(with(plan(B), json!({ "config": config })));
        took = began.elapsed();
        result.unwrap();
    });
    let mut checks = vec![expect(format!("it changes in {took:?} with a new process"), processes(CORE) != before)];
    // Only one process can read the packets of a device, so the old one ends first.
    if !has_device() {
        checks.extend([
            expect(
                format!("connections opened during the change: {ways:?}"),
                ways.keys().all(|way| way == A || way == B),
            ),
            arrives("an open connection has time to finish", download.ask(), A),
        ]);
    }
    checks.extend([
        all_go(BROWSER, B),
        expect("then the old process is gone", eventually(|| processes(CORE).len() == 1)),
        expect(format!("and so is the connection: {}", download.ask()), download.ask() != A),
        arrives("a call goes on", call.keep_asking(), B),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
    ]);
    checks
}

/// That is how it is with SIM cards that only have data for one place. What goes directly has to notice it.
fn only_the_server(daemon: &mut Daemon) -> Vec<Check> {
    let mut checks = Vec::new();
    // Either there is no connection at all, or one in which nothing gets through.
    for lost in ["--syn", "--tcp-flags PSH PSH"] {
        // A core that has not seen that before.
        daemon.call("stop", Value::Null).unwrap();
        daemon.start(plan(A)).unwrap();
        let firewall = |change: &str| {
            let rule = format!("iptables -w {change} INPUT -s 10.0.0.2 -p tcp --dport 5228 {lost} -j DROP");
            inside("internet", || run(&rule));
        };
        firewall("-A");
        let asks = |patience| {
            let app = App { patience: Duration::from_secs(patience), ..BROWSER };
            app.asks(HOST, 5228, Type::STREAM)
        };
        checks.push(arrives(&format!("push messages find the other way ({lost})"), asks(10), A));
        checks.push(arrives("then they take it at once", asks(1), A));
        checks.push(all_go(BROWSER, A));
        firewall("-D");
    }
    daemon.call("stop", Value::Null).unwrap();
    daemon.start(plan(A)).unwrap();
    checks.push(arrives("everything is as before", BROWSER.asks(HOST, 5228, Type::STREAM), DIRECT));
    checks
}

/// The daemon goes on with one of these after an update, until somebody opens the app.
fn old_plan(daemon: &mut Daemon) -> Vec<Check> {
    let old = with(plan(B), json!({ "core": "xray" }));
    let mut plans = vec![old.clone()];
    if has_device() {
        // Another program read the packets, or another core did.
        let ways =
            [("socks", json!({ "auth": "noauth", "udp": true })), ("tun", json!({ "name": "tun0", "MTU": 1500 }))];
        plans = ways
            .into_iter()
            .map(|(way, settings)| {
                let mut old = old.clone();
                let entrance = &mut old["config"]["inbounds"][0];
                let sniffing = entrance["sniffing"].take();
                *entrance = json!({ "tag": way, "protocol": way, "settings": settings, "sniffing": sniffing });
                old
            })
            .collect();
        if !in_vpn() {
            // That was a mode of its own.
            plans[0]["mode"] = "tun2socks".into();
        }
    }
    let mut checks = Vec::new();
    for old in plans {
        let result = daemon.start(old);
        checks.extend([
            expect(format!("it works: {result:?}"), result.is_ok()),
            all_go(BROWSER, B),
            expect("back again", daemon.start(plan(A)).is_ok()),
            all_go(BROWSER, A),
        ]);
    }
    checks
}

/// It speaks HTTP/3 at the port where the phone keeps apps from using QUIC.
fn server_over_quic(daemon: &mut Daemon) -> Vec<Check> {
    let mut config = config(A);
    config["outbounds"][0]["settings"]["port"] = QUIC_PORT.into();
    let sockets = config["outbounds"][0]["streamSettings"]["sockopt"].take();
    config["outbounds"][0]["streamSettings"] = with(over_quic(), json!({ "sockopt": sockets }));
    let result = daemon.start(with(plan(A), json!({ "config": config })));
    // Where nobody can close connections over UDP, the core only finds out when someone needs one of them. All
    // kernels of Android 8 can do that, also older ones than this.
    let can_close = is_since(4, 9);
    let patience = if can_close { BROWSER.patience } else { Duration::from_secs(20) };
    let mut old = Line::open(App { patience, ..BROWSER }, 80, Type::STREAM);
    let mut checks = vec![
        expect(format!("it works: {result:?}"), result.is_ok()),
        all_go(BROWSER, A),
        arrives("a name", BROWSER.looks_up(&fresh_name(), ADDRESS, if in_vpn() { vpn::DNS } else { "10.0.0.1" }), A),
        expect("it is QUIC", output("ss -unH state established").contains(&format!("{SERVER}:{QUIC_PORT}"))),
        many_calls().remove(0),
    ];
    move_to(daemon, "wlan0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "wlan0");
    let ends = if can_close { old.ends() } else { old.ask() != LOST };
    checks.extend([expect("connections do not stay behind", ends), all_go(BROWSER, A)]);
    move_to(daemon, "rmnet0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    checks.extend([all_go(BROWSER, A), expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// All ways to have others read another name first, over TCP and QUIC. Each one has to look right on the way to the
/// server, and the server must not make anything of it.
fn fake_name(daemon: &mut Daemon) -> Vec<Check> {
    let none = || json!({});
    let ways = [
        (false, "sequence", none()),
        (false, "timestamp", none()),
        (false, "md5", none()),
        (false, "ack", none()),
        (false, "checksum", none()),
        (false, "datanoack", none()),
        (false, "ttl", none()),
        (false, "ttl", json!({ "ttl": 5 })),
        // This one gets there, and the core has to notice that.
        (false, "ttl", json!({ "ttl": DISTANCE + 5 })),
        (true, "ttl", none()),
        (true, "ttl", json!({ "ttl": 5, "count": 3 })),
        (true, "checksum", none()),
        (true, "full", json!({ "count": 2, "delay": 20 })),
    ];
    server_is_far(true);
    let mut checks = Vec::new();
    for (is_quic, way, more) in ways {
        checks.extend(one_fake_name(daemon, is_quic, way, &more));
    }
    server_is_far(false);
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

fn one_fake_name(daemon: &mut Daemon, is_quic: bool, way: &str, more: &Value) -> Vec<Check> {
    // Without the rights of root nobody can make a whole packet, and then the real name does not go out either. For one
    // of TCP the kernel also has to tell the numbers in it.
    let is_too_old = !is_quic && !is_since(4, 6);
    let is_possible = !is_too_old && (matches!(way, "ttl" | "full") || !in_vpn() && (is_quic || tells_numbers()));
    let hops = more["ttl"].as_u64().map(|hops| hops as u8);
    let is_too_far = hops.is_some_and(|hops| hops >= DISTANCE);
    let title = format!("{} by {way} {more}", if is_quic { "QUIC" } else { "TLS" });
    let mut config = config(A);
    config["outbounds"][0]["settings"]["port"] = QUIC_PORT.into();
    let sockets = config["outbounds"][0]["streamSettings"]["sockopt"].take();
    config["outbounds"][0]["streamSettings"] =
        with(with_a_fake_name(is_quic, way, more.clone()), json!({ "sockopt": sockets }));
    let home = Path::new(if in_vpn() { vpn::HOME } else { "/data/adb/xes2ray" });
    let all = || fs::read_to_string(home.join("core.txt")).unwrap_or_default();
    let before = all();
    let (seen, checks) = Sniffer::new().for_server(|| {
        let result = daemon.start(with(plan(A), json!({ "config": config })));
        let mut checks = vec![expect(format!("{title}: it starts: {result:?}"), result.is_ok())];
        checks.push(if is_possible {
            // It may have to find out first how far the server is.
            let began = Instant::now();
            let (text, holds) = all_go(App { patience: Duration::from_secs(10), ..BROWSER }, A);
            (format!("{text}, after {:?}", began.elapsed()), holds)
        } else {
            let answer = BROWSER.asks(HOST, 80, Type::STREAM);
            expect(format!("nothing gets through: {answer}"), answer != A && answer != DIRECT)
        });

        let mut words = vec![match (is_possible, is_quic) {
            (false, _) if is_too_old => "this kernel is too old, it does not tell enough about a connection".to_owned(),
            (false, _) => format!("a fake name by {way} is not possible here"),
            (true, false) => format!("was shown as {FAKE_NAME} after "),
            (true, true) => format!("has heard of {FAKE_NAME} first, by {way}"),
        }];
        if is_too_far && is_possible {
            words.push("has got the fake name, so there is another connection".to_owned());
        }
        if way == "full" {
            words.push("answers to the fake name".to_owned());
        }
        // The core may have begun a new file in between.
        let log = || all().strip_prefix(before.as_str()).map_or_else(all, str::to_owned);
        for words in words {
            checks.push(expect(format!("the core says: {words}"), eventually(|| log().contains(&words))));
        }
        let complaints =
            ["does not get through this network", "every fake name reaches", "too near", "nothing after a fake"];
        let complaints: Vec<_> = complaints.into_iter().filter(|words| log().contains(words)).collect();
        checks.push(expect(format!("no complaints: {complaints:?}"), complaints.is_empty()));

        checks
    });
    let mut checks = checks;
    let ports: BTreeSet<u16> = seen.iter().map(|packet| packet.port).collect();
    let lines = ports.iter().map(|port| seen.iter().filter(|packet| packet.port == *port).collect::<Vec<_>>());
    // The core before this one may still say goodbye.
    let lines: Vec<_> = lines.filter(|line| !is_quic || line.iter().any(|packet| packet.is_first())).collect();
    if !is_possible {
        let is_silent = !seen.iter().any(|packet| if is_quic { packet.is_first() } else { packet.names(REAL_NAME) });
        checks.push(expect("nobody reads the real name", is_silent));
        return checks;
    }
    // A router finds out by itself where the way of a packet ends.
    let ends_early = |packet: &Seen| match hops {
        Some(hops) if !is_too_far => packet.hops == hops,
        _ => packet.hops < DISTANCE,
    };
    if is_quic {
        let count = more["count"].as_u64().unwrap_or(1) as usize;
        for line in &lines {
            let is_fake = |packet: &&&Seen| {
                let looks_right = match way {
                    "ttl" => ends_early(packet),
                    "checksum" => packet.is_broken,
                    _ => packet.hops >= DISTANCE && !packet.is_broken,
                };
                looks_right && packet.data.len() >= 1200 && packet.data == line[0].data
            };
            let number = line.iter().take_while(is_fake).count();
            let total = line.iter().filter(is_fake).count();
            let text = format!("{number} of {total} fake ones come first, of {}", line.len());
            checks.push(expect(text, number == count && total == count));
        }
        // Whoever gives up early only gets to the fake ones.
        let goes_on = lines.iter().any(|line| line.len() > count);
        checks.push(expect("there is a connection", goes_on));
        return checks;
    }
    let mut good = 0;
    for line in &lines {
        let Some(at) = line.iter().position(|packet| packet.names(FAKE_NAME) || packet.names(REAL_NAME)) else {
            continue;
        };
        let (fake, rest) = (line[at], &line[at + 1..]);
        checks.push(expect("the fake name comes first", at == 0 && fake.names(FAKE_NAME) && !fake.names(REAL_NAME)));
        // Another connection has begun if the server got it.
        let Some(real) = rest.iter().find(|packet| !packet.names(FAKE_NAME)) else { continue };
        let is_right = match way {
            "sequence" => {
                let behind = real.place.wrapping_sub(fake.place);
                behind >= fake.data.len() as u32 && behind < (1 << 31)
            }
            "timestamp" => fake.options.contains(&8) && fake.place == real.place,
            "md5" => fake.options.contains(&19) && !real.options.contains(&19) && fake.place == real.place,
            "ack" => real.confirmed.wrapping_sub(fake.confirmed) >= 1 << 23 && fake.place == real.place,
            "checksum" => fake.is_broken && !real.is_broken && fake.place == real.place,
            "datanoack" => fake.flags & 0x10 == 0 && real.flags & 0x10 != 0 && fake.place == real.place,
            _ => (ends_early(fake) || is_too_far) && real.hops > DISTANCE + 5,
        };
        checks.push(expect(format!("it looks right, with {} hops and then {}", fake.hops, real.hops), is_right));
        good += usize::from(is_right);
    }
    checks.push(expect(format!("{good} of {} connections were like that", lines.len()), good > 0));
    checks
}

fn bad_config(daemon: &mut Daemon) -> Vec<Check> {
    let mut config = config(B);
    config["outbounds"][0]["protocol"] = "nonsense".into();
    config["dns"] = json!({});
    let result = format!("{:?}", daemon.start(with(plan(B), json!({ "config": config }))));
    vec![
        expect(format!("it says why: {result}"), result.contains("XES2Ray Core") && result.contains("nonsense")),
        expect("the old server stays", daemon.status()["plan"] == plan(A)["id"]),
        all_go(BROWSER, A),
    ]
}

fn apps_come_and_go(daemon: &mut Daemon) -> Vec<Check> {
    let mut install = |list: &[(&str, u32)]| {
        packages(list);
        daemon.catch_up();
    };
    install(&[("com.browser", BROWSER.uid), ("io.github.gnadgnaoh.xes2ray", 10099)]);
    let gone = all_go(BANK, A);
    install(&[("com.browser", BROWSER.uid), ("com.bank", 10201), ("io.github.gnadgnaoh.xes2ray", 10099)]);
    let back = all_go(App::of(10201), DIRECT);
    install(&PACKAGES);
    vec![gone, back, all_go(BANK, DIRECT), all_go(App::of(10099), DIRECT)]
}

/// The part of Android that looks whether there is a way to the internet through `network`.
fn tester(network: u32) -> App {
    App { mark: EXPLICIT | PROTECTED | network, ..App::of(1073) }
}

/// The phone gets another default network. Only root notices by itself.
fn move_to(daemon: &mut Daemon, network: &str) {
    default_network(network);
    if in_vpn() {
        daemon.use_network(network);
    }
}

fn another_network(daemon: &mut Daemon) -> Vec<Check> {
    let mut old = Line::open(BROWSER, 80, Type::STREAM);
    let mut push = Line::open(BROWSER, 5228, Type::STREAM);
    let mut call = Line::open(BROWSER, 4000, Type::DGRAM);
    let on_wifi = App { mark: EXPLICIT | WIFI, ..BROWSER };
    let mut camera = Line::open(on_wifi, 80, Type::STREAM);
    // Android looks at a network as soon as the phone has joined it.
    let android = App { patience: Duration::from_secs(20), ..on_wifi };
    let test = thread::spawn(move || android.asks(SHIELDED, 80, Type::STREAM));
    soon();
    move_to(daemon, "wlan0");
    let status = daemon.wait_for(|daemon| daemon.status()["interface"] == "wlan0");
    let mut checks = vec![
        expect(format!("the status shows it: {status}"), status["interface"] == "wlan0"),
        expect("connections to the server do not stay behind", old.ends()),
        arrives("a call goes on", call.keep_asking(), A),
        all_go(BROWSER, A),
        arrives("a name", BROWSER.looks_up(&fresh_name(), ADDRESS, if in_vpn() { vpn::DNS } else { "10.1.0.1" }), A),
    ];
    checks.extend([
        expect("connections past the proxy do not stay behind either", push.ends()),
        arrives("push messages", BROWSER.asks(HOST, 5228, Type::STREAM), DIRECT),
    ]);
    if !in_vpn() {
        // The core leaves these to the DNS server that was asked. bpf2socks takes turns with a few connections.
        let netd = App { mark: EXPLICIT | PROTECTED | WIFI, ..App::of(0) };
        checks
            .extend((0..8).map(|_| arrives("something nearby", netd.looks_up("nas.lan", ADDRESS, "10.1.0.1"), DIRECT)));
        checks.extend([
            goes("an app that insists on mobile data", App { mark: EXPLICIT | MOBILE, ..BROWSER }, HOST, DIRECT),
            goes("an app that insists on Wi-Fi", on_wifi, HOST, A),
            arrives("one that was there before", camera.ask(), DIRECT),
            // Otherwise nobody could log in there.
            arrives(
                "Android's test of Wi-Fi",
                tester(WIFI).asks(HOST, 80, Type::STREAM),
                if bridge() { A } else { DIRECT },
            ),
            android_test(&test.join().unwrap()),
        ]);
    }
    move_to(daemon, "rmnet0");
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    checks.push(all_go(BROWSER, A));
    checks
}

/// The mobile network has gone and comes back. Android leads nothing that belongs to the old one there.
fn same_address(daemon: &mut Daemon) -> Vec<Check> {
    // Like connections of the core that go to a server.
    let core = |mark| App { mark, ..App::of(CORE_USER) };
    let open = |mark, kind| Line::to(NEIGHBOUR, core(mark), if kind == Type::STREAM { 80 } else { 4000 }, kind);
    let (mut old, mut old_quic) = (open(MOBILE, Type::STREAM), open(MOBILE, Type::DGRAM));
    let (mut free, mut free_quic) = (open(0, Type::STREAM), open(0, Type::DGRAM));
    renumber("rmnet0", MOBILE, LATER);
    // Older kernels cannot end any, so there the core starts again.
    let mut checks = vec![expect("connections to the server do not stay behind", !is_since(4, 5) || old.ends())];
    // These do not tell which ones belong to it, or cannot end the last kind.
    if is_since(4, 9) {
        checks.extend([
            expect("neither do those over UDP", old_quic.ends()),
            arrives("others go on", free.ask(), DIRECT),
            arrives("also over UDP", free_quic.ask(), DIRECT),
        ]);
    }
    let mut goes_on = || {
        // The daemon waits until nothing changes any more, and then it may need a new core.
        thread::sleep(Duration::from_millis(600));
        [expect("the proxy is on", eventually(|| daemon.status()["state"] == "on")), all_go(BROWSER, A)]
    };
    checks.extend(goes_on());
    renumber("rmnet0", LATER, MOBILE);
    checks.extend(goes_on());
    checks
}

/// If it is refused, Android soon tries again. A connection can only get a new destination as long as the
/// kernel has not seen anything of it.
fn android_test(way: &str) -> Check {
    let ways: &[&str] = match mode() {
        "redirect" => &[A, REFUSED, ENDED],
        _ if bridge() => &[REFUSED, ENDED],
        _ => &[A, ENDED],
    };
    (format!("Android's test of the network: {way}, should be one of {ways:?}"), ways.contains(&way))
}

/// Server b is for the SIM card, and a for all other networks.
fn server_for_sim_card(daemon: &mut Daemon) -> Vec<Check> {
    // The last test has only just come back to this network.
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    let special = plan("special");
    let result = daemon.start(special.clone());
    let status = daemon.status();
    let mut checks = vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        expect(format!("the app hears about it: {}", status["server"]), status["server"] == "b"),
        expect("it is the plan of the app", status["plan"] == special["id"]),
        all_go(BROWSER, B),
    ];
    for (network, server, way) in [("wlan0", "a", A), ("rmnet0", "b", B), ("wlan0", "a", A), ("rmnet0", "b", B)] {
        move_to(daemon, network);
        let began = Instant::now();
        let status = daemon.wait_for(|daemon| daemon.status()["server"] == server);
        checks.push(expect(format!("{server} on {network} after {:?}", began.elapsed()), status["state"] == "on"));
        checks.push(all_go(BROWSER, way));
        checks.push(expect("one core", eventually(|| processes(CORE).len() == 1)));
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// Server b is for the SIM card. Maybe nothing may get past it there.
fn for_sim_card(only: bool) -> Value {
    let mut special = plan("special");
    for name in ["only", "strict"] {
        special["specials"][0][name] = only.into();
    }
    special
}

/// This is how it is when the phone has just started.
fn sim_card_is_unknown(daemon: &mut Daemon) -> Vec<Check> {
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    let mut checks = Vec::new();
    for (plan, server, way) in [(for_sim_card(true), "none", REFUSED), (for_sim_card(false), "a", A)] {
        daemon.call("stop", Value::Null).unwrap();
        netd::knows_cards(false);
        // The one from before remembers the cards.
        run(&format!("kill -9 {}", processes(worker())[0]));
        let _ = daemon.process.wait();
        *daemon = Daemon::connect();
        let result = daemon.start(plan);
        let status = daemon.status();
        let waits = status["state"] == "down" && status["problem"].as_str().is_some_and(|why| why.contains("SIM card"));
        checks.extend([
            expect(format!("it starts: {result:?}"), result.is_ok()),
            expect(format!("the app hears about it: {status}"), waits == (way == REFUSED)),
            expect(format!("until then {server} is used"), waits || status["server"] == server),
            all_go(BROWSER, way),
            all_go(BANK, DIRECT),
        ]);
        netd::knows_cards(true);
        let began = Instant::now();
        let status = daemon.wait_for(|daemon| daemon.status()["server"] == "b" && daemon.status()["state"] == "on");
        checks.extend([
            expect(format!("it finds out after {:?}: {status}", began.elapsed()), status["server"] == "b"),
            expect("nothing is wrong any more", status["state"] == "on" && status["problem"].is_null()),
            all_go(BROWSER, B),
        ]);
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// The user chooses the other SIM card for mobile data, and later this one again.
fn another_sim_card(daemon: &mut Daemon) -> Vec<Check> {
    let result = daemon.start(for_sim_card(true));
    let mut checks = vec![expect(format!("it changes: {result:?}"), result.is_ok()), all_go(BROWSER, B)];
    let mut numbers = [MOBILE, LATER];
    let (first, second) = ((netd::FIRST_CARD, "a", A), (netd::SECOND_CARD, "b", B));
    for ((card, server, way), hangs) in [(first, false), (second, false), (first, true), (second, true)] {
        if hangs {
            netd::hangs(true);
        }
        netd::use_card(card);
        renumber("rmnet0", numbers[0], numbers[1]);
        numbers.reverse();
        let began = Instant::now();
        if hangs {
            // It neither waits for Android nor lets anyone take the wrong way.
            let is_down = eventually(|| daemon.status()["state"] == "down");
            let took = began.elapsed();
            checks.push(expect(format!("it is down after {took:?}"), is_down && took < Duration::from_millis(4500)));
            checks.push(all_go(BROWSER, REFUSED));
            netd::hangs(false);
        }
        let status = daemon.wait_for(|daemon| {
            let status = daemon.status();
            status["state"] == "on" && status["server"] == server
        });
        checks.push(expect(format!("{server} after {:?}: {status}", began.elapsed()), status["server"] == server));
        checks.push(all_go(BROWSER, way));
        checks.push(expect("one core", eventually(|| processes(CORE).len() == 1)));
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// Neither the usual server nor the direct way takes its place.
fn server_of_sim_card_is_dead(daemon: &mut Daemon) -> Vec<Check> {
    let mut special = with(plan(B), json!({ "specials": for_sim_card(true)["specials"].clone() }));
    special["specials"][0] = with(special["specials"][0].take(), json!({ "name": "a", "config": config(A) }));
    let result = daemon.start(special);
    let mut checks = vec![expect(format!("it changes: {result:?}"), result.is_ok()), all_go(BROWSER, A)];
    freeze_server(true);
    checks.extend([
        arrives("nobody answers", BROWSER.asks(HOST, 80, Type::STREAM), LOST),
        arrives("nor over UDP", BROWSER.asks(HOST, 4000, Type::DGRAM), LOST),
        all_go(BANK, DIRECT),
    ]);
    move_to(daemon, "wlan0");
    daemon.wait_for(|daemon| daemon.status()["server"] == "b");
    checks.push(all_go(BROWSER, B));
    freeze_server(false);
    move_to(daemon, "rmnet0");
    daemon.wait_for(|daemon| daemon.status()["server"] == "a");
    checks.extend([all_go(BROWSER, A), expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

fn hotspot_of_sim_card(daemon: &mut Daemon) -> Vec<Check> {
    let laptop = |way: &str| {
        let (text, holds) = inside("laptop", || all_go(SYSTEM, way));
        (format!("laptop, {text}"), holds)
    };
    let mut special = shared("special");
    // What the hotspot needs is the same for both.
    for name in ["only", "strict"] {
        special["specials"][0][name] = true.into();
    }
    special["specials"][0]["config"] = shared(B)["config"].take();
    let result = daemon.start(special);
    let mut checks = vec![expect(format!("it changes: {result:?}"), result.is_ok()), laptop(B), all_go(BROWSER, B)];
    for (network, server, way) in [("wlan0", "a", A), ("rmnet0", "b", B)] {
        move_to(daemon, network);
        daemon.wait_for(|daemon| daemon.status()["server"] == server);
        checks.extend([laptop(way), all_go(BROWSER, way)]);
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), laptop(DIRECT), all_go(BROWSER, A)]);
    checks
}

/// Only a detail is different in the network of the SIM card. Still nothing may stay in the old network.
fn same_server_elsewhere(daemon: &mut Daemon) -> Vec<Check> {
    let mut special = for_sim_card(true);
    special["specials"][0]["config"] = config(A);
    let result = daemon.start(special);
    let mut checks = vec![expect(format!("it changes: {result:?}"), result.is_ok()), all_go(BROWSER, A)];
    // The one from before may still finish what it has begun.
    checks.push(expect("one core", eventually(|| processes(CORE).len() == 1)));
    let core = processes(CORE);
    for network in ["wlan0", "rmnet0"] {
        let mut old = Line::open(BROWSER, 80, Type::STREAM);
        checks.push(arrives("a connection", old.ask(), A));
        move_to(daemon, network);
        daemon.wait_for(|daemon| daemon.status()["interface"] == network);
        checks.push(expect(format!("on {network} connections to the server do not stay behind"), old.ends()));
        checks.push(all_go(BROWSER, A));
    }
    // Older kernels cannot end connections, so there the core starts again.
    checks.push(expect("the core goes on", !is_since(4, 9) || processes(CORE) == core));
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// Someone else has a VPN for all apps.
fn other_vpn(daemon: &mut Daemon, kind: other::Kind) -> Vec<Check> {
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    // The app only mentions what is not the usual way.
    let together = |name, way: &str| match way {
        "through" => plan(name),
        way => with(plan(name), json!({ "together": way })),
    };
    // Networks without the proxy are as if there were none, and a VPN may already be there before it goes on.
    let paused = || with(plan(A), json!({ "networks": "wifi" }));
    // With bpf2socks, that VPN would connect directly until it opens another socket.
    let result = daemon.start(if bridge() { together(A, "through") } else { paused() });
    let other = other::Vpn::open(kind);
    let status = daemon.wait_for(|daemon| daemon.status()["otherVpn"] == other::NAME);
    let mut checks = vec![
        expect(format!("it changes: {result:?}"), result.is_ok()),
        expect(format!("the app hears about it: {status}"), status["otherVpn"] == other::NAME),
        expect("the network is the one below", status["interface"] == "rmnet0" && status["kind"] == "mobile"),
    ];
    // What this VPN sends before there are rules for it goes directly. Now and then the kernel refuses the first packet
    // after that. Real ones begin by greeting their server, and do so again if there is no answer.
    let greets = || assert!(eventually(|| BANK.asks(HOST, 4000, Type::DGRAM) == VPN), "the VPN does not work");
    greets();
    let system = App { mark: EXPLICIT | PROTECTED | other::NETWORK, ..SYSTEM };
    let begins = |result: Result<Value, String>| assert!(result.is_ok(), "it does not change: {result:?}");
    let mut all = |what: &str, app, excluded, way: &str| {
        // Nobody remembers for long which way a connection went before.
        checks.push(all_go(BROWSER, app));
        checks.push(all_go(BANK, excluded));
        checks.push(arrives(&format!("{what}: what the VPN sends"), other.comes_from(), way));
    };
    // Bpf2socks takes the connections of apps before they get to the VPN, and does not see those of the kernel.
    let sent = if bridge() && kind == other::Kind::App { A } else { DIRECT };
    let (app, through, yielded) = if bridge() { (A, sent, sent) } else { (VPN, A, DIRECT) };
    if !bridge() {
        all("paused", VPN, VPN, DIRECT);
    }
    begins(daemon.start(together(A, "through")));
    greets();
    all("through the proxy", app, VPN, through);
    for network in ["wlan0", "rmnet0"] {
        move_to(daemon, network);
        daemon.wait_for(|daemon| daemon.status()["interface"] == network);
        all(network, app, VPN, through);
    }
    begins(daemon.start(together("named", "through")));
    all("a server with a name", app, VPN, through);
    begins(daemon.start(together(A, "yield")));
    all("past the proxy", app, VPN, yielded);
    if !bridge() {
        // Nobody remembers what applied before the pause.
        begins(daemon.start(paused()));
        all("paused again", VPN, VPN, DIRECT);
        move_to(daemon, "wlan0");
        daemon.wait_for(|daemon| daemon.status()["state"] == "on");
        greets();
        all("on again", app, VPN, through);
        move_to(daemon, "rmnet0");
        daemon.wait_for(|daemon| daemon.status()["state"] == "paused");
        all("paused on the way", VPN, VPN, DIRECT);
    }
    begins(daemon.start(together(A, "before")));
    all("the proxy comes first", A, VPN, sent);
    if !bridge() {
        checks.push(arrives("the system asks for names", system.looks_up(&fresh_name(), ADDRESS, HOST), A));
        begins(daemon.start(together(A, "through")));
        checks.push(arrives("then in the VPN", system.looks_up(&fresh_name(), ADDRESS, HOST), VPN));
    }

    let mut special = together("special", "yield");
    for name in ["only", "strict"] {
        special["specials"][0][name] = true.into();
    }
    let result = daemon.start(special);
    let status = daemon.status();
    checks.push(expect(format!("the SIM card is known: {result:?} {}", status["server"]), status["server"] == "b"));
    if !bridge() {
        checks.push(arrives("nothing gets past its server", BROWSER.asks(HOST, 80, Type::STREAM), LOST));
    }
    begins(daemon.start(together(A, "through")));
    drop(other);
    let status = daemon.wait_for(|daemon| daemon.status()["otherVpn"].is_null());
    checks.extend([
        expect("the VPN is gone", status["otherVpn"].is_null()),
        all_go(BROWSER, A),
        all_go(BANK, DIRECT),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
    ]);
    checks
}

/// Other VPNs are there now and then, and also when the daemon starts.
fn vpns_come_and_go(daemon: &mut Daemon, kinds: &[other::Kind]) -> Vec<Check> {
    daemon.wait_for(|daemon| daemon.status()["interface"] == "rmnet0");
    let through = |plan| if bridge() { with(plan, json!({ "together": "through" })) } else { plan };
    let mut checks = vec![expect("it changes", daemon.start(through(shared(A))).is_ok())];
    // Like someone who is not in the VPN.
    let game = App::of(10150);
    let laptop = || {
        let (text, holds) = inside("laptop", || all_go(SYSTEM, A));
        (format!("laptop, {text}"), holds)
    };
    for (round, &kind) in kinds.iter().chain(kinds).enumerate() {
        // The second time it is only for one app.
        let few = round >= kinds.len();
        let users = if few { (BROWSER.uid, BROWSER.uid) } else { other::EVERYONE };
        let mut other = other::Vpn::open_for(kind, users);
        let status = daemon.wait_for(|daemon| daemon.status()["otherVpn"] == other::NAME);
        checks.push(expect(format!("number {round}, for {users:?}: {status}"), status["otherVpn"] == other::NAME));
        let in_kernel = kind == other::Kind::Kernel;
        // Bpf2socks takes the connections of apps before they get to the VPN, and does not see those of the kernel.
        let app = if bridge() { A } else { VPN };
        let sent = if bridge() && in_kernel { DIRECT } else { A };
        let checks_all = |checks: &mut Vec<Check>, other: &other::Vpn| {
            // The first packet may get lost.
            let greets = eventually(|| BROWSER.asks(HOST, 4000, Type::DGRAM) == app);
            checks.extend([
                expect("there is an answer", greets),
                all_go(BROWSER, app),
                all_go(BANK, if few { DIRECT } else { VPN }),
                all_go(game, if few { A } else { app }),
                laptop(),
            ]);
            if app == VPN {
                checks.push(arrives("what the VPN sends", other.comes_from(), sent));
            }
        };
        checks_all(&mut checks, &other);
        run(&format!("kill -9 {}", processes(worker())[0]));
        let _ = daemon.process.wait();
        *daemon = Daemon::connect();
        let status = daemon.wait_for(|daemon| daemon.status()["state"] == "on");
        checks.push(expect(format!("the next daemon finds it, too: {status}"), status["otherVpn"] == other::NAME));
        if bridge() && !in_kernel {
            // The connection of the VPN itself went through the last bpf2socks and is over, as those of all apps are.
            // An app makes a new one then.
            drop(other);
            daemon.wait_for(|daemon| daemon.status()["otherVpn"].is_null());
            other = other::Vpn::open_for(kind, users);
            let status = daemon.wait_for(|daemon| daemon.status()["otherVpn"] == other::NAME);
            checks.push(expect(format!("the VPN is back: {status}"), status["otherVpn"] == other::NAME));
        }
        checks_all(&mut checks, &other);
        drop(other);
        let status = daemon.wait_for(|daemon| daemon.status()["otherVpn"].is_null());
        checks.extend([
            expect("it is gone", status["otherVpn"].is_null()),
            all_go(BROWSER, A),
            all_go(BANK, DIRECT),
            laptop(),
        ]);
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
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
    move_to(daemon, "wlan0");
    let status = daemon.wait_for(|daemon| daemon.status()["state"] == "on");
    checks.extend([expect("it goes on", status["state"] == "on"), all_go(BROWSER, A)]);
    move_to(daemon, "rmnet0");
    checks.push(expect("back again", daemon.start(plan(A)).is_ok()));
    checks
}

/// The server ends connections for notifications that are silent for a while. The daemon has to find that out, and then
/// Play services have to say something in time.
fn notifications(daemon: &mut Daemon) -> Vec<Check> {
    // The usual plan leads these connections past the proxy.
    let through = plan(A).to_string().replace("5228", "5299").replace("5230", "5299");
    let result = daemon.start(serde_json::from_str(&through).unwrap());
    let mut checks = vec![expect(format!("it changes: {result:?}"), result.is_ok())];
    for _ in 0..2 {
        let mut line = Line::open(BROWSER, 5228, Type::STREAM);
        let began = Instant::now();
        while !line.ends() && began.elapsed() < 2 * world::SILENCE {
            thread::sleep(Duration::from_millis(100));
        }
        let took = began.elapsed();
        checks.push(expect(
            format!("silence ends it after {took:?}"),
            took > world::SILENCE && took < 2 * world::SILENCE,
        ));
    }
    let mut line = Line::open(BROWSER, 5228, Type::STREAM);
    let (began, mut seen) = (Instant::now(), netd::beats());
    let before = seen;
    while began.elapsed() < world::SILENCE * 3 / 2 {
        thread::sleep(Duration::from_millis(100));
        if netd::beats() > seen {
            seen = netd::beats();
            line.ask();
        }
    }
    checks.extend([
        expect(format!("{} beats", seen - before), seen > before),
        arrives("the connection is still there", line.ask(), A),
        expect("back again", daemon.start(plan(A)).is_ok()),
    ]);
    checks
}

fn netd_restarts(daemon: &mut Daemon) -> Vec<Check> {
    netd_starts();
    default_network("rmnet0");
    let rules = || output("iptables-save -t mangle").matches("-j XES_OUT").count();
    let status = daemon.wait_for(|_| rules() > 0);
    let mut checks = vec![
        expect(format!("{} way into our rules", rules()), rules() == 1),
        all_go(BROWSER, A),
        expect(format!("still on: {status}"), status["state"] == "on"),
    ];
    run("iptables -w -t mangle -F OUTPUT");
    run("ip address add 10.0.0.77/32 dev rmnet0");
    checks.push(expect("the rules come back with the next address", eventually(|| rules() > 0)));
    checks.push(all_go(BROWSER, A));
    run("ip address del 10.0.0.77/32 dev rmnet0");
    // Android's own rules went as well.
    netd_starts();
    default_network("rmnet0");
    checks.push(expect("and once more", eventually(|| rules() > 0)));
    checks
}

fn core_crashes(daemon: &mut Daemon) -> Vec<Check> {
    // Now it has a clean record, and the last change is over.
    daemon.start(plan(A)).unwrap();
    daemon.catch_up();
    eventually(|| processes(CORE).len() == 1);
    let log = daemon.call("core", json!({ "follow": true })).unwrap();
    let crash = |daemon: &mut Daemon| {
        let crashes = daemon.hears("signal: 9");
        run(&format!("kill -9 {}", processes(CORE)[0]));
        daemon.wait_for(|daemon| daemon.hears("signal: 9") > crashes)
    };
    let first = crash(daemon);
    let mut checks = vec![
        expect("the log tells how it began", log.as_str().unwrap().contains("XES2Ray Core")),
        expect(format!("a new one takes over: {first}"), first["state"] == "on"),
        all_go(BROWSER, A),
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
        if in_vpn() {
            // The VPN is still there, but nobody reads its packets.
            let answer = BROWSER.asks(HOST, 80, Type::STREAM);
            expect(format!("nobody answers: {answer}"), ![A, B, DIRECT].contains(&&*answer))
        } else {
            all_go(BROWSER, REFUSED)
        },
        all_go(BANK, DIRECT),
        goes("the local network", BROWSER, NEIGHBOUR, DIRECT),
    ]);
    let later = daemon.wait_for(|daemon| daemon.status()["state"] == "on");
    checks.extend([expect("later it tries again", later["state"] == "on"), all_go(BROWSER, A)]);
    checks
}

fn helper_crashes(daemon: &mut Daemon) -> Vec<Check> {
    daemon.start(plan(A)).unwrap();
    let before = processes(HELPER);
    // Without a chance to clean up, its programs go on leading everyone to a port that is closed.
    run(&format!("kill -9 {}", before[0]));
    let status = daemon.wait_for(|_| !processes(HELPER).is_empty() && processes(HELPER) != before);
    vec![
        expect(format!("a new one takes over: {status}"), status["state"] == "on"),
        expect("there is only one", processes(HELPER).len() == 1),
        all_go(BROWSER, A),
        all_go(BANK, DIRECT),
    ]
}

/// The user tries out what works best.
fn other_modes(daemon: &mut Daemon) -> Vec<Check> {
    let mut checks = Vec::new();
    for other in MODES.into_iter().filter(|&other| other != "vpn").cycle().take(7).chain([mode()]) {
        let result = daemon.start(plan_for(other, A));
        if result.as_ref().is_err_and(|why| why.contains("this kernel ")) {
            continue;
        }
        checks.extend([
            expect(format!("{other}: {result:?}"), result.is_ok()),
            all_go(BROWSER, A),
            all_go(BANK, DIRECT),
            arrives("the system asks", BROWSER.looks_up(&fresh_name(), ADDRESS, "10.0.0.1"), A),
        ]);
    }
    let rules = |family: &&str| output(&format!("ip {family} rule")).matches("9000:").count();
    checks.extend([
        expect("only what is needed goes on", eventually(helper_is_right)),
        expect("there is one routing rule", families().iter().all(|family| rules(family) == 1)),
    ]);
    checks
}

/// The argument of the process that does the work.
fn worker() -> &'static str {
    if in_vpn() { "libxes2rayd.so vpn" } else { "libxes2rayd.so work" }
}

fn daemon_crashes(daemon: &mut Daemon) -> Vec<Check> {
    let old = processes(worker())[0];
    if !in_vpn() {
        netd::stops_without();
    }
    run(&format!("kill -9 {old}"));
    let _ = daemon.process.wait();
    if in_vpn() {
        return vpn_outlives_daemon(daemon);
    }
    *daemon = Daemon::connect();
    vec![
        expect("there is a new one", processes(worker())[0] != old),
        expect(format!("it goes on: {}", daemon.status()), daemon.status()["state"] == "on"),
        expect("the old core is gone", processes(CORE).len() == 1),
        expect("so is its helper", helper_is_right()),
        expect("private DNS is what it was before", netd::is_automatic() && !netd::is_kept()),
        all_go(BROWSER, A),
    ]
}

/// The proxy was on, but nothing works when the next daemon starts. It is still what the user wants.
fn core_does_not_come_back(daemon: &mut Daemon) -> Vec<Check> {
    let mut checks = Vec::new();
    for strict in [true, false] {
        let plan = with(plan(A), json!({ "strict": strict }));
        let result = daemon.start(plan.clone());
        checks.push(expect(format!("without the proxy there is no network: {strict}, {result:?}"), result.is_ok()));
        breaks_core(true);
        run(&format!("kill -9 {}", processes(worker())[0]));
        let _ = daemon.process.wait();
        *daemon = Daemon::connect();
        let status = daemon.status();
        checks.extend([
            expect(format!("the app hears about it: {status}"), status["state"] == "down"),
            expect("it hears why", status["problem"].is_string() && status["plan"] == plan["id"]),
            all_go(BROWSER, if strict { REFUSED } else { DIRECT }),
            all_go(BANK, DIRECT),
        ]);
        breaks_core(false);
        let began = Instant::now();
        let status = daemon.wait_for(|daemon| daemon.status()["state"] == "on");
        checks.extend([
            expect(format!("it goes on after {:?}: {status}", began.elapsed()), status["state"] == "on"),
            expect("nothing is wrong any more", status["problem"].is_null() && status["since"].is_u64()),
            all_go(BROWSER, A),
            all_go(BANK, DIRECT),
        ]);
    }
    checks.extend([expect("back again", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

/// With all details it is also in files, which are still there after a crash.
fn log_tells_everything(daemon: &mut Daemon) -> Vec<Check> {
    let home = Path::new(if in_vpn() { vpn::HOME } else { "/data/adb/xes2ray" });
    let read = |name: &str| fs::read_to_string(home.join(name)).unwrap_or_default();
    let files = || ["log.old.txt", "log.txt"].map(read);
    let core = || ["core.old.txt", "core.txt"].map(read);
    let (text, words) = (files().concat(), core().concat());
    let before = text.rsplit_once("daemon/daemon: xes2rayd").map_or("", |(before, _)| before);
    let (name, sign) = ("XES2Ray Core 0", "accepted tcp:");
    let report = Command::new(daemon::daemon()).args(["report", vpn::HOME]).output().unwrap();
    let report = String::from_utf8_lossy(&report.stdout);
    let mut checks = vec![
        expect("what was before the crash is still there", before.contains("the proxy")),
        expect("the core has one of its own", words.matches(name).count() > 1 && !text.contains(name)),
        expect("it tells what the core does", words.contains(sign) && !text.contains(sign)),
        expect("both are parts of the report", report.contains(&text) && report.contains(&words)),
        expect("so are the rules", in_vpn() || bridge() || report.contains("-A XES_OUT")),
        expect("nobody can use the server with it", !report.contains(world::ID)),
    ];
    let mut brief = plan(A);
    brief["config"]["log"]["loglevel"] = "warning".into();
    checks.extend([
        expect("less is enough", daemon.start(brief).is_ok()),
        expect("then there are no files", files().concat().is_empty() && core().concat().is_empty()),
        expect("back again", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
        expect("and it tells about that", files().concat().contains("network")),
    ]);
    checks
}

/// The app has it open as well.
fn vpn_outlives_daemon(daemon: &mut Daemon) -> Vec<Check> {
    let before = vpn::device();
    let gone = || eventually(|| processes(CORE).is_empty());
    let mut checks = vec![
        expect("the core is gone, too", gone()),
        all_go(BROWSER, LOST),
        all_go(BANK, DIRECT),
        expect("the VPN is still there", vpn::device() == before),
    ];
    // Only the app knows what to do. If there are no news about the network, there is nothing to change.
    let only_wifi = || with(plan(A), json!({ "networks": "wifi" }));
    *daemon = Daemon::connect_without_network();
    let paused = daemon.start(only_wifi());
    checks.extend([
        expect(format!("the next one waits for the network: {paused:?}"), daemon.status()["state"] == "paused"),
        expect("the VPN stays until then", vpn::device() == before),
    ]);
    daemon.use_network("wlan0");
    checks.extend([
        expect(format!("it goes on: {}", daemon.status()), daemon.status()["state"] == "on"),
        expect("that is in the same VPN", before.is_some() && vpn::device() == before),
        all_go(BROWSER, A),
    ]);

    run(&format!("kill -9 {}", processes(worker())[0]));
    let _ = daemon.process.wait();
    gone();
    *daemon = Daemon::connect();
    let result = daemon.start(only_wifi());
    checks.extend([
        expect(format!("another one has no use for it: {result:?}"), eventually(|| vpn::device().is_none())),
        all_go(BROWSER, DIRECT),
        expect("the user changes that", daemon.start(plan(A)).is_ok()),
        all_go(BROWSER, A),
    ]);
    checks
}

/// Android has stopped the app, or it has crashed.
fn service_ends(daemon: &mut Daemon) -> Vec<Check> {
    drop(daemon.service.take());
    vpn::app_ends();
    let ends = eventually(|| vpn::device().is_none() && processes(CORE).is_empty());
    let mut checks = vec![expect("its VPN ends", ends), all_go(BROWSER, DIRECT)];
    checks.push(expect("the daemon as well", eventually(|| processes("libxes2rayd.so").is_empty())));
    *daemon = Daemon::connect();
    checks.extend([expect("a new one can start", daemon.start(plan(A)).is_ok()), all_go(BROWSER, A)]);
    checks
}

fn off_again(daemon: &mut Daemon, untouched: &BTreeSet<String>) -> Vec<Check> {
    let mut line = Line::open(BROWSER, 80, Type::STREAM);
    let began = Instant::now();
    let result = daemon.call("stop", Value::Null);
    let took = began.elapsed();
    // Android's own rules for a VPN go a moment after it.
    eventually(|| vpn::device().is_none());
    let left: Vec<_> = traces().symmetric_difference(untouched).cloned().collect();
    let mut checks = vec![
        expect(format!("it stops in {took:?}: {result:?}"), result.is_ok()),
        expect("the status is off", daemon.status()["state"] == "off"),
        all_go(BROWSER, DIRECT),
        expect("connections through the proxy end", line.ask() != A),
        expect(format!("nothing is left behind: {left:?}"), left.is_empty()),
        expect("the core is gone", processes(CORE).is_empty()),
        expect("its helper as well", processes(HELPER).is_empty()),
        expect("the daemon stays while the app is open", !processes(worker()).is_empty()),
    ];
    daemon.close_screens();
    checks.push(expect("then it ends", eventually(|| processes("libxes2rayd.so").is_empty())));
    checks
}

/// What the app asks for. These plans are written by its own tests.
fn plan(name: &str) -> Value {
    plan_for(mode(), name)
}

fn plan_for(mode: &str, name: &str) -> Value {
    let plans = match mode {
        "tproxy" => include_str!("../plans/tproxy.json"),
        "redirect" => include_str!("../plans/redirect.json"),
        "tun" => include_str!("../plans/tun.json"),
        "bpf2socks" => include_str!("../plans/bpf2socks.json"),
        _ => include_str!("../plans/vpn.json"),
    };
    serde_json::from_str::<Value>(plans).unwrap()[name].take()
}

fn with(mut plan: Value, changes: Value) -> Value {
    for (name, value) in changes.as_object().unwrap() {
        plan[name] = value.clone();
    }
    plan
}

fn config(server: &str) -> Value {
    plan(server)["config"].take()
}

/// A plan with server a, which leaves the app to find out that it is reached over TCP and has no IPv6.
const CAREFUL: &str = "careful";

/// Whether `holds` becomes true. Kernels that run in an emulator take their time.
fn eventually(mut holds: impl FnMut() -> bool) -> bool {
    let began = Instant::now();
    while !holds() {
        if began.elapsed() > Duration::from_secs(40) {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

type Check = (String, bool);

fn expect(name: impl Into<String>, holds: bool) -> Check {
    (name.into(), holds)
}

fn arrives(name: &str, found: String, way: &str) -> Check {
    (format!("{name}: {found}, should be {way}"), found == way)
}

fn goes(name: &str, app: App, host: &str, way: &str) -> Check {
    let (text, holds) = ask(app, &[("TCP", host, 80), ("UDP", host, 4000)], way);
    (format!("{name}: {text}"), holds)
}

/// Checks every kind of connection that an app can open.
fn all_go(app: App, way: &str) -> Check {
    let kinds = [("TCP", HOST, 80), ("UDP", HOST, 443), ("TCP6", HOST6, 80), ("UDP6", HOST6, 443)];
    let (text, holds) = ask(app, &kinds[..2 * families().len()], way);
    (format!("user {}: {text}", app.uid), holds)
}

/// As in the logs.
fn time_of_day() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    format!("{:02}:{:02}:{:02}", seconds / 3600 % 24, seconds / 60 % 60, seconds % 60)
}

/// Asks everything at once, as it takes a while to find out that there is no answer.
fn ask(app: App, questions: &[(&str, &str, u16)], way: &str) -> Check {
    let answers = thread::scope(|scope| {
        let mut asked = Vec::new();
        for &(name, host, port) in questions {
            let kind = if name.starts_with("TCP") { Type::STREAM } else { Type::DGRAM };
            asked.push(scope.spawn(move || app.asks(host, port, kind)));
        }
        asked.into_iter().map(|answer| answer.join().unwrap()).collect::<Vec<_>>()
    });
    let text: Vec<_> = questions.iter().zip(&answers).map(|((name, ..), answer)| format!("{name} {answer}")).collect();
    (format!("{}, should be {way}", text.join(", ")), answers.iter().all(|answer| answer == way))
}

struct Test {
    daemon: Daemon,
    failed: Vec<String>,
    /// Lines in which the core tells about a mistake of its own.
    mistakes: HashSet<String>,
}

impl Test {
    fn section(&mut self, name: &str, steps: impl FnOnce(&mut Daemon) -> Vec<Check>) {
        if env::var(PARTS).is_ok_and(|parts| !parts.split(',').any(|part| part == name)) {
            return;
        }
        println!("{name}");
        let began = time_of_day();
        let before = self.failed.len();
        let mut checks = steps(&mut self.daemon);
        // It goes on after that, so nothing else shows it.
        let core = self.daemon.call("core", Value::Null).unwrap_or_default();
        let mistakes = core.as_str().unwrap_or_default().lines().filter(|line| line.contains("] mistake: "));
        for line in mistakes {
            if self.mistakes.insert(line.to_owned()) {
                checks.push(expect(format!("the core works as it should: {line}"), false));
            }
        }
        for (text, holds) in checks {
            println!("  {} {text}", if holds { "ok  " } else { "FAIL" });
            if !holds {
                self.failed.push(format!("{name}: {text}"));
            }
        }
        if self.failed.len() > before
            && let (Ok(log), Ok(core)) = (self.daemon.call("log", Value::Null), self.daemon.call("core", Value::Null))
        {
            // The date and the time come first in each line.
            let mut lines: Vec<_> = [&log, &core]
                .iter()
                .flat_map(|log| log.as_str().unwrap_or_default().lines())
                .filter(|line| line.get(11..19).is_some_and(|time| time >= &*began))
                .collect();
            lines.sort_by_key(|line| line.get(..26));
            println!("  the daemon's log:\n    {}", lines.join("\n    "));
        }
    }
}
