//! The VPN of someone else. It leads to a server on the internet from which connections come with an address of
//! their own.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use std::{env, fs, thread};

use socket2::Type;

use crate::app::App;
use crate::world::{families, inside, name_of, output, run};
use crate::{EXPLICIT, HOST, PROTECTED};

/// What the device is called.
pub const NAME: &str = "vpn9";
/// The one at the other end.
const FAR: &str = "far9";
/// The number that it gets from Android.
pub const NETWORK: u32 = 110;
const TABLE: u32 = 1019;
/// The usual one is among those that the kernel hands out, so the proxy server may already have it.
const PORT: u16 = 5182;

/// The apps with a VPN. Their processes do not know which ports the others have taken.
const APPS: [App; 2] =
    [App { mark: PROTECTED, port: 900, ..App::of(10300) }, App { mark: PROTECTED, port: 910, ..App::of(10301) }];

/// Its process finds here which of them it is.
pub const APP: &str = "PHONE_APP";

static THERE: AtomicBool = AtomicBool::new(false);

pub fn is_there() -> bool {
    THERE.load(Ordering::Relaxed)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// An app gets the packets from Android, and has them sent.
    App,
    /// Another one does the same, and its device has the same name.
    OtherApp,
    /// The kernel does that, and a tool with the rights of root has told it to.
    Kernel,
}

/// Whether the kernel and the tool for it are there.
pub fn has_wireguard() -> bool {
    let has_tool = Command::new("wg").arg("--version").output().is_ok_and(|output| output.status.success());
    let mut link = Command::new("ip");
    has_tool
        && link.args(["link", "add", "try9", "type", "wireguard"]).output().is_ok_and(|output| output.status.success())
        && Command::new("ip").args(["link", "del", "try9"]).status().is_ok()
}

/// The users that a VPN is for if it is for everyone.
pub const EVERYONE: (u32, u32) = (0, 99999);

pub struct Vpn {
    kind: Kind,
    users: (u32, u32),
    process: Option<Child>,
    /// Who has sent the last packet to the server.
    from: Arc<Mutex<Option<SocketAddr>>>,
    ends: Arc<AtomicBool>,
    /// What the server does. Its port is taken as long as that goes on.
    server: Vec<JoinHandle<()>>,
}

impl Vpn {
    pub fn open(kind: Kind) -> Self {
        Self::open_for(kind, EVERYONE)
    }

    pub fn open_for(kind: Kind, users: (u32, u32)) -> Self {
        let (from, ends) = (Arc::default(), Arc::default());
        let mut vpn = Self { kind, users, process: None, from, ends, server: Vec::new() };
        match kind {
            Kind::App => vpn.open_app(0),
            Kind::OtherApp => vpn.open_app(1),
            Kind::Kernel => open_wireguard(),
        }
        run(&format!("ip addr add 10.200.0.103/32 dev {NAME}"));
        run(&format!("ip link set {NAME} mtu 1400 up"));
        inside("internet", || {
            run(&format!("ip link set {FAR} mtu 1400 up"));
            run(&format!("ip route add 10.200.0.0/24 dev {FAR}"));
        });
        if families().len() > 1 {
            run(&format!("ip addr add fd00:200::103/128 dev {NAME}"));
            inside("internet", || run(&format!("ip -6 route add fd00:200::/64 dev {FAR}")));
        }
        // What netd does for a VPN.
        for family in families() {
            run(&format!("ip {family} route add default dev {NAME} table {TABLE}"));
            for rule in rules(vpn.users) {
                run(&format!("ip {family} rule add {rule}"));
            }
        }
        THERE.store(true, Ordering::Relaxed);
        vpn
    }

    fn open_app(&mut self, app: usize) {
        let (from, ends) = (self.from.clone(), self.ends.clone());
        self.server = inside("internet", || {
            let device = tunnel(FAR).unwrap();
            let socket = UdpSocket::bind((HOST, PORT)).unwrap();
            socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            let (back, to) = (socket.try_clone().unwrap(), from.clone());
            let mut packets = device.try_clone().unwrap();
            let answers = thread::spawn(move || {
                let mut packet = [0; 2000];
                while let Ok(count) = packets.read(&mut packet) {
                    if let Some(to) = *to.lock().unwrap() {
                        tell("the server does not get to the app", back.send_to(&packet[..count], to));
                    }
                }
            });
            let questions = thread::spawn(move || {
                let mut device = device;
                let mut packet = [0; 2000];
                while !ends.load(Ordering::Relaxed) {
                    if let Ok((count, client)) = socket.recv_from(&mut packet) {
                        *from.lock().unwrap() = Some(client);
                        tell("the server does not get out", device.write(&packet[..count]));
                    }
                }
            });
            vec![answers, questions]
        });
        self.process = Some(Command::new(env::current_exe().unwrap()).env(APP, app.to_string()).spawn().unwrap());
        while !exists(NAME) {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Which way the last packets have come to the server.
    pub fn comes_from(&self) -> String {
        let from = match self.kind {
            Kind::App | Kind::OtherApp => self.from.lock().unwrap().map(|from| from.ip()),
            Kind::Kernel => inside("internet", || {
                let list = output(&format!("wg show {FAR} endpoints"));
                list.split_whitespace().nth(1).and_then(|from| from.parse().ok()).map(|from: SocketAddr| from.ip())
            }),
        };
        from.map_or("nowhere".into(), |from: IpAddr| name_of(from).trim().to_owned())
    }
}

impl Drop for Vpn {
    fn drop(&mut self) {
        THERE.store(false, Ordering::Relaxed);
        for family in families() {
            for rule in rules(self.users) {
                run(&format!("ip {family} rule del {rule}"));
            }
        }
        self.ends.store(true, Ordering::Relaxed);
        match &mut self.process {
            Some(process) => {
                process.kill().unwrap();
                process.wait().unwrap();
            }
            None => run(&format!("ip link del {NAME}")),
        }
        inside("internet", || run(&format!("ip link del {FAR}")));
        for part in self.server.drain(..) {
            part.join().unwrap();
        }
    }
}

fn exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

fn rules((first, last): (u32, u32)) -> [String; 3] {
    [
        format!("pref 13000 fwmark 0x0/0x20000 iif lo uidrange {first}-{last} lookup {TABLE}"),
        format!("pref 16000 fwmark {:#x}/0x1ffff iif lo lookup {TABLE}", EXPLICIT | NETWORK),
        format!("pref 17000 iif lo oif {NAME} uidrange {first}-{last} lookup {TABLE}"),
    ]
}

/// The process of an app. It opens a device, and exchanges its packets with the server.
pub fn carry(app: &str) -> ! {
    let app = APPS[app.parse::<usize>().unwrap()];
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    let mut device = tunnel(NAME).unwrap();
    let server = SocketAddr::new(HOST.parse().unwrap(), PORT);
    let mut socket = App { patience: Duration::from_secs(3600), ..app }.socket(server, Type::DGRAM).unwrap();
    unsafe {
        assert_eq!(libc::setresuid(app.uid, app.uid, app.uid), 0);
        // That one is lost with the rights of root.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
    let (mut packets, mut server) = (device.try_clone().unwrap(), socket.try_clone().unwrap());
    thread::spawn(move || {
        let mut packet = [0; 2000];
        loop {
            // The kernel tells here if a packet was refused.
            if let Ok(count) = packets.read(&mut packet) {
                tell("it does not get to its server", server.write(&packet[..count]));
            }
        }
    });
    let mut packet = [0; 2000];
    loop {
        if let Ok(count) = socket.read(&mut packet) {
            tell("it does not get to the apps", device.write(&packet[..count]));
        }
    }
}

/// Says why a packet gets lost.
fn tell(what: &str, result: io::Result<usize>) {
    if let Err(why) = result {
        println!("  a packet of the VPN gets lost, as {what}: {why}");
    }
}

fn tunnel(name: &str) -> io::Result<fs::File> {
    const TUNSETIFF: u32 = 0x4004_54ca;
    let device = fs::File::options().read(true).write(true).open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, letter) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *to = letter as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(device.as_raw_fd(), TUNSETIFF as _, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(device)
}

/// Does what `wg-quick` does on Android.
fn open_wireguard() {
    let keys = |name: &str| {
        let private = output("wg genkey");
        fs::write(format!("/run/{name}.key"), &private).unwrap();
        let public = Command::new("sh").args(["-c", &format!("wg pubkey < /run/{name}.key")]).output().unwrap();
        String::from_utf8(public.stdout).unwrap().trim().to_owned()
    };
    let (near, far) = (keys("near"), keys("far"));
    run(&format!("ip link add {NAME} type wireguard"));
    let server = format!("peer {far} endpoint {HOST}:{PORT} allowed-ips 0.0.0.0/0,::/0");
    run(&format!("wg set {NAME} fwmark {PROTECTED:#x} private-key /run/near.key {server}"));
    inside("internet", || {
        run(&format!("ip link add {FAR} type wireguard"));
        let client = format!("peer {near} allowed-ips 10.200.0.0/24,fd00:200::/64");
        run(&format!("wg set {FAR} listen-port {PORT} private-key /run/far.key {client}"));
    });
}
