//! What Android and the app's service do for a VPN, which the daemon asks for at a socket.

use std::fs;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::chown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::daemon::frame;
use crate::world::{families, output, run};
use crate::{OURS, PACKAGES};

/// Where the app's daemon lives.
pub const HOME: &str = "/data/user/0/io.github.gnadgnaoh.xes2ray/files/vpn";

/// The only DNS server that apps know in the VPN.
pub const DNS: &str = "10.86.42.2";
const PHONE: Ipv4Addr = Ipv4Addr::new(10, 86, 42, 1);
const PHONE6: &str = "fd86:42::1";

/// Of Android's rules for a VPN.
const PRIORITY: u32 = 13000;

/// Number of the routing table for tun0.
const TABLES: u32 = 1010;

/// The last app of the first person on the phone.
const LAST_USER: u32 = 99999;

/// What the user says when Android asks whether the app may open a VPN.
pub static ALLOWED: AtomicBool = AtomicBool::new(true);

/// Name of the device that packets go to, as far as Android knows.
static CURRENT: Mutex<Option<String>> = Mutex::new(None);

/// The device that the app has open, and what the VPN is for.
static KEPT: Mutex<Option<(Value, OwnedFd)>> = Mutex::new(None);

/// Opens a VPN each time the daemon asks for one.
pub fn serve() {
    fs::create_dir_all(HOME).unwrap();
    let door = UnixListener::bind(Path::new(HOME).join("vpn.sock")).unwrap();
    for path in [HOME, &format!("{HOME}/vpn.sock")] {
        chown(path, Some(OURS), Some(OURS)).unwrap();
    }
    thread::spawn(move || door.incoming().flatten().for_each(|client| answer(client).unwrap()));
    thread::spawn(|| {
        loop {
            thread::sleep(Duration::from_millis(2));
            clean_up();
        }
    });
}

/// Name of the device, if there is a VPN.
pub fn device() -> Option<String> {
    CURRENT.lock().unwrap().clone()
}

/// The app has ended, and closes everything that it had open.
pub fn app_ends() {
    *KEPT.lock().unwrap() = None;
}

/// Old kernels do not have rules for ranges of users, unless they are those of Android.
pub fn is_possible() -> bool {
    run("ip rule add pref 32100 uidrange 1-1 lookup 1");
    let possible = output("ip rule").contains("uidrange 1-1");
    run("ip rule del pref 32100");
    possible
}

/// The device is gone once nobody has it open any more. Android notices that.
fn clean_up() {
    let mut current = CURRENT.lock().unwrap();
    if current.as_ref().is_some_and(|name| !exists(name)) {
        remove_rules(None);
        *current = None;
    }
}

fn exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

fn answer(mut client: UnixStream) -> io::Result<()> {
    let mut length = [0; 4];
    client.read_exact(&mut length)?;
    let mut wish = vec![0; u32::from_be_bytes(length) as usize];
    client.read_exact(&mut wish)?;
    let mut wish: Value = serde_json::from_slice(&wish)?;
    let mut kept = KEPT.lock().unwrap();
    if wish.is_null() {
        *kept = None;
        return client.write_all(&frame(&Value::Null));
    }
    if !ALLOWED.load(Ordering::Relaxed) {
        return client.write_all(&frame(&json!("the user has not allowed it")));
    }
    let another = wish["another"].take() == true;
    if another || kept.as_ref().is_none_or(|(old, _)| *old != wish) {
        while kept.is_none() && device().is_some() {
            thread::sleep(Duration::from_millis(1));
        }
        let device = establish(&wish)?;
        *kept = Some((wish, device));
    }
    pass_on(&client, &frame(&Value::Null), &kept.as_ref().unwrap().1)
}

/// Does what Android's `VpnService.Builder.establish()` does. The new VPN takes over from the one that
/// is there, so that nothing gets past them in between.
fn establish(wish: &Value) -> io::Result<OwnedFd> {
    let mut current = CURRENT.lock().unwrap();
    let (device, name) = tunnel()?;
    // Then Android would leave everything as it is, and all routes have gone with the last device.
    assert!(current.as_ref() != Some(&name), "Android would take the new VPN for the last one");
    let table = TABLES + name.strip_prefix("tun").unwrap().parse::<u32>().unwrap();
    let ipv6 = wish["ipv6"] == true;
    run(&format!("ip addr add {PHONE}/30 dev {name}"));
    if ipv6 && families().len() > 1 {
        run(&format!("ip addr add {PHONE6}/126 dev {name}"));
    }
    run(&format!("ip link set {name} mtu 1500 up"));
    for &family in families() {
        let v4 = family == "-4";
        let way = if v4 || ipv6 { format!("default dev {name}") } else { "unreachable default".into() };
        run(&format!("ip {family} route replace {way} table {table}"));
        let private: &[&str] = if v4 { &["10.0.0.0/8", "192.168.0.0/16"] } else { &["fc00::/7", "2001:db8:a::/64"] };
        for range in private {
            run(&format!("ip {family} route replace throw {range} table {table}"));
        }
    }
    run(&format!("ip route replace {DNS} dev {name} table {table}"));

    let mut apps: Vec<u32> = PACKAGES
        .iter()
        .filter(|(name, _)| wish["apps"].as_array().unwrap().iter().any(|app| app == name))
        .map(|(_, user)| *user)
        .collect();
    let ranges: Vec<_> = if wish["onlyApps"] == true {
        apps.iter().map(|&app| (app, app)).collect()
    } else {
        apps.push(OURS);
        apps.sort_unstable();
        let ends = apps.iter().map(|app| app - 1).chain([LAST_USER]);
        [0].into_iter().chain(apps.iter().map(|app| app + 1)).zip(ends).collect()
    };
    for (first, last) in ranges {
        for family in families() {
            let who = format!("fwmark 0x0/0x20000 iif lo uidrange {first}-{last}");
            run(&format!("ip {family} rule add pref {PRIORITY} {who} lookup {table}"));
        }
    }
    remove_rules(Some(table));
    if let Some(old) = current.replace(name).filter(|old| exists(old)) {
        run(&format!("ip link set {old} down"));
        run(&format!("ip addr flush dev {old}"));
    }
    Ok(device)
}

/// Removes what leads to other devices than the one with the table `current`.
fn remove_rules(current: Option<u32>) {
    for family in families() {
        let rules = output(&format!("ip {family} rule show"));
        let tables = rules
            .lines()
            .filter(|rule| rule.starts_with(&format!("{PRIORITY}:")))
            .filter_map(|rule| rule.split_ascii_whitespace().last()?.parse().ok())
            .filter(|&table: &u32| Some(table) != current);
        for table in tables {
            run(&format!("ip {family} rule del pref {PRIORITY} table {table}"));
        }
        let routes = output(&format!("ip {family} route show table all"));
        let left = (TABLES..TABLES + 9)
            .filter(|&table| Some(table) != current && routes.contains(&format!(" table {table} ")));
        for table in left {
            run(&format!("ip {family} route flush table {table}"));
        }
    }
}

/// A new device, and its name. The kernel takes the first number that is free.
fn tunnel() -> io::Result<(OwnedFd, String)> {
    const TUNSETIFF: u32 = 0x4004_54ca;
    let device = fs::File::options().read(true).write(true).open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, letter) in request.ifr_name.iter_mut().zip("tun%d".bytes()) {
        *to = letter as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(device.as_raw_fd(), TUNSETIFF as _, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let name = request.ifr_name.iter().take_while(|&&letter| letter != 0).map(|&letter| letter as u8 as char);
    Ok((device.into(), name.collect()))
}

/// Sends `message` together with `device`.
fn pass_on(client: &UnixStream, message: &[u8], device: &OwnedFd) -> io::Result<()> {
    const SPACE: usize = unsafe { libc::CMSG_SPACE(4) } as usize;
    let mut control = [0u64; SPACE.div_ceil(8)];
    let mut part = libc::iovec { iov_base: message.as_ptr().cast_mut().cast(), iov_len: message.len() };
    let mut whole: libc::msghdr = unsafe { std::mem::zeroed() };
    whole.msg_iov = &mut part;
    whole.msg_iovlen = 1;
    whole.msg_control = control.as_mut_ptr().cast();
    whole.msg_controllen = SPACE as _;
    let sent = unsafe {
        let head = libc::CMSG_FIRSTHDR(&whole);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(head).cast::<i32>().write_unaligned(device.as_raw_fd());
        libc::sendmsg(client.as_raw_fd(), &whole, 0)
    };
    if sent == message.len() as isize { Ok(()) } else { Err(io::Error::last_os_error()) }
}
