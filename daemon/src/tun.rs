//! A network device of our own. What the kernel sends out through it can be read from its file, and
//! what is written there comes in.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use log::debug;

use crate::sys::{check, owned};

/// Its name. Apps that look for a VPN go by names like `tun0`.
pub const DEVICE: &str = "xes0";

/// The largest packet, as on most networks.
pub const MTU: u16 = 1500;

pub struct Device(File);

impl AsFd for Device {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Device {
    /// It is there as long as someone has its file open.
    pub fn open() -> Result<Self> {
        // An Xray that has just ended may still hold the last one.
        let mut tries = 0..40;
        loop {
            match create() {
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && tries.next().is_some() => {
                    thread::sleep(Duration::from_millis(50));
                }
                result => return result.map(Self).context("the kernel cannot make a network device"),
            }
        }
    }
}

fn create() -> io::Result<File> {
    const TUNSETIFF: u32 = 0x4004_54ca;
    // Android does not have it in a directory of its own.
    let open = |path| File::options().read(true).write(true).open(path);
    let file = open("/dev/tun").or_else(|_| open("/dev/net/tun"))?;
    let mut request = request();
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as _;
    check(unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &request) })?;

    // Nobody else is on this device, so there is nothing to look for. And what comes in from it has
    // addresses that are really somewhere else.
    for (setting, value) in [
        ("ipv4/conf/*/rp_filter", "0"),
        ("ipv6/conf/*/disable_ipv6", "0"),
        ("ipv6/conf/*/accept_ra", "0"),
        ("ipv6/conf/*/addr_gen_mode", "1"),
    ] {
        if let Err(e) = fs::write(format!("/proc/sys/net/{}", setting.replace('*', DEVICE)), value) {
            debug!("{setting} cannot be {value}: {e}");
        }
    }
    let socket = owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    let change = |action: u32, request: &libc::ifreq| {
        check(unsafe { libc::ioctl(socket.as_raw_fd(), action as _, request) }).map(drop)
    };
    let mut request = self::request();
    request.ifr_ifru.ifru_mtu = MTU.into();
    change(libc::SIOCSIFMTU as _, &request)?;
    request.ifr_ifru.ifru_flags = libc::IFF_UP as _;
    change(libc::SIOCSIFFLAGS as _, &request)?;
    Ok(file)
}

/// What is asked about the device, without the question.
fn request() -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(DEVICE.bytes()) {
        *to = from as _;
    }
    request
}
