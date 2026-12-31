//! Network devices. What the kernel sends out through one can be read from its file, and what is written there comes
//! in.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use log::debug;

use crate::sys::{self, check, owned};

/// The name of ours. Apps that look for a VPN go by names like `tun0`.
pub const DEVICE: &str = "xes0";

/// The largest packet, as on most networks.
const MTU: i32 = 1500;

/// What the core needs to read the packets of a device, and to answer them.
pub struct Packets {
    pub file: OwnedFd,
    /// The size of the largest one.
    pub mtu: i32,
    /// Whether the kernel makes several of a large one, and counts their checksums.
    pub offload: bool,
}

impl Packets {
    /// Those of a device that somebody else has made.
    pub fn of(device: &OwnedFd) -> io::Result<Self> {
        let mtu = sys::device_name(device).and_then(|name| size(&name)).unwrap_or_else(|e| {
            debug!("nobody knows the size of its packets: {e}");
            MTU
        });
        Ok(Self { file: device.try_clone()?, mtu, offload: false })
    }
}

/// A device of our own.
pub struct Device {
    file: File,
    offload: bool,
}

impl Device {
    /// It is there as long as someone has its file open.
    pub fn open() -> Result<Self> {
        // A core that has just ended may still hold the last one.
        let mut tries = 0..40;
        loop {
            match create() {
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && tries.next().is_some() => {
                    thread::sleep(Duration::from_millis(50));
                }
                result => {
                    return result
                        .map(|(file, offload)| Self { file, offload })
                        .context("the kernel cannot make a network device");
                }
            }
        }
    }

    /// Whether nobody has removed it.
    pub fn is_there(&self) -> bool {
        sys::device_name(&self.file).is_ok()
    }

    pub fn packets(&self) -> io::Result<Packets> {
        Ok(Packets { file: self.file.try_clone()?.into(), mtu: MTU, offload: self.offload })
    }
}

fn create() -> io::Result<(File, bool)> {
    const TUNSETIFF: u32 = 0x4004_54ca;
    const TUNSETOFFLOAD: u32 = 0x4004_54d0;
    const TUNGETVNETHDRSZ: u32 = 0x8004_54d7;
    const TUNSETVNETHDRSZ: u32 = 0x4004_54d8;
    /// Size of `struct virtio_net_hdr` expected by `xes2ray-core/src/device.rs`.
    const VNET_HDR_SIZE: libc::c_int = 10;
    /// For checksums, and for TCP over IPv4 and IPv6.
    const OFFLOAD: libc::c_ulong = 1 | 2 | 4;
    // Android does not have it in a directory of its own.
    let open = |path| File::options().read(true).write(true).open(path);
    let mut file = open("/dev/tun").or_else(|_| open("/dev/net/tun"))?;
    let mut request = request(DEVICE);
    request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as _;
    check(unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &request) })?;
    let mut hdr_sz: libc::c_int = VNET_HDR_SIZE;
    let hdr_ok = check(unsafe { libc::ioctl(file.as_raw_fd(), TUNSETVNETHDRSZ as _, &mut hdr_sz) }).is_ok()
        && check(unsafe { libc::ioctl(file.as_raw_fd(), TUNGETVNETHDRSZ as _, &mut hdr_sz) }).is_ok()
        && hdr_sz == VNET_HDR_SIZE;
    let offload = if hdr_ok {
        match check(unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, OFFLOAD) }) {
            Ok(_) => true,
            Err(e) => {
                debug!("packets of apps come one by one: {e}");
                false
            }
        }
    } else {
        debug!("TUN virtio_net_hdr size mismatch ({hdr_sz}); reopening without IFF_VNET_HDR");
        false
    };
    if !offload {
        // Never leave IFF_VNET_HDR enabled when offload is reported as false, or device.rs will misread IP headers.
        drop(file);
        file = open("/dev/tun").or_else(|_| open("/dev/net/tun"))?;
        request = self::request(DEVICE);
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as _;
        check(unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &request) })?;
    }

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
    request.ifr_ifru.ifru_mtu = MTU;
    ask(libc::SIOCSIFMTU as _, &mut request)?;
    request.ifr_ifru.ifru_flags = libc::IFF_UP as _;
    ask(libc::SIOCSIFFLAGS as _, &mut request)?;
    Ok((file, offload))
}

/// The size of the largest packet that fits through `device`.
fn size(device: &str) -> io::Result<i32> {
    let mut request = request(device);
    ask(libc::SIOCGIFMTU as _, &mut request)?;
    Ok(unsafe { request.ifr_ifru.ifru_mtu })
}

/// Asks the kernel about a device, or for a change of it.
fn ask(action: u32, request: &mut libc::ifreq) -> io::Result<()> {
    let socket = owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    check(unsafe { libc::ioctl(socket.as_raw_fd(), action as _, request) }).map(drop)
}

/// A question about `device`, without what it is about.
fn request(device: &str) -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    // There is a zero at the end.
    let places = request.ifr_name.len() - 1;
    for (to, from) in request.ifr_name[..places].iter_mut().zip(device.bytes()) {
        *to = from as _;
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_tells_its_size() {
        let known = fs::read_to_string("/sys/class/net/lo/mtu").unwrap();
        assert_eq!(size("lo").unwrap().to_string(), known.trim());
        assert!(size("nobody").is_err() && size("a name that is far too long").is_err());
    }
}
