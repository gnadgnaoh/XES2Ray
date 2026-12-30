//! Android forwards the packets of hotspot clients on shortcuts that pass by the firewall. These
//! have to stay closed while the clients use the proxy.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use log::debug;

use crate::bpf::{self, Question};
use crate::netlink::{Netlink, Request, put};
use crate::{android, bridge, sys};

/// `TC_H_CLSACT`, the place where programs can look at packets before and after everything else.
const HOOKS: u32 = 0xffff_fff1;
const HOOKS_NUMBER: u32 = 0xffff_0000;
const COMING_IN: u32 = 0xffff_fff2;
const GOING_OUT: u32 = 0xffff_fff3;

/// Android's own filters come second and third.
const FIRST: u32 = 1;

/// Numbers of our filters. The newest one is asked first, whatever its number.
const HOLD: u32 = 1;
const BRIDGE: u32 = 2;

const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;
const TC_ACT_OK: u32 = 0;

/// Keeps packets that come in through `interface` on the normal way through the kernel. With
/// `bridge` the programs of bpf2socks see them first.
///
/// The shortcut is a program attached to the interface, and Android attaches it again whenever the
/// network changes. A filter in front of it that accepts everything makes sure it never runs.
pub fn hold(netlink: &mut Netlink, interface: &str, bridge: bool) -> io::Result<bool> {
    let Some(index) = sys::index_of(interface)? else { return Ok(false) };
    debug!("clients of {interface} use the proxy, through bpf2socks: {bridge}");
    if bridge {
        let place = place(index, HOOKS, HOOKS_NUMBER, 0, 0);
        let request = Request::new(libc::RTM_NEWQDISC, libc::NLM_F_CREATE | libc::NLM_F_EXCL, &place);
        ignore(netlink.change(request.attribute(TCA_KIND, b"clsact\0")), &[libc::EEXIST])?;
    }
    let hold =
        bpf::always(Question::Traffic, TC_ACT_OK).and_then(|accept| attach(netlink, index, COMING_IN, HOLD, &accept));
    if !bridge {
        // Without programs or a place for them there is no shortcut either; retry later if clsact was absent.
        if hold.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT)) {
            return Ok(false);
        }
        ignore(hold, &[libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP])?;
        return Ok(true);
    }
    hold?;
    for (way, program) in [COMING_IN, GOING_OUT].into_iter().zip(bridge::hotspot_programs()) {
        attach(netlink, index, way, BRIDGE, &bpf::open(&program)?)?;
    }
    // Lets packets from outside have a destination on loopback. Those that really came with one are
    // dropped by bpf2socks.
    fs::write(local_routing(interface), "1")?;
    Ok(true)
}

/// Undoes [`hold`]. The place for programs stays, because others may be using it by now.
pub fn release(netlink: &mut Netlink, interface: &str, bridge: bool) -> io::Result<()> {
    let Some(index) = sys::index_of(interface)? else { return Ok(()) };
    debug!("clients of {interface} no longer use the proxy");
    if bridge {
        fs::write(local_routing(interface), "0")?;
    }
    for way in [COMING_IN, GOING_OUT] {
        const ALL: u32 = 0;
        let request = Request::new(libc::RTM_DELTFILTER, 0, &place(index, way, ALL, FIRST, libc::ETH_P_ALL as u16));
        let request = request.attribute(TCA_KIND, b"bpf\0");
        ignore(netlink.change(request), &[libc::ENOENT, libc::EINVAL, libc::ENODEV])?;
    }
    Ok(())
}

/// Replaces the filter with this number if there is one.
fn attach(netlink: &mut Netlink, interface: u32, way: u32, number: u32, program: &OwnedFd) -> io::Result<()> {
    let mut options = Vec::new();
    put(&mut options, TCA_BPF_FD, &program.as_raw_fd().to_ne_bytes());
    put(&mut options, TCA_BPF_NAME, b"xes2ray\0");
    put(&mut options, TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    let send = |netlink: &mut Netlink| {
        let request = Request::new(
            libc::RTM_NEWTFILTER,
            libc::NLM_F_CREATE,
            &place(interface, way, number, FIRST, libc::ETH_P_ALL as u16),
        );
        netlink.change(request.attribute(TCA_KIND, b"bpf\0").attribute(TCA_OPTIONS, &options))
    };
    match send(netlink) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            // Android 12/12L attaches PRIO_TETHER6 at priority 1 with ETH_P_IPV6; delete any
            // conflicting chain at FIRST before retrying with ETH_P_ALL.
            let clear = Request::new(libc::RTM_DELTFILTER, 0, &place(interface, way, 0, FIRST, 0));
            if netlink.change(clear).is_ok() { send(netlink) } else { Err(e) }
        }
        result => result,
    }
}

/// `struct tcmsg`
fn place(interface: u32, parent: u32, number: u32, priority: u32, protocol: u16) -> [u8; 20] {
    let info = if priority == 0 { 0 } else { priority << 16 | u32::from(protocol.to_be()) };
    let mut bytes = [0; 20];
    bytes[4..8].copy_from_slice(&interface.to_ne_bytes());
    bytes[8..12].copy_from_slice(&number.to_ne_bytes());
    bytes[12..16].copy_from_slice(&parent.to_ne_bytes());
    bytes[16..].copy_from_slice(&info.to_ne_bytes());
    bytes
}

fn ignore(result: io::Result<()>, codes: &[i32]) -> io::Result<()> {
    match result {
        Err(e) if e.raw_os_error().is_some_and(|code| codes.contains(&code)) => Ok(()),
        result => result,
    }
}

fn local_routing(interface: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{interface}/route_localnet")
}

/// Switches the shortcut through the modem's hardware off or back to `value`. Returns what was set
/// before. Android reads this when a hotspot starts, so one that is on already keeps its shortcut.
pub fn set_hardware_offload(value: &str) -> anyhow::Result<String> {
    android::change_setting("tether_offload_disabled", value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn place_encodes_priority_and_protocol_in_tcm_info() {
        let info = |bytes: [u8; 20]| u32::from_ne_bytes(bytes[16..20].try_into().unwrap());
        assert_eq!(info(place(1, HOOKS, HOOKS_NUMBER, 0, 0)), 0);
        assert_eq!(info(place(1, COMING_IN, 0, FIRST, 0)), FIRST << 16);
        assert_eq!(
            info(place(1, COMING_IN, HOLD, FIRST, libc::ETH_P_ALL as u16)),
            FIRST << 16 | u32::from((libc::ETH_P_ALL as u16).to_be())
        );
    }
}
