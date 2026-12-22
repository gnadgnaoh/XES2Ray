//! Android forwards the packets of hotspot clients on shortcuts that pass by the firewall. These
//! have to stay closed while the clients use the proxy.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use crate::netlink::{Netlink, Request, put};
use crate::sys;

/// Android's own filters come second and third.
const FIRST: u32 = 1;

/// `TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)`: packets that just came in.
const INCOMING: u32 = 0xffff_fff2;

const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1;

/// Keeps packets that come in through `interface` on the normal way through the kernel.
///
/// The shortcut is a program attached to the interface, and Android attaches it again whenever the
/// network changes. A filter in front of it that accepts everything makes sure it never runs.
pub fn hold(netlink: &mut Netlink, interface: u32) -> io::Result<()> {
    let program = accept_everything()?;
    let mut options = Vec::new();
    put(&mut options, TCA_BPF_FD, &program.as_raw_fd().to_ne_bytes());
    put(&mut options, TCA_BPF_NAME, b"xes2ray\0");
    put(&mut options, TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    let request = Request::new(libc::RTM_NEWTFILTER, libc::NLM_F_CREATE | libc::NLM_F_EXCL, &filter(interface))
        .attribute(TCA_KIND, b"bpf\0")
        .attribute(TCA_OPTIONS, &options);
    match netlink.change(request) {
        // It is there already, or the interface has no hook for such programs.
        Err(e) if matches!(e.raw_os_error(), Some(libc::EEXIST | libc::ENOENT | libc::EINVAL | libc::EOPNOTSUPP)) => {
            Ok(())
        }
        result => result,
    }
}

pub fn release(netlink: &mut Netlink, interface: u32) -> io::Result<()> {
    let request = Request::new(libc::RTM_DELTFILTER, 0, &filter(interface)).attribute(TCA_KIND, b"bpf\0");
    match netlink.change(request) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINVAL | libc::ENODEV)) => Ok(()),
        result => result,
    }
}

/// `struct tcmsg`
fn filter(interface: u32) -> [u8; 20] {
    let info = FIRST << 16 | u32::from((libc::ETH_P_ALL as u16).to_be());
    let mut bytes = [0; 20];
    bytes[4..8].copy_from_slice(&interface.to_ne_bytes());
    bytes[12..16].copy_from_slice(&INCOMING.to_ne_bytes());
    bytes[16..].copy_from_slice(&info.to_ne_bytes());
    bytes
}

/// Loads a program that says `TC_ACT_OK` to every packet.
fn accept_everything() -> io::Result<OwnedFd> {
    const BPF_PROG_LOAD: libc::c_int = 5;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
    // r0 = 0; exit
    const PROGRAM: [u64; 2] = [0xb7, 0x95];

    /// The first members of `union bpf_attr`.
    #[repr(C)]
    struct Load {
        kind: u32,
        instructions: u32,
        program: u64,
        license: u64,
        log: [u64; 2],
        version: u64,
    }
    let load = Load {
        kind: BPF_PROG_TYPE_SCHED_CLS,
        instructions: PROGRAM.len() as u32,
        program: PROGRAM.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        log: [0; 2],
        version: 0,
    };
    sys::owned(unsafe { libc::syscall(libc::SYS_bpf, BPF_PROG_LOAD, &load, size_of_val(&load)) } as i32)
}

const SETTING: &str = "tether_offload_disabled";

/// Switches the shortcut through the modem's hardware off or back to `value`. Returns what was set
/// before. Android reads this when a hotspot starts, so one that is on already keeps its shortcut.
pub fn set_hardware_offload(value: &str) -> anyhow::Result<String> {
    let settings = |arguments: &[&str]| {
        let mut command = std::process::Command::new("cmd");
        sys::run(command.arg("settings").args(arguments), &[], Duration::from_secs(10))
    };
    let before = String::from_utf8_lossy(&settings(&["get", "global", SETTING])?.stdout).trim().to_owned();
    if value == "null" {
        settings(&["delete", "global", SETTING])?;
    } else if value != before {
        settings(&["put", "global", SETTING, value])?;
    }
    Ok(before)
}
