//! hev-socks5-tunnel, which reads packets from a device and passes connections on to Xray as SOCKS5.
//! Xray can do that by itself, but this takes less work for each byte.

use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

use anyhow::Result;
use log::debug;

use crate::process::{self, GROUP, Process, Program, Rights};
use crate::sys;
use crate::tun::MTU;
use crate::xray::HIDDEN_ADDRESS;

pub struct Tunnel {
    pub process: Process,
    /// Port where Xray talks SOCKS.
    pub socks: u16,
}

impl AsRawFd for Tunnel {
    fn as_raw_fd(&self) -> RawFd {
        self.process.as_raw_fd()
    }
}

impl Tunnel {
    pub fn start(program: &Program, device: BorrowedFd, socks: u16) -> Result<Self> {
        let settings = settings(socks);
        debug!("hev gets {settings:?}");
        let mut command = program.command();
        command.arg(settings).arg(device.as_raw_fd().to_string());
        sys::pass_on(&mut command, device.as_raw_fd());
        // It needs no rights at all. Without ambient capabilities the firewall knows Xray as root.
        let user = if process::ambient_capabilities() { GROUP } else { 0 };
        let rights = Rights { user: Some(user), capabilities: &[], last_signal: libc::SIGKILL, shares_ports: true };
        Ok(Self { process: Process::start(program, command, &[], rights)?, socks })
    }
}

/// YAML. Apps notice by themselves when nobody answers, so connections have no limits of their own.
fn settings(socks: u16) -> String {
    format!(
        "tunnel:\n  mtu: {MTU}\n\
         socks5:\n  address: {HIDDEN_ADDRESS}\n  port: {socks}\n  udp: udp\n\
         misc:\n  log-level: warn\n  tcp-read-write-timeout: 86400000\n  udp-read-write-timeout: 120000\n"
    )
}
