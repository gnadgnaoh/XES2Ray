//! hev-socks5-tunnel, which reads packets from a device and passes connections on to the core as SOCKS5.
//! Xray can do that by itself, but this takes less work for each byte. Our own core always needs it.

use std::os::fd::{AsRawFd, BorrowedFd, RawFd};

use anyhow::Result;
use log::debug;

use crate::core::{HIDDEN_ADDRESS, Login};
use crate::process::{self, GROUP, Process, Program, Rights};
use crate::sys;
use crate::tun::MTU;

pub struct Tunnel {
    pub process: Process,
    /// Port where the core talks SOCKS.
    pub socks: u16,
    /// What it wants to hear there. Without root there always is something.
    pub login: Option<Login>,
}

impl AsRawFd for Tunnel {
    fn as_raw_fd(&self) -> RawFd {
        self.process.as_raw_fd()
    }
}

impl Tunnel {
    pub fn start(program: &Program, device: BorrowedFd, socks: u16, login: Option<Login>) -> Result<Self> {
        let settings = settings(socks);
        debug!("hev gets {settings:?}, and has a password: {}", login.is_some());
        let mut command = program.command();
        command.arg(settings + &login.as_ref().map(credentials).unwrap_or_default());
        command.arg(device.as_raw_fd().to_string());
        sys::pass_on(&mut command, device.as_raw_fd());
        let user = match login {
            Some(_) => None,
            // It needs no rights at all. Without ambient capabilities the firewall knows the core as root.
            None => Some(if process::ambient_capabilities() { GROUP } else { 0 }),
        };
        let rights = Rights { user, capabilities: &[], last_signal: libc::SIGKILL, shares_ports: true };
        Ok(Self { process: Process::start(program, command, &[], rights)?, socks, login })
    }
}

/// YAML. Apps notice by themselves when nobody answers, so connections have no limits of their own.
fn settings(socks: u16) -> String {
    format!(
        "tunnel:\n  mtu: {MTU}\n\
         misc:\n  log-level: warn\n  tcp-read-write-timeout: 86400000\n  udp-read-write-timeout: 120000\n\
         socks5:\n  address: {HIDDEN_ADDRESS}\n  port: {socks}\n  udp: udp\n"
    )
}

/// More lines for the last part of the settings.
fn credentials(login: &Login) -> String {
    format!("  username: '{}'\n  password: '{}'\n", login.user, login.password)
}
