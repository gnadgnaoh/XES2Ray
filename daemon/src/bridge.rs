//! bpf2socks, the way to the core for kernels without TPROXY.
//!
//! Its programs in the kernel change where a socket connects to before there is any packet. What
//! arrives instead at bpf2socks is passed on to the core as SOCKS5.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use log::debug;
use serde_json::{Value, json};

use crate::core::HIDDEN_ADDRESS;
use crate::network::{self, Network, Range};
use crate::process::{self, Process, Program, Rights, free_port, listeners};
use crate::route::Family;
use crate::{android, bpf, state, sys};

/// Where its programs and tables have names.
const PINS: &str = "/sys/fs/bpf/xes2ray";

/// Attaching programs and changing tables on kernels of any age, and raising its own limits.
const CAPABILITIES: [u32; 6] = [12, 13, 21, 24, 38, 39];

/// It ends by itself within a few milliseconds, but the kernel may keep it waiting.
const LIMIT: Duration = Duration::from_secs(20);

/// The addresses that stand for real destinations.
pub fn tokens(family: Family) -> Range {
    match family {
        Family::V4 => Range { address: IpAddr::V4(Ipv4Addr::new(127, 128, 0, 0)), prefix: 9 },
        Family::V6 => {
            let address = Ipv6Addr::new(0xfd7a, 0x7374, 0x6572, 0x6973, 0, 0, 0, 0);
            Range { address: IpAddr::V6(address), prefix: 64 }
        }
    }
}

/// The program that looks at packets coming in from hotspot clients, and the one for the way back.
pub fn hotspot_programs() -> [PathBuf; 2] {
    ["tc_ingress", "tc_egress"].map(|name| Path::new(PINS).join(name))
}

/// What it works for. It cannot change that while it runs.
#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    /// Port where the core talks SOCKS.
    pub socks: u16,
    /// Ranges of user IDs, and whether they are the only ones that use the proxy or the only ones that do not.
    pub users: Vec<(u32, u32)>,
    pub only_users: bool,
    pub hotspot: bool,
    pub ipv6: bool,
}

pub struct Bridge {
    pub process: Process,
    pub task: Task,
    /// Where it takes connections.
    pub port: u16,
    /// Ranges in its tables of direct destinations.
    neighbours: Vec<Range>,
}

impl AsRawFd for Bridge {
    fn as_raw_fd(&self) -> RawFd {
        self.process.as_raw_fd()
    }
}

impl Bridge {
    /// Starts bpf2socks and waits until it takes connections.
    pub fn start(program: &Program, task: Task) -> Result<Self> {
        clean_up(program)?;
        let ipv6 = process::has_ipv6();
        let port = free_port(ipv6)?;
        let config = config(&task, port)?.to_string();
        debug!("bpf2socks gets {config}");
        fs::write(config_file(), config)?;

        let rights = Rights { user: Some(0), capabilities: &CAPABILITIES, last_signal: libc::SIGTERM };
        let mut process = Process::start(program, command(program, "--start"), &[], rights)?;
        let tables: &[&str] = if ipv6 { &["tcp", "udp", "tcp6", "udp6"] } else { &["tcp", "udp"] };
        if let Err(e) = process.wait_until(|| tables.iter().all(|table| listeners(table, port) > 0)) {
            bail!("{}", missing(program).unwrap_or_else(|| format!("bpf2socks does not start: {e:#}")));
        }
        Ok(Self { process, task, port, neighbours: Vec::new() })
    }

    /// Connections to networks that the phone is part of stay direct.
    pub fn follow(&mut self, network: &Network) -> Result<()> {
        if self.neighbours == network.connected {
            return Ok(());
        }
        debug!("bpf2socks leaves out {:?} instead of {:?}", network.connected, self.neighbours);
        let table = |range: &Range| {
            let name = if range.address.is_ipv4() { "local_addr_v4" } else { "local_addr_v6" };
            bpf::open(&Path::new(PINS).join(name))
        };
        let update = || -> io::Result<()> {
            for range in self.neighbours.iter().filter(|range| !network.connected.contains(range)) {
                bpf::remove(&table(range)?, &key(range))?;
            }
            for range in &network.connected {
                bpf::insert(&table(range)?, &key(range), &[1])?;
            }
            Ok(())
        };
        update().context("cannot tell bpf2socks about the network")?;
        self.neighbours = network.connected.clone();
        Ok(())
    }
}

/// `struct bpf_lpm_trie_key`
fn key(range: &Range) -> Vec<u8> {
    let mut key = u32::from(range.prefix).to_ne_bytes().to_vec();
    match range.address {
        IpAddr::V4(address) => key.extend(address.octets()),
        IpAddr::V6(address) => key.extend(address.octets()),
    }
    key
}

/// Ends bpf2socks if it still runs, and removes everything it has left in the kernel. As long as
/// its config is there, there can be something.
pub fn clean_up(program: &Program) -> Result<()> {
    if !config_file().exists() {
        return Ok(());
    }
    sys::run(&mut command(program, "--stop"), &[], LIMIT)?;
    let _ = fs::remove_dir(PINS);
    // Since version 1.2.8 it keeps the file by which it knows that no other one runs.
    let _ = fs::remove_file(state::path("bpf2socks.pid.lock"));
    fs::remove_file(config_file())?;
    Ok(())
}

/// What the kernel lacks, if that is why bpf2socks does not start.
fn missing(program: &Program) -> Option<String> {
    let mut command = command(program, "--probe");
    let answer = command.output().ok()?.stdout;
    debug!("bpf2socks says about the kernel: {}", String::from_utf8_lossy(&answer));
    let answer: Value = serde_json::from_slice(&answer).ok()?;
    let reason = answer["message"].as_str()?;
    (answer["supported"] == false).then(|| format!("this kernel cannot run bpf2socks: {reason}"))
}

fn command(program: &Program, action: &str) -> Command {
    let mut command = program.command();
    // While its file with the process ID is locked, no second one can start.
    command.args([action, "--dns-enhancement", "--config"]).arg(config_file());
    command.arg("--pid").arg(state::path("bpf2socks.pid"));
    command
}

fn config_file() -> PathBuf {
    state::path("bpf2socks.json")
}

fn config(task: &Task, port: u16) -> Result<Value> {
    const ALL_BUT: u32 = 0;
    const ONLY: u32 = 1;
    let mut users: Vec<u32> = task.users.iter().flat_map(|&(first, last)| first..=last).collect();
    if task.only_users {
        // The system and DNS resolver ask DNS servers on behalf of all apps.
        users.insert(0, 1051);
        users.insert(0, 0);
    }
    let private = |family| network::private(family).map(Range::to_string).collect::<Vec<_>>();
    Ok(json!({
        "socksHost": HIDDEN_ADDRESS,
        "socksPort": task.socks,
        "bridgeListenAddress": Ipv4Addr::UNSPECIFIED,
        "bridgePort": port,
        "tokenIpv4Prefix": tokens(Family::V4).to_string(),
        "tokenIpv6Prefix": tokens(Family::V6).to_string(),
        "cgroupPath": android::all_processes().context("this kernel has no control groups of version 2")?,
        "pinnedObjectDir": PINS,
        "enableIpv6": task.ipv6,
        "enableDnsHijack": true,
        // It only matters whether there is a name.
        "hotspotInterfaces": if task.hotspot { vec!["hotspot"] } else { vec![] },
        "bypassPrivateCidrsV4": private(Family::V4),
        "bypassPrivateCidrsV6": private(Family::V6),
        "policy": { "mode": if task.only_users { ONLY } else { ALL_BUT }, "uids": users },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_start_with_the_length_of_the_prefix() {
        assert_eq!(key(&tokens(Family::V4)), [9, 0, 0, 0, 127, 128, 0, 0]);
        assert_eq!(key(&tokens(Family::V6)).len(), 20);
    }
}
