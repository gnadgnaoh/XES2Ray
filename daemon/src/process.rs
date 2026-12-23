//! Programs that work for the daemon, with no more rights than they need.

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, io};

use anyhow::{Context, Result, bail};
use log::{debug, info};

use crate::journal;
use crate::sys::{self, check};
use crate::xray::dns_port;

/// Group of all processes that carry traffic for the proxy. Android gives this number to nobody.
pub const GROUP: u32 = 8642;

/// Old Android kernels only let this group use the network.
const INTERNET_GROUP: u32 = 3003;

const OPEN_FILES: u64 = 65536;

/// A program of the app. It stays open, so it can be started again after an update has replaced the
/// file.
pub struct Program {
    name: &'static str,
    file: File,
}

impl Program {
    /// The files are named like libraries, because Android only unpacks those.
    pub fn open(directory: &Path, name: &'static str) -> Result<Self> {
        let path = directory.join(format!("lib{name}.so"));
        let file = File::open(&path).with_context(|| format!("cannot open {}", path.display()))?;
        Ok(Self { name, file })
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
        command
            .arg0(self.name)
            .env_clear()
            .envs(env::vars_os().filter(|(name, _)| name.to_string_lossy().starts_with("ANDROID_")))
            .env("PATH", env::var_os("PATH").unwrap_or_default());
        command
    }
}

/// What a process may do. The rest of root's rights are taken away for good.
#[derive(Clone, Copy)]
pub struct Rights {
    /// None if the daemon has no rights itself, so the process has the same user.
    pub user: Option<u32>,
    pub capabilities: &'static [u32],
    /// What it gets when the daemon is gone.
    pub last_signal: libc::c_int,
}

pub struct Process {
    name: &'static str,
    child: Child,
    output: OwnedFd,
    started: Instant,
}

impl AsRawFd for Process {
    /// Becomes readable when there is something for the log.
    fn as_raw_fd(&self) -> RawFd {
        self.output.as_raw_fd()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Process {
    pub fn start(program: &Program, mut command: Command, input: &[u8], rights: Rights) -> Result<Self> {
        let (output, writer) = pipe()?;
        let parent = std::process::id();
        let memory = memory_limit();
        command.stdin(Stdio::piped()).stdout(writer.try_clone()?).stderr(writer);
        unsafe { command.pre_exec(move || confine(rights, memory, parent)) };
        let mut child = command.spawn().with_context(|| format!("cannot run {}", program.name))?;
        info!(
            "{} is process {}, as user {:?} with rights {:?}",
            program.name,
            child.id(),
            rights.user,
            rights.capabilities
        );
        // If it ends without reading everything, what it prints tells why.
        let _ = child.stdin.take().unwrap().write_all(input);
        // The command holds the other end of the pipe, and would keep us from noticing that the
        // process is gone. It is dropped here.
        Ok(Self { name: program.name, child, output, started: Instant::now() })
    }

    /// Waits until `ready` is true.
    pub fn wait_until(&mut self, ready: impl Fn() -> bool) -> Result<()> {
        const LIMIT: Duration = Duration::from_secs(20);
        let mut printed = Vec::new();
        loop {
            let ready = ready();
            let before = printed.len();
            let alive = self.read_output(&mut printed);
            journal::add(&printed[before..]);
            if ready && alive {
                info!("{} is ready after {:?}", self.name, self.started.elapsed());
                return Ok(());
            }
            if !alive || self.started.elapsed() > LIMIT {
                let end = self.stop();
                bail!("{}", last_line(&printed).unwrap_or(end));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Returns whether there can be more. The output ends together with the process.
    pub fn read_output(&self, into: &mut Vec<u8>) -> bool {
        match sys::read_available(&self.output, into) {
            Ok(count) => count > 0,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        }
    }

    /// Makes sure that the process ends, and tells how it did.
    pub fn stop(&mut self) -> String {
        const LIMIT: Duration = Duration::from_secs(5);
        let asked = Instant::now();
        // The number of a process that has ended may belong to another one by now.
        if matches!(self.child.try_wait(), Ok(None)) {
            debug!("process {} of {} has to end", self.child.id(), self.name);
            unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        }
        loop {
            match self.child.try_wait() {
                Ok(None) if asked.elapsed() > LIMIT => {
                    let _ = self.child.kill();
                }
                Ok(None) => {}
                Ok(Some(status)) => {
                    debug!("process {} of {} has ended with {status}", self.child.id(), self.name);
                    return format!("{} ended with {status}", self.name);
                }
                Err(e) => return format!("{} is lost: {e}", self.name),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Writes down what `process` has printed. Once it is gone this returns how it ended.
pub fn hear(process: &mut Process) -> Option<String> {
    let mut printed = Vec::new();
    let alive = process.read_output(&mut printed);
    journal::add(&printed);
    (!alive).then(|| process.stop())
}

/// The last thing a program said, without what Xray puts in front of its errors.
fn last_line(printed: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(printed);
    let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
    Some(line.trim().trim_start_matches("Failed to start: ").to_owned())
}

/// A port that nothing uses, and neither the one for DNS that belongs to it. Below the range from which
/// connections get theirs.
pub fn free_port(ipv6: bool) -> Result<u16> {
    use std::hash::{BuildHasher, Hasher, RandomState};
    use std::net::{TcpListener, UdpSocket};
    for _ in 0..100 {
        let port = 10_000 + (RandomState::new().build_hasher().finish() % 20_000) as u16;
        let free = |address: &str| {
            [port, dns_port(port)]
                .into_iter()
                .all(|port| TcpListener::bind((address, port)).is_ok() && UdpSocket::bind((address, port)).is_ok())
        };
        if free("0.0.0.0") && (!ipv6 || free("::")) {
            return Ok(port);
        }
    }
    bail!("no free port")
}

pub fn has_ipv6() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// How many sockets wait at `port`. `table` is one of tcp, udp, tcp6 and udp6.
pub fn listeners(table: &str, port: u16) -> usize {
    listed(table, &fs::read_to_string(format!("/proc/net/{table}")).unwrap_or_default(), port)
}

fn listed(table: &str, list: &str, port: u16) -> usize {
    // States of listening TCP sockets and of UDP sockets without a peer. That is only the last digit, as
    // some kernels of Android use the other one to mark sockets that take connections to any address.
    let state = if table.starts_with("tcp") { 'A' } else { '7' };
    let end = format!(":{port:04X}");
    let waits = |line: &&str| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let is_here = fields.next().is_some_and(|local| local.ends_with(&end));
        is_here && fields.nth(1).is_some_and(|found| found.ends_with(state))
    };
    list.lines().filter(waits).count()
}

/// A pipe whose reading end never blocks.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read, write) = io::pipe()?;
    sys::set_nonblocking(&read)?;
    Ok((read.into(), write.into()))
}

/// Whether a process can have rights without being root.
pub fn ambient_capabilities() -> bool {
    const ANY: u32 = 0;
    unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_IS_SET, ANY, 0, 0) >= 0 }
}

/// A process may take an eighth of the memory. Without a limit a slow server could fill all of it
/// with uploads that wait to be sent.
fn memory_limit() -> u64 {
    const MIB: u64 = 1 << 20;
    let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) }.max(0) as u64;
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64;
    (pages * size / 8).clamp(256 * MIB, 1024 * MIB)
}

/// Gives up everything that is not in `rights`. Runs in the new process, where only plain system
/// calls are allowed.
fn confine(rights: Rights, memory: u64, parent: u32) -> io::Result<()> {
    unsafe {
        // The daemon blocks the signals it reads from a descriptor, and a new process would, too.
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        check(libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut()))?;
        for (limit, value) in [(libc::RLIMIT_NOFILE, OPEN_FILES), (libc::RLIMIT_DATA, memory), (libc::RLIMIT_CORE, 0)] {
            let value = libc::rlimit { rlim_cur: value as _, rlim_max: value as _ };
            // Not everyone may raise a limit. The programs work with less, too.
            libc::setrlimit(limit, &value);
        }
        if let Some(user) = rights.user {
            become_user(user, rights.capabilities)?;
        }
        // Changing the user clears this, so it comes last.
        check(libc::prctl(libc::PR_SET_PDEATHSIG, rights.last_signal))?;
        if libc::getppid() as u32 != parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
    }
    Ok(())
}

/// Gives up being root, but for `capabilities`.
fn become_user(user: u32, capabilities: &[u32]) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Sets {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION: u32 = 0x2008_0522;

    unsafe {
        for capability in (0..64).filter(|number| !capabilities.contains(number)) {
            // Fails for numbers the kernel does not know.
            libc::prctl(libc::PR_CAPBSET_DROP, capability, 0, 0, 0);
        }
        check(libc::setgroups(1, &INTERNET_GROUP))?;
        check(libc::setresgid(GROUP, GROUP, GROUP))?;
        if user != 0 {
            check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
            check(libc::setresuid(user, user, user))?;
            let mask = capabilities.iter().fold(0, |mask, number| mask | 1 << number);
            let sets = [
                Sets { effective: mask, permitted: mask, inheritable: mask },
                Sets { effective: 0, permitted: 0, inheritable: 0 },
            ];
            check(libc::syscall(libc::SYS_capset, &Header { version: VERSION, pid: 0 }, &sets) as i32)?;
            for &capability in capabilities {
                check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, capability, 0, 0))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_the_last_line() {
        let printed = b"Xray 26\nFailed to start: main: no port\n\n";
        assert_eq!(last_line(printed).unwrap(), "main: no port");
        assert_eq!(last_line(b"\n"), None);
    }

    #[test]
    fn listeners_are_counted() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(listeners("tcp", port), 1);
        drop(listener);
        assert_eq!(listeners("tcp", port), 0);
    }

    #[test]
    fn kernels_of_android_mark_some_listeners() {
        let list = |state: &str| {
            format!(
                "  sl  local_address rem_address   st\n   0: 00000000:3039 00000000:0000 {state} 00000000:00000000\n"
            )
        };
        for (table, state, count) in
            [("tcp", "0A", 1), ("tcp", "8A", 1), ("tcp", "81", 0), ("udp", "07", 1), ("udp", "87", 1), ("udp", "01", 0)]
        {
            assert_eq!(listed(table, &list(state), 0x3039), count, "{table} {state}");
            assert_eq!(listed(table, &list(state), 0x3038), 0);
        }
    }
}
