//! Thin wrappers around the system calls that the standard library lacks.

use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use log::debug;

pub fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

/// Takes ownership of a descriptor that a system call just returned.
pub fn owned(result: libc::c_int) -> io::Result<OwnedFd> {
    check(result).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Tells which of many descriptors can be read. Each has a number of the caller's choice.
pub struct Poll(OwnedFd);

impl Poll {
    pub fn new() -> io::Result<Self> {
        owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }).map(Self)
    }

    pub fn add(&self, fd: &impl AsRawFd, number: u64) -> io::Result<()> {
        self.set(libc::EPOLL_CTL_ADD, fd, number, libc::EPOLLIN as u32)
    }

    /// Registers `fd` with `EPOLLWAKEUP` so the kernel stays awake until the caller reads it, falling back
    /// to normal `EPOLLIN` on kernels or privileges that reject `EPOLLWAKEUP`.
    pub fn add_wake(&self, fd: &impl AsRawFd, number: u64) -> io::Result<()> {
        let events = (libc::EPOLLIN | libc::EPOLLWAKEUP) as u32;
        match self.set(libc::EPOLL_CTL_ADD, fd, number, events) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EPERM)) => self.add(fd, number),
            other => other,
        }
    }

    /// Gives something that has been added another number.
    pub fn renumber(&self, fd: &impl AsRawFd, number: u64) -> io::Result<()> {
        self.set(libc::EPOLL_CTL_MOD, fd, number, libc::EPOLLIN as u32)
    }

    fn set(&self, operation: libc::c_int, fd: &impl AsRawFd, number: u64, events: u32) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: number };
        check(unsafe { libc::epoll_ctl(self.0.as_raw_fd(), operation, fd.as_raw_fd(), &mut event) }).map(drop)
    }

    /// Waits until something can be read or `deadline` has passed. The clock behind it stands still
    /// while the phone sleeps, so waiting never wakes it up.
    pub fn wait(&self, deadline: Option<Instant>) -> io::Result<Vec<u64>> {
        let timeout = deadline.map_or(-1, milliseconds);
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
        match check(unsafe { libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), events.len() as i32, timeout) })
        {
            Ok(count) => Ok(events[..count as usize].iter().map(|event| event.u64).collect()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

/// How long it is until then. Rounded up, or the last millisecond would be spent spinning.
fn milliseconds(end: Instant) -> i32 {
    end.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000).min(i32::MAX as u128) as i32
}

/// Delivers `signals` through a descriptor instead of a handler.
pub fn signal_fd(signals: &[libc::c_int]) -> io::Result<OwnedFd> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for &signal in signals {
            libc::sigaddset(&mut set, signal);
        }
        check(libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()))?;
        owned(libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK))
    }
}

/// Numbers of the signals waiting in a descriptor made by [`signal_fd`].
pub fn signals(fd: &impl AsRawFd) -> Vec<i32> {
    let mut found = Vec::new();
    loop {
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info);
        let read = unsafe { libc::read(fd.as_raw_fd(), (&raw mut info).cast(), size) };
        if read != size as isize {
            return found;
        }
        found.push(info.ssi_signo as i32);
    }
}

/// Reads what is there without waiting. An empty answer means the other side is gone.
pub fn read_available(fd: &impl AsRawFd, into: &mut Vec<u8>) -> io::Result<usize> {
    let mut chunk = [0u8; 16384];
    let mut total = 0;
    loop {
        let count = unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        match count {
            1.. => {
                into.extend_from_slice(&chunk[..count as usize]);
                total += count as usize;
            }
            0 => return Ok(total),
            _ => {
                let error = io::Error::last_os_error();
                return match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock if total > 0 => Ok(total),
                    _ => Err(error),
                };
            }
        }
    }
}

/// Waits until `fd` is ready for `events`, or gives up at `end`. A socket with a limit of its own may do so
/// too early, such as when the phone falls asleep.
fn wait(fd: &impl AsRawFd, events: libc::c_short, end: Instant) -> io::Result<()> {
    let mut event = libc::pollfd { fd: fd.as_raw_fd(), events, revents: 0 };
    loop {
        match check(unsafe { libc::poll(&mut event, 1, milliseconds(end)) }) {
            Ok(0) => return Err(io::ErrorKind::TimedOut.into()),
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Reads as soon as there is something, but does not wait longer than until `end`.
pub fn read_until(fd: &impl AsRawFd, into: &mut [u8], end: Instant) -> io::Result<usize> {
    wait(fd, libc::POLLIN, end)?;
    let count = unsafe { libc::read(fd.as_raw_fd(), into.as_mut_ptr().cast(), into.len()) };
    check(count as i32).map(|count| count as usize)
}

/// Writes everything to a descriptor that does not block. Without room for more it waits, but not
/// longer than `patience`.
pub fn write_all(fd: &impl AsRawFd, mut bytes: &[u8], patience: Duration) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        if count >= 0 {
            bytes = &bytes[count as usize..];
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock {
            return Err(error);
        }
        wait(fd, libc::POLLOUT, Instant::now() + patience)?;
    }
    Ok(())
}

/// Waits for bytes from a Unix socket until `end`, and for the descriptor that may come along with them.
pub fn receive(socket: &impl AsRawFd, into: &mut Vec<u8>, end: Instant) -> io::Result<(usize, Option<OwnedFd>)> {
    const SPACE: usize = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    #[repr(C, align(8))]
    struct Control([u8; SPACE]);

    let (mut chunk, mut control) = ([0u8; 4096], Control([0; SPACE]));
    let mut part = libc::iovec { iov_base: chunk.as_mut_ptr().cast(), iov_len: chunk.len() };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut part;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = SPACE as _;
    wait(socket, libc::POLLIN, end)?;
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    check(count as i32)?;
    into.extend_from_slice(&chunk[..count as usize]);
    let passed = unsafe {
        let head = libc::CMSG_FIRSTHDR(&message);
        let is_descriptor =
            !head.is_null() && (*head).cmsg_level == libc::SOL_SOCKET && (*head).cmsg_type == libc::SCM_RIGHTS;
        is_descriptor.then(|| OwnedFd::from_raw_fd(libc::CMSG_DATA(head).cast::<RawFd>().read_unaligned()))
    };
    Ok((count as usize, passed))
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// The numbers at the start of the kernel's version.
pub fn kernel_version() -> Vec<u32> {
    let mut names: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut names) };
    text(&names.release).split(|c: char| !c.is_ascii_digit()).map_while(|part| part.parse().ok()).collect()
}

/// What a system call has written into a field of fixed size.
fn text(field: &[libc::c_char]) -> String {
    field.iter().take_while(|&&letter| letter != 0).map(|&letter| letter as u8 as char).collect()
}

/// The number of a network interface, or None if it is not there.
pub fn index_of(interface: &str) -> io::Result<Option<u32>> {
    let name = CString::new(interface)?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    Ok((index != 0).then_some(index))
}

/// Lets a new process have `descriptor`, too, by the same number.
pub fn pass_on(command: &mut Command, descriptor: impl AsRawFd + Send + Sync + 'static) {
    unsafe { command.pre_exec(move || check(libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, 0)).map(drop)) };
}

/// Name of the network device that `tunnel` belongs to.
pub fn device_name(tunnel: &impl AsRawFd) -> io::Result<String> {
    // The kernel's header defines it with the size of an int, but it fills in all of this.
    const TUNGETIFF: u32 = 0x8004_54d2;
    let mut device: libc::ifreq = unsafe { std::mem::zeroed() };
    check(unsafe { libc::ioctl(tunnel.as_raw_fd(), TUNGETIFF as _, &mut device) })?;
    Ok(text(&device.ifr_name))
}

pub fn set_nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    unsafe {
        let flags = check(libc::fcntl(fd.as_raw_fd(), libc::F_GETFL))?;
        check(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)).map(drop)
    }
}

/// Runs a helper program to its end, feeding it `input`. It is killed if it takes longer than `limit`.
pub fn run(command: &mut Command, input: &[u8], limit: Duration) -> Result<Output> {
    let name = command.get_program().to_string_lossy().into_owned();
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run {name}"))?;
    // All input is small enough for the pipe, so none of this can block on a helper that hangs.
    let sent = std::io::Write::write_all(&mut child.stdin.take().unwrap(), input);
    let (mut out_pipe, mut err_pipe) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    set_nonblocking(&out_pipe)?;
    set_nonblocking(&err_pipe)?;
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (mut out_open, mut err_open) = (true, true);
    let mut chunk = [0u8; 8192];
    let mut drain = |pipe: &mut dyn Read, open: &mut bool, buf: &mut Vec<u8>| -> io::Result<()> {
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    *open = false;
                    return Ok(());
                }
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    };
    while out_open || err_open {
        let elapsed = started.elapsed();
        if elapsed > limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{name} did not finish");
        }
        let mut fds = [
            libc::pollfd { fd: if out_open { out_pipe.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: if err_open { err_pipe.as_raw_fd() } else { -1 }, events: libc::POLLIN, revents: 0 },
        ];
        let wait_ms = limit.saturating_sub(elapsed).as_millis().clamp(1, 50) as i32;
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait_ms) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e.into());
            }
            continue;
        }
        if out_open && fds[0].revents != 0 {
            drain(&mut out_pipe, &mut out_open, &mut stdout)?;
        }
        if err_open && fds[1].revents != 0 {
            drain(&mut err_pipe, &mut err_open, &mut stderr)?;
        }
    }
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!("{name} did not finish");
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let output = Output { status, stdout, stderr };
    debug!("{command:?} took {:?}: {}", started.elapsed(), output.status);
    if output.status.success() {
        sent.with_context(|| format!("{name} did not read its input"))?;
        return Ok(output);
    }
    bail!("{name} failed: {}", String::from_utf8_lossy(&output.stderr).trim())
}
