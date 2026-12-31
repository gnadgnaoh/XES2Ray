//! Thin wrappers around system calls. Whatever would have to wait returns `None`.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

pub const IN: u32 = (libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLET) as u32;
pub const OUT: u32 = libc::EPOLLOUT as u32;
/// Tells each time that there is something, not only when more has come.
pub const WHILE_IN: u32 = libc::EPOLLIN as u32;
pub const HANGUP: u32 = (libc::EPOLLRDHUP | libc::EPOLLHUP | libc::EPOLLERR) as u32;
pub const ERROR: u32 = libc::EPOLLERR as u32;
/// Nobody is at the other end any more.
pub const GONE: u32 = (libc::EPOLLHUP | libc::EPOLLERR) as u32;

const IP_TRANSPARENT: i32 = 19;
const IPV6_TRANSPARENT: i32 = 75;
const IP_ORIGINAL: i32 = 20;
const IPV6_ORIGINAL: i32 = 74;
const SO_ORIGINAL_DST: i32 = 80;
const UDP_SEGMENT: i32 = 103;
const UDP_GRO: i32 = 104;

fn check(mut call: impl FnMut() -> libc::ssize_t) -> io::Result<Option<usize>> {
    loop {
        let result = call();
        if result >= 0 {
            return Ok(Some(result as usize));
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => {}
            io::ErrorKind::WouldBlock => return Ok(None),
            _ => return Err(error),
        }
    }
}

pub fn part(data: &[u8]) -> libc::iovec {
    libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() }
}

/// The same for memory that gets filled.
pub fn room(data: &mut [u8]) -> libc::iovec {
    libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() }
}

pub fn size(parts: &[libc::iovec]) -> usize {
    parts.iter().map(|part| part.iov_len).sum()
}

/// # Safety
/// The part must still be there.
pub unsafe fn slice<'a>(part: &libc::iovec) -> &'a [u8] {
    unsafe { std::slice::from_raw_parts(part.iov_base.cast(), part.iov_len) }
}

/// Reads into several places. `Some(0)` is the end.
///
/// # Safety
/// The parts must be writable.
pub unsafe fn read(from: &impl AsRawFd, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
    check(|| unsafe { libc::readv(from.as_raw_fd(), parts.as_ptr(), parts.len() as i32) })
}

pub fn receive(from: &impl AsRawFd, data: &mut [u8]) -> io::Result<Option<usize>> {
    unsafe { read(from, &[room(data)]) }
}

/// Writes to something that is no socket.
///
/// # Safety
/// The parts must be readable.
pub unsafe fn write(to: &impl AsRawFd, parts: &[libc::iovec]) -> io::Result<Option<usize>> {
    check(|| unsafe { libc::writev(to.as_raw_fd(), parts.as_ptr(), parts.len() as i32) })
}

/// Looks at what has come in, and leaves it there.
pub fn peek(from: &impl AsRawFd, room: &mut [u8]) -> io::Result<Option<usize>> {
    let (room, size) = (room.as_mut_ptr(), room.len());
    check(|| unsafe { libc::recv(from.as_raw_fd(), room.cast(), size, libc::MSG_PEEK) })
}

/// Leaves out what was [seen](peek).
pub fn skip(from: &impl AsRawFd, mut count: usize) -> io::Result<()> {
    let mut room = [0; 600];
    while count > 0 {
        let size = count.min(room.len());
        match receive(from, &mut room[..size])? {
            None | Some(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Some(done) => count -= done,
        }
    }
    Ok(())
}

/// # Safety
/// The parts must be readable.
pub unsafe fn send(to: &impl AsRawFd, parts: &[libc::iovec], flags: i32) -> io::Result<Option<usize>> {
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = parts.as_ptr().cast_mut();
    message.msg_iovlen = parts.len().min(libc::UIO_MAXIOV as usize) as _;
    check(|| unsafe { libc::sendmsg(to.as_raw_fd(), &message, flags | libc::MSG_NOSIGNAL) })
}

pub fn accept(from: &impl AsRawFd) -> io::Result<Option<OwnedFd>> {
    let flags = libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let nobody = std::ptr::null_mut();
    let socket = check(|| unsafe { libc::accept4(from.as_raw_fd(), nobody, nobody.cast(), flags) as _ })?;
    Ok(socket.map(|fd| unsafe { OwnedFd::from_raw_fd(fd as i32) }))
}

/// What a socket speaks: `tcp4`, `udp6` and so on.
pub fn kind(socket: &impl AsRawFd) -> io::Result<&'static str> {
    let socket = unsafe { BorrowedFd::borrow_raw(socket.as_raw_fd()) };
    let socket = socket2::SockRef::from(&socket);
    let is_v6 = socket.domain()? == socket2::Domain::IPV6;
    Ok(match (socket.r#type()? == socket2::Type::DGRAM, is_v6) {
        (false, false) => "tcp4",
        (false, true) => "tcp6",
        (true, false) => "udp4",
        (true, true) => "udp6",
    })
}

/// Sets an option of a socket.
pub fn set<T>(socket: &impl AsRawFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    set_bytes(socket, level, name, unsafe { std::slice::from_raw_parts((&raw const *value).cast(), size_of::<T>()) })
}

pub fn set_bytes(socket: &impl AsRawFd, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
    let size = value.len() as libc::socklen_t;
    let result = unsafe { libc::setsockopt(socket.as_raw_fd(), level, name, value.as_ptr().cast(), size) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Reads an option of a socket that is a number.
pub fn get(socket: &impl AsRawFd, level: i32, name: i32) -> io::Result<i32> {
    let (mut value, mut size) = (0i32, size_of::<i32>() as libc::socklen_t);
    let result = unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, (&raw mut value).cast(), &mut size) };
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(value) }
}

/// Wakes us only when at least this much has come in.
pub fn least(socket: &impl AsRawFd, count: i32) {
    let _ = set(socket, libc::SOL_SOCKET, libc::SO_RCVLOWAT, &count);
}

/// Lets a socket have any address, and with `original` tell where each datagram wanted to go.
pub fn transparent(socket: &impl AsRawFd, v6: bool, original: bool) -> io::Result<()> {
    let (level, transparent, destination) = if v6 {
        (libc::SOL_IPV6, IPV6_TRANSPARENT, IPV6_ORIGINAL)
    } else {
        (libc::SOL_IP, IP_TRANSPARENT, IP_ORIGINAL)
    };
    set(socket, level, transparent, &1i32)?;
    if original {
        set(socket, level, destination, &1i32)?;
        if v6 {
            let _ = set(socket, libc::SOL_IPV6, libc::IPV6_RECVTCLASS, &1i32);
        } else {
            let _ = set(socket, libc::SOL_IP, libc::IP_RECVTOS, &1i32);
        }
    }
    Ok(())
}

/// Where a connection wanted to go before the firewall gave it another destination.
pub fn redirected(socket: &impl AsRawFd) -> io::Result<SocketAddr> {
    let mut found: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_IP, SO_ORIGINAL_DST, (&raw mut found).cast(), &mut size)
    };
    if result < 0 {
        size = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(socket.as_raw_fd(), libc::SOL_IPV6, SO_ORIGINAL_DST, (&raw mut found).cast(), &mut size)
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    address(&found).ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
}

fn address(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    let from = (&raw const *storage).cast::<libc::c_void>();
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let found = unsafe { &*from.cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(found.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(found.sin_port)).into())
        }
        libc::AF_INET6 => {
            let found = unsafe { &*from.cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(found.sin6_addr.s6_addr);
            Some(SocketAddrV6::new(ip, u16::from_be(found.sin6_port), 0, found.sin6_scope_id).into())
        }
        _ => None,
    }
}

/// Datagrams that are read at once, and the most that one of them carries. Xray takes no larger ones.
pub const BATCH: usize = 32;
pub const SLOT: usize = 8192;

/// Room for what the kernel says about each datagram.
pub struct Batch {
    heads: [libc::mmsghdr; BATCH],
    parts: [libc::iovec; BATCH],
    froms: [libc::sockaddr_storage; BATCH],
    controls: [[u64; 16]; BATCH],
}

/// Enables passive IP TTL / IPv6 hop-limit ancillary data on a UDP socket.
pub fn enable_recv_ttl(socket: &impl AsRawFd, v6: bool) {
    if v6 {
        let _ = set(socket, libc::SOL_IPV6, libc::IPV6_RECVHOPLIMIT, &1i32);
    } else {
        let _ = set(socket, libc::SOL_IP, libc::IP_RECVTTL, &1i32);
    }
}

pub struct Datagram {
    pub from: SocketAddr,
    /// Where it wanted to go, if the socket [knows](transparent) that.
    pub to: Option<SocketAddr>,
    pub tos: Option<u8>,
    pub size: usize,
}

impl Batch {
    pub fn new() -> Box<Self> {
        unsafe { Box::<Self>::new_zeroed().assume_init() }
    }

    /// Reads what has come in, each datagram into a `slot` of `room`.
    pub fn receive(&mut self, from: &impl AsRawFd, room: &mut [u8], slot: usize) -> io::Result<usize> {
        let count = (room.len() / slot).min(BATCH) as u32;
        for (at, slot) in room.chunks_exact_mut(slot).take(BATCH).enumerate() {
            self.parts[at] = part(slot);
            let head = &mut self.heads[at].msg_hdr;
            head.msg_name = (&raw mut self.froms[at]).cast();
            head.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            head.msg_iov = &mut self.parts[at];
            head.msg_iovlen = 1;
            head.msg_control = self.controls[at].as_mut_ptr().cast();
            head.msg_controllen = size_of::<[u64; 16]>() as _;
            head.msg_flags = 0;
        }
        let nobody = std::ptr::null_mut();
        let flags = libc::MSG_DONTWAIT as _;
        let count =
            check(|| unsafe { libc::recvmmsg(from.as_raw_fd(), self.heads.as_mut_ptr(), count, flags, nobody) as _ })?;
        Ok(count.unwrap_or(0))
    }

    /// None if it was cut, or comes from nowhere.
    pub fn get(&self, at: usize) -> Option<Datagram> {
        let (size, _, to, tos, _) = self.look(at)?;
        Some(Datagram { from: address(&self.froms[at])?, to, tos, size })
    }

    /// The size, and how large each datagram is if there are [several](joins_datagrams). None if it was cut.
    pub fn measure(&self, at: usize) -> Option<(usize, usize)> {
        self.look(at).map(|(size, each, ..)| (size, each))
    }

    /// Like [`measure`](Self::measure), also returning the received IP TTL / IPv6 hop limit if available.
    pub fn measure_with_ttl(&self, at: usize) -> Option<(usize, usize, Option<u8>)> {
        self.look(at).map(|(size, each, _, _, ttl)| (size, each, ttl))
    }

    fn look(&self, at: usize) -> Option<(usize, usize, Option<SocketAddr>, Option<u8>, Option<u8>)> {
        let head = &self.heads[at];
        if head.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return None;
        }
        let size = head.msg_len as usize;
        let (mut to, mut each, mut tos, mut ttl) = (None, size, None, None);
        let mut control = unsafe { libc::CMSG_FIRSTHDR(&head.msg_hdr) };
        while let Some(found) = unsafe { control.as_ref() } {
            if matches!(
                (found.cmsg_level, found.cmsg_type),
                (libc::SOL_IP, IP_ORIGINAL) | (libc::SOL_IPV6, IPV6_ORIGINAL)
            ) {
                let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
                let size = if found.cmsg_level == libc::SOL_IP {
                    size_of::<libc::sockaddr_in>()
                } else {
                    size_of::<libc::sockaddr_in6>()
                };
                unsafe { std::ptr::copy_nonoverlapping(libc::CMSG_DATA(control), (&raw mut storage).cast(), size) };
                to = address(&storage);
            } else if (found.cmsg_level, found.cmsg_type) == (libc::SOL_UDP, UDP_GRO) {
                each = unsafe { libc::CMSG_DATA(control).cast::<libc::c_int>().read_unaligned() }.max(1) as usize;
            } else if matches!(
                (found.cmsg_level, found.cmsg_type),
                (libc::SOL_IP, libc::IP_TOS)
                    | (libc::SOL_IP, libc::IP_RECVTOS)
                    | (libc::SOL_IPV6, libc::IPV6_TCLASS)
            ) {
                tos = Some(unsafe { *libc::CMSG_DATA(control) });
            } else if matches!(
                (found.cmsg_level, found.cmsg_type),
                (libc::SOL_IP, libc::IP_TTL) | (libc::SOL_IPV6, libc::IPV6_HOPLIMIT)
            ) {
                let val = unsafe { libc::CMSG_DATA(control).cast::<libc::c_int>().read_unaligned() };
                if (1..=255).contains(&val) {
                    ttl = Some(val as u8);
                }
            }
            control = unsafe { libc::CMSG_NXTHDR(&head.msg_hdr, control) };
        }
        Some((size, each, to, tos, ttl))
    }
}

/// Sends datagrams to one address, each put together from two parts. What the kernel has no room for is
/// lost, as anywhere else on the way.
///
/// # Safety
/// The parts must be readable.
pub unsafe fn send_datagrams(from: &impl AsRawFd, to: SocketAddr, datagrams: &[[libc::iovec; 2]]) -> io::Result<()> {
    let to = socket2::SockAddr::from(to);
    let mut heads: [MaybeUninit<libc::mmsghdr>; BATCH] = [const { MaybeUninit::zeroed() }; BATCH];
    for datagrams in datagrams.chunks(BATCH) {
        for (head, parts) in heads.iter_mut().zip(datagrams) {
            let head = unsafe { &mut head.assume_init_mut().msg_hdr };
            head.msg_name = to.as_ptr().cast_mut().cast();
            head.msg_namelen = to.len();
            head.msg_iov = parts.as_ptr().cast_mut();
            head.msg_iovlen = 2;
        }
        let mut done = 0;
        while done < datagrams.len() {
            let first = heads[done..].as_mut_ptr().cast();
            let count = (datagrams.len() - done) as u32;
            let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
            match check(|| unsafe { libc::sendmmsg(from.as_raw_fd(), first, count, flags as _) as _ })? {
                None | Some(0) => return Ok(()),
                Some(count) => done += count,
            }
        }
    }
    Ok(())
}

/// Has the kernel hand over datagrams of the same size that follow each other as one, up to 64 KB. Kernels
/// before 5.0 cannot do that.
pub fn joins_datagrams(socket: &impl AsRawFd) -> bool {
    set(socket, libc::SOL_UDP, UDP_GRO, &1i32).is_ok()
}

/// Whether the kernel can [cut](send_cut) what is sent into datagrams. That came with 4.18.
pub fn cuts_datagrams(socket: &impl AsRawFd) -> bool {
    set(socket, libc::SOL_UDP, UDP_SEGMENT, &0i32).is_ok()
}

/// Has the kernel keep so much until it is read, if it lets us.
pub fn keep_more(socket: &impl AsRawFd, count: i32) {
    if set(socket, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &count).is_err() {
        let _ = set(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, &count);
    }
}

/// Has the kernel take so much until the other side has read it, if it lets us.
pub fn hold_more(socket: &impl AsRawFd, count: i32) {
    if set(socket, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &count).is_err() {
        let _ = set(socket, libc::SOL_SOCKET, libc::SO_SNDBUF, &count);
    }
}

/// Sends `data` as datagrams that are `each` long. The last one may be shorter. They go to `place` if the socket
/// is not connected.
pub fn send_cut(
    to: &impl AsRawFd,
    data: &[u8],
    each: usize,
    place: Option<&socket2::SockAddr>,
) -> io::Result<Option<usize>> {
    let mut parts = [part(data)];
    let mut control = [0u64; 4];
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    (message.msg_iov, message.msg_iovlen) = (parts.as_mut_ptr(), 1);
    if let Some(place) = place {
        (message.msg_name, message.msg_namelen) = (place.as_ptr().cast_mut().cast(), place.len());
    }
    if each < data.len() {
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as _;
        unsafe {
            let head = &mut *libc::CMSG_FIRSTHDR(&message);
            (head.cmsg_level, head.cmsg_type) = (libc::SOL_UDP, UDP_SEGMENT);
            head.cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
            libc::CMSG_DATA(head).cast::<u16>().write_unaligned(each as u16);
        }
    }
    check(|| unsafe { libc::sendmsg(to.as_raw_fd(), &message, libc::MSG_NOSIGNAL) })
}

/// Sends a datagram that no more than `hops` routers hand on.
pub fn send_near(
    to: &impl AsRawFd,
    data: &[u8],
    hops: u8,
    is_v6: bool,
    place: Option<&socket2::SockAddr>,
) -> io::Result<Option<usize>> {
    let mut parts = [part(data)];
    let mut control = [0u64; 4];
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    (message.msg_iov, message.msg_iovlen) = (parts.as_mut_ptr(), 1);
    if let Some(place) = place {
        (message.msg_name, message.msg_namelen) = (place.as_ptr().cast_mut().cast(), place.len());
    }
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = unsafe { libc::CMSG_SPACE(size_of::<i32>() as u32) } as _;
    unsafe {
        let head = &mut *libc::CMSG_FIRSTHDR(&message);
        (head.cmsg_level, head.cmsg_type) =
            if is_v6 { (libc::SOL_IPV6, libc::IPV6_HOPLIMIT) } else { (libc::SOL_IP, libc::IP_TTL) };
        head.cmsg_len = libc::CMSG_LEN(size_of::<i32>() as u32) as _;
        libc::CMSG_DATA(head).cast::<i32>().write_unaligned(hops.into());
    }
    check(|| unsafe { libc::sendmsg(to.as_raw_fd(), &message, libc::MSG_NOSIGNAL) })
}

/// How much has come in that nobody has read yet.
pub fn available(socket: &impl AsRawFd) -> usize {
    let mut count: libc::c_int = 0;
    unsafe { libc::ioctl(socket.as_raw_fd(), libc::FIONREAD as _, &raw mut count) };
    count.max(0) as usize
}

/// Has the kernel take no more than that before it is on its way, so that what is urgent has not to wait.
pub fn limit_unsent(socket: &impl AsRawFd, count: u32) {
    const TCP_NOTSENT_LOWAT: i32 = 25;
    let _ = set(socket, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, &count);
}

/// Milliseconds since the other end of a connection has confirmed something.
pub fn last_sign(socket: &impl AsRawFd) -> Option<u64> {
    // It is the 13th number behind eight bytes.
    let mut about = [0u32; 26];
    let mut size = size_of_val(&about) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, about.as_mut_ptr().cast(), &mut size)
    };
    (result == 0 && size as usize >= 15 * size_of::<u32>()).then(|| about[14].into())
}

/// What the kernel knows about a connection.
#[derive(Clone, Copy, Debug)]
pub struct About {
    /// How many packets were sent again.
    pub again: u32,
    /// The microseconds there and back.
    pub trip: u32,
    /// How many packets have come in.
    pub came: u32,
    /// Bytes that were not sent yet.
    pub unsent: u32,
}

impl About {
    pub fn of(socket: &impl AsRawFd) -> io::Result<Self> {
        let mut about = [0u32; 40];
        let mut size = size_of_val(&about) as libc::socklen_t;
        let (level, name) = (libc::IPPROTO_TCP, libc::TCP_INFO);
        let result = unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, about.as_mut_ptr().cast(), &mut size) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if (size as usize) < 37 * size_of::<u32>() {
            let text = "this kernel is too old, it does not tell enough about a connection";
            return Err(io::Error::new(io::ErrorKind::Unsupported, text));
        }
        Ok(Self { again: about[25], trip: about[17], came: about[35], unsent: about[36] })
    }
}

/// How much memory packets have that the network card is not done with.
pub fn on_the_way(socket: &impl AsRawFd) -> u32 {
    const SO_MEMINFO: i32 = 55;
    let mut about = [0u32; 9];
    let mut size = size_of_val(&about) as libc::socklen_t;
    let at = about.as_mut_ptr().cast();
    // An older kernel does not say it.
    unsafe { libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, SO_MEMINFO, at, &mut size) };
    about[2]
}

const TCP_REPAIR: i32 = 19;

/// A connection that tells the numbers of its bytes. Only root may ask for that. It must not stay like this, or nothing
/// would ever be sent again.
pub struct Repair<'a, S: AsRawFd>(&'a S);

impl<'a, S: AsRawFd> Repair<'a, S> {
    pub fn begin(socket: &'a S) -> io::Result<Self> {
        set(socket, libc::IPPROTO_TCP, TCP_REPAIR, &1)?;
        let repair = Self(socket);
        // Some kernels for phones take every option for another one and say that all is well.
        if get(socket, libc::IPPROTO_TCP, TCP_REPAIR)? != 1 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "this kernel ignores the options of TCP"));
        }
        Ok(repair)
    }

    /// The numbers of the next byte in both directions, first the one that we send.
    pub fn places(&self) -> io::Result<(u32, u32)> {
        const TCP_REPAIR_QUEUE: i32 = 20;
        const TCP_QUEUE_SEQ: i32 = 21;
        let place = |queue: i32| -> io::Result<u32> {
            set(self.0, libc::IPPROTO_TCP, TCP_REPAIR_QUEUE, &queue)?;
            Ok(get(self.0, libc::IPPROTO_TCP, TCP_QUEUE_SEQ)? as u32)
        };
        Ok((place(2)?, place(1)?))
    }

    /// Returns whether nothing was sent for that: older kernels ask the other end for an answer.
    pub fn end(self) -> io::Result<bool> {
        let socket = self.0;
        // It ends here, whatever the kernel says.
        std::mem::forget(self);
        let tell = |value: i32| set(socket, libc::IPPROTO_TCP, TCP_REPAIR, &value);
        let is_quiet = tell(-1).is_ok();
        if !is_quiet {
            tell(0)?;
        }
        Ok(is_quiet)
    }
}

impl<S: AsRawFd> Drop for Repair<'_, S> {
    fn drop(&mut self) {
        let _ = Self(self.0).end();
    }
}

/// The time that we tell the other end of a connection. None if it does not want to know.
pub fn time_of(socket: &impl AsRawFd) -> io::Result<Option<u32>> {
    const TCP_TIMESTAMP: i32 = 24;
    let mut about = [0u8; 8];
    let mut size = about.len() as libc::socklen_t;
    let (level, name, at) = (libc::IPPROTO_TCP, libc::TCP_INFO, about.as_mut_ptr().cast());
    if unsafe { libc::getsockopt(socket.as_raw_fd(), level, name, at, &mut size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // The sixth byte says what both ends have agreed on.
    if about[5] & 1 == 0 {
        return Ok(None);
    }
    Ok(Some(get(socket, libc::IPPROTO_TCP, TCP_TIMESTAMP)? as u32))
}

/// Gives memory back to the kernel. After that there are zeros in it.
pub fn give_back(room: &mut [u8]) {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    let start = room.as_mut_ptr().align_offset(page);
    if room.len() > start + page {
        let size = (room.len() - start) / page * page;
        unsafe { libc::madvise(room[start..].as_mut_ptr().cast(), size, libc::MADV_DONTNEED) };
    }
}

/// Takes over a file that whoever has started us has left open.
pub fn inherit(number: i32) -> io::Result<OwnedFd> {
    let flags = unsafe { libc::fcntl(number, libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(number, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        || unsafe { libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(number) })
}

/// Tells when somebody wants this process to end, which then has time for that.
pub fn ends() -> io::Result<OwnedFd> {
    unsafe {
        let mut signals: libc::sigset_t = mem::zeroed();
        libc::sigemptyset(&mut signals);
        libc::sigaddset(&mut signals, libc::SIGTERM);
        let fd = libc::signalfd(-1, &signals, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 || libc::sigprocmask(libc::SIG_BLOCK, &signals, std::ptr::null_mut()) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Lets this process have as many open files as it may.
pub fn allow_many_files() {
    unsafe {
        let mut limit: libc::rlimit = mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur < limit.rlim_max {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

fn clock(kind: libc::clockid_t) -> u64 {
    let mut now: libc::timespec = unsafe { mem::zeroed() };
    unsafe { libc::clock_gettime(kind, &mut now) };
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

/// Milliseconds since the start of the phone, also while it slept.
pub fn time() -> u64 {
    clock(libc::CLOCK_BOOTTIME)
}

/// How long the phone has slept since its start. Then timers do not go on.
pub fn asleep() -> u64 {
    time().saturating_sub(clock(libc::CLOCK_MONOTONIC))
}

pub struct Epoll(OwnedFd);

impl Epoll {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) })) }
    }

    fn control(&self, action: i32, socket: &impl AsRawFd, events: u32, data: u64) -> io::Result<()> {
        let mut event = libc::epoll_event { events, u64: data };
        let result = unsafe { libc::epoll_ctl(self.0.as_raw_fd(), action, socket.as_raw_fd(), &mut event) };
        if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub fn add(&self, socket: &impl AsRawFd, events: u32, data: u64) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_ADD, socket, events, data)
    }

    pub fn change(&self, socket: &impl AsRawFd, events: u32, data: u64) -> io::Result<()> {
        self.control(libc::EPOLL_CTL_MOD, socket, events, data)
    }

    pub fn remove(&self, socket: &impl AsRawFd) {
        let _ = self.control(libc::EPOLL_CTL_DEL, socket, 0, 0);
    }

    pub fn wait(&self, events: &mut [libc::epoll_event], limit: Option<Duration>) -> io::Result<usize> {
        // Not a little too early, or the timer would not be due yet.
        let limit = limit.map_or(-1, |limit| limit.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32);
        let count = unsafe { libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), events.len() as i32, limit) };
        if count >= 0 {
            return Ok(count as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted { Ok(0) } else { Err(error) }
    }
}

/// Result of one zero-copy [`Splice::transfer`] attempt.
pub enum Spliced {
    /// The source socket had no data available right now (`EAGAIN`).
    Blocked,
    /// The source socket reached EOF.
    Eof,
    /// The kernel refused `splice(2)` on these descriptors; fall back to normal read/write.
    Unsupported,
    /// `total` bytes were read from the source. Any bytes that did not fit into the destination
    /// were drained from the shared pipe into `leftover` so the pipe stays empty.
    Moved { total: usize, leftover: Vec<u8> },
    /// `total` bytes were read from the source, then writing to the destination failed with `error`.
    /// Any remaining bytes in the shared pipe were discarded.
    WriteError { total: usize, error: io::Error },
}

/// Reusable non-blocking kernel pipe for zero-copy socket-to-socket transfers via `splice(2)`.
pub struct Splice {
    read: OwnedFd,
    write: OwnedFd,
}

impl Splice {
    pub fn new() -> io::Result<Self> {
        let mut fds = [0; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let _ = libc::fcntl(fds[1], libc::F_SETPIPE_SZ, 128 << 10);
            Ok(Self { read: OwnedFd::from_raw_fd(fds[0]), write: OwnedFd::from_raw_fd(fds[1]) })
        }
    }

    fn splice_once(from: RawFd, to: RawFd, len: usize) -> io::Result<Option<usize>> {
        let flags = libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE;
        check(|| unsafe { libc::splice(from, std::ptr::null_mut(), to, std::ptr::null_mut(), len, flags) })
    }

    fn drain(&self, mut count: usize, keep: bool) -> Vec<u8> {
        let mut out = if keep { Vec::with_capacity(count) } else { Vec::new() };
        let mut buf = [0u8; 16384];
        while count > 0 {
            let step = count.min(buf.len());
            match receive(&self.read, &mut buf[..step]) {
                Ok(Some(done)) if done > 0 => {
                    if keep {
                        out.extend_from_slice(&buf[..done]);
                    }
                    count -= done;
                }
                _ => break,
            }
        }
        out
    }

    /// Moves up to `limit` bytes from `from` to `to` without copying through user space.
    pub fn transfer(&self, from: &impl AsRawFd, to: &impl AsRawFd, limit: usize) -> io::Result<Spliced> {
        let unsupported = |e: &io::Error| matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL | libc::EPERM));
        let total = match Self::splice_once(from.as_raw_fd(), self.write.as_raw_fd(), limit) {
            Ok(None) => return Ok(Spliced::Blocked),
            Ok(Some(0)) => return Ok(Spliced::Eof),
            Ok(Some(total)) => total,
            Err(e) if unsupported(&e) => return Ok(Spliced::Unsupported),
            Err(e) => return Err(e),
        };
        let mut left = total;
        while left > 0 {
            match Self::splice_once(self.read.as_raw_fd(), to.as_raw_fd(), left) {
                Ok(None) | Ok(Some(0)) => {
                    let leftover = self.drain(left, true);
                    return Ok(Spliced::Moved { total, leftover });
                }
                Ok(Some(done)) => left -= done,
                Err(e) if unsupported(&e) => {
                    let leftover = self.drain(left, true);
                    return Ok(Spliced::Moved { total, leftover });
                }
                Err(e) => {
                    let _ = self.drain(left, false);
                    return Ok(Spliced::WriteError { total, error: e });
                }
            }
        }
        Ok(Spliced::Moved { total, leftover: Vec::new() })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    use super::*;

    #[test]
    fn splice_moves_data_between_tcp_sockets() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut src_tx = TcpStream::connect(addr).unwrap();
        let (src_rx, _) = listener.accept().unwrap();

        let listener2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let dst_tx = TcpStream::connect(addr2).unwrap();
        let (mut dst_rx, _) = listener2.accept().unwrap();

        src_rx.set_nonblocking(true).unwrap();
        dst_tx.set_nonblocking(true).unwrap();

        let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        src_tx.write_all(&payload).unwrap();
        src_tx.shutdown(Shutdown::Write).unwrap();

        let splice = Splice::new().unwrap();
        let mut leftover = Vec::new();
        let mut moved = 0;
        loop {
            match splice.transfer(&src_rx, &dst_tx, 65536).unwrap() {
                Spliced::Moved { total, leftover: extra } => {
                    moved += total;
                    leftover.extend_from_slice(&extra);
                    if moved == payload.len() {
                        break;
                    }
                }
                Spliced::Blocked => std::thread::yield_now(),
                Spliced::Eof => break,
                Spliced::Unsupported => return,
                Spliced::WriteError { error, .. } => panic!("unexpected write error: {error}"),
            }
        }
        assert_eq!(moved, payload.len());
        assert!(leftover.is_empty());

        dst_tx.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        dst_rx.read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);
        assert!(matches!(splice.transfer(&src_rx, &dst_tx, 4096).unwrap(), Spliced::Eof));
    }
}
