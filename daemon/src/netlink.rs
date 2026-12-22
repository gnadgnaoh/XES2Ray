//! Requests to the kernel over netlink, and the kernel's notifications.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::sys::{check, owned};

const HEADER: usize = 16;
const ATTRIBUTE: usize = 4;

/// The kernel sends at most 32 KiB per datagram.
const DATAGRAM: usize = 64 * 1024;

/// A request in the making: a fixed header followed by attributes.
pub struct Request(Vec<u8>);

impl Request {
    pub fn new(kind: u16, flags: i32, body: &[u8]) -> Self {
        let mut bytes = vec![0; HEADER];
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&((flags | libc::NLM_F_REQUEST) as u16).to_ne_bytes());
        bytes.extend_from_slice(body);
        Self(bytes)
    }

    pub fn attribute(mut self, kind: u16, value: &[u8]) -> Self {
        put(&mut self.0, kind, value);
        self
    }

    pub fn number(self, kind: u16, value: u32) -> Self {
        self.attribute(kind, &value.to_ne_bytes())
    }

    fn flag(&mut self, flags: i32) {
        let flags = u16_at(&self.0, 6) | flags as u16;
        self.0[6..8].copy_from_slice(&flags.to_ne_bytes());
    }

    fn finish(mut self, sequence: u32) -> Vec<u8> {
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        let length = self.0.len() as u32;
        self.0[..4].copy_from_slice(&length.to_ne_bytes());
        self.0[8..12].copy_from_slice(&sequence.to_ne_bytes());
        self.0
    }
}

/// Appends an attribute to a message, or to an attribute that consists of others.
pub fn put(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(&((ATTRIBUTE + value.len()) as u16).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
}

/// A message from the kernel.
pub struct Message {
    pub kind: u16,
    flags: u16,
    sequence: u32,
    pub body: Vec<u8>,
}

fn messages(datagram: &[u8]) -> Vec<Message> {
    let mut found = Vec::new();
    let mut rest = datagram;
    while rest.len() >= HEADER {
        let length = u32_at(rest, 0) as usize;
        if length < HEADER || length > rest.len() {
            break;
        }
        found.push(Message {
            kind: u16_at(rest, 4),
            flags: u16_at(rest, 6),
            sequence: u32_at(rest, 8),
            body: rest[HEADER..length].to_vec(),
        });
        rest = &rest[length.next_multiple_of(4).min(rest.len())..];
    }
    found
}

/// Attributes that follow a fixed header of `skip` bytes.
pub fn attributes(body: &[u8], skip: usize) -> impl Iterator<Item = (u16, &[u8])> {
    let mut rest = body.get(skip..).unwrap_or_default();
    std::iter::from_fn(move || {
        if rest.len() < ATTRIBUTE {
            return None;
        }
        let length = u16_at(rest, 0) as usize;
        if length < ATTRIBUTE || length > rest.len() {
            return None;
        }
        // The two highest bits are flags about the value.
        let attribute = (u16_at(rest, 2) & 0x3fff, &rest[ATTRIBUTE..length]);
        rest = &rest[length.next_multiple_of(4).min(rest.len())..];
        Some(attribute)
    })
}

pub fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes(bytes[at..at + 2].try_into().unwrap())
}

pub fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The value of an attribute that holds a number. Zero if it is too short for one.
pub fn number(value: &[u8]) -> u32 {
    if value.len() < 4 { 0 } else { u32_at(value, 0) }
}

pub struct Netlink {
    fd: OwnedFd,
    sequence: u32,
}

impl AsRawFd for Netlink {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Netlink {
    /// For requests, which are answered right away.
    pub fn open(protocol: libc::c_int) -> io::Result<Self> {
        let netlink = Self::socket(protocol, 0)?;
        let limit = libc::timeval { tv_sec: 5, tv_usec: 0 };
        netlink.option(libc::SOL_SOCKET, libc::SO_RCVTIMEO, &limit)?;
        Ok(netlink)
    }

    /// For notifications about `groups`.
    pub fn listen(groups: &[u32]) -> io::Result<Self> {
        let netlink = Self::socket(libc::NETLINK_ROUTE, libc::SOCK_NONBLOCK)?;
        for group in groups {
            netlink.option(libc::SOL_NETLINK, libc::NETLINK_ADD_MEMBERSHIP, group)?;
        }
        Ok(netlink)
    }

    fn socket(protocol: libc::c_int, flags: libc::c_int) -> io::Result<Self> {
        let fd =
            owned(unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC | flags, protocol) })?;
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as _;
        check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const address).cast(), size_of_val(&address) as _) })?;
        Ok(Self { fd, sequence: 0 })
    }

    fn option<T>(&self, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
        let result =
            unsafe { libc::setsockopt(self.as_raw_fd(), level, name, (&raw const *value).cast(), size_of::<T>() as _) };
        check(result).map(drop)
    }

    fn send(&mut self, request: Request) -> io::Result<()> {
        self.sequence += 1;
        let bytes = request.finish(self.sequence);
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as _;
        let sent = unsafe {
            libc::sendto(
                self.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
                (&raw const kernel).cast(),
                size_of_val(&kernel) as _,
            )
        };
        if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// One datagram from the kernel. Those from other processes are skipped.
    fn receive(&self) -> io::Result<Vec<Message>> {
        let mut buffer = vec![0u8; DATAGRAM];
        loop {
            let mut from: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut size = size_of_val(&from) as libc::socklen_t;
            let count = unsafe {
                libc::recvfrom(
                    self.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                    (&raw mut from).cast(),
                    &mut size,
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if from.nl_pid == 0 {
                return Ok(messages(&buffer[..count as usize]));
            }
        }
    }

    /// Sends a request that changes something, and waits for the kernel's verdict.
    pub fn change(&mut self, request: Request) -> io::Result<()> {
        self.ask(request).map(drop)
    }

    /// Sends a request with a single answer. There is none if the kernel only confirms.
    pub fn ask(&mut self, mut request: Request) -> io::Result<Option<Message>> {
        request.flag(libc::NLM_F_ACK);
        self.send(request)?;
        let mut answer = None;
        loop {
            for message in self.receive()? {
                if message.sequence != self.sequence {
                    continue;
                }
                if message.kind == libc::NLMSG_ERROR as u16 {
                    return match u32_at(&message.body, 0) as i32 {
                        0 => Ok(answer),
                        code => Err(io::Error::from_raw_os_error(-code)),
                    };
                }
                answer = Some(message);
            }
        }
    }

    /// Sends a request that lists things. `request` is called again if the list changed on the way.
    pub fn list(&mut self, request: impl Fn() -> Request) -> io::Result<Vec<Message>> {
        for _ in 0..5 {
            let mut request = request();
            request.flag(libc::NLM_F_DUMP);
            self.send(request)?;
            if let Some(found) = self.listed()? {
                return Ok(found);
            }
        }
        Err(io::Error::other("the kernel's list keeps changing"))
    }

    fn listed(&self) -> io::Result<Option<Vec<Message>>> {
        let mut found = Vec::new();
        let mut consistent = true;
        loop {
            for message in self.receive()? {
                if message.sequence != self.sequence {
                    continue;
                }
                consistent &= message.flags & libc::NLM_F_DUMP_INTR as u16 == 0;
                match message.kind as i32 {
                    libc::NLMSG_DONE => return Ok(consistent.then_some(found)),
                    libc::NLMSG_ERROR => return Err(io::Error::from_raw_os_error(-(u32_at(&message.body, 0) as i32))),
                    _ => found.push(message),
                }
            }
        }
    }

    /// Notifications that arrived since the last call. None if some were lost.
    pub fn news(&self) -> io::Result<Option<Vec<Message>>> {
        let mut found = Vec::new();
        let mut complete = true;
        loop {
            match self.receive() {
                Ok(messages) => found.extend(messages),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(complete.then_some(found)),
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => complete = false,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reads_back_as_the_same_message() {
        let bytes = Request::new(32, libc::NLM_F_CREATE, &[2; 12]).attribute(3, b"lo\0").number(10, 0x200000).finish(7);
        assert_eq!(bytes.len() % 4, 0);
        let [message] = messages(&bytes).try_into().ok().unwrap();
        assert_eq!((message.kind, message.sequence), (32, 7));
        assert_eq!(message.flags, (libc::NLM_F_REQUEST | libc::NLM_F_CREATE) as u16);
        let attributes: Vec<_> = attributes(&message.body, 12).collect();
        assert_eq!(attributes, [(3, &b"lo\0"[..]), (10, &0x200000u32.to_ne_bytes()[..])]);
    }

    #[test]
    fn broken_messages_are_ignored() {
        assert!(messages(&[1, 2, 3]).is_empty());
        assert!(messages(&[0xff; 40]).is_empty());
        assert_eq!(attributes(&[0xff; 12], 4).count(), 0);
        assert_eq!(attributes(&[], 12).count(), 0);
    }
}
