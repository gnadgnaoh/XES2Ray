//! Tries out whether the kernel really hands connections to the core. Its version or a list of its
//! features does not tell: some kernels accept every rule and then ignore it.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::route::Family;
use crate::sys;

/// A port for tests. The core is told to drop TCP that arrives there, and to answer DNS.
pub const PORT: u16 = 9;

const LIMIT: Duration = Duration::from_secs(2);

/// Addresses reserved for documentation, so there is nothing real behind them.
pub fn address(family: Family) -> IpAddr {
    match family {
        Family::V4 => Ipv4Addr::new(192, 0, 2, 1).into(),
        Family::V6 => Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
    }
}

/// What came out of a test. Without a network there is nothing to find out.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Works,
    Broken(String),
    Unknown,
}

/// A test for connections that a user opens to a port.
pub type Test = fn(Family, u32, u16) -> Verdict;

/// Opens a connection as `user`. The core answers it no matter whether the server can be reached.
pub fn tcp(family: Family, user: u32, port: u16) -> Verdict {
    let address = SocketAddr::new(address(family), port);
    is_taken(as_user(user, || TcpStream::connect_timeout(&address, LIMIT)).map(drop))
}

/// Whoever ends a connection has taken it before. On a busy phone that is over by the time this looks.
fn is_taken(result: io::Result<()>) -> Verdict {
    match result {
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Verdict::Works,
        result => verdict(result),
    }
}

/// Asks for a kind of DNS record that the core answers by itself.
pub fn udp(family: Family, user: u32, port: u16) -> Verdict {
    /// ID, flags, one question: HTTPS record of `xes2ray.invalid`.
    const QUESTION: &[u8] =
        b"\x58\x32\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07xes2ray\x07invalid\x00\x00\x41\x00\x01";
    let ask = || {
        let any: IpAddr =
            if family == Family::V4 { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = as_user(user, || UdpSocket::bind((any, 0)))?;
        socket.connect((address(family), port))?;
        socket.send(QUESTION)?;
        sys::read_until(&socket, &mut [0; 512], Instant::now() + LIMIT).map(drop)
    };
    verdict(ask())
}

fn verdict(result: io::Result<()>) -> Verdict {
    match result {
        Ok(()) => Verdict::Works,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EADDRNOTAVAIL)
            ) =>
        {
            Verdict::Unknown
        }
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
            Verdict::Broken("no answer".into())
        }
        Err(e) => Verdict::Broken(e.to_string()),
    }
}

/// Sockets made by `action` belong to `user` as far as the firewall is concerned.
fn as_user<T>(user: u32, action: impl FnOnce() -> T) -> T {
    let before = unsafe { libc::setfsuid(user) };
    let result = action();
    unsafe { libc::setfsuid(before as u32) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whoever_ends_a_connection_has_taken_it() {
        let error = |number| Err(io::Error::from_raw_os_error(number));
        assert_eq!(is_taken(Ok(())), Verdict::Works);
        assert_eq!(is_taken(error(libc::ECONNRESET)), Verdict::Works);
        assert!(matches!(is_taken(error(libc::ECONNREFUSED)), Verdict::Broken(_)));
        assert_eq!(is_taken(error(libc::ETIMEDOUT)), Verdict::Broken("no answer".into()));
        assert_eq!(is_taken(error(libc::ENETUNREACH)), Verdict::Unknown);
    }
}
