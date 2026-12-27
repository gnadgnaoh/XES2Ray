//! Closes connections that would otherwise hang, such as those from before a change of network.

use std::io;
use std::net::IpAddr;

use log::debug;

use crate::netlink::{Netlink, Request, attributes, number, u32_at};
use crate::route::{EXPLICIT, Family, NET_ID};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

/// Established, connecting or closing. Half-open and waiting ones go away by themselves, and closing
/// half-open ones crashed kernels in the past.
const STATES: u32 = 1 << 1 | 1 << 2 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 11;

/// Sockets of UDP have it when they are connected.
const ESTABLISHED: u32 = 1 << 1;

const SYN_SENT: u8 = 2;

/// The kind of timer of what the kernel only remembers for a minute, after the program has closed it.
const REMEMBERED: u8 = 3;

/// Where `struct inet_diag_sockid` starts and how long it is.
const REQUEST_ID: usize = 8;
const ANSWER_ID: usize = 4;
const ID: usize = 48;

/// How long `struct inet_diag_msg` is. After that there may be the mark of the socket.
const ANSWER: usize = 72;
const MARK: u16 = 15;

/// Closes the connections of TCP that are `chosen`. Whoever uses them hears of it at once. Returns how many
/// there were.
pub fn close(chosen: impl Fn(&Connection) -> bool) -> io::Result<usize> {
    close_all(libc::IPPROTO_TCP, STATES, chosen)
}

/// The same for those of UDP, which is what QUIC uses. Kernels before 4.9 cannot do that.
pub fn close_udp(chosen: impl Fn(&Connection) -> bool) -> io::Result<usize> {
    close_all(libc::IPPROTO_UDP, ESTABLISHED, chosen)
}

fn close_all(protocol: i32, states: u32, chosen: impl Fn(&Connection) -> bool) -> io::Result<usize> {
    let mut netlink = Netlink::open(libc::NETLINK_SOCK_DIAG)?;
    let (mut count, mut refusal) = (0, None);
    for family in Family::BOTH {
        let list = netlink.list(|| Request::new(SOCK_DIAG_BY_FAMILY, 0, &request(protocol, family, states)))?;
        for connection in list.iter().filter_map(|one| Connection::of(&one.body)).filter(&chosen) {
            let Connection { id, uid, source, port, answered, mark } = connection;
            debug!(
                "a connection of user {uid} from {source} to port {port} ends, answered: {answered}, mark {mark:x?}"
            );
            let mut body = request(protocol, family, u32::MAX);
            body[REQUEST_ID..].copy_from_slice(&id);
            match netlink.change(Request::new(SOCK_DESTROY, 0, &body)) {
                Ok(()) => count += 1,
                // It has ended by itself.
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                // The others must not stay because of this one.
                Err(e) => refusal = Some(e),
            }
        }
    }
    match refusal {
        Some(e) if count == 0 => Err(e),
        _ => Ok(count),
    }
}

/// `struct inet_diag_req_v2`
fn request(protocol: i32, family: Family, states: u32) -> [u8; REQUEST_ID + ID] {
    let mut bytes = [0; REQUEST_ID + ID];
    bytes[0] = family.number();
    bytes[1] = protocol as u8;
    bytes[4..8].copy_from_slice(&states.to_ne_bytes());
    bytes
}

pub struct Connection {
    id: [u8; ID],
    pub uid: u32,
    pub source: IpAddr,
    /// The one on the other side.
    pub port: u16,
    /// Otherwise it has only been tried so far.
    pub answered: bool,
    /// Kernels before 4.9 may not tell.
    pub mark: Option<u32>,
}

impl Connection {
    /// Reads `struct inet_diag_msg`. Nobody has what is only remembered, and older kernels refuse to end it.
    fn of(body: &[u8]) -> Option<Self> {
        if body.len() < ANSWER || body[2] == REMEMBERED {
            return None;
        }
        let id: [u8; ID] = body[ANSWER_ID..ANSWER_ID + ID].try_into().ok()?;
        let source = if body[0] == Family::V4.number() {
            IpAddr::from(<[u8; 4]>::try_from(&id[4..8]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&id[4..20]).ok()?)
        };
        let port = u16::from_be_bytes([id[2], id[3]]);
        let mark = attributes(body, ANSWER).find(|(kind, _)| *kind == MARK).map(|(_, mark)| number(mark));
        let answered = body[1] != SYN_SENT;
        Some(Self { id, uid: u32_at(body, 64), source: source.to_canonical(), port, answered, mark })
    }

    /// Android's number for the network it belongs to, or zero.
    pub fn network(&self) -> Option<u32> {
        self.mark.map(|mark| mark & NET_ID)
    }

    /// Whether it is tied to another network than this one on purpose. That is not for the proxy.
    pub fn is_elsewhere(&self, network: u32) -> bool {
        self.mark.is_some_and(|mark| mark & EXPLICIT != 0 && mark & NET_ID != network)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;
    use crate::netlink::put;

    /// What the kernel says about a connection of user 8642 from 10.0.2.15 to port 443.
    fn message(timer: u8) -> Vec<u8> {
        let mut body = vec![0; ANSWER];
        body[..3].copy_from_slice(&[libc::AF_INET as u8, 1, timer]);
        body[6..8].copy_from_slice(&443u16.to_be_bytes());
        body[8..12].copy_from_slice(&[10, 0, 2, 15]);
        body[64..68].copy_from_slice(&8642u32.to_ne_bytes());
        // Whether one side has ended it.
        put(&mut body, 8, &[0]);
        body
    }

    #[test]
    fn connections_tell_whose_they_are() {
        let mut message = message(0);
        let connection = Connection::of(&message).unwrap();
        let Connection { uid, source, port, answered, .. } = connection;
        assert_eq!((uid, source.to_string().as_str(), port, answered), (8642, "10.0.2.15", 443, true));
        assert_eq!(connection.network(), None);
        assert!(!connection.is_elsewhere(101));
        put(&mut message, MARK, &0x000c_0064u32.to_ne_bytes());
        let connection = Connection::of(&message).unwrap();
        assert_eq!(connection.network(), Some(100));
        assert!(!connection.is_elsewhere(101), "only because apps used that network before");
    }

    #[test]
    fn some_are_tied_to_a_network_on_purpose() {
        let mut message = message(0);
        put(&mut message, MARK, &0x000f_0064u32.to_ne_bytes());
        let connection = Connection::of(&message).unwrap();
        assert!(connection.is_elsewhere(101) && !connection.is_elsewhere(100));
    }

    #[test]
    fn a_socket_for_ipv6_may_use_ipv4() {
        let mut message = message(0);
        message[0] = libc::AF_INET6 as u8;
        message[8..24].copy_from_slice(&"::ffff:10.0.2.15".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(Connection::of(&message).unwrap().source.to_string(), "10.0.2.15");
    }

    #[test]
    fn nobody_has_what_is_only_remembered() {
        assert!(Connection::of(&message(REMEMBERED)).is_none());
    }
}
