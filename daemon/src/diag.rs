//! Closes connections that would otherwise hang, such as those from before a change of network.

use std::io;
use std::net::IpAddr;

use log::debug;

use crate::netlink::{Message, Netlink, Request, u32_at};
use crate::route::Family;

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

/// Closes the connections of TCP that are `chosen`. Whoever uses them hears of it at once.
pub fn close(chosen: impl Fn(&Connection) -> bool) -> io::Result<()> {
    close_all(libc::IPPROTO_TCP, STATES, chosen)
}

/// The same for those of UDP, which is what QUIC uses. Kernels before 4.9 cannot do that.
pub fn close_udp(chosen: impl Fn(&Connection) -> bool) -> io::Result<()> {
    close_all(libc::IPPROTO_UDP, ESTABLISHED, chosen)
}

fn close_all(protocol: i32, states: u32, chosen: impl Fn(&Connection) -> bool) -> io::Result<()> {
    let mut netlink = Netlink::open(libc::NETLINK_SOCK_DIAG)?;
    let (mut works, mut refusal) = (false, None);
    for family in Family::BOTH {
        let list = netlink.list(|| Request::new(SOCK_DIAG_BY_FAMILY, 0, &request(protocol, family, states)))?;
        for connection in list.iter().filter_map(Connection::of).filter(&chosen) {
            let Connection { id, uid, source, port, answered } = connection;
            debug!("a connection of user {uid} from {source} to port {port} ends, answered: {answered}");
            let mut body = request(protocol, family, u32::MAX);
            body[REQUEST_ID..].copy_from_slice(&id);
            match netlink.change(Request::new(SOCK_DESTROY, 0, &body)) {
                Ok(()) => works = true,
                // It has ended by itself.
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                // The others must not stay because of this one.
                Err(e) => refusal = Some(e),
            }
        }
    }
    match refusal {
        Some(e) if !works => Err(e),
        _ => Ok(()),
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
}

impl Connection {
    /// Reads `struct inet_diag_msg`. Nobody has what is only remembered, and older kernels refuse to end it.
    fn of(message: &Message) -> Option<Self> {
        let body = &message.body;
        if body.len() < 72 || body[2] == REMEMBERED {
            return None;
        }
        let id: [u8; ID] = body[ANSWER_ID..ANSWER_ID + ID].try_into().ok()?;
        let source = if body[0] == Family::V4.number() {
            IpAddr::from(<[u8; 4]>::try_from(&id[4..8]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&id[4..20]).ok()?)
        };
        let port = u16::from_be_bytes([id[2], id[3]]);
        Some(Self { id, uid: u32_at(body, 64), source, port, answered: body[1] != SYN_SENT })
    }
}
