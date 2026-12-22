//! Closes TCP connections that would otherwise hang after a change of network.

use std::io;
use std::net::IpAddr;

use crate::netlink::{Message, Netlink, Request, u32_at};
use crate::route::Family;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;

/// Established, connecting or closing. Half-open and waiting ones go away by themselves, and closing
/// half-open ones crashed kernels in the past.
const STATES: u32 = 1 << 1 | 1 << 2 | 1 << 4 | 1 << 5 | 1 << 8 | 1 << 9 | 1 << 11;

/// Where `struct inet_diag_sockid` starts and how long it is.
const REQUEST_ID: usize = 8;
const ANSWER_ID: usize = 4;
const ID: usize = 48;

/// Closes connections of user `uid` that start from one of `addresses`. Returns how many there were.
pub fn close(uid: u32, addresses: &[IpAddr]) -> io::Result<usize> {
    let mut netlink = Netlink::open(libc::NETLINK_SOCK_DIAG)?;
    let mut closed = 0;
    for family in Family::BOTH {
        if !addresses.iter().any(|address| Family::of(address) == family) {
            continue;
        }
        let list = netlink.list(|| Request::new(SOCK_DIAG_BY_FAMILY, 0, &request(family, STATES)))?;
        for socket in list.iter().filter_map(Socket::of) {
            if socket.uid != uid || !addresses.contains(&socket.source) {
                continue;
            }
            let mut body = request(family, u32::MAX);
            body[REQUEST_ID..].copy_from_slice(&socket.id);
            match netlink.change(Request::new(SOCK_DESTROY, 0, &body)) {
                Ok(()) => closed += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(closed)
}

/// `struct inet_diag_req_v2`
fn request(family: Family, states: u32) -> [u8; REQUEST_ID + ID] {
    let mut bytes = [0; REQUEST_ID + ID];
    bytes[0] = family.number();
    bytes[1] = libc::IPPROTO_TCP as u8;
    bytes[4..8].copy_from_slice(&states.to_ne_bytes());
    bytes
}

struct Socket {
    id: [u8; ID],
    source: IpAddr,
    uid: u32,
}

impl Socket {
    /// Reads `struct inet_diag_msg`.
    fn of(message: &Message) -> Option<Self> {
        let body = &message.body;
        if body.len() < 72 {
            return None;
        }
        let id: [u8; ID] = body[ANSWER_ID..ANSWER_ID + ID].try_into().ok()?;
        let source = if body[0] == Family::V4.number() {
            IpAddr::from(<[u8; 4]>::try_from(&id[4..8]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&id[4..20]).ok()?)
        };
        Some(Self { id, source, uid: u32_at(body, 64) })
    }
}
