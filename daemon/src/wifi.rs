//! What the Wi-Fi is called that the phone is in. The kernel tells that without Android, and root needs no
//! permission for it.

use std::ffi::CString;
use std::io;

use log::debug;

use crate::netlink::{Message, Netlink, Request, attributes, u16_at};

/// Parts of the kernel that came later share one protocol. This one knows the numbers of all others.
const DIRECTORY: u16 = 16;
const GET_FAMILY: u8 = 3;
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;

const WIFI: &[u8] = b"nl80211\0";
const GET_INTERFACE: u8 = 5;
const INTERFACE: u16 = 3;
const NAME: u16 = 52;

/// None if `interface` is not connected, or if nobody can tell.
pub fn name(interface: &str) -> Option<String> {
    let name = ask(interface).inspect_err(|e| debug!("the Wi-Fi has no name: {e}")).ok()??;
    // Some networks hide it.
    if name.iter().all(|&byte| byte == 0) { None } else { Some(String::from_utf8_lossy(&name).into_owned()) }
}

fn ask(interface: &str) -> io::Result<Option<Vec<u8>>> {
    let index = unsafe { libc::if_nametoindex(CString::new(interface)?.as_ptr()) };
    let mut kernel = Netlink::open(libc::NETLINK_GENERIC)?;
    let family = kernel.ask(request(DIRECTORY, GET_FAMILY).attribute(FAMILY_NAME, WIFI))?;
    let Some(family) = value(family, FAMILY_ID).filter(|id| id.len() >= 2) else { return Ok(None) };
    let answer = kernel.ask(request(u16_at(&family, 0), GET_INTERFACE).number(INTERFACE, index))?;
    Ok(value(answer, NAME))
}

fn request(family: u16, command: u8) -> Request {
    Request::new(family, 0, &[command, 1, 0, 0])
}

fn value(answer: Option<Message>, wanted: u16) -> Option<Vec<u8>> {
    let answer = answer?;
    attributes(&answer.body, 4).find(|(kind, _)| *kind == wanted).map(|(_, value)| value.to_vec())
}
