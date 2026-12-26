//! Where a server is can be written in DNS, too (records of the kinds SRV and TXT), so that it may move at any time.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use anyhow::{Result, bail};

use crate::config::{Host, Server};
use crate::core::Core;
use crate::dns::{self, Place};
use crate::names::Waiter;
use crate::note;
use crate::slab::Token;
use crate::sys;

/// Seconds for which an answer counts at least, and until somebody is asked again if there is none.
const LEAST: u32 = 60;
const NOTHING: u64 = 10;

pub struct Sign {
    /// The name that has the record, and its kind.
    pub name: Rc<str>,
    pub kind: u16,
    takes_host: bool,
    takes_port: bool,
    /// What it has said last.
    found: RefCell<(Option<Host>, Option<u16>)>,
    /// Until when that counts, or zero as long as nobody was asked.
    until: Cell<u64>,
    /// Connections that cannot go on without it.
    waiting: RefCell<Vec<Token>>,
}

impl Sign {
    /// Reads `addressPortStrategy`. None if a server is always where the settings say.
    pub fn read(wanted: &str, host: &Host) -> Result<Option<Self>> {
        let (kind, takes_host, takes_port) = match wanted.to_lowercase().as_str() {
            "" | "none" => return Ok(None),
            "srvportonly" => (dns::SRV, false, true),
            "srvaddressonly" => (dns::SRV, true, false),
            "srvportandaddress" => (dns::SRV, true, true),
            "txtportonly" => (dns::TXT, false, true),
            "txtaddressonly" => (dns::TXT, true, false),
            "txtportandaddress" => (dns::TXT, true, true),
            _ => bail!("sockopt.addressPortStrategy {wanted} does not exist"),
        };
        let name = match host {
            Host::Name(name) if kind == dns::TXT => Some(name.clone()),
            Host::Name(name) => service(name),
            Host::Address(_) => None,
        };
        // Without such a name there is nobody who could say something else.
        Ok(name.map(|name| Self {
            name,
            kind,
            takes_host,
            takes_port,
            found: RefCell::default(),
            until: Cell::default(),
            waiting: RefCell::default(),
        }))
    }
}

/// The name of a service, like `_vless._tcp.example.com`. Whatever the first two words begin with stands for the line.
fn service(name: &str) -> Option<Rc<str>> {
    let mut words = name.splitn(3, '.');
    let mut word = || words.next().and_then(|word| word.get(1..)).filter(|word| !word.is_empty());
    let (service, protocol) = (word()?, word()?);
    Some(format!("_{service}._{protocol}.{}", words.next()?).into())
}

/// Chooses one of the places. Those with the smallest rank come first, and among them it depends on their share.
fn choose(places: &[Place], dice: u64) -> Option<&Place> {
    let least = places.iter().map(|place| place.rank).min()?;
    let best = || places.iter().filter(|place| place.rank == least);
    let mut left = dice % (best().map(|place| u64::from(place.share)).sum::<u64>() + 1);
    best().find(|place| {
        let is_it = left <= place.share.into();
        left = left.saturating_sub(place.share.into());
        is_it
    })
}

/// DNS has said where a server is, and for how many seconds that counts.
pub fn learn(server: &Server, places: &[Place], seconds: u32, dice: u64) {
    let Some(sign) = &server.sign else { return };
    let usable: Vec<_> = places.iter().filter(|place| !(sign.takes_host && place.name.is_empty())).cloned().collect();
    let Some(place) = choose(&usable, dice) else { return };
    let host = || place.name.parse().map_or_else(|_| Host::Name(place.name.as_str().into()), Host::Address);
    sign.found.replace((sign.takes_host.then(host), sign.takes_port.then_some(place.port)));
    sign.until.set(sys::time() + u64::from(seconds.max(LEAST)) * 1000);
    let (host, port) = server.place();
    note!(Debug, "DNS says that {} is at {host}:{port}", server.tag);
}

impl Server {
    /// Where it is right now.
    pub fn place(&self) -> (Host, u16) {
        let (host, port) = self.sign.as_ref().map(|sign| sign.found.borrow().clone()).unwrap_or_default();
        (host.unwrap_or_else(|| self.host.clone()), port.unwrap_or(self.port))
    }
}

impl Core {
    /// Sees to it that somebody has said where a server is. Returns whether that is so. If not, `conn` is told
    /// when there is an answer.
    pub fn read_sign(&mut self, server: &Rc<Server>, conn: Token) -> bool {
        let Some(sign) = &server.sign else { return true };
        if sys::time() < sign.until.get() {
            return true;
        }
        self.search_place(&sign.name, sign.kind, Waiter::Sign(server.clone()));
        // Usually it is still there.
        let is_known = sign.until.get() != 0;
        if !is_known {
            sign.waiting.borrow_mut().push(conn);
        }
        is_known
    }

    /// The search for the place of a server is over.
    pub fn sign_is_read(&mut self, server: &Server) {
        let Some(sign) = &server.sign else { return };
        if sys::time() >= sign.until.get() {
            let kind = if sign.kind == dns::SRV { "SRV" } else { "TXT" };
            note!(
                Warning,
                "there is no record of the kind {kind} at {}, which would say where {} is",
                sign.name,
                server.tag
            );
            sign.until.set(sys::time() + NOTHING * 1000);
        }
        for token in sign.waiting.take() {
            self.on(token, Self::conn_placed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn services_have_names_of_their_own() {
        let name = |text| service(text).map(|name| name.to_string());
        assert_eq!(name("_vless._tcp.example.com").unwrap(), "_vless._tcp.example.com");
        assert_eq!(name("xvless.ytcp.example.com").unwrap(), "_vless._tcp.example.com");
        assert!(name("example.com").is_none() && name("a.b.c").is_none() && name("_vless.ä.com").is_none());
        let sign = |wanted, host: &str| Sign::read(wanted, &Host::Name(host.into()));
        assert!(sign("none", "a.b").unwrap().is_none() && sign("SrvPortOnly", "a.b").unwrap().is_none());
        assert_eq!(&*sign("TxtPortOnly", "a.b").unwrap().unwrap().name, "a.b");
        assert!(sign("SrvPort", "a.b").is_err());
        assert!(Sign::read("SrvPortOnly", &Host::Address([1, 2, 3, 4].into())).unwrap().is_none());
    }

    #[test]
    fn the_smallest_rank_wins() {
        let place = |rank, share, port| Place { rank, share, port, name: "a".into() };
        let places = [place(20, 9, 1), place(10, 0, 2), place(10, 30, 3), place(10, 70, 4)];
        let mut seen = [0; 5];
        for dice in 0..10_100 {
            seen[usize::from(choose(&places, dice).unwrap().port)] += 1;
        }
        assert_eq!(seen, [0, 0, 100, 3000, 7000]);
        assert!(choose(&[], 5).is_none());
    }
}
