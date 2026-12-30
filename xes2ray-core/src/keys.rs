//! The keys with which servers hide their names (ECH), if the config does not have them but says who knows them.
//! They are published in the record HTTPS of a name (RFC 9848).

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::config::{self, Options, Server, Site, Speech, text};
use crate::core::Core;
use crate::note;
use crate::slab::Token;
use crate::sys;

/// Milliseconds for which an old key is better than none.
const STALE: u64 = 4 * 3_600_000;
/// Seconds for which a key counts at least.
const LEAST: u32 = 60;

/// Who knows the key of a server, and what has become of it.
pub struct Seek {
    /// The name for which it is published.
    pub name: Rc<str>,
    pub place: Site,
    pub speech: Speech,
    /// How to get there, if that is different from other connections without a server.
    pub options: Option<Options>,
    /// Whoever has the same one can share the connection.
    pub label: String,
    /// Until when the key counts, or zero if there is none.
    until: Cell<u64>,
    /// Whether a valid key has actually been learned at least once.
    has_key: Cell<bool>,
    /// Connections that cannot go on without it.
    waiting: RefCell<Vec<Token>>,
}

impl Seek {
    /// Reads `tlsSettings`. None if there is no key, or if it is there.
    pub fn read(settings: &Value, name: &str) -> Result<Option<Self>> {
        let list = text(&settings["echConfigList"], "");
        if !list.contains("://") {
            return Ok(None);
        }
        let (name, server) = list.split_once('+').unwrap_or((name, list));
        ensure!(
            name.parse::<std::net::IpAddr>().is_err() && !name.is_empty(),
            "tlsSettings.echConfigList needs a name: example.com+{server}"
        );
        let sockets = &settings["echSockopt"];
        let options = if sockets.as_object().is_some_and(|parts| !parts.is_empty()) {
            Some(config::options(sockets, "echSockopt")?)
        } else {
            None
        };
        let (place, speech) = config::dns_place(server, 53).context("tlsSettings.echConfigList")?;
        ensure!(!matches!(place, Site::Nowhere), "tlsSettings.echConfigList {server} is not supported");
        Ok(Some(Self {
            name: name.to_lowercase().into(),
            place,
            speech,
            options,
            label: format!("{server} {sockets}"),
            until: Cell::default(),
            has_key: Cell::new(false),
            waiting: RefCell::default(),
        }))
    }

    fn is_there(&self) -> bool {
        let until = self.until.get();
        self.has_key.get() && until != 0 && sys::time() < until + STALE
    }
}

/// Someone has told the key of a server, and for how many seconds it counts.
pub fn learn(server: &Server, list: Option<&[u8]>, seconds: u32) {
    let cover = server.tls.as_ref().and_then(|config| config.cover.as_ref());
    let (Some(seek), Some(cover)) = (&server.seek, cover) else { return };
    let result = list.context("there is no key").and_then(|list| cover.learn(list));
    match result {
        Ok(()) => {
            let seconds = seconds.max(LEAST);
            note!(Debug, "the key that hides the name of {} counts for {seconds} s", server.tag);
            seek.has_key.set(true);
            seek.until.set(sys::time() + u64::from(seconds) * 1000);
        }
        Err(error) => {
            seek.until.set(sys::time() + 10_000);
            note!(Warning, "the key that hides the name of {} is not published: {error:#}", server.tag);
        }
    }
}

impl Core {
    /// Sees to it that the key of a server is known. Returns whether it is. If not, `conn` is told when somebody
    /// has found it.
    pub fn find_key(&mut self, server: &Rc<Server>, conn: Token) -> bool {
        let Some(seek) = &server.seek else { return true };
        if sys::time() >= seek.until.get() {
            self.search_key(server, seek);
        }
        let is_there = seek.is_there();
        if !is_there && conn != Token::default() {
            seek.waiting.borrow_mut().push(conn);
        }
        is_there
    }

    /// The search for the key of a server is over.
    pub fn key_searched(&mut self, server: &Server) {
        let Some(seek) = &server.seek else { return };
        let is_there = seek.is_there();
        for token in seek.waiting.take() {
            self.on(token, |core, conn| core.unlock(conn, is_there));
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn it_is_said_who_knows_a_key() {
        let read = |list: &str| Seek::read(&json!({ "echConfigList": list }), "a.test");
        assert!(read("").unwrap().is_none() && read("AEX+DQBB").unwrap().is_none());
        let seek = read("https://1.1.1.1/dns-query").unwrap().unwrap();
        assert!(&*seek.name == "a.test" && !seek.is_there());
        assert!(matches!(seek.speech, Speech::Web { is_secret: true, .. }));
        let seek = read("B.test+udp://dns.test:5353").unwrap().unwrap();
        assert!(&*seek.name == "b.test" && matches!(seek.place, Site::Name(_, 5353)));
        assert!(read("+udp://1.1.1.1").is_err() && read("ftp://1.1.1.1").is_err());
    }
}
