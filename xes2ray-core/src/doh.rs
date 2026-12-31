//! Questions to DNS servers over HTTPS (RFC 8484). To the rest of the core such a server looks like any other
//! one: a question is a flow of its own, which uploads the question and gets the answer.

use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;

use anyhow::{Result, bail};
use serde_json::json;

use crate::browsers::Look;
use crate::config::{self, Host, Options, Server, Site, Transport, Via};
use crate::conn::STREAMS;
use crate::core::{CONN, Core, FLOW};
use crate::flow::{Flow, Near, TCP};
use crate::handshake::{Config, Trust};
use crate::route::Target;

/// Milliseconds after which nobody waits for an answer any more.
const PATIENCE: u64 = 10_000;
const TYPE: &str = "application/dns-message";

/// A server for questions. Without `is_secret` it speaks HTTP/2 right away.
pub fn server(place: &Site, path: &str, is_secret: bool, via: Via, options: &Options) -> Result<Server> {
    let (host, name, port) = match place {
        Site::Address(address) => (Host::Address(address.ip()), address.ip().to_string(), address.port()),
        Site::Name(name, port) => (Host::Name(name.clone()), name.to_string(), *port),
        Site::Nowhere => bail!("it is nobody"),
    };
    let mut origin = if name.contains(':') { format!("[{name}]") } else { name.clone() };
    if port != if is_secret { 443 } else { 80 } {
        write!(origin, ":{port}")?;
    }
    let settings = json!({
        "host": origin, "path": path, "mode": "stream-one", "noGRPCHeader": true,
        "headers": { "Accept": TYPE, "Content-Type": TYPE },
        // The path stays as it is.
        "sessionIDPlacement": "query", "seqPlacement": "query",
        "xPaddingObfsMode": true, "xPaddingPlacement": "header", "xPaddingBytes": "0",
        "xmux": { "maxConnections": 1 },
    });
    let mut http = config::http(&settings, &origin, false, None)?;
    http.is_question = true;
    let mut tls = None;
    if is_secret {
        let trust = Trust::Names { names: vec![name.clone()], pins: Vec::new(), own: Vec::new(), only_own: false };
        let protocols = vec!["h2".to_owned(), "http/1.1".to_owned()];
        tls = Some(Rc::new(Config::new(&name, trust, protocols, Look::find("chrome", false)?)));
    }
    Ok(Server {
        tag: format!("{}://{origin}", if is_secret { "https" } else { "h2c" }),
        host,
        port,
        sign: None,
        id: [0; 16],
        vision: None,
        crypt: None,
        mux: None,
        finds: None,
        ready: 0,
        transport: Transport::Http(Box::new(http)),
        masks: Rc::default(),
        veils: None,
        fake: None,
        distances: RefCell::default(),
        kcp: None,
        down: None,
        old_web: Cell::new(false),
        tls,
        seek: None,
        options: options.clone(),
        is_far: via != Via::Net,
        via,
        v4: true,
        v6: true,
        prefers_v6: false,
        delay: 250,
        counter: Rc::default(),
        pool: RefCell::default(),
        small: Cell::default(),
        last: Cell::default(),
        good: Cell::default(),
        most: Cell::new(STREAMS),
        time: Cell::default(),
        best_ip: Cell::default(),
        bad_ips: RefCell::default(),
        delay_explicit: false,
        pre_used: Cell::default(),
        pre_expired: Cell::default(),
        quic_cache: RefCell::default(),
        h3_fails: Cell::default(),
        h3_fallback_until: Cell::default(),
    })
}

impl Core {
    /// Asks a server over HTTPS. It does not get to see the number of the question, but its answer has that again.
    pub fn ask_over_web(
        &mut self,
        at: usize,
        server: Rc<Server>,
        id: u16,
        mut message: Vec<u8>,
        patience: u64,
    ) -> Result<()> {
        message[..2].fill(0);
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let target = match &server.host {
            Host::Address(ip) => Target::at(*ip, server.port),
            Host::Name(name) => Target::named(name, server.port),
        };
        let token = self.flows.reserve();
        let mut flow = Flow::new(token, Near::Question(at, id), 0, nobody, target, self.now);
        (flow.server, flow.queue) = (Some(server), message);
        flow.timer.deadline = self.now + patience.clamp(2_000, PATIENCE);
        self.arm(&mut flow.timer, FLOW, token);
        if let Err(error) = self.send_to_server(&mut flow, TCP) {
            self.flows.release(token);
            return Err(error);
        }
        self.flows.put(token, Box::new(flow));
        self.names.track_doh(at, id, token);
        self.again.push((FLOW, token));
        Ok(())
    }

    /// Another server is in use now, so new questions need new connections.
    pub fn leave_old_ways(&mut self) {
        for server in self.names.web_servers().filter(|server| server.via == Via::Chosen).collect::<Vec<_>>() {
            for token in server.pool.take() {
                if let Some(conn) = self.conns.get(token) {
                    conn.leaving = true;
                    self.again.push((CONN, token));
                }
            }
        }
        self.names.reset_proxy_health();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ask;
    use crate::conn::Role;

    #[test]
    fn questions_are_requests() {
        let place = config::dns_place("https://dns.test/dns-query?a=b", 53).unwrap();
        let config::Speech::Web { path, is_secret } = place.1 else { panic!("another kind") };
        let made = server(&place.0, &path, is_secret, Via::Chosen, &Options::default()).unwrap();
        assert!(made.is_far && made.tls.is_some() && made.port == 443 && made.tag == "https://dns.test");
        let http = made.transport.http().unwrap();
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let flow = Flow::new(Default::default(), Near::Question(0, 5), 0, nobody, Target::named("a", 1), 0);
        let made = ask::make(http, &flow, Role::Both, Some(&[7; 30]), true, || 5);
        assert_eq!((&*made.method, &*made.path), ("POST", "/dns-query?a=b"));
        let find = |name: &str| made.fields.iter().find(|field| field.0 == name).map(|field| &*field.1);
        assert_eq!((find("Accept"), find("Content-Type")), (Some(TYPE), Some(TYPE)));
        assert_eq!(find("Content-Length"), Some("30"));
        assert!(find("X-Padding").is_none() && find("Referer").is_none());

        let place = config::dns_place("h2c://[2001:db8::1]:8080", 53).unwrap().0;
        let made = server(&place, "/", false, Via::Net, &Options::default()).unwrap();
        assert!(!made.is_far && made.tls.is_none() && !made.old_web.get() && made.tag == "h2c://[2001:db8::1]:8080");
    }
}
