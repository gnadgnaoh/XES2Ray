//! Takes requests from the app, over a Unix socket that nobody else can reach.
//!
//! Every message is JSON with its length in front, as four bytes with the highest first. Requests are
//! `{"id", "method", "params"}`, answers `{"id", "result"}` or `{"id", "error"}`. In between come
//! events: `{"event", "data"}`. If there is no daemon to talk to, `ctl` says so with the event "failure".

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;
use std::{fs, io};

use anyhow::{Context, Result, bail};
use log::debug;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::engine::Engine;
use crate::journal::{self, Journal};
use crate::sys::{self, Poll};

/// Number of the listening socket in [`Poll`]. Those of clients are higher.
pub const DOOR: u64 = 100;

/// Number of whoever has started the daemon, if it talks with us, too.
const OWNER: u64 = 101;

const LONGEST_MESSAGE: usize = 16 << 20;

/// A client that does not read for this long is given up.
const PATIENCE: Duration = Duration::from_secs(1);

pub struct Server {
    poll: Rc<Poll>,
    listener: UnixListener,
    has_owner: bool,
    clients: BTreeMap<u64, Client>,
    newest: u64,
    /// The last status that was sent.
    status: Value,
}

struct Client {
    input: OwnedFd,
    output: OwnedFd,
    /// Bytes of a message that is not complete.
    unread: Vec<u8>,
    follows_log: bool,
    follows_core: bool,
}

#[derive(Deserialize)]
struct Call {
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

impl Server {
    pub fn new(poll: Rc<Poll>, path: &Path) -> Result<Self> {
        let _ = fs::remove_file(path);
        let listener = UnixListener::bind(path).with_context(|| format!("cannot listen at {}", path.display()))?;
        listener.set_nonblocking(true)?;
        poll.add(&listener, DOOR)?;
        Ok(Self { poll, listener, has_owner: false, clients: BTreeMap::new(), newest: OWNER, status: Value::Null })
    }

    /// Whether nobody talks with us except our owner, who only wants to know how things are.
    pub fn is_idle(&self) -> bool {
        self.clients.keys().all(|&number| number == OWNER)
    }

    /// Whether our owner is gone, or does not listen any more.
    pub fn is_abandoned(&self) -> bool {
        self.has_owner && !self.clients.contains_key(&OWNER)
    }

    pub fn accept(&mut self) -> io::Result<()> {
        let (socket, _) = self.listener.accept()?;
        self.newest += 1;
        debug!("client {} has come", self.newest);
        self.add(self.newest, socket.try_clone()?.into(), socket.into())
    }

    /// Takes whoever has started the daemon as a client.
    pub fn accept_owner(&mut self, input: OwnedFd, output: OwnedFd) -> io::Result<()> {
        self.has_owner = true;
        self.add(OWNER, input, output)
    }

    fn add(&mut self, number: u64, input: OwnedFd, output: OwnedFd) -> io::Result<()> {
        sys::set_nonblocking(&input)?;
        sys::set_nonblocking(&output)?;
        self.poll.add(&input, number)?;
        let mut client = Client { input, output, unread: Vec::new(), follows_log: false, follows_core: false };
        client.send(&json!({ "event": "status", "data": self.status }))?;
        self.clients.insert(number, client);
        Ok(())
    }

    /// Does what a client asks for. It is dropped if it is gone or talks nonsense.
    pub fn hear(&mut self, number: u64, engine: &mut Engine) {
        if let Some(mut client) = self.clients.remove(&number) {
            match client.hear(engine) {
                Ok(true) => drop(self.clients.insert(number, client)),
                end => debug!("client {number} has gone: {end:?}"),
            }
        }
    }

    /// Tells everyone what has changed.
    pub fn tell(&mut self, engine: &mut Engine) {
        let status = json!(engine.status());
        if status != self.status {
            debug!("{status}");
            self.send(&json!({ "event": "status", "data": status }), |_| true);
            self.status = status;
        }
        self.pass_on("log", &journal::DAEMON, |client| client.follows_log);
        self.pass_on("core", &journal::CORE, |client| client.follows_core);
    }

    /// Sends what is new in a journal to those who follow it.
    fn pass_on(&mut self, event: &str, journal: &Journal, follows: fn(&Client) -> bool) {
        let news = journal.news();
        if !news.is_empty() && self.clients.values().any(follows) {
            self.send(&json!({ "event": event, "data": news }), follows);
        }
    }

    fn send(&mut self, message: &Value, to: impl Fn(&Client) -> bool) {
        self.clients.retain(|_, client| !to(client) || client.send(message).is_ok());
    }
}

impl Client {
    /// Returns whether there can be more.
    fn hear(&mut self, engine: &mut Engine) -> Result<bool> {
        if sys::read_available(&self.input, &mut self.unread)? == 0 {
            return Ok(false);
        }
        while let Some(message) = take_message(&mut self.unread)? {
            let call: Call = serde_json::from_slice(&message)?;
            // The app asks for this all the time.
            if call.method != "traffic" {
                debug!("the app wants: {}", call.method);
            }
            let answer = match self.answer(&call.method, call.params, engine) {
                Ok(result) => json!({ "id": call.id, "result": result }),
                Err(e) => json!({ "id": call.id, "error": format!("{e:#}") }),
            };
            self.send(&answer)?;
        }
        Ok(true)
    }

    fn answer(&mut self, method: &str, params: Value, engine: &mut Engine) -> Result<Value> {
        match method {
            "start" => engine.start(serde_json::from_value(params)?).map(|()| Value::Null),
            "stop" => {
                engine.stop();
                Ok(Value::Null)
            }
            // Only an app with a VPN has to tell this.
            "network" => {
                engine.use_network(serde_json::from_value(params)?);
                Ok(Value::Null)
            }
            "traffic" => Ok(json!(engine.traffic()?)),
            // Answers with everything so far. What comes later is sent as events.
            "log" => {
                self.follows_log = params["follow"] == true;
                Ok(journal::DAEMON.all().into())
            }
            // The same for what the core tells.
            "core" => {
                self.follows_core = params["follow"] == true;
                Ok(journal::CORE.all().into())
            }
            _ => bail!("unknown method {method}"),
        }
    }

    fn send(&mut self, message: &Value) -> io::Result<()> {
        sys::write_all(&self.output, &frame(message), PATIENCE)
    }
}

pub fn frame(message: &Value) -> Vec<u8> {
    let text = message.to_string();
    let mut bytes = (text.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// Removes the first message from `input` if all of it is there.
pub fn take_message(input: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let Some(length) = input.first_chunk().map(|bytes| u32::from_be_bytes(*bytes) as usize) else { return Ok(None) };
    if length > LONGEST_MESSAGE {
        bail!("a message of {length} bytes is too long");
    }
    if input.len() < 4 + length {
        return Ok(None);
    }
    let message = input.drain(..4 + length).skip(4).collect();
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use super::*;

    #[test]
    fn messages_are_taken_one_by_one() {
        let (first, second) = (json!({ "id": 1 }), json!("hai"));
        let mut input = frame(&first);
        input.extend(frame(&second));
        let last = input.pop().unwrap();
        assert_eq!(take_message(&mut input).unwrap().unwrap(), first.to_string().as_bytes());
        assert_eq!(take_message(&mut input).unwrap(), None);
        input.push(last);
        assert_eq!(take_message(&mut input).unwrap().unwrap(), second.to_string().as_bytes());
        assert!(input.is_empty());
        assert!(take_message(&mut vec![0xff; 4]).is_err());
    }

    #[test]
    fn long_messages_need_not_fit_into_the_socket() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let input = ours.try_clone().unwrap().into();
        let mut client =
            Client { input, output: ours.into(), unread: Vec::new(), follows_log: false, follows_core: false };
        let message = json!("x".repeat(3 << 20));
        let reader = thread::spawn(move || {
            let mut bytes = vec![0; 4 + (3 << 20) + 2];
            theirs.read_exact(&mut bytes).unwrap();
            (bytes, theirs)
        });
        client.send(&message).unwrap();
        let (bytes, theirs) = reader.join().unwrap();
        assert_eq!(bytes, frame(&message));
        // Nobody reads it this time.
        assert_eq!(client.send(&message).unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(theirs);
        assert!(client.send(&message).is_err());
    }
}
