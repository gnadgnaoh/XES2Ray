//! Takes requests from the app over a Unix socket that nobody else can reach.
//!
//! Every message is JSON with its length in front, as four bytes with the highest first. Requests are
//! `{"id", "method", "params"}`, answers `{"id", "result"}` or `{"id", "error"}`. In between come
//! events: `{"event", "data"}`. If there is no daemon to talk to, `ctl` says so with the event "failure".

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;
use std::{fs, io};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::engine::Engine;
use crate::sys::{self, Poll};

/// Number of the listening socket in [`Poll`]. Those of clients are higher.
pub const DOOR: u64 = 100;

const LONGEST_MESSAGE: usize = 16 << 20;

/// A client that does not read for this long is given up.
const PATIENCE: Duration = Duration::from_secs(1);

pub struct Server {
    poll: Rc<Poll>,
    listener: UnixListener,
    clients: BTreeMap<u64, Client>,
    newest: u64,
    /// The last status that was sent.
    status: Value,
}

struct Client {
    socket: UnixStream,
    /// Bytes of a message that is not complete.
    input: Vec<u8>,
    follows_log: bool,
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
        Ok(Self { poll, listener, clients: BTreeMap::new(), newest: DOOR, status: Value::Null })
    }

    pub fn is_idle(&self) -> bool {
        self.clients.is_empty()
    }

    pub fn accept(&mut self) -> io::Result<()> {
        let (socket, _) = self.listener.accept()?;
        socket.set_write_timeout(Some(PATIENCE))?;
        sys::set_nonblocking(&socket)?;
        self.newest += 1;
        self.poll.add(&socket, self.newest)?;
        let mut client = Client { socket, input: Vec::new(), follows_log: false };
        client.send(&json!({ "event": "status", "data": self.status }))?;
        self.clients.insert(self.newest, client);
        Ok(())
    }

    /// Does what a client asks for. It is dropped if it is gone or talks nonsense.
    pub fn hear(&mut self, number: u64, engine: &mut Engine) {
        if let Some(mut client) = self.clients.remove(&number)
            && client.hear(engine).unwrap_or(false)
        {
            self.clients.insert(number, client);
        }
    }

    /// Tells everyone what has changed.
    pub fn tell(&mut self, engine: &mut Engine) {
        let status = json!(engine.status());
        if status != self.status {
            self.send(&json!({ "event": "status", "data": status }), |_| true);
            self.status = status;
        }
        let news = engine.log.news();
        if !news.is_empty() && self.clients.values().any(|client| client.follows_log) {
            self.send(&json!({ "event": "log", "data": news }), |client| client.follows_log);
        }
    }

    fn send(&mut self, message: &Value, to: impl Fn(&Client) -> bool) {
        self.clients.retain(|_, client| !to(client) || client.send(message).is_ok());
    }
}

impl Client {
    /// Returns whether there can be more.
    fn hear(&mut self, engine: &mut Engine) -> Result<bool> {
        if sys::read_available(&self.socket, &mut self.input)? == 0 {
            return Ok(false);
        }
        while let Some(message) = take_message(&mut self.input)? {
            let call: Call = serde_json::from_slice(&message)?;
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
                Ok(engine.log.all().into())
            }
            _ => bail!("unknown method {method}"),
        }
    }

    fn send(&mut self, message: &Value) -> io::Result<()> {
        self.socket.write_all(&frame(message))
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
}
