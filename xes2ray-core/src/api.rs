//! What the daemon asks of a core that is running: numbers, and another server.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::core::{CALLER, Core};
use crate::slab::Token;
use crate::sys::{self, part};
use crate::{config, note};

/// Nobody sends us more than this.
const LONGEST: usize = 4 << 20;
const DONE: &str = "ok";

pub struct Caller {
    socket: OwnedFd,
    /// It brings a command. Others only want to see numbers.
    commands: bool,
    message: Vec<u8>,
}

impl Core {
    pub fn receive_caller(&mut self, socket: OwnedFd, commands: bool) -> Result<()> {
        let token = self.callers.reserve();
        if let Err(error) = self.epoll.add(&socket, sys::WHILE_IN, token.pack(CALLER)) {
            self.callers.release(token);
            return Err(error.into());
        }
        self.callers.put(token, Box::new(Caller { socket, commands, message: Vec::new() }));
        Ok(())
    }

    pub fn serve_caller(&mut self, token: Token) {
        let Some(mut caller) = self.callers.take(token) else { return };
        let mut room = [0; 4096];
        let complete = loop {
            match sys::receive(&caller.socket, &mut room) {
                Ok(None) => break false,
                Ok(Some(count)) if count > 0 && caller.message.len() < LONGEST => {
                    caller.message.extend_from_slice(&room[..count]);
                    if !caller.commands && caller.message.ends_with(b"\r\n\r\n") {
                        break true;
                    }
                }
                Ok(Some(0)) if caller.commands => break true,
                _ => return self.callers.release(token),
            }
        };
        if !complete {
            return self.callers.put(token, caller);
        }
        let answer = if caller.commands {
            match self.command(&caller.message) {
                Ok(()) => DONE.to_owned(),
                Err(error) => {
                    note!(Warning, "a command fails: {error:#}");
                    format!("{error:#}")
                }
            }
        } else {
            let used = self.chosen.as_ref().map(|server| &server.tag);
            let numbers = json!({ "stats": { "outbound": self.traffic() }, "used": used });
            format!("HTTP/1.0 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{numbers}\n")
        };
        // It is small enough for the socket.
        let _ = unsafe { sys::send(&caller.socket, &[part(answer.as_bytes())], 0) };
        self.callers.release(token);
    }

    fn traffic(&self) -> Value {
        let counters = self.counters.iter().map(|(tag, counter)| (tag.as_str(), counter));
        let all = counters.chain([("direct", &self.direct)]);
        all.map(|(tag, counter)| {
            (tag.to_owned(), json!({ "uplink": counter.up.get(), "downlink": counter.down.get() }))
        })
        .collect()
    }

    fn command(&mut self, message: &[u8]) -> Result<()> {
        let message: Value = serde_json::from_slice(message).context("this is no command")?;
        let arguments: Vec<&str> =
            message["arguments"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        match message["action"].as_str().unwrap_or_default() {
            // More servers.
            "ado" => {
                let text = message["input"].as_str().unwrap_or_default();
                let outbounds: Value = serde_json::from_str(text).context("the outbounds are no JSON")?;
                let servers = config::servers(&outbounds)?;
                ensure!(!servers.is_empty(), "there is no server");
                for server in servers {
                    note!(Info, "there is another server: {}", server.tag);
                    self.counters.push((server.tag.clone(), server.counter.clone()));
                    self.servers.push(Rc::new(server));
                }
            }
            // The one for new connections: `-b proxy tag`. Those that follow may stand in for it. If one of them
            // is in use already, that is said by `-u tag`.
            "bo" => {
                let (mut tags, mut used, mut rest) = (Vec::new(), "", arguments.into_iter());
                while let Some(argument) = rest.next() {
                    match argument {
                        "-b" => drop(rest.next()),
                        "-u" => used = rest.next().unwrap_or_default(),
                        tag => tags.push(tag),
                    }
                }
                let find = |tag: &&str| {
                    let server = self.servers.iter().find(|server| server.tag == *tag);
                    server.cloned().with_context(|| format!("there is no server {tag}"))
                };
                let members = tags.iter().map(find).collect::<Result<Vec<_>>>()?;
                let at = tags.iter().position(|tag| *tag == used).unwrap_or(0);
                let next = members.get(at).context("no server is named")?;
                note!(Info, "new connections go to {}", next.tag);
                let is_same = self.chosen.as_ref().is_some_and(|chosen| Rc::ptr_eq(chosen, next));
                self.stand_in(members, at);
                if !is_same {
                    self.leave_old_ways();
                }
            }
            // Servers that nobody needs any more.
            "rmo" => {
                for tag in arguments {
                    let Some(at) = self.servers.iter().position(|server| server.tag == tag) else { continue };
                    let server = self.servers.remove(at);
                    self.leave(&server);
                    self.never_stand_in(&server);
                    if self.chosen.as_ref().is_some_and(|chosen| Rc::ptr_eq(chosen, &server)) {
                        self.chosen = None;
                    }
                    note!(Info, "the server {tag} is gone");
                }
            }
            // The phone moved to a different network.
            "net" => self.on_network_change(),
            action => bail!("the command {action} is unknown"),
        }
        Ok(())
    }
}

/// Has the core that listens at a socket do something: `ado -s unix:/path/of/socket arguments…`
pub fn call(arguments: &[String]) -> Result<()> {
    let [action, rest @ ..] = arguments else { bail!("no command") };
    let at = rest.iter().position(|argument| argument == "-s").context("it is not said where")?;
    let place = rest.get(at + 1).and_then(|place| place.strip_prefix("unix:")).context("it is not said where")?;
    let others: Vec<_> = rest[..at].iter().chain(&rest[at + 2..]).collect();
    let mut input = String::new();
    if action == "ado" {
        std::io::stdin().read_to_string(&mut input)?;
    }
    let mut socket = UnixStream::connect(place).with_context(|| format!("nobody is at {place}"))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.write_all(json!({ "action": action, "arguments": others, "input": input }).to_string().as_bytes())?;
    socket.shutdown(Shutdown::Write)?;
    let mut answer = String::new();
    socket.read_to_string(&mut answer)?;
    ensure!(answer == DONE, "{answer}");
    Ok(())
}
