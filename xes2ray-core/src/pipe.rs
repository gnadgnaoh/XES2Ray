//! Connections that do not go through a server.

use std::net::{IpAddr, Shutdown, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use anyhow::{Result, anyhow};
use socket2::SockRef;

use crate::core::{self, APP, Core, PEER};
use crate::flow::{Flow, Near};
use crate::note;
use crate::rescue::stumble;
use crate::route::Target;
use crate::slab::Token;
use crate::sys::{self, Epoll, part};

/// So often something is moved before others have their turn.
const TURNS: usize = 4;
/// The most that is moved at once.
const STEP: usize = 128 << 10;

struct End {
    socket: OwnedFd,
    readable: bool,
    writable: bool,
    hangup: bool,
    /// There is nothing more to read.
    ended: bool,
    /// What it does not take yet, and how much of that it has.
    kept: Vec<u8>,
    done: usize,
}

impl End {
    fn new(socket: OwnedFd, readable: bool, writable: bool) -> Self {
        Self { socket, readable, writable, hangup: false, ended: false, kept: Vec::new(), done: 0 }
    }

    /// Writes what was kept. Returns whether all of it is gone.
    fn flush(&mut self) -> Result<bool> {
        while self.writable && !self.kept.is_empty() {
            match unsafe { sys::send(&self.socket, &[part(&self.kept[self.done..])], 0) }? {
                None => self.writable = false,
                Some(count) => self.done += count,
            }
            if self.done == self.kept.len() {
                (self.kept, self.done) = (Vec::new(), 0);
            }
        }
        Ok(self.kept.is_empty())
    }

    fn write(&mut self, data: &[u8]) -> Result<()> {
        let mut done = 0;
        while done < data.len() && self.writable {
            match unsafe { sys::send(&self.socket, &[part(&data[done..])], 0) }? {
                None => self.writable = false,
                Some(count) => done += count,
            }
        }
        if done < data.len() {
            self.kept = data[done..].to_vec();
        }
        Ok(())
    }
}

/// A connection of an app, and the one to where it wants to go.
pub struct Pipe {
    app: End,
    peer: End,
    open: bool,
    target: Target,
    since: u64,
    pub last: u64,
    up: u64,
    down: u64,
}

impl Pipe {
    /// Lets epoll tell again what is there.
    pub fn watch_again(&self, epoll: &Epoll, token: Token) -> Result<()> {
        for (end, kind) in [(&self.app, APP), (&self.peer, PEER)] {
            epoll.change(&end.socket, sys::IN | sys::OUT, token.pack(kind))?;
        }
        Ok(())
    }

    pub fn notice(&mut self, is_peer: bool, readable: bool, writable: bool, hangup: bool) {
        let end = if is_peer { &mut self.peer } else { &mut self.app };
        end.readable |= readable;
        end.writable |= writable;
        end.hangup |= hangup;
    }

    /// One side has said everything.
    pub fn is_half(&self) -> bool {
        self.app.ended || self.peer.ended
    }

    /// Moves what there is. Returns whether there is more.
    fn pump(&mut self, room: &mut [u8]) -> Result<bool> {
        if !self.open {
            let peer = SockRef::from(&self.peer.socket);
            if let Some(error) = peer.take_error()? {
                return Err(error.into());
            }
            if peer.peer_addr().is_err() {
                return Ok(false);
            }
            self.open = true;
        }
        let up = shift(&mut self.app, &mut self.peer, room)?;
        let down = shift(&mut self.peer, &mut self.app, room)?;
        self.up += up.0;
        self.down += down.0;
        Ok(up.1 || down.1)
    }
}

/// Moves what one end has for the other. Returns how much it was, and whether there is more.
fn shift(from: &mut End, to: &mut End, room: &mut [u8]) -> Result<(u64, bool)> {
    let mut sum = 0;
    for _ in 0..TURNS {
        if !to.flush()? || from.ended || !from.readable {
            return Ok((sum, false));
        }
        match sys::receive(&from.socket, room)? {
            None => from.readable = false,
            Some(0) => {
                from.ended = true;
                let _ = SockRef::from(&to.socket).shutdown(Shutdown::Write);
            }
            Some(count) => {
                sum += count as u64;
                if count < room.len() && !from.hangup {
                    from.readable = false;
                }
                to.write(&room[..count])?;
            }
        }
    }
    Ok((sum, true))
}

impl Core {
    /// Connects a flow with the address that it wants, without a server.
    pub fn open_pipe(&mut self, flow: Box<Flow>, ip: IpAddr) {
        let Flow { token, near, target, readable, hangup, since, .. } = *flow;
        self.flows.release(token);
        let Near::App(socket) = near else { return };
        let address = SocketAddr::new(ip, target.port);
        let token = self.pipes.reserve();
        let made = core::connect(address, &self.direct_options).and_then(|peer| {
            self.epoll.change(&socket, sys::IN | sys::OUT, token.pack(APP))?;
            self.epoll.add(&peer, sys::IN | sys::OUT, token.pack(PEER))?;
            Ok(OwnedFd::from(peer))
        });
        match made {
            Ok(peer) => {
                let mut app = End::new(socket, readable, true);
                app.hangup = hangup;
                let peer = End::new(peer, false, false);
                let pipe = Pipe { app, peer, open: false, target, since, last: self.now, up: 0, down: 0 };
                self.pipes.put(token, Box::new(pipe));
                self.keep_clean();
            }
            Err(error) => {
                note!(Info, "{target} cannot be reached at {address}: {error:#}");
                self.pipes.release(token);
                let _ = SockRef::from(&socket).set_linger(Some(Duration::ZERO));
            }
        }
    }

    pub fn pump(&mut self, token: Token) {
        let Some(mut pipe) = self.pipes.take(token) else { return };
        stumble();
        let (up, down) = (pipe.up, pipe.down);
        let result = pipe.pump(&mut self.inbox[..STEP]);
        let (up, down) = (pipe.up - up, pipe.down - down);
        self.direct.add(up as usize, down as usize);
        if up + down > 0 {
            pipe.last = self.now;
        }
        let problem = match result {
            Ok(_) if pipe.app.ended && pipe.peer.ended && pipe.app.kept.is_empty() && pipe.peer.kept.is_empty() => None,
            Ok(more) => {
                if more {
                    self.again.push((APP, token));
                }
                return self.pipes.put(token, pipe);
            }
            Err(error) => Some(error),
        };
        self.end_pipe(token, *pipe, problem);
    }

    pub fn close_pipe(&mut self, token: Token, why: &'static str) {
        if let Some(pipe) = self.pipes.take(token) {
            self.end_pipe(token, *pipe, Some(anyhow!(why)));
        }
    }

    fn end_pipe(&mut self, token: Token, pipe: Pipe, problem: Option<anyhow::Error>) {
        let time = (self.now - pipe.since) as f32 / 1000.0;
        let why = problem.as_ref().map(|error| format!(": {error:#}")).unwrap_or_default();
        note!(Info, "{} ends after {time:.1} s with {} bytes up, {} down{why}", pipe.target, pipe.up, pipe.down);
        if problem.is_some() {
            for end in [&pipe.app, &pipe.peer] {
                let _ = SockRef::from(&end.socket).set_linger(Some(Duration::ZERO));
            }
        }
        self.pipes.release(token);
    }
}
