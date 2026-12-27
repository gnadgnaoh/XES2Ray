//! Connections that do not go through a server.

use std::io::{self, ErrorKind};
use std::mem;
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use socket2::SockRef;

use crate::core::{self, APP, Core, PEER, Timer};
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

/// So long somebody has to answer if there is another way.
const PATIENCE: u64 = 3000;
/// So long everyone takes that one at once if nobody has.
const DETOUR: u64 = 600_000;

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
    /// Why it takes nothing more. What it has said before that still counts.
    fate: Option<io::Error>,
}

impl End {
    fn new(socket: OwnedFd, readable: bool, writable: bool) -> Self {
        Self { socket, readable, writable, hangup: false, ended: false, kept: Vec::new(), done: 0, fate: None }
    }

    /// Writes as much as it takes.
    fn send(&mut self, data: &[u8]) -> usize {
        let mut done = 0;
        while done < data.len() && self.writable {
            match unsafe { sys::send(&self.socket, &[part(&data[done..])], 0) } {
                Ok(None) => self.writable = false,
                Ok(Some(count)) => done += count,
                Err(error) => {
                    (self.readable, self.hangup, self.fate) = (true, true, Some(error));
                    return data.len();
                }
            }
        }
        done
    }

    /// Writes what was kept. Returns whether all of it is gone.
    fn flush(&mut self) -> bool {
        let kept = mem::take(&mut self.kept);
        self.done += self.send(&kept[self.done..]);
        if self.done < kept.len() {
            self.kept = kept;
            return false;
        }
        self.done = 0;
        true
    }

    fn write(&mut self, data: &[u8]) {
        let done = if self.fate.is_some() { data.len() } else { self.send(data) };
        self.kept = data[done..].to_vec();
    }

    /// Reads what it says. After the last of that comes the reason why it takes nothing, unless it has ended properly.
    fn read(&mut self, room: &mut [u8]) -> io::Result<Option<usize>> {
        let result = sys::receive(&self.socket, room);
        if self.fate.is_none() || matches!(result, Ok(Some(1..))) {
            return result;
        }
        let is_over = |fate: &io::Error| fate.kind() == ErrorKind::BrokenPipe;
        self.fate.take_if(|fate| !is_over(fate)).map_or(result, Err)
    }

    /// Whether nothing more goes from here to there.
    fn is_done(&self, to: &Self) -> bool {
        self.ended && to.kept.is_empty() || to.fate.is_some()
    }
}

/// What goes another way if nobody answers here.
struct Trial {
    /// It has lent its socket.
    flow: Box<Flow>,
    /// How much the other end has got of what the app says. All of that is still in the socket.
    said: usize,
}

/// A connection of an app, and the one to where it wants to go.
pub struct Pipe {
    app: End,
    peer: End,
    open: bool,
    target: Target,
    /// None if there is no other way, or no need for one.
    trial: Option<Trial>,
    pub timer: Timer,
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

    /// Whether somebody has accepted the connection.
    fn is_open(&mut self) -> Result<bool> {
        if !self.open {
            let peer = SockRef::from(&self.peer.socket);
            if let Some(error) = peer.take_error()? {
                return Err(error.into());
            }
            self.open = peer.peer_addr().is_ok();
        }
        Ok(self.open)
    }

    /// Whether it stays here. As long as nobody has answered, this only passes on what the app says.
    fn is_settled(&mut self, room: &mut [u8]) -> Result<bool> {
        let Some(mut said) = self.trial.as_ref().map(|trial| trial.said) else { return Ok(true) };
        // An app that has left, or has nothing more to say, would not get any further on the other way.
        if !self.app.hangup {
            if !self.is_open()? {
                return Ok(false);
            }
            while self.app.readable && self.peer.writable {
                let count = sys::peek(&self.app.socket, room)?.unwrap_or(0);
                if count <= said {
                    self.app.readable = false;
                    break;
                }
                match unsafe { sys::send(&self.peer.socket, &[part(&room[said..count])], 0) }? {
                    None => self.peer.writable = false,
                    Some(count) => said += count,
                }
            }
            let answer = if self.peer.readable { sys::peek(&self.peer.socket, &mut [0])? } else { None };
            ensure!(answer != Some(0), "it was closed without an answer");
            if answer.is_none() {
                self.peer.readable = false;
                self.trial.iter_mut().for_each(|trial| trial.said = said);
                return Ok(false);
            }
        }
        self.trial = None;
        self.timer.deadline = 0;
        sys::skip(&self.app.socket, said)?;
        self.app.readable = true;
        self.up += said as u64;
        Ok(true)
    }

    /// Moves what there is. Returns whether there is more.
    fn pump(&mut self, room: &mut [u8]) -> Result<bool> {
        if !self.is_open()? {
            return Ok(false);
        }
        let mut up = shift(&mut self.app, &mut self.peer, room)?;
        let mut down = (0, false);
        if self.app.fate.is_none() {
            down = shift(&mut self.peer, &mut self.app, room)?;
        }
        self.up += up.0;
        self.down += down.0;
        if self.app.fate.is_some() {
            // It may have said something before it has left.
            up = shift(&mut self.app, &mut self.peer, room)?;
            self.up += up.0;
        }
        Ok(up.1 || down.1)
    }
}

/// Moves what one end has for the other. Returns how much it was, and whether there is more.
fn shift(from: &mut End, to: &mut End, room: &mut [u8]) -> Result<(u64, bool)> {
    let mut sum = 0;
    for _ in 0..TURNS {
        if !to.flush() || from.ended || !from.readable {
            return Ok((sum, false));
        }
        match from.read(room)? {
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
                to.write(&room[..count]);
            }
        }
    }
    Ok((sum, true))
}

impl Core {
    /// Connects a flow with the address that it wants, without a server.
    pub fn open_pipe(&mut self, mut flow: Box<Flow>, ip: IpAddr, has_other_way: bool) {
        self.flows.release(flow.token);
        let Near::App(socket) = mem::replace(&mut flow.near, Near::Probe) else { return };
        let mut app = End::new(socket, flow.readable, true);
        app.hangup = flow.hangup;
        let (target, since) = (flow.target.clone(), flow.since);
        let trial = has_other_way.then_some(Trial { flow, said: 0 });
        let address = SocketAddr::new(ip, target.port);
        let token = self.pipes.reserve();
        let made = core::connect(address, &self.direct_options).and_then(|peer| {
            self.epoll.change(&app.socket, sys::IN | sys::OUT, token.pack(APP))?;
            self.epoll.add(&peer, sys::IN | sys::OUT, token.pack(PEER))?;
            Ok(OwnedFd::from(peer))
        });
        match (made, trial) {
            (Ok(peer), trial) => {
                let mut timer = Timer::until(if has_other_way { self.now + PATIENCE } else { 0 });
                self.arm(&mut timer, APP, token);
                let (peer, last) = (End::new(peer, false, false), self.now);
                let pipe = Pipe { app, peer, open: false, target, trial, timer, since, last, up: 0, down: 0 };
                self.pipes.put(token, Box::new(pipe));
                self.keep_clean();
            }
            // This is no network at all, which says nothing about the next one.
            (Err(error), Some(trial)) => self.take_other_way(token, trial, app, 0, &error),
            (Err(error), None) => {
                note!(Info, "{target} cannot be reached at {address}: {error:#}");
                self.pipes.release(token);
                let _ = SockRef::from(&app.socket).set_linger(Some(Duration::ZERO));
            }
        }
    }

    /// Nobody has answered an app in time.
    pub fn hear_nothing(&mut self, token: Token) {
        let Some(mut pipe) = self.pipes.take(token) else { return };
        match pipe.trial.take() {
            // It has not said anything either. The time begins when it does.
            Some(trial) if trial.said > 0 || !pipe.open => {
                self.take_other_way(token, trial, pipe.app, DETOUR, &anyhow!("nobody answers"));
            }
            trial => {
                (pipe.trial, pipe.timer.deadline) = (trial, 0);
                self.pipes.put(token, pipe);
            }
        }
    }

    /// Has a connection go through the server, and all that follow within the next `time`.
    fn take_other_way(&mut self, token: Token, trial: Trial, app: End, time: u64, why: &anyhow::Error) {
        note!(Info, "{} cannot be reached directly, and goes through the server: {why:#}", trial.flow.target);
        self.pipes.release(token);
        self.detour = self.detour.max(self.now + time);
        self.place_again(trial.flow, app.socket);
    }

    pub fn pump(&mut self, token: Token) {
        let Some(mut pipe) = self.pipes.take(token) else { return };
        stumble();
        let (up, down) = (pipe.up, pipe.down);
        let result = match pipe.is_settled(&mut self.inbox[..STEP]) {
            Ok(true) => pipe.pump(&mut self.inbox[..STEP]),
            Ok(false) => {
                if pipe.timer.deadline == 0 && pipe.trial.as_ref().is_some_and(|trial| trial.said > 0) {
                    pipe.timer.deadline = self.now + PATIENCE;
                    self.arm(&mut pipe.timer, APP, token);
                }
                return self.pipes.put(token, pipe);
            }
            Err(error) => match pipe.trial.take() {
                Some(trial) => return self.take_other_way(token, trial, pipe.app, DETOUR, &error),
                None => Err(error),
            },
        };
        let (up, down) = (pipe.up - up, pipe.down - down);
        self.direct.add(up as usize, down as usize);
        if up + down > 0 {
            pipe.last = self.now;
        }
        let problem = match result {
            Ok(_) if pipe.app.is_done(&pipe.peer) && pipe.peer.is_done(&pipe.app) => None,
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

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::thread;

    use super::*;

    fn pair() -> (TcpStream, End) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let far = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let near = listener.accept().unwrap().0;
        near.set_nonblocking(true).unwrap();
        (far, End::new(near.into(), true, true))
    }

    fn pipe() -> (TcpStream, TcpStream, Pipe) {
        let ((app, near), (server, far)) = (pair(), pair());
        let target = Target::at(Ipv4Addr::LOCALHOST.into(), 80);
        let (trial, timer) = (None, Timer::default());
        let pipe = Pipe { app: near, peer: far, open: true, target, trial, timer, since: 0, last: 0, up: 0, down: 0 };
        (app, server, pipe)
    }

    /// The same for one that has another way.
    fn trial() -> (TcpStream, TcpStream, Pipe) {
        let (app, server, mut pipe) = pipe();
        let nobody = (Ipv4Addr::LOCALHOST, 1).into();
        let flow = Flow::new(Token::default(), Near::Probe, 0, nobody, pipe.target.clone(), 0);
        pipe.trial = Some(Trial { flow: Box::new(flow), said: 0 });
        (app, server, pipe)
    }

    /// What arrives there next, after something has come in at the end of the app, or at the other one.
    fn hear(pipe: &mut Pipe, is_peer: bool, from: &mut TcpStream) -> (Result<bool>, Vec<u8>) {
        thread::sleep(Duration::from_millis(5));
        pipe.notice(is_peer, true, true, false);
        let result = pipe.is_settled(&mut [0; 1000]);
        thread::sleep(Duration::from_millis(5));
        from.set_nonblocking(true).unwrap();
        let mut heard = vec![0; 100];
        let count = from.read(&mut heard).unwrap_or(0);
        heard.truncate(count);
        (result, heard)
    }

    /// Moves everything until it is over, and tells how that was.
    fn run(pipe: &mut Pipe) -> Result<()> {
        for _ in 0..100 {
            for is_peer in [false, true] {
                pipe.notice(is_peer, true, true, false);
            }
            pipe.pump(&mut [0; 1000])?;
            if pipe.app.is_done(&pipe.peer) && pipe.peer.is_done(&pipe.app) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(1));
        }
        panic!("it goes on for ever");
    }

    #[test]
    fn what_a_server_has_said_before_a_reset_arrives() {
        let (mut app, mut server, mut pipe) = pipe();
        app.write_all(&[1; 5000]).unwrap();
        pipe.pump(&mut [0; 1000]).unwrap();
        server.write_all(&[2; 5000]).unwrap();
        // It has not read everything.
        drop(server);
        app.write_all(&[1; 5000]).unwrap();
        assert_eq!(run(&mut pipe).unwrap_err().to_string(), "Connection reset by peer (os error 104)");
        drop(pipe);
        let mut answer = Vec::new();
        let _ = app.read_to_end(&mut answer);
        assert_eq!(answer, [2; 5000]);
    }

    #[test]
    fn a_server_that_has_ended_properly_may_hang_up() {
        let (mut app, mut server, mut pipe) = pipe();
        server.write_all(&[2; 5000]).unwrap();
        drop(server);
        for _ in 0..3 {
            // The second one is not welcome, and the third one nobody takes.
            app.write_all(&[1; 500]).unwrap();
            pipe.notice(false, true, true, false);
            pipe.pump(&mut [0; 1000]).unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        run(&mut pipe).unwrap();
        drop(pipe);
        let mut answer = Vec::new();
        app.read_to_end(&mut answer).unwrap();
        assert_eq!(answer, [2; 5000]);
    }

    #[test]
    fn whoever_answers_hears_everything_once() {
        let (mut app, mut server, mut pipe) = trial();
        pipe.peer.writable = true;
        for words in [b"hello", b"again"] {
            app.write_all(words).unwrap();
            let (result, heard) = hear(&mut pipe, false, &mut server);
            assert!(!result.unwrap() && heard == words);
        }
        app.write_all(b"more").unwrap();
        server.write_all(b"yes").unwrap();
        let (result, heard) = hear(&mut pipe, true, &mut server);
        assert!(result.unwrap() && heard.is_empty() && pipe.up == 10);
        pipe.pump(&mut [0; 1000]).unwrap();
        let (mut last, mut answer) = ([0; 4], [0; 3]);
        server.set_nonblocking(false).unwrap();
        server.read_exact(&mut last).unwrap();
        app.read_exact(&mut answer).unwrap();
        assert_eq!((&last, &answer, pipe.up, pipe.down), (b"more", b"yes", 14, 3));
    }

    #[test]
    fn without_an_answer_nothing_is_lost() {
        let (mut app, mut server, mut pipe) = trial();
        app.write_all(b"hello").unwrap();
        assert_eq!(hear(&mut pipe, false, &mut server).1, b"hello");
        drop(server);
        let (result, heard) = hear(&mut pipe, true, &mut app);
        assert!(result.is_err() && heard.is_empty() && pipe.trial.is_some());
        app.write_all(b" again").unwrap();
        thread::sleep(Duration::from_millis(5));
        let mut room = [0; 100];
        assert_eq!(sys::receive(&pipe.app.socket, &mut room).unwrap(), Some(11));
    }

    #[test]
    fn an_app_that_has_said_everything_stays() {
        let (mut app, mut server, mut pipe) = trial();
        app.write_all(b"hello").unwrap();
        app.shutdown(Shutdown::Write).unwrap();
        thread::sleep(Duration::from_millis(5));
        pipe.notice(false, true, true, true);
        assert!(pipe.is_settled(&mut [0; 1000]).unwrap() && pipe.trial.is_none());
        server.write_all(b"yes").unwrap();
        thread::sleep(Duration::from_millis(5));
        pipe.notice(true, true, true, false);
        pipe.pump(&mut [0; 1000]).unwrap();
        let (mut asked, mut answer) = (Vec::new(), [0; 3]);
        server.read_to_end(&mut asked).unwrap();
        app.read_exact(&mut answer).unwrap();
        assert_eq!((&*asked, &answer), (&b"hello"[..], b"yes"));
    }

    #[test]
    fn the_last_words_of_an_app_arrive() {
        let (mut app, mut server, mut pipe) = pipe();
        server.write_all(&[2; 5000]).unwrap();
        thread::sleep(Duration::from_millis(5));
        app.write_all(b"goodbye").unwrap();
        SockRef::from(&app).set_linger(Some(Duration::ZERO)).unwrap();
        drop(app);
        let _ = run(&mut pipe);
        drop(pipe);
        let mut words = Vec::new();
        let _ = server.read_to_end(&mut words);
        assert_eq!(words, b"goodbye");
    }
}
