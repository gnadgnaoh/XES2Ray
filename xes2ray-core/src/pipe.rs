//! Connections that do not go through a server.

use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use anyhow::{Result, anyhow, ensure};
use socket2::SockRef;

use crate::core::{self, APP, Core, PEER, Timer};
use crate::flow::{Flow, Near};
use crate::note;
use crate::rescue::stumble;
use crate::route::Target;
use crate::side::Side;
use crate::slab::Token;
use crate::sys::{self, Epoll, Spliced, part};

/// So often something is moved before others have their turn.
const TURNS: usize = 4;
/// The most that is moved at once.
const STEP: usize = 128 << 10;

/// So long somebody has to answer if there is another way.
const PATIENCE: u64 = 3000;
/// So long everyone takes that one at once if nobody has.
const DETOUR: u64 = 600_000;
const HOST_DETOUR_BASE: u64 = 30_000;
const HOST_DETOUR_MAX: u64 = 1_800_000;
const HOST_STRIKE_MEMORY: u64 = 300_000;
const HOST_CACHE_CAP: usize = 256;
const GLOBAL_WINDOW: u64 = 15_000;
const GLOBAL_HOSTS: usize = 3;
const CANARY_INTERVAL: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostKey {
    Name(Rc<str>),
    V4([u8; 3]),
    V6([u8; 8]),
}

fn root_domain(name: &str) -> String {
    let trimmed = name.trim_end_matches('.');
    let labels: Vec<&str> = trimmed.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() <= 2 {
        return labels.join(".").to_ascii_lowercase();
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    let sld = labels[labels.len() - 2].to_ascii_lowercase();
    let is_cc_two_part = tld.len() == 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && matches!(
            sld.as_str(),
            "co" | "com"
                | "net"
                | "org"
                | "gov"
                | "edu"
                | "ac"
                | "mil"
                | "go"
                | "or"
                | "ne"
                | "gr"
                | "id"
                | "sch"
                | "nic"
                | "res"
                | "gen"
                | "ind"
                | "firm"
                | "store"
                | "web"
                | "info"
                | "biz"
                | "nom"
                | "pro"
        );
    let is_platform = matches!(
        (sld.as_str(), tld.as_str()),
        ("github", "io")
            | ("pages", "dev")
            | ("workers", "dev")
            | ("vercel", "app")
            | ("netlify", "app")
            | ("herokuapp", "com")
            | ("appspot", "com")
            | ("cloudfront", "net")
            | ("amazonaws", "com")
            | ("azurewebsites", "net")
    );
    let take = if is_cc_two_part || is_platform { 3 } else { 2 };
    labels[labels.len() - take..].join(".").to_ascii_lowercase()
}

impl HostKey {
    fn of(target: &Target) -> Self {
        if let Some(name) = target.name() {
            return Self::Name(Rc::from(root_domain(name)));
        }
        match target.ip {
            Some(IpAddr::V4(ip)) => {
                let o = ip.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            Some(IpAddr::V6(ip)) => {
                let o = ip.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
            None => Self::Name(Rc::from("")),
        }
    }
}

/// Scoped per-destination detour cache and adaptive patience for `Way::Either`.
#[derive(Default)]
pub struct DirectMemory {
    hosts: VecDeque<(HostKey, u64, u8)>,
    recent_failures: VecDeque<(HostKey, u64)>,
    global_until: u64,
    canary_at: u64,
    ewma_ms: u64,
}

impl DirectMemory {
    pub fn should_detour(&mut self, target: &Target, now: u64) -> bool {
        if now < self.global_until {
            if now >= self.canary_at {
                // Allow a single canary probe through to detect recovery early.
                self.canary_at = now.saturating_add(CANARY_INTERVAL);
                return false;
            }
            return true;
        }
        self.hosts.retain(|&(_, until, _)| now < until.saturating_add(HOST_STRIKE_MEMORY));
        let key = HostKey::of(target);
        self.hosts.iter().any(|(known, until, _)| *known == key && now < *until)
    }

    pub fn record_failure(&mut self, target: &Target, now: u64) {
        let key = HostKey::of(target);
        let strikes = match self.hosts.iter().position(|(known, _, _)| *known == key) {
            Some(at) => {
                let (_, _, prev) = self.hosts.remove(at).unwrap();
                prev.saturating_add(1).min(4)
            }
            None => 1,
        };
        let duration = HOST_DETOUR_BASE.saturating_mul(1u64 << (strikes.saturating_sub(1) * 2)).min(HOST_DETOUR_MAX);
        if self.hosts.len() >= HOST_CACHE_CAP {
            self.hosts.pop_front();
        }
        self.hosts.push_back((key.clone(), now.saturating_add(duration), strikes));

        self.recent_failures.retain(|&(_, at)| now.saturating_sub(at) <= GLOBAL_WINDOW);
        if !self.recent_failures.iter().any(|(known, _)| *known == key) {
            self.recent_failures.push_back((key, now));
        }
        if self.recent_failures.len() >= GLOBAL_HOSTS {
            self.global_until = self.global_until.max(now.saturating_add(DETOUR));
            self.canary_at = now.saturating_add(CANARY_INTERVAL);
        }
    }

    pub fn record_success(&mut self, target: &Target, rtt_ms: u64, now: u64) {
        let key = HostKey::of(target);
        self.hosts.retain(|(known, _, _)| *known != key);
        self.recent_failures.retain(|(known, _)| *known != key);
        if now < self.global_until || self.global_until != 0 {
            self.global_until = 0;
            self.canary_at = 0;
        }
        let sample = rtt_ms.max(1);
        self.ewma_ms = if self.ewma_ms == 0 { sample } else { (self.ewma_ms * 3 + sample) / 4 };
    }

    pub fn patience(&self) -> u64 {
        if self.ewma_ms == 0 { PATIENCE } else { (4 * self.ewma_ms + 400).clamp(800, 4_000) }
    }

    pub fn reset_network(&mut self) {
        self.hosts.clear();
        self.recent_failures.clear();
        self.global_until = 0;
        self.canary_at = 0;
    }
}

struct End {
    side: Side,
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
    fn new(side: Side, readable: bool, writable: bool) -> Self {
        Self { side, readable, writable, hangup: false, ended: false, kept: Vec::new(), done: 0, fate: None }
    }

    /// Writes as much as it takes.
    fn send(&mut self, data: &[u8]) -> usize {
        let mut done = 0;
        while done < data.len() && self.writable {
            match unsafe { self.side.send(&[part(&data[done..])]) } {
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
        let result = self.side.receive(room);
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
            end.side.watch(epoll, sys::IN | sys::OUT, token.pack(kind))?;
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
            let Side::Socket(peer) = &self.peer.side else { return Ok(true) };
            let peer = SockRef::from(peer);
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
                let count = self.app.side.peek(room)?.unwrap_or(0);
                if count <= said {
                    self.app.readable = false;
                    break;
                }
                match unsafe { self.peer.side.send(&[part(&room[said..count])]) }? {
                    None => self.peer.writable = false,
                    Some(count) => said += count,
                }
            }
            let answer = if self.peer.readable { self.peer.side.peek(&mut [0])? } else { None };
            ensure!(answer != Some(0), "it was closed without an answer");
            if answer.is_none() {
                self.peer.readable = false;
                self.trial.iter_mut().for_each(|trial| trial.said = said);
                return Ok(false);
            }
        }
        self.trial = None;
        self.timer.deadline = 0;
        self.app.side.skip(said)?;
        self.app.readable = true;
        self.up += said as u64;
        Ok(true)
    }

    /// Moves what there is. Returns whether there is more.
    fn pump(&mut self, room: &mut [u8], splice: &mut Option<sys::Splice>) -> Result<bool> {
        if !self.is_open()? {
            return Ok(false);
        }
        let mut up = shift(&mut self.app, &mut self.peer, room, splice)?;
        let mut down = (0, false);
        if self.app.fate.is_none() {
            down = shift(&mut self.peer, &mut self.app, room, splice)?;
        }
        self.up += up.0;
        self.down += down.0;
        if self.app.fate.is_some() {
            // It may have said something before it has left.
            up = shift(&mut self.app, &mut self.peer, room, splice)?;
            self.up += up.0;
        }
        Ok(up.1 || down.1)
    }
}

/// Moves what one end has for the other. Returns how much it was, and whether there is more.
fn shift(from: &mut End, to: &mut End, room: &mut [u8], splice: &mut Option<sys::Splice>) -> Result<(u64, bool)> {
    let mut sum = 0;
    for _ in 0..TURNS {
        if !to.flush() || from.ended || !from.readable {
            return Ok((sum, false));
        }
        if to.fate.is_none()
            && to.writable
            && from.fate.is_none()
            && let (Side::Socket(from_fd), Side::Socket(to_fd), Some(pipe)) = (&from.side, &to.side, splice.as_ref())
        {
            match pipe.transfer(from_fd, to_fd, room.len())? {
                Spliced::Blocked => {
                    from.readable = false;
                    return Ok((sum, false));
                }
                Spliced::Eof => {
                    from.ended = true;
                    to.side.end();
                    return Ok((sum, false));
                }
                Spliced::Unsupported => *splice = None,
                Spliced::Moved { total, leftover } => {
                    sum += total as u64;
                    if total < room.len() && !from.hangup {
                        from.readable = false;
                    }
                    if !leftover.is_empty() {
                        to.writable = false;
                        to.kept = leftover;
                        to.done = 0;
                    }
                    continue;
                }
                Spliced::WriteError { total, error } => {
                    sum += total as u64;
                    (to.readable, to.hangup, to.fate) = (true, true, Some(error));
                    continue;
                }
            }
        }
        match from.read(room)? {
            None => from.readable = false,
            Some(0) => {
                from.ended = true;
                to.side.end();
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
        let Near::App(side) = mem::replace(&mut flow.near, Near::Probe) else { return };
        let mut app = End::new(side, flow.readable, true);
        app.hangup = flow.hangup;
        let (target, since) = (flow.target.clone(), flow.since);
        let trial = has_other_way.then_some(Trial { flow, said: 0 });
        let address = SocketAddr::new(ip, target.port);
        let token = self.pipes.reserve();
        let made = core::connect(address, &self.direct_options).and_then(|peer| {
            app.side.watch(&self.epoll, sys::IN | sys::OUT, token.pack(APP))?;
            self.epoll.add(&peer, sys::IN | sys::OUT, token.pack(PEER))?;
            Ok(Side::Socket(peer.into()))
        });
        match (made, trial) {
            (Ok(peer), trial) => {
                let patience = self.direct_mem.patience();
                let mut timer = Timer::until(if has_other_way { self.now + patience } else { 0 });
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
                app.side.cut();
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

    /// Has a connection go through the server, and records the failure in `direct_mem` when `time > 0`.
    fn take_other_way(&mut self, token: Token, trial: Trial, app: End, time: u64, why: &anyhow::Error) {
        note!(Info, "{} cannot be reached directly, and goes through the server: {why:#}", trial.flow.target);
        self.pipes.release(token);
        if time > 0 {
            self.direct_mem.record_failure(&trial.flow.target, self.now);
        }
        self.place_again(trial.flow, app.side);
    }

    pub fn pump(&mut self, token: Token) {
        let Some(mut pipe) = self.pipes.take(token) else { return };
        stumble();
        let (up, down) = (pipe.up, pipe.down);
        let had_trial = pipe.trial.is_some();
        let result = match pipe.is_settled(&mut self.inbox[..STEP]) {
            Ok(true) => {
                if had_trial && pipe.trial.is_none() {
                    self.direct_mem.record_success(&pipe.target, self.now.saturating_sub(pipe.since), self.now);
                }
                pipe.pump(&mut self.inbox[..STEP], &mut self.splice)
            }
            Ok(false) => {
                if pipe.timer.deadline == 0 && pipe.trial.as_ref().is_some_and(|trial| trial.said > 0) {
                    pipe.timer.deadline = self.now + self.direct_mem.patience();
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
                end.side.cut();
            }
        }
        self.pipes.release(token);
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::thread;
    use std::time::Duration;

    use super::*;

    fn pair() -> (TcpStream, End) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let far = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let near = listener.accept().unwrap().0;
        near.set_nonblocking(true).unwrap();
        (far, End::new(Side::Socket(OwnedFd::from(near)), true, true))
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
        let mut splice = sys::Splice::new().ok();
        for _ in 0..100 {
            for is_peer in [false, true] {
                pipe.notice(is_peer, true, true, false);
            }
            pipe.pump(&mut [0; 1000], &mut splice)?;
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
        let mut splice = sys::Splice::new().ok();
        app.write_all(&[1; 5000]).unwrap();
        pipe.pump(&mut [0; 1000], &mut splice).unwrap();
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
            pipe.pump(&mut [0; 1000], &mut sys::Splice::new().ok()).unwrap();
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
        pipe.pump(&mut [0; 1000], &mut sys::Splice::new().ok()).unwrap();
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
        assert_eq!(pipe.app.side.receive(&mut room).unwrap(), Some(11));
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
        pipe.pump(&mut [0; 1000], &mut sys::Splice::new().ok()).unwrap();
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

    #[test]
    fn direct_memory_scopes_failures_and_recovers_with_canary() {
        let mut mem = DirectMemory::default();
        let a = Target::named("a.example", 443);
        let b = Target::named("b.example", 443);
        let c = Target::named("c.example", 443);
        let d = Target::named("d.example", 443);

        mem.record_failure(&a, 1_000);
        assert!(mem.should_detour(&a, 2_000));
        assert!(!mem.should_detour(&b, 2_000));
        // Expires after base 30s on first strike.
        assert!(!mem.should_detour(&a, 32_000));

        // 3 distinct failures in 15s trigger global detour.
        mem.record_failure(&a, 40_000);
        mem.record_failure(&b, 41_000);
        mem.record_failure(&c, 42_000);
        assert!(mem.should_detour(&d, 43_000));
        // Canary allowed after 60s.
        assert!(!mem.should_detour(&d, 42_000 + CANARY_INTERVAL));
        assert!(mem.should_detour(&d, 42_000 + CANARY_INTERVAL + 1));
        mem.record_success(&d, 50, 42_000 + CANARY_INTERVAL + 2);
        assert!(!mem.should_detour(&d, 42_000 + CANARY_INTERVAL + 3));
        assert_eq!(mem.patience(), 800);
    }

    #[test]
    fn direct_memory_groups_subdomains_by_root_domain() {
        let mut mem = DirectMemory::default();
        mem.record_failure(&Target::named("cdn1.api.blocked.com", 443), 1_000);
        assert!(mem.should_detour(&Target::named("cdn2.static.blocked.com", 443), 2_000));
        assert!(!mem.should_detour(&Target::named("other.com", 443), 2_000));

        mem.record_failure(&Target::named("img.a.com.vn", 443), 20_000);
        assert!(mem.should_detour(&Target::named("a.com.vn", 443), 21_000));
        assert!(!mem.should_detour(&Target::named("b.com.vn", 443), 21_000));

        mem.record_failure(&Target::named("app1.workers.dev", 443), 40_000);
        assert!(mem.should_detour(&Target::named("api.app1.workers.dev", 443), 41_000));
        assert!(!mem.should_detour(&Target::named("app2.workers.dev", 443), 41_000));
    }

    #[test]
    fn direct_memory_escalates_backoff_after_detour_expires() {
        let mut mem = DirectMemory::default();
        let host = Target::named("flaky.example", 443);
        mem.record_failure(&host, 1_000);
        assert!(mem.should_detour(&host, 30_000));
        // Expires at 31_000, but strike history stays for escalation.
        assert!(!mem.should_detour(&host, 32_000));
        // Second failure escalates to 4x base (120s -> until 152_000).
        mem.record_failure(&host, 32_000);
        assert!(mem.should_detour(&host, 100_000));
        mem.record_success(&host, 20, 101_000);
        assert!(!mem.should_detour(&host, 101_000));
    }
}
