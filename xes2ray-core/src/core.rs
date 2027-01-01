//! One thread that moves everything: what the apps write goes to the server, and the answers back.
//!
//! What comes in is decrypted in one buffer that all connections share, and written to the app from there.
//! What an app writes is read straight into the place in the record where it is encrypted. A connection
//! holds memory only for a record that is not complete yet, and for what an app does not take.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt::Display;
use std::fs::{self, Permissions};
use std::mem;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use ring::rand::{SecureRandom, SystemRandom};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::api::Caller;
use crate::cache;
use crate::config::{Config, Counter, Inbound, Kind, Options, Place, Server};
use crate::conn::{Conn, NatLearner};
use crate::device::Device;
use crate::flow::{Flow, Near, Stage};
use crate::group::{Group, Watch};
use crate::ip::Puzzles;
use crate::kcp::Kcp;
use crate::keep::Store;
use crate::mux::Bus;
use crate::names::{Ask, Lookup, Names, Origin};
use crate::pipe::{DirectMemory, Pipe};
use crate::route::{Rules, Target, Way};
use crate::session::{Back, Relay, Session, Voice};
use crate::side::Side;
use crate::slab::{Slab, Token};
use crate::sys::{self, Batch, Epoll};
use crate::tcp::Shared;
use crate::upload::WIRE;
use crate::{log, note};

/// Room for what one connection sends us at once.
const INBOX: usize = 256 << 10;

// What an event is about.
pub const DOOR: u64 = 0;
pub const FLOW: u64 = 1;
pub const CONN: u64 = 2;
/// Both ends of a connection that does not go through a server.
pub const APP: u64 = 3;
pub const PEER: u64 = 4;
/// Datagrams that do not go through a server, by the version of IP.
pub const SESSION4: u64 = 5;
pub const SESSION6: u64 = 6;
pub const RELAY: u64 = 7;
pub const ASK: u64 = 8;
pub const CALLER: u64 = 9;
pub const LOOKUP: u64 = 10;
const SWEEP: u64 = 11;
pub const BUS: u64 = 12;
pub const KCP: u64 = 13;
pub const KCP_END: u64 = 14;
pub const GROUP: u64 = 15;
/// Epoll has no room for this one, but only timers need it.
pub const STREAM: u64 = 16;

/// Milliseconds between two looks at what nobody uses any more.
const SWEEP_FAST: u64 = 15_000;
const SWEEP_IDLE: u64 = 30_000;
const SWEEP_QUIET: u64 = 300_000;
const IDLE_TRIM: u64 = 30_000;
/// How long a connection may be quiet.
const QUIET: u64 = 3_600_000;
/// The same after one side has said everything.
const QUIET_HALF: u64 = 60_000;
/// How long to leave connections alone when there is no room for them.
const NO_ROOM: u64 = 500;
/// So often datagrams are read at a door before others have their turn.
const BATCHES: usize = 4;
/// What all apps together may leave to us.
const MOST_HELD: usize = 64 << 20;

/// When something has to happen, in milliseconds. 0 means never.
#[derive(Default)]
pub struct Timer {
    pub wake: u64,
    pub deadline: u64,
    armed: u64,
}

impl Timer {
    /// The same time, but nobody knows about it yet.
    pub fn begin(self) -> Self {
        Self { armed: 0, ..self }
    }

    /// Whether this is the time that it was [armed](Core::arm) for.
    pub fn rings(&mut self, at: u64) -> bool {
        let is_so = self.armed == at;
        if is_so {
            self.armed = 0;
        }
        is_so
    }

    pub fn until(deadline: u64) -> Self {
        Self { deadline, ..Self::default() }
    }

    fn next(&self) -> Option<u64> {
        [self.wake, self.deadline].into_iter().filter(|time| *time != 0).min()
    }
}

/// Where connections come in.
pub struct Door {
    pub tag: Rc<str>,
    pub kind: Kind,
    pub sniffs: bool,
    pub by_address: bool,
    pub accounts: Vec<(String, String)>,
    socket: OwnedFd,
    /// Whether datagrams come in here.
    datagrams: bool,
    /// Commands come in here.
    is_api: bool,
    address: Option<SocketAddr>,
    pub options: Options,
}

impl AsRawFd for Door {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

pub struct Core {
    pub epoll: Epoll,
    pub doors: Vec<Door>,
    pub rules: Rules,
    pub names: Names,
    /// Old servers stay until the daemon says that they can go.
    pub servers: Vec<Rc<Server>>,
    pub chosen: Option<Rc<Server>>,
    /// Those that may take its place, and how to find out whether they work.
    pub group: Option<Box<Group>>,
    pub watch: Rc<Watch>,
    /// Also those of servers that are gone.
    pub counters: Vec<(String, Rc<Counter>)>,
    pub direct: Rc<Counter>,
    pub direct_options: Options,
    /// Scoped per-destination and global fallback state for `Way::Either`.
    pub direct_mem: DirectMemory,
    /// Per-local-IP AIMD NAT keepalive learner for QUIC and HTTP/2.
    pub nat: NatLearner,
    /// Learned server-speaks-first ports (port, net confidence score).
    pub quiet_ports: Vec<(u16, u8)>,
    /// Last time I/O bytes changed, total bytes snapshot, and last idle trim time.
    last_active: u64,
    last_io_bytes: u64,
    trimmed_at: u64,

    pub flows: Slab<Flow>,
    pub buses: Slab<Bus>,
    pub kcps: Slab<Kcp>,
    pub conns: Slab<Conn>,
    pub pipes: Slab<Pipe>,
    pub sessions: Slab<Session>,
    pub relays: Slab<Relay>,
    pub asks: Slab<Ask>,
    pub lookups: Slab<Lookup>,
    pub callers: Slab<Caller>,
    /// Sessions by where their datagrams come from.
    pub clients: HashMap<(Token, SocketAddr), Token>,
    /// Sockets that speak for others.
    pub voices: HashMap<SocketAddr, Voice>,

    /// A device from which packets come, the connections that are in them, and which one belongs to an app and
    /// whoever it talks with.
    pub device: Option<Rc<Device>>,
    pub streams: Slab<Shared>,
    pub places: HashMap<(SocketAddr, SocketAddr), Token>,
    /// Packets of which something is missing.
    pub puzzles: Puzzles,
    /// It is time to end.
    pub leaves: bool,

    /// What still has something to do after its turn.
    pub again: Vec<(u64, Token)>,
    pub dirty: Vec<Token>,
    /// What DNS servers have answered through the proxy, and those whose connection has ended, perhaps only for one
    /// question.
    pub heard: Vec<(usize, Vec<u8>)>,
    pub cut_off: Vec<(usize, Option<u16>)>,
    /// What apps want to know from us over connections.
    pub questions: Vec<(Origin, Option<SocketAddr>, Vec<u8>)>,
    timers: BinaryHeap<Reverse<(u64, u64, Token)>>,
    sweeps: bool,
    start: Instant,
    /// Milliseconds for which this process was awake, and for which the phone has slept.
    pub now: u64,
    pub asleep: u64,

    pub inbox: Vec<u8>,
    pub batch: Option<Box<Batch>>,
    pub wire: Vec<u8>,
    pub splice: Option<sys::Splice>,
    pub front: Vec<u8>,
    /// What the flow `receiver` gets, in `inbox` or in the tail of a connection.
    pub parts: Vec<libc::iovec>,
    pub receiver: Token,
    /// The same without what is around the data.
    pub found: Vec<libc::iovec>,
    /// Bytes that apps have not taken yet.
    pub held: usize,
    /// How much is kept of what servers have not confirmed.
    pub said: Rc<Store>,
    /// The first words of flows that may begin again.
    pub begun: Rc<Store>,
    pub random: SystemRandom,
    seed: u64,
    /// When we have made mistakes.
    pub mistakes: Vec<u64>,
    push: Option<(OwnedFd, u64)>,
    cache_dir: Option<OwnedFd>,
    pub cache_dirty: bool,
    cache_saved_at: u64,
}

fn listener(inbound: &Inbound, address: SocketAddr, kind: Type) -> Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind.nonblocking().cloexec(), None)?;
    socket.set_reuse_address(true)?;
    // The next process starts to listen before this one ends.
    let _ = socket.set_reuse_port(true);
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if matches!(inbound.kind, Kind::Tproxy { .. }) {
        sys::transparent(&socket, address.is_ipv6(), kind == Type::DGRAM).context("a transparent socket")?;
    }
    inbound.options.mark(&socket)?;
    if kind == Type::DGRAM {
        let _ = socket.set_recv_buffer_size(2 << 20);
    }
    socket.bind(&address.into())?;
    if kind == Type::STREAM {
        socket.listen(1024)?;
    }
    Ok(socket)
}

fn listener_at(path: &Path, rights: u32) -> Result<UnixListener> {
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(rights))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn doors(config: &Config) -> Result<Vec<Door>> {
    let mut doors = Vec::new();
    if let Some((path, rights)) = &config.api {
        let socket = listener_at(path, *rights).with_context(|| format!("listening at {}", path.display()))?;
        let (kind, options) = (Kind::Metrics, Options::default());
        let (tag, socket) = ("api".into(), socket.into());
        doors.push(Door {
            tag,
            kind,
            sniffs: false,
            by_address: false,
            accounts: Vec::new(),
            socket,
            datagrams: false,
            is_api: true,
            address: None,
            options,
        });
    }
    for inbound in &config.inbounds {
        let mut open = |socket: OwnedFd, datagrams, address| {
            doors.push(Door {
                tag: inbound.tag.clone(),
                kind: inbound.kind,
                sniffs: inbound.sniffs,
                by_address: inbound.by_address,
                accounts: inbound.accounts.clone(),
                socket,
                datagrams,
                is_api: false,
                address,
                options: inbound.options.clone(),
            });
        };
        match &inbound.place {
            Place::Device(file, ..) => {
                let file = file.context("there is no device")?;
                open(sys::inherit(file).context("the device")?, false, None);
            }
            Place::File(path, rights) => {
                open(
                    listener_at(path, *rights).with_context(|| format!("listening at {}", path.display()))?.into(),
                    false,
                    None,
                );
            }
            Place::Port(address) => {
                let (stream, datagrams) =
                    if let Kind::Tproxy { tcp, udp } = inbound.kind { (tcp, udp) } else { (true, false) };
                for (wanted, kind) in [(stream, Type::STREAM), (datagrams, Type::DGRAM)] {
                    if wanted {
                        let socket = listener(inbound, *address, kind)
                            .with_context(|| format!("{} listening at {address}", inbound.tag))?;
                        open(socket.into(), kind == Type::DGRAM, Some(*address));
                    }
                }
            }
        }
    }
    Ok(doors)
}

/// The device behind one of the doors, if there is one. Its apps do not notice by themselves when we end, so there
/// is a door more, for that.
fn open_device(config: &Config, doors: &mut Vec<Door>) -> Result<Option<Rc<Device>>> {
    let Some(at) = doors.iter().position(|door| door.kind == Kind::Device) else { return Ok(None) };
    let places = config.inbounds.iter().map(|inbound| &inbound.place);
    let mut sizes =
        places.filter_map(|place| if let Place::Device(_, mtu, cuts) = place { Some((*mtu, *cuts)) } else { None });
    let (mtu, cuts) = sizes.next().context("nobody knows its size")?;
    anyhow::ensure!(sizes.next().is_none(), "there is more than one device");
    let file = doors[at].socket.try_clone()?;
    doors.push(Door {
        tag: "end".into(),
        kind: Kind::End,
        sniffs: false,
        by_address: false,
        accounts: Vec::new(),
        socket: sys::ends().context("waiting for the end")?,
        datagrams: false,
        is_api: false,
        address: None,
        options: Options::default(),
    });
    Ok(Some(Rc::new(Device::new(file, at, mtu, cuts))))
}

fn push_channel() -> Option<(OwnedFd, u64)> {
    let fd: i32 = std::env::var("XES_PUSH_FD").ok()?.parse().ok()?;
    let generation: u64 = std::env::var("XES_PUSH_GEN").ok()?.parse().ok()?;
    Some((sys::inherit(fd).ok()?, generation))
}

fn is_push(flow: &Flow) -> bool {
    matches!(flow.near, Near::App(_)) && flow.server.is_some() && matches!(flow.target.port, 5228..=5230)
}

fn send_push(fd: &OwnedFd, line: &str) {
    let bytes = line.as_bytes();
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    unsafe { libc::send(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), flags) };
}

impl Core {
    pub fn new(config: Config) -> Result<Self> {
        let mut doors = doors(&config)?;
        let device = open_device(&config, &mut doors)?;
        let epoll = Epoll::new()?;
        for (at, door) in doors.iter().enumerate() {
            epoll.add(door, sys::WHILE_IN, Token::fixed(at).pack(DOOR))?;
        }
        let random = SystemRandom::new();
        let mut seed = [0; 8];
        random.fill(&mut seed).ok().context("no random numbers")?;
        let servers: Vec<_> = config.servers.into_iter().map(Rc::new).collect();
        let members: Vec<_> = config.members.into_iter().map(|at| servers[at].clone()).collect();
        let mut core = Self {
            epoll,
            doors,
            names: Names::new(config.dns, &config.rules, &config.direct, config.log_names)?,
            rules: config.rules,
            chosen: servers.first().cloned(),
            group: None,
            watch: Rc::new(config.watch),
            counters: servers.iter().map(|server| (server.tag.clone(), server.counter.clone())).collect(),
            servers,
            direct: Rc::default(),
            direct_options: config.direct,
            direct_mem: DirectMemory::default(),
            nat: NatLearner::default(),
            quiet_ports: Vec::new(),
            last_active: 1,
            last_io_bytes: 0,
            trimmed_at: 0,
            flows: Slab::default(),
            buses: Slab::default(),
            kcps: Slab::default(),
            conns: Slab::default(),
            pipes: Slab::default(),
            sessions: Slab::default(),
            relays: Slab::default(),
            asks: Slab::default(),
            lookups: Slab::default(),
            callers: Slab::default(),
            clients: HashMap::new(),
            voices: HashMap::new(),
            device,
            streams: Slab::default(),
            places: HashMap::new(),
            puzzles: Puzzles::default(),
            leaves: false,
            again: Vec::new(),
            dirty: Vec::new(),
            heard: Vec::new(),
            cut_off: Vec::new(),
            questions: Vec::new(),
            timers: BinaryHeap::new(),
            sweeps: false,
            start: Instant::now(),
            now: 1,
            asleep: 0,
            inbox: vec![0; INBOX],
            batch: None,
            wire: vec![0; WIRE],
            splice: sys::Splice::new().ok(),
            front: Vec::new(),
            parts: Vec::new(),
            receiver: Token::default(),
            found: Vec::new(),
            held: 0,
            said: Rc::default(),
            begun: Rc::default(),
            random,
            seed: u64::from_ne_bytes(seed) | 1,
            mistakes: Vec::new(),
            push: push_channel(),
            cache_dir: cache::open_dir(),
            cache_dirty: false,
            cache_saved_at: 0,
        };
        core.load_cache();
        if !members.is_empty() {
            core.stand_in(members, config.used);
        }
        Ok(core)
    }

    fn load_cache(&mut self) {
        let Some(dir) = &self.cache_dir else { return };
        let now_s = unix_secs();
        let Some(learned) = cache::load_from(dir, now_s) else { return };
        self.nat.restore(learned.nat, now_s);
        for (tag, until_s) in learned.h3_blocked {
            let until_ms = self.now.saturating_add(until_s.saturating_sub(now_s) * 1000);
            for server in &self.servers {
                if cache::base_tag(&server.tag) == tag {
                    server.h3_fallback_until.set(until_ms);
                    server.h3_fails.set(2);
                }
            }
        }
        let boot = sys::time();
        for dist in learned.distances {
            for server in &self.servers {
                if cache::base_tag(&server.tag) == dist.server {
                    server.distances.borrow_mut().restore(dist.guess, &dist.entries, boot);
                    if let Some(veils) = &server.veils
                        && let Some(fake) = &veils.fake
                    {
                        fake.known.borrow_mut().restore(dist.guess, &dist.entries, boot);
                    }
                }
            }
        }
        self.quiet_ports = learned.quiet_ports;
    }

    fn take_cache_dirty(&mut self) -> bool {
        let mut dirty = mem::take(&mut self.cache_dirty);
        dirty |= self.nat.take_dirty();
        for server in &self.servers {
            dirty |= server.distances.borrow_mut().take_dirty();
            if let Some(veils) = &server.veils
                && let Some(fake) = &veils.fake
            {
                dirty |= fake.known.borrow_mut().take_dirty();
            }
        }
        dirty
    }

    fn save_cache(&mut self) {
        let Some(dir) = &self.cache_dir else { return };
        let now_s = unix_secs();
        let boot = sys::time();
        let mut h3_blocked: Vec<(String, u64)> = Vec::new();
        let mut distances: Vec<cache::ServerDistances> = Vec::new();
        for server in &self.servers {
            let base = cache::base_tag(&server.tag);
            let until = server.h3_fallback_until.get();
            if until > self.now && !h3_blocked.iter().any(|(tag, _)| tag == base) {
                let rem_s = until.saturating_sub(self.now).div_ceil(1000).min(300);
                h3_blocked.push((base.to_owned(), now_s.saturating_add(rem_s)));
            }
            if !distances.iter().any(|d| d.server == base) {
                let (mut guess, mut entries) = server.distances.borrow().snapshot(boot);
                if let Some(veils) = &server.veils
                    && let Some(fake) = &veils.fake
                {
                    let (fg, fe) = fake.known.borrow().snapshot(boot);
                    if guess == 7 && fg != 7 {
                        guess = fg;
                    }
                    for entry in fe {
                        if !entries.contains(&entry) && entries.len() < 64 {
                            entries.push(entry);
                        }
                    }
                }
                if guess != 7 || !entries.is_empty() {
                    distances.push(cache::ServerDistances {
                        server: base.to_owned(),
                        guess,
                        entries,
                        updated_s: now_s,
                    });
                }
            }
        }
        let learned = cache::Learned {
            nat: self.nat.snapshot(),
            h3_blocked,
            distances,
            quiet_ports: self.quiet_ports.iter().copied().filter(|&(_, score)| score >= 2).collect(),
        };
        let _ = cache::save_to(dir, &learned, now_s);
        self.cache_saved_at = self.now;
    }

    /// Tells the daemon that downstream bytes arrived on a proxied FCM push connection.
    pub fn push_heard(&mut self, flow: &mut Flow) {
        if !is_push(flow) {
            return;
        }
        let Some((fd, generation)) = &self.push else { return };
        let now = sys::time();
        flow.push_heard = now;
        if flow.push_notified != 0 && now < flow.push_notified.saturating_add(1_000) {
            return;
        }
        let Some(server) = &flow.server else { return };
        flow.push_notified = now;
        send_push(fd, &format!("H {generation} {} {now}", server.tag));
    }

    /// Tells the daemon that a proxied FCM push connection has ended.
    pub fn push_ended(&mut self, flow: &Flow) {
        if !is_push(flow) || flow.push_heard == 0 {
            return;
        }
        let Some((fd, generation)) = &self.push else { return };
        let Some(server) = &flow.server else { return };
        let silent = if flow.push_silent > 0 { flow.push_silent } else { sys::time().saturating_sub(flow.push_heard) };
        let from_server = u8::from(flow.server_ended || !(flow.hangup || flow.leaves));
        let remaining = self
            .flows
            .tokens()
            .into_iter()
            .filter(|&token| self.flows.get(token).is_some_and(|other| is_push(other) && other.push_heard > 0))
            .count();
        send_push(fd, &format!("E {generation} {} {silent} {from_server} {remaining}", server.tag));
    }

    pub fn run(mut self) -> Result<()> {
        note!(Warning, "{} {} started", crate::NAME, env!("CARGO_PKG_VERSION"));
        loop {
            match panic::catch_unwind(AssertUnwindSafe(|| self.work())) {
                Ok(result) => return result,
                Err(_) => self.recover()?,
            }
        }
    }

    fn work(&mut self) -> Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let mut again = Vec::new();
        while !self.leaves {
            log::flush();
            let is_busy = self.device.as_ref().is_some_and(|device| device.is_busy());
            let limit = if is_busy || !self.again.is_empty() {
                Some(Duration::ZERO)
            } else {
                // `now` is always a little ahead.
                let time = self.next_time().map(|at| self.start + Duration::from_millis(at - 1));
                time.map(|time| time.saturating_duration_since(Instant::now()))
            };
            let count = self.epoll.wait(&mut events, limit)?;
            self.now = self.start.elapsed().as_millis() as u64 + 1;
            if limit != Some(Duration::ZERO) {
                self.asleep = sys::asleep();
            }
            if let Some(device) = &self.device {
                device.now.set(self.now);
            }
            for event in &events[..count] {
                self.event(event.u64, event.events);
            }
            mem::swap(&mut again, &mut self.again);
            for (kind, token) in again.drain(..) {
                self.ready(kind, token);
            }
            self.due();
            // Each of these may lead to more of the others.
            loop {
                self.hear_streams();
                if self.questions.is_empty() && self.heard.is_empty() && self.cut_off.is_empty() {
                    break;
                }
                for (origin, server, message) in mem::take(&mut self.questions) {
                    self.question(origin, server, message);
                }
                for (server, message) in mem::take(&mut self.heard) {
                    self.hear(server, &message);
                }
                for (server, question) in mem::take(&mut self.cut_off) {
                    self.ask_others(server, question);
                }
            }
            while self.held > MOST_HELD && self.relieve() {}
            while let Some(token) = self.dirty.pop() {
                self.flush(token);
            }
            self.settle_streams();
            let total = self.total_bytes();
            if total != self.last_io_bytes {
                self.last_io_bytes = total;
                self.last_active = self.now;
            }
            #[cfg(feature = "mistakes")]
            self.audit();
        }
        if self.cache_dir.is_some() && self.take_cache_dirty() {
            self.save_cache();
        }
        self.say_goodbye();
        Ok(())
    }

    pub fn event(&mut self, data: u64, events: u32) {
        let (kind, token) = Token::unpack(data);
        let (readable, writable, hangup) =
            (events & (sys::IN | sys::HANGUP) != 0, events & sys::OUT != 0, events & sys::HANGUP != 0);
        match kind {
            DOOR => return self.knock(token.index as usize),
            FLOW => {
                let Some(flow) = self.flows.get(token) else { return };
                flow.readable |= readable;
                flow.writable |= writable;
                flow.hangup |= hangup;
                flow.leaves |= events & sys::ERROR != 0;
                if flow.leaves && !flow.has_last_words() {
                    return self.abandon(token);
                }
            }
            CONN => {
                let Some(conn) = self.conns.get(token) else { return };
                conn.readable |= readable;
                conn.writable |= writable;
                conn.hangup |= hangup;
                conn.failed |= events & sys::ERROR != 0;
            }
            APP | PEER => {
                let Some(pipe) = self.pipes.get(token) else { return };
                pipe.notice(kind == PEER, readable, writable, hangup);
            }
            KCP | KCP_END => {
                let Some(kcp) = self.kcps.get(token) else { return };
                kcp.notice(kind == KCP_END, events);
            }
            _ => {}
        }
        self.ready(kind, token);
    }

    fn ready(&mut self, kind: u64, token: Token) {
        match kind {
            FLOW => self.flow_ready(token),
            CONN => self.on(token, Self::advance),
            APP | PEER => self.pump(token),
            SESSION4 | SESSION6 => self.answered_directly(token, kind == SESSION6),
            RELAY => self.relay(token),
            ASK => self.ask_ready(token),
            CALLER => self.serve_caller(token),
            LOOKUP => self.ask_next(token),
            KCP | KCP_END => self.carry_on(token),
            GROUP => self.look_around(),
            _ => {}
        }
    }

    // Time

    /// Puts new buffers in place of those that a mistake has lost, or left with something in them.
    pub fn renew_buffers(&mut self) {
        if self.inbox.len() != INBOX {
            self.inbox = vec![0; INBOX];
        }
        if self.wire.len() != WIRE {
            self.wire = vec![0; WIRE];
        }
        self.batch = None;
        (self.front, self.parts, self.found) = (Vec::new(), Vec::new(), Vec::new());
        self.receiver = Token::default();
        self.dirty = Vec::new();
    }

    /// When a time has come, in our milliseconds.
    pub fn time_of(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.start).as_nanos().div_ceil(1_000_000) as u64 + 1
    }

    pub fn forget_timers(&mut self) {
        self.timers.clear();
        self.sweeps = false;
    }

    /// Lets everyone in, also where there was no room for a while.
    pub fn open_doors(&mut self) -> Result<()> {
        for (at, door) in self.doors.iter().enumerate() {
            self.epoll.remove(door);
            self.epoll.add(door, sys::WHILE_IN, Token::fixed(at).pack(DOOR))?;
        }
        Ok(())
    }

    /// Has something happen when `timer` says so.
    pub fn arm(&mut self, timer: &mut Timer, kind: u64, token: Token) {
        let Some(at) = timer.next() else { return };
        if timer.armed == 0 || at < timer.armed {
            timer.armed = at;
            self.timers.push(Reverse((at, kind, token)));
        }
    }

    /// The same for something of which there is only one.
    pub fn wake_at(&mut self, at: u64, kind: u64) {
        self.timers.push(Reverse((at, kind, Token::default())));
    }

    /// Finds the timer of something that has one of its own.
    fn with_timer<T>(&mut self, kind: u64, token: Token, what: impl FnOnce(&mut Timer) -> T) -> Option<T> {
        let timer = match kind {
            FLOW => &mut self.flows.get(token)?.timer,
            APP => &mut self.pipes.get(token)?.timer,
            CONN => &mut self.conns.get(token)?.timer,
            SESSION4 => &mut self.sessions.get(token)?.timer,
            ASK => &mut self.asks.get(token)?.timer,
            LOOKUP => &mut self.lookups.get(token)?.timer,
            BUS => self.buses.get(token)?.timer(),
            KCP => &mut self.kcps.get(token)?.timer,
            STREAM => return Some(self.streams.get(token)?.change(|stream| what(&mut stream.timer))),
            _ => return None,
        };
        Some(what(timer))
    }

    /// When something has to happen next. What has become less urgent by now does not wake us.
    fn next_time(&mut self) -> Option<u64> {
        loop {
            let &Reverse((at, kind, token)) = self.timers.peek()?;
            if matches!(kind, SWEEP | GROUP | DOOR) {
                return Some(at);
            }
            let next = self.with_timer(kind, token, |timer| {
                let next = timer.next().filter(|_| timer.armed == at);
                if timer.armed == at {
                    timer.armed = next.map_or(0, |next| next.max(at));
                }
                next
            });
            match next.flatten() {
                Some(next) if next <= at => return Some(at),
                next => {
                    self.timers.pop();
                    if let Some(next) = next {
                        self.timers.push(Reverse((next, kind, token)));
                    }
                }
            }
        }
    }

    fn due(&mut self) {
        while let Some(&Reverse((at, kind, token))) = self.timers.peek() {
            if at > self.now {
                return;
            }
            self.timers.pop();
            match kind {
                SWEEP => {
                    self.sweep();
                    continue;
                }
                GROUP => {
                    self.look_around();
                    continue;
                }
                DOOR => {
                    let _ = self.epoll.add(&self.doors[token.index as usize], sys::WHILE_IN, token.pack(DOOR));
                    continue;
                }
                STREAM => {
                    self.tick_stream(token, at);
                    continue;
                }
                _ => {}
            }
            let now = self.now;
            let state = self.with_timer(kind, token, |timer| {
                // Something else may have become more urgent since.
                if !timer.rings(at) {
                    return None;
                }
                let over = timer.deadline != 0 && timer.deadline <= now;
                let wakes = timer.wake != 0 && timer.wake <= now;
                if wakes {
                    timer.wake = 0;
                }
                let next = timer.next().filter(|_| !over);
                timer.armed = next.unwrap_or(0);
                Some((over, wakes, next))
            });
            let Some((over, wakes, next)) = state.flatten() else { continue };
            if let Some(next) = next {
                self.timers.push(Reverse((next, kind, token)));
            }
            match (kind, over) {
                (FLOW, true) => self.is_late(token),
                (APP, true) => self.hear_nothing(token),
                (CONN, true) => self.on(token, Self::too_late),
                (ASK, true) => self.asks.release(token),
                (BUS, _) => self.look_after(token),
                (KCP, _) => self.carry_on(token),
                (FLOW, _) if wakes => self.flow_ready(token),
                (CONN, _) if wakes => self.on(token, Self::advance),
                (SESSION4, _) if wakes => self.stop_looking(token),
                (LOOKUP, _) if wakes => self.ask_next(token),
                _ => {}
            }
        }
    }

    fn total_bytes(&self) -> u64 {
        let direct = self.direct.up.get() + self.direct.down.get();
        self.counters.iter().fold(direct, |sum, (_, c)| sum + c.up.get() + c.down.get())
    }

    pub fn is_quiet_port(&self, port: u16) -> bool {
        crate::flow::QUIET_PORTS.contains(&port) || self.quiet_ports.iter().any(|&(p, score)| p == port && score >= 2)
    }

    pub fn note_server_first(&mut self, port: u16) {
        if crate::flow::QUIET_PORTS.contains(&port) {
            return;
        }
        if let Some((_, score)) = self.quiet_ports.iter_mut().find(|(p, _)| *p == port) {
            let next = (*score + 1).min(8);
            if next >= 2 && next != *score {
                self.cache_dirty = true;
            }
            *score = next;
        } else {
            if self.quiet_ports.len() >= 64 {
                self.quiet_ports.remove(0);
            }
            self.quiet_ports.push((port, 1));
        }
    }

    pub fn note_client_first(&mut self, port: u16) {
        if let Some(at) = self.quiet_ports.iter().position(|(p, _)| *p == port) {
            let prev = self.quiet_ports[at].1;
            if prev <= 1 {
                self.quiet_ports.remove(at);
            } else {
                self.quiet_ports[at].1 -= 1;
            }
            if prev >= 2 {
                self.cache_dirty = true;
            }
        }
    }

    /// Resets per-network learned state when the phone switches networks.
    pub fn on_network_change(&mut self) {
        self.direct_mem.reset_network();
        self.nat.clear();
        self.names.reset_all_health();
        for server in &self.servers {
            server.h3_fails.set(0);
            if server.h3_fallback_until.replace(0) > self.now {
                self.cache_dirty = true;
            }
            server.pre_used.set(0);
            server.pre_expired.set(0);
        }
        // Retire idle TCP/H2 pooled connections so stale sockets from the old network are not reused.
        // Active H3 connections are left untouched so SOCK_DESTROY semantics are preserved.
        for token in self.conns.tokens() {
            if let Some(conn) = self.conns.get(token)
                && conn.users() == 0
                && !matches!(conn.kind, crate::conn::Kind::H3(_))
            {
                conn.leaving = true;
                self.again.push((CONN, token));
            }
        }
        // Close idle DNS proxy flows so stale TCP connections aren't reused across network changes.
        self.close_idle_dns();
        if let Some(delay) = self.group.as_mut().and_then(|group| group.reset_network(self.now + sys::asleep())) {
            self.wake_at(self.now + delay.max(1), GROUP);
        }
    }

    /// From now on this process looks from time to time at what nobody uses any more.
    pub fn keep_clean(&mut self) {
        self.keep_clean_in(SWEEP_IDLE);
    }

    fn keep_clean_in(&mut self, delay: u64) {
        if !self.sweeps {
            self.sweeps = true;
            self.timers.push(Reverse((self.now + delay, SWEEP, Token::default())));
        }
    }

    fn sweep(&mut self) {
        let now = self.now;
        for token in self.flows.tokens() {
            let is_old = self.flows.get(token).is_some_and(|flow| {
                matches!(flow.near, Near::App(_)) && !matches!(flow.stage, Stage::Relay(_)) && now - flow.last > QUIET
            });
            if is_old {
                self.finish(token, "it was quiet for too long");
            }
        }
        for token in self.pipes.tokens() {
            let is_old = self
                .pipes
                .get(token)
                .is_some_and(|pipe| now - pipe.last > if pipe.is_half() { QUIET_HALF } else { QUIET });
            if is_old {
                self.close_pipe(token, "it was quiet for too long");
            }
        }
        self.sweep_sessions();
        self.sweep_names();
        if self.cache_dir.is_some()
            && (self.cache_saved_at == 0 || now.saturating_sub(self.cache_saved_at) >= 30_000)
            && self.take_cache_dirty()
        {
            self.save_cache();
        }
        self.sweeps = false;
        let all_empty = self.flows.len() + self.pipes.len() + self.sessions.len() == 0;
        let idle_quiet = now.saturating_sub(self.last_active) >= IDLE_TRIM
            && self.held == 0
            && self.device.as_ref().is_none_or(|d| d.held.get() == 0);
        if (all_empty || idle_quiet) && self.trimmed_at < self.last_active {
            if all_empty {
                self.clients.shrink_to(64);
                self.places.shrink_to(64);
            }
            if let Some(device) = &self.device {
                device.tidy();
            }
            self.batch = None;
            sys::give_back(&mut self.inbox);
            sys::give_back(&mut self.wire);
            self.said.tidy();
            self.begun.tidy();
            unsafe { trim() };
            self.trimmed_at = now;
        }
        let has_anything =
            self.flows.len() + self.pipes.len() + self.sessions.len() + self.voices.len() > 0 || self.has_names();
        if has_anything {
            let has_half_pipe =
                self.pipes.tokens().into_iter().any(|t| self.pipes.get(t).as_deref().is_some_and(Pipe::is_half));
            let delay = if self.has_unanswered_sessions() {
                SWEEP_FAST
            } else if self.sessions.len() > 0
                || !self.voices.is_empty()
                || self.has_names()
                || has_half_pipe
                || now.saturating_sub(self.last_active) < IDLE_TRIM
            {
                SWEEP_IDLE
            } else {
                SWEEP_QUIET
            };
            self.keep_clean_in(delay);
        }
    }

    // Doors

    fn knock(&mut self, at: usize) {
        let door = &self.doors[at];
        match door.kind {
            Kind::Device => return self.read_packets(),
            Kind::End => return self.leaves = true,
            _ if door.datagrams => return self.collect(at),
            _ => {}
        }
        for _ in 0..64 {
            let door = &self.doors[at];
            match sys::accept(door) {
                Ok(Some(socket)) => {
                    let result = if matches!(door.kind, Kind::Metrics) {
                        self.receive_caller(socket, door.is_api)
                    } else {
                        self.welcome(at, socket)
                    };
                    if let Err(error) = result {
                        note!(Info, "a connection at {} is refused: {error:#}", self.doors[at].tag);
                    }
                }
                Ok(None) => return,
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
                    ) =>
                {
                    note!(Error, "no room for more connections: {error}");
                    return self.close_door(at);
                }
                // It was closed before we got to it.
                Err(_) => {}
            }
        }
    }

    /// Nobody comes in here for a moment.
    pub fn close_door(&mut self, at: usize) {
        self.epoll.remove(&self.doors[at]);
        self.timers.push(Reverse((self.now + NO_ROOM, DOOR, Token::fixed(at))));
    }

    /// A connection of an app has come in.
    fn welcome(&mut self, at: usize, socket: OwnedFd) -> Result<()> {
        let door = &self.doors[at];
        let own = socket2::SockRef::from(&socket);
        // Whoever comes over a Unix socket has no address.
        let client = own.peer_addr()?.as_socket().unwrap_or((Ipv4Addr::UNSPECIFIED, 0).into());
        let (address, stage) = match door.kind {
            Kind::Tproxy { .. } => (own.local_addr()?.as_socket(), Stage::Look),
            Kind::Redirect => (Some(sys::redirected(&socket)?), Stage::Look),
            Kind::Http => (None, Stage::Command),
            _ => (None, Stage::Greeting),
        };
        // Someone who comes here directly would only find himself.
        anyhow::ensure!(address.is_none() || !is_here(door, address), "{client} wants to talk with this process");
        let _ = own.set_tcp_nodelay(true);
        let target = Target {
            ip: address.map(|address| address.ip()),
            name: None,
            port: address.map_or(0, |address| address.port()),
            by_address: false,
        };
        let token = self.flows.reserve();
        if let Err(error) = self.epoll.add(&socket, sys::IN, token.pack(FLOW)) {
            self.flows.release(token);
            return Err(anyhow!(error));
        }
        let mut flow = Flow::new(token, Near::App(Side::Socket(socket)), at, client, target, self.now);
        flow.stage = stage;
        self.flows.put(token, Box::new(flow));
        self.keep_clean();
        if stage == Stage::Look {
            self.flow_ready(token);
        }
        Ok(())
    }

    /// Reads the datagrams that have come in at a door.
    fn collect(&mut self, at: usize) {
        let mut inbox = mem::take(&mut self.inbox);
        let mut batch = self.take_batch();
        for _ in 0..BATCHES {
            let count = batch.receive(&self.doors[at], &mut inbox, sys::SLOT).unwrap_or_else(|error| {
                note!(Info, "datagrams: {error}");
                0
            });
            for slot in 0..count {
                let Some(datagram) = batch.get(slot) else { continue };
                let door = &self.doors[at];
                let Some(to) = datagram.to.filter(|to| !is_here(door, Some(*to))) else { continue };
                let target = Target::at(to.ip(), to.port());
                let back = Back::Voice(door.options.mark);
                self.datagram(at, back, datagram.from, target, &inbox[slot * sys::SLOT..][..datagram.size]);
                if let Some(tos) = datagram.tos
                    && let Some(&token) = self.clients.get(&(back.place(), datagram.from))
                {
                    self.note_tos(token, to.is_ipv6(), tos);
                }
            }
            if count < sys::BATCH {
                break;
            }
        }
        self.batch = Some(batch);
        self.inbox = inbox;
    }

    /// Only those who read datagrams need this.
    pub fn take_batch(&mut self) -> Box<Batch> {
        self.batch.take().unwrap_or_else(Batch::new)
    }

    /// Numbers that need not be secret.
    pub fn dice(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    /// The line that tells about a connection.
    pub fn tell(&self, network: &str, client: SocketAddr, target: &Target, door: usize, way: Way) {
        if log::shows_access() {
            let to: &dyn Display = match (&self.chosen, way) {
                (Some(server), Way::Proxy) => &server.tag,
                (None, Way::Proxy) => &"nobody",
                (_, Way::Server(at)) => &self.rules.chosen[at],
                (_, Way::Direct | Way::Either) => &"direct",
                (_, Way::Names) => &"dns",
                (_, Way::Metrics) => &"metrics",
                (_, Way::Block | Way::Silence) => &"block",
            };
            log::write(
                None,
                format_args!("from {network}:{client} accepted {network}:{target} [{} -> {to}]", self.doors[door].tag),
            );
        }
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn is_here(door: &Door, address: Option<SocketAddr>) -> bool {
    door.address == address
}

/// Binds a socket for datagrams that go out on their own.
pub fn datagram_socket(v6: bool, options: &Options) -> Result<Socket> {
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM.nonblocking().cloexec(), Some(Protocol::UDP))?;
    if v6 {
        socket.set_only_v6(true)?;
    }
    options.mark(&socket)?;
    options.settle(&socket, v6)?;
    Ok(socket)
}

/// Starts a connection. Whether it works shows later.
pub fn connect(address: SocketAddr, options: &Options) -> Result<Socket> {
    connect_fast(address, options, false).map(|made| made.0)
}

/// The same. If this is the only try and the server is known, our first words may go out together with the
/// request for the connection, which then counts as open at once.
pub fn connect_fast(address: SocketAddr, options: &Options, is_only: bool) -> Result<(Socket, bool)> {
    let open = |protocol| -> Result<Socket> {
        let socket = Socket::new(Domain::for_address(address), Type::STREAM.nonblocking().cloexec(), Some(protocol))?;
        options.apply(&socket)?;
        options.settle(&socket, address.is_ipv6())?;
        Ok(socket)
    };
    let several = if options.several { open(Protocol::from(libc::IPPROTO_MPTCP)).ok() } else { None };
    let socket = several.map_or_else(|| open(Protocol::TCP), Ok)?;
    let is_fast =
        options.fast && is_only && sys::set(&socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, &1i32).is_ok();
    match socket.connect(&SockAddr::from(address)) {
        Ok(()) => Ok((socket, is_fast)),
        Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => Ok((socket, false)),
        Err(error) => Err(error.into()),
    }
}

/// Gives memory that is not in use back to the kernel.
#[cfg(target_os = "android")]
unsafe fn trim() {
    unsafe extern "C" {
        fn mallopt(option: libc::c_int, value: libc::c_int) -> libc::c_int;
    }
    // M_PURGE. Android 8 does not know it, and ignores it.
    unsafe { mallopt(-101, 0) };
}

#[cfg(not(target_os = "android"))]
unsafe fn trim() {
    unsafe { libc::malloc_trim(0) };
}
