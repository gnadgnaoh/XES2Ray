//! The way of datagrams to a server: a socket, or several one after the other. On the way they can look like
//! something else.

use std::collections::VecDeque;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};

use crate::config::{Options, any_of, list, only, range, text};
use crate::core::datagram_socket;
use crate::fake::{Search, Way};
use crate::handshake::random;
use crate::mask::Dice;
use crate::note;
use crate::quic;
use crate::route;
use crate::sys::{self, BATCH, Batch, Epoll, SLOT};
use crate::veil::{Plan, Veils};

/// What the kernel keeps until we read it.
const ROOM: i32 = 2 << 20;
/// Datagrams that the kernel hands over as one, or takes as one.
const JOINED: usize = 64 << 10;
pub const CUT: usize = 32;

/// Where datagrams go, if that changes from time to time.
pub struct Hop {
    /// Whether our end changes, and whether that of the server does: each time, or only for a new line.
    is_own: bool,
    is_theirs: bool,
    is_first: bool,
    /// The seconds between two changes.
    every: (u64, u64),
    /// Addresses with how many of their bits count, and ports. If there are none, those of the server count.
    places: Vec<(IpAddr, u8)>,
    ports: Vec<(u16, u16)>,
}

impl Hop {
    pub fn read(settings: &Value) -> Result<Self> {
        only(settings, "udphop", &["mode", "interval", "remoteIPs", "remotePorts"])?;
        let (mut is_own, mut is_theirs, mut is_first) = (false, false, false);
        for mode in text(&settings["mode"], "").split(',') {
            match mode.trim().to_lowercase().as_str() {
                "intervallocal" => is_own = true,
                "intervalremote" => is_theirs = true,
                "perconnremote" => is_first = true,
                _ => bail!("udphop.mode {mode} does not exist"),
            }
        }
        let place = |value: &Value| -> Result<_> {
            let text = value.as_str().context("udphop.remoteIPs are wrong")?;
            let (ip, bits) = text.split_once('/').map_or((text, None), |(ip, bits)| (ip, Some(bits)));
            let ip: IpAddr = ip.parse().with_context(|| format!("udphop.remoteIPs: {text} is no address"))?;
            let most = if ip.is_ipv6() { 128 } else { 32 };
            let bits = bits.map_or(Ok(most), str::parse)?;
            ensure!(bits <= most, "udphop.remoteIPs: {text} has too many bits");
            Ok((ip, bits))
        };
        let ports = match &settings["remotePorts"] {
            Value::Number(port) => route::ports(&port.to_string())?,
            ports if text(ports, "").is_empty() => Vec::new(),
            ports => route::ports(text(ports, ""))?,
        };
        let every = range(&settings["interval"], (30, 30))?;
        let every = if every == (0, 0) { (30, 30) } else { every };
        ensure!(5 <= every.0 && every.0 <= every.1, "udphop.interval must be at least 5");
        Ok(Self {
            is_own,
            is_theirs,
            is_first,
            every,
            places: list(&settings["remoteIPs"]).map(place).collect::<Result<_>>()?,
            ports,
        })
    }

    /// One of the places where the server is. What nobody wants to change stays as in `now`.
    fn place(&self, now: SocketAddr, dice: &mut Dice) -> SocketAddr {
        let mut made = now;
        if !self.places.is_empty() {
            let (ip, bits) = self.places[dice.roll() as usize % self.places.len()];
            made.set_ip(any_of(
                ip,
                bits,
                u128::from(dice.roll()) << 80 ^ u128::from(dice.roll()) << 40 ^ u128::from(dice.roll()),
            ));
        }
        let count = |(from, to): &(u16, u16)| u64::from(to - from) + 1;
        let all: u64 = self.ports.iter().map(count).sum();
        if all > 0 {
            let mut at = dice.roll() % all;
            for ports in &self.ports {
                if at < count(ports) {
                    made.set_port(ports.0 + at as u16);
                    break;
                }
                at -= count(ports);
            }
        }
        made
    }
}

/// The hops of one line.
struct Hopping {
    plan: Rc<Plan>,
    options: Options,
    next: Instant,
    dice: Dice,
}

/// The milliseconds to wait for those that ask how far a server is.
const PATIENCE: u64 = 600;

/// What goes first on a line, for those on the way.
struct Lure {
    options: Options,
    search: Option<Search>,
    /// What we are called there, but for our real connection.
    ours: Vec<[u8; 8]>,
    is_answered: bool,
    last_ends: Option<(IpAddr, IpAddr)>,
    last_hops: Option<u8>,
    rtt_hint: u64,
}

impl Lure {
    fn new(options: &Options) -> Box<Self> {
        let options = options.clone();
        Box::new(Self {
            options,
            search: None,
            ours: Vec::new(),
            is_answered: false,
            last_ends: None,
            last_hops: None,
            rtt_hint: 0,
        })
    }
}

/// The milliseconds since the first question for them.
fn millis(now: Instant) -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    now.saturating_duration_since(*START.get_or_init(|| now)).as_millis() as u64
}

/// One socket of a line.
struct End {
    socket: Socket,
    /// Where everything goes, if the kernel does not know that.
    to: Option<SockAddr>,
    /// Whether the kernel hands over several datagrams as one.
    joins: bool,
    /// What epoll tells us about.
    events: u32,
}

impl End {
    fn open(to: SocketAddr, options: &Options, hops: bool, is_whole: bool) -> Result<Self> {
        let socket = datagram_socket(to.is_ipv6(), options)?;
        if is_whole {
            // Somebody tries out how large a datagram may be, so none is cut on its way.
            if to.is_ipv6() {
                let _ = sys::set(&socket, libc::SOL_IPV6, libc::IPV6_MTU_DISCOVER, &libc::IPV6_PMTUDISC_PROBE);
                let _ = sys::set(&socket, libc::SOL_IPV6, libc::IPV6_DONTFRAG, &1i32);
            } else {
                let _ = sys::set(&socket, libc::SOL_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_PROBE);
            }
        }
        sys::keep_more(&socket, ROOM);
        if !hops {
            socket.connect(&to.into())?;
        }
        let joins = sys::joins_datagrams(&socket);
        Ok(Self { socket, to: hops.then(|| to.into()), joins, events: 0 })
    }
}

pub struct Line {
    /// Where the server is, or was at the beginning.
    pub address: SocketAddr,
    end: End,
    /// The socket before this one, to which something may still come.
    before: Option<End>,
    /// Whether datagrams go to another part of this program instead of the network.
    is_inside: bool,
    /// Whether the kernel takes several datagrams as one.
    cuts: bool,
    is_whole: bool,
    is_quic: bool,
    options: Options,
    /// What it had no room for, and how large each datagram of it is.
    kept: VecDeque<(Vec<u8>, usize)>,
    veils: Option<Veils>,
    /// Whether somebody on the way who only looks at the start has seen it already, and what they are to see.
    is_begun: bool,
    lure: Option<Box<Lure>>,
    /// When the next ones may go.
    at: Option<Instant>,
    hops: Option<Box<Hopping>>,
}

impl Line {
    /// QUIC finds out how long datagrams may be, so none of them is cut on its way. Its servers also know a
    /// connection that suddenly comes from elsewhere. Those of mKCP do not, so only a new stream goes elsewhere.
    pub fn open(
        address: SocketAddr,
        options: &Options,
        plan: Option<&Rc<Plan>>,
        is_quic: bool,
        seed: u64,
        now: Instant,
    ) -> Result<Self> {
        let mut dice = Dice::new(seed);
        let hop = plan.and_then(|plan| plan.hop.as_ref());
        let to = hop.filter(|hop| hop.is_first || hop.is_theirs).map_or(address, |hop| hop.place(address, &mut dice));
        let hop = hop.filter(|hop| is_quic && (hop.is_own || hop.is_theirs));
        let is_whole = is_quic && plan.is_none_or(|plan| plan.growth().is_some());
        let end = End::open(to, options, hop.is_some(), is_whole)?;
        let own = end.socket.local_addr()?.as_socket().context("there is no way for datagrams")?;
        if plan.is_some_and(|plan| plan.fake.is_some()) {
            sys::enable_recv_ttl(&end.socket, to.is_ipv6());
        }
        Ok(Self {
            address: to,
            cuts: sys::cuts_datagrams(&end.socket),
            end,
            before: None,
            is_inside: false,
            is_whole,
            is_quic,
            options: options.clone(),
            kept: VecDeque::new(),
            veils: plan.map(|plan| Veils::new(plan, own, to, dice.roll())),
            is_begun: false,
            lure: plan.filter(|plan| plan.fake.is_some()).map(|_| Lure::new(options)),
            at: None,
            hops: hop.zip(plan).map(|(hop, plan)| {
                let next = now + Duration::from_secs(dice.between(hop.every));
                Box::new(Hopping { plan: plan.clone(), options: options.clone(), next, dice })
            }),
        })
    }

    /// The same through one end of a pair of sockets, whose other end is someone who knows a way.
    pub fn inside(address: SocketAddr, socket: Socket, plan: Option<&Rc<Plan>>, seed: u64) -> Self {
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        Self {
            address,
            end: End { socket, to: None, joins: false, events: 0 },
            before: None,
            is_inside: true,
            cuts: false,
            is_whole: false,
            is_quic: false,
            options: Options::default(),
            kept: VecDeque::new(),
            veils: plan.map(|plan| Veils::new(plan, nobody, address, seed)),
            is_begun: false,
            lure: plan.filter(|plan| plan.fake.is_some()).map(|_| Lure::new(&Options::default())),
            at: None,
            hops: None,
        }
    }

    /// Has epoll tell when something comes in, and only if the kernel had no room, when there is some.
    /// Otherwise it would tell that after each datagram. What is there already is told once more if `again`.
    pub fn watch(&mut self, epoll: &Epoll, data: u64, again: bool) -> io::Result<()> {
        let events = if self.kept.is_empty() { sys::IN } else { sys::IN | sys::OUT };
        for (end, events) in [(Some(&mut self.end), events), (self.before.as_mut(), sys::IN)] {
            let Some(end) = end else { continue };
            if end.events == 0 {
                epoll.add(&end.socket, events, data)?;
            } else if end.events != events || again {
                epoll.change(&end.socket, events, data)?;
            }
            end.events = events;
        }
        Ok(())
    }

    /// When there is something to do again.
    pub fn deadline(&self) -> Option<Instant> {
        let hop = self.hops.as_ref().map(|hops| hops.next);
        let Some(veils) = &self.veils else { return hop };
        let next = self.at.filter(|_| !veils.is_empty());
        [hop, next, veils.deadline()].into_iter().flatten().min()
    }

    /// Does what is due, except for [sending](Self::flush).
    pub fn tick(&mut self, now: Instant) {
        if let Some(veils) = &mut self.veils {
            veils.tick(now);
        }
        if self.hops.as_ref().is_some_and(|hops| hops.next <= now)
            && let Err(error) = self.hop(now)
        {
            note!(Info, "datagrams for {} go on where they went before: {error:#}", self.address);
        }
    }

    fn hop(&mut self, now: Instant) -> Result<()> {
        let Some(hops) = &mut self.hops else { return Ok(()) };
        let hop = hops.plan.hop.as_ref().context("there is no plan")?;
        hops.next = now + Duration::from_secs(hops.dice.between(hop.every));
        let old = self.end.to.as_ref().and_then(SockAddr::as_socket).unwrap_or(self.address);
        let to = if hop.is_theirs { hop.place(old, &mut hops.dice) } else { old };
        if hop.is_own || to.is_ipv6() != old.is_ipv6() {
            let end = End::open(to, &hops.options, true, self.is_whole)?;
            self.before = Some(mem::replace(&mut self.end, end));
            self.is_begun = false;
        } else {
            self.end.to = Some(to.into());
        }
        note!(Debug, "datagrams for {} go to {to} now", self.address);
        Ok(())
    }

    /// Sends datagrams that are `each` long, except for the last one, which may be shorter. Returns whether there
    /// is room for more.
    pub fn send(&mut self, data: &[u8], each: usize, now: Instant) -> io::Result<bool> {
        let Some(veils) = &mut self.veils else {
            if self.kept.is_empty() {
                return self.put(data, each);
            }
            // The others go first.
            self.kept.push_back((data.to_vec(), each));
            return Ok(false);
        };
        for datagram in data.chunks(each) {
            veils.hide(datagram.to_vec(), now);
        }
        self.flush(now)
    }

    /// Sends what waits, if it is time for that. Returns whether that was all. After an error something is lost,
    /// but the rest was sent.
    pub fn flush(&mut self, now: Instant) -> io::Result<bool> {
        let mut problem = None;
        while let Some((data, each)) = self.kept.pop_front() {
            match self.put(&data, each) {
                Ok(true) => {}
                Ok(false) => return problem.map_or(Ok(false), Err),
                Err(error) => problem = problem.or(Some(error)),
            }
        }
        if !self.is_begun && self.veils.as_ref().is_some_and(|veils| !veils.is_empty()) {
            if self.at.is_some_and(|at| now < at) || !self.begin(now)? {
                return problem.map_or(Ok(false), Err);
            }
            self.is_begun = true;
        }
        let most = if self.cuts { CUT } else { 1 };
        while let Some(veils) = self.veils.as_mut().filter(|veils| !veils.is_empty()) {
            if self.at.is_some_and(|at| now < at) {
                return problem.map_or(Ok(false), Err);
            }
            self.at = None;
            let Some((data, each, pause)) = veils.next(most) else { break };
            if pause > 0 {
                self.at = Some(now + Duration::from_millis(pause));
            }
            if data.is_empty() {
                continue;
            }
            match self.put(&data, each) {
                Ok(true) => {}
                Ok(false) => return problem.map_or(Ok(false), Err),
                Err(error) => problem = problem.or(Some(error)),
            }
        }
        problem.map_or(Ok(true), Err)
    }

    /// Says something else first, if somebody wants that. If that is not possible, the rest does not go out either.
    /// Returns whether that is done.
    fn begin(&mut self, now: Instant) -> io::Result<bool> {
        let (Some(veils), Some(lure)) = (&mut self.veils, &mut self.lure) else { return Ok(true) };
        let plan = veils.plan();
        let Some(fake) = &plan.fake else { return Ok(true) };
        let (socket, to) = (&self.end.socket, self.end.to.as_ref());
        let place = to.and_then(SockAddr::as_socket).unwrap_or(self.address);
        let nobody = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
        let own = socket.local_addr().ok().and_then(|own| own.as_socket()).unwrap_or(nobody);
        let (ends, time, boot) = ((own.ip(), place.ip()), millis(now), sys::time());
        // Only the network counts hops and sums.
        let way = if self.is_inside { Way::Whole } else { fake.way };
        let mut hops = None;
        if way == Way::Short {
            let wrong = fake.known.borrow_mut().is_wrong(ends, boot);
            let known = fake.hops.filter(|_| !wrong).map(Some).or_else(|| fake.known.borrow_mut().get(ends, boot));
            let found = known.or_else(|| {
                let search = lure.search.get_or_insert_with(|| Search::new(own, place));
                let search_patience =
                    if lure.rtt_hint > 0 { (2 * lure.rtt_hint + 80).clamp(250, 1_200) } else { PATIENCE };
                let found = match search.step(&lure.options, search_patience, time) {
                    Ok(false) => return None,
                    Ok(true) => search.found(),
                    Err(error) => {
                        note!(Debug, "asking how far {place} is: {error:#}");
                        None
                    }
                };
                fake.known.borrow_mut().put(ends, found, boot);
                Some(found)
            });
            let Some(found) = found else {
                self.at = Some(now + Duration::from_millis(3));
                return Ok(false);
            };
            lure.search = None;
            let found = fake.known.borrow_mut().choose(ends, found, boot);
            if found == 0 {
                return Err(io::Error::other(format!("{place} is too near for a fake name by ttl")));
            }
            lure.last_ends = Some(ends);
            lure.last_hops = Some(found);
            hops = Some(found);
        }
        let mut say = || -> Result<bool> {
            let [theirs, ours] = [random::<8>()?, random::<8>()?];
            let data = match veils.first().and_then(quic::names) {
                // The server never sees it, so it can look like the start of our own connection.
                Some((theirs, ours)) if way != Way::Whole => quic::fake(&fake.name, theirs, ours)?,
                // An answer must not be taken for one to our own connection.
                _ => {
                    lure.ours.push(ours);
                    quic::fake(&fake.name, &theirs, &ours)?
                }
            };
            for _ in 0..fake.count {
                let sent = match hops {
                    _ if way == Way::Broken => {
                        crate::fake::throw_datagram(own, place, &data, &lure.options)?;
                        Some(data.len())
                    }
                    Some(hops) => sys::send_near(socket, &data, hops, place.is_ipv6(), to)?,
                    None => sys::send_cut(socket, &data, data.len(), to)?,
                };
                if sent.is_none() {
                    // There is no room right now.
                    return Ok(false);
                }
            }
            Ok(true)
        };
        match say() {
            Ok(true) => {}
            Ok(false) => {
                self.at = Some(now + Duration::from_millis(3));
                return Ok(false);
            }
            Err(error) => {
                // The connection may go on after some errors of the network.
                let code = error.downcast_ref::<io::Error>().and_then(io::Error::raw_os_error);
                let text =
                    || io::Error::other(format!("a fake name by {} is not possible here: {error:#}", way.name()));
                return Err(code.filter(|_| way != Way::Broken).map_or_else(text, io::Error::from_raw_os_error));
            }
        }
        let hops = hops.map(|hops| format!(" {hops}")).unwrap_or_default();
        note!(Debug, "{place} has heard of {} first, by {}{hops}", fake.name, way.name());
        let pause = veils.pause();
        self.at = (pause > 0).then(|| now + Duration::from_millis(pause));
        Ok(true)
    }

    /// Hands datagrams to the kernel. If it has no room, they are kept.
    fn put(&mut self, mut data: &[u8], each: usize) -> io::Result<bool> {
        let mut problem = None;
        while !data.is_empty() {
            // Avoid short UDP_SEGMENT tail (<20B) that buggy Wi-Fi drivers silently drop (tailscale #23397).
            let mut size = if self.cuts { data.len() } else { each.min(data.len()) };
            if self.cuts && each < size && (1..20).contains(&(size % each)) {
                size -= size % each;
            }
            match sys::send_cut(&self.end.socket, &data[..size], each, self.end.to.as_ref()) {
                Ok(Some(_)) => data = &data[size..],
                Ok(None) => {
                    self.kept.push_front((data.to_vec(), each));
                    return problem.map_or(Ok(false), Err);
                }
                // Not every network can do that; retry immediately on EMSGSIZE too (quinn #2724).
                Err(error)
                    if each < size
                        && matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)) =>
                {
                    self.cuts = false;
                }
                Err(error) => {
                    problem = problem.or(Some(error));
                    data = &data[size..];
                }
            }
        }
        problem.map_or(Ok(true), Err)
    }

    /// How many datagrams may be handed over as one.
    pub fn joined(&self) -> usize {
        if self.cuts || self.veils.is_some() { CUT } else { 1 }
    }

    /// Reads what has come in. Returns how much that was, and whether there may be more.
    pub fn receive(
        &mut self,
        batch: &mut Batch,
        inbox: &mut [u8],
        now: Instant,
        mut hear: impl FnMut(BytesMut),
    ) -> io::Result<(usize, bool)> {
        let (mut all, mut is_more) = (0, false);
        for is_old in [true, false] {
            let end = if is_old { self.before.as_ref() } else { Some(&self.end) };
            let Some(end) = end else { continue };
            let slot = if end.joins { JOINED } else { SLOT };
            let count = match batch.receive(&end.socket, inbox, slot) {
                Ok(count) => count,
                Err(_) if is_old => {
                    self.before = None;
                    continue;
                }
                Err(error) => return Err(error),
            };
            for at in 0..count {
                let Some((size, each, ttl)) = batch.measure_with_ttl(at) else { continue };
                if let Some(ttl) = ttl
                    && let Some(veils) = &self.veils
                    && let Some(fake) = &veils.plan().fake
                    && let Some(lure) = &self.lure
                    && let Some(ends) = lure.last_ends
                {
                    let initial: u8 = if ttl <= 64 {
                        64
                    } else if ttl <= 128 {
                        128
                    } else {
                        255
                    };
                    let hops = initial.saturating_sub(ttl);
                    if hops > 0 {
                        let boot = sys::time();
                        if fake.known.borrow_mut().get(ends, boot).is_none() {
                            fake.known.borrow_mut().put(ends, Some(hops), boot);
                        }
                    }
                }
                if size == 0 && self.is_inside {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                all += size;
                let mut rest = BytesMut::from(&inbox[at * slot..][..size]);
                while !rest.is_empty() {
                    let one = rest.split_to(each.min(rest.len()));
                    if let Some(lure) = &mut self.lure
                        && lure.ours.iter().any(|ours| quic::is_for(&one, ours))
                    {
                        // So everything gets there and back that has this name.
                        if !mem::replace(&mut lure.is_answered, true) {
                            note!(Debug, "{} answers to the fake name", self.address);
                        }
                        continue;
                    }
                    match &mut self.veils {
                        Some(veils) => veils.show(one, now).into_iter().for_each(&mut hear),
                        None => hear(one),
                    }
                }
            }
            is_more |= count == (inbox.len() / slot).min(BATCH);
        }
        Ok((all, is_more))
    }

    /// Opens a fresh UDP socket so QUIC can migrate to the newly active network interface while
    /// keeping the previous socket alive for any in-flight datagrams.
    pub fn migrate(&mut self) -> Result<bool> {
        if self.is_inside || !self.is_quic {
            return Ok(false);
        }
        let to = self.end.to.as_ref().and_then(SockAddr::as_socket).unwrap_or(self.address);
        let end = End::open(to, &self.options, self.end.to.is_some(), self.is_whole)?;
        self.cuts = sys::cuts_datagrams(&end.socket);
        self.before = Some(mem::replace(&mut self.end, end));
        self.is_begun = false;
        Ok(true)
    }

    /// Disables UDP GSO/segmentation coalescing on this line.
    pub fn disable_cuts(&mut self) {
        self.cuts = false;
    }

    /// Clears DF / PMTUD probing flags so the kernel can fragment if the path MTU is smaller.
    pub fn clear_dontfrag(&self) {
        if self.is_inside {
            return;
        }
        if self.address.is_ipv6() {
            let _ = sys::set(&self.end.socket, libc::SOL_IPV6, libc::IPV6_DONTFRAG, &0i32);
            let _ = sys::set(&self.end.socket, libc::SOL_IPV6, libc::IPV6_MTU_DISCOVER, &libc::IPV6_PMTUDISC_DONT);
        } else {
            let _ = sys::set(&self.end.socket, libc::SOL_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_DONT);
        }
    }

    /// Provides an RTT hint for tuning fakequic TTL probe patience.
    pub fn set_rtt_hint(&mut self, rtt_ms: u64) {
        if let Some(lure) = &mut self.lure {
            lure.rtt_hint = rtt_ms;
        }
    }

    /// Marks the last fakequic TTL guess as too far when a handshake fails after hearing packets.
    pub fn fake_too_far(&self) {
        let (Some(veils), Some(lure)) = (&self.veils, &self.lure) else { return };
        let Some(fake) = &veils.plan().fake else { return };
        if let (Some(ends), Some(hops)) = (lure.last_ends, lure.last_hops) {
            fake.known.borrow_mut().is_too_far(ends, hops, sys::time());
        }
    }

    /// The local IP currently bound by this line's socket.
    pub fn own_ip(&self) -> Option<IpAddr> {
        self.end.socket.local_addr().ok().and_then(|a| a.as_socket()).map(|a| a.ip())
    }

    /// Whether this phone still has the address from which the datagrams come.
    pub fn has_place(&self) -> bool {
        if self.is_inside {
            return true;
        }
        let Some(mut own) = self.end.socket.local_addr().ok().and_then(|own| own.as_socket()) else { return false };
        own.set_port(0);
        Socket::new(Domain::for_address(own), Type::DGRAM.cloexec(), None)
            .is_ok_and(|socket| socket.bind(&own.into()).is_ok())
    }

    /// The error that the kernel has kept for this line.
    pub fn check(&self) -> io::Result<()> {
        self.end.socket.take_error()?.map_or(Ok(()), Err)
    }
}

/// Whether this error indicates the current socket path/network is no longer reachable or valid.
pub fn is_network_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::ENETDOWN
                | libc::EHOSTDOWN
                | libc::EADDRNOTAVAIL
                | libc::EPERM
                | libc::EACCES
                | libc::EINVAL
        )
    )
}

/// Whether datagrams get lost after this error, but others may arrive. `is_known` tells that the server has
/// answered before.
pub fn is_harmless(error: &io::Error, line: &Line, is_known: bool) -> bool {
    match error.raw_os_error() {
        Some(libc::EMSGSIZE | libc::ENOBUFS | libc::ENOMEM) => true,
        // There is no way to the server right now.
        Some(
            libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN | libc::EPERM | libc::EACCES,
        ) => is_known && line.has_place(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    fn plan(settings: Value) -> Rc<Plan> {
        Plan::read(&json!([{"type": "udphop", "settings": settings}])).unwrap().unwrap()
    }

    #[test]
    fn a_line_can_hop() {
        let servers = [UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap()];
        servers.iter().for_each(|server| server.set_read_timeout(Some(Duration::from_millis(50))).unwrap());
        let ports = servers.each_ref().map(|server| server.local_addr().unwrap().port().to_string());
        let ports = ports.join(",");
        let plan = plan(json!({"mode": "intervalLocal,intervalRemote", "remotePorts": ports, "interval": 5}));
        let mut now = Instant::now();
        let address = "127.0.0.1:9".parse().unwrap();
        let mut line = Line::open(address, &Options::default(), Some(&plan), true, 3, now).unwrap();
        let (mut places, mut found) = (std::collections::HashSet::new(), [0; 2]);
        for _ in 0..20 {
            assert!(line.send(b"hello", 5, now).unwrap());
            for (at, server) in servers.iter().enumerate() {
                if let Ok((5, from)) = server.recv_from(&mut [0; 9]) {
                    found[at] += 1;
                    places.insert(from);
                    // The answer to the socket before is still heard.
                    now = line.deadline().unwrap();
                    line.tick(now);
                    server.send_to(b"answer", from).unwrap();
                }
            }
            let mut heard = 0;
            line.receive(&mut Batch::new(), &mut vec![0; 1 << 20], now, |data| heard += data.len()).unwrap();
            assert_eq!(heard, 6);
        }
        assert_eq!(places.len(), 20);
        assert!(found[0] > 2 && found[1] > 2, "{found:?}");
    }

    #[test]
    fn a_fake_goes_first() {
        for (place, level, name) in
            [("127.0.0.1:0", libc::SOL_IP, libc::IP_RECVTTL), ("[::1]:0", libc::SOL_IPV6, libc::IPV6_RECVHOPLIMIT)]
        {
            let server = match UdpSocket::bind(place) {
                // Not every machine has IPv6.
                Err(_) if place.starts_with('[') => continue,
                server => server.unwrap(),
            };
            server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            sys::set(&server, level, name, &1i32).unwrap();
            let plan = json!([
                {"type": "fakequic", "settings": {"sni": "www.example.com", "count": 2, "ttl": 5, "delay": 20}},
                {"type": "udphop", "settings": {"mode": "intervalLocal", "interval": 5}},
            ]);
            let plan = Plan::read(&plan).unwrap().unwrap();
            let mut now = Instant::now();
            let address = server.local_addr().unwrap();
            let mut line = Line::open(address, &Options::default(), Some(&plan), true, 3, now).unwrap();
            // It is said again when everything comes from elsewhere, as that looks like a new connection.
            for _ in 0..2 {
                assert!(!line.send(b"data", 4, now).unwrap());
                assert_eq!(line.deadline(), Some(now + Duration::from_millis(20)));
                assert!(line.flush(now + Duration::from_millis(20)).unwrap());
                assert!(line.send(b"more", 4, now + Duration::from_millis(20)).unwrap());
                let heard = || hear(&server);
                let (fake, hops) = heard();
                assert!((fake.len(), hops) == (1200, 5) && crate::sniff::is_quic(&fake));
                assert_eq!(heard(), (fake, 5));
                let (data, usual) = heard();
                assert!(data == b"data" && usual > 5);
                assert_eq!(heard(), (b"more".to_vec(), usual));
                now = line.deadline().unwrap();
                line.tick(now);
            }
        }
    }

    /// The next datagram, and how many routers might still have handed it on.
    fn hear(server: &UdpSocket) -> (Vec<u8>, i32) {
        let (mut data, mut control) = (vec![0u8; 2000], [0u64; 8]);
        let mut part = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        (message.msg_iov, message.msg_iovlen) = (&raw mut part, 1);
        (message.msg_control, message.msg_controllen) = (control.as_mut_ptr().cast(), size_of_val(&control) as _);
        let size = unsafe { libc::recvmsg(server.as_raw_fd(), &raw mut message, 0) };
        assert!(size >= 0, "{}", io::Error::last_os_error());
        data.truncate(size as usize);
        let head = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
        assert!(!head.is_null());
        (data, unsafe { libc::CMSG_DATA(head).cast::<i32>().read_unaligned() })
    }

    #[test]
    fn places_are_where_somebody_wants_them() {
        let mut dice = Dice::new(5);
        let server = "192.0.2.1:443".parse().unwrap();
        let hop = Hop::read(&json!({"mode": "perConnRemote", "remoteIPs": ["10.1.0.0/16"], "remotePorts": "5,7-8"}));
        let hop = hop.unwrap();
        for _ in 0..50 {
            let place = hop.place(server, &mut dice);
            assert!(place.to_string().starts_with("10.1."), "{place}");
            assert!([5, 7, 8].contains(&place.port()));
        }
        let hop = Hop::read(&json!({"mode": "intervalRemote", "remotePorts": 9})).unwrap();
        assert_eq!(hop.place(server, &mut dice), "192.0.2.1:9".parse().unwrap());
        for wrong in [
            json!({}),
            json!({"mode": "sometimes"}),
            json!({"mode": "intervalLocal", "interval": 4}),
            json!({"mode": "intervalLocal", "remoteIPs": ["somewhere"]}),
        ] {
            assert!(Hop::read(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn line_migrates_to_a_new_socket_while_keeping_old_for_inflight() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let addr = server.local_addr().unwrap();
        let now = Instant::now();
        let mut line = Line::open(addr, &Options::default(), None, true, 1, now).unwrap();
        assert!(line.send(b"first", 5, now).unwrap());
        let mut buf = [0u8; 64];
        let (n1, from1) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n1], b"first");
        assert!(line.migrate().unwrap());
        assert!(line.before.is_some());
        assert!(line.send(b"second", 6, now).unwrap());
        let (n2, from2) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"second");
        assert_ne!(from1, from2);
    }
}
