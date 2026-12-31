//! A network device whose other end we are. What apps send comes here as packets, and packets are what they get.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::rc::Rc;

use anyhow::{Context, Result, ensure};
use ring::rand::{SecureRandom as _, SystemRandom};

use crate::core::{Core, FLOW, STREAM};
use crate::flow::{Flow, Near, Stage};
use crate::ip::{self, Head};
use crate::note;
use crate::rescue::stumble;
use crate::route::Target;
use crate::session::Back;
use crate::side::Side;
use crate::slab::Token;
use crate::sys::{self, part};
use crate::tcp::{self, Handle, News, SYN, Segment, Shared, Stream};

/// What comes before each packet if the kernel cuts packets for us, and we need not count its checksums.
const FRONT: usize = 10;
/// The most that is in one packet. Where the kernel does not cut it, it wants one piece of memory for all of it.
const MOST_CUT: usize = 65_000;
const MOST_WHOLE: usize = 32_000;
/// So often packets are read before others have their turn.
const PACKETS: usize = 128;
/// More connections at once are too many. That is said once in so many milliseconds.
const STREAMS: usize = 16_384;
const REMINDER: u64 = 10_000;
/// So many buffers wait for the next one who needs one, and all of them are not larger than this.
const SPARE: usize = 16;
const SPARE_SIZE: usize = 2 << 20;
/// What all streams together may hold until they have to be modest.
const MUCH: usize = 32 << 20;
/// So many packets may wait here at once if each piece of a stream is one of its own. The kernel throws away what is
/// more than 500, and that may be the first packet of somebody else.
const QUEUE: usize = 400;
/// So often it may fail in a row.
const FAILURES: u32 = 6;

pub struct Device {
    file: OwnedFd,
    pub door: usize,
    mtu: usize,
    /// Whether the kernel cuts packets for us.
    cuts: bool,
    /// Whether VIRTIO_NET_HDR_GSO_UDP_L4 downlink coalescing is supported.
    uso: Cell<bool>,
    /// The time of [`Core`].
    pub now: Cell<u64>,
    /// Streams that have something to do before we wait, and those with something new for their owners.
    pub busy: RefCell<Vec<Token>>,
    pub heard: RefCell<Vec<Token>>,
    /// Buffers that nobody needs right now, and how much is in all others.
    spare: RefCell<Vec<VecDeque<u8>>>,
    pub held: Cell<usize>,
    /// How many apps have said a lot in some [period](tcp::PERIOD), and in the one before.
    talkers: Cell<(u64, usize, usize)>,
    /// Per-destination-bucket IPv4 ID counters (64 buckets, randomly seeded).
    numbers: [Cell<u16>; 64],
    failures: Cell<u32>,
    /// When there were too many connections, and somebody has said that.
    warned: Cell<u64>,
    #[cfg(feature = "mistakes")]
    luck: luck::Luck,
}

impl AsRawFd for Device {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

type ReadPacket = (Range<usize>, bool, u8, u16);

impl Device {
    pub fn new(file: OwnedFd, door: usize, mtu: usize, cuts: bool) -> Self {
        let mut raw = [0u8; 128];
        let _ = SystemRandom::new().fill(&mut raw);
        let numbers = std::array::from_fn(|i| Cell::new(u16::from_ne_bytes([raw[i * 2], raw[i * 2 + 1]])));
        Self {
            file,
            door,
            mtu,
            cuts,
            uso: Cell::new(cuts),
            now: Cell::new(1),
            busy: RefCell::default(),
            heard: RefCell::default(),
            spare: RefCell::default(),
            held: Cell::new(0),
            talkers: Cell::new((0, 0, 0)),
            numbers,
            failures: Cell::new(0),
            warned: Cell::new(0),
            #[cfg(feature = "mistakes")]
            luck: luck::Luck::default(),
        }
    }

    /// How much of a stream has room in one packet on its way.
    pub fn mss(&self, v6: bool) -> usize {
        self.mtu - if v6 { 60 } else { 40 }
    }

    /// How much of it the kernel takes at once.
    pub fn largest(&self, mss: usize) -> usize {
        if self.cuts { MOST_CUT / mss * mss } else { MOST_WHOLE.max(mss) }
    }

    /// The same for someone for whom that was perhaps too much.
    pub fn largest_again(&self, mss: usize) -> usize {
        if self.cuts { self.largest(mss) } else { mss }
    }

    /// Whether there is so much to keep that everyone should ask for less.
    pub fn is_full(&self) -> bool {
        self.held.get() > MUCH
    }

    /// One more app says a lot in this period.
    pub fn hear_talker(&self) {
        let (now, before) = self.count_talkers();
        self.talkers.set((self.now.get() / tcp::PERIOD, now + 1, before));
    }

    /// How many there are in this period, and how many there were in the one before.
    fn count_talkers(&self) -> (usize, usize) {
        let (period, now, before) = self.talkers.get();
        match self.now.get() / tcp::PERIOD - period {
            0 => (now, before),
            1 => (0, now),
            _ => (0, 0),
        }
    }

    /// How much an app may say before somebody listens. All who say a lot at the same time share the queue.
    pub fn window(&self) -> usize {
        if self.is_full() {
            return tcp::NARROW;
        }
        if self.cuts {
            return tcp::WINDOW;
        }
        let (now, before) = self.count_talkers();
        (QUEUE * self.mtu / now.max(before).max(1)).clamp(tcp::NARROW, tcp::WINDOW)
    }

    /// Whether there is something that cannot wait.
    pub fn is_busy(&self) -> bool {
        !self.heard.borrow().is_empty() || !self.busy.borrow().is_empty()
    }

    /// Gives room to something empty.
    pub fn lend(&self, buffer: &mut VecDeque<u8>) {
        if buffer.capacity() == 0
            && let Some(spare) = self.spare.borrow_mut().pop()
        {
            *buffer = spare;
        }
    }

    pub fn take_back(&self, buffer: &mut VecDeque<u8>) {
        if buffer.capacity() > 0 {
            let mut buffer = mem::take(buffer);
            let mut spare = self.spare.borrow_mut();
            let size: usize = spare.iter().map(VecDeque::capacity).sum();
            if spare.len() < SPARE && size + buffer.capacity() <= SPARE_SIZE {
                buffer.clear();
                spare.push(buffer);
            }
        }
    }

    /// The kernel gets back what a busy time has needed.
    pub fn tidy(&self) {
        *self.spare.borrow_mut() = Vec::new();
    }

    /// Reads a packet. Returns where it is, whether somebody has checked it already, and GSO type/size.
    fn read(&self, room: &mut [u8]) -> io::Result<Option<ReadPacket>> {
        let Some(count) = sys::receive(&self.file, room)? else { return Ok(None) };
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.failures.set(0);
        #[cfg(feature = "mistakes")]
        if self.luck.is_lost() {
            return Ok(Some((0..0, true, 0, 0)));
        }
        // Without this it can only be from an app of this phone.
        if self.cuts && count >= FRONT {
            let gso_type = room[1] & 0x7f;
            let gso_size = u16::from_ne_bytes([room[4], room[5]]);
            Ok(Some((FRONT..count, room[0] & 3 != 0, gso_type, gso_size)))
        } else if self.cuts {
            Ok(Some((count..count, true, 0, 0)))
        } else {
            Ok(Some((0..count, true, 0, 0)))
        }
    }

    /// Sends a packet. Its content begins with `head`, which has the checksum at `sum`. If there is more than `mss`
    /// after that, it becomes several packets on its way. What the kernel has no room for is lost, as anywhere else,
    /// and then this returns false.
    #[allow(clippy::too_many_arguments)]
    pub fn write(
        &self,
        from: IpAddr,
        to: IpAddr,
        protocol: u8,
        head: &[u8],
        sum: usize,
        parts: &[&[u8]],
        mss: usize,
    ) -> bool {
        let more: usize = parts.iter().map(|part| part.len()).sum();
        let size = head.len() + more;
        let bucket = match to {
            IpAddr::V4(ip) => ip.octets().iter().fold(0u8, |acc, &b| acc ^ b),
            IpAddr::V6(ip) => ip.octets().iter().fold(0u8, |acc, &b| acc ^ b),
        } as usize
            & 63;
        let id = self.numbers[bucket].get().wrapping_add(1);
        self.numbers[bucket].set(id);
        let mut ip_head = [0; ip::HEAD];
        let start = ip::write(&mut ip_head, from, to, protocol, size, id);
        let (at, mut front) = (FRONT + start, [0; FRONT + ip::HEAD + tcp::HEAD]);
        front[FRONT..at].copy_from_slice(&ip_head[..start]);
        let end = at + head.len();
        front[at..end].copy_from_slice(head);
        let ends = if protocol == ip::ICMP { 0 } else { ip::sum_of_ends(from, to, protocol, size) };
        let checksum = if self.cuts {
            let is_long = protocol == ip::TCP && more > mss;
            // It is missing, and this is where it belongs.
            front[0] = 1;
            let numbers = [start + head.len(), if is_long { mss } else { 0 }, start, sum];
            for (place, number) in front[2..FRONT].as_chunks_mut::<2>().0.iter_mut().zip(numbers) {
                *place = (number as u16).to_ne_bytes();
            }
            if is_long {
                front[1] = if from.is_ipv4() { 1 } else { 4 };
            }
            ip::fold(ends)
        } else {
            let sum = !ip::fold(ends + ip::sum(head) + ip::sum_of(parts));
            // A zero would mean that there is none.
            if protocol == ip::UDP && sum == 0 { !0 } else { sum }
        };
        front[at + sum..][..2].copy_from_slice(&checksum.to_ne_bytes());
        let front = &front[if self.cuts { 0 } else { FRONT }..end];
        let mut all = [part(front), part(&[]), part(&[])];
        for (place, data) in all[1..].iter_mut().zip(parts) {
            *place = part(data);
        }
        #[cfg(feature = "mistakes")]
        if !self.luck.lets_through(&self.file, &all) {
            return true;
        }
        unsafe { sys::write(&self.file, &all[..1 + parts.len()]) }.is_ok_and(|count| count.is_some())
    }

    /// Gives an app a datagram that comes from `from`.
    pub fn speak(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> Result<()> {
        let from = SocketAddr::new(from.ip().to_canonical(), from.port());
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        let size = 8 + data.len();
        ensure!(from.is_ipv4() == to.is_ipv4(), "the app speaks another version of IP");
        ensure!(size + ip::HEAD <= 0xffff, "it is too large");
        let mut head = [0; 8];
        head[..2].copy_from_slice(&from.port().to_be_bytes());
        head[2..4].copy_from_slice(&to.port().to_be_bytes());
        head[4..6].copy_from_slice(&(size as u16).to_be_bytes());
        self.write(from.ip(), to.ip(), ip::UDP, &head, 6, &[data], usize::MAX);
        Ok(())
    }

    /// Coalesces homogeneous multi-datagram UDP bursts via USO when enabled, falling back on EINVAL.
    pub fn speak_many(&self, from: SocketAddr, to: SocketAddr, datagrams: &[libc::iovec]) -> Result<()> {
        if self.uso.get() && datagrams.len() > 1 {
            let from_c = SocketAddr::new(from.ip().to_canonical(), from.port());
            let to_c = SocketAddr::new(to.ip().to_canonical(), to.port());
            let each = datagrams[0].iov_len;
            let homogeneous = from_c.is_ipv4() == to_c.is_ipv4()
                && (1..=1472).contains(&each)
                && datagrams[..datagrams.len() - 1].iter().all(|d| d.iov_len == each)
                && datagrams.last().is_some_and(|d| d.iov_len > 0 && d.iov_len <= each);
            let total_data: usize = datagrams.iter().map(|d| d.iov_len).sum();
            if homogeneous && total_data + 8 + ip::HEAD <= 60_000 {
                let mut payload = Vec::with_capacity(total_data);
                for d in datagrams {
                    payload.extend_from_slice(unsafe { sys::slice(d) });
                }
                let size = 8 + total_data;
                let mut head = [0u8; 8];
                head[..2].copy_from_slice(&from_c.port().to_be_bytes());
                head[2..4].copy_from_slice(&to_c.port().to_be_bytes());
                head[4..6].copy_from_slice(&(size as u16).to_be_bytes());
                let bucket = match to_c.ip() {
                    IpAddr::V4(ip) => ip.octets().iter().fold(0u8, |acc, &b| acc ^ b),
                    IpAddr::V6(ip) => ip.octets().iter().fold(0u8, |acc, &b| acc ^ b),
                } as usize
                    & 63;
                let id = self.numbers[bucket].get().wrapping_add(1);
                self.numbers[bucket].set(id);
                let mut ip_head = [0; ip::HEAD];
                let start = ip::write(&mut ip_head, from_c.ip(), to_c.ip(), ip::UDP, size, id);
                let (at, mut front) = (FRONT + start, [0; FRONT + ip::HEAD + 8]);
                front[FRONT..at].copy_from_slice(&ip_head[..start]);
                front[at..at + 8].copy_from_slice(&head);
                let ends = ip::sum_of_ends(from_c.ip(), to_c.ip(), ip::UDP, size);
                front[0] = 1;
                front[1] = 5; // VIRTIO_NET_HDR_GSO_UDP_L4
                let numbers = [start + 8, each, start, 6];
                for (place, number) in front[2..FRONT].as_chunks_mut::<2>().0.iter_mut().zip(numbers) {
                    *place = (number as u16).to_ne_bytes();
                }
                let checksum = ip::fold(ends);
                front[at + 6..][..2].copy_from_slice(&checksum.to_ne_bytes());
                let all = [part(&front[..at + 8]), part(&payload)];
                match unsafe { sys::write(&self.file, &all) } {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) => return Ok(()),
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => self.uso.set(false),
                    Err(_) => {}
                }
            }
        }
        datagrams.iter().try_for_each(|data| self.speak(from, to, unsafe { sys::slice(data) }))
    }
}

/// Whether this is the address of somebody, and not of many or nobody.
fn is_someone(address: SocketAddr) -> bool {
    let is_all = matches!(address.ip(), IpAddr::V4(ip) if ip.is_broadcast());
    !address.ip().is_unspecified() && !address.ip().is_multicast() && !is_all && address.port() != 0
}

fn is_right(head: &Head, content: &[u8]) -> bool {
    let ends =
        if head.protocol == ip::ICMP { 0 } else { ip::sum_of_ends(head.from, head.to, head.protocol, content.len()) };
    ip::fold(ends + ip::sum(content)) == 0xffff
}

impl Core {
    /// Reads what apps have sent.
    pub fn read_packets(&mut self) {
        let Some(device) = self.device.clone() else { return };
        let mut inbox = mem::take(&mut self.inbox);
        for _ in 0..PACKETS {
            match device.read(&mut inbox) {
                Ok(Some((place, is_checked, gso_type, gso_size))) => {
                    self.packet(&device, &inbox[place], is_checked, gso_type, gso_size);
                }
                Ok(None) => break,
                Err(error) => {
                    self.lose_device(&device, &error);
                    break;
                }
            }
        }
        self.inbox = inbox;
    }

    /// It does not work any more. The daemon knows more about that, so this waits a little for it.
    fn lose_device(&mut self, device: &Device, error: &io::Error) {
        let failures = device.failures.get() + 1;
        device.failures.set(failures);
        if failures == 1 {
            note!(Error, "no packets come from the device: {error}");
        }
        self.leaves |= failures >= FAILURES;
        self.close_door(device.door);
    }

    fn packet(&mut self, device: &Rc<Device>, packet: &[u8], is_checked: bool, gso_type: u8, gso_size: u16) {
        stumble();
        let Some(head) = ip::read(packet) else { return };
        if head.from.is_unspecified()
            || head.to.is_unspecified()
            || matches!(head.to, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return;
        }
        let content = &packet[head.start..head.end];
        if gso_type == 5 && gso_size > 0 && head.protocol == ip::UDP && head.piece.is_none() {
            let each = usize::from(gso_size);
            if content.len() > 8 + each {
                if each <= 1600 {
                    let mut part = [0u8; 8 + 1600];
                    part[..4].copy_from_slice(&content[..4]);
                    for chunk in content[8..].chunks(each) {
                        let total = 8 + chunk.len();
                        part[4..6].copy_from_slice(&(total as u16).to_be_bytes());
                        part[6..8].copy_from_slice(&[0, 0]);
                        part[8..total].copy_from_slice(chunk);
                        self.open_packet(device, &head, &part[..total], true);
                    }
                } else {
                    let mut part = Vec::with_capacity(8 + each);
                    for chunk in content[8..].chunks(each) {
                        part.clear();
                        part.extend_from_slice(&content[..4]);
                        part.extend_from_slice(&((8 + chunk.len()) as u16).to_be_bytes());
                        part.extend_from_slice(&[0, 0]);
                        part.extend_from_slice(chunk);
                        self.open_packet(device, &head, &part, true);
                    }
                }
                return;
            }
        }
        match head.piece {
            None => self.open_packet(device, &head, content, is_checked),
            Some(piece) => {
                if let Some(content) = self.puzzles.add(&head, piece, content, self.now) {
                    self.open_packet(device, &head, &content, false);
                }
            }
        }
    }

    fn open_packet(&mut self, device: &Rc<Device>, head: &Head, content: &[u8], is_checked: bool) {
        match head.protocol {
            ip::TCP => {
                if is_checked || is_right(head, content) {
                    self.segment(device, head, content);
                }
            }
            ip::UDP => {
                let Some(&[a, b, c, d, high, low, e, f]) = content.first_chunk() else { return };
                let size = usize::from(u16::from_be_bytes([high, low]));
                let Some(data) = content.get(8..size).filter(|data| data.len() <= sys::SLOT) else { return };
                if head.from.is_ipv6() && [e, f] == [0, 0] {
                    return;
                }
                let is_open = head.from.is_ipv4() && [e, f] == [0, 0];
                let client = SocketAddr::new(head.from, u16::from_be_bytes([a, b]));
                let to = SocketAddr::new(head.to, u16::from_be_bytes([c, d]));
                if (is_checked || is_open || is_right(head, &content[..size])) && is_someone(client) && is_someone(to) {
                    self.datagram(device.door, Back::Device, client, Target::at(to.ip(), to.port()), data);
                }
            }
            ip::ICMP | ip::ICMP6 => {
                // Whether the others can be reached is not known here. This says that the way to us works.
                let (question, answer) = if head.protocol == ip::ICMP { (8, 0) } else { (128, 129) };
                let Some((&[kind, 0, _, _, a, b, c, d], rest)) = content.split_first_chunk() else { return };
                if kind == question && (is_checked || is_right(head, content)) && !head.to.is_multicast() {
                    device.write(
                        head.to,
                        head.from,
                        head.protocol,
                        &[answer, 0, 0, 0, a, b, c, d],
                        2,
                        &[rest],
                        usize::MAX,
                    );
                }
            }
            _ => {}
        }
    }

    fn segment(&mut self, device: &Rc<Device>, head: &Head, content: &[u8]) {
        let Some((from, to, segment)) = Segment::read(content) else { return };
        let (app, other) = (SocketAddr::new(head.from, from), SocketAddr::new(head.to, to));
        if let Some(stream) = self.places.get(&(app, other)).and_then(|token| self.streams.get(*token)) {
            if stream.change(|stream| stream.takes(&segment)) {
                return stream.change(|stream| stream.hear(&segment));
            }
            stream.change(Stream::give_way);
        }
        if !is_someone(app) || !is_someone(other) {
            return;
        }
        if segment.flags != SYN {
            return tcp::refuse(device, app, other, &segment);
        }
        if self.streams.len() >= STREAMS {
            // The app tries again.
            if device.warned.get() == 0 || self.now - device.warned.get() > REMINDER {
                device.warned.set(self.now);
                note!(Warning, "there are {STREAMS} connections, and one of {app} has to wait");
            }
            return;
        }
        let (token, first) = (self.streams.reserve(), self.dice() as u32);
        let stream = Stream::new(device.clone(), token, app, other, &segment, first);
        self.streams.put(token, Box::new(Shared::new(stream)));
        self.places.insert((app, other), token);
    }

    /// Tells everyone what has happened to their streams.
    pub fn hear_streams(&mut self) {
        let Some(device) = self.device.clone() else { return };
        loop {
            let mut heard = mem::take(&mut *device.heard.borrow_mut());
            if heard.is_empty() {
                return;
            }
            for token in heard.drain(..) {
                let Some(stream) = self.streams.get(token).map(|stream| stream.clone()) else { continue };
                match stream.change(Stream::news) {
                    News::Nothing => {}
                    News::Events(owner, events) => self.event(owner, events),
                    News::Open => {
                        if let Err(error) = self.welcome_stream(device.door, stream) {
                            note!(Info, "a connection is refused: {error:#}");
                        }
                    }
                }
            }
            let mut list = device.heard.borrow_mut();
            if list.is_empty() {
                *list = heard;
            }
        }
    }

    /// An app has opened a connection.
    fn welcome_stream(&mut self, door: usize, stream: Shared) -> Result<()> {
        let (client, other) = stream.change(|stream| (stream.app, stream.other));
        let side = Side::Stream(Handle::new(stream));
        let is_silent = side.available() == 0;
        let token = self.flows.reserve();
        side.watch(&self.epoll, sys::IN, token.pack(FLOW)).context("nobody watches it")?;
        let target = Target::at(other.ip(), other.port());
        let mut flow = Flow::new(token, Near::App(side), door, client, target, self.now);
        flow.stage = Stage::Look;
        self.flows.put(token, Box::new(flow));
        self.keep_clean();
        // Otherwise it goes on when it hears that.
        if is_silent {
            self.flow_ready(token);
        }
        Ok(())
    }

    /// Something has not come in time.
    pub fn tick_stream(&mut self, token: Token, at: u64) {
        if let Some(stream) = self.streams.get(token) {
            stream.change(|stream| {
                if stream.timer.rings(at) {
                    stream.tick();
                }
            });
        }
    }

    /// Confirms what has come in, and says how much more may come. This is the last thing before we wait.
    pub fn settle_streams(&mut self) {
        let Some(device) = self.device.clone() else { return };
        loop {
            let Some(token) = device.busy.borrow_mut().pop() else { return };
            let Some(stream) = self.streams.get(token).map(|stream| stream.clone()) else { continue };
            let (is_over, ends) = stream.change(|stream| {
                let is_over = !stream.settle();
                if !is_over {
                    self.arm(&mut stream.timer, STREAM, token);
                }
                (is_over, (stream.app, stream.other))
            });
            if is_over {
                self.streams.release(token);
                if self.places.get(&ends) == Some(&token) {
                    self.places.remove(&ends);
                }
            }
        }
    }

    /// Has all apps know that we are gone, so that they do not wait.
    pub fn say_goodbye(&mut self) {
        for token in self.streams.tokens() {
            if let Some(stream) = self.streams.get(token) {
                stream.change(Stream::say_goodbye);
            }
        }
    }

    /// The streams that are left after a mistake.
    pub fn recover_streams(&mut self) {
        let Some(device) = self.device.clone() else { return };
        for list in [&device.busy, &device.heard] {
            list.borrow_mut().clear();
        }
        self.streams.clean();
        for token in self.streams.tokens() {
            if let Some(stream) = self.streams.get(token) {
                stream.begin_again();
            }
        }
        self.places.retain(|_, token| self.streams.is_known(*token));
    }
}

/// Loses packets, and has some come twice or late, for tests: `LUCK=<lost>:<twice>:<late>` of a thousand each.
#[cfg(feature = "mistakes")]
mod luck {
    use std::cell::{Cell, RefCell};
    use std::os::fd::OwnedFd;
    use std::sync::LazyLock;

    use crate::sys;

    static PLAN: LazyLock<[u64; 3]> = LazyLock::new(|| {
        let plan = std::env::var("LUCK").unwrap_or_default();
        let mut numbers = plan.split(':').map(|number| number.parse().unwrap_or(0));
        [(); 3].map(|()| numbers.next().unwrap_or(0))
    });

    pub struct Luck {
        seed: Cell<u64>,
        late: RefCell<Option<Vec<u8>>>,
    }

    impl Default for Luck {
        fn default() -> Self {
            Self { seed: Cell::new(88_172_645_463_325_252), late: RefCell::default() }
        }
    }

    impl Luck {
        fn roll(&self) -> u64 {
            let mut seed = self.seed.get();
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            self.seed.set(seed);
            (seed >> 20) % 1000
        }

        pub fn is_lost(&self) -> bool {
            PLAN[0] > 0 && self.roll() < PLAN[0]
        }

        /// Whether a packet goes out now.
        pub fn lets_through(&self, file: &OwnedFd, parts: &[libc::iovec]) -> bool {
            if PLAN.iter().all(|share| *share == 0) {
                return true;
            }
            let mut packet: Vec<u8> = Vec::new();
            for part in parts {
                packet.extend(unsafe { sys::slice(part) });
            }
            let send = |packet: &[u8]| drop(unsafe { sys::write(file, &[sys::part(packet)]) });
            let late = self.late.take();
            if self.roll() < PLAN[2] {
                self.late.replace(Some(packet));
            } else if !self.is_lost() {
                send(&packet);
                if self.roll() < PLAN[1] {
                    send(&packet);
                }
            }
            if let Some(late) = late {
                send(&late);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::os::fd::IntoRawFd;
    use std::thread;
    use std::time::Duration;

    use serde_json::json;
    use socket2::{Domain, Socket, Type};

    use super::*;
    use crate::tcp::{ACK, FIN, RST};
    use crate::{config, nonsense};

    /// The place where the apps are.
    struct Phone {
        file: Socket,
        cuts: bool,
    }

    /// A packet with a header like that of TCP or UDP. The kernel leaves its checksum to us if there is one to cut.
    fn packet(protocol: u8, from: SocketAddr, to: SocketAddr, head: &[u8], data: &[u8]) -> Vec<u8> {
        let ports = [from.port().to_be_bytes(), to.port().to_be_bytes()].concat();
        let mut content =
            [if protocol == ip::ICMP || protocol == ip::ICMP6 { &[] } else { &ports[..] }, head, data].concat();
        let ends = if protocol == ip::ICMP { 0 } else { ip::sum_of_ends(from.ip(), to.ip(), protocol, content.len()) };
        let sum = !ip::fold(ends + ip::sum(&content));
        let at = match protocol {
            ip::TCP => 16,
            ip::UDP => 6,
            _ => 2,
        };
        content[at..at + 2].copy_from_slice(&sum.to_ne_bytes());
        let mut front = [0; ip::HEAD];
        let start = ip::write(&mut front, from.ip(), to.ip(), protocol, content.len(), 1);
        [&front[..start], &content].concat()
    }

    fn segment(flags: u8, numbers: [u32; 2], options: &[u8]) -> Vec<u8> {
        let numbers = numbers.map(u32::to_be_bytes).concat();
        [&numbers[..], &[(5 + options.len() as u8 / 4) << 4, flags, 1, 0, 0, 0, 0, 0], options].concat()
    }

    fn settings(file: &Socket, cuts: bool) -> config::Config {
        let file = file.try_clone().unwrap().into_raw_fd();
        let inbound = json!({ "protocol": "tun", "settings": { "file": file, "offload": cuts } });
        let rule = json!({ "network": "tcp,udp", "port": "1024-65535", "outboundTag": "direct" });
        let all = json!({ "inbounds": [inbound], "outbounds": [{ "tag": "direct", "protocol": "freedom" }], "routing": { "rules": [rule] } });
        config::read(all.to_string().as_bytes()).unwrap()
    }

    impl Phone {
        fn new(cuts: bool) -> (Self, Socket) {
            let (file, own) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
            file.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            (Self { file, cuts }, own)
        }

        /// With a core that reads what it says.
        fn begin(cuts: bool) -> Self {
            let (phone, own) = Self::new(cuts);
            thread::spawn(move || Core::new(settings(&own, cuts)).unwrap().run());
            phone
        }

        fn say(&self, packet: &[u8]) {
            let front: &[u8] = if self.cuts { &[0; FRONT] } else { &[] };
            self.file.send(&[front, packet].concat()).unwrap();
        }

        /// Returns from where the next packet comes, what is after its ports, and what it is.
        fn hear(&self) -> (SocketAddr, SocketAddr, Vec<u8>, u8) {
            let mut room = vec![0; 70_000];
            let count = (&self.file).read(&mut room).unwrap();
            let (front, packet) = room[..count].split_at(if self.cuts { FRONT } else { 0 });
            let head = ip::read(packet).unwrap();
            let mut content = packet[head.start..head.end].to_vec();
            if self.cuts {
                // The kernel would do this.
                let [start, at] = [6, 8].map(|at| usize::from(u16::from_ne_bytes([front[at], front[at + 1]])));
                assert_eq!((front[0], start), (1, head.start));
                let sum = !ip::fold(ip::sum(&content));
                content[at..at + 2].copy_from_slice(&sum.to_ne_bytes());
            }
            assert!(is_right(&head, &content));
            let has_ports = matches!(head.protocol, ip::TCP | ip::UDP);
            let ports: [u16; 2] =
                [0, 2].map(|at| if has_ports { u16::from_be_bytes([content[at], content[at + 1]]) } else { 0 });
            content.drain(..if has_ports { 4 } else { 0 });
            (SocketAddr::new(head.from, ports[0]), SocketAddr::new(head.to, ports[1]), content, head.protocol)
        }

        /// The flags, the numbers, and the data of the next segment.
        fn hear_segment(&self) -> (u8, u32, u32, Vec<u8>) {
            let (.., content, protocol) = self.hear();
            let number = |at: usize| u32::from_be_bytes(*content[at..].first_chunk().unwrap());
            assert_eq!(protocol, ip::TCP);
            let start = usize::from(content[8] >> 4) * 4 - 4;
            (content[9] & (FIN | SYN | RST | ACK), number(0), number(4), content[start..].to_vec())
        }
    }

    const APP: &str = "10.0.0.2:5000";
    const APP6: &str = "[fd00::2]:5000";

    #[test]
    fn an_app_talks_with_a_server() {
        for cuts in [false, true] {
            let (phone, app) = (Phone::begin(cuts), APP.parse().unwrap());
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let to = server.local_addr().unwrap();
            let say = |flags, numbers, data: &[u8]| {
                phone.say(&packet(ip::TCP, app, to, &segment(flags, numbers, &[]), data));
            };
            say(SYN, [99, 0], b"");
            let (flags, first, confirms, _) = phone.hear_segment();
            assert_eq!((flags, confirms), (SYN | ACK, 100));
            let first = first.wrapping_add(1);
            say(ACK, [100, first], b"hello");
            assert_eq!(phone.hear_segment(), (ACK, first, 105, vec![]));
            let (mut other, _) = server.accept().unwrap();
            let mut room = [0; 5];
            other.read_exact(&mut room).unwrap();
            assert_eq!(&room, b"hello");
            other.write_all(b"world").unwrap();
            assert_eq!(phone.hear_segment(), (ACK, first, 105, b"world".to_vec()));
            say(ACK | FIN, [105, first.wrapping_add(5)], b"");
            assert_eq!(phone.hear_segment(), (ACK, first.wrapping_add(5), 106, vec![]));
            assert_eq!(other.read(&mut room).unwrap(), 0);
            drop(other);
            assert_eq!(phone.hear_segment(), (ACK | FIN, first.wrapping_add(5), 106, vec![]));
            say(ACK, [106, first.wrapping_add(6)], b"");
            // Nobody knows this one.
            let other = SocketAddr::new(app.ip(), 5001);
            phone.say(&packet(ip::TCP, other, to, &segment(ACK, [106, 777], &[]), b"hello?"));
            assert_eq!(phone.hear_segment(), (RST, 777, 0, vec![]));
        }
    }

    #[test]
    fn datagrams_find_their_way() {
        for cuts in [false, true] {
            let phone = Phone::begin(cuts);
            for (app, place) in [(APP, "127.0.0.1:0"), (APP6, "[::1]:0")] {
                let app = app.parse().unwrap();
                let Ok(server) = UdpSocket::bind(place) else { continue };
                let to = server.local_addr().unwrap();
                for size in [0, 1, 1000, 4000] {
                    let data = vec![7; size];
                    let head = [(8 + size as u16).to_be_bytes(), [0; 2]].concat();
                    let whole = packet(ip::UDP, app, to, &head, &data);
                    if size == 4000 && app.is_ipv4() {
                        for (at, part) in whole[20..].chunks(1480).enumerate() {
                            let mut front = [0; ip::HEAD];
                            ip::write(&mut front, app.ip(), to.ip(), ip::UDP, part.len(), 1);
                            front[6..8]
                                .copy_from_slice(&((at as u16 * 185) | if at < 2 { 0x2000 } else { 0 }).to_be_bytes());
                            phone.say(&[&front[..20], part].concat());
                        }
                    } else {
                        phone.say(&whole);
                    }
                    let mut room = [0; 5000];
                    let (count, back) = server.recv_from(&mut room).unwrap();
                    assert_eq!(room[..count], data);
                    server.send_to(b"answer", back).unwrap();
                    let (from, back, content, _) = phone.hear();
                    assert_eq!((from, back, &content[4..]), (to, app, &b"answer"[..]));
                }
            }
        }
    }

    #[test]
    fn the_way_to_us_works() {
        let phone = Phone::begin(true);
        let ends = |one: &str, other: &str| [one, other].map(|ip| SocketAddr::new(ip.parse().unwrap(), 0));
        let v4 = (ip::ICMP, ends("10.0.0.2", "8.8.8.8"), 8, 0);
        for (protocol, [app, to], question, answer) in [v4, (ip::ICMP6, ends("fd00::2", "2001:db8::1"), 128, 129)] {
            phone.say(&packet(protocol, app, to, &[question, 0, 0, 0, 1, 2, 3, 4], b"ping"));
            let (from, back, content, _) = phone.hear();
            assert_eq!((from, back, content[0], &content[4..]), (to, app, answer, &b"\x01\x02\x03\x04ping"[..]));
        }
    }

    #[test]
    fn nonsense_does_no_harm() {
        let (phone, own) = Phone::new(false);
        phone.file.set_nonblocking(true).unwrap();
        let mut core = Core::new(settings(&own, false)).unwrap();
        let device = core.device.clone().unwrap();
        // Nobody can reach these.
        let [app, app6, to, to6] = [APP, APP6, "9.9.9.9:80", "[2001:db8::1]:80"].map(|one| one.parse().unwrap());
        let usual = [
            packet(ip::TCP, app, to, &segment(SYN, [99, 0], &[2, 4, 5, 180, 1, 3, 3, 7, 1, 1, 4, 2]), b""),
            packet(ip::TCP, app, to, &segment(ACK, [100, 1], &[]), b"hello"),
            packet(ip::TCP, app6, to6, &segment(SYN, [99, 0], &[2, 4, 5, 180]), b""),
            packet(ip::UDP, app, to, &[0, 13, 0, 0], b"hello"),
            packet(ip::UDP, app6, to6, &[0, 13, 0, 0], b"hello"),
            packet(ip::ICMP, app, to, &[8, 0, 0, 0, 1, 2, 3, 4], b"ping"),
            [&packet(ip::UDP, app, to, &[0, 208, 0, 0], &[1; 200])[..6], &[32, 0], &[1; 212]].concat(),
        ];
        let usual: Vec<_> = usual.iter().map(|packet| &packet[..]).collect();
        nonsense::feed(30_000, &usual, |data| {
            core.now += 1;
            device.now.set(core.now);
            core.packet(&device, data, data.len() % 2 == 0, 0, 0);
            core.hear_streams();
            core.settle_streams();
            while phone.file.recv(&mut [mem::MaybeUninit::uninit(); 100]).is_ok() {}
        });
    }
}
