//! QUIC (RFC 9000), which carries HTTP/3. A library looks after packets, losses and windows. The handshake,
//! the keys (RFC 9001) and the socket are our own, so that a server sees the same client as over TCP.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::{Bytes, BytesMut};
use quinn_proto::crypto::{self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ClientConfig, ConnectError, Connection, ConnectionError, ConnectionHandle, ConnectionId, ConnectionIdGenerator,
    DatagramEvent, Dir, Endpoint, EndpointConfig, Event, NoneTokenStore, RandomConnectionIdGenerator, ReadError, Side,
    StreamId, TransportError, TransportErrorCode, VarInt, WriteError,
};
use ring::aead::quic::{AES_128, AES_256, CHACHA20, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac::{self, HMAC_SHA256};

use crate::browsers;
use crate::config::Carrier;
use crate::handshake::{self, Handshake, Progress};
use crate::hello::{Hello, Wish};
use crate::line::{self, Line};
use crate::pace::Pace;
use crate::sniff::{self, Reader};
use crate::sys::{Batch, Epoll};
use crate::tls::{self, Secret, Suite, TAG};

/// How often something is sent before others have their turn.
const ROUNDS: usize = 8;
/// What is on its way or waits for that: twice as much as the network takes, but at least this and at most that.
pub const LEAST_ROOM: u64 = 256 << 10;
const MOST_ROOM: u64 = 8 << 20;
/// Codes of HTTP/3: everything is done, and nobody needs this request any more.
pub const DONE: u64 = 0x100;
pub const CANCELLED: u64 = 0x10c;
/// The server has not looked at a request.
pub const REJECTED: u64 = 0x10b;
/// Parameters: how long it waits for a sign of life, how many streams it takes at once, and whether
/// active migration is forbidden by the server (RFC 9000 §18.2).
const IDLE: u64 = 1;
const STREAMS: u64 = 8;
const NO_MIGRATION: u64 = 0x0c;

// Keys

/// Hides the first byte of a packet and its number.
struct Cover(HeaderProtectionKey);

impl Cover {
    fn turn(&self, start: usize, packet: &mut [u8], is_hidden: bool) {
        let mask = self.0.new_mask(&packet[start + 4..start + 20]).expect("a sample of 16 bytes");
        // The type of a packet with a long header can be seen.
        let first = mask[0] & if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let size = usize::from((if is_hidden { packet[0] ^ first } else { packet[0] }) & 3) + 1;
        packet[0] ^= first;
        for (byte, mask) in packet[start..start + size].iter_mut().zip(&mask[1..]) {
            *byte ^= mask;
        }
    }
}

impl HeaderKey for Cover {
    fn decrypt(&self, start: usize, packet: &mut [u8]) {
        self.turn(start, packet, true);
    }

    fn encrypt(&self, start: usize, packet: &mut [u8]) {
        self.turn(start, packet, false);
    }

    fn sample_size(&self) -> usize {
        16
    }
}

/// Encrypts packets in one direction.
struct Lock {
    key: LessSafeKey,
    iv: [u8; 12],
    /// How many packets it may encrypt, and how many of the other side may be wrong.
    limits: (u64, u64),
    news: OneThread<Rc<News>>,
}

impl Lock {
    fn nonce(&self, packet: u64) -> Nonce {
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *byte ^= number;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for Lock {
    fn encrypt(&self, packet: u64, data: &mut [u8], head: usize) {
        let (head, body) = data.split_at_mut(head);
        let (body, tag) = body.split_at_mut(body.len() - TAG);
        let made = self.key.seal_in_place_separate_tag(self.nonce(packet), Aad::from(&*head), body);
        tag.copy_from_slice(made.expect("sealing a packet").as_ref());
    }

    fn decrypt(&self, packet: u64, head: &[u8], body: &mut BytesMut) -> Result<(), CryptoError> {
        let news = &self.news.0;
        let plain = self.key.open_in_place(self.nonce(packet), Aad::from(head), body);
        news.is_strange.set(plain.is_err());
        let size = plain.map_err(|_| CryptoError)?.len();
        body.truncate(size);
        news.read.set(news.read.get() + 1);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG
    }

    fn confidentiality_limit(&self) -> u64 {
        self.limits.0
    }

    fn integrity_limit(&self) -> u64 {
        self.limits.1
    }
}

fn cover(suite: &Suite, secret: &Secret) -> Box<dyn HeaderKey> {
    let (mut key, size) = ([0; 32], suite.cipher.key_len());
    suite.expand(secret, "quic hp", &[], &mut key[..size]);
    let way = match suite.id {
        0x1301 => &AES_128,
        0x1302 => &AES_256,
        _ => &CHACHA20,
    };
    Box::new(Cover(HeaderProtectionKey::new(way, &key[..size]).expect("a key of the right size")))
}

fn lock(suite: &Suite, secret: &Secret, news: &Rc<News>) -> Box<dyn PacketKey> {
    let (mut key, mut iv, size) = ([0; 32], [0; 12], suite.cipher.key_len());
    suite.expand(secret, "quic key", &[], &mut key[..size]);
    suite.expand(secret, "quic iv", &[], &mut iv);
    let key = UnboundKey::new(suite.cipher, &key[..size]).expect("a key of the right size");
    let limits = if suite.id == 0x1303 { (u64::MAX, 1 << 36) } else { (1 << 23, 1 << 52) };
    Box::new(Lock { key: LessSafeKey::new(key), iv, limits, news: OneThread(news.clone()) })
}

/// The keys of both directions from the secrets of the client and the server.
fn keys(suite: &Suite, client: &Secret, server: &Secret, news: &Rc<News>) -> Keys {
    Keys {
        header: KeyPair { local: cover(suite, client), remote: cover(suite, server) },
        packet: KeyPair { local: lock(suite, client, news), remote: lock(suite, server, news) },
    }
}

/// The first keys follow from a number that everyone can see.
fn first_keys(id: &[u8], news: &Rc<News>) -> Keys {
    let suite = Suite::find(0x1301).expect("a way that every server knows");
    let secret = suite.extract(&Secret::new(&sniff::SALT), id);
    keys(&suite, &suite.derive(&secret, "client in", &[]), &suite.derive(&secret, "server in", &[]), news)
}

/// The shortest datagram in which a server takes the first packet of a connection.
const LEAST_FIRST: usize = 1200;

/// The first packet of a connection that nobody goes on with, to a server with this name. Whoever looks for names
/// on the way finds this one. All of it is in one packet, as not everyone puts several together. With the names of a
/// real connection, that of the server first, it looks like the start of that one.
pub fn fake(name: &str, theirs: &[u8], ours: &[u8]) -> Result<Vec<u8>> {
    // Chrome-like QUIC transport parameters with randomized GREASE entries and order.
    let salt = crate::handshake::random::<4>()?;
    let mut scid = vec![0x0f, ours.len() as u8];
    scid.extend_from_slice(ours);
    let grease_id = 31 * u64::from(salt[0] % 8) + 27;
    let mut grease_param = vec![(0x40 | (grease_id >> 8)) as u8, grease_id as u8, 0x00];
    if grease_id < 64 {
        grease_param = vec![grease_id as u8, 0x00];
    }
    let grease_ver = [0x11, 0x08, 0x00, 0x00, 0x00, 0x01, salt[1] | 0x0a, salt[2] | 0x0a, salt[3] | 0x0a, 0x0a];
    let mut entries: Vec<&[u8]> = vec![
        &scid,
        b"\x01\x04\x80\x00\x75\x30",
        b"\x03\x02\x45\xc0",
        b"\x04\x04\x80\xf0\x00\x00",
        b"\x05\x04\x80\x60\x00\x00",
        b"\x06\x04\x80\x60\x00\x00",
        b"\x07\x04\x80\x60\x00\x00",
        b"\x08\x02\x40\x64",
        b"\x09\x02\x40\x67",
        b"\x20\x04\x80\x01\x00\x00",
        b"\x6a\xb2\x00",
        &grease_ver,
        &grease_param,
    ];
    for i in (1..entries.len()).rev() {
        let j = usize::from(salt[i % 4]) % (i + 1);
        entries.swap(i, j);
    }
    let parameters: Vec<u8> = entries.into_iter().flat_map(|e| e.iter().copied()).collect();
    let wish = Wish { name: Some(name), protocols: &["h3".to_owned()], is_small: true, is_modest: true };
    let hello = Hello::new(&browsers::quic(), wish, Some(parameters))?.0.write(None)?;

    let mut packet = vec![0xc0, 0, 0, 0, 1, theirs.len() as u8];
    packet.extend_from_slice(theirs);
    packet.push(ours.len() as u8);
    packet.extend_from_slice(ours);
    // There is no token. The length has two bytes, and the number of the packet, which is 0, one.
    let start = packet.len() + 3;
    packet.push(0);
    packet.extend_from_slice(&(0x4000 | (LEAST_FIRST - start) as u16).to_be_bytes());
    packet.push(0);
    let head = packet.len();
    packet.extend_from_slice(&[6, 0]);
    packet.extend_from_slice(&(0x4000 | hello.len() as u16).to_be_bytes());
    packet.extend_from_slice(&hello);
    ensure!(packet.len() + TAG <= LEAST_FIRST, "the name is too long for one packet");
    packet.resize(LEAST_FIRST, 0);
    let keys = first_keys(theirs, &Rc::default());
    keys.packet.local.encrypt(0, &mut packet, head);
    keys.header.local.encrypt(start, &mut packet);
    Ok(packet)
}

/// The names of a connection in its first packet, that of the server first.
pub fn names(packet: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = packet.strip_prefix(&[*packet.first().filter(|first| *first & 0xf0 == 0xc0)?, 0, 0, 0, 1])?;
    let (theirs, rest) = rest.split_first().and_then(|(size, rest)| rest.split_at_checked((*size).into()))?;
    let (ours, _) = rest.split_first().and_then(|(size, rest)| rest.split_at_checked((*size).into()))?;
    (theirs.len() >= 8 && theirs.len() <= 20 && ours.len() <= 20).then_some((theirs, ours))
}

/// Whether a server sends this to a connection that we call so.
pub fn is_for(packet: &[u8], ours: &[u8]) -> bool {
    match packet.first() {
        Some(first) if first & 0x80 == 0 => packet[1..].starts_with(ours),
        _ => packet.get(5).is_some_and(|size| usize::from(*size) == ours.len()) && packet[6..].starts_with(ours),
    }
}

/// Whether a server asks us to begin again, and has seen `id` in what we have sent. `packet` ends with the proof.
fn is_real_retry(id: &[u8], head: &[u8], body: &[u8]) -> bool {
    const KEY: [u8; 16] = *b"\xbe\x0c\x69\x0b\x9f\x66\x57\x5a\x1d\x76\x6b\x54\xe3\x68\xc8\x4e";
    const NONCE: [u8; 12] = *b"\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb";
    let Some((body, tag)) = body.split_last_chunk::<TAG>() else { return false };
    let seen = [&[id.len() as u8], id, head, body].concat();
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &KEY).expect("a key of the right size"));
    key.open_in_place(Nonce::assume_unique_for_key(NONCE), Aad::from(seen), &mut tag.to_owned()).is_ok()
}

/// The library wants a key for something that only servers do.
struct Unused(hmac::Key);

impl crypto::HmacKey for Unused {
    fn sign(&self, data: &[u8], out: &mut [u8]) {
        out.copy_from_slice(hmac::sign(&self.0, data).as_ref());
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        hmac::verify(&self.0, data, signature).map_err(|_| CryptoError)
    }
}

// The handshake

/// The library is made for programs with several threads. This one has only one, so nothing ever gets to
/// another.
struct OneThread<T>(T);

unsafe impl<T> Send for OneThread<T> {}
unsafe impl<T> Sync for OneThread<T> {}

/// What a handshake and its keys tell us, but not the library.
#[derive(Default)]
struct News {
    /// Why it has failed. The server does not get to know so much.
    why: RefCell<Option<anyhow::Error>>,
    /// After so many milliseconds without a word the server forgets the connection. 0 means never.
    idle: Cell<u64>,
    /// How many streams of ours it takes at once.
    streams: Cell<u64>,
    /// How many packets were from the server.
    read: Cell<u64>,
    /// The last one was not, as our keys do not fit. A server that does not know the connection any more, perhaps as
    /// it has started again, can only say something like that.
    is_strange: Cell<bool>,
    /// Whether the server forbade active connection migration (`disable_active_migration`, 0x0c).
    no_migration: Cell<bool>,
}

struct Beginning {
    config: Rc<handshake::Config>,
    news: Rc<News>,
}

impl crypto::ClientConfig for OneThread<Beginning> {
    fn start_session(
        self: Arc<Self>,
        _: u32,
        _: &str,
        parameters: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let mut own = Vec::new();
        parameters.write(&mut own);
        let Beginning { config, news } = &self.0;
        match Handshake::new(config, false, Some(own)) {
            Ok((handshake, hello)) => Ok(Box::new(OneThread(Talk {
                handshake,
                news: news.clone(),
                next: [(hello, None)].into(),
                incoming: Vec::new(),
                suite: None,
                secrets: None,
            }))),
            Err(error) => {
                news.why.replace(Some(error));
                Err(ConnectError::EndpointStopping)
            }
        }
    }
}

/// A handshake whose messages go in packets.
struct Talk {
    handshake: Handshake,
    news: Rc<News>,
    /// Messages for the server, which still go out in the old way, and new keys.
    next: VecDeque<(Vec<u8>, Option<Keys>)>,
    /// The start of a message of the server.
    incoming: Vec<u8>,
    suite: Option<Suite>,
    /// When it is done: what the next keys come from, for us and for the server.
    secrets: Option<(Secret, Secret)>,
}

impl Talk {
    fn hear(&mut self, data: &[u8]) -> Result<()> {
        self.incoming.extend_from_slice(data);
        while let Some(size) = tls::message(&self.incoming)? {
            let rest = self.incoming.split_off(size);
            let message = mem::replace(&mut self.incoming, rest);
            match self.handshake.take(&message)? {
                Progress::More => {}
                Progress::Again(hello) => self.next.push_back((hello, None)),
                Progress::Old(_) => bail!("the server does not know TLS 1.3"),
                Progress::Secrets(suite, client, server) => {
                    ensure!(self.incoming.is_empty(), "something follows the last message without encryption");
                    self.suite = Some(suite);
                    self.next.push_back((Vec::new(), Some(keys(&suite, &client, &server, &self.news))));
                }
                Progress::Done { messages, client, server, .. } => {
                    ensure!(self.incoming.is_empty(), "something follows the last message of the handshake");
                    ensure!(self.handshake.protocol.is_some(), "the server does not say that it speaks HTTP/3");
                    let theirs = self.handshake.parameters.as_deref().unwrap_or_default();
                    self.news.idle.set(parameter(theirs, IDLE));
                    self.news.streams.set(parameter(theirs, STREAMS));
                    self.news.no_migration.set(has_parameter(theirs, NO_MIGRATION));
                    let suite = self.suite.context("there are no keys")?;
                    self.next.push_back((messages, Some(keys(&suite, &client, &server, &self.news))));
                    self.secrets = Some((client, server));
                }
            }
        }
        Ok(())
    }
}

/// The library wants to know whom it talks to, even if only the server in front finds that out.
fn known(address: SocketAddr) -> SocketAddr {
    let example = Ipv4Addr::new(192, 0, 2, 1);
    if address.ip().is_unspecified() { SocketAddr::new(example.into(), address.port()) } else { address }
}

/// One of the parameters of a server. What it does not mention is 0.
fn parameter(parameters: &[u8], wanted: u64) -> u64 {
    let mut rest = Reader(parameters);
    while let (Some(name), Some(size)) = (rest.variable(), rest.length())
        && let Some(value) = rest.take(size)
    {
        if name == wanted {
            return Reader(value).variable().unwrap_or(0);
        }
    }
    0
}

fn has_parameter(parameters: &[u8], wanted: u64) -> bool {
    let mut rest = Reader(parameters);
    while let (Some(name), Some(size)) = (rest.variable(), rest.length())
        && rest.take(size).is_some()
    {
        if name == wanted {
            return true;
        }
    }
    false
}

impl crypto::Session for OneThread<Talk> {
    fn initial_keys(&self, id: &ConnectionId, _: Side) -> Keys {
        first_keys(id, &self.0.news)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.0.secrets.is_none()
    }

    fn read_handshake(&mut self, data: &[u8]) -> Result<bool, TransportError> {
        // What comes later are tickets for another connection.
        if self.is_handshaking()
            && let Err(error) = self.0.hear(data)
        {
            self.0.news.why.replace(Some(error));
            // 40: a handshake that has failed.
            return Err(TransportErrorCode::crypto(40).into());
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(theirs) = &self.0.handshake.parameters else { return Ok(None) };
        Ok(Some(TransportParameters::read(Side::Client, &mut &theirs[..])?))
    }

    fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<Keys> {
        let (message, keys) = self.0.next.pop_front()?;
        out.extend_from_slice(&message);
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let suite = self.0.suite?;
        let (client, server) = self.0.secrets.as_mut()?;
        *client = suite.derive(client, "quic ku", &[]);
        *server = suite.derive(server, "quic ku", &[]);
        Some(KeyPair { local: lock(&suite, client, &self.0.news), remote: lock(&suite, server, &self.0.news) })
    }

    fn is_valid_retry(&self, id: &ConnectionId, head: &[u8], body: &[u8]) -> bool {
        is_real_retry(id, head, body)
    }

    fn export_keying_material(&self, _: &mut [u8], _: &[u8], _: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

// Connections

/// Where reading from a stream has ended.
#[derive(Debug, PartialEq)]
pub enum End {
    /// There may be more now, or later.
    More,
    Later,
    /// The server has said everything, or has ended it before that with a code.
    Done,
    Reset(u64),
    /// This stream is not there any more.
    Gone,
}

/// What has come in for a connection.
pub struct Heard {
    pub size: usize,
    /// Whether something of that is from the server. Others can send something, too, but do not know the keys.
    pub is_real: bool,
    pub is_more: bool,
}

/// A connection over QUIC, which has a line of its own.
pub struct Quic {
    pub line: Line,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    connection: Connection,
    /// How fast it sends, if somebody has said that.
    pub pace: Option<Pace>,
    /// Something was done that may lead to something for the server.
    pub changed: bool,
    /// When the server has said something the last time, and since when it should confirm something.
    heard: Instant,
    owed: Option<Instant>,
    /// When this connection last migrated to a new local socket.
    migrated_at: Option<Instant>,
    /// How long we wait for each other. The server may want less.
    idle: Duration,
    news: Rc<News>,
    emsgsize_count: u8,
    mtu_fallback: Cell<bool>,
    /// The server took what we said for a mix of two connections.
    mixed_up: Cell<bool>,
}

impl Quic {
    /// Says the first words to a server. Whether it takes the connection shows later.
    pub fn open(
        line: Line,
        config: &Rc<handshake::Config>,
        carrier: &Carrier,
        cached: Option<(u64, u16)>,
        now: Instant,
    ) -> Result<Self> {
        let news = Rc::<News>::default();
        let mut own = EndpointConfig::new(Arc::new(Unused(hmac::Key::new(HMAC_SHA256, &[]))));
        // The socket is only for this connection, so what comes in needs no number.
        own.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(0)));
        let mut endpoint = Endpoint::new(Arc::new(own), None, true, None);
        let beginning = OneThread(Beginning { config: config.clone(), news: news.clone() });
        let mut client = ClientConfig::new(Arc::new(beginning));
        client
            .transport_config(carrier.transport_for(cached))
            .token_store(Arc::new(NoneTokenStore))
            .initial_dst_cid_provider(Arc::new(|| RandomConnectionIdGenerator::new(8).generate_cid()));
        let made = endpoint.connect(now, client, known(line.address), "server");
        let (handle, connection) = made.map_err(|error| news.why.take().unwrap_or_else(|| error.into()))?;
        let mut made = Self {
            line,
            endpoint,
            handle,
            pace: Pace::of(&connection, now),
            connection,
            changed: true,
            heard: now,
            owed: None,
            migrated_at: None,
            idle: carrier.idle,
            news,
            emsgsize_count: 0,
            mtu_fallback: Cell::new(false),
            mixed_up: Cell::new(false),
        };
        made.flush(now, &mut Vec::new())?;
        Ok(made)
    }

    /// Whether the server has ended the handshake as if it came from somebody else: it has got the fake name.
    pub fn has_mixed_up(&self) -> bool {
        self.mixed_up.get()
    }

    /// Returns `((own_ip, peer_ip), rtt_ms, mtu)` for caching across connections.
    pub fn stats(&self) -> Option<((IpAddr, IpAddr), u64, u16)> {
        let own = self.line.own_ip()?;
        let rtt = self.connection.rtt().as_millis() as u64;
        let mtu = if self.mtu_fallback.get() { 1200 } else { self.connection.current_mtu() };
        Some(((own, self.line.address.ip()), rtt, mtu))
    }

    /// Has epoll tell when something comes in.
    pub fn watch(&mut self, epoll: &Epoll, data: u64, again: bool) -> io::Result<()> {
        self.line.watch(epoll, data, again)
    }

    /// How many of our streams the server takes at once.
    pub fn streams(&self) -> usize {
        usize::try_from(self.news.streams.get()).unwrap_or(usize::MAX)
    }

    /// How many milliseconds the server waits for a sign of life. 0 means that it does not mind.
    pub fn idle(&self) -> u64 {
        self.news.idle.get()
    }

    /// Reads what has come in.
    pub fn receive(&mut self, batch: &mut Batch, inbox: &mut [u8], now: Instant) -> Result<Heard> {
        let (before, address) = (self.news.read.get(), known(self.line.address));
        let (endpoint, connection) = (&mut self.endpoint, &mut self.connection);
        let mut response_buf = Vec::new();
        let heard = self.line.receive(batch, inbox, now, |datagram| {
            // Sample timestamp immediately after recvmmsg syscall returns to avoid underestimating RTT.
            let rx_now = Instant::now();
            response_buf.clear();
            // Whoever it comes from, the keys tell whether it is from the server.
            let event = endpoint.handle(rx_now, address, None, None, datagram, &mut response_buf);
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
                connection.handle_event(event);
            }
        });
        let (size, is_more) = match heard {
            Ok(heard) => heard,
            Err(error) => {
                // The kernel says it only once. Something may be behind it.
                self.judge(error, now, None)?;
                return Ok(Heard { size: 0, is_real: false, is_more: true });
            }
        };
        self.arrange();
        let is_real = self.news.read.get() != before;
        if is_real {
            (self.heard, self.owed) = (now, None);
        }
        Ok(Heard { size, is_real, is_more })
    }

    /// Has both parts of the library tell each other what is new.
    fn arrange(&mut self) {
        self.changed = true;
        while let Some(event) = self.connection.poll_endpoint_events() {
            if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                self.connection.handle_event(event);
            }
        }
    }

    /// When there is something to do again.
    pub fn deadline(&mut self) -> Option<Instant> {
        let pace = self.pace.as_ref().and_then(|pace| pace.until);
        [self.connection.poll_timeout(), self.line.deadline(), pace].into_iter().flatten().min()
    }

    /// Does what is due.
    pub fn tick(&mut self, now: Instant) {
        self.line.tick(now);
        if !self.connection.is_handshaking() && self.is_late(now) && !self.line.has_place() {
            self.migrate(now);
        }
        if self.connection.poll_timeout().is_some_and(|time| time <= now) {
            self.connection.handle_timeout(now);
            self.arrange();
        }
    }

    pub fn next(&mut self) -> Option<Event> {
        self.connection.poll()
    }

    /// Sends what is ready, as far as the kernel takes it. Returns whether there may be more when the others
    /// have had their turn. `room` is for datagrams while they are put together.
    pub fn flush(&mut self, now: Instant, room: &mut Vec<u8>) -> Result<bool> {
        let is_more = self.send_ready(now, room)?;
        self.owed = self.is_waiting().then(|| self.owed.unwrap_or(now));
        Ok(is_more)
    }

    /// Whether the server has to confirm something. The library then has a clock for sending it again. Otherwise there
    /// is only the one for the end of the whole connection.
    fn is_waiting(&mut self) -> bool {
        let theirs = self.news.idle.get();
        let idle = if theirs == 0 { self.idle } else { self.idle.min(Duration::from_millis(theirs)) };
        // A packet that comes twice counts here, but not there.
        self.connection.poll_timeout().is_some_and(|at| at + Duration::from_secs(1) < self.heard + idle)
    }

    fn send_ready(&mut self, now: Instant, room: &mut Vec<u8>) -> Result<bool> {
        self.changed = false;
        if !self.line.flush(now).or_else(|error| self.judge(error, now, None).map(|()| true))? {
            return Ok(false);
        }
        // What was sent stays here until the server has confirmed it.
        let window = self.connection.congestion_state().window();
        self.connection.set_send_window((2 * window).clamp(LEAST_ROOM, MOST_ROOM));
        for _ in 0..ROUNDS {
            room.clear();
            let mut most = self.line.joined();
            if let Some(pace) = &mut self.pace {
                most = most.min(pace.count(now, self.connection.current_mtu().into()));
                if most == 0 {
                    return Ok(false);
                }
            }
            let Some(made) = self.connection.poll_transmit(now, most, room) else { return Ok(false) };
            if let Some(pace) = &mut self.pace {
                pace.sent(made.size);
            }
            let each = made.segment_size.unwrap_or(made.size);
            let sent = self.line.send(&room[..made.size], each, now);
            if !sent.or_else(|error| self.judge(error, now, Some(each)).map(|()| true))? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Migrates an established QUIC connection to a fresh local UDP socket (RFC 9000 §9) and pings
    /// the peer so path validation starts immediately.
    pub fn migrate(&mut self, now: Instant) -> bool {
        if self.connection.is_handshaking() || self.news.no_migration.get() {
            return false;
        }
        if self.migrated_at.is_some_and(|at| now.saturating_duration_since(at) < Duration::from_secs(2)) {
            return false;
        }
        if matches!(self.line.migrate(), Ok(true)) {
            self.migrated_at = Some(now);
            self.connection.ping();
            self.changed = true;
            crate::note!(Info, "QUIC connection to {} migrated to a new local address", self.line.address);
            return true;
        }
        false
    }

    /// Whether the connection can go on after this error of its line. Then something is lost, but nothing more.
    fn judge(&mut self, error: io::Error, now: Instant, sent_each: Option<usize>) -> Result<()> {
        if error.raw_os_error() == Some(libc::EMSGSIZE) {
            if is_mtu_probe_emsgsize(sent_each, self.connection.current_mtu()) {
                return Ok(());
            }
            self.line.disable_cuts();
            self.emsgsize_count = self.emsgsize_count.saturating_add(1);
            if self.emsgsize_count >= 2 {
                self.line.clear_dontfrag();
                self.mtu_fallback.set(true);
            }
            return Ok(());
        }
        let is_established = !self.connection.is_handshaking();
        if line::is_harmless(&error, &self.line, is_established) {
            return Ok(());
        }
        if is_established && line::is_network_error(&error) && !self.line.has_place() && self.migrate(now) {
            return Ok(());
        }
        Err(error.into())
    }

    /// The error that the kernel has kept for this socket, unless the connection can go on after it.
    pub fn check(&mut self) -> Result<()> {
        self.line.check().or_else(|error| self.judge(error, Instant::now(), None))
    }

    /// Why the connection has ended.
    pub fn explain(&self, reason: ConnectionError) -> anyhow::Error {
        if let Some(why) = self.news.why.take() {
            return why;
        }
        // PROTOCOL_VIOLATION, or an alert about an unknown name.
        if is_mixed_up(&reason) {
            self.mixed_up.set(true);
        }
        match reason {
            ConnectionError::TimedOut => anyhow!("the server does not answer any more"),
            ConnectionError::Reset => anyhow!("the server does not know this connection any more"),
            ConnectionError::VersionMismatch => anyhow!("the server speaks another version of QUIC"),
            ConnectionError::ConnectionClosed(close) => match u64::from(close.error_code) {
                0 => anyhow!("the server has closed the connection"),
                2 => anyhow!("the server refuses the connection"),
                code @ 0x100..=0x1ff => tls::alert(&[2, code as u8]),
                code => anyhow!("the server ends the connection: code {code} of QUIC"),
            },
            ConnectionError::ApplicationClosed(close) => match u64::from(close.error_code) {
                DONE => anyhow!("the server has closed the connection"),
                code => anyhow!("the server ends the connection: code {code:#x} of HTTP/3"),
            },
            reason => anyhow!("{reason}"),
        }
    }

    /// Tells the server that this is the end.
    pub fn say_goodbye(&mut self, now: Instant) {
        self.connection.close(now, code(DONE), Bytes::new());
        let _ = self.flush(now, &mut Vec::new());
    }

    /// Whether the server confirms nothing, so that the library is about to ask it again. That question is so small that
    /// somebody who does not know the connection any more says nothing.
    pub fn is_late(&mut self, now: Instant) -> bool {
        self.owed.is_some_and(|since| now >= since + self.usual())
            && self.connection.poll_timeout().is_some_and(|at| at <= now)
    }

    /// Asks the server for a sign of life.
    pub fn ping(&mut self) {
        self.connection.ping();
        self.changed = true;
    }

    /// From when on it is strange that the server has not confirmed what it got. It does so at once, but in mobile
    /// networks something may take a while now and then.
    pub fn doubt(&self) -> Option<Instant> {
        let patience = Duration::from_millis(if self.news.is_strange.get() { 50 } else { 1000 });
        Some(self.owed? + patience + 2 * self.usual())
    }

    /// How long it usually takes until something is confirmed. An outage may have made that much too long.
    fn usual(&self) -> Duration {
        self.connection.rtt().min(Duration::from_secs(1))
    }

    /// How many milliseconds a server that can be reached needs at most to say that it still knows the connection.
    pub fn patience(&mut self, now: Instant) -> u64 {
        if self.news.is_strange.get() {
            return self.answer().max(400);
        }
        // What is lost may be in the way of anything new until the library sends it again.
        let next = self.connection.poll_timeout().map_or(Duration::ZERO, |at| at.saturating_duration_since(now));
        (next.as_millis() as u64 + self.answer()).max(1500)
    }

    /// How many milliseconds an answer takes at most, if nothing gets lost.
    pub fn answer(&self) -> u64 {
        3 * self.connection.rtt().as_millis() as u64
    }

    /// How much the server may send on all streams together before we have read it.
    pub fn allow(&mut self, window: u64) {
        self.connection.set_receive_window(code(window));
        self.changed = true;
    }

    // Streams

    /// Opens a stream if the server allows one more.
    pub fn open_stream(&mut self, dir: Dir) -> Option<StreamId> {
        self.connection.streams().open(dir)
    }

    /// A stream that the server has opened.
    pub fn accept(&mut self) -> Option<StreamId> {
        self.connection.streams().accept(Dir::Uni)
    }

    /// This stream goes before all others.
    pub fn hurry(&mut self, id: StreamId) {
        let _ = self.connection.send_stream(id).set_priority(1);
    }

    /// Takes at most this much of what has come in on a stream.
    pub fn read(&mut self, id: StreamId, mut most: usize, parts: &mut Vec<Bytes>) -> End {
        self.changed = true;
        let mut stream = self.connection.recv_stream(id);
        let Ok(mut chunks) = stream.read(true) else { return End::Gone };
        let end = loop {
            if most == 0 {
                break End::More;
            }
            match chunks.next(most) {
                Ok(Some(chunk)) => {
                    most -= chunk.bytes.len();
                    parts.push(chunk.bytes);
                }
                Ok(None) => break End::Done,
                Err(ReadError::Blocked) => break End::Later,
                Err(ReadError::Reset(code)) => break End::Reset(code.into()),
            }
        };
        let _ = chunks.finalize();
        end
    }

    /// Takes as much of `data` as there is room for. Returns whether that was all, or nobody wants the rest.
    pub fn write(&mut self, id: StreamId, data: &mut Bytes) -> bool {
        self.changed = true;
        let mut stream = self.connection.send_stream(id);
        while !data.is_empty() {
            match stream.write_chunks(std::slice::from_mut(data)) {
                Ok(_) => {}
                Err(WriteError::Blocked) => return false,
                Err(_) => *data = Bytes::new(),
            }
        }
        true
    }

    /// Nothing more follows on a stream.
    pub fn finish(&mut self, id: StreamId) {
        self.changed = true;
        let _ = self.connection.send_stream(id).finish();
    }

    /// Sends nothing more on a stream, not even what has not gone out yet.
    pub fn reset(&mut self, id: StreamId, reason: u64) {
        self.changed = true;
        let _ = self.connection.send_stream(id).reset(code(reason));
    }

    /// Tells the server that nobody listens to a stream.
    pub fn stop(&mut self, id: StreamId, reason: u64) {
        self.changed = true;
        let _ = self.connection.recv_stream(id).stop(code(reason));
    }
}

fn code(number: u64) -> VarInt {
    VarInt::from_u64(number).unwrap_or(VarInt::MAX)
}

/// Whether the server closed the connection with PROTOCOL_VIOLATION or an unknown-name TLS alert.
fn is_mixed_up(reason: &ConnectionError) -> bool {
    matches!(reason, ConnectionError::ConnectionClosed(close) if matches!(u64::from(close.error_code), 0x0a | 0x170))
}

/// Whether an `EMSGSIZE` came from a PLPMTUD probe packet (or async ICMP error without a known normal send size).
fn is_mtu_probe_emsgsize(sent_each: Option<usize>, current_mtu: u16) -> bool {
    sent_each.is_none_or(|size| size > usize::from(current_mtu))
}

/// The examples of RFC 9001, A.
#[cfg(test)]
mod tests {
    use super::*;

    const ID: &[u8] = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u32> = text.chars().filter_map(|letter| letter.to_digit(16)).collect();
        digits.chunks(2).map(|pair| (pair[0] << 4 | pair[1]) as u8).collect()
    }

    /// Encrypts a packet whose number is at `start`.
    fn close(
        cover: &dyn HeaderKey,
        lock: &dyn PacketKey,
        (number, start): (u64, usize),
        head: &[u8],
        body: &[u8],
    ) -> Vec<u8> {
        let mut packet = [head, body, &[0; TAG]].concat();
        lock.encrypt(number, &mut packet, head.len());
        cover.encrypt(start, &mut packet);
        packet
    }

    #[test]
    fn everyone_finds_the_first_keys() {
        let head = hex("c1000000010008f067a5502a4262b50040750001");
        let body = hex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e
             00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304",
        );
        let packet = hex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5e
             de4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d
             06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee",
        );
        let keys = first_keys(ID, &Rc::default());
        // Both directions work in the same way, so the server's keys can also close its packet.
        assert_eq!(close(&*keys.header.remote, &*keys.packet.remote, (1, 18), &head, &body), packet);
        let mut open = packet.clone();
        keys.header.remote.decrypt(18, &mut open);
        let (first, rest) = open.split_at(head.len());
        assert_eq!(first, head);
        let mut rest = BytesMut::from(rest);
        keys.packet.remote.decrypt(1, first, &mut rest).unwrap();
        assert_eq!(rest, body);
        assert!(keys.packet.remote.decrypt(2, first, &mut BytesMut::from(&packet[20..])).is_err());

        // A packet of the client begins like this after it was closed.
        let hello =
            hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c0000041301130201
             0000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d00170018001000070005
             04616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1
             5d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001
             003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806
             048000ffff");
        let body = [hello, vec![0; 1162]].concat();
        let head = hex("c300000001088394c8f03e5157080000449e00000002");
        let packet = close(&*keys.header.local, &*keys.packet.local, (2, 18), &head, &body[..1162]);
        assert_eq!(packet[..38], hex("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9b"));
    }

    #[test]
    fn a_fake_tells_its_name() {
        let packet = fake("www.example.com", b"12345678", b"abc").unwrap();
        assert_eq!(names(&packet), Some((&b"12345678"[..], &b"abc"[..])));
        assert!(is_for(&packet, b"12345678") && !is_for(&packet, b"1234567") && is_for(b"\x40abcd", b"abc"));
        assert_eq!(packet.len(), LEAST_FIRST);
        assert!(sniff::is_quic(&packet));
        let found = sniff::Quic::default().add(&packet);
        assert!(matches!(found, sniff::Found::Name(name) if *name == *"www.example.com"));
        assert_ne!(packet, fake("www.example.com", b"12345678", b"abc").unwrap());
        // The longest name that there is.
        let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!((longest.len(), fake(&longest, &[1; 20], &[2; 8]).unwrap().len()), (253, LEAST_FIRST));
    }

    #[test]
    fn chacha_hides_short_packets() {
        let suite = Suite::find(0x1303).unwrap();
        let secret = Secret::new(&hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"));
        let (cover, lock) = (cover(&suite, &secret), lock(&suite, &secret, &Rc::default()));
        let packet = close(&*cover, &*lock, (654_360_564, 1), &hex("4200bff4"), &[1]);
        assert_eq!(packet, hex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb"));
        let mut open = packet.clone();
        cover.decrypt(1, &mut open);
        assert_eq!(open[..4], hex("4200bff4"));
    }

    #[test]
    fn a_server_may_ask_to_begin_again() {
        let packet = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
        for cut in [0, 1, 15, 20] {
            assert!(is_real_retry(ID, &packet[..cut], &packet[cut..]));
        }
        assert!(!is_real_retry(&ID[1..], &packet[..15], &packet[15..]));
        assert!(!is_real_retry(ID, &packet[..15], &packet[25..]));
    }

    #[test]
    fn the_patience_of_a_server_is_known() {
        // Something else, 30 seconds, and something else again.
        let theirs = b"\x04\x04\x80\x0f\x00\x00\x01\x04\x80\x00\x75\x30\x08\x02\x40\x64\x03\x02\x45\xac";
        assert_eq!((parameter(theirs, IDLE), parameter(theirs, STREAMS), parameter(theirs, 9)), (30_000, 100, 0));
        assert_eq!((parameter(b"\x01\x04\x80\x00", IDLE), parameter(b"", IDLE)), (0, 0));
    }

    #[test]
    fn emsgsize_on_mtu_probe_does_not_trigger_fragmentation_fallback() {
        assert!(is_mtu_probe_emsgsize(Some(1452), 1400));
        assert!(is_mtu_probe_emsgsize(None, 1400));
        assert!(!is_mtu_probe_emsgsize(Some(1400), 1400));
        assert!(!is_mtu_probe_emsgsize(Some(1200), 1400));
    }

    #[test]
    fn mixed_up_only_matches_protocol_violation_or_unknown_name() {
        let closed = |code: TransportErrorCode| {
            ConnectionError::ConnectionClosed(quinn_proto::ConnectionClose {
                error_code: code,
                frame_type: None,
                reason: Bytes::new(),
            })
        };
        assert!(is_mixed_up(&closed(TransportErrorCode::PROTOCOL_VIOLATION)));
        assert!(is_mixed_up(&closed(TransportErrorCode::crypto(0x70))));
        assert!(!is_mixed_up(&closed(TransportErrorCode::crypto(0x2a))));
        assert!(!is_mixed_up(&closed(TransportErrorCode::NO_ERROR)));
        assert!(!is_mixed_up(&ConnectionError::TimedOut));
        assert!(!is_mixed_up(&ConnectionError::Reset));
    }
}
