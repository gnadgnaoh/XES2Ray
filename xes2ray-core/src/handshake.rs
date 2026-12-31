//! The handshake of TLS 1.3 (RFC 8446) for a client that looks like a browser, because servers and everyone on
//! the way should see nothing unusual. It can also ask for REALITY: then the server proves with a certificate
//! made for this connection that it knows a secret, and shows others the site of someone else.

use std::cell::{Cell, RefCell};
use std::env;
use std::io::Read;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use brotli_decompressor::Decompressor;
use miniz_oxide::inflate::decompress_to_vec_zlib_with_limit;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{self, SHA256};
use ring::hmac::{self, HMAC_SHA256, HMAC_SHA512};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use ruzstd::decoding::StreamingDecoder;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use crate::browsers::Look;
use crate::ech::{Key, Lock};
use crate::hello::{COOKIE, HIDDEN, Hello, PARAMETERS, PROTOCOLS, SHARES, Shares, TICKET, VERSIONS, Wish};
use crate::hello::{exchange, sized};
use crate::old::Old;
use crate::sniff::Reader;
use crate::sys;
use crate::tls::{self, Half, Keys, Secret, Suite};

/// Settings of the protocol, with their new number and the one before.
const SETTINGS: u16 = 0x44cd;
const OLD_SETTINGS: u16 = 0x4469;

// Messages.
const ENCRYPTED_EXTENSIONS: u8 = 8;
const CERTIFICATE: u8 = 11;
const CERTIFICATE_REQUEST: u8 = 13;
const CERTIFICATE_VERIFY: u8 = 15;
const FINISHED: u8 = 20;
const COMPRESSED_CERTIFICATE: u8 = 25;
/// Stands for the first hello if there is a second one.
const HASH: u8 = 254;

/// The `random` of a server that wants another hello: the SHA-256 of "HelloRetryRequest".
const AGAIN: [u8; 32] = *b"\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c";

/// Where the session id is in a hello.
const SESSION: usize = 39;
/// Where a server shows that it has found the hello inside: the last bytes of its `random`.
const SIGN: usize = 4 + 2 + 24;
/// The version of Xray that REALITY tells the server.
const XRAY: [u8; 3] = [26, 12, 22];

/// The largest list of certificates.
const LONGEST: usize = 64 << 10;
/// Tickets that are kept, and how long (in milliseconds) it is remembered that certificates are right.
const TICKETS: usize = 4;
const TRUSTED: u64 = 3_600_000;

/// How the server shows who it is.
pub enum Trust {
    /// With a certificate for one of these names. With `pins` it must have such a SHA-256, or come from an
    /// authority that has.
    Names {
        names: Vec<String>,
        pins: Vec<[u8; 32]>,
        /// Certificates that only this server needs: authorities, or its own one.
        own: Vec<CertificateDer<'static>>,
        /// Nobody else counts.
        only_own: bool,
    },
    Reality {
        key: [u8; 32],
        id: [u8; 8],
        /// The server also proves something that nobody can imitate later. This is its key.
        proof: Option<Box<EncodedVerifyingKey<MlDsa65>>>,
    },
}

/// Hides the name of the server (ECH). There may be no key for that yet.
#[derive(Default)]
pub struct Cover(RefCell<Option<Key>>);

impl Cover {
    pub fn new(list: &[u8]) -> Result<Self> {
        Ok(Self(RefCell::new(Some(Key::find(list)?))))
    }

    /// Takes the list that the server has told.
    pub fn learn(&self, list: &[u8]) -> Result<()> {
        *self.0.borrow_mut() = Some(Key::find(list)?);
        Ok(())
    }
}

/// Everything about handshakes with one server.
pub struct Config {
    /// The name that the server gets to hear. An address stays unsaid.
    name: Option<String>,
    trust: Trust,
    protocols: Vec<String>,
    /// Whom this program looks like.
    pub look: Look,
    /// Whether TLS session tickets are reused on subsequent connections.
    pub resumes: bool,
    /// The oldest version that is good enough.
    least: u16,
    pub cover: Option<Cover>,
    memory: RefCell<Memory>,
    /// A server has shown something that we do not understand, perhaps because our hello promises that. Since
    /// then it promises less.
    modest: Cell<bool>,
}

#[derive(Default)]
struct Memory {
    tickets: Vec<Ticket>,
    /// The hash of certificates that were right, and until when that counts.
    trusted: Option<([u8; 32], u64)>,
}

/// With this the next handshake is shorter.
pub struct Ticket {
    pub suite: Suite,
    pub secret: Secret,
    pub ticket: Vec<u8>,
    pub added: u32,
    pub since: u64,
    until: u64,
}

pub fn random<const SIZE: usize>() -> Result<[u8; SIZE]> {
    let mut out = [0; SIZE];
    SystemRandom::new().fill(&mut out).ok().context("no random numbers")?;
    Ok(out)
}

impl Config {
    pub fn new(name: &str, trust: Trust, protocols: Vec<String>, look: Look) -> Self {
        let name = Some(name.trim_end_matches('.').to_owned())
            .filter(|name| name.parse::<IpAddr>().is_err() && !name.is_empty());
        let (memory, modest) = (RefCell::default(), Cell::default());
        Self { name, trust, protocols, look, resumes: true, least: 0x0303, cover: None, memory, modest }
    }

    pub fn with(mut self, least: u16, cover: Option<Cover>) -> Self {
        (self.least, self.cover) = (least, cover);
        self
    }

    pub fn with_resumption(mut self, resumes: bool) -> Self {
        self.resumes = resumes;
        self
    }

    /// The name that the server gets to hear.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn is_reality(&self) -> bool {
        matches!(self.trust, Trust::Reality { .. })
    }

    /// The server has sent a ticket.
    pub fn remember(&self, suite: &Suite, secret: &Secret, message: &[u8]) {
        let mut all = Reader(message);
        let mut read = || {
            let (life, added) = (all.number(4)?, all.number(4)?);
            let (nonce, ticket) = (all.sized(1)?, all.sized(2)?);
            let now = sys::time();
            let until = now + (life as u64).min(604_800) * 1000;
            let secret = suite.derive(secret, "resumption", nonce);
            Some(Ticket { suite: *suite, secret, ticket: ticket.to_vec(), added: added as u32, since: now, until })
        };
        if let Some(ticket) = read().filter(|ticket| !ticket.ticket.is_empty() && ticket.ticket.len() < 2048) {
            let mut memory = self.memory.borrow_mut();
            if memory.tickets.len() == TICKETS {
                memory.tickets.remove(0);
            }
            memory.tickets.push(ticket);
        }
    }

    /// A ticket that was never used. Someone else could recognise it otherwise.
    fn ticket(&self) -> Option<Ticket> {
        let now = sys::time();
        let mut memory = self.memory.borrow_mut();
        memory.tickets.retain(|ticket| now < ticket.until);
        memory.tickets.pop()
    }

    /// Something was wrong. The next connection begins without anything old.
    pub fn forget(&self) {
        *self.memory.borrow_mut() = Memory::default();
    }

    /// Whether these certificates show that this is the right server, or if it is not, the one with the name
    /// `other`.
    pub fn check(&self, chain: &[CertificateDer], other: Option<&str>) -> Result<()> {
        let Trust::Names { names, pins, own, only_own } = &self.trust else {
            bail!("the server shows something unexpected");
        };
        let other = other.map(|name| vec![name.to_owned()]);
        let (is_other, names) = (other.is_some(), other.as_ref().unwrap_or(names));
        let mut seen = digest::Context::new(&SHA256);
        for certificate in chain {
            seen.update(&(certificate.len() as u32).to_be_bytes());
            seen.update(certificate);
        }
        let seen: [u8; 32] = seen.finish().as_ref().try_into()?;
        let now = sys::time();
        if !is_other && self.memory.borrow().trusted.is_some_and(|(known, until)| known == seen && now < until) {
            return Ok(());
        }
        let leaf = chain.first().context("the server shows no certificate")?;
        let is_pinned = |certificate: &CertificateDer| {
            let hash = digest::digest(&SHA256, certificate);
            pins.iter().any(|pin| pin == hash.as_ref())
        };
        if is_other || !is_pinned(leaf) {
            let authority = chain[1..].iter().find(|certificate| is_pinned(certificate));
            let mut anchors = match authority {
                Some(authority) => vec![anchor_from_trusted_cert(authority).map_err(explain)?.to_owned()],
                None if *only_own => Vec::new(),
                None if pins.is_empty() || is_other => roots(chain)?,
                None => bail!("the server shows another certificate than the expected one"),
            };
            let own = if authority.is_none() { &own[..] } else { &[] };
            for certificate in own {
                anchors.push(anchor_from_trusted_cert(certificate).map_err(explain)?.to_owned());
            }
            let certificate = EndEntityCert::try_from(leaf).map_err(explain)?;
            let result = certificate.verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &anchors,
                &chain[1..],
                UnixTime::now(),
                KeyUsage::server_auth(),
                None,
                None,
            );
            match result {
                // It vouches for itself. Everything but this was looked at before.
                Err(webpki::Error::CaUsedAsEndEntity | webpki::Error::UnknownIssuer) if own.contains(leaf) => {}
                result => drop(result.map_err(explain)?),
            }
            let fits = |name: &String| {
                ServerName::try_from(name.as_str())
                    .is_ok_and(|name| certificate.verify_is_valid_for_subject_name(&name).is_ok())
            };
            ensure!(names.iter().any(fits), "the certificate of the server is not for {}", names.join(", "));
        }
        if !is_other {
            self.memory.borrow_mut().trusted = Some((seen, now + TRUSTED));
        }
        Ok(())
    }
}

/// The certificates in a file.
pub fn authorities(text: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let all =
        CertificateDer::pem_slice_iter(text).collect::<Result<Vec<_>, _>>().map_err(|error| anyhow!("{error}"))?;
    for certificate in &all {
        anchor_from_trusted_cert(certificate).map_err(explain)?;
    }
    Ok(all)
}

/// Unpacks certificates.
fn unpack(way: usize, size: usize, packed: &[u8]) -> Result<Vec<u8>> {
    ensure!(size <= LONGEST, "the certificates are too long");
    let mut plain = Vec::with_capacity(size);
    let mut read = |from: &mut dyn Read| from.take(size as u64 + 1).read_to_end(&mut plain).map(|_| ());
    let result = match way {
        1 => decompress_to_vec_zlib_with_limit(packed, size).map(|all| plain = all).map_err(|error| anyhow!("{error}")),
        2 => read(&mut Decompressor::new(packed, 4096)).map_err(Into::into),
        3 => match StreamingDecoder::new(packed) {
            Ok(mut decoder) => read(&mut decoder).map_err(Into::into),
            Err(error) => Err(anyhow!("{error}")),
        },
        _ => bail!("the certificates are packed in an unknown way"),
    };
    result.context("unpacking the certificates")?;
    ensure!(plain.len() == size, "the certificates are packed in a wrong way");
    Ok(plain)
}

pub fn explain(error: webpki::Error) -> anyhow::Error {
    let text = match &error {
        webpki::Error::UnknownIssuer => "nobody that this phone trusts has signed it",
        webpki::Error::CertExpired { .. } => "it is not valid any more, or the clock of this phone is wrong",
        webpki::Error::CertNotValidYet { .. } => "it is not valid yet, or the clock of this phone is wrong",
        _ => return anyhow!("the certificate of the server is wrong: {error}"),
    };
    anyhow!("the certificate of the server is wrong: {text}")
}

/// The authorities that this phone trusts, as far as they are mentioned in `chain`. They are read each time,
/// because that is seldom, and they need much memory.
fn roots(chain: &[CertificateDer]) -> Result<Vec<TrustAnchor<'static>>> {
    let (mut found, mut count) = (Vec::new(), 0);
    let mut add = |file: &std::path::Path| {
        for certificate in CertificateDer::pem_file_iter(file).into_iter().flatten().flatten() {
            count += 1;
            if let Ok(anchor) = anchor_from_trusted_cert(&certificate) {
                let subject: &[u8] = &anchor.subject;
                if !subject.is_empty()
                    && chain.iter().any(|known| known.windows(subject.len()).any(|part| part == subject))
                {
                    found.push(anchor.to_owned());
                }
            }
        }
        count
    };
    // For tests, as in other programs.
    if let Some(file) = env::var_os("SSL_CERT_FILE") {
        add(file.as_ref());
        return Ok(found);
    }
    for place in ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"] {
        let files: Vec<_> = std::fs::read_dir(place).into_iter().flatten().flatten().collect();
        if files.iter().map(|file| add(&file.path())).last().is_some_and(|count| count > 0) {
            return Ok(found);
        }
    }
    ensure!(add("/etc/ssl/certs/ca-certificates.crt".as_ref()) > 0, "this phone does not tell whom it trusts");
    Ok(found)
}

/// Asks a REALITY server for the real thing: hides in the session id that we know its key. Returns the secret
/// that only the two of us have.
fn hide(hello: &mut [u8], own: [u8; 32], key: &[u8; 32], id: &[u8; 8]) -> Result<[u8; 32]> {
    let shared = exchange(own, key)?;
    let secret = hmac::sign(&hmac::Key::new(HMAC_SHA256, &hello[6..26]), &shared);
    let secret = hmac::sign(&hmac::Key::new(HMAC_SHA256, secret.as_ref()), b"REALITY\x01");
    let secret: [u8; 32] = secret.as_ref().try_into()?;
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32;
    let mut session = [&XRAY[..], &[0], &time.to_be_bytes(), id].concat();
    let nonce = Nonce::try_assume_unique_for_key(&hello[26..38]).ok().context("a nonce of a wrong size")?;
    hello[SESSION..SESSION + 32].fill(0);
    let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &secret).ok().context("a key of a wrong size")?);
    cipher.seal_in_place_append_tag(nonce, Aad::from(&*hello), &mut session).ok().context("sealing")?;
    hello[SESSION..SESSION + 32].copy_from_slice(&session);
    Ok(secret)
}

/// What the first extension of a certificate holds.
fn first_extension(certificate: &[u8]) -> Option<&[u8]> {
    fn next<'a>(all: &mut Reader<'a>) -> Option<(u8, &'a [u8])> {
        let kind = all.number(1)? as u8;
        let size = match all.number(1)? {
            size @ 0..=0x7f => size,
            size @ 0x81..=0x83 => all.number(size - 0x80)?,
            _ => return None,
        };
        Some((kind, all.take(size)?))
    }
    let (_, certificate) = next(&mut Reader(certificate))?;
    let mut parts = Reader(next(&mut Reader(certificate))?.1);
    let extensions = std::iter::from_fn(|| next(&mut parts)).find(|(kind, _)| *kind == 0xa3)?.1;
    let mut first = Reader(next(&mut Reader(next(&mut Reader(extensions))?.1))?.1);
    std::iter::from_fn(|| next(&mut first)).find(|(kind, _)| *kind == 4).map(|(_, content)| content)
}

/// The key in a certificate if it is one of Ed25519.
fn ed25519_key(certificate: &[u8]) -> Option<&[u8]> {
    let head = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    let at = certificate.windows(head.len()).position(|part| part == head)?;
    certificate.get(at + head.len()..at + head.len() + 32)
}

/// What comes next from the server.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wait {
    Hello,
    Extensions,
    Certificate,
    Proof,
    Finished,
    Nothing,
}

/// What follows from a message of the server.
pub enum Progress {
    More,
    /// The server wants another hello.
    Again(Vec<u8>),
    /// From now on everything is encrypted with keys from these secrets: ours, and the server's.
    Secrets(Suite, Secret, Secret),
    /// The server knows only TLS 1.2, which goes on in another way.
    Old(Box<Old>),
    /// It is done. These messages are for the server, still with the old keys, and then there are new ones.
    Done {
        messages: Vec<u8>,
        client: Secret,
        server: Secret,
        tickets: Secret,
    },
}

/// The messages of a handshake, whatever carries them.
pub struct Handshake {
    config: Rc<Config>,
    wait: Wait,
    hello: Hello,
    shares: Shares,
    /// The first message, and once it is known how to hash them, all of them.
    first: Vec<u8>,
    seen: Option<digest::Context>,
    is_second: bool,
    suite: Option<Suite>,
    /// The secret of the handshake, and those of both sides that follow from it.
    secret: Option<Secret>,
    client: Option<Secret>,
    server: Option<Secret>,
    /// The one of REALITY, and what else it has to prove: both hellos.
    hidden: Option<[u8; 32]>,
    proven: Vec<u8>,
    /// Whether the server has found the hello that is inside the other one, if there is one.
    found: Option<bool>,
    /// What it says instead: newer keys.
    newer: Option<Vec<u8>>,
    certificate: Vec<u8>,
    /// The server wants a certificate of us.
    asked: bool,
    /// It takes settings during the handshake, under this number.
    settings: Option<u16>,
    pub protocol: Option<String>,
    /// What the server says about QUIC.
    pub parameters: Option<Vec<u8>>,
}

fn extensions<'a>(mut all: Reader<'a>) -> impl Iterator<Item = (u16, &'a [u8])> {
    std::iter::from_fn(move || Some((all.number(2)? as u16, all.sized(2)?)))
}

impl Handshake {
    /// Begins, and returns the first message.
    pub fn new(config: &Rc<Config>, small: bool, parameters: Option<Vec<u8>>) -> Result<(Self, Vec<u8>)> {
        Self::new_with_alpn(config, small, parameters, None)
    }

    pub fn new_with_alpn(
        config: &Rc<Config>,
        small: bool,
        parameters: Option<Vec<u8>>,
        alpn: Option<&[String]>,
    ) -> Result<(Self, Vec<u8>)> {
        let is_quic = parameters.is_some();
        // Whoever hides the name shows another one.
        let key = config.cover.as_ref().map(|cover| cover.0.borrow().clone().context("the key for ECH is not known"));
        let key = key.transpose()?;
        let wish = Wish {
            name: key.as_ref().map(|key| &key.name[..]).or(config.name()),
            protocols: alpn.unwrap_or(&config.protocols),
            // A server with REALITY takes nobody without the hybrid.
            is_small: small && !config.is_reality(),
            is_modest: config.modest.get(),
        };
        let (mut hello, shares) = Hello::new(&config.look, wish, parameters)?;
        if let Some(key) = key {
            hello.lock = Some(Box::new(Lock::new(key, config.name())?));
        } else if !config.is_reality() && !is_quic && config.resumes && config.look.resumes() {
            hello.ticket = config.ticket();
        }
        let mut first = hello.write(None)?;
        let mut hidden = None;
        if let Trust::Reality { key, id, .. } = &config.trust {
            hidden = Some(hide(&mut first, shares.plain, key, id)?);
            hello.session = first[SESSION..SESSION + 32].to_vec();
        }
        let made = Self {
            config: config.clone(),
            wait: Wait::Hello,
            hello,
            shares,
            first: first.clone(),
            seen: None,
            is_second: false,
            suite: None,
            secret: None,
            client: None,
            server: None,
            hidden,
            proven: Vec::new(),
            found: None,
            newer: None,
            certificate: Vec::new(),
            asked: false,
            settings: None,
            protocol: None,
            parameters: None,
        };
        Ok((made, first))
    }

    /// The hash of everything until now.
    fn so_far(&self) -> Result<digest::Digest> {
        Ok(self.seen.clone().context("there is nothing yet")?.finish())
    }

    fn see(&mut self, message: &[u8]) {
        if let Some(seen) = &mut self.seen {
            seen.update(message);
        }
    }

    /// Takes a complete message of the server.
    pub fn take(&mut self, message: &[u8]) -> Result<Progress> {
        let shows_itself = matches!(self.wait, Wait::Certificate | Wait::Proof);
        let result = self.hear(message);
        if shows_itself && result.is_err() {
            self.config.modest.set(true);
        }
        result
    }

    fn hear(&mut self, message: &[u8]) -> Result<Progress> {
        let (kind, body) = (message[0], &message[4..]);
        match (self.wait, kind) {
            (Wait::Hello, 2) => return self.take_hello(message),
            (Wait::Extensions, ENCRYPTED_EXTENSIONS) => {
                for (kind, content) in extensions(Reader(Reader(body).sized(2).context("the extensions are cut")?)) {
                    match kind {
                        PROTOCOLS => self.take_protocol(content)?,
                        SETTINGS | OLD_SETTINGS if self.hello.has(kind) => self.settings = Some(kind),
                        PARAMETERS => self.parameters = Some(content.to_vec()),
                        HIDDEN if self.found == Some(false) => self.newer = Some(content.to_vec()),
                        _ => {}
                    }
                }
                self.wait = if self.hello.ticket.is_some() { Wait::Finished } else { Wait::Certificate };
            }
            (Wait::Certificate, CERTIFICATE_REQUEST) if !self.asked => {
                ensure!(body.first() == Some(&0), "a request that does not belong to a handshake");
                self.asked = true;
            }
            (Wait::Certificate, CERTIFICATE) => self.take_certificates(body)?,
            (Wait::Certificate, COMPRESSED_CERTIFICATE) => {
                let mut all = Reader(body);
                let mut read = || Some((all.number(2)?, all.number(3)?, all.sized(3)?));
                let (way, size, packed) = read().context("the certificates are cut")?;
                ensure!(all.0.is_empty(), "the certificates have extra data");
                self.take_certificates(&unpack(way, size, packed)?)?;
            }
            (Wait::Proof, CERTIFICATE_VERIFY) => {
                let mut all = Reader(body);
                let mut read = || Some((all.number(2)? as u16, all.sized(2)?));
                let (scheme, signature) = read().context("a proof is cut")?;
                self.check_proof(scheme, signature)?;
                self.wait = Wait::Finished;
            }
            (Wait::Finished, FINISHED) => return self.finish(message),
            _ => bail!("the server sends message {kind} when it is time for {:?}", self.wait),
        }
        self.see(message);
        Ok(Progress::More)
    }

    fn take_protocol(&mut self, content: &[u8]) -> Result<()> {
        let name = Reader(content).sized(2).and_then(|names| Reader(names).sized(1)).context("no protocol")?;
        let name = String::from_utf8_lossy(name).into_owned();
        ensure!(self.config.protocols.contains(&name), "the server chooses {name}, which nobody has offered");
        self.protocol = Some(name);
        Ok(())
    }

    /// The server knows only TLS 1.2.
    fn take_old_hello(&mut self, message: &[u8], version: usize, random: &[u8], suite: usize) -> Result<Progress> {
        ensure!(!self.config.is_reality(), "the site behind REALITY does not know TLS 1.3");
        ensure!(self.hello.lock.is_none(), "the server does not know TLS 1.3, which hiding its name (ECH) needs");
        let may_be = |version: u16| self.config.look.knows(version) && self.config.least <= version;
        ensure!(may_be(0x0303) && !self.hello.session.is_empty(), "the server does not know TLS 1.3");
        ensure!(version == 0x0303, "the server knows only versions of TLS that are not safe any more");
        // Whoever knows more says so here if someone on the way has changed our hello.
        ensure!(
            !may_be(0x0304) || (!random.ends_with(b"DOWNGRD\x01") && !random.ends_with(b"DOWNGRD\x00")),
            "someone on the way prevents TLS 1.3"
        );
        let suite = Suite::old(suite as u16).context("the server encrypts in a way that is not safe any more")?;
        let body = &message[4 + 2 + 32..];
        let all = Reader(body).sized(1).map(|session| Reader(&body[1 + session.len() + 3..]));
        let mut is_bound = false;
        for (kind, content) in extensions(Reader(all.and_then(|mut all| all.sized(2)).unwrap_or_default())) {
            match kind {
                PROTOCOLS => self.take_protocol(content)?,
                23 => is_bound = true,
                _ => {}
            }
        }
        let mut both = [0; 64];
        both[..32].copy_from_slice(&self.hello.random);
        both[32..].copy_from_slice(random);
        self.wait = Wait::Nothing;
        Ok(Progress::Old(Box::new(Old::new(self.config.clone(), suite, both, [&self.first, message], is_bound))))
    }

    /// Whether the server has found the hello inside the other one. It shows that with eight bytes at `place`,
    /// for which `seen` is everything before this message.
    fn has_found(&self, suite: &Suite, seen: &digest::Context, message: &[u8], place: usize, label: &str) -> bool {
        let Some((lock, said)) = self.hello.lock.as_ref().zip(message.get(place..place + 8)) else { return false };
        let mut seen = seen.clone();
        for part in [&message[..place], &[0; 8], &message[place + 8..]] {
            seen.update(part);
        }
        let mut proof = [0; 8];
        let secret = suite.extract(&suite.zero(), &lock.random);
        suite.expand(&secret, label, seen.finish().as_ref(), &mut proof);
        crate::tls::same(&proof, said)
    }

    /// Notes whether the server has found it. If not, only the hello outside counts.
    fn decide(&mut self, has_found: bool) {
        self.found = Some(has_found);
        if !has_found {
            self.hello.lock = None;
        }
    }

    fn take_hello(&mut self, message: &[u8]) -> Result<Progress> {
        let mut all = Reader(&message[4..]);
        let mut read = || Some((all.number(2)?, all.take(32)?, all.sized(1)?, all.number(2)?, all.number(1)?));
        let (old, random, session, suite, packed) = read().context("the hello of the server is cut")?;
        let (mut version, mut share, mut cookie, mut chosen, mut sign) = (old, None, None, None, None);
        for (kind, content) in extensions(Reader(all.sized(2).unwrap_or_default())) {
            match kind {
                VERSIONS => version = Reader(content).number(2).unwrap_or(0),
                SHARES => share = Some(content),
                COOKIE => cookie = Some(content),
                TICKET => chosen = Reader(content).number(2),
                HIDDEN if content.len() == 8 => sign = Some(content.as_ptr() as usize - message.as_ptr() as usize),
                _ => {}
            }
        }
        ensure!(packed == 0, "the hello of the server does not fit to ours");
        if version != 0x0304 {
            return self.take_old_hello(message, version, random, suite);
        }
        ensure!(session == self.hello.session, "the hello of the server does not fit to ours");
        let suite = Suite::find(suite as u16).context("the server encrypts in an unknown way")?;

        if random == AGAIN {
            ensure!(!self.is_second, "the server wants a third hello");
            ensure!(share.is_some() || cookie.is_some(), "the server asks for nothing new");
            self.is_second = true;
            self.suite = Some(suite);
            let begin = |first: &[u8]| {
                let mut seen = digest::Context::new(suite.digest);
                seen.update(&[HASH, 0, 0, suite.size() as u8]);
                seen.update(suite.hash(first).as_ref());
                seen
            };
            let mut seen = begin(&self.first);
            if let Some(lock) = &self.hello.lock {
                let inner = begin(&lock.inner);
                let label = "hrr ech accept confirmation";
                self.decide(sign.is_some_and(|place| self.has_found(&suite, &inner, message, place, label)));
                if self.hello.lock.is_some() {
                    seen = inner;
                }
            }
            seen.update(message);
            if let Some(share) = share {
                let group = Reader(share).number(2).context("the server sends no key")? as u16;
                self.shares.change(group)?;
                let (group, key) = self.shares.public()?.pop().context("there is no key")?;
                self.hello.set(SHARES, &sized(&[&group.to_be_bytes(), &sized(&key)[..]].concat()));
            }
            if let Some(cookie) = cookie {
                self.hello.set(COOKIE, cookie);
            }
            // A ticket counts only for the same hash.
            self.hello.ticket = self.hello.ticket.take().filter(|ticket| ticket.suite.digest == suite.digest);
            let hello = self.hello.write(Some(&seen))?;
            seen.update(self.hello.lock.as_ref().map_or(&hello, |lock| &lock.inner));
            self.seen = Some(seen);
            return Ok(Progress::Again(hello));
        }

        let mut share = Reader(share.context("the server sends no key")?);
        let group = share.number(2).context("the server sends no key")? as u16;
        ensure!(self.suite.is_none_or(|known| known.id == suite.id), "the server has changed its mind");
        let key = share.sized(2).context("the server sends no key")?;
        let shared = self.shares.agree(group, key)?;
        let ticket = self.hello.ticket.take();
        self.hello.ticket = match (chosen, ticket) {
            (None, _) => None,
            (Some(0), Some(ticket)) if ticket.suite.digest == suite.digest => Some(ticket),
            _ => bail!("the server takes a ticket that it did not get"),
        };
        let label = "ech accept confirmation";
        match (&self.seen, &self.hello.lock) {
            (None, lock) => {
                let begin = |first: &[u8]| {
                    let mut seen = digest::Context::new(suite.digest);
                    seen.update(first);
                    seen
                };
                let inner = lock.as_ref().map(|lock| begin(&lock.inner));
                let has_found = inner.as_ref().map(|inner| self.has_found(&suite, inner, message, SIGN, label));
                self.seen = inner.filter(|_| has_found == Some(true)).or_else(|| Some(begin(&self.first)));
                if let Some(has_found) = has_found {
                    self.decide(has_found);
                }
            }
            (Some(seen), Some(_)) => {
                ensure!(self.has_found(&suite, seen, message, SIGN, label), "the server has changed its mind");
            }
            _ => {}
        }
        if self.wants_proof() {
            self.proven = [&self.first, message].concat();
        }
        self.first = Vec::new();
        self.see(message);
        let nothing = suite.hash(&[]);
        let zero = suite.zero();
        let early =
            suite.extract(&zero, self.hello.ticket.as_ref().map_or(zero.bytes(), |ticket| ticket.secret.bytes()));
        let secret = suite.extract(&suite.derive(&early, "derived", nothing.as_ref()), &shared);
        let seen = self.so_far()?;
        let client = suite.derive(&secret, "c hs traffic", seen.as_ref());
        let server = suite.derive(&secret, "s hs traffic", seen.as_ref());
        self.suite = Some(suite);
        (self.secret, self.client, self.server) = (Some(secret), Some(client.clone()), Some(server.clone()));
        self.wait = Wait::Extensions;
        Ok(Progress::Secrets(suite, client, server))
    }

    /// Whether the server of REALITY has to prove more than others.
    fn wants_proof(&self) -> bool {
        matches!(&self.config.trust, Trust::Reality { proof: Some(_), .. })
    }

    fn take_certificates(&mut self, body: &[u8]) -> Result<()> {
        let mut all = Reader(body);
        let mut read = || {
            all.sized(1)?;
            all.sized(3)
        };
        let mut rest = Reader(read().context("the certificates are cut")?);
        let mut chain = Vec::new();
        while !rest.0.is_empty() {
            let mut next = || {
                let certificate = rest.sized(3)?;
                rest.sized(2).map(|_| CertificateDer::from(certificate))
            };
            chain.push(next().context("the certificates are cut")?);
            ensure!(chain.len() <= 16, "the server shows too many certificates");
        }
        let leaf = chain.first().context("the server shows no certificate")?;
        match self.hidden {
            None => {
                let outer = self.config.cover.as_ref().filter(|_| self.found == Some(false));
                let outer = outer.and_then(|cover| cover.0.borrow().as_ref().map(|key| key.name.clone()));
                self.config.check(&chain, outer.as_deref())?;
            }
            Some(secret) => {
                let key = hmac::Key::new(HMAC_SHA512, &secret);
                let is_right = || {
                    let (_, proof) = leaf.split_at_checked(leaf.len().checked_sub(64)?)?;
                    hmac::verify(&key, ed25519_key(leaf)?, proof).ok()
                };
                ensure!(
                    is_right().is_some(),
                    "REALITY does not fit: the server shows the certificate of another site. The password, the short id or the clock is wrong, or someone is in between"
                );
                if let Trust::Reality { proof: Some(own), .. } = &self.config.trust {
                    let signed = [ed25519_key(leaf).unwrap_or_default(), &self.proven].concat();
                    let signed = hmac::sign(&key, &signed);
                    let proof = first_extension(leaf).and_then(|proof| Signature::<MlDsa65>::try_from(proof).ok());
                    let is_right = |proof| VerifyingKey::decode(own).verify_with_context(signed.as_ref(), &[], &proof);
                    ensure!(proof.is_some_and(is_right), "the server has another key for ML-DSA (mldsa65Verify)");
                }
            }
        }
        self.certificate = leaf.to_vec();
        self.wait = Wait::Proof;
        Ok(())
    }

    /// Whether the server really has the certificate that it shows.
    fn check_proof(&self, scheme: u16, signature: &[u8]) -> Result<()> {
        let signed = [&[b' '; 64][..], b"TLS 1.3, server CertificateVerify\0", self.so_far()?.as_ref()].concat();
        let is_right = if self.hidden.is_some() {
            let key = ed25519_key(&self.certificate).context("a key of another kind")?;
            scheme == 0x0807 && UnparsedPublicKey::new(&ED25519, key).verify(&signed, signature).is_ok()
        } else {
            let way: &dyn SignatureVerificationAlgorithm = match scheme {
                0x0403 => webpki::ring::ECDSA_P256_SHA256,
                0x0503 => webpki::ring::ECDSA_P384_SHA384,
                0x0804 => webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
                0x0805 => webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
                0x0806 => webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
                0x0807 => webpki::ring::ED25519,
                _ => bail!("the server signs in an unknown way: {scheme:#06x}"),
            };
            let certificate = CertificateDer::from(&self.certificate[..]);
            let certificate = EndEntityCert::try_from(&certificate).map_err(explain)?;
            certificate.verify_signature(way, &signed, signature).is_ok()
        };
        ensure!(is_right, "the server does not have the certificate that it shows");
        Ok(())
    }

    fn finish(&mut self, message: &[u8]) -> Result<Progress> {
        let (Some(suite), Some(secret), Some(client), Some(server)) =
            (self.suite, &self.secret, &self.client, &self.server)
        else {
            bail!("the handshake has not begun");
        };
        let proof = hmac::verify(&suite.proof(server), self.so_far()?.as_ref(), &message[4..]);
        ensure!(proof.is_ok(), "the handshake was changed on its way");
        if self.found == Some(false) {
            let newer = self.newer.take().zip(self.config.cover.as_ref());
            let has_learned = newer.is_some_and(|(list, cover)| cover.learn(&list).is_ok());
            bail!(
                "the server has another key for hiding its name (ECH){}",
                if has_learned { ". The next connection takes that one" } else { ", and does not tell which" }
            );
        }
        let (key, nothing) = (suite.proof(client), suite.hash(&[]));
        let last = suite.extract(&suite.derive(secret, "derived", nothing.as_ref()), suite.zero().bytes());
        self.see(message);
        let seen = self.so_far()?;
        let client = suite.derive(&last, "c ap traffic", seen.as_ref());
        let server = suite.derive(&last, "s ap traffic", seen.as_ref());

        let mut messages = Vec::new();
        if let Some(kind) = self.settings {
            // Ours are empty, like those of Chrome.
            let [high, low] = kind.to_be_bytes();
            messages.extend_from_slice(&[ENCRYPTED_EXTENSIONS, 0, 0, 6, 0, 4, high, low, 0, 0]);
        }
        if self.asked {
            // We have none.
            messages.extend_from_slice(&[CERTIFICATE, 0, 0, 4, 0, 0, 0, 0]);
        }
        self.see(&messages.clone());
        let proof = hmac::sign(&key, self.so_far()?.as_ref());
        let finished = [&[FINISHED, 0, 0, suite.size() as u8], proof.as_ref()].concat();
        self.see(&finished);
        messages.extend_from_slice(&finished);
        let tickets = suite.derive(&last, "res master", self.so_far()?.as_ref());
        self.wait = Wait::Nothing;
        Ok(Progress::Done { messages, client, server, tickets })
    }
}

/// A handshake over TCP.
pub struct Exchange {
    handshake: Handshake,
    /// Records from the server that were not read yet, and the start of a message in them.
    pub incoming: Vec<u8>,
    messages: Vec<u8>,
    /// For what comes from the server, and for what goes there.
    keys: Option<(Suite, Half, Half)>,
    old: Option<Box<Old>>,
    changed: bool,
    made: Option<Keys>,
}

/// What is there after a handshake: the keys, the protocol, and records that were not opened yet.
pub struct Done {
    pub keys: Keys,
    pub protocol: Option<String>,
    pub rest: Vec<u8>,
}

/// Puts a message into a record without encryption.
pub fn record(out: &mut Vec<u8>, minor: u8, message: &[u8]) {
    for part in message.chunks(tls::LARGEST) {
        out.extend_from_slice(&[tls::HANDSHAKE, 3, minor]);
        out.extend_from_slice(&sized(part));
    }
}

impl Exchange {
    /// Begins, and writes the first record to `out`.
    pub fn new(config: &Rc<Config>, small: bool, out: &mut Vec<u8>) -> Result<Self> {
        let (handshake, hello) = Handshake::new(config, small, None)?;
        record(out, 1, &hello);
        let (incoming, messages) = (Vec::new(), Vec::new());
        Ok(Self { handshake, incoming, messages, keys: None, old: None, changed: false, made: None })
    }

    /// Begins forcing HTTP/2 ALPN (`h2`, `http/1.1`) for XHTTP `h3` -> `h2` fallback.
    pub fn new_h2(config: &Rc<Config>, small: bool, out: &mut Vec<u8>) -> Result<Self> {
        let alpn = ["h2".to_owned(), "http/1.1".to_owned()];
        let (handshake, hello) = Handshake::new_with_alpn(config, small, None, Some(&alpn))?;
        record(out, 1, &hello);
        let (incoming, messages) = (Vec::new(), Vec::new());
        Ok(Self { handshake, incoming, messages, keys: None, old: None, changed: false, made: None })
    }

    /// Something old that others on the way look for.
    fn change(&mut self, out: &mut Vec<u8>) {
        if !std::mem::replace(&mut self.changed, true) {
            out.extend_from_slice(&[tls::CHANGE, 3, 3, 0, 1, 1]);
        }
    }

    /// Goes on as far as possible, and says whether it is complete. `out` is for the server.
    pub fn step(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        let mut at = 0;
        while self.made.is_none() && self.incoming.len() - at >= tls::HEAD {
            let size = tls::size(&self.incoming[at..])?;
            if self.incoming.len() - at < size {
                break;
            }
            let record = &mut self.incoming[at..at + size];
            at += size;
            if let Some(old) = &mut self.old {
                if record[0] == tls::CHANGE {
                    ensure!(self.messages.is_empty(), "the server encrypts too early");
                    old.change()?;
                    continue;
                }
                let (kind, size) = old.open(record)?;
                match kind {
                    tls::ALERT => return Err(tls::alert(&record[tls::HEAD..tls::HEAD + size])),
                    tls::HANDSHAKE => self.messages.extend_from_slice(&record[tls::HEAD..tls::HEAD + size]),
                    _ => bail!("this is not a handshake"),
                }
                self.go_on(out)?;
                continue;
            }
            let (kind, content) = match (&mut self.keys, record[0]) {
                (_, tls::CHANGE) => continue,
                (Some((_, open, _)), tls::DATA) => {
                    let (kind, size) = open.open(record)?;
                    (kind, &record[tls::HEAD..tls::HEAD + size])
                }
                (Some(_), tls::HANDSHAKE) => bail!("a message without encryption"),
                (_, kind) => (kind, &record[tls::HEAD..]),
            };
            match kind {
                tls::ALERT => return Err(tls::alert(content)),
                tls::HANDSHAKE => self.messages.extend_from_slice(content),
                _ => bail!("this is not TLS"),
            }
            while self.old.is_none()
                && let Some(message) = self.next()?
            {
                match self.handshake.take(&message)? {
                    Progress::Old(old) => {
                        self.old = Some(old);
                        self.go_on(out)?;
                    }
                    Progress::More => {}
                    Progress::Again(hello) => {
                        self.change(out);
                        self::record(out, 3, &hello);
                    }
                    Progress::Secrets(suite, client, server) => {
                        ensure!(self.messages.is_empty(), "something follows the last message without encryption");
                        self.keys = Some((suite, Half::new(&suite, &server)?, Half::new(&suite, &client)?));
                    }
                    Progress::Done { messages, client, server, tickets } => {
                        ensure!(self.messages.is_empty(), "something follows the last message of the handshake");
                        self.change(out);
                        let (suite, _, mut seal) = self.keys.take().context("there are no keys")?;
                        seal.put(tls::HANDSHAKE, &messages, out);
                        let config = &self.handshake.config;
                        let tickets = (!config.is_reality()).then(|| (config.clone(), tickets));
                        self.made = Some(Keys::new(suite, client, server, tickets)?);
                    }
                }
            }
        }
        self.incoming.drain(..at);
        Ok(self.made.is_some())
    }

    /// The next complete message.
    fn next(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(size) = tls::message(&self.messages)? else { return Ok(None) };
        let rest = self.messages.split_off(size);
        Ok(Some(std::mem::replace(&mut self.messages, rest)))
    }

    /// The same with TLS 1.2.
    fn go_on(&mut self, out: &mut Vec<u8>) -> Result<()> {
        while let Some(message) = self.next()? {
            if let Some(old) = &mut self.old
                && let Some(keys) = old.take(&message, out)?
            {
                self.made = Some(keys);
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Done> {
        Ok(Done {
            keys: self.made.context("the handshake is not complete")?,
            protocol: self.handshake.protocol,
            rest: self.incoming,
        })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::browsers::SCHEMES;
    use crate::hello::SERVER_NAME;
    use crate::hello::public;
    use crate::nonsense::feed;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> =
            text.bytes().filter_map(|byte| (byte as char).to_digit(16)).map(|digit| digit as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    fn chrome() -> Look {
        Look::find("", false).unwrap()
    }

    pub fn config(trust: Trust, protocols: &[&str]) -> Rc<Config> {
        let protocols = protocols.iter().map(|name| (*name).to_owned()).collect();
        Rc::new(Config::new("www.example.com", trust, protocols, chrome()))
    }

    pub fn names() -> Trust {
        Trust::Names { names: vec!["www.example.com".into()], pins: Vec::new(), own: Vec::new(), only_own: false }
    }

    fn parts(hello: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let mut all = Reader(&hello[4..]);
        assert_eq!(all.0.len(), hello.len() - 4);
        all.take(34).unwrap();
        assert_eq!(all.sized(1).unwrap().len(), 32);
        let ciphers = all.sized(2).unwrap().to_vec();
        assert_eq!(all.sized(1).unwrap(), [0]);
        let list = all.sized(2).unwrap();
        assert!(all.0.is_empty());
        (ciphers, extensions(Reader(list)).map(|(kind, content)| (kind, content.to_vec())).collect())
    }

    #[test]
    fn hellos_are_complete() {
        let config = config(names(), &["h2", "http/1.1"]);
        let mut orders = std::collections::HashSet::new();
        for _ in 0..8 {
            let (_, hello) = Handshake::new(&config, false, None).unwrap();
            assert_eq!(
                crate::sniff::stream(&[&[22, 3, 1][..], &sized(&hello)].concat()),
                crate::sniff::Found::Name("www.example.com".into())
            );
            let (ciphers, list) = parts(&hello);
            assert_eq!(ciphers.len(), 32);
            let find = |wanted: u16| list.iter().find(|(kind, _)| *kind == wanted).map(|(_, content)| content.clone());
            // Values without a meaning at both ends, and never twice the same.
            let strange = |kind: u16| kind & 0x0f0f == 0x0a0a && kind >> 8 == kind & 0xff;
            assert!(strange(list[0].0) && strange(list[list.len() - 1].0) && list[0].0 != list[list.len() - 1].0);
            let mut kinds: Vec<_> = list[1..list.len() - 1].iter().map(|(kind, _)| *kind).collect();
            orders.insert(kinds.clone());
            kinds.sort_unstable();
            assert_eq!(kinds, [0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 0xca34, 0xfe0d, 0xff01]);
            assert_eq!(find(SHARES).unwrap().len(), 2 + 5 + 4 + 1216 + 4 + 32);
            assert_eq!(find(PROTOCOLS).unwrap(), b"\x00\x0c\x02h2\x08http/1.1");
            assert_eq!(find(SETTINGS).unwrap(), b"\x00\x03\x02h2");
            let anchors = find(0xca34).unwrap();
            assert_eq!(anchors.len(), 2 + 8 * 6 + 9 * 9 + 11 * 5);
            assert!(matches!(find(0xfe0d).unwrap().len(), 186 | 218 | 250 | 282));
        }
        assert!(orders.len() > 4);
        let (_, small) = Handshake::new(&config, true, None).unwrap();
        assert!(small.len() < 900, "{}", small.len());
        config.modest.set(true);
        let (_, modest) = Handshake::new(&config, false, None).unwrap();
        let find = |wanted: u16| parts(&modest).1.iter().find(|(kind, _)| *kind == wanted).map(|found| found.1.len());
        assert_eq!((find(0xca34), find(SCHEMES), find(SHARES)), (None, Some(2 + 9 * 2), Some(2 + 5 + 4 + 1216 + 36)));
        assert_eq!(parts(&small).1.iter().find(|(kind, _)| *kind == SHARES).unwrap().1.len(), 2 + 5 + 36);
    }

    #[test]
    fn hellos_for_websockets_offer_less() {
        let (_, hello) = Handshake::new(&config(names(), &["http/1.1"]), false, None).unwrap();
        assert!(parts(&hello).1.iter().all(|(kind, _)| *kind != SETTINGS));
        let address = Rc::new(Config::new("192.0.2.1", names(), Vec::new(), chrome()));
        let (_, hello) = Handshake::new(&address, false, None).unwrap();
        assert!(parts(&hello).1.iter().all(|(kind, _)| *kind != SERVER_NAME && *kind != PROTOCOLS));
    }

    /// The other side of REALITY, as the server does it.
    #[test]
    fn a_server_recognises_us() {
        let server = random::<32>().unwrap();
        let trust = Trust::Reality { key: public(server), id: *b"\x01\x23\0\0\0\0\0\0", proof: None };
        let (made, mut hello) = Handshake::new(&config(trust, &["h2"]), true, None).unwrap();
        let list = parts(&hello).1;
        let shares = &list.iter().find(|(kind, _)| *kind == SHARES).unwrap().1;
        let shared = exchange(server, &shares[shares.len() - 32..]).unwrap();
        let prk = hmac::sign(&hmac::Key::new(HMAC_SHA256, &hello[6..26]), &shared);
        let key = hmac::sign(&hmac::Key::new(HMAC_SHA256, prk.as_ref()), b"REALITY\x01");
        assert_eq!(made.hidden.unwrap(), key.as_ref());
        let mut session = hello[SESSION..SESSION + 32].to_vec();
        assert_eq!(made.hello.session, session);
        hello[SESSION..SESSION + 32].fill(0);
        let nonce = Nonce::try_assume_unique_for_key(&hello[26..38]).unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key.as_ref()).unwrap());
        let plain = key.open_in_place(nonce, Aad::from(&hello), &mut session).unwrap();
        assert_eq!((&plain[..4], &plain[8..]), (&[26, 12, 22, 0][..], &b"\x01\x23\0\0\0\0\0\0"[..]));
    }

    #[test]
    fn tickets_are_used_once() {
        let config = config(names(), &["h2"]);
        let suite = Suite::find(0x1301).unwrap();
        let secret = suite.zero();
        for ticket in 1..=6u8 {
            let message = [&[0, 0, 28, 32, 1, 2, 3, 4, 1, ticket, 0, 3], &[ticket; 3][..], &[0, 0]].concat();
            config.remember(&suite, &secret, &message);
        }
        for ticket in [6, 5, 4, 3] {
            let (made, hello) = Handshake::new(&config, false, None).unwrap();
            let (kind, content) = parts(&hello).1.pop().unwrap();
            assert_eq!((kind, &content[..7]), (TICKET, &[0, 9, 0, 3, ticket, ticket, ticket][..]));
            assert_eq!(content[11..14], [0, 33, 32]);
            assert!(made.hello.ticket.is_some());
        }
        assert!(Handshake::new(&config, false, None).unwrap().0.hello.ticket.is_none());
        config.remember(&suite, &secret, &[0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 1, 9, 0, 0]);
        config.remember(&suite, &secret, &[1, 2]);
        assert!(Handshake::new(&config, false, None).unwrap().0.hello.ticket.is_none());
    }

    /// The proof for a ticket in RFC 8448, 4.
    #[test]
    fn proofs_are_right() {
        let suite = Suite::find(0x1301).unwrap();
        let early =
            suite.extract(&suite.zero(), &hex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3"));
        assert_eq!(early.bytes(), hex("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c"));
        let key = suite.proof(&suite.derive(&early, "res binder", suite.hash(&[]).as_ref()));
        let made = hmac::sign(&key, &hex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14"));
        assert_eq!(made.as_ref(), hex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d"));
    }

    /// For www.example.com, signed by itself.
    pub fn certificate() -> CertificateDer<'static> {
        CertificateDer::from(hex(
            "308201883082012ea0030201020214109ec11e1995d794e31230bff0a4d75adf816a67300a06082a8648ce3d040302300c31
             0a300806035504030c01613020170d3236313232363139323735315a180f32313236313230323139323735315a300c310a30
             0806035504030c01613059301306072a8648ce3d020106082a8648ce3d030107034200042cdb8fb7b8d10d50fb5843611d12
             2ee5c592eed9064a3df8f284d000341ab597c9dec085c2a79c69ecdf6ad1ec506650e0c6b05ecbf93014a41a30335afee229
             a36c306a301d0603551d0e04160414813461d99fbdaaf92889110871cf4083c03f1165301f0603551d230418301680148134
             61d99fbdaaf92889110871cf4083c03f1165301a0603551d1104133011820f7777772e6578616d706c652e636f6d300c0603
             551d130101ff04023000300a06082a8648ce3d04030203480030450220051d6ab4776a4ed1695d9fc4cbffc4c071b61f4ca7
             9da4abc6038eb6bf4e120d022100d4afb63b2a4d5bf0ff0a8e995e995e3ad25115a068acc1ced066633b71f2f56e",
        ))
    }

    #[test]
    fn nonsense_is_no_problem() {
        let certificate = certificate();
        let pins = vec![digest::digest(&digest::SHA256, &certificate).as_ref().try_into().unwrap()];
        let trust = Trust::Names { names: vec!["www.example.com".into()], pins, own: Vec::new(), only_own: false };
        let config = config(trust, &["h2"]);
        let whole = |kind: u8, body: &[u8]| [&[kind, 0, (body.len() >> 8) as u8, body.len() as u8], body].concat();
        let hello = |start: &[u8], group: &[u8], key: &[u8], suite: [u8; 2]| {
            let more =
                [&[0, 43, 0, 2, 3, 4, 0, 51][..], &sized(&[group, key].concat()), &[0, 44, 0, 3, 0, 1, 9]].concat();
            whole(2, &[&[3, 3][..], start, &[32], &[5; 32], &suite, &[0], &sized(&more)].concat())
        };
        let usual = hello(&[7; 32], &[0, 29], &sized(&public([9; 32])), [0x13, 1]);
        let other = hello(&AGAIN, &[0, 23], &[], [0x13, 2]);
        let old =
            whole(2, &[&[3, 3][..], &[7; 32], &[0, 0xc0, 0x2b, 0], &sized(&[0, 23, 0, 0, 0, 11, 0, 2, 1, 0])].concat());
        let begin = |wait| {
            let mut made = Handshake::new(&config, true, None).unwrap().0;
            (made.hello.session, made.wait) = (vec![5; 32], wait);
            made
        };
        assert!(matches!(begin(Wait::Hello).take(&usual), Ok(Progress::Secrets(..))));
        assert!(matches!(begin(Wait::Hello).take(&other), Ok(Progress::Again(..))));
        assert!(matches!(begin(Wait::Hello).take(&old), Ok(Progress::Old(..))));
        // Everything after the hello, from someone who has said it.
        let list = [&[0, (certificate.len() >> 8) as u8, certificate.len() as u8], &certificate[..], &[0, 0]].concat();
        let extensions = b"\0\x10\0\x05\0\x03\x02h2\x44\xcd\0\x01\0\0\x39\0\x02\x01\x02\xfe\x0d\0\x01\0";
        let messages = [
            (Wait::Hello, usual),
            (Wait::Hello, other),
            (Wait::Hello, old),
            (Wait::Extensions, whole(ENCRYPTED_EXTENSIONS, &sized(extensions))),
            (Wait::Certificate, whole(CERTIFICATE_REQUEST, &[0, 0, 6, 0, 13, 0, 2, 4, 3])),
            (
                Wait::Certificate,
                whole(CERTIFICATE, &[&[0, 0, (list.len() >> 8) as u8, list.len() as u8], &list[..]].concat()),
            ),
            (Wait::Proof, whole(CERTIFICATE_VERIFY, &[&[4, 3][..], &sized(&[0x30; 70])].concat())),
            (Wait::Finished, whole(FINISHED, &[1; 32])),
        ];
        for (wait, message) in messages {
            let _ = begin(wait).take(&message);
            feed(300, &[&message], |data| {
                // Whoever reads records hands over only complete messages.
                if data.len() >= 4 {
                    let mut made = begin(wait);
                    (made.found, made.certificate) = (Some(false), certificate.to_vec());
                    let _ = made.take(data);
                }
            });
        }
    }

    #[test]
    fn packed_nonsense_is_no_problem() {
        for (way, packed) in [
            (1, "789c4b4e2d2ac94ccb4c4e2c49d55148c6c15148cc4b513030343236313533b7b00400fea711a2"),
            (2, "1b3300f8c50dc6e6258d04261881b201842c728a65180794d3d97b"),
            (3, "28b52ffd2034150100e063657274696669636174652c2020616e642030313233343536373839010000ce2f"),
        ] {
            let packed = hex(packed);
            assert_eq!(unpack(way, 52, &packed).unwrap(), b"certificate, certificate, certificate and 0123456789");
            assert!(unpack(way, 52 - 1, &packed).is_err() && unpack(way, LONGEST + 1, &packed).is_err());
            feed(20_000, &[&packed], |data| {
                let _ = (unpack(way, 52, data), unpack(way, LONGEST, data));
            });
        }
    }
}
