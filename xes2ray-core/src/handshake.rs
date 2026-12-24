//! The handshake of TLS 1.3 (RFC 8446) for a client that looks like Chrome 155, because servers and
//! everyone on the way should see nothing unusual. It can also ask for REALITY: then the server proves with
//! a certificate made for this connection that it knows a secret, and shows others the site of someone else.

use std::cell::{Cell, RefCell};
use std::env;
use std::io::Read;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use brotli_decompressor::Decompressor;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::DecapsulationKey;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, ECDH_P256, ECDH_P384, EphemeralPrivateKey};
use ring::digest::{self, SHA256};
use ring::hmac::{self, HMAC_SHA256, HMAC_SHA512};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, UnparsedPublicKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

use crate::sniff::Reader;
use crate::sys;
use crate::tls::{self, Half, Keys, Secret, Suite};

// Groups for the exchange of keys.
const P256: u16 = 0x0017;
const P384: u16 = 0x0018;
const X25519: u16 = 0x001d;
const HYBRID: u16 = 0x11ec;
/// How long the parts of ML-KEM-768 in the hybrid are.
const KEM_TEXT: usize = 1088;

// Extensions.
const SERVER_NAME: u16 = 0;
const GROUPS: u16 = 10;
const SCHEMES: u16 = 13;
const PROTOCOLS: u16 = 16;
const TICKET: u16 = 41;
const VERSIONS: u16 = 43;
const COOKIE: u16 = 44;
const SHARES: u16 = 51;
/// Of QUIC.
const PARAMETERS: u16 = 57;
const SETTINGS: u16 = 17613;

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
/// The version of Xray that REALITY tells the server.
const XRAY: [u8; 3] = [26, 12, 22];

/// Authorities that Chrome trusts and has numbers for.
const ANCHORS: [(&[u8], &[u8]); 3] = [
    (&[0x82, 0xdf, 0x13, 0x02], &[0x01, 0x06, 0x0d, 0x0e, 0x0f, 0x12, 0x13, 0x14]),
    (&[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01], &[0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x13]),
    (&[0xd6, 0x79, 0x09], &[0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x0f]),
];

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
    },
    Reality {
        key: [u8; 32],
        id: [u8; 8],
    },
}

/// Everything about handshakes with one server.
pub struct Config {
    /// The name that the server gets to hear. An address stays unsaid.
    name: Option<String>,
    trust: Trust,
    protocols: Vec<String>,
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
struct Ticket {
    suite: Suite,
    secret: Secret,
    ticket: Vec<u8>,
    added: u32,
    since: u64,
    until: u64,
}

pub fn random<const SIZE: usize>() -> Result<[u8; SIZE]> {
    let mut out = [0; SIZE];
    SystemRandom::new().fill(&mut out).ok().context("no random numbers")?;
    Ok(out)
}

impl Config {
    pub fn new(name: &str, trust: Trust, protocols: Vec<String>) -> Self {
        let name = Some(name.trim_end_matches('.').to_owned())
            .filter(|name| name.parse::<IpAddr>().is_err() && !name.is_empty());
        Self { name, trust, protocols, memory: RefCell::default(), modest: Cell::default() }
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

    /// Whether these certificates show that this is the right server.
    fn check(&self, chain: &[CertificateDer]) -> Result<()> {
        let Trust::Names { names, pins } = &self.trust else { bail!("the server shows something unexpected") };
        let mut seen = digest::Context::new(&SHA256);
        for certificate in chain {
            seen.update(&(certificate.len() as u32).to_be_bytes());
            seen.update(certificate);
        }
        let seen: [u8; 32] = seen.finish().as_ref().try_into()?;
        let now = sys::time();
        if self.memory.borrow().trusted.is_some_and(|(known, until)| known == seen && now < until) {
            return Ok(());
        }
        let leaf = chain.first().context("the server shows no certificate")?;
        let is_pinned = |certificate: &CertificateDer| {
            let hash = digest::digest(&SHA256, certificate);
            pins.iter().any(|pin| pin == hash.as_ref())
        };
        if !is_pinned(leaf) {
            let authority = chain[1..].iter().find(|certificate| is_pinned(certificate));
            let anchors = match authority {
                Some(authority) => vec![anchor_from_trusted_cert(authority).map_err(explain)?.to_owned()],
                None if pins.is_empty() => roots(chain)?,
                None => bail!("the server shows another certificate than the expected one"),
            };
            let certificate = EndEntityCert::try_from(leaf).map_err(explain)?;
            certificate
                .verify_for_usage(
                    ALL_VERIFICATION_ALGS,
                    &anchors,
                    &chain[1..],
                    UnixTime::now(),
                    KeyUsage::server_auth(),
                    None,
                    None,
                )
                .map_err(explain)?;
            let fits = |name: &String| {
                ServerName::try_from(name.as_str())
                    .is_ok_and(|name| certificate.verify_is_valid_for_subject_name(&name).is_ok())
            };
            ensure!(names.iter().any(fits), "the certificate of the server is not for {}", names.join(", "));
        }
        self.memory.borrow_mut().trusted = Some((seen, now + TRUSTED));
        Ok(())
    }
}

fn explain(error: webpki::Error) -> anyhow::Error {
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

/// The secrets for the exchange of keys. Each group has its own.
struct Shares {
    plain: [u8; 32],
    hybrid: Option<([u8; 32], Box<DecapsulationKey>)>,
    curve: Option<(u16, EphemeralPrivateKey)>,
}

fn exchange(secret: [u8; 32], theirs: &[u8]) -> Result<[u8; 32]> {
    let shared = x25519(secret, theirs.try_into().ok().context("the key of the server has a wrong size")?);
    ensure!(shared != [0; 32], "the key of the server is of no use");
    Ok(shared)
}

impl Shares {
    fn new(small: bool) -> Result<Self> {
        let hybrid =
            if small { None } else { Some((random()?, Box::new(DecapsulationKey::from_seed(random::<64>()?.into())))) };
        Ok(Self { plain: random()?, hybrid, curve: None })
    }

    /// What the server gets to know: groups with keys.
    fn public(&self) -> Result<Vec<(u16, Vec<u8>)>> {
        if let Some((group, key)) = &self.curve {
            return Ok(vec![(*group, key.compute_public_key().ok().context("a key is wrong")?.as_ref().to_vec())]);
        }
        let mut shares = Vec::new();
        if let Some((secret, key)) = &self.hybrid {
            shares.push((
                HYBRID,
                [&key.encapsulation_key().to_bytes()[..], &x25519(*secret, X25519_BASEPOINT_BYTES)].concat(),
            ));
        }
        shares.push((X25519, x25519(self.plain, X25519_BASEPOINT_BYTES).to_vec()));
        Ok(shares)
    }

    /// Takes another group that the server has asked for.
    fn change(&mut self, group: u16) -> Result<()> {
        let algorithm = match group {
            P256 => &ECDH_P256,
            P384 => &ECDH_P384,
            _ => bail!("the server wants keys of another kind: {group:#06x}"),
        };
        let key = EphemeralPrivateKey::generate(algorithm, &SystemRandom::new()).ok().context("no random numbers")?;
        self.curve = Some((group, key));
        Ok(())
    }

    fn agree(&mut self, group: u16, theirs: &[u8]) -> Result<Vec<u8>> {
        match (group, self.curve.take()) {
            (X25519, None) => exchange(self.plain, theirs).map(|shared| shared.to_vec()),
            (HYBRID, None) => {
                let (secret, key) = self.hybrid.take().context("the server takes a key that it did not get")?;
                let (text, public) =
                    theirs.split_at_checked(KEM_TEXT).context("the key of the server has a wrong size")?;
                let shared = key.decapsulate_slice(text).ok().context("the key of the server has a wrong size")?;
                Ok([&shared[..], &exchange(secret, public)?].concat())
            }
            (_, Some((wanted, key))) if wanted == group => {
                let algorithm = if group == P256 { &ECDH_P256 } else { &ECDH_P384 };
                let theirs = agreement::UnparsedPublicKey::new(algorithm, theirs);
                agreement::agree_ephemeral(key, &theirs, <[u8]>::to_vec).ok().context("the key of the server is wrong")
            }
            _ => bail!("the server takes a key that it did not get"),
        }
    }
}

fn list(items: impl IntoIterator<Item = u16>) -> Vec<u8> {
    items.into_iter().flat_map(u16::to_be_bytes).collect()
}

/// Something with its length in front.
fn sized(content: &[u8]) -> Vec<u8> {
    [&(content.len() as u16).to_be_bytes(), content].concat()
}

/// The first message of a handshake.
struct Hello {
    random: [u8; 32],
    session: Vec<u8>,
    ciphers: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
    ticket: Option<Ticket>,
}

impl Hello {
    /// What Chrome sends, in an order that differs each time. `parameters` are for QUIC. A small one fits into
    /// one packet, for networks that lose larger ones.
    fn new(config: &Config, shares: &Shares, small: bool, parameters: Option<Vec<u8>>) -> Result<Self> {
        let dice = random::<32>()?;
        // Values without a meaning keep servers from being surprised by new ones.
        let strange = |at: usize| u16::from(dice[at] & 0xf0 | 0x0a) * 0x0101;
        let (first, mut last) = (strange(0), strange(1));
        if first == last {
            last ^= 0x1010;
        }
        let group = strange(2);
        let usual = [0x1301, 0x1302, 0x1303];
        // Those of older versions. Whoever chooses one of them is too old for this program.
        let older = [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
        let is_quic = parameters.is_some();
        let older = if is_quic { &[][..] } else { &older };

        let mut extensions = vec![(first, Vec::new())];
        if let Some(name) = &config.name {
            extensions.push((SERVER_NAME, sized(&[&[0], &sized(name.as_bytes())[..]].concat())));
        }
        let groups = [Some(group), shares.hybrid.as_ref().map(|_| HYBRID), Some(X25519), Some(P256), Some(P384)];
        extensions.push((GROUPS, sized(&list(groups.into_iter().flatten()))));
        let is_modest = config.modest.get();
        let newest = if is_modest { &[][..] } else { &[0x0904, 0x0905, 0x0906] };
        let schemes = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
        extensions.push((SCHEMES, sized(&list([&[strange(3)], newest, &schemes].concat()))));
        let protocols: Vec<_> =
            config.protocols.iter().map(|name| [&[name.len() as u8], name.as_bytes()].concat()).collect();
        if !protocols.is_empty() {
            extensions.push((PROTOCOLS, sized(&protocols.concat())));
        }
        extensions.push((5, vec![1, 0, 0, 0, 0]));
        extensions.push((18, Vec::new()));
        extensions.push((27, vec![2, 0, 2]));
        extensions.push((45, vec![1, 1]));
        let versions = if is_quic { list([strange(4), 0x0304]) } else { list([strange(4), 0x0304, 0x0303]) };
        extensions.push((VERSIONS, [&[versions.len() as u8], &versions[..]].concat()));
        let mut keys = [&list([group, 1])[..], &[0]].concat();
        for (group, key) in shares.public()? {
            keys.extend_from_slice(&group.to_be_bytes());
            keys.extend_from_slice(&sized(&key));
        }
        extensions.push((SHARES, sized(&keys)));
        for name in ["h2", "h3"] {
            if config.protocols.iter().any(|known| known == name) {
                extensions.push((SETTINGS, sized(&[&[2], name.as_bytes()].concat())));
            }
        }
        if !is_quic {
            extensions.push((23, Vec::new()));
            extensions.push((0xff01, vec![0]));
            extensions.push((11, vec![1, 0]));
            extensions.push((35, Vec::new()));
        }
        if !small && !is_modest {
            let ids = ANCHORS.iter().flat_map(|(start, ends)| {
                ends.iter().map(move |end| [&[start.len() as u8 + 1], *start, &[*end]].concat())
            });
            extensions.push((0xca34, sized(&ids.collect::<Vec<_>>().concat())));
        }
        // Looks as if the name was encrypted.
        let public = x25519(random()?, X25519_BASEPOINT_BYTES);
        let payload = &random::<240>()?[..144 + 32 * usize::from(dice[5] & 3)];
        extensions.push((0xfe0d, [&[0, 0, 1, 0, 1, dice[6]], &sized(&public)[..], &sized(payload)].concat()));
        // The first one and the last one keep their places.
        for at in (2..extensions.len()).rev() {
            let other = 1 + usize::from(u16::from_be_bytes([dice[7 + at % 12 * 2], dice[8 + at % 12 * 2]])) % at;
            extensions.swap(at, other);
        }
        if let Some(parameters) = parameters {
            extensions.insert(1, (PARAMETERS, parameters));
        }
        extensions.push((last, vec![0]));
        let ticket = if config.is_reality() || is_quic { None } else { config.ticket() };
        let session = if is_quic { Vec::new() } else { random::<32>()?.to_vec() };
        let ciphers = list([strange(7)].into_iter().chain(usual).chain(older.iter().copied()));
        Ok(Self { random: random()?, session, ciphers, extensions, ticket })
    }

    /// The whole message. A ticket comes with a proof that we know its secret, for which `before` is what was
    /// said before this message.
    fn write(&self, before: Option<&digest::Context>) -> Vec<u8> {
        let mut out = vec![1, 0, 0, 0, 3, 3];
        out.extend_from_slice(&self.random);
        out.push(self.session.len() as u8);
        out.extend_from_slice(&self.session);
        out.extend_from_slice(&sized(&self.ciphers));
        out.extend_from_slice(&[1, 0]);
        let start = out.len();
        out.extend_from_slice(&[0, 0]);
        for (kind, content) in &self.extensions {
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&sized(content));
        }
        let mut proof = 0;
        if let Some(Ticket { suite, ticket, added, since, .. }) = &self.ticket {
            let age = (sys::time().saturating_sub(*since) as u32).wrapping_add(*added);
            let ticket = sized(&[&sized(ticket)[..], &age.to_be_bytes()].concat());
            proof = 2 + 1 + suite.size();
            out.extend_from_slice(&TICKET.to_be_bytes());
            out.extend_from_slice(&((ticket.len() + proof) as u16).to_be_bytes());
            out.extend_from_slice(&ticket);
        }
        let size = out.len() + proof;
        out[1..4].copy_from_slice(&((size - 4) as u32).to_be_bytes()[1..]);
        out[start..start + 2].copy_from_slice(&((size - start - 2) as u16).to_be_bytes());
        if let Some(Ticket { suite, secret, .. }) = &self.ticket {
            let early = suite.extract(&suite.zero(), secret.bytes());
            let key = suite.proof(&suite.derive(&early, "res binder", suite.hash(&[]).as_ref()));
            let mut seen = before.cloned().unwrap_or_else(|| digest::Context::new(suite.digest));
            seen.update(&out);
            let made = hmac::sign(&key, seen.finish().as_ref());
            out.extend_from_slice(&[0, suite.size() as u8 + 1, suite.size() as u8]);
            out.extend_from_slice(made.as_ref());
        }
        out
    }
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
    /// The one of REALITY.
    hidden: Option<[u8; 32]>,
    certificate: Vec<u8>,
    /// The server wants a certificate of us.
    asked: bool,
    /// It takes settings during the handshake.
    settings: bool,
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
        // A server with REALITY takes nobody without the hybrid.
        let small = small && !config.is_reality();
        let shares = Shares::new(small)?;
        let hello = Hello::new(config, &shares, small, parameters)?;
        let mut first = hello.write(None);
        let mut hidden = None;
        let mut hello = hello;
        if let Trust::Reality { key, id } = &config.trust {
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
            certificate: Vec::new(),
            asked: false,
            settings: false,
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
                        PROTOCOLS => {
                            let name = Reader(content)
                                .sized(2)
                                .and_then(|names| Reader(names).sized(1))
                                .context("no protocol")?;
                            let name = String::from_utf8_lossy(name).into_owned();
                            ensure!(
                                self.config.protocols.contains(&name),
                                "the server chooses {name}, which nobody has offered"
                            );
                            self.protocol = Some(name);
                        }
                        SETTINGS => self.settings = true,
                        PARAMETERS => self.parameters = Some(content.to_vec()),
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
                ensure!(way == 2 && size <= LONGEST, "the certificates are packed in a wrong way");
                let mut plain = Vec::with_capacity(size);
                Decompressor::new(packed, 4096)
                    .take(size as u64 + 1)
                    .read_to_end(&mut plain)
                    .context("unpacking the certificates")?;
                ensure!(plain.len() == size, "the certificates are packed in a wrong way");
                self.take_certificates(&plain)?;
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

    fn take_hello(&mut self, message: &[u8]) -> Result<Progress> {
        let mut all = Reader(&message[4..]);
        let mut read = || Some((all.number(2)?, all.take(32)?, all.sized(1)?, all.number(2)?, all.number(1)?));
        let (_, random, session, suite, packed) = read().context("the hello of the server is cut")?;
        let (mut version, mut share, mut cookie, mut chosen) = (0x0303, None, None, None);
        for (kind, content) in extensions(Reader(all.sized(2).unwrap_or_default())) {
            match kind {
                VERSIONS => version = Reader(content).number(2).unwrap_or(0),
                SHARES => share = Some(content),
                COOKIE => cookie = Some(content),
                TICKET => chosen = Reader(content).number(2),
                _ => {}
            }
        }
        ensure!(version == 0x0304, "the server does not know TLS 1.3, so it needs Xray");
        ensure!(session == self.hello.session && packed == 0, "the hello of the server does not fit to ours");
        let suite = Suite::find(suite as u16).context("the server encrypts in an unknown way")?;
        let mut share = Reader(share.context("the server sends no key")?);
        let group = share.number(2).context("the server sends no key")? as u16;

        if random == AGAIN {
            ensure!(!self.is_second, "the server wants a third hello");
            self.is_second = true;
            self.suite = Some(suite);
            let hash = suite.hash(&self.first);
            let mut seen = digest::Context::new(suite.digest);
            seen.update(&[HASH, 0, 0, suite.size() as u8]);
            seen.update(hash.as_ref());
            seen.update(message);
            self.shares.change(group)?;
            let (group, key) = self.shares.public()?.pop().context("there is no key")?;
            let key = sized(&[&group.to_be_bytes(), &sized(&key)[..]].concat());
            self.hello
                .extensions
                .iter_mut()
                .filter(|(kind, _)| *kind == SHARES)
                .for_each(|(_, content)| content.clone_from(&key));
            if let Some(cookie) = cookie {
                self.hello.extensions.insert(1, (COOKIE, cookie.to_vec()));
            }
            // A ticket counts only for the same hash.
            self.hello.ticket = self.hello.ticket.take().filter(|ticket| ticket.suite.digest == suite.digest);
            let hello = self.hello.write(Some(&seen));
            seen.update(&hello);
            self.seen = Some(seen);
            return Ok(Progress::Again(hello));
        }

        ensure!(self.suite.is_none_or(|known| known.id == suite.id), "the server has changed its mind");
        let key = share.sized(2).context("the server sends no key")?;
        let shared = self.shares.agree(group, key)?;
        let ticket = self.hello.ticket.take();
        self.hello.ticket = match (chosen, ticket) {
            (None, _) => None,
            (Some(0), Some(ticket)) if ticket.suite.digest == suite.digest => Some(ticket),
            _ => bail!("the server takes a ticket that it did not get"),
        };
        if self.seen.is_none() {
            let mut seen = digest::Context::new(suite.digest);
            seen.update(&self.first);
            self.seen = Some(seen);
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
            None => self.config.check(&chain)?,
            Some(secret) => {
                let is_right = || {
                    let (_, proof) = leaf.split_at_checked(leaf.len().checked_sub(64)?)?;
                    hmac::verify(&hmac::Key::new(HMAC_SHA512, &secret), ed25519_key(leaf)?, proof).ok()
                };
                ensure!(
                    is_right().is_some(),
                    "REALITY does not fit: the server shows the certificate of another site. The password, the short id or the clock is wrong, or someone is in between"
                );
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
        let (key, nothing) = (suite.proof(client), suite.hash(&[]));
        let last = suite.extract(&suite.derive(secret, "derived", nothing.as_ref()), suite.zero().bytes());
        self.see(message);
        let seen = self.so_far()?;
        let client = suite.derive(&last, "c ap traffic", seen.as_ref());
        let server = suite.derive(&last, "s ap traffic", seen.as_ref());

        let mut messages = Vec::new();
        if self.settings {
            // Ours are empty, like those of Chrome.
            let [high, low] = SETTINGS.to_be_bytes();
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
fn record(out: &mut Vec<u8>, minor: u8, message: &[u8]) {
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
        Ok(Self { handshake, incoming: Vec::new(), messages: Vec::new(), keys: None, changed: false, made: None })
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
            while let Some(size) = tls::message(&self.messages)? {
                let rest = self.messages.split_off(size);
                let message = std::mem::replace(&mut self.messages, rest);
                match self.handshake.take(&message)? {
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

    pub fn finish(self) -> Result<Done> {
        Ok(Done {
            keys: self.made.context("the handshake is not complete")?,
            protocol: self.handshake.protocol,
            rest: self.incoming,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> =
            text.bytes().filter_map(|byte| (byte as char).to_digit(16)).map(|digit| digit as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    fn config(trust: Trust, protocols: &[&str]) -> Rc<Config> {
        Rc::new(Config::new("www.example.com", trust, protocols.iter().map(|name| (*name).to_owned()).collect()))
    }

    fn names() -> Trust {
        Trust::Names { names: vec!["www.example.com".into()], pins: Vec::new() }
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
        let address = Rc::new(Config::new("192.0.2.1", names(), Vec::new()));
        let (_, hello) = Handshake::new(&address, false, None).unwrap();
        assert!(parts(&hello).1.iter().all(|(kind, _)| *kind != SERVER_NAME && *kind != PROTOCOLS));
    }

    /// The other side of REALITY, as the server does it.
    #[test]
    fn a_server_recognises_us() {
        let server = random::<32>().unwrap();
        let trust = Trust::Reality { key: x25519(server, X25519_BASEPOINT_BYTES), id: *b"\x01\x23\0\0\0\0\0\0" };
        let (made, mut hello) = Handshake::new(&config(trust, &["h2"]), true, None).unwrap();
        let list = parts(&hello).1;
        let shares = &list.iter().find(|(kind, _)| *kind == SHARES).unwrap().1;
        let shared = x25519(server, shares[shares.len() - 32..].try_into().unwrap());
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

    #[test]
    fn keys_of_curves_agree() {
        let mut ours = Shares::new(true).unwrap();
        assert!(ours.change(X25519).is_err());
        ours.change(P256).unwrap();
        let (group, public) = ours.public().unwrap().pop().unwrap();
        assert_eq!((group, public.len()), (P256, 65));
        let theirs = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).unwrap();
        let their_public = theirs.compute_public_key().unwrap();
        let shared =
            agreement::agree_ephemeral(theirs, &agreement::UnparsedPublicKey::new(&ECDH_P256, public), <[u8]>::to_vec)
                .unwrap();
        assert_eq!(ours.agree(P256, their_public.as_ref()).unwrap(), shared);
        assert!(Shares::new(true).unwrap().agree(HYBRID, &[0; 1120]).is_err());
        assert!(Shares::new(false).unwrap().agree(X25519, &[0; 32]).is_err());
    }
}
