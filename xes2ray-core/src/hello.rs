//! The first message of a handshake, and the secrets that belong to it.

use anyhow::{Context, Result, bail, ensure};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::DecapsulationKey;
use ring::agreement::{self, ECDH_P256, ECDH_P384, EphemeralPrivateKey};
use ring::rand::SystemRandom;
use ring::{digest, hmac};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

use crate::browsers::{HYBRID, Item, Look, NEWEST, P256, P384, STRANGE, X25519};
use crate::ech::Lock;
use crate::handshake::{Ticket, random};
use crate::sys;

/// How long the parts of ML-KEM-768 in the hybrid are.
const KEM_TEXT: usize = 1088;

// Extensions.
pub const SERVER_NAME: u16 = 0;
pub const PROTOCOLS: u16 = 16;
pub const PADDING: u16 = 21;
pub const TICKET: u16 = 41;
pub const VERSIONS: u16 = 43;
pub const COOKIE: u16 = 44;
pub const SHARES: u16 = 51;
/// Of QUIC.
pub const PARAMETERS: u16 = 57;
pub const HIDDEN: u16 = 0xfe0d;

/// Authorities that Chrome trusts and has numbers for.
const ANCHORS: [(&[u8], &[u8]); 3] = [
    (&[0x82, 0xdf, 0x13, 0x02], &[0x01, 0x06, 0x0d, 0x0e, 0x0f, 0x12, 0x13, 0x14]),
    (&[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01], &[0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x12, 0x13]),
    (&[0xd6, 0x79, 0x09], &[0x01, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0a, 0x0b, 0x0c, 0x0d, 0x0f]),
];

/// The secrets for the exchange of keys. Each group has its own.
pub struct Shares {
    /// Those that the server gets keys for.
    groups: Vec<u16>,
    pub plain: [u8; 32],
    hybrid: Option<([u8; 32], Box<DecapsulationKey>)>,
    curves: Vec<(u16, EphemeralPrivateKey)>,
}

pub fn public(secret: [u8; 32]) -> [u8; 32] {
    x25519(secret, X25519_BASEPOINT_BYTES)
}

pub fn exchange(secret: [u8; 32], theirs: &[u8]) -> Result<[u8; 32]> {
    let shared = x25519(secret, theirs.try_into().ok().context("the key of the server has a wrong size")?);
    ensure!(shared != [0; 32], "the key of the server is of no use");
    Ok(shared)
}

impl Shares {
    pub fn new(groups: Vec<u16>) -> Result<Self> {
        let mut made = Self { groups: Vec::new(), plain: random()?, hybrid: None, curves: Vec::new() };
        // Firefox uses one key twice.
        let is_same = groups.starts_with(&[HYBRID, X25519, P256]);
        for group in groups {
            made.add(group, is_same)?;
        }
        Ok(made)
    }

    fn add(&mut self, group: u16, is_same: bool) -> Result<()> {
        let algorithm = match group {
            X25519 => None,
            HYBRID => {
                let secret = if is_same { self.plain } else { random()? };
                self.hybrid = Some((secret, Box::new(DecapsulationKey::from_seed(random::<64>()?.into()))));
                None
            }
            P256 => Some(&ECDH_P256),
            P384 => Some(&ECDH_P384),
            _ => bail!("the server wants keys of another kind: {group:#06x}"),
        };
        if let Some(algorithm) = algorithm {
            let key =
                EphemeralPrivateKey::generate(algorithm, &SystemRandom::new()).ok().context("no random numbers")?;
            self.curves.push((group, key));
        }
        self.groups.push(group);
        Ok(())
    }

    /// Takes another group that the server has asked for.
    pub fn change(&mut self, group: u16) -> Result<()> {
        ensure!(!self.groups.contains(&group), "the server asks for a key that it has got");
        *self = Self::new(vec![group])?;
        Ok(())
    }

    /// What the server gets to know: groups with keys.
    pub fn public(&self) -> Result<Vec<(u16, Vec<u8>)>> {
        let key = |group: &u16| {
            let key = match (*group, &self.hybrid) {
                (X25519, _) => public(self.plain).to_vec(),
                (HYBRID, Some((secret, key))) => [&key.encapsulation_key().to_bytes()[..], &public(*secret)].concat(),
                (group, _) => {
                    let found = self.curves.iter().find(|(known, _)| *known == group);
                    let (_, key) = found.context("there is no such key")?;
                    key.compute_public_key().ok().context("a key is wrong")?.as_ref().to_vec()
                }
            };
            Ok((*group, key))
        };
        self.groups.iter().map(key).collect()
    }

    pub fn agree(&mut self, group: u16, theirs: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.groups.contains(&group), "the server takes a key that it did not get");
        match (group, self.hybrid.take()) {
            (X25519, _) => exchange(self.plain, theirs).map(|shared| shared.to_vec()),
            (HYBRID, Some((secret, key))) => {
                let (text, public) =
                    theirs.split_at_checked(KEM_TEXT).context("the key of the server has a wrong size")?;
                let shared = key.decapsulate_slice(text).ok().context("the key of the server has a wrong size")?;
                Ok([&shared[..], &exchange(secret, public)?].concat())
            }
            _ => {
                let at = self.curves.iter().position(|(known, _)| *known == group).context("the key was used")?;
                let algorithm = if group == P256 { &ECDH_P256 } else { &ECDH_P384 };
                let theirs = agreement::UnparsedPublicKey::new(algorithm, theirs);
                agreement::agree_ephemeral(self.curves.swap_remove(at).1, &theirs, <[u8]>::to_vec)
                    .ok()
                    .context("the key of the server is wrong")
            }
        }
    }
}

pub fn list(items: impl IntoIterator<Item = u16>) -> Vec<u8> {
    items.into_iter().flat_map(u16::to_be_bytes).collect()
}

/// Something with its length in front.
pub fn sized(content: &[u8]) -> Vec<u8> {
    [&(content.len() as u16).to_be_bytes(), content].concat()
}

/// The same with a shorter length.
fn short(content: &[u8]) -> Vec<u8> {
    [&[content.len() as u8], content].concat()
}

/// The content of the extension with a name.
pub fn name(name: &str) -> Vec<u8> {
    sized(&[&[0], &sized(name.as_bytes())[..]].concat())
}

/// The parts of a hello, put together.
pub fn message(random: &[u8; 32], session: &[u8], ciphers: &[u8], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0, 3, 3];
    out.extend_from_slice(random);
    out.extend_from_slice(&short(session));
    out.extend_from_slice(&sized(ciphers));
    out.extend_from_slice(&[1, 0]);
    let start = out.len();
    out.extend_from_slice(&[0, 0]);
    for (kind, content) in extensions {
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&sized(content));
    }
    measure(&mut out, start, 0);
    out
}

/// Fills in the lengths of a hello. Its extensions begin at `start`, and `more` bytes follow.
fn measure(hello: &mut [u8], start: usize, more: usize) {
    let size = hello.len() + more;
    hello[1..4].copy_from_slice(&((size - 4) as u32).to_be_bytes()[1..]);
    hello[start..start + 2].copy_from_slice(&((size - start - 2) as u16).to_be_bytes());
}

/// What a hello is for.
#[derive(Clone, Copy, Default)]
pub struct Wish<'a> {
    pub name: Option<&'a str>,
    pub protocols: &'a [String],
    /// It has to fit into one packet, for networks that lose larger ones.
    pub is_small: bool,
    /// It promises nothing that is very new.
    pub is_modest: bool,
}

pub struct Hello {
    pub random: [u8; 32],
    pub session: Vec<u8>,
    pub ciphers: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub ticket: Option<Ticket>,
    /// Hides the real hello in this one.
    pub lock: Option<Box<Lock>>,
}

impl Hello {
    /// What a browser sends. `parameters` are for QUIC.
    pub fn new(look: &Look, wish: Wish, parameters: Option<Vec<u8>>) -> Result<(Self, Shares)> {
        let dice = random::<64>()?;
        let strange = |at: usize| u16::from(dice[at] & 0xf0 | 0x0a) * 0x0101;
        let (first, mut last) = (strange(0), strange(1));
        if first == last {
            last ^= 0x1010;
        }
        // Distinct GREASE slots for groups, signature schemes, and supported versions.
        let place = |kind: u16| match kind {
            crate::browsers::GROUPS => 3,
            crate::browsers::SCHEMES => 4,
            crate::browsers::VERSIONS => 5,
            _ => usize::from(kind % 5) + 6,
        };
        // Some want only the large key.
        let is_small = wish.is_small && look.shares().iter().any(|group| ![STRANGE, HYBRID].contains(group));
        let is_wanted = |value: &u16| {
            !(is_small && *value == HYBRID || (wish.is_modest || wish.is_small) && NEWEST.contains(value))
        };
        let values = |place: usize, values: &[u16]| {
            let clear = |value: &u16| if *value == STRANGE { strange(place) } else { *value };
            list(values.iter().filter(|value| is_wanted(value)).map(clear))
        };
        let shares: Vec<u16> =
            look.shares().iter().copied().filter(|group| *group != STRANGE && is_wanted(group)).collect();
        let shares = Shares::new(shares)?;
        let speaks = |name: &str| wish.protocols.iter().any(|known| known == name);

        let mut extensions = Vec::with_capacity(look.items.len() + 2);
        let mut values_seen = 0;
        for item in &look.items {
            extensions.push(match item {
                Item::Strange => {
                    values_seen += 1;
                    if values_seen == 1 { (first, Vec::new()) } else { (last, vec![0]) }
                }
                Item::Name => match wish.name {
                    Some(host) => (SERVER_NAME, name(host)),
                    None => continue,
                },
                Item::Protocols(own) => {
                    // Its own list is for those who have no special wish.
                    let own =
                        if own.is_empty() || !speaks("h2") || wish.protocols.len() < 2 { wish.protocols } else { own };
                    if own.is_empty() {
                        continue;
                    }
                    let all: Vec<u8> = own.iter().flat_map(|name| short(name.as_bytes())).collect();
                    (PROTOCOLS, sized(&all))
                }
                Item::Short(kind, list) => (*kind, short(&values(place(*kind), list))),
                Item::Long(kind, list) => (*kind, sized(&values(place(*kind), list))),
                Item::Shares(groups) => {
                    let mut keys = Vec::new();
                    if groups.contains(&STRANGE) {
                        keys.extend_from_slice(&list([strange(place(crate::browsers::GROUPS)), 1]));
                        keys.push(0);
                    }
                    for (group, key) in shares.public()? {
                        keys.extend_from_slice(&group.to_be_bytes());
                        keys.extend_from_slice(&sized(&key));
                    }
                    (SHARES, sized(&keys))
                }
                Item::Settings(kind) => match ["h2", "h3"].into_iter().find(|name| speaks(name)) {
                    Some(name) => (*kind, sized(&short(name.as_bytes()))),
                    None => continue,
                },
                Item::Hidden(ciphers, sizes) => {
                    let cipher = ciphers[usize::from(dice[8]) % ciphers.len()] as u8;
                    let payload = &random::<240>()?[..sizes[usize::from(dice[9]) % sizes.len()]];
                    let head = [0, 0, 1, 0, cipher, dice[10]];
                    (HIDDEN, [&head, &sized(&public(random()?))[..], &sized(payload)].concat())
                }
                Item::Anchors if wish.is_small || wish.is_modest => continue,
                Item::Anchors => {
                    let ids = ANCHORS
                        .iter()
                        .flat_map(|(start, ends)| ends.iter().map(move |end| short(&[*start, &[*end]].concat())));
                    (0xca34, sized(&ids.collect::<Vec<_>>().concat()))
                }
                Item::Padding => (PADDING, Vec::new()),
                Item::Fixed(kind, content) => (*kind, content.clone()),
            });
        }
        if !extensions.iter().any(|(kind, _)| *kind == PROTOCOLS) && speaks("h2") {
            // Without that nobody would speak HTTP/2 with us.
            extensions.push((
                PROTOCOLS,
                sized(&wish.protocols.iter().flat_map(|name| short(name.as_bytes())).collect::<Vec<_>>()),
            ));
        }
        let session = if parameters.is_some() { Vec::new() } else { random::<32>()?.to_vec() };
        if let Some(parameters) = parameters {
            extensions.push((PARAMETERS, parameters));
        }
        if look.is_shuffled {
            // What is at the ends keeps its place.
            let end = extensions.iter().rposition(|(kind, _)| *kind == last).unwrap_or(extensions.len());
            for at in (2..end).rev() {
                let other = 11 + at % 24 * 2;
                extensions.swap(at, 1 + usize::from(u16::from_be_bytes([dice[other], dice[other + 1]])) % at);
            }
        }
        let ciphers = values(2, &look.ciphers);
        Ok((Self { random: random()?, session, ciphers, extensions, ticket: None, lock: None }, shares))
    }

    /// Whether this ClientHello includes the given extension type.
    pub fn has(&self, wanted: u16) -> bool {
        self.extensions.iter().any(|(kind, _)| *kind == wanted)
    }

    /// Changes an extension, or adds it.
    pub fn set(&mut self, wanted: u16, content: &[u8]) {
        match self.extensions.iter_mut().find(|(kind, _)| *kind == wanted) {
            Some((_, known)) => *known = content.to_vec(),
            None => self.extensions.insert(self.extensions.len().min(1), (wanted, content.to_vec())),
        }
    }

    /// The whole message. A ticket comes with a proof that we know its secret, for which `before` is what was
    /// said before this message.
    pub fn write(&mut self, before: Option<&digest::Context>) -> Result<Vec<u8>> {
        if let Some(mut lock) = self.lock.take() {
            // Such a hello is long enough.
            self.extensions.retain(|(kind, _)| *kind != PADDING);
            lock.close(self)?;
            self.lock = Some(lock);
            return Ok(message(&self.random, &self.session, &self.ciphers, &self.extensions));
        }
        let (mut proof, mut last) = (0, Vec::new());
        if let Some(Ticket { suite, ticket, added, since, .. }) = &self.ticket {
            let age = (sys::time().saturating_sub(*since) as u32).wrapping_add(*added);
            let ticket = sized(&[&sized(ticket)[..], &age.to_be_bytes()].concat());
            proof = 2 + 1 + suite.size();
            last = [&TICKET.to_be_bytes(), &((ticket.len() + proof) as u16).to_be_bytes(), &ticket[..]].concat();
        }
        let start = 6 + 32 + 1 + self.session.len() + 2 + self.ciphers.len() + 2;
        let others = self.extensions.iter().filter(|(kind, _)| *kind != PADDING);
        let size = start + 2 + others.map(|(_, content)| 4 + content.len()).sum::<usize>() + last.len() + proof;
        if let Some(at) = self.extensions.iter().position(|(kind, _)| *kind == PADDING) {
            // Some servers of old times cannot take a hello of these sizes.
            if (256..512).contains(&size) {
                self.extensions[at].1 = vec![0; (512 - size).saturating_sub(4).max(1)];
            } else {
                self.extensions.remove(at);
            }
        }
        let mut out = message(&self.random, &self.session, &self.ciphers, &self.extensions);
        out.extend_from_slice(&last);
        measure(&mut out, start, proof);
        if let Some(Ticket { suite, secret, .. }) = &self.ticket {
            let early = suite.extract(&suite.zero(), secret.bytes());
            let key = suite.proof(&suite.derive(&early, "res binder", suite.hash(&[]).as_ref()));
            let mut seen = before.cloned().unwrap_or_else(|| digest::Context::new(suite.digest));
            seen.update(&out);
            let made = hmac::sign(&key, seen.finish().as_ref());
            out.extend_from_slice(&[0, suite.size() as u8 + 1, suite.size() as u8]);
            out.extend_from_slice(made.as_ref());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(look: &str, protocols: &[&str]) -> Vec<u8> {
        let protocols: Vec<_> = protocols.iter().map(|name| (*name).to_owned()).collect();
        let wish = Wish { name: Some("www.example.com"), protocols: &protocols, ..Wish::default() };
        Hello::new(&Look::find(look, false).unwrap(), wish, None).unwrap().0.write(None).unwrap()
    }

    /// The sizes are those of uTLS.
    #[test]
    fn sizes_are_right() {
        let usual = ["h2", "http/1.1"];
        for (look, sizes) in [
            ("360", &[245][..]),
            ("360_11_0", &[512]),
            ("chrome_58", &[230]),
            ("chrome_70", &[512]),
            ("chrome_83", &[512]),
            ("qq", &[512]),
            ("chrome_106_shuffle", &[512]),
            ("chrome_120", &[512, 530, 562, 594]),
            ("chrome_133", &[1720, 1752, 1784, 1816]),
            ("chrome_155", &[1918, 1950, 1982, 2014]),
            ("firefox_55", &[219]),
            ("firefox_65", &[512]),
            ("firefox_120", &[658]),
            ("firefox_148", &[1885]),
            ("ios_12_1", &[273]),
            ("ios_13", &[512]),
            ("ios_14", &[512]),
            ("safari_16_0", &[512]),
            ("safari_26_3", &[1723, 1755, 1787, 1819]),
        ] {
            for _ in 0..4 {
                let size = hello(look, &usual).len();
                assert!(sizes.contains(&size), "{look} {size}");
            }
        }
        // With our protocols it is longer than the one of uTLS.
        assert_eq!((hello("android", &[]).len(), hello("android", &usual).len()), (317, 317 + 18));
    }

    #[test]
    fn keys_of_curves_agree() {
        let mut ours = Shares::new(vec![X25519]).unwrap();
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
        assert!(Shares::new(vec![X25519]).unwrap().agree(HYBRID, &[0; 1120]).is_err());
        assert!(Shares::new(vec![HYBRID, X25519]).unwrap().agree(X25519, &[0; 32]).is_err());
        let firefox = Shares::new(vec![HYBRID, X25519, P256]).unwrap().public().unwrap();
        assert_eq!(firefox[0].1[1184..], firefox[1].1);
    }
}
