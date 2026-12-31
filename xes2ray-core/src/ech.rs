//! A hello inside another one (RFC 9849). Everyone on the way sees only the name of the company that the server
//! belongs to. The one inside is encrypted with a key that the server has published, as HPKE does it (RFC 9180).

use anyhow::{Context, Result};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hmac::{self, HMAC_SHA256};

use crate::handshake::random;
use crate::hello::{self, HIDDEN, Hello, PADDING, PROTOCOLS, SERVER_NAME, VERSIONS, exchange, list, public, sized};
use crate::sniff::Reader;
use crate::tls::TAG;

/// Lists those that are the same outside.
const SAME: u16 = 0xfd00;
/// Not for the hello inside: they are its own, or belong to older versions.
const DIFFERENT: [u16; 9] = [SERVER_NAME, HIDDEN, VERSIONS, PADDING, PROTOCOLS, 11, 23, 35, 0xff01];

const KEM: &[u8] = b"KEM\0\x20";

/// What a server publishes for those who want to hide its name.
#[derive(Clone, Debug, PartialEq)]
pub struct Key {
    raw: Vec<u8>,
    id: u8,
    key: [u8; 32],
    cipher: u8,
    /// How long the names behind this server are at most.
    longest: usize,
    /// The one that everyone may see.
    pub name: String,
}

impl Key {
    /// The first one in a list that this program can use.
    pub fn find(all: &[u8]) -> Result<Self> {
        let mut rest = Reader(Reader(all).sized(2).unwrap_or_default());
        while let start = rest.0
            && let Some(version) = rest.number(2)
            && let Some(content) = rest.sized(2)
        {
            let key = Self::read(&start[..4 + content.len()], content);
            if let Some(key) = key.filter(|_| version == usize::from(HIDDEN)) {
                return Ok(key);
            }
        }
        Err(anyhow::anyhow!("there is no key for hiding the name of the server (ECH) that this program can use"))
    }

    fn read(raw: &[u8], content: &[u8]) -> Option<Self> {
        let mut all = Reader(content);
        let (id, kind, key, ciphers) = (all.number(1)?, all.number(2)?, all.sized(2)?, all.sized(2)?);
        let (longest, name) = (all.number(1)?, all.sized(1)?);
        let mut others = Reader(all.sized(2)?);
        while !others.0.is_empty() {
            let kind = others.number(2)?;
            others.sized(2)?;
            // It is not possible without knowing this one.
            if kind >= 0x8000 {
                return None;
            }
        }
        let cipher = ciphers.as_chunks::<4>().0.iter().find_map(|pair| match pair {
            [0, 1, 0, cipher @ 1..=3] => Some(*cipher),
            _ => None,
        })?;
        let name = std::str::from_utf8(name).ok().filter(|name| !name.is_empty() && kind == 0x20)?.to_owned();
        Some(Self { raw: raw.to_vec(), id: id as u8, key: key.try_into().ok()?, cipher, longest, name })
    }
}

fn sign(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut made = hmac::Context::with_key(&hmac::Key::new(HMAC_SHA256, key));
    parts.iter().for_each(|part| made.update(part));
    let mut out = [0; 32];
    out.copy_from_slice(made.sign().as_ref());
    out
}

fn extract(suite: &[u8], salt: &[u8], label: &[u8], secret: &[u8]) -> [u8; 32] {
    sign(salt, &[b"HPKE-v1", suite, label, secret])
}

/// Nothing that is needed is longer than one round.
fn expand(suite: &[u8], secret: &[u8; 32], label: &[u8], content: &[u8], out: &mut [u8]) {
    let size = (out.len() as u16).to_be_bytes();
    out.copy_from_slice(&sign(secret, &[&size, b"HPKE-v1", suite, label, content, &[1]])[..out.len()]);
}

struct Seal {
    key: LessSafeKey,
    nonce: [u8; 12],
    number: u8,
}

impl Seal {
    /// For whoever has the other half of `key`. `own` is a secret for this purpose only.
    fn new(key: [u8; 32], cipher: u8, info: &[&[u8]], own: [u8; 32]) -> Result<Self> {
        let early = extract(KEM, b"", b"eae_prk", &exchange(own, &key)?);
        let mut shared = [0; 32];
        expand(KEM, &early, b"shared_secret", &[public(own), key].concat(), &mut shared);

        let suite = [&b"HPKE\0\x20\0\x01\0"[..], &[cipher]].concat();
        let info = extract(&suite, b"", b"info_hash", &info.concat());
        let context = [&[0][..], &extract(&suite, b"", b"psk_id_hash", b""), &info].concat();
        let secret = extract(&suite, &shared, b"secret", b"");
        let cipher = [&AES_128_GCM, &AES_256_GCM, &CHACHA20_POLY1305][usize::from(cipher) - 1];
        let (mut key, mut nonce) = ([0; 32], [0; 12]);
        let key = &mut key[..cipher.key_len()];
        expand(&suite, &secret, b"key", &context, key);
        expand(&suite, &secret, b"base_nonce", &context, &mut nonce);
        let key = UnboundKey::new(cipher, key).ok().context("a key of a wrong size")?;
        Ok(Self { key: LessSafeKey::new(key), nonce, number: 0 })
    }

    fn seal(&mut self, around: &[u8], content: &mut Vec<u8>) -> Result<()> {
        let mut nonce = self.nonce;
        nonce[11] ^= self.number;
        self.number += 1;
        let nonce = Nonce::assume_unique_for_key(nonce);
        self.key.seal_in_place_append_tag(nonce, Aad::from(around), content).ok().context("sealing")
    }
}

/// Puts a hello inside another one.
pub struct Lock {
    key: Key,
    seal: Seal,
    /// The other half of our secret. The server gets it only once.
    share: Vec<u8>,
    /// The real name.
    name: Option<Vec<u8>>,
    pub random: [u8; 32],
    /// The hello inside as a whole. If the server finds it, only this one counts.
    pub inner: Vec<u8>,
}

impl Lock {
    pub fn new(key: Key, name: Option<&str>) -> Result<Self> {
        let own = random()?;
        let seal = Seal::new(key.key, key.cipher, &[b"tls ech\0", &key.raw], own)?;
        let name = name.map(hello::name);
        Ok(Self { key, seal, share: public(own).to_vec(), name, random: random()?, inner: Vec::new() })
    }

    /// Hides the real hello in this one.
    pub fn close(&mut self, hello: &mut Hello) -> Result<()> {
        let mut own = vec![(HIDDEN, vec![1])];
        own.extend(self.name.clone().map(|name| (SERVER_NAME, name)));
        own.push((VERSIONS, vec![2, 3, 4]));
        let is_strange = |kind: u16| kind & 0x0f0f == 0x0a0a && kind >> 8 == kind & 0xff;
        let same = hello.extensions.iter().filter(|(kind, _)| !DIFFERENT.contains(kind) && !is_strange(*kind));
        let same: Vec<_> = same.cloned().collect();
        let kinds = list(same.iter().map(|(kind, _)| *kind));
        let short = [&own[..], &[(SAME, [&[kinds.len() as u8], &kinds[..]].concat())]].concat();
        self.inner = hello::message(&self.random, &hello.session, &hello.ciphers, &[own, same].concat());

        let mut content = hello::message(&self.random, &[], &hello.ciphers, &short).split_off(4);
        // How long it is must not tell which name it is.
        let padding = match &self.name {
            Some(name) => self.key.longest.saturating_sub(name.len() - 5),
            None => self.key.longest + 9,
        };
        content.resize((content.len() + padding).next_multiple_of(32), 0);

        let head = [&[0, 0, 1, 0, self.key.cipher, self.key.id], &sized(&std::mem::take(&mut self.share))[..]].concat();
        hello.set(HIDDEN, &[&head[..], &sized(&vec![0; content.len() + TAG])].concat());
        let around = hello::message(&hello.random, &hello.session, &hello.ciphers, &hello.extensions);
        self.seal.seal(&around[4..], &mut content)?;
        hello.set(HIDDEN, &[head, sized(&content)].concat());
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::browsers::Look;
    use crate::hello::Wish;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> =
            text.bytes().filter_map(|byte| (byte as char).to_digit(16)).map(|digit| digit as u8).collect();
        digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
    }

    /// From RFC 9180, A.1.1.
    #[test]
    fn secrets_are_those_of_the_standard() {
        let own = hex("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736");
        let theirs = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let mut seal = Seal::new(theirs.try_into().unwrap(), 1, &[&info], own.try_into().unwrap()).unwrap();
        assert_eq!(seal.nonce.to_vec(), hex("56d890e5accaaf011cff4b7d"));
        for made in [
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
            "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
        ] {
            let around = format!("Count-{}", seal.number);
            let mut content = hex("4265617574792069732074727574682c20747275746820626561757479");
            seal.seal(around.as_bytes(), &mut content).unwrap();
            assert_eq!(content, hex(made));
        }
    }

    /// A list with a key that belongs to `secret`.
    pub fn published(secret: [u8; 32], name: &str) -> Vec<u8> {
        let head = [&[7, 0, 0x20][..], &sized(&public(secret)), &sized(&[0, 1, 0, 3, 0, 1, 0, 1])].concat();
        let key = [&head[..], &[64, name.len() as u8], name.as_bytes(), &[0, 0]].concat();
        let unknown = [&[0xfe, 0x0a][..], &sized(b"something else")].concat();
        sized(&[&unknown[..], &[0xfe, 0x0d], &sized(&key)].concat())
    }

    #[test]
    fn a_key_is_found() {
        let list = published([5; 32], "company.example");
        let key = Key::find(&list).unwrap();
        assert_eq!((key.id, key.cipher, key.longest, &key.name[..]), (7, 3, 64, "company.example"));
        assert_eq!(key.raw, list[2 + 18..]);
        assert!(Key::find(&list[..30]).is_err() && Key::find(&[1, 1, 4, 5, 1, 4]).is_err() && Key::find(&[]).is_err());
    }

    #[test]
    fn nobody_sees_the_name() {
        let key = Key::find(&published([5; 32], "company.example")).unwrap();
        for look in ["chrome", "firefox", "ios"] {
            let wish = Wish { name: Some(&key.name), protocols: &["h2".into()], ..Wish::default() };
            let (mut hello, _) = Hello::new(&Look::find(look, false).unwrap(), wish, None).unwrap();
            hello.lock = Some(Box::new(Lock::new(key.clone(), Some("secret.example")).unwrap()));
            let first = hello.write(None).unwrap();
            let find = |text: &[u8], all: &[u8]| all.windows(text.len()).any(|part| part == text);
            assert!(find(b"company.example", &first) && !find(b"secret", &first), "{look}");
            let inner = &hello.lock.as_ref().unwrap().inner;
            assert!(find(b"secret.example", inner) && !find(b"company", inner) && find(&[0, 43, 0, 3, 2, 3, 4], inner));
            let size = |hello: &Hello| hello.extensions.iter().find(|it| it.0 == HIDDEN).unwrap().1.len();
            let before = size(&hello);
            assert_eq!((before - 6 - 34 - 2 - TAG) % 32, 0);
            // The second one does not need the key again.
            hello.write(None).unwrap();
            assert_eq!(size(&hello), before - 32);
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        crate::nonsense::feed(20_000, &[&published([5; 32], "company.example")], |data| drop(Key::find(data)));
    }
}
