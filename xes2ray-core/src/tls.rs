//! TLS 1.3 (RFC 8446): records, and the keys that open and seal them in the place where they are, so that
//! nothing has to be copied and a connection that is quiet holds no buffers. Those of TLS 1.2 (RFC 5246) look
//! a little different.

use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use ring::aead::{self, AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{self, Digest, SHA256, SHA384};
use ring::hmac::{self, HMAC_SHA256, HMAC_SHA384};

use crate::handshake::Config;

/// In front of what a record carries, and behind it.
pub const HEAD: usize = 5;
pub const TAG: usize = 16;
/// The most that a record carries, and the most it takes.
pub const LARGEST: usize = 16384;
pub const RECORD: usize = HEAD + LARGEST + 256;

/// Has no meaning any more, but someone on the way may look for it.
pub const CHANGE: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const DATA: u8 = 23;

/// The longest message about the connection itself.
const LONGEST: usize = 64 << 10;

/// Constant-time slice equality without using ring's deprecated helper.
pub fn same(one: &[u8], other: &[u8]) -> bool {
    one.len() == other.len() && one.iter().zip(other).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// How large the record is that begins with these bytes.
pub fn size(head: &[u8]) -> Result<usize> {
    ensure!(matches!(head[0], CHANGE..=DATA) && head[1] == 3, "the server does not speak TLS");
    let size = HEAD + usize::from(u16::from_be_bytes([head[3], head[4]]));
    ensure!(size <= RECORD, "a record is too large");
    Ok(size)
}

/// The first complete message of a handshake in `data`, and how long it is.
pub fn message(data: &[u8]) -> Result<Option<usize>> {
    let Some(head) = data.first_chunk::<4>() else { return Ok(None) };
    let size = 4 + u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
    ensure!(size <= LONGEST, "a message is too long");
    Ok(Some(size).filter(|size| data.len() >= *size))
}

/// Says what the server means when it ends a connection.
pub fn alert(content: &[u8]) -> anyhow::Error {
    let number = content.get(1).copied().unwrap_or(0);
    let name = match number {
        0 => "it is done",
        10 => "an unexpected message",
        20 => "a wrong key",
        40 => "nothing in common",
        42..=46 | 48 | 49 => "a problem with a certificate",
        47 => "something is not allowed",
        50 | 51 => "something cannot be read",
        70 => "another version of TLS",
        80 => "its own mistake",
        112 => "it does not know this name",
        116 => "it wants a certificate",
        120 => "no common protocol",
        _ => "unknown",
    };
    anyhow::anyhow!("the server ends the connection: alert {number}, {name}")
}

/// A way to encrypt, and the hash that goes with it.
#[derive(Clone, Copy)]
pub struct Suite {
    pub id: u16,
    pub cipher: &'static aead::Algorithm,
    pub digest: &'static digest::Algorithm,
    hmac: hmac::Algorithm,
}

/// What keys are made of. It is as long as the hash.
#[derive(Clone)]
pub struct Secret {
    bytes: [u8; 48],
    size: usize,
}

impl Secret {
    pub fn new(from: &[u8]) -> Self {
        let mut bytes = [0; 48];
        bytes[..from.len()].copy_from_slice(from);
        Self { bytes, size: from.len() }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.size]
    }
}

impl Suite {
    pub fn find(id: u16) -> Option<Self> {
        let (cipher, digest, hmac) = match id {
            0x1301 => (&AES_128_GCM, &SHA256, HMAC_SHA256),
            0x1302 => (&AES_256_GCM, &SHA384, HMAC_SHA384),
            0x1303 => (&CHACHA20_POLY1305, &SHA256, HMAC_SHA256),
            _ => return None,
        };
        Some(Self { id, cipher, digest, hmac })
    }

    /// One of TLS 1.2. The others that browsers still offer are not safe enough.
    pub fn old(id: u16) -> Option<Self> {
        let new = match id {
            0xc02b | 0xc02f => 0x1301,
            0xc02c | 0xc030 => 0x1302,
            0xcca9 | 0xcca8 => 0x1303,
            _ => return None,
        };
        Self::find(new).map(|suite| Self { id, ..suite })
    }

    /// How TLS 1.2 makes secrets: one hash after the other, until it is enough.
    pub fn stretch(&self, secret: &[u8], label: &str, seed: &[&[u8]], out: &mut [u8]) {
        let key = hmac::Key::new(self.hmac, secret);
        let seed = [label.as_bytes(), &seed.concat()].concat();
        let mut round = hmac::sign(&key, &seed);
        for part in out.chunks_mut(self.size()) {
            let made = hmac::sign(&key, &[round.as_ref(), &seed].concat());
            part.copy_from_slice(&made.as_ref()[..part.len()]);
            round = hmac::sign(&key, round.as_ref());
        }
    }

    /// How long a hash is.
    pub fn size(&self) -> usize {
        self.digest.output_len()
    }

    pub fn hash(&self, data: &[u8]) -> Digest {
        digest::digest(self.digest, data)
    }

    pub fn zero(&self) -> Secret {
        Secret { bytes: [0; 48], size: self.size() }
    }

    pub fn extract(&self, salt: &Secret, secret: &[u8]) -> Secret {
        Secret::new(hmac::sign(&hmac::Key::new(self.hmac, salt.bytes()), secret).as_ref())
    }

    /// HKDF-Expand-Label. Nothing that is needed is longer than the hash, so there is only one round.
    pub fn expand(&self, secret: &Secret, label: &str, context: &[u8], out: &mut [u8]) {
        let mut made = hmac::Context::with_key(&hmac::Key::new(self.hmac, secret.bytes()));
        made.update(&(out.len() as u16).to_be_bytes());
        made.update(&[6 + label.len() as u8]);
        made.update(b"tls13 ");
        made.update(label.as_bytes());
        made.update(&[context.len() as u8]);
        made.update(context);
        made.update(&[1]);
        out.copy_from_slice(&made.sign().as_ref()[..out.len()]);
    }

    /// A secret that follows from another one.
    pub fn derive(&self, secret: &Secret, label: &str, context: &[u8]) -> Secret {
        let mut made = self.zero();
        self.expand(secret, label, context, &mut made.bytes[..self.size()]);
        made
    }

    /// The key for the proof that someone has seen the whole handshake.
    pub fn proof(&self, secret: &Secret) -> hmac::Key {
        hmac::Key::new(self.hmac, self.derive(secret, "finished", &[]).bytes())
    }
}

/// How records look.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    /// Those of TLS 1.3 hide what they are for.
    New,
    /// Those of TLS 1.2 do not,
    Old,
    /// and with AES each says a part of its nonce.
    Long,
}

/// The key of one direction.
pub struct Half {
    key: LessSafeKey,
    iv: [u8; 12],
    number: u64,
    form: Form,
}

impl Half {
    pub fn new(suite: &Suite, secret: &Secret) -> Result<Self> {
        let (mut key, mut iv) = ([0; 32], [0; 12]);
        let key = &mut key[..suite.cipher.key_len()];
        suite.expand(secret, "key", &[], key);
        suite.expand(secret, "iv", &[], &mut iv);
        let key = UnboundKey::new(suite.cipher, key).ok().context("a key of a wrong size")?;
        Ok(Self { key: LessSafeKey::new(key), iv, number: 0, form: Form::New })
    }

    /// One for TLS 1.2. For AES the start of the nonce is shorter.
    pub fn old(suite: &Suite, key: &[u8], start: &[u8]) -> Result<Self> {
        let mut iv = [0; 12];
        iv[..start.len()].copy_from_slice(start);
        let key = UnboundKey::new(suite.cipher, key).ok().context("a key of a wrong size")?;
        let form = if start.len() < iv.len() { Form::Long } else { Form::Old };
        Ok(Self { key: LessSafeKey::new(key), iv, number: 0, form })
    }

    /// Room for a nonce that a record needs behind its header.
    fn lead(&self) -> usize {
        if self.form == Form::Long { 8 } else { 0 }
    }

    /// What TLS 1.2 protects besides the content.
    fn around(&self, kind: u8, size: usize) -> [u8; 13] {
        let mut out = [0, 0, 0, 0, 0, 0, 0, 0, kind, 3, 3, (size >> 8) as u8, size as u8];
        out[..8].copy_from_slice(&self.number.to_be_bytes());
        out
    }

    fn nonce(&mut self) -> Result<Nonce> {
        ensure!(self.number < u64::MAX, "a key has been used too often");
        let mut nonce = self.iv;
        for (byte, number) in nonce[4..].iter_mut().zip(self.number.to_be_bytes()) {
            *byte ^= number;
        }
        self.number += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    /// Opens a whole record where it is. Returns its type, and how much it carries behind the header.
    pub fn open(&mut self, record: &mut [u8]) -> Result<(u8, usize)> {
        if self.form != Form::New {
            return self.open_old(record);
        }
        let (head, body) = record.split_at_mut(HEAD);
        ensure!(head[0] == DATA, "a record that is not encrypted");
        let nonce = self.nonce()?;
        let plain =
            self.key.open_in_place(nonce, Aad::from(&*head), body).ok().context("a record was changed on its way")?;
        let end = plain.iter().rposition(|byte| *byte != 0).context("a record without a type")?;
        ensure!(end <= LARGEST, "a record is too large");
        Ok((plain[end], end))
    }

    fn open_old(&mut self, record: &mut [u8]) -> Result<(u8, usize)> {
        let (kind, lead) = (record[0], self.lead());
        let size = record.len().checked_sub(HEAD + lead + TAG).context("a record is cut")?;
        ensure!(size <= LARGEST, "a record is too large");
        let around = self.around(kind, size);
        let mut nonce = self.nonce()?;
        if lead == 8 {
            let mut said = [0u8; 12];
            said[..4].copy_from_slice(&self.iv[..4]);
            said[4..].copy_from_slice(&record[HEAD..HEAD + 8]);
            nonce = Nonce::assume_unique_for_key(said);
        } else if lead > 0 {
            let said = [&self.iv[..4], &record[HEAD..HEAD + lead]].concat();
            nonce = Nonce::try_assume_unique_for_key(&said).ok().context("a nonce of a wrong size")?;
        }
        let opened = self.key.open_within(nonce, Aad::from(around), &mut record[HEAD..], lead..);
        opened.ok().context("a record was changed on its way")?;
        Ok((kind, size))
    }

    /// Seals a record where it is: room for the header (and what TLS 1.2 needs behind it), the content, room for
    /// the type and the tag. Returns how long it is. TLS 1.2 leaves one byte of the room.
    pub fn seal(&mut self, kind: u8, record: &mut [u8]) -> usize {
        if self.form != Form::New {
            return self.seal_old(kind, record);
        }
        let size = record.len() - HEAD;
        let (head, body) = record.split_at_mut(HEAD);
        let (body, tag) = body.split_at_mut(size - TAG);
        head.copy_from_slice(&[DATA, 3, 3, (size >> 8) as u8, size as u8]);
        body[size - TAG - 1] = kind;
        let nonce = self.nonce().expect("a key has been used too often");
        // This fails only for more than 64 GB.
        let made = self.key.seal_in_place_separate_tag(nonce, Aad::from(&*head), body).expect("sealing a record");
        tag.copy_from_slice(made.as_ref());
        record.len()
    }

    fn seal_old(&mut self, kind: u8, record: &mut [u8]) -> usize {
        let (begin, all) = (HEAD + self.lead(), record.len() - 1);
        let size = all - HEAD;
        record[..HEAD].copy_from_slice(&[kind, 3, 3, (size >> 8) as u8, size as u8]);
        record[HEAD..begin].copy_from_slice(&self.number.to_be_bytes()[..begin - HEAD]);
        let around = self.around(kind, all - TAG - begin);
        let nonce = self.nonce().expect("a key has been used too often");
        let (body, tag) = record[begin..all].split_at_mut(all - TAG - begin);
        let made = self.key.seal_in_place_separate_tag(nonce, Aad::from(around), body).expect("sealing a record");
        tag.copy_from_slice(made.as_ref());
        all
    }

    /// Adds a record with `content` to what is sent.
    pub fn put(&mut self, kind: u8, content: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        let begin = start + HEAD + self.lead();
        out.reserve(begin - start + content.len() + 1 + TAG);
        out.resize(begin, 0);
        out.extend_from_slice(content);
        out.resize(out.len() + 1 + TAG, 0);
        let size = self.seal(kind, &mut out[start..]);
        out.truncate(start + size);
    }
}

/// The keys of a connection.
pub struct Keys {
    suite: Suite,
    open: Half,
    seal: Half,
    /// What the next keys come from.
    server: Secret,
    client: Secret,
    /// Tickets for the next connection belong to this secret.
    tickets: Option<(Rc<Config>, Secret)>,
    /// The start of a message about the connection itself.
    kept: Vec<u8>,
}

impl Keys {
    pub fn new(suite: Suite, client: Secret, server: Secret, tickets: Option<(Rc<Config>, Secret)>) -> Result<Self> {
        Ok(Self {
            open: Half::new(&suite, &server)?,
            seal: Half::new(&suite, &client)?,
            suite,
            server,
            client,
            tickets,
            kept: Vec::new(),
        })
    }

    /// Those of TLS 1.2, which stay the same.
    pub fn old(suite: Suite, open: Half, seal: Half) -> Self {
        let none = Secret::new(&[]);
        Self { suite, open, seal, server: none.clone(), client: none, tickets: None, kept: Vec::new() }
    }

    /// Whether this is TLS 1.2.
    pub fn is_old(&self) -> bool {
        self.seal.form != Form::New
    }

    pub fn open(&mut self, record: &mut [u8]) -> Result<(u8, usize)> {
        let (kind, size) = self.open.open(record)?;
        if kind == DATA && !self.kept.is_empty() {
            // Servers that use the name of another one imitate only the start of a ticket.
            self.kept = Vec::new();
        }
        Ok((kind, size))
    }

    /// Whether this record is the server's last one, which ends the connection. If not, nothing changes.
    pub fn is_end(&mut self, record: &[u8]) -> bool {
        let number = self.open.number;
        let is_end = if record.len() == 24 {
            let mut buf = [0u8; 24];
            buf.copy_from_slice(record);
            self.open.open(&mut buf).is_ok_and(|(kind, _)| kind == ALERT)
        } else {
            self.open.open(&mut record.to_vec()).is_ok_and(|(kind, _)| kind == ALERT)
        };
        if !is_end {
            self.open.number = number;
        }
        is_end
    }

    pub fn seal(&mut self, kind: u8, record: &mut [u8]) -> usize {
        self.seal.seal(kind, record)
    }

    pub fn put(&mut self, kind: u8, content: &[u8], out: &mut Vec<u8>) {
        self.seal.put(kind, content, out);
    }

    /// The same key must not be used for much more than this (RFC 8446, 5.5). TLS 1.2 has no other one.
    pub fn is_used_up(&self) -> bool {
        self.seal.number > 1 << 24 && !self.is_old()
    }

    /// Takes a new key for what we send.
    pub fn renew(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.seal.put(HANDSHAKE, &[24, 0, 0, 1, 0], out);
        self.client = self.suite.derive(&self.client, "traffic upd", &[]);
        self.seal = Half::new(&self.suite, &self.client)?;
        Ok(())
    }

    /// The server has sent something about the connection itself. `out` is for the server.
    pub fn handshake(&mut self, content: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.kept.extend_from_slice(content);
        while let Some(size) = message(&self.kept)? {
            let rest = self.kept.split_off(size);
            let message = std::mem::replace(&mut self.kept, rest);
            match message[..] {
                // The server would like to begin again, which nobody has to.
                [0, ..] if self.is_old() => {}
                _ if self.is_old() => bail!("an unexpected message {}", message[0]),
                [4, ..] => {
                    if let Some((config, secret)) = &self.tickets {
                        config.remember(&self.suite, secret, &message[4..]);
                    }
                }
                // New keys, for the server and perhaps for us too.
                [24, _, _, _, asked] if asked < 2 => {
                    ensure!(self.kept.is_empty(), "something follows the last record with a key");
                    self.server = self.suite.derive(&self.server, "traffic upd", &[]);
                    self.open = Half::new(&self.suite, &self.server)?;
                    if asked == 1 {
                        self.renew(out)?;
                    }
                }
                _ => bail!("an unexpected message {}", message[0]),
            }
        }
        Ok(())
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

    /// From RFC 8448, 3.
    #[test]
    fn secrets_follow_from_each_other() {
        let suite = Suite::find(0x1301).unwrap();
        let early = suite.extract(&suite.zero(), &[0; 32]);
        assert_eq!(early.bytes(), hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"));
        let salt = suite.derive(&early, "derived", suite.hash(&[]).as_ref());
        assert_eq!(salt.bytes(), hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"));
        let shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        let secret = suite.extract(&salt, &shared);
        assert_eq!(secret.bytes(), hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"));
        let seen = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
        let server = suite.derive(&secret, "s hs traffic", &seen);
        assert_eq!(server.bytes(), hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"));
        let mut key = [0; 16];
        suite.expand(&server, "key", &[], &mut key);
        assert_eq!(key.to_vec(), hex("3fce516009c21727d0f2e4e86ee403bc"));
        assert_eq!(Half::new(&suite, &server).unwrap().iv.to_vec(), hex("5d313eb2671276ee13000b30"));
    }

    fn pair() -> (Keys, Keys) {
        let suite = Suite::find(0x1303).unwrap();
        let (a, b) = (Secret::new(&[1; 32]), Secret::new(&[2; 32]));
        (Keys::new(suite, a.clone(), b.clone(), None).unwrap(), Keys::new(suite, b, a, None).unwrap())
    }

    #[test]
    fn records_survive() {
        let (mut client, mut server) = pair();
        for round in 0..3 {
            let mut record = Vec::new();
            client.put(DATA, b"hello\0\0", &mut record);
            assert_eq!(size(&record).unwrap(), record.len());
            assert_eq!(server.open(&mut record).unwrap(), (DATA, 7), "{round}");
            assert_eq!(record[HEAD..HEAD + 7], *b"hello\0\0");
            // Then both take new keys.
            let (mut asks, mut answer) = (Vec::new(), Vec::new());
            client.put(HANDSHAKE, &[24, 0, 0, 1, 1], &mut asks);
            client.client = client.suite.derive(&client.client, "traffic upd", &[]);
            client.seal = Half::new(&client.suite, &client.client).unwrap();
            let (kind, size) = server.open(&mut asks).unwrap();
            assert_eq!((kind, size), (HANDSHAKE, 5));
            server.handshake(&asks[HEAD..HEAD + 2], &mut answer).unwrap();
            assert!(answer.is_empty());
            server.handshake(&asks[HEAD + 2..HEAD + 5], &mut answer).unwrap();
            let (kind, size) = client.open(&mut answer).unwrap();
            assert_eq!((kind, size), (HANDSHAKE, 5));
            client.handshake(&answer.clone()[HEAD..HEAD + size], &mut Vec::new()).unwrap();
        }
    }

    #[test]
    fn the_end_is_recognised() {
        let (mut client, mut server) = pair();
        assert!(!server.is_end(&[23, 3, 3, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        let mut end = Vec::new();
        client.put(ALERT, &[1, 0], &mut end);
        assert_eq!((end.len(), &end[..5]), (24, &[23, 3, 3, 0, 19][..]));
        assert!(server.is_end(&end) && !server.is_end(&end));
    }

    /// What one side seals, the other one can open.
    #[test]
    fn old_records_survive() {
        for (id, iv) in [(0xc02f, 4), (0xc030, 4), (0xcca8, 12)] {
            let suite = Suite::old(id).unwrap();
            let half = || Half::old(&suite, &[7; 32][..suite.cipher.key_len()], &[9; 12][..iv]).unwrap();
            let mut client = Keys::old(suite, half(), half());
            for text in [&b"hello"[..], b"", &[1; LARGEST]] {
                let mut record = vec![5];
                client.put(DATA, text, &mut record);
                assert_eq!(record.len() - 1, HEAD + client.seal.lead() + text.len() + TAG);
                assert_eq!(size(&record[1..]).unwrap(), record.len() - 1);
                let mut wrong = record[1..].to_vec();
                *wrong.last_mut().unwrap() ^= 1;
                assert!(half().open(&mut wrong).is_err());
                assert_eq!(client.open(&mut record[1..]).unwrap(), (DATA, text.len()));
                assert_eq!(record[1 + HEAD..][..text.len()], *text);
            }
            assert!(!client.is_used_up() && client.handshake(&[0, 0, 0, 0], &mut Vec::new()).is_ok());
            assert!(client.handshake(&[24, 0, 0, 1, 0], &mut Vec::new()).is_err());
        }
        assert!(Suite::old(0xc013).is_none() && Suite::old(0x1301).is_none());
    }

    /// A well-known example, which was published on the list of the IETF for TLS.
    #[test]
    fn secrets_are_stretched() {
        let mut out = [0; 100];
        let secret = hex("9bbe436ba940f017b17652849a71db35");
        let seed = hex("a0ba9f936cda311827a6f796ffd5198c");
        Suite::old(0xc02f).unwrap().stretch(&secret, "test label", &[&seed], &mut out);
        assert_eq!(
            out.to_vec(),
            hex("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7
                 077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66")
        );
    }

    #[test]
    fn a_ticket_may_be_cut() {
        let (_, mut server) = pair();
        server.handshake(&[4], &mut Vec::new()).unwrap();
        server.handshake(&[0, 0, 1, 9], &mut Vec::new()).unwrap();
        assert!(server.kept.is_empty());
        assert!(server.handshake(&[8, 0, 0, 0], &mut Vec::new()).is_err());
    }

    #[test]
    fn nonsense_is_no_problem() {
        let ticket = [&[4, 0, 0, 23, 0, 0, 1, 0, 1, 2, 3, 4, 2, 0, 1][..], &[0, 4, 9, 9, 9, 9, 0, 2, 0, 1]].concat();
        crate::nonsense::feed(5000, &[&ticket, &[24, 0, 0, 1, 1, 24, 0, 0, 1, 0]], |data| {
            for size in [1, 7, 100] {
                let (mut client, _) = pair();
                let _ = data.chunks(size).try_for_each(|part| client.handshake(part, &mut Vec::new()));
            }
            let (mut client, mut server) = pair();
            let mut record = data.to_vec();
            alert(data);
            if data.len() >= HEAD && size(data).is_ok_and(|size| size == data.len()) {
                let _ = client.open(&mut record);
            }
            // Also if somebody packs it as it should be.
            let mut out = Vec::new();
            server.put(HANDSHAKE, data, &mut out);
            let (kind, length) = client.open(&mut out).unwrap();
            assert_eq!((kind, &out[HEAD..HEAD + length]), (HANDSHAKE, data));
        });
    }
}
