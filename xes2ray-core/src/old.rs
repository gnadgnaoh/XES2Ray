//! The rest of a handshake in TLS 1.2 (RFC 5246) with a server that knows nothing newer. Only the ways that are
//! still safe are possible: keys that nobody can find out later (RFC 8422), and ciphers that also protect against
//! changes (RFC 5288 and 7905).

use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use ring::aead::CHACHA20_POLY1305;
use ring::digest;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm};
use webpki::EndEntityCert;

use crate::browsers::{P256, P384, X25519};
use crate::handshake::{Config, explain, record};
use crate::hello::Shares;
use crate::sniff::Reader;
use crate::tls::{self, Half, Keys, Suite};

// Messages.
const TICKET: u8 = 4;
const CERTIFICATE: u8 = 11;
const KEY: u8 = 12;
const REQUEST: u8 = 13;
const DONE: u8 = 14;
const OUR_KEY: u8 = 16;
const FINISHED: u8 = 20;
const STATUS: u8 = 22;

/// How long the proof is that someone has seen everything.
const PROOF: usize = 12;

/// What comes next from the server.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Wait {
    Certificate,
    Key,
    Done,
    Finished,
}

pub struct Old {
    config: Rc<Config>,
    suite: Suite,
    /// What both sides have made up: ours, and the server's.
    random: [u8; 64],
    seen: digest::Context,
    /// The secret depends on everything that was said before (RFC 7627).
    is_bound: bool,
    wait: Wait,
    certificate: Vec<u8>,
    /// The group and the key of the server.
    share: (u16, Vec<u8>),
    /// The server wants a certificate of us.
    asked: bool,
    master: [u8; 48],
    keys: Option<(Half, Half)>,
    /// From now on the server encrypts.
    has_changed: bool,
}

/// Ways to sign, as far as they are safe. In TLS 1.2 the curve of a key may be any.
fn ways(scheme: u16) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    use webpki::ring::*;
    match scheme {
        0x0403 => vec![ECDSA_P256_SHA256, ECDSA_P384_SHA256],
        0x0503 => vec![ECDSA_P256_SHA384, ECDSA_P384_SHA384],
        0x0401 => vec![RSA_PKCS1_2048_8192_SHA256],
        0x0501 => vec![RSA_PKCS1_2048_8192_SHA384],
        0x0601 => vec![RSA_PKCS1_2048_8192_SHA512],
        0x0804 => vec![RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
        0x0805 => vec![RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        0x0806 => vec![RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        0x0807 => vec![ED25519],
        _ => Vec::new(),
    }
}

impl Old {
    /// Goes on after the hello of the server. `hellos` are both hellos, and `random` is what is in them.
    pub fn new(config: Rc<Config>, suite: Suite, random: [u8; 64], hellos: [&[u8]; 2], is_bound: bool) -> Self {
        let mut seen = digest::Context::new(suite.digest);
        hellos.iter().for_each(|hello| seen.update(hello));
        Self {
            config,
            suite,
            random,
            seen,
            is_bound,
            wait: Wait::Certificate,
            certificate: Vec::new(),
            share: (0, Vec::new()),
            asked: false,
            master: [0; 48],
            keys: None,
            has_changed: false,
        }
    }

    /// Opens a record, if the server has begun to encrypt.
    pub fn open(&mut self, record: &mut [u8]) -> Result<(u8, usize)> {
        match &mut self.keys {
            Some((open, _)) if self.has_changed => open.open(record),
            _ => Ok((record[0], record.len() - tls::HEAD)),
        }
    }

    /// The server says that it encrypts from now on.
    pub fn change(&mut self) -> Result<()> {
        ensure!(self.wait == Wait::Finished && !self.has_changed, "the server encrypts too early");
        self.has_changed = true;
        Ok(())
    }

    /// Takes a complete message. `out` is for the server. In the end there are the keys.
    pub fn take(&mut self, message: &[u8], out: &mut Vec<u8>) -> Result<Option<Keys>> {
        let (kind, body) = (message[0], &message[4..]);
        match (self.wait, kind) {
            (Wait::Certificate, CERTIFICATE) => {
                let mut rest = Reader(Reader(body).sized(3).context("the certificates are cut")?);
                let mut chain = Vec::new();
                while !rest.0.is_empty() {
                    chain.push(CertificateDer::from(rest.sized(3).context("the certificates are cut")?));
                    ensure!(chain.len() <= 16, "the server shows too many certificates");
                }
                self.config.check(&chain, None)?;
                self.certificate = chain[0].to_vec();
                self.wait = Wait::Key;
            }
            // Whether the certificate is still valid, in the words of who has signed it.
            (Wait::Key, STATUS) => {}
            (Wait::Key, KEY) => {
                self.take_key(body)?;
                self.wait = Wait::Done;
            }
            (Wait::Done, REQUEST) if !self.asked => self.asked = true,
            (Wait::Done, DONE) => {
                self.seen.update(message);
                self.answer(out)?;
                self.wait = Wait::Finished;
                return Ok(None);
            }
            (Wait::Finished, TICKET) if !self.has_changed => {}
            (Wait::Finished, FINISHED) if self.has_changed => {
                let proof = self.proof("server finished");
                ensure!(
                    ring::constant_time::verify_slices_are_equal(&proof, body).is_ok(),
                    "the handshake was changed on its way"
                );
                let (open, seal) = self.keys.take().context("there are no keys")?;
                return Ok(Some(Keys::old(self.suite, open, seal)));
            }
            _ => bail!("the server sends message {kind} when it is time for {:?}", self.wait),
        }
        self.seen.update(message);
        Ok(None)
    }

    /// The server's part of the exchange of keys, which it signs.
    fn take_key(&mut self, body: &[u8]) -> Result<()> {
        let mut all = Reader(body);
        let mut read = || {
            let (kind, group, key) = (all.number(1)?, all.number(2)? as u16, all.sized(1)?);
            let size = 4 + key.len();
            Some((kind, group, key, size, all.number(2)? as u16, all.sized(2)?))
        };
        let (kind, group, key, size, scheme, signature) = read().context("the key of the server is cut")?;
        ensure!(
            kind == 3 && [X25519, P256, P384].contains(&group),
            "the server wants keys of another kind: {group:#06x}"
        );
        let signed = [&self.random[..], &body[..size]].concat();
        let certificate = CertificateDer::from(&self.certificate[..]);
        let certificate = EndEntityCert::try_from(&certificate).map_err(explain)?;
        ensure!(!ways(scheme).is_empty(), "the server signs in an unknown way: {scheme:#06x}");
        let is_right = ways(scheme).iter().any(|way| certificate.verify_signature(*way, &signed, signature).is_ok());
        ensure!(is_right, "the server does not have the certificate that it shows");
        self.share = (group, key.to_vec());
        Ok(())
    }

    /// Everything that we have to say.
    fn answer(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut messages = Vec::new();
        if self.asked {
            // We have none.
            messages.extend_from_slice(&[CERTIFICATE, 0, 0, 3, 0, 0, 0]);
        }
        let mut shares = Shares::new(vec![self.share.0])?;
        let (_, key) = shares.public()?.pop().context("there is no key")?;
        messages.extend_from_slice(&[OUR_KEY, 0, 0, key.len() as u8 + 1, key.len() as u8]);
        messages.extend_from_slice(&key);
        self.seen.update(&messages);
        let secret = shares.agree(self.share.0, &self.share.1)?;
        let seen = self.seen.clone().finish();
        let (label, seed) =
            if self.is_bound { ("extended master secret", seen.as_ref()) } else { ("master secret", &self.random[..]) };
        self.suite.stretch(&secret, label, &[seed], &mut self.master);

        let key = self.suite.cipher.key_len();
        let start = if *self.suite.cipher == CHACHA20_POLY1305 { 12 } else { 4 };
        let mut made = [0; 2 * (32 + 12)];
        let made = &mut made[..2 * (key + start)];
        let (ours, theirs) = self.random.split_at(32);
        self.suite.stretch(&self.master, "key expansion", &[theirs, ours], made);
        let (made, starts) = made.split_at(2 * key);
        let half = |at: usize| Half::old(&self.suite, &made[at * key..][..key], &starts[at * start..][..start]);
        let (mut seal, open) = (half(0)?, half(1)?);

        record(out, 3, &messages);
        out.extend_from_slice(&[tls::CHANGE, 3, 3, 0, 1, 1]);
        let finished = [&[FINISHED, 0, 0, PROOF as u8], &self.proof("client finished")[..]].concat();
        self.seen.update(&finished);
        seal.put(tls::HANDSHAKE, &finished, out);
        self.keys = Some((open, seal));
        Ok(())
    }

    fn proof(&self, label: &str) -> [u8; PROOF] {
        let mut out = [0; PROOF];
        self.suite.stretch(&self.master, label, &[self.seen.clone().finish().as_ref()], &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::tests::{certificate, config, names};
    use crate::hello::sized;

    #[test]
    fn nonsense_is_no_problem() {
        let (config, certificate) = (config(names(), &["h2"]), certificate());
        let whole = |kind: u8, body: &[u8]| [&[kind, 0, (body.len() >> 8) as u8, body.len() as u8], body].concat();
        let one = [&[0, (certificate.len() >> 8) as u8, certificate.len() as u8], &certificate[..]].concat();
        let key = [&[3, 0, 29, 32][..], &crate::hello::public([9; 32]), &[4, 3], &sized(&[0x30; 70])].concat();
        let messages = [
            (
                Wait::Certificate,
                whole(CERTIFICATE, &[&[0, (one.len() >> 8) as u8, one.len() as u8], &one[..]].concat()),
            ),
            (Wait::Key, whole(KEY, &key)),
            (Wait::Done, whole(REQUEST, &[1, 64, 0, 2, 4, 3, 0, 0])),
            (Wait::Done, whole(DONE, &[])),
            (Wait::Finished, whole(TICKET, &[0, 0, 1, 0, 0, 2, 7, 7])),
            (Wait::Finished, whole(FINISHED, &[1; 12])),
        ];
        for (wait, message) in messages {
            crate::nonsense::feed(500, &[&message], |data| {
                if data.len() < 4 {
                    return;
                }
                let mut old = Old::new(config.clone(), Suite::old(0xc02b).unwrap(), [7; 64], [b"one", b"two"], true);
                (old.wait, old.certificate) = (wait, certificate.to_vec());
                old.share = (X25519, data[..data.len().min(32)].to_vec());
                let _ = old.take(data, &mut Vec::new());
            });
        }
    }
}
