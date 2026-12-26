//! WebSocket (RFC 6455), as far as a client needs it.

use anyhow::{Result, ensure};

/// The largest header we send.
pub const HEAD: usize = 14;
const LAST: u8 = 128;
const MASKED: u8 = 128;
pub const BINARY: u8 = 2;
pub const CLOSE: u8 = 8;
pub const PING: u8 = 9;
pub const PONG: u8 = 10;

pub fn head(out: &mut Vec<u8>, kind: u8, length: usize, key: [u8; 4]) {
    out.push(LAST | kind);
    match length {
        0..126 => out.push(MASKED | length as u8),
        126..=0xffff => {
            out.push(MASKED | 126);
            out.extend_from_slice(&(length as u16).to_be_bytes());
        }
        _ => {
            out.push(MASKED | 127);
            out.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&key);
}

/// Whatever a client sends has to be mixed with a key. `offset` is where `data` is in the frame.
pub fn mask(data: &mut [u8], key: [u8; 4], offset: usize) {
    let key: [u8; 16] = std::array::from_fn(|at| key[(offset + at) % 4]);
    let word = u128::from_ne_bytes(key);
    let (words, rest) = data.as_chunks_mut();
    for part in words {
        *part = (u128::from_ne_bytes(*part) ^ word).to_ne_bytes();
    }
    for (byte, key) in rest.iter_mut().zip(key) {
        *byte ^= key;
    }
}

pub enum Part<'a> {
    Data(&'a [u8]),
    Ping(&'a [u8]),
    Close,
}

/// Finds the frames in what comes in, however it is cut.
#[derive(Default)]
pub struct Frames {
    head: [u8; 10],
    have: usize,
    left: usize,
    body: Vec<u8>,
}

impl Frames {
    pub fn next<'f, 'i: 'f>(&'f mut self, input: &mut &'i [u8]) -> Result<Option<Part<'f>>> {
        loop {
            let need = match self.head[1] {
                _ if self.have < 2 => 2,
                126 => 4,
                127 => 10,
                _ => 2,
            };
            if self.have < need {
                let Some((&byte, rest)) = input.split_first() else { return Ok(None) };
                *input = rest;
                self.head[self.have] = byte;
                self.have += 1;
                if self.have == 2 {
                    ensure!(byte & MASKED == 0, "a frame of a client");
                }
                if self.have == 2 && byte < 126 {
                    self.left = usize::from(byte);
                } else if self.have > 2 && self.have == if self.head[1] == 126 { 4 } else { 10 } {
                    self.left = self.head[2..self.have].iter().fold(0, |sum, byte| sum << 8 | usize::from(*byte));
                }
                if self.have > 2 || byte < 126 {
                    self.body.clear();
                }
                continue;
            }
            let kind = self.head[0] & 15;
            if kind < 8 {
                if self.left == 0 {
                    self.have = 0;
                    continue;
                }
                if input.is_empty() {
                    return Ok(None);
                }
                let (part, rest) = input.split_at(self.left.min(input.len()));
                *input = rest;
                self.left -= part.len();
                if self.left == 0 {
                    self.have = 0;
                }
                return Ok(Some(Part::Data(part)));
            }
            ensure!(self.left < 126, "a frame is too large");
            let (part, rest) = input.split_at((self.left - self.body.len()).min(input.len()));
            *input = rest;
            self.body.extend_from_slice(part);
            if self.body.len() < self.left {
                return Ok(None);
            }
            self.have = 0;
            match kind {
                8 => return Ok(Some(Part::Close)),
                9 => return Ok(Some(Part::Ping(&self.body))),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_may_be_cut_anywhere() {
        let long = vec![7; 70000];
        let mut all = vec![LAST | BINARY, 3, 1, 2, 3, LAST | 9, 2, 5, 6, BINARY, 0, LAST, 126, 1, 0];
        all.extend_from_slice(&[4; 256]);
        all.extend_from_slice(&[LAST | BINARY, 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70]);
        all.extend_from_slice(&long);
        all.extend_from_slice(&[LAST | 8, 0]);
        for size in [1, 2, 3, 5, 100, all.len()] {
            let (mut frames, mut data, mut pings, mut closed) = (Frames::default(), Vec::new(), Vec::new(), 0);
            for mut input in all.chunks(size) {
                while let Some(part) = frames.next(&mut input).unwrap() {
                    match part {
                        Part::Data(part) => data.extend_from_slice(part),
                        Part::Ping(body) => pings.push(body.to_vec()),
                        Part::Close => closed += 1,
                    }
                }
            }
            assert_eq!(data, [&[1, 2, 3][..], &[4; 256], &long].concat(), "{size}");
            assert_eq!((pings, closed), (vec![vec![5, 6]], 1));
        }
    }

    #[test]
    fn mixing_twice_changes_nothing() {
        let key = [1, 2, 3, 4];
        let plain: Vec<u8> = (0..100).collect();
        for cut in [0, 1, 17, 50, 100] {
            let mut data = plain.clone();
            mask(&mut data[..cut], key, 0);
            mask(&mut data[cut..], key, cut);
            assert!(data.iter().zip(&plain).enumerate().all(|(at, (a, b))| a ^ b == key[at % 4]));
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        let mut all = vec![LAST | BINARY, 3, 1, 2, 3, LAST | 9, 2, 5, 6, BINARY, 0, LAST, 126, 0, 9];
        all.extend_from_slice(&[4; 9]);
        all.extend_from_slice(&[LAST | BINARY, 127, 0, 0, 0, 0, 0, 0, 0, 2, 7, 7, LAST | 8, 2, 3, 0xe8]);
        crate::nonsense::feed(20_000, &[&all], |data| {
            for size in [1, 5, 100] {
                let mut frames = Frames::default();
                let _ = data.chunks(size).try_for_each(|mut input| {
                    while frames.next(&mut input)?.is_some() {}
                    anyhow::Ok(())
                });
            }
        });
    }
}
