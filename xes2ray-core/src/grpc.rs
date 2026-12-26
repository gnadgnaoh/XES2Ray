//! The messages of gRPC in which a server gets data: each has a size, and in it a field with bytes.

use anyhow::{Result, ensure};

use crate::sys::{self, part};

/// The first field of a message, which holds bytes.
const FIELD: u8 = 0x0a;
/// The longest that [`head`] gets.
pub const HEAD: usize = 5 + 1 + 5;

fn number(out: &mut Vec<u8>, mut value: usize) {
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

/// What comes in front of so many bytes.
pub fn head(out: &mut Vec<u8>, size: usize) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, 0, FIELD]);
    number(out, size);
    let all = (out.len() - start - 5 + size) as u32;
    out[start + 1..start + 5].copy_from_slice(&all.to_be_bytes());
}

/// Finds the data in messages, however they are cut.
#[derive(Default)]
pub struct Messages {
    head: [u8; 5],
    have: usize,
    /// The rest of the message, and of the field in it.
    left: usize,
    field: usize,
    /// What we know of the size of the field, if that comes now.
    size: Option<(usize, u32)>,
}

impl Messages {
    /// Adds the data in `parts` to `out`.
    ///
    /// # Safety
    /// The parts must still be there.
    pub unsafe fn read(&mut self, parts: &[libc::iovec], out: &mut Vec<libc::iovec>) -> Result<()> {
        for piece in parts {
            let mut data = unsafe { sys::slice(piece) };
            while !data.is_empty() {
                if self.field > 0 {
                    let (found, rest) = data.split_at(self.field.min(data.len()));
                    (self.field, self.left) = (self.field - found.len(), self.left - found.len());
                    out.push(part(found));
                    data = rest;
                    continue;
                }
                let byte = data[0];
                data = &data[1..];
                if self.left == 0 {
                    self.head[self.have] = byte;
                    self.have += 1;
                    if self.have == self.head.len() {
                        ensure!(self.head[0] == 0, "the server compresses its answers");
                        let [_, size @ ..] = self.head;
                        (self.have, self.left) = (0, u32::from_be_bytes(size) as usize);
                    }
                    continue;
                }
                self.left -= 1;
                match self.size.take() {
                    None => {
                        ensure!(byte == FIELD, "the server sends an unknown field: {byte}");
                        self.size = Some((0, 0));
                    }
                    Some((size, shift)) => {
                        let size = size | usize::from(byte & 127) << shift;
                        if byte & 128 == 0 {
                            ensure!(size <= self.left, "a field is longer than its message");
                            self.field = size;
                        } else {
                            ensure!(shift < 28, "a field without an end");
                            self.size = Some((size, shift + 7));
                        }
                    }
                }
                ensure!(self.left > 0 || self.size.is_none(), "a message ends too early");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(messages: &mut Messages, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        unsafe { messages.read(&[part(data)], &mut out) }?;
        Ok(out.iter().flat_map(|piece| unsafe { sys::slice(piece) }.to_vec()).collect())
    }

    #[test]
    fn messages_may_be_cut_anywhere() {
        let mut all = Vec::new();
        for size in [5, 0, 300] {
            head(&mut all, size);
            all.extend_from_slice(&vec![b'a' + (size % 7) as u8; size]);
        }
        assert_eq!(all[..12], *b"\x00\x00\x00\x00\x07\x0a\x05fffff");
        // Two fields in one message, and a message without any.
        all.extend_from_slice(b"\0\0\0\0\x07\x0a\x02ab\x0a\x01c\0\0\0\0\0");
        let wanted = [&b"fffff"[..], &[b'a' + 6; 300], b"abc"].concat();
        for size in [1, 2, 3, 7, 100, 1000] {
            let mut messages = Messages::default();
            let found: Vec<u8> = all.chunks(size).flat_map(|piece| read(&mut messages, piece).unwrap()).collect();
            assert_eq!(found, wanted, "{size}");
            assert!(messages.left == 0 && messages.have == 0);
        }
    }

    #[test]
    fn nonsense_is_refused() {
        for data in [
            &b"\x01\0\0\0\x03"[..],
            b"\0\0\0\0\x03\x12",
            b"\0\0\0\0\x03\x0a\x05",
            b"\0\0\0\0\x01\x0a",
            b"\0\0\0\0\x09\x0a\xff\xff\xff\xff\xff",
        ] {
            assert!(read(&mut Messages::default(), data).is_err(), "{data:?}");
        }
        let mut out = Vec::new();
        head(&mut out, 262_144);
        assert!(out.len() <= HEAD);
    }

    #[test]
    fn nonsense_is_no_problem() {
        let mut all = b"\0\0\0\0\x07\x0a\x02ab\x0a\x01c\0\0\0\0\0".to_vec();
        head(&mut all, 300);
        all.extend_from_slice(&[7; 300]);
        crate::nonsense::feed(20_000, &[&all], |data| {
            for size in [1, 7, 1000] {
                let mut messages = Messages::default();
                let _ = data.chunks(size).try_for_each(|piece| super::tests::read(&mut messages, piece).map(drop));
            }
        });
    }
}
