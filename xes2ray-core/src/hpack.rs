//! What HTTP/2 needs of HPACK (RFC 7541): requests whose constant fields go out once per connection,
//! and what an answer says about its success.

use anyhow::{Context, Result, bail, ensure};
use std::collections::VecDeque;

use crate::tables::{LENGTHS, STATIC};

/// How large the table for the answers may be, as in Chrome.
pub const TABLE: usize = 64 << 10;
/// Each field counts this much more than its text.
const EXTRA: usize = 32;

pub const GET: usize = 2;
pub const POST: usize = 3;
pub const PATH: usize = 4;
pub const HTTP: usize = 6;
pub const HTTPS: usize = 7;
pub const CONTENT_LENGTH: usize = 28;
pub const CONTENT_TYPE: usize = 31;
pub const REFERER: usize = 51;

pub fn integer(out: &mut Vec<u8>, first: u8, bits: u32, mut value: usize) {
    let most = (1 << bits) - 1;
    if value < most {
        return out.push(first | value as u8);
    }
    out.push(first | most as u8);
    value -= most;
    while value >= 128 {
        out.push(value as u8 | 128);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn string(out: &mut Vec<u8>, text: &[u8]) {
    integer(out, 0, 7, text.len());
    out.extend_from_slice(text);
}

/// A field of a table.
pub fn known(out: &mut Vec<u8>, index: usize) {
    integer(out, 0x80, 7, index);
}

/// A field that no table keeps. The name is the one at `name` in the static table.
pub fn field(out: &mut Vec<u8>, name: usize, value: &[u8]) {
    integer(out, 0, 4, name);
    string(out, value);
}

/// The fields that are the same in all requests. The server keeps them after the first one.
pub struct Constant {
    first: Vec<u8>,
    again: Vec<u8>,
    alone: Vec<u8>,
    size: usize,
}

impl Constant {
    /// `more` is how many fields are added to the table after these.
    pub fn new(fields: &[(&str, &str)], more: usize) -> Self {
        let mut made = Self { first: Vec::new(), again: Vec::new(), alone: Vec::new(), size: 0 };
        for (number, (name, value)) in fields.iter().enumerate() {
            let index = STATIC.iter().position(|field| field.0 == *name).map_or(0, |at| at + 1);
            for (out, first, bits) in [(&mut made.first, 0x40, 6), (&mut made.alone, 0, 4)] {
                integer(out, first, bits, index);
                if index == 0 {
                    string(out, name.as_bytes());
                }
                string(out, value.as_bytes());
            }
            known(&mut made.again, STATIC.len() + more + fields.len() - number);
            made.size += name.len() + value.len() + EXTRA;
        }
        made
    }
}

/// What the server's table holds of our requests.
#[derive(Clone, Copy, Default, PartialEq)]
pub enum Kept {
    #[default]
    Nothing,
    All,
    /// The server has no room for them. It must be told once that the table is empty.
    Refused,
    Never,
}

impl Kept {
    /// At the start of the fields of each request.
    pub fn begin(&mut self, out: &mut Vec<u8>) {
        if *self == Self::Refused {
            out.push(0x20);
        }
    }

    pub fn put(self, out: &mut Vec<u8>, constant: &Constant) {
        out.extend_from_slice(match self {
            Self::Nothing => &constant.first,
            Self::All => &constant.again,
            Self::Refused | Self::Never => &constant.alone,
        });
    }

    pub fn end(&mut self) {
        *self = match self {
            Self::Nothing | Self::All => Self::All,
            Self::Refused | Self::Never => Self::Never,
        };
    }

    /// The server has said how large its table is.
    pub fn limit(&mut self, size: usize, constant: &[&Constant]) {
        if size < constant.iter().map(|part| part.size).sum::<usize>().max(4096) && *self != Self::Never {
            *self = Self::Refused;
        }
    }
}

/// Fields of an answer that matter.
#[derive(Clone, Copy, Default)]
enum Meaning {
    #[default]
    Nothing,
    Status(u16),
    /// The same for gRPC, which has a word of its own.
    Code(u16),
}

impl Meaning {
    fn read(name: &[u8], value: &[u8]) -> Self {
        let number = || std::str::from_utf8(value).ok().and_then(|text| text.parse().ok());
        match name {
            b":status" => Self::Status(number().unwrap_or(0)),
            b"grpc-status" => Self::Code(number().unwrap_or(2)),
            _ => Self::Nothing,
        }
    }

    /// The name again, for a field that shares it.
    fn name(self) -> &'static [u8] {
        match self {
            Self::Nothing => b"",
            Self::Status(_) => b":status",
            Self::Code(_) => b"grpc-status",
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Field {
    name: usize,
    value: usize,
    meaning: Meaning,
}

/// What an answer says about its success. 0 means nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Outcome {
    pub status: u16,
    pub code: Option<u16>,
}

/// Reads the fields of answers. Only few of them matter, but the server's references count all.
#[derive(Default)]
pub struct Decoder {
    /// The newest is the first.
    fields: VecDeque<Field>,
    size: usize,
    limit: Option<usize>,
    text: Vec<u8>,
}

impl Decoder {
    pub fn read(&mut self, mut block: &[u8]) -> Result<Outcome> {
        let mut outcome = Outcome::default();
        while let Some(&first) = block.first() {
            let field = if first & 0x80 != 0 {
                let index = number(&mut block, 7)?;
                self.at(index)?
            } else if first & 0x40 != 0 {
                let field = self.literal(&mut block, 6)?;
                self.fields.push_front(field);
                self.size += field.name + field.value + EXTRA;
                self.shrink();
                field
            } else if first & 0x20 != 0 {
                let limit = number(&mut block, 5)?;
                ensure!(limit <= TABLE, "the server wants a larger table than it may have");
                self.limit = Some(limit);
                self.shrink();
                continue;
            } else {
                self.literal(&mut block, 4)?
            };
            match field.meaning {
                Meaning::Nothing => {}
                Meaning::Status(status) => outcome.status = status,
                Meaning::Code(code) => outcome.code = Some(code),
            }
        }
        Ok(outcome)
    }

    fn shrink(&mut self) {
        while self.size > self.limit.unwrap_or(4096) {
            let Some(field) = self.fields.pop_back() else { break };
            self.size -= field.name + field.value + EXTRA;
        }
    }

    fn at(&self, index: usize) -> Result<Field> {
        if index == 0 {
            bail!("a field without a number");
        }
        if let Some((name, value)) = STATIC.get(index - 1) {
            let meaning = Meaning::read(name.as_bytes(), value.as_bytes());
            return Ok(Field { name: name.len(), value: value.len(), meaning });
        }
        self.fields.get(index - 1 - STATIC.len()).copied().context("a field that the table does not have")
    }

    fn literal(&mut self, block: &mut &[u8], bits: u32) -> Result<Field> {
        let index = number(block, bits)?;
        let mut field = if index > 0 {
            self.at(index)?
        } else {
            let name = text(block, 7, &mut self.text)?;
            Field { name: name.len(), value: 0, meaning: Meaning::read(name, b"0") }
        };
        let value = text(block, 7, &mut self.text)?;
        field.value = value.len();
        field.meaning = Meaning::read(field.meaning.name(), value);
        Ok(field)
    }
}

pub fn number(block: &mut &[u8], bits: u32) -> Result<usize> {
    let mut next = || -> Result<u8> {
        let (&byte, rest) = block.split_first().context("the fields end too early")?;
        *block = rest;
        Ok(byte)
    };
    let most = (1usize << bits) - 1;
    let mut value = usize::from(next()?) & most;
    if value < most {
        return Ok(value);
    }
    for shift in [0, 7, 14, 21] {
        let byte = next()?;
        value += usize::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    bail!("a number that is too large")
}

/// A text whose length has so many bits in its first byte. The bit before them tells whether it is compressed.
pub fn text<'a: 'b, 'b>(block: &mut &'a [u8], bits: u32, room: &'b mut Vec<u8>) -> Result<&'b [u8]> {
    let huffman = block.first().is_some_and(|first| first >> bits & 1 != 0);
    let length = number(block, bits)?;
    ensure!(length <= block.len(), "a text is longer than the fields");
    let (text, rest) = block.split_at(length);
    *block = rest;
    if !huffman {
        return Ok(text);
    }
    room.clear();
    huffman_decode(text, room)?;
    Ok(room)
}

/// The code is canonical: codes of the same length follow each other, in the order of the bytes.
struct Codes {
    /// How many codes there are of each length.
    count: [u16; 31],
    /// The bytes in the order of their codes.
    order: [u16; 257],
}

static CODES: Codes = {
    let mut codes = Codes { count: [0; 31], order: [0; 257] };
    let (mut length, mut placed) = (1, 0);
    while length <= 30 {
        let mut symbol = 0;
        while symbol < 257 {
            if LENGTHS[symbol] == length {
                codes.count[length as usize] += 1;
                codes.order[placed] = symbol as u16;
                placed += 1;
            }
            symbol += 1;
        }
        length += 1;
    }
    codes
};

fn huffman_decode(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    // The code so far, the first code of this length, and where the bytes of this length start.
    let (mut code, mut first, mut index, mut length) = (0u32, 0u32, 0u32, 0usize);
    for bit in data.iter().flat_map(|byte| (0..8).rev().map(move |shift| byte >> shift & 1)) {
        length += 1;
        ensure!(length <= 30, "a text with a wrong code");
        code |= u32::from(bit);
        let count = u32::from(CODES.count[length]);
        if code < first + count {
            let symbol = CODES.order[(index + code - first) as usize];
            ensure!(symbol < 256, "a text that ends in the middle");
            out.push(symbol as u8);
            (code, first, index, length) = (0, 0, 0, 0);
            continue;
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    // The rest of the last byte consists of ones.
    ensure!(length < 8 && code >> 1 == (1 << length) - 1, "a text with a wrong end");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonsense::feed;

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
    }

    /// The examples of RFC 7541, C.4 and C.6.
    #[test]
    fn decodes_the_examples_of_the_standard() {
        let mut out = Vec::new();
        for (code, text) in [
            ("f1e3 c2e5 f23a 6ba0 ab90 f4ff", "www.example.com"),
            ("a8eb 1064 9cbf", "no-cache"),
            ("d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff", "Mon, 21 Oct 2013 20:13:21 GMT"),
            ("9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3", "https://www.example.com"),
        ] {
            out.clear();
            huffman_decode(&hex(code), &mut out).unwrap();
            assert_eq!(String::from_utf8_lossy(&out), text);
        }

        let mut decoder = Decoder { limit: Some(256), ..Decoder::default() };
        let first = "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3";
        assert_eq!(decoder.read(&hex(first)).unwrap().status, 302);
        assert_eq!((decoder.fields.len(), decoder.size), (4, 222));
        assert_eq!(decoder.read(&hex("4883 640e ffc1 c0bf")).unwrap().status, 307);
        assert_eq!((decoder.fields.len(), decoder.size), (4, 222));
        let third = "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07";
        assert_eq!(decoder.read(&hex(third)).unwrap().status, 200);
        assert_eq!((decoder.fields.len(), decoder.size), (3, 215));
    }

    #[test]
    fn the_server_finds_the_constant_fields_again() {
        let (front, rest) =
            (Constant::new(&[(":authority", "a.test")], 2), Constant::new(&[(":status", "204"), ("x", "y")], 0));
        let (mut kept, mut decoder) = (Kept::default(), Decoder::default());
        for size in [4096, 4096, 100, 100, 100] {
            kept.limit(size, &[&front, &rest]);
            let mut out = Vec::new();
            kept.begin(&mut out);
            kept.put(&mut out, &front);
            kept.put(&mut out, &rest);
            kept.end();
            assert_eq!(decoder.read(&out).unwrap().status, 204);
        }
        assert!(decoder.fields.is_empty() && kept == Kept::Never);
    }

    #[test]
    fn grpc_has_an_outcome_of_its_own() {
        let mut decoder = Decoder::default();
        let mut out = Vec::new();
        for text in [b"grpc-status".as_slice(), b"12"] {
            if out.is_empty() {
                out.extend_from_slice(&[0x88, 0x40]);
            }
            string(&mut out, text);
        }
        let outcome = Outcome { status: 200, code: Some(12) };
        assert_eq!(decoder.read(&out).unwrap(), outcome);
        // The same again from the table, and with another value.
        assert_eq!(decoder.read(&[0x88, 0xbe]).unwrap(), outcome);
        assert_eq!(decoder.read(&[0x0f, 47, 1, b'0']).unwrap(), Outcome { status: 0, code: Some(0) });
    }

    #[test]
    fn nonsense_is_no_problem() {
        let first =
            hex("4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad");
        let second = hex("3fe1 1f88 400b 6772 7063 2d73 7461 7475 7302 3132 0f2f 0130 be");
        let mut decoder = Decoder::default();
        feed(20_000, &[&first, &second], |data| {
            if decoder.read(data).is_err() {
                decoder = Decoder::default();
            }
        });
    }
}
