//! What HTTP/3 needs of QPACK (RFC 9204). Neither side keeps a table of fields, so nothing has to wait for
//! something else that was lost on the way.

use anyhow::{Result, bail, ensure};

use crate::hpack::{integer, number, string, text};

/// The numbers of some fields in the table that everyone knows.
pub const AUTHORITY: usize = 0;
pub const PATH: usize = 1;
pub const CONTENT_LENGTH: usize = 4;
pub const REFERER: usize = 13;
pub const GET: usize = 17;
pub const POST: usize = 20;
pub const HTTPS: usize = 23;
pub const CONTENT_TYPE: usize = 44;
/// How many there are.
const ALL: usize = 99;
/// Names of fields that a request may have.
const NAMES: [(usize, &str); 9] = [
    (AUTHORITY, ":authority"),
    (5, "cookie"),
    (29, "accept"),
    (31, "accept-encoding"),
    (36, "cache-control"),
    (72, "accept-language"),
    (84, "authorization"),
    (90, "origin"),
    (95, "user-agent"),
];
/// The answers that have a number.
const ANSWERS: [(usize, u16); 14] = [
    (24, 103),
    (25, 200),
    (26, 304),
    (27, 404),
    (28, 503),
    (63, 100),
    (64, 204),
    (65, 206),
    (66, 302),
    (67, 400),
    (68, 403),
    (69, 421),
    (70, 425),
    (71, 500),
];

/// In front of the fields: they do not refer to a table that changes.
pub const BEGIN: [u8; 2] = [0; 2];

const UNKNOWN: &str = "a field that the table does not have";

/// A field of the table.
pub fn known(out: &mut Vec<u8>, index: usize) {
    integer(out, 0xc0, 6, index);
}

/// A field that has the name of the one at `name`.
pub fn field(out: &mut Vec<u8>, name: usize, value: &[u8]) {
    integer(out, 0x50, 4, name);
    string(out, value);
}

/// Fields that are the same in all requests.
pub fn fields(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        if let Some((index, _)) = NAMES.iter().find(|(_, known)| known == name) {
            field(&mut out, *index, value.as_bytes());
        } else {
            integer(&mut out, 0x20, 3, name.len());
            out.extend_from_slice(name.as_bytes());
            string(&mut out, value.as_bytes());
        }
    }
    out
}

/// What the fields of an answer say about its success. 0 means nothing.
pub fn status(mut block: &[u8]) -> Result<u16> {
    let answer = |index| ANSWERS.iter().find(|(known, _)| *known == index).map(|(_, status)| *status);
    ensure!(number(&mut block, 8)? == 0, UNKNOWN);
    number(&mut block, 7)?;
    let (mut status, mut room) = (0, Vec::new());
    while let Some(&first) = block.first() {
        let is_status = match first >> 4 {
            0b1100..=0b1111 => {
                let index = number(&mut block, 6)?;
                ensure!(index < ALL, UNKNOWN);
                status = answer(index).unwrap_or(status);
                continue;
            }
            0b0101 | 0b0111 => {
                let index = number(&mut block, 4)?;
                ensure!(index < ALL, UNKNOWN);
                answer(index).is_some()
            }
            0b0010 | 0b0011 => text(&mut block, 3, &mut room)? == b":status",
            _ => bail!(UNKNOWN),
        };
        let value = text(&mut block, 7, &mut room)?;
        if is_status {
            status = std::str::from_utf8(value).ok().and_then(|value| value.parse().ok()).unwrap_or(0);
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first example of RFC 9204, B.1.
    #[test]
    fn fields_are_written_like_in_the_standard() {
        let mut out = BEGIN.to_vec();
        field(&mut out, PATH, b"/index.html");
        assert_eq!(out, b"\x00\x00\x51\x0b/index.html");
        out.clear();
        known(&mut out, GET);
        known(&mut out, 71);
        assert_eq!(out, [0xd1, 0xff, 8]);
        assert_eq!(fields(&[("origin", "a"), ("dnt", "1")]), b"\x5f\x4b\x01a\x23dnt\x011");
        // A name with seven letters needs one byte more for its length.
        assert_eq!(fields(&[("sec-abc", "")]), b"\x27\x00sec-abc\x00");
    }

    #[test]
    fn answers_are_understood() {
        let read = |fields: &[u8]| status(&[&BEGIN, fields].concat()).ok();
        // 200 from the table, and a date after it.
        assert_eq!(read(b"\xd9\x56\x03abc"), Some(200));
        // The name comes from the table, or is written out, also with fewer bits.
        assert_eq!(read(b"\x5f\x09\x03502"), Some(502));
        assert_eq!(read(b"\x27\x00:status\x03301"), Some(301));
        assert_eq!(read(b"\x2d\xb8\x84\x8d\x36\xa3\x82\x64\x01"), Some(301));
        // At the end there may be fields without a status.
        assert_eq!(read(b"\x23abc\x01x"), Some(0));
        // Neither of the tables that change exists.
        assert_eq!((read(b"\x80"), read(b"\x10"), read(b"\x40\x01x"), read(b"\x00\x01x")), (None, None, None, None));
        assert_eq!((status(b"\x02\x00\xd9").ok(), read(b"\xff\x24"), read(b"\x5f")), (None, None, None));
    }
}
