//! The frames of HTTP/2 (RFC 9113), as far as a client needs them.

use anyhow::{Result, ensure};

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const RESET: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PUSH: u8 = 5;
pub const PING: u8 = 6;
pub const GOAWAY: u8 = 7;
pub const WINDOW: u8 = 8;
pub const CONTINUATION: u8 = 9;

/// Of DATA and HEADERS. In SETTINGS and PING it stands for an answer.
pub const END_STREAM: u8 = 1;
pub const ACK: u8 = 1;
pub const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 32;

pub const CANCEL: u32 = 8;
/// The server has not looked at a request.
pub const REFUSED: u32 = 7;

/// The windows of Chrome: how much the server may send without an answer.
pub const STREAM_WINDOW: u32 = 6 << 20;
pub const CONNECTION_WINDOW: u32 = 15 << 20;
/// What both sides start with, and the largest frame unless one side allows more.
pub const INITIAL_WINDOW: u32 = 65535;
pub const LARGEST: usize = 16384;
/// In front of what a frame carries.
pub const HEAD: usize = 9;

pub fn head(length: usize, kind: u8, flags: u8, stream: u32) -> [u8; HEAD] {
    let ([_, a, b, c], [d, e, f, g]) = ((length as u32).to_be_bytes(), stream.to_be_bytes());
    [a, b, c, kind, flags, d, e, f, g]
}

pub fn put(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, body: &[u8]) {
    out.extend_from_slice(&head(body.len(), kind, flags, stream));
    out.extend_from_slice(body);
}

/// Fields of a request, however many there are.
pub fn put_fields(out: &mut Vec<u8>, stream: u32, block: &[u8], is_last: bool) {
    let mut kind = HEADERS;
    let mut parts = block.chunks(LARGEST).peekable();
    while let Some(part) = parts.next() {
        let last = if is_last && kind == HEADERS { END_STREAM } else { 0 };
        put(out, kind, last | if parts.peek().is_none() { END_HEADERS } else { 0 }, stream, part);
        kind = CONTINUATION;
    }
}

/// Allows the server to send `count` more on a stream, or on the whole connection.
pub fn allow(out: &mut Vec<u8>, stream: u32, count: u32) {
    put(out, WINDOW, 0, stream, &count.to_be_bytes());
}

pub fn reset(out: &mut Vec<u8>, stream: u32) {
    put(out, RESET, 0, stream, &CANCEL.to_be_bytes());
}

/// What a client sends first (Chrome defaults).
pub fn preface(out: &mut Vec<u8>) {
    preface_with(
        out,
        &[(1u16, crate::hpack::TABLE as u32), (2, 0), (4, STREAM_WINDOW), (6, 256 << 10)],
        CONNECTION_WINDOW - INITIAL_WINDOW,
    );
}

/// Stream initial flow-control window advertised for the chosen browser fingerprint.
pub fn stream_window_for(browser: &str) -> u32 {
    if browser.starts_with("firefox") {
        131_072
    } else if browser.starts_with("safari") || browser.starts_with("ios") {
        2_097_152
    } else {
        STREAM_WINDOW
    }
}

/// Connection receive window advertised for the chosen browser fingerprint.
pub fn conn_window_for(browser: &str) -> u32 {
    if browser.starts_with("firefox") {
        12_517_377
    } else if browser.starts_with("safari") || browser.starts_with("ios") {
        10_485_760
    } else {
        CONNECTION_WINDOW
    }
}

/// What a browser sends first, matching the chosen TLS fingerprint.
pub fn preface_for(out: &mut Vec<u8>, browser: &str) {
    let window = stream_window_for(browser);
    let update = conn_window_for(browser) - INITIAL_WINDOW;
    if browser.starts_with("firefox") {
        preface_with(out, &[(1, 65536), (2, 0), (4, window), (5, 16_384)], update);
    } else if browser.starts_with("safari") || browser.starts_with("ios") {
        preface_with(out, &[(2, 0), (3, 100), (4, window), (9, 1)], update);
    } else {
        preface(out);
    }
}

fn preface_with(out: &mut Vec<u8>, settings: &[(u16, u32); 4], window_update: u32) {
    out.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut body = [0u8; 24];
    for (slot, (id, value)) in body.as_chunks_mut::<6>().0.iter_mut().zip(settings) {
        slot[..2].copy_from_slice(&id.to_be_bytes());
        slot[2..].copy_from_slice(&value.to_be_bytes());
    }
    put(out, SETTINGS, 0, 0, &body);
    allow(out, 0, window_update);
}

pub enum Frame<'a> {
    /// A part of what a stream carries. `counted` is what it takes from the windows.
    Data {
        stream: u32,
        part: &'a [u8],
        counted: u32,
        last: bool,
    },
    Other {
        kind: u8,
        flags: u8,
        stream: u32,
        body: &'a [u8],
    },
}

/// Finds the frames in what comes in, however it is cut.
#[derive(Default)]
pub struct Frames {
    head: [u8; HEAD],
    have: usize,
    /// How much of this frame is still to come, and how much of that is padding.
    left: usize,
    padding: usize,
    /// Something of the current DATA frame was passed on.
    begun: bool,
    /// What is there of another frame.
    body: Vec<u8>,
}

impl Frames {
    pub fn next<'f, 'i: 'f>(&'f mut self, input: &mut &'i [u8]) -> Result<Option<Frame<'f>>> {
        if self.have < HEAD {
            let count = (HEAD - self.have).min(input.len());
            self.head[self.have..self.have + count].copy_from_slice(&input[..count]);
            *input = &input[count..];
            self.have += count;
            if self.have < HEAD {
                return Ok(None);
            }
            self.left = usize::from(self.head[0]) << 16 | usize::from(self.head[1]) << 8 | usize::from(self.head[2]);
            ensure!(self.left <= LARGEST, "a frame is too large");
            (self.padding, self.begun) = (0, false);
            self.body.clear();
        }
        let (kind, flags) = (self.head[3], self.head[4]);
        let stream = u32::from_be_bytes([self.head[5] & 127, self.head[6], self.head[7], self.head[8]]);
        if kind != DATA {
            let count = (self.left - self.body.len()).min(input.len());
            let (part, rest) = input.split_at(count);
            *input = rest;
            if count == self.left {
                self.have = 0;
                return Ok(Some(Frame::Other { kind, flags, stream, body: part }));
            }
            self.body.extend_from_slice(part);
            if self.body.len() < self.left {
                return Ok(None);
            }
            self.have = 0;
            return Ok(Some(Frame::Other { kind, flags, stream, body: &self.body }));
        }

        let before = self.left;
        if !self.begun {
            if flags & PADDED != 0 {
                let Some((&padding, rest)) = input.split_first() else { return Ok(None) };
                *input = rest;
                self.padding = usize::from(padding);
                ensure!(self.padding < self.left, "a frame has more padding than content");
                self.left -= 1;
            }
            self.begun = true;
        } else if input.is_empty() {
            return Ok(None);
        }
        let count = (self.left - self.padding).min(input.len());
        let (part, rest) = input.split_at(count);
        *input = rest;
        self.left -= count;
        if self.left == self.padding {
            let count = self.padding.min(input.len());
            *input = &input[count..];
            self.left -= count;
            self.padding -= count;
        }
        let end = self.left == 0;
        if end {
            self.have = 0;
        }
        Ok(Some(Frame::Data {
            stream,
            part,
            counted: (before - self.left) as u32,
            last: end && flags & END_STREAM != 0,
        }))
    }
}

/// The fields in a HEADERS frame.
pub fn fields(flags: u8, mut body: &[u8]) -> Result<&[u8]> {
    if flags & PADDED != 0 {
        let padding = usize::from(*body.first().unwrap_or(&255));
        ensure!(padding < body.len(), "a frame has more padding than content");
        body = &body[1..body.len() - padding];
    }
    if flags & PRIORITY != 0 {
        ensure!(body.len() >= 5, "a frame is too short");
        body = &body[5..];
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_may_be_cut_anywhere() {
        let mut all = Vec::new();
        put(&mut all, SETTINGS, 0, 0, &[1; 12]);
        put(&mut all, DATA, 0, 1, b"");
        put(&mut all, DATA, 0, 1, b"hello ");
        put(&mut all, DATA, PADDED, 1, b"\x03the ...");
        put(&mut all, DATA, PADDED | END_STREAM, 1, b"\x02world..");
        put(&mut all, PING, ACK, 0, &[7; 8]);
        for size in 1..=all.len() {
            let (mut frames, mut text, mut counted, mut last, mut others) =
                (Frames::default(), Vec::new(), 0, 0, Vec::new());
            for mut input in all.chunks(size) {
                loop {
                    match frames.next(&mut input).unwrap() {
                        None => break,
                        Some(Frame::Data { stream, part, counted: count, last: end }) => {
                            assert_eq!(stream, 1);
                            text.extend_from_slice(part);
                            counted += count;
                            last += u32::from(end);
                        }
                        Some(Frame::Other { kind, body, .. }) => others.push((kind, body.to_vec())),
                    }
                }
            }
            assert_eq!((text.as_slice(), counted, last), (&b"hello the world"[..], 6 + 8 + 8, 1), "{size}");
            assert_eq!(others, [(SETTINGS, vec![1; 12]), (PING, vec![7; 8])], "{size}");
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        let mut all = Vec::new();
        put(&mut all, SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 9]);
        put(&mut all, 1, PADDED | 0x24, 1, b"\x02\0\0\0\x03\x10\x88ab");
        put(&mut all, DATA, PADDED, 1, b"\x03the ...");
        put(&mut all, DATA, END_STREAM, 1, b"end");
        crate::nonsense::feed(20_000, &[&all], |data| {
            for size in [1, 7, 100] {
                let mut frames = Frames::default();
                'all: for mut input in data.chunks(size) {
                    loop {
                        match frames.next(&mut input) {
                            Ok(Some(Frame::Other { flags, body, .. })) => drop(fields(flags, body)),
                            Ok(Some(_)) => {}
                            Ok(None) => break,
                            Err(_) => break 'all,
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn browser_stream_windows_match_preface() {
        assert_eq!(stream_window_for("firefox"), 131_072);
        assert_eq!(stream_window_for("firefox_120"), 131_072);
        assert_eq!(stream_window_for("safari"), 2_097_152);
        assert_eq!(stream_window_for("ios_17"), 2_097_152);
        assert_eq!(stream_window_for("chrome"), STREAM_WINDOW);
    }
}
