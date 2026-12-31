//! What a request says when the user wants it in other places than usual: the names of a flow and of its parts, some
//! noise, and even what an app sends. HTTP/1.1 also takes its requests from here.

use std::fmt::Write as _;

use anyhow::{Result, ensure};

use crate::blake3;
use crate::config::{Http, Mode};
use crate::conn::{Role, base64};
use crate::flow::Flow;
use crate::tables::LENGTHS;
use crate::{hpack, qpack};

const LETTERS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Names for some of the letters that names can have.
pub const TABLES: [(&str, &str); 9] = [
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("Alphabet", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("Base62", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// Where something is.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Spot {
    #[default]
    Path,
    /// These have a name.
    Query(String),
    Header(String),
    Cookie(String),
    /// In an address, under a name, which is the value of this field.
    Inside(String, String),
}

impl Spot {
    pub fn read(kind: &str, key: String) -> Result<Self> {
        Ok(match kind {
            "path" => Self::Path,
            "query" => Self::Query(key),
            "header" => Self::Header(key),
            "cookie" => Self::Cookie(key),
            _ => anyhow::bail!("the place {kind} is unknown"),
        })
    }
}

/// How requests are made.
#[derive(Default)]
pub struct Habits {
    pub method: String,
    pub fields: Vec<(String, String)>,
    pub padding: Spot,
    /// Whether the noise looks like a word.
    pub is_wordy: bool,
    pub session: Spot,
    pub number: Spot,
    /// Where the data of an upload is if that is not the body, and the length of its parts.
    pub data: Option<(Spot, (u64, u64))>,
    /// The letters of the name of a flow, and how many of them it has. Empty if it is a UUID.
    pub letters: Vec<u8>,
    pub length: (u64, u64),
}

/// One request.
pub struct Ask {
    pub method: String,
    pub path: String,
    pub fields: Vec<(String, String)>,
}

fn is_free(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte)
}

/// Something in a query.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if is_free(byte) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The name of a flow.
pub fn name(habits: &Habits, session: &[u8; 16]) -> String {
    if habits.letters.is_empty() {
        let id = u128::from_be_bytes(*session);
        let parts = [id >> 96, id >> 80 & 0xffff, id >> 64 & 0xffff, id >> 48 & 0xffff, id & 0xffff_ffff_ffff];
        let [a, b, c, d, e] = parts;
        return format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}");
    }
    // All requests of a flow have to find the same one.
    let mut dice = blake3::derive(b"the name of a flow", session);
    let mut next = |count: usize| {
        dice = blake3::hash(&dice);
        (u64::from_le_bytes(*dice.first_chunk().expect("eight bytes")) % count as u64) as usize
    };
    let (from, to) = habits.length;
    let length = from as usize + next((to - from) as usize + 1);
    (0..length).map(|_| char::from(habits.letters[next(habits.letters.len())])).collect()
}

/// Noise that has this length when a server gets it.
fn noise(length: u64, is_wordy: bool, dice: &mut impl FnMut() -> u64) -> String {
    let length = length as usize;
    if !is_wordy {
        return "X".repeat(length);
    }
    // Browsers pack letters, so how many there are depends on them.
    let (mut out, mut bits) = (String::new(), 0);
    while bits < length * 8 {
        let letter = LETTERS[(dice() % 62) as usize];
        out.push(letter.into());
        bits += usize::from(LENGTHS[usize::from(letter)]);
    }
    out
}

/// Makes a request. `data` is what it uploads, if that is known.
pub fn make(
    http: &Http,
    flow: &Flow,
    role: Role,
    data: Option<&[u8]>,
    is_secret: bool,
    mut dice: impl FnMut() -> u64,
) -> Ask {
    let habits = &http.habits;
    let mut between = |(from, to): (u64, u64)| from + dice() % (to - from + 1);
    let length = between(http.padding);
    let (mut path, mut query) = (http.path.clone(), http.query.trim_start_matches('?').to_owned());
    let mut fields = habits.fields.clone();
    let mut cookies = Vec::new();
    if let (Some((place, sizes)), Some(data)) = (&habits.data, data) {
        let text = base64(data, true);
        let (mut rest, mut count) = (&text[..], 0);
        while !rest.is_empty() {
            let (part, end) = rest.split_at(rest.len().min(between(*sizes) as usize));
            match place {
                Spot::Cookie(name) => cookies.push(format!("{name}_{count}={part}")),
                Spot::Header(name) => fields.push((format!("{name}-{count}"), part.to_owned())),
                _ => {}
            }
            (rest, count) = (end, count + 1);
        }
    }
    let noise = noise(length, habits.is_wordy, &mut dice);
    let mut put = |place: &Spot, value: String| match place {
        Spot::Path => {
            if !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(&value);
        }
        Spot::Query(name) => {
            let start = if query.is_empty() { "" } else { "&" };
            let _ = write!(query, "{start}{}={}", escape(name), escape(&value));
        }
        Spot::Header(name) => fields.push((name.clone(), value)),
        Spot::Cookie(name) => cookies.push(format!("{name}={value}")),
        Spot::Inside(name, key) => {
            let kind = if is_secret { "https" } else { "http" };
            fields.push((name.clone(), format!("{kind}://{}{}?{key}={value}", http.origin, http.path)));
        }
    };
    if !noise.is_empty() {
        put(&habits.padding, noise);
    }
    if matches!(http.mode, Mode::Packets | Mode::Halves) {
        put(&habits.session, name(habits, &flow.session));
    }
    if role == Role::Upload {
        put(&habits.number, flow.number.to_string());
    }
    if !cookies.is_empty() {
        fields.push(("Cookie".into(), cookies.join("; ")));
    }
    let is_get = role == Role::Answer;
    if let Some(data) = data {
        let size = if habits.data.is_some() { 0 } else { data.len() };
        fields.push(("Content-Length".into(), size.to_string()));
    } else if !is_get && http.grpc {
        fields.push(("Content-Type".into(), "application/grpc".into()));
    }
    let method = if is_get { "GET".into() } else { habits.method.clone() };
    let path = if query.is_empty() { path } else { format!("{path}?{query}") };
    Ask { method, path, fields }
}

impl Ask {
    /// The fields as HTTP/2 and HTTP/3 have them, ordered for the chosen browser family.
    fn fields<'a>(&'a self, origin: &'a str, is_secret: bool, browser: &str) -> Vec<(String, &'a str)> {
        let scheme = if is_secret { "https" } else { "http" };
        let front = match browser {
            "firefox" => [
                (":method", &self.method[..]),
                (":path", &self.path),
                (":authority", origin),
                (":scheme", scheme),
            ],
            "safari" => [
                (":method", &self.method[..]),
                (":scheme", scheme),
                (":path", &self.path),
                (":authority", origin),
            ],
            _ => [(":method", &self.method[..]), (":authority", origin), (":scheme", scheme), (":path", &self.path)],
        };
        let rest = self.fields.iter().map(|(name, value)| (name.to_ascii_lowercase(), &value[..]));
        let mut all: Vec<_> = front.into_iter().map(|(name, value)| (name.to_owned(), value)).chain(rest).collect();
        if browser == "firefox" && !all.iter().any(|(name, _)| name == "te") {
            all.push(("te".to_owned(), "trailers"));
        }
        all
    }

    /// The same without any table.
    pub fn packed(&self, origin: &str, is_secret: bool, browser: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, value) in self.fields(origin, is_secret, browser) {
            out.push(0);
            hpack::string(&mut out, name.as_bytes());
            hpack::string(&mut out, value.as_bytes());
        }
        out
    }

    /// The same for QUIC.
    pub fn packed_for_quic(&self, origin: &str, browser: &str) -> Vec<u8> {
        let fields = self.fields(origin, true, browser);
        let fields: Vec<_> = fields.iter().map(|(name, value)| (&name[..], *value)).collect();
        [&qpack::BEGIN[..], &qpack::fields(&fields)].concat()
    }
}

/// Letters for names of flows. They must be so many that no name comes twice.
pub fn letters(text: &str, (from, to): (u64, u64)) -> Result<Vec<u8>> {
    let letters = TABLES.iter().find(|(name, _)| *name == text).map_or(text, |(_, letters)| letters);
    ensure!(letters.bytes().all(is_free), "sessionIDTable has letters that cannot be everywhere");
    ensure!(from > 0 && to <= 200, "sessionIDLength is not between 1 and 200");
    let count: f64 = (from..=to).map(|length| (letters.len() as f64).powi(length as i32)).sum();
    ensure!(count >= (2u64 << 30) as f64, "sessionIDTable or sessionIDLength is too small");
    Ok(letters.into())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use serde_json::{Value, json};

    use super::*;
    use crate::flow::Near;
    use crate::route::Target;
    use crate::slab::Token;

    fn ask(settings: Value, role: Role, data: Option<&[u8]>) -> Ask {
        let server = crate::config::test_server(json!({ "network": "xhttp", "xhttpSettings": settings }));
        let nobody = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let target = Target { ip: None, name: None, port: 0, by_address: false };
        let mut flow = Flow::new(Token::default(), Near::Names(0), 0, nobody, target, 0);
        (flow.session, flow.number) = ([0xab; 16], 7);
        let mut seed = 1;
        let dice = || {
            seed += 1;
            seed
        };
        make(server.transport.http().unwrap(), &flow, role, data, false, dice)
    }

    fn value<'a>(ask: &'a Ask, name: &str) -> &'a str {
        ask.fields.iter().find(|(known, _)| known == name).map_or("", |(_, value)| value)
    }

    #[test]
    fn requests_are_as_usual() {
        let made = ask(json!({ "path": "/a?b=c", "host": "x.test" }), Role::Upload, Some(b"12345"));
        assert_eq!((&made.method[..], &made.path[..]), ("POST", "/a/abababab-abab-abab-abab-abababababab/7?b=c"));
        assert_eq!(value(&made, "Content-Length"), "5");
        assert!(value(&made, "Referer").starts_with("http://x.test/a/?x_padding=XXXX"));
        let made = ask(json!({ "path": "/a", "mode": "stream-up" }), Role::Long, None);
        assert_eq!(value(&made, "Content-Type"), "application/grpc");
        let made = ask(json!({ "path": "/a", "mode": "stream-one" }), Role::Both, None);
        assert_eq!(made.path, "/a/");
        let made = ask(json!({}), Role::Answer, None);
        assert_eq!((&made.method[..], &made.path[..]), ("GET", "/abababab-abab-abab-abab-abababababab"));
    }

    #[test]
    fn everything_can_be_elsewhere() {
        let settings = json!({
            "path": "/a", "sessionIDPlacement": "query", "seqPlacement": "cookie", "uplinkDataPlacement": "cookie",
            "xPaddingObfsMode": true, "xPaddingPlacement": "header", "xPaddingMethod": "tokenish",
            "sessionIDTable": "HEX", "sessionIDLength": "20-30", "uplinkHTTPMethod": "get", "mode": "packet-up",
            "xPaddingBytes": 200, "uplinkChunkSize": 64,
        });
        let made = ask(settings.clone(), Role::Upload, Some(&[1; 60]));
        let (path, name) = made.path.split_once("?x_session=").unwrap();
        assert_eq!((&made.method[..], path), ("GET", "/a"));
        assert!((20..=30).contains(&name.len()) && name.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let half = base64(&[1; 60], true);
        assert_eq!(value(&made, "Cookie"), format!("x_data_0={}; x_data_1={}; x_seq=7", &half[..64], &half[64..]));
        assert_eq!(value(&made, "Content-Length"), "0");
        let bits: usize = value(&made, "X-Padding").bytes().map(|byte| usize::from(LENGTHS[usize::from(byte)])).sum();
        assert!((200..=201).contains(&bits.div_ceil(8)));
        // All requests of a flow have the same name.
        assert_eq!(ask(settings, Role::Answer, None).path, made.path);
    }

    #[test]
    fn names_must_not_come_twice() {
        for (table, length) in [("HEX", (4, 7)), ("ab", (30, 30)), ("a b", (40, 40)), ("HEX", (0, 40))] {
            assert!(letters(table, length).is_err(), "{table}");
        }
        assert_eq!(letters("hex", (8, 8)).unwrap(), b"0123456789abcdef");
    }
}
