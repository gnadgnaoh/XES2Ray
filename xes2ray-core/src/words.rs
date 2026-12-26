//! Words that the user has made up. Both sides say them before everything else, or in front of each datagram.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value as Json;

use crate::config::{base64, hex, list, only, range, text};
use crate::mask::{Dice, Piece};

/// The longest thing that can be made here.
const LONGEST: u64 = 64 << 10;

/// What something is worth.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Bytes(Vec<u8>),
    Number(u64),
}

impl Value {
    fn bytes(self) -> Result<Vec<u8>> {
        if let Self::Bytes(bytes) = self { Ok(bytes) } else { bail!("a number has no bytes") }
    }

    fn number(self) -> Result<u64> {
        if let Self::Number(number) = self { Ok(number) } else { bail!("bytes are no number") }
    }
}

/// What was said before under a name, and who talks with whom.
#[derive(Clone, Default)]
pub struct Memory {
    saved: HashMap<Rc<str>, Vec<u8>>,
    places: Vec<(&'static str, u64)>,
}

impl Memory {
    pub fn new(own: SocketAddr, peer: SocketAddr) -> Self {
        // The other side sees them the other way round.
        let mut places = vec![
            ("local_port", own.port().into()),
            ("dst_port_u16", own.port().into()),
            ("remote_port", peer.port().into()),
            ("src_port_u16", peer.port().into()),
        ];
        for (names, address) in [(["local_ip4_u32", "dst_ip4_u32"], own), (["remote_ip4_u32", "src_ip4_u32"], peer)] {
            if let IpAddr::V4(ip) = address.ip().to_canonical() {
                places.extend(names.map(|name| (name, u32::from(ip).into())));
            }
        }
        Self { saved: HashMap::new(), places }
    }

    fn find(&self, name: &str) -> Result<&Vec<u8>> {
        self.saved.get(name).with_context(|| format!("nothing was saved as {name}"))
    }

    fn save(&mut self, name: &Option<Rc<str>>, data: &[u8]) {
        if let Some(name) = name {
            self.saved.insert(name.clone(), data.to_vec());
        }
    }

    /// Takes over what `items` have saved in another one.
    pub fn learn(&mut self, other: &Self, items: &[Item]) {
        for item in items {
            if let Some(data) = item.save.as_ref().and_then(|name| other.saved.get(name)) {
                self.save(&item.save, data);
            }
        }
    }
}

/// Something that is calculated.
struct Sum {
    how: String,
    parts: Vec<Part>,
}

enum Part {
    Value(Value),
    Saved(String),
    Place(String),
    Sum(Sum),
}

impl Part {
    fn read(value: &Json) -> Result<Self> {
        only(value, "transform.args", &["type", "bytes", "u64", "reuse", "metadata", "transform"])?;
        if let Some(number) = value["u64"].as_u64() {
            return Ok(Self::Value(Value::Number(number)));
        }
        let name = |name: &str| value[name].as_str().filter(|text| !text.is_empty()).map(str::to_owned);
        Ok(if !value["bytes"].is_null() {
            Self::Value(Value::Bytes(bytes(&value["bytes"], &value["type"])?))
        } else if let Some(name) = name("reuse") {
            Self::Saved(name)
        } else if let Some(name) = name("metadata") {
            Self::Place(name)
        } else {
            Self::Sum(Sum::read(&value["transform"])?)
        })
    }

    fn value(&self, memory: &Memory) -> Result<Value> {
        match self {
            Self::Value(value) => Ok(value.clone()),
            Self::Saved(name) => memory.find(name).cloned().map(Value::Bytes),
            Self::Place(name) => {
                let place = memory.places.iter().find(|place| place.0 == name);
                place.map(|place| Value::Number(place.1)).with_context(|| format!("nobody knows {name}"))
            }
            Self::Sum(sum) => sum.value(memory),
        }
    }

    fn size(&self, memory: &Memory) -> Result<usize> {
        match self {
            Self::Value(Value::Bytes(bytes)) => Ok(bytes.len()),
            Self::Saved(name) => memory.find(name).map(Vec::len),
            Self::Sum(sum) => sum.size(memory),
            Self::Value(Value::Number(_)) | Self::Place(_) => bail!("a number has no length"),
        }
    }
}

impl Sum {
    fn read(value: &Json) -> Result<Self> {
        only(value, "transform", &["op", "args"])?;
        let how = text(&value["op"], "").to_owned();
        let parts: Vec<_> = list(&value["args"]).map(Part::read).collect::<Result<_>>()?;
        let count = match how.as_str() {
            "concat" => parts.len().max(1),
            "be16" | "be32" | "le16" | "le32" | "le64" => 1,
            "slice" | "pad" => 3,
            "xor16" | "xor32" | "truncate" | "add" | "sub" | "and" | "or" | "shl" | "shr" => 2,
            _ => bail!("transform.op {how} does not exist"),
        };
        ensure!(parts.len() == count, "transform.op {how} needs {count} args");
        Ok(Self { how, parts })
    }

    fn value(&self, memory: &Memory) -> Result<Value> {
        let part = |at: usize| self.parts[at].value(memory);
        let bytes = |at: usize| part(at)?.bytes();
        let number = |at: usize| part(at)?.number();
        let how = self.how.as_str();
        Ok(match how {
            "concat" => {
                let parts: Vec<_> = (0..self.parts.len()).map(bytes).collect::<Result<_>>()?;
                Value::Bytes(parts.concat())
            }
            "slice" => {
                let (data, from, size) = (bytes(0)?, number(1)?, number(2)?);
                let all = from.checked_add(size).and_then(|to| data.get(from as usize..to as usize));
                Value::Bytes(all.context("transform.op slice goes too far")?.to_vec())
            }
            "truncate" => {
                let (data, size) = (bytes(0)?, number(1)?);
                Value::Bytes(data.get(..size as usize).context("transform.op truncate goes too far")?.to_vec())
            }
            "pad" => {
                let (mut data, size, fill) = (bytes(0)?, number(1)?, bytes(2)?);
                ensure!(
                    !fill.is_empty() && size >= data.len() as u64 && size <= LONGEST,
                    "transform.op pad does not fit"
                );
                let missing = size as usize - data.len();
                data.extend(fill.into_iter().cycle().take(missing));
                Value::Bytes(data)
            }
            "be16" | "be32" | "le16" | "le32" | "le64" => {
                let (number, size) = (number(0)?, how[2..].parse::<usize>()? / 8);
                ensure!(size == 8 || number >> (8 * size) == 0, "{number} is too large for {how}");
                Value::Bytes(if how.starts_with('b') {
                    number.to_be_bytes()[8 - size..].to_vec()
                } else {
                    number.to_le_bytes()[..size].to_vec()
                })
            }
            _ => {
                let (one, other) = (number(0)?, number(1)?);
                let most = if how == "xor16" { 0xffff } else { 0xffff_ffff };
                let result = match how {
                    "xor16" | "xor32" => (one <= most && other <= most).then_some(one ^ other),
                    "add" => one.checked_add(other),
                    "sub" => one.checked_sub(other),
                    "and" => Some(one & other),
                    "or" => Some(one | other),
                    "shl" => Some(one << (other & 63)).filter(|number| other < 64 && number >> other == one),
                    _ => (other < 64).then(|| one >> other),
                };
                Value::Number(result.with_context(|| format!("{one} {how} {other} does not fit"))?)
            }
        })
    }

    /// How many bytes it will have.
    fn size(&self, memory: &Memory) -> Result<usize> {
        let number = |at: usize| match &self.parts[at] {
            Part::Value(Value::Number(number)) => Ok(*number as usize),
            _ => bail!("the length of {} is not known", self.how),
        };
        match self.how.as_str() {
            "concat" => self.parts.iter().map(|part| part.size(memory)).sum(),
            "slice" => number(2),
            "pad" | "truncate" => number(1),
            "be16" | "le16" => Ok(2),
            "be32" | "le32" => Ok(4),
            "le64" => Ok(8),
            how => bail!("transform.op {how} makes a number, which has no length"),
        }
    }
}

enum What {
    Nothing,
    /// So many bytes, each of them in this range.
    Random(usize, (u64, u64)),
    Fixed(Vec<u8>),
    Saved(String),
    Sum(Sum),
}

pub struct Item {
    /// Milliseconds before it.
    delay: (u64, u64),
    what: What,
    /// The name under which it is remembered.
    save: Option<Rc<str>>,
}

/// Bytes in one of the ways in which they can be written.
pub fn bytes(value: &Json, kind: &Json) -> Result<Vec<u8>> {
    let kind = text(kind, "array").to_lowercase();
    let made = match (kind.as_str(), value) {
        (_, Json::Null) => Some(Vec::new()),
        ("array", Json::Array(numbers)) => {
            numbers.iter().map(|number| u8::try_from(number.as_u64()?).ok()).collect::<Option<_>>()
        }
        ("array" | "base64", Json::String(text)) => base64(text),
        ("str", Json::String(text)) => Some(text.as_bytes().to_vec()),
        ("hex", Json::String(text)) => hex(text).ok(),
        ("array" | "str" | "hex" | "base64", _) => None,
        _ => bail!("the type {kind} does not exist"),
    };
    made.with_context(|| format!("{value} is not what {kind} means"))
}

impl Item {
    pub fn read(value: &Json) -> Result<Self> {
        let known = ["delay", "rand", "randRange", "capture", "type", "reuse", "transform", "packet"];
        only(value, "header-custom", &known)?;
        let name = |name: &str| -> Result<Option<String>> {
            let Some(name) = value[name].as_str().filter(|name| !name.is_empty()) else { return Ok(None) };
            let is_good = !name.starts_with(|letter: char| letter.is_ascii_digit())
                && name.chars().all(|letter| letter.is_ascii_alphanumeric() || letter == '_');
            ensure!(is_good, "{name} cannot be a name");
            Ok(Some(name.to_owned()))
        };
        let size = value["rand"].as_u64().unwrap_or(0).min(LONGEST) as usize;
        let packet = bytes(&value["packet"], &value["type"])?;
        let mut all = Vec::new();
        if size > 0 {
            let numbers = range(&value["randRange"], (0, 255))?;
            let numbers = (numbers.0.min(numbers.1), numbers.0.max(numbers.1));
            ensure!(numbers.1 < 256, "randRange ends with 255");
            all.push(What::Random(size, numbers));
        }
        if !packet.is_empty() {
            all.push(What::Fixed(packet));
        }
        all.extend(name("reuse")?.map(What::Saved));
        if value["transform"].is_object() {
            all.push(What::Sum(Sum::read(&value["transform"])?));
        }
        let save = name("capture")?.map(Rc::from);
        ensure!(all.len() < 2 && (all.len() == 1 || save.is_none()), "an item must be exactly one thing");
        Ok(Self { delay: range(&value["delay"], (0, 0))?, what: all.pop().unwrap_or(What::Nothing), save })
    }

    /// What to say.
    fn make(&self, memory: &mut Memory, dice: &mut Dice) -> Result<Vec<u8>> {
        let data = match &self.what {
            What::Nothing => Vec::new(),
            What::Random(size, numbers) => (0..*size).map(|_| dice.between(*numbers) as u8).collect(),
            What::Fixed(data) => data.clone(),
            What::Saved(name) => memory.find(name)?.clone(),
            What::Sum(sum) => sum.value(memory)?.bytes()?,
        };
        memory.save(&self.save, &data);
        Ok(data)
    }

    /// How long the same from the other side is.
    fn size(&self, memory: &Memory) -> Result<usize> {
        match &self.what {
            What::Nothing => Ok(0),
            What::Random(size, _) => Ok(*size),
            What::Fixed(data) => Ok(data.len()),
            What::Saved(name) => memory.find(name).map(Vec::len),
            What::Sum(sum) => sum.size(memory),
        }
    }

    /// Whether `data` is what the other side has to say.
    fn is_right(&self, data: &[u8], memory: &mut Memory) -> Result<bool> {
        let is_right = match &self.what {
            What::Nothing | What::Random(..) => true,
            What::Fixed(wanted) => wanted == data,
            What::Saved(name) => memory.find(name)? == data,
            What::Sum(sum) => sum.value(memory)?.bytes()? == data,
        };
        memory.save(&self.save, data);
        Ok(is_right)
    }
}

/// Everything that `items` say.
pub fn say(items: &[Item], memory: &mut Memory, dice: &mut Dice) -> Result<Vec<u8>> {
    let parts: Vec<_> = items.iter().map(|item| item.make(memory, dice)).collect::<Result<_>>()?;
    Ok(parts.concat())
}

/// How much `items` say. None if that is not always the same.
pub fn length(items: &[Item]) -> Option<usize> {
    let memory = Memory::default();
    items.iter().map(|item| item.size(&memory).ok()).sum()
}

/// Whether something of what `items` say can be used again.
pub fn remembers(items: &[Item]) -> bool {
    items.iter().any(|item| item.save.is_some())
}

/// How much of `data` was said by `items`. None if it is something else.
pub fn hear(items: &[Item], data: &[u8], memory: &mut Memory) -> Option<usize> {
    let mut at = 0;
    for item in items {
        let end = at + item.size(memory).ok()?;
        if !item.is_right(data.get(at..end)?, memory).ok()? {
            return None;
        }
        at = end;
    }
    Some(at)
}

/// What is said at the beginning of a connection. The phone begins, then both sides take turns.
pub struct Speech {
    ours: Vec<Vec<Item>>,
    theirs: Vec<Vec<Item>>,
}

impl Speech {
    pub fn read(value: &Json) -> Result<Self> {
        // What a server says to strangers is none of our business.
        only(value, "header-custom", &["clients", "servers", "errors"])?;
        let side = |name: &str| -> Result<_> {
            list(&value[name]).map(|items| list(items).map(Item::read).collect::<Result<_>>()).collect()
        };
        Ok(Self { ours: side("clients")?, theirs: side("servers")? })
    }
}

pub struct Talk {
    speech: Rc<Speech>,
    memory: Memory,
    /// Whose turn it is, and which item is next. Ours have even numbers.
    turn: usize,
    item: usize,
    /// What the server has said.
    pub incoming: Vec<u8>,
}

impl Talk {
    pub fn new(speech: &Rc<Speech>, own: SocketAddr, peer: SocketAddr) -> Self {
        Self { speech: speech.clone(), memory: Memory::new(own, peer), turn: 0, item: 0, incoming: Vec::new() }
    }

    /// Says what comes next, as far as the server has done its part. Returns whether that was all.
    pub fn go_on(&mut self, dice: &mut Dice, out: &mut Vec<Piece>) -> Result<bool> {
        let speech = self.speech.clone();
        while self.turn < 2 * speech.ours.len().max(speech.theirs.len()) {
            let (round, is_ours) = (self.turn / 2, self.turn.is_multiple_of(2));
            let items = if is_ours { &speech.ours } else { &speech.theirs }.get(round).map_or(&[][..], Vec::as_slice);
            if is_ours {
                let mut words = Vec::new();
                for item in items {
                    if item.delay.1 > 0 {
                        out.push((std::mem::take(&mut words), dice.between(item.delay)));
                    }
                    words.extend(item.make(&mut self.memory, dice)?);
                }
                if !words.is_empty() {
                    out.push((words, 0));
                }
            }
            while let Some(item) = items.get(self.item).filter(|_| !is_ours) {
                let size = item.size(&self.memory)?;
                if self.incoming.len() < size {
                    return Ok(false);
                }
                let rest = self.incoming.split_off(size);
                let data = std::mem::replace(&mut self.incoming, rest);
                ensure!(item.is_right(&data, &mut self.memory)?, "the server says something else than header-custom");
                self.item += 1;
            }
            (self.turn, self.item) = (self.turn + 1, 0);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn memory() -> Memory {
        let mut memory = Memory::new("192.0.2.1:1000".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap());
        memory.save(&Some("old".into()), &[1, 2, 3, 4]);
        memory
    }

    fn made(value: Json) -> Result<Vec<u8>> {
        let mut dice = Dice::new(5);
        let item = Item::read(&json!({ "transform": value }))?;
        let mut memory = memory();
        let data = item.make(&mut memory, &mut dice)?;
        if let Ok(size) = item.size(&memory) {
            assert_eq!(size, data.len());
        }
        Ok(data)
    }

    #[test]
    fn sums_are_right() {
        let old = json!({ "reuse": "old" });
        let number = |number: u64| json!({ "u64": number });
        let sum = |how: &str, one: Json, other: Json| json!({ "transform": { "op": how, "args": [one, other] } });
        let wide = |part: Json| json!({ "op": "le64", "args": [part] });
        let dots = json!({ "type": "str", "bytes": ".-" });
        for (value, wanted) in [
            (
                json!({ "op": "concat", "args": [old, dots, { "type": "hex", "bytes": "ff00" }] }),
                &b"\x01\x02\x03\x04.-\xff\0"[..],
            ),
            (json!({ "op": "slice", "args": [old, number(1), number(2)] }), &[2, 3]),
            (json!({ "op": "truncate", "args": [old, number(3)] }), &[1, 2, 3]),
            (json!({ "op": "pad", "args": [old, number(7), dots] }), b"\x01\x02\x03\x04.-."),
            (json!({ "op": "be16", "args": [{ "metadata": "local_port" }] }), &[3, 232]),
            (json!({ "op": "le16", "args": [{ "metadata": "src_port_u16" }] }), &[187, 1]),
            (json!({ "op": "be32", "args": [{ "metadata": "dst_ip4_u32" }] }), &[192, 0, 2, 1]),
            (json!({ "op": "le32", "args": [number(258)] }), &[2, 1, 0, 0]),
            (wide(sum("xor16", number(0xff0), number(0xfff))), &[15, 0, 0, 0, 0, 0, 0, 0]),
            (wide(sum("add", number(250), number(10))), &[4, 1, 0, 0, 0, 0, 0, 0]),
            (wide(sum("shl", number(1), number(63))), &[0, 0, 0, 0, 0, 0, 0, 128]),
            (wide(sum("shr", number(256), number(7))), &[2, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            assert_eq!(made(value.clone()).unwrap(), wanted, "{value}");
        }
        for wrong in [
            json!({ "op": "slice", "args": [old, number(3), number(2)] }),
            json!({ "op": "slice", "args": [old, number(3)] }),
            json!({ "op": "be16", "args": [number(65536)] }),
            json!({ "op": "be32", "args": [{ "metadata": "remote_ip4_u32" }] }),
            json!({ "op": "concat", "args": [{ "reuse": "new" }] }),
            json!({ "op": "concat", "args": [number(3)] }),
            json!({ "op": "add", "args": [number(3), number(4)] }),
            json!({ "op": "mul", "args": [number(3), number(4)] }),
            wide(sum("sub", number(1), number(2))),
            wide(sum("shl", number(3), number(63))),
            wide(sum("xor16", number(65536), number(1))),
        ] {
            assert!(made(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn items_are_one_thing() {
        for wrong in [
            json!({ "rand": 3, "packet": [1] }),
            json!({ "capture": "a" }),
            json!({ "rand": 3, "capture": "1a" }),
            json!({ "rand": 3, "randRange": "0-256" }),
            json!({ "type": "str", "packet": [1, 2] }),
            json!({ "type": "oct", "packet": "12" }),
            json!({ "packet": [256] }),
        ] {
            assert!(Item::read(&wrong).is_err(), "{wrong}");
        }
        let mut dice = Dice::new(5);
        let data =
            Item::read(&json!({ "rand": 500, "randRange": "48-57" })).unwrap().make(&mut memory(), &mut dice).unwrap();
        assert!(
            data.len() == 500 && data.iter().all(u8::is_ascii_digit) && data.contains(&b'0') && data.contains(&b'9')
        );
    }

    #[test]
    fn both_sides_take_turns() {
        let speech = json!({
            "clients": [[{ "rand": 4, "capture": "key" }, { "delay": 5, "packet": "AQI=" }], [], [{ "reuse": "theirs" }]],
            "servers": [[{ "reuse": "key" }, { "rand": 2, "capture": "theirs" }]],
        });
        let (own, peer) = ("192.0.2.1:1000".parse().unwrap(), "192.0.2.2:443".parse().unwrap());
        let speech = Rc::new(Speech::read(&speech).unwrap());
        let mut dice = Dice::new(5);
        let (mut talk, mut out) = (Talk::new(&speech, own, peer), Vec::new());
        assert!(!talk.go_on(&mut dice, &mut out).unwrap());
        assert_eq!((out.len(), out[0].0.len(), out[0].1, &out[1]), (2, 4, 5, &(vec![1, 2], 0)));
        let mut answer = out[0].0.clone();
        answer.extend_from_slice(b"abrest");
        talk.incoming.extend_from_slice(&answer[..5]);
        assert!(!talk.go_on(&mut dice, &mut out).unwrap() && out.len() == 2);
        talk.incoming.extend_from_slice(&answer[5..]);
        assert!(talk.go_on(&mut dice, &mut out).unwrap());
        assert_eq!((&out[2], &talk.incoming[..]), (&(b"ab".to_vec(), 0), &b"rest"[..]));
        // Someone else has other words.
        let mut talk = Talk::new(&speech, own, peer);
        talk.go_on(&mut dice, &mut out).unwrap();
        talk.incoming = vec![0; 6];
        assert!(talk.go_on(&mut dice, &mut out).is_err());
    }
}
