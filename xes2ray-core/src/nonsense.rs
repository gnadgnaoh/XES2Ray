//! Nonsense for everything that reads what somebody else has written. It may be refused, but nobody may stumble.

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde_json::{Value, json};

use crate::mask::Dice;

/// So many changed messages everybody gets. `NONSENSE=<how many>` asks for more.
fn rounds(usual: u64) -> u64 {
    std::env::var("NONSENSE").map_or(usual, |count| count.parse().unwrap())
}

/// Changes one to three places.
fn change(data: &mut Vec<u8>, dice: &mut Dice) {
    for _ in 0..dice.between((1, 3)) {
        let near = if dice.between((0, 1)) == 0 { data.len() } else { data.len().min(60) };
        let at = dice.between((0, near as u64)) as usize;
        let end = (at + dice.between((1, 9)) as usize).min(data.len());
        match dice.between((0, 8)) {
            0 if at < end => data[at] = dice.roll() as u8,
            1 if at < end => data[at] ^= 1 << dice.between((0, 7)),
            2 if at < end => data[at] = b"\x00\x01\x7f\x80\xff \r\n"[dice.between((0, 7)) as usize],
            3 => data[at..end].fill([0, 0xff][dice.between((0, 1)) as usize]),
            4 => drop(data.drain(at..end)),
            5 => {
                let mut more = vec![0; end - at];
                dice.fill(&mut more);
                data.splice(at..at, more);
            }
            6 => {
                let again = data[at..end].to_vec();
                data.splice(at..at, again);
            }
            _ => data.truncate(at),
        }
    }
}

/// Lets `read` have a look at changed copies of what is usual.
pub fn feed(times: u64, usual: &[&[u8]], mut read: impl FnMut(&[u8])) {
    let mut dice = Dice::new(77);
    for round in 0..rounds(times) {
        let mut data = usual[round as usize % usual.len()].to_vec();
        change(&mut data, &mut dice);
        if catch_unwind(AssertUnwindSafe(|| read(&data))).is_err() {
            panic!("round {round}: {data:02x?}");
        }
    }
}

/// Changes one value somewhere in it.
fn spoil(value: &mut Value, dice: &mut Dice) {
    let mut parts: Vec<&mut Value> = match value {
        Value::Array(parts) => parts.iter_mut().collect(),
        Value::Object(parts) => parts.values_mut().collect(),
        _ => Vec::new(),
    };
    if !parts.is_empty() && dice.between((0, 9)) > 0 {
        let at = dice.between((0, parts.len() as u64 - 1)) as usize;
        return spoil(parts.swap_remove(at), dice);
    }
    if let Value::String(text) = value
        && dice.between((0, 2)) == 0
    {
        let mut data = text.as_bytes().to_vec();
        change(&mut data, dice);
        *value = String::from_utf8_lossy(&data).into();
        return;
    }
    let others = [
        json!(null),
        json!(true),
        json!(0),
        json!(1),
        json!(-1),
        json!(65536),
        json!(u64::MAX),
        json!(1e300),
        json!(0.5),
        json!(""),
        json!(" "),
        json!("-"),
        json!("0"),
        json!("0-0"),
        json!("9-1"),
        json!("5-"),
        json!("18446744073709551615"),
        json!("0-18446744073709551615"),
        json!("[::1]"),
        json!("é€"),
        json!("a,b/c?d=é&"),
        json!([]),
        json!({}),
        json!([null]),
        json!(["", 1]),
        json!([0, 0, 0, 0]),
        json!([[], {}]),
    ];
    *value = others[dice.between((0, others.len() as u64 - 1)) as usize].clone();
}

/// The same for settings.
pub fn feed_settings(times: u64, usual: &[Value], mut read: impl FnMut(&Value)) {
    let mut dice = Dice::new(78);
    for round in 0..rounds(times) {
        let mut value = usual[round as usize % usual.len()].clone();
        for _ in 0..dice.between((1, 2)) {
            spoil(&mut value, &mut dice);
        }
        if catch_unwind(AssertUnwindSafe(|| read(&value))).is_err() {
            panic!("round {round}: {value}");
        }
    }
}
