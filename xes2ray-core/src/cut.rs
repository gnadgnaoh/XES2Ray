//! Cuts what is said first to a server into small pieces, with pauses between them.

use std::rc::Rc;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use crate::config::{list, only, range, text};
use crate::mask::{Dice, Piece};
use crate::tls;

pub enum Parts {
    /// The first words of TLS, which become several records.
    Hello,
    /// What is written, or only that with these numbers.
    Writes(Option<(u64, u64)>),
}

/// What the user wants.
pub struct Plan {
    parts: Parts,
    /// The length of each piece and the milliseconds after it. The last ones count for all that follow.
    lengths: Vec<(u64, u64)>,
    delays: Vec<(u64, u64)>,
    /// How many pieces there are at most. Zero means that there is no limit.
    most: (u64, u64),
}

impl Plan {
    pub fn read(value: &Value) -> Result<Self> {
        only(value, "fragment", &["packets", "length", "delay", "lengths", "delays", "maxSplit"])?;
        let parts = match text(&value["packets"], "").to_lowercase().as_str() {
            "tlshello" => Parts::Hello,
            "" => Parts::Writes(None),
            _ => {
                let numbers = range(&value["packets"], (0, 0)).context("fragment.packets")?;
                ensure!(numbers.0 > 0, "fragment.packets begins with 1");
                Parts::Writes(Some(numbers))
            }
        };
        let ranges = |several: &str, one: &str| -> Result<Vec<_>> {
            let own: Vec<_> = list(&value[several]).map(|value| range(value, (0, 0))).collect::<Result<_>>()?;
            Ok(if own.is_empty() { vec![range(&value[one], (0, 0))?] } else { own })
        };
        let (lengths, delays) = (ranges("lengths", "length")?, ranges("delays", "delay")?);
        ensure!(lengths.last().is_some_and(|length| length.0 > 0), "fragment.length must not be zero");
        Ok(Self { parts, lengths, delays, most: range(&value["maxSplit"], (0, 0))? })
    }
}

/// Does it for one connection.
pub struct Cutter {
    plan: Rc<Plan>,
    writes: u64,
}

impl Cutter {
    pub fn new(plan: &Rc<Plan>) -> Self {
        Self { plan: plan.clone(), writes: 0 }
    }

    /// The lengths of the pieces of something, and the pauses after them.
    fn split(&self, mut left: usize, dice: &mut Dice) -> Vec<(usize, u64)> {
        let most = dice.between(self.plan.most);
        let mut pieces = Vec::new();
        while left > 0 {
            let at = pieces.len();
            let of = |list: &[(u64, u64)]| list.get(at).or(list.last()).copied().unwrap_or_default();
            let length = dice.between(of(&self.plan.lengths)) as usize;
            let is_last = length >= left || most > 0 && at as u64 + 1 >= most;
            // Those without a length only have a pause.
            let length = if is_last { left } else { length };
            pieces.push((length, dice.between(of(&self.plan.delays))));
            left -= length;
        }
        pieces
    }

    /// Adds the pieces of what is written to `out`.
    pub fn cut(&mut self, (data, pause): Piece, dice: &mut Dice, out: &mut Vec<Piece>) {
        let start = out.len();
        if !data.is_empty() {
            self.writes += 1;
            match self.plan.parts {
                Parts::Hello if self.writes == 1 => self.cut_hello(&data, dice, out),
                Parts::Writes(numbers) if numbers.is_none_or(|(from, to)| (from..=to).contains(&self.writes)) => {
                    let mut rest = &data[..];
                    for (length, pause) in self.split(data.len(), dice) {
                        let (now, later) = rest.split_at(length);
                        out.push((now.to_vec(), pause));
                        rest = later;
                    }
                }
                _ => {}
            }
        }
        if out.len() == start {
            return out.push((data, pause));
        }
        if let Some(last) = out.last_mut() {
            last.1 += pause;
        }
    }

    /// Cuts a hello of TLS, unless it is something else.
    fn cut_hello(&self, data: &[u8], dice: &mut Dice, out: &mut Vec<Piece>) {
        let size =
            if data.len() > tls::HEAD { tls::HEAD + usize::from(data[3]) * 256 + usize::from(data[4]) } else { 0 };
        if size == 0 || data[0] != tls::HANDSHAKE || data.len() < size {
            return;
        }
        // Without a pause all records go out at once.
        let is_one = matches!(self.plan.delays[..], [(_, 0)]);
        let (mut all, mut rest) = (Vec::new(), &data[tls::HEAD..size]);
        for (length, pause) in self.split(rest.len(), dice) {
            if length == 0 {
                // RFC 8446 §5.1 forbids 0-length TLS Handshake records; carry only the delay.
                if !all.is_empty() {
                    out.push((std::mem::take(&mut all), pause));
                } else if pause > 0 {
                    out.push((Vec::new(), pause));
                }
                continue;
            }
            let (now, later) = rest.split_at(length);
            all.extend_from_slice(&[data[0], head_ver_1(data), head_ver_2(data), (length >> 8) as u8, length as u8]);
            all.extend_from_slice(now);
            rest = later;
            if !is_one {
                // After the last one it is up to the server to say something.
                let pause = if rest.is_empty() && data.len() == size { 0 } else { pause };
                out.push((std::mem::take(&mut all), pause));
            }
        }
        out.extend([all, data[size..].to_vec()].into_iter().filter(|part| !part.is_empty()).map(|part| (part, 0)));
    }

    /// Whether everything goes out as it is from now on.
    pub fn is_over(&self) -> bool {
        match self.plan.parts {
            Parts::Hello => self.writes > 0,
            Parts::Writes(numbers) => numbers.is_some_and(|(_, to)| self.writes >= to),
        }
    }
}

fn head_ver_1(data: &[u8]) -> u8 {
    data[1]
}

fn head_ver_2(data: &[u8]) -> u8 {
    data[2]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cutter(value: Value) -> Cutter {
        Cutter::new(&Rc::new(Plan::read(&value).unwrap()))
    }

    #[test]
    fn a_hello_becomes_several_records() {
        let mut data = vec![22, 3, 1, 1, 0x2c];
        data.extend((0..300).map(|number| number as u8));
        data.extend_from_slice(b"more");
        let mut dice = Dice::new(7);
        for (delay, count) in [("0", 2), ("1-5", 31)] {
            let mut cutter = cutter(json!({ "packets": "tlshello", "length": 10, "delay": delay }));
            let mut out = Vec::new();
            cutter.cut((data.clone(), 9), &mut dice, &mut out);
            assert_eq!((out.len(), out[count - 1].1), (count, 9));
            assert!(out[..count - 1].iter().all(|piece| (piece.1 > 0) == (count > 2)));
            let all: Vec<u8> = out.into_iter().flat_map(|piece| piece.0).collect();
            let (mut rest, mut hello) = (&all[..], Vec::new());
            while rest[0] == 22 {
                assert_eq!(rest[..5], [22, 3, 1, 0, 10]);
                hello.extend_from_slice(&rest[5..15]);
                rest = &rest[15..];
            }
            assert_eq!((&hello[..], rest), (&data[5..305], &b"more"[..]));
            // Only the first words are cut.
            assert!(cutter.is_over());
            let mut out = Vec::new();
            cutter.cut((data.clone(), 0), &mut dice, &mut out);
            assert_eq!(out, [(data.clone(), 0)]);
            // If nothing follows, nobody waits after the last one.
            let mut out = Vec::new();
            Cutter::new(&cutter.plan).cut((data[..305].to_vec(), 0), &mut dice, &mut out);
            assert_eq!((out.len(), out.last().unwrap().1), (count - 1, 0));
        }
    }

    #[test]
    fn writes_have_numbers() {
        let mut cutter = cutter(json!({ "packets": "2-3", "lengths": ["0", "3-5"], "delays": [7, 0], "maxSplit": 4 }));
        let mut dice = Dice::new(7);
        for (number, count) in [(1, 1), (2, 4), (3, 4), (4, 1)] {
            let mut out = Vec::new();
            assert_eq!(cutter.is_over(), number == 4);
            cutter.cut((vec![number; 100], 0), &mut dice, &mut out);
            assert_eq!(out.len(), count, "{number}");
            assert_eq!(out.iter().map(|piece| piece.0.len()).sum::<usize>(), 100);
            if count > 1 {
                assert_eq!(out[0], (Vec::new(), 7));
                assert!(out[1..3].iter().all(|piece| (3..=5).contains(&piece.0.len()) && piece.1 == 0));
            }
        }
    }

    #[test]
    fn a_wrong_plan_is_refused() {
        for wrong in
            [json!({ "packets": "0-3", "length": 5 }), json!({ "packets": "tlshello" }), json!({ "length": "0-5" })]
        {
            assert!(Plan::read(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn hello_zero_length_does_not_emit_empty_tls_record() {
        let mut data = vec![22, 3, 1, 0, 20];
        data.extend((0..20).map(|n| n as u8));
        let mut dice = Dice::new(3);
        let mut cutter = cutter(json!({ "packets": "tlshello", "lengths": ["0", "10"], "delays": [5, 0] }));
        let mut out = Vec::new();
        cutter.cut((data, 0), &mut dice, &mut out);
        assert!(out.iter().all(|(bytes, _)| bytes.is_empty() || bytes.len() > tls::HEAD));
    }
}
