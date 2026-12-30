//! Data that looks like text, or like something with an order. Each byte stands for a sudoku of four times
//! four fields, and is told by the numbers in four of them for which there is only one solution.

use std::rc::Rc;

use anyhow::{Result, bail};
use ring::digest;
use serde_json::Value;

use crate::config::{list, only, text};
use crate::mask::Dice;

/// Fields of a sudoku, and how many of them tell which one it is.
const FIELDS: usize = 16;
const CLUES: usize = 4;
/// How many of them there are.
const GRIDS: usize = 288;

/// One bit for each sudoku.
type Set = [u64; GRIDS.div_ceil(64)];

/// How six bits look: a number from 0 to 3, and a field.
#[derive(Clone, Debug, PartialEq)]
enum Look {
    Text,
    Order,
    /// Two bits that are always there, and where the others are: two for the number, and four for the field.
    Own {
        marks: u8,
        places: [u8; 6],
    },
}

struct Layout {
    look: Look,
    /// Bytes that mean nothing. One of them says that the last bits are only there to fill up.
    padding: Vec<u8>,
    marker: u8,
}

impl Look {
    /// Reads something like `xpxvvpvv`.
    fn own(text: &str) -> Result<Self> {
        let place = |wanted: char| -> Vec<u8> {
            text.chars().zip((0..8).rev()).filter(|(letter, _)| *letter == wanted).map(|(_, bit)| 1 << bit).collect()
        };
        let (marks, number, field) = (place('x'), place('p'), place('v'));
        match ([number, field].concat().try_into(), &marks[..]) {
            (Ok(places), [one, other]) if text.len() == 8 && text.matches('p').count() == 2 => {
                Ok(Self::Own { marks: one | other, places })
            }
            _ => bail!("sudoku.customTable {text} must have 2 x, 2 p and 4 v"),
        }
    }

    fn write(&self, bits: u8) -> u8 {
        match self {
            // The last one cannot be printed.
            Self::Text if bits == 63 => b'\n',
            Self::Text => 0x40 | bits,
            Self::Order => (bits & 0x30) << 1 | bits & 15,
            Self::Own { marks, places } => {
                places.iter().rev().enumerate().fold(*marks, |byte, (at, place)| byte | (place * (bits >> at & 1)))
            }
        }
    }

    /// None if the byte means nothing.
    fn read(&self, byte: u8) -> Option<u8> {
        match self {
            Self::Text if byte == b'\n' => Some(63),
            Self::Text => (byte & 0x40 != 0).then_some(byte & 63),
            Self::Order => (byte & 0x90 == 0).then_some(byte >> 1 & 0x30 | byte & 15),
            Self::Own { marks, places } => {
                let bits = places.iter().fold(0, |bits, place| bits << 1 | u8::from(byte & place != 0));
                (byte & marks == *marks).then_some(bits)
            }
        }
    }

    fn padding(&self) -> (Vec<u8>, u8) {
        match self {
            Self::Text => ((0x20..0x40).collect(), 0x3f),
            Self::Order => ((0..8).flat_map(|at| [0x80 + at, 0x10 + at]).collect(), 0x80),
            Self::Own { marks, .. } => {
                // One of the marks is missing, but about as many bits are set as in the others.
                let is_one = |byte: &u8| (byte & marks).count_ones() == 1 && byte.count_ones() >= 5;
                let all: Vec<_> = (0..=255).filter(is_one).collect();
                let marker = all[0];
                (all, marker)
            }
        }
    }
}

pub struct Sudoku {
    /// They take turns, one for each byte.
    layouts: Vec<Layout>,
    /// The sudoku for each byte, and the byte for each sudoku.
    of_byte: Vec<u16>,
    of_grid: Vec<Option<u8>>,
    grids: Vec<[u8; FIELDS]>,
    /// For each byte the sets of fields that tell which one it is, with a bit for each field.
    ways: Vec<Vec<u16>>,
    /// All that have this number in this field.
    clues: Vec<Set>,
    /// In how many of 100 cases something is put in that means nothing.
    padding: (u64, u64),
}

impl Sudoku {
    pub fn read(value: &Value) -> Result<Self> {
        let known = [
            "password",
            "ascii",
            "customTable",
            "custom_table",
            "customTables",
            "custom_tables",
            "paddingMin",
            "padding_min",
            "paddingMax",
            "padding_max",
        ];
        only(value, "sudoku", &known)?;
        let mut looks = Vec::new();
        match text(&value["ascii"], "").trim().to_lowercase().as_str() {
            "ascii" | "prefer_ascii" => looks.push(Look::Text),
            "" | "entropy" | "prefer_entropy" => {
                let one = text(&value["customTable"], text(&value["custom_table"], ""));
                let several = ["customTables", "custom_tables"].map(|name| &value[name]);
                let several = several.into_iter().flat_map(list).filter_map(Value::as_str).collect::<Vec<_>>();
                for own in if several.is_empty() { vec![one] } else { several } {
                    let own = own.trim().to_lowercase().replace(' ', "");
                    let look = if own.is_empty() { Look::Order } else { Look::own(&own)? };
                    if !looks.contains(&look) {
                        looks.push(look);
                    }
                }
            }
            other => bail!("sudoku.ascii {other} does not exist"),
        }
        let amount = |name: &str, old: &str| {
            [name, old].iter().filter_map(|name| value[name].as_u64()).find(|number| *number > 0).unwrap_or(0).min(100)
        };
        let least = amount("paddingMin", "padding_min");
        let padding = (least, amount("paddingMax", "padding_max").max(least));
        let password = value["password"].as_str().unwrap_or_default();
        let layout = |look: Look| {
            let (padding, marker) = look.padding();
            Layout { look, padding, marker }
        };
        Ok(Self::new(password, looks.into_iter().map(layout).collect(), padding))
    }

    fn new(password: &str, layouts: Vec<Layout>, padding: (u64, u64)) -> Self {
        let grids = grids();
        let mut clues = vec![Set::default(); 4 * FIELDS];
        for (at, grid) in grids.iter().enumerate() {
            for (field, number) in grid.iter().enumerate() {
                clues[usize::from(*number) << 4 | field][at / 64] |= 1 << (at % 64);
            }
        }
        let made = digest::digest(&digest::SHA256, password.as_bytes());
        let seed = made.as_ref()[..8].iter().fold(0, |seed, byte| seed << 8 | u64::from(*byte)) as i64;
        let mut order: Vec<u16> = (0..GRIDS as u16).collect();
        Numbers::new(seed).shuffle(&mut order);
        let mut of_grid = vec![None; GRIDS];
        for (byte, grid) in order[..256].iter().enumerate() {
            of_grid[usize::from(*grid)] = Some(byte as u8);
        }
        order.truncate(256);
        let mut sudoku = Self { layouts, of_byte: order, of_grid, grids, ways: Vec::new(), clues, padding };
        let sets: Vec<u16> = (0..=u16::MAX).filter(|set| set.count_ones() as usize == CLUES).collect();
        // Some have only a few of them, so it would take long to look for one each time.
        let ways = |grid: &u16| -> Vec<u16> {
            let grid = usize::from(*grid);
            sets.iter().copied().filter(|set| sudoku.find(sudoku.clues_of(grid, *set)) == Some(grid)).collect()
        };
        sudoku.ways = sudoku.of_byte.iter().map(ways).collect();
        sudoku
    }

    /// The numbers in these fields.
    fn clues_of(&self, grid: usize, mut set: u16) -> [u8; CLUES] {
        [(); CLUES].map(|()| {
            let field = set.trailing_zeros() as u8;
            set &= set - 1;
            self.grids[grid][usize::from(field)] << 4 | field
        })
    }

    /// The only sudoku with these clues, if there is one.
    fn find(&self, clues: [u8; CLUES]) -> Option<usize> {
        let mut found = None;
        let sets = clues.map(|clue| &self.clues[usize::from(clue)]);
        for at in 0..sets[0].len() {
            let left = sets.iter().fold(u64::MAX, |left, set| left & set[at]);
            if left != 0 {
                if found.is_some() || !left.is_power_of_two() {
                    return None;
                }
                found = Some(at * 64 + left.trailing_zeros() as usize);
            }
        }
        found
    }

    fn layout(&self, at: usize) -> &Layout {
        &self.layouts[at % self.layouts.len()]
    }

    /// Writes each byte as four others. `at` tells how many there were before.
    fn write(&self, data: &[u8], at: &mut usize, chance: u64, dice: &mut Dice) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() * 4 + 8);
        let pad = |out: &mut Vec<u8>, layout: &Layout, dice: &mut Dice| {
            if chance > 0 && dice.roll() % 100 < chance {
                out.push(layout.padding[dice.roll() as usize % layout.padding.len()]);
            }
        };
        for byte in data {
            let (layout, byte) = (self.layout(*at), usize::from(*byte));
            pad(&mut out, layout, dice);
            // Any of the ways, in any order.
            let chance = dice.roll() as usize;
            let set = self.ways[byte][(chance >> 24) % self.ways[byte].len()];
            let mut clues = self.clues_of(self.of_byte[byte].into(), set);
            for place in 1..CLUES {
                clues.swap(place, (chance >> (8 * (place - 1)) & 255) % (place + 1));
            }
            for clue in clues {
                pad(&mut out, layout, dice);
                out.push(layout.look.write(clue));
            }
            *at += 1;
        }
        if !data.is_empty() {
            pad(&mut out, self.layout(*at), dice);
        }
        out
    }

    /// A whole datagram.
    pub fn hide(&self, data: &[u8], dice: &mut Dice) -> Vec<u8> {
        let chance = dice.between(self.padding);
        self.write(data, &mut 0, chance, dice)
    }

    /// The same from the server. None if it is something else.
    pub fn show(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(data.len() / 4);
        let (mut clues, mut count) = ([0; CLUES], 0);
        for byte in data {
            if let Some(clue) = self.layout(out.len()).look.read(*byte) {
                clues[count] = clue;
                count += 1;
                if count == CLUES {
                    out.push(self.of_grid[self.find(clues)?]?);
                    count = 0;
                }
            }
        }
        (count == 0).then_some(out)
    }
}

/// Both directions of a connection.
pub struct Coder {
    sudoku: Rc<Sudoku>,
    chance: u64,
    /// How many bytes were sent, and how many groups of six bits have come.
    sent: usize,
    heard: usize,
    /// Bits that do not make a byte yet.
    bits: u32,
    count: u32,
}

impl Coder {
    pub fn new(sudoku: &Rc<Sudoku>, dice: &mut Dice) -> Self {
        Self { sudoku: sudoku.clone(), chance: dice.between(sudoku.padding), sent: 0, heard: 0, bits: 0, count: 0 }
    }

    pub fn write(&mut self, data: &[u8], dice: &mut Dice) -> Vec<u8> {
        self.sudoku.write(data, &mut self.sent, self.chance, dice)
    }

    /// What comes from the server has six bits in each byte, and no clues.
    pub fn read(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() * 3 / 4 + 1);
        for byte in data {
            let layout = self.sudoku.layout(self.heard);
            let Some(bits) = layout.look.read(*byte) else {
                if *byte == layout.marker {
                    (self.bits, self.count) = (0, 0);
                }
                continue;
            };
            self.heard += 1;
            (self.bits, self.count) = (self.bits << 6 | u32::from(bits), self.count + 6);
            if self.count >= 8 {
                self.count -= 8;
                out.push((self.bits >> self.count) as u8);
            }
        }
        out
    }
}

/// All of them, with numbers from 0 to 3, in the order in which one finds them.
fn grids() -> Vec<[u8; FIELDS]> {
    fn fill(grid: &mut [u8; FIELDS], at: usize, out: &mut Vec<[u8; FIELDS]>) {
        if at == FIELDS {
            return out.push(*grid);
        }
        let (row, column) = (at / 4, at % 4);
        for number in 0..4 {
            let is_there = (0..at).any(|other| {
                let (r, c) = (other / 4, other % 4);
                grid[other] == number && (r == row || c == column || (r / 2, c / 2) == (row / 2, column / 2))
            });
            if !is_there {
                grid[at] = number;
                fill(grid, at + 1, out);
            }
        }
    }
    let mut out = Vec::with_capacity(GRIDS);
    fill(&mut [0; FIELDS], 0, &mut out);
    out
}

/// How many numbers there are before the next one depends on them, and how far back the other one is.
const LENGTH: usize = 607;
const BACK: usize = 273;
/// How often the generator of Go had run when its table was made.
const AGE: u64 = 7_800_000_000_000;

/// The random numbers of Go, which are the same for the same seed.
struct Numbers {
    list: Vec<u64>,
    at: usize,
}

/// The numbers from which others begin.
fn seeds(mut seed: i64, shift: u32) -> Vec<u64> {
    const LARGEST: i64 = (1 << 31) - 1;
    let mut next = || {
        seed = seed * 48271 % LARGEST;
        seed as u64
    };
    for _ in 0..20 {
        next();
    }
    (0..LENGTH).map(|_| next() << (2 * shift) ^ next() << shift ^ next()).collect()
}

/// The table in Go's library. Each number is the sum of two before it, so the one after so many steps is a sum
/// of the first ones.
fn table() -> &'static [u64] {
    static TABLE: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();
    TABLE.get_or_init(make_table)
}

fn make_table() -> Vec<u64> {
    // Multiplies two of these, whose places are powers of a number for which `x^607 = x^334 + 1`.
    let multiply = |one: &[u64], other: &[u64]| {
        let mut all = vec![0u64; 2 * LENGTH - 1];
        for (at, factor) in one.iter().enumerate().filter(|part| *part.1 != 0) {
            for (sum, part) in all[at..].iter_mut().zip(other) {
                *sum = sum.wrapping_add(factor.wrapping_mul(*part));
            }
        }
        for at in (LENGTH..all.len()).rev() {
            let part = all[at];
            all[at - LENGTH] = all[at - LENGTH].wrapping_add(part);
            all[at - BACK] = all[at - BACK].wrapping_add(part);
        }
        all.truncate(LENGTH);
        all
    };
    let power = |exponent: usize| {
        let mut one = vec![0; LENGTH];
        one[exponent] = 1;
        one
    };
    let (step, mut all) = (power(1), power(0));
    for bit in (0..u64::BITS - AGE.leading_zeros()).rev() {
        all = multiply(&all, &all);
        if AGE >> bit & 1 == 1 {
            all = multiply(&step, &all);
        }
    }
    // The oldest number is right behind the one that is replaced last, and they go backwards.
    let place = |time: u64| (LENGTH - BACK + LENGTH - (time % LENGTH as u64) as usize) % LENGTH;
    let start = seeds(1, 10);
    let first: Vec<_> = (1..=LENGTH as u64).map(|time| start[place(time)]).collect();
    let mut table = vec![0; LENGTH];
    for time in AGE + 1..=AGE + LENGTH as u64 {
        table[place(time)] =
            all.iter().zip(&first).fold(0u64, |sum, (part, number)| sum.wrapping_add(part.wrapping_mul(*number)));
        all = multiply(&step, &all);
    }
    table
}

impl Numbers {
    fn new(seed: i64) -> Self {
        let seed = seed.rem_euclid((1 << 31) - 1);
        let own = seeds(if seed == 0 { 89_482_311 } else { seed }, 20);
        Self { list: own.iter().zip(table()).map(|(own, other)| own ^ other).collect(), at: LENGTH - BACK }
    }

    fn next(&mut self) -> u32 {
        self.at = self.at.checked_sub(1).unwrap_or(LENGTH - 1);
        let sum = self.list[self.at].wrapping_add(self.list[(self.at + BACK) % LENGTH]);
        self.list[self.at] = sum;
        (sum << 1 >> 32) as u32
    }

    fn below(&mut self, limit: u32) -> usize {
        loop {
            let product = u64::from(self.next()) * u64::from(limit);
            if product as u32 >= limit || product as u32 >= limit.wrapping_neg() % limit {
                return (product >> 32) as usize;
            }
        }
    }

    fn shuffle<T>(&mut self, list: &mut [T]) {
        for at in (1..list.len()).rev() {
            let other = self.below(at as u32 + 1);
            list.swap(at, other);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_are_those_of_go() {
        // `rand.New(rand.NewSource(seed)).Uint32()`: the first ones, and the one after 2000 more.
        for (seed, first, later) in [
            (1, [2596996162, 4039455774, 2854263694, 1879968118], 2357756641),
            (-5, [843631017, 2061878183, 87621835, 1732545277], 2005430106),
            (1 << 40, [2547277771, 2944155200, 548299171, 729012147], 2658478544),
        ] {
            let mut numbers = Numbers::new(seed);
            assert_eq!([(); 4].map(|()| numbers.next()), first, "{seed}");
            assert_eq!((0..2000).map(|_| numbers.next()).last(), Some(later));
        }
    }

    const PASSWORD: &str = "sudoku-test";

    fn sudoku(more: Value) -> Rc<Sudoku> {
        let mut value = json!({ "password": PASSWORD });
        value.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        Rc::new(Sudoku::read(&value).unwrap())
    }

    #[test]
    fn data_comes_back() {
        let data: Vec<u8> = (0..3000).map(|number| (number * 7) as u8).collect();
        let several = ["xpxvvpvv", "vxpvxvvp", "XP XVVPVV", "vvxpxpvv"];
        for (more, layouts) in [
            (json!({ "ascii": "prefer_ascii", "customTable": "none" }), 1),
            (json!({ "paddingMin": 100 }), 1),
            (json!({ "customTables": several, "paddingMin": 5, "paddingMax": 30 }), 3),
        ] {
            let sudoku = sudoku(more.clone());
            assert_eq!(sudoku.layouts.len(), layouts);
            let mut dice = Dice::new(3);
            let hidden = sudoku.hide(&data, &mut dice);
            assert!(hidden.len() >= 4 * data.len());
            assert_eq!(sudoku.show(&hidden), Some(data.clone()), "{more}");
            assert_eq!(sudoku.show(&hidden[..hidden.len() - 6]), None);
            // Nothing depends on where a stream is cut.
            let mut coder = Coder::new(&sudoku, &mut dice);
            let parts: Vec<_> = data.chunks(7).flat_map(|part| coder.write(part, &mut dice)).collect();
            assert_eq!(sudoku.show(&parts), Some(data.clone()));
            if layouts == 1 && sudoku.layouts[0].look == Look::Text {
                assert!(hidden.iter().all(|byte| *byte == b'\n' || (0x20..0x7f).contains(byte)));
            }
        }
    }

    #[test]
    fn answers_have_six_bits() {
        let sudoku = sudoku(json!({ "customTables": ["xpxvvpvv", ""] }));
        let mut dice = Dice::new(3);
        let mut coder = Coder::new(&sudoku, &mut dice);
        let (mut at, mut out) = (0, Vec::new());
        let mut say = |bits: u8| {
            out.push(sudoku.layout(at).look.write(bits));
            at += 1;
        };
        // Three bytes, then one with four bits that only fill up.
        for bits in [1, 16, 8, 3, 4, 0] {
            say(bits);
        }
        out.push(sudoku.layout(6).marker);
        out.insert(3, sudoku.layout(3).padding[1]);
        assert_eq!((coder.read(&out[..2]), coder.read(&out[2..])), (vec![5], vec![2, 3, 16]));
    }

    #[test]
    fn wrong_settings_are_refused() {
        for wrong in
            [json!({ "ascii": "utf8" }), json!({ "customTable": "xpxvvpv" }), json!({ "customTables": ["xpxvvpvx"] })]
        {
            assert!(Sudoku::read(&wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn nonsense_is_no_problem() {
        let (sudoku, mut dice) = (sudoku(json!({ "paddingMin": 5, "paddingMax": 30 })), Dice::new(3));
        let hidden = sudoku.hide(b"hello, world", &mut dice);
        crate::nonsense::feed(5000, &[&hidden], |data| {
            sudoku.show(data);
            let mut coder = Coder::new(&sudoku, &mut dice);
            data.chunks(7).for_each(|part| drop(coder.read(part)));
        });
    }
}
