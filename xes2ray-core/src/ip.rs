//! What packets have in front of their content, and packets that come in pieces.

use std::net::IpAddr;

// What there is in a packet.
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

/// The longest header that we write.
pub const HEAD: usize = 40;

/// So many packets may wait for their other pieces, and so long (in milliseconds).
const PUZZLES: usize = 16;
const PUZZLE_BYTES: usize = 256 << 10;
const PATIENCE: u64 = 10_000;

/// What a packet says about itself.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Head {
    pub from: IpAddr,
    pub to: IpAddr,
    pub protocol: u8,
    /// Where its content is.
    pub start: usize,
    pub end: usize,
    pub piece: Option<Piece>,
}

/// Which part of a packet this is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Piece {
    /// All parts of it have the same number.
    number: u32,
    at: usize,
    is_last: bool,
}

fn number(data: &[u8], at: usize) -> Option<u16> {
    data.get(at..)?.first_chunk().map(|bytes| u16::from_be_bytes(*bytes))
}

/// None if it is not complete, or something else.
pub fn read(packet: &[u8]) -> Option<Head> {
    let head = match packet.first()? >> 4 {
        4 => {
            let start = usize::from(packet[0] & 15) * 4;
            let place = number(packet, 6)?;
            let (at, is_last) = (usize::from(place & 0x1fff) * 8, place & 0x2000 == 0);
            let piece = Piece { number: number(packet, 4)?.into(), at, is_last };
            Head {
                from: IpAddr::from(*packet.get(12..)?.first_chunk::<4>()?),
                to: IpAddr::from(*packet.get(16..)?.first_chunk::<4>()?),
                protocol: *packet.get(9)?,
                start,
                end: number(packet, 2)?.into(),
                piece: Some(piece).filter(|piece| piece.at > 0 || !piece.is_last),
            }
        }
        6 => {
            let payload_len = usize::from(number(packet, 4)?);
            let mut head = Head {
                from: IpAddr::from(*packet.get(8..)?.first_chunk::<16>()?),
                to: IpAddr::from(*packet.get(24..)?.first_chunk::<16>()?),
                protocol: packet[6],
                start: 40,
                end: if payload_len == 0 && packet.len() > 40 { packet.len() } else { 40 + payload_len },
                piece: None,
            };
            // There may be more headers, but nobody needs what they say.
            while let (0 | 43 | 44 | 60, None) = (head.protocol, head.piece) {
                let [next, size, _, _, id @ ..] = *packet.get(head.start..)?.first_chunk::<8>()?;
                if head.protocol == 44 {
                    let place = number(packet, head.start + 2)?;
                    let (at, is_last) = (usize::from(place & !7), place & 1 == 0);
                    let piece = Piece { number: u32::from_be_bytes(id), at, is_last };
                    head.piece = Some(piece).filter(|piece| piece.at > 0 || !piece.is_last);
                }
                head.start += if head.protocol == 44 { 8 } else { 8 + usize::from(size) * 8 };
                head.protocol = next;
            }
            head
        }
        _ => return None,
    };
    (head.start >= 20 && head.start <= head.end && head.end <= packet.len()).then_some(head)
}

/// Writes the header of a packet with so much content. Returns how long it is. `number` is for those who cut it.
pub fn write(room: &mut [u8; HEAD], from: IpAddr, to: IpAddr, protocol: u8, size: usize, number: u16) -> usize {
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let head = &mut room[..20];
            head.copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            head[2..4].copy_from_slice(&((20 + size) as u16).to_be_bytes());
            head[4..6].copy_from_slice(&number.to_be_bytes());
            head[12..16].copy_from_slice(&from.octets());
            head[16..].copy_from_slice(&to.octets());
            let sum = !fold(sum(head));
            head[10..12].copy_from_slice(&sum.to_ne_bytes());
            20
        }
        _ => {
            let octets = |ip| match ip {
                IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                IpAddr::V6(ip) => ip.octets(),
            };
            *room = [0; HEAD];
            room[0] = 0x60;
            room[4..6].copy_from_slice(&(size as u16).to_be_bytes());
            (room[6], room[7]) = (protocol, 64);
            room[8..24].copy_from_slice(&octets(from));
            room[24..].copy_from_slice(&octets(to));
            40
        }
    }
}

/// Adds up `data` in words of 16 bits, as all checksums here do. Which byte of a word comes first makes no
/// difference for that, so these are in the order of this processor.
pub fn sum(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    let mut last = [0; 4];
    last[..rest.len()].copy_from_slice(rest);
    words.iter().chain([&last]).map(|word| u64::from(u32::from_ne_bytes(*word))).sum()
}

/// Makes 16 bits of it.
pub fn fold(mut sum: u64) -> u16 {
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    sum as u16
}

/// The same for data in several places.
pub fn sum_of(parts: &[&[u8]]) -> u64 {
    let (mut all, mut is_odd) = (0, false);
    for part in parts {
        let sum = fold(sum(part));
        all += u64::from(if is_odd { sum.swap_bytes() } else { sum });
        is_odd ^= part.len() % 2 == 1;
    }
    all
}

/// What the checksums of the content also count: who sends how much to whom.
pub fn sum_of_ends(from: IpAddr, to: IpAddr, protocol: u8, size: usize) -> u64 {
    let ip = |ip| match ip {
        IpAddr::V4(ip) => sum(&ip.octets()),
        IpAddr::V6(ip) => sum(&ip.octets()),
    };
    ip(from) + ip(to) + sum(&(size as u32).to_be_bytes()) + sum(&[0, protocol])
}

/// A packet of which something is still missing.
struct Puzzle {
    head: Head,
    number: u32,
    since: u64,
    data: Vec<u8>,
    /// Which parts are there, and how much it will be if that is known.
    known: Vec<(usize, usize)>,
    size: Option<usize>,
}

/// Packets that come in pieces.
#[derive(Default)]
pub struct Puzzles(Vec<Puzzle>);

impl Puzzles {
    /// Returns the content of a packet when nothing is missing any more.
    pub fn add(&mut self, head: &Head, piece: Piece, content: &[u8], now: u64) -> Option<Vec<u8>> {
        self.0.retain(|puzzle| now - puzzle.since < PATIENCE);
        let is_same = |puzzle: &Puzzle| {
            let (one, other) = (&puzzle.head, head);
            puzzle.number == piece.number && (one.from, one.to, one.protocol) == (other.from, other.to, other.protocol)
        };
        let mut at = self.0.iter().position(is_same).unwrap_or_else(|| {
            if self.0.len() >= PUZZLES {
                self.0.remove(0);
            }
            let (head, number, since) = (*head, piece.number, now);
            self.0.push(Puzzle { head, number, since, data: Vec::new(), known: Vec::new(), size: None });
            self.0.len() - 1
        });
        let (start, end) = (piece.at, piece.at + content.len());
        let max_payload = 0xffffusize.saturating_sub(head.start);
        let is_strange = {
            let puzzle = &self.0[at];
            end > max_payload
                || content.is_empty()
                || !piece.is_last && !content.len().is_multiple_of(8)
                || puzzle.size.is_some_and(|size| end > size || piece.is_last && end != size)
                || piece.is_last && puzzle.data.len() > end
                || puzzle.known.len() >= 64
                || puzzle.known.iter().any(|known| start < known.1 && known.0 < end)
        };
        if is_strange {
            // The same one may come twice. Everything else is an attack.
            if !self.0[at].known.contains(&(start, end)) {
                self.0.remove(at);
            }
            return None;
        }
        let mut total: usize =
            self.0.iter().enumerate().filter(|(i, _)| *i != at).map(|(_, p)| p.data.len()).sum();
        while total + end > PUZZLE_BYTES && self.0.len() > 1 {
            let victim = if at == 0 { 1 } else { 0 };
            total = total.saturating_sub(self.0[victim].data.len());
            self.0.remove(victim);
            if victim < at {
                at -= 1;
            }
        }
        let puzzle = &mut self.0[at];
        if puzzle.data.len() < end {
            puzzle.data.resize(end, 0);
        }
        puzzle.data[start..end].copy_from_slice(content);
        puzzle.known.push((start, end));
        if piece.is_last {
            puzzle.size = Some(end);
        }
        let known: usize = puzzle.known.iter().map(|(start, end)| end - start).sum();
        (puzzle.size == Some(known)).then(|| self.0.remove(at).data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nonsense;

    fn packet(from: &str, to: &str, protocol: u8, content: &[u8]) -> Vec<u8> {
        let mut room = [0; HEAD];
        let size = write(&mut room, from.parse().unwrap(), to.parse().unwrap(), protocol, content.len(), 7);
        [&room[..size], content].concat()
    }

    /// The sum as the RFC explains it.
    fn slowly(data: &[u8]) -> u16 {
        let words = data.chunks(2).map(|word| u32::from(word[0]) << 8 | u32::from(*word.get(1).unwrap_or(&0)));
        let sum = words.fold(0, |sum, word| {
            let sum = sum + word;
            (sum >> 16) + (sum & 0xffff)
        });
        u16::from_be_bytes((sum as u16).to_ne_bytes())
    }

    #[test]
    fn what_is_written_can_be_read() {
        for (from, to, start) in [("10.0.0.2", "1.1.1.1", 20), ("2001:db8::1", "::1", 40)] {
            let packet = packet(from, to, UDP, b"hello");
            let head = read(&packet).unwrap();
            assert_eq!((head.from, head.to), (from.parse().unwrap(), to.parse().unwrap()));
            assert_eq!((head.protocol, head.start, head.end, head.piece), (UDP, start, start + 5, None));
            assert!((0..packet.len()).all(|size| read(&packet[..size]).is_none()));
        }
        // With the checksum in it, the sum of the header is always the same.
        assert_eq!(fold(sum(&packet("10.0.0.2", "1.1.1.1", TCP, b"")[..])), 0xffff);
    }

    #[test]
    fn headers_that_nobody_needs_are_left_out() {
        let content = [&[60, 0, 0, 0, 0, 0, 0, 0][..], &[UDP, 1], &[0; 14], b"hello"].concat();
        let packet = packet("2001:db8::1", "2001:db8::2", 0, &content);
        let head = read(&packet).unwrap();
        assert_eq!((head.protocol, &packet[head.start..head.end]), (UDP, &b"hello"[..]));
        // This one says that it is a piece, but it is everything.
        let content = [&[UDP, 0, 0, 0, 1, 2, 3, 4][..], b"hello"].concat();
        let packet = super::tests::packet("2001:db8::1", "2001:db8::2", 44, &content);
        let head = read(&packet).unwrap();
        assert_eq!((head.protocol, head.piece, &packet[head.start..]), (UDP, None, &b"hello"[..]));
    }

    #[test]
    fn sums_are_right() {
        let data: Vec<u8> = (0..1000u32).map(|number| (number * number % 251) as u8).collect();
        for size in [0, 1, 2, 3, 4, 5, 7, 8, 999, 1000] {
            assert_eq!(fold(sum(&data[..size])), slowly(&data[..size]), "{size}");
            for cut in [0, 1, 2, 3, size / 2, size].into_iter().filter(|cut| *cut <= size) {
                let (first, last) = data[..size].split_at(cut);
                assert_eq!(fold(sum_of(&[&[], first, last])), slowly(&data[..size]), "{size} at {cut}");
            }
        }
        let ends = sum_of_ends("10.0.0.2".parse().unwrap(), "1.1.1.1".parse().unwrap(), UDP, 258);
        assert_eq!(fold(ends), slowly(&[10, 0, 0, 2, 1, 1, 1, 1, 0, UDP, 1, 2]));
    }

    /// The pieces of a packet over IPv4 with so many bytes in each.
    fn pieces(content: &[u8], size: usize) -> Vec<Vec<u8>> {
        let count = content.len().div_ceil(size);
        let piece = |(at, data): (usize, &[u8])| {
            let mut packet = packet("10.0.0.2", "1.1.1.1", UDP, data);
            let place = (at * size / 8) as u16 | if at + 1 < count { 0x2000 } else { 0 };
            packet[6..8].copy_from_slice(&place.to_be_bytes());
            packet
        };
        content.chunks(size).enumerate().map(piece).collect()
    }

    fn put_together(puzzles: &mut Puzzles, packet: &[u8], now: u64) -> Option<Vec<u8>> {
        let head = read(packet).unwrap();
        puzzles.add(&head, head.piece.unwrap(), &packet[head.start..head.end], now)
    }

    #[test]
    fn pieces_come_in_any_order() {
        let content: Vec<u8> = (0..4000u32).map(|number| number as u8).collect();
        let parts = pieces(&content, 1480);
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let mut puzzles = Puzzles::default();
            assert_eq!(put_together(&mut puzzles, &parts[order[0]], 1), None);
            assert_eq!(put_together(&mut puzzles, &parts[order[0]], 1), None);
            assert_eq!(put_together(&mut puzzles, &parts[order[1]], 1), None);
            assert_eq!(put_together(&mut puzzles, &parts[order[2]], 1).as_ref(), Some(&content));
            assert!(puzzles.0.is_empty());
        }
    }

    #[test]
    fn pieces_that_do_not_fit_are_of_no_use() {
        let content = [1; 4000];
        let (parts, others) = (pieces(&content, 1480), pieces(&content, 1000));
        let mut puzzles = Puzzles::default();
        assert_eq!(put_together(&mut puzzles, &parts[0], 1), None);
        assert_eq!(put_together(&mut puzzles, &others[1], 1), None);
        assert!(puzzles.0.is_empty());
        // Too late.
        assert_eq!(put_together(&mut puzzles, &parts[0], 1), None);
        assert_eq!(put_together(&mut puzzles, &parts[1], 1 + PATIENCE), None);
        assert_eq!(put_together(&mut puzzles, &parts[2], 1 + PATIENCE), None);
        // Nobody can have us keep more than a few.
        for number in 0..100 {
            let mut part = parts[0].clone();
            part[4] = number;
            put_together(&mut puzzles, &part, 1 + PATIENCE);
        }
        assert_eq!(puzzles.0.len(), PUZZLES);
    }

    #[test]
    fn nonsense_does_no_harm() {
        let six = [&[44, 1][..], &[0; 14], &[UDP, 0, 0, 1, 1, 2, 3, 4], &[5; 16]].concat();
        let known = [
            packet("10.0.0.2", "1.1.1.1", UDP, b"hello"),
            pieces(&[1; 4000], 1480).remove(1),
            packet("2001:db8::1", "2001:db8::2", 60, &six),
        ];
        let known: Vec<_> = known.iter().map(Vec::as_slice).collect();
        let mut puzzles = Puzzles::default();
        nonsense::feed(20_000, &known, |data| {
            if let Some(head) = read(data)
                && let Some(piece) = head.piece
            {
                puzzles.add(&head, piece, &data[head.start..head.end], 1);
            }
        });
    }
}
