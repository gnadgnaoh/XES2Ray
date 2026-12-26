//! BLAKE2b (RFC 7693) with 32 bytes as the result.

const BLOCK: usize = 128;

const START: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// In which order the words of a block come in each round.
const ORDER: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mix(state: &mut [u64; 16], [a, b, c, d]: [usize; 4], one: u64, other: u64) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(one);
    state[d] = (state[d] ^ state[a]).rotate_right(32);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(24);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(other);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(63);
}

/// Takes one more block. `seen` counts everything up to its end.
fn take(so_far: &mut [u64; 8], block: &[u8; BLOCK], seen: u64, is_last: bool) {
    let mut words = [0; 16];
    for (word, bytes) in words.iter_mut().zip(block.as_chunks().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    let mut state = [0; 16];
    state[..8].copy_from_slice(so_far);
    state[8..].copy_from_slice(&START);
    state[12] ^= seen;
    if is_last {
        state[14] = !state[14];
    }
    for round in 0..12 {
        let order = &ORDER[round % ORDER.len()];
        for at in 0..8 {
            // First the columns, then the diagonals.
            let place = if at < 4 {
                [at, at + 4, at + 8, at + 12]
            } else {
                [at - 4, 4 + (at - 3) % 4, 8 + (at - 2) % 4, 12 + (at - 1) % 4]
            };
            mix(&mut state, place, words[order[2 * at]], words[order[2 * at + 1]]);
        }
    }
    for (at, word) in so_far.iter_mut().enumerate() {
        *word ^= state[at] ^ state[at + 8];
    }
}

pub fn hash(data: &[u8]) -> [u8; 32] {
    let mut state = START;
    // How long the result is, no key, and nothing special.
    state[0] ^= 0x0101_0020;
    let last = data.len().saturating_sub(1) / BLOCK * BLOCK;
    for (at, block) in data[..last].as_chunks().0.iter().enumerate() {
        take(&mut state, block, ((at + 1) * BLOCK) as u64, false);
    }
    let mut block = [0; BLOCK];
    block[..data.len() - last].copy_from_slice(&data[last..]);
    take(&mut state, &block, data.len() as u64, true);
    let mut out = [0; 32];
    for (bytes, word) in out.as_chunks_mut().0.iter_mut().zip(state) {
        *bytes = word.to_le_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::hex;

    #[test]
    fn others_get_the_same_result() {
        // From Python's hashlib. The last ones end with a block, or right behind it.
        let known = [
            (0, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
            (3, "3d8c3d594928271f44aad7a04b177154806867bcf918e1549c0bc16f9da2b09b"),
            (128, "c3582f71ebb2be66fa5dd750f80baae97554f3b015663c8be377cfcb2488c1d1"),
            (129, "f7f3c46ba2564ff4c4c162da1f5b605f9f1c4aa6a20652a9f9a337c1a2f5b9c9"),
            (300, "3a486e3fe3ee414853000269ac020030aeef748cb05cd62ba85939ec298ef25c"),
        ];
        for (size, wanted) in known {
            let data: Vec<_> = (0..size).map(|at| at as u8).collect();
            assert_eq!(hash(&data).to_vec(), hex(wanted).unwrap(), "{size} bytes");
        }
    }
}
