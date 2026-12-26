//! BLAKE3, the hash that the encryption of VLESS makes its keys with. It is short, because each connection needs
//! only a little of it.

const BLOCK: usize = 64;
const CHUNK: usize = 1024;

// What a block is for.
const START: u32 = 1;
const END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const CONTEXT: u32 = 32;
const MATERIAL: u32 = 64;

type Words = [u32; 8];

const FIRST: Words =
    [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];
/// How the words of a block change their places after each round.
const ORDER: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

fn mix(state: &mut [u32; 16], [a, b, c, d]: [usize; 4], one: u32, other: u32) {
    for (word, (first, second)) in [(one, (16, 12)), (other, (8, 7))] {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(word);
        state[d] = (state[d] ^ state[a]).rotate_right(first);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(second);
    }
}

fn compress(key: &Words, block: &[u8; BLOCK], number: u64, size: usize, kind: u32) -> Words {
    let mut words = [0; 16];
    for (word, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut state = [0; 16];
    state[..8].copy_from_slice(key);
    state[8..12].copy_from_slice(&FIRST[..4]);
    state[12..].copy_from_slice(&[number as u32, (number >> 32) as u32, size as u32, kind]);
    for _ in 0..7 {
        for (at, places) in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]].into_iter().enumerate() {
            mix(&mut state, places, words[2 * at], words[2 * at + 1]);
        }
        for (at, places) in [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]].into_iter().enumerate() {
            mix(&mut state, places, words[8 + 2 * at], words[9 + 2 * at]);
        }
        words = ORDER.map(|at| words[at]);
    }
    std::array::from_fn(|at| state[at] ^ state[at + 8])
}

/// Chunks are the leaves of a tree, in which the left side is always complete. `root` is only for its top.
fn tree(key: &Words, data: &[u8], number: u64, kind: u32, root: u32) -> Words {
    if data.len() <= CHUNK {
        let mut state = *key;
        let count = data.len().div_ceil(BLOCK).max(1);
        for at in 0..count {
            let part = &data[at * BLOCK..data.len().min((at + 1) * BLOCK)];
            let mut block = [0; BLOCK];
            block[..part.len()].copy_from_slice(part);
            let start = if at == 0 { START } else { 0 };
            let end = if at + 1 == count { END | root } else { 0 };
            state = compress(&state, &block, number, part.len(), kind | start | end);
        }
        return state;
    }
    let left = 1 << ((data.len() - 1) / CHUNK).ilog2();
    let (first, second) = data.split_at(left * CHUNK);
    let mut block = [0; BLOCK];
    block[..32].copy_from_slice(&bytes(tree(key, first, number, kind, 0)));
    block[32..].copy_from_slice(&bytes(tree(key, second, number + left as u64, kind, 0)));
    compress(key, &block, 0, BLOCK, kind | PARENT | root)
}

fn bytes(words: Words) -> [u8; 32] {
    let mut out = [0; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *bytes = word.to_le_bytes();
    }
    out
}

pub fn hash(data: &[u8]) -> [u8; 32] {
    bytes(tree(&FIRST, data, 0, 0, ROOT))
}

/// Makes a key from a secret. Each context leads to another one.
pub fn derive(context: &[u8], secret: &[u8]) -> [u8; 32] {
    let key = tree(&FIRST, context, 0, CONTEXT, ROOT);
    bytes(tree(&key, secret, 0, MATERIAL, ROOT))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with the program that Xray uses.
    #[test]
    fn it_is_the_same_as_elsewhere() {
        let known = [
            (0, "af1349b9f5f9a1a6", "5a57b0e5c15726d1"),
            (1, "2d3adedff11b61f1", "9cb8f5339558ccc2"),
            (64, "4eed7141ea4a5cd4", "1876a8a4d8a95357"),
            (65, "de1e5fa0be70df6d", "67d85e1b31650586"),
            (1023, "10108970eeda3eb9", "657143808da62a87"),
            (1024, "42214739f095a406", "7b1ae48c7746ec99"),
            (1025, "d00278ae47eb27b3", "677e937483b85b22"),
            (2048, "e776b6028c7cd22a", "24fa2dffd09797fe"),
            (2049, "5f4d72f40d7a5f82", "db36161a68ab1e6c"),
            (3073, "7124b49501012f81", "298f4b26015a50be"),
            (5000, "ee78d92070de3df1", "f340d63ef8a1a1aa"),
            (16405, "33496d11eac56c7d", "101c9452614a16ab"),
        ];
        let data: Vec<u8> = (0..20_000).map(|at| (at % 251) as u8).collect();
        let hex = |bytes: [u8; 32]| bytes[..8].iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        for (size, sum, key) in known {
            assert_eq!(hex(hash(&data[..size])), sum, "{size}");
            assert_eq!(hex(derive(&data[100..100 + size], &data[..96])), key, "{size}");
        }
    }
}
