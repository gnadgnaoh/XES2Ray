//! Since Android 17 netd drops what a user without the permission for it exchanges with devices nearby. Users that
//! belong to the system need it, too, and nobody has given it to the one of the core. Clients of the hotspot would
//! hear nothing, and a server at home would seem to be gone.

use std::io;
use std::path::Path;

use log::debug;

use crate::bpf;

/// Where netd looks for the permissions of all users.
const TABLE: &str = "/sys/fs/bpf/netd_shared/map_netd_uid_permission_chunk_map";

/// So many words are one value of the table, so many users share a word, and so many bits belong to each of them.
const WORDS: usize = 128;
const USERS: u32 = 9;
const BITS: u32 = 7;

const NEIGHBOURS: u64 = 1 << 0;
/// Android 18 also wants a permission for loopback. Whoever has these two may talk there with everyone, whatever the
/// other side is allowed.
const LOOPBACK: u64 = 1 << 4;
const OTHER_PEOPLE: u64 = 1 << 5;

/// Which value, which word of it, and which bit there is the first one of a user.
fn place(user: u32) -> (u32, usize, u32) {
    let word = user / USERS;
    (word / WORDS as u32, word as usize % WORDS, user % USERS * BITS)
}

/// Lets a user talk with everyone nearby. Android forgets that when it starts again.
pub fn grant(user: u32) -> io::Result<()> {
    let table = match bpf::open(Path::new(TABLE)) {
        // Older versions of Android do not ask for it.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOSYS)) => return Ok(()),
        table => table?,
    };
    let (key, word, bit) = place(user);
    let mut words = [[0; 8]; WORDS];
    bpf::look(&table, &key.to_ne_bytes(), words.as_flattened_mut())?;
    let before = u64::from_ne_bytes(words[word]);
    let after = before | (NEIGHBOURS | LOOPBACK | OTHER_PEOPLE) << bit;
    if after == before {
        return Ok(());
    }
    words[word] = after.to_ne_bytes();
    debug!("user {user} may talk with everyone nearby");
    bpf::insert(&table, &key.to_ne_bytes(), words.as_flattened())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_has_a_place_of_their_own() {
        assert_eq!(place(0), (0, 0, 0));
        assert_eq!(place(8), (0, 0, 56));
        assert_eq!(place(9), (0, 1, 0));
        assert_eq!(place(1151), (0, 127, 56));
        assert_eq!(place(1152), (1, 0, 0));
        assert_eq!(place(8642), (7, 64, 14));
    }
}
