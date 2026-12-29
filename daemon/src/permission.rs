//! Since Android 17 netd drops what a user without the permission for it exchanges with devices nearby. Users that
//! belong to the system need it, too, and nobody has given it to the one of the core. Clients of the hotspot would
//! hear nothing, and a server at home would seem to be gone.
//!
//! Android keeps a copy of the table and never expects anyone else to write there. When an app is removed it goes
//! through the keys of the real one and looks for their values in its copy. A key that it does not know takes all of
//! Android down, so none may ever be added here.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use log::debug;

use crate::bpf;

/// Where netd looks for the permissions of all users.
const TABLE: &str = "/sys/fs/bpf/netd_shared/map_netd_uid_permission_chunk_map";

/// So many words are one value of the table, so many users share a word, and so many bits belong to each of them.
const WORDS: usize = 128;
const USERS: u32 = 9;
const BITS: u32 = 7;

/// Versions up to 1.2.1 had a core with this user, and added a key for it.
const FORMER: u32 = 8642;

const NEIGHBOURS: u64 = 1 << 0;
/// Android 18 also wants a permission for loopback. Whoever has these two may talk there with everyone, whatever the
/// other side is allowed.
const LOOPBACK: u64 = 1 << 4;
const OTHER_PEOPLE: u64 = 1 << 5;
const ALL: u64 = NEIGHBOURS | LOOPBACK | OTHER_PEOPLE;

type Words = [[u8; 8]; WORDS];

/// Which value, which word of it, and which bit there is the first one of a user.
fn place(user: u32) -> (u32, usize, u32) {
    let word = user / USERS;
    (word / WORDS as u32, word as usize % WORDS, user % USERS * BITS)
}

/// Lets a user talk with everyone nearby. Android forgets that when it starts again, or when it changes something for
/// others that share the value.
pub fn grant(user: u32) -> io::Result<()> {
    let table = match bpf::open(Path::new(TABLE)) {
        // Older versions of Android do not ask for it.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOSYS)) => return Ok(()),
        table => table?,
    };
    forget_former(&table)?;
    let (key, word, bit) = place(user);
    let mut words = read(&table, key)?;
    if is_empty(&words) {
        // Android only keeps values that say something, so it does not have this one, or not yet.
        return Ok(());
    }
    let before = u64::from_ne_bytes(words[word]);
    let after = before | ALL << bit;
    if after == before {
        return Ok(());
    }
    words[word] = after.to_ne_bytes();
    debug!("user {user} may talk with everyone nearby");
    match bpf::replace(&table, &key.to_ne_bytes(), words.as_flattened()) {
        // Android has just removed it.
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        result => result,
    }
}

/// Removes what an older version has added, so that the phone does not have to start again for that.
fn forget_former(table: &OwnedFd) -> io::Result<()> {
    let (key, word, bit) = place(FORMER);
    let mut only_ours = [[0; 8]; WORDS];
    only_ours[word] = (ALL << bit).to_ne_bytes();
    // With anything else in it, it is Android's.
    if read(table, key)? == only_ours { bpf::remove(table, &key.to_ne_bytes()) } else { Ok(()) }
}

fn read(table: &OwnedFd, key: u32) -> io::Result<Words> {
    let mut words = [[0; 8]; WORDS];
    bpf::look(table, &key.to_ne_bytes(), words.as_flattened_mut())?;
    Ok(words)
}

fn is_empty(words: &Words) -> bool {
    words.as_flattened().iter().all(|&byte| byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::USER;

    #[test]
    fn everyone_has_a_place_of_their_own() {
        assert_eq!(place(0), (0, 0, 0));
        assert_eq!(place(8), (0, 0, 56));
        assert_eq!(place(9), (0, 1, 0));
        assert_eq!(place(1151), (0, 127, 56));
        assert_eq!(place(1152), (1, 0, 0));
        assert_eq!(place(8642), (7, 64, 14));
    }

    #[test]
    fn the_core_shares_a_value_with_the_shell() {
        // Every Android has that one, and it may do a lot, so the value is always there.
        assert_eq!(place(USER).0, place(2000).0);
    }
}
