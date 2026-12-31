//! What apps have said, as long as it may have to be said once more: a server that closes a connection tells which of
//! the last requests it has not looked at.

use std::cell::{Cell, RefCell};
use std::mem;
use std::rc::Rc;

use bytes::Bytes;

use crate::slab::Token;

/// How much is kept altogether. Uploads that have something on their way already wait when there is more.
const MOST: usize = 8 << 20;
/// Buffers of this size are used again, because the kernel takes its time for so much new memory.
const LARGE: usize = 32 << 10;
/// So many of them.
const SPARE: usize = 16;

/// The room for all that is kept.
#[derive(Default)]
pub struct Store {
    used: Cell<usize>,
    /// Buffers that wait for somebody, and how many are on their way.
    spare: RefCell<Vec<Vec<u8>>>,
    lent: Cell<usize>,
}

impl Store {
    /// Whether nobody should add to it who can wait.
    pub fn is_full(&self) -> bool {
        self.used.get() >= MOST
    }

    /// Whether so much more can be kept.
    pub fn has_room(&self, more: usize) -> bool {
        self.used.get() + more <= MOST
    }

    /// A buffer for so much.
    pub fn buffer(&self, size: usize) -> Vec<u8> {
        if size < LARGE {
            return Vec::with_capacity(size);
        }
        self.lent.set(SPARE.min(self.lent.get() + 1));
        let spare = self.spare.borrow_mut().pop();
        spare.filter(|buffer| buffer.capacity() >= size).unwrap_or_else(|| Vec::with_capacity(size))
    }

    /// Takes the buffer of something that nobody needs any more, but not more of them than were given away.
    fn take_back(&self, mut data: Bytes) {
        if data.len() < LARGE || self.lent.get() == 0 || !data.is_unique() {
            return;
        }
        // With so little in it, nothing is copied to get the buffer.
        data.truncate(1);
        let mut buffer = Vec::from(data);
        buffer.clear();
        self.lent.set(self.lent.get() - 1);
        self.spare.borrow_mut().push(buffer);
    }

    /// Gives back what a busy time has needed.
    pub fn tidy(&self) {
        self.spare.take();
    }
}

/// A part of that room.
struct Share {
    size: usize,
    store: Rc<Store>,
}

impl Share {
    fn new(store: &Rc<Store>) -> Self {
        Self { size: 0, store: store.clone() }
    }

    fn grow(&mut self, more: usize) {
        self.store.used.set(self.store.used.get() + more);
        self.size += more;
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.store.used.set(self.store.used.get() - self.size);
    }
}

/// What a part of an upload says.
pub struct Words {
    data: Bytes,
    share: Share,
}

impl Words {
    pub fn keep(data: Bytes, store: &Rc<Store>) -> Self {
        let mut share = Share::new(store);
        share.grow(data.len());
        Self { data, share }
    }
}

impl Drop for Words {
    fn drop(&mut self) {
        self.share.store.take_back(mem::take(&mut self.data));
    }
}

/// A part of an upload since the first one that the server has not confirmed.
pub struct Post {
    pub number: u32,
    /// The connection and the stream that it went to. None if it is confirmed, or has to be said again.
    pub place: Option<(Token, u32)>,
    /// Nothing if it is confirmed.
    pub words: Option<Words>,
    /// How often it was lost.
    pub tries: u8,
    /// Monotonic time in milliseconds when this part was sent.
    pub sent_at: u64,
}

impl Post {
    /// How long it is, if it has to be said again.
    pub fn lost(&self) -> Option<usize> {
        self.words.as_ref().filter(|_| self.place.is_none()).map(|words| words.data.len())
    }

    pub fn is_done(&self) -> bool {
        self.place.is_none() && self.words.is_none()
    }

    pub fn recall(&mut self) -> Bytes {
        self.words.take().map(|words| words.data.clone()).unwrap_or_default()
    }
}

/// Everything that a flow has said, as long as it may begin again.
pub struct Sent {
    pub words: Vec<u8>,
    /// Nobody minds if he hears it twice. Otherwise it is only for those who have not looked at it before.
    pub is_harmless: bool,
    share: Share,
}

impl Sent {
    /// There is nothing yet.
    pub fn new(store: &Rc<Store>) -> Self {
        Self { words: Vec::new(), is_harmless: true, share: Share::new(store) }
    }

    /// Returns whether there is room for so much more.
    pub fn add(&mut self, words: &[u8]) -> bool {
        let has_room = self.share.store.has_room(words.len());
        if has_room {
            self.share.grow(words.len());
            self.words.extend_from_slice(words);
        }
        has_room
    }

    pub fn take(&mut self) -> Vec<u8> {
        let nothing = Self::new(&self.share.store);
        mem::replace(self, nothing).words
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_only_so_much_room() {
        let store = Rc::new(Store::default());
        let mut sent = Sent::new(&store);
        assert!(sent.add(b"hello ") && sent.add(b"there") && store.used.get() == 11);
        let words = Words::keep(vec![0; MOST - 20].into(), &store);
        assert!(!store.has_room(10) && store.has_room(9) && !store.is_full() && !sent.add(&[0; 10]));
        // A part of an upload is kept in any case.
        let more = Words::keep(vec![0; 10].into(), &store);
        assert!(store.is_full() && !store.has_room(0));
        assert_eq!((sent.take(), store.used.get(), store.is_full()), (b"hello there".to_vec(), MOST - 10, false));
        drop((words, more, sent));
        assert_eq!(store.used.get(), 0);
    }

    #[test]
    fn large_buffers_are_used_again() {
        let store = Rc::new(Store::default());
        for size in [LARGE, LARGE + 1] {
            // Whether it is full makes a difference for the library.
            let mut buffer = store.buffer(LARGE + 1);
            buffer.resize(size, 7);
            let place = buffer.as_ptr();
            let data = Bytes::from(buffer);
            let words = Words::keep(data.slice(5..), &store);
            drop(words);
            assert!(store.spare.borrow().is_empty(), "somebody else still needs it");
            let words = Words::keep(data, &store);
            assert_eq!(words.data.len(), size);
            drop(words);
            let buffer = store.buffer(LARGE);
            assert!(buffer.as_ptr() == place && buffer.is_empty() && buffer.capacity() > LARGE);
            drop(Words::keep(vec![0; LARGE].into(), &store));
        }
        assert!(store.buffer(1).capacity() < LARGE && store.buffer(2 * LARGE).capacity() >= 2 * LARGE);
        // Only as many come back as were given away.
        for (given, count) in [(0, 1), (2, 2), (100, SPARE)] {
            let buffers: Vec<_> = (0..given).map(|_| store.buffer(LARGE)).collect();
            drop(buffers);
            for _ in 0..100 {
                drop(Words::keep(vec![0; LARGE].into(), &store));
            }
            assert_eq!((store.spare.borrow().len(), store.lent.get(), store.used.get()), (count, 0, 0));
        }
        store.tidy();
        assert!(store.spare.borrow().is_empty());
    }
}
