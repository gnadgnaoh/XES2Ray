//! Keeps things under numbers that are not used twice.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token {
    pub index: u32,
    /// Starts at 1, so that the default belongs to nothing.
    turn: u32,
}

/// The largest `turn`: four bits of the number for epoll say what kind of thing it is.
const TURNS: u32 = (1 << 28) - 1;

impl Token {
    pub fn pack(self, kind: u64) -> u64 {
        kind << 60 | u64::from(self.turn) << 32 | u64::from(self.index)
    }

    pub fn unpack(data: u64) -> (u64, Self) {
        (data >> 60, Self { index: data as u32, turn: (data >> 32) as u32 & TURNS })
    }

    /// The number of something that is always there.
    pub fn fixed(index: usize) -> Self {
        Self { index: index as u32, turn: 0 }
    }
}

struct Slot<T> {
    turn: u32,
    used: bool,
    item: Option<Box<T>>,
}

pub struct Slab<T> {
    slots: Vec<Slot<T>>,
    free: Vec<u32>,
}

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Self { slots: Vec::new(), free: Vec::new() }
    }
}

impl<T> Slab<T> {
    /// Reserves a number. The thing itself comes with [`Slab::put`].
    pub fn reserve(&mut self) -> Token {
        let index = self.free.pop().unwrap_or_else(|| {
            self.slots.push(Slot { turn: 0, used: false, item: None });
            self.slots.len() as u32 - 1
        });
        let slot = &mut self.slots[index as usize];
        slot.turn = slot.turn % TURNS + 1;
        slot.used = true;
        Token { index, turn: slot.turn }
    }

    fn slot(&mut self, token: Token) -> Option<&mut Slot<T>> {
        self.slots.get_mut(token.index as usize).filter(|slot| slot.used && slot.turn == token.turn)
    }

    pub fn get(&mut self, token: Token) -> Option<&mut T> {
        self.slot(token)?.item.as_deref_mut()
    }

    /// Takes something out in order to work with it. It has to be [put](Slab::put) back or
    /// [released](Slab::release).
    pub fn take(&mut self, token: Token) -> Option<Box<T>> {
        self.slot(token)?.item.take()
    }

    pub fn put(&mut self, token: Token, item: Box<T>) {
        if let Some(slot) = self.slot(token) {
            slot.item = Some(item);
        }
    }

    pub fn release(&mut self, token: Token) {
        if let Some(slot) = self.slot(token) {
            slot.item = None;
            slot.used = false;
            self.free.push(token.index);
        }
    }

    /// Forgets what was taken out and will never come back.
    pub fn clean(&mut self) {
        for (index, slot) in self.slots.iter_mut().enumerate().filter(|(_, slot)| slot.used && slot.item.is_none()) {
            slot.used = false;
            self.free.push(index as u32);
        }
    }

    /// Whether this is there, or taken out right now.
    pub fn is_known(&mut self, token: Token) -> bool {
        self.slot(token).is_some()
    }

    /// Everything that is there now.
    pub fn tokens(&self) -> Vec<Token> {
        let used = self.slots.iter().enumerate().filter(|(_, slot)| slot.item.is_some());
        used.map(|(index, slot)| Token { index: index as u32, turn: slot.turn }).collect()
    }

    pub fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_not_used_twice() {
        let mut slab = Slab::default();
        let first = slab.reserve();
        slab.put(first, Box::new(1));
        assert_eq!(Token::unpack(first.pack(9)), (9, first));
        assert_eq!(slab.take(first).as_deref(), Some(&1));
        assert!(slab.get(first).is_none());
        slab.release(first);
        slab.put(first, Box::new(2));
        assert_eq!(slab.len(), 0);
        let second = slab.reserve();
        slab.put(second, Box::new(3));
        assert!(first != second && slab.get(first).is_none());
        assert_eq!(slab.tokens(), [second]);
        assert!(slab.get(Token::default()).is_none());
        let lost = slab.reserve();
        assert!(slab.is_known(lost));
        slab.clean();
        assert!(!slab.is_known(lost) && slab.is_known(second));
        assert_eq!((slab.len(), slab.reserve().index), (1, lost.index));
    }
}
