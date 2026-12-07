//! The ring: a cyclic permutation of 4 to 32 keys, and the operations that
//! blocks carry on it.
//!
//! Each key holds the number of the next key. An [`Operation`] names four
//! keys `s, a, b, c` with `s -> a -> b -> c` in the ring it was built on: its
//! read set is the three links `(s, a)`, `(a, b)` and `(b, c)`, and it writes
//! `s -> b`, `b -> a` and `a -> c`, which swaps `a` and `b` and keeps one
//! cycle. An operation travels as one 64-bit word: the four keys in the low
//! four bytes, from `s` up, and a 32-bit mark in the high half. An honest word
//! has the mark zero.

use commonware_utils::{FuzzRng, rng::mix64};
use rand_core::Rng as _;
use std::fmt;

/// The smallest ring size.
pub const MIN_KEYS: usize = 4;
/// The largest ring size.
pub const MAX_KEYS: usize = 32;

/// Number of distinct ring sizes.
const SIZES: u64 = (MAX_KEYS - MIN_KEYS + 1) as u64;

/// Constant mixed into every word of the ring stream.
const RING_STREAM_DOMAIN: u64 = 0x7269_6e67_5f73_7472;
/// Constant mixed into every start-key draw word.
const DRAW_DOMAIN: u64 = 0x7269_6e67_5f64_7261;
/// Draw words a proposal skips at most: the round picks one of this many
/// eight-byte windows of the input.
const DRAW_WINDOWS: u64 = 256;

/// Bits of a word that hold its four keys.
const KEY_BITS: u32 = 8;
/// Number of keys an operation names.
const OPERATION_KEYS: usize = 4;

/// A ring state: `size` keys, each holding the number of its next key.
///
/// Every state a run makes from [`Ring::first`] with operations that passed
/// [`Ring::matches`] is one cycle. [`Ring::for_test`] can make any state.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ring {
    size: u8,
    next: [u8; MAX_KEYS],
}

impl Ring {
    /// The first ring of a run of `size` keys: each key holds the next key,
    /// and the last key holds key 0.
    ///
    /// # Panics
    ///
    /// Panics if `size` is outside `MIN_KEYS..=MAX_KEYS`.
    pub fn first(size: usize) -> Self {
        assert!(
            (MIN_KEYS..=MAX_KEYS).contains(&size),
            "ring size {size} outside {MIN_KEYS}..={MAX_KEYS}"
        );
        let mut next = [0u8; MAX_KEYS];
        for (key, value) in next.iter_mut().enumerate().take(size) {
            *value = u8::try_from((key + 1) % size).expect("key fits u8");
        }
        Self {
            size: u8::try_from(size).expect("size fits u8"),
            next,
        }
    }

    /// Any state whose keys hold `keys`, also one that is not one cycle.
    /// Only tests build a ring this way. `None` when the number of keys is
    /// outside `MIN_KEYS..=MAX_KEYS` or a value is not a key of the ring.
    pub fn for_test(keys: &[u8]) -> Option<Self> {
        if !(MIN_KEYS..=MAX_KEYS).contains(&keys.len())
            || keys.iter().any(|value| usize::from(*value) >= keys.len())
        {
            return None;
        }
        let mut next = [0u8; MAX_KEYS];
        next[..keys.len()].copy_from_slice(keys);
        Some(Self {
            size: u8::try_from(keys.len()).expect("size fits u8"),
            next,
        })
    }

    /// The number of keys.
    pub fn size(&self) -> usize {
        usize::from(self.size)
    }

    /// The value of each key, from key 0.
    pub fn keys(&self) -> &[u8] {
        &self.next[..self.size()]
    }

    /// The value of `key`.
    ///
    /// # Panics
    ///
    /// Panics if `key` is not a key of the ring.
    pub fn next(&self, key: usize) -> usize {
        usize::from(self.keys()[key])
    }

    /// The ring check: starting at key 0 and following the next keys visits
    /// every key once and comes back to key 0 after exactly [`Self::size`]
    /// steps.
    pub fn is_one_cycle(&self) -> bool {
        let mut key = 0;
        for step in 1..=self.size() {
            key = self.next(key);
            if key == 0 {
                return step == self.size();
            }
        }
        false
    }

    /// The comparison: each of the three keys of the read set of
    /// `operation` holds, in this state, the value that the read set says.
    pub fn matches(&self, operation: &Operation) -> bool {
        operation.read_set().iter().all(|&(key, value)| {
            key < self.size() && value < self.size() && self.next(key) == value
        })
    }

    /// The state after the writes of `operation`. The writes are made whether
    /// or not the read set matches; a caller makes [`Self::matches`] first.
    ///
    /// # Panics
    ///
    /// Panics if a key of `operation` is not a key of the ring.
    pub fn apply(&self, operation: &Operation) -> Self {
        let mut after = *self;
        for (key, value) in operation.writes() {
            assert!(
                key < self.size() && value < self.size(),
                "operation {operation} does not fit a ring of {} keys",
                self.size()
            );
            after.next[key] = u8::try_from(value).expect("key fits u8");
        }
        after
    }
}

impl fmt::Debug for Ring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for Ring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.keys()).finish()
    }
}

/// A ring operation: four keys `s, a, b, c`, read as the links `s -> a`,
/// `a -> b` and `b -> c`, and written as `s -> b`, `b -> a` and `a -> c`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operation {
    keys: [u8; OPERATION_KEYS],
}

impl Operation {
    /// The operation of an honest proposer on `ring` that starts at `start`:
    /// it reads the next three links of `ring` from `start`.
    ///
    /// # Panics
    ///
    /// Panics if `start` is not a key of `ring`.
    pub fn honest(ring: &Ring, start: usize) -> Self {
        let a = ring.next(start);
        let b = ring.next(a);
        let c = ring.next(b);
        Self::from_keys([start, a, b, c])
    }

    fn from_keys(keys: [usize; OPERATION_KEYS]) -> Self {
        Self {
            keys: keys.map(|key| u8::try_from(key).expect("key fits u8")),
        }
    }

    /// The start key: the first key that the operation reads.
    pub fn start(&self) -> usize {
        usize::from(self.keys[0])
    }

    /// The four keys `s, a, b, c`.
    pub fn keys(&self) -> [usize; OPERATION_KEYS] {
        self.keys.map(usize::from)
    }

    /// The read set: each of the three keys read, with the value read there.
    pub fn read_set(&self) -> [(usize, usize); 3] {
        let [s, a, b, c] = self.keys();
        [(s, a), (a, b), (b, c)]
    }

    /// The three keys written, with the value written there.
    pub fn writes(&self) -> [(usize, usize); 3] {
        let [s, a, b, c] = self.keys();
        [(s, b), (b, a), (a, c)]
    }
}

impl fmt::Debug for Operation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.keys).finish()
    }
}

/// The word of `operation` with `mark`: the four keys in the low four bytes,
/// from the start key up, and `mark` in the high half.
pub fn encode_word(operation: &Operation, mark: u32) -> u64 {
    let low = operation
        .keys
        .iter()
        .enumerate()
        .fold(0u64, |word, (index, key)| {
            word | (u64::from(*key) << (KEY_BITS * index as u32))
        });
    low | (u64::from(mark) << 32)
}

/// The operation that `word` names on a ring of `size` keys: `None` when one
/// of its four keys is not a key of such a ring, or two of them are the
/// same key. The mark is ignored.
pub fn decode_word(word: u64, size: usize) -> Option<Operation> {
    let mut keys = [0usize; OPERATION_KEYS];
    for (index, key) in keys.iter_mut().enumerate() {
        *key = ((word >> (KEY_BITS * index as u32)) & 0xFF) as usize;
        if *key >= size {
            return None;
        }
    }
    for (index, key) in keys.iter().enumerate() {
        if keys[..index].contains(key) {
            return None;
        }
    }
    Some(Operation::from_keys(keys))
}

/// The mark of `word`.
pub const fn mark(word: u64) -> u32 {
    (word >> 32) as u32
}

/// The draw word of the proposal of `node` in `round`, from the input bytes
/// `bytes`.
///
/// It is one-to-one in one eight-byte window of `bytes` (which window depends
/// on `round`), mixed with `node` and `round`: for a fixed node and round,
/// each of the 2^64 values of the window gives a different word.
pub fn draw_word(bytes: &[u8], node: u64, round: u64) -> u64 {
    // The windows of the first `DRAW_WINDOWS` counters read no byte past this
    // length, so the shorter copy gives the same words.
    let read = bytes.len().min(DRAW_WINDOWS as usize + 8);
    let mut rng = FuzzRng::new(bytes[..read].to_vec());
    for _ in 0..round % DRAW_WINDOWS {
        rng.next_u64();
    }
    let window = rng.next_u64();
    mix64(window ^ mix64(DRAW_DOMAIN ^ node.rotate_left(32) ^ round))
}

/// The start key that the draw word `draw` gives on a ring of `size` keys:
/// `draw` modulo `size`.
///
/// # Panics
///
/// Panics if `size` is zero.
pub const fn start_key(draw: u64, size: usize) -> usize {
    (draw % size as u64) as usize
}

/// The ring stream of a run: words from the input bytes, with a constant of
/// its own mixed into every word, which no other part of the run reads.
pub struct RingStream {
    rng: FuzzRng,
}

impl RingStream {
    /// The ring stream over `bytes`, and the ring size it gives: its first
    /// word, mapped onto `MIN_KEYS..=MAX_KEYS`.
    pub fn open(bytes: Vec<u8>) -> (usize, Self) {
        let mut stream = Self {
            rng: FuzzRng::new(bytes),
        };
        let size = MIN_KEYS + (stream.next_word() % SIZES) as usize;
        (size, stream)
    }

    /// The next word of the stream.
    pub fn next_word(&mut self) -> u64 {
        mix64(self.rng.next_u64() ^ RING_STREAM_DOMAIN)
    }
}

/// How the operation of a Byzantine block was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ByzantineKind {
    /// The operation of an honest proposer on the parent.
    Valid,
    /// A read set that does not match the parent.
    WrongReadSet,
    /// The operation an honest proposer would build on an older block.
    Stale,
    /// The operation an honest proposer would build on another block of the
    /// same round.
    SiblingValid,
    /// The operation of an ancestor, sent again.
    Replay,
}

impl fmt::Display for ByzantineKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, formatter)
    }
}

/// The recipe of the operation of a Byzantine block, with the state or the
/// operation that it reuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByzantineOp {
    /// See [`ByzantineKind::Valid`].
    Valid,
    /// See [`ByzantineKind::WrongReadSet`].
    WrongReadSet,
    /// See [`ByzantineKind::Stale`]; holds the state of the older block.
    Stale(Ring),
    /// See [`ByzantineKind::SiblingValid`]; holds the state of the sibling.
    SiblingValid(Ring),
    /// See [`ByzantineKind::Replay`]; holds the operation of the ancestor.
    Replay(Operation),
}

impl ByzantineOp {
    /// The kind of the recipe.
    pub const fn kind(&self) -> ByzantineKind {
        match self {
            Self::Valid => ByzantineKind::Valid,
            Self::WrongReadSet => ByzantineKind::WrongReadSet,
            Self::Stale(_) => ByzantineKind::Stale,
            Self::SiblingValid(_) => ByzantineKind::SiblingValid,
            Self::Replay(_) => ByzantineKind::Replay,
        }
    }

    /// The operation of a Byzantine block on a parent of state `parent`, from
    /// `start`. A `WrongReadSet` operation names the keys `s, b, a, c` of the
    /// honest operation `s, a, b, c`, so it never passes the comparison with
    /// `parent`; the other recipes can pass it or not. `start` is ignored by
    /// `Replay`.
    ///
    /// # Panics
    ///
    /// Panics if `start` is not a key of the state that the recipe reads, or
    /// that state has another size than `parent`.
    pub fn build(&self, parent: &Ring, start: usize) -> Operation {
        let on = |ring: &Ring| {
            assert_eq!(ring.size(), parent.size(), "ring sizes differ");
            Operation::honest(ring, start)
        };
        match self {
            Self::Valid => on(parent),
            Self::WrongReadSet => {
                let [s, a, b, c] = on(parent).keys();
                Operation::from_keys([s, b, a, c])
            }
            Self::Stale(older) => on(older),
            Self::SiblingValid(sibling) => on(sibling),
            Self::Replay(operation) => *operation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(keys: &[u8]) -> Ring {
        Ring::for_test(keys).expect("test ring")
    }

    #[test]
    fn first_ring_is_the_plain_cycle() {
        for size in MIN_KEYS..=MAX_KEYS {
            let first = Ring::first(size);
            assert_eq!(first.size(), size);
            for key in 0..size {
                assert_eq!(first.next(key), (key + 1) % size);
            }
            assert!(first.is_one_cycle());
        }
    }

    #[test]
    #[should_panic(expected = "outside")]
    fn first_ring_refuses_a_small_size() {
        Ring::first(MIN_KEYS - 1);
    }

    #[test]
    fn example_of_the_intents() {
        let before = Ring::first(4);
        let operation = Operation::honest(&before, 0);
        assert_eq!(operation.keys(), [0, 1, 2, 3]);
        assert_eq!(operation.read_set(), [(0, 1), (1, 2), (2, 3)]);
        assert!(before.matches(&operation));
        let after = before.apply(&operation);
        assert_eq!(after.keys(), &[2, 3, 1, 0]);
        assert!(after.is_one_cycle());
        // A block that reads 0 -> 1 on a ring with 0 -> 2 is not valid.
        assert!(!after.matches(&operation));
    }

    #[test]
    fn honest_operations_keep_one_cycle() {
        for size in MIN_KEYS..=MAX_KEYS {
            let mut state = Ring::first(size);
            for step in 0..(3 * size) {
                let operation = Operation::honest(&state, (step * 7) % size);
                assert!(state.matches(&operation));
                state = state.apply(&operation);
                assert!(state.is_one_cycle(), "size {size} step {step}: {state}");
            }
        }
    }

    #[test]
    fn ring_check_finds_sub_cycles_and_dead_ends() {
        assert!(!ring(&[1, 0, 3, 2]).is_one_cycle());
        assert!(!ring(&[0, 2, 3, 1]).is_one_cycle());
        assert!(!ring(&[1, 2, 2, 0]).is_one_cycle());
        assert!(ring(&[3, 0, 1, 2]).is_one_cycle());
        assert!(Ring::for_test(&[1, 2, 4, 0]).is_none());
        assert!(Ring::for_test(&[1, 0, 0]).is_none());
    }

    #[test]
    fn words_round_trip() {
        let state = Ring::first(32);
        for start in 0..32 {
            let operation = Operation::honest(&state, start);
            for mark in [0, 1, u32::MAX] {
                let word = encode_word(&operation, mark);
                assert_eq!(decode_word(word, 32), Some(operation));
                assert_eq!(self::mark(word), mark);
            }
        }
        assert_eq!(encode_word(&Operation::honest(&state, 0), 0), 0x0302_0100);
    }

    #[test]
    fn malformed_words_give_no_operation() {
        // A key outside the ring.
        assert_eq!(decode_word(0x0402_0100, 4), None);
        // A repeated key.
        assert_eq!(decode_word(0x0001_0100, 8), None);
        // Every word gives an operation or none, never a panic.
        for word in [0, u64::MAX, 0x1F1E_1D1C, 0x0302_0100_0000_0000] {
            let _ = decode_word(word, 32);
        }
    }

    #[test]
    fn wrong_read_set_never_matches_and_valid_always_does() {
        for size in MIN_KEYS..=MAX_KEYS {
            let mut state = Ring::first(size);
            for start in 0..size {
                let valid = ByzantineOp::Valid.build(&state, start);
                let forged = ByzantineOp::WrongReadSet.build(&state, start);
                assert!(state.matches(&valid));
                assert!(!state.matches(&forged));
                assert_eq!(decode_word(encode_word(&forged, 1), size), Some(forged));
                state = state.apply(&valid);
            }
        }
    }

    #[test]
    fn reused_recipes_read_their_own_state() {
        let parent = Ring::first(8);
        let child = parent.apply(&Operation::honest(&parent, 0));
        let stale = ByzantineOp::Stale(parent).build(&child, 0);
        assert_eq!(stale, Operation::honest(&parent, 0));
        assert!(!child.matches(&stale));
        // A stale operation on keys the newer block did not touch stays valid.
        let untouched = ByzantineOp::Stale(parent).build(&child, 4);
        assert!(child.matches(&untouched));
        let sibling = ByzantineOp::SiblingValid(child).build(&parent, 0);
        assert!(!parent.matches(&sibling));
        let replay = Operation::honest(&parent, 2);
        assert_eq!(ByzantineOp::Replay(replay).build(&child, 7), replay);
        assert_eq!(ByzantineOp::Replay(replay).kind(), ByzantineKind::Replay);
    }

    #[test]
    fn draw_is_one_to_one_in_its_window() {
        // Inputs that differ only in the first eight bytes give different
        // words for one node and round.
        let mut words = std::collections::HashSet::new();
        for value in 0u64..4096 {
            let mut bytes = value.to_be_bytes().to_vec();
            bytes.extend_from_slice(&[0xAB; 8]);
            assert!(words.insert(draw_word(&bytes, 1, 0)));
        }
        // The node and the round change the word.
        let bytes = [7u8; 16];
        assert_ne!(draw_word(&bytes, 1, 3), draw_word(&bytes, 2, 3));
        assert_ne!(draw_word(&bytes, 1, 3), draw_word(&bytes, 1, 4));
        assert_ne!(draw_word(&[], 1, 3), draw_word(&[], 1, 4));
        assert_eq!(draw_word(&bytes, 1, 3), draw_word(&bytes, 1, 3));
    }

    #[test]
    fn start_key_is_the_word_modulo_the_size() {
        assert_eq!(start_key(37, 8), 5);
        assert_eq!(start_key(u64::MAX, 32), 31);
        // Over a whole range of words, key counts differ by at most one.
        for size in MIN_KEYS..=MAX_KEYS {
            let mut counts = vec![0u32; size];
            for draw in 0..1000u64 {
                counts[start_key(draw, size)] += 1;
            }
            let (min, max) = (counts.iter().min(), counts.iter().max());
            assert!(max.unwrap() - min.unwrap() <= 1);
        }
    }

    #[test]
    fn ring_stream_gives_every_size_and_follows_the_first_bytes() {
        let mut sizes = std::collections::BTreeSet::new();
        for value in 0u16..2048 {
            let (size, _) = RingStream::open(value.to_be_bytes().to_vec());
            assert!((MIN_KEYS..=MAX_KEYS).contains(&size));
            sizes.insert(size);
        }
        assert_eq!(sizes.len(), MAX_KEYS - MIN_KEYS + 1);
        let (size_a, mut a) = RingStream::open(vec![1, 2, 3]);
        let (size_b, mut b) = RingStream::open(vec![1, 2, 3]);
        assert_eq!(size_a, size_b);
        assert_eq!(a.next_word(), b.next_word());
    }
}
