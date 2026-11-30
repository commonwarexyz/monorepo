//! An index that keeps most of its entries in scratch files and a small set of recent additions in
//! memory.
//!
//! # Structure
//!
//! Entries are `(translated key, value)` pairs held in ascending order in _segments_. A segment
//! owns a range of that order. Its _base_ is an immutable blob of full pages, and its _delta_ is an
//! ordered set of the entries added since the base was written. Memory holds each page's first
//! entry (its _fence_), a count of the page's live entries, and the deltas.
//!
//! # Liveness
//!
//! A removal is not recorded. The caller supplies a [Liveness] with each lookup, and a base entry
//! counts only while its value is live. A value is live from its insertion until its removal and
//! never again. Delta entries are erased when they are removed, so they are always live.
//!
//! # Lookups
//!
//! [Unordered::lookup_ready] answers from pages the page cache holds and never waits.
//! [Unordered::lookup_many] and [Ordered::lookup_prev_many] read the pages it could not find. The
//! other lookups and the cursor methods panic.
//!
//! A lookup can also remember what a base holds for a translated key ([Config::hints]), so that
//! looking the key up again reads no page until the base is rewritten.
//!
//! # Changes
//!
//! A change touches only the delta of the segment that owns its entry and that segment's page
//! counts. [Unordered::update_many] takes a batch of changes in key order and applies the changes
//! of different segments in parallel.
//!
//! [Unordered::reserve] keeps the deltas within [Config::delta_entries] by rewriting the segment
//! with the most additions: its live base entries merged with its delta become a new base. With
//! the additions spread evenly over an index of `n` entries, a rewrite moves about
//! `n / (2 * delta_entries)` entries for each one added.
//!
//! # Durability
//!
//! The index owns the context it is created with and hands children of it to its writers. Nothing
//! here is durable. [Index::clear] wipes the partition, and every build starts with it, so
//! no file written by one instance is read by another. An error or a dropped [Unordered::reserve]
//! leaves the instance unusable.

use crate::{
    index::{
        Change, Cursor, Factory, Liveness, Ordered, Unordered,
        partitioned::{PartitionRange, Partitioned},
    },
    translator::{Translator, UnhashedArray},
};
use bytes::Buf as _;
use commonware_parallel::Strategy;
use commonware_runtime::{
    Blob, Clock, Error, Metrics, ReadOptions, Storage,
    buffer::paged::{CacheRef, Sealed, Writer},
    telemetry::metrics::{Counter, Gauge, GaugeExt as _, MetricsExt as _, histogram::Timed},
};
use commonware_utils::{NZUsize, sync::Mutex};
use core::{
    hash::BuildHasher,
    marker::PhantomData,
    num::NonZeroUsize,
    ops::{Bound, Range as Span, RangeInclusive},
};
use futures::future::try_join_all;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry as MapEntry},
    time::SystemTime,
};

/// Bytes of one stored entry: a translated key word and a value, both big-endian.
pub(crate) const ENTRY: usize = 16;

/// Bytes of entries buffered before they are appended to a segment being written.
const WRITE_CHUNK: usize = 256 * 1024;

/// Entries read from a page by a lookup that expects to find its word among them. A lookup reads
/// the whole page if it does not. Small in tests so their short pages take both paths.
#[cfg(not(test))]
const WINDOW: usize = 32;
#[cfg(test)]
const WINDOW: usize = 2;

/// The fewest changes worth applying apart from the rest of a batch. Small in tests so their
/// short batches are split.
#[cfg(not(test))]
const UPDATE_BATCH: NonZeroUsize = NZUsize!(64);
#[cfg(test)]
const UPDATE_BATCH: NonZeroUsize = NZUsize!(2);

/// The fewest pages of a base worth merging apart from the rest during a rewrite. Small in tests
/// so their short bases are split.
#[cfg(not(test))]
const REWRITE_PAGES: NonZeroUsize = NZUsize!(64);
#[cfg(test)]
const REWRITE_PAGES: NonZeroUsize = NZUsize!(1);

/// Bits of a translated key's word that select its partition when the index is built.
const PARTITION_BITS: u32 = 16;

/// The name of the first blob a rewrite creates. A build names its blobs below it.
const FIRST_REWRITE_BLOB: u64 = 1 << 48;

/// An entry in index order: the translated key's word, then the value.
pub(crate) type Entry = (u64, u64);

/// A translated key that maps to a 64-bit word whose integer order equals the key's order.
pub trait Word: Copy {
    /// The order-preserving word for this key.
    fn word(self) -> u64;
}

impl Word for u8 {
    fn word(self) -> u64 {
        u64::from(self) << 56
    }
}

impl Word for u16 {
    fn word(self) -> u64 {
        u64::from(self) << 48
    }
}

impl Word for u32 {
    fn word(self) -> u64 {
        u64::from(self) << 32
    }
}

impl Word for u64 {
    fn word(self) -> u64 {
        self
    }
}

impl<const N: usize> Word for UnhashedArray<N> {
    fn word(self) -> u64 {
        const {
            assert!(N <= 8, "translated key must fit in a word");
        };
        let mut word = [0u8; 8];
        word[..N].copy_from_slice(&self.inner);
        u64::from_be_bytes(word)
    }
}

/// A value the index can store as a 64-bit integer.
pub trait Value: Copy + Send + Sync + 'static {
    /// Rebuilds the value from its stored form.
    fn from_u64(value: u64) -> Self;

    /// The value's stored form.
    fn to_u64(self) -> u64;
}

impl Value for u64 {
    fn from_u64(value: u64) -> Self {
        value
    }

    fn to_u64(self) -> u64 {
        self
    }
}

impl<F: crate::merkle::Family> Value for crate::merkle::Location<F> {
    fn from_u64(value: u64) -> Self {
        Self::new(value)
    }

    fn to_u64(self) -> u64 {
        *self
    }
}

/// Configuration for an [Index]. It stands in for the translator wherever a database constructs
/// its index from one, so it implements [Translator] by delegation.
#[derive(Clone)]
pub struct Config<T> {
    /// Translates keys.
    pub translator: T,
    /// The partition that holds the scratch files. The index owns it and wipes it.
    pub partition: String,
    /// The page cache the segments are read through.
    pub page_cache: CacheRef,
    /// The most delta entries held before a reserve rewrites segments.
    pub delta_entries: NonZeroUsize,
    /// The most entries in one segment blob.
    pub segment_entries: NonZeroUsize,
    /// Size of the buffer a segment is written and rewritten through, in bytes. A rewrite reads
    /// and writes a whole segment, and in benchmarks it is fastest with a buffer of about half a
    /// segment's bytes.
    pub write_buffer: NonZeroUsize,
    /// The number of lookup answers remembered, each 32 bytes, so that looking a key up again
    /// reads no page. Rounded up to a power of two. Zero remembers none.
    pub hints: usize,
}

impl<T: Translator> Translator for Config<T> {
    type Key = T::Key;

    fn transform(&self, key: &[u8]) -> Self::Key {
        self.translator.transform(key)
    }
}

impl<T: Translator> BuildHasher for Config<T> {
    type Hasher = T::Hasher;

    fn build_hasher(&self) -> Self::Hasher {
        self.translator.build_hasher()
    }
}

/// The number of `fences` that are at most `bound`. `fences` ascends, and `span` holds the words of
/// its first and last entries.
///
/// The search starts where `bound` would sit if the fences' words were spread evenly over `span`
/// and gallops from there. Evenly spread words take a probe or two. Any others take no more than
/// a binary search does.
fn fences_at_most(fences: &[Entry], span: (u64, u64), bound: Entry) -> usize {
    let n = fences.len();
    if n == 0 {
        return 0;
    }
    let (lo, hi) = span;
    let guess = if bound.0 <= lo {
        0
    } else if bound.0 >= hi {
        n - 1
    } else {
        (u128::from(bound.0 - lo) * (n - 1) as u128 / u128::from(hi - lo)) as usize
    };
    if fences[guess] <= bound {
        // Gallop up to the first fence above the bound.
        let mut below = guess;
        let mut step = 1usize;
        loop {
            let probe = below.saturating_add(step);
            if probe >= n {
                return below + 1 + fences[below + 1..].partition_point(|f| *f <= bound);
            }
            if fences[probe] > bound {
                return below + 1 + fences[below + 1..probe].partition_point(|f| *f <= bound);
            }
            below = probe;
            step = step.saturating_mul(2);
        }
    }

    // Gallop down to the last fence that is at most the bound.
    let mut above = guess;
    let mut step = 1usize;
    loop {
        if above < step {
            return fences[..above].partition_point(|f| *f <= bound);
        }
        let probe = above - step;
        if fences[probe] <= bound {
            return probe + 1 + fences[probe + 1..above].partition_point(|f| *f <= bound);
        }
        above = probe;
        step = step.saturating_mul(2);
    }
}

/// What a lookup found for a word in the base of the segment that owns it.
#[derive(Clone, Copy, Default)]
struct Hint {
    word: u64,
    /// The word's one live value in the base, if `found`.
    value: u64,
    /// The base the answer was read from, or zero in an empty slot.
    base: u32,
    found: bool,
}

/// The answers of recent lookups, one slot per hash of a word.
///
/// A slot remembers the one live value a word had in a base, or that it had none. The answer
/// holds for as long as that base does: a base never gains a value, and a value it loses stops
/// being live, which every use of an answer checks. A rewrite gives the segment a new base, which
/// no remembered answer names.
struct Hints {
    slots: Box<[Mutex<Hint>]>,
}

impl Hints {
    /// Room for `entries` answers, or `None` for no entries.
    fn new(entries: usize) -> Option<Self> {
        (entries > 0).then(|| Self {
            slots: (0..entries.next_power_of_two())
                .map(|_| Mutex::new(Hint::default()))
                .collect(),
        })
    }

    fn slot(&self, word: u64) -> &Mutex<Hint> {
        // The high bits of the product depend on every bit of the word.
        let hash = word.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        &self.slots[hash as usize & (self.slots.len() - 1)]
    }

    /// The remembered answer for `word` in base `base`: its live value there, if it had one.
    fn get(&self, word: u64, base: u32) -> Option<Option<u64>> {
        let hint = *self.slot(word).lock();
        (hint.base == base && hint.word == word).then_some(hint.found.then_some(hint.value))
    }

    /// Remembers that `word` had `value`, or nothing, in base `base`.
    fn put(&self, word: u64, base: u32, value: Option<u64>) {
        *self.slot(word).lock() = Hint {
            word,
            value: value.unwrap_or_default(),
            base,
            found: value.is_some(),
        };
    }
}

/// Microseconds from `start` to `end`.
fn micros(start: SystemTime, end: SystemTime) -> u64 {
    end.duration_since(start).unwrap_or_default().as_micros() as u64
}

/// The immutable part of a segment.
pub(crate) struct Base<B: Blob> {
    /// A number no other base of the index has had, set when the index takes the base. Never
    /// zero once set.
    id: u32,
    /// The blob's name in the partition.
    name: [u8; 8],
    /// The read handle. It stays open because the blob is never synced.
    blob: Sealed<B>,
    /// The number of entries in the blob.
    entries: u64,
    /// The first entry of each page.
    fences: Vec<Entry>,
    /// The words of the first and last fences.
    span: (u64, u64),
    /// The word of the last entry.
    last: u64,
    /// The number of live entries in each page.
    counts: Vec<u16>,
    /// The number of live entries in the blob.
    live: u64,
}

impl<B: Blob> Base<B> {
    /// The pages that may hold entries of `word`.
    fn word_pages(&self, word: u64) -> Span<usize> {
        // Entries of a word begin in the last page that starts at or before the word's smallest
        // entry, and continue through every page that starts inside the word.
        let at = fences_at_most(&self.fences, self.span, (word, 0));
        let mut end = at;
        while self.fences.get(end).is_some_and(|fence| fence.0 <= word) {
            end += 1;
        }
        at.saturating_sub(1).min(end)..end
    }

    /// The page that holds `entry`, which must be in the blob.
    fn page_of(&self, entry: Entry) -> usize {
        fences_at_most(&self.fences, self.span, entry) - 1
    }

    /// The slot of page `page` where `word` would sit if the words of the page's `slots` entries
    /// were spread evenly.
    fn slot_guess(&self, page: usize, slots: usize, word: u64) -> usize {
        let lo = self.fences[page].0;
        let hi = self.fences.get(page + 1).map_or(self.last, |fence| fence.0);
        if word <= lo {
            0
        } else if word >= hi {
            slots - 1
        } else {
            (u128::from(word - lo) * slots as u128 / u128::from(hi - lo)) as usize
        }
    }
}

/// The entries added to a segment since its base was written.
///
/// A word's smallest value sits in a map keyed by the word, so replacing a word's only value
/// rewrites one map entry in place. A word rarely has several values, and the others sit in a
/// set of entries.
#[derive(Default)]
struct Delta {
    /// The smallest value of each word that has any.
    firsts: BTreeMap<u64, u64>,
    /// The other values of the words that have several.
    others: BTreeSet<Entry>,
}

impl Delta {
    const fn new() -> Self {
        Self {
            firsts: BTreeMap::new(),
            others: BTreeSet::new(),
        }
    }

    /// The values of `word` other than its smallest, ascending.
    fn others_of(&self, word: u64) -> impl Iterator<Item = u64> + '_ {
        // Most deltas hold no word with several values, which the range lookup need not find out.
        (!self.others.is_empty())
            .then(|| self.others.range((word, 0)..=(word, u64::MAX)))
            .into_iter()
            .flatten()
            .map(|entry| entry.1)
    }

    /// Adds `entry`. Returns whether it was absent.
    fn insert(&mut self, (word, value): Entry) -> bool {
        match self.firsts.entry(word) {
            MapEntry::Vacant(slot) => {
                slot.insert(value);
                true
            }
            MapEntry::Occupied(mut slot) => {
                // The map keeps the smallest value and the set the rest.
                let first = *slot.get();
                if value == first {
                    return false;
                }
                if value < first {
                    slot.insert(value);
                    self.others.insert((word, first))
                } else {
                    self.others.insert((word, value))
                }
            }
        }
    }

    /// Erases `entry`. Returns whether it was present.
    fn remove(&mut self, entry: &Entry) -> bool {
        let (word, value) = *entry;
        let MapEntry::Occupied(mut slot) = self.firsts.entry(word) else {
            return false;
        };
        if *slot.get() != value {
            return self.others.remove(entry);
        }

        // The word's next value becomes its smallest.
        match self
            .others
            .range((word, 0)..=(word, u64::MAX))
            .next()
            .copied()
        {
            Some(next) => {
                self.others.remove(&next);
                slot.insert(next.1);
            }
            None => {
                slot.remove();
            }
        }
        true
    }

    /// Puts `new` among `word`'s values, in place of `old` if `old` is one of them. Returns
    /// whether it was. `new` must not be among them.
    fn replace(&mut self, word: u64, old: u64, new: u64) -> bool {
        match self.firsts.entry(word) {
            MapEntry::Vacant(slot) => {
                slot.insert(new);
                false
            }
            MapEntry::Occupied(mut slot) => {
                // A word's only value is replaced where it sits.
                if *slot.get() == old && self.others.is_empty() {
                    slot.insert(new);
                    return true;
                }
                let replaced = self.remove(&(word, old));
                assert!(self.insert((word, new)), "value inserted twice");
                replaced
            }
        }
    }

    fn len(&self) -> usize {
        self.firsts.len() + self.others.len()
    }

    fn is_empty(&self) -> bool {
        self.firsts.is_empty()
    }

    /// Appends the values of `word` to `out`.
    fn values(&self, word: u64, out: &mut Vec<u64>) {
        if let Some(first) = self.firsts.get(&word) {
            out.push(*first);
            out.extend(self.others_of(word));
        }
    }

    /// The largest entry that orders before `bound`.
    fn below(&self, bound: Entry) -> Option<Entry> {
        // A word's smallest value orders before the bound unless the word is the bound's and
        // none of its values do, in which case the word before it holds the answer.
        let first = self
            .firsts
            .range(..=bound.0)
            .rev()
            .map(|(word, value)| (*word, *value))
            .find(|entry| *entry < bound);
        let other = self.others.range(..bound).next_back().copied();
        first.max(other)
    }

    /// The entries from `from`, or from the first, up to but not `to`, or through the last, in
    /// index order.
    fn range(&self, from: Option<Entry>, to: Option<Entry>) -> impl Iterator<Item = Entry> + '_ {
        // A word's smallest value orders before its other values, so both collections ascend
        // in index order and merge.
        let within = move |entry: &Entry| {
            from.is_none_or(|from| *entry >= from) && to.is_none_or(|to| *entry < to)
        };
        let words = (
            from.map_or(Bound::Unbounded, |from| Bound::Included(from.0)),
            to.map_or(Bound::Unbounded, |to| Bound::Included(to.0)),
        );
        let entries = (
            from.map_or(Bound::Unbounded, Bound::Included),
            to.map_or(Bound::Unbounded, Bound::Excluded),
        );
        let mut firsts = self
            .firsts
            .range(words)
            .map(|(word, value)| (*word, *value))
            .filter(within)
            .peekable();
        let mut others = self.others.range(entries).copied().peekable();
        core::iter::from_fn(move || match (firsts.peek(), others.peek()) {
            (Some(first), Some(other)) if other < first => others.next(),
            (Some(_), _) => firsts.next(),
            (None, _) => others.next(),
        })
    }
}

/// A range of the index order with its base and the entries added since the base was written.
pub(crate) struct Segment<B: Blob> {
    base: Option<Base<B>>,
    delta: Delta,
}

impl<B: Blob> Segment<B> {
    const fn empty() -> Self {
        Self {
            base: None,
            delta: Delta::new(),
        }
    }

    const fn of(base: Base<B>) -> Self {
        Self {
            base: Some(base),
            delta: Delta::new(),
        }
    }

    fn holds_nothing(&self) -> bool {
        self.base.is_none() && self.delta.is_empty()
    }
}

/// The position of the segment that owns `entry`, among segments whose lower bounds are `lowers`.
/// `entry` must not order before the first bound.
fn owner(lowers: &[Entry], entry: Entry) -> usize {
    lowers.partition_point(|lower| *lower <= entry) - 1
}

/// Adjacent segments with the lower bound of each, to apply changes to. Every entry a change
/// names must order at or after the first bound and before the bound that follows the last.
struct Run<'a, B: Blob> {
    lowers: &'a [Entry],
    segments: &'a mut [Segment<B>],
}

impl<B: Blob> Run<'_, B> {
    /// Applies `change` to the values of `word`. Returns the change in the number of delta
    /// entries.
    fn apply(&mut self, word: u64, change: Change<u64>) -> isize {
        match change {
            Change::Insert(new) => self.insert((word, new)),
            Change::Remove(old) => self.remove((word, old)),
            Change::Replace { old, new } => {
                let position = owner(self.lowers, (word, old));
                if position != owner(self.lowers, (word, new)) {
                    // The word's entries straddle a segment boundary.
                    return self.remove((word, old)) + self.insert((word, new));
                }
                if self.segments[position].delta.replace(word, old, new) {
                    return 0;
                }

                // The old value is in the base, so the delta grew by the new one.
                self.uncount(position, (word, old));
                1
            }
        }
    }

    /// Adds `entry` to the delta of the segment that owns it.
    fn insert(&mut self, entry: Entry) -> isize {
        let position = owner(self.lowers, entry);
        assert!(
            self.segments[position].delta.insert(entry),
            "value inserted twice"
        );
        1
    }

    /// Removes `entry`, which the segments must hold.
    fn remove(&mut self, entry: Entry) -> isize {
        let position = owner(self.lowers, entry);
        if self.segments[position].delta.remove(&entry) {
            return -1;
        }
        self.uncount(position, entry);
        0
    }

    /// Stops counting `entry` of the base at `position` as live. The entry stays in the base.
    fn uncount(&mut self, position: usize, entry: Entry) {
        let base = self.segments[position]
            .base
            .as_mut()
            .expect("known value has a base");
        let page = base.page_of(entry);
        base.counts[page] = base.counts[page]
            .checked_sub(1)
            .expect("known value is counted");
        base.live -= 1;
    }
}

/// Pages read for one call. Each segment's pages share one buffer.
#[derive(Default)]
struct Pages {
    /// Every loaded page, as its segment position and page number, with the buffer that holds
    /// it and its offset and length there. Sorted by page.
    spans: Vec<((usize, u32), (u32, u32, u32))>,
    bufs: Vec<Vec<u8>>,
}

impl Pages {
    fn find(&self, key: (usize, u32)) -> Option<&[u8]> {
        let at = self.spans.binary_search_by_key(&key, |span| span.0).ok()?;
        let (buf, start, len) = self.spans[at].1;
        Some(&self.bufs[buf as usize][start as usize..(start + len) as usize])
    }

    fn contains(&self, key: (usize, u32)) -> bool {
        self.spans.binary_search_by_key(&key, |span| span.0).is_ok()
    }

    /// The bytes of a page that was loaded.
    fn page(&self, key: (usize, u32)) -> &[u8] {
        self.find(key).expect("page was loaded")
    }
}

/// Where a lookup takes the pages of a base from.
enum Source<'a> {
    /// The page cache, through scratch space for one page.
    Cache(&'a mut [u8]),
    /// Pages read ahead of the lookup, which must include every page it needs.
    Loaded(&'a Pages),
}

/// The entry at `slot` of a page's bytes.
fn entry_at(page: &[u8], slot: usize) -> Entry {
    let at = slot * ENTRY;
    let word = u64::from_be_bytes(page[at..at + 8].try_into().expect("8 bytes"));
    let value = u64::from_be_bytes(page[at + 8..at + ENTRY].try_into().expect("8 bytes"));
    (word, value)
}

/// The number of entries in `page` that order before `bound`.
fn slots_below(page: &[u8], bound: Entry) -> usize {
    let (mut lo, mut hi) = (0, page.len() / ENTRY);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if entry_at(page, mid) < bound {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Calls `visit` with every live value of `word` in `page`, the bytes of a page.
fn page_values(page: &[u8], word: u64, is_live: &dyn Fn(u64) -> bool, mut visit: impl FnMut(u64)) {
    for slot in slots_below(page, (word, 0))..page.len() / ENTRY {
        let (found, value) = entry_at(page, slot);
        if found != word {
            break;
        }
        if is_live(value) {
            visit(value);
        }
    }
}

/// What an [Index] reports about its work.
struct Stats {
    /// Keys looked up.
    lookups: Counter,
    /// Keys whose lookup read pages from storage.
    lookup_waits: Counter,
    /// Keys whose predecessor was looked up.
    prev_lookups: Counter,
    /// Keys whose predecessor lookup took more than the delta and one cached page.
    prev_waits: Counter,
    /// Segments rewritten.
    rewrites: Counter,
    /// Entries written by rewrites.
    rewritten: Counter,
    /// Duration of each rewrite.
    rewrite_duration: Timed,
    /// Microseconds rewrites spent reading bases, merging, writing, and creating and removing
    /// blobs.
    rewrite_read: Counter,
    rewrite_merge: Counter,
    rewrite_write: Counter,
    rewrite_blobs: Counter,
    /// Batches of changes applied, the parts they were applied in, and the microseconds that
    /// took.
    updates: Counter,
    update_parts: Counter,
    update_time: Counter,
    /// Entries held in memory.
    delta: Gauge,
    /// Segments.
    segments: Gauge,
}

impl Stats {
    fn new(context: &impl Metrics) -> Self {
        Self {
            lookups: context.counter("lookups", "Keys looked up"),
            lookup_waits: context
                .counter("lookup_waits", "Keys whose lookup read pages from storage"),
            prev_lookups: context.counter("prev_lookups", "Keys whose predecessor was looked up"),
            prev_waits: context.counter(
                "prev_waits",
                "Keys whose predecessor lookup took more than the delta and one cached page",
            ),
            rewrites: context.counter("rewrites", "Segments rewritten"),
            rewritten: context.counter("rewritten", "Entries written by rewrites"),
            rewrite_duration: Timed::register(
                context,
                "rewrite_duration",
                "Duration of each rewrite",
            ),
            rewrite_read: context.counter("rewrite_read", "Microseconds reading bases"),
            rewrite_merge: context.counter("rewrite_merge", "Microseconds merging entries"),
            rewrite_write: context.counter("rewrite_write", "Microseconds writing segments"),
            rewrite_blobs: context
                .counter("rewrite_blobs", "Microseconds creating and removing blobs"),
            updates: context.counter("updates", "Batches of changes applied"),
            update_parts: context.counter("update_parts", "Parts batches were applied in"),
            update_time: context.counter("update_time", "Microseconds applying batches"),
            delta: context.gauge("delta", "Entries held in memory"),
            segments: context.gauge("segments", "Segments"),
        }
    }
}

/// An index whose entries live mostly in scratch files. See the [module docs](self).
pub struct Index<X: Storage, T: Translator, V> {
    /// The context that owns the scratch partition. Writers get children of it.
    context: X,
    cfg: Config<T>,
    stats: Stats,
    /// Logical bytes per page.
    page_size: usize,
    /// Entries per full page.
    per_page: usize,
    /// The smallest entry each segment may hold, ascending. The first is the minimum entry.
    /// Never empty.
    lowers: Vec<Entry>,
    /// The segments, in the order of `lowers`.
    segments: Vec<Segment<X::Blob>>,
    /// Entries across all deltas.
    delta_len: usize,
    /// The name of the next blob a rewrite creates.
    next_blob: u64,
    /// The id of the last base taken.
    last_base: u32,
    hints: Option<Hints>,
    _value: PhantomData<V>,
}

impl<X, T, V> Index<X, T, V>
where
    X: Storage + Metrics + Clock,
    T: Translator<Key: Word>,
    V: Value,
{
    /// Creates an empty index that owns `context`. Call [Self::clear] before using a partition
    /// that may hold files.
    pub fn init(context: X, cfg: Config<T>) -> Self {
        let page_size = usize::from(cfg.page_cache.page_size().get());
        let per_page = page_size / ENTRY;
        assert!(per_page > 0, "page too small for an entry");
        assert!(per_page <= usize::from(u16::MAX), "page too large");
        Self {
            stats: Stats::new(&context),
            context,
            page_size,
            per_page,
            lowers: vec![(0, 0)],
            segments: vec![Segment::empty()],
            delta_len: 0,
            next_blob: FIRST_REWRITE_BLOB,
            last_base: 0,
            hints: Hints::new(cfg.hints),
            cfg,
            _value: PhantomData,
        }
    }

    /// Takes `base` into the index, giving it an id of its own.
    fn adopt(&mut self, mut base: Base<X::Blob>) -> Segment<X::Blob> {
        self.last_base = self.last_base.checked_add(1).expect("too many bases");
        base.id = self.last_base;
        Segment::of(base)
    }

    /// Removes every entry and every file in the partition.
    pub async fn clear(&mut self) -> Result<(), Error> {
        self.lowers = vec![(0, 0)];
        self.segments = vec![Segment::empty()];
        self.delta_len = 0;
        match self.context.remove(&self.cfg.partition, None).await {
            Ok(()) | Err(Error::PartitionMissing(_)) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// The context that owns the scratch partition.
    #[cfg(test)]
    pub(crate) const fn context(&self) -> &X {
        &self.context
    }

    /// The number of entries held in memory.
    pub const fn delta_len(&self) -> usize {
        self.delta_len
    }

    /// The number of segments.
    pub const fn segments(&self) -> usize {
        self.segments.len()
    }

    /// The number of segments that have a base.
    pub fn bases(&self) -> usize {
        self.segments.iter().filter(|s| s.base.is_some()).count()
    }

    fn word(&self, key: &[u8]) -> u64 {
        self.cfg.translator.transform(key).word()
    }

    /// The positions of the segments that may hold entries of `word`.
    fn word_segments(&self, word: u64) -> RangeInclusive<usize> {
        let first = owner(&self.lowers, (word, 0));

        // The word's entries continue into a following segment only if it starts inside the word.
        let mut last = first;
        while self
            .lowers
            .get(last + 1)
            .is_some_and(|lower| lower.0 <= word)
        {
            last += 1;
        }
        first..=last
    }

    /// The number of entries in page `page` of `base`.
    fn page_entries(&self, base: &Base<X::Blob>, page: usize) -> usize {
        let before = page as u64 * self.per_page as u64;
        (base.entries - before).min(self.per_page as u64) as usize
    }

    /// Reads the entries of page `number` of `base` that hold every entry of `word` in that page,
    /// from the page cache into `page`. Returns `None` if the page cache does not hold them.
    fn page_run<'a>(
        &self,
        base: &Base<X::Blob>,
        number: usize,
        word: u64,
        page: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let slots = self.page_entries(base, number);
        let offset = number as u64 * self.page_size as u64;
        if slots > WINDOW {
            // Read the entries around where the word should be. They hold all of the word's
            // entries if they reach an entry of another word, or the page's edge, on each side.
            let start = base
                .slot_guess(number, slots, word)
                .saturating_sub(WINDOW / 2)
                .min(slots - WINDOW);
            let bytes = &mut page[..WINDOW * ENTRY];
            if !base
                .blob
                .try_read_sync_into(bytes, offset + (start * ENTRY) as u64)
            {
                return None;
            }
            let before = start == 0 || entry_at(bytes, 0).0 < word;
            let after = start + WINDOW == slots || entry_at(bytes, WINDOW - 1).0 > word;
            if before && after {
                return Some(&page[..WINDOW * ENTRY]);
            }
        }
        let bytes = &mut page[..slots * ENTRY];
        base.blob
            .try_read_sync_into(bytes, offset)
            .then_some(&page[..slots * ENTRY])
    }

    /// Collects the live values of `word` into `out` from the deltas and from the pages of
    /// `source`. Returns whether the source held every page needed. `out` is unspecified if not.
    fn word_values(
        &self,
        word: u64,
        source: &mut Source<'_>,
        is_live: &dyn Fn(u64) -> bool,
        out: &mut Vec<u64>,
    ) -> bool {
        let segments = self.word_segments(word);

        // A word whose entries lie in one segment can have its answer for the base remembered.
        let hints = self
            .hints
            .as_ref()
            .filter(|_| segments.start() == segments.end());
        for position in segments {
            let segment = &self.segments[position];
            if let Some(base) = &segment.base {
                match hints.and_then(|hints| hints.get(word, base.id)) {
                    Some(value) => out.extend(value.filter(|value| is_live(*value))),
                    None => {
                        let before = out.len();
                        for number in base.word_pages(word) {
                            if base.counts[number] == 0 {
                                continue;
                            }
                            let bytes = match source {
                                Source::Cache(page) => {
                                    match self.page_run(base, number, word, page) {
                                        Some(bytes) => bytes,
                                        None => return false,
                                    }
                                }
                                Source::Loaded(pages) => pages.page((position, number as u32)),
                            };
                            page_values(bytes, word, is_live, |value| out.push(value));
                        }

                        // Remember an answer of at most one value.
                        if let Some(hints) = hints
                            && out.len() - before <= 1
                        {
                            hints.put(word, base.id, out.get(before).copied());
                        }
                    }
                }
            }
            segment.delta.values(word, out);
        }
        true
    }

    /// The largest word among live entries that order before `word`'s, if the delta and one cached
    /// page of the segment that owns that position settle it. Returns `None` if they do not.
    /// `page` is scratch space for one page.
    fn prev_ready(&self, word: u64, page: &mut [u8], is_live: &dyn Fn(u64) -> bool) -> Option<u64> {
        let bound = (word, 0);
        let segment = &self.segments[owner(&self.lowers, bound)];

        // Every entry of an earlier segment orders before this segment's, so an answer found in
        // this segment is the answer.
        let added = segment.delta.below(bound);
        let Some(base) = &segment.base else {
            return added.map(|entry| entry.0);
        };
        let Some(number) = fences_at_most(&base.fences, base.span, bound).checked_sub(1) else {
            return added.map(|entry| entry.0);
        };
        let mut based = None;
        if base.counts[number] > 0 {
            let bytes = &mut page[..self.page_entries(base, number) * ENTRY];
            if !base
                .blob
                .try_read_sync_into(bytes, number as u64 * self.page_size as u64)
            {
                return None;
            }
            based = (0..slots_below(bytes, bound))
                .rev()
                .map(|slot| entry_at(bytes, slot))
                .find(|entry| is_live(entry.1));
        }
        match (based, added) {
            (Some(based), Some(added)) => Some(based.max(added).0),
            (Some(based), None) => Some(based.0),

            // The page holds no live entry before the word. An addition at or after the page's
            // first entry still orders after every live entry of the pages before it.
            (None, Some(added)) if added >= base.fences[number] => Some(added.0),
            (None, _) => None,
        }
    }

    /// Appends the pages that may hold live entries of `word` to `wanted`.
    fn want_word(&self, word: u64, wanted: &mut Vec<(usize, u32)>) {
        for position in self.word_segments(word) {
            let Some(base) = &self.segments[position].base else {
                continue;
            };
            for page in base.word_pages(word) {
                if base.counts[page] > 0 {
                    wanted.push((position, page as u32));
                }
            }
        }
    }

    /// Reads the pages in `wanted` that `pages` does not hold yet.
    async fn load(&self, wanted: &mut Vec<(usize, u32)>, pages: &mut Pages) -> Result<(), Error> {
        wanted.sort_unstable();
        wanted.dedup();
        wanted.retain(|key| !pages.contains(*key));
        if wanted.is_empty() {
            return Ok(());
        }

        // Read each segment's pages into one buffer. Pages in the page cache are copied without
        // waiting, and only a segment with a miss waits on storage.
        let mut missed = Vec::new();
        for group in wanted.chunk_by(|a, b| a.0 == b.0) {
            let position = group[0].0;
            let base = self.segments[position]
                .base
                .as_ref()
                .expect("wanted page has a base");
            let ranges: Vec<(u64, usize)> = group
                .iter()
                .map(|&(_, page)| {
                    (
                        u64::from(page) * self.page_size as u64,
                        self.page_entries(base, page as usize) * ENTRY,
                    )
                })
                .collect();
            let mut buf = vec![0u8; ranges.iter().map(|r| r.1).sum()];
            let index = pages.bufs.len();
            let mut at = 0u32;
            for (&key, &(_, len)) in group.iter().zip(&ranges) {
                pages.spans.push((key, (index as u32, at, len as u32)));
                at += len as u32;
            }
            if !base
                .blob
                .try_read_ranges_sync_into(&mut buf, &ranges)
                .is_empty()
            {
                missed.push((index, position, ranges));
            }
            pages.bufs.push(buf);
        }
        if !missed.is_empty() {
            let reads: Vec<_> = missed
                .into_iter()
                .map(|(index, position, ranges)| {
                    let mut buf = core::mem::take(&mut pages.bufs[index]);
                    async move {
                        let base = self.segments[position]
                            .base
                            .as_ref()
                            .expect("wanted page has a base");
                        base.blob.read_ranges_into(&mut buf, &ranges).await?;
                        Ok::<_, Error>((index, buf))
                    }
                })
                .collect();
            for (index, buf) in try_join_all(reads).await? {
                pages.bufs[index] = buf;
            }
        }
        pages.spans.sort_unstable_by_key(|span| span.0);
        wanted.clear();
        Ok(())
    }

    /// The largest word among live entries that order before `bound`, if any.
    async fn word_below(
        &self,
        bound: Entry,
        live: &impl Liveness<V>,
        pages: &mut Pages,
    ) -> Result<Option<u64>, Error> {
        let start = owner(&self.lowers, bound);

        // Walk bases downward, skipping pages with no live entry without reading them.
        let mut based = None;
        let mut wanted = Vec::with_capacity(1);
        'bases: for position in (0..=start).rev() {
            let Some(base) = &self.segments[position].base else {
                continue;
            };
            if base.live == 0 {
                continue;
            }
            let below = base.fences.partition_point(|f| *f < bound);
            for page in (0..below).rev() {
                if base.counts[page] == 0 {
                    continue;
                }
                let key = (position, page as u32);
                if !pages.contains(key) {
                    wanted.push(key);
                    self.load(&mut wanted, pages).await?;
                }
                let bytes = pages.page(key);
                based = live.scan(|is_live| {
                    (0..slots_below(bytes, bound))
                        .rev()
                        .map(|slot| entry_at(bytes, slot))
                        .find(|entry| is_live(&V::from_u64(entry.1)))
                        .map(|entry| entry.0)
                });
                if based.is_some() {
                    break 'bases;
                }
            }
        }

        // Deltas hold only live entries, and segments are in order, so the first hit going down
        // is the largest. A segment whose range ends at or below the base's answer cannot beat it.
        let mut added = None;
        for position in (0..=start).rev() {
            if let Some(entry) = self.segments[position].delta.below(bound) {
                added = Some(entry.0);
                break;
            }
            if based.is_some_and(|word| self.lowers[position].0 <= word) {
                break;
            }
        }
        Ok(match (based, added) {
            (Some(based), Some(added)) => Some(based.max(added)),
            (based, added) => based.or(added),
        })
    }

    /// Applies `change` to the values of `word`.
    fn change(&mut self, word: u64, change: Change<u64>) {
        let mut run = Run {
            lowers: &self.lowers,
            segments: &mut self.segments,
        };
        let grown = run.apply(word, change);
        self.delta_len = self
            .delta_len
            .checked_add_signed(grown)
            .expect("delta holds its entries");
    }

    /// Drops the segments that hold nothing. A neighbor takes over each one's range.
    fn drop_empty(&mut self) {
        if !self.segments.iter().any(Segment::holds_nothing) {
            return;
        }
        let mut dropped = self.segments.iter().map(Segment::holds_nothing);
        self.lowers
            .retain(|_| !dropped.next().expect("one per segment"));
        self.segments.retain(|segment| !segment.holds_nothing());
        if self.segments.is_empty() {
            self.lowers.push((0, 0));
            self.segments.push(Segment::empty());
        }
        self.lowers[0] = (0, 0);
    }

    /// Removes the bases that hold no live entry and the segments left with nothing.
    async fn reclaim(&mut self) -> Result<(), Error> {
        for position in 0..self.segments.len() {
            if self.segments[position]
                .base
                .as_ref()
                .is_some_and(|base| base.live == 0)
            {
                let base = self.segments[position].base.take().expect("base exists");
                self.remove_base(base).await?;
            }
        }
        self.drop_empty();
        Ok(())
    }

    async fn remove_base(&self, base: Base<X::Blob>) -> Result<(), Error> {
        let Base { name, blob, .. } = base;
        drop(blob);
        self.context.remove(&self.cfg.partition, Some(&name)).await
    }

    /// The entries of `base` as it stores them, without the padding of its pages.
    async fn read_base(&self, base: &Base<X::Blob>) -> Result<Vec<u8>, Error> {
        let page_len = self.per_page * ENTRY;
        let pad = self.page_size - page_len;
        let buffer = self
            .cfg
            .write_buffer
            .max(NonZeroUsize::new(self.page_size).expect("page size is not zero"));
        let mut replay = base.blob.replay(buffer, ReadOptions::DONT_CACHE)?;
        let mut entries = vec![0u8; base.entries as usize * ENTRY];
        let last = base.fences.len() - 1;
        for (number, page) in entries.chunks_mut(page_len).enumerate() {
            // Every page but the last is padded to the page size.
            let pad = if number < last { pad } else { 0 };
            if !replay.ensure(page.len() + pad).await? {
                return Err(Error::BlobInsufficientLength);
            }
            replay.copy_to_slice(page);
            replay.advance(pad);
        }
        Ok(entries)
    }

    /// The live entries among `entries`, which `base` stores, merged with the entries of `delta`
    /// in index order. The result is in consecutive parts.
    fn merge_base(
        &self,
        base: &Base<X::Blob>,
        entries: &[u8],
        delta: &Delta,
        live: &impl Liveness<V>,
        strategy: &impl Strategy,
    ) -> Vec<Vec<Entry>> {
        let page_len = self.per_page * ENTRY;
        strategy.run_batches(base.fences.len(), REWRITE_PAGES, 1, |batches| {
            batches.map_collect_vec(
                |ranges| ranges,
                |pages| {
                    // A range of pages takes the additions that order among its entries. The
                    // first also takes those before the base, and the last those after it.
                    let from = (pages.start > 0).then(|| base.fences[pages.start]);
                    let to = base.fences.get(pages.end).copied();
                    let mut added = delta.range(from, to).peekable();
                    let mut merged = Vec::new();
                    live.scan(|is_live| {
                        let stored = entries.chunks(page_len).enumerate();
                        for (number, page) in stored.skip(pages.start).take(pages.len()) {
                            if base.counts[number] == 0 {
                                continue;
                            }
                            for slot in 0..page.len() / ENTRY {
                                let found = entry_at(page, slot);
                                if !is_live(&V::from_u64(found.1)) {
                                    continue;
                                }
                                while let Some(next) = added.next_if(|next| *next < found) {
                                    merged.push(next);
                                }
                                merged.push(found);
                            }
                        }
                    });
                    merged.extend(added);
                    merged
                },
            )
        })
    }

    /// Rewrites the segment at `position`: its live base entries merged with its delta.
    async fn rebase(
        &mut self,
        position: usize,
        live: &impl Liveness<V>,
        strategy: &impl Strategy,
    ) -> Result<(), Error> {
        let timer = self.stats.rewrite_duration.timer(&self.context);
        let started = self.context.current();
        let lower = self.lowers[position];
        let delta = core::mem::take(&mut self.segments[position].delta);
        let base = self.segments[position].base.take();
        self.delta_len -= delta.len();

        // The output holds the base's live entries and the delta. If that is more than one blob
        // may hold, cut it into equal blobs, so no rewrite leaves a sliver behind.
        let total = base.as_ref().map_or(0, |base| base.live) + delta.len() as u64;
        let cap = self.cfg.segment_entries.get() as u64;
        let blobs = total.div_ceil(cap).max(1);
        let mut writer =
            SegmentWriter::new(self.context.child("segment"), &self.cfg, self.next_blob);
        writer.cap = total.div_ceil(blobs).max(1);
        let mut reading = 0;
        match &base {
            None => {
                let added: Vec<Entry> = delta.range(None, None).collect();
                writer.push_all(&added).await?;
            }
            Some(base) => {
                let before = self.context.current();
                let entries = self.read_base(base).await?;
                reading = micros(before, self.context.current());
                for part in self.merge_base(base, &entries, &delta, live, strategy) {
                    writer.push_all(&part).await?;
                }
            }
        }
        let (bases, next_blob, (writing, mut blobs_time)) = writer.finish().await?;
        self.next_blob = next_blob;
        self.stats.rewrites.inc();
        self.stats
            .rewritten
            .inc_by(bases.iter().map(|base| base.entries).sum());

        // The first output keeps the segment's lower bound, and each further output starts a new
        // segment at its first entry.
        let mut lowers = vec![lower];
        lowers.extend(bases.iter().skip(1).map(|base| base.fences[0]));
        let mut replacement: Vec<_> = bases.into_iter().map(|base| self.adopt(base)).collect();
        if replacement.is_empty() {
            replacement.push(Segment::empty());
        }
        self.lowers.splice(position..=position, lowers);
        self.segments.splice(position..=position, replacement);

        if let Some(base) = base {
            let before = self.context.current();
            self.remove_base(base).await?;
            blobs_time += micros(before, self.context.current());
        }
        let elapsed = micros(started, self.context.current());
        timer.observe(&self.context);
        self.stats.rewrite_read.inc_by(reading);
        self.stats.rewrite_write.inc_by(writing);
        self.stats.rewrite_blobs.inc_by(blobs_time);
        self.stats
            .rewrite_merge
            .inc_by(elapsed.saturating_sub(reading + writing + blobs_time));
        Ok(())
    }

    /// Every live entry in index order, for tests.
    #[cfg(test)]
    pub(crate) async fn entries(&self, live: &impl Liveness<V>) -> Vec<Entry> {
        let mut out = BTreeSet::new();
        for (position, segment) in self.segments.iter().enumerate() {
            let lower = self.lowers[position];
            let upper = self.lowers.get(position + 1).copied();
            let within = |entry: Entry| entry >= lower && upper.is_none_or(|upper| entry < upper);
            if let Some(base) = &segment.base {
                let mut pages = Pages::default();
                let mut wanted: Vec<_> = (0..base.fences.len() as u32)
                    .map(|page| (position, page))
                    .collect();
                self.load(&mut wanted, &mut pages).await.unwrap();
                assert_eq!(
                    base.span,
                    (base.fences[0].0, base.fences[base.fences.len() - 1].0)
                );
                for page in 0..base.fences.len() as u32 {
                    let bytes = pages.page((position, page));
                    let mut counted = 0;
                    for slot in 0..bytes.len() / ENTRY {
                        let entry = entry_at(bytes, slot);
                        assert!(within(entry), "entry outside its segment");
                        if live.scan(|is_live| is_live(&V::from_u64(entry.1))) {
                            counted += 1;
                            assert!(out.insert(entry), "duplicate entry");
                        }
                    }
                    assert_eq!(counted, base.counts[page as usize], "page count");
                }
                assert_eq!(
                    base.live,
                    base.counts.iter().map(|c| u64::from(*c)).sum::<u64>()
                );
            }
            for entry in segment.delta.range(None, None) {
                assert!(within(entry), "addition outside its segment");
                assert!(out.insert(entry), "duplicate entry");
            }
        }
        assert!(self.lowers.is_sorted(), "segments out of order");
        assert_eq!(self.lowers[0], (0, 0));
        out.into_iter().collect()
    }
}

/// Writes entries in index order into segment blobs of at most the configured size.
pub(crate) struct SegmentWriter<X: Storage> {
    context: X,
    partition: String,
    page_cache: CacheRef,
    write_buffer: usize,
    per_page: usize,
    pad: usize,
    /// The most entries in one blob.
    cap: u64,
    next_blob: u64,
    /// The blob being written, once its first bytes have been appended.
    blob: Option<([u8; 8], Writer<X::Blob>)>,
    /// Entries pushed to the blob being written.
    entries: u64,
    /// Entries pushed to its last page.
    in_page: usize,
    fences: Vec<Entry>,
    counts: Vec<u16>,
    /// The word of the last entry pushed.
    last: u64,
    /// Bytes pushed and not yet appended.
    chunk: Vec<u8>,
    done: Vec<Base<X::Blob>>,
    /// Microseconds spent appending to blobs and creating them.
    writing: u64,
    opening: u64,
}

impl<X: Storage + Clock> SegmentWriter<X> {
    /// Creates a writer that owns `context` and names its blobs from `next_blob`.
    pub(crate) fn new<T>(context: X, cfg: &Config<T>, next_blob: u64) -> Self {
        let page_size = usize::from(cfg.page_cache.page_size().get());
        let per_page = page_size / ENTRY;
        Self {
            context,
            partition: cfg.partition.clone(),
            page_cache: cfg.page_cache.clone(),
            write_buffer: cfg.write_buffer.get(),
            per_page,
            pad: page_size - per_page * ENTRY,
            cap: cfg.segment_entries.get() as u64,
            next_blob,
            blob: None,
            entries: 0,
            in_page: 0,
            fences: Vec::new(),
            counts: Vec::new(),
            last: 0,
            chunk: Vec::new(),
            done: Vec::new(),
            writing: 0,
            opening: 0,
        }
    }

    /// Appends `entries`, which must ascend and order after every entry pushed before them.
    /// Waits only when enough bytes have gathered to write or a blob is full.
    pub(crate) async fn push_all(&mut self, mut entries: &[Entry]) -> Result<(), Error> {
        while !entries.is_empty() {
            // Take the entries that fit in both the page and the blob being filled.
            let room = (self.per_page - self.in_page).min((self.cap - self.entries) as usize);
            let (run, rest) = entries.split_at(room.min(entries.len()));
            entries = rest;
            if self.in_page == 0 {
                self.fences.push(run[0]);
                self.counts.push(0);
            }
            for (word, value) in run {
                self.chunk.extend_from_slice(&word.to_be_bytes());
                self.chunk.extend_from_slice(&value.to_be_bytes());
            }
            self.last = run[run.len() - 1].0;
            *self.counts.last_mut().expect("page exists") += run.len() as u16;
            self.entries += run.len() as u64;
            self.in_page += run.len();
            let full = self.entries == self.cap;
            if self.in_page == self.per_page {
                self.in_page = 0;

                // Pages hold whole entries, so the bytes left in a full page are padding. The
                // last page of a blob needs none.
                if !full {
                    self.chunk.resize(self.chunk.len() + self.pad, 0);
                }
            }
            if full {
                self.close().await?;
            } else if self.chunk.len() >= WRITE_CHUNK {
                self.flush().await?;
            }
        }
        Ok(())
    }

    /// Appends the bytes pushed so far to the blob being written, creating it first if needed.
    async fn flush(&mut self) -> Result<(), Error> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        let before = self.context.current();
        let (name, writer) = match self.blob.take() {
            Some(open) => open,
            None => {
                let name = self.next_blob.to_be_bytes();
                self.next_blob += 1;
                let (blob, size) = self.context.open(&self.partition, &name).await?;
                if size != 0 {
                    return Err(Error::BlobCorrupt(
                        self.partition.clone(),
                        commonware_formatting::hex(&name),
                        "index blob is not empty on creation".into(),
                    ));
                }
                let writer =
                    Writer::new(blob, 0, self.write_buffer, self.page_cache.clone()).await?;
                self.opening += micros(before, self.context.current());
                (name, writer)
            }
        };
        let before = self.context.current();
        let (writer, _) = writer.append(&self.chunk).await?;
        self.writing += micros(before, self.context.current());
        self.blob = Some((name, writer));
        self.chunk.clear();
        Ok(())
    }

    /// Finishes the blob being written, if anything was pushed to it.
    async fn close(&mut self) -> Result<(), Error> {
        self.flush().await?;
        let Some((name, writer)) = self.blob.take() else {
            return Ok(());
        };

        // The blob is never synced. The read handle keeps it open, and the writer is dropped.
        let before = self.context.current();
        let (_, blob) = writer.snapshot().await?;
        self.writing += micros(before, self.context.current());
        let fences = core::mem::take(&mut self.fences);
        self.done.push(Base {
            id: 0,
            name,
            blob,
            entries: self.entries,
            live: self.entries,
            span: (fences[0].0, fences[fences.len() - 1].0),
            last: self.last,
            fences,
            counts: core::mem::take(&mut self.counts),
        });
        self.entries = 0;
        self.in_page = 0;
        Ok(())
    }

    /// Finishes the last blob and returns the bases in order, the next unused blob name, and
    /// the microseconds spent appending to blobs and creating them.
    #[allow(clippy::type_complexity)]
    pub(crate) async fn finish(mut self) -> Result<(Vec<Base<X::Blob>>, u64, (u64, u64)), Error> {
        self.close().await?;
        Ok((self.done, self.next_blob, (self.writing, self.opening)))
    }
}

/// The cursor type of an [Index], which has no cursors.
pub struct NoCursor<V>(PhantomData<V>);

impl<V: Send + Sync> Cursor for NoCursor<V> {
    type Value = V;

    fn next(&mut self) -> Option<&Self::Value> {
        unreachable!("disk index has no cursors")
    }

    fn insert(&mut self, _: Self::Value) {
        unreachable!("disk index has no cursors")
    }

    fn delete(&mut self) {
        unreachable!("disk index has no cursors")
    }

    fn update(&mut self, _: Self::Value) {
        unreachable!("disk index has no cursors")
    }
}

impl<X, T, V> Unordered for Index<X, T, V>
where
    X: Storage + Metrics + Clock,
    T: Translator<Key: Word>,
    V: Value,
{
    type Value = V;
    type Cursor<'a>
        = NoCursor<V>
    where
        Self: 'a;

    const LOOKUP_WARMS_UPDATE: bool = false;
    const ON_DISK: bool = true;

    #[allow(unreachable_code)]
    fn get<'a>(&'a self, _: &[u8]) -> impl Iterator<Item = &'a Self::Value> + Send + 'a {
        panic!("disk index lookups go through lookup_many");
        core::iter::empty()
    }

    fn get_mut<'a>(&'a mut self, _: &[u8]) -> Option<Self::Cursor<'a>> {
        panic!("disk index has no cursors")
    }

    fn get_mut_or_insert<'a>(&'a mut self, _: &[u8], _: Self::Value) -> Option<Self::Cursor<'a>> {
        panic!("disk index has no cursors")
    }

    fn insert(&mut self, key: &[u8], value: Self::Value) {
        self.change(self.word(key), Change::Insert(value.to_u64()));
    }

    fn insert_and_retain(&mut self, _: &[u8], _: Self::Value, _: impl FnMut(&Self::Value) -> bool) {
        panic!("disk index has no cursors")
    }

    fn remove(&mut self, _: &[u8]) {
        panic!("disk index removes known values only")
    }

    fn lookup_ready<K: AsRef<[u8]>>(
        &self,
        keys: &[K],
        live: &impl Liveness<Self::Value>,
        mut visit: impl FnMut(usize, &Self::Value),
        missed: &mut Vec<usize>,
    ) {
        self.stats.lookups.inc_by(keys.len() as u64);
        let mut page = vec![0u8; self.per_page * ENTRY];
        let mut source = Source::Cache(&mut page);
        let mut found = Vec::new();
        live.scan(|is_live| {
            let is_live = |value: u64| is_live(&V::from_u64(value));
            for (key_idx, key) in keys.iter().enumerate() {
                found.clear();
                if self.word_values(self.word(key.as_ref()), &mut source, &is_live, &mut found) {
                    for &value in &found {
                        visit(key_idx, &V::from_u64(value));
                    }
                } else {
                    missed.push(key_idx);
                }
            }
        });
    }

    fn lookup_many<K: AsRef<[u8]> + Sync>(
        &self,
        keys: &[K],
        live: &impl Liveness<Self::Value>,
        mut visit: impl FnMut(usize, &Self::Value) + Send,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        async move {
            // Answer what the page cache can, then read the pages of the keys left over.
            let mut missed = Vec::new();
            self.lookup_ready(keys, live, &mut visit, &mut missed);
            if missed.is_empty() {
                return Ok(());
            }
            self.stats.lookup_waits.inc_by(missed.len() as u64);
            let words: Vec<u64> = missed
                .iter()
                .map(|&key_idx| self.word(keys[key_idx].as_ref()))
                .collect();
            let mut wanted = Vec::with_capacity(words.len());
            for &word in &words {
                self.want_word(word, &mut wanted);
            }
            let mut pages = Pages::default();
            self.load(&mut wanted, &mut pages).await?;
            let mut source = Source::Loaded(&pages);
            let mut found = Vec::new();
            live.scan(|is_live| {
                let is_live = |value: u64| is_live(&V::from_u64(value));
                for (&key_idx, &word) in missed.iter().zip(&words) {
                    found.clear();
                    self.word_values(word, &mut source, &is_live, &mut found);
                    for &value in &found {
                        visit(key_idx, &V::from_u64(value));
                    }
                }
            });
            Ok(())
        }
    }

    fn replace(&mut self, key: &[u8], old: &Self::Value, new: Self::Value)
    where
        Self::Value: PartialEq,
    {
        let (old, new) = (old.to_u64(), new.to_u64());
        self.change(self.word(key), Change::Replace { old, new });
    }

    fn remove_value(&mut self, key: &[u8], old: &Self::Value)
    where
        Self::Value: PartialEq,
    {
        self.change(self.word(key), Change::Remove(old.to_u64()));
    }

    fn update_many<K: AsRef<[u8]> + Sync>(
        &mut self,
        changes: &[(K, Change<Self::Value>)],
        strategy: &impl Strategy,
    ) where
        Self::Value: Clone + PartialEq,
    {
        let started = self.context.current();
        let words: Vec<u64> = changes
            .iter()
            .map(|(key, _)| self.word(key.as_ref()))
            .collect();
        assert!(words.is_sorted(), "keys must ascend");
        let stored = |at: usize| match changes[at].1 {
            Change::Insert(new) => Change::Insert(new.to_u64()),
            Change::Replace { old, new } => Change::Replace {
                old: old.to_u64(),
                new: new.to_u64(),
            },
            Change::Remove(old) => Change::Remove(old.to_u64()),
        };

        // Words ascend and segments own ranges of them, so each batch of changes gets the
        // segments its words fall in and the batches run apart.
        let (lowers, segments) = (&self.lowers, &mut self.segments);
        let mut held = Vec::new();
        let mut parts = 0;
        let grown: isize = strategy
            .run_batches(changes.len(), UPDATE_BATCH, 1, |batches| {
                batches.map_collect_vec(
                    |ranges| {
                        parts = ranges.len();
                        let mut runs = Vec::with_capacity(ranges.len());
                        let (mut lowers, mut segments) = (&lowers[..], &mut segments[..]);
                        let mut start = 0;
                        for wanted in ranges.iter().skip(1).map(|range| range.start) {
                            // Cut at the segment that owns the wanted change's word, unless the
                            // changes before it lie in that segment too.
                            let cut = if wanted > start {
                                owner(lowers, (words[wanted], 0))
                            } else {
                                0
                            };
                            if cut == 0 {
                                let none = Run {
                                    lowers: &[],
                                    segments: &mut [],
                                };
                                runs.push((none, start..start));
                                continue;
                            }

                            // The word that starts a segment may have entries in the segment
                            // before it, so its changes are held until the batches are done.
                            let first = lowers[cut].0;
                            let end = start + words[start..].partition_point(|word| *word < first);
                            let next = end + words[end..].partition_point(|word| *word == first);
                            held.extend(end..next);
                            let (run_lowers, rest_lowers) = lowers.split_at(cut);
                            let (run_segments, rest_segments) = segments.split_at_mut(cut);
                            let run = Run {
                                lowers: run_lowers,
                                segments: run_segments,
                            };
                            runs.push((run, start..end));
                            (lowers, segments, start) = (rest_lowers, rest_segments, next);
                        }
                        runs.push((Run { lowers, segments }, start..changes.len()));
                        runs
                    },
                    |(mut run, range)| {
                        range
                            .map(|at| run.apply(words[at], stored(at)))
                            .sum::<isize>()
                    },
                )
            })
            .into_iter()
            .sum();
        self.delta_len = self
            .delta_len
            .checked_add_signed(grown)
            .expect("delta holds its entries");
        for at in held {
            self.change(words[at], stored(at));
        }
        self.stats.updates.inc();
        self.stats.update_parts.inc_by(parts as u64);
        self.stats
            .update_time
            .inc_by(micros(started, self.context.current()));
    }

    fn reserve(
        mut self,
        additions: usize,
        live: &impl Liveness<Self::Value>,
        strategy: &impl Strategy,
    ) -> impl Future<Output = Result<Self, Error>> + Send {
        async move {
            self.reclaim().await?;
            let budget = self.cfg.delta_entries.get();
            while self.delta_len + additions > budget {
                // Rewrite the segment with the most additions. With none left, the batch is
                // larger than the budget and is admitted as is.
                let Some((position, _)) = self
                    .segments
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| !s.delta.is_empty())
                    .max_by_key(|(_, s)| s.delta.len())
                else {
                    break;
                };
                self.rebase(position, live, strategy).await?;
            }
            let _ = self.stats.delta.try_set(self.delta_len);
            let _ = self.stats.segments.try_set(self.segments.len());
            Ok(self)
        }
    }

    #[cfg(test)]
    fn keys(&self) -> usize {
        panic!("disk index does not count keys")
    }

    #[cfg(test)]
    fn items(&self) -> usize {
        let based: u64 = self
            .segments
            .iter()
            .filter_map(|s| s.base.as_ref())
            .map(|base| base.live)
            .sum();
        based as usize + self.delta_len
    }

    #[cfg(test)]
    fn pruned(&self) -> usize {
        0
    }
}

impl<X, T, V> Ordered for Index<X, T, V>
where
    X: Storage + Metrics + Clock,
    T: Translator<Key: Word>,
    V: Value,
{
    #[allow(unreachable_code)]
    fn prev_translated_key<'a>(
        &'a self,
        _: &[u8],
    ) -> Option<(impl Iterator<Item = &'a Self::Value> + Send + 'a, bool)> {
        panic!("disk index lookups go through lookup_prev_many");
        Some((core::iter::empty(), false))
    }

    #[allow(unreachable_code)]
    fn next_translated_key<'a>(
        &'a self,
        _: &[u8],
    ) -> Option<(impl Iterator<Item = &'a Self::Value> + Send + 'a, bool)> {
        panic!("disk index does not scan forward");
        Some((core::iter::empty(), false))
    }

    #[allow(unreachable_code)]
    fn first_translated_key<'a>(
        &'a self,
    ) -> Option<impl Iterator<Item = &'a Self::Value> + Send + 'a> {
        panic!("disk index does not scan forward");
        Some(core::iter::empty())
    }

    #[allow(unreachable_code)]
    fn last_translated_key<'a>(
        &'a self,
    ) -> Option<impl Iterator<Item = &'a Self::Value> + Send + 'a> {
        panic!("disk index does not scan forward");
        Some(core::iter::empty())
    }

    fn lookup_prev_ready<K: AsRef<[u8]>>(
        &self,
        keys: &[K],
        live: &impl Liveness<Self::Value>,
        mut visit: impl FnMut(usize, &Self::Value, bool),
        missed: &mut Vec<usize>,
    ) {
        self.stats.prev_lookups.inc_by(keys.len() as u64);
        let mut page = vec![0u8; self.per_page * ENTRY];
        let mut found = Vec::new();
        live.scan(|is_live| {
            let is_live = |value: u64| is_live(&V::from_u64(value));
            for (key_idx, key) in keys.iter().enumerate() {
                found.clear();
                let word = self.word(key.as_ref());
                let prev = self.prev_ready(word, &mut page, &is_live);
                let mut source = Source::Cache(&mut page);
                match prev {
                    Some(prev) if self.word_values(prev, &mut source, &is_live, &mut found) => {
                        for &value in &found {
                            visit(key_idx, &V::from_u64(value), false);
                        }
                    }
                    _ => missed.push(key_idx),
                }
            }
        });
    }

    fn lookup_prev_many<K: AsRef<[u8]> + Sync>(
        &self,
        keys: &[K],
        live: &impl Liveness<Self::Value>,
        mut visit: impl FnMut(usize, &Self::Value, bool) + Send,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        async move {
            // Answer what the deltas and cached pages settle, then walk for the keys left over.
            let mut missed = Vec::new();
            self.lookup_prev_ready(keys, live, &mut visit, &mut missed);
            if missed.is_empty() {
                return Ok(());
            }
            self.stats.prev_waits.inc_by(missed.len() as u64);
            let words: Vec<u64> = missed
                .iter()
                .map(|&key_idx| self.word(keys[key_idx].as_ref()))
                .collect();

            // The predecessor is usually in the page that would hold the key, so read those
            // pages together first.
            let mut wanted = Vec::with_capacity(words.len());
            for &word in &words {
                self.want_word(word, &mut wanted);
            }
            let mut pages = Pages::default();
            self.load(&mut wanted, &mut pages).await?;

            let mut resolved: BTreeMap<u64, Option<(u64, bool)>> = BTreeMap::new();
            let mut found = Vec::new();
            for (&key_idx, &word) in missed.iter().zip(&words) {
                let prev = match resolved.get(&word) {
                    Some(prev) => *prev,
                    None => {
                        let prev = match self.word_below((word, 0), live, &mut pages).await? {
                            Some(prev) => Some((prev, false)),
                            None => self
                                .word_below((u64::MAX, u64::MAX), live, &mut pages)
                                .await?
                                .map(|last| (last, true)),
                        };
                        resolved.insert(word, prev);
                        prev
                    }
                };
                let Some((prev, wrapped)) = prev else {
                    continue;
                };
                self.want_word(prev, &mut wanted);
                self.load(&mut wanted, &mut pages).await?;
                found.clear();
                live.scan(|is_live| {
                    let is_live = |value: u64| is_live(&V::from_u64(value));
                    self.word_values(prev, &mut Source::Loaded(&pages), &is_live, &mut found);
                });
                for &value in &found {
                    visit(key_idx, &V::from_u64(value), wrapped);
                }
            }
            Ok(())
        }
    }
}

impl<X, T, V> Factory<X> for Index<X, T, V>
where
    X: Storage + Metrics + Clock,
    T: Translator<Key: Word>,
    V: Value,
{
    type Translator = Config<T>;

    fn new(context: X, cfg: Self::Translator) -> Self {
        Self::init(context, cfg)
    }
}

/// The segments one task of a build fills: those of a contiguous range of partitions.
pub struct BuildRange<X: Storage, T, V> {
    translator: T,
    writer: Option<SegmentWriter<X>>,
    /// The entries loaded and not yet written.
    entries: Vec<Entry>,
    bases: Vec<Base<X::Blob>>,
    _value: PhantomData<V>,
}

impl<X, T, V> PartitionRange for BuildRange<X, T, V>
where
    X: Storage + Clock,
    T: Translator<Key: Word>,
    V: Value,
{
    type Value = V;

    fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], Self::Value)>) {
        self.entries.reserve(entries.len());
        for (key, value) in entries {
            let word = self.translator.transform(key).word();
            self.entries.push((word, value.to_u64()));
        }
    }

    fn seal(&mut self) -> impl Future<Output = Result<(), Error>> + Send {
        async move {
            let Some(mut writer) = self.writer.take() else {
                assert!(self.entries.is_empty(), "range loaded after it was sealed");
                return Ok(());
            };

            // Keys arrive in key order, which is the order of their words except among keys
            // that share one.
            let mut entries = core::mem::take(&mut self.entries);
            entries.sort_unstable();
            writer.push_all(&entries).await?;
            (self.bases, _, _) = writer.finish().await?;
            Ok(())
        }
    }
}

impl<X, T, V> Partitioned for Index<X, T, V>
where
    X: Storage + Metrics + Clock,
    T: Translator<Key: Word> + Default,
    V: Value,
{
    type Range = BuildRange<X, T, V>;

    fn partition_count(&self) -> usize {
        1 << PARTITION_BITS
    }

    fn partition_of(key: &[u8]) -> usize {
        // Partitions follow the order of the index, which is the order of words.
        (T::default().transform(key).word() >> (u64::BITS - PARTITION_BITS)) as usize
    }

    fn new_range(&self, offset: usize, _count: usize) -> Self::Range {
        // Ranges name their blobs from disjoint ranges, all below those of rewrites.
        let context = self.context.child("build").with_attribute("range", offset);
        BuildRange {
            translator: self.cfg.translator.clone(),
            writer: Some(SegmentWriter::new(
                context,
                &self.cfg,
                (offset as u64) << 32,
            )),
            entries: Vec::new(),
            bases: Vec::new(),
            _value: PhantomData,
        }
    }

    fn install_range(&mut self, range: Self::Range) {
        assert!(
            range.writer.is_none(),
            "range installed before it was sealed"
        );
        assert_eq!(self.delta_len, 0, "range installed into an index in use");

        // Ranges arrive in any order, so order every base by its own first entry. The first
        // segment's lower bound is not that entry, so the bounds are rebuilt from the bases.
        let mut bases: Vec<_> = self
            .segments
            .drain(..)
            .filter_map(|segment| segment.base)
            .chain(range.bases)
            .collect();
        bases.sort_unstable_by_key(|base| base.fences[0]);
        self.lowers = bases.iter().map(|base| base.fences[0]).collect();
        self.segments = bases.into_iter().map(Segment::of).collect();
        for position in 0..self.segments.len() {
            let segment = &mut self.segments[position];
            if let Some(base) = segment.base.as_mut().filter(|base| base.id == 0) {
                self.last_base = self.last_base.checked_add(1).expect("too many bases");
                base.id = self.last_base;
            }
        }
        if self.segments.is_empty() {
            self.lowers.push((0, 0));
            self.segments.push(Segment::empty());
        }
        self.lowers[0] = (0, 0);
    }

    fn prepare(&mut self) -> impl Future<Output = Result<(), Error>> + Send {
        // Files left by an earlier instance are never read.
        self.clear()
    }
}

#[cfg(test)]
mod tests;
