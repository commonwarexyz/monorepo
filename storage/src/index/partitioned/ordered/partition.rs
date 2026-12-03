//! Storage for a single partition of a partitioned index.
//!
//! A partition holds the values for all translated keys that share a key prefix, stored as sorted
//! struct-of-arrays: one allocation holding the keys in ascending order followed by their values.
//! Storing keys and values contiguously (rather than in a per-entry map node) is what makes the
//! partitioned index memory-efficient at scale.
//!
//! Multiple values for the same translated key (collisions, or repeated inserts) form a contiguous
//! run of equal keys. Collisions are rare for well-distributed translated keys, so most runs have
//! length one. The index's insertion path appends new values to the end of an existing run.
//!
//! An index holds up to `2^24` partitions, most of them small, so the partition itself is a
//! 16-byte entry whose all-zero bytes are the empty partition. A table of empty partitions is
//! then a zeroed allocation ([Partition::new_table]), which the OS maps lazily instead of the
//! table being written entry by entry.

use super::SPILL_THRESHOLD;
use commonware_utils::prefetch;
use std::{
    alloc::{self, Layout},
    marker::PhantomData,
    mem,
    ops::Range,
    ptr::{self, NonNull},
    slice,
};

/// The panic message when a partition would exceed its entry limit.
const TOO_MANY_ENTRIES: &str = "a partition holds at most u32::MAX entries";

/// Capacity of a partition's first allocation when it grows one entry at a time. Most partitions
/// hold only a few entries. This is the first capacity a `Vec` of small elements takes, so a
/// partition grown by inserts has as many slots as a pair of such `Vec`s would.
const MIN_CAPACITY: u32 = 4;

/// A single partition's values as sorted struct-of-arrays keyed by translated key.
///
/// The entry owns at most one allocation, holding `cap` key slots followed by `cap` value slots:
///
/// ```text
///   ptr
///    |
///    v
///    +-------+-----+-----------+---------+-------+-----+-----------+
///    | key 0 | ... | key cap-1 | padding | val 0 | ... | val cap-1 |
///    +-------+-----+-----------+---------+-------+-----+-----------+
///    |<-cap * size_of::<K>() ->|         ^
///                                        vals_offset(cap): the key bytes rounded up
///                                        to align_of::<V>()
/// ```
///
/// Invariants:
/// - `len <= cap`.
/// - `ptr` is `Some` exactly when [Self::layout] of `cap` has a nonzero size, and then points to
///   a live allocation from the global allocator with that layout. Otherwise nothing is allocated
///   and every slot is zero-sized (or `cap` is zero).
/// - Key and value slots `0..len` are initialized. Slots `len..cap` are not.
/// - Keys are `Copy` (every method that stores one requires it), so they never need dropping.
/// - The all-zero bytes (`None`, `0`, `0`) are a valid empty partition that owns nothing.
///
/// Keys `0..len` are in ascending order, but that order comes from the caller's `Ord` and the
/// unsafe code here never relies on it.
///
/// A partition holds at most `u32::MAX` entries, which keeps the entry at 16 bytes. An insert or
/// fill past that panics before changing the partition. The index spills a partition long before
/// this, but a caller-held cursor can append without spilling, so the limit is still enforced.
pub(super) struct Partition<K, V> {
    /// The allocation, or `None` if nothing is allocated.
    ptr: Option<NonNull<u8>>,
    /// The number of initialized entries.
    len: u32,
    /// The number of key slots and of value slots in the allocation.
    cap: u32,
    /// Marks ownership of `K`s and `V`s. The partition is covariant in both, like `Vec`. Drop
    /// check treats them as dropped with the partition. `Vec` relaxes that with the unstable
    /// `may_dangle`, so here `K` and `V` must strictly outlive the partition, which is stricter
    /// than `Vec` and never weaker.
    _owns: PhantomData<(K, V)>,
}

// SAFETY: A partition owns its keys and values exclusively and shares nothing with other
// partitions, so sending it sends them, as for a `Vec<K>` and a `Vec<V>`.
unsafe impl<K: Send, V: Send> Send for Partition<K, V> {}

// SAFETY: A shared partition only hands out `&K` and `&V` and has no interior mutability, so
// sharing it shares them, as for a `Vec<K>` and a `Vec<V>`.
unsafe impl<K: Sync, V: Sync> Sync for Partition<K, V> {}

// Nothing points into the entry itself, so moving it is always fine, as for `Vec`.
impl<K, V> Unpin for Partition<K, V> {}

// The entry is a pointer and two `u32` counts with no padding, all-zero bytes are an empty
// entry, and the counts widen to `usize` losslessly.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Partition<u64, u64>>() == 16);
const _: () = Partition::<u64, u64>::ZEROED_IS_EMPTY;
const _: () = assert!(size_of::<u32>() <= size_of::<usize>());

impl<K, V> Default for Partition<K, V> {
    fn default() -> Self {
        Self {
            ptr: None,
            len: 0,
            cap: 0,
            _owns: PhantomData,
        }
    }
}

impl<K, V> Drop for Partition<K, V> {
    fn drop(&mut self) {
        /// Frees the allocation when dropped, including while a value's destructor unwinds.
        struct Free<'a, K, V>(&'a mut Partition<K, V>);

        impl<K, V> Drop for Free<'_, K, V> {
            fn drop(&mut self) {
                if self.0.ptr.is_some() {
                    self.0.set_capacity(0);
                }
            }
        }

        // `truncate` sets the length to zero before dropping any value, so the guard always
        // frees an allocation with no live entries.
        let free = Free(self);
        free.0.truncate(0);
    }
}

impl<K, V> Partition<K, V> {
    /// Fails to compile unless all-zero bytes are an empty partition. Evaluating `mem::zeroed` at
    /// compile time rejects a type with a field that may not be zero (such as `NonNull` or a
    /// reference), and the assertion checks that zero reads as empty.
    const ZEROED_IS_EMPTY: () = {
        // SAFETY: Every field is valid when zeroed. `Option<NonNull<u8>>` is guaranteed to
        // represent `None` as zero, the counts are integers, and `PhantomData` has no bytes.
        let zeroed: Self = unsafe { mem::zeroed() };
        assert!(zeroed.ptr.is_none() && zeroed.len == 0 && zeroed.cap == 0);
        mem::forget(zeroed);
    };

    /// A table of `count` empty partitions in zeroed memory. A large zeroed allocation comes
    /// from fresh OS pages that are not touched until a partition in them is written. Panics if
    /// the table size overflows `isize::MAX`, and calls [alloc::handle_alloc_error] if the
    /// allocation fails.
    pub(super) fn new_table(count: usize) -> Box<[Self]> {
        let () = Self::ZEROED_IS_EMPTY;
        let table = Box::<[Self]>::new_zeroed_slice(count);
        // SAFETY: All-zero bytes are an empty partition (`ZEROED_IS_EMPTY`).
        unsafe { table.assume_init() }
    }

    /// The number of stored entries (values, counting collisions).
    pub(super) const fn len(&self) -> usize {
        self.len as usize
    }

    /// The number of entries the allocation has room for.
    const fn cap(&self) -> usize {
        self.cap as usize
    }

    /// Whether the entry is all zero: empty with nothing allocated.
    pub(super) const fn is_zeroed(&self) -> bool {
        self.ptr.is_none() && self.len == 0 && self.cap == 0
    }

    /// The layout of an allocation of `cap` entries and the byte offset of its values. Panics if
    /// the size overflows `isize::MAX`.
    fn layout(cap: usize) -> (Layout, usize) {
        let (layout, offset) = Layout::array::<K>(cap)
            .and_then(|keys| keys.extend(Layout::array::<V>(cap)?))
            .expect("partition capacity overflow");
        debug_assert_eq!(offset, Self::vals_offset(cap));
        (layout, offset)
    }

    /// The byte offset of the values in an allocation of `cap` entries, as [Self::layout]
    /// computes it but without overflow checks. Only call it for the `cap` of a live allocation,
    /// whose layout was checked.
    const fn vals_offset(cap: usize) -> usize {
        (cap * size_of::<K>()).next_multiple_of(align_of::<V>())
    }

    /// The first key slot. Dangling but aligned when nothing is allocated.
    fn keys_ptr(&self) -> *mut K {
        self.ptr.map_or(NonNull::dangling(), NonNull::cast).as_ptr()
    }

    /// The first value slot. Dangling but aligned when nothing is allocated.
    fn vals_ptr(&self) -> *mut V {
        match self.ptr {
            // SAFETY: The allocation has `layout(cap)`, so `vals_offset(cap)` is within it or one
            // past its end, and that address is aligned for `V`.
            Some(ptr) => unsafe { ptr.as_ptr().add(Self::vals_offset(self.cap())) }.cast(),
            None => NonNull::dangling().as_ptr(),
        }
    }

    /// The keys in order.
    fn keys(&self) -> &[K] {
        // SAFETY: `keys_ptr` is non-null and aligned for `K`, and key slots `0..len` are
        // initialized in one allocation (or zero-sized when nothing is allocated).
        unsafe { slice::from_raw_parts(self.keys_ptr(), self.len()) }
    }

    /// The values, aligned with [Self::keys].
    fn vals(&self) -> &[V] {
        // SAFETY: As in `keys`, for the value slots.
        unsafe { slice::from_raw_parts(self.vals_ptr(), self.len()) }
    }

    /// The keys and values, mutably.
    fn slices_mut(&mut self) -> (&mut [K], &mut [V]) {
        // SAFETY: As in `keys` and `vals`. The key slots end at or before `vals_offset(cap)`,
        // where the value slots begin, so the slices do not overlap. `&mut self` makes them
        // exclusive.
        unsafe {
            (
                slice::from_raw_parts_mut(self.keys_ptr(), self.len()),
                slice::from_raw_parts_mut(self.vals_ptr(), self.len()),
            )
        }
    }

    /// Move the entries into a new allocation of exactly `new_cap` entries and free the old one.
    /// A zero `new_cap` frees the allocation of an empty partition. Panics, before changing
    /// anything, if `new_cap` is below the length or above `u32::MAX`, or the allocation size
    /// overflows.
    fn set_capacity(&mut self, new_cap: usize) {
        let len = self.len();
        assert!(new_cap >= len, "partition capacity below its length");
        let cap = u32::try_from(new_cap).expect(TOO_MANY_ENTRIES);
        let (layout, offset) = Self::layout(new_cap);
        let new_ptr = (layout.size() != 0).then(|| {
            // SAFETY: `layout` has a nonzero size.
            let ptr = unsafe { alloc::alloc(layout) };
            NonNull::new(ptr).unwrap_or_else(|| alloc::handle_alloc_error(layout))
        });
        if let Some(dst) = new_ptr {
            // SAFETY: The new allocation has `layout(new_cap)`, so it holds `new_cap >= len` key
            // slots at its start and as many value slots at `offset`, each aligned. The source
            // slots `0..len` are initialized and lie in the old allocation (or are zero-sized),
            // so the copies do not overlap. The entries now live only in the new allocation.
            unsafe {
                ptr::copy_nonoverlapping(self.keys_ptr(), dst.as_ptr().cast::<K>(), len);
                ptr::copy_nonoverlapping(
                    self.vals_ptr(),
                    dst.as_ptr().add(offset).cast::<V>(),
                    len,
                );
            }
        }
        let old_ptr = mem::replace(&mut self.ptr, new_ptr);
        let old_cap = mem::replace(&mut self.cap, cap) as usize;
        if let Some(old) = old_ptr {
            // SAFETY: `old` was allocated with `layout(old_cap)`, and its entries were moved out
            // above, so freeing it drops nothing.
            unsafe { alloc::dealloc(old.as_ptr(), Self::layout(old_cap).0) };
        }
    }

    /// Drop the entries from `new_len` on (a no-op if there are none). The length shrinks before
    /// any value is dropped, so a panicking `V::drop` can leak values but never drop one twice.
    fn truncate(&mut self, new_len: usize) {
        let Some(count) = self.len().checked_sub(new_len).filter(|&c| c > 0) else {
            return;
        };
        self.len = new_len as u32;
        // SAFETY: Value slots `new_len..new_len + count` were initialized and are now past `len`,
        // so this drops each of them exactly once. Keys are `Copy` and need no drop.
        unsafe {
            ptr::drop_in_place(ptr::slice_from_raw_parts_mut(
                self.vals_ptr().add(new_len),
                count,
            ));
        }
    }
}

impl<K: Ord + Copy, V> Partition<K, V> {
    /// Whether the partition holds no entries.
    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Make room for `additional` more entries, growing to exactly that many if needed.
    fn reserve_exact(&mut self, additional: usize) {
        let needed = u32::try_from(additional)
            .ok()
            .and_then(|additional| self.len.checked_add(additional))
            .expect(TOO_MANY_ENTRIES);
        if needed > self.cap {
            self.set_capacity(needed as usize);
        }
    }

    /// Make room for one more entry, at least doubling the capacity when it grows so a run of
    /// inserts costs amortized O(1) reallocations.
    fn reserve_one(&mut self) {
        if self.len < self.cap {
            return;
        }
        let needed = self.len.checked_add(1).expect(TOO_MANY_ENTRIES);
        let new_cap = needed.max(self.cap.saturating_mul(2)).max(MIN_CAPACITY);
        self.set_capacity(new_cap as usize);
    }

    /// Append an entry. The caller keeps the keys sorted.
    fn push(&mut self, key: K, value: V) {
        self.reserve_one();
        let len = self.len();
        // SAFETY: `len < cap` after reserving, so slot `len` of each array is in the allocation
        // (or zero-sized) and uninitialized.
        unsafe {
            self.keys_ptr().add(len).write(key);
            self.vals_ptr().add(len).write(value);
        }
        self.len += 1;
    }

    /// Remove the last entry, returning its value.
    fn pop(&mut self) -> Option<V> {
        let last = self.len().checked_sub(1)?;
        self.len -= 1;
        // SAFETY: Value slot `last` was initialized and is now past `len`, so this moves its
        // value out exactly once.
        Some(unsafe { self.vals_ptr().add(last).read() })
    }

    /// Fill the partition, which must be empty, with `entries`. Entries are put in key order if
    /// they are not already, keeping those of equal keys in the order given. Returns the number
    /// of distinct keys. The partition grows to exactly the iterator's reported length (more if
    /// it yields more). If anything panics, the partition is left empty.
    pub(super) fn fill(&mut self, entries: impl ExactSizeIterator<Item = (K, V)>) -> usize {
        assert!(self.is_empty(), "fill target must be empty");

        // Build in a local partition that takes over any allocation the target owns. It replaces
        // the target only once sorted and counted, so a panic from the source, a comparison, or
        // growth drops what was built and leaves the target empty.
        let mut filled = mem::take(self);
        filled.reserve_exact(entries.len());
        for (key, value) in entries {
            filled.push(key, value);
        }
        let (keys, vals) = filled.slices_mut();
        if !keys.is_sorted() {
            // `order[i]` is the current position of the entry that belongs at position `i`.
            // Applying it in place walks each cycle once, swapping each entry into place and
            // marking its position done.
            let mut order: Vec<usize> = (0..keys.len()).collect();
            order.sort_by_key(|&i| keys[i]);
            for start in 0..order.len() {
                let mut cur = start;
                loop {
                    let src = mem::replace(&mut order[cur], cur);
                    if src == start {
                        break;
                    }
                    keys.swap(cur, src);
                    vals.swap(cur, src);
                    cur = src;
                }
            }
        }
        let keys = filled.keys();
        let distinct = keys
            .iter()
            .zip(keys.iter().skip(1))
            .filter(|(a, b)| a != b)
            .count()
            + usize::from(!keys.is_empty());
        *self = filled;
        distinct
    }

    /// Move every entry out of the partition, leaving it empty with nothing allocated, returning
    /// one `(key, values)` pair per run of equal keys, keyed by the run's first key, with its
    /// values in their current run order.
    pub(super) fn drain_runs(&mut self) -> Vec<(K, Vec<V>)> {
        // Drain a local partition, so `self` is already empty if a comparison panics. Runs leave
        // from the back, and dropping `drained` at the end frees the allocation.
        let mut drained = mem::take(self);
        let mut runs = Vec::new();
        while let Some(last) = drained.len().checked_sub(1) {
            let start = drained.run_ending_at(last).start;
            let key = drained.keys()[start];
            let mut run = Vec::with_capacity(drained.len() - start);
            while drained.len() > start {
                run.extend(drained.pop());
            }
            run.reverse();
            runs.push((key, run));
        }
        runs.reverse();
        runs
    }

    /// Index of the first entry whose key is `>= key` (the start of `key`'s run, or its insertion
    /// point if absent).
    fn lower_bound(&self, key: &K) -> usize {
        self.keys().partition_point(|k| k < key)
    }

    /// The half-open `[idx, end)` index range of the run of entries equal to `keys[idx]`, given
    /// that `idx` is known to be the run's start (scans forward only).
    fn run_starting_at(&self, idx: usize) -> Range<usize> {
        let keys = self.keys();
        let key = keys[idx];
        let mut end = idx + 1;
        while end < keys.len() && keys[end] == key {
            end += 1;
        }
        idx..end
    }

    /// The half-open `[start, idx + 1)` index range of the run of entries equal to `keys[idx]`,
    /// given that `idx` is known to be the run's end (scans backward only).
    fn run_ending_at(&self, idx: usize) -> Range<usize> {
        let keys = self.keys();
        let key = keys[idx];
        let mut start = idx;
        while start > 0 && keys[start - 1] == key {
            start -= 1;
        }
        start..idx + 1
    }

    /// The half-open `[start, end)` index range of the run of entries equal to `key` (empty if the
    /// key is absent).
    pub(super) fn run_range(&self, key: &K) -> Range<usize> {
        let keys = self.keys();
        let start = self.lower_bound(key);
        if keys.get(start) != Some(key) {
            return start..start;
        }
        let mut end = start + 1;
        while end < keys.len() && keys[end] == *key {
            end += 1;
        }
        start..end
    }

    /// The values associated with `key` in their current run order (empty if absent).
    pub(super) fn values(&self, key: &K) -> &[V] {
        &self.vals()[self.run_range(key)]
    }

    /// Prefetch every cache line of the partition's keys (see [prefetch::prefetch_lines]), up to
    /// the first `SPILL_THRESHOLD` of them. Only a caller-held cursor grows an array past that,
    /// until the partition's next mutation spills it.
    pub(super) fn prefetch_keys(&self) {
        prefetch::prefetch_lines(
            self.keys_ptr().cast_const(),
            self.len().min(SPILL_THRESHOLD),
            usize::MAX,
        );
    }

    /// The value at array index `idx`.
    pub(super) fn value_at(&self, idx: usize) -> &V {
        &self.vals()[idx]
    }

    /// Insert `(key, value)` at array index `idx`. The caller must pass an `idx` that keeps `keys`
    /// sorted (i.e. within or adjacent to `key`'s run).
    pub(super) fn insert_at(&mut self, idx: usize, key: K, value: V) {
        assert!(idx <= self.len(), "insert index out of bounds");
        self.push(key, value);
        let (keys, vals) = self.slices_mut();
        keys[idx..].rotate_right(1);
        vals[idx..].rotate_right(1);
    }

    /// Remove the entry at array index `idx`, returning its value.
    pub(super) fn remove(&mut self, idx: usize) -> V {
        assert!(idx < self.len(), "remove index out of bounds");
        let (keys, vals) = self.slices_mut();
        keys[idx..].rotate_left(1);
        vals[idx..].rotate_left(1);
        self.pop().expect("partition is not empty")
    }

    /// Remove every entry in the array range `range` (a whole key's run), dropping its values in
    /// order.
    pub(super) fn remove_run(&mut self, range: Range<usize>) {
        let len = self.len();
        assert!(
            range.start <= range.end && range.end <= len,
            "run out of bounds"
        );
        let (keys, vals) = self.slices_mut();
        keys[range.start..].rotate_left(range.len());
        vals[range.start..].rotate_left(range.len());
        self.truncate(len - range.len());
    }

    /// Overwrite the value at array index `idx`.
    pub(super) fn set(&mut self, idx: usize, value: V) {
        self.slices_mut().1[idx] = value;
    }

    /// The values of the lexicographically smallest key in their current run order (None if the
    /// partition is empty).
    pub(super) fn first_values(&self) -> Option<&[V]> {
        if self.is_empty() {
            return None;
        }
        Some(&self.vals()[self.run_starting_at(0)])
    }

    /// The values of the lexicographically largest key in their current run order (None if the
    /// partition is empty).
    pub(super) fn last_values(&self) -> Option<&[V]> {
        let last = self.len().checked_sub(1)?;
        Some(&self.vals()[self.run_ending_at(last)])
    }

    /// The values of the smallest key strictly greater than `key` in their current run order (None
    /// if no such key exists).
    pub(super) fn next_values_after(&self, key: &K) -> Option<&[V]> {
        let idx = self.keys().partition_point(|k| *k <= *key);
        if idx >= self.len() {
            return None;
        }
        Some(&self.vals()[self.run_starting_at(idx)])
    }

    /// The values of the largest key strictly less than `key` in their current run order (None if
    /// no such key exists).
    pub(super) fn prev_values_before(&self, key: &K) -> Option<&[V]> {
        let prev = self.lower_bound(key).checked_sub(1)?;
        Some(&self.vals()[self.run_ending_at(prev)])
    }
}

#[cfg(test)]
#[commonware_macros::test_group("miri")]
mod tests {
    use super::*;
    use commonware_utils::test_rng;
    use rand::RngExt as _;
    use std::{
        any::Any,
        cell::{Cell, RefCell},
        cmp::Ordering,
        collections::BTreeMap,
        marker::PhantomPinned,
        panic::{self, AssertUnwindSafe},
        rc::Rc,
    };

    /// Append `value` to `key`'s run, keeping the arrays sorted. The production hot path instead
    /// reuses the run it already computed (`insert_at(run.end, ..)`) to avoid a second lookup; this
    /// helper keeps the tests concise.
    fn insert<K: Ord + Copy, V>(p: &mut Partition<K, V>, key: K, value: V) {
        let end = p.run_range(&key).end;
        p.insert_at(end, key, value);
    }

    /// The keys and values of a stable sort of `entries` by key, and the distinct key count.
    fn sorted_model<K: Ord + Copy, V: Clone>(entries: &[(K, V)]) -> (Vec<K>, Vec<V>, usize) {
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|(k, _)| *k);
        let mut distinct: Vec<K> = sorted.iter().map(|(k, _)| *k).collect();
        distinct.dedup();
        let (keys, vals) = sorted.into_iter().unzip();
        (keys, vals, distinct.len())
    }

    /// A value that counts its drops in a shared log, and panics on drop when its id is armed.
    struct Tracked {
        id: u32,
        drops: Rc<RefCell<BTreeMap<u32, usize>>>,
        armed: Rc<Cell<Option<u32>>>,
    }

    impl Drop for Tracked {
        fn drop(&mut self) {
            *self.drops.borrow_mut().entry(self.id).or_default() += 1;
            if self.armed.get() == Some(self.id) {
                panic!("drop of value {}", self.id);
            }
        }
    }

    /// A source of [Tracked] values sharing one drop log.
    #[derive(Default)]
    struct Tracker {
        drops: Rc<RefCell<BTreeMap<u32, usize>>>,
        armed: Rc<Cell<Option<u32>>>,
    }

    impl Tracker {
        fn value(&self, id: u32) -> Tracked {
            Tracked {
                id,
                drops: self.drops.clone(),
                armed: self.armed.clone(),
            }
        }

        /// Each id dropped so far, with its drop count.
        fn dropped(&self) -> Vec<(u32, usize)> {
            self.drops.borrow().iter().map(|(&id, &n)| (id, n)).collect()
        }
    }

    /// An iterator that reports `reported` as its exact length whatever it yields.
    struct Misreported<I> {
        inner: I,
        reported: usize,
    }

    impl<I: Iterator> Iterator for Misreported<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<I::Item> {
            self.inner.next()
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            (self.reported, Some(self.reported))
        }
    }

    impl<I: Iterator> ExactSizeIterator for Misreported<I> {}

    /// The message of a caught panic.
    fn panic_message(payload: Box<dyn Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

thread_local! {
        /// Drops of [ZstDrop] on this thread.
        static ZST_DROPS: Cell<usize> = const { Cell::new(0) };

        /// Comparisons of [Touchy] keys left before one panics, or `None` to never panic.
        static COMPARISONS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// A zero-sized value that counts its drops.
    struct ZstDrop;

    impl Drop for ZstDrop {
        fn drop(&mut self) {
            ZST_DROPS.set(ZST_DROPS.get() + 1);
        }
    }

    /// A key whose comparisons panic once [COMPARISONS_LEFT] runs out.
    #[derive(Clone, Copy, Debug)]
    struct Touchy(u16);

    impl PartialEq for Touchy {
        fn eq(&self, other: &Self) -> bool {
            self.cmp(other) == Ordering::Equal
        }
    }

    impl Eq for Touchy {}

    impl PartialOrd for Touchy {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for Touchy {
        fn cmp(&self, other: &Self) -> Ordering {
            if let Some(left) = COMPARISONS_LEFT.get() {
                assert!(left > 0, "comparison fails");
                COMPARISONS_LEFT.set(Some(left - 1));
            }
            self.0.cmp(&other.0)
        }
    }

    /// A key whose order ignores its tag, so equal keys can still be told apart.
    #[derive(Clone, Copy, Debug)]
    struct Tagged {
        key: u16,
        tag: u8,
    }

    impl PartialEq for Tagged {
        fn eq(&self, other: &Self) -> bool {
            self.key == other.key
        }
    }

    impl Eq for Tagged {}

    impl PartialOrd for Tagged {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for Tagged {
        fn cmp(&self, other: &Self) -> Ordering {
            self.key.cmp(&other.key)
        }
    }

    /// A key aligned beyond the values stored with it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(align(64))]
    struct WideKey(u8);

    /// A value aligned beyond the keys stored with it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(align(128))]
    struct WideValue(u8);

    #[test]
    fn test_partition_empty() {
        let p = Partition::<u16, u64>::default();
        assert_eq!(p.values(&5), &[] as &[u64]);
        assert_eq!(p.run_range(&5), 0..0);
        assert!(p.first_values().is_none());
        assert!(p.last_values().is_none());
        assert!(p.next_values_after(&5).is_none());
        assert!(p.prev_values_before(&5).is_none());
        p.prefetch_keys();
    }

    #[test]
    fn test_partition_fill() {
        // Keys already in order are kept as given.
        let mut p = Partition::<u16, u64>::default();
        assert_eq!(p.fill([(10, 1), (10, 2), (20, 3)].into_iter()), 2);
        assert_eq!(p.keys(), &[10, 10, 20]);
        assert_eq!(p.vals(), &[1, 2, 3]);

        // Keys out of order are sorted, and the values of equal keys keep their order.
        let mut p = Partition::<u16, u64>::default();
        assert_eq!(p.fill([(30, 1), (10, 2), (20, 3), (10, 4)].into_iter()), 3);
        assert_eq!(p.keys(), &[10, 10, 20, 30]);
        assert_eq!(p.vals(), &[2, 4, 3, 1]);

        let mut p = Partition::<u16, u64>::default();
        assert_eq!(p.fill(std::iter::empty()), 0);
        assert!(p.is_empty());
    }

    #[test]
    fn test_partition_sorted_insert() {
        let mut p = Partition::<u16, u64>::default();
        // Insert out of order; the arrays stay sorted by key.
        for (k, v) in [(30u16, 300u64), (10, 100), (20, 200)] {
            insert(&mut p, k, v);
        }
        assert_eq!(p.keys(), &[10, 20, 30]);
        assert_eq!(p.vals(), &[100, 200, 300]);
        assert_eq!(p.first_values(), Some(&[100u64] as &[u64]));
        assert_eq!(p.last_values(), Some(&[300u64] as &[u64]));
        assert_eq!(p.values(&20), &[200]);
        assert_eq!(p.values(&25), &[] as &[u64]);
    }

    #[test]
    fn test_partition_navigation() {
        let mut p = Partition::<u16, u64>::default();
        for (k, v) in [(10u16, 100u64), (20, 200), (20, 222), (30, 300)] {
            insert(&mut p, k, v);
        }
        // next strictly-greater key.
        assert_eq!(p.next_values_after(&5), Some(&[100u64] as &[u64]));
        assert_eq!(p.next_values_after(&10), Some(&[200u64, 222] as &[u64]));
        assert_eq!(p.next_values_after(&20), Some(&[300u64] as &[u64]));
        assert!(p.next_values_after(&30).is_none());
        // prev strictly-less key.
        assert!(p.prev_values_before(&10).is_none());
        assert_eq!(p.prev_values_before(&20), Some(&[100u64] as &[u64]));
        assert_eq!(p.prev_values_before(&25), Some(&[200u64, 222] as &[u64]));
        assert_eq!(p.prev_values_before(&999), Some(&[300u64] as &[u64]));
    }

    #[test]
    fn test_partition_collision_run_append_order() {
        let mut p = Partition::<u16, u64>::default();
        insert(&mut p, 10, 1);
        insert(&mut p, 20, 2);
        // Three values collide on key 10 and append within the run.
        insert(&mut p, 10, 11);
        insert(&mut p, 10, 111);
        assert_eq!(p.values(&10), &[1, 11, 111]);
        assert_eq!(p.values(&20), &[2]);
        // Keys remain sorted with the run adjacent.
        assert_eq!(p.keys(), &[10, 10, 10, 20]);
        assert_eq!(p.run_range(&10), 0..3);
        assert_eq!(p.run_range(&20), 3..4);
    }

    #[test]
    fn test_partition_remove_keeps_alignment() {
        let mut p = Partition::<u16, u64>::default();
        for (k, v) in [(10u16, 1u64), (10, 11), (20, 2)] {
            insert(&mut p, k, v);
        }
        // keys=[10,10,20] vals=[1,11,2]; remove the newer value of key 10 (index 1).
        let removed = p.remove(1);
        assert_eq!(removed, 11);
        assert_eq!(p.keys(), &[10, 20]);
        assert_eq!(p.vals(), &[1, 2]);
        assert_eq!(p.values(&10), &[1]);
    }

    #[test]
    fn test_partition_set() {
        let mut p = Partition::<u16, u64>::default();
        insert(&mut p, 10, 1);
        p.set(0, 99);
        assert_eq!(p.values(&10), &[99]);
    }

    #[test]
    fn test_partition_drain_runs() {
        let mut p = Partition::<u16, u64>::default();
        // Two runs: key 10 with three appended values, key 20 with one.
        for (k, v) in [(10u16, 1u64), (20, 2), (10, 11), (10, 111)] {
            insert(&mut p, k, v);
        }
        assert_eq!(p.len(), 4);
        let runs = p.drain_runs();
        // One pair per distinct key, ascending, preserving each run's order.
        assert_eq!(runs, vec![(10, vec![1, 11, 111]), (20, vec![2])]);
        // The partition is left empty with nothing allocated.
        assert!(p.is_empty());
        assert_eq!(p.len(), 0);
        assert!(p.ptr.is_none());
        assert_eq!(p.cap(), 0);
    }

    #[test]
    fn test_partition_panicking_comparisons() {
        // Fail each comparison in turn until the operation completes. Every failure must leave
        // the partition empty and usable, with each value dropped exactly once.
        let keys = [3u16, 1, 2, 1, 3, 3];
        let entries = |tracker: &Tracker| {
            keys.iter()
                .enumerate()
                .map(|(id, &k)| (Touchy(k), tracker.value(id as u32)))
                .collect::<Vec<_>>()
        };

        // During fill: the sortedness check, the sort, and the distinct count.
        let mut failures = 0;
        for n in 0.. {
            let tracker = Tracker::default();
            let mut p = Partition::<Touchy, Tracked>::default();
            let source = entries(&tracker);
            COMPARISONS_LEFT.set(Some(n));
            let result = panic::catch_unwind(AssertUnwindSafe(|| p.fill(source.into_iter())));
            COMPARISONS_LEFT.set(None);
            if let Ok(distinct) = result {
                assert_eq!(distinct, 3);
                assert_eq!(p.len(), 6);
                break;
            }
            failures += 1;
            assert!(p.is_zeroed());
            assert_eq!(tracker.dropped().len(), 6);
            assert!(tracker.dropped().iter().all(|&(_, n)| n == 1));
            assert_eq!(p.fill([(Touchy(1), tracker.value(6))].into_iter()), 1);
        }
        assert!(failures > 3);

        // During drain_runs: some runs have already moved out when a comparison fails.
        let mut failures = 0;
        for n in 0.. {
            let tracker = Tracker::default();
            let mut p = Partition::<Touchy, Tracked>::default();
            p.fill(entries(&tracker).into_iter());
            COMPARISONS_LEFT.set(Some(n));
            let result = panic::catch_unwind(AssertUnwindSafe(|| p.drain_runs()));
            COMPARISONS_LEFT.set(None);
            if let Ok(runs) = result {
                assert_eq!(runs.len(), 3);
                assert!(p.is_zeroed());
                break;
            }
            failures += 1;
            assert!(p.is_zeroed());
            assert_eq!(tracker.dropped().len(), 6);
            assert!(tracker.dropped().iter().all(|&(_, n)| n == 1));
            insert(&mut p, Touchy(9), tracker.value(6));
            assert_eq!(p.len(), 1);
        }
        assert!(failures > 1);
    }

    #[test]
    fn test_partition_zero_sized_values_drop_once() {
        // Every zero-sized value written is dropped exactly once, with zero-sized and with sized
        // keys. `last` is the largest key.
        fn check<K: Ord + Copy>(keys: [K; 6], last: K) {
            ZST_DROPS.set(0);
            let mut p = Partition::<K, ZstDrop>::default();
            for key in keys {
                insert(&mut p, key, ZstDrop);
            }
            drop(p.remove(0));
            assert_eq!(ZST_DROPS.get(), 1);
            p.set(0, ZstDrop);
            assert_eq!(ZST_DROPS.get(), 2);
            let run = p.run_range(&last);
            p.remove_run(run.clone());
            assert_eq!(ZST_DROPS.get(), 2 + run.len());
            let left = p.len();
            let runs = p.drain_runs();
            assert_eq!(ZST_DROPS.get(), 2 + run.len());
            drop(runs);
            assert_eq!(ZST_DROPS.get(), 2 + run.len() + left);
            p.fill(keys.into_iter().map(|key| (key, ZstDrop)));
            drop(p);
            // Six inserted, one replacement, and six filled.
            assert_eq!(ZST_DROPS.get(), 13);
        }
        check([(); 6], ());
        check([3u16, 1, 2, 2, 3, 3], 3);
    }

    #[test]
    fn test_partition_drain_runs_first_key() {
        // Each run is returned under its first key, even when equal keys differ in their tag.
        let tagged = |key, tag| (Tagged { key, tag }, u64::from(tag));
        let mut p = Partition::<Tagged, u64>::default();
        for (key, value) in [tagged(10, 1), tagged(20, 2), tagged(10, 3), tagged(20, 4)] {
            insert(&mut p, key, value);
        }
        insert(&mut p, Tagged { key: 10, tag: 5 }, 5);
        let runs: Vec<_> = p
            .drain_runs()
            .into_iter()
            .map(|(k, v)| (k.key, k.tag, v))
            .collect();
        assert_eq!(runs, [(10, 1, vec![1, 3, 5]), (20, 2, vec![2, 4])]);

        // After a stable fill, a run's first key is the first one given.
        p.fill([tagged(20, 6), tagged(10, 7), tagged(10, 8)].into_iter());
        let runs: Vec<_> = p
            .drain_runs()
            .into_iter()
            .map(|(k, v)| (k.key, k.tag, v))
            .collect();
        assert_eq!(runs, [(10, 7, vec![7, 8]), (20, 6, vec![6])]);
    }

    #[test]
    fn test_partition_entry_layout() {
        // The size and zero-validity facts are also checked at compile time.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<Partition<u64, u64>>(), 16);
        assert_eq!(
            size_of::<Partition<WideKey, WideValue>>(),
            size_of::<Partition<u8, u8>>()
        );

        // A zeroed table is a table of empty partitions, each usable and droppable.
        let mut table = Partition::<u32, u64>::new_table(3);
        assert_eq!(table.len(), 3);
        assert!(table.iter().all(|p| p.is_empty() && p.ptr.is_none()));
        insert(&mut table[1], 7, 70);
        assert_eq!(table[1].values(&7), &[70]);
        assert!(table[0].is_empty() && table[2].is_empty());
        drop(table);

        // An empty table allocates nothing.
        assert!(Partition::<u32, u64>::new_table(0).is_empty());
        assert!(Partition::<(), ()>::new_table(0).is_empty());

        // The unchecked value offset agrees with the checked layout.
        for cap in [0, 1, 3, 4, 7, 512, 1 << 20] {
            assert_eq!(Partition::<u8, u64>::layout(cap).1, cap.next_multiple_of(8));
            assert_eq!(Partition::<WideKey, u8>::layout(cap).1, cap * 64);
            assert_eq!(
                Partition::<u8, WideValue>::layout(cap).1,
                cap.next_multiple_of(128)
            );
            assert_eq!(Partition::<u16, ()>::layout(cap).1, cap * 2);
            assert_eq!(Partition::<(), u32>::layout(cap).1, 0);
        }
    }

    #[test]
    #[should_panic(expected = "capacity overflow")]
    fn test_partition_new_table_overflow() {
        let _ = Partition::<u32, u64>::new_table(usize::MAX / 8);
    }

    #[test]
    fn test_partition_auto_traits() {
        // Both impls of `NotSend` apply to a `Send` type, so naming `check` without fixing `A`
        // compiles only for a type that is not `Send`. Likewise for `NotSync`.
        trait NotSend<A> {
            fn check() {}
        }
        impl<T: ?Sized> NotSend<()> for T {}
        impl<T: ?Sized + Send> NotSend<u8> for T {}
        trait NotSync<A> {
            fn check() {}
        }
        impl<T: ?Sized> NotSync<()> for T {}
        impl<T: ?Sized + Sync> NotSync<u8> for T {}
        fn send_sync<T: Send + Sync>() {}

        // `Send` and `Sync` exactly when a `Vec<K>` and a `Vec<V>` are.
        send_sync::<Partition<u64, u64>>();
        <Partition<*const u8, u64> as NotSend<_>>::check();
        <Partition<u64, Rc<u8>> as NotSend<_>>::check();
        <Partition<*const u8, u64> as NotSync<_>>::check();
        <Partition<u64, Cell<u8>> as NotSync<_>>::check();

        // `Unpin` whatever `K` and `V` are, as `Vec` is.
        fn unpin<T: Unpin>() {}
        unpin::<Partition<PhantomPinned, PhantomPinned>>();

        // Covariant in `K` and `V`, as `Vec` is.
        fn shorten<'a>(p: Partition<&'static u8, &'static u8>) -> Partition<&'a u8, &'a u8> {
            p
        }
        drop(shorten(Partition::default()));
    }

    #[test]
    fn test_partition_zero_sized() {
        // Zero-sized keys and values never allocate.
        let mut p = Partition::<(), ()>::default();
        for _ in 0..10 {
            insert(&mut p, (), ());
        }
        assert_eq!(p.len(), 10);
        assert!(p.ptr.is_none());
        assert_eq!(p.values(&()).len(), 10);
        p.remove(3);
        p.remove_run(2..5);
        assert_eq!(p.len(), 6);
        assert_eq!(p.drain_runs(), vec![((), vec![(); 6])]);
        assert!(p.is_empty());
        assert_eq!(p.fill(std::iter::repeat_n(((), ()), 5)), 1);
        assert_eq!(p.len(), 5);

        // Zero-sized keys with sized values.
        let mut p = Partition::<(), u64>::default();
        for v in 0..10 {
            insert(&mut p, (), v);
        }
        assert_eq!(p.values(&()), (0..10).collect::<Vec<_>>());
        assert_eq!(p.remove(0), 0);
        p.set(0, 100);
        assert_eq!(p.first_values().unwrap()[..2], [100, 2]);

        // Sized keys with zero-sized values.
        let mut p = Partition::<u16, ()>::default();
        assert_eq!(p.fill([(3, ()), (1, ()), (3, ()), (2, ())].into_iter()), 3);
        assert_eq!(p.keys(), &[1, 2, 3, 3]);
        p.remove_run(p.run_range(&3));
        assert_eq!(p.keys(), &[1, 2]);
        assert_eq!(p.drain_runs(), vec![(1, vec![()]), (2, vec![()])]);
    }

    #[test]
    fn test_partition_drops_each_value_once() {
        let tracker = Tracker::default();
        let mut p = Partition::<u16, Tracked>::default();
        for (id, key) in [(0, 10u16), (1, 20), (2, 10), (3, 30), (4, 20), (5, 40)] {
            insert(&mut p, key, tracker.value(id));
        }
        // keys=[10,10,20,20,30,40] ids=[0,2,1,4,3,5]

        // `remove` hands the value back without dropping it.
        let removed = p.remove(1);
        assert_eq!(removed.id, 2);
        assert!(tracker.dropped().is_empty());
        drop(removed);
        assert_eq!(tracker.dropped(), [(2, 1)]);

        // `set` drops the value it replaces.
        p.set(0, tracker.value(6));
        assert_eq!(tracker.dropped(), [(0, 1), (2, 1)]);

        // `remove_run` drops the run's values.
        p.remove_run(p.run_range(&20));
        assert_eq!(tracker.dropped(), [(0, 1), (1, 1), (2, 1), (4, 1)]);

        // `drain_runs` moves the values out, and dropping the runs drops them.
        insert(&mut p, 30, tracker.value(7));
        let runs = p.drain_runs();
        let ids: Vec<_> = runs
            .iter()
            .map(|(k, run)| (*k, run.iter().map(|v| v.id).collect::<Vec<_>>()))
            .collect();
        assert_eq!(ids, [(10, vec![6]), (30, vec![3, 7]), (40, vec![5])]);
        assert_eq!(tracker.dropped().len(), 4);
        drop(runs);
        assert_eq!(tracker.dropped().len(), 8);

        // Dropping the partition drops what it still holds.
        p.fill((8..12).map(|id| (id as u16, tracker.value(id))));
        drop(p);
        let dropped = tracker.dropped();
        assert_eq!(dropped.len(), 12);
        assert!(dropped.iter().all(|&(_, n)| n == 1));
    }

    #[test]
    fn test_partition_panicking_drop_in_remove_run() {
        let tracker = Tracker::default();
        let mut p = Partition::<u16, Tracked>::default();
        for (id, key) in [(0, 10u16), (1, 20), (2, 20), (3, 20), (4, 30)] {
            insert(&mut p, key, tracker.value(id));
        }

        // The run's middle value panics on drop. The rest of the run is still dropped, and the
        // other keys' entries stay.
        tracker.armed.set(Some(2));
        let result = panic::catch_unwind(AssertUnwindSafe(|| p.remove_run(1..4)));
        assert!(result.is_err());
        tracker.armed.set(None);
        assert_eq!(tracker.dropped(), [(1, 1), (2, 1), (3, 1)]);
        assert_eq!(p.keys(), &[10, 30]);
        assert_eq!(p.vals().iter().map(|v| v.id).collect::<Vec<_>>(), [0, 4]);

        drop(p);
        let dropped = tracker.dropped();
        assert_eq!(dropped.len(), 5);
        assert!(dropped.iter().all(|&(_, n)| n == 1));
    }

    #[test]
    fn test_partition_panicking_drop_in_drop() {
        // A value that panics on drop does not stop the others from dropping or the allocation
        // from being freed (the leak check covers the allocation).
        let tracker = Tracker::default();
        let mut p = Partition::<u16, Tracked>::default();
        for id in 0..5 {
            insert(&mut p, id as u16, tracker.value(id));
        }
        tracker.armed.set(Some(2));
        let result = panic::catch_unwind(AssertUnwindSafe(|| drop(p)));
        assert!(result.is_err());
        tracker.armed.set(None);
        assert_eq!(
            tracker.dropped(),
            [(0, 1), (1, 1), (2, 1), (3, 1), (4, 1)]
        );
    }

    #[test]
    fn test_partition_panic_during_fill() {
        // A panicking source leaves the target empty and usable, with each value it yielded
        // dropped once. The target's spare allocation is freed with the partial build.
        let tracker = Tracker::default();
        let mut p = Partition::<u16, Tracked>::default();
        insert(&mut p, 1, tracker.value(100));
        drop(p.remove(0));
        assert!(!p.is_zeroed());
        let result = panic::catch_unwind(AssertUnwindSafe(|| {
            p.fill((0..4).map(|id| {
                assert!(id < 3, "source fails");
                (10 - id as u16, tracker.value(id))
            }))
        }));
        assert!(result.is_err());
        assert!(p.is_zeroed());
        assert_eq!(tracker.dropped(), [(0, 1), (1, 1), (2, 1), (100, 1)]);

        assert_eq!(p.fill([(7, tracker.value(3))].into_iter()), 1);
        assert_eq!(p.keys(), &[7]);
        drop(p);
        assert_eq!(tracker.dropped().len(), 5);
        assert!(tracker.dropped().iter().all(|&(_, n)| n == 1));
    }

    #[test]
    fn test_partition_growth() {
        // Inserting one at a time doubles the capacity from `MIN_CAPACITY`, moving every entry
        // across several reallocations.
        let mut rng = test_rng();
        let mut p = Partition::<u32, u64>::default();
        let mut model = Vec::new();
        let mut caps = Vec::new();
        for v in 0..100u64 {
            let k = rng.random_range(0..40u32);
            insert(&mut p, k, v);
            model.push((k, v));
            if caps.last() != Some(&p.cap()) {
                caps.push(p.cap());
            }
        }
        assert_eq!(caps, [4, 8, 16, 32, 64, 128]);
        let (keys, vals, _) = sorted_model(&model);
        assert_eq!(p.keys(), keys);
        assert_eq!(p.vals(), vals);
    }

    #[test]
    fn test_partition_empty_and_refill() {
        let mut p = Partition::<u32, u64>::default();
        for k in 0..5 {
            insert(&mut p, k, u64::from(k));
        }
        assert_eq!(p.cap(), 8);

        // Removing every entry keeps the allocation, as a `Vec` would.
        p.remove_run(p.run_range(&2));
        while !p.is_empty() {
            p.remove(0);
        }
        assert_eq!(p.cap(), 8);
        assert!(p.ptr.is_some() && !p.is_zeroed());
        assert!(p.first_values().is_none());

        // Refilling reuses it when it is large enough.
        assert_eq!(p.fill([(9, 90), (8, 80)].into_iter()), 2);
        assert_eq!(p.cap(), 8);
        assert_eq!(p.keys(), &[8, 9]);

        // Draining frees it, and the partition is all zero again.
        p.drain_runs();
        assert!(p.is_zeroed());

        // Filling allocates exactly the reported length, and inserts grow from there.
        assert_eq!(p.fill((0..6).map(|k| (k, u64::from(k)))), 6);
        assert_eq!(p.cap(), 6);
        insert(&mut p, 3, 33);
        assert_eq!(p.cap(), 12);
        assert_eq!(p.values(&3), &[3, 33]);
    }

    #[test]
    fn test_partition_large_alignment() {
        // Keys aligned beyond the values.
        let mut p = Partition::<WideKey, u8>::default();
        for v in 0..20u8 {
            insert(&mut p, WideKey(v % 7), v);
            assert_eq!(p.keys().as_ptr().addr() % 64, 0);
        }
        assert_eq!(p.values(&WideKey(3)), &[3, 10, 17]);
        p.remove_run(p.run_range(&WideKey(0)));
        assert_eq!(p.len(), 17);

        // Values aligned beyond the keys, after key bytes that are not a multiple of it.
        let mut p = Partition::<u8, WideValue>::default();
        for v in 0..20u8 {
            insert(&mut p, 20 - v, WideValue(v));
            assert_eq!(p.vals().as_ptr().addr() % 128, 0);
        }
        assert_eq!(p.values(&5), &[WideValue(15)]);
        assert_eq!(p.drain_runs().len(), 20);
        assert_eq!(p.fill((0..3).map(|v| (v, WideValue(v)))), 3);
        assert_eq!(p.vals().as_ptr().addr() % 128, 0);
        assert_eq!(p.values(&2), &[WideValue(2)]);
    }

    #[test]
    fn test_partition_fill_duplicates() {
        let mut rng = test_rng();
        let patterns: Vec<Vec<u16>> = vec![
            vec![5; 9],
            (0..9).rev().collect(),
            vec![3, 1, 3, 2, 1, 3, 2, 2, 1],
            (0..40).map(|_| rng.random_range(0..6)).collect(),
            (0..40).map(|_| rng.random_range(0..1000)).collect(),
        ];
        for keys in patterns {
            let entries: Vec<(u16, u32)> = keys.iter().copied().zip(0..).collect();
            let (want_keys, want_vals, want_distinct) = sorted_model(&entries);
            let mut p = Partition::default();
            assert_eq!(p.fill(entries.iter().copied()), want_distinct);
            assert_eq!(p.keys(), want_keys);
            assert_eq!(p.vals(), want_vals);
            assert_eq!(p.cap(), entries.len());
        }
    }

    #[test]
    fn test_partition_fill_misreported_length() {
        // A source that yields more than it reported grows the partition as inserts do.
        let mut p = Partition::<u16, u64>::default();
        let source = Misreported {
            inner: (0..10u16).rev().map(|k| (k, u64::from(k))),
            reported: 2,
        };
        assert_eq!(p.fill(source), 10);
        assert_eq!(p.keys(), (0..10).collect::<Vec<_>>());

        // A source that yields less than it reported leaves spare capacity.
        let mut p = Partition::<u16, u64>::default();
        let source = Misreported {
            inner: [(2, 20), (1, 10)].into_iter(),
            reported: 10,
        };
        assert_eq!(p.fill(source), 2);
        assert_eq!(p.keys(), &[1, 2]);
        assert_eq!(p.cap(), 10);
    }

    /// A reported length beyond `u32::MAX` exists only where `usize` is wider.
    #[cfg(target_pointer_width = "64")]
    #[test]
    #[should_panic(expected = "at most u32::MAX entries")]
    fn test_partition_fill_reported_length_overflow() {
        let mut p = Partition::<u16, u64>::default();
        p.fill(Misreported {
            inner: std::iter::empty(),
            reported: usize::MAX,
        });
    }

    #[test]
    fn test_partition_count_limit() {
        // Zero-sized entries never allocate, so the `u32` count is their only limit. Setting
        // the count directly stands in for `u32::MAX` inserts.
        let mut p = Partition::<(), ()>::default();
        p.fill(std::iter::repeat_n(((), ()), 3));
        p.reserve_exact(u32::MAX as usize - 3);
        assert_eq!(p.cap, u32::MAX);
        p.len = u32::MAX;

        // An insert or reservation past the limit panics and leaves the partition unchanged.
        let insert = panic::catch_unwind(AssertUnwindSafe(|| p.insert_at(0, (), ())));
        assert_eq!(panic_message(insert.unwrap_err()), TOO_MANY_ENTRIES);
        let reserve = panic::catch_unwind(AssertUnwindSafe(|| p.reserve_exact(1)));
        assert_eq!(panic_message(reserve.unwrap_err()), TOO_MANY_ENTRIES);
        assert_eq!((p.len, p.cap), (u32::MAX, u32::MAX));
        assert!(p.ptr.is_none());
    }
}
