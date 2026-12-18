//! Index implementations that partition the key space across `2^(8*P)` independent partitions
//! selected by a fixed-size `P`-byte prefix of the key.
//!
//! Two variants share this partitioning:
//! - [`ordered`] stores sorted leaves of parallel key and value arrays. Eliding the shared prefix from
//!   the stored keys makes it dense per key, so partitioning lowers the average bytes/key (by the
//!   prefix length) once the fixed per-partition overhead is amortized over enough keys.
//! - [`unordered`] keeps each partition as a hash sub-index. Due to struct element alignment this
//!   doesn't necessarily reduce memory per key even ignoring the fixed per-partition overhead.
//!
//! # Example
//!
//! A 2-byte prefix results in 2^16 = 64K partitions, each independently indexed using the remaining
//! bytes of the key.
//!
//! Partitioning introduces an up-front fixed RAM cost to pre-allocate the per-partition state. This
//! makes a 2-byte prefix efficient only when indexing a large number (>> 2^16) of values, whereas a
//! 1-byte prefix (256 partitions) can suit smaller datasets. Prefixes larger than 3 bytes are
//! impractical and fail to compile.
//!
//! In the [`ordered`] index, larger partitions split into sorted leaves. A longer
//! prefix reduces the number of leaves to search per partition at the cost of more
//! partition headers.
//!
//! Because the `P` prefix bytes already distinguish partitions, the translator only needs enough
//! suffix bytes to keep collisions rare within a partition (`P + N` total prefix bytes). With
//! `P=3`, [`FourCap`](crate::translator::FourCap) already indexes a 7-byte (56-bit) key prefix
//! while storing 4-byte `u32` keys instead of 8-byte `u64` keys under
//! [`EightCap`](crate::translator::EightCap), saving 4 bytes per entry in the [`ordered`]
//! leaf key vectors.

pub mod ordered;
pub mod unordered;

use crate::index::{SortedUpdate, Unordered};
use commonware_parallel::Strategy;
use core::num::NonZeroUsize;

// Because the prefix length has a max of 3, we can safely use a 4-byte int for the index type
// used by prefix conversion.
const INDEX_INT_SIZE: usize = 4;

/// Apply `updates`, which are sorted by key, in the batches `strategy` chooses. Each batch is
/// widened to whole partitions and receives the slots of exactly the partitions its updates fall
/// in, so batches mutate disjoint slices of `partitions`.
///
/// `apply` receives a batch's slots, the partition index of its first slot, and its updates, each
/// of which falls in one of those slots. Returns `apply`'s results in batch order.
///
/// # Panics
///
/// Panics if the partitions of `updates` are out of order.
#[track_caller]
fn apply_sorted_by_partition<const P: usize, Slot, V, S, R>(
    partitions: &mut [Slot],
    updates: &[SortedUpdate<'_, V>],
    strategy: &S,
    apply: impl Fn(&mut [Slot], usize, &[SortedUpdate<'_, V>]) -> R + Send + Sync,
) -> Vec<R>
where
    Slot: Send,
    V: Sync,
    S: Strategy,
    R: Send,
{
    let partition_of = |position: usize| partition_index_and_sub_key::<P>(updates[position].key).0;

    // Move a cut past the rest of its partition.
    let widen = |mut cut: usize| {
        while cut > 0 && cut < updates.len() && partition_of(cut) == partition_of(cut - 1) {
            cut += 1;
        }
        cut
    };
    strategy.run_batches(updates.len(), NonZeroUsize::MIN, 1, |batches| {
        batches.map_collect_vec(
            |ranges| {
                let mut rest = partitions;
                let mut base = 0;
                let mut work = Vec::with_capacity(ranges.len());

                // The ranges partition the input in order, so each batch starts where the
                // previous one was widened to. A batch whose end the previous one passed is empty.
                let mut lo = 0;
                for range in ranges {
                    let hi = widen(range.end.max(lo));
                    if lo == hi {
                        let empty: &mut [Slot] = &mut [];
                        work.push((empty, base, &updates[lo..hi]));
                        continue;
                    }
                    let first = partition_of(lo);
                    let last = partition_of(hi - 1);
                    assert!(
                        first >= base && last >= first,
                        "updates must be sorted by key"
                    );
                    let (_, tail) = core::mem::take(&mut rest).split_at_mut(first - base);
                    let (slots, tail) = tail.split_at_mut(last + 1 - first);
                    rest = tail;
                    base = last + 1;
                    work.push((slots, first, &updates[lo..hi]));
                    lo = hi;
                }
                work
            },
            |(slots, offset, updates)| {
                // A batch's first and last updates fall in its first and last slots, so updates in
                // partition order between them stay within its slots.
                let mut previous = offset;
                for update in updates {
                    let i = partition_index_and_sub_key::<P>(update.key).0;
                    assert!(i >= previous, "updates must be sorted by key");
                    previous = i;
                }
                apply(slots, offset, updates)
            },
        )
    })
}

/// An index that can be built a contiguous range of partitions at a time, each range on its own
/// task. A [Self::Range] is created empty by [Self::new_range], loaded with the keys of its
/// partitions, and folded back into the full index by [Self::install_range]. An index that does
/// not partition its keys is one partition.
pub(crate) trait Partitioned: Unordered {
    /// The contiguous partition range one build task fills.
    type Range: PartitionRange<Value = Self::Value> + Send + 'static;

    /// The number of partitions in the index.
    fn partition_count(&self) -> usize;

    /// The partition index that holds `key`. It depends on no more than the key's first eight
    /// bytes, takes a shorter key as if zero bytes followed it, and never decreases as keys
    /// ascend.
    fn partition_of(key: &[u8]) -> usize;

    /// Create a [Self::Range] covering partitions `[offset, offset + count)`.
    fn new_range(&self, offset: usize, count: usize) -> Self::Range;

    /// Move a loaded `range`'s contents into self at the partitions it was created with, which
    /// must be empty.
    fn install_range(&mut self, range: Self::Range);
}

/// A contiguous range of a [Partitioned] index's partitions, which accepts only bulk loads, so
/// the globally-addressed [Unordered] methods cannot be miscalled on it.
pub(crate) trait PartitionRange: Sized {
    /// The value type held by the range.
    type Value: Send + Sync;

    /// Insert every entry of `entries` as [Unordered::insert] would. The entries' keys must
    /// ascend and share one empty partition in this range.
    fn load<'a>(&mut self, entries: impl ExactSizeIterator<Item = (&'a [u8], Self::Value)>);
}

/// The partition of `entries`, whose keys must all fall in one, and the entries with their keys
/// cut to sub-keys within it. Returns `None` if there are no entries.
pub(crate) fn sub_keys_of_partition<'a, const P: usize, V>(
    entries: impl ExactSizeIterator<Item = (&'a [u8], V)>,
) -> Option<(usize, impl ExactSizeIterator<Item = (&'a [u8], V)>)> {
    let mut entries = entries.peekable();
    let (i, _) = partition_index_and_sub_key::<P>(entries.peek()?.0);
    let sub_keys = entries.map(move |(key, value)| {
        let (partition, sub_key) = partition_index_and_sub_key::<P>(key);
        debug_assert_eq!(partition, i);
        (sub_key, value)
    });
    Some((i, sub_keys))
}

/// Get the partition index for the given key, along with the prefix-stripped key for probing
/// the referenced partition. The returned index value is in the range `[0, 2^(P*8) - 1]`.
///
/// Partition order tracks lexicographic key order, which the [`ordered`] variant relies on to
/// traverse keys in order.
pub(crate) fn partition_index_and_sub_key<const P: usize>(key: &[u8]) -> (usize, &[u8]) {
    // TODO: Re-evaluate assertion placement after `generic_const_exprs` is stable.
    const {
        assert!(P > 0, "P must be greater than 0");
        assert!(P <= 3, "P must be 3 or less");
    }
    // The common path strips exactly `P` (a const) bytes, so the copy is fixed-size and its bounds
    // checks fold away; the `else` only handles keys shorter than the prefix.
    if key.len() >= P {
        let mut bytes = [0u8; INDEX_INT_SIZE];
        bytes[INDEX_INT_SIZE - P..].copy_from_slice(&key[..P]);
        (u32::from_be_bytes(bytes) as usize, &key[P..])
    } else {
        // Right-pad the short key into the high bytes of the P-byte window so partition order stays
        // lexicographic (the low bytes stay zero).
        let copy_len = key.len();
        let mut bytes = [0u8; INDEX_INT_SIZE];
        bytes[INDEX_INT_SIZE - P..INDEX_INT_SIZE - P + copy_len].copy_from_slice(&key[..copy_len]);
        (u32::from_be_bytes(bytes) as usize, &key[copy_len..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::apply_update;
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use rand::RngExt as _;
    use std::collections::BTreeMap;

    /// Out-of-order partitions inside a batch, which its first and last updates do not reveal, panic
    /// before any update is applied.
    #[test]
    #[should_panic(expected = "updates must be sorted by key")]
    fn test_apply_sorted_by_partition_rejects_unsorted_partitions() {
        let mut slots = vec![0u8; 256];
        let keys = [[1u8], [2], [1]];
        let updates: Vec<SortedUpdate<'_, u64>> = keys
            .iter()
            .map(|key| SortedUpdate {
                key,
                old: None,
                new: Some(0),
            })
            .collect();
        apply_sorted_by_partition::<1, _, _, _, _>(&mut slots, &updates, &Sequential, |_, _, _| {
            panic!("no update may be applied")
        });
    }

    /// Apply random batches of inserts, replacements, and removals to `parallel` through
    /// [Unordered::apply_sorted] on `strategy`, and to `serial` one update at a time, then check
    /// that both hold the same values in the same order and count the same keys, items, and
    /// prunes.
    pub(super) fn assert_apply_sorted_matches_one_at_a_time<I: Unordered<Value = u64>>(
        parallel: &mut I,
        serial: &mut I,
        strategy: &impl Strategy,
    ) {
        let mut rng = test_rng();
        let mut live = BTreeMap::<[u8; 4], u64>::new();
        let mut touched = Vec::new();
        let mut next = 0u64;
        for _ in 0..8 {
            let existing: Vec<[u8; 4]> = live.keys().copied().collect();
            let mut batch = BTreeMap::<[u8; 4], (Option<u64>, Option<u64>)>::new();
            for _ in 0..rng.random_range(0..6000) {
                if !existing.is_empty() && rng.random_bool(0.5) {
                    let key = existing[rng.random_range(0..existing.len())];
                    let new = rng.random_bool(0.8).then(|| {
                        next += 1;
                        next
                    });
                    batch.entry(key).or_insert((Some(live[&key]), new));
                } else {
                    // Crowding partition 0 lets a split's widened cuts pass whole batches, so an
                    // empty batch can come before one that holds updates.
                    let mut key: [u8; 4] = rng.random();
                    if rng.random_bool(0.4) {
                        key[0] = 0;
                    }
                    if !live.contains_key(&key) {
                        next += 1;
                        batch.entry(key).or_insert((None, Some(next)));
                    }
                }
            }
            let updates: Vec<SortedUpdate<'_, u64>> = batch
                .iter()
                .map(|(key, &(old, new))| SortedUpdate { key, old, new })
                .collect();
            parallel.apply_sorted(&updates, strategy);
            for update in &updates {
                apply_update(serial, update);
            }
            for (key, (_, new)) in batch {
                match new {
                    Some(new) => live.insert(key, new),
                    None => live.remove(&key),
                };
                touched.push(key);
            }
        }
        for key in &touched {
            let values: Vec<u64> = parallel.get(key).copied().collect();
            assert_eq!(values, serial.get(key).copied().collect::<Vec<_>>());
            if let Some(value) = live.get(key) {
                assert!(values.contains(value));
            }
        }
        assert_eq!(parallel.keys(), serial.keys());
        assert_eq!(parallel.items(), serial.items());
        assert_eq!(parallel.pruned(), serial.pruned());
    }

    /// A key shorter than the prefix lands in the partition of the key with zero bytes after it.
    #[test]
    fn test_partitioned_short_key_as_zero_padded() {
        fn check<const P: usize>() {
            for len in 0..=P {
                let key = vec![0xAB; len];
                let mut padded = [0u8; 8];
                padded[..len].copy_from_slice(&key);
                assert_eq!(
                    partition_index_and_sub_key::<P>(&key).0,
                    partition_index_and_sub_key::<P>(&padded).0,
                );
            }
        }
        check::<1>();
        check::<2>();
        check::<3>();
    }

    #[test]
    fn test_partitioned_prefix_length_1() {
        const PREFIX_LENGTH: usize = 1;

        let key = [];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0);
        assert_eq!(sub_key, b"");

        let key = [0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 1);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0);
        assert_eq!(sub_key, &[0x01]);

        let key = [0x00, 0x00, 0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0);
        assert_eq!(sub_key, &[0x00, 0x01]);
    }

    #[test]
    fn test_partitioned_prefix_length_2() {
        const PREFIX_LENGTH: usize = 2;

        let key = [];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0);
        assert_eq!(sub_key, b"");

        let key = [0x01]; // Short keys are right-padded, so this routes to 0x0100, not 0x0001.
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0x0100);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 1);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0xFF, 0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0xFF);
        assert_eq!(sub_key, &[0x01]);

        let key = [0x01, 0xFF, 0x02]; // Bytes after the prefix should be ignored.
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, (0x01 << 8) | (0xFF));
        assert_eq!(sub_key, &[0x02]);
    }

    #[test]
    fn test_partitioned_prefix_length_3() {
        const PREFIX_LENGTH: usize = 3;

        let key = [];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0);
        assert_eq!(sub_key, b"");

        let key = [0x01]; // Short keys are right-padded into the high bytes.
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0x010000);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0x01];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, 0x000100);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0x01, 0x02];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, (0x01 << 8) | 0x02);
        assert_eq!(sub_key, b"");

        let key = [0x00, 0x01, 0x02, 0x03];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, (0x01 << 8) | 0x02);
        assert_eq!(sub_key, &[0x03]);

        let key = [0x01, 0xFF, 0xAB, 0xCD, 0xEF];
        let (index, sub_key) = partition_index_and_sub_key::<PREFIX_LENGTH>(&key);
        assert_eq!(index, (0x01 << 16) | (0xFF << 8) | 0xAB);
        assert_eq!(sub_key, &[0xCD, 0xEF]);
    }

    #[test]
    fn test_partition_index_preserves_key_order() {
        // Walking keys in lexicographic order must yield non-decreasing partition indices, including
        // across short keys and prefix overlaps (e.g. `[0x01]` must sort between `[0x00, 0xFF]` and
        // `[0x01, 0x00]`, not below them). This is the invariant the ordered variant's traversal
        // relies on; the bytes b/c below are the forged-exclusion-proof reproducer's keys.
        let ordered_keys: &[&[u8]] = &[
            &[],
            &[0x00],
            &[0x00, 0x00],
            &[0x00, 0x80], // a
            &[0x00, 0xFF],
            &[0x00, 0xFF, 0x01],
            &[0x01],       // b
            &[0x01, 0x00], // c
            &[0x01, 0x00, 0x05],
            &[0x01, 0xFF],
            &[0x02],
            &[0xFF],
            &[0xFF, 0xFF],
        ];
        assert!(
            ordered_keys.is_sorted_by(|a, b| a < b),
            "test keys must be in lexicographic order"
        );

        let mut prev = 0;
        for key in ordered_keys {
            let (index, _) = partition_index_and_sub_key::<2>(key);
            assert!(
                index >= prev,
                "partition index for {key:?} ({index}) regressed below {prev}"
            );
            prev = index;
        }
    }
}
