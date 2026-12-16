//! Index implementations that partition the key space across `2^(8*P)` independent partitions
//! selected by a fixed-size `P`-byte prefix of the key.
//!
//! Two variants share this partitioning:
//! - [`ordered`] keeps each partition as sorted struct-of-arrays. Eliding the shared prefix from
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
//! For the [`ordered`] variant a smaller prefix also lowers the point at which partitions spill to a
//! `BTreeMap` (see its docs): a `P=1` index is guaranteed to spill once it holds more than 130,816
//! entries, so prefer `P=2` or higher when keeping ordered access mostly inline matters at that
//! scale.
//!
//! Because the `P` prefix bytes already distinguish partitions, the translator only needs enough
//! suffix bytes to keep collisions rare within a partition (`P + N` total prefix bytes). With
//! `P=3`, [`FourCap`](crate::translator::FourCap) already indexes a 7-byte (56-bit) key prefix
//! while storing 4-byte `u32` keys instead of 8-byte `u64` keys under
//! [`EightCap`](crate::translator::EightCap), saving 4 bytes per entry in the [`ordered`]
//! struct-of-arrays key vectors.

pub mod ordered;
pub mod unordered;

use crate::index::Unordered;

// Because the prefix length has a max of 3, we can safely use a 4-byte int for the index type
// used by prefix conversion.
const INDEX_INT_SIZE: usize = 4;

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
    /// ascend and share one partition, which must fall within this range and hold nothing yet. The
    /// partition is sized for exactly these entries.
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
