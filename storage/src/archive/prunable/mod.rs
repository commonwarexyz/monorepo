//! A prunable key-value store for ordered data.
//!
//! Data is stored across two backends, [crate::journal::segmented::fixed] for fixed-size index
//! entries and [crate::journal::segmented::glob::Glob] for values (managed by
//! [crate::journal::segmented::oversized]). The location of written data is stored in-memory by
//! both index and key (see [Indexing](#indexing)) to enable efficient lookups (on average).
//!
//! _Notably, [Archive] does not make use of compaction nor on-disk indexes (and thus has no read
//! nor write amplification during normal operation).
//!
//! # Format
//!
//! [Archive] uses a two-journal structure for efficient page cache usage:
//!
//! **Index Journal (segmented/fixed)** - Fixed-size entries for fast startup replay:
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |10 |11 |12 |13 |14 |15 |16 |17 |18 |19 |20 |21 |22 |23 |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! |          Index(u64)           |Key(Fixed Size)|        val_offset(u64)        | val_size(u32) |
//! +---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! **Value Blob** - Raw values with CRC32 checksums (direct reads, no page cache):
//! ```text
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! |     Compressed Data (variable)    |   CRC32   |
//! +---+---+---+---+---+---+---+---+---+---+---+---+
//! ```
//!
//! # Uniqueness
//!
//! Indices are unique for [Archive] and writing to an occupied index is a no-op. Duplicate
//! indices can be stored via [`crate::archive::MultiArchive::put_multi`].
//!
//! Keys may be stored at multiple indices with either put variant. A lookup by
//! [`crate::archive::Identifier::Key`] may return any of the values at that key. Entries
//! whose index has been pruned are never returned or reported as present, so a key matching
//! both a pruned and a non-pruned entry resolves to the non-pruned entry.
//!
//! ## Indexing
//!
//! Each retained `section` (selected by `section = index / items_per_section * items_per_section`
//! to minimize the number of open blobs) holds the translated key of every record it stores, by
//! journal position, and the first journal position of every index it stores, in a vector by
//! offset from the section's start. The vector spans every offset up to the highest one stored,
//! so a section costs `8` bytes per index from its start to its highest stored index whether or
//! not the indices between are stored. Contiguous records cost `8` bytes each, while records
//! spread sparsely across a large `items_per_section` cost up to `8 * items_per_section` bytes
//! per section.
//!
//! Lookups by key go through a [commonware_utils::handles::Table] from the hash of a translated
//! key to a handle naming the record's section and position. The table stores no keys, so a lookup
//! resolves each candidate handle to the translated key its section holds and reads the index
//! journal only for records whose translated key matches.
//!
//! ## Conflicts
//!
//! Because a translated representation of a key is only ever stored in memory, it is possible (and
//! expected) that two keys will eventually be represented by the same translated key. To handle
//! this case, [Archive] must check the persisted form of all conflicting keys to ensure data from
//! the correct key is returned. Every record whose translated key matches is a candidate, and its
//! stored key is compared before a value is read. Records that share a translated key, whether
//! through conflicts or one key stored at many indices, occupy one run of the key table, so
//! storing, pruning, and looking up such records each cost time linear in their number, and storing
//! or pruning `k` copies of one key costs `O(k^2)` in total.
//!
//! _If the [Translator] provided by the caller does not uniformly distribute keys across the key
//! space or uses a translated representation that means keys on average have many conflicts,
//! performance will degrade._
//!
//! ## Memory Overhead
//!
//! Per retained record, [Archive] keeps `translated(key).len()` bytes and `8` bytes of position
//! in its section (see [Indexing](#indexing) for sparse sections) and one key-table entry of
//! `12` bytes per slot, where the table holds between three eighths and three quarters of a
//! power-of-two number of slots. With a [Translator] that uses the first `8` bytes of a key,
//! this is between `~32` and `~48` bytes per record depending on how full the key table is. The
//! table never shrinks, so after a large prune its allocation reflects the most records retained
//! at once rather than the current count.
//!
//! ### MultiArchive Overhead
//!
//! Additional positions for indices written via [crate::archive::MultiArchive::put_multi] are
//! tracked in `extra_indices: BTreeMap<u64, Vec<u64>>`, so the overhead above is unchanged for
//! the first item at an index. For indices with duplicates, the additional in-memory payload is:
//! - one `Vec<u64>` header (`24` bytes), and
//! - `n * 8` bytes for `n` additional positions.
//!
//! Equivalently, this is `24 + (n * 8)` bytes per duplicated index, excluding `BTreeMap` node
//! overhead for `extra_indices`.
//!
//! # Pruning
//!
//! [Archive] supports pruning up to a minimum `index` using the `prune` method. After `prune` is
//! called on a `section`, entries below the pruned `section` are gone: `get` returns `None`,
//! and a `put` below the floor is satisfied without storing. The floor is not persisted. After a
//! restart, a `put` below a previously pruned `section` is stored and readable until a later
//! `prune` covers it.
//!
//! ## Index Cleanup
//!
//! Pruning a `section` drops its in-memory state and removes its records' handles from the key
//! table by the translated keys the section holds, so the index journal is never read and the
//! table is never scanned. Removal shifts the following entries back, leaving no tombstones, so
//! pruning never forces a rebuild and the table's allocation reflects the most records retained
//! at once.
//!
//! # Read Path
//!
//! All reads (by index or key) first read the index entry from the index journal to get the
//! value location (offset and size), then read the value from the value blob. The index journal
//! uses a page cache for caching, so hot entries are served from memory. Values are read directly
//! from disk without caching to avoid polluting the page cache with large values.
//!
//! # Compression
//!
//! [Archive] supports optional zstd compression through [Config::compression]. Keep the choice
//! between `None` and `Some(_)` fixed while stored values are retained. Only the compression level
//! may change between initializations when compression is enabled.
//!
//! # Querying for Gaps
//!
//! [Archive] tracks gaps in the index space to enable the caller to efficiently fetch unknown keys
//! using `next_gap`. This is a very common pattern when syncing blocks in a blockchain.
//!
//! # Example
//!
//! ```rust
//! use commonware_runtime::{Spawner, Runner, deterministic, buffer::paged::CacheRef};
//! use commonware_cryptography::{Hasher as _, Sha256};
//! use commonware_storage::{
//!     translator::FourCap,
//!     archive::{
//!         Archive as _,
//!         prunable::{Archive, Config},
//!     },
//! };
//! use commonware_utils::{NZUsize, NZU16, NZU64};
//!
//! let executor = deterministic::Runner::default();
//! executor.start(|context| async move {
//!     // Create an archive
//!     let cfg = Config {
//!         translator: FourCap,
//!         metadata_partition: "demo-metadata".into(),
//!         key_partition: "demo-index".into(),
//!         key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
//!         value_partition: "demo-value".into(),
//!         compression: Some(3),
//!         codec_config: (),
//!         items_per_section: NZU64!(1024),
//!         key_write_buffer: NZUsize!(1024 * 1024),
//!         value_write_buffer: NZUsize!(1024 * 1024),
//!         replay_buffer: NZUsize!(4096),
//!     };
//!     let mut archive = Archive::init(context, cfg).await.unwrap();
//!
//!     // Put a key
//!     archive = archive.put(1, Sha256::hash(&[b"data"]), &10).await.unwrap();
//!
//!     // Sync the archive
//!     archive.sync().await.unwrap();
//! });
//! ```

use crate::translator::Translator;
use commonware_runtime::buffer::paged::CacheRef;
use std::num::{NonZeroU64, NonZeroUsize};

mod storage;
pub use storage::Archive;

/// Configuration for [Archive] storage.
#[derive(Clone)]
pub struct Config<T: Translator, C> {
    /// Logic to transform keys into their index representation.
    ///
    /// [Archive] assumes that all internal keys are spread uniformly across the key space.
    /// If that is not the case, lookups may be O(n) instead of O(1).
    pub translator: T,

    /// The partition to use for per-section validation markers. Recovery adopts entries
    /// below a section's marker without re-validating their values.
    pub metadata_partition: String,

    /// The partition to use for the key journal (stores index+key metadata).
    pub key_partition: String,

    /// The page cache to use for the key journal.
    pub key_page_cache: CacheRef,

    /// The partition to use for the value blob (stores values).
    pub value_partition: String,

    /// The compression level to use for the value blob.
    pub compression: Option<u8>,

    /// The [commonware_codec::Codec] configuration to use for the value stored in the archive.
    pub codec_config: C,

    /// The number of items per section (the granularity of pruning).
    ///
    /// Fixed for the life of the archive's data. Records live in the section their index
    /// selects, and [Archive::init] fails with [crate::archive::Error::RecordCorrupted] when a
    /// stored record's section no longer matches. Each retained section tracks its indices in a
    /// vector spanning every offset up to its highest stored index (`8` bytes each), so sparse
    /// indices in a large section cost up to `8 * items_per_section` bytes (see
    /// [Indexing](self#indexing)).
    pub items_per_section: NonZeroU64,

    /// The amount of bytes that can be buffered for the key journal before being written to a
    /// [commonware_runtime::Blob].
    pub key_write_buffer: NonZeroUsize,

    /// The amount of bytes that can be buffered for the value journal before being written to a
    /// [commonware_runtime::Blob].
    pub value_write_buffer: NonZeroUsize,

    /// The buffer size to use when replaying a [commonware_runtime::Blob].
    pub replay_buffer: NonZeroUsize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_macros::test_traced;
    use commonware_runtime::{Runner, deterministic};
    use rand::RngExt as _;
    use std::collections::BTreeMap;

    #[test_traced]
    fn test_positions_match_model() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Offsets arrive in order at first, then spread out, then fill in. Positions count
            // every step, so repeats of an offset keep its first position.
            let mut rng = context;
            let mut positions = storage::Positions::new();
            let mut model = BTreeMap::new();
            for step in 0..4_000u64 {
                let offset = match step {
                    0..=99 => step,
                    100..=199 => rng.random_range(0..100_000),
                    _ => rng.random_range(0..2_000),
                };
                let inserted = positions.insert(offset, step);
                assert_eq!(inserted, !model.contains_key(&offset));
                if inserted {
                    model.insert(offset, step);
                }
                assert_eq!(positions.len(), model.len() as u64);
                for probe in [offset, offset + 1, rng.random_range(0..100_000)] {
                    assert_eq!(positions.get(probe), model.get(&probe).copied(), "{probe}");
                }
            }
        });
    }
}
