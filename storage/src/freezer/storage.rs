use super::{Config, Error, Identifier};
use crate::{
    Context,
    journal::segmented::{
        fixed,
        glob::Reader,
        oversized::{Config as OversizedConfig, Oversized, Record as OversizedRecord},
    },
};
use commonware_codec::{
    Buf, CodecShared, Encode as _, FixedArray, FixedSize, Read, ReadExt, Write as CodecWrite,
};
use commonware_cryptography::Hasher;
use commonware_cryptography_crc::{self as crc32, Crc32};
use commonware_runtime::{
    Blob, BufMut, IoBuf, IoBufMut, ReadOptions, WriteOptions, buffer,
    telemetry::metrics::{Counter, MetricsExt as _, raw},
};
use commonware_utils::{Array, Span, cache::Cache, radix::Map, sync::RwLock};
use futures::future::try_join;
use std::{
    cmp::Ordering,
    collections::BTreeSet,
    num::NonZeroUsize,
    ops::Deref,
    sync::{Arc, OnceLock},
};
use tracing::debug;

/// Location of an item in the [Freezer].
///
/// This can be used to directly access the data for a given
/// key-value pair (rather than walking the journal chain).
#[derive(Hash, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, FixedArray)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[repr(transparent)]
pub struct Cursor([u8; u64::SIZE + u64::SIZE + u32::SIZE]);

impl Cursor {
    /// Create a new [Cursor].
    fn new(section: u64, offset: u64, size: u32) -> Self {
        let mut buf = [0u8; u64::SIZE + u64::SIZE + u32::SIZE];
        buf[..u64::SIZE].copy_from_slice(&section.to_be_bytes());
        buf[u64::SIZE..u64::SIZE + u64::SIZE].copy_from_slice(&offset.to_be_bytes());
        buf[u64::SIZE + u64::SIZE..].copy_from_slice(&size.to_be_bytes());
        Self(buf)
    }

    /// Get the section of the cursor.
    pub(crate) fn section(&self) -> u64 {
        u64::from_be_bytes(self.0[..u64::SIZE].try_into().unwrap())
    }

    /// Get the offset of the cursor.
    pub(crate) fn offset(&self) -> u64 {
        u64::from_be_bytes(self.0[u64::SIZE..u64::SIZE + u64::SIZE].try_into().unwrap())
    }

    /// Get the size of the value.
    pub(crate) fn size(&self) -> u32 {
        u32::from_be_bytes(self.0[u64::SIZE + u64::SIZE..].try_into().unwrap())
    }
}

impl Read for Cursor {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        <[u8; u64::SIZE + u64::SIZE + u32::SIZE]>::read(buf).map(Self)
    }
}

impl CodecWrite for Cursor {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl FixedSize for Cursor {
    const SIZE: usize = u64::SIZE + u64::SIZE + u32::SIZE;
}

impl Span for Cursor {}

impl Array for Cursor {}

impl Deref for Cursor {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for Cursor {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Cursor(section={}, offset={}, size={})",
            self.section(),
            self.offset(),
            self.size()
        )
    }
}

impl std::fmt::Display for Cursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Cursor(section={}, offset={}, size={})",
            self.section(),
            self.offset(),
            self.size()
        )
    }
}

/// Marker of [Freezer] progress.
///
/// This can be used to restore the [Freezer] to a consistent
/// state after shutdown.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Copy)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct Checkpoint {
    /// The epoch of the last committed operation.
    epoch: u64,
    /// The section of the last committed operation.
    section: u64,
    /// The size of the oversized index journal in the last committed section.
    oversized_size: u64,
    /// The size of the table.
    table_size: u32,
}

impl Checkpoint {
    /// Initialize a new [Checkpoint].
    const fn init(table_size: u32) -> Self {
        Self {
            table_size,
            epoch: 0,
            section: 0,
            oversized_size: 0,
        }
    }

    /// Return true if this checkpoint represents a fresh [Freezer].
    const fn is_empty(&self) -> bool {
        self.epoch == 0 && self.section == 0 && self.oversized_size == 0 && self.table_size == 0
    }
}

impl Read for Checkpoint {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, commonware_codec::Error> {
        let epoch = u64::read(buf)?;
        let section = u64::read(buf)?;
        let oversized_size = u64::read(buf)?;
        let table_size = u32::read(buf)?;
        Ok(Self {
            epoch,
            section,
            oversized_size,
            table_size,
        })
    }
}

impl CodecWrite for Checkpoint {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.write(buf);
        self.section.write(buf);
        self.oversized_size.write(buf);
        self.table_size.write(buf);
    }
}

impl FixedSize for Checkpoint {
    const SIZE: usize = u64::SIZE + u64::SIZE + u64::SIZE + u32::SIZE;
}

/// Name of the table blob.
const TABLE_BLOB_NAME: &[u8] = b"table";

/// Single table entry stored in the table blob.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
struct Entry {
    // Epoch in which this slot was written
    epoch: u64,
    // Section in which this slot was written
    section: u64,
    // Position in the key index for this section
    position: u64,
    // Number of items added to this entry since last resize
    added: u8,
    // CRC of (epoch | section | position | added)
    crc: u32,
}

impl Entry {
    /// The full size of a table entry (2 slots).
    const FULL_SIZE: usize = Self::SIZE * 2;

    /// Compute a checksum for [Entry].
    fn compute_crc(epoch: u64, section: u64, position: u64, added: u8) -> u32 {
        Crc32::hash(&[
            &epoch.to_be_bytes(),
            &section.to_be_bytes(),
            &position.to_be_bytes(),
            &added.to_be_bytes(),
        ])
        .as_u32()
    }

    /// Create a new [Entry].
    fn new(epoch: u64, section: u64, position: u64, added: u8) -> Self {
        Self {
            epoch,
            section,
            position,
            added,
            crc: Self::compute_crc(epoch, section, position, added),
        }
    }

    /// Create a new empty [Entry].
    const fn new_empty() -> Self {
        Self {
            epoch: 0,
            section: 0,
            position: 0,
            added: 0,
            crc: 0,
        }
    }

    /// Check if this entry is empty (all zeros).
    const fn is_empty(&self) -> bool {
        self.epoch == 0
            && self.section == 0
            && self.position == 0
            && self.added == 0
            && self.crc == 0
    }

    /// Check if this entry is valid.
    ///
    /// An empty entry does not have a valid checksum and is treated as invalid by this function.
    fn is_valid(&self) -> bool {
        Self::compute_crc(self.epoch, self.section, self.position, self.added) == self.crc
    }
}

impl FixedSize for Entry {
    const SIZE: usize = u64::SIZE + u64::SIZE + u64::SIZE + u8::SIZE + crc32::Digest::SIZE;
}

impl CodecWrite for Entry {
    fn write(&self, buf: &mut impl BufMut) {
        self.epoch.write(buf);
        self.section.write(buf);
        self.position.write(buf);
        self.added.write(buf);
        self.crc.write(buf);
    }
}

impl Read for Entry {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let epoch = u64::read(buf)?;
        let section = u64::read(buf)?;
        let position = u64::read(buf)?;
        let added = u8::read(buf)?;
        let crc = u32::read(buf)?;

        Ok(Self {
            epoch,
            section,
            position,
            added,
            crc,
        })
    }
}

/// Sentinel value indicating no next entry in the collision chain.
const NO_NEXT_SECTION: u64 = u64::MAX;
const NO_NEXT_POSITION: u64 = u64::MAX;

/// Key entry stored in the segmented/fixed key index journal.
///
/// All fields are fixed size, enabling efficient collision chain traversal
/// without reading large values.
///
/// The `next` pointer uses sentinel values (u64::MAX, u64::MAX) to indicate
/// "no next entry" instead of Option, ensuring fixed-size encoding.
#[derive(Debug, Clone, PartialEq)]
struct Record<K: Array> {
    /// The key for this entry.
    key: K,
    /// Pointer to next entry in collision chain (section, position in key index).
    /// Uses (u64::MAX, u64::MAX) as sentinel for "no next".
    next_section: u64,
    next_position: u64,
    /// Byte offset in value journal (same section).
    value_offset: u64,
    /// Size of value data in the value journal.
    value_size: u32,
}

impl<K: Array> Record<K> {
    /// Create a new [Record].
    fn new(key: K, next: Option<(u64, u64)>, value_offset: u64, value_size: u32) -> Self {
        let (next_section, next_position) = next.unwrap_or((NO_NEXT_SECTION, NO_NEXT_POSITION));
        Self {
            key,
            next_section,
            next_position,
            value_offset,
            value_size,
        }
    }

    /// Get the next entry in the collision chain, if any.
    const fn next(&self) -> Option<(u64, u64)> {
        if self.next_section == NO_NEXT_SECTION && self.next_position == NO_NEXT_POSITION {
            None
        } else {
            Some((self.next_section, self.next_position))
        }
    }
}

impl<K: Array> CodecWrite for Record<K> {
    fn write(&self, buf: &mut impl BufMut) {
        self.key.write(buf);
        self.next_section.write(buf);
        self.next_position.write(buf);
        self.value_offset.write(buf);
        self.value_size.write(buf);
    }
}

impl<K: Array> Read for Record<K> {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        let key = K::read(buf)?;
        let next_section = u64::read(buf)?;
        let next_position = u64::read(buf)?;
        let value_offset = u64::read(buf)?;
        let value_size = u32::read(buf)?;

        Ok(Self {
            key,
            next_section,
            next_position,
            value_offset,
            value_size,
        })
    }
}

impl<K: Array> FixedSize for Record<K> {
    // key + next_section + next_position + value_offset + value_size
    const SIZE: usize = K::SIZE + u64::SIZE + u64::SIZE + u64::SIZE + u32::SIZE;
}

impl<K: Array> OversizedRecord for Record<K> {
    fn value_location(&self) -> (u64, u32) {
        (self.value_offset, self.value_size)
    }

    fn with_location(mut self, offset: u64, size: u32) -> Self {
        self.value_offset = offset;
        self.value_size = size;
        self
    }
}

#[cfg(feature = "arbitrary")]
impl<K: Array> arbitrary::Arbitrary<'_> for Record<K>
where
    K: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            key: K::arbitrary(u)?,
            next_section: u64::arbitrary(u)?,
            next_position: u64::arbitrary(u)?,
            value_offset: u64::arbitrary(u)?,
            value_size: u32::arbitrary(u)?,
        })
    }
}

/// The fixed prefix of one section containing the keys and their links.
pub(crate) struct KeyReader<B: Blob, K: Array>(fixed::Reader<B, Record<K>>);

type Position = (u64, u64);

/// A run of immutable records in one open freezer. Every covered key points to its
/// newest occurrence in the run. A miss continues at the first record after it.
///
/// ```text
/// records      a1 -> b -> a0 -> c -> d -> e
/// first run    [a -> a1, b, c]       ^
///              next -----------------+
/// ```
struct Segment<K> {
    entries: Box<[(K, Cursor)]>,
    next: Option<Position>,
}

/// Cache complete runs by journal address. A put only prepends records and a
/// resize can make two buckets share a tail. Reopening starts with an empty cache.
struct Chains<K> {
    runs: OnceLock<RwLock<Cache<Position, Segment<K>>>>,
}

impl<K: Array> Chains<K> {
    /// At most 131,072 key and cursor pairs per freezer. Each walk builds one run at a time.
    const RUN: usize = 128;
    const RUNS: NonZeroUsize = commonware_utils::NZUsize!(1024);

    const fn new() -> Self {
        Self {
            runs: OnceLock::new(),
        }
    }

    fn insert(&self, start: Position, mut entries: Vec<(K, Cursor)>, next: Option<Position>) {
        // Stable sorting keeps the first occurrence in newest-to-oldest order.
        entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
        entries.dedup_by(|a, b| a.0.as_ref() == b.0.as_ref());
        let run = Segment {
            entries: entries.into_boxed_slice(),
            next,
        };

        // A concurrent walk can have populated the same immutable run.
        self.runs
            .get_or_init(|| RwLock::new(Cache::new(Self::RUNS)))
            .write()
            .put(start, run);
    }

    /// Follow the live or captured records until the first full-key match.
    async fn find<F: Future<Output = Result<Record<K>, crate::journal::Error>>>(
        &self,
        key: &K,
        mut next: Option<Position>,
        unnecessary_reads: &raw::Counter,
        read: impl Fn(u64, u64) -> F,
    ) -> Result<Option<Cursor>, Error> {
        let mut entries = Vec::new();
        let mut start = next;
        let mut long = false;
        while let Some((section, position)) = next {
            // New heads must be checked before a cached tail. No lock spans I/O.
            if let Some(runs) = self.runs.get()
                && let Some(run) = runs.read().get(&(section, position))
            {
                if let Ok(i) = run
                    .entries
                    .binary_search_by(|(k, _)| k.as_ref().cmp(key.as_ref()))
                {
                    return Ok(Some(run.entries[i].1));
                }
                next = run.next;
                entries.clear();
                start = next;
                continue;
            }

            // Read only the key record. A head hit or singleton miss needs no scratch space.
            let record = read(section, position).await?;
            let cursor = Cursor::new(section, record.value_offset, record.value_size);
            if record.key.as_ref() == key.as_ref() {
                return Ok(Some(cursor));
            }
            unnecessary_reads.inc();
            next = record.next();
            if next.is_none() && !long && entries.len() < Self::RUN - 1 {
                break;
            }

            // Publish only complete runs. A short final run finishes a long chain.
            entries.push((record.key, cursor));
            if entries.len() == Self::RUN || next.is_none() {
                self.insert(start.unwrap(), std::mem::take(&mut entries), next);
                start = next;
                long = true;
            }
        }
        Ok(None)
    }
}

/// The freezer's state, boxed so the public [Freezer] handle stays pointer-sized.
struct Inner<E: Context, K: Array, V: CodecShared> {
    // Context for storage operations
    context: E,

    // Table configuration
    table_partition: String,
    table_size: u32,
    table_resize_frequency: u8,
    table_resize_chunk_size: u32,

    // Table blob that maps slots to key index chain heads
    table: E::Blob,

    // Shared by live lookups and reads pinned at an earlier head.
    chains: Arc<Chains<K>>,

    // Combined key index + value storage with crash recovery
    oversized: Oversized<E, Record<K>, V>,

    // Target size for value blob sections
    blob_target_size: u64,

    // Current section for new writes
    current_section: u64,
    // End of the last value in the current section
    current_value_size: u64,
    next_epoch: u64,

    // Sections with pending table updates to be synced
    modified_sections: BTreeSet<u64>,
    resizable: u32,
    resize_progress: Option<u32>,

    // Metrics
    puts: Counter,
    gets: Counter,
    has: Counter,
    unnecessary_reads: Counter,
    unnecessary_writes: Counter,
    resizes: Counter,
}

impl<E: Context, K: Array, V: CodecShared> Inner<E, K, V> {
    /// Calculate the byte offset for a table index.
    #[inline]
    const fn table_offset(table_index: u32) -> u64 {
        table_index as u64 * Entry::FULL_SIZE as u64
    }

    /// Parse table entries from a buffer.
    fn parse_entries(mut buf: impl Buf) -> Result<(Entry, Entry), Error> {
        let entry1 = Entry::read(&mut buf)?;
        let entry2 = Entry::read(&mut buf)?;
        Ok((entry1, entry2))
    }

    /// Read entries from the table blob.
    async fn read_table(blob: &E::Blob, table_index: u32) -> Result<(Entry, Entry), Error> {
        let offset = Self::table_offset(table_index);
        let read_buf = blob
            .read_at(offset, Entry::FULL_SIZE, ReadOptions::default())
            .await?;

        Self::parse_entries(read_buf.freeze())
    }

    /// Clear a non-empty table entry that is invalid or newer than `max_valid_epoch`.
    ///
    /// Returns whether the entry was cleared.
    async fn recover_entry(
        blob: &E::Blob,
        entry: &mut Entry,
        entry_offset: u64,
        max_valid_epoch: u64,
    ) -> Result<bool, Error> {
        if entry.is_empty() || (entry.is_valid() && entry.epoch <= max_valid_epoch) {
            return Ok(false);
        }
        debug!(
            valid_epoch = max_valid_epoch,
            entry_epoch = entry.epoch,
            "found invalid table entry"
        );
        *entry = Entry::new_empty();
        let zero_buf = IoBuf::from(&[0u8; Entry::SIZE]);
        blob.write_at(entry_offset, zero_buf, WriteOptions::default())
            .await?;
        Ok(true)
    }

    /// Clear every non-empty table entry that is invalid or newer than `max_valid_epoch`.
    ///
    /// Returns (modified, resizable) where:
    /// - modified: whether any entries were cleared
    /// - resizable: the number of entries that can be resized
    async fn recover_table(
        blob: &Arc<E::Blob>,
        table_size: u32,
        table_resize_frequency: u8,
        max_valid_epoch: u64,
        table_replay_buffer: NonZeroUsize,
    ) -> Result<(bool, u32), Error> {
        // Create a buffered reader for efficient scanning
        let blob_size = Self::table_offset(table_size);
        let mut reader = buffer::Read::new(Arc::clone(blob), blob_size, table_replay_buffer);

        // Iterate over all table entries and overwrite invalid ones
        let mut modified = false;
        let mut resizable = 0u32;
        for table_index in 0..table_size {
            let offset = Self::table_offset(table_index);

            // Read both entries from the buffer.
            let entry_buf = reader.read(Entry::FULL_SIZE).await?;
            let (mut entry1, mut entry2) = Self::parse_entries(entry_buf)?;

            // Check both entries
            let entry1_cleared =
                Self::recover_entry(blob, &mut entry1, offset, max_valid_epoch).await?;
            let entry2_cleared = Self::recover_entry(
                blob,
                &mut entry2,
                offset + Entry::SIZE as u64,
                max_valid_epoch,
            )
            .await?;
            modified |= entry1_cleared || entry2_cleared;

            // If the latest entry has reached the resize frequency, increment the resizable entries
            if let Some((_, _, added)) = Self::read_latest_entry(&entry1, &entry2)
                && added >= table_resize_frequency
            {
                resizable += 1;
            }
        }

        Ok((modified, resizable))
    }

    /// Determine the write offset for a table entry based on current entries and epoch.
    const fn compute_write_offset(entry1: &Entry, entry2: &Entry, epoch: u64) -> u64 {
        // If either entry matches the current epoch, overwrite it
        if !entry1.is_empty() && entry1.epoch == epoch {
            return 0;
        }
        if !entry2.is_empty() && entry2.epoch == epoch {
            return Entry::SIZE as u64;
        }

        // Otherwise, write to the older slot (or empty slot)
        match (entry1.is_empty(), entry2.is_empty()) {
            (true, _) => 0,                  // First slot is empty
            (_, true) => Entry::SIZE as u64, // Second slot is empty
            (false, false) => {
                if entry1.epoch < entry2.epoch {
                    0
                } else {
                    Entry::SIZE as u64
                }
            }
        }
    }

    /// Read the latest valid entry from two table slots.
    fn read_latest_entry(entry1: &Entry, entry2: &Entry) -> Option<(u64, u64, u8)> {
        match (
            !entry1.is_empty() && entry1.is_valid(),
            !entry2.is_empty() && entry2.is_valid(),
        ) {
            (true, true) => match entry1.epoch.cmp(&entry2.epoch) {
                Ordering::Greater => Some((entry1.section, entry1.position, entry1.added)),
                Ordering::Less => Some((entry2.section, entry2.position, entry2.added)),
                Ordering::Equal => {
                    unreachable!("two valid entries with the same epoch")
                }
            },
            (true, false) => Some((entry1.section, entry1.position, entry1.added)),
            (false, true) => Some((entry2.section, entry2.position, entry2.added)),
            (false, false) => None,
        }
    }

    /// Write a table entry to the appropriate slot based on epoch.
    async fn update_head(
        table: &E::Blob,
        table_index: u32,
        entry1: &Entry,
        entry2: &Entry,
        update: Entry,
    ) -> Result<(), Error> {
        // Calculate the base offset for this table index
        let table_offset = Self::table_offset(table_index);

        // Determine which slot to write to based on the provided entries
        let start = Self::compute_write_offset(entry1, entry2, update.epoch);

        // Write the new entry
        table
            .write_at(
                table_offset + start,
                update.encode(),
                WriteOptions::default(),
            )
            .await
            .map_err(Error::Runtime)
    }

    /// Initialize table with given size and sync.
    async fn init_table(blob: &E::Blob, table_size: u32) -> Result<(), Error> {
        let table_len = Self::table_offset(table_size);
        blob.resize(table_len).await?;
        blob.sync().await?;
        Ok(())
    }

    /// See [Freezer::init].
    async fn init(
        context: E,
        config: Config<V::Cfg>,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        // Validate that initial_table_size is a power of 2
        assert!(
            config.table_initial_size > 0 && config.table_initial_size.is_power_of_two(),
            "table_initial_size must be a power of 2"
        );

        // A missing or empty checkpoint starts fresh: delete all existing freezer data
        let reset = checkpoint.is_none_or(|checkpoint| checkpoint.is_empty());
        if reset {
            for partition in [
                &config.key_partition,
                &config.value_partition,
                &config.table_partition,
            ] {
                match context.remove(partition, None).await {
                    Ok(()) | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                    Err(err) => return Err(Error::Runtime(err)),
                }
            }
        }

        // Initialize the oversized journal. Self::sync returns a checkpoint only after the
        // oversized journal is durable, so recovery restores exactly the checkpointed state. It
        // never repairs away committed data the checkpoint covers, and it discards anything beyond
        // it. A reset restores the empty checkpoint over the wiped partitions.
        let oversized_cfg = OversizedConfig {
            index_partition: config.key_partition.clone(),
            value_partition: config.value_partition.clone(),
            index_page_cache: config.key_page_cache.clone(),
            index_write_buffer: config.key_write_buffer,
            value_write_buffer: config.value_write_buffer,
            replay_buffer: config.table_replay_buffer,
            compression: config.value_compression,
            codec_config: config.codec_config,
        };
        let oversized_context = context.child("oversized");
        let restored = checkpoint
            .filter(|checkpoint| !checkpoint.is_empty())
            .map_or((0, 0), |checkpoint| {
                (checkpoint.section, checkpoint.oversized_size)
            });
        let oversized: Oversized<E, Record<K>, V> =
            Oversized::init_with_checkpoint(oversized_context, oversized_cfg, restored).await?;

        // Open table blob
        let (table, table_len) = context
            .open(&config.table_partition, TABLE_BLOB_NAME)
            .await?;
        let table = Arc::new(table);

        // Determine checkpoint based on initialization scenario
        let (checkpoint, resizable) = match checkpoint {
            // Non-empty checkpoint: align existing data to it
            Some(checkpoint) if !checkpoint.is_empty() => {
                // A non-empty checkpoint against an empty table references data that does not exist
                if table_len == 0 {
                    return Err(Error::CheckpointMismatch);
                }
                assert!(
                    checkpoint.table_size > 0 && checkpoint.table_size.is_power_of_two(),
                    "table_size must be a power of 2"
                );

                // Resize the table if needed. Growing is never valid: the checkpoint publishes
                // only after the table sync completes, so a shorter table cannot back the
                // checkpointed entries, and zero-extending would fabricate empty heads.
                let expected_table_len = Self::table_offset(checkpoint.table_size);
                if table_len < expected_table_len {
                    return Err(Error::CheckpointMismatch);
                }
                let mut modified = if table_len != expected_table_len {
                    table.resize(expected_table_len).await?;
                    true
                } else {
                    false
                };

                // Validate and clean invalid entries
                let (table_modified, resizable) = Self::recover_table(
                    &table,
                    checkpoint.table_size,
                    config.table_resize_frequency.get(),
                    checkpoint.epoch,
                    config.table_replay_buffer,
                )
                .await?;
                if table_modified {
                    modified = true;
                }

                // Sync table if needed
                if modified {
                    table.sync().await?;
                }

                (checkpoint, resizable)
            }

            // Missing or empty checkpoint: reset wiped any existing data, so initialize a new table
            _ => {
                Self::init_table(&table, config.table_initial_size).await?;
                (Checkpoint::init(config.table_initial_size), 0)
            }
        };
        let table = Arc::into_inner(table).expect("table recovery reader must be closed");

        // Create metrics
        let puts = context.counter("puts", "number of put operations");
        let gets = context.counter("gets", "number of get operations");
        let has = context.counter("has", "number of has operations");
        let unnecessary_reads = context.counter(
            "unnecessary_reads",
            "number of unnecessary reads performed during key lookups",
        );
        let unnecessary_writes = context.counter(
            "unnecessary_writes",
            "number of unnecessary writes performed during resize",
        );
        let resizes = context.counter("resizes", "number of table resizing operations");
        let current_value_size = oversized.value_size(checkpoint.section).await?;

        Ok(Self {
            context,
            table_partition: config.table_partition,
            table_size: checkpoint.table_size,
            table_resize_frequency: config.table_resize_frequency.get(),
            table_resize_chunk_size: config.table_resize_chunk_size.get(),
            table,
            oversized,
            blob_target_size: config.value_target_size,
            current_section: checkpoint.section,
            current_value_size,
            next_epoch: checkpoint.epoch.checked_add(1).expect("epoch overflow"),
            modified_sections: BTreeSet::new(),
            chains: Arc::new(Chains::new()),
            resizable,
            resize_progress: None,
            puts,
            gets,
            has,
            unnecessary_reads,
            unnecessary_writes,
            resizes,
        })
    }

    /// Compute the table index for a given key.
    ///
    /// As the table doubles in size during a resize, each existing entry splits into two:
    /// one at the original index and another at a new index (original index + previous table size).
    ///
    /// For example, with an initial table size of 4 (2^2):
    /// - Initially: uses 2 bits of the hash, mapping to entries 0, 1, 2, 3.
    /// - After resizing to 8: uses 3 bits, entry 0 splits into indices 0 and 4.
    /// - After resizing to 16: uses 4 bits, entry 0 splits into indices 0 and 8, and so on.
    ///
    /// To determine the appropriate entry, we AND the key's hash with the current table size.
    fn table_index(&self, key: &K) -> u32 {
        let hash = Crc32::checksum(key.as_ref());
        hash & (self.table_size - 1)
    }

    /// At least half the entries must have reached the resize frequency.
    const fn should_resize(&self) -> bool {
        self.resizable >= self.table_size.div_ceil(2)
    }

    /// Determine which blob section to write to based on current blob size.
    async fn update_section(&mut self) -> Result<(), Error> {
        // If the current section has reached the target size, create a new section
        if self.current_value_size >= self.blob_target_size {
            self.current_section += 1;
            debug!(
                size = self.current_value_size,
                section = self.current_section,
                "updated section"
            );
            self.current_value_size = self.oversized.value_size(self.current_section).await?;
        }

        Ok(())
    }

    /// See [Freezer::put].
    async fn put(mut self: Box<Self>, key: K, value: &V) -> Result<(Box<Self>, Cursor), Error> {
        self.puts.inc();

        // Update the section if needed
        self.update_section().await?;

        // Get head of the chain from table
        let table_index = self.table_index(&key);
        let (entry1, entry2) = Self::read_table(&self.table, table_index).await?;
        let head = Self::read_latest_entry(&entry1, &entry2);

        // Create key entry with pointer to previous head (value location set by oversized.append)
        let key_entry = Record::new(
            key,
            head.map(|(section, position, _)| (section, position)),
            0,
            0,
        );

        // Write value and key entry (glob first, then index)
        let (position, value_offset, value_size);
        (self.oversized, position, value_offset, value_size) = self
            .oversized
            .append(self.current_section, key_entry, value)
            .await?;
        self.current_value_size = value_offset + u64::from(value_size);

        // Count each entry once, even when the counter saturates at the resize frequency.
        let previous = head.map_or(0, |(_, _, added)| added);
        let added = previous.saturating_add(1);
        let crossed =
            previous < self.table_resize_frequency && added >= self.table_resize_frequency;
        if crossed {
            self.resizable += 1;
        }

        // Update the old position
        self.modified_sections.insert(self.current_section);
        let new_entry = Entry::new(self.next_epoch, self.current_section, position, added);
        Self::update_head(&self.table, table_index, &entry1, &entry2, new_entry).await?;

        // If we're mid-resize and this entry has already been processed, update the new position too
        if let Some(resize_progress) = self.resize_progress
            && table_index < resize_progress
        {
            self.unnecessary_writes.inc();

            // The copy crosses the threshold on the same write.
            if crossed {
                self.resizable += 1;
            }

            // This entry has been processed, so we need to update the new position as well.
            //
            // The entries are still identical to the old ones, so we don't need to read them again.
            let new_table_index = self.table_size + table_index;
            let new_entry = Entry::new(self.next_epoch, self.current_section, position, added);
            Self::update_head(&self.table, new_table_index, &entry1, &entry2, new_entry).await?;
        }

        let cursor = Cursor::new(self.current_section, value_offset, value_size);
        Ok((self, cursor))
    }

    /// Get the value for a given [Cursor].
    async fn get_cursor(&self, cursor: Cursor) -> Result<V, Error> {
        let value = self
            .oversized
            .get_value(cursor.section(), cursor.offset(), cursor.size())
            .await?;

        Ok(value)
    }

    /// Resolve the mutable table slot before handing the chain to a reader.
    async fn head(&self, key: &K) -> Result<Option<(u64, u64)>, Error> {
        let (a, b) = Self::read_table(&self.table, self.table_index(key)).await?;
        Ok(Self::read_latest_entry(&a, &b).map(|(section, position, _)| (section, position)))
    }

    async fn find_key(&self, key: &K) -> Result<Option<Cursor>, Error> {
        self.chains
            .find(
                key,
                self.head(key).await?,
                self.unnecessary_reads.metric(),
                |section, position| self.oversized.get(section, position),
            )
            .await
    }

    /// Get the first value for a given key.
    async fn get_key(&self, key: &K) -> Result<Option<V>, Error> {
        self.gets.inc();

        let Some(cursor) = self.find_key(key).await? else {
            return Ok(None);
        };
        self.get_cursor(cursor).await.map(Some)
    }

    /// See [Freezer::get].
    async fn get<'a>(&'a self, identifier: Identifier<'a, K>) -> Result<Option<V>, Error> {
        match identifier {
            Identifier::Cursor(cursor) => self.get_cursor(cursor).await.map(Some),
            Identifier::Key(key) => self.get_key(key).await,
        }
    }

    /// See [Freezer::has].
    async fn has(&self, key: &K) -> Result<bool, Error> {
        self.has.inc();

        Ok(self.find_key(key).await?.is_some())
    }

    /// Resize the table by doubling its size and split each entry into two.
    async fn start_resize(&mut self) -> Result<(), Error> {
        // A table at the size limit cannot start another resize.
        let old_size = self.table_size;
        let Some(new_size) = old_size.checked_mul(2) else {
            return Ok(());
        };

        // Allocate the new half before tracking the resize.
        self.table.resize(Self::table_offset(new_size)).await?;
        self.resizes.inc();
        self.resize_progress = Some(0);
        debug!(old = old_size, new = new_size, "table resize started");

        Ok(())
    }

    /// Write a pair of entries to a buffer, replacing one slot with the new entry.
    fn rewrite_entries(buf: &mut impl BufMut, entry1: &Entry, entry2: &Entry, new_entry: &Entry) {
        if Self::compute_write_offset(entry1, entry2, new_entry.epoch) == 0 {
            new_entry.write(buf);
            entry2.write(buf);
        } else {
            entry1.write(buf);
            new_entry.write(buf);
        }
    }

    /// Continue a resize operation by processing the next chunk of entries.
    ///
    /// This function processes `table_resize_chunk_size` entries at a time, allowing the resize to
    /// be spread across multiple sync operations to avoid latency spikes.
    async fn advance_resize(&mut self) -> Result<(), Error> {
        // Compute the range to update
        let current_index = self.resize_progress.unwrap();
        let old_size = self.table_size;
        let chunk_end = (current_index + self.table_resize_chunk_size).min(old_size);
        let chunk_size = chunk_end - current_index;

        // Read the entire chunk
        let chunk_bytes = chunk_size as usize * Entry::FULL_SIZE;
        let read_offset = Self::table_offset(current_index);
        let mut read_buf = self
            .table
            .read_at(read_offset, chunk_bytes, ReadOptions::default())
            .await?
            .freeze();

        // Process each entry in the chunk
        let mut writes = IoBufMut::with_capacity(chunk_bytes);
        for _ in 0..chunk_size {
            // Parse the next two slots directly from the read stream.
            let (entry1, entry2) = Self::parse_entries(&mut read_buf)?;

            // Get the current head
            let head = Self::read_latest_entry(&entry1, &entry2);

            // Get the reset entry (may be empty)
            let reset_entry = match head {
                Some((section, position, added)) => {
                    // If the entry was at or over the threshold, decrement the resizable entries.
                    if added >= self.table_resize_frequency {
                        self.resizable -= 1;
                    }
                    Entry::new(self.next_epoch, section, position, 0)
                }
                None => Entry::new_empty(),
            };

            // Rewrite the entries
            Self::rewrite_entries(&mut writes, &entry1, &entry2, &reset_entry);
        }

        // Put the writes into the table.
        let writes = writes.freeze();
        let old_write = self
            .table
            .write_at(read_offset, writes.clone(), WriteOptions::default());
        let new_offset = Self::table_offset(old_size) + read_offset;
        let new_write = self
            .table
            .write_at(new_offset, writes, WriteOptions::default());
        try_join(old_write, new_write).await?;

        // Update progress
        if chunk_end >= old_size {
            // Resize complete
            self.table_size = old_size * 2;
            self.resize_progress = None;
            debug!(
                old = old_size,
                new = self.table_size,
                "table resize completed"
            );
        } else {
            // More chunks to process
            self.resize_progress = Some(chunk_end);
            debug!(current = current_index, chunk_end, "table resize progress");
        }

        Ok(())
    }

    /// See [Freezer::sync].
    async fn sync(mut self: Box<Self>) -> Result<(Box<Self>, Checkpoint), Error> {
        // Sync all modified sections for oversized journal
        self.oversized = self.oversized.sync(&self.modified_sections).await?;
        self.modified_sections.clear();

        // Start a resize (if needed)
        if self.should_resize() && self.resize_progress.is_none() {
            self.start_resize().await?;
        }

        // Continue a resize (if ongoing)
        if self.resize_progress.is_some() {
            self.advance_resize().await?;
        }

        // Sync updated table entries
        self.table.sync().await?;
        let stored_epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.checked_add(1).expect("epoch overflow");

        // Get size from oversized
        let oversized_size = self.oversized.size(self.current_section)?;

        let checkpoint = Checkpoint {
            epoch: stored_epoch,
            section: self.current_section,
            oversized_size,
            table_size: self.table_size,
        };
        Ok((self, checkpoint))
    }

    /// See [Freezer::close].
    async fn close(mut self: Box<Self>) -> Result<Checkpoint, Error> {
        // If we're mid-resize, complete it
        while self.resize_progress.is_some() {
            self.advance_resize().await?;
        }

        // Sync any pending updates before closing
        let (_, checkpoint) = self.sync().await?;

        Ok(checkpoint)
    }

    /// See [Freezer::destroy].
    async fn destroy(self) -> Result<(), Error> {
        // Destroy oversized journal
        self.oversized.destroy().await?;

        // Destroy the table
        drop(self.table);
        self.context
            .remove(&self.table_partition, Some(TABLE_BLOB_NAME))
            .await?;
        self.context.remove(&self.table_partition, None).await?;

        Ok(())
    }
}

/// Implementation of [Freezer].
///
/// Mutating functions consume the freezer and return it only on success: an error (or a dropped
/// future) destroys the handle.
pub struct Freezer<E: Context, K: Array, V: CodecShared>(Box<Inner<E, K, V>>);

impl<E: Context, K: Array, V: CodecShared> std::fmt::Debug for Freezer<E, K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Freezer")
            .field("current_section", &self.0.current_section)
            .field("next_epoch", &self.0.next_epoch)
            .finish_non_exhaustive()
    }
}

impl<E: Context, K: Array, V: CodecShared> Freezer<E, K, V> {
    /// Initialize a [Freezer] instance, aligning existing data to a [Checkpoint] when provided.
    ///
    /// Passing `None` or an empty [Checkpoint] deletes any existing freezer data and starts empty.
    pub async fn init(
        context: E,
        config: Config<V::Cfg>,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        Ok(Self(Box::new(
            Inner::init(context, config, checkpoint).await?,
        )))
    }

    /// Put a key-value pair into the [Freezer].
    /// If the key already exists, the value is updated.
    pub async fn put(mut self, key: K, value: &V) -> Result<(Self, Cursor), Error> {
        let cursor;
        (self.0, cursor) = self.0.put(key, value).await?;
        Ok((self, cursor))
    }

    /// Get the value for a given [Identifier].
    ///
    /// If a [Cursor] is known for the required key, it
    /// is much faster to use it than searching for a `key`.
    pub async fn get<'a>(&'a self, identifier: Identifier<'a, K>) -> Result<Option<V>, Error> {
        self.0.get(identifier).await
    }

    /// Check whether a value exists for a given key.
    ///
    /// Walks the same key index chain as [`Self::get`] with [`Identifier::Key`]
    /// but never reads values.
    pub async fn has(&self, key: &K) -> Result<bool, Error> {
        self.0.has(key).await
    }

    /// Sync all pending data in [Freezer].
    ///
    /// If the table needs to be resized, the resize will begin during this sync.
    /// The resize operation is performed incrementally across multiple sync calls
    /// to avoid a large latency spike (or unexpected long latency for [Freezer::put]).
    /// Each sync will process up to `table_resize_chunk_size` entries until the resize
    /// is complete.
    pub async fn sync(mut self) -> Result<(Self, Checkpoint), Error> {
        let checkpoint;
        (self.0, checkpoint) = self.0.sync().await?;
        Ok((self, checkpoint))
    }

    /// Close the [Freezer] and return a [Checkpoint] for recovery.
    pub async fn close(self) -> Result<Checkpoint, Error> {
        self.0.close().await
    }

    /// Close and remove any underlying blobs created by the [Freezer].
    ///
    /// A [Checkpoint] returned earlier stops describing the stored data once this is called, even
    /// if the call is interrupted. Retire it first and reopen with `None`, which removes whatever
    /// an interrupted destroy left behind.
    pub async fn destroy(self) -> Result<(), Error> {
        self.0.destroy().await
    }

    /// Capture the key and value prefixes after [Self::sync] without I/O.
    /// Buffered data can return [SectionNotFlushed](crate::journal::Error::SectionNotFlushed).
    /// Only the archive owner needs the key index.
    pub(crate) fn capture(
        &self,
        section: u64,
        keys: &mut Map<Arc<KeyReader<E::Blob, K>>>,
    ) -> Result<Reader<E::Blob, V>, Error> {
        let (index, values) = self.0.oversized.capture(section)?.into_parts();
        keys.insert(section, Arc::new(KeyReader(index)));
        Ok(values)
    }

    /// Read the table once. A later put can replace the head but cannot change any
    /// record reachable through the captured key sections.
    pub(crate) async fn prepare_key(
        &self,
        key: K,
        keys: &Map<Arc<KeyReader<E::Blob, K>>>,
    ) -> Result<
        Option<impl Future<Output = Result<Option<Cursor>, Error>> + Send + use<E, K, V>>,
        Error,
    > {
        self.0.gets.inc();
        let Some(head) = self.0.head(&key).await? else {
            return Ok(None);
        };

        // Cloning the radix map pins all sections the chain can cross.
        let keys = keys.clone();
        let chains = self.0.chains.clone();
        let unnecessary_reads = self.0.unnecessary_reads.metric().clone();
        Ok(Some(async move {
            let keys = &keys;
            chains
                .find(
                    &key,
                    Some(head),
                    &unnecessary_reads,
                    |section, position| async move {
                        let reader = keys
                            .get(section)
                            .ok_or(crate::journal::Error::SectionOutOfRange(section))?;
                        reader.0.get(position).await
                    },
                )
                .await
        }))
    }

    /// Sections that contain values.
    pub(crate) fn sections(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.oversized.value_sections()
    }

    /// Value sections the next [Self::sync] will flush.
    pub(crate) fn modified(&self) -> impl Iterator<Item = u64> + '_ {
        self.0.modified_sections.iter().copied()
    }

    /// Get the current progress of the resize operation.
    ///
    /// Returns `None` if the [Freezer] is not resizing.
    #[cfg(test)]
    pub fn resizing(&self) -> Option<u32> {
        self.0.resize_progress
    }

    /// Get the number of resizable entries.
    #[cfg(test)]
    pub fn resizable(&self) -> u32 {
        self.0.resizable
    }

    /// Get the current size of the table.
    #[cfg(test)]
    pub fn table_size(&self) -> u32 {
        self.0.table_size
    }
}

#[cfg(all(test, feature = "arbitrary"))]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    use commonware_utils::sequence::U64;

    commonware_conformance::conformance_tests! {
        CodecConformance<Cursor>,
        CodecConformance<Checkpoint>,
        CodecConformance<Entry>,
        CodecConformance<Record<U64>>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Copying;
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Runner, Storage, Supervisor as _, WriteOptions, buffer::paged::CacheRef, deterministic,
        deterministic::Context,
    };
    use commonware_utils::{
        NZU8, NZU16, NZU32, NZUsize, Widen,
        sequence::{FixedBytes, U64},
    };

    fn test_key(key: &str) -> FixedBytes<64> {
        let mut buf = [0u8; 64];
        let key = key.as_bytes();
        assert!(key.len() <= buf.len());
        buf[..key.len()].copy_from_slice(key);
        FixedBytes::new(buf)
    }

    fn test_key_at_index(table_size: u32, table_index: u32) -> FixedBytes<64> {
        assert!(table_size.is_power_of_two());
        assert!(table_index < table_size);

        for value in 0u64.. {
            let mut buf = [0u8; 64];
            let bytes = value.to_be_bytes();
            buf[..bytes.len()].copy_from_slice(&bytes);
            let key = FixedBytes::new(buf);
            if Crc32::checksum(key.as_ref()) & (table_size - 1) == table_index {
                return key;
            }
        }

        unreachable!("u64 key space exhausted");
    }

    type TestFreezer = Freezer<Context, U64, u64>;

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_freezer_futures_are_send(freezer: TestFreezer, key: U64) {
        is_send(freezer.get(Identifier::Key(&key)));
        is_send(freezer.put(key, &0u64));
    }

    #[allow(dead_code)]
    fn assert_freezer_destroy_is_send(freezer: TestFreezer) {
        is_send(freezer.destroy());
    }

    fn resize_config(table_initial_size: u32) -> Config<()> {
        Config {
            key_partition: "keys".into(),
            key_write_buffer: NZUsize!(1024),
            key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
            value_partition: "values".into(),
            value_compression: None,
            value_write_buffer: NZUsize!(1024),
            value_target_size: 1024 * 1024,
            table_partition: "table".into(),
            table_initial_size,
            table_resize_frequency: NZU8!(u8::MAX),
            table_resize_chunk_size: NZU32!(2),
            table_replay_buffer: NZUsize!(1024),
            codec_config: (),
        }
    }

    #[test]
    fn completed_walk_reuses_the_chain_for_other_keys() {
        deterministic::Runner::default().start(|context| async move {
            // The same key can occur twice. A lookup must return its newest value.
            let mut freezer = TestFreezer::init(context, resize_config(1), None)
                .await
                .unwrap();
            for i in 0..128 {
                (freezer, _) = freezer.put(U64::new(i), &i).await.unwrap();
            }
            let first = U64::new(0);
            (freezer, _) = freezer.put(first.clone(), &200).await.unwrap();

            // One complete miss covers the chain for a different miss and an old hit.
            assert!(!freezer.has(&U64::new(500)).await.unwrap());
            let reads = freezer.0.unnecessary_reads.get();
            assert_eq!(reads, 129);
            assert!(!freezer.has(&U64::new(501)).await.unwrap());
            assert_eq!(
                freezer.get(Identifier::Key(&U64::new(1))).await.unwrap(),
                Some(1)
            );
            assert_eq!(
                freezer.get(Identifier::Key(&first)).await.unwrap(),
                Some(200)
            );
            assert_eq!(freezer.0.unnecessary_reads.get(), reads);

            // A new record takes precedence over the cached chain.
            (freezer, _) = freezer.put(first.clone(), &300).await.unwrap();
            assert_eq!(
                freezer.get(Identifier::Key(&first)).await.unwrap(),
                Some(300)
            );
            assert!(!freezer.has(&U64::new(502)).await.unwrap());
            assert_eq!(freezer.0.unnecessary_reads.get(), reads + 1);
        });
    }

    #[test]
    fn prepared_walk_shares_runs_across_resize() {
        deterministic::Runner::default().start(|context| async move {
            // Two complete runs and a tail span several journal sections.
            let mut cfg = resize_config(1);
            cfg.value_target_size = 256;
            let mut freezer = TestFreezer::init(context.child("write"), cfg.clone(), None)
                .await
                .unwrap();
            for i in 0..257 {
                (freezer, _) = freezer.put(U64::new(i), &i).await.unwrap();
            }
            let (freezer, checkpoint) = freezer.sync().await.unwrap();
            assert_eq!(freezer.table_size(), 2);
            let mut keys = Map::new();
            for section in freezer.sections() {
                freezer.capture(section, &mut keys).unwrap();
            }

            // A prepared miss fills all three runs. Both buckets share the old head.
            let read = freezer
                .prepare_key(U64::new(500), &keys)
                .await
                .unwrap()
                .unwrap();
            drop(keys);
            assert!(read.await.unwrap().is_none());
            assert_eq!(freezer.0.unnecessary_reads.get(), 257);
            for i in [0, 1, 128, 255, 256] {
                assert_eq!(
                    freezer.get(Identifier::Key(&U64::new(i))).await.unwrap(),
                    Some(i)
                );
            }
            assert_eq!(freezer.0.unnecessary_reads.get(), 257);
            drop(freezer);

            // Recovery starts cold and retains the same answers.
            let freezer = TestFreezer::init(context.child("reopen"), cfg, Some(checkpoint))
                .await
                .unwrap();
            assert_eq!(
                freezer.get(Identifier::Key(&U64::new(0))).await.unwrap(),
                Some(0)
            );
            assert_eq!(freezer.0.unnecessary_reads.get(), 256);
        });
    }

    #[test]
    fn single_bucket_waits_for_the_resize_frequency() {
        deterministic::Runner::default().start(|context| async move {
            // One bucket is enough to grow the table only after it reaches the threshold.
            let mut freezer = TestFreezer::init(context, resize_config(1), None)
                .await
                .unwrap();
            for value in 0..254 {
                (freezer, _) = freezer.put(U64::new(0), &value).await.unwrap();
            }
            assert_eq!(freezer.resizable(), 0);
            (freezer, _) = freezer.sync().await.unwrap();
            assert_eq!(freezer.table_size(), 1);

            // The next put makes the sole bucket eligible.
            let (freezer, _) = freezer.put(U64::new(0), &254).await.unwrap();
            assert_eq!(freezer.resizable(), 1);
            let (freezer, _) = freezer.sync().await.unwrap();
            assert_eq!(freezer.table_size(), 2);
        });
    }

    #[test]
    fn sync_at_maximum_table_size_does_not_count_a_resize() {
        deterministic::Runner::default().start(|context| async move {
            // Only the size and eligible count enter the decision. A table at the limit
            // needs no bucket I/O, so keep the backing blob small.
            let mut freezer = TestFreezer::init(context, resize_config(1), None)
                .await
                .unwrap();
            freezer.0.table_size = 1 << 31;
            freezer.0.resizable = 1 << 30;

            // Half the buckets qualify, but the table cannot grow again.
            let (freezer, _) = freezer.sync().await.unwrap();
            assert_eq!(freezer.resizing(), None);
            assert_eq!(freezer.0.resizes.get(), 0);
        });
    }

    #[test]
    fn saturated_buckets_count_once_during_resize_and_recovery() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = resize_config(4);
            let mut freezer =
                Freezer::<_, FixedBytes<64>, u8>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .unwrap();

            // Bucket 2 triggers a resize. The next writes to bucket 0 also update its copy.
            //
            //   bucket   eligible before sync   eligible after sync
            //      0            1                      1
            //      2            2                      1   reset buckets 0 and 1
            //      0            3                      2   reset buckets 2 and 3
            for (bucket, eligible, remaining) in [(0, 1, 1), (2, 2, 1), (0, 3, 2)] {
                let key = test_key_at_index(4, bucket);
                for value in 0..=u8::MAX {
                    (freezer, _) = freezer.put(key.clone(), &value).await.unwrap();
                }
                assert_eq!(freezer.resizable(), eligible);
                (freezer, _) = freezer.sync().await.unwrap();
                assert_eq!(freezer.resizable(), remaining);
            }

            // An idle sync must leave the two eligible entries in the eight-entry table.
            let (freezer, checkpoint) = freezer.sync().await.unwrap();
            assert_eq!(freezer.table_size(), 8);
            assert_eq!(freezer.resizing(), None);
            drop(freezer);

            // Recovery counts the same two entries from the table.
            let freezer = Freezer::<_, FixedBytes<64>, u8>::init(
                context.child("reopen"),
                cfg,
                Some(checkpoint),
            )
            .await
            .unwrap();
            assert_eq!(freezer.resizable(), 2);
        });
    }

    /// Recovery durably zeroes a table slot that a torn write left invalid, so the bucket's next
    /// put finds an empty slot beside the committed head.
    #[test_traced]
    fn recovery_zeroes_torn_table_slot() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 4,
                table_resize_frequency: NZU8!(4),
                table_resize_chunk_size: NZU32!(4),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            // Commit one key, leaving its bucket with a valid slot beside an empty one.
            let key = test_key_at_index(4, 0);
            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .unwrap();
            let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
            let checkpoint = freezer.close().await.unwrap();
            let (blob, _) = context.open(&cfg.table_partition, b"table").await.unwrap();
            let bucket = blob
                .read_at(0, Entry::FULL_SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            let (slot0, slot1) =
                Inner::<Context, FixedBytes<64>, i32>::parse_entries(Copying(bucket.as_ref()))
                    .unwrap();
            assert!(slot0.is_valid() && slot1.is_empty());

            // Tear a write of the next epoch's entry into the empty slot so that everything lands
            // except its CRC.
            let torn = Entry::new(checkpoint.epoch + 1, 0, 1, 2).encode();
            let offset: u64 = Widen::widen(Entry::SIZE);
            blob.write_at(
                offset,
                torn.as_ref()[..Entry::SIZE - crc32::Digest::SIZE].to_vec(),
                WriteOptions::SYNC,
            )
            .await
            .unwrap();
            drop(blob);

            // Recovery keeps the committed head.
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .unwrap();
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), Some(42));
            drop(freezer);

            // The torn slot is zeroed, and the zeroing is durable.
            let (blob, _) = context.open(&cfg.table_partition, b"table").await.unwrap();
            let slot = blob
                .read_at(offset, Entry::SIZE, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();
            assert_eq!(slot.as_ref(), &[0u8; Entry::SIZE]);
        });
    }

    #[test_traced]
    fn issue_2966_regression() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                // Use 4 entries but only insert to 2, leaving 2 empty
                table_initial_size: 4,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(4),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("first"), cfg.clone(), None)
                    .await
                    .unwrap();

            // Insert only 2 keys to different entries. With table_size=4, entries 2 and 3
            // should remain empty.
            let (freezer, _) = freezer.put(test_key("key0"), &0).await.unwrap();
            let (freezer, _) = freezer.put(test_key("key2"), &1).await.unwrap();
            freezer.close().await.unwrap();

            let (blob, size) = context.open(&cfg.table_partition, b"table").await.unwrap();
            let table_data = blob
                .read_at(0, size as usize, ReadOptions::default())
                .await
                .unwrap()
                .coalesce();

            // Verify resize happened (table doubled from 4 to 8)
            let num_entries = size as usize / Entry::FULL_SIZE;
            assert_eq!(num_entries, 8);

            // Count entries where both slots are truly empty. The bug would cause empty
            // entries to have one slot with epoch != 0 and valid CRC.
            let mut both_empty_count = 0;
            for entry_idx in 0..num_entries {
                let offset = entry_idx * Entry::FULL_SIZE;
                let buf = &table_data.as_ref()[offset..offset + Entry::FULL_SIZE];
                let (slot0, slot1) =
                    Inner::<Context, FixedBytes<64>, i32>::parse_entries(Copying(buf)).unwrap();
                if slot0.is_empty() && slot1.is_empty() {
                    both_empty_count += 1;
                }
            }
            // 2 keys in 4 entries = 2 empty. After resize to 8, those become 4 empty.
            assert_eq!(both_empty_count, 4);
        });
    }

    #[test_traced]
    fn issue_2955_regression() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 4,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(4),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            // Create freezer with data
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(test_key("key0"), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };

            // Corrupt the CRC in both slots of the table entry
            {
                let (blob, _) = context.open(&cfg.table_partition, b"table").await.unwrap();
                let entry_data = blob
                    .read_at(0, Entry::FULL_SIZE, ReadOptions::default())
                    .await
                    .unwrap();
                let mut corrupted = entry_data.coalesce();
                // Corrupt CRC of first slot (last 4 bytes of first slot)
                corrupted.as_mut()[Entry::SIZE - 4] ^= 0xFF;
                // Corrupt CRC of second slot (last 4 bytes of second slot)
                corrupted.as_mut()[Entry::FULL_SIZE - 4] ^= 0xFF;
                blob.write_at(0, corrupted, WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Reopen to trigger recovery. The bug would set both cleared entries to
            // Entry::new(0,0,0,0) which has is_empty()=false and is_valid()=true.
            // read_latest_entry would then see two "valid" entries with epoch=0 and
            // panic on unreachable!().
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .unwrap();
            drop(freezer);
        });
    }

    #[test_traced]
    fn no_checkpoint_deletes_partial_sync_resize() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(1),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let key = test_key_at_index(4, 3);

            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();

                assert_eq!(freezer.resizing(), Some(1));
                assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), Some(42));
            }

            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("second"), cfg.clone(), None)
                    .await
                    .unwrap();
            assert_eq!(freezer.table_size(), 2);
            assert_eq!(freezer.resizing(), None);
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn empty_checkpoint_deletes_existing_data() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(1),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let key = test_key_at_index(4, 3);

            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), Some(42));
            }

            let checkpoint = Checkpoint {
                epoch: 0,
                section: 0,
                oversized_size: 0,
                table_size: 0,
            };
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .unwrap();
            assert_eq!(freezer.table_size(), 2);
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn no_checkpoint_deletes_close_started_partial_resize() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(1),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let key = test_key_at_index(4, 3);

            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
                let checkpoint = freezer.close().await.unwrap();
                assert_eq!(checkpoint.table_size, 2);
            }

            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("second"), cfg.clone(), None)
                    .await
                    .unwrap();
            assert_eq!(freezer.table_size(), 2);
            assert_eq!(freezer.resizing(), None);
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn no_checkpoint_deletes_completed_resize() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(2),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let key = test_key_at_index(4, 3);

            {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
                let (freezer, checkpoint) = freezer.sync().await.unwrap();

                assert_eq!(checkpoint.table_size, 4);
                assert_eq!(freezer.resizing(), None);
                assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), Some(42));
            }

            let freezer =
                Freezer::<_, FixedBytes<64>, i32>::init(context.child("second"), cfg.clone(), None)
                    .await
                    .unwrap();
            assert_eq!(freezer.table_size(), 2);
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn checkpoint_rewinds_completed_resize() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(2),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };
            let key = test_key_at_index(4, 3);

            let stale_checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, stale_checkpoint) = freezer.sync().await.unwrap();
                assert_eq!(stale_checkpoint.table_size, 2);

                let (freezer, _) = freezer.put(key.clone(), &42).await.unwrap();
                let (freezer, checkpoint) = freezer.sync().await.unwrap();
                assert_eq!(checkpoint.table_size, 4);
                assert_eq!(freezer.resizing(), None);
                assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), Some(42));

                stale_checkpoint
            };

            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(stale_checkpoint),
            )
            .await
            .unwrap();
            assert_eq!(freezer.table_size(), 2);
            assert_eq!(freezer.get(Identifier::Key(&key)).await.unwrap(), None);
        });
    }

    #[test_traced]
    fn non_empty_checkpoint_against_empty_table_errors() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(1),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            let checkpoint = Checkpoint {
                epoch: 1,
                section: 0,
                oversized_size: 0,
                table_size: 2,
            };
            let result = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("storage"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await;
            assert!(matches!(result, Err(Error::CheckpointMismatch)));
        });
    }

    /// A durable checkpoint's table fsync completed at the checkpointed size, so a shorter
    /// (but non-empty) table is corruption. Initialization must reject it rather than grow the
    /// table with fabricated empty entries, and retries must fail identically.
    #[test_traced]
    fn non_empty_checkpoint_against_short_table_errors() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 2,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(1),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            let short_len = Entry::FULL_SIZE as u64;
            let (table, _) = context
                .open(&cfg.table_partition, TABLE_BLOB_NAME)
                .await
                .unwrap();
            table.resize(short_len).await.unwrap();
            table.sync().await.unwrap();
            drop(table);

            let checkpoint = Checkpoint {
                epoch: 1,
                section: 0,
                oversized_size: 0,
                table_size: 2,
            };
            for child in ["first", "retry"] {
                let result = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child(child),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await;
                assert!(matches!(result, Err(Error::CheckpointMismatch)));
            }

            // The rejection must not resize the table.
            let (_, size) = context
                .open(&cfg.table_partition, TABLE_BLOB_NAME)
                .await
                .unwrap();
            assert_eq!(size, short_len);
        });
    }

    #[test_traced]
    fn corrupted_committed_value_surfaces_at_read() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 10 * 1024 * 1024,
                table_partition: "test-table".into(),
                table_initial_size: 4,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(4),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            // Create freezer with committed data
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(test_key("key0"), &42).await.unwrap();
                let (freezer, _) = freezer.put(test_key("key1"), &43).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };
            assert!(checkpoint.oversized_size > 0);

            // Corrupt the last committed value's checksum in the value journal
            {
                let (blob, len) = context
                    .open(&cfg.value_partition, &checkpoint.section.to_be_bytes())
                    .await
                    .unwrap();
                let byte = blob
                    .read_at(len - 1, 1, ReadOptions::default())
                    .await
                    .unwrap();
                let mut corrupted = byte.coalesce();
                corrupted.as_mut()[0] ^= 0xFF;
                blob.write_at(len - 1, corrupted, WriteOptions::SYNC)
                    .await
                    .unwrap();
            }

            // Recovery restores the checkpointed state without probing committed
            // values, so init succeeds and the corruption surfaces at read on
            // exactly the affected key.
            let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                context.child("second"),
                cfg.clone(),
                Some(checkpoint),
            )
            .await
            .unwrap();
            assert!(matches!(
                freezer.get(Identifier::Key(&test_key("key1"))).await,
                Err(Error::Journal(crate::journal::Error::ChecksumMismatch(
                    _,
                    _
                )))
            ));
            assert_eq!(
                freezer
                    .get(Identifier::Key(&test_key("key0")))
                    .await
                    .unwrap(),
                Some(42)
            );

            // The freezer remains usable
            let (freezer, _) = freezer.put(test_key("key2"), &44).await.unwrap();
            let (freezer, _) = freezer.sync().await.unwrap();
            assert_eq!(
                freezer
                    .get(Identifier::Key(&test_key("key2")))
                    .await
                    .unwrap(),
                Some(44)
            );
        });
    }

    #[test_traced]
    fn incomplete_committed_section_fails_init() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // A tiny value target so every put seals a section
            let cfg = super::super::Config {
                key_partition: "test-key-index".into(),
                key_write_buffer: NZUsize!(1024),
                key_page_cache: CacheRef::new(NZU16!(1024), NZUsize!(10)),
                value_partition: "test-value-journal".into(),
                value_compression: None,
                value_write_buffer: NZUsize!(1024),
                value_target_size: 8,
                table_partition: "test-table".into(),
                table_initial_size: 4,
                table_resize_frequency: NZU8!(1),
                table_resize_chunk_size: NZU32!(4),
                table_replay_buffer: NZUsize!(64 * 1024),
                codec_config: (),
            };

            // Create freezer with committed data across multiple sections
            let checkpoint = {
                let freezer = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child("first"),
                    cfg.clone(),
                    None,
                )
                .await
                .unwrap();
                let (freezer, _) = freezer.put(test_key("key0"), &42).await.unwrap();
                let (freezer, _) = freezer.put(test_key("key1"), &43).await.unwrap();
                let (freezer, _) = freezer.sync().await.unwrap();
                freezer.close().await.unwrap()
            };
            assert!(checkpoint.section > 0);

            // Truncate the first committed section's values, simulating lost durable
            // state below the checkpoint
            {
                let (blob, len) = context
                    .open(&cfg.value_partition, &0u64.to_be_bytes())
                    .await
                    .unwrap();
                assert!(len > 0);
                blob.resize(len - 1).await.unwrap();
                blob.sync().await.unwrap();
            }

            // The checkpoint covers the damaged section, so init must fail rather than
            // silently absorb the loss. Nothing is repaired, so the failure persists
            // across restarts.
            for instance in ["second", "third"] {
                let result = Freezer::<_, FixedBytes<64>, i32>::init(
                    context.child(instance),
                    cfg.clone(),
                    Some(checkpoint),
                )
                .await;
                assert!(matches!(
                    result,
                    Err(Error::Journal(crate::journal::Error::Corruption(_)))
                ));
            }
        });
    }
}
