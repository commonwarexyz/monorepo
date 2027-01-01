//! Helpers shared by the Archive benchmarks.

use commonware_codec::config::RangeCfg;
use commonware_runtime::{
    BLOB_PAGE_SIZE, Handle,
    buffer::paged::{CacheRef, page_size},
    tokio::Context,
};
use commonware_storage::{
    archive::{Archive as ArchiveTrait, Identifier, immutable, prunable},
    journal::segmented::value_cache::ValueCache,
    translator::TwoCap,
};
use commonware_utils::{NZU8, NZU32, NZU64, NZUsize, sequence::FixedBytes, sync::Mutex, test_rng};
use rand::Rng;
use std::{
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::Duration,
};

/// Number of bytes that can be buffered in a section before being written to a
/// [commonware_runtime::Blob].
const WRITE_BUFFER: usize = 8 * 1024 * 1024; // 8MB

/// Number of items per section. Pruning deletes whole sections.
pub const ITEMS_PER_SECTION: u64 = 16_384;

/// Number of bytes to buffer when replaying a [commonware_runtime::Blob].
const REPLAY_BUFFER: usize = 1024 * 1024; // 1MB

/// Page size for the page cache.
const PAGE_SIZE: NonZeroU16 = page_size(BLOB_PAGE_SIZE);

/// The number of pages to cache in the page cache (8,192 * 4KB = 32MB).
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(8_192);

/// The number of values to cache (1,024 * 64KB = 64MB).
pub const VALUE_CACHE_SIZE: NonZeroUsize = NZUsize!(1_024);

/// Key type (fixed-length) and value type (variable-length for large values).
pub type Key = FixedBytes<64>;
pub type Val = Vec<u8>;

/// Size of values in bytes (64KB, representative of block data).
const VALUE_SIZE: usize = 65536;

/// Archive variant to benchmark.
#[derive(Debug, Clone, Copy)]
pub enum Variant {
    Immutable,
    Prunable,
}

impl Variant {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Immutable => "immutable",
            Self::Prunable => "prunable",
        }
    }
}

/// Partition prefix of the archive every benchmark measures.
pub const PREFIX: &str = "archive-bench";

/// Prunable archive configuration with the given section size, stored in partitions that start
/// with `prefix`, that caches its values in `value_cache`.
pub fn prunable_config<V>(
    prefix: &str,
    items_per_section: NonZeroU64,
    compression: Option<u8>,
    value_cache: Option<ValueCache<V>>,
) -> prunable::Config<TwoCap, (RangeCfg<usize>, ()), V> {
    prunable::Config {
        value_cache,
        translator: TwoCap,
        metadata_partition: format!("{prefix}-metadata"),
        key_partition: format!("{prefix}-key"),
        key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        value_partition: format!("{prefix}-value"),
        compression,
        codec_config: (RangeCfg::new(..), ()),
        items_per_section,
        key_write_buffer: NZUsize!(WRITE_BUFFER),
        value_write_buffer: NZUsize!(WRITE_BUFFER),
        replay_buffer: NZUsize!(REPLAY_BUFFER),
    }
}

/// Concrete archive types
pub enum Archive {
    Immutable(immutable::Archive<Context, Key, Val>),
    Prunable(prunable::Archive<TwoCap, Context, Key, Val>),
}

impl Archive {
    /// Initialize a new archive based on variant
    pub async fn init(ctx: Context, variant: Variant, compression: Option<u8>) -> Self {
        Self::init_in(ctx, variant, compression, PREFIX).await
    }

    /// Initialize a new archive based on variant, stored in partitions that start with `prefix`.
    pub async fn init_in(
        ctx: Context,
        variant: Variant,
        compression: Option<u8>,
        prefix: &str,
    ) -> Self {
        match variant {
            Variant::Immutable => {
                let cfg = immutable::Config {
                    value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
                    metadata_partition: format!("{prefix}-metadata"),
                    freezer_table_partition: format!("{prefix}-freezer-table"),
                    freezer_table_initial_size: 131_072,
                    freezer_table_resize_frequency: NZU8!(4),
                    freezer_table_resize_chunk_size: NZU32!(1024),
                    freezer_key_partition: format!("{prefix}-freezer-key"),
                    freezer_key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    freezer_value_partition: format!("{prefix}-freezer-value"),
                    freezer_value_target_size: 128 * 1024 * 1024,
                    freezer_value_compression: compression,
                    ordinal_partition: format!("{prefix}-ordinal"),
                    items_per_section: NZU64!(ITEMS_PER_SECTION),
                    freezer_key_write_buffer: NZUsize!(WRITE_BUFFER),
                    freezer_value_write_buffer: NZUsize!(WRITE_BUFFER),
                    ordinal_write_buffer: NZUsize!(WRITE_BUFFER),
                    replay_buffer: NZUsize!(REPLAY_BUFFER),
                    codec_config: (RangeCfg::new(..), ()),
                };
                Self::Immutable(immutable::Archive::init(ctx, cfg).await.unwrap())
            }
            Variant::Prunable => {
                let cfg = prunable_config(
                    prefix,
                    NZU64!(ITEMS_PER_SECTION),
                    compression,
                    Some(ValueCache::new(VALUE_CACHE_SIZE)),
                );
                Self::Prunable(prunable::Archive::init(ctx, cfg).await.unwrap())
            }
        }
    }

    /// Return a handle that reads the archive by index.
    pub fn reader(&self) -> Reader {
        match self {
            Self::Immutable(a) => Reader::Immutable(a.reader()),
            Self::Prunable(a) => Reader::Prunable(a.reader()),
        }
    }
}

/// Concrete reader types
#[derive(Clone)]
pub enum Reader {
    Immutable(immutable::Reader<Context, Val>),
    Prunable(prunable::Reader<Context, Key, Val>),
}

impl Reader {
    /// Read the value stored at `index`, if the reader sees one.
    pub async fn get(&self, index: u64) -> Option<Val> {
        match self {
            Self::Immutable(r) => r.get(index).await.unwrap(),
            Self::Prunable(r) => r.get(index).await.unwrap(),
        }
    }
}

// Implement Archive trait methods for the enum
impl ArchiveTrait for Archive {
    type Key = Key;
    type Value = Val;

    async fn put(
        self,
        index: u64,
        key: Key,
        value: &Val,
    ) -> Result<Self, commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => a.put(index, key, value).await.map(Self::Immutable),
            Self::Prunable(a) => a.put(index, key, value).await.map(Self::Prunable),
        }
    }

    async fn get(
        &self,
        identifier: Identifier<'_, Key>,
    ) -> Result<Option<Val>, commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => a.get(identifier).await,
            Self::Prunable(a) => a.get(identifier).await,
        }
    }

    async fn has(
        &self,
        identifier: Identifier<'_, Key>,
    ) -> Result<bool, commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => a.has(identifier).await,
            Self::Prunable(a) => a.has(identifier).await,
        }
    }

    fn next_gap(&self, index: u64) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Immutable(a) => a.next_gap(index),
            Self::Prunable(a) => a.next_gap(index),
        }
    }

    fn missing_items(&self, index: u64, max: usize) -> Vec<u64> {
        match self {
            Self::Immutable(a) => a.missing_items(index, max),
            Self::Prunable(a) => a.missing_items(index, max),
        }
    }

    fn ranges(&self) -> impl Iterator<Item = (u64, u64)> {
        match self {
            Self::Immutable(a) => a.ranges().collect::<Vec<_>>().into_iter(),
            Self::Prunable(a) => a.ranges().collect::<Vec<_>>().into_iter(),
        }
    }

    fn ranges_from(&self, from: u64) -> impl Iterator<Item = (u64, u64)> {
        match self {
            Self::Immutable(a) => a.ranges_from(from).collect::<Vec<_>>().into_iter(),
            Self::Prunable(a) => a.ranges_from(from).collect::<Vec<_>>().into_iter(),
        }
    }

    fn first_index(&self) -> Option<u64> {
        match self {
            Self::Immutable(a) => a.first_index(),
            Self::Prunable(a) => a.first_index(),
        }
    }

    fn last_index(&self) -> Option<u64> {
        match self {
            Self::Immutable(a) => a.last_index(),
            Self::Prunable(a) => a.last_index(),
        }
    }

    async fn sync(self) -> Result<Self, commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => a.sync().await.map(Self::Immutable),
            Self::Prunable(a) => a.sync().await.map(Self::Prunable),
        }
    }

    async fn start_sync(self) -> Result<(Self, Handle<()>), commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => {
                let (a, handle) = a.start_sync().await?;
                Ok((Self::Immutable(a), handle))
            }
            Self::Prunable(a) => {
                let (a, handle) = a.start_sync().await?;
                Ok((Self::Prunable(a), handle))
            }
        }
    }

    async fn destroy(self) -> Result<(), commonware_storage::archive::Error> {
        match self {
            Self::Immutable(a) => a.destroy().await,
            Self::Prunable(a) => a.destroy().await,
        }
    }
}

/// Number, sum and slowest of the calls given to [typical_total] since the last
/// [report_calls].
static CALLS: Mutex<(u32, Duration, Duration)> = Mutex::new((0, Duration::ZERO, Duration::ZERO));

/// Estimate the sample total from the mean of the middle half of `calls`.
///
/// Trimming both tails limits the effect of occasional stalls. [report_calls] includes every call
/// so the untrimmed mean and maximum remain visible.
pub fn typical_total(calls: &mut [Duration]) -> Duration {
    {
        let mut all = CALLS.lock();
        all.0 += calls.len() as u32;
        all.1 += calls.iter().sum::<Duration>();
        all.2 = all.2.max(calls.iter().copied().max().unwrap_or_default());
    }
    calls.sort_unstable();
    let middle = &calls[calls.len() / 4..calls.len() - calls.len() / 4];
    if middle.is_empty() {
        return Duration::ZERO;
    }
    let total =
        middle.iter().sum::<Duration>().as_nanos() * calls.len() as u128 / middle.len() as u128;
    Duration::from_nanos(u64::try_from(total).expect("sample time must fit in nanoseconds"))
}

/// Report the mean and maximum of all calls passed to [typical_total] since the last report.
pub fn report_calls(id: &str) {
    let (count, total, slowest) = std::mem::take(&mut *CALLS.lock());
    if count > 0 {
        eprintln!(
            "calls id={id} n={count} mean={:?} max={slowest:?}",
            total / count
        );
    }
}

/// Append `count` random (index,key,value) triples and sync once.
pub async fn append_random(mut archive: Archive, count: u64) -> (Archive, Vec<Key>) {
    let mut rng = test_rng();
    let mut key_buf = [0u8; 64];

    let mut keys = Vec::with_capacity(count as usize);
    for i in 0..count {
        rng.fill_bytes(&mut key_buf);
        let key = Key::new(key_buf);
        keys.push(key.clone());

        let mut val_buf = vec![0u8; VALUE_SIZE];
        rng.fill_bytes(&mut val_buf);
        archive = archive.put(i, key, &val_buf).await.unwrap();
    }
    archive = archive.sync().await.unwrap();
    (archive, keys)
}
