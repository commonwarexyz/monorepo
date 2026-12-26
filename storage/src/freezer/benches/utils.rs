//! Helpers shared by the Freezer benchmarks.

use commonware_runtime::{
    BLOB_PAGE_SIZE,
    buffer::paged::{CacheRef, page_size},
    tokio::Context,
};
use commonware_storage::{
    freezer::{Checkpoint, Config, Freezer},
    journal::segmented::value_cache::ValueCache,
};
use commonware_utils::{NZU8, NZU32, NZUsize, TestRng, sequence::FixedBytes};
use rand::Rng;
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32, NonZeroUsize};

/// Number of bytes that can be buffered before being written to disk.
const WRITE_BUFFER: usize = 1024 * 1024; // 1MB

/// Target size of each value section before creating a new one.
const VALUE_TARGET_SIZE: u64 = 100 * 1024 * 1024; // 100MB

/// Initial size of the table.
const TABLE_INITIAL_SIZE: u32 = 65_536;

/// Number of items added to a table entry before resize.
const TABLE_RESIZE_FREQUENCY: NonZeroU8 = NZU8!(4);

/// Number of items to process per chunk during resize.
const TABLE_RESIZE_CHUNK_SIZE: NonZeroU32 = NZU32!(1024);

/// Size of the replay buffer when scanning the table.
const TABLE_REPLAY_BUFFER: usize = 1024 * 1024; // 1MB

/// Partition for [Freezer] keys.
pub const KEY_PARTITION: &str = "freezer-bench-key";

/// Partition for [Freezer] values.
pub const VALUE_PARTITION: &str = "freezer-bench-value";

/// Partition for [Freezer] table benchmarks.
pub const TABLE_PARTITION: &str = "freezer-bench-table";

/// Use a "prod sized" page size to test the performance of the journal.
const PAGE_SIZE: NonZeroU16 = page_size(BLOB_PAGE_SIZE);

/// The number of pages to cache in the page cache.
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10_000);

/// The number of values to cache.
const VALUE_CACHE_SIZE: NonZeroUsize = NZUsize!(65_536);

/// Fixed-length key and value types.
pub type Key = FixedBytes<64>;
pub type Val = FixedBytes<128>;

/// Concrete freezer store type for benchmarks.
pub type FreezerType = Freezer<Context, Key, Val>;

/// Open (or create) a freezer store.
pub async fn init(ctx: Context, checkpoint: Option<Checkpoint>) -> FreezerType {
    let cfg = Config {
        value_cache: Some(ValueCache::new(VALUE_CACHE_SIZE)),
        key_partition: KEY_PARTITION.into(),
        key_write_buffer: NZUsize!(WRITE_BUFFER),
        key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
        value_partition: VALUE_PARTITION.into(),
        value_compression: None,
        value_write_buffer: NZUsize!(WRITE_BUFFER),
        value_target_size: VALUE_TARGET_SIZE,
        table_partition: TABLE_PARTITION.into(),
        table_initial_size: TABLE_INITIAL_SIZE,
        table_resize_frequency: TABLE_RESIZE_FREQUENCY,
        table_resize_chunk_size: TABLE_RESIZE_CHUNK_SIZE,
        table_replay_buffer: NZUsize!(TABLE_REPLAY_BUFFER),
        codec_config: (),
    };
    Freezer::init(ctx, cfg, checkpoint).await.unwrap()
}

/// Append `count` key-value pairs with random values to freezer store and sync once.
pub async fn append_random(mut freezer: FreezerType, count: u64) -> (FreezerType, Vec<Key>) {
    let mut rng = TestRng::new(42);
    let mut key_buf = [0u8; 64];
    let mut val_buf = [0u8; 128];

    let mut keys = Vec::with_capacity(count as usize);
    for _ in 0..count {
        rng.fill_bytes(&mut key_buf);
        let key = Key::new(key_buf);
        keys.push(key.clone());
        rng.fill_bytes(&mut val_buf);
        (freezer, _) = freezer.put(key, &Val::new(val_buf)).await.unwrap();
    }
    let (freezer, _) = freezer.sync().await.unwrap();
    (freezer, keys)
}
