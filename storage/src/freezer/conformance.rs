//! Freezer conformance tests

use crate::{
    freezer::{Config, Error},
    journal::segmented::value_cache::ValueCache,
};
use commonware_conformance::conformance_tests;
use commonware_runtime::{
    Supervisor as _,
    buffer::paged::CacheRef,
    conformance::{StorageConformance, StorageWorkload},
};
use commonware_utils::{NZU8, NZU16, NZU32, NZUsize, sequence::FixedBytes};
use core::num::{NonZeroU16, NonZeroUsize};
use rand::RngExt as _;

const WRITE_BUFFER: NonZeroUsize = NZUsize!(1024);
const REPLAY_BUFFER: NonZeroUsize = NZUsize!(1024);
const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);

struct FreezerWorkload;

impl StorageWorkload for FreezerWorkload {
    type Error = Error;

    async fn run(
        mut context: commonware_runtime::deterministic::Context,
        seed: u64,
    ) -> Result<(), Self::Error> {
        let config = Config {
            value_cache: Some(ValueCache::new(NZUsize!(1024))),
            key_partition: format!("freezer-key-conformance-{seed}"),
            key_write_buffer: WRITE_BUFFER,
            key_page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            value_partition: format!("freezer-value-conformance-{seed}"),
            value_compression: None,
            value_write_buffer: WRITE_BUFFER,
            value_target_size: 128,
            table_partition: format!("freezer-table-conformance-{seed}"),
            table_initial_size: 4,
            table_resize_frequency: NZU8!(1),
            table_resize_chunk_size: NZU32!(4),
            table_replay_buffer: REPLAY_BUFFER,
            codec_config: (),
        };
        let mut freezer =
            super::Freezer::<_, FixedBytes<64>, i32>::init(context.child("freezer"), config, None)
                .await?;

        // Insert random key-value pairs to trigger resizes
        for i in 0..64 {
            let mut key = [0u8; 64];
            context.fill(&mut key);
            (freezer, _) = freezer.put(FixedBytes::new(key), &i).await?;

            // Sync periodically to trigger resize chunks
            if i % 8 == 0 {
                (freezer, _) = freezer.sync().await?;
            }
        }
        // Close to complete any pending resize
        freezer.close().await?;
        Ok(())
    }
}

conformance_tests! {
    StorageConformance<FreezerWorkload> => 512,
}
