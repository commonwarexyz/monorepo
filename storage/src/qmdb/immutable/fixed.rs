//! An immutable authenticated database with fixed-size values.
//!
//! For variable-size values, use [super::variable] instead.

use super::{Config as BaseConfig, operation::Operation as BaseOperation};
use crate::{
    journal::contiguous::fixed::{self, Config as JournalConfig},
    qmdb::value::FixedEncoding,
};

/// Type alias for a fixed-size operation.
pub type Operation<F, K, V> = BaseOperation<F, K, FixedEncoding<V>>;

/// Type alias for the fixed-size immutable database.
pub type Db<F, E, K, V, H, T, S> =
    super::Db<F, E, K, FixedEncoding<V>, fixed::Journal<E, Operation<F, K, V>>, H, T, S>;

/// Type alias for the fixed-size compact immutable db.
pub type CompactDb<F, E, K, V, H, S> = super::CompactDb<F, E, K, FixedEncoding<V>, H, S>;

/// Configuration for a fixed-size immutable authenticated db.
pub type Config<T, S> = BaseConfig<T, JournalConfig, S>;

/// Configuration for a fixed-size compact immutable db.
pub type CompactConfig<S> = super::CompactConfig<(), S>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::{authenticated::Config as MerkleConfig, contiguous::Contiguous as _},
        merkle::{Family, Location, mmb, mmr},
        qmdb::{
            Error,
            sync::{self, Source as _, source::tests::SequenceSource},
        },
        translator::TwoCap,
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range};
    use std::num::{NonZeroU16, NonZeroUsize};

    const PAGE_SIZE: NonZeroU16 = NZU16!(77);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(9);

    fn config(suffix: &str) -> Config<TwoCap, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: MerkleConfig {
                partition: format!("metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: JournalConfig {
                items_per_blob: NZU64!(5),
                partition: format!("log-{suffix}"),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    /// Operations a retained blob holds before the authenticated start are unreadable. A sync
    /// (`from_sync`) or a bounded open whose selected commit declares a floor in that padding is
    /// rejected.
    async fn boundary_padding_is_unavailable<F: Family>(
        context: deterministic::Context,
        from_sync: bool,
    ) {
        type TestDb<F> = Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;

        // Append empty commits at 1 through 4, then set one key at location 5 with a commit at 6
        // whose floor is 5. That commit ends the bounded target size 7, and its floor is the
        // first operation of the second blob.
        let cfg = config("bounded-boundary-blob");
        let mut db = TestDb::<F>::init(context.child("initial"), cfg.clone(), None)
            .await
            .unwrap();
        for _ in 0..4 {
            let batch = db
                .new_batch()
                .with_inactivity_floor(Location::new(0))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
        }
        let key = Sha256::fill(1);
        let value = Sha256::fill(2);
        let batch = db
            .new_batch()
            .set(key, value)
            .with_inactivity_floor(Location::new(5))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        let old_end = db.bounds().end;

        // The latest commit at 7 keeps floor 5 for the sync case, so syncing to it must replay
        // from operation 5. The bounded case raises the floor to 6, which leaves only the commit
        // at 6 depending on operation 5.
        let batch = db
            .new_batch()
            .with_inactivity_floor(Location::new(if from_sync { 5 } else { 6 }))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
        let latest_root = db.root();
        let latest_end = db.bounds().end;

        // Location 6 falls inside the blob covering 5 to 9, so operation 5 remains on disk.
        let start = Location::new(6);
        if from_sync {
            // The destination already has the suffix and can also obtain its boundary proof.
            let (boundary, _) = db
                .serve(sync::Request::Boundary {
                    size: latest_end,
                    start,
                })
                .await
                .unwrap();
            drop(db);

            // Rebuilding the index needs the key at 5, outside the imported range 6..8.
            let result = sync::sync::<TestDb<F>, _>(sync::Config {
                context: context.child("sync"),
                source: SequenceSource::new(vec![boundary]),
                target: sync::Target {
                    root: latest_root,
                    range: non_empty_range!(start, latest_end),
                },
                max_outstanding_requests: NZUsize!(1),
                fetch_batch_size: NZU64!(8),
                apply_batch_size: NZU64!(8),
                db_config: cfg,
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await;
            assert!(matches!(
                result,
                Err(sync::Error::Database(Error::Journal(
                    crate::journal::Error::ItemPruned(5)
                )))
            ));
            return;
        }

        let pins = db.journal.pinned_nodes_at(start).await.unwrap();
        let crate::journal::authenticated::Journal {
            journal,
            frontier,
            hasher,
            ..
        } = db.journal;
        drop(frontier);

        // A synced frontier can fall inside the oldest retained blob. Importing at start 6
        // records that boundary while the backing journal keeps the blob from 5.
        let journal =
            crate::journal::authenticated::Journal::<F, _, _, Sha256, _>::from_components(
                context.child("import"),
                &cfg.merkle,
                journal,
                hasher,
                start,
                pins,
                NZU64!(8),
            )
            .await
            .unwrap()
            .persist_boundary()
            .await
            .unwrap();
        assert_eq!(journal.journal.bounds().start, 5);
        assert_eq!(journal.bounds().start, *start);
        drop(journal);

        // The commit ending size 7 declares floor 5, which the retained blob holds but the
        // authenticated journal does not.
        let result = TestDb::<F>::init(context.child("bounded"), cfg.clone(), Some(old_end)).await;
        assert!(matches!(result, Err(Error::HistoricalFloorPruned(size)) if size == old_end));

        // The rejected open truncated nothing, and the latest commit's floor 6 is readable.
        let db = TestDb::<F>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.bounds().end, latest_end);
        assert_eq!(db.root(), latest_root);
        db.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_bounded_init_rejects_boundary_padding_mmr() {
        // A bounded open rejects a selected floor held only as padding before the start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmr::Family>(context, false));
    }

    #[test_traced]
    fn test_bounded_init_rejects_boundary_padding_mmb() {
        // A bounded open rejects a selected floor held only as padding before the start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmb::Family>(context, false));
    }

    #[test_traced]
    fn test_sync_rejects_boundary_padding_mmr() {
        // A sync rejects a target floor held only as padding before the synced start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmr::Family>(context, true));
    }

    #[test_traced]
    fn test_sync_rejects_boundary_padding_mmb() {
        // A sync rejects a target floor held only as padding before the synced start.
        deterministic::Runner::default()
            .start(|context| boundary_padding_is_unavailable::<mmb::Family>(context, true));
    }

    type TestDb<F> = Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;
    type BoxFuture<T> = core::pin::Pin<Box<dyn core::future::Future<Output = T> + Send>>;

    fn open_db_boxed<F: Family>(context: deterministic::Context) -> BoxFuture<TestDb<F>> {
        Box::pin(async move { Db::init(context, config("partition"), None).await.unwrap() })
    }

    fn open_bounded<F: Family>(
        context: deterministic::Context,
        max_size: Option<Location<F>>,
    ) -> BoxFuture<Result<TestDb<F>, Error<F>>> {
        Box::pin(async move { Db::init(context, config("partition"), max_size).await })
    }

    #[test_traced]
    fn test_fixed_retained_operations_serve_reads() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_retained_operations_serve_reads::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_retained_operations_serve_reads_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_retained_operations_serve_reads::<mmb::Family, _, _>(
                ctx,
                open_db_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_bounded_initialization_after_reopen_partial_floor_gap() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_bounded_initialization_after_reopen_partial_floor_gap::<
                mmr::Family,
                _,
                _,
            >(ctx, open_bounded::<mmr::Family>)
        });
    }

    #[test_traced]
    fn test_fixed_bounded_initialization_after_reopen_partial_floor_gap_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_bounded_initialization_after_reopen_partial_floor_gap::<
                mmb::Family,
                _,
                _,
            >(ctx, open_bounded::<mmb::Family>)
        });
    }

    #[test_traced]
    fn test_fixed_single_commit_live_set() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_single_commit_live_set::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_single_commit_live_set_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_single_commit_live_set::<mmb::Family, _, _>(
                ctx,
                open_db_boxed::<mmb::Family>,
            )
        });
    }

    fn open_small_sections_boxed<F: Family>(
        context: deterministic::Context,
    ) -> BoxFuture<TestDb<F>> {
        Box::pin(async move {
            let mut cfg = config("partition");
            cfg.log.items_per_blob = NZU64!(1);
            Db::init(context, cfg, None).await.unwrap()
        })
    }

    #[test_traced]
    fn test_fixed_prune_collision_bucket() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_collision_bucket::<mmr::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_prune_collision_bucket_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_collision_bucket::<mmb::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_prune_retires_pruned_sets() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_retires_pruned_sets::<mmr::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_prune_retires_pruned_sets_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_retires_pruned_sets::<mmb::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_partial_ancestor_commit() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_partial_ancestor_commit::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_fixed_partial_ancestor_commit_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_partial_ancestor_commit::<mmb::Family, _, _>(
                ctx,
                open_db_boxed::<mmb::Family>,
            )
        });
    }
}
