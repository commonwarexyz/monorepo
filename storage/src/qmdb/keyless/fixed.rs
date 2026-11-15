//! A keyless authenticated database for fixed-size data.
//!
//! For variable-size values, use [super::variable].

use crate::{
    journal::contiguous::fixed::{self, Config as JournalConfig},
    qmdb::{keyless::operation::Operation as BaseOperation, value::FixedEncoding},
};

/// Keyless operation for fixed-size values.
pub type Operation<F, V> = BaseOperation<F, FixedEncoding<V>>;

/// A keyless authenticated database for fixed-size data.
pub type Db<F, E, V, H, S> =
    super::Db<F, E, FixedEncoding<V>, fixed::Journal<E, Operation<F, V>>, H, S>;

/// A compact keyless authenticated db for fixed-size data.
pub type CompactDb<F, E, V, H, S> = super::CompactDb<F, E, FixedEncoding<V>, H, S>;

/// Configuration for a fixed-size [keyless](super) authenticated db.
pub type Config<S> = super::Config<JournalConfig, S>;

/// Configuration for a fixed-size [keyless](super) compact db.
pub type CompactConfig<S> = super::CompactConfig<(), S>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::contiguous::Contiguous as _,
        merkle::{Family, Location, mmb, mmr},
        qmdb::{
            Error, ProofExt as _,
            keyless::tests::{self, keyless_tests},
            sync,
        },
        utils::task_metrics::{SPAWNED, tasks},
    };
    use commonware_codec::FixedSize;
    use commonware_cryptography::Sha256;
    use commonware_macros::{boxed, test_traced};
    use commonware_parallel::{Rayon, Sequential, Strategy};
    use commonware_runtime::{
        Metrics as _, Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{
            self, Config as DeterministicConfig, FaultConfig, PartialWriteMode, WriteConfig,
        },
        mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs, next_pending_sync},
        reschedule,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, probability, sequence::U64};
    use core::future::Future;
    use futures::FutureExt as _;
    use std::{
        num::{NonZeroU16, NonZeroUsize},
        sync::Arc,
    };

    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    fn db_config<S: Strategy>(suffix: &str, strategy: S) -> Config<S> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: crate::journal::authenticated::Config {
                partition: format!("fixed-metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: JournalConfig {
                partition: format!("fixed-log-journal-{suffix}"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            init_concurrency: NZUsize!(2),
        }
    }

    type TestDb<F> =
        Db<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Sequential>;
    type TestRayonDb<F> =
        Db<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Rayon>;
    type TestCompactDb<F> =
        CompactDb<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Sequential>;

    /// A rejected bounded reopen leaves the latest durable commit recoverable after a failed prune.
    async fn bounded_init_preserves_latest_after_missing_commit<F: Family>(
        context: deterministic::Context,
    ) {
        // Fill the first blob with commits that retain the full history.
        let cfg = db_config("bounded-missing-commit", Sequential);
        let mut db = TestDb::<F>::init(context.child("initial"), cfg.clone(), None)
            .await
            .unwrap();
        for _ in 0..6 {
            let batch = db
                .new_batch()
                .with_inactivity_floor(Location::new(0))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
        }
        let old_end = db.bounds().end;
        assert_eq!(*old_end, 7);

        // Make the next commit eligible to prune the first blob.
        let batch = db
            .new_batch()
            .with_inactivity_floor(old_end)
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        let latest_root = db.root();
        let latest_end = db.bounds().end;

        // Fail deletion after the prune has made the latest commit and frontier durable. The
        // prune returns once the deletion is submitted, and the next prune reports its failure.
        let faults = context.storage_fault_config();
        faults.write().remove_rate = Some(probability!(1.0));
        let db = db.prune(old_end).await.unwrap();
        faults.write().remove_rate = None;
        assert!(matches!(
            db.prune(old_end).await,
            Err(Error::Journal(crate::journal::Error::Removal(_)))
        ));

        // The bounded selection has no commit at or above the durable frontier.
        let result = TestDb::<F>::init(context.child("bounded"), cfg.clone(), Some(old_end)).await;
        assert!(matches!(
            result,
            Err(Error::NoRetainedCommit(cap)) if cap == old_end
        ));

        // Rejecting the selection must leave the latest durable state available.
        let db = TestDb::<F>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.bounds().end, latest_end);
        assert_eq!(db.root(), latest_root);
        db.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_bounded_init_preserves_latest_after_missing_commit_mmr() {
        // A failed prune must not let a bounded reopen discard the latest durable commit.
        deterministic::Runner::default()
            .start(bounded_init_preserves_latest_after_missing_commit::<mmr::Family>);
    }

    #[test_traced]
    fn test_bounded_init_preserves_latest_after_missing_commit_mmb() {
        // A failed prune must not let a bounded reopen discard the latest durable commit.
        deterministic::Runner::default()
            .start(bounded_init_preserves_latest_after_missing_commit::<mmb::Family>);
    }

    /// Imported history excludes local blob padding from reads and commit selection.
    async fn imported_padding_is_not_authenticated<F: Family>(context: deterministic::Context) {
        /// Create durable histories that differ only in metadata before the imported range.
        async fn history<F: Family>(
            context: deterministic::Context,
            cfg: Config<Sequential>,
            metadata: u64,
        ) -> TestDb<F> {
            // Put the distinguishing metadata in the commit immediately before the import.
            let mut db = TestDb::<F>::init(context, cfg, None).await.unwrap();
            for commit in 1..=8 {
                let metadata = (commit == 7).then(|| U64::new(metadata));
                let batch = db
                    .new_batch()
                    .with_metadata(metadata)
                    .with_inactivity_floor(Location::new(0))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }

            // Both the differing prefix and the common final commit must survive reopen.
            db.sync().await.unwrap()
        }

        // Leave a conflicting local prefix under the partition that receives the import.
        let cfg = db_config("imported-padding-local", Sequential);
        let local = history::<F>(context.child("local"), cfg.clone(), 22).await;
        let source = history::<F>(
            context.child("source"),
            db_config("imported-padding-source", Sequential),
            11,
        )
        .await;
        let root = source.root();
        assert_ne!(local.root(), root);
        drop(local);

        // Import only the final commit and authenticate it with the source root.
        let db: TestDb<F> = sync::sync(sync::engine::Config {
            context: context.child("import"),
            source: Arc::new(source),
            target: sync::Target {
                root,
                range: non_empty_range!(Location::new(8), Location::new(9)),
            },
            max_outstanding_requests: NZUsize!(1),
            fetch_batch_size: NZU64!(1),
            apply_batch_size: NZU64!(1),
            db_config: cfg.clone(),
            update_rx: None,
            finish_rx: None,
            reached_target_tx: None,
        })
        .await
        .unwrap();
        assert_eq!(db.root(), root);

        // Reads and proofs must exclude the local commit retained below the import boundary.
        assert_eq!(db.bounds(), Location::new(8)..Location::new(9));
        assert!(matches!(
            db.get(Location::new(7)).await,
            Err(Error::Journal(crate::journal::Error::ItemPruned(7)))
        ));
        assert!(matches!(
            db.journal.read(7).await,
            Err(crate::journal::Error::ItemPruned(7))
        ));
        assert!(matches!(
            db.journal.read_many(&[7, 8]).await,
            Err(crate::journal::Error::ItemPruned(7))
        ));

        // Cached reads obey the same boundary as storage reads.
        assert!(db.journal.try_read_sync(7).is_none());
        let cached = db.journal.try_read_many_sync(&[7, 8]);
        assert!(cached[0].is_none());

        // Neither replay nor historical proofs may expose the unauthenticated prefix.
        assert!(matches!(
            db.journal
                .replay(7..9, NZUsize!(1024), Default::default())
                .await,
            Err(crate::journal::Error::ItemPruned(7))
        ));
        assert!(
            db.journal
                .historical_proof(Location::new(8), Location::new(7), NZU64!(1), 0)
                .await
                .is_err()
        );
        drop(db);

        // Reopening the imported suffix must still hide the preceding commit from public reads.
        let reopened = TestDb::<F>::init(context.child("reopened"), cfg.clone(), None)
            .await
            .unwrap();
        assert_eq!(reopened.bounds(), Location::new(8)..Location::new(9));
        assert!(matches!(
            reopened.get(Location::new(7)).await,
            Err(Error::Journal(crate::journal::Error::ItemPruned(7)))
        ));
        drop(reopened);

        // A bounded reopen cannot select the conflicting local commit in the padding.
        let bounded = TestDb::<F>::init(
            context.child("bounded"),
            cfg.clone(),
            Some(Location::new(8)),
        )
        .await;
        assert!(matches!(
            bounded,
            Err(Error::NoRetainedCommit(cap)) if cap == Location::new(8)
        ));

        // Rejecting the bound preserves the imported root and final commit metadata.
        let latest = TestDb::<F>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(latest.root(), root);
        assert_eq!(latest.bounds().end, Location::new(9));
        assert_eq!(latest.get_metadata().await.unwrap(), None);
        latest.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_imported_padding_is_not_authenticated_mmr() {
        deterministic::Runner::default()
            .start(imported_padding_is_not_authenticated::<mmr::Family>);
    }

    #[test_traced]
    fn test_imported_padding_is_not_authenticated_mmb() {
        deterministic::Runner::default()
            .start(imported_padding_is_not_authenticated::<mmb::Family>);
    }

    async fn open_db<F: Family>(context: deterministic::Context) -> TestDb<F> {
        open_db_with_suffix("partition", context).await
    }

    async fn open_db_with_suffix<F: Family>(
        suffix: &str,
        context: deterministic::Context,
    ) -> TestDb<F> {
        let cfg = db_config(suffix, Sequential);
        TestDb::init(context, cfg, None).await.unwrap()
    }

    async fn open_rayon_db<F: Family>(context: deterministic::Context) -> TestRayonDb<F> {
        let strategy = context.strategy(NZUsize!(2));
        let cfg = db_config("rayon", strategy);
        TestRayonDb::init(context, cfg, None).await.unwrap()
    }

    /// New batches inherit the parent's or database's inactivity floor but never its metadata, in
    /// both the standard and compact variants.
    #[test_traced]
    fn test_batch_inherits_floor_but_not_metadata() {
        deterministic::Runner::default().start(|context| async move {
            // `$($await)*` is `.await.unwrap()` for the standard variant, whose `get_metadata` is
            // async, and empty for the compact variant.
            macro_rules! check {
                ($db:expr, $($await:tt)*) => {{
                    let db = $db;
                    let parent = db
                        .new_batch()
                        .append(U64::new(9))
                        .with_metadata(U64::new(9))
                        .with_inactivity_floor(Location::new(1));
                    let parent = parent.merkleize(&db).await.unwrap();
                    let child = parent.new_batch::<Sha256>().merkleize(&db).await.unwrap();
                    let explicit = parent
                        .new_batch::<Sha256>()
                        .with_metadata(U64::new(9))
                        .with_metadata(None)
                        .with_inactivity_floor(Location::new(1));
                    let explicit = explicit.merkleize(&db).await.unwrap();
                    assert_eq!(child.root(), explicit.root());
                    assert_eq!(child.bounds().inactivity_floor, Location::new(1));
                    let regressed = parent
                        .new_batch::<Sha256>()
                        .with_inactivity_floor(Location::new(0))
                        .merkleize(&db)
                        .await;
                    assert!(matches!(regressed, Err(Error::FloorRegressed(..))));
                    let db = db.apply_batch(parent).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, Some(U64::new(9)));
                    // A batch from the database matches `explicit` only if it skipped the
                    // database's metadata and inherited its floor.
                    let fresh = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(fresh.root(), explicit.root());
                    let db = db.apply_batch(explicit).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, None);
                    let next = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(next.bounds().inactivity_floor, Location::new(1));
                    db.destroy().await.unwrap();
                }};
            }
            check!(open_db::<mmr::Family>(context.child("standard")).await, .await.unwrap());
            check!(open_compact::<mmr::Family>(context.child("compact")).await,);
        });
    }

    async fn open_compact<F: crate::merkle::Family>(
        context: deterministic::Context,
    ) -> TestCompactDb<F> {
        let cfg = CompactConfig {
            strategy: Sequential,
            witness: crate::journal::contiguous::variable::Config {
                partition: "compact-keyless-fixed-witness".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        };
        TestCompactDb::init(context, cfg, None).await.unwrap()
    }

    /// A batch's proof and pinned nodes return `StaleRead` after a bounded initialization and
    /// another batch bring the database to the batch's base size with a different root.
    async fn proof_refused_after_off_chain_reopen<F: Family>(context: deterministic::Context) {
        let cfg = db_config("off-chain-proof", Sequential);
        let db = TestDb::<F>::init(context.child("db"), cfg.clone(), None)
            .await
            .unwrap();
        let mut seed = db.new_batch();
        for value in 1..=6 {
            seed = seed.append(U64::new(value));
        }
        let seed = seed.merkleize(&db).await.unwrap();
        let db = db.apply_batch(seed).await.unwrap();
        let db = db.sync().await.unwrap();
        let batch = db
            .new_batch()
            .append(U64::new(100))
            .merkleize(&db)
            .await
            .unwrap();
        let (start, ops) = batch.operations();
        let root = batch.root();
        let original_proof = batch.proof(&db).unwrap();
        let original_pins = batch.pinned_nodes(&db).unwrap();
        assert!(original_proof.verify_with_pinned_nodes::<Sha256, _>(
            start,
            ops.iter(),
            &original_pins,
            &root
        ));
        drop(db);

        let db = TestDb::<F>::init(context.child("reopen"), cfg, Some(Location::new(1)))
            .await
            .unwrap();
        let mut other = db.new_batch();
        for value in 11..=16 {
            other = other.append(U64::new(value));
        }
        let other = other.merkleize(&db).await.unwrap();
        let db = db.apply_batch(other).await.unwrap();
        assert_eq!(db.bounds().end, start);
        assert!(matches!(
            batch.new_batch::<Sha256>().merkleize(&db).await,
            Err(Error::StaleBatch)
        ));

        let proof = batch.proof(&db);
        let pins = batch.pinned_nodes(&db);
        assert!(
            matches!(proof, Err(Error::StaleRead)),
            "proof must return StaleRead at a state outside the batch's chain"
        );
        assert!(
            matches!(pins, Err(Error::StaleRead)),
            "pinned nodes must return StaleRead at a state outside the batch's chain"
        );
    }

    #[test]
    fn standard_mmr_proof_refused_after_off_chain_reopen() {
        deterministic::Runner::default().start(proof_refused_after_off_chain_reopen::<mmr::Family>);
    }

    #[test]
    fn standard_mmb_proof_refused_after_off_chain_reopen() {
        deterministic::Runner::default().start(proof_refused_after_off_chain_reopen::<mmb::Family>);
    }

    /// A live snapshot keeps the log's blobs open: reopening the partitions fails until the
    /// snapshot drops, even after the database itself is gone.
    async fn snapshot_blocks_reopen<F: Family>(context: deterministic::Context) {
        let cfg = db_config("snapshot-reopen", Sequential);
        let db = TestDb::<F>::init(context.child("db"), cfg.clone(), None)
            .await
            .unwrap();
        let batch = db
            .new_batch()
            .append(U64::new(1))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let root = db.root();
        let (db, snapshot) = db.snapshot().await.unwrap();
        drop(db);

        let Err(err) = TestDb::<F>::init(context.child("blocked"), cfg.clone(), None).await else {
            panic!("reopen must fail while the snapshot holds the log's blobs");
        };
        assert!(
            format!("{err:?}").contains("BlobAlreadyOpen"),
            "unexpected error: {err:?}"
        );

        drop(snapshot);
        let db = TestDb::<F>::init(context.child("reopen"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.root(), root);
        db.destroy().await.unwrap();
    }
    #[test]
    fn snapshot_blocks_reopen_mmr() {
        deterministic::Runner::default().start(snapshot_blocks_reopen::<mmr::Family>);
    }
    #[test]
    fn snapshot_blocks_reopen_mmb() {
        deterministic::Runner::default().start(snapshot_blocks_reopen::<mmb::Family>);
    }
    async fn bounded_standard<F: Family>(context: deterministic::Context) {
        for cap in [0, 1, 2, 3, 4, 6, 7, 8, 12, 13, 14, 100] {
            let cfg = db_config(&format!("caps-{cap}"), Sequential);
            let mut db = TestDb::<F>::init(context.child("create"), cfg.clone(), None)
                .await
                .unwrap();
            let mut commits = vec![(db.bounds().end, db.root())];
            for count in [1, 3, 5] {
                let mut batch = db.new_batch();
                for value in 0..count {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(batch).await.unwrap();
                commits.push((db.bounds().end, db.root()));
            }
            db = db.sync().await.unwrap();
            let tip = *commits.last().unwrap();
            drop(db);
            let opened =
                TestDb::<F>::init(context.child("cap"), cfg.clone(), Some(Location::new(cap)))
                    .await;
            if cap == 0 {
                assert!(matches!(opened, Err(Error::InvalidInitializationBound)));
                let db = TestDb::<F>::init(context.child("unchanged"), cfg, None)
                    .await
                    .unwrap();
                assert_eq!((db.bounds().end, db.root()), tip);
                continue;
            }
            let expected = *commits
                .iter()
                .rev()
                .find(|(size, _)| **size <= cap)
                .unwrap();
            let db = opened.unwrap();
            assert_eq!((db.bounds().end, db.root()), expected);
            drop(db);
            let mut db = TestDb::<F>::init(context.child("restart"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!((db.bounds().end, db.root()), expected);
            let batch = db
                .new_batch()
                .append(U64::new(999))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap().sync().await.unwrap();
            let appended = (db.bounds().end, db.root());
            drop(db);
            let db = TestDb::<F>::init(context.child("appended"), cfg, None)
                .await
                .unwrap();
            assert_eq!((db.bounds().end, db.root()), appended);
        }
    }

    #[test_traced]
    fn test_standard_bounded_initialization_mmr() {
        deterministic::Runner::default().start(bounded_standard::<mmr::Family>);
    }

    #[test_traced]
    fn test_standard_bounded_initialization_mmb() {
        deterministic::Runner::default().start(bounded_standard::<mmb::Family>);
    }

    async fn bounded_compact<F: Family>(context: deterministic::Context) {
        for cap in [0, 1, 2, 3, 4, 6, 7, 8, 12, 13, 14, 100] {
            let cfg = CompactConfig {
                strategy: Sequential,
                witness: crate::journal::contiguous::variable::Config {
                    partition: format!("caps-{cap}"),
                    items_per_section: NZU64!(3),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
            };
            let mut db = TestCompactDb::<F>::init(context.child("create"), cfg.clone(), None)
                .await
                .unwrap();
            let mut commits = vec![(db.size(), db.root())];
            for count in [1, 3, 5] {
                let mut batch = db.new_batch();
                for value in 0..count {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(batch).await.unwrap();
                commits.push((db.size(), db.root()));
            }
            db = db.sync().await.unwrap();
            let tip = *commits.last().unwrap();
            drop(db);
            let opened = TestCompactDb::<F>::init(
                context.child("cap"),
                cfg.clone(),
                Some(Location::new(cap)),
            )
            .await;
            if cap == 0 {
                assert!(matches!(opened, Err(Error::InvalidInitializationBound)));
                let db = TestCompactDb::<F>::init(context.child("unchanged"), cfg, None)
                    .await
                    .unwrap();
                assert_eq!((db.size(), db.root()), tip);
                continue;
            }
            let expected = *commits
                .iter()
                .rev()
                .find(|(size, _)| **size <= cap)
                .unwrap();
            let db = opened.unwrap();
            assert_eq!((db.size(), db.root()), expected);
            drop(db);
            let mut db = TestCompactDb::<F>::init(context.child("restart"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!((db.size(), db.root()), expected);
            let batch = db
                .new_batch()
                .append(U64::new(999))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap().sync().await.unwrap();
            let appended = (db.size(), db.root());
            drop(db);
            let db = TestCompactDb::<F>::init(context.child("appended"), cfg, None)
                .await
                .unwrap();
            assert_eq!((db.size(), db.root()), appended);
        }
    }

    #[test_traced]
    fn test_compact_bounded_initialization_mmr() {
        deterministic::Runner::default().start(bounded_compact::<mmr::Family>);
    }

    #[test_traced]
    fn test_compact_bounded_initialization_mmb() {
        deterministic::Runner::default().start(bounded_compact::<mmb::Family>);
    }

    /// Retained chunks preserve value and commit boundaries for chains rooted at a batch from
    /// `to_batch` and for chains with a detached clone.
    #[test_traced]
    fn test_keyless_retained_chunk_boundaries() {
        deterministic::Runner::default().start(|context| async move {
            for view in [false, true] {
                for detach_oldest in [false, true] {
                    let suffix = match (view, detach_oldest) {
                        (false, false) => "direct",
                        (false, true) => "direct_detached",
                        (true, false) => "view",
                        (true, true) => "view_detached",
                    };
                    let mut db =
                        open_db_with_suffix::<mmr::Family>(suffix, context.child(suffix)).await;
                    let mut held = Vec::new();
                    if view {
                        held.push(db.to_batch());
                    }
                    let mut expected = Vec::new();
                    for count in [1, 4, 0, 2, 3] {
                        let mut batch = held
                            .last()
                            .map_or_else(|| db.new_batch(), |parent| parent.new_batch::<Sha256>());
                        for _ in 0..count {
                            let loc = batch.size();
                            let value = U64::new(*loc);
                            expected.push((loc, Some(value.clone())));
                            batch = batch.append(value);
                        }
                        expected.push((batch.size(), None));
                        held.push(batch.merkleize(&db).await.unwrap());
                    }

                    // Apply the oldest batch and keep only a detached clone. The clone holds its
                    // journal chunk while the QMDB weak link to the original fails, so the next
                    // batch records only the reachable ancestors.
                    let detached = if detach_oldest {
                        let oldest = held.remove(usize::from(view));
                        db = db.apply_batch(Arc::clone(&oldest)).await.unwrap();
                        Some(Arc::new((*oldest).clone()))
                    } else {
                        None
                    };
                    let batch = held.last().unwrap().new_batch::<Sha256>();
                    expected.push((batch.size(), None));
                    let leaf = batch.merkleize(&db).await.unwrap();
                    if detach_oldest {
                        assert!(
                            leaf.journal_batch.ancestor_items.len() > leaf.bounds.ancestors.len(),
                            "the journal batch must hold the detached ancestor's chunk"
                        );
                    }
                    let (locations, values): (Vec<_>, Vec<_>) = expected.into_iter().unzip();

                    // Reads stay exact with every handle held, after the held handles are
                    // dropped, and after the leaf is applied.
                    for phase in 0..3 {
                        if phase == 1 {
                            held.clear();
                        } else if phase == 2 {
                            db = db.apply_batch(Arc::clone(&leaf)).await.unwrap();
                        }
                        let child = leaf.new_batch::<Sha256>();
                        for (loc, value) in locations.iter().zip(&values) {
                            assert_eq!(leaf.get(*loc, &db).await.unwrap(), *value);
                            assert_eq!(child.get(*loc, &db).await.unwrap(), *value);
                        }
                        assert_eq!(leaf.get_many(&locations, &db).await.unwrap(), values);
                        assert_eq!(child.get_many(&locations, &db).await.unwrap(), values);
                    }
                    drop(detached);
                }
            }
        });
    }

    /// A synchronized suffix reopens from the same history while a chain retains omitted values.
    #[test_traced]
    fn test_keyless_synced_range_reopens() {
        deterministic::Runner::default().start(|context| async move {
            // Build and persist the source history.
            let source_cfg = db_config("synced-range-source", Sequential);
            let source = TestDb::<mmr::Family>::init(context.child("source"), source_cfg, None)
                .await
                .unwrap();
            let mut batch = source.new_batch();
            for value in 0..10 {
                batch = batch.append(U64::new(value));
            }
            let batch = batch.merkleize(&source).await.unwrap();

            // The descendant must serve omitted operations after its parent is dropped.
            let retained = batch
                .new_batch::<Sha256>()
                .merkleize(&source)
                .await
                .unwrap();
            let parent = Arc::downgrade(&batch);
            let source = source.apply_batch(batch).await.unwrap();
            assert!(parent.upgrade().is_none());
            let source = Arc::new(source.sync().await.unwrap());
            let source_root = source.root();
            let source_end = source.bounds().end;

            // Import a suffix whose logical inactivity floor precedes its retained start.
            let client_cfg = db_config("synced-range-client", Sequential);
            let client: TestDb<mmr::Family> = sync::sync(sync::Config {
                context: context.child("client"),
                db_config: client_cfg.clone(),
                target: sync::Target {
                    root: source_root,
                    range: non_empty_range!(Location::new(5), source_end),
                },
                source,
                apply_batch_size: NZU64!(10),
                fetch_batch_size: NZU64!(5),
                max_outstanding_requests: NZUsize!(1),
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await
            .unwrap();
            assert_eq!(*client.bounds().start, 5);
            assert_eq!(*client.inactivity_floor(), 0);

            // Persist and reopen the imported suffix without requiring replay from its floor.
            _ = client.sync().await.unwrap();
            let client = TestDb::<mmr::Family>::init(context.child("reopened"), client_cfg, None)
                .await
                .unwrap();
            assert_eq!(client.bounds(), Location::new(5)..source_end);
            assert_eq!(*client.sync_boundary(), 0);
            assert_eq!(client.root(), source_root);

            // The imported commitment is one of this chain's states, and the batch's retained
            // chunks cover the gap below the client journal's retained start.
            assert_eq!(
                retained.get(Location::new(2), &client).await.unwrap(),
                Some(U64::new(1))
            );
            assert_eq!(
                retained
                    .get_many(&[Location::new(2), Location::new(5)], &client)
                    .await
                    .unwrap(),
                vec![Some(U64::new(1)), Some(U64::new(4))]
            );

            // The client and a batch built on it return `ItemPruned` for a location between the
            // floor and the retained start, not `BelowInactivityFloor`.
            assert!(matches!(
                client.get(Location::new(2)).await,
                Err(crate::qmdb::Error::Journal(
                    crate::journal::Error::ItemPruned(2)
                ))
            ));
            assert!(matches!(
                client.get_many(&[Location::new(2), Location::new(5)]).await,
                Err(crate::qmdb::Error::Journal(
                    crate::journal::Error::ItemPruned(2)
                ))
            ));
            let batch = client.new_batch();
            assert!(matches!(
                batch.get(Location::new(2), &client).await,
                Err(crate::qmdb::Error::Journal(
                    crate::journal::Error::ItemPruned(2)
                ))
            ));
            assert!(
                batch
                    .get(Location::new(5), &client)
                    .await
                    .unwrap()
                    .is_some()
            );
        });
    }

    fn bounded_open<F: Family>() -> tests::BoundedOpen<TestDb<F>, F> {
        Box::new(|ctx, cap| {
            Box::pin(async move {
                let cfg = db_config("partition", Sequential);
                TestDb::init(ctx, cfg, Some(cap)).await
            })
        })
    }

    fn reopen<F: Family>() -> tests::Reopen<TestDb<F>> {
        Box::new(|ctx| Box::pin(open_db(ctx)))
    }

    /// A keyless db over a delayed-sync storage backend.
    type DelayedDb =
        Db<mmr::Family, DelayedSyncContext<deterministic::Context>, U64, Sha256, Sequential>;

    /// Open a [DelayedDb] whose blob syncs park on `pending`.
    ///
    /// Init durably persists the recovered database, so while syncs park the returned future
    /// must be driven with [drive_pending_syncs] (or the mock unblocked first). The journal
    /// uses large pages and blobs: an apply that fills the write buffer or rolls the blob over
    /// waits for the in-flight sync, so mid-sync applies must stay clear of both.
    fn open_delayed_db(
        context: deterministic::Context,
        suffix: &str,
        pending: &PendingSyncs,
    ) -> impl Future<Output = Result<DelayedDb, Error<mmr::Family>>> {
        open_delayed_db_with_blobs(context, suffix, pending, NZU64!(1000))
    }

    /// [open_delayed_db] with `items_per_blob` operations per blob.
    fn open_delayed_db_with_blobs(
        context: deterministic::Context,
        suffix: &str,
        pending: &PendingSyncs,
        items_per_blob: std::num::NonZeroU64,
    ) -> impl Future<Output = Result<DelayedDb, Error<mmr::Family>>> {
        let mut cfg = db_config(suffix, Sequential);
        let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(8));
        cfg.log.items_per_blob = items_per_blob;
        cfg.log.page_cache = page_cache;
        DelayedDb::init(
            DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            },
            cfg,
            None,
        )
    }

    /// Apply a single-append batch with inactivity floor `floor`, returning the appended
    /// value's location.
    async fn apply_append(
        db: DelayedDb,
        value: U64,
        floor: Location<mmr::Family>,
    ) -> (DelayedDb, Location<mmr::Family>) {
        let batch = db
            .new_batch()
            .append(value)
            .with_inactivity_floor(floor)
            .merkleize(&db)
            .await
            .unwrap();
        let location = db.bounds().end;
        let db = db.apply_batch(batch).await.unwrap();
        (db, location)
    }

    /// A sync handle must not block database use while the backend sync is pending.
    #[test_traced]
    fn test_keyless_fixed_start_sync_overlaps_work() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db(ctx.child("delayed"), "start-sync-overlap", &pending);
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            let value0 = U64::new(1);
            let loc0;
            let floor = db.inactivity_floor();
            (db, loc0) = apply_append(db, value0.clone(), floor).await;

            let starts_before = pending.starts();
            let entered_before = pending.entered();
            let completions_before = pending.completions();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);
            assert_eq!(pending.completions(), completions_before);

            // Observe the sync while the database keeps working.
            let waiter = ctx
                .child("await_sync")
                .spawn(|_| async move { handle.await.unwrap() });
            while pending.entered() == entered_before {
                reschedule().await;
            }

            // Reads and applies complete before the sync does.
            assert_eq!(db.get(loc0).await.unwrap(), Some(value0));
            let value1 = U64::new(2);
            let loc1;
            let floor = db.inactivity_floor();
            (db, loc1) = apply_append(db, value1.clone(), floor).await;
            assert_eq!(
                pending.completions(),
                completions_before,
                "the database made progress while the sync was still in flight"
            );

            pending.unblock();
            waiter.await.unwrap();

            // The mid-sync batch is durable after the next start_sync completes.
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(ctx.child("reopen"), "start-sync-overlap", &pending)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(loc1).await.unwrap(), Some(value1));
            db.destroy().await.unwrap();
        });
    }

    /// A sync begun by `start_sync` that fails in flight surfaces the error through both the
    /// returned handle and the next durability operation.
    #[test_traced]
    fn test_keyless_fixed_start_sync_failure_propagates() {
        deterministic::Runner::default().start(|ctx| async move {
            // Pass syncs through so opening the database doesn't park.
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(ctx.child("delayed"), "start-sync-fail", &pending)
                .await
                .unwrap();
            let floor = db.inactivity_floor();
            (db, _) = apply_append(db, U64::new(1), floor).await;

            // Arm all future syncs to resolve to an injected error.
            pending.arm_fail();

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(
                handle.await.is_err(),
                "the sync handle surfaces the failure"
            );
            let starts_before = pending.starts();
            // A failed mutable method consumes the database per the failures-are-fatal contract.
            assert!(
                db.commit().await.is_err(),
                "the next durability op surfaces the failed in-flight sync"
            );
            assert_eq!(
                pending.starts(),
                starts_before,
                "the surfaced error is the retained failure, not a fresh sync's"
            );
        });
    }

    /// State persisted via an awaited start_sync handle is recovered on reopen.
    #[test_traced]
    fn test_keyless_fixed_start_sync_recovery() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(ctx.child("delayed"), "start-sync-recovery", &pending)
                .await
                .unwrap();
            let value = U64::new(1);
            let loc;
            let floor = db.inactivity_floor();
            (db, loc) = apply_append(db, value.clone(), floor).await;

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(ctx.child("reopen"), "start-sync-recovery", &pending)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(loc).await.unwrap(), Some(value));
            db.destroy().await.unwrap();
        });
    }

    /// An interrupted sibling sync must recover operations and a root from the same history.
    #[test_traced]
    fn test_keyless_fixed_rebranch_sync_crash() {
        for completed in [true, false] {
            let ((root_p, root_b), checkpoint) = deterministic::Runner::default()
                .start_and_recover(move |ctx| async move {
                    let pending = PendingSyncs::default();

                    // Keep both branches in one blob while placing each operation on its own page,
                    // so selecting the genesis commit discards two complete pages.
                    let mut cfg = db_config("rebranch-sync-crash", Sequential);
                    cfg.log.items_per_blob = NZU64!(7);
                    cfg.log.page_cache = CacheRef::new(NZU16!(18), PAGE_CACHE_SIZE);
                    let open = DelayedDb::init(
                        DelayedSyncContext {
                            inner: ctx.child("first"),
                            pending: pending.clone(),
                        },
                        cfg.clone(),
                        None,
                    );
                    let mut db = drive_pending_syncs(&pending, open).await.unwrap();
                    let root_p = db.root();
                    let floor = db.inactivity_floor();
                    (db, _) = apply_append(db, U64::new(11), floor).await;
                    db = drive_pending_syncs(&pending, db.sync()).await.unwrap();
                    let root_a = db.root();
                    assert_eq!(db.bounds().end, Location::new(3));
                    drop(db);

                    // Replace the first branch with a second branch from the genesis commit.
                    let open = DelayedDb::init(
                        DelayedSyncContext {
                            inner: ctx.child("bounded"),
                            pending: pending.clone(),
                        },
                        cfg,
                        Some(Location::new(1)),
                    );
                    let mut db = drive_pending_syncs(&pending, open).await.unwrap();
                    assert_eq!(db.bounds().end, Location::new(1));
                    assert_eq!(db.root(), root_p);
                    let floor = db.inactivity_floor();
                    let loc;
                    (db, loc) = apply_append(db, U64::new(22), floor).await;
                    assert_eq!(loc, Location::new(1));
                    assert_eq!(db.bounds().end, Location::new(3));
                    let root_b = db.root();
                    assert_ne!(root_a, root_b);

                    // Complete or park the operation sync before crashing.
                    let starts = pending.starts();
                    let completions = pending.completions();
                    let handle;
                    (db, handle) = db.start_sync().await.unwrap();
                    assert_eq!(pending.starts() - starts, 1);
                    let operation_data = next_pending_sync(&pending);
                    let _waiter = ctx.child("partial_sync").spawn(|_| handle);
                    if completed {
                        operation_data.release.send(Ok(())).unwrap();
                        while pending.completions() < completions + 1 {
                            reschedule().await;
                        }
                        assert_eq!(pending.completions(), completions + 1);
                    }
                    drop(db);
                    (root_p, root_b)
                });

            // Recovery publishes the new branch only if its operation sync completed. Otherwise it
            // stays on the genesis state.
            deterministic::Runner::from(checkpoint).start(move |ctx| async move {
                let pending = PendingSyncs::default();
                let mut cfg = db_config("rebranch-sync-crash", Sequential);
                cfg.log.items_per_blob = NZU64!(7);
                cfg.log.page_cache = CacheRef::new(NZU16!(18), PAGE_CACHE_SIZE);
                let open = DelayedDb::init(
                    DelayedSyncContext {
                        inner: ctx.child("reopen"),
                        pending: pending.clone(),
                    },
                    cfg,
                    None,
                );
                let db = drive_pending_syncs(&pending, open).await.unwrap();
                let (size, root) = if completed { (3, root_b) } else { (1, root_p) };
                assert_eq!(db.bounds().end, Location::new(size));
                assert_eq!(db.root(), root);
                if completed {
                    assert_eq!(db.get(Location::new(1)).await.unwrap(), Some(U64::new(22)));
                }
                let (proof, operations) = db.proof(Location::new(0), NZU64!(size)).await.unwrap();
                assert!(proof.verify::<Sha256, _>(Location::new(0), &operations, &root));
            });
        }
    }

    /// Pruning drains the in-flight sync before mutating storage.
    #[test_traced]
    fn test_keyless_fixed_start_sync_prune_waits() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db_with_blobs(
                ctx.child("delayed"),
                "start-sync-prune",
                &pending,
                NZU64!(7),
            );
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            // Each batch's floor is the previous append, so the prune below crosses a blob. Nine
            // batches leave the tail blob partly full, so start_sync has a tail to sync.
            let mut floor = Location::new(0);
            for i in 0..9 {
                (db, floor) =
                    drive_pending_syncs(&pending, apply_append(db, U64::new(i), floor)).await;
            }

            let starts_before = pending.starts();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);

            let floor = db.inactivity_floor();
            assert!(*floor > 0);
            let db = {
                pending.arm();
                let mut prune = std::pin::pin!(db.prune(floor));
                assert!(
                    prune.as_mut().now_or_never().is_none(),
                    "prune proceeded while the started sync was pending"
                );
                assert_eq!(
                    pending.calls(),
                    0,
                    "prune synced while the started sync was pending"
                );
                pending.unblock();
                prune.await.unwrap()
            };
            handle.await.unwrap();
            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_metrics() {
        deterministic::Runner::default().start(|ctx| async move {
            let db = open_db::<mmr::Family>(ctx.child("db")).await;
            let value = commonware_utils::sequence::U64::new(7);
            let batch = db
                .new_batch()
                .append(value.clone())
                .merkleize(&db)
                .await
                .unwrap();
            let location = db.bounds().end;
            let db = db.apply_batch(batch).await.unwrap();
            assert_eq!(db.get(location).await.unwrap(), Some(value.clone()));
            assert_eq!(db.get_many(&[location]).await.unwrap(), vec![Some(value)]);
            let db = db.commit().await.unwrap();
            let db = db.sync().await.unwrap();
            let (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let _db = db.prune(crate::merkle::Location::new(0)).await.unwrap();

            let metrics = ctx.encode();
            for expected in [
                "db_size 3",
                "db_pruning_boundary 0",
                "db_retained 3",
                "db_inactivity_floor 0",
                "db_last_commit 2",
                "db_get_calls_total 1",
                "db_get_many_calls_total 1",
                "db_lookups_requested_total 2",
                "db_apply_batch_calls_total 1",
                "db_operations_applied_total 2",
                "db_commit_calls_total 1",
                "db_sync_calls_total 1",
                "db_start_sync_calls_total 1",
                "db_prune_calls_total 1",
                "db_get_duration_count 1",
                "db_get_many_duration_count 1",
                "db_apply_batch_duration_count 1",
                "db_commit_duration_count 1",
                "db_sync_duration_count 1",
                "db_prune_duration_count 1",
            ] {
                assert!(metrics.contains(expected), "missing {expected}\n{metrics}");
            }
        });
    }

    /// The retained gauge counts operations from the log's retained start, and the pruning
    /// boundary gauge follows every prune. The retained start moves only when a prune removes a
    /// blob.
    #[test_traced("INFO")]
    fn test_keyless_fixed_retained_metrics() {
        deterministic::Runner::default().start(|ctx| async move {
            let assert_gauges = |expected: &[&str]| {
                let metrics = ctx.encode();
                for expected in expected {
                    assert!(
                        metrics.lines().any(|line| line == *expected),
                        "metrics must include {expected}\n{metrics}"
                    );
                }
            };

            // Append ten values after the initial commit, so the commit at 11 ends the log at 12.
            // Each log blob holds 7 operations.
            let mut db = open_db::<mmr::Family>(ctx.child("db")).await;
            let mut batch = db.new_batch();
            for value in 0..10 {
                batch = batch.append(U64::new(value));
            }
            let batch = batch
                .with_inactivity_floor(Location::new(10))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();

            // Pruning inside the first blob moves only the pruning boundary.
            db = db.prune(Location::new(3)).await.unwrap();
            assert_gauges(&["db_pruning_boundary 3", "db_retained 12"]);

            // Pruning past the first blob removes it, so the retained start rises to 7.
            db = db.prune(Location::new(9)).await.unwrap();
            assert_gauges(&["db_pruning_boundary 9", "db_retained 5"]);

            // Applying a batch grows the retained count from the same retained start.
            let batch = db
                .new_batch()
                .append(U64::new(10))
                .with_inactivity_floor(Location::new(10))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
            assert_gauges(&["db_pruning_boundary 9", "db_retained 7"]);

            // A reopen starts the log at the retained start.
            drop(db.sync().await.unwrap());
            let db = open_db::<mmr::Family>(ctx.child("reopen")).await;
            assert_gauges(&["reopen_pruning_boundary 7", "reopen_retained 7"]);
            db.destroy().await.unwrap();
        });
    }

    keyless_tests! {
        test_keyless_fixed_empty => run_empty, reopen_indexed;
        test_keyless_fixed_merkleize_foreign_db => run_merkleize_foreign_db, pair;
        test_keyless_fixed_merkleize_stale_sibling => run_merkleize_stale_sibling, db;
        test_keyless_fixed_merkleize_ancestor_states => run_merkleize_ancestor_states, db;
        test_keyless_fixed_build_basic => run_build_basic, reopen_indexed;
        test_keyless_fixed_recovery => run_recovery, reopen_indexed;
        test_keyless_fixed_non_empty_recovery => run_non_empty_recovery, reopen_indexed;
        test_keyless_fixed_proof => run_proof, db;
        test_keyless_fixed_proof_comprehensive => run_proof_comprehensive, db;
        test_keyless_fixed_proof_with_pruning => run_proof_with_pruning, reopen_indexed;
        test_keyless_fixed_empty_db_recovery => run_empty_db_recovery, reopen_indexed;
        test_keyless_fixed_replay_with_trailing_appends => run_replay_with_trailing_appends, reopen_indexed;
        test_keyless_fixed_get_out_of_bounds => run_get_out_of_bounds, db;
        test_keyless_fixed_get_pruned => run_get_pruned, db;
        test_keyless_fixed_get_pruned_above_floor => run_get_pruned_above_floor, bounded_floor;
        test_keyless_fixed_metadata => run_metadata, db;
        test_keyless_fixed_pruning => run_pruning, reopen;
        test_keyless_fixed_batch_get => run_batch_get, db;
        test_keyless_fixed_batch_stacked_get => run_batch_stacked_get, db;
        test_keyless_fixed_batch_speculative_root => run_batch_speculative_root, db;
        test_keyless_fixed_merkleized_batch_get => run_merkleized_batch_get, db;
        test_keyless_fixed_batch_chained => run_batch_chained, db;
        test_keyless_fixed_operations_match_applied_log => run_operations_match_applied_log, db;
        test_keyless_fixed_batch_chained_apply_sequential => run_batch_chained_apply_sequential, db;
        test_keyless_fixed_batch_many_sequential => run_batch_many_sequential, db;
        test_keyless_fixed_batch_empty => run_batch_empty, db;
        test_keyless_fixed_batch_chained_merkleized_get => run_batch_chained_merkleized_get, db;
        test_keyless_fixed_batch_large => run_batch_large, db;
        test_keyless_fixed_stale_batch => run_stale_batch, reopen;
        test_keyless_fixed_stale_batch_chained => run_stale_batch_chained, db;
        test_keyless_fixed_sequential_commit_parent_then_child => run_sequential_commit_parent_then_child, db;
        test_keyless_fixed_stale_batch_child_before_parent => run_stale_batch_child_before_parent, db;
        test_keyless_fixed_to_batch => run_to_batch, db;
        test_keyless_fixed_child_root_matches_pending_and_committed => run_child_root_matches_pending_and_committed, db;
        test_keyless_fixed_bounded_initialization_recovery => run_bounded_initialization_recovery, bounded;
        test_keyless_fixed_bounded_initialization_pruned_target_errors =>
            run_bounded_initialization_pruned_target_errors, bounded;
        test_keyless_fixed_floor_tracking => run_floor_tracking, reopen_indexed;
        test_keyless_fixed_floor_regression_rejected => run_floor_regression_rejected, db;
        test_keyless_fixed_floor_beyond_commit_loc_rejected => run_floor_beyond_commit_loc_rejected, db;
        test_keyless_fixed_bounded_initialization_restores_floor =>
            run_bounded_initialization_restores_floor, bounded_floor;
        test_keyless_fixed_floor_at_commit_loc_accepted => run_floor_at_commit_loc_accepted, db;
        test_keyless_fixed_bounded_initialization_after_reopen_with_floor =>
            run_bounded_initialization_after_reopen_with_floor, bounded_indexed;
        test_keyless_fixed_chained_floor_regression_rejected => run_chained_floor_regression_rejected, db;
        test_keyless_fixed_chained_floor_beyond_commit_rejected => run_chained_floor_beyond_commit_rejected, db;
        test_keyless_fixed_chained_apply_with_valid_floors_succeeds => run_chained_apply_with_valid_floors_succeeds, db;
        test_keyless_fixed_single_commit_live_set => run_single_commit_live_set, reopen_indexed;
        test_keyless_fixed_commit_after_sync_recovery => run_commit_after_sync_recovery, reopen_indexed;
        test_keyless_fixed_get_many => run_get_many, db;
        test_keyless_fixed_dropped_ancestor_reads => run_dropped_ancestor_reads, db;
        test_keyless_fixed_merkleize_across_prune => run_merkleize_across_prune, db;
        test_keyless_fixed_stale_fork_refuses => run_stale_fork_refuses, db;
        test_keyless_fixed_snapshot => run_snapshot, db;
        test_keyless_fixed_descendant_apply_makes_parent_reads_stale =>
            run_descendant_apply_makes_parent_reads_stale, db;
        test_keyless_fixed_reads_below_floor_refused => run_reads_below_floor_refused, db;
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_shared_helper_accepts_rayon_strategy() {
        deterministic::Runner::default().start(|ctx| async move {
            let db = open_rayon_db::<mmr::Family>(ctx.child("db").with_attribute("index", 1)).await;
            tests::run_metadata(db).await;
        });
    }

    #[boxed]
    async fn assert_compact_root_compatibility<F: crate::merkle::Family>(
        ctx: deterministic::Context,
    ) {
        let db = open_db::<F>(ctx.child("db")).await;
        let compact = open_compact::<F>(ctx.child("compact")).await;
        assert_eq!(db.root(), compact.root());

        let v1 = commonware_utils::sequence::U64::new(1);
        let v2 = commonware_utils::sequence::U64::new(2);
        let metadata = commonware_utils::sequence::U64::new(99);

        let retained = db
            .new_batch()
            .append(v1.clone())
            .append(v2.clone())
            .with_metadata(Some(metadata.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let compact_batch = compact
            .new_batch()
            .append(v1)
            .append(v2)
            .with_metadata(Some(metadata.clone()))
            .merkleize(&compact)
            .await
            .unwrap();

        assert_eq!(retained.root(), compact_batch.root());

        let db = db.apply_batch(retained).await.unwrap();
        let compact = compact.apply_batch(compact_batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let compact = compact.sync().await.unwrap();

        assert_eq!(db.root(), compact.root());
        assert_eq!(compact.get_metadata(), Some(metadata.clone()));

        drop(compact);
        let reopened = open_compact::<F>(ctx.child("reopen")).await;
        assert_eq!(db.root(), reopened.root());
        assert_eq!(reopened.get_metadata(), Some(metadata));

        reopened.destroy().await.unwrap();
        db.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_compact_root_compatibility() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmr::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_compact_root_compatibility_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmb::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_floor_changes_root() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmr::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmr::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_floor_changes_root_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmb::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmb::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    /// Smoke test: verify the sync engine works end-to-end with a fixed-size keyless database.
    /// The full sync test suite runs against the variable variant via the harness in
    /// [`super::super::sync::tests`]; this test covers the fixed-size code path.
    #[test_traced("WARN")]
    fn test_keyless_fixed_sync() {
        use crate::{
            merkle::Location,
            qmdb::sync::{self, Config, Target},
        };
        use commonware_utils::{non_empty_range, sequence::U64};
        use std::sync::Arc;

        deterministic::Runner::default().start(|ctx| async move {
            let target_config = db_config("sync-target", Sequential);
            let target_db: TestDb<mmr::Family> =
                TestDb::init(ctx.child("target"), target_config, None)
                    .await
                    .unwrap();

            let mut batch = target_db.new_batch();
            for i in 0..20u64 {
                batch = batch.append(U64::new(i * 10 + 1));
            }
            let merkleized = batch.merkleize(&target_db).await.unwrap();
            let target_db = target_db.apply_batch(merkleized).await.unwrap();

            let target_root = target_db.root();
            let bounds = target_db.bounds();
            let lower_bound = bounds.start;
            let upper_bound = bounds.end;

            let client_config = db_config("sync-client", Sequential);
            let target_db = Arc::new(target_db);
            let config = Config {
                db_config: client_config,
                fetch_batch_size: NZU64!(5),
                target: Target {
                    root: target_root,
                    range: non_empty_range!(lower_bound, upper_bound),
                },
                context: ctx.child("client"),
                source: target_db.clone(),
                apply_batch_size: NZU64!(1024),
                max_outstanding_requests: NZUsize!(1),
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            };
            let synced_db: TestDb<mmr::Family> = sync::sync(config).await.unwrap();

            assert_eq!(synced_db.root(), target_root);
            let bounds = synced_db.bounds();
            assert_eq!(bounds.end, upper_bound);
            assert_eq!(bounds.start, lower_bound);

            for i in 0..20u64 {
                let got = synced_db.get(Location::new(i + 1)).await.unwrap();
                assert_eq!(got, Some(U64::new(i * 10 + 1)));
            }

            synced_db.destroy().await.unwrap();
            let target_db =
                Arc::try_unwrap(target_db).unwrap_or_else(|_| panic!("failed to unwrap Arc"));
            target_db.destroy().await.unwrap();
        });
    }

    /// Initialization replays the log on tasks of its own above an `init_concurrency` of 1, and
    /// with 1 it spawns none.
    #[test_traced]
    fn test_init_concurrency_spawns_replay_tasks() {
        deterministic::Runner::default().start(|context| async move {
            // Commit operations for a reopen to replay, then close the database.
            let cfg = |concurrency| Config {
                init_concurrency: NonZeroUsize::new(concurrency).unwrap(),
                ..db_config("replay-tasks", Sequential)
            };
            let db = TestDb::<mmr::Family>::init(context.child("initial"), cfg(1), None)
                .await
                .unwrap();
            let mut batch = db.new_batch();
            for value in 0..200u64 {
                batch = batch.append(U64::new(value));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
            drop(db);

            // With an `init_concurrency` of 2, initialization replays the log on tasks of its own.
            let chunks = tasks(&context.encode(), SPAWNED, "replay_chunk");
            let db = TestDb::<mmr::Family>::init(context.child("two"), cfg(2), None)
                .await
                .unwrap();
            assert!(tasks(&context.encode(), SPAWNED, "replay_chunk") > chunks);
            drop(db);

            // One task: nothing is spawned.
            let spawned = tasks(&context.encode(), SPAWNED, "");
            let db = TestDb::<mmr::Family>::init(context.child("one"), cfg(1), None)
                .await
                .unwrap();
            assert_eq!(tasks(&context.encode(), SPAWNED, ""), spawned);
            db.destroy().await.unwrap();
        });
    }

    /// Reopen at an earlier commit, apply an uncommitted batch over the discarded suffix, then
    /// crash before any sync. Recovery must yield one legitimate history and never splice the new
    /// batch onto the discarded suffix.
    #[test_traced]
    fn test_keyless_fixed_bounded_init_then_append_crash_recovers_history() {
        // One operation per page makes the initialization truncation page aligned and one blob
        // keeps both histories' writes overlapping.
        fn config() -> Config<Sequential> {
            let page_size =
                NonZeroU16::new(<Operation<mmr::Family, U64> as FixedSize>::SIZE as u16).unwrap();
            Config {
                merkle: crate::journal::authenticated::Config {
                    partition: "rebranch-merkle-metadata".into(),
                    replay_buffer: NZUsize!(1024),
                    strategy: Sequential,
                    resident_height: Default::default(),
                },
                log: JournalConfig {
                    partition: "rebranch-log".into(),
                    items_per_blob: NZU64!(100_000),
                    page_cache: CacheRef::new(page_size, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
                init_concurrency: NZUsize!(2),
            }
        }

        // Keep unsynced writes and drop unsynced resizes at the crash.
        let runtime = DeterministicConfig::default().with_storage_fault_config(
            FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }),
        );
        let ((root_a, root_b, root_n), checkpoint) = deterministic::Runner::new(runtime)
            .start_and_recover(|context| async move {
                let db = TestDb::<mmr::Family>::init(context.child("initial"), config(), None)
                    .await
                    .unwrap();

                // A: append 1..=100 and commit.
                let mut batch = db.new_batch();
                for value in 1..=100u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 102);
                let root_a = db.root();

                // B: append 1001..=1100 and commit.
                let mut batch = db.new_batch();
                for value in 1001..=1100u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 203);
                let root_b = db.root();
                drop(db);

                // Reopen at A, discarding B.
                let db = TestDb::<mmr::Family>::init(
                    context.child("bounded"),
                    config(),
                    Some(Location::new(102)),
                )
                .await
                .unwrap();
                assert_eq!(*db.bounds().end, 102);
                assert_eq!(db.root(), root_a);

                // N: append 2001..=2050 without committing, then crash. The batch fits in the
                // write buffer, so the crash must not resurrect B from its discarded pages. A
                // commit would sync the log and hide a missing initialization sync.
                let mut batch = db.new_batch();
                for value in 2001..=2050u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let root_n = batch.root();
                let applied_start = db.bounds().end;
                let db = db.apply_batch(batch).await.unwrap();
                let range = applied_start..db.bounds().end;
                assert_eq!((*range.start, *range.end), (102, 153));
                drop(db);

                (root_a, root_b, root_n)
            });

        let ((size, root), checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let db = TestDb::<mmr::Family>::init(context.child("reopen"), config(), None)
                    .await
                    .unwrap();

                // Only A, or N applied on A, is a legitimate history. A splice would keep B's tail.
                let size = *db.bounds().end;
                let root = db.root();
                assert_ne!(root, root_b);
                for value in 1..=100u64 {
                    assert_eq!(
                        db.get(Location::new(value)).await.unwrap(),
                        Some(U64::new(value))
                    );
                }
                match size {
                    102 => assert_eq!(root, root_a),
                    153 => {
                        assert_eq!(root, root_n);
                        for (offset, value) in (2001..=2050u64).enumerate() {
                            assert_eq!(
                                db.get(Location::new(102 + offset as u64)).await.unwrap(),
                                Some(U64::new(value))
                            );
                        }
                    }
                    other => panic!("recovered {other} operations from neither history"),
                }

                // Commit on the recovered history so the next restart must reproduce it.
                let batch = db
                    .new_batch()
                    .append(U64::new(9999))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                let size = *db.bounds().end;
                let root = db.root();
                drop(db);
                (size, root)
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let db = TestDb::<mmr::Family>::init(context.child("restart"), config(), None)
                .await
                .unwrap();
            assert_eq!(*db.bounds().end, size);
            assert_eq!(db.root(), root);
            assert_eq!(
                db.get(Location::new(size - 2)).await.unwrap(),
                Some(U64::new(9999))
            );
            db.destroy().await.unwrap();
        });
    }
}
