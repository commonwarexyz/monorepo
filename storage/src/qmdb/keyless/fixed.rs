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
        qmdb::{Error, sync},
    };
    use commonware_cryptography::Sha256;
    use commonware_macros::test_traced;
    use commonware_parallel::{Sequential, Strategy};
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, sequence::U64};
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

    async fn open_db_with_suffix<F: Family>(
        suffix: &str,
        context: deterministic::Context,
    ) -> TestDb<F> {
        let cfg = db_config(suffix, Sequential);
        TestDb::init(context, cfg, None).await.unwrap()
    }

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
}
