//! An immutable authenticated database with variable-size values.
//!
//! For fixed-size values, use [super::fixed] instead.

use super::{Config as BaseConfig, operation::Operation as BaseOperation};
use crate::{
    journal::contiguous::variable::{self, Config as JournalConfig},
    qmdb::value::VariableEncoding,
};

/// Type alias for a variable-size operation.
pub type Operation<F, K, V> = BaseOperation<F, K, VariableEncoding<V>>;

/// Type alias for the variable-size immutable database.
pub type Db<F, E, K, V, H, T, S> =
    super::Db<F, E, K, VariableEncoding<V>, variable::Journal<E, Operation<F, K, V>>, H, T, S>;

/// Type alias for the variable-size compact immutable db.
pub type CompactDb<F, E, K, V, H, S> = super::CompactDb<F, E, K, VariableEncoding<V>, H, S>;

/// Configuration for a variable-size immutable authenticated db.
pub type Config<T, C, S> = BaseConfig<T, JournalConfig<C>, S>;

/// Configuration for a variable-size compact immutable db.
pub type CompactConfig<C, S> = super::CompactConfig<C, S>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::{
            Error as JournalError, authenticated::Config as MerkleConfig,
            contiguous::variable::Config as JournalConfig,
        },
        merkle::{Family, mmb, mmr},
        qmdb::{
            Error, ProofExt as _,
            immutable::tests::{self, immutable_tests},
        },
        translator::TwoCap,
    };
    use commonware_codec::{Error as CodecError, RangeCfg};
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::{boxed, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use core::{future::Future, pin::Pin};
    use std::num::{NonZeroU16, NonZeroUsize};

    const PAGE_SIZE: NonZeroU16 = NZU16!(77);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(9);

    fn config(suffix: &str) -> Config<TwoCap, ((), ()), Sequential> {
        config_with_codec(suffix, ((), ()))
    }

    fn config_with_codec<C>(suffix: &str, codec_config: C) -> Config<TwoCap, C, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        super::BaseConfig {
            merkle: MerkleConfig {
                partition: format!("metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: JournalConfig {
                partition: format!("log-{suffix}"),
                items_per_section: NZU64!(5),
                compression: None,
                codec_config,
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    #[rstest::rstest]
    #[test_traced]
    fn restart_decodes_configured_keys_only(
        #[values(NZUsize!(1), NZUsize!(2))] tasks: NonZeroUsize,
    ) {
        type TestDb =
            Db<mmr::Family, deterministic::Context, Vec<u8>, Vec<u8>, Sha256, TwoCap, Sequential>;

        deterministic::Runner::default().start(|context| async move {
            let limit = |max: usize| (RangeCfg::from(..=max), ());
            let mut cfg = config_with_codec("keys", (limit(4), limit(64)));
            cfg.init_concurrency = tasks;
            let key = vec![1, 2, 3, 4];
            let value = vec![7; 64];

            // The index uses the key bytes without their encoded length prefix.
            let db = TestDb::init(context.child("seed"), cfg.clone(), None)
                .await
                .unwrap();
            let batch = db
                .new_batch()
                .set(key.clone(), value.clone())
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(batch).await.unwrap().sync().await.unwrap();
            let root = db.root();
            drop(db);

            // Verify the rebuilt index and an operation proof against the original root.
            let db = TestDb::init(context.child("valid"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&key).await.unwrap(), Some(value));
            let start = db.bounds().start;
            let (proof, ops) = db.proof(start, NZU64!(3)).await.unwrap();
            assert!(proof.verify::<Sha256, _>(start, &ops, &root));
            drop(db);

            // A value the decoder rejects stays in the root and fails only on lookup.
            cfg.log.codec_config.1 = limit(0);
            let db = TestDb::init(context.child("keys_only"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert!(matches!(
                db.get(&key).await,
                Err(Error::Journal(JournalError::Codec(
                    CodecError::InvalidLength(_)
                )))
            ));
            drop(db);

            // The key must pass the journal's decoder before it enters the index.
            cfg.log.codec_config = (limit(3), limit(64));
            assert!(matches!(
                TestDb::init(context.child("reject_key"), cfg, None).await,
                Err(Error::Journal(JournalError::Codec(
                    CodecError::InvalidLength(_)
                )))
            ));
        });
    }

    async fn open_db<F: Family>(
        context: deterministic::Context,
    ) -> Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential> {
        let cfg = config("partition");
        Db::init(context, cfg, None).await.unwrap()
    }

    async fn open_compact<F: Family>(
        context: deterministic::Context,
    ) -> CompactDb<F, deterministic::Context, Digest, Digest, Sha256, Sequential> {
        let cfg = CompactConfig {
            strategy: Sequential,
            witness: crate::journal::contiguous::variable::Config {
                partition: "compact-immutable-variable-witness".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: ((), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        };
        CompactDb::init(context, cfg, None).await.unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn open<F: Family>(
        ctx: deterministic::Context,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Db<
                        F,
                        deterministic::Context,
                        Digest,
                        Digest,
                        Sha256,
                        TwoCap,
                        Sequential,
                    >,
                > + Send,
        >,
    > {
        Box::pin(open_db::<F>(ctx))
    }

    #[allow(clippy::type_complexity)]
    fn open_with_max<F: Family>(
        ctx: deterministic::Context,
        cap: Option<crate::merkle::Location<F>>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
                        Error<F>,
                    >,
                > + Send,
        >,
    > {
        Box::pin(async move {
            let cfg = config("partition");
            Db::init(ctx, cfg, cap).await
        })
    }

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_db_futures_are_send(
        db: Db<mmr::Family, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
        key: Digest,
        loc: crate::merkle::mmr::Location,
    ) {
        is_send(db.get(&key));
        is_send(db.get_metadata());
        is_send(db.proof(loc, NZU64!(1)));
        is_send(db.sync());
    }

    fn small_sections_config(suffix: &str) -> Config<TwoCap, ((), ()), Sequential> {
        let mut cfg = config(suffix);
        cfg.log.items_per_section = NZU64!(1);
        cfg
    }

    async fn open_small_sections_db<F: Family>(
        context: deterministic::Context,
    ) -> Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential> {
        let cfg = small_sections_config("partition");
        Db::init(context, cfg, None).await.unwrap()
    }

    #[allow(clippy::type_complexity)]
    fn open_small_sections<F: Family>(
        ctx: deterministic::Context,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Db<
                        F,
                        deterministic::Context,
                        Digest,
                        Digest,
                        Sha256,
                        TwoCap,
                        Sequential,
                    >,
                > + Send,
        >,
    > {
        Box::pin(open_small_sections_db::<F>(ctx))
    }

    #[allow(clippy::type_complexity)]
    fn open_small_sections_with_max<F: Family>(
        ctx: deterministic::Context,
        cap: Option<crate::merkle::Location<F>>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>,
                        Error<F>,
                    >,
                > + Send,
        >,
    > {
        Box::pin(async move {
            let cfg = small_sections_config("partition");
            Db::init(ctx, cfg, cap).await
        })
    }

    immutable_tests! {
        test_variable_merkleize_foreign_db => run_merkleize_foreign_db, pair;
        test_variable_merkleize_stale_sibling => run_merkleize_stale_sibling, open;
        test_variable_empty => run_empty, open;
        test_variable_build_basic => run_build_basic, open;
        test_variable_proof_verify => run_proof_verify, open;
        test_variable_prune => run_prune, open;
        test_variable_batch_chain => run_batch_chain, open;
        test_variable_operations_match_applied_log => run_operations_match_applied_log, open;
        test_variable_build_and_authenticate => run_build_and_authenticate, open;
        test_variable_recovery_from_unsynced_commit => run_recovery_from_unsynced_commit, open;
        test_variable_recovery_from_failed_log_sync => run_recovery_from_failed_log_sync, open;
        test_variable_pruning => run_pruning, open;
        test_variable_prune_beyond_floor => run_prune_beyond_floor, open;
        test_variable_batch_get_read_through => run_batch_get_read_through, open;
        test_variable_batch_stacked_get => run_batch_stacked_get, open;
        test_variable_batch_stacked_apply => run_batch_stacked_apply, open;
        test_variable_batch_speculative_root => run_batch_speculative_root, open;
        test_variable_merkleized_batch_get => run_merkleized_batch_get, open;
        test_variable_batch_sequential_apply => run_batch_sequential_apply, open;
        test_variable_batch_many_sequential => run_batch_many_sequential, open;
        test_variable_batch_empty_batch => run_batch_empty_batch, open;
        test_variable_batch_chained_merkleized_get => run_batch_chained_merkleized_get, open;
        test_variable_batch_large => run_batch_large, open;
        test_variable_prune_collision_bucket => run_prune_collision_bucket, open_small_sections;
        test_variable_prune_retires_pruned_sets => run_prune_retires_pruned_sets, open_small_sections;
        test_variable_batch_metadata => run_batch_metadata, open;
        test_variable_stale_batch_rejected => run_stale_batch_rejected, open;
        test_variable_stale_batch_chained => run_stale_batch_chained, open;
        test_variable_sequential_commit_parent_then_child => run_sequential_commit_parent_then_child, open;
        test_variable_stale_batch_child_applied_before_parent => run_stale_batch_child_applied_before_parent, open;
        test_variable_child_root_matches_pending_and_committed => run_child_root_matches_pending_and_committed, open;
        test_variable_to_batch => run_to_batch, open;
        test_variable_bounded_initialization_recovery => run_bounded_initialization_recovery, open_with_max;
        test_variable_bounded_initialization_pruned_target_errors =>
            run_bounded_initialization_pruned_target_errors, open_small_sections_with_max;
        test_variable_inactivity_floor_tracking => run_inactivity_floor_tracking, open;
        test_variable_floor_monotonicity => run_floor_monotonicity, open;
        test_variable_floor_monotonicity_violation => run_floor_monotonicity_violation, open;
        test_variable_floor_beyond_commit => run_floor_beyond_commit, open;
        test_variable_chained_floor_regression => run_chained_floor_regression, open;
        test_variable_chained_floor_beyond_commit => run_chained_floor_beyond_commit, open;
        test_variable_bounded_initialization_restores_floor => run_bounded_initialization_restores_floor, open_with_max;
        test_variable_single_commit_live_set => run_single_commit_live_set, open;
        test_variable_bounded_initialization_after_reopen_with_floor_change =>
            run_bounded_initialization_after_reopen_with_floor_change, open_with_max;
        test_variable_bounded_initialization_after_reopen_partial_floor_gap =>
            run_bounded_initialization_after_reopen_partial_floor_gap, open_with_max;
        test_variable_commit_after_sync_recovery => run_commit_after_sync_recovery, open;
        test_variable_partial_ancestor_commit => run_partial_ancestor_commit, open;
        test_variable_delayed_merkleize_after_ancestor_apply => run_delayed_merkleize_after_ancestor_apply, open;
        test_variable_get_many => run_get_many, open;
        test_variable_get_many_duplicate_keys => run_get_many_duplicate_keys, open;
        test_variable_apply_after_ancestor_dropped => run_apply_after_ancestor_dropped, open;
        test_variable_dropped_ancestor_reads => run_dropped_ancestor_reads, open;
        test_variable_multi_key_batch_reads => run_multi_key_batch_reads, open;
        test_variable_retained_operations_serve_reads => run_retained_operations_serve_reads, open;
        test_variable_merkleize_across_prune => run_merkleize_across_prune, open;
        test_variable_stale_fork_refuses => run_stale_fork_refuses, open;
        test_variable_descendant_apply_makes_parent_reads_stale =>
            run_descendant_apply_makes_parent_reads_stale, open;
        test_variable_reads_ignore_inactive_operations => run_reads_ignore_inactive_operations, open;
        test_variable_proof_refused_after_sibling_apply => run_proof_refused_after_sibling_apply, open;
        test_variable_bounded_initialization_preserves_collision_bucket =>
            run_bounded_initialization_preserves_collision_bucket, open_with_max;
        test_variable_snapshot => run_snapshot, open;
    }

    #[boxed]
    async fn assert_compact_root_compatibility<F: Family>(ctx: deterministic::Context) {
        let db = open_db::<F>(ctx.child("db")).await;
        let compact = open_compact::<F>(ctx.child("compact")).await;
        assert_eq!(db.root(), compact.root());

        let k1 = Sha256::fill(1u8);
        let v1 = Sha256::fill(11u8);
        let k2 = Sha256::fill(2u8);
        let v2 = Sha256::fill(22u8);
        let metadata = Sha256::fill(99u8);

        let retained = db
            .new_batch()
            .set(k1, v1)
            .set(k2, v2)
            .with_metadata(Some(metadata))
            .merkleize(&db)
            .await
            .unwrap();
        let compact_batch = compact
            .new_batch()
            .set(k1, v1)
            .set(k2, v2)
            .with_metadata(Some(metadata))
            .merkleize(&compact)
            .await
            .unwrap();

        assert_eq!(retained.root(), compact_batch.root());

        let db = db.apply_batch(retained).await.unwrap();
        let compact = compact.apply_batch(compact_batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let compact = compact.sync().await.unwrap();

        assert_eq!(db.root(), compact.root());
        assert_eq!(compact.get_metadata(), Some(metadata));

        drop(compact);
        let reopened = open_compact::<F>(ctx.child("reopen")).await;
        assert_eq!(db.root(), reopened.root());
        assert_eq!(reopened.get_metadata(), Some(metadata));

        reopened.destroy().await.unwrap();
        db.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_variable_compact_root_compatibility() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            assert_compact_root_compatibility::<mmr::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_variable_compact_root_compatibility_mmb() {
        let executor = deterministic::Runner::default();
        executor.start(|ctx| async move {
            assert_compact_root_compatibility::<mmb::Family>(ctx).await;
        });
    }
}
