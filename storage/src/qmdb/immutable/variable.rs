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
            authenticated::Config as MerkleConfig, contiguous::variable::Config as JournalConfig,
        },
        merkle::{Family, Location, mmb, mmr},
        qmdb::Error,
        translator::TwoCap,
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, buffer::paged::CacheRef, deterministic};
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use core::{future::Future, pin::Pin};
    use std::num::{NonZeroU16, NonZeroUsize};

    const PAGE_SIZE: NonZeroU16 = NZU16!(77);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(9);

    fn config(suffix: &str) -> Config<TwoCap, ((), ()), Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        super::BaseConfig {
            merkle: MerkleConfig {
                partition: format!("metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: JournalConfig {
                items_per_section: NZU64!(5),
                partition: format!("log-{suffix}"),
                compression: None,
                codec_config: ((), ()),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    type TestDb<F> = Db<F, deterministic::Context, Digest, Digest, Sha256, TwoCap, Sequential>;
    type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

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
    fn test_variable_retained_operations_serve_reads() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_retained_operations_serve_reads::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_retained_operations_serve_reads_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_retained_operations_serve_reads::<mmb::Family, _, _>(
                ctx,
                open_db_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_bounded_initialization_after_reopen_partial_floor_gap() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_bounded_initialization_after_reopen_partial_floor_gap::<
                mmr::Family,
                _,
                _,
            >(ctx, open_bounded::<mmr::Family>)
        });
    }

    #[test_traced]
    fn test_variable_bounded_initialization_after_reopen_partial_floor_gap_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_bounded_initialization_after_reopen_partial_floor_gap::<
                mmb::Family,
                _,
                _,
            >(ctx, open_bounded::<mmb::Family>)
        });
    }

    #[test_traced]
    fn test_variable_single_commit_live_set() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_single_commit_live_set::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_single_commit_live_set_mmb() {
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
            cfg.log.items_per_section = NZU64!(1);
            Db::init(context, cfg, None).await.unwrap()
        })
    }

    #[test_traced]
    fn test_variable_prune_collision_bucket() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_collision_bucket::<mmr::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_prune_collision_bucket_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_collision_bucket::<mmb::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_prune_retires_pruned_sets() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_retires_pruned_sets::<mmr::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_prune_retires_pruned_sets_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_prune_retires_pruned_sets::<mmb::Family, _, _>(
                ctx,
                open_small_sections_boxed::<mmb::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_partial_ancestor_commit() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_partial_ancestor_commit::<mmr::Family, _, _>(
                ctx,
                open_db_boxed::<mmr::Family>,
            )
        });
    }

    #[test_traced]
    fn test_variable_partial_ancestor_commit_mmb() {
        deterministic::Runner::default().start(|ctx| {
            super::super::tests::run_partial_ancestor_commit::<mmb::Family, _, _>(
                ctx,
                open_db_boxed::<mmb::Family>,
            )
        });
    }
}
