use crate::{
    journal::{
        authenticated::ChunkHasher,
        contiguous::{Contiguous, Many},
    },
    merkle::{Family, Location, hasher::Hasher},
    qmdb,
};
use commonware_codec::Encode;
use commonware_utils::range::NonEmptyRange;
use std::{future::Future, num::NonZeroUsize, ops::Range};

/// Journal of operations used by a [super::Database]
pub trait Journal<F: Family>: Sized + Send {
    /// The context of the journal
    type Context;

    /// The configuration of the journal
    type Config: Clone + Send + Sync;

    /// The type of operations in the journal
    type Op: Send + Sync;

    /// The error type returned by the journal
    type Error: std::error::Error + Send + 'static + Into<crate::qmdb::Error<F>>;

    /// Create/open a journal for syncing the given range.
    ///
    /// The implementation must:
    /// - Discard any data past the range end.
    /// - Report `size()` equal to the next location to be filled.
    ///
    /// On-disk data whose logical locations lie within the range may be reused or discarded. Data
    /// before the range may be kept until the synced database prunes it.
    fn new(
        context: Self::Context,
        config: Self::Config,
        range: NonEmptyRange<Location<F>>,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Move the start of the sync range to the given location.
    ///
    /// If current `size() <= start`, initialize as empty at the given location. Otherwise the
    /// operations before it may be kept until the synced database prunes them.
    fn resize(self, start: Location<F>) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// Persist the journal.
    fn sync(self) -> impl Future<Output = Result<Self, Self::Error>> + Send;

    /// The size of the journal, including pruned operations.
    fn size(&self) -> Location<F>;

    /// Hash a non-empty prefix of the requested range in order. A read can span
    /// several apply batches or stop early at a blob boundary.
    fn replay_leaves<H: Hasher<F>>(
        &self,
        config: &Self::Config,
        range: Range<Location<F>>,
        hasher: &H,
    ) -> impl Future<Output = Result<Vec<H::Digest>, qmdb::Error<F>>> + Send;

    /// Append a non-empty batch of operations.
    fn append(self, ops: Vec<Self::Op>) -> impl Future<Output = Result<Self, Self::Error>> + Send;
}

/// Replay prepares a handle per blob, so stop at `boundary`, the journal's replay boundary for
/// the range's start.
async fn replay_blob<F: Family, H: Hasher<F>>(
    journal: &impl Contiguous,
    range: Range<Location<F>>,
    boundary: u64,
    buffer: NonZeroUsize,
    hasher: &H,
) -> Result<Vec<H::Digest>, qmdb::Error<F>> {
    let range = *range.start..boundary.min(*range.end);
    Ok(ChunkHasher::<F, _>::read_window(journal, range, buffer, hasher).await?)
}

impl<F, E, V> Journal<F> for crate::journal::contiguous::variable::Journal<E, V>
where
    F: Family,
    E: crate::Context,
    V: commonware_codec::CodecShared,
{
    type Context = E;
    type Config = crate::journal::contiguous::variable::Config<V::Cfg>;
    type Op = V;
    type Error = crate::journal::Error;

    async fn new(
        context: Self::Context,
        config: Self::Config,
        range: NonEmptyRange<Location<F>>,
    ) -> Result<Self, Self::Error> {
        crate::journal::authenticated::init_sync(context, config, *range.start()..*range.end())
            .await
    }

    async fn resize(self, start: Location<F>) -> Result<Self, Self::Error> {
        if Contiguous::bounds(&self).end <= *start {
            self.clear_to_size(*start).await
        } else {
            Ok(self)
        }
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Self::sync(self).await
    }

    fn size(&self) -> Location<F> {
        Location::new(Contiguous::bounds(self).end)
    }

    async fn replay_leaves<H: Hasher<F>>(
        &self,
        config: &Self::Config,
        range: Range<Location<F>>,
        hasher: &H,
    ) -> Result<Vec<H::Digest>, qmdb::Error<F>> {
        let boundary = self.replay_boundary(*range.start);
        replay_blob(self, range, boundary, config.replay_buffer, hasher).await
    }

    async fn append(self, ops: Vec<Self::Op>) -> Result<Self, Self::Error> {
        let (journal, _) = self.append_many(Many::Flat(&ops)).await?;
        Ok(journal)
    }
}

impl<F, E, A> Journal<F> for crate::journal::contiguous::fixed::Journal<E, A>
where
    F: Family,
    E: crate::Context,
    A: commonware_codec::CodecFixedShared,
{
    type Context = E;
    type Config = crate::journal::contiguous::fixed::Config;
    type Op = A;
    type Error = crate::journal::Error;

    async fn new(
        context: Self::Context,
        config: Self::Config,
        range: NonEmptyRange<Location<F>>,
    ) -> Result<Self, Self::Error> {
        crate::journal::authenticated::init_sync(context, config, *range.start()..*range.end())
            .await
    }

    async fn resize(self, start: Location<F>) -> Result<Self, Self::Error> {
        if Contiguous::bounds(&self).end <= *start {
            self.clear_to_size(*start).await
        } else {
            Ok(self)
        }
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Self::sync(self).await
    }

    fn size(&self) -> Location<F> {
        Location::new(Contiguous::bounds(self).end)
    }

    async fn replay_leaves<H: Hasher<F>>(
        &self,
        config: &Self::Config,
        range: Range<Location<F>>,
        hasher: &H,
    ) -> Result<Vec<H::Digest>, qmdb::Error<F>> {
        let boundary = self.replay_boundary(*range.start);
        replay_blob(self, range, boundary, config.replay_buffer, hasher).await
    }

    async fn append(self, ops: Vec<Self::Op>) -> Result<Self, Self::Error> {
        let (journal, _) = self.append_many(Many::Flat(&ops)).await?;
        Ok(journal)
    }
}

/// An in-memory operation journal.
pub struct Memory<F: Family, E, Op> {
    start: Location<F>,
    ops: Vec<Op>,
    _context: std::marker::PhantomData<fn() -> E>,
}

impl<F: Family, E, Op> Memory<F, E, Op> {
    /// Consume the journal, returning its start location and operations.
    pub(crate) fn into_parts(self) -> (Location<F>, Vec<Op>) {
        (self.start, self.ops)
    }
}

impl<F, E, Op> Journal<F> for Memory<F, E, Op>
where
    F: Family,
    E: Send,
    Op: Encode + Send + Sync,
{
    type Context = E;
    type Config = ();
    type Op = Op;
    type Error = crate::qmdb::Error<F>;

    async fn new(
        _context: Self::Context,
        _config: Self::Config,
        range: NonEmptyRange<Location<F>>,
    ) -> Result<Self, Self::Error> {
        Ok(Self {
            start: range.start(),
            ops: Vec::new(),
            _context: std::marker::PhantomData,
        })
    }

    async fn resize(mut self, start: Location<F>) -> Result<Self, Self::Error> {
        if start < self.start || start >= self.size() {
            self.start = start;
            self.ops.clear();
        } else {
            self.ops.drain(..(*start - *self.start) as usize);
            self.start = start;
        }
        Ok(self)
    }

    async fn sync(self) -> Result<Self, Self::Error> {
        Ok(self)
    }

    fn size(&self) -> Location<F> {
        self.start + self.ops.len() as u64
    }

    async fn replay_leaves<H: Hasher<F>>(
        &self,
        _: &Self::Config,
        range: Range<Location<F>>,
        hasher: &H,
    ) -> Result<Vec<H::Digest>, qmdb::Error<F>> {
        // Compact keeps the commit in memory. Encode it directly from the retained slice.
        let start = usize::try_from(*range.start - *self.start).unwrap();
        let end = usize::try_from(*range.end - *self.start).unwrap();
        Ok(self.ops[start..end]
            .iter()
            .zip(*range.start..)
            .map(|(op, loc)| {
                hasher.leaf_digest(F::location_to_position(Location::new(loc)), &op.encode())
            })
            .collect())
    }

    async fn append(mut self, ops: Vec<Self::Op>) -> Result<Self, Self::Error> {
        self.ops.extend(ops);
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        journal::contiguous::{fixed, variable},
        merkle::{mem::Mem as Tree, mmb},
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Blob, ReadOptions, Runner, Storage, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic,
        mocks::{
            DelayedSyncContext, PendingSyncs, RecordingContext, SyncFaultContext,
            drive_pending_syncs,
        },
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, probability};
    use futures::StreamExt as _;
    use rstest::rstest;

    type FixedJournal = fixed::Journal<deterministic::Context, Digest>;
    type VariableJournal = variable::Journal<deterministic::Context, u64>;
    type F = crate::merkle::mmr::Family;

    fn test_cfg() -> fixed::Config {
        fixed::Config {
            partition: "sync-journal-test".into(),
            items_per_blob: NZU64!(5),
            page_cache: CacheRef::new(NZU16!(44), NZUsize!(3)),
            write_buffer: NZUsize!(2048),
            replay_buffer: NZUsize!(2048),
        }
    }

    fn variable_test_cfg() -> variable::Config<()> {
        variable::Config {
            partition: "variable-sync-journal-test".into(),
            items_per_section: NZU64!(5),
            compression: None,
            codec_config: (),
            write_buffer: NZUsize!(2048),
            replay_buffer: NZUsize!(2048),
            page_cache: CacheRef::new(NZU16!(44), NZUsize!(3)),
        }
    }

    #[test_traced]
    fn test_memory_journal() {
        type Mem = Memory<F, (), u64>;
        deterministic::Runner::default().start(|_context| async move {
            let range = non_empty_range!(Location::new(10), Location::new(20));

            // A fresh journal is empty at the range start.
            let journal = <Mem as Journal<F>>::new((), (), range.clone())
                .await
                .unwrap();
            assert_eq!(journal.size(), 10);

            // Appends extend the size.
            let journal = journal.append(vec![1, 2, 3]).await.unwrap();
            assert_eq!(journal.size(), 13);

            // Resume inside the retained slice, whose first location is ten.
            let hasher = qmdb::hasher::<Sha256>();
            let leaves = journal
                .replay_leaves(&(), Location::new(11)..Location::new(13), &hasher)
                .await
                .unwrap();
            let base = Tree::<F, _>::new();
            let prefix = || base.new_batch().add_many(&hasher, &[0u64; 11]);
            let batch = prefix().add_leaf_digests(leaves).merkleize(&base, &hasher);
            let expected = prefix()
                .add_many(&hasher, &[2u64, 3])
                .merkleize(&base, &hasher);
            assert_eq!(
                batch.root(&hasher, 0).unwrap(),
                expected.root(&hasher, 0).unwrap()
            );

            // A resize within the retained ops drains the prefix.
            let journal = journal.resize(Location::new(12)).await.unwrap();
            assert_eq!(journal.size(), 13);
            let (start, ops) = journal.into_parts();
            assert_eq!(start, Location::new(12));
            assert_eq!(ops, vec![3]);

            // A resize at or beyond the size clears to an empty journal at the new start.
            let journal = <Mem as Journal<F>>::new((), (), range.clone())
                .await
                .unwrap();
            let journal = journal.append(vec![1, 2]).await.unwrap();
            let journal = journal.resize(Location::new(15)).await.unwrap();
            assert_eq!(journal.size(), 15);
            let (start, ops) = journal.into_parts();
            assert_eq!(start, Location::new(15));
            assert!(ops.is_empty());

            // A resize before the start clears.
            let journal = <Mem as Journal<F>>::new((), (), range).await.unwrap();
            let journal = journal.append(vec![1]).await.unwrap();
            let journal = journal.resize(Location::new(5)).await.unwrap();
            assert_eq!(journal.size(), 5);
            let (start, ops) = journal.into_parts();
            assert_eq!(start, Location::new(5));
            assert!(ops.is_empty());
        });
    }

    #[test_traced]
    fn replay_leaves_stops_at_blob_and_target() {
        deterministic::Runner::default().start(|context| async move {
            // Use a buffer smaller than a full five-item blob.
            let mut cfg = test_cfg();
            cfg.replay_buffer = NZUsize!(3 * size_of::<Digest>());
            let ops: Vec<_> = (0..12).map(|i| Digest([i; 32])).collect();
            let journal = FixedJournal::init(context.child("seed"), cfg.clone())
                .await
                .unwrap();
            let journal = journal.append_many(Many::Flat(&ops)).await.unwrap().0;
            drop(journal.sync().await.unwrap());
            let journal = FixedJournal::init(context.child("open"), cfg.clone())
                .await
                .unwrap();

            // Compare the pins with a single typed append from genesis.
            let base = Tree::<mmb::Family, _>::new();
            let hasher = qmdb::hasher::<Sha256>();
            let end = Location::new(9);
            let mut batch = base.new_batch().add_many(&hasher, &ops[..3]);
            for stop in [5, 9] {
                let leaves = Journal::replay_leaves(&journal, &cfg, batch.leaves()..end, &hasher)
                    .await
                    .unwrap();
                batch = batch.add_leaf_digests(leaves);
                assert_eq!(batch.leaves(), stop);
            }
            let expected = base
                .new_batch()
                .add_many(&hasher, &ops[..9])
                .merkleize(&base, &hasher);
            assert_eq!(
                batch
                    .merkleize(&base, &hasher)
                    .pinned_nodes_at(&base, end)
                    .unwrap(),
                expected.pinned_nodes_at(&base, end).unwrap(),
            );

            // A failed read must reach sync as a storage error.
            context.storage().set_read_rate(Some(probability!(1.0)));
            let result =
                Journal::replay_leaves(&journal, &cfg, Location::new(0)..end, &hasher).await;
            assert!(matches!(
                result,
                Err(qmdb::Error::Journal(crate::journal::Error::Runtime(
                    commonware_runtime::Error::Io(_)
                )))
            ));
        });
    }

    /// Replay changes blobs exactly at the replay boundary, and a leaf read stops there.
    #[test_traced]
    fn replay_boundary_matches_replayed_blobs() {
        async fn check<J: Contiguous + Journal<F>>(
            journal: &J,
            config: &J::Config,
            boundary: impl Fn(u64) -> u64,
        ) {
            // A blob fits in one page and in the budget, so replay yields one batch per blob.
            let batches: Vec<_> = journal
                .replay(7..17, NZUsize!(4096), ReadOptions::default())
                .await
                .unwrap()
                .map(Result::unwrap)
                .collect()
                .await;
            assert_eq!(batches.len(), 3);
            for batch in batches {
                let end = batch.start + batch.items.len() as u64;
                for position in batch.start..end {
                    assert_eq!(boundary(position).min(17), end);
                }
            }

            // The end does not depend on what is written and cannot overflow.
            assert_eq!(boundary(17), 20);
            assert_eq!(boundary(u64::MAX - 1), u64::MAX);

            // Three positions of the first blob are stored and two follow the read's start.
            let hasher = qmdb::hasher::<Sha256>();
            let range = Location::new(8)..Location::new(17);
            let leaves = journal.replay_leaves(config, range, &hasher).await;
            assert_eq!(leaves.unwrap().len(), 2);
        }

        deterministic::Runner::default().start(|context| async move {
            // Start and end inside a blob of five items.
            let (mut fixed_cfg, mut variable_cfg) = (test_cfg(), variable_test_cfg());
            fixed_cfg.page_cache = CacheRef::new(NZU16!(1024), NZUsize!(3));
            variable_cfg.page_cache = fixed_cfg.page_cache.clone();
            let mut fixed =
                FixedJournal::init_at_size(context.child("fixed"), fixed_cfg.clone(), 7)
                    .await
                    .unwrap();
            let mut variable =
                VariableJournal::init_at_size(context.child("variable"), variable_cfg.clone(), 7)
                    .await
                    .unwrap();
            for value in 7..17u8 {
                (fixed, _) = fixed.append(&Digest([value; 32])).await.unwrap();
                (variable, _) = variable.append(&value.into()).await.unwrap();
            }
            check(&fixed, &fixed_cfg, |position| {
                fixed.replay_boundary(position)
            })
            .await;
            check(&variable, &variable_cfg, |position| {
                variable.replay_boundary(position)
            })
            .await;
        });
    }

    #[test_traced]
    fn test_sync_journal_new_recovers_from_stale_clear_to_size() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_cfg();

            // Create a journal at pruning_boundary=9 (mid-section in section 1).
            let journal = FixedJournal::init_at_size(context.child("setup"), cfg.clone(), 9)
                .await
                .unwrap();
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Simulate clear_to_size(7) crash: blobs cleared, section 1 recreated
            // empty, but metadata still says pruning_boundary=9.
            let blob_part = format!("{}-blobs", cfg.partition);
            context.remove(&blob_part, None).await.unwrap();
            let (blob, _) = context.open(&blob_part, &1u64.to_be_bytes()).await.unwrap();
            blob.sync().await.unwrap();
            drop(blob);

            // Reopening must restore the requested start so locations 7-8 are not skipped.
            let range = non_empty_range!(
                crate::merkle::Location::<F>::new(7),
                crate::merkle::Location::<F>::new(20)
            );
            let journal = <FixedJournal as Journal<F>>::new(context.child("sync"), cfg, range)
                .await
                .unwrap();

            let size = Contiguous::bounds(&journal).end;
            assert_eq!(size, 7);
            let bounds = journal.bounds();
            assert!(bounds.is_empty());
            assert_eq!(bounds.start, 7);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_sync_journal_new_stale_empty_position_beyond_range_end() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = test_cfg();

            // Create a journal at pruning_boundary=30, well beyond our intended range end.
            let journal = FixedJournal::init_at_size(context.child("setup"), cfg.clone(), 30)
                .await
                .unwrap();
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // No operations exist to retain, so opening resets to the requested start.
            let range = non_empty_range!(
                crate::merkle::Location::<F>::new(7),
                crate::merkle::Location::<F>::new(20)
            );
            let journal = <FixedJournal as Journal<F>>::new(context.child("sync"), cfg, range)
                .await
                .unwrap();

            let size = Contiguous::bounds(&journal).end;
            assert_eq!(size, 7);
            let bounds = journal.bounds();
            assert!(bounds.is_empty());
            assert_eq!(bounds.start, 7);

            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_fixed_sync_journal_preserves_metric_prefix() {
        for reset in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                // Exercise both fresh storage and a retained start beyond the requested range.
                let cfg = test_cfg();
                if reset {
                    let journal =
                        FixedJournal::init_at_size(context.child("seed"), cfg.clone(), 30)
                            .await
                            .unwrap();
                    _ = journal.sync().await.unwrap();
                }

                // Initialization keeps the caller's metric prefix through either path.
                let start = if reset { 7 } else { 0 };
                let range = non_empty_range!(Location::<F>::new(start), Location::new(20));
                let journal = <FixedJournal as Journal<F>>::new(context.child("sync"), cfg, range)
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), start..start);
                let metrics = commonware_runtime::Metrics::encode(&context);
                let expected = format!("sync_size {start}");
                assert!(metrics.lines().any(|line| line == expected), "{metrics}");
                assert!(!metrics.contains("sync_journal_"), "{metrics}");
            });
        }
    }

    /// A resize inside the journal keeps the items before the new start, and one at or past its
    /// end clears it to the new start.
    #[test_traced]
    fn test_sync_journal_resize_keeps_items() {
        deterministic::Runner::default().start(|context| async move {
            let mut fixed = FixedJournal::init(context.child("fixed"), test_cfg())
                .await
                .unwrap();
            let mut variable =
                VariableJournal::init(context.child("variable"), variable_test_cfg())
                    .await
                    .unwrap();
            for value in 0..20u8 {
                (fixed, _) = fixed.append(&Digest([value; 32])).await.unwrap();
                (variable, _) = variable.append(&value.into()).await.unwrap();
            }
            let fixed = Journal::<F>::resize(fixed, Location::new(12))
                .await
                .unwrap();
            let variable = Journal::<F>::resize(variable, Location::new(12))
                .await
                .unwrap();
            assert_eq!((fixed.bounds(), variable.bounds()), (0..20, 0..20));
            let fixed = Journal::<F>::resize(fixed, Location::new(25))
                .await
                .unwrap();
            let variable = Journal::<F>::resize(variable, Location::new(25))
                .await
                .unwrap();
            assert_eq!((fixed.bounds(), variable.bounds()), (25..25, 25..25));
        });
    }

    #[test_traced]
    fn test_fixed_sync_journal_caps_ahead_and_discards_pruned_progress() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_cfg();

            // Open 7..20 over 30 and then 60 synced items. The larger store adds only items past
            // the range end.
            let mut reads = Vec::new();
            for stored_end in [30u64, 60] {
                let measure = context.child("ahead").with_attribute("end", stored_end);
                let mut journal = FixedJournal::init(measure.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..stored_end as u8 {
                    (journal, _) = journal.append(&Digest([value; 32])).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);

                // Record every blob read issued through the sync context, from the open through
                // the in-range reads below.
                let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(20));
                let (recorded, recordings) = RecordingContext::new(measure.child("sync"));
                let journal =
                    <fixed::Journal<_, Digest> as Journal<F>>::new(recorded, cfg.clone(), range)
                        .await
                        .unwrap();

                // The end is capped at the range end, and the items before the range start are
                // kept.
                assert_eq!(journal.bounds(), 0..20);
                for value in 7..20u8 {
                    assert_eq!(
                        journal.read(value.into()).await.unwrap(),
                        Digest([value; 32])
                    );
                }
                reads.push(recordings.snapshot().reads.len());
                journal.destroy().await.unwrap();
            }

            // Recovery discards blobs at or past the range end without opening them, so the
            // extra history adds no blob reads.
            assert_eq!(
                reads[0], reads[1],
                "reading cost grew with discarded operations"
            );

            let mut journal = FixedJournal::init(context.child("pruned_setup"), cfg.clone())
                .await
                .unwrap();
            for value in 0..50u8 {
                (journal, _) = journal.append(&Digest([value; 32])).await.unwrap();
            }
            let (journal, _) = journal.prune(40).await.unwrap();
            let journal = journal.sync().await.unwrap();
            assert!(journal.bounds().start > 7);
            drop(journal);

            let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(60));
            let journal =
                <FixedJournal as Journal<F>>::new(context.child("pruned_sync"), cfg, range)
                    .await
                    .unwrap();

            assert_eq!(journal.bounds(), 7..7);
            journal.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_variable_sync_journal_preserves_metric_prefix() {
        for reset in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                // Exercise both fresh storage and a retained start beyond the requested range.
                let cfg = variable_test_cfg();
                if reset {
                    let journal =
                        VariableJournal::init_at_size(context.child("seed"), cfg.clone(), 30)
                            .await
                            .unwrap();
                    _ = journal.sync().await.unwrap();
                }

                // Initialization keeps the caller's metric prefix through either path.
                let start = if reset { 7 } else { 0 };
                let range = non_empty_range!(Location::<F>::new(start), Location::new(20));
                let journal =
                    <VariableJournal as Journal<F>>::new(context.child("sync"), cfg, range)
                        .await
                        .unwrap();
                assert_eq!(journal.bounds(), start..start);
                let metrics = commonware_runtime::Metrics::encode(&context);
                let expected = format!("sync_size {start}");
                assert!(metrics.lines().any(|line| line == expected), "{metrics}");
                assert!(!metrics.contains("sync_journal_"), "{metrics}");
            });
        }
    }

    #[test_traced]
    fn test_variable_sync_journal_caps_ahead_and_discards_pruned_progress() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = variable_test_cfg();

            // Open 7..20 over 30 and then 60 synced items. The larger store adds only items past
            // the range end.
            let mut reads = Vec::new();
            for stored_end in [30u64, 60] {
                let measure = context.child("ahead").with_attribute("end", stored_end);
                let mut journal = VariableJournal::init(measure.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..stored_end {
                    (journal, _) = journal.append(&value).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);

                // Record every blob read issued through the sync context, from the open through
                // the in-range reads below.
                let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(20));
                let (recorded, recordings) = RecordingContext::new(measure.child("sync"));
                let journal =
                    <variable::Journal<_, u64> as Journal<F>>::new(recorded, cfg.clone(), range)
                        .await
                        .unwrap();

                // The end is capped at the range end, and the items before the range start are
                // kept.
                assert_eq!(journal.bounds(), 0..20);
                for value in 7..20u64 {
                    assert_eq!(journal.read(value).await.unwrap(), value);
                }
                reads.push(recordings.snapshot().reads.len());
                journal.destroy().await.unwrap();
            }

            // Recovery discards data and offsets blobs at or past the range end without opening
            // them, so the extra history adds no blob reads.
            assert_eq!(
                reads[0], reads[1],
                "reading cost grew with discarded operations"
            );

            let mut journal = VariableJournal::init(context.child("pruned_setup"), cfg.clone())
                .await
                .unwrap();
            for value in 0..50u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            let (journal, _) = journal.prune(40).await.unwrap();
            let journal = journal.sync().await.unwrap();
            assert!(journal.bounds().start > 7);
            drop(journal);

            let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(60));
            let journal =
                <VariableJournal as Journal<F>>::new(context.child("pruned_sync"), cfg, range)
                    .await
                    .unwrap();

            assert_eq!(journal.bounds(), 7..7);
            journal.destroy().await.unwrap();
        });
    }

    /// Tear the tail page of `blob` so its next open must truncate it.
    async fn tear(context: &deterministic::Context, partition: &str, blob: u64) {
        let (blob, len) = context.open(partition, &blob.to_be_bytes()).await.unwrap();
        blob.resize(len - 1).await.unwrap();
        blob.sync().await.unwrap();
    }

    #[test]
    fn test_fixed_sync_journal_empty_at_start_reopens_without_reset() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = test_cfg();
            let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(20));

            // Both attempts open the same partition, so the second finds what the first left.
            let mut calls = Vec::new();
            for attempt in ["first", "second"] {
                // Count every blob sync issued through `delayed`. drive_pending_syncs releases
                // each parked sync so the open completes.
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: context.child(attempt),
                    pending: pending.clone(),
                };
                let journal = drive_pending_syncs(
                    &pending,
                    <fixed::Journal<_, Digest> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg.clone(),
                        range.clone(),
                    ),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), 7..7);
                calls.push(pending.calls());
                drop(journal);
            }

            // The first open resets an empty journal to the range start. The second finds it
            // already there and publishes it without staging another reset.
            assert!(calls[1] < calls[0], "{calls:?}");
        });
    }

    #[rstest]
    #[case::range_before_retained(7, 20)]
    #[case::range_overlaps_retained(20, 60)]
    #[test_traced]
    fn test_fixed_sync_journal_reset_leaves_retained_blobs_unopened(
        #[case] range_start: u64,
        #[case] range_end: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Run the same open over a clean store and a torn one, each in its own partition,
            // and compare the syncs each open issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = test_cfg();
                cfg.partition = format!("sync-journal-{torn}");

                // Retain 40..50. Pruning to 40 removes every blob below blob 8, leaving blobs 8
                // and 9 full.
                let mut journal = FixedJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..50u8 {
                    (journal, _) = journal.append(&Digest([value; 32])).await.unwrap();
                }
                let (journal, _) = journal.prune(40).await.unwrap();
                let journal = journal.sync().await.unwrap();
                assert_eq!(journal.bounds(), 40..50);
                drop(journal);

                // Tear blob 9, which holds 45..49 and is the newest blob with items.
                if torn {
                    tear(&context, &format!("{}-blobs", cfg.partition), 9).await;
                }

                // `reopen` bypasses the counter for the ordinary reopen below. Count every blob
                // sync issued through `delayed`. drive_pending_syncs releases each parked sync so
                // the open completes.
                let reopen = context.child("reopen");
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: context,
                    pending: pending.clone(),
                };

                // Both cases start below the retained start 40, one with the whole range below it
                // and one overlapping 40..50. The span, read from blob names and the checkpoint
                // alone, covers neither start, so the open resets to an empty journal at the range
                // start without opening any stored blob.
                let range = non_empty_range!(
                    Location::<F>::new(range_start),
                    Location::<F>::new(range_end)
                );
                let mut journal = drive_pending_syncs(
                    &pending,
                    <fixed::Journal<_, Digest> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg.clone(),
                        range,
                    ),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), range_start..range_start);
                calls.push(pending.calls());

                // The cleared journal accepts appends that survive an ordinary reopen. Its blobs
                // were opened through `delayed`, so its sync also runs under drive_pending_syncs.
                for value in range_start..range_start + 3 {
                    (journal, _) = journal.append(&Digest([value as u8; 32])).await.unwrap();
                }
                let journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();
                drop(journal);
                let journal = FixedJournal::init(reopen, cfg).await.unwrap();
                assert_eq!(journal.bounds(), range_start..range_start + 3);
                for value in range_start..range_start + 3 {
                    assert_eq!(
                        journal.read(value).await.unwrap(),
                        Digest([value as u8; 32])
                    );
                }
                journal.destroy().await.unwrap();
            }

            // Opening the torn blob would trim and sync its tail. Local history cannot serve the
            // range start, so its torn tail adds no repair.
            assert_eq!(calls[0], calls[1]);
        });
    }

    #[test_traced]
    fn test_fixed_sync_journal_repairs_retained_torn_tail() {
        deterministic::Runner::default().start(|context| async move {
            // Run the same open over a clean store and a torn one, each in its own partition,
            // and compare the syncs each open issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = test_cfg();
                cfg.partition = format!("sync-journal-{torn}");
                let mut journal = FixedJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..30u8 {
                    (journal, _) = journal.append(&Digest([value; 32])).await.unwrap();
                }

                // Commit leaves the watermark behind the data, so the tail is unacknowledged.
                let journal = journal.commit().await.unwrap();
                drop(journal);

                // Tear blob 5, which holds 25..29 and is the newest blob with items.
                if torn {
                    tear(&context, &format!("{}-blobs", cfg.partition), 5).await;
                }

                // Count every blob sync issued through `delayed`. drive_pending_syncs releases
                // each parked sync so the open completes.
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: context,
                    pending: pending.clone(),
                };

                // The range reaches the stored end 30, so blob 5 lies inside it and recovery
                // opens it, repairing any torn tail.
                let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(30));
                let journal = drive_pending_syncs(
                    &pending,
                    <fixed::Journal<_, Digest> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg,
                        range,
                    ),
                )
                .await
                .unwrap();

                // Both copies keep the items before the range start. The torn copy ends before 30
                // after repair truncates its torn tail. Every retained item from the range start
                // reads back intact.
                let bounds = journal.bounds();
                assert_eq!(bounds.start, 0);
                if torn {
                    assert!(bounds.end < 30);
                } else {
                    assert_eq!(bounds.end, 30);
                }
                for value in 7..bounds.end {
                    assert_eq!(
                        journal.read(value).await.unwrap(),
                        Digest([value as u8; 32])
                    );
                }
                calls.push(pending.calls());
                journal.destroy().await.unwrap();
            }

            // A torn tail inside the range is repaired. The repair's syncs add to the torn open's
            // count.
            assert!(calls[1] > calls[0]);
        });
    }

    #[rstest]
    #[case::range_before_retained(7, 20)]
    #[case::range_overlaps_retained(20, 60)]
    #[test_traced]
    fn test_variable_sync_journal_reset_leaves_retained_blobs_unopened(
        #[case] range_start: u64,
        #[case] range_end: u64,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Run the same open over a clean store and a torn one, each in its own partition,
            // and compare the syncs each open issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = variable_test_cfg();
                cfg.partition = format!("variable-sync-journal-{torn}");
                let data = format!("{}_data", cfg.partition);

                // Retain 40..50. Pruning to 40 removes every data blob below blob 8, leaving
                // blobs 8 and 9 full.
                let mut journal = VariableJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..50u64 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }
                let (journal, _) = journal.prune(40).await.unwrap();
                let journal = journal.sync().await.unwrap();
                assert_eq!(journal.bounds(), 40..50);
                drop(journal);

                // Tear data blob 9, which holds 45..49 and is the newest data blob with items.
                if torn {
                    tear(&context, &data, 9).await;
                }

                // `reopen` bypasses the counter and the fault for the ordinary reopens below.
                // Count every blob sync issued through `delayed`. Discarded data is never synced,
                // so a sync fault on its partition is unreachable.
                let reopen = context.child("reopen");
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: SyncFaultContext {
                        inner: context,
                        fail_partition: data,
                    },
                    pending: pending.clone(),
                };

                // Both cases start below the retained start 40, one with the whole range below it
                // and one overlapping 40..50. The span, read from blob names and the offsets
                // checkpoint alone, covers neither start, so the open resets to an empty journal
                // at the range start without opening any stored blob.
                let range = non_empty_range!(
                    Location::<F>::new(range_start),
                    Location::<F>::new(range_end)
                );
                let journal = drive_pending_syncs(
                    &pending,
                    Box::pin(<variable::Journal<_, u64> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg.clone(),
                        range,
                    )),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), range_start..range_start);
                calls.push(pending.calls());
                drop(journal);

                // The cleared journal accepts appends that survive an ordinary reopen. Appends
                // sync the data partition, so they run outside the faulting context.
                let mut journal = VariableJournal::init(reopen.child("append"), cfg.clone())
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), range_start..range_start);
                for value in range_start..range_start + 3 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);
                let journal = VariableJournal::init(reopen, cfg).await.unwrap();
                assert_eq!(journal.bounds(), range_start..range_start + 3);
                for value in range_start..range_start + 3 {
                    assert_eq!(journal.read(value).await.unwrap(), value);
                }
                journal.destroy().await.unwrap();
            }

            // Opening the torn blob would trim and sync its tail. Local history cannot serve the
            // range start, so its torn tail adds no repair.
            assert_eq!(calls[0], calls[1]);
        });
    }

    #[test_traced]
    fn test_variable_sync_journal_repairs_retained_torn_tail() {
        deterministic::Runner::default().start(|context| async move {
            // Run the same open over a clean store and a torn one, each in its own partition,
            // and compare the syncs each open issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = variable_test_cfg();
                cfg.partition = format!("variable-sync-journal-{torn}");
                let mut journal = VariableJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..30u64 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }

                // Commit leaves the watermark behind the data, so the tail is unacknowledged.
                let journal = journal.commit().await.unwrap();
                drop(journal);

                // Tear data blob 5, which holds 25..29 and is the newest data blob with items.
                if torn {
                    tear(&context, &format!("{}_data", cfg.partition), 5).await;
                }

                // Count every blob sync issued through `delayed`. drive_pending_syncs releases
                // each parked sync so the open completes.
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: context,
                    pending: pending.clone(),
                };

                // The range reaches the stored end 30, so data blob 5 lies inside it and recovery
                // opens it, repairing any torn tail.
                let range = non_empty_range!(Location::<F>::new(7), Location::<F>::new(30));
                let journal = drive_pending_syncs(
                    &pending,
                    Box::pin(<variable::Journal<_, u64> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg,
                        range,
                    )),
                )
                .await
                .unwrap();

                // Both copies keep the items before the range start. The torn copy ends before 30
                // after repair truncates its torn tail. Every retained item from the range start
                // reads back intact.
                let bounds = journal.bounds();
                assert_eq!(bounds.start, 0);
                if torn {
                    assert!(bounds.end < 30);
                } else {
                    assert_eq!(bounds.end, 30);
                }
                for value in 7..bounds.end {
                    assert_eq!(journal.read(value).await.unwrap(), value);
                }
                calls.push(pending.calls());
                journal.destroy().await.unwrap();
            }

            // A torn tail inside the range is repaired. The repair's syncs add to the torn open's
            // count.
            assert!(calls[1] > calls[0]);
        });
    }

    #[rstest]
    #[case::stale_below_start_leaves_blobs_unopened(30, 50, 70, false)]
    #[case::start_inside_newest_blob_opens_it(27, 28, 40, true)]
    #[test_traced]
    fn test_fixed_sync_journal_committed_tail_below_start(
        #[case] initial_end: u8,
        #[case] range_start: u64,
        #[case] range_end: u64,
        #[case] repairs_tail: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // Thirty items fill blobs 0 through 5, so the start 50 lies past every blob's
            // capacity. Twenty-seven items leave 25 and 26 in blob 5, whose capacity 25..30
            // covers the start 28. In both cases every stored item lies below the range start.
            // Each case runs over a clean store and a torn one, comparing the syncs each open
            // issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = test_cfg();
                cfg.partition = format!("sync-journal-{torn}");
                let mut journal = FixedJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..initial_end {
                    (journal, _) = journal.append(&Digest([value; 32])).await.unwrap();
                }

                // Commit leaves the watermark behind the data, so the tail is unacknowledged.
                let journal = journal.commit().await.unwrap();
                drop(journal);

                // Tear blob 5, the newest blob holding items in either case.
                if torn {
                    tear(&context, &format!("{}-blobs", cfg.partition), 5).await;
                }

                // `reopen` bypasses the counter for the ordinary reopen below. Count every blob
                // sync issued through `delayed`. drive_pending_syncs releases each parked sync so
                // the open completes.
                let reopen = context.child("reopen");
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: context,
                    pending: pending.clone(),
                };
                let range = non_empty_range!(
                    Location::<F>::new(range_start),
                    Location::<F>::new(range_end)
                );
                let mut journal = drive_pending_syncs(
                    &pending,
                    <fixed::Journal<_, Digest> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg.clone(),
                        range,
                    ),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), range_start..range_start);
                calls.push(pending.calls());

                // The cleared journal accepts appends that survive an ordinary reopen. Its blobs
                // were opened through `delayed`, so its sync also runs under drive_pending_syncs.
                for value in range_start..range_start + 3 {
                    (journal, _) = journal.append(&Digest([value as u8; 32])).await.unwrap();
                }
                let journal = drive_pending_syncs(&pending, journal.sync()).await.unwrap();
                drop(journal);
                let journal = FixedJournal::init(reopen, cfg).await.unwrap();
                assert_eq!(journal.bounds(), range_start..range_start + 3);
                for value in range_start..range_start + 3 {
                    assert_eq!(
                        journal.read(value).await.unwrap(),
                        Digest([value as u8; 32])
                    );
                }
                journal.destroy().await.unwrap();
            }

            if repairs_tail {
                // The range starts inside the newest blob, whose capacity reaches past it. Only
                // its recovered size shows that no item reaches the range, so that blob is opened
                // and a torn tail there is repaired before the reset.
                assert!(calls[1] > calls[0]);
            } else {
                // Every stored item lies below the range start, so the journal is reset without
                // opening any blob: a torn tail costs no repair.
                assert_eq!(calls[0], calls[1]);
            }
        });
    }

    #[test_traced]
    fn test_variable_sync_journal_stale_below_start_leaves_blobs_unopened() {
        deterministic::Runner::default().start(|context| async move {
            // Run the same open over a clean store and a torn one, each in its own partition,
            // and compare the syncs each open issues.
            let mut calls = Vec::new();
            for torn in [false, true] {
                let context = context.child(if torn { "torn" } else { "clean" });
                let mut cfg = variable_test_cfg();
                cfg.partition = format!("variable-sync-journal-{torn}");
                let data = format!("{}_data", cfg.partition);

                // Thirty items fill data blobs 0 through 5.
                let mut journal = VariableJournal::init(context.child("setup"), cfg.clone())
                    .await
                    .unwrap();
                for value in 0..30u64 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }

                // Commit leaves the watermark behind the data, so the tail is unacknowledged.
                let journal = journal.commit().await.unwrap();
                drop(journal);

                // Tear data blob 5, which holds 25..29 and is the newest data blob with items.
                if torn {
                    tear(&context, &data, 5).await;
                }

                // `reopen` bypasses the counter and the fault for the ordinary reopens below.
                // Count every blob sync issued through `delayed`. Discarded data is never synced,
                // so a sync fault on its partition is unreachable.
                let reopen = context.child("reopen");
                let pending = PendingSyncs::default();
                pending.arm();
                let delayed = DelayedSyncContext {
                    inner: SyncFaultContext {
                        inner: context,
                        fail_partition: data,
                    },
                    pending: pending.clone(),
                };

                // The range start 50 lies past every data blob's capacity. The span, read from
                // blob names and the offsets checkpoint alone, cannot cover it, so the open resets
                // to an empty journal at 50 without opening any stored blob.
                let range = non_empty_range!(Location::<F>::new(50), Location::<F>::new(70));
                let journal = drive_pending_syncs(
                    &pending,
                    Box::pin(<variable::Journal<_, u64> as Journal<F>>::new(
                        delayed.child("sync"),
                        cfg.clone(),
                        range,
                    )),
                )
                .await
                .unwrap();
                assert_eq!(journal.bounds(), 50..50);
                calls.push(pending.calls());
                drop(journal);

                // The cleared journal accepts appends that survive an ordinary reopen. Appends
                // sync the data partition, so they run outside the faulting context.
                let mut journal = VariableJournal::init(reopen.child("append"), cfg.clone())
                    .await
                    .unwrap();
                assert_eq!(journal.bounds(), 50..50);
                for value in 50..53u64 {
                    (journal, _) = journal.append(&value).await.unwrap();
                }
                let journal = journal.sync().await.unwrap();
                drop(journal);
                let journal = VariableJournal::init(reopen, cfg).await.unwrap();
                assert_eq!(journal.bounds(), 50..53);
                for value in 50..53u64 {
                    assert_eq!(journal.read(value).await.unwrap(), value);
                }
                journal.destroy().await.unwrap();
            }

            // Every stored item lies below the range start, so the journal is reset without
            // opening any blob: a torn tail costs no repair.
            assert_eq!(calls[0], calls[1]);
        });
    }

    #[test_traced]
    fn test_variable_sync_journal_start_inside_newest_blob_resets() {
        deterministic::Runner::default().start(|context| async move {
            // Five items per section leave 25 and 26 in the newest data blob, whose capacity covers
            // the range start 28.
            let cfg = variable_test_cfg();
            let mut journal = VariableJournal::init(context.child("setup"), cfg.clone())
                .await
                .unwrap();
            for value in 0..27u64 {
                (journal, _) = journal.append(&value).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // Blob capacity covers the range start, so recovery opens the stored data. Only the
            // recovered end shows that no item reaches 28, so the journal resets to the range
            // start and discards the data partition.
            let range = non_empty_range!(Location::<F>::new(28), Location::<F>::new(40));
            let mut journal =
                <VariableJournal as Journal<F>>::new(context.child("sync"), cfg.clone(), range)
                    .await
                    .unwrap();
            assert_eq!(journal.bounds(), 28..28);

            // The reset journal accepts appends. Their values lie outside every discarded one,
            // so a stale frame cannot pass for an appended item.
            for position in 28..31u64 {
                (journal, _) = journal.append(&(position + 100)).await.unwrap();
            }
            let journal = journal.sync().await.unwrap();
            drop(journal);

            // An ordinary reopen recovers exactly the appended items. Data blobs left behind by
            // the reset would sit below the offsets start and fail recovery.
            let journal = VariableJournal::init(context.child("reopen"), cfg)
                .await
                .unwrap();
            assert_eq!(journal.bounds(), 28..31);
            for position in 28..31u64 {
                assert_eq!(journal.read(position).await.unwrap(), position + 100);
            }
            journal.destroy().await.unwrap();
        });
    }
}
