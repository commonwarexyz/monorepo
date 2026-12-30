//! Speculative execution for the [`Stateful`](super::Stateful) actor.
//!
//! The [`Processor`] executes blocks on the applied database set and caches the resulting state
//! of unfinalized blocks by block digest. Outside finalization, the _branch anchor_ is the last
//! block the processor finalized, and the databases hold its state. Finalization advances the
//! anchor once the finalized block's merkleized state is ready and keeps that state cached until
//! the application's `finalized` hook returns, so descendants can fork from it while the
//! databases change.
//!
//! - The [`Application`] builds a proposal in a child task. The actor checks its parent, round and
//!   state commitments before caching it. If the parent loses its branch, storage or the cache
//!   rejects the proposal.
//! - [`Application::process`] verifies a block as a [`Finality::Candidate`] on its parent's state.
//!   A successful result must match the block's commitments. Later verifications can reuse it.
//! - To recover a missing parent, replay candidates in height order from the nearest cached
//!   ancestor or the branch anchor. Requests for the same block share one processing call.
//! - Finalization discards competing branches before waiting for the winner's processing. If it
//!   starts a durability barrier, it publishes snapshots before the `finalized` hook. One barrier
//!   can cover several finalizations.

use crate::stateful::{
    Application, ExecutionError, Finality, Proposed, PruneConfig,
    actor::{BlockDigest, SyncTargets, core::Proposal, metrics::Metrics as StatefulMetrics},
    db::{Anchor, Barrier, Closed, DatabaseSet, Publisher, SnapshotsOf},
};
use commonware_consensus::{
    Block, CertifiableBlock, Handoff, Heightable, Roundable,
    simplex::marshal::{
        blocks::{BlockRange, Blocks, Error as BlocksError},
        core::{Mailbox as MarshalMailbox, Variant as MarshalVariant},
    },
    types::{Height, Round},
};
use commonware_cryptography::{
    Digest, Digested, Digestible, certificate::Verifier as CertificateVerifier,
};
use commonware_macros::{boxed, select};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Error as RuntimeError, Spawner,
    telemetry::metrics::{GaugeExt, histogram::Timer},
};
use commonware_utils::{
    Array, Widen,
    sync::{Mutex, Notify},
};
use futures::{
    FutureExt as _, StreamExt as _,
    future::{BoxFuture, Either, Ready, Shared, WeakShared, ready},
};
use rand_core::Rng;
use std::{
    collections::{BTreeMap, HashSet, VecDeque, btree_map::Entry},
    future::{Future, poll_fn},
    pin::pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Poll, Waker},
};
use tracing::{Instrument as _, debug, info_span, warn};

mod verifier;
pub(super) use verifier::{Next, Prepared, Verifier};

type PendingBatches<A, E> = <<A as Application<E>>::Databases as DatabaseSet<E>>::Merkleized;
type Unmerkleized<A, E> = <<A as Application<E>>::Databases as DatabaseSet<E>>::Unmerkleized;
type Readers<A, E> = <<A as Application<E>>::Databases as DatabaseSet<E>>::Readers;

const DATABASES_LOST: &str =
    "database set used after an interrupted mutation, which must have stopped the actor";
type PendingMap<A, E> = BTreeMap<BlockDigest<A, E>, PendingEntry<A, E>>;

/// A waiter can tell a discarded fork from an earlier winner after both leave the cache. Keeping
/// the flag retains no batches or ancestors.
type Discarded = Arc<AtomicBool>;
type FlightResult = Result<Option<Discarded>, PrepareBatchesError>;

/// Processing of one block, awaited by every request that needs the block's state.
///
/// Requests and finalization drive shared candidate processing. The processor drives a
/// finalized reconstruction itself, and requests wait for its block to become the anchor.
type Flight = Shared<BoxFuture<'static, FlightResult>>;

/// A parent can lose its branch before its child's processing has produced
/// any state to evict. Keep the parent's flag without retaining its batches.
///
/// ```text
///     cached A --> processing B --> caller waiting for B to verify C
///       |               |
///     discard A --------+---------> C cannot succeed
/// ```
struct RegisteredFlight {
    work: WeakShared<BoxFuture<'static, FlightResult>>,
    height: Height,
    round: Round,
    parent: Option<Discarded>,
}

/// Where forward recovery of a target starts.
enum ReplayStart<D: Digest> {
    /// Recovery starts above this cached ancestor or the branch anchor.
    Above(Anchor<D>),
    /// The selected commitment at this height is not resident.
    Missing(Height),
}

/// Missing blocks between cached or applied state and a recovery target, acquired forward from
/// the selected branch and processed oldest first.
///
/// The range checks heights. Replay checks that all parent references in each block agree
/// and name the preceding block, even when it starts on cached state.
///
/// The path holds at most the range's window of acquired bodies, plus the held target and the
/// block awaiting processing. The branch it reads may retain a further window of bodies below a
/// history suffix (see [`Blocks`]).
struct ReplayPath<B: Block> {
    /// Missing blocks below the target, or `None` once every block below the target has been
    /// acquired.
    range: Option<BlockRange<B>>,

    /// The target. Its request holds it, so the range ends below it, and it is taken once every
    /// block below it has been acquired.
    target: Option<Digested<B>>,

    /// Height and digest of the last block on the path, starting at the chosen state.
    previous: (Height, B::Digest),

    /// The acquired block awaiting processing.
    next: Option<Digested<B>>,

    /// Recovery timer and the number of blocks the path hands out for processing, recorded once
    /// the path is exhausted.
    measurement: (Timer, u64),
}

impl<B: Block> ReplayPath<B> {
    /// Returns whether every block on the path has been handed out for processing.
    const fn exhausted(&self) -> bool {
        self.range.is_none() && self.target.is_none() && self.next.is_none()
    }

    /// Acquires the next block below the target. The range must not be exhausted, and the path
    /// must not hold an acquired block.
    ///
    /// Returns [`PrepareBatchesError::Invalid`] if the block does not extend the preceding one,
    /// and otherwise the range's error as a [`PrepareBatchesError`].
    async fn acquire<V: MarshalVariant<ApplicationBlock = B>>(
        &mut self,
    ) -> Result<(), PrepareBatchesError> {
        assert!(
            self.next.is_none(),
            "acquired block must be processed first"
        );
        let range = self
            .range
            .as_mut()
            .expect("a block below the target must remain to be acquired");

        // The range yields every height through the target's parent unless it fails first. The
        // path drops the range after that last height, and a failed path is not acquired again.
        let acquired = range
            .next()
            .await
            .expect("a retained range must yield a block through the target's parent");

        let block = acquired?;
        if !V::has_consistent_parent(block.inner()) {
            return Err(PrepareBatchesError::Invalid);
        }
        self.extend(&block)?;

        // Before handing out the last body, check its link to the held target.
        // The range may have had no digest for this height.
        if let Some(target) = &self.target
            && target.height().previous() == Some(block.height())
        {
            if block.digest() != target.parent() {
                return Err(PrepareBatchesError::Invalid);
            }
            self.range = None;
        }
        self.next = Some(block);
        Ok(())
    }

    /// Checks that `block` extends the preceding block on the path and records it as the parent
    /// of the next one.
    fn extend(&mut self, block: &Digested<B>) -> Result<(), PrepareBatchesError> {
        if block.parent() != self.previous.1 {
            warn!(
                block = ?block.digest(),
                block_height = block.height().get(),
                parent = ?block.parent(),
                expected_parent = ?self.previous.1,
                "received non-contiguous selected history"
            );
            return Err(PrepareBatchesError::Invalid);
        }
        self.previous = (block.height(), block.digest());
        Ok(())
    }

    /// Takes the acquired block, or the held target once every block below it has been acquired,
    /// with the selected branch ending at its parent. `blocks` is the selected branch ending at
    /// the target. Returns `None` while the next block below the target remains to be acquired
    /// or once the path is exhausted.
    ///
    /// Returns [`PrepareBatchesError::Invalid`] if the target does not extend the preceding block.
    fn take(&mut self, blocks: &Blocks<B>) -> Result<Option<ReplayStep<B>>, PrepareBatchesError> {
        let block = match self.next.take() {
            Some(block) => block,
            None if self.range.is_some() => return Ok(None),

            // Every block below the target has been acquired, so the target comes next.
            None => {
                let Some(target) = self.target.take() else {
                    return Ok(None);
                };
                self.extend(&target)?;
                target
            }
        };

        // Each handed-out block carries the branch ending at its parent.
        let blocks = blocks.ending_at(
            block
                .height()
                .previous()
                .expect("replayed block must have a parent"),
        );
        Ok(Some((block, blocks)))
    }
}

/// A block on a replay path and the selected branch ending at its parent.
type ReplayStep<B> = (Digested<B>, Blocks<B>);

/// Cached speculative state for a block digest.
struct PendingEntry<A, E>
where
    A: Application<E>,
{
    height: Height,
    round: Round,
    parent: BlockDigest<A, E>,
    merkleized: PendingBatches<A, E>,
    discarded: Discarded,
}

/// Acquisitions that hold this block or have selected its digest.
/// A confirmed loss remains decisive until the last of them leaves.
#[derive(Default)]
struct Interest {
    waiters: usize,
    /// Searches can select this digest at different inferred heights.
    samples: Vec<(Height, Arc<Notify>)>,
    /// Only acquisitions waiting on this digest need to reconsider their starting state.
    cached: Arc<Notify>,
    /// A second request or finalization can establish the missing block's position.
    position: Option<(Height, Round)>,
    /// Every observed seal above this height chose another digest.
    /// None includes the genesis height in the comparison.
    compare_after: Option<Height>,
    /// The block's own loss or the flag of the parent it used for processing.
    discarded: Option<Discarded>,
}

impl Interest {
    fn new<D: Digest>(branch: Anchor<D>, digest: D) -> Self {
        // The first poll may come after this anchor has left the cache.
        let at_anchor = branch.digest == digest;
        Self {
            position: at_anchor.then_some((branch.height, branch.round)),
            compare_after: if at_anchor {
                Some(branch.height)
            } else {
                branch.height.previous()
            },
            ..Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        self.waiters == 0 && self.samples.is_empty()
    }
}

/// Wake after unlocking. Each request has one reader and the signal survives
/// a gap between polls, including while the request is queued.
fn notify_rejected(readers: Vec<Arc<Notify>>) {
    for invalid in readers {
        invalid.notify_one();
    }
}

/// Speculative state shared by the processor and its verifiers.
struct ExecutionState<A, E>
where
    A: Application<E>,
{
    /// Merkleized state for unfinalized blocks and the root of an active finalization.
    pending: PendingMap<A, E>,
    /// Only blocked acquisitions need evidence beyond the lifetime of a cache entry.
    interests: BTreeMap<BlockDigest<A, E>, Interest>,
    /// At most one processing call per digest. The digest commits to the block's context.
    /// The owner removes the entry when processing completes or is cancelled.
    flights: BTreeMap<BlockDigest<A, E>, RegisteredFlight>,
    /// The newest finalized block with forkable state. Its batch stays in `pending`
    /// from capture through the end of its finalized hook.
    branch: Anchor<BlockDigest<A, E>>,
    /// The selected block while its batches are being prepared. The old anchor can
    /// still supply the batches needed to process it.
    incoming: Option<Anchor<BlockDigest<A, E>>>,
    advanced: Arc<Notify>,
    /// Sources without a known suffix can match a cache fill only after seeing its height.
    sparse: Arc<Notify>,
}

impl<A, E> ExecutionState<A, E>
where
    A: Application<E>,
{
    fn speculative_len(&self) -> usize {
        self.pending.len() - usize::from(self.pending.contains_key(&self.branch.digest))
    }

    /// The anchor fixes both which block won at its height and where its digest belongs.
    fn conflicts_with_anchor(&self, digest: &BlockDigest<A, E>, height: Height) -> bool {
        (height == self.branch.height) != (*digest == self.branch.digest)
    }

    /// Return the selected state, rejecting a position or branch already ruled out
    /// by an execution, a retained observation or the applied chain.
    fn cached_at(
        &self,
        digest: &BlockDigest<A, E>,
        height: Height,
    ) -> Result<Option<Anchor<BlockDigest<A, E>>>, PrepareBatchesError> {
        let cached = self.pending.get(digest);
        let saved = self.interests.get(digest);
        let active = self.flights.get(digest);
        let discarded = saved
            .and_then(|interest| interest.discarded.as_ref())
            .into_iter()
            .chain(active.and_then(|flight| flight.parent.as_ref()))
            .any(|flag| flag.load(Ordering::Relaxed));
        let position = cached
            .map(|entry| (entry.height, entry.round))
            .or_else(|| active.map(|flight| (flight.height, flight.round)))
            .or_else(|| saved.and_then(|interest| interest.position));

        // The anchor at registration and each later seal settle one height.
        // An older height needs a separate canonical comparison.
        let lost = saved.is_some_and(|interest| {
            interest.compare_after < Some(height) && height <= self.branch.height
        });
        if discarded
            || lost
            || self.conflicts_with_anchor(digest, height)
            || position.is_some_and(|(actual, round)| {
                actual != height || (actual > self.branch.height && round <= self.branch.round)
            })
        {
            return Err(PrepareBatchesError::Invalid);
        }
        Ok(cached.map(|entry| Anchor {
            height: entry.height,
            digest: *digest,
            round: entry.round,
        }))
    }

    /// Finds where recovery of `target` starts from the resident commitments in `blocks`, without
    /// reading bodies.
    ///
    /// The search descends from `resume`, a height whose digest `blocks` discovered, or else from
    /// `target`'s parent. `target` names its parent's digest even when that commitment is not
    /// resident. The search stops at the nearest cached ancestor, the branch anchor, or the first
    /// height whose digest it cannot read.
    fn replay_start(
        &mut self,
        blocks: &Blocks<A::Block>,
        target: &Digested<A::Block>,
        resume: Option<Height>,
        watch: &mut ReplayWatch<A, E>,
    ) -> Result<ReplayStart<BlockDigest<A, E>>, PrepareBatchesError> {
        let (target_height, target_digest) = (target.height(), target.digest());

        // Recovery needs a target that `blocks` selects above the branch anchor.
        if target_height <= self.branch.height
            || target_height > blocks.tip()
            || blocks
                .digest(target_height)
                .is_some_and(|digest| digest != target_digest)
        {
            warn!(
                target = ?target_digest,
                target_height = target_height.get(),
                branch_height = self.branch.height.get(),
                branch_anchor = ?self.branch.digest,
                "recovery target is not selected above the branch anchor"
            );
            return Err(PrepareBatchesError::Invalid);
        }

        // Descend toward the anchor looking for a cached ancestor. With nothing cached, recovery
        // starts above the anchor.
        let mut height = resume.unwrap_or_else(|| {
            target_height
                .previous()
                .expect("target above the branch anchor must have a parent")
        });
        while !self.pending.is_empty() && height > self.branch.height {
            let Some(digest) = blocks
                .digest(height)
                .or_else(|| (height.next() == target_height).then(|| target.parent()))
            else {
                return Ok(ReplayStart::Missing(height));
            };

            // A known contradiction rules out the branch before any lower read.
            if let Some(anchor) = self.cached_at(&digest, height)? {
                return Ok(ReplayStart::Above(anchor));
            }
            watch.sample(&mut self.interests, self.branch, digest, height);
            height = height
                .previous()
                .expect("height above the branch anchor must have a parent");
        }
        Ok(ReplayStart::Above(self.branch))
    }

    /// Search resident states across holes in a callback source's metadata.
    /// Work is bounded by the cache even when the missing interval is large.
    fn cached_in(
        &mut self,
        blocks: &Blocks<A::Block>,
        first: Height,
        end: Height,
        watch: &mut ReplayWatch<A, E>,
    ) -> Result<Option<Anchor<BlockDigest<A, E>>>, PrepareBatchesError> {
        let mut highest: Option<Anchor<_>> = None;
        for entry in self.pending.values() {
            let height = entry.height;
            if !(first..end).contains(&height) {
                continue;
            }
            let Some(digest) = blocks.digest(height) else {
                continue;
            };
            if let Some(anchor) = self.cached_at(&digest, height)? {
                if highest.is_none_or(|prior| prior.height < height) {
                    highest = Some(anchor);
                }
            } else {
                watch.sample(&mut self.interests, self.branch, digest, height);
            }
        }
        Ok(highest)
    }

    /// A newly located block can be out of position for some readers.
    /// A losing parent or a stale round rules it out for all of them.
    fn rejected_samples(&self, digest: &BlockDigest<A, E>, height: Height) -> Vec<Arc<Notify>> {
        let Some(interest) = self.interests.get(digest).filter(|i| !i.samples.is_empty()) else {
            return Vec::new();
        };
        let lost = self.cached_at(digest, height).is_err();
        interest
            .samples
            .iter()
            .filter(|(expected, _)| lost || *expected != height)
            .map(|(_, invalid)| invalid.clone())
            .collect()
    }

    fn register(
        &mut self,
        digest: BlockDigest<A, E>,
        height: Height,
        round: Round,
        parent: BlockDigest<A, E>,
        flight: &Flight,
    ) -> Vec<Arc<Notify>> {
        let work = flight
            .downgrade()
            .expect("a new flight must not have completed");
        let parent = self
            .pending
            .get(&parent)
            .map(|entry| entry.discarded.clone());
        self.flights.insert(
            digest,
            RegisteredFlight {
                work,
                height,
                round,
                parent,
            },
        );
        self.rejected_samples(&digest, height)
    }

    /// Returns `digest` and its pending descendants in later rounds.
    fn descendants(&self, digest: BlockDigest<A, E>, round: Round) -> HashSet<BlockDigest<A, E>> {
        let mut children_by_parent = BTreeMap::new();
        for (candidate_digest, entry) in &self.pending {
            if entry.round <= round {
                continue;
            }
            children_by_parent
                .entry(entry.parent)
                .or_insert_with(Vec::new)
                .push(*candidate_digest);
        }

        let mut descendants = HashSet::new();
        descendants.insert(digest);

        let mut to_visit = VecDeque::new();
        to_visit.push_back(digest);
        while let Some(parent) = to_visit.pop_front() {
            let Some(children) = children_by_parent.get(&parent) else {
                continue;
            };
            for &child in children {
                if descendants.insert(child) {
                    to_visit.push_back(child);
                }
            }
        }
        descendants
    }
}

/// Database readers, speculative state, and metrics shared by the processor and its verifiers.
struct Execution<E, A>
where
    A: Application<E>,
{
    readers: Readers<A, E>,
    state: Arc<Mutex<ExecutionState<A, E>>>,
    metrics: StatefulMetrics,
    warmer: Arc<Mutex<Warmer>>,
}

/// The floor prefetch the processing loop drives (see [`Processor::warm`]).
#[derive(Default)]
struct Warmer {
    /// The prefetch in progress, if any.
    prefetch: Option<BoxFuture<'static, Result<(), RuntimeError>>>,
    /// Wakes the processing loop once a prefetch starts.
    waker: Option<Waker>,
}

impl<E, A> Clone for Execution<E, A>
where
    A: Application<E>,
{
    fn clone(&self) -> Self {
        Self {
            readers: self.readers.clone(),
            state: self.state.clone(),
            metrics: self.metrics.clone(),
            warmer: self.warmer.clone(),
        }
    }
}

/// Each request tracks the positions its search sampled. A newly established
/// height can rule out the branch while the request waits for an earlier body.
///
/// ```text
///     search     X at 4 --> queue read at 1 --> reject before polling it
///     execution                   X at 2 ---------^
/// ```
struct ReplayWatch<A: Application<E>, E> {
    state: Arc<Mutex<ExecutionState<A, E>>>,
    current: Option<CacheWait<A, E>>,
    sampled: BTreeMap<Height, BlockDigest<A, E>>,
    checked: Option<(Height, bool)>,
    invalid: Arc<Notify>,
}

impl<A: Application<E>, E> ReplayWatch<A, E> {
    fn new(state: Arc<Mutex<ExecutionState<A, E>>>) -> Self {
        Self {
            state,
            current: None,
            sampled: BTreeMap::new(),
            checked: None,
            invalid: Arc::default(),
        }
    }

    fn sample(
        &mut self,
        interests: &mut BTreeMap<BlockDigest<A, E>, Interest>,
        branch: Anchor<BlockDigest<A, E>>,
        digest: BlockDigest<A, E>,
        height: Height,
    ) {
        if let Entry::Vacant(entry) = self.sampled.entry(height) {
            entry.insert(digest);
            interests
                .entry(digest)
                .or_insert_with(|| Interest::new(branch, digest))
                .samples
                .push((height, self.invalid.clone()));
        }
    }

    /// Finalization can discard a sampled block or the parent used to process it.
    /// Recheck the sampled positions only when the winner changes or seals.
    fn check_seals(&mut self) -> Result<(), PrepareBatchesError> {
        if self.sampled.is_empty() {
            return Ok(());
        }
        let state = self.state.lock();
        let phase = (state.branch.height, state.incoming.is_some());
        if self.checked != Some(phase) {
            for (&height, digest) in &self.sampled {
                state.cached_at(digest, height)?;
            }
            self.checked = Some(phase);
        }
        Ok(())
    }
}

impl<A: Application<E>, E> Drop for ReplayWatch<A, E> {
    fn drop(&mut self) {
        if self.sampled.is_empty() {
            return;
        }
        let mut state = self.state.lock();
        for (&height, digest) in &self.sampled {
            let interest = state
                .interests
                .get_mut(digest)
                .expect("sample must be registered");
            interest
                .samples
                .retain(|(at, signal)| *at != height || !Arc::ptr_eq(signal, &self.invalid));
            if interest.is_empty() {
                state.interests.remove(digest);
            }
        }
    }
}

/// A request keeps evidence for a selected digest across retries and execution steps.
struct CacheWait<A, E>
where
    A: Application<E>,
{
    state: Arc<Mutex<ExecutionState<A, E>>>,
    cached: Arc<Notify>,
    digest: BlockDigest<A, E>,
    height: Option<Height>,
}

impl<A, E> CacheWait<A, E>
where
    A: Application<E>,
{
    /// The dependency may have been cached and evicted before the wake ran.
    fn lost(&self) -> bool {
        self.height
            .is_some_and(|height| self.state.lock().cached_at(&self.digest, height).is_err())
    }
}

impl<A, E> Drop for CacheWait<A, E>
where
    A: Application<E>,
{
    fn drop(&mut self) {
        let mut state = self.state.lock();
        let interest = state
            .interests
            .get_mut(&self.digest)
            .expect("waiting acquisition must be registered");
        interest.waiters -= 1;
        if interest.is_empty() {
            state.interests.remove(&self.digest);
        }
    }
}

/// Removes a flight's registry entry once its processing completes or is cancelled.
///
/// The request handler serializes flight admission and destruction. Cleanup finishes
/// before another flight for the same digest can be registered.
struct FlightGuard<A, E>
where
    A: Application<E>,
{
    state: Arc<Mutex<ExecutionState<A, E>>>,
    digest: BlockDigest<A, E>,
}

impl<A, E> Drop for FlightGuard<A, E>
where
    A: Application<E>,
{
    fn drop(&mut self) {
        // Waiters keep the block's position and its base's fate even when
        // processing ends before finalization chooses a branch.
        let mut state = self.state.lock();
        if let Some(flight) = state.flights.remove(&self.digest)
            && let Some(interest) = state.interests.get_mut(&self.digest)
        {
            interest.position = Some((flight.height, flight.round));
            if let Some(parent) = flight.parent {
                interest.discarded.get_or_insert(parent);
            }
        }
    }
}

/// Failures while acquiring or processing state for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PrepareBatchesError {
    /// The block or its ancestry is invalid.
    Invalid,
    /// Ancestry ended before the required state could be recovered.
    Incomplete,
    /// The starting state changed. A verification overtaken by the anchor can still
    /// compare its block with canonical history. A build needs forkable state.
    Stale,
    /// Storage or the application task was interrupted. The request ends without a verdict.
    Closed,
}

impl From<BlocksError> for PrepareBatchesError {
    /// Unavailable history leaves a request undecided. Every other failure is a verdict on the
    /// selected history.
    fn from(error: BlocksError) -> Self {
        match error {
            BlocksError::Unavailable => Self::Incomplete,
            BlocksError::InvalidHeight
            | BlocksError::InvalidParent
            | BlocksError::InvalidDigest => Self::Invalid,
        }
    }
}

/// Result of applying a newly finalized block.
pub(super) struct Applied<T> {
    /// Barrier covering the block, present only when the caller requested one.
    pub(super) barrier: Option<Barrier>,

    /// Prune that became due with this finalization.
    pub(super) prune: Option<Prune<T>>,
}

/// Marshal and database prune targets selected from finalized history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Prune<T> {
    marshal_height: Height,
    /// Finalized height whose sync targets are the database prune target.
    pub(super) barrier_height: Height,
    qmdb_target: T,
}

impl<T> Prune<T> {
    /// Prunes the databases to the sync targets at `barrier_height`, then prunes marshal.
    ///
    /// The caller must ensure a completed database barrier covers `barrier_height` and that no
    /// database barrier is active.
    async fn run<E, DBs, S, V, N>(self, databases: DBs, marshal: &MarshalMailbox<S, V, N>) -> DBs
    where
        DBs: DatabaseSet<E, SyncTargets = T>,
        S: CertificateVerifier,
        V: MarshalVariant,
        N: Array,
    {
        let databases = databases.prune(&self.qmdb_target).await;
        marshal.prune(self.marshal_height);
        databases
    }
}

/// Prune schedule and the finalized sync targets retained for it.
///
/// See [`Config::prune_config`](crate::stateful::Config::prune_config) for the retained windows.
pub(super) struct Pruning<T> {
    interval: u64,
    offset: u64,
    marshal_window: usize,
    qmdb_window: usize,
    retained: VecDeque<(Height, T)>,
}

impl<T: Clone> Pruning<T> {
    /// Creates a schedule whose phase is chosen at random within the maintenance interval.
    pub(super) fn random(config: PruneConfig, max_pending_acks: usize, rng: &mut impl Rng) -> Self {
        let interval: u64 = Widen::widen(config.maintenance_interval.get());
        let offset = rng.next_u64() % interval;
        Self::new(config, max_pending_acks, offset)
    }

    /// Creates a schedule that prunes at heights congruent to `offset` modulo the maintenance
    /// interval.
    ///
    /// Panics if `config` is invalid, `offset` is not below the interval, or a window overflows.
    pub(super) fn new(config: PruneConfig, max_pending_acks: usize, offset: u64) -> Self {
        config.assert_valid();
        let interval: u64 = Widen::widen(config.maintenance_interval.get());
        assert!(
            offset < interval,
            "prune maintenance offset must be within the interval",
        );
        let base_retention_window = max_pending_acks
            .checked_add(1)
            .expect("max_pending_acks retention window overflowed");
        let marshal_window = base_retention_window
            .checked_add(config.retained_marshal_blocks)
            .expect("marshal prune retention window overflowed");
        let qmdb_window = base_retention_window
            .checked_add(config.retained_qmdb_blocks)
            .expect("qmdb prune retention window overflowed");
        Self {
            interval,
            offset,
            marshal_window,
            qmdb_window,
            retained: VecDeque::new(),
        }
    }

    /// Records the sync targets of the finalized block at `height` and returns a prune if one is
    /// due.
    ///
    /// A prune is due when `height` matches the schedule's phase and a full marshal retention
    /// window has been recorded since startup. Marshal is pruned to the oldest retained height,
    /// and the databases to the oldest sync targets in the database retention window.
    fn observe(&mut self, height: Height, targets: T) -> Option<Prune<T>> {
        self.retained.push_back((height, targets));
        if self.retained.len() > self.marshal_window {
            self.retained.pop_front();
        }

        if height.get() % self.interval != self.offset {
            return None;
        }

        if self.retained.len() < self.marshal_window {
            return None;
        }

        let marshal_height = self
            .retained
            .front()
            .expect("retained prune targets must exist")
            .0;
        let qmdb_index = self
            .retained
            .len()
            .checked_sub(self.qmdb_window)
            .expect("qmdb retention window must not exceed marshal window");
        let (barrier_height, qmdb_target) = self
            .retained
            .get(qmdb_index)
            .expect("qmdb prune target must exist");

        Some(Prune {
            marshal_height,
            barrier_height: *barrier_height,
            qmdb_target: qmdb_target.clone(),
        })
    }
}

/// A build can fail before the runtime finishes dropping its application clone.
/// The actor needs both the first error and a wakeup independent of task completion.
#[derive(Default)]
pub(super) struct BuildFailure {
    message: OnceLock<String>,
    pub(super) ready: Notify,
}

impl BuildFailure {
    fn record(&self, message: String) {
        if self.message.set(message).is_ok() {
            self.ready.notify_one();
        }
    }

    pub(super) fn check(&self) {
        if let Some(message) = self.message.get() {
            panic!("{message}");
        }
    }
}

/// Speculative execution and finalized-state application for a running stateful actor.
pub(super) struct Processor<E, A>
where
    A: Application<E>,
{
    app: A,
    /// The database set, absent once a mutation was interrupted.
    databases: Option<A::Databases>,
    execution: Execution<E, A>,
    pub(super) build_failure: Arc<BuildFailure>,
    pruning: Option<Pruning<SyncTargets<A, E>>>,
    publisher: Publisher<SnapshotsOf<A::Databases, E>>,
}

impl<E, A> Processor<E, A>
where
    E: Spawner + Clock,
    A: Application<E>,
{
    /// Creates a processor whose `databases` hold the applied state of `anchor`.
    pub(super) fn new(
        app: A,
        databases: A::Databases,
        anchor: Anchor<BlockDigest<A, E>>,
        metrics: StatefulMetrics,
        pruning: Option<Pruning<SyncTargets<A, E>>>,
        publisher: Publisher<SnapshotsOf<A::Databases, E>>,
    ) -> Self {
        Self {
            app,
            execution: Execution {
                readers: databases.readers(),
                state: Arc::new(Mutex::new(ExecutionState {
                    pending: BTreeMap::new(),
                    interests: BTreeMap::new(),
                    flights: BTreeMap::new(),
                    branch: anchor,
                    incoming: None,
                    advanced: Arc::new(Notify::new()),
                    sparse: Arc::new(Notify::new()),
                })),
                metrics,
                warmer: Arc::default(),
            },
            databases: Some(databases),
            build_failure: Arc::default(),
            pruning,
            publisher,
        }
    }

    /// Drives floor prefetches until a read fails or is interrupted.
    pub(super) fn warm(&self) -> impl Future<Output = RuntimeError> + Send + 'static {
        self.execution.warm()
    }

    /// Returns a verifier that shares this processor's speculative state.
    pub(super) fn verifier(&self) -> Verifier<E, A> {
        Verifier {
            app: self.app.clone(),
            execution: self.execution.clone(),
            build_failure: self.build_failure.clone(),
        }
    }

    /// Returns read-only handles to the database set.
    pub(super) fn readers(&self) -> Readers<A, E> {
        self.execution.readers.clone()
    }

    /// Takes the database set for a by-value mutation. Until the caller restores it, the set
    /// counts as lost.
    const fn take_databases(&mut self) -> A::Databases {
        self.databases.take().expect(DATABASES_LOST)
    }

    /// Prunes the databases and marshal to `prune`'s targets (see [`Prune::run`]).
    #[boxed]
    pub(super) async fn prune<S, V, N>(
        &mut self,
        prune: Prune<SyncTargets<A, E>>,
        marshal: &MarshalMailbox<S, V, N>,
    ) where
        S: CertificateVerifier,
        V: MarshalVariant,
        N: Array,
    {
        let databases = self.take_databases();
        self.databases = Some(prune.run(databases, marshal).await);

        // An overtaken verification can retry a canonical lookup dropped during pruning.
        let advanced = self.execution.state.lock().advanced.clone();
        advanced.notify_waiters();
    }

    /// Returns the current branch anchor.
    pub(super) fn branch_anchor(&self) -> Anchor<BlockDigest<A, E>> {
        self.execution.branch_anchor()
    }

    /// Capture a snapshot of the database set's applied state and publish it at the branch
    /// anchor's height.
    #[boxed]
    pub(super) async fn publish_snapshot(&mut self) {
        let (databases, snapshots) = self.take_databases().snapshot().await;
        self.databases = Some(databases);
        self.publisher
            .publish(self.execution.branch_anchor().height, snapshots);
    }

    /// Capture and publish applied state, and start the barrier that makes it durable.
    ///
    /// The caller must await the previous barrier before starting another.
    #[boxed]
    pub(super) async fn start_sync(&mut self) -> Barrier {
        let (databases, snapshots, barrier) = self.take_databases().finalize().await;
        self.databases = Some(databases);
        self.publisher
            .publish(self.execution.branch_anchor().height, snapshots);
        barrier
    }

    #[cfg(test)]
    fn pending_contains(&self, digest: &BlockDigest<A, E>) -> bool {
        self.execution.pending_contains(digest)
    }

    #[cfg(test)]
    fn clear_pending(&self) {
        self.execution.state.lock().pending.clear();
        let _ = self.execution.metrics.pending_blocks.try_set(0);
    }

    #[cfg(test)]
    async fn fork_batches(
        &self,
        parent: &<A::Block as Digestible>::Digest,
    ) -> Result<Unmerkleized<A, E>, PrepareBatchesError> {
        self.execution.fork_batches(parent).await
    }

    /// Returns whether `block` is at or below the branch anchor's height.
    ///
    /// Panics if `block` conflicts with the branch anchor at the same height.
    pub(super) fn redelivered(&self, block: &Digested<A::Block>) -> bool {
        let anchor = self.execution.branch_anchor();
        if block.height() == anchor.height {
            assert_eq!(
                block.digest(),
                anchor.digest,
                "received conflicting finalized block at anchor height",
            );
        }
        block.height() <= anchor.height
    }

    /// Applies the next finalized `block` and discards cached state that does not descend from it.
    ///
    /// Discard losing branches before waiting for the winner's processing. Its parent
    /// remains the forkable anchor until the winning batch is ready.
    ///
    /// Returns the prune that became due, if any. If `start_barrier` is set, it also publishes
    /// snapshots of the applied state and returns a barrier covering `block` and every earlier
    /// applied block. The branch anchor advances once `block`'s merkleized state is ready, and that
    /// state remains cached through the application's `finalized` hook.
    ///
    /// Returns [`Closed`] if execution was interrupted. The caller must stop without acknowledging
    /// the block.
    ///
    /// Panics if `block` does not have the next height and the branch anchor as its parent, or if
    /// an uncached block fails to process or match its commitments.
    #[boxed]
    pub(super) async fn finalize(
        &mut self,
        context: &E,
        blocks: impl FnOnce(Height) -> Blocks<A::Block> + Send,
        block: &Digested<A::Block>,
        start_barrier: bool,
    ) -> Result<Applied<SyncTargets<A, E>>, Closed> {
        let finalized = Anchor::from_block(block);
        let (height, digest) = (finalized.height, finalized.digest);
        let anchor = self.execution.branch_anchor();
        assert_eq!(
            height,
            anchor.height.next(),
            "finalized block skips unapplied heights",
        );
        assert_eq!(
            block.parent(),
            anchor.digest,
            "finalized block does not extend the applied tip",
        );

        let timer = self.execution.metrics.finalize_duration.timer(context);
        let block_context = block.context();
        let sync_targets = A::sync_targets(block.inner());

        // A queued finalization becomes decisive here. A losing request may finish while
        // we wait for the winner, even when both blocks produce identical database state.
        if let Some(flight) = self.execution.begin_finalization(finalized)
            && let Err(PrepareBatchesError::Closed) = flight.await
        {
            return Err(Closed);
        }
        let cached = self
            .execution
            .state
            .lock()
            .pending
            .get(&digest)
            .map(|entry| entry.merkleized.clone());

        // Marshal delivers finalized blocks in height order, so the winner's parent state is the
        // applied state.
        let batch = if let Some(batch) = cached {
            batch
        } else {
            // Reserve the digest before reconstruction so verifications join the winner. Register
            // the waiter before yielding. The actor's next seal makes this block forkable even if a
            // verifier first polls the waiter later.
            let sealed = self
                .execution
                .state
                .lock()
                .advanced
                .clone()
                .notified_owned();
            let flight = sealed.map(|()| Ok(None)).boxed().shared();
            let _guard = FlightGuard {
                state: self.execution.state.clone(),
                digest,
            };
            let rejected = self.execution.state.lock().register(
                digest,
                height,
                block_context.round(),
                block.parent(),
                &flight,
            );
            notify_rejected(rejected);

            let batches = A::Databases::new_batches(&self.execution.readers).await?;

            // The finalized block must reproduce its committed state.
            match self
                .app
                .process(
                    (context.child("finalize_reconstruct"), block_context),
                    block.clone(),
                    blocks(anchor.height),
                    batches,
                    Finality::Finalized,
                )
                .await
            {
                Ok(Some(batch)) if A::Databases::matches_sync_targets(&batch, &sync_targets) => {
                    self.execution.prefetch_floors(&batch);
                    batch
                }
                Ok(Some(_)) => panic!("finalize reconstruction must match block commitments"),
                Ok(None) => panic!("finalize reconstruction must process the block"),
                Err(ExecutionError::Closed) => return Err(Closed),
                Err(err) => panic!("finalize reconstruction failed: {err}"),
            }
        };

        self.execution.seal(finalized, block.parent(), &batch);
        let captured = self
            .app
            .capture(
                (context.child("capture"), block.context()),
                block.inner(),
                &batch,
                self.execution.readers.clone(),
            )
            .await;

        // A build can fail during reconstruction or capture. Check before any member mutates.
        self.build_failure.check();

        // A request can arrive while one member is still applying the block.
        self.publisher.begin_apply();
        let databases = self.take_databases().apply(batch).await;
        self.databases = Some(databases);
        let barrier = if start_barrier {
            Some(self.start_sync().await)
        } else {
            None
        };
        self.app
            .finalized(
                (context.child("finalized"), block.context()),
                block.inner(),
                captured,
                self.execution.readers.clone(),
            )
            .await;

        let prune = self
            .pruning
            .as_mut()
            .and_then(|pruning| pruning.observe(height, sync_targets));

        // Release the sealed root once the databases can serve its state.
        let (retained, advanced) = {
            let mut state = self.execution.state.lock();
            (state.pending.remove(&digest), state.advanced.clone())
        };
        assert!(
            retained.is_some(),
            "finalized root must remain cached through its hook"
        );
        advanced.notify_waiters();
        timer.observe(context);

        Ok(Applied { barrier, prune })
    }
}

impl<E, A> Execution<E, A>
where
    E: Spawner + Clock,
    A: Application<E>,
{
    fn branch_anchor(&self) -> Anchor<BlockDigest<A, E>> {
        self.state.lock().branch
    }

    /// Select the winning branch before waiting on any processing. A waiter can observe
    /// a completed shared result long after the cache has released the corresponding state.
    fn begin_finalization(&self, winner: Anchor<BlockDigest<A, E>>) -> Option<Flight> {
        let mut state = self.state.lock();
        state.incoming = Some(winner);
        let compatible = state.descendants(winner.digest, winner.round);
        let before = state.pending.len();

        // A flight holder has the entry's flag. A request still acquiring its parent
        // can know the same conflict by digest without ever seeing the batch.
        let ExecutionState {
            pending, interests, ..
        } = &mut *state;
        pending.retain(|digest, entry| {
            let keep = compatible.contains(digest);
            if !keep {
                entry.discarded.store(true, Ordering::Relaxed);
                if let Some(interest) = interests.get_mut(digest) {
                    interest.discarded = Some(entry.discarded.clone());
                }
            }
            keep
        });

        let pending = state.pending.len();
        let flight = state
            .flights
            .get(&winner.digest)
            .and_then(|flight| flight.work.upgrade());
        drop(state);
        self.metrics.pruned_forks.inc_by((before - pending) as u64);
        let _ = self.metrics.pending_blocks.try_set(pending);
        flight
    }

    /// Make the winner forkable. Its batch remains cached until the finalized hook
    /// returns, even while the actor is applying it to the databases.
    fn seal(
        &self,
        anchor: Anchor<BlockDigest<A, E>>,
        parent: BlockDigest<A, E>,
        batch: &PendingBatches<A, E>,
    ) {
        let mut state = self.state.lock();
        state
            .pending
            .entry(anchor.digest)
            .or_insert_with(|| PendingEntry {
                discarded: Arc::default(),
                height: anchor.height,
                round: anchor.round,
                parent,
                merkleized: batch.clone(),
            });

        // A waiter can miss the wake at this height and run after a later seal.
        let cached = state.interests.get_mut(&anchor.digest).map(|interest| {
            interest.position = Some((anchor.height, anchor.round));
            interest.compare_after = Some(anchor.height);
            interest.cached.clone()
        });
        state.branch = anchor;
        state.incoming = None;
        let pending = state.speculative_len();
        let advanced = state.advanced.clone();
        drop(state);
        advanced.notify_waiters();

        // A historical lookup can still be waiting for its first reply.
        // The sealed block's position can settle it without that reply.
        if let Some(cached) = cached {
            cached.notify_waiters();
        }
        let _ = self.metrics.pending_blocks.try_set(pending);
    }

    #[cfg(test)]
    fn pending_contains(&self, digest: &BlockDigest<A, E>) -> bool {
        self.state.lock().pending.contains_key(digest)
    }

    /// Chooses the storage that children of `merkleized` are likely to read when they raise their
    /// inactivity floors, for [`Self::warm`] to read into the cache. Does nothing while an earlier
    /// prefetch is in progress.
    fn prefetch_floors(&self, merkleized: &PendingBatches<A, E>) {
        if self.warmer.lock().prefetch.is_some() {
            return;
        }
        let prefetch = A::Databases::prefetch_floors(&self.readers, merkleized).boxed();
        let mut warmer = self.warmer.lock();
        if warmer.prefetch.is_none() {
            warmer.prefetch = Some(prefetch);
            if let Some(waker) = warmer.waker.take() {
                waker.wake();
            }
        }
    }

    /// Dropping the driver leaves the current prefetch for the next call.
    fn warm(&self) -> impl Future<Output = RuntimeError> + Send + 'static {
        let warmer = self.warmer.clone();
        poll_fn(move |cx| {
            let mut warmer = warmer.lock();
            if let Some(prefetch) = warmer.prefetch.as_mut()
                && let Poll::Ready(result) = prefetch.as_mut().poll(cx)
            {
                warmer.prefetch = None;
                if let Err(error) = result {
                    return Poll::Ready(error);
                }
            }
            if warmer.prefetch.is_none()
                && !warmer
                    .waker
                    .as_ref()
                    .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                warmer.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
    }

    /// Cache only entries extending the selected branch. A successful result carries
    /// the cache entry's discard flag, unless the block is already the applied anchor.
    ///
    /// Panics if `digest` is already cached with a different parent, height or round.
    fn cache_pending(
        &self,
        digest: BlockDigest<A, E>,
        height: Height,
        round: Round,
        parent: BlockDigest<A, E>,
        merkleized: PendingBatches<A, E>,
    ) -> FlightResult {
        let mut state = self.state.lock();
        if let Some(existing) = state.pending.get(&digest) {
            assert_eq!(existing.parent, parent, "pending parent changed for digest");
            assert_eq!(existing.height, height, "a digest must identify one height");
            assert_eq!(existing.round, round, "pending round changed for digest");
            return Ok(Some(existing.discarded.clone()));
        }
        if digest == state.branch.digest {
            return Ok(None);
        }

        // During reconstruction the old anchor still supplies the winner's batches.
        // No other child of that anchor can become part of the selected branch.
        if let Some(winner) = state.incoming
            && digest != winner.digest
            && (parent == state.branch.digest || round <= winner.round)
        {
            return Err(PrepareBatchesError::Stale);
        }
        if round <= state.branch.round {
            return Err(PrepareBatchesError::Stale);
        }
        if parent != state.branch.digest && !state.pending.contains_key(&parent) {
            return Err(PrepareBatchesError::Stale);
        }

        // Only a new entry needs a flag. Late holders share it across eviction.
        let discarded = Discarded::default();
        state.pending.insert(
            digest,
            PendingEntry {
                height,
                round,
                parent,
                merkleized,
                discarded: discarded.clone(),
            },
        );
        let pending = state.speculative_len();
        let cached = state.interests.get(&digest).map(|i| i.cached.clone());
        let sparse = state.sparse.clone();
        let rejected = state.rejected_samples(&digest, height);
        drop(state);
        notify_rejected(rejected);
        sparse.notify_waiters();
        if let Some(cached) = cached {
            cached.notify_waiters();
        }
        let _ = self.metrics.pending_blocks.try_set(pending);
        Ok(Some(discarded))
    }

    /// Check a proposal and cache its state before handing it to consensus. Decline a
    /// cancelled request and report a stale parent if finalization made the fork unusable.
    ///
    /// The block must name the requested parent and round, and commit to its batches.
    /// A verification of the same digest relies on those fields when reusing this state.
    async fn cache_built(
        &self,
        strategy: &impl Strategy,
        round: Round,
        parent: BlockDigest<A, E>,
        built: Handoff<Proposed<A, E>>,
        proposal: &mut Proposal<Digested<A::Block>>,
    ) -> Result<Handoff<Digested<A::Block>>, PrepareBatchesError> {
        let (decision, Proposed { block, merkleized }) = match built {
            Handoff::Vote(proposed) => (Handoff::Vote(()), proposed),
            Handoff::Stage(proposed) => (Handoff::Stage(()), proposed),
            Handoff::Wait => return Ok(Handoff::Wait),
        };
        assert!(
            block.parent() == parent,
            "proposed block must build on the parent it was given",
        );
        assert!(
            block.context().round() == round,
            "proposed block must carry the round it was requested for",
        );
        assert!(
            A::Databases::matches_sync_targets(&merkleized, &A::sync_targets(&block)),
            "proposed state must match block commitments",
        );

        // A digest can run to completion in one poll. Check again before inserting
        // in case the caller left on another worker while the hash was running.
        let block = select! {
            _ = poll_fn(|cx| proposal.poll_cancelled(cx)) => return Ok(Handoff::Wait),
            block = Digested::compute(block, strategy) => block,
        };
        if proposal.is_cancelled() {
            return Ok(Handoff::Wait);
        }

        // No await separates the cache's parent check and insertion.
        self.prefetch_floors(&merkleized);
        self.cache_pending(block.digest(), block.height(), round, parent, merkleized)
            .inspect_err(|_| {
                debug!(
                    ?parent,
                    block = ?block.digest(),
                    "proposal declined: built state is no longer compatible"
                );
            })?;
        Ok(decision.map(|()| block))
    }

    /// Return cached state immediately or register `block` for
    /// shared processing before the caller can yield.
    ///
    /// Joins the block's live flight if there is one. Otherwise starts a flight with its own
    /// application clone, `context`, and `blocks` and caches a valid result before completing.
    fn join_flight(
        &self,
        app: &A,
        context: E,
        block: Digested<A::Block>,
        blocks: Blocks<A::Block>,
    ) -> Either<Ready<FlightResult>, Flight> {
        let digest = block.digest();
        let mut state = self.state.lock();
        if state.branch.digest == digest {
            return Either::Left(ready(Ok(None)));
        }
        if let Some(entry) = state.pending.get(&digest) {
            return Either::Left(ready(Ok(Some(entry.discarded.clone()))));
        }
        if let Some(flight) = state
            .flights
            .get(&digest)
            .and_then(|flight| flight.work.upgrade())
        {
            return Either::Right(flight);
        }

        // Replay skips older steps but keeps the anchor height for this comparison.
        // The anchor match above already handled the only winner at that height.
        let height = block.height();
        if height == state.branch.height {
            return Either::Left(ready(Err(PrepareBatchesError::Invalid)));
        }

        // The flight removes its entry before `Shared` stores its result, so the registry never
        // hands out a completed flight. It is traced under its own span, since no single request
        // owns it.
        let parent = block.parent();
        let consensus_context = block.context();
        let round = consensus_context.round();
        let app = app.clone();
        let execution = self.clone();
        let guard = FlightGuard {
            state: self.state.clone(),
            digest,
        };
        let flight = async move {
            let result = execution
                .process_candidate(app, (context, consensus_context), block, blocks)
                .await;
            drop(guard);
            result
        }
        .instrument(info_span!(
            parent: None,
            "stateful.processor.process",
            block = %digest,
        ))
        .boxed()
        .shared();
        let rejected = state.register(digest, height, round, parent, &flight);
        drop(state);
        notify_rejected(rejected);
        Either::Right(flight)
    }

    /// Forks batches from the state of `parent`.
    ///
    /// Fork from the cached parent, including the anchor while its `finalized` hook runs. Otherwise
    /// only the applied anchor can supply the batches.
    ///
    /// Finalization moves the anchor before applying the block. Recheck it after acquiring the
    /// batches, since they may already include the next block. A missing or superseded parent
    /// returns [`PrepareBatchesError::Stale`].
    async fn fork_batches(
        &self,
        parent: &BlockDigest<A, E>,
    ) -> Result<Unmerkleized<A, E>, PrepareBatchesError> {
        {
            let state = self.state.lock();
            if let Some(entry) = state.pending.get(parent) {
                return Ok(A::Databases::fork_batches(&entry.merkleized));
            }
            if state.branch.digest != *parent {
                return Err(PrepareBatchesError::Stale);
            }
        }

        let batches = A::Databases::new_batches(&self.readers)
            .await
            .map_err(|Closed| PrepareBatchesError::Closed)?;
        if self.state.lock().branch.digest != *parent {
            return Err(PrepareBatchesError::Stale);
        }
        Ok(batches)
    }

    /// Processes `block` on its parent's state as a candidate and caches the
    /// result, starting the prefetch of its children's floors.
    ///
    /// The flight starts from a known parent. If finalization invalidates the batches or
    /// discards that parent, the branch lost. A fresh walk could wait forever for a
    /// discarded ancestor that this request already proved.
    async fn process_candidate(
        &self,
        mut app: A,
        (context, consensus_context): (E, A::Context),
        block: Digested<A::Block>,
        blocks: Blocks<A::Block>,
    ) -> FlightResult {
        let (digest, height, parent_digest) = (block.digest(), block.height(), block.parent());
        let round = consensus_context.round();
        let sync_targets = A::sync_targets(block.inner());

        // Once this step is registered, its own finalization waits for it. Only a
        // competing finalization can overtake the step or invalidate its parent.
        if round <= self.branch_anchor().round {
            return Err(PrepareBatchesError::Invalid);
        }
        let batches = self
            .fork_batches(&parent_digest)
            .await
            .map_err(|err| match err {
                PrepareBatchesError::Stale => PrepareBatchesError::Invalid,
                other => other,
            })?;
        let merkleized = match app
            .process(
                (context, consensus_context),
                block,
                blocks,
                batches,
                Finality::Candidate,
            )
            .await
        {
            Ok(Some(merkleized)) => merkleized,
            Ok(None) => {
                warn!(block = ?digest, "application rejected block");
                return Err(PrepareBatchesError::Invalid);
            }
            Err(ExecutionError::Invalid(reason)) => {
                warn!(block = ?digest, reason, "block execution is invalid");
                return Err(PrepareBatchesError::Invalid);
            }
            Err(ExecutionError::Stale) => {
                debug!(block = ?digest, "block execution lost its branch");
                return Err(PrepareBatchesError::Invalid);
            }
            Err(ExecutionError::Closed) => {
                debug!(block = ?digest, "storage interrupted block execution");
                return Err(PrepareBatchesError::Closed);
            }
            Err(err @ ExecutionError::Fatal(_)) => panic!("process failed: {err}"),
        };

        if !A::Databases::matches_sync_targets(&merkleized, &sync_targets) {
            warn!(block = ?digest, "processed state must match block commitments");
            return Err(PrepareBatchesError::Invalid);
        }

        self.prefetch_floors(&merkleized);
        self.cache_pending(digest, height, round, parent_digest, merkleized)
            .map_err(|_| PrepareBatchesError::Invalid)
    }

    /// Watch the two digests the held block identifies before queuing the request.
    fn watch_block(&self, block: &Digested<A::Block>) -> [CacheWait<A, E>; 2] {
        let height = block.height();
        [
            self.watch_cache(block.digest(), Some(height)),
            self.watch_cache(block.parent(), height.previous()),
        ]
    }

    fn watch_cache(&self, digest: BlockDigest<A, E>, height: Option<Height>) -> CacheWait<A, E> {
        let mut state = self.state.lock();
        let branch = state.branch;
        let interest = state
            .interests
            .entry(digest)
            .or_insert_with(|| Interest::new(branch, digest));
        interest.waiters += 1;
        CacheWait {
            state: self.state.clone(),
            cached: interest.cached.clone(),
            digest,
            height,
        }
    }

    /// A known block needs no acquisition. A block below the anchor needs a
    /// canonical comparison unless retained evidence already proves it lost.
    fn needs_acquisition(
        &self,
        child: &Digested<A::Block>,
        earliest: Round,
        previous: Option<&(Height, Discarded)>,
    ) -> Result<bool, PrepareBatchesError> {
        let height = child.height();
        let state = self.state.lock();

        // A losing prefix is decisive even if the source has no resident digests.
        if previous.is_some_and(|(_, discarded)| discarded.load(Ordering::Relaxed)) {
            return Err(PrepareBatchesError::Invalid);
        }

        // Both positions are fixed even when the child is already historical.
        let cached = state.cached_at(&child.digest(), height)?;
        if let Some(parent) = height.previous() {
            state.cached_at(&child.parent(), parent)?;
        }
        if height < state.branch.height {
            return Err(PrepareBatchesError::Stale);
        }
        if height == state.branch.height {
            return Ok(false);
        }

        if earliest <= state.branch.round {
            return Err(PrepareBatchesError::Invalid);
        }
        Ok(cached.is_none())
    }

    /// Waits for a step on the selected branch while tracking the target and its parent.
    /// A cached target needs no replay. An advancing anchor can settle the request or
    /// change the first height it needs, so the caller resumes from the new anchor.
    ///
    /// ```text
    ///      missing parent <--- held child
    ///            |                 |
    ///      either discarded -> reject
    /// ```
    async fn acquire_watched<T>(
        &self,
        child: &Digested<A::Block>,
        held: &[CacheWait<A, E>; 2],
        earliest: Round,
        previous: Option<&(Height, Discarded)>,
        fetch: impl Future<Output = Result<T, PrepareBatchesError>>,
    ) -> Result<Option<T>, PrepareBatchesError> {
        // A seal below an already processed prefix leaves its next read in
        // place. A seal past that prefix changes the first missing height.
        let (advanced, through) = {
            let state = self.state.lock();
            let through = previous.map_or(state.branch.height, |(height, _)| {
                (*height).max(state.branch.height)
            });
            (state.advanced.clone(), through)
        };
        let mut fetched = pin!(async {
            let mut fetch = pin!(fetch);
            loop {
                select! {
                    _ = advanced.notified() => {
                        if self.state.lock().branch.height > through {
                            return Err(PrepareBatchesError::Stale);
                        }
                    },
                    result = &mut fetch => return result.map(Some),
                }
            }
        });

        // A retry needs a fresh notification but keeps the same branch evidence.
        let mut cached = pin!(async {
            select! {
                _ = held[0].cached.notified() => (),
                _ = held[1].cached.notified() => (),
            }
        });
        poll_fn(|cx| {
            if !self.needs_acquisition(child, earliest, previous)? {
                return Poll::Ready(Ok(None));
            }

            if let Poll::Ready(result) = fetched.as_mut().poll(cx) {
                return Poll::Ready(result);
            }

            // Keep the original read live across unrelated cache fills. Either the held
            // block or its parent can make this read obsolete.
            cached
                .as_mut()
                .poll(cx)
                .map(|()| Err(PrepareBatchesError::Stale))
        })
        .await
    }

    /// The range may first reveal the predecessor after the starting state was selected.
    fn check_replay_parent(
        blocks: &Blocks<A::Block>,
        target: &Digested<A::Block>,
    ) -> Result<(), PrepareBatchesError> {
        if target
            .height()
            .previous()
            .and_then(|height| blocks.digest(height))
            .is_some_and(|digest| digest != target.parent())
        {
            return Err(PrepareBatchesError::Invalid);
        }
        Ok(())
    }

    /// A queued read can miss a cache fill before its first poll. While it waits,
    /// follow the lowest known link as marshal discovers the missing prefix.
    async fn read_before_cache<T>(
        &self,
        blocks: &Blocks<A::Block>,
        first: Height,
        target: &Digested<A::Block>,
        verify: bool,
        watched: &mut ReplayWatch<A, E>,
        read: impl Future<Output = Result<T, PrepareBatchesError>>,
    ) -> Result<T, PrepareBatchesError> {
        // A state higher on this branch also requires the lowest selected state.
        // A held block identifies its immediate parent even without resident metadata.
        let dependency = || {
            if let Some(digest) = blocks.digest(first) {
                return Some((first, digest));
            }
            let parent = target.height().previous()?;
            if first == parent {
                return Some((parent, target.parent()));
            }
            blocks.lowest_known().map(|(height, digest)| {
                if first <= height && height <= parent {
                    (height, digest)
                } else {
                    (parent, target.parent())
                }
            })
        };

        // An exhausted read cannot wake itself. Keep watching its exact dependency
        // until the state changes or the caller cancels verification.
        let mut read = pin!(async {
            let result = read.await;
            if verify && matches!(result, Err(PrepareBatchesError::Incomplete)) {
                return std::future::pending().await;
            }
            result
        });
        let mut watching = None;
        let mut cached = pin!(None);
        let mut changed = pin!(None);
        poll_fn(|cx| {
            // A seal below a processed prefix can still rule out a later link.
            watched.check_seals()?;

            // Check the old dependency before switching to a newly discovered one.
            let before = dependency();
            if (watching.is_none() || watching != before)
                && watched.current.as_ref().is_some_and(CacheWait::lost)
            {
                return Poll::Ready(Err(PrepareBatchesError::Invalid));
            }
            let mut check = |link| {
                if let Some((height, digest)) = link {
                    if self.state.lock().cached_at(&digest, height)?.is_some() {
                        return Err(PrepareBatchesError::Stale);
                    }
                } else {
                    // The held target identifies its parent even across a gap.
                    // Other fills matter only at known positions on this branch.
                    let mut state = self.state.lock();
                    if state.pending.contains_key(&target.parent())
                        || state
                            .cached_in(blocks, first, target.height(), watched)?
                            .is_some()
                    {
                        return Err(PrepareBatchesError::Stale);
                    }
                    changed.set(Some(state.sparse.clone().notified_owned()));
                }
                Self::check_replay_parent(blocks, target)
            };
            check(before)?;
            if let Poll::Ready(result) = read.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            let after = dependency();
            if before != after {
                check(after)?;
            }
            let Some((height, digest)) = after else {
                let _ = changed.as_mut().as_pin_mut().unwrap().poll(cx);
                return Poll::Pending;
            };
            if watching != after {
                watching = after;
                let guard = self.watch_cache(digest, Some(height));
                cached.set(Some(guard.cached.clone().notified_owned()));
                watched.current = Some(guard);
            }
            cached
                .as_mut()
                .as_pin_mut()
                .unwrap()
                .poll(cx)
                .map(|()| Err(PrepareBatchesError::Stale))
        })
        .await
    }

    /// Selects the missing path above the nearest cached ancestor or the applied state.
    /// The caller handles a known target. The range stops below the held target.
    ///
    /// A contradictory link or position is invalid. Unavailable history is incomplete.
    /// A cache fill during discovery can make the starting point stale.
    async fn prepare_replay<V: MarshalVariant<ApplicationBlock = A::Block>>(
        &self,
        context: &E,
        blocks: &Blocks<A::Block>,
        target: Digested<A::Block>,
        verify: bool,
        watched: &mut ReplayWatch<A, E>,
    ) -> Result<ReplayPath<A::Block>, PrepareBatchesError> {
        // A cache hit can skip the walk that checks the target's parent commitment.
        if !V::has_consistent_parent(target.inner()) {
            return Err(PrepareBatchesError::Invalid);
        }
        Self::check_replay_parent(blocks, &target)?;

        // Resume the search at each gap after discovering the missing link.
        let timer = self.metrics.rebuild_pending_duration.timer(context);
        let mut start = self
            .state
            .lock()
            .replay_start(blocks, &target, None, watched)?;
        let anchor = loop {
            match start {
                ReplayStart::Above(anchor) => break anchor,
                ReplayStart::Missing(height) => {
                    let discovered = self
                        .read_before_cache(blocks, height.next(), &target, verify, watched, async {
                            Ok(blocks.resolve_digest(height).await?)
                        })
                        .await?;
                    match discovered {
                        Some(_) => {
                            start = self.state.lock().replay_start(
                                blocks,
                                &target,
                                Some(height),
                                watched,
                            )?;
                        }
                        None => {
                            let mut state = self.state.lock();
                            let first = state.branch.height.next();
                            let anchor = state
                                .cached_in(blocks, first, height, watched)?
                                .unwrap_or(state.branch);
                            break anchor;
                        }
                    }
                }
            }
        };

        let end = target
            .height()
            .previous()
            .expect("target above the branch anchor must have a parent");

        // The path hands out every height above the start through the target.
        let depth = target
            .height()
            .delta_from(anchor.height)
            .map_or(0, |delta| delta.get());

        // The range covers the heights above the start through the target's parent, so there is
        // none when the start is the parent.
        Ok(ReplayPath {
            range: (anchor.height < end).then(|| blocks.range(anchor.height.next()..=end)),
            target: Some(target),
            previous: (anchor.height, anchor.digest),
            next: None,
            measurement: (timer, depth),
        })
    }

    /// Records the recovery latency and depth of an exhausted `path`.
    fn finish_replay(&self, context: &E, path: ReplayPath<A::Block>) {
        let (timer, depth) = path.measurement;
        let _ = self.metrics.rebuild_pending_depth.try_set(depth);
        timer.observe(context);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Applied, Execution, Flight, PrepareBatchesError, Processor, Prune, Pruning, ReplayWatch,
    };
    use crate::stateful::{
        Application, ExecutionError, Finality, Input, Proposed, PruneConfig,
        actor::{core::Proposal, metrics::Metrics as StatefulMetrics},
        db::{Anchor, Barrier, DatabaseSet, Merkleized as _, Single, Unmerkleized as _},
        tests::{fixtures, mocks::digested},
    };
    use commonware_codec::{Encode, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};
    use commonware_coding::ReedSolomon;
    use commonware_consensus::{
        Block as ConsensusBlock, CertifiableBlock, Handoff, Heightable,
        simplex::{
            marshal::{
                blocks::{Ancestry, Blocks},
                coding::{Coding, types::coding_config_for_participants},
            },
            mocks::scheme::Scheme as MockScheme,
            types::Context as ConsensusContext,
        },
        types::{Epoch, Height, Round, View, coding::Commitment},
    };
    use commonware_cryptography::{
        Digest as _, Digested, Digestible, Hasher, Sha256, Signer as _, ed25519, sha256::Digest,
    };
    use commonware_macros::{boxed, select};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        ContextCell, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
        deterministic,
    };
    use commonware_storage::{
        journal::{
            authenticated::Config as MerkleConfig, contiguous::fixed::Config as FixedLogConfig,
        },
        mmr::{self, Location},
        qmdb::{any, sync::Target},
        translator::TwoCap,
    };
    use commonware_utils::{
        NZU16, NZU64, NZUsize, channel::oneshot, non_empty_range, range::NonEmptyRange, sync::Mutex,
    };
    use futures::{FutureExt as _, StreamExt, task::ArcWake};
    use std::{
        collections::{BTreeMap, VecDeque},
        future::Future,
        num::NonZeroUsize,
        panic::AssertUnwindSafe,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::Context,
        time::Duration,
    };
    use tokio::{runtime::Builder, task};

    async fn assert_durable(barrier: Option<Barrier>) {
        assert!(
            barrier
                .expect("finalization must start durability")
                .durable()
                .await,
            "database barrier must complete",
        );
    }

    type TestVariant = Coding<Block, ReedSolomon<Sha256>, Sha256, ed25519::PublicKey>;
    type TestCommitment = Commitment<Block, ReedSolomon<Sha256>, Sha256>;
    type TestContext = ConsensusContext<TestCommitment, ed25519::PublicKey>;

    const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(8);
    const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(2048);

    type Qmdb<E> =
        any::unordered::fixed::Db<mmr::Family, E, Digest, Digest, Sha256, TwoCap, Sequential>;
    type QmdbConfig = any::unordered::fixed::Config<TwoCap, Sequential>;
    type DbSet<E> = Single<Qmdb<E>>;
    type TestMerkleized =
        <DbSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Merkleized;

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Block {
        context: TestContext,
        parent: Digest,
        height: Height,
        state_root: Digest,
        range: NonEmptyRange<Location>,
    }

    impl Write for Block {
        fn write(&self, buf: &mut impl commonware_runtime::BufMut) {
            self.context.write(buf);
            self.parent.write(buf);
            self.height.write(buf);
            self.state_root.write(buf);
            self.range.write(buf);
        }
    }

    impl EncodeSize for Block {
        fn encode_size(&self) -> usize {
            self.context.encode_size()
                + self.parent.encode_size()
                + self.height.encode_size()
                + self.state_root.encode_size()
                + self.range.encode_size()
        }
    }

    impl Read for Block {
        type Cfg = ();

        fn read_cfg(
            buf: &mut impl commonware_codec::Buf,
            _: &Self::Cfg,
        ) -> Result<Self, CodecError> {
            Ok(Self {
                context: TestContext::read(buf)?,
                parent: Digest::read(buf)?,
                height: Height::read(buf)?,
                state_root: Digest::read(buf)?,
                range: commonware_utils::range::NonEmptyRange::read(buf)?,
            })
        }
    }

    impl Digestible for Block {
        type Digest = Digest;

        fn digest(&self) -> Digest {
            Sha256::hash(&[&self.encode()])
        }
    }

    impl Heightable for Block {
        fn height(&self) -> Height {
            self.height
        }
    }

    impl ConsensusBlock for Block {
        fn parent(&self) -> Digest {
            self.parent
        }
    }

    impl CertifiableBlock for Block {
        type Context = TestContext;

        fn context(&self) -> Self::Context {
            self.context.clone()
        }
    }

    impl Block {
        fn genesis() -> Self {
            Self {
                context: consensus_context(Digest::EMPTY, View::zero()),
                parent: Digest::EMPTY,
                height: Height::zero(),
                state_root: Digest::EMPTY,
                range: non_empty_range!(Location::new(0), Location::new(1)),
            }
        }
    }

    fn consensus_context(parent: Digest, view: View) -> TestContext {
        TestContext {
            round: Round::new(Epoch::zero(), view),
            leader: ed25519::PrivateKey::from_seed(0).public_key(),
            parent: (
                if view.is_zero() {
                    View::zero()
                } else {
                    View::new(view.get() - 1)
                },
                TestCommitment::from((
                    parent,
                    Digest::EMPTY,
                    Digest::EMPTY,
                    coding_config_for_participants(4),
                )),
            ),
        }
    }

    fn u64_to_digest(value: u64) -> Digest {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&value.to_be_bytes());
        Digest::from(bytes)
    }

    fn digest_to_u64(value: &Digest) -> u64 {
        let bytes: &[u8] = value.as_ref();
        u64::from_be_bytes(
            bytes[..8]
                .try_into()
                .expect("digest prefix should be 8 bytes"),
        )
    }

    fn height_key(height: Height) -> Digest {
        Sha256::hash(&[&height.get().to_be_bytes()])
    }

    fn counter_key() -> Digest {
        Sha256::hash(&[b"processor_harness_counter"])
    }

    struct ApplyGate {
        started: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    }

    #[derive(Clone)]
    struct ApplicationProbe {
        target: Digest,
        calls: Arc<AtomicUsize>,
        gates: Arc<Mutex<VecDeque<ApplyGate>>>,
    }

    impl ApplicationProbe {
        fn new(target: Digest, gates: impl IntoIterator<Item = ApplyGate>) -> Self {
            Self {
                target,
                calls: Arc::new(AtomicUsize::new(0)),
                gates: Arc::new(Mutex::new(gates.into_iter().collect())),
            }
        }

        async fn call(&self, digest: Digest) {
            if digest != self.target {
                return;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let Some(mut gate) = self.gates.lock().pop_front() else {
                return;
            };
            gate.started.send(()).expect("test must await replay");
            let _ = (&mut gate.release).await;
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    fn apply_gate() -> (ApplyGate, oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, started_rx) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        (
            ApplyGate {
                started,
                release: release_rx,
            },
            started_rx,
            release,
        )
    }

    /// Supplies a branch for application calls that only read their candidate.
    fn unread_blocks(block: &Digested<Block>) -> Blocks<Block> {
        fixtures::pending_blocks(
            block
                .height()
                .previous()
                .expect("candidate must have a parent"),
        )
    }

    async fn process_shared(
        execution: &Execution<deterministic::Context, ExecutionApp>,
        app: &ExecutionApp,
        context: &deterministic::Context,
        block: Digested<Block>,
    ) -> Result<(), PrepareBatchesError> {
        let blocks = unread_blocks(&block);
        execution
            .join_flight(app, context.child("replay"), block, blocks)
            .await
            .map(drop)
    }

    fn join_flight(
        execution: &Execution<deterministic::Context, ExecutionApp>,
        app: &ExecutionApp,
        context: &deterministic::Context,
        block: Digested<Block>,
    ) -> Flight {
        let blocks = unread_blocks(&block);
        let futures::future::Either::Right(flight) =
            execution.join_flight(app, context.child("replay"), block, blocks)
        else {
            panic!("block must not have state yet")
        };
        flight
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Captured {
        prior_counter: Option<u64>,
        batch_counter: u64,
        batch_view: u64,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct FinalizedObservation {
        captured: Captured,
        post_counter: u64,
        post_view: u64,
    }

    type ProcessAncestry = Arc<Mutex<Vec<(Finality, [Digest; 3])>>>;

    #[derive(Clone)]
    struct ExecutionApp {
        genesis: Block,
        finalized_observer: Option<Arc<Mutex<Vec<FinalizedObservation>>>>,
        process_probe: Option<ApplicationProbe>,
        capture_probe: Option<ApplicationProbe>,
        finalized_probe: Option<ApplicationProbe>,
        process_ancestry: Option<ProcessAncestry>,
        /// The error `prepare`, `propose` and `process` return, if any.
        failure: Option<fn() -> ExecutionError>,
        /// How `propose` breaks its contract, if at all.
        misbuild: Option<Misbuild>,
    }

    /// A way for a build to break its contract.
    #[derive(Clone, Copy)]
    enum Misbuild {
        /// The block names another parent.
        Parent,
        /// The block carries another round.
        Round,
        /// The application panics.
        Panic,
    }

    impl ExecutionApp {
        fn new() -> Self {
            Self {
                genesis: Block::genesis(),
                finalized_observer: None,
                process_probe: None,
                capture_probe: None,
                finalized_probe: None,
                process_ancestry: None,
                failure: None,
                misbuild: None,
            }
        }

        fn with_finalized_observer() -> (Self, Arc<Mutex<Vec<FinalizedObservation>>>) {
            let observations = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    finalized_observer: Some(observations.clone()),
                    ..Self::new()
                },
                observations,
            )
        }

        async fn execute(
            height: Height,
            view: View,
            mut batches: <DbSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Unmerkleized,
        ) -> <DbSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::Merkleized
        {
            let current_counter = batches
                .get(&counter_key())
                .await
                .expect("counter read should succeed")
                .map_or(0, |digest| digest_to_u64(&digest));
            batches = batches.write(counter_key(), Some(u64_to_digest(current_counter + 1)));
            batches = batches.write(height_key(height), Some(u64_to_digest(view.get())));
            batches.merkleize().await.expect("merkleize should succeed")
        }
    }

    impl Application<deterministic::Context> for ExecutionApp {
        type Verifier = MockScheme<ed25519::PublicKey>;
        type Context = TestContext;
        type Block = Block;
        type Databases = DbSet<deterministic::Context>;
        type Captured = Captured;
        type Provider = ();
        type Input = ();

        async fn genesis(&mut self) -> Self::Block {
            self.genesis.clone()
        }

        async fn prepare(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            _ancestry: Ancestry<Self::Block>,
            _batches: <Self::Databases as DatabaseSet<deterministic::Context>>::Unmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Handoff<Proposed<Self, deterministic::Context>>, ExecutionError> {
            self.failure
                .map_or(Ok(Handoff::Wait), |failure| Err(failure()))
        }

        async fn propose(
            &mut self,
            context: (deterministic::Context, Self::Context),
            ancestry: Ancestry<Self::Block>,
            batches: <Self::Databases as DatabaseSet<deterministic::Context>>::Unmerkleized,
            _input: Input<Self::Input, Self::Provider>,
        ) -> Result<Option<Proposed<Self, deterministic::Context>>, ExecutionError> {
            if let Some(failure) = self.failure {
                return Err(failure());
            }
            let parent = ancestry.parent;
            let mut context = context.1.clone();
            let view = context.round.view();
            let height = parent.height().next();
            let merkleized = Self::execute(height, view, batches).await;
            let parent = match self.misbuild {
                Some(Misbuild::Parent) => Digest::EMPTY,
                Some(Misbuild::Round) => {
                    context.round = Round::new(Epoch::zero(), view.next());
                    parent.digest()
                }
                Some(Misbuild::Panic) => panic!("injected build panic"),
                None => parent.digest(),
            };
            let block = Block {
                context,
                parent,
                height,
                state_root: merkleized.root(),
                range: merkleized.target().range,
            };
            Ok(Some(Proposed { block, merkleized }))
        }

        async fn process(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: Digested<Self::Block>,
            blocks: Blocks<Self::Block>,
            batches: <Self::Databases as DatabaseSet<deterministic::Context>>::Unmerkleized,
            finality: Finality,
        ) -> Result<
            Option<<Self::Databases as DatabaseSet<deterministic::Context>>::Merkleized>,
            ExecutionError,
        > {
            if let Some(failure) = self.failure {
                return Err(failure());
            }
            if let Some(observations) = &self.process_ancestry {
                let tip = blocks.tip();
                let mut range = blocks.range(
                    tip.previous()
                        .expect("process must have an earlier ancestor")..=tip,
                );
                let ancestor = range
                    .next()
                    .await
                    .expect("process must acquire earlier ancestors")
                    .expect("earlier ancestors must be selected");
                let parent = range
                    .next()
                    .await
                    .expect("process must acquire the parent")
                    .expect("the parent must be selected");
                observations.lock().push((
                    finality,
                    [block.digest(), parent.digest(), ancestor.digest()],
                ));
            }
            if let Some(probe) = &self.process_probe {
                probe.call(block.digest()).await;
            }
            Ok(Some(
                Self::execute(block.height(), block.inner().context.round.view(), batches).await,
            ))
        }

        async fn capture(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: &Self::Block,
            batches: &TestMerkleized,
            readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) -> Self::Captured {
            if let Some(probe) = &self.capture_probe {
                probe.call(block.digest()).await;
            }
            let prior_counter = readers
                .read()
                .await
                .unwrap()
                .get(&counter_key())
                .await
                .expect("database read should succeed")
                .map(|value| digest_to_u64(&value));
            let pending = batches.new_batch();
            let batch_counter = pending
                .get(&counter_key())
                .await
                .expect("batch read should succeed")
                .map(|value| digest_to_u64(&value))
                .expect("winning batch should contain a counter");
            let batch_view = pending
                .get(&height_key(block.height()))
                .await
                .expect("batch read should succeed")
                .map(|value| digest_to_u64(&value))
                .expect("winning batch should contain its view");
            Captured {
                prior_counter,
                batch_counter,
                batch_view,
            }
        }

        async fn finalized(
            &mut self,
            _context: (deterministic::Context, Self::Context),
            block: &Self::Block,
            captured: Self::Captured,
            readers: <Self::Databases as DatabaseSet<deterministic::Context>>::Readers,
        ) {
            if let Some(probe) = &self.finalized_probe {
                probe.call(block.digest()).await;
            }
            let Some(observer) = &self.finalized_observer else {
                return;
            };
            let db = readers.read().await.unwrap();
            let post_view = db
                .get(&height_key(block.height()))
                .await
                .expect("database read should succeed")
                .map(|value| digest_to_u64(&value))
                .expect("finalized view should be reflected in the database set");
            let post_counter = db
                .get(&counter_key())
                .await
                .expect("database read should succeed")
                .map(|value| digest_to_u64(&value))
                .expect("finalized counter should be reflected in the database set");
            drop(db);
            let observation = FinalizedObservation {
                captured,
                post_counter,
                post_view,
            };
            observer.lock().push(observation);
        }

        fn sync_targets(
            block: &Self::Block,
        ) -> <Self::Databases as DatabaseSet<deterministic::Context>>::SyncTargets {
            Target {
                root: block.state_root,
                range: block.range.clone(),
            }
        }
    }

    #[derive(Clone, Default)]
    struct MapProvider {
        blocks: Arc<Mutex<BTreeMap<Digest, Block>>>,
        fetches: Arc<AtomicUsize>,
    }

    impl MapProvider {
        fn insert(&self, block: Block) {
            self.blocks.lock().insert(block.digest(), block);
        }

        fn fetch_by_digest(&self, digest: Digest) -> Option<Block> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.blocks.lock().get(&digest).cloned()
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }

        /// Returns the selected branch through `tip`, following parent links from `digest`
        /// through the inserted blocks.
        fn branch(&self, tip: Height, mut digest: Digest) -> Blocks<Block> {
            let mut selected = BTreeMap::new();
            {
                let blocks = self.blocks.lock();
                while let Some(block) = blocks.get(&digest) {
                    selected.insert(block.height(), digest);
                    digest = block.parent;
                }
            }
            let metadata = Arc::new(selected);
            let provider = self.clone();
            let selected = metadata.clone();
            Blocks::new(
                tip,
                NZUsize!(8),
                move |height| selected.get(&height).copied(),
                move |height| {
                    let block = metadata
                        .get(&height)
                        .and_then(|digest| provider.fetch_by_digest(*digest));
                    async move { block.map(digested) }
                },
            )
        }

        /// Inserts `target` and returns the selected branch ending at it.
        fn source(&self, target: &Block) -> Blocks<Block> {
            self.insert(target.clone());
            self.branch(target.height(), target.digest())
        }

        /// Returns the finalized history ending at `block`'s parent, built on demand.
        fn finalized_blocks(
            &self,
            block: &Digested<Block>,
        ) -> impl FnOnce(Height) -> Blocks<Block> + use<> {
            let provider = self.clone();
            let parent = block.parent();
            move |tip| provider.branch(tip, parent)
        }
    }

    #[derive(Clone, Default)]
    struct ScriptedSource {
        responses: Arc<Mutex<VecDeque<Option<Block>>>>,
        fetches: Arc<AtomicUsize>,
    }

    impl ScriptedSource {
        fn push(&self, responses: impl IntoIterator<Item = Option<Block>>) {
            self.responses.lock().extend(responses);
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }

        /// Returns a selected branch ending at `target` whose only resident commitments are
        /// `target` and its parent, and whose acquisitions answer with the pushed responses.
        fn source(&self, target: &Block) -> Blocks<Block> {
            self.suffix(target, Some(target.parent()))
        }

        fn suffix(&self, target: &Block, parent: Option<Digest>) -> Blocks<Block> {
            let provider = self.clone();
            let (tip, digest) = (target.height(), target.digest());
            Blocks::new(
                tip,
                NZUsize!(1),
                move |height| {
                    if height == tip {
                        Some(digest)
                    } else if height.next() == tip {
                        parent
                    } else {
                        None
                    }
                },
                move |_| {
                    provider.fetches.fetch_add(1, Ordering::SeqCst);
                    let block = provider.responses.lock().pop_front().flatten();
                    async move { block.map(digested) }
                },
            )
        }
    }

    impl Processor<deterministic::Context, ExecutionApp> {
        async fn rebuild_pending(
            &self,
            context: &deterministic::Context,
            blocks: Blocks<Block>,
            target: Digested<Block>,
        ) -> Result<(), PrepareBatchesError> {
            self.execution
                .rebuild_pending(&self.app, context, blocks, target)
                .await
        }
    }

    impl Execution<deterministic::Context, ExecutionApp> {
        async fn acquire_missing<T>(
            &self,
            child: &Digested<Block>,
            fetch: impl Future<Output = Result<T, PrepareBatchesError>>,
        ) -> Result<Option<T>, PrepareBatchesError> {
            let held = self.watch_block(child);
            self.acquire_watched(child, &held, child.context().round, None, fetch)
                .await
        }

        async fn rebuild_pending(
            &self,
            app: &ExecutionApp,
            context: &deterministic::Context,
            blocks: Blocks<Block>,
            target: Digested<Block>,
        ) -> Result<(), PrepareBatchesError> {
            let mut path = self
                .prepare_replay::<TestVariant>(
                    context,
                    &blocks,
                    target,
                    false,
                    &mut ReplayWatch::new(self.state.clone()),
                )
                .await?;

            // Process in height order so each block can fork from its predecessor.
            while !path.exhausted() {
                let Some((block, selected)) = path.take(&blocks)? else {
                    path.acquire::<TestVariant>().await?;
                    continue;
                };
                self.join_flight(app, context.child("replay"), block, selected)
                    .await?;
            }
            self.finish_replay(context, path);
            Ok(())
        }
    }

    struct Harness {
        context_cell: ContextCell<deterministic::Context>,
        processor: Processor<deterministic::Context, ExecutionApp>,
        provider: MapProvider,
        db_config: QmdbConfig,
    }

    impl Harness {
        async fn new(context: deterministic::Context) -> Self {
            let provider = MapProvider::default();
            let config = qmdb_config(&next_partition_prefix());
            Self::with_app(context, provider, config.clone(), ExecutionApp::new()).await
        }

        async fn new_with_finalized_observer(
            context: deterministic::Context,
        ) -> (Self, Arc<Mutex<Vec<FinalizedObservation>>>) {
            let provider = MapProvider::default();
            let config = qmdb_config(&next_partition_prefix());
            let (app, observations) = ExecutionApp::with_finalized_observer();
            (
                Self::with_app(context, provider, config, app).await,
                observations,
            )
        }

        async fn with_app(
            context: deterministic::Context,
            provider: MapProvider,
            config: QmdbConfig,
            app: ExecutionApp,
        ) -> Self {
            let databases = <DbSet<deterministic::Context> as DatabaseSet<
                deterministic::Context,
            >>::init(context.child("databases"), config.clone(), None)
            .await;
            let metrics = StatefulMetrics::new(&context);
            let (publisher, _) = crate::stateful::db::Publisher::new(&context);
            Self {
                context_cell: ContextCell::new(context),
                processor: Processor::new(
                    app,
                    databases,
                    Anchor {
                        height: Height::zero(),
                        round: Block::genesis().context().round,
                        digest: Block::genesis().digest(),
                    },
                    metrics,
                    None,
                    publisher,
                ),
                provider,
                db_config: config,
            }
        }

        async fn build_child(&self, parent: &Block, view: View) -> (Block, TestMerkleized) {
            let height = Height::new(parent.height().get() + 1);
            self.build_at(parent, height, view).await
        }

        /// Builds a block that names `parent` and declares `height`, with commitments that
        /// match the state it produces on `parent`. An unverified block can declare any height.
        async fn build_at(
            &self,
            parent: &Block,
            height: Height,
            view: View,
        ) -> (Block, TestMerkleized) {
            let context = consensus_context(parent.digest(), view);
            let batches = self
                .processor
                .fork_batches(&parent.digest())
                .await
                .expect("parent should be available");
            let merkleized = ExecutionApp::execute(height, view, batches).await;
            let block = Block {
                context,
                parent: parent.digest(),
                height,
                state_root: merkleized.root(),
                range: merkleized.target().range,
            };
            (block, merkleized)
        }

        async fn stage_pending_child(&mut self, parent: &Block, view: View) -> Block {
            let (block, merkleized) = self.build_child(parent, view).await;
            let round = Round::new(Epoch::zero(), view);
            assert!(
                self.processor
                    .execution
                    .cache_pending(
                        block.digest(),
                        block.height(),
                        round,
                        parent.digest(),
                        merkleized
                    )
                    .is_ok()
            );
            self.provider.insert(block.clone());
            block
        }

        /// Applies `block` and waits for its database barrier.
        ///
        /// Returns `false` without applying redelivered blocks.
        #[boxed]
        async fn finalize(&mut self, block: Block) -> bool {
            let block = digested(block);
            if self.processor.redelivered(&block) {
                return false;
            }
            let Applied { barrier, .. } = self
                .processor
                .finalize(
                    self.context_cell.as_present(),
                    self.provider.finalized_blocks(&block),
                    &block,
                    true,
                )
                .await
                .unwrap();
            assert_durable(barrier).await;
            true
        }

        /// Builds on `parent` at `view`, through `prepare` if `handoff` is set.
        async fn build(
            &mut self,
            parent: &Block,
            view: View,
            handoff: bool,
        ) -> Result<Handoff<Digested<Block>>, PrepareBatchesError> {
            let context = self.context_cell.as_present();
            let (prepare, _prepare) = oneshot::channel();
            let (propose, _propose) = oneshot::channel();
            let mut proposal = if handoff {
                Proposal::Prepare(prepare)
            } else {
                Proposal::Propose(propose)
            };
            self.processor
                .verifier()
                .build(
                    context.child("actor"),
                    Sequential,
                    consensus_context(parent.digest(), view),
                    fixtures::ancestry(digested(parent.clone())),
                    Input {
                        upstream: (),
                        provider: (),
                    },
                    &mut proposal,
                )
                .await
        }

        #[boxed]
        async fn finalize_with_prune(
            &mut self,
            block: Block,
        ) -> Option<
            Prune<
                <DbSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::SyncTargets,
            >,
        > {
            let block = digested(block);
            let Applied { barrier, prune } = self
                .processor
                .finalize(
                    self.context_cell.as_present(),
                    self.provider.finalized_blocks(&block),
                    &block,
                    true,
                )
                .await
                .unwrap();
            assert_durable(barrier).await;
            prune
        }

        async fn view_at_height(&self, height: Height) -> Option<u64> {
            let readers = self.processor.readers();
            let db = readers.read().await.unwrap();
            db.get(&height_key(height))
                .await
                .expect("database read should succeed")
                .map(|value| digest_to_u64(&value))
        }

        async fn counter_value(&self) -> Option<u64> {
            let readers = self.processor.readers();
            let db = readers.read().await.unwrap();
            db.get(&counter_key())
                .await
                .expect("database read should succeed")
                .map(|value| digest_to_u64(&value))
        }

        async fn reopen_view_at_height(
            self,
            context: deterministic::Context,
            height: Height,
        ) -> Option<u64> {
            let Self {
                processor,
                db_config,
                ..
            } = self;
            drop(processor);
            let reopened: Qmdb<deterministic::Context> =
                Qmdb::init(context.child("reopen_db"), db_config, None)
                    .await
                    .expect("database reopen should succeed");
            reopened
                .get(&height_key(height))
                .await
                .expect("reopened db read should succeed")
                .map(|value| digest_to_u64(&value))
        }
    }

    fn next_partition_prefix() -> String {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        format!("processor_harness_{id}")
    }

    fn qmdb_config(prefix: &str) -> QmdbConfig {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        QmdbConfig {
            merkle: MerkleConfig {
                partition: format!("{prefix}_mmr_metadata"),
                replay_buffer: IO_BUFFER_SIZE,
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: FixedLogConfig {
                partition: format!("{prefix}_log_journal"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: IO_BUFFER_SIZE,
                replay_buffer: IO_BUFFER_SIZE,
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        }
    }

    #[test]
    fn pruning_waits_for_full_retention_window() {
        let config = PruneConfig {
            maintenance_interval: NZUsize!(1),
            retained_marshal_blocks: 1,
            retained_qmdb_blocks: 1,
        };
        let mut pruning = Pruning::new(config, 2, 0);

        assert_eq!(pruning.observe(Height::new(1), 10_u64), None,);
        assert_eq!(pruning.observe(Height::new(2), 20_u64), None,);
        assert_eq!(pruning.observe(Height::new(3), 30_u64), None,);
        assert_eq!(
            pruning.observe(Height::new(4), 40_u64),
            Some(Prune {
                marshal_height: Height::new(1),
                barrier_height: Height::new(1),
                qmdb_target: 10,
            }),
        );
    }

    #[test]
    fn pruning_uses_oldest_retained_target() {
        let config = PruneConfig {
            maintenance_interval: NZUsize!(1),
            retained_marshal_blocks: 1,
            retained_qmdb_blocks: 1,
        };
        let mut pruning = Pruning::new(config, 1, 0);

        assert_eq!(pruning.observe(Height::new(1), 10_u64), None,);
        assert_eq!(pruning.observe(Height::new(2), 20_u64), None,);
        assert_eq!(
            pruning.observe(Height::new(3), 30_u64),
            Some(Prune {
                marshal_height: Height::new(1),
                barrier_height: Height::new(1),
                qmdb_target: 10,
            }),
        );
        assert_eq!(
            pruning.observe(Height::new(4), 40_u64),
            Some(Prune {
                marshal_height: Height::new(2),
                barrier_height: Height::new(2),
                qmdb_target: 20,
            }),
        );
    }

    #[test]
    fn pruning_can_retain_more_marshal_history_than_qmdb() {
        let config = PruneConfig {
            maintenance_interval: NZUsize!(3),
            retained_marshal_blocks: 3,
            retained_qmdb_blocks: 1,
        };
        let mut pruning = Pruning::new(config, 1, 0);

        assert_eq!(pruning.observe(Height::new(1), 10_u64), None);
        assert_eq!(pruning.observe(Height::new(2), 20_u64), None);
        assert_eq!(pruning.observe(Height::new(3), 30_u64), None);
        assert_eq!(pruning.observe(Height::new(4), 40_u64), None);
        assert_eq!(pruning.observe(Height::new(5), 50_u64), None);
        assert_eq!(
            pruning.observe(Height::new(6), 60_u64),
            Some(Prune {
                marshal_height: Height::new(2),
                barrier_height: Height::new(4),
                qmdb_target: 40,
            }),
        );
    }

    #[test]
    fn pruning_uses_maintenance_phase() {
        let config = PruneConfig {
            maintenance_interval: NZUsize!(5),
            retained_marshal_blocks: 1,
            retained_qmdb_blocks: 0,
        };
        let mut pruning = Pruning::new(config, 1, 2);

        for height in 1..=6 {
            assert_eq!(pruning.observe(Height::new(height), height * 10), None);
        }
        assert_eq!(
            pruning.observe(Height::new(7), 70),
            Some(Prune {
                marshal_height: Height::new(5),
                barrier_height: Height::new(6),
                qmdb_target: 60,
            }),
        );
        for height in 8..=11 {
            assert_eq!(pruning.observe(Height::new(height), height * 10), None);
        }
        assert_eq!(
            pruning.observe(Height::new(12), 120),
            Some(Prune {
                marshal_height: Height::new(10),
                barrier_height: Height::new(11),
                qmdb_target: 110,
            }),
        );
    }

    #[test]
    #[should_panic(expected = "marshal must retain at least as many blocks as QMDB")]
    fn prune_config_rejects_less_marshal_retention_than_qmdb() {
        PruneConfig {
            maintenance_interval: NZUsize!(1),
            retained_marshal_blocks: 1,
            retained_qmdb_blocks: 2,
        }
        .assert_valid();
    }

    #[test]
    fn prune_config_accepts_zero_retention() {
        PruneConfig {
            maintenance_interval: NZUsize!(1),
            retained_marshal_blocks: 0,
            retained_qmdb_blocks: 0,
        }
        .assert_valid();
    }

    #[test]
    fn execution_finalization_returns_deferred_prune() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.pruning = Some(Pruning::new(
                PruneConfig {
                    maintenance_interval: NZUsize!(1),
                    retained_marshal_blocks: 1,
                    retained_qmdb_blocks: 1,
                },
                1,
                0,
            ));

            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;

            let prune = harness.finalize_with_prune(block1).await;
            assert_eq!(
                prune, None,
                "pruning should wait for the full retention window",
            );
        });
    }

    #[test]
    fn floor_prefetches_run_one_at_a_time() {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context.child("harness")).await;
            let (_, merkleized) = harness.build_child(&Block::genesis(), View::new(1)).await;
            let execution = &harness.processor.execution;
            let pending = || execution.warmer.lock().prefetch.is_some();

            // A prefetch requested while another is in progress is skipped.
            let (release, released) = oneshot::channel::<()>();
            execution.warmer.lock().prefetch = Some(Box::pin(async move {
                let _ = released.await;
                Ok(())
            }));
            execution.prefetch_floors(&merkleized);
            let mut warm = std::pin::pin!(execution.warm());
            assert!(futures::poll!(&mut warm).is_pending());
            assert!(pending());

            // Once driving completes the earlier prefetch, the next one is admitted.
            release
                .send(())
                .expect("the earlier prefetch must still be in progress");
            assert!(futures::poll!(&mut warm).is_pending());
            assert!(!pending());
            execution.prefetch_floors(&merkleized);
            assert!(pending());
        });
    }

    #[test]
    fn aborted_actor_releases_floor_prefetch() {
        deterministic::Runner::default().start(|context| async move {
            // Sealed blobs span whole pages, which a planned prefetch holds until it runs or drops.
            let mut config = qmdb_config(&next_partition_prefix());
            config.log.page_cache = CacheRef::new(NZU16!(64), NZUsize!(64));
            let mut harness = Harness::with_app(
                context.child("harness"),
                MapProvider::default(),
                config.clone(),
                ExecutionApp::new(),
            )
            .await;
            let mut parent = Block::genesis();
            for view in 1..=12 {
                let block = harness.stage_pending_child(&parent, View::new(view)).await;
                assert!(harness.finalize(block.clone()).await);
                parent = block;
            }
            let (_, merkleized) = harness.build_child(&parent, View::new(13)).await;
            harness.processor.execution.prefetch_floors(&merkleized);
            assert!(harness.processor.execution.warmer.lock().prefetch.is_some());
            drop(merkleized);

            // Once an aborted actor's handle resolves, the prefetch pending in its processor is
            // dropped, so the databases reopen at once.
            let actor = context
                .child("actor")
                .spawn(move |_| async move { harness.processor.warm().await });
            actor.abort();
            assert!(actor.await.is_err());
            let _ = <DbSet<deterministic::Context> as DatabaseSet<deterministic::Context>>::init(
                context.child("reopen"),
                config,
                None,
            )
            .await;
        });
    }

    #[test]
    fn finalize_reconstruction_prefetches_floors() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;

            // Finalizing a block never processed as a candidate rebuilds its state and prefetches
            // its children's floors.
            let (block, _) = harness.build_child(&Block::genesis(), View::new(1)).await;
            assert!(harness.processor.execution.warmer.lock().prefetch.is_none());
            assert!(harness.finalize(block).await);
            assert!(harness.processor.execution.warmer.lock().prefetch.is_some());
        });
    }

    #[test]
    fn execution_finalization_prunes_losing_fork() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let winner = harness.stage_pending_child(&block1, View::new(3)).await;
            let loser = harness.stage_pending_child(&block1, View::new(2)).await;

            assert!(harness.processor.pending_contains(&winner.digest()));
            assert!(harness.processor.pending_contains(&loser.digest()));

            assert!(
                harness.finalize(winner.clone()).await,
                "finalization should persist winner state",
            );
            assert!(
                !harness.processor.pending_contains(&loser.digest()),
                "losing fork at finalized round should be pruned",
            );
            assert_eq!(harness.processor.branch_anchor().digest, winner.digest());
            assert_eq!(harness.view_at_height(Height::new(2)).await, Some(3));
        });
    }

    #[test]
    fn execution_finalization_prunes_losing_fork_descendants() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let loser = harness.stage_pending_child(&block1, View::new(2)).await;
            let winner = harness.stage_pending_child(&block1, View::new(3)).await;
            let loser_child = harness.stage_pending_child(&loser, View::new(4)).await;

            assert!(harness.processor.pending_contains(&winner.digest()));
            assert!(harness.processor.pending_contains(&loser.digest()));
            assert!(harness.processor.pending_contains(&loser_child.digest()));

            assert!(
                harness.finalize(winner.clone()).await,
                "finalization should persist winner state",
            );
            assert!(
                !harness.processor.pending_contains(&loser.digest()),
                "losing fork at finalized round should be pruned",
            );
            assert!(
                !harness.processor.pending_contains(&loser_child.digest()),
                "descendants of the losing fork should also be pruned",
            );
        });
    }

    #[test]
    fn execution_finalization_prunes_before_finalized_hook_completes() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let loser = harness.stage_pending_child(&block1, View::new(2)).await;
            let winner = harness.stage_pending_child(&block1, View::new(3)).await;
            let winner_child = harness.stage_pending_child(&winner, View::new(4)).await;
            let (gate, started, release) = apply_gate();
            harness.processor.app.finalized_probe =
                Some(ApplicationProbe::new(winner.digest(), [gate]));
            let execution = harness.processor.execution.clone();

            let finalized_block = digested(winner.clone());
            let mut finalize = Box::pin(harness.processor.finalize(
                harness.context_cell.as_present(),
                harness.provider.finalized_blocks(&finalized_block),
                &finalized_block,
                true,
            ));
            select! {
                _ = &mut finalize => panic!("finalization must wait at the finalized hook"),
                result = started => result.expect("finalized hook should start"),
            }

            assert!(execution.pending_contains(&winner_child.digest()));
            assert!(!execution.pending_contains(&block1.digest()));
            assert!(!execution.pending_contains(&loser.digest()));

            release
                .send(())
                .expect("finalized hook should remain active");
            let Applied { barrier, .. } = finalize.await.unwrap();
            assert_durable(barrier).await;
        });
    }

    #[test]
    fn build_failure_during_capture_prevents_apply() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            // Pause the admitted finalization at the last application call before mutation.
            let mut harness = Harness::new(context).await;
            let block = harness
                .stage_pending_child(&Block::genesis(), View::new(1))
                .await;
            let (gate, entered, resume) = apply_gate();
            harness.processor.app.capture_probe =
                Some(ApplicationProbe::new(block.digest(), [gate]));
            let failure = harness.processor.build_failure.clone();
            let reader = harness.processor.readers();
            let mut finalize =
                std::pin::pin!(AssertUnwindSafe(harness.finalize(block)).catch_unwind());
            select! {
                _ = &mut finalize => panic!("finalization must wait for capture"),
                result = entered => result.unwrap(),
            }

            // Resume capture directly, without another trip through the actor's select loop.
            let message = "proposal failed during capture";
            failure.record(message.into());
            resume.send(()).unwrap();
            let error = finalize
                .await
                .expect_err("capture must surface the build failure");
            assert_eq!(error.downcast_ref::<String>().unwrap(), message);
            assert!(
                reader
                    .read()
                    .await
                    .unwrap()
                    .get(&counter_key())
                    .await
                    .unwrap()
                    .is_none()
            );
        });
    }

    #[rstest::rstest]
    #[case::cached(true)]
    #[case::reconstructed(false)]
    fn finalization_retains_sealed_root_through_hook(#[case] cached: bool) {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut harness = Harness::new(context).await;
            let winner = harness
                .stage_pending_child(&Block::genesis(), View::new(7))
                .await;
            if !cached {
                harness.processor.clear_pending();
            }

            // Hold the winner's finalization at its capture and finalized hooks.
            let (capture_gate, capture_started, capture_release) = apply_gate();
            let (hook_gate, hook_started, hook_release) = apply_gate();
            harness.processor.app.capture_probe =
                Some(ApplicationProbe::new(winner.digest(), [capture_gate]));
            harness.processor.app.finalized_probe =
                Some(ApplicationProbe::new(winner.digest(), [hook_gate]));
            let execution = harness.processor.execution.clone();
            let databases = harness.processor.readers();
            let block = digested(winner.clone());
            let mut finalize = Box::pin(harness.processor.finalize(
                harness.context_cell.as_present(),
                harness.provider.finalized_blocks(&block),
                &block,
                true,
            ));
            select! {
                _ = &mut finalize => panic!("finalization must wait at the capture gate"),
                result = capture_started => result.unwrap(),
            }

            // Before the state is applied, the winner is the branch anchor and its state is cached
            // for forks without counting as speculative, while the databases lack it.
            assert_eq!(execution.branch_anchor().digest, winner.digest());
            assert!(execution.pending_contains(&winner.digest()));
            assert_eq!(execution.metrics.pending_blocks.get(), 0);
            assert!(<DbSet<deterministic::Context> as DatabaseSet<
                deterministic::Context,
            >>::matches_sync_targets(
                &execution.state.lock().pending[&winner.digest()].merkleized,
                &ExecutionApp::sync_targets(&winner),
            ));
            let fork = execution.fork_batches(&winner.digest()).await.unwrap();
            assert_eq!(
                fork.get(&counter_key())
                    .await
                    .unwrap()
                    .map(|v| digest_to_u64(&v)),
                Some(1)
            );
            assert_eq!(
                fork.get(&height_key(winner.height()))
                    .await
                    .unwrap()
                    .map(|v| digest_to_u64(&v)),
                Some(7)
            );
            assert!(
                databases
                    .read()
                    .await
                    .unwrap()
                    .get(&counter_key())
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(fork);

            // Once capture returns, the databases hold the state and the root stays cached through
            // the finalized hook.
            capture_release.send(()).unwrap();
            select! {
                _ = &mut finalize => panic!("finalization must wait at the finalized hook gate"),
                result = hook_started => result.unwrap(),
            }
            assert!(execution.pending_contains(&winner.digest()));
            assert_eq!(
                databases
                    .read()
                    .await
                    .unwrap()
                    .get(&counter_key())
                    .await
                    .unwrap()
                    .map(|v| digest_to_u64(&v)),
                Some(1)
            );

            // The root leaves the cache once the hook returns.
            hook_release.send(()).unwrap();
            let Applied { barrier, .. } = finalize.await.unwrap();
            assert_durable(barrier).await;
            assert!(!execution.pending_contains(&winner.digest()));
            assert_eq!(execution.metrics.pending_blocks.get(), 0);
        });
    }

    #[test]
    fn finalization_keeps_replay_published_after_boundary() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut harness = Harness::new(context).await;
            let parent = harness
                .stage_pending_child(&Block::genesis(), View::new(1))
                .await;
            let (child, _) = harness.build_child(&parent, View::new(2)).await;

            // Hold the child's processing with a second request joined to it.
            let (gate, started, release) = apply_gate();
            harness.processor.app.process_probe =
                Some(ApplicationProbe::new(child.digest(), [gate]));
            let execution = harness.processor.execution.clone();
            let app = harness.processor.app.clone();
            let replay_context = harness.context_cell.as_present().child("replay");
            let mut first = Box::pin(process_shared(
                &execution,
                &app,
                &replay_context,
                digested(child.clone()),
            ));
            select! {
                _ = &mut first => panic!("replay must wait at the process gate"),
                result = started => result.unwrap(),
            }
            let mut second = Box::pin(process_shared(
                &execution,
                &app,
                &replay_context,
                digested(child.clone()),
            ));
            assert!(futures::poll!(&mut second).is_pending());

            // A retained replay can cache its state while other requests finish, and a request
            // joined to it can observe that success after the parent's finalization.
            release.send(()).unwrap();
            assert_eq!(first.await, Ok(()));
            assert!(harness.finalize(parent.clone()).await);
            assert!(!execution.pending_contains(&parent.digest()));
            assert!(execution.pending_contains(&child.digest()));
            assert_eq!(second.await, Ok(()));
            let fork = execution.fork_batches(&child.digest()).await.unwrap();
            assert_eq!(
                fork.get(&counter_key())
                    .await
                    .unwrap()
                    .map(|v| digest_to_u64(&v)),
                Some(2)
            );
            assert_eq!(
                fork.get(&height_key(child.height()))
                    .await
                    .unwrap()
                    .map(|v| digest_to_u64(&v)),
                Some(2)
            );
        });
    }

    #[test]
    fn execution_forks_from_finalizing_winner_before_database_apply() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let winner = harness.stage_pending_child(&genesis, View::new(1)).await;
            let databases = harness.processor.readers();
            let read = databases.read().await.unwrap();
            let execution = harness.processor.execution.clone();

            let finalized_block = digested(winner.clone());
            let mut finalize = Box::pin(harness.processor.finalize(
                harness.context_cell.as_present(),
                harness.provider.finalized_blocks(&finalized_block),
                &finalized_block,
                true,
            ));
            assert!(futures::poll!(&mut finalize).is_pending());

            let winner_digest = winner.digest();
            let mut fork = Box::pin(execution.fork_batches(&winner_digest));
            let forked = match futures::poll!(&mut fork) {
                std::task::Poll::Ready(forked) => forked,
                std::task::Poll::Pending => {
                    panic!("finalizing winner must remain available for child batches")
                }
            };
            assert!(forked.is_ok(), "finalizing winner must remain forkable");

            drop(read);
            let Applied { barrier, .. } = finalize.await.unwrap();
            assert_durable(barrier).await;
        });
    }

    /// A descendant's processing that forked from its parent's cached state still completes and
    /// caches its result after the parent's finalization removes the parent's root from the cache,
    /// even when the request that started it is dropped during the finalization. The finalized
    /// hook reads the applied state while that processing runs.
    #[test]
    fn execution_descendant_replay_survives_finalized_parent_removal() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (mut harness, observations) = Harness::new_with_finalized_observer(context).await;
            let genesis = Block::genesis();
            let parent = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (child, _) = harness.build_child(&parent, View::new(2)).await;

            let (gate, started, release) = apply_gate();
            harness.processor.app.process_probe =
                Some(ApplicationProbe::new(child.digest(), [gate]));
            let (finalized_gate, finalized_started, finalized_release) = apply_gate();
            harness.processor.app.finalized_probe =
                Some(ApplicationProbe::new(parent.digest(), [finalized_gate]));

            let execution = harness.processor.execution.clone();
            let app = harness.processor.app.clone();
            let replay_context = harness.context_cell.as_present();

            // Two requests share the child's processing. The gate holds it.
            let mut first = Box::pin(process_shared(
                &execution,
                &app,
                replay_context,
                digested(child.clone()),
            ));
            select! {
                _ = &mut first => panic!("replay must wait at the process gate"),
                result = started => result.expect("replay must start"),
            }

            let mut second = Box::pin(process_shared(
                &execution,
                &app,
                replay_context,
                digested(child.clone()),
            ));
            assert!(futures::poll!(&mut second).is_pending());

            let finalized_block = digested(parent.clone());
            let mut finalize = Box::pin(harness.processor.finalize(
                harness.context_cell.as_present(),
                harness.provider.finalized_blocks(&finalized_block),
                &finalized_block,
                true,
            ));
            select! {
                _ = &mut finalize => panic!("finalization must wait at the finalized hook"),
                result = finalized_started => result.expect("finalized hook must start"),
            }

            // Dropping the first request leaves the processing running for the second while the
            // finalized hook reads the applied state, and the processing completes once the
            // parent's root has left the cache.
            drop(first);
            assert!(futures::poll!(&mut second).is_pending());
            finalized_release
                .send(())
                .expect("finalized hook should remain active");
            let Applied { barrier, .. } = finalize.await.unwrap();
            assert_durable(barrier).await;
            assert!(matches!(
                observations.lock().as_slice(),
                [FinalizedObservation { post_view: 1, .. }]
            ));
            assert!(!execution.pending_contains(&parent.digest()));
            release.send(()).expect("replay must remain active");
            assert_eq!(second.await, Ok(()));
            assert!(execution.pending_contains(&child.digest()));
        });
    }

    /// Finalizing a block whose processing is in flight joins that processing and reuses its
    /// result instead of processing the block again.
    #[test]
    fn execution_finalization_joins_in_flight_winner() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let (winner, _) = harness.build_child(&genesis, View::new(1)).await;
            let execution = harness.processor.execution.clone();

            // The gate keeps the winner's processing in flight.
            let (gate, started, release) = apply_gate();
            let probe = ApplicationProbe::new(winner.digest(), [gate]);
            harness.processor.app.process_probe = Some(probe.clone());
            let mut flight = join_flight(
                &execution,
                &harness.processor.app,
                harness.context_cell.as_present(),
                digested(winner.clone()),
            );
            select! {
                _ = &mut flight => panic!("processing must wait at the process gate"),
                result = started => result.unwrap(),
            }

            // Finalization waits for the flight, then applies its cached result.
            let mut finalize = Box::pin(harness.finalize(winner.clone()));
            assert!(futures::poll!(&mut finalize).is_pending());
            release.send(()).unwrap();
            assert!(finalize.await);
            assert_eq!(flight.await.map(drop), Ok(()));
            assert_eq!(probe.calls(), 1);
            assert_eq!(harness.processor.branch_anchor().digest, winner.digest());
        });
    }

    /// A request that arrives during reconstruction shares its result, even if it first polls
    /// after the block becomes the anchor.
    #[rstest::rstest]
    #[case::during(true)]
    #[case::after(false)]
    fn flight_joins_finalized_reconstruction(#[case] poll_during: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            harness.provider.insert(block.clone());

            // The gate holds the finalization's reconstruction of the block.
            let (gate, started, release) = apply_gate();
            let probe = ApplicationProbe::new(block.digest(), [gate]);
            harness.processor.app.process_probe = Some(probe.clone());
            let execution = harness.processor.execution.clone();
            let app = harness.processor.app.clone();
            let flight_context = harness.context_cell.as_present().child("flight");
            let mut finalize = Box::pin(harness.finalize(block.clone()));
            select! {
                _ = &mut finalize => panic!("finalization must wait at the process gate"),
                result = started => result.unwrap(),
            }

            // A second request for the same block cannot start another execution.
            let mut flight =
                join_flight(&execution, &app, &flight_context, digested(block.clone()));
            if poll_during {
                let result = futures::poll!(&mut flight);
                assert_eq!(probe.calls(), 1);
                assert!(result.is_pending());
            }

            // Both callers observe the winner once the reconstruction finishes.
            release.send(()).unwrap();
            assert!(finalize.await);
            assert_eq!(flight.await.map(drop), Ok(()));
            assert_eq!(probe.calls(), 1);
        });
    }

    /// A delayed holder can outlive both the winning and losing cache entries.
    #[rstest::rstest]
    #[case::won(true)]
    #[case::lost(false)]
    fn delayed_step_remembers_its_branch(#[case] won: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let step = || digested(block.clone());
            let verifier = harness.processor.verifier();
            let first = verifier.process(context.child("first"), step(), unread_blocks(&step()));
            let delayed =
                verifier.process(context.child("delayed"), step(), unread_blocks(&step()));
            first.await.unwrap();
            let cached = verifier.process(context.child("cached"), step(), unread_blocks(&step()));

            // Advance beyond the decision before observing either delayed result.
            let winner = if won {
                block.clone()
            } else {
                harness.stage_pending_child(&genesis, View::new(2)).await
            };
            assert!(harness.finalize(winner.clone()).await);
            let child = harness.stage_pending_child(&winner, View::new(3)).await;
            assert!(harness.finalize(child).await);
            assert!(!harness.processor.pending_contains(&block.digest()));
            let expected = if won {
                Ok(())
            } else {
                Err(PrepareBatchesError::Invalid)
            };
            assert_eq!(delayed.await, expected);
            assert_eq!(cached.await, expected);
        });
    }

    /// A slow holder can reach its next step after a competing block at that height.
    #[test]
    fn delayed_step_compares_its_child_to_the_new_anchor() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let parent = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (child, _) = harness.build_child(&parent, View::new(2)).await;
            let (winner, _) = harness.build_child(&parent, View::new(3)).await;
            harness.processor.clear_pending();

            // Finalization completes the first step for a holder that already has the child.
            let verifier = harness.processor.verifier();
            let delayed = verifier.process(
                context.child("parent"),
                digested(parent.clone()),
                fixtures::pending_blocks(genesis.height()),
            );
            assert!(harness.finalize(parent.clone()).await);
            assert!(harness.finalize(winner).await);

            // The first step won. Its child lost and needs no further ancestry.
            delayed.await.unwrap();
            let result = verifier
                .process(
                    context.child("child"),
                    digested(child),
                    fixtures::pending_blocks(parent.height()),
                )
                .await;
            assert_eq!(result, Err(PrepareBatchesError::Invalid));
        });
    }

    #[test]
    fn execution_rejects_late_losing_fork_publication() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let loser = harness.stage_pending_child(&block1, View::new(2)).await;
            let winner = harness.stage_pending_child(&block1, View::new(3)).await;
            let late_view = View::new(4);
            let (late_child, merkleized) = harness.build_child(&loser, late_view).await;

            assert!(harness.finalize(winner).await);
            assert_eq!(
                harness
                    .processor
                    .execution
                    .cache_pending(
                        late_child.digest(),
                        late_child.height(),
                        Round::new(Epoch::zero(), late_view),
                        loser.digest(),
                        merkleized,
                    )
                    .map(drop),
                Err(PrepareBatchesError::Stale),
                "completed work on a losing fork must not publish after finalization",
            );
            assert!(!harness.processor.pending_contains(&late_child.digest()));
        });
    }

    #[derive(Clone, Copy)]
    enum ReplayBase {
        Cached,
        Applied,
        Cold,
    }

    /// Replay checks the context and header before using either to select state.
    #[rstest::rstest]
    #[case::cached(ReplayBase::Cached, false)]
    #[case::applied(ReplayBase::Applied, false)]
    #[case::cold(ReplayBase::Cold, false)]
    #[case::from_range(ReplayBase::Applied, true)]
    fn replay_checks_coded_parent(
        #[case] base: ReplayBase,
        #[case] from_range: bool,
        #[values(true, false)] linked: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // The header and state root of P agree with A. Only its context can name B.
            //
            //     genesis -> A -> P -> child
            //             -> B ---^
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let a = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (b, _) = harness.build_child(&genesis, View::new(2)).await;
            let mut p = harness.stage_pending_child(&a, View::new(3)).await;
            let (mut child, _) = harness.build_child(&p, View::new(4)).await;
            harness
                .processor
                .execution
                .state
                .lock()
                .pending
                .remove(&p.digest());
            if linked {
                p.context.parent.0 = a.context.round.view();
            } else {
                p.context = consensus_context(b.digest(), p.context.round.view());
            }

            // Hold P directly or read it from a range. Only the held digest is resident.
            let probe = ApplicationProbe::new(p.digest(), []);
            harness.processor.app.process_probe = Some(probe.clone());
            let source = ScriptedSource::default();
            let target = if from_range {
                child.parent = p.digest();
                child.context = consensus_context(p.digest(), child.context.round.view());
                source.push([Some(p.clone())]);
                child
            } else {
                p.clone()
            };
            match base {
                ReplayBase::Applied => assert!(harness.finalize(a).await),
                ReplayBase::Cold => {
                    harness.processor.clear_pending();
                    source.push([Some(a)]);
                }
                ReplayBase::Cached => {}
            }

            // A disagreement must never reach the application or its cache.
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    source.suffix(&target, None),
                    digested(target.clone()),
                )
                .await;
            assert_eq!(probe.calls(), usize::from(linked));
            assert_eq!(harness.processor.pending_contains(&p.digest()), linked);
            assert_eq!(harness.processor.pending_contains(&target.digest()), linked);
            assert_eq!(
                result,
                if linked {
                    Ok(())
                } else {
                    Err(PrepareBatchesError::Invalid)
                }
            );
            let read_a = linked && matches!(base, ReplayBase::Cold);
            assert_eq!(source.fetches(), usize::from(from_range || read_a));
        });
    }

    #[test]
    fn execution_rebuild_pending_restores_missing_chain() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
            let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
            harness.processor.clear_pending();
            harness.provider.insert(block2.clone());
            harness.provider.insert(block3.clone());

            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    harness.provider.source(&block3),
                    digested(block3.clone()),
                )
                .await;
            assert_eq!(result, Ok(()), "rebuild should succeed");
            assert!(
                harness.processor.pending_contains(&block2.digest()),
                "first missing descendant should be reconstructed",
            );
            assert!(
                harness.processor.pending_contains(&block3.digest()),
                "target block should be reconstructed",
            );
        });
    }

    #[test]
    fn execution_process_ancestry_survives_recovery_and_finalization() {
        deterministic::Runner::timed(std::time::Duration::from_secs(5)).start(
            |context| async move {
                let mut harness = Harness::new(context).await;
                let genesis = Block::genesis();
                let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
                assert!(harness.finalize(block1.clone()).await);
                let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
                assert!(harness.finalize(block2.clone()).await);
                let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
                harness.processor.clear_pending();

                // Recovery processes block3 as a candidate, and its ancestry reaches past the
                // parent to an earlier ancestor.
                let observations = Arc::new(Mutex::new(Vec::new()));
                harness.processor.app.process_ancestry = Some(observations.clone());
                assert_eq!(
                    harness
                        .processor
                        .rebuild_pending(
                            harness.context_cell.as_present(),
                            harness.provider.source(&block3),
                            digested(block3.clone()),
                        )
                        .await,
                    Ok(()),
                );
                let expected = [block3.digest(), block2.digest(), block1.digest()];
                assert_eq!(*observations.lock(), [(Finality::Candidate, expected)]);
                assert!(harness.processor.pending_contains(&block3.digest()));

                // The cached state answers a later request without processing block3 again.
                assert_eq!(
                    process_shared(
                        &harness.processor.execution,
                        &harness.processor.app,
                        harness.context_cell.as_present(),
                        digested(block3.clone()),
                    )
                    .await,
                    Ok(()),
                );
                assert_eq!(observations.lock().len(), 1);

                // Finalizing the uncached block processes it as finalized with the same ancestry.
                harness.processor.clear_pending();
                assert!(harness.finalize(block3).await);
                assert_eq!(
                    *observations.lock(),
                    [
                        (Finality::Candidate, expected),
                        (Finality::Finalized, expected),
                    ]
                );
                assert_eq!(harness.counter_value().await, Some(3));
                assert_eq!(harness.view_at_height(Height::new(3)).await, Some(3));
            },
        );
    }

    /// A fork cannot use the applied state in place of an unknown parent.
    #[test]
    fn execution_fork_batches_reports_unknown_parent_as_stale() {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context).await;
            assert!(matches!(
                harness.processor.fork_batches(&u64_to_digest(999)).await,
                Err(PrepareBatchesError::Stale),
            ));
        });
    }

    struct WakeCheck<F>(F);

    impl<F: Fn() + Send + Sync> ArcWake for WakeCheck<F> {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            (arc_self.0)();
        }
    }

    /// A completing flight removes its entry, caches the block only after a success, and answers
    /// every joined request with the same result.
    #[rstest::rstest]
    #[case::success(true)]
    #[case::invalid_commitment(false)]
    fn flight_completion_removes_entry_and_shares_result(#[case] valid: bool) {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let (mut block, _) = harness.build_child(&genesis, View::new(1)).await;
            if !valid {
                block.state_root = u64_to_digest(999);
            }
            let digest = block.digest();
            let candidate = digested(block);

            // The gate holds the processing with a second request joined to it.
            let (gate, started, release) = apply_gate();
            let mut app = harness.processor.app.clone();
            app.process_probe = Some(ApplicationProbe::new(digest, [gate]));
            let execution = &harness.processor.execution;
            let mut first = join_flight(execution, &app, &context, candidate.clone());
            assert!(futures::poll!(&mut first).is_pending());
            started.await.expect("processing must start");
            let mut second = join_flight(execution, &app, &context, candidate);
            assert!(futures::poll!(&mut second).is_pending());

            // Completing the processing removes the flight, caches a valid result, and answers
            // both requests with the same result.
            release.send(()).expect("processing must remain held");
            let expected = if valid {
                Ok(())
            } else {
                Err(PrepareBatchesError::Invalid)
            };
            assert_eq!(first.await.map(drop), expected);
            {
                let state = execution.state.lock();
                assert!(!state.flights.contains_key(&digest));
                assert_eq!(state.pending.contains_key(&digest), valid);
            }
            assert_eq!(second.await.map(drop), expected);
            assert!(harness.processor.execution.state.lock().flights.is_empty());
        });
    }

    /// Dropping one request's handle leaves the shared processing running for the others and
    /// releases the dropped request's waker, so that waker never fires.
    #[test]
    fn dropped_flight_handle_releases_waker() {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let digest = block.digest();
            let candidate = digested(block);

            // Three requests share one processing. The gate holds it.
            let (gate, started, release) = apply_gate();
            let mut app = harness.processor.app.clone();
            app.process_probe = Some(ApplicationProbe::new(digest, [gate]));
            let execution = &harness.processor.execution;
            let mut first = join_flight(execution, &app, &context, candidate.clone());
            assert!(futures::poll!(&mut first).is_pending());
            started.await.expect("processing must start");
            let mut second = join_flight(execution, &app, &context, candidate.clone());
            let third = join_flight(execution, &app, &context, candidate);

            // Dropping the polled second request releases its waker while the flight stays active.
            let wakes = Arc::new(AtomicUsize::new(0));
            let observed = wakes.clone();
            let callback = Arc::new(WakeCheck(move || {
                observed.fetch_add(1, Ordering::SeqCst);
            }));
            let weak = Arc::downgrade(&callback);
            let waker = futures::task::waker(callback);
            assert!(
                Pin::new(&mut second)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker);
            assert!(weak.upgrade().is_some());
            drop(second);
            assert!(weak.upgrade().is_none());
            assert!(!harness.processor.execution.state.lock().flights.is_empty());

            // The remaining requests receive the result, and the dropped waker never fires.
            release.send(()).expect("processing must remain held");
            assert_eq!(first.await.map(drop), Ok(()));
            assert_eq!(third.await.map(drop), Ok(()));
            assert_eq!(wakes.load(Ordering::SeqCst), 0);
            assert!(harness.processor.execution.state.lock().flights.is_empty());
        });
    }

    /// A request that is dropped after a wakeup, without polling again, leaves the processing to
    /// the other requests. They drive it to completion.
    #[test]
    fn woken_request_dropped_before_polling_hands_processing_on() {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let digest = block.digest();
            let candidate = digested(block);

            // Both requests have polled the processing. The gate holds it.
            let (gate, started, release) = apply_gate();
            let mut app = harness.processor.app.clone();
            app.process_probe = Some(ApplicationProbe::new(digest, [gate]));
            let execution = &harness.processor.execution;
            let mut first = join_flight(execution, &app, &context, candidate.clone());
            assert!(futures::poll!(&mut first).is_pending());
            started.await.expect("processing must start");
            let mut second = join_flight(execution, &app, &context, candidate);
            assert!(futures::poll!(&mut second).is_pending());

            // Releasing the gate wakes both requests. Dropping the first before it polls again
            // leaves the second to complete the processing.
            release.send(()).expect("processing must remain held");
            drop(first);
            assert_eq!(second.await.map(drop), Ok(()));
            assert!(execution.pending_contains(&digest));
            assert!(harness.processor.execution.state.lock().flights.is_empty());
        });
    }

    /// A flight stays registered while any request holds it, admits later requests, and is
    /// cancelled when the last request drops it. A request after that starts a new flight.
    #[test]
    fn flight_ends_with_its_last_request() {
        deterministic::Runner::default().start(|context| async move {
            let harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let digest = block.digest();
            let candidate = digested(block);

            // The first gate holds the processing started by the first request, and the second
            // holds the processing a later request starts after the first is cancelled.
            let (gate, started, release) = apply_gate();
            let (fresh_gate, fresh_started, _fresh_release) = apply_gate();
            let mut app = harness.processor.app.clone();
            app.process_probe = Some(ApplicationProbe::new(digest, [gate, fresh_gate]));
            let execution = &harness.processor.execution;
            let mut first = join_flight(execution, &app, &context, candidate.clone());
            assert!(futures::poll!(&mut first).is_pending());
            started.await.expect("processing must start");

            // Dropping other requests, polled or not, leaves the flight active.
            let mut polled = join_flight(execution, &app, &context, candidate.clone());
            assert!(futures::poll!(&mut polled).is_pending());
            let unpolled = join_flight(execution, &app, &context, candidate.clone());
            drop(polled);
            drop(unpolled);
            assert!(!harness.processor.execution.state.lock().flights.is_empty());

            // A later request joins the same flight and keeps it alive once the first request
            // drops it.
            let late = join_flight(execution, &app, &context, candidate.clone());
            assert!(first.ptr_eq(&late));
            drop(first);
            assert!(!harness.processor.execution.state.lock().flights.is_empty());
            assert!(!release.is_closed());

            // The last request to drop the flight cancels the processing and removes the entry.
            drop(late);
            assert!(harness.processor.execution.state.lock().flights.is_empty());
            assert!(release.is_closed());

            // A new request starts a new flight and processes the block again.
            let mut fresh = join_flight(execution, &app, &context, candidate);
            assert!(futures::poll!(&mut fresh).is_pending());
            fresh_started.await.expect("new processing must start");
            assert!(!harness.processor.execution.state.lock().flights.is_empty());
        });
    }

    #[rstest::rstest]
    #[case::uncontended(true, 0)]
    #[case::shared_success(true, 16)]
    #[case::shared_invalid_commitment(false, 16)]
    fn flight_shares_terminal_result(#[case] valid: bool, #[case] joiner_count: usize) {
        deterministic::Runner::timed(std::time::Duration::from_secs(5)).start(
            |context| async move {
                let harness = Harness::new(context.child("harness")).await;
                let genesis = Block::genesis();
                let (mut block, _) = harness.build_child(&genesis, View::new(1)).await;
                if !valid {
                    block.state_root = u64_to_digest(999);
                }
                let digest = block.digest();
                let candidate = digested(block);

                // Hold the processing started by the first request inside the application's
                // process call.
                let (gate, started, release) = apply_gate();
                let probe = ApplicationProbe::new(digest, [gate]);
                let mut app = harness.processor.app.clone();
                app.process_probe = Some(probe.clone());
                let execution = &harness.processor.execution;
                let mut first = Box::pin(process_shared(
                    execution,
                    &app,
                    &context,
                    candidate.clone(),
                ));
                select! {
                    result = &mut first => panic!("processing must reach the execution gate: {result:?}"),
                    result = started => result.expect("processing must start"),
                }

                // Polled requests and an unpolled one join the processing without another call.
                let mut joiners = Vec::new();
                for _ in 0..joiner_count {
                    let mut joiner =
                        Box::pin(process_shared(execution, &app, &context, candidate.clone()));
                    assert!(futures::poll!(&mut joiner).is_pending());
                    joiners.push(joiner);
                }
                let unpolled = (joiner_count != 0)
                    .then(|| join_flight(execution, &app, &context, candidate.clone()));
                assert_eq!(probe.calls(), 1);

                // Every request receives the result of the single call.
                release.send(()).expect("processing must remain held");

                let expected = if valid {
                    Ok(())
                } else {
                    Err(PrepareBatchesError::Invalid)
                };
                assert_eq!(first.await, expected);
                for result in futures::future::join_all(joiners).await {
                    assert_eq!(result, expected);
                }
                if let Some(joiner) = unpolled {
                    assert_eq!(joiner.await.map(drop), expected);
                }
                assert_eq!(probe.calls(), 1);
                assert!(harness.processor.execution.state.lock().flights.is_empty());

                // A cached success answers a later request without another call.
                if valid {
                    assert_eq!(
                        process_shared(execution, &app, &context, candidate).await,
                        Ok(()),
                    );
                    assert_eq!(probe.calls(), 1);
                }
            },
        );
    }

    /// Recoveries that need the same missing ancestor share its processing. The processing keeps
    /// running when the request that started it is dropped and answers every remaining request
    /// from one call.
    #[test]
    fn overlapping_rebuilds_share_processing_across_cancellation() {
        deterministic::Runner::timed(std::time::Duration::from_secs(5)).start(
            |context| async move {
                let mut harness = Harness::new(context.child("harness")).await;
                let genesis = Block::genesis();
                let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
                let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
                let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
                harness.processor.clear_pending();
                harness.provider.insert(genesis);

                // The gate holds block1's processing, and a second gate detects any repeated
                // processing of block1.
                let (gate, started, release) = apply_gate();
                let (duplicate_gate, mut duplicate_started, _duplicate_release) = apply_gate();
                let probe = ApplicationProbe::new(block1.digest(), [gate, duplicate_gate]);
                harness.processor.app.process_probe = Some(probe.clone());
                let execution = harness.processor.execution.clone();
                let app = harness.processor.app.clone();

                let mut first = Box::pin(execution.rebuild_pending(
                    &app,
                    &context,
                    harness.provider.source(&block2),
                    digested(block2.clone()),
                ));
                select! {
                    result = &mut first => panic!("first rebuild must reach the replay gate: {result:?}"),
                    result = started => result.expect("first replay must start"),
                }

                // Later rebuilds join block1's processing, so the duplicate gate stays unused.
                let mut second = Box::pin(execution.rebuild_pending(
                    &app,
                    &context,
                    harness.provider.source(&block2),
                    digested(block2.clone()),
                ));
                let mut third = Box::pin(execution.rebuild_pending(
                    &app,
                    &context,
                    harness.provider.source(&block3),
                    digested(block3),
                ));
                let mut fourth = Box::pin(execution.rebuild_pending(
                    &app,
                    &context,
                    harness.provider.source(&block2),
                    digested(block2),
                ));
                assert!(futures::poll!(&mut second).is_pending());
                assert!(futures::poll!(&mut third).is_pending());
                assert!(futures::poll!(&mut fourth).is_pending());
                assert!(futures::poll!(&mut duplicate_started).is_pending());
                assert_eq!(probe.calls(), 1);

                // Dropping requests, including the one that started the processing, leaves it
                // running for the rest.
                drop(fourth);
                drop(first);
                assert!(futures::poll!(&mut second).is_pending());
                assert!(futures::poll!(&mut third).is_pending());
                assert!(!release.is_closed());
                assert!(futures::poll!(&mut duplicate_started).is_pending());

                // Releasing the processing completes every remaining rebuild from one call.
                release.send(()).expect("shared processing must remain active");
                let (second_result, third_result) = select! {
                    result = &mut duplicate_started => {
                        result.expect("duplicate replay signal must remain available");
                        panic!("block1 must be processed once");
                    },
                    result = futures::future::join(second, third) => result,
                };
                assert_eq!(second_result, Ok(()));
                assert_eq!(third_result, Ok(()));
                assert_eq!(probe.calls(), 1);
                assert!(harness.processor.execution.state.lock().flights.is_empty());
            },
        );
    }

    #[test]
    fn execution_rebuild_pending_rejects_stale_ancestor_quickly() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();

            let mut chain = Vec::new();
            let mut parent = genesis;
            for view in 1..=5 {
                let block = harness.stage_pending_child(&parent, View::new(view)).await;
                assert!(harness.finalize(block.clone()).await);
                parent = block.clone();
                chain.push(block);
            }

            harness.processor.clear_pending();
            let stale = chain[1].clone(); // height 2, below anchor height 5
            let fetches_before = harness.provider.fetches();

            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    harness.provider.source(&stale),
                    digested(stale),
                )
                .await;
            assert_eq!(
                result,
                Err(PrepareBatchesError::Invalid),
                "stale ancestry should be rejected",
            );

            let fetches_after = harness.provider.fetches();
            assert_eq!(
                fetches_after.saturating_sub(fetches_before),
                0,
                "stale ancestry should be rejected before fetching its parent",
            );
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_sync_target_mismatch_before_caching() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();

            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            let mut block2 = harness.stage_pending_child(&block1, View::new(2)).await;
            harness.processor.clear_pending();

            block2.range = non_empty_range!(Location::new(1), Location::new(2));
            harness.provider.insert(block2.clone());

            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    harness.provider.source(&block2),
                    digested(block2.clone()),
                )
                .await;
            assert_eq!(
                result,
                Err(PrepareBatchesError::Invalid),
                "rebuild should reject a replayed batch whose sync target does not match the block",
            );
            assert!(
                !harness.processor.pending_contains(&block2.digest()),
                "rejected replay must not be inserted into the pending cache",
            );
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_height_gap_to_processed_anchor() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();

            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            let gap_height = Height::new(3);
            let gap_view = View::new(3);
            let batches = harness
                .processor
                .fork_batches(&block1.digest())
                .await
                .expect("branch anchor must be available");
            let merkleized = ExecutionApp::execute(gap_height, gap_view, batches).await;
            let gap_block = Block {
                context: consensus_context(block1.digest(), gap_view),
                parent: block1.digest(),
                height: gap_height,
                state_root: merkleized.root(),
                range: merkleized.target().range,
            };

            let provider = ScriptedSource::default();
            provider.push([Some(block1)]);

            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&gap_block),
                    digested(gap_block.clone()),
                )
                .await;

            assert_eq!(
                result,
                Err(PrepareBatchesError::Invalid),
                "rebuild must reject non-contiguous ancestry above the branch anchor",
            );
            assert!(
                !harness.processor.pending_contains(&gap_block.digest()),
                "height-gap block must not be cached as pending",
            );
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_wrong_parent_digest() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
            let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
            let mut wrong_parent = block2;
            wrong_parent.state_root = u64_to_digest(999);
            assert_ne!(wrong_parent.digest(), block3.parent());
            harness.processor.clear_pending();

            let provider = ScriptedSource::default();
            provider.push([Some(wrong_parent)]);
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&block3),
                    digested(block3.clone()),
                )
                .await;

            assert_eq!(result, Err(PrepareBatchesError::Invalid));
            assert_eq!(provider.fetches(), 1);
            assert!(!harness.processor.pending_contains(&block3.digest()));
        });
    }

    /// An unverified ancestor can claim any height, including `u64::MAX`, which has no
    /// successor. An ancestor whose height is not contiguous with the cursor is rejected.
    #[test]
    fn execution_rebuild_pending_rejects_parent_at_max_height() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
            let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
            let parent = Block {
                height: Height::new(u64::MAX),
                ..block2
            };
            let child = Block {
                context: consensus_context(parent.digest(), block3.context.round.view()),
                parent: parent.digest(),
                ..block3
            };
            harness.processor.clear_pending();

            let provider = ScriptedSource::default();
            provider.push([Some(parent)]);
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&child),
                    digested(child.clone()),
                )
                .await;

            assert_eq!(result, Err(PrepareBatchesError::Invalid));
            assert_eq!(provider.fetches(), 1);
            assert!(!harness.processor.pending_contains(&child.digest()));
        });
    }

    #[test]
    #[should_panic(expected = "received conflicting finalized block at anchor height")]
    fn execution_finalize_panics_on_conflicting_duplicate_height() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();

            let canonical = harness.stage_pending_child(&genesis, View::new(1)).await;
            let conflicting = harness.stage_pending_child(&genesis, View::new(2)).await;

            assert!(harness.finalize(canonical).await);

            let _ = harness.finalize(conflicting).await;
        });
    }

    /// Marshal delivers a finalized chain, so a block at the next height whose parent is not the
    /// branch anchor is a contract violation. Its commitments can still match the applied state,
    /// so finalization panics instead of applying it to a state it does not extend.
    #[test]
    #[should_panic(expected = "finalized block does not extend the applied tip")]
    fn execution_finalize_panics_on_unlinked_successor() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();

            // Finalize one of two siblings at height 1.
            let canonical = harness.stage_pending_child(&genesis, View::new(1)).await;
            let sibling = harness.stage_pending_child(&genesis, View::new(2)).await;
            assert!(harness.finalize(canonical.clone()).await);

            // Build a height 2 block on the canonical state, then point it at the sibling.
            let (child, _) = harness.build_child(&canonical, View::new(3)).await;
            let unlinked = Block {
                context: consensus_context(sibling.digest(), View::new(3)),
                parent: sibling.digest(),
                ..child
            };
            let _ = harness.finalize(unlinked).await;
        });
    }

    #[test]
    fn execution_finalize_identical_duplicate_returns_false() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let canonical = harness.stage_pending_child(&genesis, View::new(1)).await;

            assert!(harness.finalize(canonical.clone()).await);
            assert!(!harness.finalize(canonical).await);
            assert_eq!(harness.counter_value().await, Some(1));
        });
    }

    #[test]
    fn execution_finalization_persists_state_to_db() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;

            assert!(harness.finalize(block1).await);
            assert_eq!(harness.counter_value().await, Some(1));
            assert_eq!(
                harness
                    .reopen_view_at_height(context.child("reopen"), Height::new(1))
                    .await,
                Some(1),
                "height state should survive reopen after finalization",
            );
        });
    }

    #[test]
    fn execution_finalized_handoff_preserves_cached_and_reconstructed_captures() {
        deterministic::Runner::default().start(|context| async move {
            let (mut harness, observations) =
                Harness::new_with_finalized_observer(context).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(7)).await;
            let block2 = harness.stage_pending_child(&block1, View::new(11)).await;

            let cached_probe = ApplicationProbe::new(block1.digest(), []);
            harness.processor.app.process_probe = Some(cached_probe.clone());
            assert!(harness.finalize(block1).await);
            assert_eq!(
                cached_probe.calls(),
                0,
                "block1 should use its cached merkleized batch",
            );
            harness.processor.clear_pending();
            let reconstructed_probe = ApplicationProbe::new(block2.digest(), []);
            harness.processor.app.process_probe = Some(reconstructed_probe.clone());
            assert!(harness.finalize(block2).await);
            assert_eq!(
                reconstructed_probe.calls(),
                1,
                "block2 must be reconstructed through Application::process",
            );

            assert_eq!(
                observations.lock().as_slice(),
                [
                    FinalizedObservation {
                        captured: Captured {
                            prior_counter: None,
                            batch_counter: 1,
                            batch_view: 7,
                        },
                        post_counter: 1,
                        post_view: 7,
                    },
                    FinalizedObservation {
                        captured: Captured {
                            prior_counter: Some(1),
                            batch_counter: 2,
                            batch_view: 11,
                        },
                        post_counter: 2,
                        post_view: 11,
                    },
                ],
                "capture should see pre-apply state and finalized should receive the captured value after apply",
            );
        });
    }

    #[test]
    fn execution_duplicate_finalization_skips_hooks() {
        deterministic::Runner::default().start(|context| async move {
            let (mut harness, observations) = Harness::new_with_finalized_observer(context).await;
            let genesis = Block::genesis();
            let block = harness.stage_pending_child(&genesis, View::new(1)).await;

            assert!(harness.finalize(block.clone()).await);
            observations.lock().clear();
            assert!(!harness.finalize(block).await);

            assert!(observations.lock().is_empty());
        });
    }

    #[test]
    #[should_panic(expected = "finalize reconstruction must match block commitments")]
    fn execution_finalize_reconstruction_rejects_state_root_mismatch() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let mut block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            block1.state_root = u64_to_digest(999);
            harness.processor.clear_pending();

            let _ = harness.finalize(block1.clone()).await;
        });
    }

    #[test]
    fn execution_rebuild_pending_does_not_retry_closed_provider_forever() {
        deterministic::Runner::default().start(|context| async move {
            // Finalize block1 and leave block2 and block3 uncached.
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
            let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
            harness.processor.clear_pending();

            // The source reports block2 unavailable once and would deliver it if asked again.
            let provider = ScriptedSource::default();
            provider.push([None, Some(block2.clone())]);

            // Recovery stops at the first unavailable acquisition without asking again.
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&block3),
                    digested(block3),
                )
                .await;
            assert_eq!(result, Err(PrepareBatchesError::Incomplete));
            assert_eq!(provider.fetches(), 1, "a closed range must not be retried");
        });
    }

    /// Canceling a search removes only its own observations of a missing block.
    #[test]
    fn cancelling_replay_releases_its_sampled_positions() {
        deterministic::Runner::default().start(|context| async move {
            // The cached sibling makes both searches inspect the missing branch.
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let one = harness.stage_pending_child(&genesis, View::new(1)).await;
            let two = harness.stage_pending_child(&one, View::new(2)).await;
            let three = harness.stage_pending_child(&two, View::new(3)).await;
            harness.processor.clear_pending();
            harness.stage_pending_child(&genesis, View::new(4)).await;

            // Both searches finish before either range starts reading bodies.
            let execution = &harness.processor.execution;
            let blocks = harness.provider.source(&three);
            let search = async || {
                let mut watch = ReplayWatch::new(execution.state.clone());
                let path = execution
                    .prepare_replay::<TestVariant>(
                        harness.context_cell.as_present(),
                        &blocks,
                        digested(three.clone()),
                        true,
                        &mut watch,
                    )
                    .await
                    .unwrap();
                (watch, path)
            };
            let first = search().await;
            let second = search().await;

            // The surviving request keeps its subscription through the first cancellation.
            drop(first);
            assert_eq!(
                execution.state.lock().interests[&one.digest()]
                    .samples
                    .len(),
                1
            );
            drop(second);
            assert!(execution.state.lock().interests.is_empty());
        });
    }

    /// An acquisition can miss the wake at the exact height of a discarded child.
    #[test]
    fn replay_remembers_its_discarded_cursor_after_a_second_seal() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let (child, _) = harness.build_child(&genesis, View::new(1)).await;
            let child = digested(child);
            let execution = harness.processor.execution.clone();

            // Park on a body that the ancestry never supplies.
            let mut request =
                Box::pin(execution.acquire_missing::<()>(&child, std::future::pending()));
            assert!(futures::poll!(&mut request).is_pending());
            let cached = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert_eq!(cached.digest(), child.digest());

            // Only the child loses. Its parent is also the winner's parent.
            let winner = harness.stage_pending_child(&genesis, View::new(2)).await;
            let next = harness.stage_pending_child(&winner, View::new(3)).await;
            assert!(harness.finalize(winner).await);
            assert!(harness.finalize(next).await);

            // The known loss needs no historical lookup or second copy of the child.
            let outcome = futures::poll!(&mut request).map(|result| result.map(drop));
            assert_eq!(
                outcome,
                std::task::Poll::Ready(Err(PrepareBatchesError::Invalid))
            );
        });
    }

    /// A cooperative yield before the first fetch must not lose the parent's eviction.
    #[test]
    fn acquisition_tracks_its_parent_before_a_cooperative_yield() {
        deterministic::Runner::default().start(|context| async move {
            // The caller has block 3 but no body for its cached parent.
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let one = harness.stage_pending_child(&genesis, View::new(1)).await;
            let two = harness.stage_pending_child(&one, View::new(2)).await;
            let (three, _) = harness.build_child(&two, View::new(3)).await;
            let winner = harness.stage_pending_child(&genesis, View::new(4)).await;
            let execution = harness.processor.execution.clone();
            let child = digested(three);
            let mut request =
                std::pin::pin!(execution.acquire_missing::<()>(&child, std::future::pending(),));

            // Poll just the acquisition with no Tokio budget left. On this poll
            // select! can yield without visiting either branch.
            Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async {
                    while task::coop::has_budget_remaining() {
                        task::consume_budget().await;
                    }
                    assert!(futures::poll!(&mut request).is_pending());
                });

            // The competing first block evicts block 2 before the next poll.
            assert!(harness.finalize(winner).await);
            assert_eq!(
                futures::poll!(&mut request).map(|result| result.map(drop)),
                std::task::Poll::Ready(Err(PrepareBatchesError::Invalid)),
                "the discarded parent must decide the verification",
            );
        });
    }

    /// A parent can arrive after its removal but before the new anchor is ready.
    #[test]
    fn replay_remembers_a_parent_discarded_during_the_fetch() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let one = harness.stage_pending_child(&genesis, View::new(1)).await;
            let two = harness.stage_pending_child(&one, View::new(2)).await;
            let three = harness.stage_pending_child(&two, View::new(3)).await;
            let (four, _) = harness.build_child(&three, View::new(4)).await;
            let (winner, _) = harness.build_child(&genesis, View::new(5)).await;

            // Two acquisitions name the same parent. Cancellation leaves the other
            // registered through the choice of a competing branch.
            let (send, gate) = oneshot::channel();
            let four = digested(four);
            let execution = harness.processor.execution.clone();
            let mut walk = Box::pin(execution.acquire_missing(&four, async {
                gate.await.unwrap();
                Ok(())
            }));
            assert!(futures::poll!(&mut walk).is_pending());
            let mut other =
                Box::pin(execution.acquire_missing::<()>(&four, std::future::pending()));
            assert!(futures::poll!(&mut other).is_pending());
            drop(other);
            assert_eq!(execution.state.lock().interests.len(), 2);

            // Select a competing first block. Its reconstruction holds the anchor at genesis.
            let (gate, started, release) = apply_gate();
            harness.processor.app.process_probe =
                Some(ApplicationProbe::new(winner.digest(), [gate]));
            let mut finalize = Box::pin(harness.finalize(winner));
            select! {
                _ = &mut finalize => panic!("the winner must wait for reconstruction"),
                result = started => result.unwrap(),
            }

            // Offer block 3 to the surviving walk before the winner seals.
            send.send(()).unwrap();
            let mut result = futures::poll!(&mut walk);
            release.send(()).unwrap();
            assert!(finalize.await);
            if result.is_pending() {
                result = futures::poll!(&mut walk);
            }
            assert!(
                matches!(
                    result,
                    std::task::Poll::Ready(Err(PrepareBatchesError::Invalid))
                ),
                "discarding block 3 must decide the walk without block 2"
            );
            assert!(execution.state.lock().interests.is_empty());
        });
    }

    /// A child that skips a height cannot extend the block its parent digest names.
    #[rstest::rstest]
    // The parent remains cached when its own parent finalizes.
    #[case::cached(1, 4)]
    // The cached parent becomes the anchor.
    #[case::selected(2, 4)]
    // The verifier misses the wake at every height through the child.
    #[case::historical(5, 4)]
    // A child at the next height still needs its parent body.
    #[case::adjacent(2, 3)]
    fn named_parent_fixes_child_height(#[case] through: u64, #[case] height: u64) {
        deterministic::Runner::default().start(|context| async move {
            // The checked view names block 2. The body can claim the wrong height.
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let one = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (two, _) = harness.build_child(&one, View::new(2)).await;
            let child = digested(Block {
                context: consensus_context(two.digest(), View::new(3)),
                parent: two.digest(),
                height: Height::new(height),
                ..genesis
            });

            // The caller gets only the child. A second request supplies its parent.
            let execution = harness.processor.execution.clone();
            let mut request =
                Box::pin(execution.acquire_missing::<()>(&child, std::future::pending()));
            assert!(futures::poll!(&mut request).is_pending());
            let mut tip = harness.stage_pending_child(&one, View::new(2)).await;
            assert_eq!(tip.digest(), two.digest());

            // Block 2 may stay cached, win or become historical before the next poll.
            assert!(harness.finalize(one).await);
            for h in 2..=through {
                if h > 2 {
                    tip = harness.stage_pending_child(&tip, View::new(h)).await;
                }
                assert!(harness.finalize(tip.clone()).await);
            }

            // A matching link alone cannot establish the child's validity.
            let outcome = futures::poll!(&mut request);
            if height == 3 {
                assert!(matches!(
                    outcome,
                    std::task::Poll::Ready(Err(PrepareBatchesError::Stale))
                ));
            } else {
                assert!(matches!(
                    outcome,
                    std::task::Poll::Ready(Err(PrepareBatchesError::Invalid))
                ));
            }
        });
    }

    /// Processing a missing parent reveals its height and round even if the caller leaves.
    #[rstest::rstest]
    // The parent is still processing on its winning base in the same round.
    #[case::stale_round(true, 3, false)]
    // Processing ends before the base wins.
    #[case::cancelled_round(true, 3, true)]
    // The processing parent is one height too low.
    #[case::height_gap(false, 4, false)]
    // The height gap survives cancellation of the processing call.
    #[case::cancelled_gap(false, 4, true)]
    // Cancellation on its own cannot rule out a valid link.
    #[case::eligible(false, 3, true)]
    fn parent_processing_identifies_a_conflict(
        #[case] stale: bool,
        #[case] height: u64,
        #[case] cancelled: bool,
    ) {
        deterministic::Runner::default().start(|context| async move {
            // The consensus context names a valid block 2. The unchecked
            // body can name a different block at the same height.
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let one = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (valid, _) = harness.build_child(&one, View::new(2)).await;
            let mut two = valid.clone();
            if stale {
                two.context = consensus_context(genesis.digest(), View::new(1));
            }
            let child = digested(Block {
                context: consensus_context(valid.digest(), View::new(3)),
                parent: two.digest(),
                height: Height::new(height),
                ..genesis
            });

            // The first caller has only the child. Another caller supplies
            // block 2 and starts processing it on block 1.
            let execution = harness.processor.execution.clone();
            let mut request =
                Box::pin(execution.acquire_missing::<()>(&child, std::future::pending()));
            assert!(futures::poll!(&mut request).is_pending());
            let (gate, started, release) = apply_gate();
            let mut app = harness.processor.app.clone();
            app.process_probe = Some(ApplicationProbe::new(two.digest(), [gate]));
            let mut flight = join_flight(
                &execution,
                &app,
                harness.context_cell.as_present(),
                digested(two),
            );
            select! {
                _ = &mut flight => panic!("the parent must still be processing"),
                result = started => result.unwrap(),
            }
            let held = (!cancelled).then_some(flight);
            if height == 3 {
                assert!(futures::poll!(&mut request).is_pending());
            }

            // Block 1 wins. Its child must have a later round and be at height 2.
            assert!(harness.finalize(one).await);
            let outcome = futures::poll!(&mut request);
            if stale || height != 3 {
                assert!(
                    matches!(
                        outcome,
                        std::task::Poll::Ready(Err(PrepareBatchesError::Invalid))
                    ),
                    "the known parent must rule out this child"
                );
            } else {
                assert!(matches!(
                    outcome,
                    std::task::Poll::Ready(Err(PrepareBatchesError::Stale))
                ));
            }
            drop((held, release));
        });
    }

    /// A hostile body can point to a parent outside its consensus context.
    /// That parent's higher round cannot keep a stale child waiting.
    #[test]
    fn replay_remembers_the_round_of_an_unchecked_child() {
        deterministic::Runner::default().start(|context| async move {
            // The context names genesis, but the body names the block at height 3.
            //
            //     height     1         2          3          4
            //     view                 ?          3 <------- 1  held for replay
            //                1       missing
            //              winner
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let missing = u64_to_digest(2);
            let three = Block {
                context: consensus_context(missing, View::new(3)),
                parent: missing,
                height: Height::new(3),
                ..genesis.clone()
            };
            let four = Block {
                context: consensus_context(genesis.digest(), View::new(1)),
                parent: three.digest(),
                height: Height::new(4),
                ..genesis.clone()
            };

            // Recovery cannot start without the missing prefix. Its target still
            // constrains the earliest round on the branch.
            let execution = harness.processor.execution.clone();
            let four = digested(four);
            let mut walk = Box::pin(execution.acquire_missing::<()>(&four, std::future::pending()));
            assert!(futures::poll!(&mut walk).is_pending());

            // View 1 is decided. The body at height 2 is still unavailable.
            let (winner, _) = harness.build_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(winner).await);
            assert!(
                matches!(
                    futures::poll!(&mut walk),
                    std::task::Poll::Ready(Err(PrepareBatchesError::Invalid))
                ),
                "block 4's round must rule out this branch",
            );
        });
    }

    /// A ready fetch cannot make the walk step below its new anchor.
    #[rstest::rstest]
    #[case::at_cursor(false)]
    #[case::past_cursor(true)]
    fn replay_walk_compares_its_cursor_to_the_new_anchor(#[case] overtaken: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let parent = harness.stage_pending_child(&genesis, View::new(1)).await;
            let (target, _) = harness.build_child(&parent, View::new(2)).await;
            harness.provider.insert(genesis.clone());
            harness.provider.insert(target.clone());
            harness
                .processor
                .execution
                .state
                .lock()
                .pending
                .remove(&parent.digest());

            // Delay the read until the anchor reaches the parent or the target itself.
            let (release, gate) = oneshot::channel();
            let execution = harness.processor.execution.clone();
            let target = digested(target);
            let mut walk = Box::pin(execution.acquire_missing(&target, async {
                gate.await.unwrap();
                Ok(())
            }));
            assert!(futures::poll!(&mut walk).is_pending());
            assert!(harness.finalize(parent.clone()).await);
            if overtaken {
                assert!(harness.finalize(target.inner().clone()).await);
            }
            release.send(()).unwrap();

            // Only a request still above the anchor needs to recompute its path.
            if overtaken {
                assert_eq!(walk.await, Ok(None));

                // A fresh acquisition at the anchor also needs no replay.
                let fresh = execution.acquire_missing(
                    &target,
                    std::future::pending::<Result<(), PrepareBatchesError>>(),
                );
                assert_eq!(fresh.await, Ok(None));
                return;
            }
            assert_eq!(walk.await, Err(PrepareBatchesError::Stale));
            let selected = harness.provider.source(target.inner());
            let mut path = execution
                .prepare_replay::<TestVariant>(
                    harness.context_cell.as_present(),
                    &selected,
                    target.clone(),
                    false,
                    &mut ReplayWatch::new(execution.state.clone()),
                )
                .await
                .unwrap();
            assert_eq!(
                path.take(&selected).unwrap().unwrap().0.digest(),
                target.digest()
            );
            assert!(path.exhausted());
        });
    }

    /// A `prepare` or `propose` that returns [`ExecutionError::Stale`] ends its build as stale,
    /// which the request handler answers by declining.
    #[rstest::rstest]
    #[case::prepare(true)]
    #[case::propose(false)]
    fn stale_build_is_stale(#[case] handoff: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.app.failure = Some(|| ExecutionError::Stale);
            let built = harness
                .build(&Block::genesis(), View::new(1), handoff)
                .await;
            assert!(matches!(built, Err(PrepareBatchesError::Stale)));
        });
    }

    /// A build that finds the databases closed ends as closed, which leaves its request
    /// without an answer.
    #[rstest::rstest]
    #[case::prepare(true)]
    #[case::propose(false)]
    fn closed_build_is_closed(#[case] handoff: bool) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.app.failure = Some(|| ExecutionError::Closed);
            let built = harness
                .build(&Block::genesis(), View::new(1), handoff)
                .await;
            assert!(matches!(built, Err(PrepareBatchesError::Closed)));
        });
    }

    /// Invalid input rejects the candidate. Closing storage ends the request without a vote.
    #[rstest::rstest]
    #[case::closed(|| ExecutionError::Closed, PrepareBatchesError::Closed)]
    #[case::invalid(|| ExecutionError::Invalid("floor regressed".into()), PrepareBatchesError::Invalid)]
    fn candidate_error_never_caches_state(
        #[case] failure: fn() -> ExecutionError,
        #[case] expected: PrepareBatchesError,
    ) {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let digest = block.digest();
            harness.processor.app.failure = Some(failure);
            let flight = join_flight(
                &harness.processor.execution,
                &harness.processor.app,
                harness.context_cell.as_present(),
                digested(block),
            );
            assert_eq!(flight.await.map(drop), Err(expected));
            assert!(!harness.processor.pending_contains(&digest));
        });
    }

    #[test]
    fn interrupted_winner_is_not_reconstructed() {
        deterministic::Runner::default().start(|context| async move {
            // The winning candidate is still processing when its finalization arrives.
            let mut harness = Harness::new(context).await;
            let genesis = Block::genesis();
            let (block, _) = harness.build_child(&genesis, View::new(1)).await;
            let mut candidate = harness.processor.app.clone();
            candidate.failure = Some(|| ExecutionError::Closed);
            let flight = join_flight(
                &harness.processor.execution,
                &candidate,
                harness.context_cell.as_present(),
                digested(block.clone()),
            );

            // A separate reconstruction would succeed and advance the anchor.
            let result = harness
                .processor
                .finalize(
                    harness.context_cell.as_present(),
                    harness.provider.finalized_blocks(&digested(block.clone())),
                    &digested(block),
                    true,
                )
                .await;
            assert!(result.is_err());
            assert_eq!(flight.await.map(drop), Err(PrepareBatchesError::Closed));
            assert_eq!(harness.processor.branch_anchor().height, Height::zero());
        });
    }

    /// A built block that the cache refuses, here because its round is not after the branch
    /// anchor's, ends its build as stale.
    #[test]
    fn build_refused_by_the_cache_is_stale() {
        deterministic::Runner::default().start(|context| async move {
            // The anchor is at view 5.
            let mut harness = Harness::new(context).await;
            let anchor = harness
                .stage_pending_child(&Block::genesis(), View::new(5))
                .await;
            assert!(harness.finalize(anchor.clone()).await);

            // A build on the anchor at view 3 forks and executes, but its state is not cached.
            let built = harness.build(&anchor, View::new(3), false).await;
            assert!(matches!(built, Err(PrepareBatchesError::Stale)));
            assert_eq!(
                harness.processor.execution.state.lock().speculative_len(),
                0
            );
        });
    }

    /// A built block is answered with its digest, and its state is cached.
    #[test]
    fn build_caches_its_block() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            let built = harness.build(&Block::genesis(), View::new(1), false).await;
            let Ok(Handoff::Vote(block)) = built else {
                panic!("the build must yield a block");
            };
            assert_eq!(block.parent(), Block::genesis().digest());
            assert!(harness.processor.pending_contains(&block.digest()));
        });
    }

    /// A built block that does not name the parent it was built on panics.
    #[test]
    #[should_panic(expected = "proposed block must build on the parent it was given")]
    fn build_on_another_parent_panics() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.app.misbuild = Some(Misbuild::Parent);
            let _ = harness.build(&Block::genesis(), View::new(1), false).await;
        });
    }

    /// A built block that does not carry the round it was requested for panics.
    #[test]
    #[should_panic(expected = "proposed block must carry the round it was requested for")]
    fn build_for_another_round_panics() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.app.misbuild = Some(Misbuild::Round);
            let _ = harness.build(&Block::genesis(), View::new(1), false).await;
        });
    }

    /// A panic in the application's build reaches the runtime.
    #[test]
    #[should_panic(expected = "injected build panic")]
    fn build_panic_propagates() {
        deterministic::Runner::default().start(|context| async move {
            let mut harness = Harness::new(context).await;
            harness.processor.app.misbuild = Some(Misbuild::Panic);
            let _ = harness.build(&Block::genesis(), View::new(1), false).await;
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_target_at_branch_anchor_height() {
        deterministic::Runner::default().start(|context| async move {
            // Finalize block1.
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);

            // The target is valid on block1's state but declares block1's height.
            let (target, _) = harness
                .build_at(&block1, block1.height(), View::new(2))
                .await;
            let provider = ScriptedSource::default();

            // Recovery rejects the target without acquiring or processing a block.
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&target),
                    digested(target.clone()),
                )
                .await;
            assert_eq!(result, Err(PrepareBatchesError::Invalid));
            assert_eq!(provider.fetches(), 0);
            assert!(!harness.processor.pending_contains(&target.digest()));
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_height_gap_to_cached_ancestor() {
        deterministic::Runner::default().start(|context| async move {
            // Finalize block1 and cache block2.
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let block2 = harness.stage_pending_child(&block1, View::new(2)).await;

            // The gap block names block2 and declares a height two above it. The source selects
            // the gap block's parent directly below it, as a history that assigns heights by
            // position does.
            let (gap_block, _) = harness
                .build_at(&block2, Height::new(4), View::new(3))
                .await;
            let provider = ScriptedSource::default();

            // The search finds block2 cached at another height than the one selected for it.
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&gap_block),
                    digested(gap_block.clone()),
                )
                .await;
            assert_eq!(result, Err(PrepareBatchesError::Invalid));
            assert_eq!(provider.fetches(), 0);
            assert!(!harness.processor.pending_contains(&gap_block.digest()));
        });
    }

    #[test]
    fn execution_rebuild_pending_rejects_ancestor_off_branch_anchor() {
        deterministic::Runner::default().start(|context| async move {
            // Finalize block1 and cache one child of it.
            let mut harness = Harness::new(context.child("harness")).await;
            let genesis = Block::genesis();
            let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
            assert!(harness.finalize(block1.clone()).await);
            let cached = harness.stage_pending_child(&block1, View::new(2)).await;

            // The ancestor declares the first height above the branch anchor and names the
            // cached block, on whose state it is valid. The target extends the ancestor.
            let (ancestor, _) = harness
                .build_at(&cached, Height::new(2), View::new(3))
                .await;
            let target = Block {
                context: consensus_context(ancestor.digest(), View::new(4)),
                parent: ancestor.digest(),
                height: Height::new(3),
                ..ancestor.clone()
            };

            // The source serves the ancestor and selects no digest at the anchor's height, so
            // the range cannot check the ancestor's parent.
            let provider = ScriptedSource::default();
            provider.push([Some(ancestor.clone())]);

            // Recovery starts above the branch anchor and stops at the acquired ancestor.
            let result = harness
                .processor
                .rebuild_pending(
                    harness.context_cell.as_present(),
                    provider.source(&target),
                    digested(target.clone()),
                )
                .await;
            assert_eq!(result, Err(PrepareBatchesError::Invalid));
            assert_eq!(provider.fetches(), 1);
            assert!(!harness.processor.pending_contains(&ancestor.digest()));
            assert!(!harness.processor.pending_contains(&target.digest()));
        });
    }

    #[test]
    fn execution_rebuild_pending_starts_above_anchor_when_source_selects_no_digest() {
        deterministic::Runner::timed(std::time::Duration::from_secs(5)).start(
            |context| async move {
                // Finalize block1 and leave block2 through block4 uncached.
                let mut harness = Harness::new(context.child("harness")).await;
                let genesis = Block::genesis();
                let block1 = harness.stage_pending_child(&genesis, View::new(1)).await;
                assert!(harness.finalize(block1.clone()).await);
                let block2 = harness.stage_pending_child(&block1, View::new(2)).await;
                let block3 = harness.stage_pending_child(&block2, View::new(3)).await;
                let block4 = harness.stage_pending_child(&block3, View::new(4)).await;
                harness.processor.clear_pending();

                // A cached state on another branch keeps the search looking for cached
                // ancestors of the target.
                harness.stage_pending_child(&block1, View::new(5)).await;

                // The source serves block2 and block3 and selects no digest below the target's
                // parent, so the search cannot learn the digest it misses and recovery starts
                // above the branch anchor.
                let provider = ScriptedSource::default();
                provider.push([Some(block2.clone()), Some(block3.clone())]);

                // Recovery acquires block2 and block3 once each and caches every block through
                // the target.
                let result = harness
                    .processor
                    .rebuild_pending(
                        harness.context_cell.as_present(),
                        provider.source(&block4),
                        digested(block4.clone()),
                    )
                    .await;
                assert_eq!(result, Ok(()));
                for block in [&block2, &block3, &block4] {
                    assert!(harness.processor.pending_contains(&block.digest()));
                }
                assert_eq!(provider.fetches(), 2);
            },
        );
    }
}
