//! Speculative and finalized QMDB state for applications built on consensus.
//!
//! An [`Application`] executes blocks against database batches. [`Stateful`] keeps speculative
//! state in memory, persists finalized state, and supports bootstrapping through peer state sync.
//! Its [`Mailbox`] implements the consensus [`Application`](commonware_consensus::Application)
//! and receives finalized blocks from marshal as a [`Reporter`](commonware_consensus::Reporter).
//!
//! # Overview
//!
//! Upon `prepare`, `propose`, or `verify` of a block with parent `p`:
//!
//! * Fork batches from the pending state of `p`, or from the databases if `p` is the applied tip.
//!   Recover missing parent state through [lazy recovery](#lazy-recovery).
//! * Call [`Application::prepare`] or [`Application::propose`] with those batches, or verify the
//!   block by processing it on them with [`Application::process`].
//! * Keep the result as pending state if it matches the block's
//!   [`sync_targets`](Application::sync_targets). A mismatched proposal panics. A verification
//!   votes `false` if [`Application::process`] rejects the block or its result does not match.
//!
//! Requests for the same block share one call to [`Application::process`]. The call runs
//! until it finishes, the actor stops, or the last interested request or finalization leaves.
//! A successful result answers later verifications while its state is cached. A failed call
//! leaves no cached state.
//!
//! Batches are forked, and missing parent state recovered, before [`Application::prepare`] is
//! called, even when it keeps its default decline.
//!
//! When the actor begins finalizing block `b` it selects the winning branch.
//!
//! ```text
//! select b --> discard competing state --> join processing of b, if any
//!                                                      |
//!          use the cached result or reconstruct b <-----+
//!                             |
//!                             v
//!          capture --> apply --> finalized hook + durable state --> acknowledge
//! ```
//!
//! A request on a known losing branch cannot publish its result, even if the winner is
//! still being reconstructed. A queued finalization has no effect until the actor begins it.
//!
//! The [`db`] traits group one or more databases into a [`db::DatabaseSet`]. [`db::p2p`] fetches
//! and serves state sync operations, and [`probe`] discovers a recent finalization to sync from.
//!
//! # Startup
//!
//! 1. Load a [`SyncPlan`] with [`SyncPlan::init`].
//! 2. If [`SyncPlan::should_sync`] returns `true`, select a finalized floor and persist it with
//!    [`SyncPlan::set_floor`].
//! 3. Start marshal from [`SyncPlan::marshal_start`] and pass the same plan to [`Stateful`] as
//!    [`Config::plan`].
//!
//! With a persisted floor, [`Stateful`] runs [state sync](#state-sync). Otherwise, it opens the
//! databases at the later of the recorded completion block and the block backing marshal's
//! processed position (genesis on a new node), rewinding databases that are ahead.
//!
//! Completion is recorded after state sync or recovery. Subsequent starts recover the databases
//! without peer state sync.
//!
//! # State Sync
//!
//! State sync verifies untrusted peer data against the targets committed by a finalized block.
//! It starts from the persisted floor, or from the block backing marshal's processed position if
//! marshal has passed that floor. While syncing, [`Stateful`] rejects proposals and defers
//! verifications.
//!
//! Upon finalization of block `b` while syncing:
//!
//! * Retain `b` with its marshal acknowledgement.
//! * When marshal's pending acknowledgement window fills, record the newest retained block as
//!   the sync target and acknowledge the retained blocks.
//!
//! Each QMDB target specifies a range of operations. The joiner needs the Merkle hashes
//! that summarize the operations before that range. A boundary proof authenticates those
//! hashes. Suppose the next target starts at operation 10 instead of 5.
//!
//! ```text
//! hashes at 5 + operations 5 through 9  -> compute hashes at 10 locally
//! missing hashes or operations          -> request a boundary proof at 10
//! ```
//!
//! If the boundary keeps moving before the proof arrives, sync can stall even when the
//! joiner keeps up with new operations. To finish, it must reach the latest recorded
//! target before the next update replaces it. Peers must retain enough history to
//! answer its requests. See [`PruneConfig::retained_qmdb_blocks`].
//!
//! Once state sync converges at anchor `a`, the actor publishes that state for serving.
//! It acknowledges retained blocks through `a` without running application hooks, then
//! applies any remaining blocks in height order. It publishes this suffix when it starts
//! the covering barrier. Acknowledgements for the suffix and the completion record wait
//! for durability.
//!
//! The persisted floor lets an interrupted sync resume after a crash, even when state sync is
//! not requested on restart. A newer selection may advance the floor but cannot move it backward.
//!
//! # Persistence
//!
//! Pending state is held only in memory. Database state and state sync metadata are persisted.
//! Outside state sync, marshal acknowledgements never advance beyond durable database
//! state. Recovery replays blocks above the recovery point, so application hooks may run again
//! (see [`Application::finalized`]). An interrupted database barrier leaves its blocks unacknowledged.
//!
//! Marshal must deliver every finalized block above the applied tip in height order. Redelivered
//! blocks are acknowledged without repeating their effects. Blocks above the tip must have the
//! next height and name the tip as their parent, or [`Stateful`] panics. A conflicting block at
//! the tip's height also panics. Only the startup floor may skip heights, so advancing a live
//! marshal floor must not skip unapplied blocks.
//!
//! # Lazy Recovery
//!
//! When a parent has no pending or applied state, [`Stateful`] searches the commitments of the
//! selected branch for the nearest cached state and recovers from there, or from the applied
//! state when it finds none. The search also stops where the branch supplies no commitment
//! because the history below is finalized, and recovery then starts from the applied state. It
//! reads the blocks above its start in forward order, including any whose state is already
//! cached, and processes those without a cached state with [`Application::process`] as
//! [`Finality::Candidate`] blocks. Each recovered state is retained once its processing
//! completes, even if the request is later canceled, and it answers the block's own
//! verification.
//!
//! Recovery processes one block at a time. If finalization overtakes replay, the request checks its
//! path against the new anchor. A conflict rules the branch out. Verification can compare older
//! blocks with canonical history. A proposal on an older parent declines.
//!
//! After recovery, a proposal builds on an application clone in its own task. Finalizing its parent
//! preserves the build. If the branch loses, storage can reject stale batches. The actor also
//! checks the parent digest because sibling blocks can produce identical state.
//!
//! Finalization joins processing of its own block. Other work can delay a mutation while it holds a
//! read guard for a storage call, such as merkleization. Pruning removes history below a durable
//! target that descendants of the finalized tip can safely discard.
//!
//! [`Application::process`] may receive uncertified ancestors and must reject any that are
//! permanently invalid.
//!
//! # Failures
//!
//! [`Stateful`] panics if a proposal violates the parent, round or state requirements of
//! [`Application::propose`]. It also panics if a finalized block skips a height, names the wrong
//! parent, conflicts with the tip at the same height or fails to reproduce its committed state.
//!
//! State sync, storage and metadata failures are fatal, as is a missing block during local
//! recovery. If marshal stops before confirming a state sync floor, the actor exits with the plan
//! still in progress. See [database failures](db#failures).
//!
//! # Compatibility
//!
//! [`Stateful`] supports [`Deferred`] and [`coding::Marshaled`]. [`Inline`] is incompatible
//! because it does not verify the embedded context within the [`CertifiableBlock`].
//!
//! [`Deferred`]: commonware_consensus::simplex::marshal::standard::Deferred
//! [`Inline`]: commonware_consensus::simplex::marshal::standard::Inline
//! [`coding::Marshaled`]: commonware_consensus::simplex::marshal::coding::Marshaled

use commonware_codec::Read;
use commonware_consensus::{
    CertifiableBlock, Epochable, Handoff, Viewable,
    simplex::marshal::blocks::{Ancestry, Blocks},
    types::Epoch,
};
use commonware_cryptography::{
    Digested,
    certificate::{ScopeCfg, Verifier},
};
use commonware_storage::{Error as _, merkle::Family, qmdb};
use commonware_utils::BoxedError;
use db::DatabaseSet;
use std::future::Future;
use thiserror::Error;

mod actor;
pub use actor::{Config, Mailbox, PruneConfig, Stateful, SyncPlan};

pub mod db;
pub mod probe;

#[cfg(test)]
pub(crate) mod tests;

/// Why an [`Application`] call failed to execute a block.
///
/// [`Closed`](Self::Closed) interrupts finalized reconstruction. Every other reconstruction error
/// is fatal, even during shutdown. The table covers [`process`](Application::process) on
/// candidates and [`prepare`](Application::prepare) or [`propose`](Application::propose) on proposals.
///
/// | Error | Candidate | Proposal |
/// | --- | --- | --- |
/// | [`Stale`](Self::Stale) | Reject the discarded branch | Decline |
/// | [`Invalid`](Self::Invalid) | Same as [`None`] | Decline |
/// | [`Closed`](Self::Closed) | Leave unanswered | Leave unanswered |
/// | [`Fatal`](Self::Fatal) | Panic | Panic |
#[derive(Debug, Error)]
pub enum ExecutionError {
    /// The batch's ancestry no longer supports the read or seal. A competing finalization can
    /// invalidate the chain. Dropping an unapplied ancestor can also prevent a descendant from
    /// sealing.
    #[error("stale execution: batch ancestry is no longer available")]
    Stale,

    /// The database closed (see [`db::Closed`]) or the runtime interrupted a storage call.
    #[error("storage operation interrupted")]
    Closed,

    /// The block's execution is invalid for its inputs, for example because it declares an
    /// inactivity floor that regresses or passes its commit, reads below its chain's floor, or
    /// reads a location past the end of its batch.
    #[error("invalid execution: {0}")]
    Invalid(String),

    /// Any other storage failure.
    #[error("storage failure: {0}")]
    Fatal(#[source] BoxedError),
}

impl From<db::Closed> for ExecutionError {
    fn from(_: db::Closed) -> Self {
        Self::Closed
    }
}

impl<F: Family> From<db::qmdb::BatchError<F>> for ExecutionError {
    fn from(err: db::qmdb::BatchError<F>) -> Self {
        match err {
            db::qmdb::BatchError::Closed(closed) => closed.into(),
            db::qmdb::BatchError::Database(err) => err.into(),
        }
    }
}

impl<F: Family> From<qmdb::Error<F>> for ExecutionError {
    fn from(err: qmdb::Error<F>) -> Self {
        match err {
            qmdb::Error::StaleRead | qmdb::Error::StaleBatch => Self::Stale,
            qmdb::Error::FloorRegressed(..)
            | qmdb::Error::FloorBeyondCommit(..)
            | qmdb::Error::BelowInactivityFloor(_)
            | qmdb::Error::LocationOutOfBounds(..)
            | qmdb::Error::LocationOutOfOrder(..) => Self::Invalid(err.to_string()),
            err if err.is_closed_or_aborted() => Self::Closed,
            err => Self::Fatal(Box::new(err)),
        }
    }
}

/// The output of a successful [`Application::prepare`] or [`Application::propose`] call.
pub struct Proposed<A: Application<E>, E> {
    /// The block built by the application.
    pub block: A::Block,

    /// The merkleized database batches produced during execution.
    pub merkleized: <A::Databases as DatabaseSet<E>>::Merkleized,
}

/// Whether [`Application::process`] may rely on the block's finalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finality {
    /// The block is not known to be finalized, so it must pass every validity check.
    Candidate,
    /// The network finalized the block, so honest voters already accepted it as a candidate.
    Finalized,
}

/// Per-proposal input passed to [`Application::prepare`] and [`Application::propose`].
pub struct Input<Upstream, Provider> {
    /// Input passed to [`Stateful`] by its caller.
    pub upstream: Upstream,

    /// A clone of [`Config::provider`].
    pub provider: Provider,
}

/// A deterministic state machine whose storage is managed by [`Stateful`].
///
/// Implementors execute blocks against [`DatabaseSet::Unmerkleized`] batches and return
/// [`DatabaseSet::Merkleized`] batches (see the [module docs](crate::stateful)).
///
/// Methods may run concurrently on different clones. Given the same inputs and database state,
/// every clone must produce the same state transition. Mutable state that affects execution
/// must live in the supplied database batches.
///
/// Returned state must support descendants before its block is applied, including during
/// [`capture`](Self::capture). [`Stateful`] retains the batches it receives. If a call
/// seals additional intermediate QMDB batches, keep those alive while descendants can
/// still need them for [merkleization](commonware_storage::qmdb#batch-validity).
///
/// [`Stateful`] keeps one instance for [`capture`](Self::capture), [`finalized`](Self::finalized)
/// and [`process`](Self::process) with [`Finality::Finalized`]. Each [`prepare`](Self::prepare),
/// [`propose`](Self::propose) and [`Finality::Candidate`] processing call gets its own clone for
/// the duration of the call.
///
/// The actor takes the template for these clones when processing starts, after any state sync
/// handoff. Later changes to instance fields stay local. Share data such as a mempool cursor
/// through an [`Arc`](std::sync::Arc), the [`Provider`](Self::Provider) or the databases.
pub trait Application<E>: Clone + Send + 'static {
    /// The verifier of consensus certificates, shared with the marshal supplied through
    /// [`Config::marshal`](crate::stateful::Config::marshal).
    type Verifier: Verifier<Certificate: Read<Cfg: ScopeCfg<Epoch>>>;

    /// Consensus metadata for a block (for example its proposer, epoch, and view).
    type Context: Clone + Epochable + Viewable + Send;

    /// The block type produced by the application.
    type Block: CertifiableBlock<Context = Self::Context>;

    /// The set of databases managed on behalf of this application.
    type Databases: DatabaseSet<E>;

    /// Owned data captured from a finalized block's state before it is applied.
    ///
    /// Applications with nothing to capture use `()`.
    type Captured: Send;

    /// The provider supplied through [`Config::provider`](crate::stateful::Config::provider).
    ///
    /// Supplies data for proposals, such as transactions from a mempool. Must be cheap to clone.
    type Provider: Send + Clone;

    /// Per-proposal input from the caller of [`Stateful`], passed to [`prepare`](Self::prepare)
    /// and [`propose`](Self::propose) with the [`Provider`](Self::Provider) as an [`Input`].
    ///
    /// Use `()` when callers supply no input.
    type Input: Send;

    /// Returns the per-database sync targets that `block` commits to.
    ///
    /// These targets bind execution, recovery, and state sync to the block's committed state.
    /// State sync trusts the targets and verifies untrusted peer data against them.
    fn sync_targets(block: &Self::Block) -> <Self::Databases as DatabaseSet<E>>::SyncTargets;

    /// Returns the block used to initialize the consensus engine in the first epoch.
    fn genesis(&mut self) -> impl Future<Output = Self::Block> + Send;

    /// Builds a block on top of the provided parent ancestry before the parent certifies, or
    /// declines with [`Handoff::Wait`].
    ///
    /// Follow the block, state, concurrency and cancellation rules of [`propose`](Self::propose).
    /// The actor forwards [`Handoff::Vote`] or [`Handoff::Stage`] after caching the result. It
    /// declines if the parent lost its branch. See [`commonware_consensus::Application::prepare`]
    /// for the trust an early vote places in the outgoing leader. The default declines.
    ///
    /// # Panics
    ///
    /// [`Stateful`] panics on a returned block as it does for [`propose`](Self::propose).
    fn prepare(
        &mut self,
        _context: (E, Self::Context),
        _ancestry: Ancestry<Self::Block>,
        _batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        _input: Input<Self::Input, Self::Provider>,
    ) -> impl Future<Output = Result<Handoff<Proposed<Self, E>>, ExecutionError>> + Send {
        async { Ok(Handoff::Wait) }
    }

    /// Builds a block on top of the provided parent ancestry.
    ///
    /// Returns the block and its merkleized state, or [`None`] if no block is built. An
    /// [`ExecutionError::Stale`] or [`ExecutionError::Invalid`] also declines (see
    /// [`ExecutionError`] for the other errors).
    ///
    /// The returned block must name `ancestry.parent` as its parent and carry the
    /// round of `context`, and the merkleized state must match
    /// [`sync_targets`](Self::sync_targets) for the block. Applications using [`qmdb::current`]
    /// must also ensure the block commits to the merkleized batch's canonical root, because the
    /// sync targets cover only the ops root and operation range.
    ///
    /// The call runs alongside finalization in its own task. The runtime context belongs to
    /// that task, so helpers spawned from it share the build's lifetime. Yield regularly or
    /// offload long stretches of CPU work so the runtime can schedule finalization.
    ///
    /// Read through the supplied batches without holding a database lock (see
    /// [`db::Reader::read`]). Reads and merkleization wait for a mutation, and a mutation waits for
    /// active storage calls.
    ///
    /// Finalizing the parent preserves the batches. A competing finalization can invalidate them.
    /// Propagate stale reads and merkleizations as [`ExecutionError::Stale`] using the [`From`]
    /// conversion for QMDB errors. Siblings can produce identical database state, so [`Stateful`]
    /// also checks ancestry and discards a build on a losing branch.
    ///
    /// The caller or actor shutdown can cancel a build. Leave application state consistent if the
    /// future is dropped.
    ///
    /// # Panics
    ///
    /// [`Stateful`] panics if this call panics or the returned block has the wrong parent, round or
    /// [`sync_targets`](Self::sync_targets) for its state.
    fn propose(
        &mut self,
        context: (E, Self::Context),
        ancestry: Ancestry<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        input: Input<Self::Input, Self::Provider>,
    ) -> impl Future<Output = Result<Option<Proposed<Self, E>>, ExecutionError>> + Send;

    /// Processes an existing block on its parent's state and returns the merkleized result, or
    /// [`None`] if the block is invalid. Storage errors from batch operations propagate as an
    /// [`ExecutionError`] (see its table for how each is handled).
    ///
    /// [`Stateful`] calls this for verification, building on an uncertified parent, recovering
    /// ancestry and reconstructing finalized state. Concurrent requests for a block share one call.
    /// Later verifications can use its cached result while it remains on the branch.
    ///
    /// `context` pairs the block's consensus context with a runtime context owned by [`Stateful`].
    /// `blocks` is the branch ending at the block's parent (`blocks.tip().next() ==
    /// block.height()`) and excludes `block`. For a [`Finality::Candidate`], it is the
    /// consensus-selected branch, and for a [`Finality::Finalized`] block it is canonical finalized
    /// history. Read the parent as the range `blocks.tip()..=blocks.tip()`. A range acquires blocks
    /// only when polled.
    ///
    /// A range can fail with a [`blocks::Error`](commonware_consensus::simplex::marshal::blocks::Error).
    /// `Unavailable` means the history could not be acquired and is not a verdict, so keep the
    /// call pending. `InvalidParent`, `InvalidHeight`, and `InvalidDigest` are verdicts. The
    /// supplied history is inconsistent or, for `InvalidDigest`, conflicts with a finalized
    /// block, so a candidate is invalid under it.
    ///
    /// For a [`Finality::Candidate`], check every rule a vote depends on: signatures, the
    /// context, the ancestry, and the parent's state. Return [`None`] only for permanent
    /// invalidity under the supplied context, ancestry, and batches. [`Stateful`] then rejects
    /// the block and every block built on it.
    ///
    /// A rule fixed by the block and its ancestry can establish permanent invalidity. A rule
    /// that depends on the local clock or on local readiness cannot, so such a condition may
    /// only delay the result. Bound any delay that block data controls with a permanent rule.
    /// For example, reject a timestamp more than a fixed interval after the parent's before
    /// waiting for the local clock to reach it. Builds and recovery wait for the full result.
    ///
    /// For a [`Finality::Finalized`] block, honest voters already accepted the block as a
    /// candidate, so checks that do not affect the resulting state may be skipped. The block must
    /// still produce its state. [`None`] or mismatched sync targets make [`Stateful`] panic.
    /// Return [`ExecutionError::Closed`] if storage interrupted the call.
    ///
    /// Processing may await I/O but must finish without depending on a later finalization, even
    /// through ancestry reads. Finalizing this block waits for the call and reuses its result. A
    /// competing finalization waits only for active storage calls on these batches.
    ///
    /// Propagate stale reads and merkleizations as [`ExecutionError::Stale`] using the [`From`]
    /// conversion for QMDB errors. Different blocks can produce identical database state, so
    /// [`Stateful`] checks block ancestry independently. Keep the data needed to reconstruct
    /// finalized state available across pruning and state sync.
    ///
    /// [`Stateful`] checks only [`sync_targets`](Self::sync_targets), so implementations must
    /// check any other block commitments, such as the canonical root of
    /// [`qmdb::current`].
    ///
    /// The actor drops an unfinished call when it stops or when no request or finalization
    /// still needs it. Cancellation must leave the application's own state consistent.
    /// Processing may overlap finalization. Read through the provided batches without holding
    /// database locks (see [`db::Reader::read`]).
    fn process(
        &mut self,
        context: (E, Self::Context),
        block: Digested<Self::Block>,
        blocks: Blocks<Self::Block>,
        batches: <Self::Databases as DatabaseSet<E>>::Unmerkleized,
        finality: Finality,
    ) -> impl Future<
        Output = Result<Option<<Self::Databases as DatabaseSet<E>>::Merkleized>, ExecutionError>,
    > + Send;

    /// Captures data from a finalized block's state before it is applied.
    ///
    /// [`Stateful`] calls this immediately before applying each finalized block's state. Blocks
    /// already reflected in the databases skip this hook and [`finalized`](Self::finalized): the
    /// genesis block on a new node, blocks reconciled at startup, and blocks covered by state sync.
    ///
    /// Only reads completed through `readers` during this call are guaranteed to observe
    /// pre-apply state. Capture owned values for [`finalized`](Self::finalized), which receives
    /// the returned value after the batches are applied.
    ///
    /// While this hook or [`finalized`](Self::finalized) runs, [`Stateful`] defers new messages.
    /// Active requests and builds can still progress. Keep capture short and spawn expensive work
    /// from `finalized`.
    ///
    /// # Panics
    ///
    /// Implementations should panic if capturing pre-apply state fails.
    fn capture(
        &mut self,
        context: (E, Self::Context),
        block: &Self::Block,
        batches: &<Self::Databases as DatabaseSet<E>>::Merkleized,
        readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> impl Future<Output = Self::Captured> + Send;

    /// Observes a finalized block after its state is applied.
    ///
    /// Called in application order with the value returned by [`capture`](Self::capture).
    /// The block's state is readable but may not yet be durable. A database barrier may run
    /// concurrently. Marshal receives an acknowledgement only after this hook resolves and a
    /// barrier covering the block completes.
    ///
    /// Blocks already reflected in the databases skip this hook (see [`capture`](Self::capture)),
    /// so consecutive calls may skip heights after state sync.
    ///
    /// The read-only handles may be used concurrently with descendant processing. Mutations
    /// that affect execution results must go through normal block execution.
    ///
    /// Capture, application, and this hook may repeat after a crash until both the block's state
    /// and marshal's processed position are durable.
    ///
    /// # Panics
    ///
    /// Implementations should panic if observing finalized state fails.
    fn finalized(
        &mut self,
        context: (E, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        readers: <Self::Databases as DatabaseSet<E>>::Readers,
    ) -> impl Future<Output = ()> + Send;
}
