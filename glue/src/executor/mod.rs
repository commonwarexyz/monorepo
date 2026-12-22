//! Execute a finalized stream of inputs into a chain of blocks.
//!
//! A consensus engine's marshal delivers finalized blocks, the inputs, in order, each at the next
//! index of its stream. The [`Executor`] runs an [`Execute`] application over that stream and
//! produces exactly one block per input: the block at height `i` executes the input at index `i`.
//! An input that fails in context still yields a block, one that records why and leaves state
//! unchanged. The executed chain is therefore the finalized stream itself, and a block's height is
//! its input's index.
//!
//! Consumers of the executed chain, such as [`stateful`](crate::stateful), receive each block as a
//! [`Finalized`] item and read the chain through the engine-neutral [`Ledger`] and [`Linear`]
//! traits the executor's [`Mailbox`] implements. Nothing downstream names the engine.
//!
//! # Durability
//!
//! For each input, in order, the executor:
//!
//! 1. executes it on top of the executed chain and checks the block's height, parent, and input;
//! 2. archives the block and delivers it to the consumer;
//! 3. once the consumer acknowledges the block, makes the archive and its applied cursor durable,
//!    and only then acknowledges the input to marshal.
//!
//! After a crash, marshal redelivers inputs from its own acknowledgement floor, which is at or
//! below the applied cursor. The executor acknowledges each input at or below the cursor once it
//! checks the input against the archived block, and executes each input above it again, checks
//! that the block equals the archived one, and delivers it again. A consumer therefore sees every
//! block at least once, in order, and always after the executor produced it in the current
//! process. A mismatch means execution is not deterministic and halts the executor.
//!
//! Execution runs ahead of acknowledgement, bounded by marshal's acknowledgement window. Inputs
//! go to the application as they arrive. The executor stores the executed chain, its applied
//! cursor, and checkpoint data for pruning and state sync.
//!
//! # Preparation
//!
//! Inputs execute one at a time, in order, so an input often waits for earlier ones to be ordered
//! and executed. [`Execute::prepare`] lets the application use that wait, for example to read the
//! storage an input will touch into a cache. The executor prepares an input, on a task of its
//! own, at most once per run:
//!
//! - on engines that report finality before ordering, when [`Reported::Final`] arrives; or
//! - otherwise, when marshal delivers it in order behind inputs that have not executed.
//!
//! Multimmit reports inputs in order, so preparation starts on delivery.
//! The executor does not prepare an input that starts executing as soon as it arrives, one marshal reports
//! after it started executing, one that marshal may redeliver at or below the applied cursor,
//! which is acknowledged without executing, or any input while the chain has no base. A
//! preparation still running once its input finishes executing, or is acknowledged without
//! executing, is aborted.
//!
//! Preparation never delays execution, delivery, or acknowledgements: final inputs arrive on an
//! ingress of their own, which the executor serves only when it has nothing else to do, and each
//! costs it one spawn. Nothing about preparation is persisted: after a restart, the inputs marshal
//! reports final again are prepared again.
//!
//! # Checkpoints
//!
//! To enable checkpoints, pass a nonzero block interval to [`Checkpoints::new`]
//! and start a [`CheckpointDriver`]. For an optional interval, use
//! `checkpoint_interval.map(|n| Checkpoints::new(chain, n))` and start the
//! driver only when the result is `Some`.
//! Use the same interval and signing namespace on every validator. Interval 1
//! schedules every block. Interval 4 schedules heights 3, 7, 11 and so on,
//! counting genesis as block 0. The block digest commits to the parent and must
//! include the state root if the certificate is to authenticate that root.
//!
//! The driver collects votes for several scheduled blocks at once. A later
//! certificate can advance state sync even if an earlier vote missed quorum.
//! Applications that need historical proofs must arrange their own collection
//! and retention. A later checkpoint cannot supply a missing signature.
//!
//! The executor checks a certificate against the block it executed or installed through state
//! sync. It syncs the block and proof before [`Checkpoints`] publishes the new checkpoint.
//! The executor prunes only below both the applied block and the newest durable matched
//! checkpoint. Until it has such a checkpoint, it retains all executed blocks and skips
//! requests to prune marshal inputs. If you disable signing and have no other source of
//! proofs, plan to retain both histories.
//! For a checkpoint under collection, it halts if a certificate conflicts with local execution
//! or more than `f` distinct signers disagree with the executed digest. Run one driver per
//! executor and share its [`Checkpoints`] with the probe.
//!
//! # Multimmit committee changes
//!
//! Open a separate executor partition for the successor. Use [`Start::Genesis`]
//! for a height-zero pin and [`Start::Checkpoint`] for a later base.
//! Use [`Checkpoints::successor`] with the selected epoch checkpoint on every
//! restart. It keeps the global schedule and skips positions in the old segment.
//! Persist this authenticated epoch checkpoint before releasing the old pin.
//! A continuing validator must isolate the new application state or tolerate
//! replay of inputs it applied in the previous epoch.
//!
//! After marshal persists the selection, call [`Executor::start_replay`] and
//! [`Pin::seed`](crate::checkpoint::Pin::seed). Repeat both calls after a crash
//! during handoff. Until activation, use only the selected pin as a sync target
//! for this partition. Seeding must succeed before the first replayed input and
//! before acknowledging the boundary, even if no inputs remain.
//!
//! Replay the remaining inputs in order, including any payment tail. Wait for
//! the executor to acknowledge them. Record the boundary durably in application
//! state before acknowledging `Delivery::End`. Activate the successor, open its
//! marshal and attach it to the executor. Keep serving the pin and replay data
//! until the successor can meet the same obligations despite faults.
//!
//! # State Sync
//!
//! An empty chain configured with [`Start::Checkpoint`] waits for a certified base.
//! [`probe::join`](fn@probe::join) offers a verified block and its proof before installing
//! any marshal floor. The executor persists both before starting [`Execute::sync`] or
//! acknowledging inputs through the target. A crash during sync resumes the application
//! at the newest persisted target, even if peers no longer serve its certificate.
//!
//! The application can return the first target or an update. It must reach every update
//! it [records](Update::recorded). During sync the joiner can repair marshal's floor up to
//! the first target or the latest recorded update. A newer offer alone cannot raise this
//! bound. The executor holds inputs above the bound until the application records another
//! update or returns its base. It installs the base as applied and executes inputs after it.
//!
//! Once the chain has a base, the joiner takes one snapshot of the applied index and uses
//! it as a fixed bound for floor repair. Until marshal catches up, peers must retain a
//! compatible floor and the inputs after it for every base the application can return.
//!
//! [`Finalized`]: commonware_consensus::marshal::Finalized
//! [`Ledger`]: commonware_consensus::marshal::Ledger
//! [`Linear`]: commonware_consensus::marshal::Linear
//! [`Reported::Final`]: commonware_consensus::marshal::Reported::Final

use commonware_codec::Codec;
use commonware_consensus::{Block, simplex::marshal::ancestry::Ancestry, types::Height};
use commonware_cryptography::{Digest, Digested, Digestible};
use commonware_runtime::{Clock, Metrics, Spawner};
use commonware_utils::channel::{oneshot, ring};
use rand_core::Rng;
use std::future::Future;

mod actor;
pub use actor::{Config, Executor, Halt, Start};
mod checkpoints;
pub use checkpoints::Checkpoints;
mod driver;
pub use driver::{CheckpointDriver, Config as CheckpointConfig};
mod mailbox;
pub use mailbox::{Inbox, Mailbox, Stopped};
pub mod probe;
mod store;
pub use store::StoreConfig;

#[cfg(test)]
mod tests;

/// Where an input sits in the finalized stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Context<D: Digest> {
    /// The height the executed block must have: the input's index in the finalized stream.
    pub height: Height,
    /// The input's digest.
    pub input: D,
}

/// A newer target for a running [state sync](Execute::sync).
pub struct Update<B: Digestible> {
    /// A block a checkpoint certifies, above every earlier target.
    pub block: Digested<B>,
    /// Signaled once the sync is certain to reach `block` or a later update. The executor then
    /// acknowledges the inputs up to `block`. Updates arrive in increasing height, so a sync may
    /// also signal one it ignores as below the block it already targets.
    pub recorded: oneshot::Sender<()>,
}

/// A block produced by executing an input.
///
/// A block's digest must commit to its height, its parent, and its input, so that a certificate
/// over the digest covers the whole executed chain below it.
pub trait Executed<D: Digest>: Block {
    /// Returns the digest of the input this block executed, or `None` for the genesis block.
    fn input(&self) -> Option<D>;
}

/// Deterministic execution of a finalized stream of inputs into a chain of blocks.
pub trait Execute<E>: Clone + Send + 'static
where
    E: Rng + Spawner + Metrics + Clock,
{
    /// The finalized block the consensus engine ordered.
    ///
    /// Its height is its height in its own chain, which is not its place in the stream on every
    /// engine; [`Context::height`] is.
    type Input: Block;

    /// The block execution produces.
    type Block: Executed<<Self::Input as Digestible>::Digest> + Codec;

    /// Returns the block at height zero, which precedes every input.
    fn genesis(&mut self) -> impl Future<Output = Self::Block> + Send;

    /// Called once, before the first execution, with the block execution resumes from: the
    /// newest block the consumer applied, the genesis block of an empty chain, or the block a
    /// [`sync`](Self::sync) reached.
    ///
    /// Every later execution builds on this block or one of its descendants.
    fn resume(&mut self, _tip: Digested<Self::Block>) {}

    /// Called when a checkpoint certifies `block`, an executed block, so the application can keep
    /// what a peer needs to sync to it.
    ///
    /// Calls follow increasing heights within one run of the executor, and may repeat heights
    /// after a restart. The block a [`sync`](Self::sync) reached counts as certified.
    fn certified(&mut self, _block: Digested<Self::Block>) {}

    /// Brings the application's state to the state `target` commits to, or to that of a later
    /// block from `updates`, and returns the block it reached.
    ///
    /// `target` and every update are blocks a checkpoint certifies, offered in increasing height
    /// order. Execution resumes after the returned block, which must be `target` or one of the
    /// updates, and at or above every update whose [`recorded`](Update::recorded) the application
    /// signaled. Until an update is recorded, the inputs above the newest recorded target are held
    /// unacknowledged, which stops marshal once its acknowledgement window fills. The executor may
    /// ask again after a crash, starting from the newest target it persisted.
    ///
    /// An application without state of its own can resume from any certified block, which the
    /// default implementation does by returning `target`.
    fn sync(
        &mut self,
        target: Digested<Self::Block>,
        _updates: ring::Receiver<Update<Self::Block>>,
    ) -> impl Future<Output = Digested<Self::Block>> + Send {
        async move { target }
    }

    /// Executes `input` on top of `ancestry`, the executed chain newest first starting at the
    /// block at `context.height - 1`, and returns the block at `context.height` with its digest,
    /// which the application computes once, on a strategy of its own.
    ///
    /// The result is final: every honest node returns the same block for the same parent and
    /// input, and an input that is invalid in this context yields a block that records the
    /// rejection and leaves state unchanged. The result may depend only on the parent, the input,
    /// and state they determine, never on clocks, local configuration, or data that could differ
    /// between nodes. `ancestry` always yields the parent, but may end at any block below it,
    /// since nodes retain different amounts of the executed chain, so how far it reaches must not
    /// affect the result. The future may stay pending only for data guaranteed to arrive, because
    /// a finalized input cannot be skipped. The executor may ask again after a crash, and halts if
    /// the answer differs.
    ///
    /// The executor calls this on its own clone of the application for each input, so changes to
    /// `self` are not kept. The future runs on the executor's task, so an application whose
    /// execution is CPU-heavy should run it on a task of its own, such as a
    /// [`shared`](commonware_runtime::Spawner::shared) one.
    fn execute(
        self,
        context: (E, Context<<Self::Input as Digestible>::Digest>),
        ancestry: impl Ancestry<Self::Block>,
        input: Digested<Self::Input>,
    ) -> impl Future<Output = Digested<Self::Block>> + Send;

    /// Starts work that speeds up a later [`execute`](Self::execute) of `input`, such as
    /// reading the storage it will touch into a cache, while earlier inputs are still being
    /// ordered or executed.
    ///
    /// The executor calls this on its own clone of the application, on a task of its own, for
    /// inputs that have not executed in the current run (see the
    /// [module documentation](self#preparation)). Preparation is only a hint: it may run late,
    /// concurrently with the execution of `input` or of other inputs, more than once across
    /// restarts, or not at all, and it may be aborted at any await point, as it is once `input`
    /// finishes executing. Execution never waits for it, so it must not affect any execution's
    /// result. A preparation whose work is CPU-heavy should run it on a
    /// [`shared`](commonware_runtime::Spawner::shared) task.
    ///
    /// All work belongs in the returned future, which runs on the preparation's own task.
    ///
    /// The default does nothing.
    fn prepare(
        self,
        _context: E,
        _input: Digested<Self::Input>,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }
}
