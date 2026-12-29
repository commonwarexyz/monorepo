//! The correct and faulty applications driven by the glue `Stateful` actor.
//!
//! The correct application is a pure function of the context, ancestry, and
//! batches it is given: all mutable state lives in the batches, so clones
//! invoked concurrently agree. It commits to its execution result in the block
//! it proposes and rejects a block whose committed state disagrees with the
//! result of executing it. While a run pauses proposals ([`ProposalPause`]),
//! it declines every proposal, also one it began building before the pause;
//! what it builds and how it judges a block do not change.
//!
//! The faulty application deviates only where the `Application` trait permits:
//! it may reject a candidate, delay a candidate's result past the view's
//! timeouts, decline a proposal, or propose a block committing to a different
//! execution result. It never returns a proposal whose commitments disagree
//! with its merkleized result and never rejects a finalized block, because
//! `Stateful` panics deliberately on both. Processing always finishes: the
//! trait lets a candidate's result be delayed but not withheld, since
//! finalization and pruning wait for processing to end.
//!
//! Both applications are generic over the database backend, which owns the
//! workload one block applies and the extraction of the commitment a block
//! carries, and over the marshal variant, which owns the payload the block's
//! embedded consensus context names. The block itself is generic over the
//! variant only: every backend commits through the same [`StateCommitment`],
//! so consensus sees one block type per variant.

use super::{
    Ctx, Digest, PublicKey, Scheme,
    backend::{
        Backend, Batches, Databases, FoldPlan, MerkleizedBatches, Readers, Runtime,
        StateCommitment, Transition, branch_tag,
    },
    invariants::{Applied, EngineObservations},
    marshal::Marshal,
};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt as _,
    Write,
};
use commonware_consensus::{
    Block as ConsensusBlock, BoundedBlock, CertifiableBlock, Handoff, Heightable,
    simplex::{marshal::ancestry::Ancestry, types::Context},
    types::{Epoch, Height, Round, View},
};
use commonware_cryptography::{Digest as _, Digestible, Hasher, Sha256};
use commonware_glue::stateful::{Application, ExecutionError, Finality, Input, Proposed};
use commonware_runtime::{BufMut, Clock as _};
use commonware_utils::FuzzRng;
use futures::StreamExt;
use rand::RngExt as _;
use std::{cell::Cell, fmt, marker::PhantomData, sync::Arc, time::Duration};

/// The state transition the correct application applies.
const CORRECT_BUMP: u64 = 1;

/// The state transition the faulty application applies instead.
const DIVERGENT_BUMP: u64 = 2;

/// Views covered by a fault schedule before it repeats.
const FAULT_VIEWS: usize = 64;

/// A block committing to the database state its execution produced.
pub(super) struct Block<M: Marshal> {
    pub(super) context: Ctx<M>,
    pub(super) parent: Digest,
    pub(super) height: Height,
    pub(super) commitment: StateCommitment,
}

impl<M: Marshal> Clone for Block<M> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            parent: self.parent,
            height: self.height,
            commitment: self.commitment.clone(),
        }
    }
}

impl<M: Marshal> fmt::Debug for Block<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Block")
            .field("context", &self.context)
            .field("parent", &self.parent)
            .field("height", &self.height)
            .field("commitment", &self.commitment)
            .finish()
    }
}

impl<M: Marshal> PartialEq for Block<M> {
    fn eq(&self, other: &Self) -> bool {
        self.context == other.context
            && self.parent == other.parent
            && self.height == other.height
            && self.commitment == other.commitment
    }
}

impl<M: Marshal> Eq for Block<M> {}

impl<M: Marshal> Write for Block<M> {
    fn write(&self, buf: &mut impl BufMut) {
        self.context.write(buf);
        self.parent.write(buf);
        self.height.write(buf);
        self.commitment.write(buf);
    }
}

impl<M: Marshal> EncodeSize for Block<M> {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + self.commitment.encode_size()
    }
}

impl<M: Marshal> Read for Block<M> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            context: Context::read(buf)?,
            parent: Digest::read(buf)?,
            height: Height::read(buf)?,
            commitment: StateCommitment::read(buf)?,
        })
    }
}

impl<M: Marshal> Digestible for Block<M> {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        Sha256::hash(&[&self.encode()])
    }
}

impl<M: Marshal> Heightable for Block<M> {
    fn height(&self) -> Height {
        self.height
    }
}

impl<M: Marshal> ConsensusBlock for Block<M> {
    fn parent(&self) -> Digest {
        self.parent
    }
}

impl<M: Marshal> CertifiableBlock for Block<M> {
    type Context = Ctx<M>;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}

impl<M: Marshal> BoundedBlock for Block<M> {
    fn max_encode_size(_: &Self::Cfg) -> usize {
        Ctx::<M>::MAX_ENCODE_SIZE
            + Digest::SIZE
            + Height::MAX_ENCODE_SIZE
            + StateCommitment::MAX_ENCODE_SIZE
    }
}

impl<M: Marshal> Block<M> {
    /// The genesis block every engine starts from.
    pub(super) fn genesis(leader: PublicKey, commitment: StateCommitment) -> Self {
        Self {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader,
                parent: (View::zero(), M::genesis_parent()),
            },
            parent: Digest::EMPTY,
            height: Height::zero(),
            commitment,
        }
    }

    /// Commit to an execution result.
    const fn committing(
        context: Ctx<M>,
        parent: Digest,
        height: Height,
        commitment: StateCommitment,
    ) -> Self {
        Self {
            context,
            parent,
            height,
            commitment,
        }
    }

    /// The block digest the embedded consensus context names as its parent.
    pub(super) fn context_parent(&self) -> Digest {
        M::payload_block(&self.context.parent.1)
    }
}

thread_local! {
    // Thread-local as the size plan: the deterministic runtime runs every task
    // of a run, and so every correct application, on the thread that started
    // it.
    static PROPOSALS_PAUSED: Cell<bool> = const { Cell::new(false) };
}

/// While it lives, every correct application on this thread declines to
/// propose, also a proposal it began building before the pause started, so
/// no block proposed from then on is finalized. When it drops, also when the
/// run unwinds, proposals are paused again only if they were before it
/// started. Verification and finalization are unchanged.
#[must_use = "proposals resume when the pause drops"]
pub(super) struct ProposalPause {
    /// Whether proposals were paused before this pause started.
    previous: bool,
}

impl ProposalPause {
    /// Pauses every correct application's proposals on this thread.
    pub(super) fn start() -> Self {
        Self {
            previous: PROPOSALS_PAUSED.replace(true),
        }
    }
}

impl Drop for ProposalPause {
    fn drop(&mut self) {
        PROPOSALS_PAUSED.set(self.previous);
    }
}

/// The application every correct node and the compromised identity's primary
/// half runs, identically configured.
pub(super) struct CorrectApp<B: Backend, M: Marshal> {
    genesis: Block<M>,
    observations: EngineObservations,
    handoff: Handoff<()>,
    branch_key: bool,
    backend: PhantomData<B>,
}

impl<B: Backend, M: Marshal> Clone for CorrectApp<B, M> {
    fn clone(&self) -> Self {
        Self {
            genesis: self.genesis.clone(),
            observations: self.observations.clone(),
            handoff: self.handoff,
            branch_key: self.branch_key,
            backend: PhantomData,
        }
    }
}

impl<B: Backend, M: Marshal> CorrectApp<B, M> {
    pub(super) const fn new(
        genesis: Block<M>,
        observations: EngineObservations,
        handoff: Handoff<()>,
        branch_key: bool,
    ) -> Self {
        Self {
            genesis,
            observations,
            handoff,
            branch_key,
            backend: PhantomData,
        }
    }

    pub(super) const fn handoff(&self) -> Handoff<()> {
        self.handoff
    }
}

impl<B: Backend, M: Marshal> Application<Runtime> for CorrectApp<B, M> {
    type Verifier = Scheme;
    type Context = Ctx<M>;
    type Block = Block<M>;
    type Databases = Databases<B>;
    type Captured = ();
    type Provider = ();
    type Input = ();

    fn sync_targets(block: &Self::Block) -> super::backend::SyncTarget<B> {
        B::sync_target(&block.commitment)
    }

    async fn genesis(&mut self) -> Self::Block {
        self.genesis.clone()
    }

    async fn prepare(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, Runtime>>, ExecutionError> {
        let decision = self.handoff;
        if decision.is_wait() {
            return Ok(Handoff::Wait);
        }
        let prepared = self
            .propose(context, ancestry, batches, input)
            .await?
            .map_or(Handoff::Wait, |proposed| decision.map(|()| proposed));
        if !prepared.is_wait() {
            self.observations.record_prepared();
        }
        Ok(prepared)
    }

    async fn propose(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        _input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, Runtime>>, ExecutionError> {
        if PROPOSALS_PAUSED.get() {
            return Ok(None);
        }
        let mut ancestry = Box::pin(ancestry);
        let Some(parent) = ancestry.next().await else {
            return Ok(None);
        };
        let height = Height::new(parent.height().get() + 1);
        let view = context.1.round.view();
        #[cfg(test)]
        let view = super::backend::plant::sibling_view(height, self.observations.id(), view);
        let merkleized = B::execute(
            Transition {
                view,
                parent: parent.inner().digest(),
                height,
                bump: CORRECT_BUMP,
                branch_key: self.branch_key,
            },
            batches,
        )
        .await?;
        // A pause that started while this proposal was being built declines it
        // too.
        if PROPOSALS_PAUSED.get() {
            return Ok(None);
        }
        let commitment = B::commitment(&merkleized);
        let block = Block::committing(context.1, parent.inner().digest(), height, commitment);
        Ok(Some(Proposed { block, merkleized }))
    }

    /// Executes the block and accepts it only if its commitment matches the
    /// result, for candidates and finalized blocks alike: `Stateful` checks
    /// only the sync targets, so the full commitment is checked here.
    async fn process(
        &mut self,
        _context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        _finality: Finality,
    ) -> Result<Option<MerkleizedBatches<B>>, ExecutionError> {
        let mut ancestry = Box::pin(ancestry);
        let Some(tip) = ancestry.next().await else {
            return Ok(None);
        };
        #[cfg(test)]
        let planted = super::trace_oracle::plant::candidate(_finality);
        let bump = CORRECT_BUMP;
        #[cfg(test)]
        let bump = if planted == Some(super::trace_oracle::plant::Candidate::Unmatched) {
            bump + 1
        } else {
            bump
        };
        let view = tip.inner().context.round.view();
        #[cfg(test)]
        let view = super::backend::plant::sibling_view(tip.height(), self.observations.id(), view);
        let merkleized = B::execute(
            Transition {
                view,
                parent: tip.inner().parent,
                height: tip.height(),
                bump,
                branch_key: self.branch_key,
            },
            batches,
        )
        .await?;
        let accepted = B::commitment(&merkleized) == tip.inner().commitment;
        // The planted sibling takes its own result as the block's, as a node
        // that reused a build of a losing sibling would.
        #[cfg(test)]
        let accepted = accepted || view != tip.inner().context.round.view();
        #[cfg(test)]
        let accepted = match planted {
            Some(super::trace_oracle::plant::Candidate::Unmatched) => true,
            Some(super::trace_oracle::plant::Candidate::Declined) => false,
            None => accepted,
        };
        let recorded = accepted;
        #[cfg(test)]
        let recorded = super::backend::plant::verdict(recorded);
        self.observations
            .record_verdict(tip.inner().digest(), recorded);
        Ok(accepted.then_some(merkleized))
    }

    async fn capture(
        &mut self,
        _context: (Runtime, Self::Context),
        _block: &Self::Block,
        _batches: &MerkleizedBatches<B>,
        _readers: Readers<B>,
    ) {
    }

    async fn finalized(
        &mut self,
        _context: (Runtime, Self::Context),
        block: &Self::Block,
        _captured: Self::Captured,
        readers: Readers<B>,
    ) {
        // The reader exposes the set's current root, which is this block's root
        // only because the stateful actor invokes `finalized` synchronously
        // inside finalization, after the batch is applied and before any later
        // height can be. A configuration that notifies without applying (the
        // skipped-block path taken when a finalized floor is attached) would
        // record a later height's root here and trip the intra-node arm of I2;
        // no node attaches a floor, so that path is never entered.
        //
        // The same holds for the read-back of I14, which also needs the
        // highest height applied before this one, so it is taken before this
        // height is recorded.
        let height = block.height().get();
        let plan = B::READS_BACK.then(|| {
            let (highest, fresh) = self.observations.fold_scope();
            FoldPlan::new(
                height,
                highest.map_or(0, |highest| highest.get()),
                fresh || height.is_power_of_two(),
            )
            .with_branch(
                self.branch_key
                    .then(|| branch_tag(&block.parent, block.context.round.view())),
            )
            .with_root(block.commitment.root)
        });
        let (root, oldest_retained, fold) = {
            let db = readers
                .read()
                .await
                .expect("database writer is live during finalization");
            let fold = match &plan {
                Some(plan) => B::read_back(&db, plan).await,
                None => None,
            };
            (B::canonical_root(&db), B::oldest_retained(&db), fold)
        };
        let prune_floor = B::prune_floor(&block.commitment);
        #[cfg(test)]
        let (root, oldest_retained) =
            super::backend::plant::applied(height, root, oldest_retained, prune_floor);
        self.observations.record_applied(Applied {
            height: block.height(),
            view: block.context.round.view(),
            root,
            prune_floor,
            oldest_retained,
            fold,
        });
    }
}

/// One deviation the faulty application may take in a view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// Behave exactly like the correct application.
    None,
    /// Reject a candidate, which the trait models as permanent invalidity.
    RejectVerification,
    /// Delay a candidate's result past the leader and certification timeouts
    /// of the engine the application runs in, so the vote misses the view.
    /// The trait permits a delay but not an unbounded one: processing must
    /// finish.
    AbstainVerification,
    /// Propose a block committing to a different execution result.
    DivergentProposal,
    /// Decline to build a proposal.
    DeclineProposal,
}

/// Which deviations the faulty application may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultArming {
    /// Arm [`Fault::RejectVerification`].
    pub reject_verification: bool,
    /// Arm [`Fault::AbstainVerification`].
    pub abstain_verification: bool,
    /// Arm [`Fault::DivergentProposal`].
    pub divergent_proposal: bool,
    /// Arm [`Fault::DeclineProposal`].
    pub decline_proposal: bool,
}

impl FaultArming {
    fn armed(self) -> Vec<Fault> {
        let mut armed = Vec::with_capacity(4);
        if self.reject_verification {
            armed.push(Fault::RejectVerification);
        }
        if self.abstain_verification {
            armed.push(Fault::AbstainVerification);
        }
        if self.divergent_proposal {
            armed.push(Fault::DivergentProposal);
        }
        if self.decline_proposal {
            armed.push(Fault::DeclineProposal);
        }
        armed
    }
}

/// Per-view fault decisions, generated once from the run's byte tape and then
/// indexed by view rather than by call order, so concurrently invoked clones
/// agree.
#[derive(Clone)]
pub(super) struct FaultSchedule(Arc<[Fault; FAULT_VIEWS]>);

impl FaultSchedule {
    pub(super) fn new(rng: &mut FuzzRng, arming: FaultArming) -> Self {
        let mut faults = [Fault::None; FAULT_VIEWS];
        let armed = arming.armed();
        if armed.is_empty() {
            return Self(Arc::new(faults));
        }
        let mut density = [0u8; 1];
        rng.fill(&mut density[..]);
        let density = u32::from(density[0] % 4) + 1;
        let mut samples = [0u8; FAULT_VIEWS];
        rng.fill(&mut samples[..]);
        for (slot, sample) in faults.iter_mut().zip(samples) {
            if u32::from(sample % 8) >= density {
                continue;
            }
            *slot = armed[usize::from(sample >> 3) % armed.len()];
        }
        Self(Arc::new(faults))
    }

    fn at(&self, view: View) -> Fault {
        self.0[(view.get() % FAULT_VIEWS as u64) as usize]
    }
}

/// The application the compromised identity's secondary half runs.
pub(super) struct FaultyApp<B: Backend, M: Marshal> {
    inner: CorrectApp<B, M>,
    schedule: FaultSchedule,
    abstain_delay: Duration,
}

impl<B: Backend, M: Marshal> Clone for FaultyApp<B, M> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            schedule: self.schedule.clone(),
            abstain_delay: self.abstain_delay,
        }
    }
}

impl<B: Backend, M: Marshal> FaultyApp<B, M> {
    /// The application that wraps `inner` and deviates by `schedule`. An
    /// abstention ([`Fault::AbstainVerification`]) holds a candidate's result
    /// for `abstain_delay`, the leader plus the certification timeout of the
    /// engine it runs in.
    pub(super) const fn new(
        inner: CorrectApp<B, M>,
        schedule: FaultSchedule,
        abstain_delay: Duration,
    ) -> Self {
        Self {
            inner,
            schedule,
            abstain_delay,
        }
    }
}

impl<B: Backend, M: Marshal> Application<Runtime> for FaultyApp<B, M> {
    type Verifier = Scheme;
    type Context = Ctx<M>;
    type Block = Block<M>;
    type Databases = Databases<B>;
    type Captured = <CorrectApp<B, M> as Application<Runtime>>::Captured;
    type Provider = ();
    type Input = ();

    fn sync_targets(block: &Self::Block) -> super::backend::SyncTarget<B> {
        <CorrectApp<B, M> as Application<Runtime>>::sync_targets(block)
    }

    async fn genesis(&mut self) -> Self::Block {
        self.inner.genesis().await
    }

    async fn prepare(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Handoff<Proposed<Self, Runtime>>, ExecutionError> {
        let decision = self.inner.handoff();
        if decision.is_wait() {
            return Ok(Handoff::Wait);
        }
        let prepared = self
            .propose(context, ancestry, batches, input)
            .await?
            .map_or(Handoff::Wait, |proposed| decision.map(|()| proposed));
        if !prepared.is_wait() {
            self.inner.observations.record_prepared();
        }
        Ok(prepared)
    }

    async fn propose(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        input: Input<Self::Input, Self::Provider>,
    ) -> Result<Option<Proposed<Self, Runtime>>, ExecutionError> {
        match self.schedule.at(context.1.round.view()) {
            Fault::DeclineProposal => Ok(None),
            Fault::DivergentProposal => {
                let mut ancestry = Box::pin(ancestry);
                let Some(parent) = ancestry.next().await else {
                    return Ok(None);
                };
                let height = Height::new(parent.height().get() + 1);
                let merkleized = B::execute(
                    Transition {
                        view: context.1.round.view(),
                        parent: parent.inner().digest(),
                        height,
                        bump: DIVERGENT_BUMP,
                        branch_key: self.inner.branch_key,
                    },
                    batches,
                )
                .await?;
                let commitment = B::commitment(&merkleized);
                let block =
                    Block::committing(context.1, parent.inner().digest(), height, commitment);
                Ok(Some(Proposed { block, merkleized }))
            }
            _ => {
                let proposed = self
                    .inner
                    .propose(context, ancestry, batches, input)
                    .await?;
                Ok(proposed.map(|proposed| Proposed {
                    block: proposed.block,
                    merkleized: proposed.merkleized,
                }))
            }
        }
    }

    async fn process(
        &mut self,
        context: (Runtime, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        batches: Batches<B>,
        finality: Finality,
    ) -> Result<Option<MerkleizedBatches<B>>, ExecutionError> {
        // A finalized block must produce its state, so faults apply to candidates only.
        if finality == Finality::Candidate {
            match self.schedule.at(context.1.round.view()) {
                Fault::RejectVerification => return Ok(None),
                Fault::AbstainVerification => {
                    context.0.sleep(self.abstain_delay).await;
                }
                _ => {}
            }
        }
        self.inner
            .process(context, ancestry, batches, finality)
            .await
    }

    async fn capture(
        &mut self,
        context: (Runtime, Self::Context),
        block: &Self::Block,
        batches: &MerkleizedBatches<B>,
        readers: Readers<B>,
    ) -> Self::Captured {
        self.inner.capture(context, block, batches, readers).await
    }

    async fn finalized(
        &mut self,
        context: (Runtime, Self::Context),
        block: &Self::Block,
        captured: Self::Captured,
        readers: Readers<B>,
    ) {
        self.inner
            .finalized(context, block, captured, readers)
            .await;
    }
}

#[cfg(all(
    test,
    any(
        feature = "stateful-cert-mock-restarts",
        feature = "stateful-cert-mock-state-sync",
        feature = "stateful-cert-mock-twins"
    )
))]
mod tests {
    use super::*;
    use crate::stateful::{
        PAGE_CACHE_SIZE, PAGE_SIZE,
        backend::Any,
        marshal::Standard,
        stack::{CERTIFICATION_TIMEOUT, LEADER_TIMEOUT},
        storage_io,
        yielding_sync::YieldingSyncContext,
    };
    use commonware_consensus::simplex::marshal::ancestry;
    use commonware_cryptography::{Digested, Signer as _, ed25519};
    use commonware_glue::stateful::db::{DatabaseSet as _, Single};
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use futures::Stream;
    use std::{
        pin::Pin,
        sync::atomic::{AtomicBool, Ordering},
        task::{Context as TaskContext, Poll},
    };

    /// The abstention delay of an engine on the default timers.
    const ABSTAIN_DELAY: Duration = LEADER_TIMEOUT.saturating_add(CERTIFICATION_TIMEOUT);

    fn schedule_with(fault: Fault) -> FaultSchedule {
        FaultSchedule(Arc::new([fault; FAULT_VIEWS]))
    }

    #[test]
    fn correct_and_faulty_prepare_match_handoff_and_respect_a2_a3() {
        deterministic::Runner::default().start(|context| async move {
            let runtime = |name: &'static str| {
                storage_io::passthrough(YieldingSyncContext::new(context.child(name), 0))
            };
            let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
            let set = Single::<<Any as Backend>::Db>::init(
                runtime("db"),
                Any::config("app-prepare-unit", page_cache),
                None,
            )
            .await;
            let readers = set.readers();

            let leader = ed25519::PrivateKey::from_seed(1).public_key();
            let genesis = Block::<Standard>::genesis(leader.clone(), Any::initial());
            let parent = Digested::precomputed(genesis.clone(), genesis.digest());
            let ctx = Context {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader,
                parent: (View::zero(), parent.digest()),
            };
            let input = || Input {
                upstream: (),
                provider: (),
            };
            let new_batch = || Single::<<Any as Backend>::Db>::new_batches(&readers);

            // Baseline CorrectApp::propose output for comparison.
            let obs_base = EngineObservations::new();
            let mut base =
                CorrectApp::<Any, Standard>::new(genesis.clone(), obs_base, Handoff::Wait, true);
            let proposed = base
                .propose(
                    (runtime("propose"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .expect("propose builds block");

            // CorrectApp::prepare for Wait, Stage, and Vote.
            for decision in [Handoff::Wait, Handoff::Stage(()), Handoff::Vote(())] {
                let obs = EngineObservations::new();
                let mut app =
                    CorrectApp::<Any, Standard>::new(genesis.clone(), obs.clone(), decision, true);
                let out = app
                    .prepare(
                        (runtime("correct_prepare"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds");
                match (decision, out) {
                    (Handoff::Wait, Handoff::Wait) => {
                        assert_eq!(obs.prepared_handoffs(), 0);
                    }
                    (Handoff::Stage(()), Handoff::Stage(built))
                    | (Handoff::Vote(()), Handoff::Vote(built)) => {
                        assert_eq!(obs.prepared_handoffs(), 1);
                        assert_eq!(built.block, proposed.block);
                        assert!(Single::<<Any as Backend>::Db>::matches_sync_targets(
                            &built.merkleized,
                            &CorrectApp::<Any, Standard>::sync_targets(&built.block),
                        ));
                    }
                    _ => panic!("CorrectApp::prepare returned mismatched Handoff variant"),
                }
            }

            // FaultyApp::prepare respects A2/A3 for Wait, DeclineProposal,
            // DivergentProposal, and None.
            let obs_wait = EngineObservations::new();
            let mut faulty_wait = FaultyApp::new(
                CorrectApp::<Any, Standard>::new(
                    genesis.clone(),
                    obs_wait.clone(),
                    Handoff::Wait,
                    true,
                ),
                schedule_with(Fault::DivergentProposal),
                ABSTAIN_DELAY,
            );
            assert!(
                faulty_wait
                    .prepare(
                        (runtime("faulty_wait"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds")
                    .is_wait()
            );
            assert_eq!(obs_wait.prepared_handoffs(), 0);

            let obs_decline = EngineObservations::new();
            let mut faulty_decline = FaultyApp::new(
                CorrectApp::<Any, Standard>::new(
                    genesis.clone(),
                    obs_decline.clone(),
                    Handoff::Vote(()),
                    true,
                ),
                schedule_with(Fault::DeclineProposal),
                ABSTAIN_DELAY,
            );
            assert!(
                faulty_decline
                    .prepare(
                        (runtime("faulty_decline"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds")
                    .is_wait()
            );
            assert_eq!(obs_decline.prepared_handoffs(), 0);

            for decision in [Handoff::Stage(()), Handoff::Vote(())] {
                let obs_div = EngineObservations::new();
                let mut faulty_div = FaultyApp::new(
                    CorrectApp::<Any, Standard>::new(
                        genesis.clone(),
                        obs_div.clone(),
                        decision,
                        true,
                    ),
                    schedule_with(Fault::DivergentProposal),
                    ABSTAIN_DELAY,
                );
                let out = faulty_div
                    .prepare(
                        (runtime("faulty_div"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds");
                let built = match (decision, out) {
                    (Handoff::Stage(()), Handoff::Stage(built))
                    | (Handoff::Vote(()), Handoff::Vote(built)) => built,
                    _ => panic!("FaultyApp::prepare returned mismatched Handoff variant"),
                };
                assert_eq!(obs_div.prepared_handoffs(), 1);
                assert_ne!(built.block.commitment, proposed.block.commitment);
                assert!(Single::<<Any as Backend>::Db>::matches_sync_targets(
                    &built.merkleized,
                    &FaultyApp::<Any, Standard>::sync_targets(&built.block),
                ));

                let obs_none = EngineObservations::new();
                let mut faulty_none = FaultyApp::new(
                    CorrectApp::<Any, Standard>::new(
                        genesis.clone(),
                        obs_none.clone(),
                        decision,
                        true,
                    ),
                    schedule_with(Fault::None),
                    ABSTAIN_DELAY,
                );
                let out_none = faulty_none
                    .prepare(
                        (runtime("faulty_none"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds");
                let built_none = match (decision, out_none) {
                    (Handoff::Stage(()), Handoff::Stage(built))
                    | (Handoff::Vote(()), Handoff::Vote(built)) => built,
                    _ => panic!("FaultyApp::prepare(None) returned mismatched Handoff variant"),
                };
                assert_eq!(obs_none.prepared_handoffs(), 1);
                assert_eq!(built_none.block, proposed.block);
            }
        });
    }

    /// An ancestry whose only block, `parent`, is held back until `open` is
    /// set, so a proposal built on it stays in flight until then. It never
    /// wakes its reader: a test polls the proposal by hand.
    #[derive(Clone)]
    struct Held {
        open: Arc<AtomicBool>,
        parent: Option<Digested<Block<Standard>>>,
    }

    impl Stream for Held {
        type Item = Digested<Block<Standard>>;

        fn poll_next(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
        ) -> Poll<Option<Self::Item>> {
            if !self.open.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            Poll::Ready(self.parent.take())
        }
    }

    impl Ancestry<Block<Standard>> for Held {
        fn peek(&self) -> Option<&Digested<Block<Standard>>> {
            None
        }
    }

    /// While a pause lives, the correct application declines every proposal,
    /// also one already in flight when the pause starts, and every early
    /// handoff, and a block it built still verifies. A nested pause that drops
    /// keeps proposals paused; once the last pause drops, also by unwinding,
    /// it builds what it built before.
    #[test]
    fn a_pause_declines_proposals_and_keeps_verification() {
        deterministic::Runner::default().start(|context| async move {
            let runtime = |name: &'static str| {
                storage_io::passthrough(YieldingSyncContext::new(context.child(name), 0))
            };
            let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
            let set = Single::<<Any as Backend>::Db>::init(
                runtime("db"),
                Any::config("app-pause-unit", page_cache),
                None,
            )
            .await;
            let readers = set.readers();

            let leader = ed25519::PrivateKey::from_seed(1).public_key();
            let genesis = Block::<Standard>::genesis(leader.clone(), Any::initial());
            let parent = Digested::precomputed(genesis.clone(), genesis.digest());
            let ctx = Context {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader,
                parent: (View::zero(), parent.digest()),
            };
            let input = || Input {
                upstream: (),
                provider: (),
            };
            let new_batch = || Single::<<Any as Backend>::Db>::new_batches(&readers);
            let mut app = CorrectApp::<Any, Standard>::new(
                genesis.clone(),
                EngineObservations::new(),
                Handoff::Wait,
                true,
            );
            let proposed = app
                .propose(
                    (runtime("unpaused"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .expect("propose builds block");

            let pause = ProposalPause::start();
            assert!(
                app.propose(
                    (runtime("paused"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .is_none()
            );
            for decision in [Handoff::Stage(()), Handoff::Vote(())] {
                let obs = EngineObservations::new();
                let mut early =
                    CorrectApp::<Any, Standard>::new(genesis.clone(), obs.clone(), decision, true);
                let out = early
                    .prepare(
                        (runtime("paused_prepare"), ctx.clone()),
                        ancestry::from_iter([parent.clone()]),
                        new_batch().await.expect("open"),
                        input(),
                    )
                    .await
                    .expect("prepare succeeds");
                assert!(out.is_wait());
                assert_eq!(obs.prepared_handoffs(), 0);
            }
            let block = Digested::precomputed(proposed.block.clone(), proposed.block.digest());
            for finality in [Finality::Candidate, Finality::Finalized] {
                assert!(
                    app.process(
                        (runtime("paused_process"), ctx.clone()),
                        ancestry::from_iter([block.clone(), parent.clone()]),
                        new_batch().await.expect("open"),
                        finality,
                    )
                    .await
                    .expect("process succeeds")
                    .is_some()
                );
            }
            drop(ProposalPause::start());
            assert!(
                app.propose(
                    (runtime("nested"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .is_none()
            );
            drop(pause);
            let resumed = app
                .propose(
                    (runtime("resumed"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .expect("propose builds block");
            assert_eq!(resumed.block, proposed.block);

            let open = Arc::new(AtomicBool::new(false));
            let batches = new_batch().await.expect("open");
            let mut in_flight = Box::pin(app.propose(
                (runtime("in_flight"), ctx.clone()),
                Held {
                    open: open.clone(),
                    parent: Some(parent.clone()),
                },
                batches,
                input(),
            ));
            assert!(futures::poll!(in_flight.as_mut()).is_pending());
            let pause = ProposalPause::start();
            open.store(true, Ordering::Relaxed);
            assert!(in_flight.await.expect("propose succeeds").is_none());
            drop(pause);

            let unwound = std::panic::catch_unwind(|| {
                let _pause = ProposalPause::start();
                panic!("unwinds with the pause held");
            });
            assert!(unwound.is_err());
            let unwound = app
                .propose(
                    (runtime("unwound"), ctx.clone()),
                    ancestry::from_iter([parent.clone()]),
                    new_batch().await.expect("open"),
                    input(),
                )
                .await
                .expect("propose succeeds")
                .expect("propose builds block");
            assert_eq!(unwound.block, proposed.block);
        });
    }
}
