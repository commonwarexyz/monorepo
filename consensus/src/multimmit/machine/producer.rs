//! A validator assigned a producer chain prepares blocks and signs their headers.
//!
//! The application chooses a payload for a fixed parent. It can prepare descendants while
//! earlier blocks wait for custody. Signing proceeds in height order once the application
//! confirms each payload is valid and durably retrievable.
//!
//! The producer can prepare one pipeline window above the higher of the certified and finalized
//! heights. Proposal depth separately bounds how many blocks a proposal adds to its anchor.

use super::{
    capability::{AppJob, Capability, TimerCommand},
    chain::{ChainError, ChainState, parent_history},
    durability::{OrdinaryCarry, SignRequest},
    job::{Generation, IdSequence, Issued, SequenceId},
};
use crate::{
    History,
    multimmit::{
        scheme::Scheme,
        types::{BlockRef, CertificateId, ChainId, Context, TransactionBlockHeader},
    },
    types::Height,
};
use commonware_cryptography::{Digest, Hasher};
use core::time::Duration;
use std::collections::{BTreeMap, VecDeque};

/// Identifies one volatile application build request within a process generation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BuildId(u64);

impl SequenceId for BuildId {
    fn at(sequence: u64) -> Self {
        Self(sequence)
    }
}

/// Application build request for the local producer's next block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuildJob<D: Digest> {
    issued: Issued<BuildId>,
    reference: Option<CertificateId<D>>,
    parent: BlockRef<D>,
}

impl<D: Digest> BuildJob<D> {
    /// Returns the job's identity and issuing generation.
    pub(crate) const fn issued(&self) -> Issued<BuildId> {
        self.issued
    }

    /// Returns the context of the block this job builds.
    ///
    /// The payment reference is fixed when the job is issued, so it stays the same across
    /// asynchronous construction and custody.
    pub(crate) fn context(&self, epoch: crate::types::Epoch) -> Context<D> {
        let context = Context::new(
            epoch,
            self.parent.chain(),
            self.parent.height().next(),
            self.parent.digest(),
        )
        .expect("a build must target a height above genesis");
        self.reference.map_or(context, |id| context.payment(id))
    }

    /// Returns the producer parent.
    pub(crate) const fn parent(&self) -> BlockRef<D> {
        self.parent
    }
}

/// Completion of one application build request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuildCompletion<D: Digest> {
    issued: Issued<BuildId>,
    parent: BlockRef<D>,
    commitment: Option<D>,
}

impl<D: Digest> BuildCompletion<D> {
    /// Creates a matched build completion. `None` reports that no work was selected.
    ///
    /// A present commitment identifies a complete block selected by the attached application. The
    /// machine prepares descendants from this identity, but grants no signing authority until a
    /// matching [`CustodyCompletion`] proves the payload valid and durably retrievable.
    pub(crate) const fn new(
        issued: Issued<BuildId>,
        parent: BlockRef<D>,
        commitment: Option<D>,
    ) -> Self {
        Self {
            issued,
            parent,
            commitment,
        }
    }
}

/// Application custody request for one locally prepared producer block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CustodyJob<D: Digest> {
    issued: Issued<BuildId>,
    header: TransactionBlockHeader<D>,
}

impl<D: Digest> CustodyJob<D> {
    /// Returns the originating build's identity and issuing generation.
    pub(crate) const fn issued(&self) -> Issued<BuildId> {
        self.issued
    }

    /// Returns the prepared header whose body must enter custody.
    pub(crate) const fn header(&self) -> &TransactionBlockHeader<D> {
        &self.header
    }
}

/// Successful validation and durable custody of one locally prepared block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CustodyCompletion<D: Digest> {
    /// The task that finished, even if its block has since been superseded.
    pub(super) issued: Issued<BuildId>,
    header: TransactionBlockHeader<D>,
}

impl<D: Digest> CustodyCompletion<D> {
    /// Creates a custody completion.
    pub(crate) const fn new(issued: Issued<BuildId>, header: TransactionBlockHeader<D>) -> Self {
        Self { issued, header }
    }
}

/// Cancellation of custody work for one superseded prepared block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CustodyCancellation {
    issued: Issued<BuildId>,
}

impl CustodyCancellation {
    pub(crate) const fn new(issued: Issued<BuildId>) -> Self {
        Self { issued }
    }

    /// Returns the cancelled build's identity and issuing generation.
    pub(crate) const fn issued(self) -> Issued<BuildId> {
        self.issued
    }
}

/// A production deadline bound to one local parent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProductionTimer<D: Digest> {
    generation: Generation,
    parent: BlockRef<D>,
    delay: Duration,
}

impl<D: Digest> ProductionTimer<D> {
    /// Returns the parent this deadline is bound to.
    pub(crate) const fn parent(self) -> BlockRef<D> {
        self.parent
    }

    /// Returns the logical delay requested from the runtime.
    pub(crate) const fn delay(self) -> Duration {
        self.delay
    }
}

#[cfg(test)]
impl<D: Digest> ProductionTimer<D> {
    /// Returns the process generation owning this deadline.
    pub(crate) const fn generation(self) -> Generation {
        self.generation
    }
}

/// A locally built header moving through custody and signing.
#[derive(Clone, Debug)]
struct PreparedBuild<D: Digest> {
    issued: Issued<BuildId>,
    header: TransactionBlockHeader<D>,
    state: PreparedState,
}

/// How far a prepared build has moved toward signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreparedState {
    /// Custody was requested and has not completed.
    AwaitingCustody,
    /// Custody completed, so the header may be reserved for signing.
    Custodied,
    /// The header is reserved for signing.
    Reserved,
}

/// The local producer's current build and DA-certificate state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProducerProgress {
    chain: ChainId,
    produced: Height,
    certified: Height,
    window: Height,
    da_quorum: usize,
    pipeline_window: u64,
    prepared: usize,
    pipeline_blocked: bool,
    wake: bool,
    timer_armed: bool,
    build_pending: bool,
    production_credit: bool,
}

impl ProducerProgress {
    /// Returns the local producer chain.
    pub const fn chain(self) -> ChainId {
        self.chain
    }

    /// Returns the latest locally produced height.
    pub const fn produced(self) -> Height {
        self.produced
    }

    /// Returns the latest locally held DA-certified height.
    pub const fn certified(self) -> Height {
        self.certified
    }

    /// Returns the height the pipeline window starts from: the latest locally held DA-certified
    /// height, or a higher height finality reported for the chain.
    pub const fn window(self) -> Height {
        self.window
    }

    /// Returns the DA share quorum.
    pub const fn da_quorum(self) -> usize {
        self.da_quorum
    }

    /// Returns the maximum number of blocks the producer can prepare above [`Self::window`].
    pub const fn pipeline_window(self) -> u64 {
        self.pipeline_window
    }

    /// Returns how many locally prepared blocks the producer holds above its produced tip.
    pub const fn prepared(self) -> usize {
        self.prepared
    }

    /// Returns whether production has a pending wake.
    pub const fn wake(self) -> bool {
        self.wake
    }

    /// Returns whether the production delay timer is armed.
    pub const fn timer_armed(self) -> bool {
        self.timer_armed
    }

    /// Returns whether an application build is pending.
    pub const fn build_pending(self) -> bool {
        self.build_pending
    }

    /// Returns whether durable-effect capacity permits another build.
    pub const fn production_credit(self) -> bool {
        self.production_credit
    }

    /// Returns whether another build is blocked by the DA pipeline window.
    pub const fn pipeline_blocked(self) -> bool {
        self.pipeline_blocked
    }
}

/// What a build completion did to the pipeline.
pub(crate) enum BuildOutcome {
    /// The completion matched no pending build.
    Stale,
    /// The build's parent stopped being the planned tip, so the build was dropped.
    Superseded,
    /// The application selected no payload, so a production timer was armed.
    Empty,
    /// The build prepared a header and requested its custody.
    Prepared,
}

/// The local producer's pipeline for its own chain.
pub(crate) struct ProducerState<D: Digest> {
    /// The chain this node produces.
    pub(super) chain: ChainId,
    /// The newest block of this node's chain that it produced or adopted.
    pub(super) produced: BlockRef<D>,
    /// The contiguous producer reservations above the newest durable certificate.
    pub(super) headers: BTreeMap<Height, TransactionBlockHeader<D>>,
    /// Highest local header already sent to the validator, directly or as an ancestor.
    routed_through: Height,
    /// The armed production timer, if any.
    deadline: Option<ProductionTimer<D>>,
    /// The build waiting for its application completion.
    pending_build: Option<BuildJob<D>>,
    /// Prepared blocks above the produced tip, oldest first.
    prepared: VecDeque<PreparedBuild<D>>,
    /// Custody cancellations waiting for their runtime completion, with their issuing generations.
    cancelling_custody: BTreeMap<BuildId, Generation>,
    /// Whether the machine could fund a build when it last granted production credit.
    production_credit: bool,
    /// How long an empty build waits before the producer tries again.
    production_interval: Duration,
    /// A latched, coalescible opportunity to build.
    wake: bool,
    /// The build identifier sequence.
    next_job: IdSequence<BuildId>,
}

impl<D: Digest> ProducerState<D> {
    /// Returns a producer for `chain` whose newest block is `genesis`.
    pub(super) const fn new(
        chain: ChainId,
        genesis: BlockRef<D>,
        production_interval: Duration,
    ) -> Self {
        Self {
            chain,
            produced: genesis,
            headers: BTreeMap::new(),
            routed_through: genesis.height(),
            deadline: None,
            pending_build: None,
            prepared: VecDeque::new(),
            cancelling_custody: BTreeMap::new(),
            production_credit: false,
            production_interval,
            wake: false,
            next_job: IdSequence::new(),
        }
    }

    /// Returns the block the next build extends: the newest prepared block, else the newest
    /// produced one.
    fn planned_tip<H: Hasher<Digest = D>>(&self) -> BlockRef<D> {
        self.prepared
            .back()
            .map_or(self.produced, |prepared| prepared.header.block_ref::<H>())
    }
}

impl<S: Scheme, D: Digest> ChainState<S, D> {
    /// Snapshot the producer branch for a build, a custody check or a recovered payload.
    pub(super) fn parent_history<H: Hasher<Digest = D>>(
        &self,
        parent: BlockRef<D>,
        carry: &OrdinaryCarry<S, D>,
    ) -> History<D> {
        let chain = parent.chain();
        let da = &self.da.chains[chain.index()];
        parent_history(parent, self.da.genesis[chain.index()], None, |block| {
            if let Some(previous) = da.parent_of(block) {
                return Some(previous);
            }

            if let Some(header) = self.accountability.producer_header(chain, block.height())
                && header.block_ref::<H>() == block
            {
                return Some(header.parent_ref());
            }

            // A prepared parent may still be awaiting custody. The queue begins
            // immediately above the last produced header.
            let producer = self.producer.as_ref().filter(|p| p.chain == chain)?;
            let height = block.height();
            let prepared = height
                .previous()?
                .delta_from(producer.produced.height())
                .and_then(|delta| usize::try_from(delta.get()).ok())
                .and_then(|index| producer.prepared.get(index))
                .map(|entry| &entry.header);

            // An imported header may already be certified when local production
            // resumes. A carried header can also outlive its active slot.
            let header = prepared
                .or_else(|| carry.produced_at(height).map(|entry| entry.header()))
                .or_else(|| {
                    self.imported
                        .as_ref()?
                        .produced
                        .get(&(chain, height))
                        .map(|(header, _)| header)
                })?;
            (header.block_ref::<H>() == block).then(|| header.parent_ref())
        })
    }

    /// Returns the own chain's production state, if this node produces. `finalized` is the
    /// highest final block height finality reported, by chain index.
    pub(crate) fn producer_status<H: Hasher<Digest = D>>(
        &self,
        finalized: &[Height],
    ) -> Option<ProducerProgress> {
        let producer = self.producer.as_ref()?;
        let certified = self.da.chains[producer.chain.index()].certified_height();
        let window = window_base(certified, finalized, producer.chain);
        let pipeline_window = self.pipeline_window(producer.chain);

        Some(ProducerProgress {
            chain: producer.chain,
            produced: producer.produced.height(),
            certified,
            window,
            da_quorum: self.da_quorum,
            pipeline_window,
            prepared: producer.prepared.len(),
            pipeline_blocked: producer
                .planned_tip::<H>()
                .height()
                .get()
                .saturating_sub(window.get())
                >= pipeline_window,
            wake: producer.wake,
            timer_armed: producer.deadline.is_some(),
            build_pending: producer.pending_build.is_some(),
            production_credit: producer.production_credit,
        })
    }

    /// Latches one coalescible opportunity for the producer to build.
    pub(crate) const fn wake_producer(&mut self) {
        if let Some(producer) = &mut self.producer {
            producer.wake = true;
        }
    }

    /// Records whether the machine can fund a build this drive.
    pub(crate) const fn set_production_credit(&mut self, credit: bool) {
        if let Some(producer) = &mut self.producer {
            producer.production_credit = credit;
        }
    }

    /// Applies an application build completion, preparing the next header when it selected a
    /// payload.
    pub(crate) fn complete_build<H: Hasher<Digest = D>>(
        &mut self,
        completion: BuildCompletion<D>,
    ) -> Result<BuildOutcome, ChainError> {
        let Some(producer) = &mut self.producer else {
            return Ok(BuildOutcome::Stale);
        };
        let Some(pending) = producer.pending_build.as_ref() else {
            return Ok(BuildOutcome::Stale);
        };
        if completion.issued != pending.issued || completion.parent != pending.parent {
            return Ok(BuildOutcome::Stale);
        }
        if producer.planned_tip::<H>() != pending.parent {
            producer.pending_build = None;
            return Ok(BuildOutcome::Superseded);
        }
        let Some(commitment) = completion.commitment else {
            let timer = ProductionTimer {
                generation: pending.issued.generation(),
                parent: pending.parent,
                delay: producer.production_interval,
            };
            producer.pending_build = None;
            producer.wake = false;
            producer.deadline = Some(timer);
            self.capabilities
                .push(Capability::Timer(TimerCommand::Production(timer)));
            return Ok(BuildOutcome::Empty);
        };

        let job = producer
            .pending_build
            .take()
            .expect("the matched build must remain pending");
        let header = job.context(self.epoch).header(commitment);
        producer.prepared.push_back(PreparedBuild {
            issued: job.issued,
            header: header.clone(),
            state: PreparedState::AwaitingCustody,
        });
        producer.wake = true;
        self.capabilities
            .push(Capability::Application(AppJob::Custody(CustodyJob {
                issued: job.issued,
                header,
            })));
        Ok(BuildOutcome::Prepared)
    }

    /// Accepts custody for the prepared block that requested it, and returns whether that block was
    /// newly custodied.
    pub(crate) fn complete_custody(
        &mut self,
        completion: CustodyCompletion<D>,
    ) -> Result<bool, ChainError> {
        let Some(prepared) = self.producer.as_mut().and_then(|producer| {
            producer
                .prepared
                .iter_mut()
                .find(|prepared| prepared.issued == completion.issued)
        }) else {
            return Ok(false);
        };
        if prepared.header != completion.header {
            return Err(ChainError::CompletionMismatch);
        }
        match prepared.state {
            PreparedState::AwaitingCustody => prepared.state = PreparedState::Custodied,
            PreparedState::Custodied | PreparedState::Reserved => return Ok(false),
        }
        Ok(true)
    }

    /// Reconciles one runtime custody cancellation before replacement production resumes.
    pub(crate) fn complete_custody_cancellation(
        &mut self,
        cancellation: CustodyCancellation,
        generation: Generation,
    ) -> Result<bool, ChainError> {
        let issued = cancellation.issued;
        if issued.generation() != generation {
            return Ok(false);
        }
        let Some(producer) = &mut self.producer else {
            return Ok(false);
        };
        let Some(pending_generation) = producer.cancelling_custody.remove(&issued.id()) else {
            return Ok(false);
        };
        if pending_generation != issued.generation() {
            return Err(ChainError::CompletionMismatch);
        }
        producer.wake = true;
        Ok(true)
    }

    /// Returns the oldest custodied producer header not yet reserved for signing.
    pub(crate) fn pending_build_sign_request(&self) -> Option<SignRequest<S, D>> {
        self.producer
            .as_ref()?
            .prepared
            .front()
            .filter(|prepared| prepared.state == PreparedState::Custodied)
            .map(|prepared| SignRequest::TransactionBlock(prepared.header.clone()))
    }

    /// Marks the oldest custodied build as reserved for signing.
    pub(crate) fn mark_build_reserved(&mut self) {
        let prepared = self
            .producer
            .as_mut()
            .and_then(|producer| producer.prepared.front_mut())
            .expect("a custodied build must remain prepared until signing is reserved");
        debug_assert_eq!(prepared.state, PreparedState::Custodied);
        prepared.state = PreparedState::Reserved;
    }

    /// Returns the number of builds and prepared blocks still holding a build reservation.
    pub(crate) fn build_reservations(&self) -> usize {
        self.producer.as_ref().map_or(0, |producer| {
            usize::from(producer.pending_build.is_some())
                + producer
                    .prepared
                    .iter()
                    .filter(|prepared| prepared.state != PreparedState::Reserved)
                    .count()
        })
    }

    /// Consumes the production deadline `timer` and returns whether it was the armed one.
    pub(crate) fn fire_timer(&mut self, timer: ProductionTimer<D>) -> bool {
        let Some(producer) = self
            .producer
            .as_mut()
            .filter(|producer| producer.deadline == Some(timer))
        else {
            return false;
        };
        producer.deadline = None;
        producer.wake = true;
        true
    }

    /// Restores the contiguous producer suffix above the newest certificate.
    pub(crate) fn reconcile<H: Hasher<Digest = D>>(
        &mut self,
        headers: impl IntoIterator<Item = TransactionBlockHeader<D>>,
    ) -> Result<(), ChainError> {
        let Some((own_chain, produced)) = self
            .producer
            .as_ref()
            .map(|producer| (producer.chain, producer.produced))
        else {
            return Ok(());
        };
        let mut selected = BTreeMap::new();
        for header in headers {
            if header.chain() != own_chain {
                continue;
            }
            match selected.insert(header.height(), header.clone()) {
                Some(existing) if existing != header => {
                    return Err(ChainError::ProducerConflict);
                }
                _ => {}
            }
        }
        let certified = self.da.chains[own_chain.index()]
            .certified
            .last_key_value()
            .map(|(_, certified)| certified.block)
            .ok_or(ChainError::Context)?;

        // Covered signing requests and late signatures still supply history.
        // Only the suffix above the certificate needs custody on restart.
        selected.retain(|height, _| *height > certified.height());

        // A later certificate can displace the first reservation's parent.
        // Genesis and links between active reservations must still match.
        let mut tip = certified;
        for header in selected.values() {
            let must_extend = tip != certified || tip == self.da.genesis[own_chain.index()];
            if header.height().previous() != Some(tip.height())
                || (must_extend && header.parent() != tip.digest())
            {
                return Err(ChainError::ProducerConflict);
            }
            tip = header.block_ref::<H>();
        }
        if tip.height() < produced.height() {
            return Err(ChainError::ProducerConflict);
        }
        self.producer
            .as_mut()
            .expect("the producer must exist, as checked above")
            .headers = selected;
        self.advance_produced::<H>(tip);
        Ok(())
    }

    /// Records a durably signed header of this node's own chain.
    pub(crate) fn observe_producer_choice<H: Hasher<Digest = D>>(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) -> Result<(), ChainError> {
        let Some(producer) = self
            .producer
            .as_mut()
            .filter(|producer| producer.chain == header.chain())
        else {
            return Err(ChainError::ProducerConflict);
        };
        if let Some(existing) = producer.headers.get(&header.height()) {
            return if existing == header {
                Ok(())
            } else {
                Err(ChainError::ProducerConflict)
            };
        }
        let block = header.block_ref::<H>();
        let parent = producer.produced;
        if parent.height().get().checked_add(1) != Some(header.height().get())
            || parent.digest() != header.parent()
        {
            return Err(ChainError::ProducerConflict);
        }
        producer.headers.insert(header.height(), header.clone());
        self.advance_produced::<H>(block);
        Ok(())
    }

    /// Returns whether this node produces `chain`.
    pub(crate) fn produces(&self, chain: ChainId) -> bool {
        self.producer
            .as_ref()
            .is_some_and(|producer| producer.chain == chain)
    }

    /// Returns whether this node reserved this exact producer header.
    pub(crate) fn is_producer_header(&self, header: &TransactionBlockHeader<D>) -> bool {
        self.producer.as_ref().is_some_and(|producer| {
            producer.chain == header.chain()
                && producer.headers.get(&header.height()) == Some(header)
        })
    }

    /// A custodied block can arrive before its signed predecessors. Supply
    /// any missing links once, newest first, in validator command order.
    ///
    /// ```text
    /// reservations       G -> B1 -> B2 -> B3 -> B4
    /// prior delivery          B1
    /// B4's header names B3    B3 -> B2 -> B1  (two extra links)
    /// ```
    pub(super) fn custody_ancestors(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) -> Option<Vec<BlockRef<D>>> {
        if !self.is_producer_header(header) {
            return None;
        }
        let producer = self
            .producer
            .as_mut()
            .expect("a local block has a producer");
        let ancestors = producer
            .headers
            .range(..header.height())
            .rev()
            .take_while(|(height, _)| **height > producer.routed_through)
            .map(|(_, earlier)| earlier.parent_ref())
            .collect();
        producer.routed_through = producer.routed_through.max(header.height());
        Some(ancestors)
    }

    /// Moves the produced tip to `tip`, discarding the prepared prefix it covers.
    pub(super) fn advance_produced<H: Hasher<Digest = D>>(&mut self, tip: BlockRef<D>) {
        let Some(producer) = &mut self.producer else {
            return;
        };
        if producer.produced == tip {
            return;
        }

        let discarded = producer
            .prepared
            .iter()
            .position(|prepared| prepared.header.block_ref::<H>() == tip)
            .map_or(producer.prepared.len(), |position| position + 1);
        for _ in 0..discarded {
            let prepared = producer
                .prepared
                .pop_front()
                .expect("the discarded prepared prefix must be present");
            if prepared.state != PreparedState::AwaitingCustody {
                continue;
            }
            let previous = producer
                .cancelling_custody
                .insert(prepared.issued.id(), prepared.issued.generation());
            debug_assert!(previous.is_none());
            self.capabilities
                .push(Capability::Application(AppJob::CancelCustody(
                    CustodyCancellation::new(prepared.issued),
                )));
        }
        producer.produced = tip;
        producer.deadline = None;
        producer.wake = true;
    }

    /// Issues the next build when production credit, the pipeline window, and the producer's
    /// state all allow one. `finalized` is the highest final block height finality reported, by
    /// chain index.
    ///
    /// `carry_limit` caps the next height. A payment chain in a successor epoch or an epoch with a
    /// closing view also needs an L-QC `floor` to reference. A header the previous epoch already
    /// produced at the next height re-enters custody instead of a new build.
    pub(crate) fn drive<H: Hasher<Digest = D>>(
        &mut self,
        generation: Generation,
        finalized: &[Height],
        floor: Option<&crate::multimmit::types::Artifact<S, D>>,
        carry_limit: Option<Height>,
    ) -> Result<(), ChainError> {
        let Some(chain) = self.producer.as_ref().map(|producer| producer.chain) else {
            return Ok(());
        };
        let window = self.pipeline_window(chain);
        let payment = self.payment_chain(chain);
        let Some(producer) = &mut self.producer else {
            return Ok(());
        };
        let parent = producer.planned_tip::<H>();
        if !producer.production_credit
            || !producer.wake
            || producer.deadline.is_some()
            || producer.pending_build.is_some()
            || !producer.cancelling_custody.is_empty()
        {
            return Ok(());
        }
        let certified = self.da.chains[parent.chain().index()]
            .certified
            .last_key_value()
            .map(|(height, _)| *height)
            .ok_or(ChainError::Context)?;
        let certified = window_base(certified, finalized, parent.chain());
        let next = parent
            .height()
            .get()
            .checked_add(1)
            .ok_or(ChainError::HeightOverflow)?;
        if next.saturating_sub(certified.get()) > window {
            return Ok(());
        }
        if carry_limit.is_some_and(|limit| next > limit.get()) {
            return Ok(());
        }
        let reference =
            if payment && (self.config.successor || self.config.closing_view().is_some()) {
                let Some(crate::multimmit::types::Artifact::Lqc(proof)) = floor else {
                    return Ok(());
                };
                Some(proof.id::<H>())
            } else {
                None
            };
        let id = producer
            .next_job
            .issue()
            .ok_or(ChainError::IdentifierExhausted)?;
        let job = BuildJob {
            reference,
            issued: Issued::new(id, generation),
            parent,
        };
        producer.wake = false;
        if let Some((header, _)) = self
            .imported
            .as_ref()
            .and_then(|transfer| transfer.produced.get(&(chain, Height::new(next))))
        {
            if header.parent_ref() != parent {
                return Err(ChainError::Context);
            }
            producer.prepared.push_back(PreparedBuild {
                issued: job.issued,
                header: header.clone(),
                state: PreparedState::AwaitingCustody,
            });
            self.capabilities
                .push(Capability::Application(AppJob::Custody(CustodyJob {
                    issued: job.issued,
                    header: header.clone(),
                })));
            return Ok(());
        }
        producer.pending_build = Some(job.clone());
        self.capabilities
            .push(Capability::Application(AppJob::Build(job)));
        Ok(())
    }
}

/// Returns the base height for this producer's pipeline window.
///
/// An ordered tip can advance without carrying a new DA certificate. It opens production
/// credit independently of the certified anchor used for DA voting.
fn window_base(certified: Height, finalized: &[Height], chain: ChainId) -> Height {
    finalized
        .get(chain.index())
        .map_or(certified, |finalized| certified.max(*finalized))
}
