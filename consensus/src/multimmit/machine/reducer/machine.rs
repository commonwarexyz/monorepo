//! The [`Machine`] struct, its construction and restore, and normalized inspection.
//!
//! `Machine` owns every piece of protocol state in named parts:
//!
//! - [`DurableLedger`]: applied durable state and the artifact references it holds.
//! - [`ArtifactStore`]: retained artifacts and their retirement and future indexes.
//! - [`DependencyIndex`]: which dependencies are available, who provides them, and who waits.
//! - [`Pipeline`]: staged journal batches and the ordering of releases behind them.
//! - [`Completions`]: issued verification and signing work awaiting completion.
//! - Protocol partitions: [`ChainState`], [`ViewState`], [`FinalityState`],
//!   [`ResolutionState`], and accountability.
//! - [`PlacementState`]: how far local finality fixed the canonical order.
//! - [`Scheduler`]: which components have work ready.

#[cfg(any(test, feature = "mocks"))]
use super::store::vote_slot_key;
use super::{
    completions::Completions,
    dependencies::DependencyIndex,
    ledger::DurableLedger,
    persistence::Pipeline,
    store::{ArtifactState, ArtifactStore},
};
#[cfg(any(test, feature = "mocks"))]
use crate::multimmit::config::EARLY_ARTIFACTS_PER_SIGNER;
#[cfg(test)]
use crate::multimmit::machine::durability::OrdinaryCarry;
use crate::{
    Epochable as _,
    multimmit::{
        config::{Profile, Role},
        machine::{
            accountability::AccountabilityState,
            chain::ChainState,
            da::DaChoice,
            durability::{
                BatchId, Cursor, DurableState, EffectId, ReplayError, SignRequest, Snapshot,
                TransitionReason,
            },
            finality::FinalityState,
            input::{DaVotesOffer, StepStatus},
            job::{Generation, Issued},
            placement::PlacementState,
            producer::ProducerProgress,
            reducer::MAX_STAGED_BARRIERS,
            resolution::ResolutionState,
            scheduler::{ProtocolComponent, Scheduler, WorkKey},
            verification::JobId,
            view::{TimeoutCutoff, ViewState},
        },
        order::Lanes,
        scheme::Scheme,
        types::{
            Artifact, ArtifactId, BlockRef, ChainId, Context, DaCertificate, FinalityFact,
            PoolSummary, ViewProof, genesis_history,
        },
    },
    types::{Epoch, Height, Participant, View},
};
use commonware_cryptography::{Digest, Hasher};

/// One producer chain's local progress for diagnostics.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChainProgress {
    chain: ChainId,
    finalized: Height,
    certified: Height,
    da_voted: Height,
    known: Height,
}

impl ChainProgress {
    /// Returns the producer chain.
    pub const fn chain(self) -> ChainId {
        self.chain
    }

    /// Returns the greatest height established by retained local finality.
    pub const fn finalized(self) -> Height {
        self.finalized
    }

    /// Returns the greatest height backed by a retained DA certificate.
    pub const fn certified(self) -> Height {
        self.certified
    }

    /// Returns the greatest height covered by a retained local DA vote.
    pub const fn da_voted(self) -> Height {
        self.da_voted
    }

    /// Returns the greatest locally usable, certified, or finalized height.
    pub const fn known(self) -> Height {
        self.known
    }
}

/// Local machine state for diagnostics. It includes staged changes that the journal has
/// yet to acknowledge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection<D: Digest> {
    epoch: Epoch,
    progress: CoreProgress,
    generation: Generation,
    cursor: Cursor,
    lifecycle: Lifecycle,
    cached_artifacts: usize,
    pending_artifacts: usize,
    waiting_artifacts: usize,
    ready_artifacts: Vec<ArtifactId<D>>,
    dropped_artifacts: usize,
    verification_jobs: Vec<JobId>,
    pending_barrier: Option<BatchId>,
    local_artifacts: usize,
    outbox: Vec<EffectId>,
    resolution_jobs: usize,
    chain_progress: Vec<ChainProgress>,
    pools: Vec<PoolSummary<D>>,
    finality: Vec<FinalityFact<D>>,
    retained_artifact_references: usize,
    nullification_suffix: u64,
    view_records: usize,
}

/// Lightweight operational projection for actor-owned metrics.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct CoreProgress {
    pub(crate) view: View,
    pub(crate) retired_view: View,
    pub(crate) finality_floor: View,
    pub(crate) proposal_anchor_view: View,
    pub(crate) produced_blocks: u64,
    pub(crate) producer: Option<ProducerProgress>,
    pub(crate) artifact_cache_occupancy: usize,
    pub(crate) artifact_cache_capacity: usize,
    pub(crate) remote_artifact_capacity: usize,
    pub(crate) local_artifact_capacity: usize,
    pub(crate) verification_jobs: usize,
    pub(crate) verification_artifacts: usize,
    pub(crate) dependency_waiters: usize,
    pub(crate) outbox_occupancy: usize,
    pub(crate) ready_work: usize,
    pub(crate) verification_job_capacity: usize,
    pub(crate) future_artifacts: usize,
    pub(crate) timeout_cutoff_vote: bool,
    pub(crate) timeout_cutoff_timeout: bool,
}

impl<D: Digest> Inspection<D> {
    /// Returns the machine's immutable epoch.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Returns the current local view.
    pub const fn view(&self) -> View {
        self.progress.view
    }

    /// Returns the local producer's build and DA-certificate state.
    pub const fn producer(&self) -> Option<ProducerProgress> {
        self.progress.producer
    }

    /// Returns the number of artifacts pinned by durable safety state.
    pub const fn retained_artifact_references(&self) -> usize {
        self.retained_artifact_references
    }

    /// Returns the length of the nullification suffix above the proposal anchor.
    pub const fn nullification_suffix(&self) -> u64 {
        self.nullification_suffix
    }

    /// Returns the number of messages, certificates and parents held in view records.
    pub const fn view_records(&self) -> usize {
        self.view_records
    }

    /// Returns the view through which the machine has retired old view state.
    pub const fn retired_view(&self) -> View {
        self.progress.retired_view
    }

    /// Returns the view through which an L-QC has retired consensus signing, or zero.
    pub const fn finality_floor(&self) -> View {
        self.progress.finality_floor
    }

    /// Returns the current completion-correlation generation.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) const fn generation(&self) -> Generation {
        self.generation
    }

    /// Returns the journal cursor of the newest applied event, staged or acknowledged.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) const fn cursor(&self) -> Cursor {
        self.cursor
    }

    /// Returns whether normal live inputs may be processed.
    pub const fn is_live(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Live)
    }

    /// Returns whether silent journal replay is still permitted.
    pub const fn is_recovering(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Recovering)
    }

    /// Returns the number of retained artifact records.
    pub const fn cached_artifacts(&self) -> usize {
        self.cached_artifacts
    }

    /// Returns the number of artifacts awaiting cryptographic verification.
    pub const fn pending_artifacts(&self) -> usize {
        self.pending_artifacts
    }

    /// Returns the number of authenticated artifacts waiting on immutable dependencies.
    pub const fn waiting_artifacts(&self) -> usize {
        self.waiting_artifacts
    }

    /// Returns authenticated artifacts whose immutable dependencies are available.
    pub fn ready_artifacts(&self) -> &[ArtifactId<D>] {
        &self.ready_artifacts
    }

    /// Returns the number of locally created artifacts not yet placed as ready or waiting.
    pub const fn dropped_artifacts(&self) -> usize {
        self.dropped_artifacts
    }

    /// Returns the number of retained future-view artifacts.
    pub const fn future_artifacts(&self) -> usize {
        self.progress.future_artifacts
    }

    /// Returns the number of outstanding verification jobs.
    pub const fn verification_jobs_len(&self) -> usize {
        self.verification_jobs.len()
    }

    /// Returns outstanding verification jobs in deterministic identifier order.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn verification_jobs(&self) -> &[JobId] {
        &self.verification_jobs
    }

    /// Returns whether a persistence barrier is awaiting its journal sync.
    pub const fn persistence_pending(&self) -> bool {
        self.pending_barrier.is_some()
    }

    /// Returns the exact pending persistence barrier, if any.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) const fn pending_barrier(&self) -> Option<BatchId> {
        self.pending_barrier
    }

    /// Returns the number of locally signed or assembled artifacts the machine retains.
    pub const fn local_artifacts(&self) -> usize {
        self.local_artifacts
    }

    /// Counts outstanding signing reservations and publications.
    pub const fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// Returns the IDs of outstanding signing reservations and publications in order.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn outbox(&self) -> &[EffectId] {
        &self.outbox
    }

    /// Returns the number of locally authorized producer blocks.
    pub const fn produced_blocks(&self) -> u64 {
        self.progress.produced_blocks
    }

    /// Returns the number of deduplicated view-proof requests.
    pub const fn resolution_jobs(&self) -> usize {
        self.resolution_jobs
    }

    /// Returns local progress for every producer chain in canonical chain order.
    pub fn chain_progress(&self) -> &[ChainProgress] {
        &self.chain_progress
    }

    /// Returns arrival-first direct vote pools in leader order.
    pub fn pools(&self) -> &[PoolSummary<D>] {
        &self.pools
    }

    /// Returns the latest direct and certificate-backed finality facts.
    pub fn finality(&self) -> &[FinalityFact<D>] {
        &self.finality
    }
}

/// Which DA work the DA component tries before driving its producer chain.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum DaOrder {
    /// Advance a DA certificate first.
    #[default]
    CertificateFirst,
    /// Drive the chain first because the previous quantum advanced a certificate.
    ChainFirst,
}

/// Which views the view component assembles certificates for.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum ViewCertificates {
    /// Only the current view.
    #[default]
    CurrentOnly,
    /// The current view, then a deferred view the DA component found room for.
    WithDeferred,
}

/// Startup phase governing which machine inputs may be reduced.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lifecycle {
    Fresh,
    Recovering,
    Live,
}

/// The single owner of all Multimmit protocol state for one epoch.
pub(crate) struct Machine<H: Hasher, S: Scheme> {
    /// The immutable construction profile.
    pub(in crate::multimmit::machine) profile: Profile<H::Digest>,
    /// The startup phase that gates which inputs may be reduced.
    pub(in crate::multimmit::machine) lifecycle: Lifecycle,
    /// Applied durable state and its reference ledgers.
    pub(in crate::multimmit::machine) durable: DurableLedger<S, H::Digest>,
    /// Retained artifacts and their indexes.
    pub(in crate::multimmit::machine) store: ArtifactStore<S, H::Digest>,
    /// Dependency availability, providers, and waiters.
    pub(in crate::multimmit::machine) dependencies: DependencyIndex<H::Digest>,
    /// Staged batches and release ordering.
    pub(in crate::multimmit::machine) pipeline: Pipeline<S, H::Digest>,
    /// Issued work whose completions are outstanding or parked.
    pub(in crate::multimmit::machine) completions: Completions<S, H::Digest>,
    /// Fault evidence gathered from verified artifacts.
    pub(in crate::multimmit::machine) accountability: AccountabilityState<H::Digest>,
    /// Participants proven faulty and not yet handed out in a quarantine capability.
    pub(in crate::multimmit::machine) quarantine: Vec<Participant>,
    /// Which DA work the next DA drive tries first.
    pub(in crate::multimmit::machine) da_order: DaOrder,
    /// Which views the view component assembles certificates for.
    pub(in crate::multimmit::machine) view_certificates: ViewCertificates,
    /// Producer chain and data-availability state.
    pub(in crate::multimmit::machine) chain: ChainState<S, H::Digest>,
    /// Per-view consensus state.
    pub(in crate::multimmit::machine) views: ViewState<S, H::Digest>,
    /// Finality claims, proofs, and L-QC aggregation.
    pub(in crate::multimmit::machine) finality: FinalityState<S, H::Digest>,
    /// Placement of producer blocks that local finality fixed, reported but never persisted.
    pub(in crate::multimmit::machine) placement: PlacementState<H::Digest>,
    /// Outstanding view-proof and DA certificate requests.
    pub(in crate::multimmit::machine) resolution: ResolutionState<S, H::Digest>,
    /// Components with ready work.
    pub(in crate::multimmit::machine) scheduler: Scheduler,
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Returns application payloads that must be reverified before recovered authority is released.
    pub(crate) fn recovered_payloads(&self) -> Vec<(Context<H::Digest>, H::Digest)> {
        self.chain.recovered_payloads()
    }

    /// Creates an empty machine at live view one for the configured epoch.
    pub(crate) fn new(profile: Profile<H::Digest>) -> Self {
        let resources = profile.resources();
        let genesis = profile.protocol().genesis();
        let chain = ChainState::new(&profile);
        let views = ViewState::new::<H>(&profile);
        let finality = FinalityState::new(&profile);
        let resolution = ResolutionState::new();
        let produced_height = match profile.role() {
            Role::Validator(participant) => profile
                .protocol()
                .producer_chain(participant)
                .map_or_else(Height::zero, |chain| {
                    profile.protocol().genesis().tips()[chain.get() as usize].height()
                }),
            Role::Observer => Height::zero(),
        };
        let genesis_tips = genesis.tips().to_vec();
        let safe_ordered_heights = genesis_tips.iter().map(BlockRef::height).collect();
        let opening_only = profile.protocol().opening();
        let placement = PlacementState::new(
            genesis_history::<H>(genesis),
            &genesis_tips,
            Lanes::from_parameters(profile.protocol().parameters()),
        );
        Self {
            profile,
            lifecycle: Lifecycle::Fresh,
            durable: DurableLedger::new(
                DurableState::new(genesis_tips, produced_height, opening_only),
                safe_ordered_heights,
            ),
            store: ArtifactStore::new(),
            dependencies: DependencyIndex::new(),
            pipeline: Pipeline::new(),
            completions: Completions::new(),
            accountability: AccountabilityState::new(resources.max_cached_artifacts()),
            quarantine: Vec::new(),
            da_order: DaOrder::CertificateFirst,
            view_certificates: ViewCertificates::CurrentOnly,
            chain,
            views,
            finality,
            placement,
            resolution,
            scheduler: Scheduler::new(resources.max_outbox_effects()),
        }
    }

    /// Restores the last acknowledged snapshot and enters silent replay mode.
    pub(crate) fn restore(
        profile: Profile<H::Digest>,
        snapshot: Snapshot<S, H::Digest>,
    ) -> Result<Self, ReplayError> {
        let (view, safe_ordered) = snapshot.validate::<H>(&profile)?;
        let mut machine = Self::new(profile);
        machine.durable.state = snapshot.into_state();
        machine.durable.safe_ordered_heights = safe_ordered;
        machine.refresh_carry_pressure();
        machine.pipeline.acked = machine.durable.state.cursor;
        machine.views.restore_slots(view.slots);
        machine
            .chain
            .da
            .restore(
                &machine.durable.state.certified_tips,
                &machine.durable.state.da_safety_heights,
            )
            .map_err(|_| ReplayError::Transition(TransitionReason::ChainState))?;

        // Rebuild the reference ledgers and signing reservations from the restored state.
        machine.durable.artifact_references = machine.durable.state.artifact_references::<H>();
        machine.durable.effect_ids = machine
            .durable
            .state
            .effect_ids()
            .map(|id| {
                let effect = machine
                    .durable_effect(id)
                    .expect("a durable effect identifier must name an outstanding effect");
                (id, Self::effect_artifact_ids(&effect))
            })
            .collect();
        for (id, effect) in machine.durable.state.signing_reservations.iter() {
            machine
                .chain
                .reserve_signing(*id, effect)
                .map_err(|_| ReplayError::Transition(TransitionReason::ChainState))?;
        }
        machine.durable.signing_reservations = machine.durable.state.signing_reservations();
        machine.views.observe_nullified(
            machine.durable.state.nullified.clone(),
            machine.durable.state.view,
        );

        // Local artifacts and pending signing requests both hold producer headers and DA
        // choices, so reconciliation reads both.
        let local = machine
            .durable
            .state
            .local
            .values()
            .map(|artifact| artifact.as_ref());
        let headers: Vec<_> = local
            .clone()
            .filter_map(|artifact| match artifact {
                Artifact::TransactionBlock(block) => Some(block.header().clone()),
                _ => None,
            })
            .chain(
                machine
                    .durable
                    .state
                    .sign_requests()
                    .filter_map(|request| match request {
                        SignRequest::TransactionBlock(header) => Some(header.clone()),
                        _ => None,
                    }),
            )
            .collect();
        machine
            .chain
            .reconcile::<H>(headers)
            .map_err(|_| ReplayError::Transition(TransitionReason::ChainState))?;
        let da_headers: Vec<_> = local
            .filter_map(|artifact| match artifact {
                Artifact::DaVote(vote) => Some(vote.header().clone()),
                _ => None,
            })
            .chain(
                machine
                    .durable
                    .state
                    .sign_requests()
                    .filter_map(|request| match request {
                        SignRequest::DaVote(request) => Some(request.header().clone()),
                        _ => None,
                    }),
            )
            .collect();
        machine
            .chain
            .da
            .reconcile_choices::<H>(da_headers)
            .map_err(|_| ReplayError::Transition(TransitionReason::ChainState))?;

        // Rebuild view and DA state from signing requests, local artifacts, and forwarded exits.
        for request in machine.durable.state.sign_requests() {
            machine
                .views
                .observe_sign_request(request)
                .map_err(|_| ReplayError::Transition(TransitionReason::ViewState))?;
        }
        for artifact in machine.durable.state.local.values() {
            if let Artifact::DaCertificate(certificate) = artifact.as_ref() {
                machine
                    .chain
                    .da
                    .install_certificate(certificate.block_ref::<H>(), certificate.clone())
                    .map_err(|_| ReplayError::Transition(TransitionReason::ChainState))?;
            }
            if matches!(artifact.as_ref(), Artifact::Vqc(_)) {
                machine
                    .views
                    .retain_vqc_parent::<H>(artifact)
                    .map_err(|_| ReplayError::Transition(TransitionReason::ViewState))?;
            }
            machine
                .views
                .observe_durable_artifact(artifact)
                .map_err(|_| ReplayError::Transition(TransitionReason::ViewState))?;
        }
        for artifact in machine
            .durable
            .state
            .forwarded_vqcs
            .values()
            .chain(machine.durable.state.forwarded_nullifications.values())
        {
            machine.views.observe_forwarded::<H>(artifact);
        }
        machine.retire_view_history()?;

        // Replay rejects a transition that leaves a publication family over its bound, so a
        // checkpoint over the bound under this profile is rejected alike.
        if !machine.discharges_fit(&[]) {
            return Err(ReplayError::Transition(TransitionReason::Obligation));
        }
        machine.lifecycle = Lifecycle::Recovering;
        Ok(machine)
    }

    /// Returns the immutable local construction profile.
    pub(crate) const fn profile(&self) -> &Profile<H::Digest> {
        &self.profile
    }

    /// Checks that the retirement indices mirror the retained artifact map exactly.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn assert_artifact_indices(&self) {
        let mut by_view = 0usize;
        for (view, ids) in &self.store.by_view {
            assert!(
                !ids.is_empty(),
                "view index bucket at {view:?} must not be empty"
            );
            for id in ids {
                let entry = self
                    .store
                    .artifacts
                    .get(id)
                    .expect("an indexed artifact must be retained");
                assert_eq!(
                    entry.artifact.view(),
                    Some(*view),
                    "view index must match the artifact's view"
                );
                by_view += 1;
            }
        }
        let mut by_position = 0usize;
        for (position, ids) in &self.store.by_position {
            assert!(
                !ids.is_empty(),
                "position index bucket at {position:?} must not be empty"
            );
            for id in ids {
                let entry = self
                    .store
                    .artifacts
                    .get(id)
                    .expect("an indexed artifact must be retained");
                let indexed = entry.artifact.chain_position().unwrap_or_else(|| {
                    panic!("position index must hold only chain artifacts: {entry:?}")
                });
                assert_eq!(indexed, *position);
                by_position += 1;
            }
        }
        let expected_views = self
            .store
            .artifacts
            .values()
            .filter(|entry| entry.artifact.view().is_some())
            .count();
        let expected_positions = self
            .store
            .artifacts
            .values()
            .filter(|entry| {
                matches!(
                    entry.artifact.as_ref(),
                    Artifact::TransactionBlock(_)
                        | Artifact::DaVote(_)
                        | Artifact::DaCertificate(_)
                )
            })
            .count();
        assert_eq!(
            by_view, expected_views,
            "view index must cover every view artifact"
        );
        assert_eq!(
            by_position, expected_positions,
            "position index must cover every chain artifact"
        );

        // The verified-block index lists exactly the ready producer blocks at each position, and
        // the vote-slot index exactly the votes retained from peers.
        for (position, blocks) in &self.store.verified_blocks {
            assert!(
                blocks.iter().any(Option::is_some),
                "verified-block bucket at {position:?} must not be empty"
            );
            for id in blocks.iter().flatten() {
                let entry = self
                    .store
                    .artifacts
                    .get(id)
                    .expect("an indexed verified block must be retained");
                assert!(
                    matches!(entry.state, ArtifactState::Ready),
                    "indexed verified block {id:?} must be ready"
                );
                assert!(
                    matches!(entry.artifact.as_ref(), Artifact::TransactionBlock(block)
                        if (block.header().chain(), block.header().height()) == *position),
                    "verified-block index entry at {position:?} must be a block at that position"
                );
            }
        }
        for (key, slot) in &self.store.vote_slots {
            for id in [Some(slot.first), slot.conflicting].into_iter().flatten() {
                let entry = self
                    .store
                    .artifacts
                    .get(&id)
                    .expect("a slotted vote must be retained");
                assert!(
                    matches!(entry.artifact.as_ref(), Artifact::DaVote(vote) if vote_slot_key(vote) == *key),
                    "vote-slot index entry at {key:?} must be a vote for that slot"
                );
            }
        }
        for (id, entry) in &self.store.artifacts {
            match entry.artifact.as_ref() {
                Artifact::TransactionBlock(block)
                    if matches!(entry.state, ArtifactState::Ready) =>
                {
                    let position = (block.header().chain(), block.header().height());
                    assert!(
                        self.store
                            .verified_blocks
                            .get(&position)
                            .is_some_and(|blocks| blocks.contains(&Some(*id))),
                        "ready producer block {id:?} must be in the verified-block index"
                    );
                }
                Artifact::DaVote(vote) if entry.local_exposure.is_none() => {
                    assert!(
                        self.store
                            .vote_slots
                            .get(&vote_slot_key(vote))
                            .is_some_and(|slot| slot.first == *id || slot.conflicting == Some(*id)),
                        "peer vote {id:?} must hold its slot"
                    );
                }
                _ => {}
            }
        }

        // The waiter index lists exactly the entries waiting on each dependency.
        let waiting = self
            .store
            .artifacts
            .values()
            .filter(|entry| matches!(entry.state, ArtifactState::Waiting(_)))
            .count();
        assert_eq!(
            waiting, self.dependencies.waiting,
            "the waiting count must match the entries waiting on a dependency"
        );

        // A signer holds at most its share of early messages, each of them retained.
        for (signer, held) in &self.store.early {
            assert!(!held.is_empty(), "the share of {signer} must not be empty");
            assert!(
                held.len() <= EARLY_ARTIFACTS_PER_SIGNER,
                "{signer} must hold at most its share of early messages"
            );
            assert!(
                held.iter()
                    .all(|(_, id)| self.store.artifacts.contains_key(id)),
                "every early message of {signer} must be retained"
            );
        }

        // A ready V-QC is cached exactly while the view state holds it as a proposal parent, so a
        // duplicate can never answer for a parent that is gone.
        for (id, entry) in &self.store.artifacts {
            if matches!(entry.artifact.as_ref(), Artifact::Vqc(_))
                && matches!(entry.state, ArtifactState::Ready)
                && self.lifecycle == Lifecycle::Live
            {
                assert!(
                    self.views.holds_parent(&id.certificate()),
                    "ready V-QC {id:?} must be a retained parent"
                );
            }
        }

        // A V-QC that durable state holds stays a proposal parent whether or not it is cached. One
        // derived from an L-QC has no cache entry, so only the view state can answer for it.
        if self.lifecycle == Lifecycle::Live {
            let state = &self.durable.state;
            let held = state
                .local
                .values()
                .chain(&state.proposal_anchor)
                .chain(state.forwarded_vqcs.values())
                .filter(|artifact| matches!(artifact.as_ref(), Artifact::Vqc(_)));
            for artifact in held {
                let id = artifact.id::<H>();
                assert!(
                    self.views.holds_parent(&id.certificate()),
                    "durable V-QC {id:?} must be a retained parent"
                );
            }
        }

        // The finality pool tiers hold slots only for pools in use.
        self.finality.assert_capacity();
        for (id, entry) in &self.store.artifacts {
            if let ArtifactState::Waiting(missing) = &entry.state {
                assert!(
                    self.dependencies
                        .waiters
                        .get(missing)
                        .is_some_and(|waiters| waiters.contains(id)),
                    "waiting artifact {id:?} must be in the waiter index"
                );
            }
        }
        for (dependency, waiters) in &self.dependencies.waiters {
            assert!(
                !waiters.is_empty(),
                "waiter bucket for {dependency:?} must not be empty"
            );
            for id in waiters {
                assert!(
                    matches!(
                        self.store.artifacts.get(id).map(|entry| &entry.state),
                        Some(ArtifactState::Waiting(missing)) if missing == dependency
                    ),
                    "waiter {id:?} must wait on {dependency:?}"
                );
            }
        }

        // Every retained artifact that retirement could currently forget is queued for the next
        // pass or sits in a retired range the sweep has not reached yet.
        for (id, entry) in &self.store.artifacts {
            if !self.forgettable(id, entry) {
                continue;
            }
            let view = entry.artifact.view();
            let view_retired = view.is_some_and(|view| view <= self.durable.state.retired_view);
            let view_unswept =
                view.is_some_and(|view| self.store.swept_view.is_none_or(|swept| swept < view));
            let position = match entry.artifact.as_ref() {
                Artifact::TransactionBlock(block) => Some(block.header()),
                Artifact::DaVote(vote) => Some(vote.header()),
                Artifact::DaCertificate(certificate) => Some(certificate.header()),
                _ => None,
            }
            .map(|header| (header.chain().get() as usize, header.height()));
            let position_retired = position.is_some_and(|(chain, height)| {
                height <= self.durable.state.certified_tips[chain].height()
            });
            let position_unswept = position.is_some_and(|(chain, height)| {
                self.store
                    .swept_floors
                    .get(chain)
                    .copied()
                    .flatten()
                    .is_none_or(|swept| swept < height)
            });
            let forgettable = match entry.state {
                ArtifactState::Ready => view_retired || position_retired,
                ArtifactState::Waiting(_) => view_retired,
                _ => false,
            };
            if !forgettable {
                continue;
            }
            assert!(
                self.store.retirement_pending.contains(id)
                    || (view_retired && view_unswept)
                    || (position_retired && position_unswept),
                "retirable artifact {id:?} must be queued or in an unswept retired range"
            );
        }
    }

    /// Returns whether another machine-owned quantum is ready, as scheduled work or a staged batch
    /// awaiting hand-off.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn work_remaining(&self) -> bool {
        self.scheduler.has_work() || self.next_staged_index().is_some()
    }

    /// Projects current state for deterministic tests, including staged changes.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn live_snapshot_for_test(&self) -> Snapshot<S, H::Digest> {
        Snapshot::new(
            self.profile.protocol().epoch(),
            self.profile.role(),
            self.durable.state.clone(),
        )
    }

    /// Returns a snapshot of acknowledged state, or `None` while staged changes await durability.
    pub(crate) fn checkpoint_cut(&self) -> Option<Snapshot<S, H::Digest>> {
        (self.pipeline.staged.is_empty() && self.durable.state.cursor == self.pipeline.acked).then(
            || {
                Snapshot::new(
                    self.profile.protocol().epoch(),
                    self.profile.role(),
                    self.durable.state.clone(),
                )
            },
        )
    }

    /// Checks that the checkpoint this machine would cut now, if any, restores unchanged.
    #[cfg(any(test, feature = "fuzz"))]
    pub(in crate::multimmit::machine) fn assert_cut_restores(&self) {
        let Some(cut) = self.checkpoint_cut() else {
            return;
        };
        let restored = Self::restore(self.profile.clone(), cut)
            .unwrap_or_else(|error| panic!("a checkpoint cut must restore: {error}"));
        assert!(restored.durable.state == self.durable.state);
    }

    /// Returns the durable transition floor and the retained view proofs, from which the resolver
    /// rebuilds its volatile custody after startup.
    pub(crate) fn resolver_seed(&self) -> (View, Vec<ViewProof<S, H::Digest>>) {
        (
            self.durable.state.retired_view,
            self.durable.state.resolver_proofs(),
        )
    }

    /// Returns the durable DA certificates of the chains' certified tips. The resolver serves them
    /// to peers that missed them.
    pub(crate) fn resolver_certificates(&self) -> Vec<DaCertificate<S, H::Digest>> {
        self.durable
            .state
            .local
            .values()
            .filter_map(|artifact| match artifact.as_ref() {
                Artifact::DaCertificate(certificate) => Some(certificate.clone()),
                _ => None,
            })
            .collect()
    }

    /// Returns the number of nullifications retained above the proposal anchor.
    pub(crate) fn nullification_suffix(&self) -> u64 {
        let state = &self.durable.state;
        let from = state
            .nullified
            .reach()
            .max(self.usable_proposal_anchor_view().next());
        state.view.get().saturating_sub(from.get())
    }

    /// Returns the number of artifacts pinned by durable safety state.
    pub(crate) fn retained_artifact_references(&self) -> usize {
        self.durable.artifact_references.len()
    }

    /// Returns the number of staged group-commit batches not yet acknowledged as durable.
    pub(crate) fn staged_barriers(&self) -> usize {
        self.pipeline.staged.len()
    }

    /// Returns whether another protocol turn may reserve durable state.
    pub(crate) fn has_persistence_capacity(&self) -> bool {
        self.pipeline.staged.len() < MAX_STAGED_BARRIERS
    }

    /// Returns whether any protocol component has scheduled work.
    pub(crate) fn has_component_work(&self) -> bool {
        self.scheduler.has_work()
    }

    /// Returns whether the next poll begins this node's vote pass for the current view.
    ///
    /// A poll drives the view component when it is the first ready key, and that drive begins the
    /// pass when the view's timer has not fired (a fired timer can take the cutoff path first) and
    /// the view state would begin a vote pass. A pass begun after its view's timer fired is
    /// therefore not reported here. The check allocates nothing. The proposal validity check
    /// compares the proposal against its parent's cached commitment and runs only once the cheaper
    /// conditions hold.
    pub(crate) fn vote_build_due(&self) -> bool {
        let view = self.durable.state.view;
        self.scheduler.peek() == Some(WorkKey::Drive(ProtocolComponent::View))
            && self.views.timeout_cutoff(view).is_none()
            && self.views.vote_pass_begins(view).unwrap_or(false)
    }

    fn project_chain_progress(&self, finality: &[FinalityFact<H::Digest>]) -> Vec<ChainProgress> {
        let mut finalized = self
            .profile
            .protocol()
            .genesis()
            .tips()
            .iter()
            .map(|tip| tip.height())
            .collect::<Vec<_>>();
        for fact in finality {
            for block in fact.blocks() {
                let height = &mut finalized[block.chain().get() as usize];
                *height = (*height).max(block.height());
            }
        }
        self.chain
            .tip_heights()
            .into_iter()
            .enumerate()
            .map(|(index, heights)| {
                let finalized = finalized[index];
                ChainProgress {
                    chain: ChainId::new(index as u32),
                    finalized,
                    certified: heights.certified,
                    da_voted: heights.da_voted,
                    known: heights.known.max(finalized),
                }
            })
            .collect()
    }

    /// Returns whether work issued as `issued` belongs to the current process generation.
    pub(crate) fn is_current<Id: Copy>(&self, issued: Issued<Id>) -> bool {
        issued.generation() == self.durable.state.generation
    }

    /// Returns the process generation that issues volatile work.
    pub(crate) const fn generation(&self) -> Generation {
        self.durable.state.generation
    }

    /// Returns the current view.
    pub(crate) const fn view(&self) -> View {
        self.durable.state.view
    }

    /// Returns the highest view retired by compaction.
    #[cfg(test)]
    pub(crate) const fn retired_view(&self) -> View {
        self.durable.state.retired_view
    }

    /// Returns the L-QC that proves finality through the signing floor, if one was admitted.
    #[cfg(test)]
    pub(crate) fn signing_floor(&self) -> Option<&Artifact<S, H::Digest>> {
        self.durable.state.signing_floor.as_deref()
    }

    /// Returns the V-QC the next proposal builds on, if one was selected.
    #[cfg(test)]
    pub(crate) fn anchor_vqc(&self) -> Option<&Artifact<S, H::Digest>> {
        self.durable.state.proposal_anchor.as_deref()
    }

    /// Returns `chain`'s durable certified tip height, or zero before any certificate.
    pub(crate) fn certified_height(&self, chain: ChainId) -> Height {
        self.durable
            .state
            .certified_height(chain)
            .unwrap_or_default()
    }

    /// Returns `chain`'s durable safe ordered height, derived from genesis and `signing_floor`.
    pub(crate) fn safe_ordered_height(&self, chain: ChainId) -> Height {
        self.durable
            .safe_ordered_heights
            .get(chain.index())
            .copied()
            .unwrap_or_default()
    }

    /// Returns whether `(chain, height)` lies within the configured per-chain ordinary carry
    /// horizon above the durable safe ordered tip.
    pub(crate) fn carry_permits(&self, chain: ChainId, height: Height) -> bool {
        let Some(horizon) = self.profile.carry_horizon() else {
            return true;
        };
        if self.profile.protocol().payment_chain(chain) {
            return true;
        }
        let Some(&floor) = self.durable.safe_ordered_heights.get(chain.index()) else {
            return false;
        };
        height.get().saturating_sub(floor.get()) <= horizon as u64
    }

    /// Sets the carry-pressure flag once `height` exhausts `chain`'s carry horizon.
    ///
    /// Between floor advances both DA and producer heights only increase, so checking the changed
    /// chain alone on each reservation or certificate keeps the flag current.
    pub(in crate::multimmit::machine) fn note_carry_height(
        &mut self,
        chain: ChainId,
        height: Height,
    ) {
        if !self.durable.carry_full && self.carry_exhausted(chain, height) {
            self.durable.carry_full = true;
        }
    }

    fn carry_exhausted(&self, chain: ChainId, height: Height) -> bool {
        self.profile.carry_horizon().is_some_and(|limit| {
            height
                .get()
                .saturating_sub(self.safe_ordered_height(chain).get())
                >= limit as u64
                && !self.profile.protocol().payment_chain(chain)
        })
    }

    /// Recomputes the carry-pressure flag over every chain.
    ///
    /// A new floor can free some chains while others remain at capacity.
    pub(in crate::multimmit::machine) fn refresh_carry_pressure(&mut self) {
        self.durable.carry_full = self.profile.carry_horizon().is_some()
            && (self.profile.ordinary_producer_chain().is_some_and(|chain| {
                self.carry_exhausted(chain, self.durable.state.produced_height)
            }) || self.profile.codec().chain_ids().any(|chain| {
                self.carry_exhausted(chain, self.durable.state.da_safety_heights[chain.index()])
            }));
    }

    /// Returns the durable current-epoch ordinary carry ledger.
    #[cfg(test)]
    pub(crate) const fn ordinary_carry(&self) -> &OrdinaryCarry<S, H::Digest> {
        &self.durable.state.carry
    }

    /// Returns one producer chain's certified anchor, for re-seeding its chain plane.
    pub(crate) fn certified_anchor(&self, chain: ChainId) -> BlockRef<H::Digest> {
        self.chain.da.certified_anchor(chain)
    }

    /// Returns one producer chain's durable DA choices, for re-seeding its chain plane.
    pub(crate) fn chosen_choices(&self, chain: ChainId) -> Vec<DaChoice<H::Digest>> {
        self.chain.da.chosen_choices(chain)
    }

    /// Records one chain's offered eligible run and frontier reach from its chain plane.
    ///
    /// An offer from a plane of an earlier process generation is stale.
    pub(crate) fn offer_da_votes(
        &mut self,
        offer: DaVotesOffer<S, H::Digest>,
    ) -> StepStatus<H::Digest> {
        let DaVotesOffer {
            generation,
            chain,
            mut candidates,
            ready_through,
        } = offer;
        if generation != self.durable.state.generation {
            return StepStatus::StaleCompletion;
        }
        if self.chain.imported.is_some()
            && let Some(first) = candidates
                .iter()
                .position(|block| !self.chain.permits_vote::<H>(block.header()))
        {
            candidates.truncate(first);
        }
        self.chain
            .da
            .note_da_vote_ready(chain, candidates, ready_through);

        // Schedule the drain so the reservation does not wait for the next unrelated input.
        self.wake_components();
        StepStatus::Accepted
    }

    /// Projects compact protocol progress for metrics and retention coordination.
    pub(crate) fn progress(&self) -> CoreProgress {
        let resources = self.profile.resources();
        let cutoff = self.views.timeout_cutoff(self.durable.state.view);
        CoreProgress {
            view: self.durable.state.view,
            retired_view: self.durable.state.retired_view,
            finality_floor: self.signing_floor_view(),
            proposal_anchor_view: self.usable_proposal_anchor_view(),
            produced_blocks: self.durable.state.produced_blocks,
            producer: self.chain.producer_status(self.finality.finalized()),
            artifact_cache_occupancy: self.store.artifacts.len()
                + self.local_artifact_reservations(),
            artifact_cache_capacity: resources.max_cached_artifacts(),
            remote_artifact_capacity: resources.remote_artifact_capacity(),
            local_artifact_capacity: resources.local_artifact_capacity(),
            verification_jobs: self.completions.verification_jobs.len(),
            verification_artifacts: self
                .completions
                .verification_jobs
                .values()
                .map(Vec::len)
                .sum(),
            dependency_waiters: self.dependencies.waiting,
            outbox_occupancy: self.outbox_occupancy(),
            ready_work: self.scheduler.len(),
            verification_job_capacity: resources.max_inflight_verifications(),
            future_artifacts: self.store.future.len(),
            timeout_cutoff_vote: matches!(cutoff, Some(TimeoutCutoff::Vote(_))),
            timeout_cutoff_timeout: matches!(cutoff, Some(TimeoutCutoff::Timeout)),
        }
    }

    /// Returns each producer chain's local progress.
    pub(crate) fn chain_progress(&self) -> Vec<ChainProgress> {
        let finality = self.finality.facts();
        self.project_chain_progress(&finality)
    }

    /// Returns the verified headers admitted after this leader sealed its proposal, while that
    /// proposal's view was still current.
    pub(crate) const fn headers_after_seal(&self) -> u64 {
        self.views.headers_after_seal()
    }

    /// Returns the proposal-pass restarts verified header admissions triggered.
    pub(crate) const fn header_restarts(&self) -> u64 {
        self.views.header_restarts()
    }

    /// Returns a normalized read-only projection without exposing internal maps.
    pub(crate) fn inspect(&self) -> Inspection<H::Digest> {
        let mut pending_artifacts = 0;
        let mut waiting_artifacts = 0;
        let mut ready_artifacts = Vec::new();
        let mut dropped_artifacts = 0;

        for (id, entry) in &self.store.artifacts {
            match entry.state {
                ArtifactState::Pending(_) => pending_artifacts += 1,
                ArtifactState::Waiting(_) => waiting_artifacts += 1,
                ArtifactState::Ready => ready_artifacts.push((entry.observation, *id)),
                ArtifactState::Dropped => dropped_artifacts += 1,
            }
        }

        ready_artifacts.sort_unstable();
        let finality = self.finality.facts();
        let chain_progress = self.project_chain_progress(&finality);
        let mut outbox = self.durable.state.effect_ids().collect::<Vec<_>>();
        outbox.sort_unstable();

        Inspection {
            epoch: self.profile.protocol().epoch(),
            progress: self.progress(),
            generation: self.durable.state.generation,
            cursor: self.durable.state.cursor,
            lifecycle: self.lifecycle,
            cached_artifacts: self.store.artifacts.len(),
            pending_artifacts,
            waiting_artifacts,
            ready_artifacts: ready_artifacts.into_iter().map(|(_, id)| id).collect(),
            dropped_artifacts,
            verification_jobs: self.completions.verification_jobs.keys().copied().collect(),
            pending_barrier: self.pipeline.staged.front().map(|pending| pending.job.id()),
            local_artifacts: self.durable.state.local.len(),
            outbox,
            retained_artifact_references: self.durable.artifact_references.len(),
            nullification_suffix: self.nullification_suffix(),
            view_records: self.views.retained_records(),
            resolution_jobs: self.resolution.views.len(),
            chain_progress,
            pools: self.finality.pools(),
            finality,
        }
    }
}
