//! Completion handlers for work the machine issued.

use super::{
    dependencies::{DerivedIdentity, ValidatedCertificate},
    drive::{WorkResult, WorkStatus},
    machine::Machine,
    store::ArtifactState,
};
use crate::{
    Epochable as _, Viewable,
    multimmit::{
        algebra::ValidatedLqc,
        config::Role,
        machine::{
            capability::{Capabilities, Capability, ChainCommand},
            durability::{Change, DurableEffect, EffectId, SigningCompletion},
            finality::PreparedLqc,
            input::{CryptoCompletion, ObservationStatus, Rejection, Step, StepError, StepStatus},
            job::Issued,
            producer::{
                BuildCompletion, BuildOutcome, CustodyCancellation, CustodyCompletion,
                CustodyOutcome, ProductionTimer,
            },
            resolution::{CertificateCompletion, Refusal, ResolutionCompletion, ViewRequirement},
            scheduler::{ProtocolComponent, WorkKey},
            verification::{JobId, Observation, VerificationTicket},
            view::{NullificationRecoveryCompletion, ViewTimer, VqcAggregateCompletion},
        },
        scheme::Scheme,
        types::{
            Activity, Artifact, ArtifactBatch, ArtifactId, BlockRef, ChainId, DaCertificate,
            ViewProof,
        },
    },
    types::{Round, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    sync::Arc,
};

/// A validated local signing completion awaiting its durability turn.
#[derive(Clone, Debug)]
pub(crate) enum PendingSigningCompletion<S: Scheme, D: Digest> {
    One {
        artifact: Arc<Artifact<S, D>>,
        id: ArtifactId<D>,
    },
    Batch {
        artifacts: ArtifactBatch<S, D>,
        ids: Vec<ArtifactId<D>>,
    },
}

/// What admitting a fetched answer means for its request.
enum Answer<D: Digest> {
    /// The answer waits for the verdict on this artifact.
    Verifying(ArtifactId<D>),
    /// Local admission has no room for the answer yet.
    Full,
    /// The answer is of no use, so the request stays open for another.
    Refused(Refusal),
    /// The node already has what the answer brings, or no longer needs it.
    Settled(ArtifactId<D>),
}

/// Work the machine issued whose completions are outstanding or parked.
pub(crate) struct Completions<S: Scheme, D: Digest> {
    /// Outstanding verification jobs with their tickets, in verdict order.
    pub(in crate::multimmit::machine) verification_jobs:
        BTreeMap<JobId, Vec<VerificationTicket<D>>>,
    /// The identifier of the next verification job.
    pub(in crate::multimmit::machine) next_job: u64,
    /// Signing completions awaiting their durability turn, by effect.
    pub(in crate::multimmit::machine) pending_signing:
        BTreeMap<EffectId, PendingSigningCompletion<S, D>>,
    /// Recovery and aggregation completions parked while a persistence barrier is outstanding.
    ///
    /// Together with `prepared_lqc`, these entries are bounded by the machine's own crypto-task
    /// reservations, so retained completions never exceed the in-flight jobs.
    pub(in crate::multimmit::machine) pending_crypto: VecDeque<CryptoCompletion<S, D>>,
    /// The validated head L-QC completion moved out of the FIFO across its forwarding yield.
    pub(in crate::multimmit::machine) prepared_lqc: Option<PreparedLqc<S, D>>,
}

impl<S: Scheme, D: Digest> Completions<S, D> {
    pub(super) const fn new() -> Self {
        Self {
            verification_jobs: BTreeMap::new(),
            next_job: 0,
            pending_signing: BTreeMap::new(),
            pending_crypto: VecDeque::new(),
            prepared_lqc: None,
        }
    }
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    pub(super) fn wake_producer(&mut self) -> Result<Step<S, H::Digest>, StepError> {
        self.chain.wake_producer();
        self.wake_components();
        Ok(Step::from(StepStatus::Accepted))
    }

    pub(super) fn complete_block_build(
        &mut self,
        completion: BuildCompletion<H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let outcome = self.chain.complete_build::<H>(completion)?;
        let status = match outcome {
            BuildOutcome::Stale => return Ok(Step::stale()),
            BuildOutcome::Superseded => StepStatus::StaleCompletion,
            // The chain retains the pending build sign request, so the drive quantum derives
            // and stages it when the barrier pipeline has room.
            BuildOutcome::Empty | BuildOutcome::Prepared => StepStatus::Accepted,
        };
        self.wake_components();
        Ok(Step::from(status))
    }

    pub(super) fn complete_block_custody(
        &mut self,
        completion: CustodyCompletion<H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let status = match self
            .chain
            .complete_custody(completion, self.durable.state.generation)?
        {
            CustodyOutcome::Stale => return Ok(Step::stale()),
            CustodyOutcome::SettledCancellation => StepStatus::StaleCompletion,
            CustodyOutcome::Accepted => StepStatus::Accepted,
        };
        self.wake_components();
        Ok(Step::from(status))
    }

    pub(super) fn complete_custody_cancellation(
        &mut self,
        cancellation: CustodyCancellation,
    ) -> Result<Step<S, H::Digest>, StepError> {
        if !self
            .chain
            .complete_custody_cancellation(cancellation, self.durable.state.generation)?
        {
            return Ok(Step::stale());
        }
        self.wake_components();
        Ok(Step::from(StepStatus::Accepted))
    }

    pub(super) fn complete_resolution(
        &mut self,
        completion: ResolutionCompletion<S, H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let job = completion.job();
        if !self.resolution.views.awaits(job.view(), job) {
            return Ok(Step::stale());
        }
        if !job.requirement.accepts(job.view(), completion.value()) {
            return Err(StepError::CompletionMismatch);
        }
        let admission = self.observe_view_proof(job.view(), completion.into_value())?;
        Ok(Step::from(StepStatus::ResolutionCompleted { admission }))
    }

    /// Admits the proof fetched for `view` like any observed certificate.
    pub(super) fn observe_view_proof(
        &mut self,
        view: View,
        proof: ViewProof<S, H::Digest>,
    ) -> Result<ObservationStatus, StepError> {
        if self.resolution.requirement(view) == Some(ViewRequirement::FloorProbe)
            && !matches!(proof, ViewProof::Lqc(_))
        {
            // The peer is not ahead of this node's floor. That ends this view's probe without
            // credit, so a peer cannot attract later probes with old exits.
            self.refuse_view_proof(view, Refusal::Unusable);
            self.cancel_resolution(view);
            return Ok(ObservationStatus::Rejected(Rejection::RetiredView));
        }
        let (status, answer) = self.observe_answer(proof.clone().into_artifact())?;
        match answer {
            Answer::Verifying(id) => self.resolution.views.verify(view, id),
            Answer::Full => self.resolution.views.hold(view, proof),
            Answer::Refused(refusal) => self.refuse_view_proof(view, refusal),
            Answer::Settled(id) => {
                // Retirement can drop a gap witness while the outbox still pins its verified
                // artifact. A cache hit skips promotion, so restore the view record at its
                // original observation. Without a cache entry, the view state already holds
                // another proof of the same fact. A copy of a retired view can still await its
                // verdict, and then it proves nothing.
                if let Some(entry) = self.store.artifacts.get(&id)
                    && matches!(entry.state, ArtifactState::Ready)
                    && matches!(entry.artifact.as_ref(), Artifact::Nullification(_))
                {
                    self.views
                        .observe::<H>(id, entry.observation, &entry.artifact, None)?;
                }
                self.cancel_resolution(view);
                self.wake_components();
            }
        }
        Ok(status)
    }

    pub(super) fn complete_certificate_resolution(
        &mut self,
        completion: CertificateCompletion<S, H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let job = completion.job();
        if !self.resolution.certificates.awaits(job.chain(), job) {
            return Ok(Step::stale());
        }
        let header = completion.value().header();
        if header.chain() != job.chain() || header.height() <= job.after() {
            return Err(StepError::CompletionMismatch);
        }
        self.observe_certificate_resolution(job.chain(), completion.into_value())?;
        Ok(Step::from(StepStatus::Accepted))
    }

    /// Admits the certificate fetched for `chain` like any observed certificate.
    pub(super) fn observe_certificate_resolution(
        &mut self,
        chain: ChainId,
        certificate: DaCertificate<S, H::Digest>,
    ) -> Result<(), StepError> {
        let (_, answer) = self.observe_answer(Artifact::DaCertificate(certificate.clone()))?;
        match answer {
            Answer::Verifying(id) => self.resolution.certificates.verify(chain, id),
            Answer::Full => self.resolution.certificates.hold(chain, certificate),
            Answer::Refused(refusal) => self.refuse_certificate(chain, refusal),
            Answer::Settled(_) => {
                self.cancel_certificate_resolution(chain);
                self.wake_components();
            }
        }
        Ok(())
    }

    /// Admits a fetched `artifact` and says what that means for the request it answers.
    ///
    /// The request stays open while the answer is verified. An answer without room is held and
    /// offered again on the next drive, without another fetch.
    fn observe_answer(
        &mut self,
        artifact: Artifact<S, H::Digest>,
    ) -> Result<(ObservationStatus, Answer<H::Digest>), StepError> {
        let artifact = artifact.identify::<H>(&mut self.store.id_scratch);
        let id = artifact.id;
        let step = self.observe_artifacts([artifact].into_iter())?;
        let StepStatus::Observed(results) = step.status() else {
            return Err(StepError::CompletionMismatch);
        };
        let [result] = results.as_slice() else {
            return Err(StepError::CompletionMismatch);
        };
        let status = result.status();
        let answer = match status {
            ObservationStatus::Scheduled => Answer::Verifying(id),
            ObservationStatus::Duplicate => {
                let verified = self
                    .store
                    .artifacts
                    .get(&id)
                    .is_none_or(|entry| matches!(entry.state, ArtifactState::Ready));
                if verified {
                    Answer::Settled(id)
                } else {
                    Answer::Verifying(id)
                }
            }
            ObservationStatus::Rejected(rejection) if rejection.is_capacity() => Answer::Full,
            ObservationStatus::Rejected(
                Rejection::Context | Rejection::Participant | Rejection::ArtifactTooLarge,
            ) => Answer::Refused(Refusal::Invalid),
            ObservationStatus::Rejected(_) => Answer::Refused(Refusal::Unusable),
        };
        self.resolution
            .capabilities
            .extend(step.into_capabilities());
        Ok((status, answer))
    }

    pub(super) fn fire_production_timer(
        &mut self,
        timer: ProductionTimer<H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        if !self.chain.fire_timer(timer) {
            return Ok(Step::stale());
        }
        self.wake_components();
        Ok(Step::from(StepStatus::Accepted))
    }

    /// Durably admits a certificate a DA recovery task recovered, and publishes it when this node
    /// produces the chain.
    ///
    /// The task assembles the certificate from admitted shares, so its cryptography is valid. The
    /// machine still checks that it certifies `block` above the certified tip. A certificate whose
    /// block is not the current uncertified producer header, because it was certified or retired
    /// while recovery was in flight, is stale and returns no capabilities.
    pub(super) fn recovered_certificate(
        &mut self,
        block: BlockRef<H::Digest>,
        certificate: &DaCertificate<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let chain = block.chain().get() as usize;
        let above_tip = self
            .durable
            .state
            .certified_tips
            .get(chain)
            .is_some_and(|tip| block.height() > tip.height());
        let produced = self.chain.is_producer_header(certificate.header());
        if certificate.block_ref::<H>() != block || !above_tip || !produced {
            return Ok(Capabilities::new());
        }
        let artifact = Arc::new(Artifact::DaCertificate(certificate.clone()));
        let id = self.validate_self_admission(&artifact, None)?;
        if self.already_held(id) {
            return Ok(Capabilities::new());
        }
        let height = certificate.header().height();
        let retired = self.obligations_retired_by_da(block.chain(), height);
        let publication = self.next_effect_id()?;
        let remaining = self.durable_effect_count().saturating_sub(retired.len());
        if remaining >= self.profile.resources().max_outbox_effects() {
            return Err(StepError::OutboxFull);
        }
        let mut capabilities = self.reserve_change(Change::DaCertificateAdvanced {
            publication: Some(publication),
            retired_publications: retired,
            artifact: Arc::clone(&artifact),
        })?;
        self.self_admit(artifact, id)?;

        // Confirm the advanced anchor to the task so it prunes the settled pool.
        capabilities.push(Capability::ChainDa(
            block.chain(),
            ChainCommand::AnchorAdvanced(height),
        ));
        Ok(capabilities)
    }

    fn complete_nullification_recovery(
        &mut self,
        completion: &NullificationRecoveryCompletion<S>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let Some(prepared) = self
            .views
            .prepare_nullification(completion, self.durable.state.generation)?
        else {
            return Ok(Capabilities::new());
        };
        let id = self.validate_self_admission(&prepared.artifact, None)?;
        if self.already_held(id)
            || prepared
                .artifact
                .view()
                .is_some_and(|view| self.views.has_nullification(view))
        {
            self.views.finish_nullification(completion.issued().id());
            return Ok(Capabilities::new());
        }
        let capabilities = self.reserve_view_certificate(
            Arc::clone(&prepared.artifact),
            id,
            prepared.observation,
            None,
        )?;
        self.views.finish_nullification(completion.issued().id());
        Ok(capabilities)
    }

    fn complete_vqc_aggregation(
        &mut self,
        completion: &mut VqcAggregateCompletion<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let Some(prepared) = self
            .views
            .prepare_vqc(completion, self.durable.state.generation)?
        else {
            return Ok(Capabilities::new());
        };
        let derived = DerivedIdentity {
            id: completion.derived().artifact_id,
            encoded_len: prepared.artifact.encoded_len(),
        };
        let id = self.validate_self_admission(&prepared.artifact, Some(derived))?;
        if self.already_held(id) {
            self.views.finish_vqc(completion.issued().id());
            return Ok(Capabilities::new());
        }
        let capabilities = self.reserve_change(Change::ViewCertificateCreated {
            artifact: Arc::clone(&prepared.artifact),
        })?;

        // Capacity failures above leave the completion intact at the FIFO head. Once the event is
        // staged the completion is consumed, so admission takes its validation.
        self.self_admit_at(
            prepared.artifact,
            id,
            prepared.observation,
            Some(ValidatedCertificate::Vqc(completion.take_validated())),
        )?;
        self.wake_components();
        self.views.finish_vqc(completion.issued().id());
        Ok(capabilities)
    }

    fn complete_lqc_aggregation(
        &mut self,
        prepared: &mut PreparedLqc<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        self.validate_self_admission(
            &prepared.artifact,
            Some(DerivedIdentity {
                id: prepared.artifact_id,
                encoded_len: prepared.encoded_len,
            }),
        )?;
        let retired_view = self.durable.state.retired_view;
        if self.already_held(prepared.artifact_id) {
            if self.finality.finish_lqc(prepared.issued.id(), retired_view) {
                self.scheduler
                    .enqueue(WorkKey::Drive(ProtocolComponent::Finality));
            }
            return Ok(Capabilities::new());
        }

        // An L-QC is durable local finality evidence that this node does not push to peers. A peer
        // that misses finality for a leader fetches a covering L-QC through resolution.
        let capabilities = self.reserve_view_certificate(
            Arc::clone(&prepared.artifact),
            prepared.artifact_id,
            prepared.observation,
            prepared.validated.take(),
        )?;
        if self.finality.finish_lqc(prepared.issued.id(), retired_view) {
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::Finality));
        }
        Ok(capabilities)
    }

    fn reserve_view_certificate(
        &mut self,
        artifact: Arc<Artifact<S, H::Digest>>,
        id: ArtifactId<H::Digest>,
        observation: Observation,
        validated: Option<ValidatedLqc<S, H::Digest>>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let capabilities = self.reserve_change(Change::ViewCertificateCreated {
            artifact: Arc::clone(&artifact),
        })?;
        self.self_admit_at(
            artifact,
            id,
            observation,
            validated.map(ValidatedCertificate::Lqc),
        )?;
        self.wake_components();
        Ok(capabilities)
    }

    /// Returns the outstanding effect `issued` names while its reservation is live and no other
    /// completion has claimed its slot.
    pub(super) fn signing_candidate(
        &self,
        issued: Issued<EffectId>,
    ) -> Option<DurableEffect<S, H::Digest>> {
        if !self.is_current(issued) || self.completions.pending_signing.contains_key(&issued.id()) {
            return None;
        }
        self.durable_effect(issued.id())
    }

    /// Parks a validated signing completion for `id` and queues its turn.
    ///
    /// One pending result owns one FIFO key until its turn consumes both.
    pub(super) fn schedule_signature(
        &mut self,
        id: EffectId,
        completion: PendingSigningCompletion<S, H::Digest>,
    ) {
        let Entry::Vacant(slot) = self.completions.pending_signing.entry(id) else {
            unreachable!("an effect must not already hold a pending signing completion");
        };
        slot.insert(completion);
        self.scheduler.enqueue(WorkKey::CompleteEffect(id));
    }

    pub(super) fn complete_signing(
        &mut self,
        completion: SigningCompletion<S, H::Digest>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let id = completion.issued.id();
        let Some(effect) = self.signing_candidate(completion.issued) else {
            return Ok(Step::stale());
        };
        if !effect.authorized::<H>(&self.profile) {
            return Err(StepError::UnauthorizedEffect);
        }
        if let DurableEffect::Sign(sign) = &effect
            && !self.chain.signing_issued(completion.issued, sign)
        {
            return Err(StepError::EffectMismatch);
        }

        let completion = self.prepare_signing_completion(effect, completion)?;
        let mut step = Step::from(StepStatus::Accepted);
        if let PendingSigningCompletion::One { artifact, .. } = &completion
            && let Artifact::TransactionBlock(block) = artifact.as_ref()
        {
            step.activities.push(Activity::TransactionProposed {
                block: block.header().block_ref::<H>(),
            });
        }
        self.schedule_signature(id, completion);
        Ok(step)
    }

    fn prepare_signing_completion(
        &mut self,
        effect: DurableEffect<S, H::Digest>,
        completion: SigningCompletion<S, H::Digest>,
    ) -> Result<PendingSigningCompletion<S, H::Digest>, StepError> {
        let DurableEffect::Sign(effect) = effect else {
            return Err(StepError::EffectMismatch);
        };
        let ([request], [artifact]) = (effect.requests(), completion.artifacts.as_slice()) else {
            return Err(StepError::EffectMismatch);
        };
        let Role::Validator(signer) = self.profile.role() else {
            return Err(StepError::UnauthorizedEffect);
        };
        if !request.matches(signer, artifact) {
            return Err(StepError::EffectMismatch);
        }
        let id = self.validate_self_admission(artifact, None)?;
        Ok(PendingSigningCompletion::One {
            artifact: Arc::clone(artifact),
            id,
        })
    }

    fn stage_signing_completion(
        &mut self,
        id: EffectId,
        completion: &PendingSigningCompletion<S, H::Digest>,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        if !self.durable.state.signing_reservations.contains_key(&id) {
            return Ok(Capabilities::new());
        }

        let publication = self.next_effect_id()?;
        let change = match completion {
            PendingSigningCompletion::One { artifact, .. } => Change::SignedArtifacts {
                sign: id,
                publication,
                artifacts: Arc::from([Arc::clone(artifact)]),
            },
            PendingSigningCompletion::Batch { artifacts, .. } => Change::SignedArtifacts {
                sign: id,
                publication,
                artifacts: Arc::clone(artifacts),
            },
        };
        let capabilities = self.reserve_change(change)?;
        match completion {
            PendingSigningCompletion::One { artifact, id } => {
                self.self_admit(Arc::clone(artifact), *id)?
            }
            PendingSigningCompletion::Batch { artifacts, ids } => {
                for (artifact, id) in artifacts.iter().cloned().zip(ids.iter().copied()) {
                    self.self_admit(artifact, id)?;
                }
            }
        }
        Ok(capabilities)
    }

    pub(super) fn drive_signing_completion(&mut self, id: EffectId) -> WorkResult<S, H::Digest> {
        let Some(completion) = self.completions.pending_signing.remove(&id) else {
            return Ok((WorkStatus::Complete, Capabilities::new()));
        };
        match self.stage_signing_completion(id, &completion) {
            Ok(capabilities) => Ok((WorkStatus::Complete, capabilities)),
            Err(error) => {
                // Restore the completion at the queue head so a failed staging keeps its turn.
                self.completions.pending_signing.insert(id, completion);
                self.scheduler.enqueue_front(WorkKey::CompleteEffect(id));
                Err(error)
            }
        }
    }

    pub(super) fn drive_crypto_completion(&mut self) -> WorkResult<S, H::Digest> {
        if let Some(prepared) = self.completions.prepared_lqc.take() {
            return self.drive_prepared_lqc(prepared);
        }
        let Some(completion) = self.completions.pending_crypto.pop_front() else {
            return Ok((WorkStatus::Complete, Capabilities::new()));
        };

        // Each arm hands back the completion it borrowed so transient pressure can repark it. The
        // L-QC arm consumes its completion into the prepared form.
        let (step, completion) = match completion {
            CryptoCompletion::DaCertificate { block, certificate } => (
                self.recovered_certificate(block, &certificate),
                CryptoCompletion::DaCertificate { block, certificate },
            ),
            CryptoCompletion::Nullification(completion) => (
                self.complete_nullification_recovery(&completion),
                CryptoCompletion::Nullification(completion),
            ),
            CryptoCompletion::Vqc(mut completion) => (
                self.complete_vqc_aggregation(&mut completion),
                CryptoCompletion::Vqc(completion),
            ),
            CryptoCompletion::Lqc(completion) => {
                let prepared = match self.finality.prepare_lqc::<H>(
                    &self.profile,
                    *completion,
                    self.durable.state.generation,
                ) {
                    Ok(Some(prepared)) => prepared,
                    Ok(None) => return Ok((self.pending_crypto_status(), Capabilities::new())),
                    Err(error) => return Err(error.into()),
                };
                return self.drive_prepared_lqc(prepared);
            }
        };
        let capabilities = match step {
            Ok(capabilities) => capabilities,
            // Later barrier acknowledgements release capacity, so transient pressure reparks the
            // completion at the queue head and the machine keeps running.
            Err(StepError::OutboxFull | StepError::LocalArtifactReservation) => {
                self.completions.pending_crypto.push_front(completion);
                return Ok((WorkStatus::Blocked, Capabilities::new()));
            }

            // A rejected completion is consumed. The underlying recovery or aggregation job
            // survives for a corrected completion, and the error surfaces exactly once without
            // poisoning later drains of the queue.
            Err(error) => return Err(error),
        };
        let status = if self.completions.pending_crypto.is_empty() {
            WorkStatus::Complete
        } else {
            WorkStatus::Requeue
        };
        Ok((status, capabilities))
    }

    fn drive_prepared_lqc(
        &mut self,
        mut prepared: PreparedLqc<S, H::Digest>,
    ) -> WorkResult<S, H::Digest> {
        if !self.finality.lqc_aggregation_is_current(prepared.issued) {
            // The prepared certificate cannot commit. Return the reservation to its pool so
            // aggregation derives it again without waiting behind a consumed completion.
            self.finality.abandon_lqc(prepared.issued.id());
            return Ok((self.pending_crypto_status(), Capabilities::new()));
        }
        let Artifact::Lqc(certificate) = prepared.artifact.as_ref() else {
            unreachable!("a prepared L-QC must hold an L-QC artifact")
        };
        if self.durable.state.retired_view > certificate.view() {
            // The view aged out while aggregation was in flight, so its publication obligation
            // is already discharged and the completion cannot affect live consensus state.
            let restaged = self
                .finality
                .finish_lqc(prepared.issued.id(), self.durable.state.retired_view);
            debug_assert!(!restaged);
            return Ok((self.pending_crypto_status(), Capabilities::new()));
        }

        match self.forward_before_lqc_completion(&prepared) {
            Ok(Some(capabilities)) => {
                self.completions.prepared_lqc = Some(prepared);
                self.scheduler.enqueue_front(WorkKey::CompleteCrypto);
                return Ok((WorkStatus::Complete, capabilities));
            }
            Ok(None) => {}
            Err(StepError::OutboxFull | StepError::LocalArtifactReservation) => {
                self.completions.prepared_lqc = Some(prepared);
                return Ok((WorkStatus::Blocked, Capabilities::new()));
            }
            Err(error) => return Err(error),
        }

        let capabilities = match self.complete_lqc_aggregation(&mut prepared) {
            Ok(capabilities) => capabilities,
            Err(StepError::OutboxFull | StepError::LocalArtifactReservation) => {
                self.completions.prepared_lqc = Some(prepared);
                return Ok((WorkStatus::Blocked, Capabilities::new()));
            }
            Err(error) => return Err(error),
        };
        Ok((self.pending_crypto_status(), capabilities))
    }

    fn pending_crypto_status(&self) -> WorkStatus {
        if self.completions.pending_crypto.is_empty() {
            WorkStatus::Complete
        } else {
            WorkStatus::Requeue
        }
    }

    fn forward_before_lqc_completion(
        &mut self,
        prepared: &PreparedLqc<S, H::Digest>,
    ) -> Result<Option<Capabilities<S, H::Digest>>, StepError> {
        let Artifact::Lqc(certificate) = prepared.artifact.as_ref() else {
            unreachable!("a prepared L-QC must hold an L-QC artifact")
        };
        let Some(change) = self.next_artifact_forwarding(Some(certificate))? else {
            return Ok(None);
        };
        self.reserve_change(change).map(Some)
    }

    pub(super) fn fire_timer(&mut self, timer: ViewTimer) -> Result<Step<S, H::Digest>, StepError> {
        let current = timer.generation() == self.durable.state.generation
            && timer.round()
                == Round::new(self.profile.protocol().epoch(), self.durable.state.view);
        if !current {
            return Ok(Step::stale());
        }
        self.views
            .fire_timer::<H>(self.durable.state.view, &self.chain)?;
        self.wake_components();
        Ok(Step::from(StepStatus::Accepted))
    }

    pub(super) fn fire_pace_timer(
        &mut self,
        timer: ViewTimer,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let current = timer.generation() == self.durable.state.generation
            && timer.round()
                == Round::new(self.profile.protocol().epoch(), self.durable.state.view);
        if !current {
            return Ok(Step::stale());
        }
        self.views.pace(self.durable.state.view);
        self.wake_components();
        Ok(Step::from(StepStatus::Accepted))
    }
}
