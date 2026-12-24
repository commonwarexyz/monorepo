//! Component drivers: finality, DA, view, floor, and forwarding work.

use super::{
    machine::{DaOrder, Machine, ViewCertificates},
    persistence::DeferredRelease,
};
use crate::{
    Viewable,
    multimmit::{
        algebra::{CertificateDerivations, ValidatedLqc},
        config::Role,
        machine::{
            capability::{Capabilities, Capability, ChainCommand, ResolverCommand},
            chain::forwards_at,
            durability::{Change, DurableEffect, EffectId, SendRequest, SignEffect, SignRequest},
            finality::FinalityOutput,
            input::StepError,
            resolution::{Refusal, ResolutionJob, ViewRequirement},
            scheduler::{Budget, DA_VOTE_RUN, ProtocolComponent, WorkKey},
            verification::Observation,
        },
        scheme::Scheme,
        types::{Artifact, ArtifactId, ChainId, Lqc, LqcProof},
    },
    types::{Height, View},
};
use commonware_cryptography::Hasher;
use core::mem::take;
use std::sync::Arc;

/// Proposal and vote-body pass steps covered by one core credit.
///
/// On each chain, the proposal depth and extension bound limit the number of digest comparisons
/// and map lookups. Charging by chain keeps the credit cost of a pass independent of path length.
const SIGN_PASS_CHAINS_PER_CREDIT: usize = 4;

/// Where one unit of component work left its component.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum WorkStatus {
    /// The component has no ready work left.
    Complete,
    /// The component has more ready work and yields for this quantum.
    Requeue,
    /// The component waits on capacity a later acknowledgement or completion frees.
    Blocked,
}

pub(super) type WorkResult<S, D> = Result<(WorkStatus, Capabilities<S, D>), StepError>;

impl<H: Hasher, S: Scheme> Machine<H, S> {
    pub(super) fn claim_finality(
        &mut self,
        artifact_id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), StepError> {
        self.finality
            .claim_finality::<H>(artifact_id, observation, artifact, &self.profile)?;
        Ok(())
    }

    pub(super) fn validate_finality(
        &mut self,
        artifact_id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
        prepared: Option<CertificateDerivations<S, H::Digest>>,
    ) -> Result<(), StepError> {
        let outputs = self.finality.validate_finality_claim::<H>(
            artifact_id,
            observation,
            artifact,
            &self.profile,
            prepared,
        )?;
        self.apply_finality_outputs(outputs)
    }

    pub(super) fn reject_finality(
        &mut self,
        artifact_id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), StepError> {
        let outputs = self.finality.reject_finality_claim::<H>(
            artifact_id,
            observation,
            artifact,
            &self.profile,
        )?;
        self.apply_finality_outputs(outputs)
    }

    pub(super) fn retire_finality_through(&mut self, floor: View) -> Result<(), StepError> {
        let outputs = self.finality.retire_through::<H>(&self.profile, floor)?;
        self.apply_finality_outputs(outputs)
    }

    pub(super) fn apply_finality_outputs(
        &mut self,
        outputs: Vec<FinalityOutput<S, H::Digest>>,
    ) -> Result<(), StepError> {
        for output in outputs {
            self.apply_finality(output.observation, output.certificate, output.validated)?;
        }
        Ok(())
    }

    pub(crate) fn apply_finality(
        &mut self,
        observation: Observation,
        certificate: Arc<Artifact<S, H::Digest>>,
        validated: Option<ValidatedLqc<S, H::Digest>>,
    ) -> Result<(), StepError> {
        let Artifact::Lqc(lqc) = certificate.as_ref() else {
            return Err(StepError::ViewInvariant);
        };
        if lqc.view() <= self.signing_floor_view() {
            return Ok(());
        }
        let selected = self.finality.retain_proof::<H>(&certificate, validated)?;
        if !selected || lqc.view() < self.durable.state.view {
            return Ok(());
        }
        self.observe_derived_vqc(&certificate, observation)
    }

    pub(super) fn wake_pending_crypto(&mut self) {
        if !self.completions.pending_crypto.is_empty() || self.completions.prepared_lqc.is_some() {
            self.scheduler.enqueue(WorkKey::CompleteCrypto);
        }
    }

    /// Stages `forwarding` and returns whether a non-coalescing event can still be staged.
    ///
    /// Forwarding can fill the final staged slot, so the caller derives the successor from the
    /// updated retirement ledgers only when this returns `true`.
    fn stage_forwarding(
        &mut self,
        forwarding: Change<S, H::Digest>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<bool, StepError> {
        capabilities.extend(self.reserve_change(forwarding)?);
        Ok(self.has_persistence_capacity())
    }

    pub(super) fn drive_finality_component(&mut self) -> WorkResult<S, H::Digest> {
        let mut capabilities = Capabilities::new();
        if let Some(view) = self.floor_probe() {
            // A probe still in flight from a previous view also covers this turn.
            self.resolution.floor_probe_view = self.durable.state.view;
            if let Some(job) = self.request_proof(view, ViewRequirement::FloorProbe)? {
                capabilities.push(Capability::Resolver(ResolverCommand::Resolve(job)));
            }
        }
        if let Some(change) = self.next_finality_floor_change() {
            let Change::FinalityFloorAdvanced {
                proof,
                retired_signing,
                ..
            } = &change
            else {
                unreachable!("the finality-floor selector must return a floor advance")
            };
            let Artifact::Lqc(certificate) = proof.as_ref() else {
                unreachable!("a finality floor must carry an L-QC")
            };
            let floor_view = certificate.view();

            // A late floor never carries a forwarding obligation. Its view already advanced through
            // the ordinary exit, and a retired view can never re-enter the forwarding frontier, so
            // gating on it would freeze the floor for the rest of the epoch.
            let late = floor_view < self.durable.state.view;
            if !late && !self.durable.state.vqc_forwarded(floor_view) {
                // The ordinary frontier stays authoritative for forwarding order, so the next
                // pending artifact forwards regardless of whether it is the floor's own V-QC.
                if let Some(forwarding) = self.next_artifact_forwarding(None)? {
                    if self.stage_forwarding(forwarding, &mut capabilities)?
                        && self.durable.state.vqc_forwarded(floor_view)
                        && let Some(change) = self.next_finality_floor_change()
                        && let Change::FinalityFloorAdvanced {
                            proof,
                            retired_signing,
                            ..
                        } = &change
                        && self.finality_floor_fits(proof, retired_signing)?
                    {
                        self.advance_finality_floor(change, &mut capabilities)?;
                    }
                    return Ok((WorkStatus::Requeue, capabilities));
                }
            } else if self.finality_floor_fits(proof, retired_signing)? {
                self.advance_finality_floor(change, &mut capabilities)?;
                return Ok((WorkStatus::Requeue, capabilities));
            }
        }

        // Assembly retains only the certificate artifact, and publication defers separately when
        // the outbox is full. A saturated outbox therefore must not stall aggregation or leave the
        // component claiming ready work it cannot perform.
        let has_slot = self.view_proof_artifact_slots() > 0;
        self.finality.drive_aggregate(
            self.durable.state.generation,
            usize::from(has_slot),
            self.durable.state.retired_view,
        )?;
        capabilities.extend(self.finality.take_capabilities());
        let status = if self.finality.has_ready_aggregate() && has_slot {
            WorkStatus::Requeue
        } else {
            WorkStatus::Complete
        };
        Ok((status, capabilities))
    }

    /// Stages the finality floor advance `change` and promotes the proposals that waited for the
    /// V-QC it installs as the anchor. That V-QC is derived from the L-QC, so it never becomes
    /// ready itself.
    fn advance_finality_floor(
        &mut self,
        change: Change<S, H::Digest>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<(), StepError> {
        let Change::FinalityFloorAdvanced { proof, .. } = &change else {
            return Err(StepError::ViewInvariant);
        };
        let anchor = self
            .finality
            .finality_proof(proof)
            .ok_or(StepError::ViewInvariant)?
            .anchor
            .artifact_id
            .certificate();
        capabilities.extend(self.reserve_change(change)?);
        if !self.views.holds_parent(&anchor) {
            return Ok(());
        }
        self.release_children(anchor)
    }

    pub(super) fn drive_da_component(&mut self, budget: &mut Budget) -> WorkResult<S, H::Digest> {
        let deferred = (self.view_proof_slots() > 0)
            .then(|| {
                self.views
                    .deferred_certificate_view(self.durable.state.view)
            })
            .flatten();
        if deferred.is_some() {
            self.view_certificates = ViewCertificates::WithDeferred;
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::View));
        }

        if self.profile.protocol().opening() {
            return Ok((WorkStatus::Complete, Capabilities::new()));
        }

        // Stage the pending block-build signing request first when its carry room permits.
        let closing = self.profile.codec().closing(self.durable.state.view);
        if !closing
            && let Some(request) = self.chain.pending_build_sign_request()
            && match &request {
                SignRequest::TransactionBlock(header) => {
                    self.carry_permits(header.chain(), header.height())
                }
                _ => true,
            }
        {
            let effect = DurableEffect::sign(request);
            if self.effect_fits(&effect, 1, &[])? {
                // Consume the volatile build slot before staging, because application observes
                // the producer choice immediately and expects the reservation consumed.
                self.chain.mark_build_reserved();
                return Ok((WorkStatus::Requeue, self.reserve_effect_prechecked(effect)?));
            }
        }

        let mut capabilities = Capabilities::new();
        let order = take(&mut self.da_order);
        if order == DaOrder::CertificateFirst && self.advance_da_certificate(&mut capabilities)? {
            return Ok((WorkStatus::Requeue, capabilities));
        }

        // Drive the producer chain with this turn's production credit and carry limit.
        capabilities.extend(self.chain.take_capabilities());
        let production_credit = !closing && self.can_reserve_build_credit();
        let carry_limit = self.profile.ordinary_producer_chain().and_then(|chain| {
            let horizon = self.profile.carry_horizon()? as u64;
            Some(Height::new(
                self.safe_ordered_height(chain)
                    .get()
                    .saturating_add(horizon),
            ))
        });
        self.chain.set_production_credit(production_credit);
        let reference = self.payment_reference();
        self.chain.drive::<H>(
            self.durable.state.generation,
            self.finality.finalized(),
            reference,
            carry_limit,
        )?;
        capabilities.extend(self.chain.take_capabilities());
        capabilities.extend(self.drive_certificate_resolution()?);

        if order == DaOrder::ChainFirst && self.advance_da_certificate(&mut capabilities)? {
            return Ok((WorkStatus::Requeue, capabilities));
        }

        let (status, da_capabilities) =
            if self.views.regular_vote_in_progress(self.durable.state.view) {
                (WorkStatus::Complete, Capabilities::new())
            } else {
                self.reserve_ready_da_votes(budget)?
            };
        capabilities.extend(da_capabilities);
        let status = if status == WorkStatus::Requeue {
            WorkStatus::Requeue
        } else {
            WorkStatus::Complete
        };
        Ok((status, capabilities))
    }

    /// Returns the L-QC the next payment names: the signing floor, once every local signature it
    /// may carry is durable, since the application hands it to peers.
    fn payment_reference(&mut self) -> Option<LqcProof<S, H::Digest>> {
        if !self.chain.names_reference() {
            return None;
        }
        let floor = self.durable.state.signing_floor.as_ref()?;
        let known = self.chain.reference.as_ref();
        if known.is_none_or(|(proof, _)| !Arc::ptr_eq(proof.artifact(), floor)) {
            let Artifact::Lqc(certificate) = floor.as_ref() else {
                return None;
            };
            let proof = LqcProof::new(certificate.id::<H>(), Arc::clone(floor))?;
            let exposure = self.exposure_floor(ArtifactId::new(proof.id().get()));
            self.chain.reference = Some((proof, exposure));
        }
        let (proof, exposure) = self.chain.reference.as_ref()?;
        (*exposure <= self.pipeline.acked).then(|| proof.clone())
    }

    fn reserve_ready_da_votes(&mut self, budget: &mut Budget) -> WorkResult<S, H::Digest> {
        if budget.remaining() == 0 {
            return Ok((WorkStatus::Requeue, Capabilities::new()));
        }

        // View entry is journaled before any closing message, so even after a crash the same
        // cursor fences all new availability choices.
        if self.profile.codec().closing(self.durable.state.view) {
            return Ok((WorkStatus::Complete, Capabilities::new()));
        }

        // Wait for the previous DA-vote reservation's barrier, as
        // [`Pipeline::da_vote_reserved_through`] describes. The acknowledgement wakes this
        // component, so batching follows the journal's own group-commit rhythm with no timer. The
        // signed result supplies the sync demand.
        if self.pipeline.da_vote_reserved_through > self.pipeline.acked {
            return Ok((WorkStatus::Complete, Capabilities::new()));
        }

        // A run is one outbox action whose completion replaces the signing reservation with one
        // publication, so the outbox funds the action while the artifact cache funds the votes.
        if self.certificate_outbox_slots() == 0 {
            return Ok((WorkStatus::Blocked, Capabilities::new()));
        }
        let resource_slots = self.certificate_artifact_slots();

        // The journal decodes one signing batch and its publication as at most one DA-vote run
        // per producer chain, so a reservation may never exceed that ceiling.
        let encodable = self.profile.codec().chains().saturating_mul(DA_VOTE_RUN);
        let available = resource_slots.min(budget.remaining()).min(encodable);

        // Each chain's run stops at the duties its family still admits, so a chain whose
        // certificates are late holds back only its own votes. It waits for a certificate to retire
        // its duties.
        let credit = self.da_credit();
        let (blocks, starved) = self
            .chain
            .ready_da_votes(available.max(1), DA_VOTE_RUN, &credit);
        if blocks.is_empty() {
            let status = if starved {
                WorkStatus::Blocked
            } else {
                WorkStatus::Complete
            };
            return Ok((status, Capabilities::new()));
        }
        if blocks.len() > resource_slots {
            return Ok((WorkStatus::Blocked, Capabilities::new()));
        }
        if blocks.len() > available {
            return Ok((WorkStatus::Requeue, Capabilities::new()));
        }

        // Each chain contributes one contiguous suffix. Its first link was checked against
        // the voted tip during selection. Check the links within the run before reserving it.
        for run in blocks.chunk_by(|a, b| a.header().chain() == b.header().chain()) {
            let first = run[0].header();
            if !self.da_vote_extends_durable_safety(first.chain(), first.height()) {
                return Ok((WorkStatus::Requeue, Capabilities::new()));
            }
            if run.windows(2).any(|pair| {
                let parent = pair[0].header();
                let child = pair[1].header();
                parent.height().get().checked_add(1) != Some(child.height().get())
                    || parent.block_ref::<H>().digest() != child.parent()
            }) {
                return Err(StepError::ChainInvariant);
            }
        }

        let requests = blocks
            .iter()
            .cloned()
            .map(|block| SignRequest::DaVote(block))
            .collect::<Vec<_>>();
        let effect = DurableEffect::Sign(SignEffect::new(requests.into()));
        if !self.effect_fits(&effect, 0, &[])? {
            return Ok((WorkStatus::Blocked, Capabilities::new()));
        }
        if !budget.try_spend(blocks.len()) {
            return Ok((WorkStatus::Requeue, Capabilities::new()));
        }
        for block in blocks {
            self.chain.da.mark_da_vote_reserved(block.header().clone());
        }
        let capabilities = self.reserve_effect_prechecked(effect)?;
        self.pipeline.da_vote_reserved_through = self.durable.state.cursor;
        Ok((WorkStatus::Requeue, capabilities))
    }

    /// Reserves the signing `effect` into `capabilities` when it fits and returns whether it did.
    fn try_reserve_sign(
        &mut self,
        effect: DurableEffect<S, H::Digest>,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<bool, StepError> {
        if !self.effect_fits(&effect, 0, &[])? {
            return Ok(false);
        }
        capabilities.extend(self.reserve_effect(effect)?);
        Ok(true)
    }

    pub(super) fn drive_view_component(&mut self, budget: &mut Budget) -> WorkResult<S, H::Digest> {
        let mut capabilities = self.views.take_capabilities();
        for (view, proof) in self.resolution.views.take_held() {
            self.observe_view_proof(view, proof)?;
        }
        self.retract_unneeded_resolutions();
        if let Some((view, requirement)) = self.gap_request() {
            if self
                .resolution
                .requirement(view)
                .is_some_and(|open| open != requirement)
            {
                self.cancel_resolution(view);
            }
            if let Some(job) = self.request_proof(view, requirement)? {
                capabilities.push(Capability::Resolver(ResolverCommand::Resolve(job)));
            }
        }

        let status = self.drive_votes(budget, &mut capabilities)?;
        if status != WorkStatus::Complete {
            return Ok((status, capabilities));
        }
        if let Some(change) = self.next_run_extension() {
            capabilities.extend(self.reserve_change(change)?);
            return Ok((WorkStatus::Requeue, capabilities));
        }
        let status = self.drive_certificates(budget, &mut capabilities)?;
        if status != WorkStatus::Complete {
            return Ok((status, capabilities));
        }
        let status = self.drive_exit(budget, &mut capabilities)?;
        if status != WorkStatus::Complete {
            return Ok((status, capabilities));
        }
        if let Some(request) = self.views.post_vote_nullify(self.durable.state.view)
            && self.try_reserve_sign(DurableEffect::sign(request), &mut capabilities)?
        {
            return Ok((WorkStatus::Requeue, capabilities));
        }
        let status = self.drive_deferred_certificate(budget, &mut capabilities)?;
        Ok((status, capabilities))
    }

    /// Reserves the current view's cutoff vote, timeout, or regular vote.
    fn drive_votes(
        &mut self,
        budget: &mut Budget,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<WorkStatus, StepError> {
        if let Some(request) = self.views.cutoff_vote(self.durable.state.view)
            && self.try_reserve_sign(DurableEffect::sign(request), capabilities)?
        {
            return Ok(WorkStatus::Requeue);
        }
        if let Some(requests) = self.views.timeout_requests(self.durable.state.view)
            && self
                .try_reserve_sign(DurableEffect::Sign(SignEffect::new(requests)), capabilities)?
        {
            return Ok(WorkStatus::Requeue);
        }

        // Vote with the DA frontier the background pass has already advanced, so the ordinary vote
        // never reserves a DA vote on the critical path or waits on the data-availability plane.
        // The background reservation in `reserve_ready_da_votes` advances the endorsed frontier
        // between views.
        let regular = self.views.drive_regular_sign_request::<H>(
            &self.profile,
            self.durable.state.view,
            &self.chain,
            budget
                .remaining()
                .saturating_mul(SIGN_PASS_CHAINS_PER_CREDIT),
        )?;
        budget.spend(regular.processed.div_ceil(SIGN_PASS_CHAINS_PER_CREDIT));
        if !regular.complete {
            return Ok(WorkStatus::Requeue);
        }
        let Some(request) = regular.output else {
            return Ok(WorkStatus::Complete);
        };
        Ok(
            if self.try_reserve_sign(DurableEffect::sign(request), capabilities)? {
                WorkStatus::Requeue
            } else {
                WorkStatus::Complete
            },
        )
    }

    /// Drives certificate assembly for the current view.
    fn drive_certificates(
        &mut self,
        budget: &mut Budget,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<WorkStatus, StepError> {
        if budget.remaining() == 0 {
            return Ok(WorkStatus::Requeue);
        }
        if self.view_proof_artifact_slots() == 0 {
            return Ok(WorkStatus::Complete);
        }
        let drive = self.views.drive_view_certificates::<H>(
            self.durable.state.generation,
            self.durable.state.view,
            budget.remaining(),
        )?;
        budget.spend(drive.processed);
        capabilities.extend(self.views.take_capabilities());
        Ok(if drive.complete {
            WorkStatus::Complete
        } else {
            WorkStatus::Requeue
        })
    }

    /// Leaves the current view through its own exit. Without one, enters the view of the furthest
    /// exit once this node is done with its own, or asks for the exit when the committee has left
    /// the view.
    ///
    /// This is the only place that decides how to leave a view. It runs after every change to the
    /// view state, so a node that cannot act in its view always has a request open.
    fn drive_exit(
        &mut self,
        budget: &mut Budget,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<WorkStatus, StepError> {
        // The exit reads the durable forwarding fact of the view it proves, and a staged change
        // applies to durable state immediately. Deriving the exit again after staging that fact
        // keeps the committee's next leader from waiting for another service cycle, and puts
        // both events in one persistence range.
        loop {
            let current = self.durable.state.view;
            self.admit_parked_exit()?;
            capabilities.extend(self.take_quarantine());
            let state = &self.durable.state;
            let exit = state
                .forwarded_vqcs
                .get(&current)
                .or_else(|| state.forwarded_nullifications.get(&current))
                .cloned();
            if let Some(exit) = exit {
                // The vote helps the leader finalize. The node leaves without it when it does not
                // fit.
                if let Some(leader) = self.views.rescue(&exit) {
                    let body = self.chain.vote_body::<H>(leader)?;
                    if self.try_reserve_sign(
                        DurableEffect::sign(SignRequest::Vote(body)),
                        capabilities,
                    )? {
                        return Ok(WorkStatus::Requeue);
                    }
                }
                let next = current
                    .get()
                    .checked_add(1)
                    .ok_or(StepError::IdentifierExhausted)?;
                let floor = self
                    .retention_floor_at(View::new(next))
                    .max(self.durable.state.retired_view);
                let retired = self.obligations_retired_by_advance(floor, current, &exit);
                capabilities.extend(self.reserve_change(Change::ViewAdvanced {
                    proof: exit.id::<H>(),
                    floor,
                    retired_publications: retired,
                })?);
                capabilities.extend(self.forward_unplaced_certificates());
                return Ok(WorkStatus::Requeue);
            }

            // Only the exit itself, or the view it exits, unblocks the derivation above. Any other
            // forwarding ends the cycle.
            let unblocks = if let Some(change) = self.next_artifact_forwarding(None)? {
                let exits = matches!(&change, Change::ArtifactForwarded { artifact, .. }
                    if artifact.view() == Some(current));
                capabilities.extend(self.reserve_change(change)?);
                exits
            } else {
                if !self.stranded() {
                    return Ok(WorkStatus::Complete);
                }
                if self.views.undecided(current) || !self.skip_to_exit(capabilities)? {
                    let request = self.request_proof(current, ViewRequirement::Exit)?;
                    capabilities.extend(
                        request.map(|job| Capability::Resolver(ResolverCommand::Resolve(job))),
                    );
                    return Ok(WorkStatus::Complete);
                }
                true
            };
            if !unblocks || !self.has_persistence_capacity() || !budget.try_spend(1) {
                return Ok(WorkStatus::Requeue);
            }
        }
    }

    /// Enters the view of the furthest exit this node verified and returns whether it did.
    ///
    /// Peers may have retired the exit of the current view, and how long they keep one is their own
    /// setting, so a stranded node does not wait for the answer to its request. It waits only until
    /// it voted or timed out. An exit that arrives out of order therefore costs no vote.
    ///
    /// The node enters the view of the exit and not the one after it. It then leaves that view as
    /// it leaves any other, so whatever it signs there it signs in its current view, after the
    /// entry retired the duties below the new floor.
    fn skip_to_exit(
        &mut self,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<bool, StepError> {
        let exit = Arc::clone(
            self.views
                .later_exit()
                .expect("a stranded node must hold a later exit"),
        );
        self.make_room_for_view_proof(false)?;
        if self.view_proof_artifact_slots() == 0 {
            return Ok(false);
        }
        self.validate_self_admission(&exit, None)?;
        let view = exit.view().expect("an exit must have a view");
        let floor = self
            .retention_floor_at(view)
            .max(self.durable.state.retired_view);
        capabilities.extend(self.reserve_change(Change::ViewSkipped {
            exit,
            floor,
            retired_publications: self.obligations_retired_by_floor(floor),
        })?);
        Ok(true)
    }

    /// On entry to the current view, forwards each certified-only chain's unplaced DA certificate,
    /// as `ChainState::unplaced_certificates` reports it, to the next view's leader when this
    /// validator is one of the view's rotating forwarders under [`forwards_at`].
    ///
    /// The recipient is the next leader because the current leader proposes as it enters the view.
    /// Every validator reads its unplaced certificates at every entry, forwarder or not, so a
    /// certificate it starts forwarding has stayed unplaced for at least a full view.
    fn forward_unplaced_certificates(&mut self) -> Option<Capability<S, H::Digest>> {
        let Role::Validator(me) = self.profile.role() else {
            return None;
        };
        if !self.chain.forwards_certificates() {
            return None;
        }
        let view = self.durable.state.view;
        let placed = self.views.anchor_tips(view)?;
        let certificates = self.chain.unplaced_certificates(placed);
        let recipient = self
            .profile
            .protocol()
            .leader(View::new(view.get().checked_add(1)?));
        if certificates.is_empty()
            || recipient == me
            || !forwards_at(view, me, self.profile.codec())
        {
            return None;
        }
        let requests = certificates
            .into_iter()
            .map(|certificate| {
                SendRequest::new(recipient, Arc::new(Artifact::DaCertificate(certificate)))
            })
            .collect();
        if self.pipeline.own_exposure > self.pipeline.acked {
            self.pipeline.defer(DeferredRelease::Forward(requests));
            return None;
        }
        Some(Capability::Forward(requests))
    }

    /// Drives certificate assembly for the deferred view the DA component found, when it requested
    /// that pass.
    fn drive_deferred_certificate(
        &mut self,
        budget: &mut Budget,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<WorkStatus, StepError> {
        if self.view_certificates != ViewCertificates::WithDeferred {
            return Ok(WorkStatus::Complete);
        }
        let Some(view) = self
            .views
            .deferred_certificate_view(self.durable.state.view)
        else {
            return Ok(WorkStatus::Complete);
        };
        if budget.remaining() == 0 {
            return Ok(WorkStatus::Requeue);
        }
        if self.view_proof_slots() == 0 {
            return Ok(WorkStatus::Complete);
        }
        let before = self.views.certificate_reservations();
        let drive = self.views.drive_view_certificates::<H>(
            self.durable.state.generation,
            view,
            budget.remaining(),
        )?;
        budget.spend(drive.processed);
        if self.views.certificate_reservations() > before {
            self.view_certificates = ViewCertificates::CurrentOnly;
        }
        capabilities.extend(self.views.take_capabilities());
        Ok(if drive.complete {
            WorkStatus::Complete
        } else {
            WorkStatus::Requeue
        })
    }

    /// Returns the durable signing floor's view, or zero before any floor is recorded.
    pub(crate) fn signing_floor_view(&self) -> View {
        self.durable
            .state
            .signing_floor
            .as_deref()
            .and_then(|artifact| match artifact {
                Artifact::Lqc(certificate) => Some(certificate.view()),
                _ => None,
            })
            .unwrap_or_else(View::zero)
    }

    /// Returns whether the committee left the view this node is in while the node holds nothing
    /// that lets it follow: it verified an exit of a later view and holds none for its own, and no
    /// L-QC is about to move it.
    pub(crate) fn stranded(&self) -> bool {
        let current = self.durable.state.view;
        self.views.later_exit().is_some()
            && !self.views.holds_exit(current)
            && self
                .finality
                .signing_floor_candidate(self.signing_floor_view())
                .is_none_or(|proof| proof.view().is_some_and(|view| view < current))
    }

    /// Returns the view whose resolution could raise a lagging finality floor.
    ///
    /// No peer pushes an L-QC, so resolution is the only way a node without finality for a leader
    /// learns the outcome.
    ///
    /// The node probes once per view when the floor lags beyond the future-view horizon or an
    /// ordinary chain has run out of carry room. An aggregate already assembling locally can
    /// advance the floor without a round trip, so it suppresses the probe. A stranded node already
    /// asks for its view's exit, and a peer with a higher floor answers that with the same L-QC.
    fn floor_probe(&self) -> Option<View> {
        let floor = self.signing_floor_view();
        if self.finality.signing_floor_candidate(floor).is_some() || self.stranded() {
            return None;
        }
        let current = self.durable.state.view;
        let lagging = current.get().saturating_sub(floor.get())
            > self.profile.resources().max_future_view_distance();
        let blocked = self.durable.carry_full && !self.profile.codec().closing(current);
        if !(lagging || blocked)
            || self.resolution.floor_probe_view >= current
            || self.finality.assembling_above(floor)
        {
            return None;
        }
        Some(View::new(floor.get().checked_add(1)?))
    }

    pub(crate) fn next_finality_floor_change(&self) -> Option<Change<S, H::Digest>> {
        let proof = self
            .finality
            .signing_floor_candidate(self.signing_floor_view())?;
        let Artifact::Lqc(certificate) = proof.as_ref() else {
            unreachable!("the finality index must hold only L-QCs")
        };
        let view = certificate.view();
        Some(Change::FinalityFloorAdvanced {
            proof,
            retired_signing: self.obsolete_consensus_signing_effects(view),
            retired_publications: self.obligations_retired_by_floor(view),
        })
    }

    /// Returns the forwarding of the next certificate that is due.
    ///
    /// Beyond the current view only the V-QC of a finality floor is due, because the floor moves
    /// the node past it: `required` when an assembled L-QC needs its own, or the pending floor's.
    pub(super) fn next_artifact_forwarding(
        &mut self,
        required: Option<&Lqc<S, H::Digest>>,
    ) -> Result<Option<Change<S, H::Digest>>, StepError> {
        let target = required.map(Viewable::view).or_else(|| {
            self.finality
                .signing_floor_candidate(self.signing_floor_view())?
                .view()
        });
        let Some(artifact) = self.views.next_forward(self.durable.state.view, target) else {
            return Ok(None);
        };
        if required.is_some_and(|required| {
            !matches!(artifact.as_ref(), Artifact::Vqc(certificate)
                if required.equivalent_vqc(certificate))
        }) {
            return Ok(None);
        }
        self.forwarding(artifact)
    }

    /// Returns the change that forwards `artifact`, or `None` while its publication does not fit.
    fn forwarding(
        &self,
        artifact: Arc<Artifact<S, H::Digest>>,
    ) -> Result<Option<Change<S, H::Digest>>, StepError> {
        let effect = DurableEffect::broadcast(Arc::clone(&artifact));
        let retired = self
            .obligations_retired_by_exit(artifact.view().expect("an exit proof must have a view"));
        if !self.effect_fits(&effect, 0, &retired)? {
            return Ok(None);
        }
        Ok(Some(Change::ArtifactForwarded {
            publication: self.next_effect_id()?,
            retired_publications: retired,
            artifact,
        }))
    }

    /// Makes the all-vote V-QC carried by an L-QC visible to the normal forwarding selector.
    ///
    /// The derived V-QC takes the L-QC's place in observation order. Both certificates use
    /// the same signed votes, so the bundle needs no further verification.
    fn observe_derived_vqc(
        &mut self,
        certificate: &Arc<Artifact<S, H::Digest>>,
        observation: Observation,
    ) -> Result<(), StepError> {
        let derived = &self
            .finality
            .finality_proof(certificate)
            .ok_or(StepError::ViewInvariant)?
            .anchor;
        let artifact = Arc::clone(derived.artifact.arc());
        let id = derived.artifact_id;
        let validated = derived.validated.clone();
        self.views
            .observe::<H>(id, observation, &artifact, Some(validated))?;
        Ok(())
    }

    pub(crate) fn obsolete_consensus_signing_effects(&self, floor: View) -> Vec<EffectId> {
        self.durable
            .state
            .signing_reservations
            .iter()
            .filter_map(|(id, effect)| {
                effect
                    .requests()
                    .iter()
                    .all(|request| request.consensus_view().is_some_and(|view| view <= floor))
                    .then_some(*id)
            })
            .collect()
    }

    fn advance_da_certificate(
        &mut self,
        capabilities: &mut Capabilities<S, H::Digest>,
    ) -> Result<bool, StepError> {
        // The frontier only picks between advanceable chains, so a floor no certificate exceeds
        // makes the sweep pure overhead.
        if !self
            .chain
            .da
            .has_certificate_above(&self.durable.state.certified_tips)
        {
            return Ok(false);
        }
        let preferred = self
            .chain
            .selected_da_chain(|chain, height| !self.da_vote_extends_durable_safety(chain, height));
        let Some(artifact) = self.next_durable_da_certificate(preferred) else {
            return Ok(false);
        };
        let Artifact::DaCertificate(certificate) = artifact.as_ref() else {
            return Err(StepError::ChainInvariant);
        };
        let retired = self
            .obligations_retired_by_da(certificate.header().chain(), certificate.header().height());
        let owns_chain = matches!(
            self.profile.role(),
            Role::Validator(participant)
                if self.profile.protocol().producer(certificate.header().chain())
                    == Some(participant)
        );
        let chain = certificate.header().chain();
        let anchor = owns_chain.then(|| certificate.header().height());
        let publication = if retired.is_empty() || !owns_chain {
            None
        } else {
            Some(self.next_effect_id()?)
        };
        let change = Change::DaCertificateAdvanced {
            publication,
            retired_publications: retired,
            artifact,
        };
        capabilities.extend(self.reserve_change(change)?);
        capabilities.extend(self.chain.take_capabilities());
        self.da_order = DaOrder::ChainFirst;

        // A remote or leader-carried certificate can advance the anchor of the chain this node
        // produces. Tell the chain's task so it prunes the settled pool.
        if let Some(height) = anchor {
            capabilities.push(Capability::ChainDa(
                chain,
                ChainCommand::AnchorAdvanced(height),
            ));
        }
        Ok(true)
    }

    fn next_durable_da_certificate(
        &self,
        preferred: Option<ChainId>,
    ) -> Option<Arc<Artifact<S, H::Digest>>> {
        self.chain
            .da
            .next_certificate_above(&self.durable.state.certified_tips, preferred)
            .map(|certificate| Arc::new(Artifact::DaCertificate(certificate)))
    }

    fn da_vote_extends_durable_safety(&self, chain: ChainId, height: Height) -> bool {
        self.durable
            .state
            .da_safety_heights
            .get(chain.get() as usize)
            .and_then(|safe| safe.get().checked_add(1))
            == Some(height.get())
    }

    /// Returns the evidence this node lacks to act in its view, if any. The signing floor needs
    /// none below it.
    pub(in crate::multimmit::machine) fn gap_request(&self) -> Option<(View, ViewRequirement)> {
        let floor = self.signing_floor_view();
        self.views.missing_exit().filter(|(view, _)| *view > floor)
    }

    /// Returns the change that records how far down the nullified run reaches, once it reaches the
    /// parent this node builds on and durable state does not show that yet.
    ///
    /// The evidence leaves with its views, so the result must be durable. A repair under way is
    /// repeated after a restart.
    fn next_run_extension(&self) -> Option<Change<S, H::Digest>> {
        let state = &self.durable.state;
        let previous = self.usable_proposal_anchor_view();
        let nullified = self.views.nullified();
        if *nullified == state.nullified && !state.nullified.open_above(previous) {
            return None;
        }
        let (view, anchor) = self.views.proven_anchor()?;
        Some(Change::RunExtended {
            anchor: anchor.filter(|_| view > previous).cloned(),
            nullified: nullified.clone(),
        })
    }

    /// Returns whether the machine still needs evidence crossing the requested view.
    pub(super) fn exit_needed(&self, view: View) -> bool {
        view >= self.durable.state.view && !self.views.holds_exit(view)
    }

    fn proof_needed(&self, view: View, requirement: ViewRequirement) -> bool {
        match requirement {
            ViewRequirement::Nullification => self.gap_request() == Some((view, requirement)),
            ViewRequirement::Exit => {
                self.exit_needed(view) || self.gap_request() == Some((view, requirement))
            }
            // The per-view throttle limits issuance, not the lifetime of a slow fetch.
            ViewRequirement::FloorProbe => view > self.signing_floor_view(),
        }
    }

    pub(super) fn retract_unneeded_resolutions(&mut self) {
        let views = self.resolution.views.keys().collect::<Vec<_>>();
        for view in views {
            if let Some(requirement) = self.resolution.requirement(view)
                && !self.proof_needed(view, requirement)
            {
                self.cancel_resolution(view);
            }
        }
    }

    /// Requests a DA certificate for every chain placed above the certificates this node holds,
    /// and cancels the requests it no longer needs.
    ///
    /// Only chains whose placement implies a certificate qualify. They advance only through a
    /// certificate that correct voters verified before voting, so a correct node holds one at or
    /// above the placed tip. Messages before GST may be lost, and peers stop sending a placed
    /// block's certificate.
    ///
    /// Without a request a node could stay behind for good, so a producer could not retire its
    /// block duties and a validator could not DA-vote above its window. A chain stays behind for
    /// one view before a request goes out, so the certificate the placing leader block carries is
    /// not fetched again.
    pub(super) fn drive_certificate_resolution(
        &mut self,
    ) -> Result<Capabilities<S, H::Digest>, StepError> {
        let mut capabilities = Capabilities::new();

        // Chains with a nonzero proposal depth use neither recovery path.
        if !self.chain.forwards_certificates() {
            return Ok(capabilities);
        }

        // Admit certificates waiting for capacity and those carried by authenticated proofs.
        for (chain, certificate) in self.resolution.certificates.take_held() {
            self.observe_certificate_resolution(chain, certificate)?;
        }
        for (chain, certificate) in take(&mut self.resolution.carried) {
            if self.chain.da.certified_anchor(chain).height() >= certificate.header().height() {
                continue;
            }
            let artifact =
                Artifact::DaCertificate(certificate).identify::<H>(&mut self.store.id_scratch);
            capabilities.extend(
                self.observe_artifacts([artifact].into_iter())?
                    .into_capabilities(),
            );
        }

        // Without an explicit certificate, a placed tip justifies a fetch only if
        // neither proposals nor vote extensions can have placed an uncertified block.
        if !self.chain.implies_certificates() {
            return Ok(capabilities);
        }

        let view = self.durable.state.view;
        let behind = self
            .views
            .anchor_tips(view)
            .into_iter()
            .flatten()
            .filter(|tip| {
                self.chain.placement_implies_certificate(tip.chain())
                    && tip.height() > self.chain.da.certified_anchor(tip.chain()).height()
            })
            .map(|tip| tip.chain())
            .collect::<Vec<_>>();
        self.resolution
            .lagging
            .retain(|chain, _| behind.contains(chain));
        let settled = self
            .resolution
            .certificates
            .keys()
            .filter(|chain| !behind.contains(chain))
            .collect::<Vec<_>>();
        for chain in settled {
            self.cancel_certificate_resolution(chain);
        }
        for chain in behind {
            let since = *self.resolution.lagging.entry(chain).or_insert(view);
            if since >= view {
                continue;
            }
            let after = self
                .durable
                .state
                .certified_height(chain)
                .unwrap_or_default();
            if let Some(job) = self.resolution.certificates.job(chain) {
                if job.after() == after {
                    continue;
                }

                // The open request asks above an older durable height, so replace it.
                self.cancel_certificate_resolution(chain);
            }
            if let Some(job) =
                self.resolution
                    .request_certificate(self.durable.state.generation, chain, after)?
            {
                self.resolution.capabilities.push(Capability::Resolver(
                    ResolverCommand::ResolveCertificate(job),
                ));
            }
        }
        Ok(capabilities)
    }

    pub(super) fn cancel_certificate_resolution(&mut self, chain: ChainId) {
        if let Some(job) = self.resolution.certificates.close(chain) {
            self.resolution.capabilities.push(Capability::Resolver(
                ResolverCommand::CancelCertificate(job),
            ));
        }
    }

    pub(super) fn cancel_resolution(&mut self, view: View) {
        if let Some(job) = self.resolution.views.close(view) {
            self.resolution
                .capabilities
                .push(Capability::Resolver(ResolverCommand::Cancel(job)));
        }
    }

    /// Refuses the answer `artifact` for every request it was fetched for. Each request stays open.
    pub(super) fn refuse_answer(&mut self, artifact: ArtifactId<H::Digest>, refusal: Refusal) {
        for view in self.resolution.views.answered_by(artifact) {
            self.refuse_view_proof(view, refusal);
        }
        for chain in self.resolution.certificates.answered_by(artifact) {
            self.refuse_certificate(chain, refusal);
        }
    }

    pub(super) fn refuse_view_proof(&mut self, view: View, refusal: Refusal) {
        if let Some(job) = self.resolution.views.reopen(view) {
            self.resolution
                .capabilities
                .push(Capability::Resolver(ResolverCommand::Reject(job, refusal)));
        }
    }

    pub(super) fn refuse_certificate(&mut self, chain: ChainId, refusal: Refusal) {
        if let Some(job) = self.resolution.certificates.reopen(chain) {
            self.resolution.capabilities.push(Capability::Resolver(
                ResolverCommand::RejectCertificate(job, refusal),
            ));
        }
    }

    pub(super) fn request_resolution(
        &mut self,
        view: View,
    ) -> Result<Option<ResolutionJob>, StepError> {
        self.request_proof(view, ViewRequirement::Exit)
    }

    fn request_proof(
        &mut self,
        view: View,
        requirement: ViewRequirement,
    ) -> Result<Option<ResolutionJob>, StepError> {
        Ok(self.resolution.request(
            self.durable.state.generation,
            view,
            requirement,
            self.profile.resources().max_proof_requests(),
        )?)
    }
}
