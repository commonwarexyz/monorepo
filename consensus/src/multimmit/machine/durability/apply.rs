//! Application of one durable event, shared by staging and replay.
//!
//! [`Machine::apply_event`] checks the event's position, then dispatches to one function per
//! [`Change`]. Each function validates its change against the durable state before mutating it,
//! and names the failed check with a [`TransitionReason`].

use crate::{
    Epochable, Viewable,
    multimmit::{
        algebra::{DerivedVqc, FinalTips},
        config::Role,
        machine::{
            durability::{
                Change, DomainEvent, DurableEffect, EffectId, ProducedCarry, ProposalParent,
                Publication, ReplayError, SignEffect, SignRequest, TransitionReason,
            },
            job::{Generation, Issued},
            nullified::NullifiedViews,
            reducer::machine::{Lifecycle, Machine},
        },
        scheme::Scheme,
        types::{Artifact, ArtifactBatch, ArtifactId, BlockRef, ChainId},
    },
    types::{Height, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::{collections::BTreeSet, sync::Arc};

/// Rejects the transition with `$reason` unless `$cond` holds.
macro_rules! ensure {
    ($cond:expr, $reason:ident) => {
        if !$cond {
            return Err(ReplayError::Transition(TransitionReason::$reason));
        }
    };
}

/// The parent V-QC a signed leader block retains.
struct SignedParent<S: Scheme, D: Digest> {
    /// The parent's artifact identifier.
    id: ArtifactId<D>,
    /// The parent's view.
    view: View,
    /// The parent as a standalone V-QC artifact.
    artifact: Arc<Artifact<S, D>>,
    /// Whether the proposal attaches the parent. Attaching it forwards the parent for its view.
    attached: bool,
}

impl<S: Scheme, D: Digest> SignedParent<S, D> {
    /// Returns the parent a leader-block signing request retains, if any.
    fn of<H: Hasher<Digest = D>>(request: &SignRequest<S, D>) -> Option<Self> {
        let SignRequest::LeaderBlock(request) = request else {
            return None;
        };
        let parent = request.parent().exact()?;
        let artifact = Arc::new(Artifact::Vqc(parent.as_ref().clone()));
        Some(Self {
            id: artifact.id::<H>(),
            view: parent.view(),
            artifact,
            attached: request.attach_parent(),
        })
    }
}

/// Returns a transition failure naming `reason`.
const fn reject(reason: TransitionReason) -> ReplayError {
    ReplayError::Transition(reason)
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Applies one durable event. Staging and replay both use this transition function.
    pub(crate) fn apply_event(
        &mut self,
        event: &DomainEvent<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        self.check_position(event)?;
        let minted = EffectId::from_cursor(event.cursor());
        match event.change() {
            Change::GenerationAdvanced {
                generation,
                floor,
                adopted,
            } => self.apply_generation_advanced(*generation, *floor, *adopted),
            Change::OutboxQueued { id, effect } => self.apply_outbox_queued(minted, *id, effect),
            Change::SignedArtifacts {
                sign,
                publication,
                artifacts,
            } => self.apply_signed_artifacts(minted, *sign, *publication, artifacts),
            Change::DaCertificateAdvanced {
                publication,
                retired_publications,
                artifact,
            } => self.apply_da_certificate_advanced(
                minted,
                *publication,
                retired_publications,
                artifact,
            ),
            Change::ViewCertificateCreated { artifact } => {
                self.apply_view_certificate_created(artifact)
            }
            Change::ArtifactForwarded {
                publication,
                retired_publications,
                artifact,
            } => {
                self.apply_artifact_forwarded(minted, *publication, retired_publications, artifact)
            }
            Change::ViewAdvanced {
                proof,
                floor,
                retired_publications,
            } => self.apply_view_advanced(*proof, *floor, retired_publications),
            Change::ViewSkipped {
                exit,
                floor,
                retired_publications,
            } => self.apply_view_skipped(exit, *floor, retired_publications),
            Change::RunExtended { anchor, nullified } => {
                self.apply_run_extended(anchor.as_ref(), nullified)
            }
            Change::FinalityFloorAdvanced {
                proof,
                retired_signing,
                retired_publications,
            } => self.apply_finality_floor_advanced(proof, retired_signing, retired_publications),
        }?;
        self.durable.state.cursor = event.cursor();
        Ok(())
    }

    /// Checks that the event belongs to this epoch and takes the next cursor.
    fn check_position(&self, event: &DomainEvent<S, H::Digest>) -> Result<(), ReplayError> {
        if event.epoch() != self.profile.protocol().epoch() {
            return Err(ReplayError::Context);
        }
        if self.durable.state.cursor.next() != Some(event.cursor()) {
            return Err(ReplayError::Cursor);
        }
        Ok(())
    }

    /// Starts `generation`, records whether the epoch has `adopted` its predecessor, and compacts
    /// history to `floor`.
    fn apply_generation_advanced(
        &mut self,
        generation: Generation,
        floor: View,
        adopted: bool,
    ) -> Result<(), ReplayError> {
        ensure!(
            self.durable.state.generation.next() == Some(generation),
            Generation
        );
        ensure!(
            floor >= self.durable.state.retired_view && floor < self.durable.state.view,
            Retirement
        );

        // An epoch never returns to opening, and only one that names a predecessor adopts it.
        ensure!(
            (adopted || !self.durable.state.adopted)
                && (!adopted || self.profile.protocol().predecessor().is_some()),
            Generation
        );
        self.durable.state.generation = generation;
        self.durable.state.adopted = adopted;
        self.retire_publication_obligations(&self.obligations_retired_by_floor(floor))?;
        if floor > self.durable.state.retired_view {
            self.compact_view_history(floor)?;
        }
        Ok(())
    }

    /// Queues a signing reservation or publication under the identifier its event minted.
    fn apply_outbox_queued(
        &mut self,
        minted: EffectId,
        id: EffectId,
        effect: &DurableEffect<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        let ids = Self::effect_artifact_ids(effect);
        ensure!(id == minted, EffectCursor);
        ensure!(!self.contains_durable_effect(id), DuplicateEffect);
        ensure!(
            self.durable_effect_count() < self.profile.resources().max_outbox_effects(),
            OutboxFull
        );
        self.check_occupancy(self.durable_occupancy_after(&ids, 0, effect.reservations()))?;
        ensure!(effect.authorized::<H>(&self.profile), Unauthorized);
        match effect {
            DurableEffect::Sign(sign) => self.apply_signing_queued(id, sign, ids),
            DurableEffect::Publish(publication) => {
                self.admit_durable_effect(id, 0, ids)?;
                ensure!(
                    self.install_publication(id, publication.clone()),
                    Obligation
                );
                Ok(())
            }
        }
    }

    /// Reserves a signing choice. It records the choices the reservation commits to and holds the
    /// reservation until its artifacts are signed or it retires.
    fn apply_signing_queued(
        &mut self,
        id: EffectId,
        sign: &SignEffect<S, H::Digest>,
        ids: Vec<ArtifactId<H::Digest>>,
    ) -> Result<(), ReplayError> {
        ensure!(self.sign_fits(sign), Obligation);
        let requests = sign.requests();

        // A proposal built on genesis has no parent to attach.
        if let [SignRequest::LeaderBlock(request)] = requests {
            ensure!(
                !matches!(request.parent(), ProposalParent::Genesis) || !request.attach_parent(),
                ProposalParent
            );
        }

        // A produced header stays within the carry horizon, matches any header imported for its
        // height, and extends the producer's chain by exactly one height.
        if let [SignRequest::TransactionBlock(header)] = requests {
            ensure!(!self.profile.protocol().opening(), ProducerHeight);
            ensure!(
                self.carry_permits(header.chain(), header.height()),
                CarryHorizon
            );
            ensure!(
                self.chain
                    .imported
                    .as_ref()
                    .and_then(|previous| previous.produced.get(&(header.chain(), header.height())))
                    .is_none_or(|(prior, _)| prior == header),
                ProducerHeight
            );
            let certified = self
                .durable
                .state
                .certified_height(header.chain())
                .ok_or(reject(TransitionReason::ProducerHeight))?;

            // Another process using this participant identity may have certified the parent.
            // That certificate is already durable earlier in the journal prefix.
            let parent_height = self.durable.state.produced_height.max(certified);
            ensure!(
                parent_height.get().checked_add(1) == Some(header.height().get()),
                ProducerHeight
            );
            self.chain
                .observe_producer_choice::<H>(header)
                .map_err(|_| reject(TransitionReason::ChainState))?;
            if self.profile.ordinary_producer_chain() == Some(header.chain())
                && header.height() > self.safe_ordered_height(header.chain())
            {
                ensure!(
                    self.durable.state.carry.record_produced(header.clone()),
                    ChainState
                );
            }
            self.durable.state.produced_blocks = self
                .durable
                .state
                .produced_blocks
                .checked_add(1)
                .ok_or(reject(TransitionReason::Overflow))?;
            self.durable.state.produced_height = header.height();
            self.note_carry_height(header.chain(), header.height());
        }

        // Commit the DA votes and view choices, then hold the reservation.
        self.observe_da_votes(requests)?;
        for request in requests {
            self.views
                .observe_sign_request(request)
                .map_err(|_| reject(TransitionReason::ViewState))?;
        }
        self.chain
            .reserve_signing(id, sign)
            .map_err(|_| reject(TransitionReason::ChainState))?;

        self.admit_durable_effect(id, requests.len(), ids)?;
        let replaced = self
            .durable
            .state
            .signing_reservations
            .insert(id, sign.clone());
        ensure!(replaced.is_none(), Signing);
        Ok(())
    }

    /// Advances each DA-vote request's chain to the request's height. Each height must be exactly
    /// one above the chain's DA safety height.
    fn observe_da_votes(
        &mut self,
        requests: &[SignRequest<S, H::Digest>],
    ) -> Result<(), ReplayError> {
        let mut first = None;
        let mut others = BTreeSet::new();
        for request in requests {
            let SignRequest::DaVote(block) = request else {
                continue;
            };
            ensure!(
                !self.profile.codec().closing(self.durable.state.view)
                    && !self.profile.protocol().opening(),
                DaHeight
            );
            let header = block.header();
            ensure!(self.chain.permits_vote::<H>(header), DaHeight);
            ensure!(
                self.carry_permits(header.chain(), header.height()),
                CarryHorizon
            );
            let safe = self
                .durable
                .state
                .da_safety_heights
                .get_mut(header.chain().index())
                .ok_or(reject(TransitionReason::DaHeight))?;
            ensure!(
                safe.get().checked_add(1) == Some(header.height().get()),
                DaHeight
            );
            self.chain
                .da
                .observe_choice::<H>(header)
                .map_err(|_| reject(TransitionReason::ChainState))?;
            *safe = header.height();
            self.note_carry_height(header.chain(), header.height());
            if self.profile.ordinary_carry_chain(header.chain())
                && header.height() > self.durable.safe_ordered_heights[header.chain().index()]
            {
                ensure!(
                    self.durable.state.carry.record_choice(
                        header.chain(),
                        header.height(),
                        header.digest::<H>(),
                    ),
                    ChainState
                );
            }

            // Most reservations touch one chain. Only allocate for additional chains.
            if *first.get_or_insert(header.chain()) != header.chain() {
                others.insert(header.chain());
            }
        }

        // Each plane replaces its entire copy. Publish only the last snapshot for this
        // reservation, after validating every intermediate height in request order.
        for chain in first.into_iter().chain(others) {
            self.chain.emit_validator_chosen(chain);
        }
        Ok(())
    }

    /// Replaces a completed signing reservation with the publication of its signed artifacts.
    fn apply_signed_artifacts(
        &mut self,
        minted: EffectId,
        sign: EffectId,
        publication: EffectId,
        artifacts: &ArtifactBatch<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        // Check the artifacts against their requests, the cache bounds, and the parent before
        // any mutation.
        let Role::Validator(signer) = self.profile.role() else {
            return Err(reject(TransitionReason::Signing));
        };
        let effect = self
            .durable
            .state
            .signing(&sign)
            .cloned()
            .ok_or(reject(TransitionReason::Signing))?;
        let requests = effect.requests();
        ensure!(
            requests.len() == artifacts.len()
                && requests
                    .iter()
                    .zip(artifacts.iter())
                    .all(|(request, artifact)| request.matches(signer, artifact)),
            RequestMismatch
        );
        let parent = match requests {
            [request] => SignedParent::of::<H>(request),
            _ => None,
        };
        let ids = artifacts
            .iter()
            .map(|artifact| self.check_local_artifact(artifact))
            .collect::<Result<Vec<_>, _>>()?;
        let publication_effect = Publication::signed(requests, artifacts, self.profile.protocol())
            .ok_or(reject(TransitionReason::Unauthorized))?;
        self.check_publication(minted, publication)?;
        ensure!(
            ids.iter().copied().collect::<BTreeSet<_>>().len() == ids.len(),
            DuplicateArtifact
        );
        self.check_occupancy(self.durable_occupancy_after(&ids, requests.len(), 0))?;
        ensure!(
            !ids.iter()
                .any(|id| self.durable.state.local.contains_key(id)),
            DuplicateArtifact
        );
        self.check_signed_parent(parent.as_ref())?;
        ensure!(
            publication_effect.authorized::<H>(&self.profile),
            Unauthorized
        );

        // An own-chain block above the safe ordered floor must match its carry entry.
        if let Some(own_chain) = self.profile.ordinary_producer_chain() {
            for artifact in artifacts.iter() {
                if let Artifact::TransactionBlock(block) = artifact.as_ref()
                    && block.header().chain() == own_chain
                    && block.header().height()
                        > self.durable.safe_ordered_heights[own_chain.index()]
                {
                    let consistent = match self
                        .durable
                        .state
                        .carry
                        .produced_at(block.header().height())
                    {
                        Some(ProducedCarry::Reserved(existing)) => existing == block.header(),
                        Some(ProducedCarry::Signed(existing))
                            if block.header().context().origin().is_none() =>
                        {
                            existing == block
                        }
                        _ => false,
                    };
                    ensure!(consistent, ChainState);
                }
            }
        }

        // Retain the artifacts and any exact parent, then retire the reservation.
        if let Some(parent) = parent.as_ref()
            && !self.durable.state.local.contains_key(&parent.id)
        {
            self.insert_local(parent.id, &parent.artifact)?;
        }
        for (id, artifact) in ids.iter().copied().zip(artifacts.iter()) {
            self.insert_local(id, artifact)?;
            if let Some(own_chain) = self.profile.ordinary_producer_chain()
                && let Artifact::TransactionBlock(block) = artifact.as_ref()
                && block.header().chain() == own_chain
                && block.header().height() > self.durable.safe_ordered_heights[own_chain.index()]
            {
                ensure!(
                    self.durable.state.carry.record_signed(block.clone()),
                    ChainState
                );
            }
        }
        self.finish_signing(sign, &effect)?;
        let references = ids
            .into_iter()
            .chain(parent.as_ref().map(|parent| parent.id))
            .collect::<Vec<_>>();
        debug_assert_eq!(
            references,
            Self::effect_artifact_ids(&DurableEffect::Publish(publication_effect.clone())),
            "a signed publication must reference its artifacts, then any exact parent, in order"
        );

        // Skip queuing a publication whose items have all ended.
        let publish = self.discharges(&publication_effect).is_some();
        if publish {
            self.admit_durable_effect(publication, 0, references)?;
        }
        if let Some(parent) = parent.filter(|parent| parent.attached) {
            self.forward_proposal_parent(parent)?;
        }
        if publish {
            ensure!(
                self.install_publication(publication, publication_effect),
                Obligation
            );
        }
        Ok(())
    }

    /// Checks that a signed proposal's parent matches any held copy.
    fn check_signed_parent(
        &self,
        parent: Option<&SignedParent<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        let Some(parent) = parent else {
            return Ok(());
        };
        ensure!(
            self.durable
                .state
                .local
                .get(&parent.id)
                .is_none_or(|existing| existing == &parent.artifact),
            ProposalParent
        );
        Ok(())
    }

    /// Records a signed proposal's attached parent as its view's forwarded V-QC.
    fn forward_proposal_parent(
        &mut self,
        parent: SignedParent<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        if let Some(replaced) = self
            .durable
            .state
            .forwarded_vqcs
            .insert(parent.view, Arc::clone(&parent.artifact))
        {
            self.release_durable_artifact(replaced.id::<H>())?;
        }
        self.views.observe_forwarded::<H>(&parent.artifact);
        self.retain_durable_artifact(parent.id)?;
        self.advance_proposal_anchor(&parent.artifact)
    }

    /// Advances a chain's certified tip to a new DA certificate and retires the publications it
    /// makes obsolete.
    fn apply_da_certificate_advanced(
        &mut self,
        minted: EffectId,
        publication: Option<EffectId>,
        retired: &[EffectId],
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        ensure!(!self.profile.protocol().opening(), ChainState);
        let Artifact::DaCertificate(certificate) = artifact.as_ref() else {
            return Err(reject(TransitionReason::ArtifactKind));
        };
        let block = certificate.block_ref::<H>();
        let chain = block.chain().index();
        let floor = self
            .durable
            .state
            .certified_tips
            .get(chain)
            .copied()
            .ok_or(reject(TransitionReason::ChainState))?;
        let successor = publication.map(|_| Publication::broadcast(Arc::clone(artifact)));
        let expected = self.obligations_retired_by_da(block.chain(), block.height());
        let remaining = self.durable_effect_count().saturating_sub(retired.len());
        ensure!(block.height() > floor.height(), StaleCertificate);
        self.check_artifact_bounds(artifact)?;
        ensure!(retired == expected, Retirement);
        ensure!(retired.windows(2).all(|pair| pair[0] < pair[1]), Retirement);
        ensure!(
            remaining.saturating_add(usize::from(publication.is_some()))
                <= self.profile.resources().max_outbox_effects(),
            OutboxFull
        );
        ensure!(
            successor
                .as_ref()
                .is_none_or(|effect| effect.authorized::<H>(&self.profile)),
            Unauthorized
        );
        if let Some(id) = publication {
            self.check_publication(minted, id)?;
        }

        self.release_obsolete_chain_artifacts(block)?;
        let artifact_id = artifact.id::<H>();
        let replaced = self
            .durable
            .state
            .local
            .insert(artifact_id, Arc::clone(artifact));
        ensure!(replaced.is_none(), DuplicateArtifact);
        self.retain_durable_artifact(artifact_id)?;
        self.durable.state.certified_tips[chain] = block;
        self.durable.state.da_safety_heights[chain] = match self.profile.role() {
            Role::Validator(_) => self.durable.state.da_safety_heights[chain].max(block.height()),
            Role::Observer => block.height(),
        };
        self.note_carry_height(block.chain(), block.height());
        self.retire_publication_obligations(retired)?;
        if let (Some(id), Some(successor)) = (publication, successor) {
            self.queue_publication(id, successor, vec![artifact_id])?;
        }
        self.chain
            .compact_certified::<H>(certificate, block.height())
            .map_err(|_| reject(TransitionReason::ChainState))?;
        let mut candidates = Vec::new();
        self.store
            .sweep_retired_floors(&self.durable.state.certified_tips, &mut candidates);
        self.forget_ready(candidates.into_iter());
        Ok(())
    }

    /// Releases the local producer artifacts a new certificate for `block` makes obsolete.
    fn release_obsolete_chain_artifacts(
        &mut self,
        block: BlockRef<H::Digest>,
    ) -> Result<(), ReplayError> {
        let obsolete = self
            .durable
            .state
            .local
            .iter()
            .filter_map(|(id, artifact)| {
                let obsolete = match artifact.as_ref() {
                    Artifact::TransactionBlock(old) => {
                        old.header().chain() == block.chain()
                            && old.header().height() <= block.height()
                    }
                    Artifact::DaVote(vote) => {
                        vote.header().chain() == block.chain()
                            && vote.header().height() <= block.height()
                    }
                    Artifact::DaCertificate(old) => old.header().chain() == block.chain(),
                    _ => false,
                };
                obsolete.then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in obsolete {
            self.durable.state.local.remove(&id);
            self.release_durable_artifact(id)?;
        }
        Ok(())
    }

    /// Retains a locally assembled V-QC, nullification, or L-QC.
    fn apply_view_certificate_created(
        &mut self,
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        ensure!(
            matches!(
                artifact.as_ref(),
                Artifact::Nullification(_) | Artifact::Vqc(_) | Artifact::Lqc(_)
            ),
            ArtifactKind
        );
        let artifact_id = self.check_local_artifact(artifact)?;
        self.check_occupancy(self.durable_occupancy_after(&[artifact_id], 0, 0))?;
        ensure!(
            !self.durable.state.local.contains_key(&artifact_id),
            DuplicateArtifact
        );

        self.insert_local(artifact_id, artifact)?;

        // Record the assembly in view state as the live path does, so a machine restored from a
        // snapshot taken before this event knows it holds the certificate. Assembling it again
        // would produce a duplicate that persistence rejects.
        self.views
            .observe_durable_artifact(artifact)
            .map_err(|_| reject(TransitionReason::ViewState))
    }

    /// Marks a certificate as forwarded for its view and queues its broadcast.
    fn apply_artifact_forwarded(
        &mut self,
        minted: EffectId,
        publication: EffectId,
        retired: &[EffectId],
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        let (is_vqc, view) = match artifact.as_ref() {
            Artifact::Vqc(certificate) => (true, certificate.view()),
            Artifact::Nullification(certificate) => (false, certificate.view()),
            _ => return Err(reject(TransitionReason::ArtifactKind)),
        };
        let effect = Publication::broadcast(Arc::clone(artifact));
        let forwarded = if is_vqc {
            self.durable.state.vqc_forwarded(view)
        } else {
            self.durable.state.nullification_forwarded(view)
        };
        ensure!(!forwarded, DuplicateArtifact);
        let artifact_id = artifact.id::<H>();
        let expected = self.obligations_retired_by_exit(view);
        self.check_publication(minted, publication)?;
        self.check_artifact_bounds(artifact)?;
        ensure!(
            self.durable_effect_count()
                .checked_sub(retired.len())
                .is_some_and(|remaining| {
                    remaining < self.profile.resources().max_outbox_effects()
                }),
            OutboxFull
        );
        self.check_occupancy(self.durable_occupancy_after_retiring(&[artifact_id], 0, retired))?;
        ensure!(effect.authorized::<H>(&self.profile), Unauthorized);
        ensure!(retired == expected, Retirement);

        self.retire_publication_obligations(retired)?;
        let forwarded = if is_vqc {
            &mut self.durable.state.forwarded_vqcs
        } else {
            &mut self.durable.state.forwarded_nullifications
        };
        forwarded.insert(view, Arc::clone(artifact));
        self.views.observe_forwarded::<H>(artifact);
        self.retain_durable_artifact(artifact_id)?;
        if is_vqc {
            self.advance_proposal_anchor(artifact)?;
        }
        self.queue_publication(publication, effect, vec![artifact_id])
    }

    /// Leaves the current view through its forwarded V-QC or nullification and compacts history to
    /// `floor`.
    fn apply_view_advanced(
        &mut self,
        proof_id: ArtifactId<H::Digest>,
        floor: View,
        retired: &[EffectId],
    ) -> Result<(), ReplayError> {
        let state = &self.durable.state;
        let view = state.view;
        let proof = [
            state.forwarded_vqcs.get(&view),
            state.forwarded_nullifications.get(&view),
        ]
        .into_iter()
        .flatten()
        .find(|artifact| artifact.id::<H>() == proof_id)
        .cloned()
        .ok_or(reject(TransitionReason::Exit))?;
        let next = view
            .get()
            .checked_add(1)
            .map(View::new)
            .ok_or(reject(TransitionReason::Overflow))?;

        // The floor never falls below the retired view, and a view retention of at least one keeps
        // the exited view itself retained.
        ensure!(
            floor >= self.durable.state.retired_view && floor < view,
            Retirement
        );
        ensure!(
            retired == self.obligations_retired_by_advance(floor, view, proof.as_ref()),
            Retirement
        );

        self.retire_publication_obligations(retired)?;
        self.durable.state.view = next;
        match proof.as_ref() {
            Artifact::Vqc(_) => {
                if self.artifact_follows_adopted(&proof) {
                    self.advance_proposal_anchor(&proof)?;

                    // The V-QC is the anchor from here, so no older gap matters.
                    self.update_nullified(|nullified| nullified.skip(view, view, next));
                } else {
                    // An exit on a losing candidate moves the view without becoming an anchor or
                    // discarding the proven nullified run that reaches the anchor.
                    let anchor = self.usable_proposal_anchor_view();
                    self.update_nullified(|nullified| nullified.skip(anchor, view, next));
                }
            }
            Artifact::Nullification(_) => {
                self.durable.state.nullified_exits.insert(view);
                self.update_nullified(|_| {});
            }
            _ => return Err(reject(TransitionReason::ArtifactKind)),
        }
        self.views.observe_exits(view..next);
        self.release_future_through(next);
        self.compact_view_history(floor)
    }

    /// Enters the view of the later `exit` and compacts history to `floor`.
    ///
    /// The exit is retained like one this node assembled, so the node leaves the entered view as it
    /// leaves any other. It signed nothing in the views it skips. They are marked exited, so it
    /// never will.
    fn apply_view_skipped(
        &mut self,
        exit: &Arc<Artifact<S, H::Digest>>,
        floor: View,
        retired: &[EffectId],
    ) -> Result<(), ReplayError> {
        ensure!(
            matches!(exit.as_ref(), Artifact::Vqc(_) | Artifact::Nullification(_)),
            ArtifactKind
        );
        let current = self.durable.state.view;
        let view = exit.view().ok_or(reject(TransitionReason::Exit))?;
        ensure!(view > current, Exit);
        ensure!(
            floor >= self.durable.state.retired_view && floor < view,
            Retirement
        );
        ensure!(
            retired == self.obligations_retired_by_floor(floor),
            Retirement
        );
        let id = self.check_local_artifact(exit)?;
        self.check_occupancy(self.durable_occupancy_after_retiring(&[id], 0, retired))?;

        self.retire_publication_obligations(retired)?;
        if !self.durable.state.local.contains_key(&id) {
            self.insert_local(id, exit)?;
        }
        self.durable.state.view = view;
        let anchor = self.usable_proposal_anchor_view();
        self.update_nullified(|nullified| nullified.skip(anchor, current, view));
        self.views.observe_exits(current.max(floor.next())..view);
        self.release_future_through(view);
        self.compact_view_history(floor)?;
        self.views
            .observe_durable_artifact(exit)
            .map_err(|_| reject(TransitionReason::ViewState))
    }

    /// Records `nullified`, whose current run reaches further down than the recorded one, after
    /// installing the later `anchor` it reached, if any. Afterwards the run reaches the anchor.
    fn apply_run_extended(
        &mut self,
        anchor: Option<&Arc<Artifact<S, H::Digest>>>,
        nullified: &NullifiedViews,
    ) -> Result<(), ReplayError> {
        let state = &self.durable.state;
        ensure!(
            nullified.valid(state.view) && nullified.reach() <= state.nullified.reach(),
            ProposalParent
        );
        if let Some(anchor) = anchor {
            let previous = self.usable_proposal_anchor_view();
            ensure!(
                self.artifact_follows_adopted(anchor)
                    && anchor
                        .view()
                        .is_some_and(|view| view > previous && view < state.view),
                ProposalParent
            );
            let id = self.check_local_artifact(anchor)?;
            self.check_occupancy(self.durable_occupancy_after(&[id], 0, 0))?;
            self.set_proposal_anchor(anchor, None)?;
        }
        let anchor = self.usable_proposal_anchor_view();
        ensure!(!nullified.open_above(anchor), ProposalParent);
        self.update_nullified(|known| *known = nullified.clone());
        Ok(())
    }

    /// Raises the signing floor to an L-QC and retires the signing and publications it makes
    /// obsolete.
    fn apply_finality_floor_advanced(
        &mut self,
        proof: &Arc<Artifact<S, H::Digest>>,
        retired_signing: &[EffectId],
        retired_publications: &[EffectId],
    ) -> Result<(), ReplayError> {
        let Artifact::Lqc(certificate) = proof.as_ref() else {
            return Err(reject(TransitionReason::ArtifactKind));
        };
        let view = certificate.view();

        // An L-QC below the current view is late. It leaves the view in place but may still
        // advance the proposal anchor.
        let late = view < self.durable.state.view;
        let next = view
            .get()
            .checked_add(1)
            .map(View::new)
            .ok_or(reject(TransitionReason::Overflow))?;

        // Take the anchor V-QC from the retained finality proof, or derive it from the L-QC.
        let retained = self.finality.finality_proof(proof);
        let (anchor, anchor_id, validated) = match retained.map(|proof| &proof.anchor) {
            Some(derived) => (
                Arc::clone(derived.artifact.arc()),
                derived.artifact_id,
                derived.validated.clone(),
            ),
            None => {
                let derived = DerivedVqc::from_lqc::<H>(certificate, self.profile.codec())
                    .map_err(|_| reject(TransitionReason::FinalityState))?;
                (
                    derived.artifact.into_arc(),
                    derived.artifact_id,
                    derived.validated,
                )
            }
        };

        // Check the floor's view, size, and retirement lists, and derive the safe ordered heights
        // it implies.
        let proof_id = proof.id::<H>();
        let anchor_installs = self.finality_anchor_installs(view);
        ensure!(!late || view > self.signing_floor_view(), FinalityFloor);
        ensure!(
            late || self.durable.state.vqc_forwarded(view),
            FinalityFloor
        );
        self.check_artifact_bounds(proof)?;
        ensure!(
            anchor.encoded_len() <= self.profile.resources().max_artifact_bytes(),
            ArtifactSize
        );
        ensure!(
            retired_signing.windows(2).all(|pair| pair[0] < pair[1]),
            Retirement
        );
        ensure!(
            retired_signing == self.obsolete_consensus_signing_effects(view),
            Retirement
        );
        ensure!(
            retired_publications == self.obligations_retired_by_floor(view),
            Retirement
        );
        let next_safe_ordered = if self.profile.carry_horizon().is_some()
            && !self.profile.protocol().opening()
        {
            if self.profile.protocol().predecessor().is_some() {
                ensure!(
                    certificate.leader().predecessor() == self.profile.protocol().predecessor(),
                    FinalityFloor
                );
            }

            // Without a retained finality proof, as during replay, rebuild the final tips from the
            // recorded L-QC.
            let recovered;
            let final_tips = match retained.and_then(|proof| proof.tips.as_ref()) {
                Some(tips) => tips,
                None => {
                    recovered = FinalTips::from_lqc::<H, S>(certificate, self.profile.codec())
                        .map_err(|_| reject(TransitionReason::FinalityState))?;
                    &recovered
                }
            };
            let heights: Vec<Height> = final_tips.blocks().iter().map(BlockRef::height).collect();
            ensure!(
                heights.len() == self.durable.safe_ordered_heights.len()
                    && heights
                        .iter()
                        .zip(&self.durable.safe_ordered_heights)
                        .all(|(next, current)| next >= current),
                FinalityFloor
            );
            Some(heights)
        } else {
            None
        };
        self.check_occupancy(self.finality_floor_occupancy(
            retired_signing,
            proof_id,
            anchor_installs.then_some(anchor_id),
        ))?;

        // Retire obsolete work, then install the floor, the safe ordered heights, the view, and
        // the anchor.
        for id in retired_signing {
            self.retire_signing(*id)?;
        }
        self.retire_publication_obligations(retired_publications)?;
        self.retain_durable_artifact(proof_id)?;
        if let Some(previous) = self.durable.state.signing_floor.replace(Arc::clone(proof)) {
            self.release_durable_artifact(previous.id::<H>())?;
        }
        if let Some(next_safe_ordered) = next_safe_ordered {
            let advanced = next_safe_ordered
                .iter()
                .zip(&self.durable.safe_ordered_heights)
                .enumerate()
                .any(|(index, (next, current))| {
                    !self
                        .profile
                        .protocol()
                        .payment_chain(ChainId::new(index as u32))
                        && next > current
                });
            self.durable.safe_ordered_heights = next_safe_ordered;

            // Raising the floor can only release pressure.
            if advanced && self.durable.carry_full {
                self.refresh_carry_pressure();
            }
            self.durable.state.carry.trim(
                &self.durable.safe_ordered_heights,
                self.profile.ordinary_producer_chain(),
            );
            if advanced {
                self.chain.wake_producer();
            }
        }
        if !late {
            self.durable.state.view = next;
            self.update_nullified(|nullified| *nullified = NullifiedViews::starting(next));
        }
        if anchor_installs {
            self.set_proposal_anchor(&anchor, Some(validated))?;
        }
        self.durable.state.retired_view = self.durable.state.retired_view.max(view);
        self.release_future_through(self.durable.state.view);
        self.compact_view_history(self.durable.state.retired_view)
    }

    /// Checks a durable artifact's epoch and encoded size.
    fn check_artifact_bounds(&self, artifact: &Artifact<S, H::Digest>) -> Result<(), ReplayError> {
        ensure!(artifact.epoch() == self.profile.protocol().epoch(), Epoch);
        ensure!(
            artifact.encoded_len() <= self.profile.resources().max_artifact_bytes(),
            ArtifactSize
        );
        Ok(())
    }

    /// Checks a durable artifact's epoch and encoded size, then returns its identifier.
    fn check_local_artifact(
        &self,
        artifact: &Artifact<S, H::Digest>,
    ) -> Result<ArtifactId<H::Digest>, ReplayError> {
        self.check_artifact_bounds(artifact)?;
        Ok(artifact.id::<H>())
    }

    /// Checks that durable artifacts fit the artifact cache after the transition.
    fn check_occupancy(&self, occupancy: Option<usize>) -> Result<(), ReplayError> {
        ensure!(
            occupancy.is_some_and(|occupancy| {
                occupancy <= self.profile.resources().max_cached_artifacts()
            }),
            ArtifactCapacity
        );
        Ok(())
    }

    /// Checks that a new publication takes the identifier the event minted and is not already held.
    fn check_publication(
        &self,
        minted: EffectId,
        publication: EffectId,
    ) -> Result<(), ReplayError> {
        ensure!(publication == minted, EffectCursor);
        ensure!(!self.contains_durable_effect(publication), DuplicateEffect);
        Ok(())
    }

    /// Durably holds one locally created artifact.
    fn insert_local(
        &mut self,
        id: ArtifactId<H::Digest>,
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        self.durable.state.local.insert(id, Arc::clone(artifact));
        self.retain_durable_artifact(id)
    }

    /// Admits a publication and queues it in the outbox with its discharges.
    fn queue_publication(
        &mut self,
        id: EffectId,
        publication: Publication<S, H::Digest>,
        ids: Vec<ArtifactId<H::Digest>>,
    ) -> Result<(), ReplayError> {
        self.admit_durable_effect(id, 0, ids)?;
        ensure!(self.install_publication(id, publication), Obligation);
        Ok(())
    }

    /// Completes the signing reservation `sign` with the requests it authorized, then retires it.
    fn finish_signing(
        &mut self,
        sign: EffectId,
        effect: &SignEffect<S, H::Digest>,
    ) -> Result<(), ReplayError> {
        let signed = if self.lifecycle == Lifecycle::Recovering {
            self.chain.replay_signing(sign, effect)
        } else {
            self.chain
                .complete_signing(Issued::new(sign, self.durable.state.generation), effect)
        };
        signed.map_err(|_| reject(TransitionReason::ChainState))?;
        self.retire_signing(sign)
    }

    /// Removes one signing reservation and releases what it retained.
    pub(crate) fn retire_signing(&mut self, id: EffectId) -> Result<(), ReplayError> {
        let effect = self
            .durable
            .state
            .signing_reservations
            .remove(&id)
            .ok_or(reject(TransitionReason::Signing))?;
        self.release_durable_effect(id, &DurableEffect::Sign(effect))
    }

    /// Clears the future mark on every indexed artifact at or below `view`.
    fn release_future_through(&mut self, view: View) {
        for id in self.store.release_future(view) {
            self.note_retirement_candidate(id);
        }
    }
}
