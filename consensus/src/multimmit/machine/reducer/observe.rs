//! Admission of observed artifacts and their prechecks.

use super::{
    machine::Machine,
    store::{ArtifactEntry, ArtifactState, vote_slot_key},
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        config::EARLY_ARTIFACTS_PER_SIGNER,
        machine::{
            ViewRequirement,
            accountability::Standing,
            artifact::{Dependency, IdentifiedArtifact},
            capability::{Capabilities, Capability},
            input::{ObservationResult, ObservationStatus, Rejection, Step, StepError, StepStatus},
            job::Issued,
            util::same_encoding,
            verification::{JobId, Observation, VerificationItem, VerificationTicket, VerifyJob},
        },
        scheme::Scheme,
        types::{Anchor, Artifact, ArtifactId, ChainId},
    },
    types::{Attributable, Height, View},
};
use commonware_cryptography::Hasher;
use std::sync::Arc;

/// Holds back one slot of `limit` for view-critical work while at least two slots exist.
const fn reserve_one(limit: usize) -> usize {
    if limit >= 2 { limit - 1 } else { limit }
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    pub(super) fn observe_artifacts(
        &mut self,
        artifacts: impl ExactSizeIterator<Item = IdentifiedArtifact<S, H::Digest>>,
    ) -> Result<Step<S, H::Digest>, StepError> {
        let artifact_count = artifacts.len();

        // Every call is one observation cohort, even when the whole batch is rejected.
        let cohort = self.store.next_cohort;
        self.store.next_cohort = self
            .store
            .next_cohort
            .checked_add(1)
            .ok_or(StepError::IdentifierExhausted)?;

        // An oversized batch is rejected as a whole.
        let resources = self.profile.resources();
        if artifact_count > resources.max_verification_batch()
            || u32::try_from(artifact_count).is_err()
        {
            return Ok(Step::from(StepStatus::CohortRejected {
                count: artifact_count,
                rejection: Rejection::VerificationBatchTooLarge,
            }));
        }

        let job = JobId::new(self.completions.next_job);
        let local_artifact_reservations = self.local_artifact_reservations();
        let mut results = Vec::with_capacity(artifact_count);
        let mut items = None;

        // Precheck each artifact and retain the scheduled ones until verification decides them.
        for (index, identified) in artifacts.enumerate() {
            let IdentifiedArtifact {
                id,
                artifact,
                provisions,
            } = identified;
            let observation = Observation::new(cohort, index as u32);
            let kind = artifact.kind();
            if let Some(rejection) = self.precheck_unidentified(&artifact) {
                results.push(ObservationResult {
                    kind,
                    id: None,
                    status: ObservationStatus::Rejected(rejection),
                });
                continue;
            }

            // Identifiers arrive precomputed from the same-process batcher, and every retained
            // index keys off them. A mismatch would poison the artifact cache, so debug builds pay
            // the extra hash to check it.
            debug_assert_eq!(
                id,
                artifact.id::<H>(),
                "an artifact identifier must match its content"
            );
            let mut status =
                self.precheck_identified(&artifact, id, &provisions, local_artifact_reservations);
            if status == ObservationStatus::Scheduled
                && let Artifact::DaCertificate(certificate) = &artifact
                && !self
                    .chain
                    .da
                    .claim_certificate::<H>(id, observation, certificate)?
            {
                status = ObservationStatus::Duplicate;
            }

            if status != ObservationStatus::Scheduled {
                results.push(ObservationResult {
                    kind,
                    id: Some(id),
                    status,
                });
                continue;
            }

            let future = artifact
                .view()
                .is_some_and(|view| view > self.durable.state.view);
            if artifact.self_certifying_view() {
                self.make_room_for_view_proof(future)?;
            }
            let artifact = Arc::new(artifact);
            let ticket = VerificationTicket::new(job, id, observation);
            self.insert_pending(ticket, observation, &artifact, provisions, future)?;
            let known = self.known_constituents(&artifact);
            items
                .get_or_insert_with(|| Vec::with_capacity(artifact_count))
                .push(VerificationItem::new(ticket, artifact, known));
            results.push(ObservationResult {
                kind,
                id: Some(id),
                status,
            });
        }

        // Issue one verification job covering every scheduled artifact.
        let mut capabilities = if let Some(items) = items {
            self.completions.next_job = self
                .completions
                .next_job
                .checked_add(1)
                .ok_or(StepError::IdentifierExhausted)?;
            let tickets = items.iter().map(VerificationItem::ticket).collect();
            self.completions.verification_jobs.insert(job, tickets);
            vec![Capability::Verify(VerifyJob::new(
                Issued::new(job, self.durable.state.generation),
                items,
            ))]
        } else {
            Capabilities::new()
        };
        capabilities.extend(self.chain.take_capabilities());

        Ok(Step::new(StepStatus::Observed(results), capabilities))
    }

    /// Evicts refetchable future gossip with [`Self::evict_future_gossip`] until an admitted view
    /// proof fits its bounds or nothing is left to evict.
    pub(super) fn make_room_for_view_proof(&mut self, future: bool) -> Result<(), StepError> {
        let resources = self.profile.resources();
        while (future && self.store.future.len() >= resources.max_future_artifacts())
            || self.store.artifacts.len() + self.local_artifact_reservations()
                >= resources.max_cached_artifacts()
        {
            if !self.evict_future_gossip()? {
                break;
            }
        }
        Ok(())
    }

    /// Retains an artifact awaiting the verification `ticket`, with its claims and indexes.
    pub(super) fn insert_pending(
        &mut self,
        ticket: VerificationTicket<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
        provisions: Vec<Dependency<H::Digest>>,
        future: bool,
    ) -> Result<(), StepError> {
        let id = ticket.artifact();

        // A proposal is actionable only with its parent certificate. Keeping an unresolved
        // proposal as a transition claim would order later V-QCs and nullifications behind a
        // dependency that the view owner cannot discharge.
        let deferred_proposal = matches!(artifact.as_ref(), Artifact::LeaderBlock(_))
            && self.missing_dependency(artifact).is_some();
        if !self.far_exit(artifact) {
            if !deferred_proposal {
                self.views.claim(id, observation, artifact);
            }
            self.claim_finality(id, observation, Arc::clone(artifact))?;
        }
        debug_assert_eq!(provisions, artifact.provisions::<H>());
        let provisions = Arc::<[_]>::from(provisions);
        self.dependencies.add_provider(id, &provisions);
        let position = self.floor_position(artifact);
        self.retain_entry(
            id,
            ArtifactEntry {
                artifact: Arc::clone(artifact),
                provisions,
                observation,
                state: ArtifactState::Pending(ticket),
                local_exposure: None,
                future,
                view_observed: false,
            },
            position,
        );
        if let Artifact::DaVote(vote) = artifact.as_ref() {
            self.store.claim_vote_slot(vote_slot_key(vote), id);
        }
        Ok(())
    }

    /// Returns the evidence the verifier can use when checking `artifact`.
    ///
    /// For a V-QC or L-QC, supply the verified votes and novotes from its view. For a leader
    /// block, supply held DA certificates whose encodings match its anchors.
    ///
    /// For a late DA vote, supply the retained vote from the same signer at the same height that
    /// names another header. The verifier must authenticate both sides before attributing
    /// equivocation. Above the durable certified tip a vote can enter only an empty slot.
    fn known_constituents(
        &self,
        artifact: &Artifact<S, H::Digest>,
    ) -> Vec<Arc<Artifact<S, H::Digest>>> {
        match artifact {
            Artifact::Vqc(certificate) => self.views.verified_messages(certificate.view()),
            Artifact::Lqc(certificate) => self.views.verified_messages(certificate.view()),
            Artifact::LeaderBlock(block) => block
                .block()
                .proposals()
                .iter()
                .filter_map(|proposal| match proposal.anchor() {
                    Anchor::Certificate(certificate) => self
                        .chain
                        .da
                        .held_certificate(certificate.block_ref::<H>())
                        .filter(|held| same_encoding(*held, certificate))
                        .map(|held| Arc::new(Artifact::DaCertificate(held.clone()))),
                    Anchor::Tip(_) => None,
                })
                .collect(),
            Artifact::DaVote(vote) => {
                let (conflicting, _) = self.store.vote_slot(vote, true);
                conflicting.cloned().into_iter().collect()
            }
            _ => Vec::new(),
        }
    }

    fn precheck_unidentified(&self, artifact: &Artifact<S, H::Digest>) -> Option<Rejection> {
        let resources = self.profile.resources();
        let protocol = self.profile.protocol();
        if artifact.epoch() != protocol.epoch() {
            return Some(Rejection::Context);
        }
        if protocol.codec_config().successor {
            let leader = match artifact {
                Artifact::LeaderBlock(signed) => Some(signed.block()),
                Artifact::Vqc(proof) => Some(proof.leader()),
                Artifact::Lqc(proof) => Some(proof.leader()),
                _ => None,
            };
            if let Some(block) = leader {
                let Some(id) = block.predecessor() else {
                    return Some(Rejection::Context);
                };
                if protocol
                    .predecessor()
                    .is_some_and(|selected| selected != id)
                {
                    return Some(Rejection::Unsolicited);
                }
            }
            if protocol.opening() && artifact.chain_position().is_some() {
                return Some(Rejection::Unsolicited);
            }
        }
        if artifact.signer().is_some_and(|participant| {
            participant.get() as usize >= protocol.codec_config().participants()
        }) {
            return Some(Rejection::Participant);
        }
        let chain = match artifact {
            Artifact::TransactionBlock(block) => Some(block.header().chain()),
            Artifact::DaVote(vote) => Some(vote.header().chain()),
            Artifact::DaCertificate(certificate) => Some(certificate.header().chain()),
            _ => None,
        };
        if chain.is_some_and(|chain| chain.get() as usize >= protocol.codec_config().chains()) {
            return Some(Rejection::Context);
        }
        if let Artifact::TransactionBlock(block) = artifact
            && protocol.producer(block.header().chain()) != Some(block.signer())
        {
            return Some(Rejection::Participant);
        }
        if artifact.encoded_len() > resources.max_artifact_bytes() {
            return Some(Rejection::ArtifactTooLarge);
        }
        if let Some(view) = artifact.view()
            && self.beyond_horizon(view)
        {
            // An L-QC moves the node at once. Of the exits only the furthest can.
            let moves = match artifact {
                Artifact::Lqc(_) => true,
                Artifact::Vqc(_) | Artifact::Nullification(_) => self.views.beyond_parked(view),
                _ => false,
            };
            if !moves {
                return Some(Rejection::FutureView);
            }
        }
        if !self.readable(artifact) {
            return Some(Rejection::RetiredView);
        }

        // Only a chain's producer recovers certificates from data-availability votes.
        if let Artifact::DaVote(vote) = artifact
            && !self.chain.produces(vote.header().chain())
        {
            return Some(Rejection::Unsolicited);
        }
        if let Artifact::TransactionBlock(_) | Artifact::DaVote(_) = artifact
            && let Some((chain, height)) = artifact.chain_position()
            && height
                .get()
                .saturating_sub(self.certified_frontier(chain).get())
                > self.profile.height_window(chain)
        {
            return Some(Rejection::FutureHeight);
        }
        None
    }

    /// Returns whether `view` lies too far ahead of the current one to collect its messages.
    const fn beyond_horizon(&self, view: View) -> bool {
        let horizon = self.profile.resources().max_future_view_distance();
        view.get().saturating_sub(self.durable.state.view.get()) > horizon
    }

    /// Returns whether `artifact` is an exit beyond the horizon.
    ///
    /// Such an exit only tells the node how far the committee got, so the view state parks the
    /// furthest one and nothing else is derived from it until the node reaches its view.
    pub(super) fn far_exit(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        matches!(artifact, Artifact::Vqc(_) | Artifact::Nullification(_))
            && artifact
                .view()
                .is_some_and(|view| self.beyond_horizon(view))
    }

    /// Returns the greatest height known certified on `chain`, from its durable certified tip or a
    /// DA certificate this node holds.
    fn certified_frontier(&self, chain: ChainId) -> Height {
        self.durable
            .state
            .certified_height(chain)
            .unwrap_or_default()
            .max(self.chain.da.certified_anchor(chain).height())
    }

    /// Returns whether `height` sits above `chain`'s durable certified tip.
    fn above_durable_tip(&self, chain: ChainId, height: Height) -> bool {
        self.durable
            .state
            .certified_height(chain)
            .is_none_or(|tip| height > tip)
    }

    /// Checks the bound one chain position places on `artifact`.
    ///
    /// A position retains at most
    /// [`VERIFIED_BLOCKS_PER_HEIGHT`](crate::multimmit::config::VERIFIED_BLOCKS_PER_HEIGHT)
    /// verified producer blocks. On the chain this node produces, a position above the durable
    /// certified tip retains one data-availability vote per signer, and only for the header of a
    /// verified block this node holds. A vote at or below the tip is late. It can still complete a
    /// receipt or prove equivocation within one height window of the tip, so the position takes one
    /// more vote that names another header. Late votes retire as soon as they are ready.
    fn precheck_position(&self, artifact: &Artifact<S, H::Digest>) -> Option<Rejection> {
        match artifact {
            Artifact::TransactionBlock(block) => self
                .store
                .verified_blocks_full((block.header().chain(), block.header().height()))
                .then_some(Rejection::PositionFull),
            Artifact::DaVote(vote) => {
                let header = vote.header();
                let late = !self.above_durable_tip(header.chain(), header.height());
                let useful = if late {
                    let tip = self.durable.state.certified_height(header.chain());
                    tip.unwrap_or_default().get() - header.height().get()
                        < self.profile.height_window(header.chain())
                } else {
                    self.store.holds_verified_header(header)
                };
                if !useful {
                    return Some(Rejection::Unsolicited);
                }
                let (_, free) = self.store.vote_slot(vote, late);
                (!free).then_some(Rejection::PositionFull)
            }
            _ => None,
        }
    }

    /// Returns the disposition of an artifact whose statement a verified artifact already made, or
    /// whose signer already contradicted itself.
    ///
    /// Any two valid nullifications of a view prove the same thing, as do two signatures on one
    /// producer header. A V-QC or L-QC is recognized only by its identifier: a proposal names its
    /// parent exactly, and two L-QCs for one leader can prove different finality.
    ///
    /// A V-QC of a retired view that no proposal can build on next is dropped at its verdict, so
    /// only one that a retained proposal names or a request waits for is worth verifying.
    fn precheck_statement(
        &self,
        artifact: &Artifact<S, H::Digest>,
        id: ArtifactId<H::Digest>,
        provisions: &[Dependency<H::Digest>],
    ) -> Option<ObservationStatus> {
        match artifact {
            Artifact::Nullification(certificate) => {
                return self
                    .views
                    .has_nullification(certificate.view())
                    .then_some(ObservationStatus::Duplicate);
            }
            Artifact::TransactionBlock(block) => {
                return self
                    .store
                    .holds_verified_header(block.header())
                    .then_some(ObservationStatus::Duplicate);
            }
            Artifact::Vqc(certificate) => {
                let view = certificate.view();
                let read = view > self.durable.state.retired_view
                    || view == self.parent_floor()
                    || self.views.named(&id.certificate())
                    || self.gap_request() == Some((view, ViewRequirement::Exit));
                return (!read).then_some(ObservationStatus::Rejected(Rejection::RetiredView));
            }
            _ => {}
        }
        match self.accountability.standing(artifact, provisions) {
            Standing::New => None,
            Standing::Repeat => Some(ObservationStatus::Duplicate),
            Standing::Excess => Some(ObservationStatus::Rejected(Rejection::PositionFull)),
        }
    }

    fn precheck_identified(
        &self,
        artifact: &Artifact<S, H::Digest>,
        id: ArtifactId<H::Digest>,
        provisions: &[Dependency<H::Digest>],
        local_artifact_reservations: usize,
    ) -> ObservationStatus {
        if let Some(existing) = self.store.artifacts.get(&id) {
            // An identifier hashes the exact encoding, so a hit names the same artifact under the
            // collision resistance the journal and resolution already stand on. Only debug builds
            // compare the values. The comparison forces the arriving copy's lazy signature decodes,
            // and gossip echoes would make that the machine's dominant arrival cost.
            debug_assert!(
                existing.artifact.as_ref() == artifact,
                "distinct artifacts must not share an identifier"
            );
            return ObservationStatus::Duplicate;
        }
        if let Some(status) = self.precheck_statement(artifact, id, provisions) {
            return status;
        }
        if let Some(rejection) = self.precheck_position(artifact) {
            return ObservationStatus::Rejected(rejection);
        }

        // Verifying a message its signer's share would drop at once only costs the verification.
        let current = self.durable.state.view;
        if let Some((signer, view)) = artifact.signer().zip(artifact.view())
            && (view > current || self.missing_dependency(artifact).is_some())
            && self
                .store
                .exceeds_share(signer, current, EARLY_ARTIFACTS_PER_SIGNER, (view, id))
        {
            return ObservationStatus::Rejected(Rejection::PositionFull);
        }

        let resources = self.profile.resources();

        // Remote ingress other than a view proof leaves cache room for the atomic timeout choice
        // and one self-certifying view proof, and keeps one verification job slot for that proof.
        // Artifacts that are not view-critical also leave one slot for view messages in each
        // partition with at least two slots.
        let anchor = artifact.self_certifying_view();
        if !anchor
            && let Some(view) = artifact.view()
            && view > self.durable.state.view
            && self.store.future.len() >= resources.max_future_artifacts()
        {
            return ObservationStatus::Rejected(Rejection::FutureArtifactsFull);
        }
        let cache_occupancy = self.store.artifacts.len() + local_artifact_reservations;
        let mut cache_limit = if anchor {
            resources.max_cached_artifacts()
        } else {
            resources.remote_artifact_capacity()
        };
        if !artifact.view_critical() {
            cache_limit = reserve_one(cache_limit);
        }
        if cache_occupancy >= cache_limit {
            // Occupancy outside the remote-ingress partition belongs to current-view work or
            // local protocol reservations and cannot be discarded here.
            if !anchor || self.store.future.is_empty() {
                return ObservationStatus::Rejected(Rejection::ArtifactCacheFull);
            }
        }
        let mut verification_limit = resources
            .max_inflight_verifications()
            .saturating_sub(usize::from(!anchor));
        if !artifact.view_critical() {
            verification_limit = reserve_one(verification_limit);
        }
        if self.completions.verification_jobs.len() >= verification_limit {
            return ObservationStatus::Rejected(Rejection::VerificationJobsFull);
        }

        ObservationStatus::Scheduled
    }
}
