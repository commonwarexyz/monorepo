//! Verification verdicts, dependency waits, readiness, and self-admission.

use super::{
    machine::{Lifecycle, Machine},
    store::{ArtifactEntry, ArtifactState, FloorPosition},
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        algebra::{CertificateDerivations, ValidatedLqc, ValidatedVqc},
        config::EARLY_ARTIFACTS_PER_SIGNER,
        machine::{
            Refusal, ViewRequirement,
            accountability::Standing,
            artifact::Dependency,
            capability::{Capabilities, Capability},
            durability::Retained,
            input::{Step, StepError, StepStatus},
            scheduler::{ProtocolComponent, WorkKey},
            util::remove_indexed,
            verification::{JobId, Observation, Verdict, VerificationTicket},
            view::ParkedExit,
        },
        scheme::Scheme,
        types::{Activity, Anchor, Artifact, ArtifactId, CertificateId, LeaderBlock},
    },
    types::Participant,
};
use commonware_cryptography::{Digest, Hasher};
use core::mem::{replace, take};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// An artifact identity a completion already derived off-thread.
#[derive(Copy, Clone)]
pub(super) struct DerivedIdentity<D: Digest> {
    pub(super) id: ArtifactId<D>,
    pub(super) encoded_len: usize,
}

/// A certificate transcript a verification or aggregation job already validated off-thread.
pub(super) enum ValidatedCertificate<S: Scheme, D: Digest> {
    Vqc(ValidatedVqc<D>),
    Lqc(ValidatedLqc<S, D>),
}

/// A validated certificate split by the state that consumes it.
struct ValidatedParts<S: Scheme, D: Digest> {
    /// Attested votes and tips for the finality pool.
    derivations: Option<CertificateDerivations<S, D>>,
    /// V-QC ordering data for the view state.
    vqc: Option<ValidatedVqc<D>>,
}

impl<S: Scheme, D: Digest> From<Option<ValidatedCertificate<S, D>>> for ValidatedParts<S, D> {
    fn from(validated: Option<ValidatedCertificate<S, D>>) -> Self {
        match validated {
            Some(ValidatedCertificate::Vqc(mut vqc)) => Self {
                derivations: Some(CertificateDerivations::from(&mut vqc)),
                vqc: Some(vqc),
            },
            Some(ValidatedCertificate::Lqc(lqc)) => Self {
                derivations: Some(CertificateDerivations::Lqc(lqc)),
                vqc: None,
            },
            None => Self {
                derivations: None,
                vqc: None,
            },
        }
    }
}

/// Which leader blocks are known, who provides them, and which artifacts wait on a dependency.
///
/// The view state alone knows which V-QCs are held as proposal parents.
pub(crate) struct DependencyIndex<D: Digest> {
    /// Leader blocks some retained artifact carries.
    pub(in crate::multimmit::machine) available: BTreeSet<Dependency<D>>,
    /// Retained artifacts carrying each leader block.
    pub(in crate::multimmit::machine) providers: BTreeMap<Dependency<D>, BTreeSet<ArtifactId<D>>>,
    /// Artifacts waiting on each missing dependency.
    pub(in crate::multimmit::machine) waiters: BTreeMap<Dependency<D>, BTreeSet<ArtifactId<D>>>,
    /// Retained artifacts waiting on a missing dependency.
    pub(in crate::multimmit::machine) waiting: usize,
}

impl<D: Digest> DependencyIndex<D> {
    /// Returns an empty index.
    pub(super) const fn new() -> Self {
        Self {
            available: BTreeSet::new(),
            providers: BTreeMap::new(),
            waiters: BTreeMap::new(),
            waiting: 0,
        }
    }

    /// Records `id` as a retained provider of the leader block among `provisions`.
    pub(super) fn add_provider(&mut self, id: ArtifactId<D>, provisions: &[Dependency<D>]) {
        for provision in provisions.iter().filter(|provision| provision.is_leader()) {
            self.providers.entry(*provision).or_default().insert(id);
        }
    }

    /// Removes `id` as a provider of `provision`, returning whether that left no retained
    /// provider.
    pub(super) fn remove_provider(
        &mut self,
        provision: &Dependency<D>,
        id: &ArtifactId<D>,
    ) -> bool {
        remove_indexed(&mut self.providers, provision, id)
    }

    /// Records `id` as waiting on the missing `dependency`.
    pub(super) fn add_waiter(&mut self, dependency: Dependency<D>, id: ArtifactId<D>) {
        self.waiters.entry(dependency).or_default().insert(id);
    }

    /// Removes `id` from the artifacts waiting on `dependency`.
    pub(super) fn remove_waiter(&mut self, dependency: &Dependency<D>, id: &ArtifactId<D>) {
        remove_indexed(&mut self.waiters, dependency, id);
    }

    /// Returns the artifacts that waited on `dependency`, which an artifact now provides.
    pub(super) fn make_available(&mut self, dependency: Dependency<D>) -> BTreeSet<ArtifactId<D>> {
        if dependency.is_leader() && !self.available.insert(dependency) {
            return BTreeSet::new();
        }
        self.waiters.remove(&dependency).unwrap_or_default()
    }
}

/// A promoted artifact: its observation, the artifact, and the dependencies it provides.
struct ReadyArtifact<S: Scheme, D: Digest> {
    observation: Observation,
    artifact: Arc<Artifact<S, D>>,
    provisions: Arc<[Dependency<D>]>,
}

impl<H: Hasher, S: Scheme> Machine<H, S> {
    pub(super) fn apply_verification_verdict(
        &mut self,
        verdict: Verdict<H::Digest>,
        validated: Option<ValidatedCertificate<S, H::Digest>>,
        da_equivocator: Option<Participant>,
        requests: &mut Vec<Activity<S, H::Digest>>,
    ) -> Result<Option<bool>, StepError> {
        // A verdict is stale unless the retained artifact still awaits its ticket.
        let ticket = verdict.ticket();
        let current = matches!(
            self.store.artifacts.get(&ticket.artifact()).map(|entry| &entry.state),
            Some(ArtifactState::Pending(expected)) if *expected == ticket
        );
        if !current {
            return Ok(None);
        }
        let protocol = self.profile.protocol();
        if protocol.opening() && verdict.valid() {
            let artifact = &self.store.artifacts[&ticket.artifact()].artifact;

            // Never promote an authenticated proposal or quorum naming an unknown predecessor.
            let reference = match artifact.as_ref() {
                Artifact::LeaderBlock(signed) => Some((signed.block(), false)),
                Artifact::Vqc(proof) => Some((proof.leader(), true)),
                Artifact::Lqc(proof) => Some((proof.leader(), true)),
                _ => None,
            };
            if let Some((block, certified)) = reference
                && let Some(id) = block.predecessor()
                && protocol.candidate(id).is_none()
            {
                requests.push(Activity::CandidateRequired {
                    id,
                    view: block.view(),
                    certified,
                });
                self.remove_terminal_artifact(ticket.artifact())?;
                return Ok(Some(true));
            }
        }
        if verdict.valid() {
            self.admit_verified(ticket.artifact(), validated, da_equivocator)?;
            return Ok(Some(true));
        }

        // An invalid artifact fails its resolutions and leaves the store.
        self.refuse_answer(ticket.artifact(), Refusal::Invalid);
        let artifact = Arc::clone(
            &self
                .store
                .artifacts
                .get(&ticket.artifact())
                .expect("issued verification ticket must retain its artifact")
                .artifact,
        );
        self.chain
            .reject_unverified::<H>(ticket.artifact(), &artifact)?;
        self.remove_terminal_artifact(ticket.artifact())?;
        Ok(Some(false))
    }

    /// Admits the retained artifact `id`, which passed verification.
    fn admit_verified(
        &mut self,
        id: ArtifactId<H::Digest>,
        validated: Option<ValidatedCertificate<S, H::Digest>>,
        da_equivocator: Option<Participant>,
    ) -> Result<(), StepError> {
        let entry = &self.store.artifacts[&id];
        let observation = entry.observation;
        let artifact = Arc::clone(&entry.artifact);
        let provisions = Arc::clone(&entry.provisions);

        if self.far_exit(&artifact) {
            let validated = match validated {
                Some(ValidatedCertificate::Vqc(validated)) => Some(validated),
                _ => None,
            };
            self.views.park(ParkedExit {
                artifact,
                validated,
            });
            return self.remove_terminal_artifact(id);
        }

        // The compute pool already expanded and hashed every attested vote. The finality pool
        // reuses those derivations, so this thread does not compute them again.
        let ValidatedParts {
            derivations: prepared,
            vqc: validated_vqc,
        } = validated.into();
        let (standing, mut proven) =
            self.accountability
                .observe::<H, S>(id, &artifact, &provisions, prepared.as_ref());
        if let Some(participant) = da_equivocator
            && self.accountability.record_fault(participant)
        {
            proven.push(participant);
        }
        self.quarantine.extend(proven);

        // Copies of one statement can verify together, so the first verdict keeps its copy and
        // the others add nothing. The held copy answers any request this one was fetched for.
        let repeated = match artifact.as_ref() {
            Artifact::Nullification(certificate) => {
                self.views.has_nullification(certificate.view())
            }
            Artifact::TransactionBlock(block) => self.store.holds_verified_header(block.header()),
            _ => standing != Standing::New,
        };
        if repeated {
            self.settle_requests(id);
            return self.remove_terminal_artifact(id);
        }
        if self.exceeds_fork_bound(&artifact) {
            return self.remove_terminal_artifact(id);
        }
        if matches!(artifact.as_ref(), Artifact::Vqc(_)) {
            // The view of an exit can come within the horizon while the exit is verified.
            self.claim_finality(id, observation, Arc::clone(&artifact))?;
        }
        self.validate_finality(id, observation, &artifact, prepared)?;
        if matches!(artifact.as_ref(), Artifact::Vote(_)) {
            self.views.observe::<H>(id, observation, &artifact, None)?;
            self.store
                .artifacts
                .get_mut(&id)
                .expect("a verified artifact must remain retained")
                .view_observed = true;
        }
        self.authenticate(id, validated_vqc)?;

        // A signer over its share of early messages loses one of its own, which it can send again.
        if let Some(signer) = artifact.signer()
            && let Some(surplus) = self.store.surplus_early(
                signer,
                self.durable.state.view,
                EARLY_ARTIFACTS_PER_SIGNER,
            )
        {
            self.remove_terminal_artifact(surplus)?;
        }
        Ok(())
    }

    /// Admits the parked exit like any verified artifact once the node reached its view and there
    /// is room for it.
    pub(super) fn admit_parked_exit(&mut self) -> Result<(), StepError> {
        let Some(parked) = self.views.take_parked() else {
            return Ok(());
        };
        self.make_room_for_view_proof(false)?;
        if self.view_proof_artifact_slots() == 0 {
            self.views.park(parked);
            return Ok(());
        }
        let ParkedExit {
            artifact,
            validated,
        } = parked;
        let id = self.validate_self_admission(&artifact, None)?;
        // A peer can have sent the same exit again.
        if self.retired(&artifact) || self.store.artifacts.contains_key(&id) {
            return Ok(());
        }
        let observation = self.next_observation();
        let ticket =
            VerificationTicket::new(JobId::new(self.completions.next_job), id, observation);
        let provisions = artifact.provisions::<H>();
        self.insert_pending(ticket, observation, &artifact, provisions, false)?;
        self.admit_verified(id, validated.map(ValidatedCertificate::Vqc), None)
    }

    /// Takes the command that quarantines the participants newly proven faulty, if any.
    pub(super) fn take_quarantine(&mut self) -> Option<Capability<S, H::Digest>> {
        (!self.quarantine.is_empty()).then(|| Capability::Quarantine(take(&mut self.quarantine)))
    }

    pub(super) fn finish_verification_prefix(
        &mut self,
        valid: usize,
        invalid: usize,
    ) -> Result<Step<S, H::Digest>, StepError> {
        self.discard_chain_artifacts()?;
        self.wake_components();
        self.forget_retired_artifacts()?;
        let capabilities = Capabilities::from_iter(self.take_quarantine());
        Ok(Step::new(
            StepStatus::Verified { valid, invalid },
            capabilities,
        ))
    }

    pub(super) fn authenticate(
        &mut self,
        id: ArtifactId<H::Digest>,
        validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        let entry = &self.store.artifacts[&id];
        let dependency = self.missing_dependency(&entry.artifact);

        let Some(dependency) = dependency else {
            return self.make_ready(id, validated_vqc);
        };
        debug_assert!(
            validated_vqc.is_none(),
            "an artifact with a missing dependency must not carry V-QC validation derivations"
        );
        self.wait_on(id, dependency);
        self.note_retirement_candidate(id);
        Ok(())
    }

    /// Returns whether `artifact` is a verified producer block its position has no room for.
    ///
    /// Accountability has already seen the block, so a fork beyond the bound still proves its
    /// producer faulty.
    fn exceeds_fork_bound(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        matches!(artifact, Artifact::TransactionBlock(block)
            if self
                .store
                .verified_blocks_full((block.header().chain(), block.header().height())))
    }

    /// Evicts one refetchable future-view artifact to admit a self-certifying view proof.
    ///
    /// The farthest-ahead gossip goes first because it is the least likely to become actionable
    /// before redelivery. When only view proofs remain, the lowest-view proof goes, since every
    /// higher retained proof re-anchors at least as far. A verified exit is parked instead of lost,
    /// so the node still knows that the committee left its view. Returns whether an entry was
    /// evicted.
    pub(super) fn evict_future_gossip(&mut self) -> Result<bool, StepError> {
        let victim = self
            .store
            .future
            .iter()
            .rev()
            .find(|(_, id)| {
                self.store
                    .artifacts
                    .get(id)
                    .is_some_and(|entry| !entry.artifact.self_certifying_view())
            })
            .or_else(|| self.store.future.iter().next())
            .map(|(_, id)| *id);
        let Some(id) = victim else {
            return Ok(false);
        };
        let entry = &self.store.artifacts[&id];
        if matches!(entry.state, ArtifactState::Ready)
            && !self.finality.pins_vqc(id)
            && matches!(
                entry.artifact.as_ref(),
                Artifact::Vqc(_) | Artifact::Nullification(_)
            )
        {
            self.views.park(ParkedExit {
                artifact: Arc::clone(&entry.artifact),
                validated: None,
            });
        }
        self.remove_terminal_artifact(id)?;
        Ok(true)
    }

    pub(super) fn remove_terminal_artifact(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Result<(), StepError> {
        self.refuse_answer(id, Refusal::Unusable);
        if let Some(entry) = self.remove_entry(id) {
            self.reject_finality(id, entry.observation, &entry.artifact)?;
            self.views.reject(id, &entry.artifact);

            // Whatever a verified artifact was recorded for goes with it, unless durable state
            // or a retained finality proof still holds it. The same statement is then new again
            // while its view is live.
            let unpinned =
                !self.durable.artifact_references.contains_key(&id) && !self.finality.pins_vqc(id);
            let dropped = matches!(entry.state, ArtifactState::Ready) && unpinned;
            if (dropped || entry.view_observed) && unpinned {
                self.views.discard(id, &entry.artifact);
            }
            if !self.retired(&entry.artifact) {
                self.accountability.release(id, &entry.artifact);
            }
            for provision in entry.provisions.iter().filter(|held| held.is_leader()) {
                if self.dependencies.remove_provider(provision, &id) && dropped {
                    self.dependencies.available.remove(provision);
                }
            }
        }
        self.retract_unneeded_resolutions();
        self.bound_vqcs();
        Ok(())
    }

    /// Promotes every proposal that waits on the V-QC `parent`, which this node now holds.
    pub(super) fn release_children(
        &mut self,
        parent: CertificateId<H::Digest>,
    ) -> Result<(), StepError> {
        let mut ready = BTreeSet::new();
        self.release_waiters(&[Dependency::Vqc(parent)], &mut ready);
        if ready.is_empty() {
            return Ok(());
        }
        self.promote_all(ready, None)
    }

    fn make_ready(
        &mut self,
        first: ArtifactId<H::Digest>,
        validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        self.promote_all(BTreeSet::from([first]), validated_vqc)
    }

    /// Promotes every artifact in `ready` and those that waited only on one of them.
    /// `validated_vqc` belongs to the first one.
    fn promote_all(
        &mut self,
        mut ready: BTreeSet<ArtifactId<H::Digest>>,
        mut validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        while let Some(id) = ready.pop_first() {
            let ready_vqc = validated_vqc.take();
            let ReadyArtifact {
                observation,
                artifact,
                provisions,
            } = self.promote(id);
            if self.lifecycle == Lifecycle::Live {
                self.observe_ready(id, observation, &artifact, ready_vqc)?;
            }
            self.release_waiters(&provisions, &mut ready);
        }
        self.bound_vqcs();
        self.discard_chain_artifacts()?;
        self.retract_unneeded_resolutions();
        self.forget_retired_artifacts()?;
        Ok(())
    }

    /// Marks `id` ready.
    ///
    /// Returns the artifact's observation, the artifact, and the dependencies it provides.
    fn promote(&mut self, id: ArtifactId<H::Digest>) -> ReadyArtifact<S, H::Digest> {
        let (before, ready) = self.store.update(id, |entry| {
            let before = replace(&mut entry.state, ArtifactState::Ready);
            let ready = ReadyArtifact {
                observation: entry.observation,
                artifact: Arc::clone(&entry.artifact),
                provisions: Arc::clone(&entry.provisions),
            };
            (before, ready)
        });
        let promoted = !matches!(before, ArtifactState::Ready);
        if matches!(before, ArtifactState::Waiting(_)) {
            self.dependencies.waiting -= 1;
        }
        let ReadyArtifact {
            observation,
            artifact,
            ..
        } = &ready;
        if promoted {
            if let Artifact::TransactionBlock(block) = artifact.as_ref() {
                self.store
                    .note_verified_block((block.header().chain(), block.header().height()), id);
            }
            if self.retired(artifact) {
                self.store.retirement_pending.push(id);
            }
            self.store.newly_ready.push((*observation, id));
            self.report_leader_history(artifact, &ready.provisions);
        }
        ready
    }

    /// Ends the requests that waited for the verdict on `id`, once it is valid.
    fn settle_requests(&mut self, id: ArtifactId<H::Digest>) {
        for key in self.resolution.views.answered_by(id) {
            self.cancel_resolution(key);
        }
        for chain in self.resolution.certificates.answered_by(id) {
            self.cancel_certificate_resolution(chain);
        }
    }

    /// Hands a newly ready artifact to resolution, the chain partition, and the view partition.
    fn observe_ready(
        &mut self,
        id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
        validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        self.settle_requests(id);
        match artifact.as_ref() {
            Artifact::Nullification(certificate) => {
                if self.resolution.requirement(certificate.view())
                    != Some(ViewRequirement::FloorProbe)
                {
                    self.cancel_resolution(certificate.view());
                }
            }
            Artifact::Vqc(certificate) => {
                if self.resolution.requirement(certificate.view()) == Some(ViewRequirement::Exit) {
                    self.cancel_resolution(certificate.view());
                }
                self.carry_certificates(certificate.leader());
            }
            Artifact::Lqc(certificate) => {
                self.carry_certificates(certificate.leader());
                let covered = self
                    .resolution
                    .views
                    .keys()
                    .filter(|view| *view <= certificate.view())
                    .collect::<Vec<_>>();
                for key in covered {
                    self.cancel_resolution(key);
                }
            }
            _ => {}
        }
        self.chain.observe::<H>(id, observation, artifact)?;
        if matches!(artifact.as_ref(), Artifact::TransactionBlock(_)) {
            self.views.observe_attested_header(self.durable.state.view);
        }
        if let Artifact::LeaderBlock(block) = artifact.as_ref() {
            let anchors =
                block
                    .block()
                    .proposals()
                    .iter()
                    .filter_map(|proposal| match proposal.anchor() {
                        Anchor::Certificate(certificate) => Some(certificate.clone()),
                        Anchor::Tip(_) => None,
                    });
            self.chain.da.install_anchors::<H>(anchors)?;
        }
        if !self.store.artifacts[&id].view_observed {
            self.views
                .observe::<H>(id, observation, artifact, validated_vqc)?;
            self.store
                .artifacts
                .get_mut(&id)
                .expect("a ready artifact must be retained")
                .view_observed = true;
        }
        Ok(())
    }

    /// Keeps the highest DA certificate `leader` carries for each certified-only chain and wakes
    /// the DA component to verify it.
    ///
    /// A carried certificate is explicit evidence even when votes can extend the chain.
    pub(super) fn carry_certificates(&mut self, leader: &LeaderBlock<S, H::Digest>) {
        if !self.chain.forwards_certificates() {
            return;
        }
        let mut carried = false;
        for proposal in leader.proposals() {
            let Anchor::Certificate(certificate) = proposal.anchor() else {
                continue;
            };
            let (chain, height) = (certificate.header().chain(), certificate.header().height());
            if !self
                .chain
                .chain_limits(chain)
                .is_ok_and(|limits| limits.certified_only())
                || self.chain.da.certified_anchor(chain).height() >= height
            {
                continue;
            }
            let higher = self
                .resolution
                .carried
                .get(&chain)
                .is_none_or(|held| held.header().height() < height);
            if higher {
                self.resolution.carried.insert(chain, certificate.clone());
                carried = true;
            }
        }
        if carried {
            self.scheduler
                .enqueue(WorkKey::Drive(ProtocolComponent::Da));
        }
    }

    /// Makes `provisions` available and queues every artifact that waited only on one of them.
    fn release_waiters(
        &mut self,
        provisions: &[Dependency<H::Digest>],
        ready: &mut BTreeSet<ArtifactId<H::Digest>>,
    ) {
        for provision in provisions.iter().copied() {
            for waiter in self.dependencies.make_available(provision) {
                if matches!(
                    self.store.artifacts.get(&waiter).map(|entry| &entry.state),
                    Some(ArtifactState::Waiting(missing)) if *missing == provision
                ) {
                    ready.insert(waiter);
                }
            }
        }
    }

    fn discard_chain_artifacts(&mut self) -> Result<(), StepError> {
        for id in self.chain.da.take_discarded_certificates() {
            self.remove_terminal_artifact(id)?;
        }
        Ok(())
    }

    pub(super) fn restore_durable_artifacts(&mut self) -> Result<(), StepError> {
        // A block awaiting a data-availability vote stays out of the artifact cache because its
        // signing reservation holds it.
        let mut artifacts = Vec::new();
        self.durable.state.visit_retained(|_, retained| {
            if !matches!(retained, Retained::DaVoteBlock(_)) {
                artifacts.push(retained.to_artifact());
            }
        });

        for artifact in artifacts {
            let id = self.validate_self_admission(&artifact, None)?;
            self.self_admit(artifact, id)?;
        }
        Ok(())
    }

    /// Checks that a locally constructed artifact may be self-admitted and returns its identifier.
    ///
    /// A completion that already derived the identifier and encoded length off-thread passes them
    /// as `derived`. Otherwise the encoded length is computed here, and the identifier only after
    /// the cheap context and size checks. The admission cohort is checked as well, so the
    /// [`Self::self_admit`] that follows staging cannot fail.
    pub(super) fn validate_self_admission(
        &mut self,
        artifact: &Artifact<S, H::Digest>,
        derived: Option<DerivedIdentity<H::Digest>>,
    ) -> Result<ArtifactId<H::Digest>, StepError> {
        let encoded_len =
            derived.map_or_else(|| artifact.encoded_len(), |derived| derived.encoded_len);
        if artifact.epoch() != self.profile.protocol().epoch() {
            return Err(StepError::EffectMismatch);
        }
        if encoded_len > self.profile.resources().max_artifact_bytes() {
            return Err(StepError::LocalArtifactTooLarge);
        }
        let id = match derived {
            Some(derived) => derived.id,
            None => artifact.id_with_scratch::<H>(&mut self.store.id_scratch),
        };
        if let Some(existing) = self.store.artifacts.get(&id) {
            debug_assert!(
                existing.artifact.as_ref() == artifact,
                "distinct artifacts must not share an identifier"
            );
            return Ok(id);
        }

        // Live construction consumes capacity reserved before its work began, and recovery
        // reconstructs a snapshot already validated against the hard cache bound. The capacity
        // partitions govern work authorization, so replacement and reconstruction check only the
        // physical ceiling.
        if self.store.artifacts.len() >= self.profile.resources().max_cached_artifacts() {
            return Err(StepError::LocalArtifactReservation);
        }
        if self.store.next_cohort.checked_add(1).is_none() {
            return Err(StepError::IdentifierExhausted);
        }
        Ok(id)
    }

    pub(super) fn self_admit(
        &mut self,
        artifact: Arc<Artifact<S, H::Digest>>,
        id: ArtifactId<H::Digest>,
    ) -> Result<(), StepError> {
        if let Some(existing) = self.store.artifacts.get(&id) {
            return self.self_admit_at(artifact, id, existing.observation, None);
        }
        let observation = self.next_observation();
        self.self_admit_at(artifact, id, observation, None)
    }

    /// Opens an admission cohort for one artifact that [`Self::validate_self_admission`] accepted.
    const fn next_observation(&mut self) -> Observation {
        let cohort = self.store.next_cohort;
        self.store.next_cohort = cohort
            .checked_add(1)
            .expect("self-admission validation must have checked the admission cohort");
        Observation::new(cohort, 0)
    }

    pub(super) fn self_admit_at(
        &mut self,
        artifact: Arc<Artifact<S, H::Digest>>,
        id: ArtifactId<H::Digest>,
        observation: Observation,
        validated: Option<ValidatedCertificate<S, H::Digest>>,
    ) -> Result<(), StepError> {
        let ValidatedParts {
            derivations,
            vqc: mut validated_vqc,
        } = validated.into();

        // A producer self-admits its DA certificate just after staging the advance, so its reports
        // wait only for that event and a reporter can relay it as readily as the network publisher
        // can. Other local artifacts wait for the newest fresh local signature.
        let exposure = match artifact.as_ref() {
            Artifact::DaCertificate(_) => self.durable.state.cursor,
            _ => self.pipeline.own_exposure,
        };
        if let Some(existing) = self.store.artifacts.get(&id) {
            debug_assert!(
                existing.artifact.as_ref() == artifact.as_ref(),
                "distinct artifacts must not share an identifier"
            );
            let (state, earlier) = self.store.update(id, |existing| {
                let earlier = observation < existing.observation;
                existing.observation = existing.observation.min(observation);
                existing.local_exposure = Some(exposure);
                (existing.state.clone(), earlier)
            });
            if earlier && matches!(state, ArtifactState::Ready) && self.lifecycle == Lifecycle::Live
            {
                self.views
                    .observe::<H>(id, observation, &artifact, validated_vqc.take())?;
            }
            let observation = self.store.artifacts[&id].observation;
            self.validate_finality(id, observation, &artifact, derivations)?;
            if matches!(state, ArtifactState::Ready | ArtifactState::Waiting(_)) {
                return Ok(());
            }
            return self.authenticate(id, validated_vqc);
        }
        let future = artifact
            .view()
            .is_some_and(|view| view > self.durable.state.view);
        self.claim_finality(id, observation, Arc::clone(&artifact))?;
        self.validate_finality(id, observation, &artifact, derivations)?;
        let provisions = Arc::<[_]>::from(artifact.provisions::<H>());
        self.dependencies.add_provider(id, &provisions);
        let position = self.floor_position(&artifact);
        self.retain_entry(
            id,
            ArtifactEntry {
                artifact,
                provisions,
                observation,
                state: ArtifactState::Dropped,
                local_exposure: Some(exposure),
                future,
                view_observed: false,
            },
            position,
        );
        self.authenticate(id, validated_vqc)
    }

    /// Retains `entry` under `id`, counting the parent a leader block names.
    pub(super) fn retain_entry(
        &mut self,
        id: ArtifactId<H::Digest>,
        entry: ArtifactEntry<S, H::Digest>,
        position: FloorPosition,
    ) {
        if let Artifact::LeaderBlock(block) = entry.artifact.as_ref() {
            self.views.name(block.block().parent());
        }
        self.store.insert(id, entry, position);
    }

    /// Removes the artifact retained under `id` with its waiter registration and the parent it
    /// names.
    pub(super) fn remove_entry(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Option<ArtifactEntry<S, H::Digest>> {
        let entry = self.store.remove(id)?;
        if let Artifact::LeaderBlock(block) = entry.artifact.as_ref() {
            self.views.unname(block.block().parent());
        }
        if let ArtifactState::Waiting(missing) = &entry.state {
            self.dependencies.remove_waiter(missing, &id);
            self.dependencies.waiting -= 1;
        }
        Some(entry)
    }

    /// Parks the retained artifact `id` until `dependency` becomes available.
    fn wait_on(&mut self, id: ArtifactId<H::Digest>, dependency: Dependency<H::Digest>) {
        self.dependencies.add_waiter(dependency, id);
        self.dependencies.waiting += 1;
        self.store
            .update(id, |entry| entry.state = ArtifactState::Waiting(dependency));
    }

    /// Returns the dependency `artifact` names while it is not available.
    pub(super) fn missing_dependency(
        &self,
        artifact: &Artifact<S, H::Digest>,
    ) -> Option<Dependency<H::Digest>> {
        artifact.dependency().filter(|dependency| match dependency {
            // Recovery promotes a V-QC before the view state observes it.
            Dependency::Vqc(id) => {
                !self.views.holds_parent(id)
                    && !self
                        .store
                        .artifacts
                        .get(&ArtifactId::new(id.get()))
                        .is_some_and(|entry| matches!(entry.state, ArtifactState::Ready))
            }
            Dependency::Leader { .. } => !self.dependencies.available.contains(dependency),
        })
    }
}
