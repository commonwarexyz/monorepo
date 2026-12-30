//! Verification verdicts, dependency waits, readiness, and self-admission.

use super::{
    machine::{Lifecycle, Machine},
    store::{ArtifactEntry, ArtifactState, FloorPosition},
};
use crate::{
    Epochable, Viewable,
    multimmit::{
        algebra::{CertificateDerivations, ValidatedLqc, ValidatedVqc},
        machine::{
            ViewRequirement,
            artifact::Dependency,
            capability::Capability,
            durability::Retained,
            input::{Step, StepError, StepStatus},
            scheduler::{ProtocolComponent, WorkKey},
            util::remove_indexed,
            verification::{Observation, Verdict},
        },
        scheme::Scheme,
        types::{Activity, Anchor, Artifact, ArtifactId, LeaderBlock},
    },
    types::Participant,
};
use commonware_cryptography::{Digest, Hasher};
use core::mem::take;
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

/// Which dependencies are available, who provides them, and which artifacts wait on them.
pub(crate) struct DependencyIndex<D: Digest> {
    /// Dependencies some retained or genesis artifact already provides.
    pub(in crate::multimmit::machine) available: BTreeSet<Dependency<D>>,
    /// Retained artifacts providing each dependency.
    pub(in crate::multimmit::machine) providers: BTreeMap<Dependency<D>, BTreeSet<ArtifactId<D>>>,
    /// Artifacts waiting on each missing dependency.
    pub(in crate::multimmit::machine) waiters: BTreeMap<Dependency<D>, BTreeSet<ArtifactId<D>>>,
    /// Dependencies whose only providers failed verification.
    pub(in crate::multimmit::machine) invalid: BTreeSet<Dependency<D>>,
    /// Set once the record of invalid dependencies reached its bound.
    pub(in crate::multimmit::machine) rejections_saturated: bool,
    /// Bounded dependency-waiter slots in use.
    pub(in crate::multimmit::machine) slots: usize,
}

impl<D: Digest> DependencyIndex<D> {
    /// Returns an index where only `available` is provided.
    pub(super) const fn new(available: BTreeSet<Dependency<D>>) -> Self {
        Self {
            available,
            providers: BTreeMap::new(),
            waiters: BTreeMap::new(),
            invalid: BTreeSet::new(),
            rejections_saturated: false,
            slots: 0,
        }
    }

    /// Records `id` as a retained provider of each of `provisions`.
    pub(super) fn add_provider(&mut self, id: ArtifactId<D>, provisions: &[Dependency<D>]) {
        for provision in provisions.iter().copied() {
            self.providers.entry(provision).or_default().insert(id);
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

    /// Returns whether a retained artifact provides `dependency`.
    pub(super) fn has_provider(&self, dependency: &Dependency<D>) -> bool {
        self.providers.contains_key(dependency)
    }

    /// Records `id` as waiting on the missing `dependency`.
    pub(super) fn add_waiter(&mut self, dependency: Dependency<D>, id: ArtifactId<D>) {
        self.waiters.entry(dependency).or_default().insert(id);
    }

    /// Removes `id` from the artifacts waiting on `dependency`.
    pub(super) fn remove_waiter(&mut self, dependency: &Dependency<D>, id: &ArtifactId<D>) {
        remove_indexed(&mut self.waiters, dependency, id);
    }

    /// Makes `dependency` available and returns the artifacts that waited on it, or `None` if
    /// it already was.
    pub(super) fn make_available(
        &mut self,
        dependency: Dependency<D>,
    ) -> Option<BTreeSet<ArtifactId<D>>> {
        if !self.available.insert(dependency) {
            return None;
        }
        self.waiters.remove(&dependency)
    }

    /// Removes `dependency` from the available set and drops its retained providers.
    pub(super) fn forget(&mut self, dependency: &Dependency<D>) {
        self.available.remove(dependency);
        self.providers.remove(dependency);
    }

    /// Takes one bounded dependency-waiter slot.
    pub(super) const fn claim_slot(&mut self) {
        self.slots += 1;
    }

    /// Returns one bounded dependency-waiter slot.
    pub(super) const fn release_slot(&mut self) {
        self.slots -= 1;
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
            let (observation, artifact) = {
                let entry = &self.store.artifacts[&ticket.artifact()];
                (entry.observation, Arc::clone(&entry.artifact))
            };

            // The compute pool already expanded and hashed every attested vote. The finality pool
            // reuses those derivations, so this thread does not compute them again.
            let ValidatedParts {
                derivations: prepared,
                vqc: validated_vqc,
            } = validated.into();

            // Accountability can learn a link on a settled branch even when
            // the validator no longer accepts observations at that height.
            let refresh = match artifact.as_ref() {
                Artifact::TransactionBlock(block) => {
                    let header = block.header();
                    self.chain.da.chains[header.chain().index()]
                        .settled_at_or_above(header.height())
                        .filter(|_| {
                            self.chain
                                .accountability
                                .producer_header(header.chain(), header.height())
                                .is_none()
                        })
                }
                _ => None,
            };
            let mut proven = self
                .chain
                .accountability
                .observe::<H, S>(&artifact, prepared.as_ref());
            if let Some(tip) = refresh {
                self.chain
                    .emit_validator_anchor::<H>(tip, &self.durable.state.carry);
            }
            if let Some(participant) = da_equivocator
                && self.chain.accountability.record_fault(participant)
            {
                proven.push(participant);
            }
            self.quarantine.extend(proven);
            if self.exceeds_fork_bound(&artifact) {
                self.remove_terminal_artifact(ticket.artifact())?;
                return Ok(Some(true));
            }
            self.validate_finality(ticket.artifact(), observation, &artifact, prepared)?;
            if matches!(artifact.as_ref(), Artifact::Vote(_)) {
                self.views
                    .observe::<H>(ticket.artifact(), observation, &artifact, None)?;
                self.store
                    .artifacts
                    .get_mut(&ticket.artifact())
                    .expect("a verified artifact must remain retained")
                    .view_observed = true;
            }
            self.authenticate(ticket.artifact(), validated_vqc)?;
            return Ok(Some(true));
        }

        // An invalid artifact fails its resolutions, leaves the store, and rejects the V-QC it
        // would have provided.
        let failed = self.fail_resolution_verification(ticket.artifact());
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
        let invalid_dependency = self.store.artifacts[&ticket.artifact()]
            .provisions
            .iter()
            .copied()
            .find(|dependency| matches!(dependency, Dependency::Vqc(_)));
        self.remove_terminal_artifact(ticket.artifact())?;
        self.rearm_failed_resolutions(failed)?;
        if let Some(dependency) = invalid_dependency {
            self.reject_dependency(dependency)?;
        }
        Ok(Some(false))
    }

    pub(super) fn finish_verification_prefix(
        &mut self,
        valid: usize,
        invalid: usize,
    ) -> Result<Step<S, H::Digest>, StepError> {
        self.discard_chain_artifacts()?;
        self.wake_components();
        self.forget_retired_artifacts()?;
        let capabilities = if self.quarantine.is_empty() {
            Vec::new()
        } else {
            vec![Capability::Quarantine(take(&mut self.quarantine))]
        };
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
        let dependency_protected = entry.local_exposure.is_some();
        let dependency = entry
            .artifact
            .dependency()
            .filter(|dependency| !self.dependencies.available.contains(dependency));

        if let Some(missing) = dependency
            && !dependency_protected
            && (self.dependencies.invalid.contains(&missing)
                || self.dependencies.rejections_saturated && !self.has_retained_provider(missing))
        {
            // A signed proposal can still supply finality's copy of the
            // leader even when it never enters the dependency wait list.
            let pool = entry.proposal_pool();
            let artifact = Arc::clone(&entry.artifact);
            self.remove_terminal_artifact(id)?;
            if let Some(key) = pool
                && self.finality.take_leader_history(id, key)
            {
                self.retain_history(Retained::Artifact(&artifact));
            }
            return Ok(());
        }

        // Authentication proves these exact links independently of the parent
        // quorum needed to admit the proposal into the view protocol.
        if matches!(entry.artifact.as_ref(), Artifact::LeaderBlock(_)) {
            let artifact = Arc::clone(&entry.artifact);
            self.retain_history(Retained::Artifact(&artifact));
        }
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

    fn reject_dependency(&mut self, dependency: Dependency<H::Digest>) -> Result<(), StepError> {
        let reject_all = !self.dependencies.rejections_saturated
            && !self.dependencies.invalid.contains(&dependency)
            && self.dependencies.invalid.len() >= self.profile.resources().max_dependency_waiters();
        if reject_all {
            self.dependencies.rejections_saturated = true;
            self.dependencies.invalid.clear();
        } else if !self.dependencies.rejections_saturated {
            self.dependencies.invalid.insert(dependency);
        }

        let waiters = if reject_all {
            self.dependencies
                .waiters
                .values()
                .flat_map(|waiters| waiters.iter().copied())
                .filter(|waiter| self.orphaned_waiter(waiter))
                .collect::<BTreeSet<_>>()
        } else {
            self.dependencies
                .waiters
                .get(&dependency)
                .into_iter()
                .flatten()
                .copied()
                .filter(|waiter| {
                    self.store
                        .artifacts
                        .get(waiter)
                        .is_some_and(|entry| entry.local_exposure.is_none())
                })
                .collect()
        };
        for waiter in waiters {
            let Some(entry) = self.store.artifacts.get(&waiter) else {
                continue;
            };
            if !matches!(entry.state, ArtifactState::Waiting(_)) {
                continue;
            }
            self.remove_terminal_artifact(waiter)?;
        }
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

    fn has_retained_provider(&self, dependency: Dependency<H::Digest>) -> bool {
        self.dependencies.has_provider(&dependency)
    }

    /// Returns whether an unprotected artifact waits on a dependency no retained artifact provides.
    fn orphaned_waiter(&self, id: &ArtifactId<H::Digest>) -> bool {
        let Some(entry) = self.store.artifacts.get(id) else {
            return false;
        };
        let ArtifactState::Waiting(missing) = &entry.state else {
            return false;
        };
        entry.local_exposure.is_none() && !self.has_retained_provider(*missing)
    }

    /// Evicts one refetchable future-view artifact to admit a self-certifying view proof.
    ///
    /// The farthest-ahead gossip goes first because it is the least likely to become actionable
    /// before redelivery. When only view proofs remain, the lowest-view proof goes, since every
    /// higher retained proof re-anchors at least as far. Returns whether an entry was evicted.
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
        self.remove_terminal_artifact(id)?;
        Ok(true)
    }

    pub(super) fn remove_terminal_artifact(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Result<(), StepError> {
        let mut pending = BTreeSet::from([id]);
        let mut failed_resolutions = Vec::new();
        while let Some(id) = pending.pop_first() {
            failed_resolutions.extend(self.fail_resolution_verification(id));
            let Some(entry) = self.remove_entry(id) else {
                continue;
            };
            self.reject_finality(id, entry.observation, &entry.artifact)?;
            self.views.reject(id, &entry.artifact);

            for provision in entry.provisions.iter().copied() {
                self.dependencies.remove_provider(&provision, &id);
                if !self.dependencies.rejections_saturated || self.has_retained_provider(provision)
                {
                    continue;
                }
                let waiters = self
                    .dependencies
                    .waiters
                    .get(&provision)
                    .cloned()
                    .unwrap_or_default();
                pending.extend(
                    waiters
                        .into_iter()
                        .filter(|waiter| self.orphaned_waiter(waiter)),
                );
            }
        }
        self.retract_unneeded_resolutions();
        self.rearm_failed_resolutions(failed_resolutions)
    }

    fn make_ready(
        &mut self,
        first: ArtifactId<H::Digest>,
        mut validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        let mut ready = BTreeSet::from([first]);
        while let Some(id) = ready.pop_first() {
            let ready_vqc = if id == first {
                validated_vqc.take()
            } else {
                None
            };
            let ReadyArtifact {
                observation,
                artifact,
                provisions,
            } = self.promote(id, ready_vqc.as_ref())?;
            if self.lifecycle == Lifecycle::Live {
                self.observe_ready(id, observation, &artifact, ready_vqc)?;
            }
            self.release_waiters(&provisions, &mut ready);
        }
        self.discard_chain_artifacts()?;
        self.retract_unneeded_resolutions();
        self.forget_retired_artifacts()?;
        Ok(())
    }

    /// Marks `id` ready, indexes a ready V-QC by its certificate identifier, and frees its
    /// dependency slot.
    ///
    /// Returns the artifact's observation, the artifact, and the dependencies it provides.
    fn promote(
        &mut self,
        id: ArtifactId<H::Digest>,
        validated_vqc: Option<&ValidatedVqc<H::Digest>>,
    ) -> Result<ReadyArtifact<S, H::Digest>, StepError> {
        let entry = self
            .store
            .artifacts
            .get_mut(&id)
            .expect("a promoted artifact must be retained");
        let promoted = !matches!(entry.state, ArtifactState::Ready);
        entry.state = ArtifactState::Ready;
        let ready = ReadyArtifact {
            observation: entry.observation,
            artifact: Arc::clone(&entry.artifact),
            provisions: Arc::clone(&entry.provisions),
        };
        self.release_dependency_slot(id);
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
        if let Artifact::Vqc(certificate) = artifact.as_ref() {
            let certificate = validated_vqc
                .map(|validated| validated.id())
                .unwrap_or_else(|| certificate.id::<H>());
            if self
                .store
                .vqcs
                .insert(certificate, id)
                .is_some_and(|existing| existing != id)
            {
                return Err(StepError::ViewInvariant);
            }
        }
        Ok(ready)
    }

    /// A view can keep a signed proposal after its gossip and finality records
    /// are evicted. Redelivery of the same proposal adds no new holder.
    pub(super) fn observe_view(
        &mut self,
        id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
        validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        if self
            .views
            .observe::<H>(id, observation, artifact, validated_vqc)?
        {
            self.retain_history(Retained::Artifact(artifact));
        }
        Ok(())
    }

    /// Hands a newly ready artifact to resolution, the chain partition, and the view partition.
    fn observe_ready(
        &mut self,
        id: ArtifactId<H::Digest>,
        observation: Observation,
        artifact: &Arc<Artifact<S, H::Digest>>,
        validated_vqc: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), StepError> {
        for key in self.resolution.verification_ready(id) {
            self.cancel_resolution(key);
        }
        for chain in self.resolution.certificate_verification_ready(id) {
            self.cancel_certificate_resolution(chain);
        }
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
            self.observe_view(id, observation, artifact, validated_vqc)?;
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
            let Some(waiters) = self.dependencies.make_available(provision) else {
                continue;
            };
            for waiter in waiters {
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
        let cohort = self.store.next_cohort;
        self.store.next_cohort = self
            .store
            .next_cohort
            .checked_add(1)
            .expect("self-admission validation must have checked the admission cohort");
        let observation = Observation::new(cohort, 0);
        self.self_admit_at(artifact, id, observation, None)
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
            let earlier = observation < existing.observation;
            let state = existing.state.clone();
            if earlier && matches!(state, ArtifactState::Ready) && self.lifecycle == Lifecycle::Live
            {
                self.observe_view(id, observation, &artifact, validated_vqc.take())?;
            }
            let existing = self
                .store
                .artifacts
                .get_mut(&id)
                .expect("the existing artifact must be retained");
            existing.observation = existing.observation.min(observation);
            existing.local_exposure = Some(exposure);
            self.release_dependency_slot(id);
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
                dependency_slot: false,
            },
            position,
        );
        self.authenticate(id, validated_vqc)
    }

    /// Retains `entry` under `id`, taking a dependency-waiter slot when the entry holds one.
    pub(super) fn retain_entry(
        &mut self,
        id: ArtifactId<H::Digest>,
        entry: ArtifactEntry<S, H::Digest>,
        position: FloorPosition,
    ) {
        if entry.dependency_slot {
            self.dependencies.claim_slot();
        }
        self.store.insert(id, entry, position);
    }

    /// Removes the artifact retained under `id`, returning its dependency-waiter slot and
    /// dropping its waiter registration.
    pub(super) fn remove_entry(
        &mut self,
        id: ArtifactId<H::Digest>,
    ) -> Option<ArtifactEntry<S, H::Digest>> {
        let entry = self.store.remove(id)?;

        // Finality can still hold the signed proposal after the artifact
        // leaves the dependency store. Transfer its existing reference.
        if matches!(
            entry.state,
            ArtifactState::Waiting(_) | ArtifactState::Ready
        ) && let Some(key) = entry.proposal_pool()
            && !self.finality.take_leader_history(id, key)
        {
            self.chain
                .da
                .release_history::<H>(Retained::Artifact(&entry.artifact));
        }
        if entry.dependency_slot {
            self.dependencies.release_slot();
        }
        if let ArtifactState::Waiting(missing) = &entry.state {
            self.dependencies.remove_waiter(missing, &id);
        }
        Some(entry)
    }

    /// Releases the dependency-waiter slot the retained artifact `id` holds, if any.
    fn release_dependency_slot(&mut self, id: ArtifactId<H::Digest>) {
        let entry = self
            .store
            .artifacts
            .get_mut(&id)
            .expect("the artifact must be retained");
        if take(&mut entry.dependency_slot) {
            self.dependencies.release_slot();
        }
    }

    /// Parks the retained artifact `id` until `dependency` becomes available.
    fn wait_on(&mut self, id: ArtifactId<H::Digest>, dependency: Dependency<H::Digest>) {
        self.dependencies.add_waiter(dependency, id);
        self.store
            .artifacts
            .get_mut(&id)
            .expect("a waiting artifact must be retained")
            .state = ArtifactState::Waiting(dependency);
    }

    pub(super) fn needs_dependency_slot(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        artifact
            .dependency()
            .is_some_and(|dependency| !self.dependencies.available.contains(&dependency))
    }
}
