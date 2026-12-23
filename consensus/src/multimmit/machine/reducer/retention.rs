//! Retention floors, view compaction, and retired-artifact sweeps.

use super::{
    machine::Machine,
    store::{ArtifactEntry, ArtifactState, FloorPosition},
};
use crate::{
    Viewable,
    multimmit::{
        algebra::ValidatedVqc,
        machine::{
            artifact::Dependency,
            durability::{ReplayError, TransitionReason},
            input::StepError,
            nullified::NullifiedViews,
            util::drain_prefix,
            view::RetireFloors,
        },
        scheme::Scheme,
        types::{Artifact, ArtifactId, CertificateId},
    },
    types::View,
};
use commonware_cryptography::Hasher;
use core::mem::take;
use std::sync::Arc;

impl<H: Hasher, S: Scheme> Machine<H, S> {
    /// Returns the greatest view whose state the machine has stopped retaining.
    ///
    /// The machine never acts again in a view it has left, so the floor trails the current view and
    /// not finality. Memory therefore stays bounded while finality stalls.
    pub(crate) const fn retention_floor(&self) -> View {
        self.retention_floor_at(self.durable.state.view)
    }

    /// Returns the greatest view the machine stops retaining once `view` is current.
    pub(crate) const fn retention_floor_at(&self, view: View) -> View {
        self.profile.retention_floor(view)
    }

    /// Applies durable transition and consensus signing floors to volatile state.
    pub(crate) fn retire_view_history(&mut self) -> Result<(), ReplayError> {
        let transition_floor = self.durable.state.retired_view;
        let finality_floor = self.signing_floor_view();

        // Retiring finality can release a queued L-QC whose derived leader keeps its proposal
        // parent alive, so it runs before the views retire parents.
        self.retire_finality_through(self.retention_floor())
            .map_err(|_| ReplayError::Transition(TransitionReason::FinalityState))?;

        // Leaders finalized so far report their history while their parents are still retained.
        self.report_finality_histories();
        self.retract_unneeded_resolutions();
        self.dependencies.available.retain(|dependency| {
            !matches!(dependency, Dependency::Leader { round, .. }
            if round.view() <= transition_floor
                && !self.dependencies.providers.get(dependency).is_some_and(|ids| {
                    ids.iter().any(|id| {
                        self.store
                            .artifacts
                            .get(id)
                            .is_some_and(|entry| matches!(entry.state, ArtifactState::Ready))
                    })
                }))
        });
        let floors = RetireFloors {
            transitions: transition_floor,
            parents: self.parent_floor(),
            reports: self.retention_floor(),
        };
        let durable = &self.durable;
        let finality = &self.finality;
        let unread = self.views.retire(floors, |id| {
            durable.pins_vqc(id) || finality.pins_vqc(ArtifactId::new(id.get()))
        });
        self.finality.retire_proofs_through(finality_floor);
        self.forget_vqcs(unread);
        Ok(())
    }

    /// Returns the view whose V-QCs the next proposal can build on whether or not it is retired.
    pub(super) fn parent_floor(&self) -> View {
        self.signing_floor_view()
            .max(self.usable_proposal_anchor_view())
    }

    /// Drops the V-QCs nothing reads, and the oldest beyond one per validator, in every view where
    /// one arrived or lost its last reader.
    ///
    /// The view state owns the lifetime of a V-QC: it lives in the cache and the view records for
    /// the same time. If it left only one of them, the cached copy would still answer as a
    /// duplicate and a proposal that names it would wait forever.
    pub(super) fn bound_vqcs(&mut self) {
        let floor = self.parent_floor();
        while let Some(view) = self.views.take_changed_parents() {
            let durable = &self.durable;
            let finality = &self.finality;
            let unread = self.views.bound_parents(view, floor, |id| {
                durable.pins_vqc(id) || finality.pins_vqc(ArtifactId::new(id.get()))
            });
            self.forget_vqcs(unread);
        }
    }

    /// Forgets the cache entries of V-QCs the view state dropped.
    fn forget_vqcs(&mut self, ids: Vec<CertificateId<H::Digest>>) {
        for id in ids {
            // A V-QC derived from an L-QC is held without a cache entry, and a peer's copy of it
            // can still await its verdict. That copy leaves with the verdict, which ends its
            // claims.
            let id = ArtifactId::new(id.get());
            let verified = self
                .store
                .artifacts
                .get(&id)
                .is_some_and(|entry| matches!(entry.state, ArtifactState::Ready));
            if verified {
                self.forget(id);
            }
        }
    }

    /// Returns whether `artifact` can be the proposal anchor: any artifact until a generation
    /// starts after the epoch adopted its predecessor, and from then on every artifact but a V-QC
    /// on another predecessor.
    ///
    /// Durable state decides this and the lifecycle does not, so an event replays as it was staged.
    /// What a node recorded while the epoch was opening replays unchanged under the profile that
    /// adopted a predecessor.
    pub(crate) fn artifact_follows_adopted(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        if !self.durable.state.adopted {
            return true;
        }
        let Some(adopted) = self.profile.protocol().predecessor() else {
            return true;
        };
        match artifact {
            Artifact::Vqc(certificate) => certificate.leader().predecessor() == Some(adopted),
            _ => true,
        }
    }

    /// Returns the view of the durable proposal anchor if it [can be
    /// one](Self::artifact_follows_adopted), or zero.
    ///
    /// Every durable transition and every reader measures against this view. The recorded anchor
    /// can lie above it only after adoption, while it is still a V-QC on a losing candidate.
    pub(crate) fn usable_proposal_anchor_view(&self) -> View {
        match self.durable.state.proposal_anchor.as_deref() {
            Some(anchor) if self.artifact_follows_adopted(anchor) => {
                self.durable.state.proposal_anchor_view()
            }
            _ => View::zero(),
        }
    }

    /// Returns whether raising the signing floor to an L-QC of `view` installs the V-QC derived
    /// from it as the proposal anchor.
    pub(crate) fn finality_anchor_installs(&self, view: View) -> bool {
        view >= self.usable_proposal_anchor_view()
    }

    /// Installs the V-QC `artifact` as the proposal anchor if it can be one and lies above the
    /// current one, at or below the current view.
    pub(crate) fn advance_proposal_anchor(
        &mut self,
        artifact: &Arc<Artifact<S, H::Digest>>,
    ) -> Result<(), ReplayError> {
        let Artifact::Vqc(certificate) = artifact.as_ref() else {
            return Err(ReplayError::Transition(TransitionReason::ArtifactKind));
        };
        if !self.artifact_follows_adopted(artifact) {
            return Ok(());
        }
        let current = self.usable_proposal_anchor_view();
        if certificate.view() <= current || certificate.view() > self.durable.state.view {
            return Ok(());
        }

        self.set_proposal_anchor(artifact, None)
    }

    /// Installs a proposal parent, including a finality-backed same-view replacement.
    pub(crate) fn set_proposal_anchor(
        &mut self,
        artifact: &Arc<Artifact<S, H::Digest>>,
        validated: Option<ValidatedVqc<H::Digest>>,
    ) -> Result<(), ReplayError> {
        let Artifact::Vqc(certificate) = artifact.as_ref() else {
            return Err(ReplayError::Transition(TransitionReason::ArtifactKind));
        };
        if certificate.view() > self.durable.state.view {
            return Err(ReplayError::Transition(TransitionReason::ProposalParent));
        }

        match validated {
            Some(validated) => self.views.retain_vqc::<H>(artifact, Some(validated)),
            None => self.views.retain_vqc_parent::<H>(artifact),
        }
        .map_err(|_| ReplayError::Transition(TransitionReason::ViewState))?;

        let id = artifact.id::<H>();
        self.retain_durable_artifact(id)?;
        if let Some(previous) = self
            .durable
            .state
            .proposal_anchor
            .replace(Arc::clone(artifact))
        {
            self.release_durable_artifact(previous.id::<H>())?;
        }
        Ok(())
    }

    /// Applies `update` to the durable record of nullified views and to the view state's, which can
    /// know more. The current view has already moved.
    pub(crate) fn update_nullified(&mut self, update: impl Fn(&mut NullifiedViews)) {
        update(&mut self.durable.state.nullified);
        let mut nullified = self.views.nullified().clone();
        update(&mut nullified);
        self.views
            .observe_nullified(nullified, self.durable.state.view);
    }

    /// Retires every view at or below `floor` and records `floor` as the durably retired view.
    ///
    /// The machine never acts again in a view it has left, so this runs whether or not finality
    /// advanced. Afterwards only resolution can reach the retired views' certificates, local
    /// artifacts, and exit proofs.
    pub(crate) fn compact_view_history(&mut self, floor: View) -> Result<(), ReplayError> {
        self.durable.state.retired_view = floor;

        // Retention makes views at or below the floor unactionable, so their pending consensus
        // signing authority retires with the same durable transition regardless of which path
        // advanced the floor. A completion that arrives afterwards reconciles as a stale
        // observation, so no signature for a retired view is exposed.
        for id in self.obsolete_consensus_signing_effects(floor) {
            self.retire_signing(id)?;
        }

        // Release the retired views' local artifacts and forwarded certificates, and drop their
        // exit records.
        let local = self
            .durable
            .state
            .local
            .iter()
            .filter_map(|(id, artifact)| {
                artifact
                    .view()
                    .is_some_and(|view| view <= floor)
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        for id in local {
            self.durable.state.local.remove(&id);
            self.release_durable_artifact(id)?;
        }

        let forwarded = drain_prefix(&mut self.durable.state.forwarded_vqcs, |view| {
            *view <= floor
        })
        .chain(drain_prefix(
            &mut self.durable.state.forwarded_nullifications,
            |view| *view <= floor,
        ))
        .map(|(_, artifact)| artifact.id::<H>())
        .collect::<Vec<_>>();
        for id in forwarded {
            self.release_durable_artifact(id)?;
        }
        self.durable
            .state
            .nullified_exits
            .retain(|view| *view > floor);

        self.retire_view_history()?;
        self.forget_retired_artifacts()
            .map_err(|_| ReplayError::Transition(TransitionReason::References))?;
        Ok(())
    }

    /// Returns whether any state still reads an artifact of this kind from its view.
    ///
    /// Equivocation claims and finality pools read proposals, votes and abstentions down to the
    /// retention floor, which an L-QC does not raise. Only a live view collects nullify shares. A
    /// nullification of a retired view matters only while it is the next evidence this node needs
    /// to act in its view. An L-QC at or below the signing floor proves nothing the floor does not
    /// cover. No honest peer sends one, because L-QCs only answer requests that end with the floor.
    pub(super) fn readable(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        let Some(view) = artifact.view() else {
            return true;
        };
        match artifact {
            Artifact::LeaderBlock(_) | Artifact::Vote(_) | Artifact::NoVote(_) => {
                view > self.retention_floor()
            }
            Artifact::Nullify(_) => view > self.durable.state.retired_view,
            Artifact::Nullification(_) => {
                view > self.durable.state.retired_view
                    || self.gap_request().is_some_and(|(gap, _)| gap == view)
            }
            Artifact::Lqc(_) => view > self.signing_floor_view(),
            _ => true,
        }
    }

    /// Returns whether `artifact` sits at or below a retention floor because its view is retired
    /// or its chain position is certified.
    pub(super) fn retired(&self, artifact: &Artifact<S, H::Digest>) -> bool {
        artifact
            .view()
            .is_some_and(|view| view <= self.durable.state.retired_view)
            || artifact.chain_position().is_some_and(|(chain, height)| {
                self.durable
                    .state
                    .certified_tips
                    .get(chain.get() as usize)
                    .is_some_and(|tip| height <= tip.height())
            })
    }

    /// Returns where `artifact` sits against the retention floors.
    pub(super) fn floor_position(&self, artifact: &Artifact<S, H::Digest>) -> FloorPosition {
        if self.retired(artifact) {
            FloorPosition::Retired
        } else {
            FloorPosition::Above
        }
    }

    /// Queues a retained artifact for re-examination if it sits at or below a retention floor.
    pub(crate) fn note_retirement_candidate(&mut self, id: ArtifactId<H::Digest>) {
        if self
            .store
            .artifacts
            .get(&id)
            .is_some_and(|entry| self.retired(&entry.artifact))
        {
            self.store.retirement_pending.push(id);
        }
    }

    /// Returns whether retirement may forget a retained artifact once its state allows.
    ///
    /// Future-view artifacts, artifacts pinned by durable state and V-QCs still held as proposal
    /// parents stay retained.
    pub(super) fn forgettable(
        &self,
        id: &ArtifactId<H::Digest>,
        entry: &ArtifactEntry<S, H::Digest>,
    ) -> bool {
        !entry.future
            && !self.durable.artifact_references.contains_key(id)
            && !(matches!(entry.artifact.as_ref(), Artifact::Vqc(_))
                && self.views.holds_parent(&id.certificate()))
    }

    /// Forgets the retired, ready, unreferenced artifacts among `candidates`.
    pub(crate) fn forget_ready(&mut self, candidates: impl Iterator<Item = ArtifactId<H::Digest>>) {
        let ids = candidates
            .filter(|id| {
                self.store.artifacts.get(id).is_some_and(|entry| {
                    self.forgettable(id, entry)
                        && matches!(entry.state, ArtifactState::Ready)
                        && self.retired(&entry.artifact)
                })
            })
            .collect::<Vec<_>>();
        for id in ids {
            self.forget(id);
        }
        self.bound_vqcs();
    }

    /// Drops one verified artifact from the cache, keeping what other state derived from it.
    fn forget(&mut self, id: ArtifactId<H::Digest>) {
        // Candidates may repeat because a queued artifact can also sit in a freshly swept range.
        let Some(entry) = self.remove_entry(id) else {
            return;
        };
        for provision in entry.provisions.iter().filter(|held| held.is_leader()) {
            if self.dependencies.remove_provider(provision, &id)
                && matches!(provision, Dependency::Leader { round, .. }
                    if round.view() <= self.durable.state.retired_view)
            {
                self.dependencies.available.remove(provision);
            }
        }
    }

    /// Forgets retained artifacts that retirement no longer needs.
    ///
    /// Each newly retired view and certified height is examined once. An artifact that stays
    /// retained past that examination (still verifying, durably referenced, or a future artifact)
    /// returns through the pending queue when its own state changes, so the work tracks state
    /// changes and not the size of the retained population.
    pub(super) fn forget_retired_artifacts(&mut self) -> Result<(), StepError> {
        let retired = self.durable.state.retired_view;
        let accountability_floor = self.retention_floor();
        self.accountability
            .retire(accountability_floor, &self.durable.state.certified_tips);
        let mut candidates = take(&mut self.store.retirement_pending);
        self.store.sweep_retired_views(retired, &mut candidates);
        self.store
            .sweep_retired_floors(&self.durable.state.certified_tips, &mut candidates);
        let waiting = candidates
            .iter()
            .filter(|id| {
                self.store.artifacts.get(id).is_some_and(|entry| {
                    self.forgettable(id, entry)
                        && matches!(entry.state, ArtifactState::Waiting(_))
                        && entry.artifact.view().is_some_and(|view| view <= retired)
                })
            })
            .copied()
            .collect::<Vec<_>>();
        for id in waiting {
            self.remove_terminal_artifact(id)?;
        }
        self.forget_ready(candidates.into_iter());
        Ok(())
    }
}
