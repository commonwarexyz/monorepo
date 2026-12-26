//! The durable state at one journal cursor.

use super::{
    Cursor, DischargeKind, EffectId, OutboxEntry, Publication, Retained, SignEffect, SignRequest,
};
use crate::{
    Viewable,
    multimmit::{
        algebra::FinalTips,
        config::Profile,
        machine::{job::Generation, nullified::NullifiedViews},
        scheme::Scheme,
        types::{
            Artifact, ArtifactId, BlockRef, ChainId, SignedTransactionBlock,
            TransactionBlockHeader, ViewProof,
        },
    },
    types::{Height, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// The part of durable state that holds a retained artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// A locally created artifact.
    Local,
    /// The finality floor proof.
    SigningFloor,
    /// The proposal anchor.
    ProposalAnchor,
    /// A forwarded exit certificate.
    Forwarded,
    /// A queued publication.
    Outbox,
    /// A reserved signing request.
    SigningReservation,
}

/// One current-epoch ordinary producer block retained in the durable carry ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProducedCarry<S: Scheme, D: Digest> {
    /// A header reserved in this epoch with no native signature recorded in this epoch.
    ///
    /// Covers unsigned native reservations (finished at seal) and carried headers
    /// (`origin().is_some()`). A carried header's original native envelope stays in
    /// `Protocol::import`.
    Reserved(TransactionBlockHeader<D>),
    /// Native block (`origin().is_none()`) signed in this epoch, keeping the exact original
    /// producer envelope.
    Signed(SignedTransactionBlock<S, D>),
}

impl<S: Scheme, D: Digest> ProducedCarry<S, D> {
    /// Returns the committed block header.
    pub(crate) const fn header(&self) -> &TransactionBlockHeader<D> {
        match self {
            Self::Reserved(header) => header,
            Self::Signed(block) => block.header(),
        }
    }

    /// Returns the exact original native signed block, if recorded in this epoch.
    pub(crate) const fn signed(&self) -> Option<&SignedTransactionBlock<S, D>> {
        match self {
            Self::Reserved(_) => None,
            Self::Signed(block) => Some(block),
        }
    }
}

/// Current-epoch ordinary choices retained above the durable safe ordered floor.
///
/// Populated only for validators in finite epochs (`closing_view().is_some()`), excluding payment
/// chains. Entries at or below the durable `signing_floor` L-QC's finalized tips are trimmed
/// because every closing candidate's frozen tips dominate those heights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrdinaryCarry<S: Scheme, D: Digest> {
    /// Ordinary DA vote choices above the safe ordered floor, grouped by chain.
    /// Each entry stores `header.digest::<H>()`, matching `Sealed::choices`.
    pub(in crate::multimmit::machine) choices: BTreeMap<ChainId, BTreeMap<Height, D>>,
    /// Ordinary producer reservations and native signed envelopes above the safe ordered floor,
    /// for this validator's own chain, keyed by height.
    pub(in crate::multimmit::machine) produced: BTreeMap<Height, ProducedCarry<S, D>>,
}

impl<S: Scheme, D: Digest> Default for OrdinaryCarry<S, D> {
    fn default() -> Self {
        Self {
            choices: BTreeMap::new(),
            produced: BTreeMap::new(),
        }
    }
}

impl<S: Scheme, D: Digest> OrdinaryCarry<S, D> {
    /// Returns whether no ordinary DA or producer choices are retained.
    pub(crate) fn is_empty(&self) -> bool {
        self.choices.is_empty() && self.produced.is_empty()
    }

    /// Iterates every current-epoch ordinary DA choice as `((chain, height), header_digest)`.
    pub(crate) fn choices(&self) -> impl Iterator<Item = ((ChainId, Height), D)> + '_ {
        self.choices.iter().flat_map(|(&chain, heights)| {
            heights
                .iter()
                .map(move |(&height, &digest)| ((chain, height), digest))
        })
    }

    /// Iterates every current-epoch ordinary producer entry as `(height, &ProducedCarry)`.
    pub(crate) fn produced(&self) -> impl Iterator<Item = (Height, &ProducedCarry<S, D>)> + '_ {
        self.produced.iter().map(|(&height, entry)| (height, entry))
    }

    /// Returns the recorded DA choice digest at `(chain, height)`, if any.
    pub(crate) fn choice(&self, chain: ChainId, height: Height) -> Option<D> {
        self.choices.get(&chain)?.get(&height).copied()
    }

    /// Returns the recorded producer entry at `height`, if any.
    pub(crate) fn produced_at(&self, height: Height) -> Option<&ProducedCarry<S, D>> {
        self.produced.get(&height)
    }

    /// Records one ordinary DA vote choice, rejecting any conflicting digest without mutating
    /// existing state.
    pub(in crate::multimmit::machine) fn record_choice(
        &mut self,
        chain: ChainId,
        height: Height,
        digest: D,
    ) -> bool {
        if let Some(existing) = self
            .choices
            .get(&chain)
            .and_then(|heights| heights.get(&height))
        {
            return *existing == digest;
        }
        self.choices
            .entry(chain)
            .or_default()
            .insert(height, digest);
        true
    }

    /// Records one ordinary producer reservation, rejecting any conflicting header at the height.
    pub(in crate::multimmit::machine) fn record_produced(
        &mut self,
        header: TransactionBlockHeader<D>,
    ) -> bool {
        let height = header.height();
        match self.produced.get(&height) {
            Some(existing) => existing.header() == &header,
            None => {
                self.produced
                    .insert(height, ProducedCarry::Reserved(header));
                true
            }
        }
    }

    /// Upgrades a native producer reservation to its exact signed envelope.
    ///
    /// Carried headers (`origin().is_some()`) stay `Reserved` so the original native envelope from
    /// `Protocol::import` is preserved on repeated carry.
    pub(in crate::multimmit::machine) fn record_signed(
        &mut self,
        block: SignedTransactionBlock<S, D>,
    ) -> bool {
        let height = block.header().height();
        let Some(entry) = self.produced.get_mut(&height) else {
            return false;
        };
        if entry.header() != block.header() {
            return false;
        }
        if block.header().context().origin().is_some() {
            return matches!(entry, ProducedCarry::Reserved(_));
        }
        match entry {
            ProducedCarry::Reserved(_) => {
                *entry = ProducedCarry::Signed(block);
                true
            }
            ProducedCarry::Signed(existing) => existing == &block,
        }
    }

    /// Drops every choice at or below its chain's `safe_ordered` height, and every produced entry
    /// at or below the floor of `own_chain`.
    pub(in crate::multimmit::machine) fn trim(
        &mut self,
        safe_ordered: &[Height],
        own_chain: Option<ChainId>,
    ) {
        self.choices.retain(|chain, heights| {
            let Some(&floor) = safe_ordered.get(chain.index()) else {
                return false;
            };
            match floor.get().checked_add(1) {
                Some(next) => {
                    *heights = heights.split_off(&Height::new(next));
                }
                None => heights.clear(),
            }
            !heights.is_empty()
        });
        if let Some(floor) = own_chain
            .and_then(|chain| safe_ordered.get(chain.index()))
            .copied()
        {
            match floor.get().checked_add(1) {
                Some(next) => {
                    self.produced = self.produced.split_off(&Height::new(next));
                }
                None => self.produced.clear(),
            }
        }
    }
}

/// The protocol state, retained artifacts, and outstanding effects as of the newest applied event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DurableState<S: Scheme, D: Digest> {
    /// The current view.
    pub(in crate::multimmit::machine) view: View,
    /// Blocks this node signed for its own chain.
    pub(in crate::multimmit::machine) produced_blocks: u64,
    /// The height of the newest block this node signed for its own chain.
    pub(in crate::multimmit::machine) produced_height: Height,
    /// The process generation that issued outstanding volatile work.
    pub(in crate::multimmit::machine) generation: Generation,
    /// The cursor of the newest applied event.
    pub(in crate::multimmit::machine) cursor: Cursor,
    /// Each chain's highest block with an accepted DA certificate.
    pub(in crate::multimmit::machine) certified_tips: Vec<BlockRef<D>>,
    /// Each chain's DA-vote frontier. This node's next DA vote on the chain must be exactly one
    /// height above it. A validator raises it by voting or by accepting a higher certificate, and
    /// an observer mirrors its certified height.
    pub(in crate::multimmit::machine) da_safety_heights: Vec<Height>,
    /// Views at or below this one are retired. Compaction drops their slots, local artifacts,
    /// forwarded certificates, and exits.
    pub(in crate::multimmit::machine) retired_view: View,
    /// The L-QC that sets the signing floor. Consensus signing at or below its view is retired.
    pub(in crate::multimmit::machine) signing_floor: Option<Arc<Artifact<S, D>>>,
    /// The V-QC this node's next proposal builds on.
    pub(in crate::multimmit::machine) proposal_anchor: Option<Arc<Artifact<S, D>>>,
    /// The views proven nullified. A leader may build on the anchor if the current run reaches down
    /// to it.
    pub(in crate::multimmit::machine) nullified: NullifiedViews,
    /// Artifacts this node signed or assembled, retained until compaction or a newer certificate
    /// releases them.
    pub(in crate::multimmit::machine) local: BTreeMap<ArtifactId<D>, Arc<Artifact<S, D>>>,
    /// Signing requests reserved but not yet completed.
    pub(in crate::multimmit::machine) signing_reservations: BTreeMap<EffectId, SignEffect<S, D>>,
    /// Publications waiting for the durable fact that discharges them.
    pub(in crate::multimmit::machine) outbox: BTreeMap<EffectId, OutboxEntry<S, D>>,
    /// The V-QC forwarded for each view. Signing a proposal on another V-QC of the view replaces
    /// it.
    pub(in crate::multimmit::machine) forwarded_vqcs: BTreeMap<View, Arc<Artifact<S, D>>>,
    /// The nullification forwarded for each view.
    pub(in crate::multimmit::machine) forwarded_nullifications: BTreeMap<View, Arc<Artifact<S, D>>>,
    /// The retained views this node exited with their forwarded nullification. It exited every
    /// other view above the retired one and below the current one with its forwarded V-QC, or
    /// skipped it.
    pub(in crate::multimmit::machine) nullified_exits: BTreeSet<View>,
    /// Whether this state belongs only to successor-epoch opening consensus, before predecessor
    /// adoption and before any data-plane activity.
    pub(in crate::multimmit::machine) opening_only: bool,
    /// Whether a generation started after the epoch adopted its predecessor. From then on a V-QC
    /// on another predecessor still exits its view but is never the proposal anchor.
    pub(in crate::multimmit::machine) adopted: bool,
    /// Durable current-epoch ordinary choices above the safe ordered floor.
    pub(in crate::multimmit::machine) carry: OrdinaryCarry<S, D>,
}

impl<S: Scheme, D: Digest> DurableState<S, D> {
    /// Creates the state of a fresh node at view one, certified at `certified_tips`.
    pub(crate) fn new(
        certified_tips: Vec<BlockRef<D>>,
        produced_height: Height,
        opening_only: bool,
    ) -> Self {
        let da_safety_heights = certified_tips.iter().map(BlockRef::height).collect();
        Self {
            view: View::new(1),
            produced_blocks: 0,
            produced_height,
            generation: Generation::default(),
            cursor: Cursor::zero(),
            certified_tips,
            da_safety_heights,
            retired_view: View::zero(),
            signing_floor: None,
            proposal_anchor: None,
            nullified: NullifiedViews::starting(View::new(1)),
            local: BTreeMap::new(),
            signing_reservations: BTreeMap::new(),
            outbox: BTreeMap::new(),
            forwarded_vqcs: BTreeMap::new(),
            forwarded_nullifications: BTreeMap::new(),
            nullified_exits: BTreeSet::new(),
            opening_only,
            adopted: false,
            carry: OrdinaryCarry::default(),
        }
    }

    /// Returns whether durable state records any data-plane or producer activity.
    ///
    /// Opening consensus forbids DA voting, DA certification, and block production, so an
    /// opening-only snapshot must return `false`.
    pub(crate) fn has_data_activity(&self) -> bool {
        if self.produced_blocks != 0 || !self.carry.is_empty() {
            return true;
        }
        if self.local.values().any(|artifact| {
            matches!(
                artifact.as_ref(),
                Artifact::TransactionBlock(_) | Artifact::DaVote(_) | Artifact::DaCertificate(_)
            )
        }) {
            return true;
        }
        if self.sign_requests().any(|request| {
            matches!(
                request,
                SignRequest::TransactionBlock(_) | SignRequest::DaVote(_)
            )
        }) {
            return true;
        }
        self.outbox.values().any(|entry| {
            entry.discharges().iter().any(|discharge| {
                matches!(
                    discharge.until(),
                    DischargeKind::BlockCertifiedAtLeast { .. }
                        | DischargeKind::VoteCertifiedAtLeast { .. }
                        | DischargeKind::CertificateSupersededAbove { .. }
                )
            }) || entry.publication().artifacts().any(|artifact| {
                matches!(
                    artifact.as_ref(),
                    Artifact::TransactionBlock(_)
                        | Artifact::DaVote(_)
                        | Artifact::DaCertificate(_)
                )
            })
        })
    }

    /// Derives each chain's durable safe ordered height from `signing_floor` and `profile`.
    ///
    /// Returns `None` if a finite-epoch `signing_floor` L-QC fails final-tip extraction, names a
    /// different predecessor than the adopted epoch, or falls below `profile`'s genesis tips.
    /// Open-ended epochs, observers, and opening states return the genesis tip heights directly
    /// without inspecting `signing_floor`.
    pub(crate) fn safe_ordered_heights<H: Hasher<Digest = D>>(
        &self,
        profile: &Profile<D>,
    ) -> Option<Vec<Height>> {
        let genesis: Vec<Height> = profile
            .protocol()
            .genesis()
            .tips()
            .iter()
            .map(BlockRef::height)
            .collect();
        if self.opening_only || profile.protocol().opening() || profile.carry_horizon().is_none() {
            return Some(genesis);
        }
        let Some(floor) = self.signing_floor.as_deref() else {
            return Some(genesis);
        };
        let Artifact::Lqc(certificate) = floor else {
            return None;
        };
        if profile.protocol().predecessor().is_some()
            && certificate.leader().predecessor() != profile.protocol().predecessor()
        {
            return None;
        }
        let final_tips = FinalTips::from_lqc::<H, S>(certificate, profile.codec()).ok()?;
        let heights: Vec<Height> = final_tips.blocks().iter().map(BlockRef::height).collect();
        if heights.len() != genesis.len()
            || heights
                .iter()
                .zip(&genesis)
                .any(|(ordered, initial)| ordered < initial)
        {
            return None;
        }
        Some(heights)
    }

    /// Visits every artifact, or artifact part, durable state retains, with its holder.
    ///
    /// An artifact held in several places is visited once per holder.
    pub(crate) fn visit_retained(&self, mut visit: impl FnMut(Holder, Retained<'_, S, D>)) {
        for artifact in self.local.values() {
            visit(Holder::Local, Retained::Artifact(artifact));
        }
        if let Some(artifact) = &self.signing_floor {
            visit(Holder::SigningFloor, Retained::Artifact(artifact));
        }
        if let Some(artifact) = &self.proposal_anchor {
            visit(Holder::ProposalAnchor, Retained::Artifact(artifact));
        }
        for artifact in self
            .forwarded_vqcs
            .values()
            .chain(self.forwarded_nullifications.values())
        {
            visit(Holder::Forwarded, Retained::Artifact(artifact));
        }
        for entry in self.outbox.values() {
            entry
                .publication
                .visit_retained(|retained| visit(Holder::Outbox, retained));
        }
        for effect in self.signing_reservations.values() {
            effect.visit_retained(|retained| visit(Holder::SigningReservation, retained));
        }
    }

    /// Returns every view proof durable state retains, as resolver evidence.
    pub(crate) fn resolver_proofs(&self) -> Vec<ViewProof<S, D>> {
        let mut proofs = Vec::new();
        self.visit_retained(|_, retained| proofs.extend(retained.view_proof()));
        proofs
    }

    /// Returns the retained views this node exited, oldest first.
    pub(crate) fn exited(&self) -> impl Iterator<Item = View> + use<S, D> {
        (self.retired_view.get()..self.view.get())
            .skip(1)
            .map(View::new)
    }

    /// Returns whether a V-QC for `view` is durably marked forwarded.
    pub(crate) fn vqc_forwarded(&self, view: View) -> bool {
        self.forwarded_vqcs.contains_key(&view)
    }

    /// Returns whether this state retains a V-QC or nullification of `view`.
    pub(crate) fn holds_exit(&self, view: View) -> bool {
        self.vqc_forwarded(view)
            || self.nullification_forwarded(view)
            || self.local.values().any(|artifact| {
                matches!(
                    artifact.as_ref(),
                    Artifact::Vqc(_) | Artifact::Nullification(_)
                ) && artifact.view() == Some(view)
            })
    }

    /// Returns how many exit certificates are durably marked forwarded.
    #[cfg(test)]
    pub(crate) fn forwarded_count(&self) -> usize {
        self.forwarded_vqcs.len() + self.forwarded_nullifications.len()
    }

    /// Returns the certified height of `chain`, or `None` for a chain outside the committee.
    pub(crate) fn certified_height(&self, chain: ChainId) -> Option<Height> {
        self.certified_tips.get(chain.index()).map(BlockRef::height)
    }

    /// Returns the view of the recorded proposal anchor, or zero before any anchor is installed.
    ///
    /// The machine measures against `usable_proposal_anchor_view`, which leaves out a V-QC on a
    /// losing candidate.
    pub(crate) fn proposal_anchor_view(&self) -> View {
        match self.proposal_anchor.as_deref() {
            Some(Artifact::Vqc(anchor)) => anchor.view(),
            _ => View::zero(),
        }
    }

    /// Returns whether a nullification for `view` is durably marked forwarded.
    pub(crate) fn nullification_forwarded(&self, view: View) -> bool {
        self.forwarded_nullifications.contains_key(&view)
    }

    /// Counts the artifact cache references durable state holds, per artifact.
    ///
    /// A block awaiting a DA vote holds none, since its signing reservation's slot covers it.
    pub(crate) fn artifact_references<H: Hasher<Digest = D>>(
        &self,
    ) -> BTreeMap<ArtifactId<D>, usize> {
        let mut references = BTreeMap::new();
        self.visit_retained(|_, retained| {
            if !matches!(retained, Retained::DaVoteBlock(_)) {
                *references.entry(retained.id::<H>()).or_default() += 1;
            }
        });
        references
    }

    /// Returns the artifact cache slots durable state occupies: one per referenced artifact plus
    /// the signing reservations.
    pub(crate) fn artifact_occupancy<H: Hasher<Digest = D>>(&self) -> usize {
        self.artifact_references::<H>().len() + self.signing_reservations()
    }

    /// Returns the artifact cache slots reserved for outstanding signing results.
    pub(crate) fn signing_reservations(&self) -> usize {
        self.signing_reservations
            .values()
            .map(|effect| effect.requests().len())
            .sum()
    }

    /// Returns every reserved signing request, in reservation and request order.
    pub(crate) fn sign_requests(&self) -> impl Iterator<Item = &SignRequest<S, D>> {
        self.signing_reservations
            .values()
            .flat_map(SignEffect::requests)
    }

    /// Returns the outstanding signing choice `id`, if any.
    pub(crate) fn signing(&self, id: &EffectId) -> Option<&SignEffect<S, D>> {
        self.signing_reservations.get(id)
    }

    /// Returns the queued publication `id`, if any.
    pub(crate) fn publication(&self, id: &EffectId) -> Option<&Publication<S, D>> {
        self.outbox.get(id).map(OutboxEntry::publication)
    }

    /// Returns whether `id` names an outstanding signing choice or queued publication.
    pub(crate) fn contains_effect(&self, id: &EffectId) -> bool {
        self.signing_reservations.contains_key(id) || self.outbox.contains_key(id)
    }

    /// Returns the number of outstanding signing choices and queued publications.
    pub(crate) fn effect_count(&self) -> usize {
        self.signing_reservations.len() + self.outbox.len()
    }

    /// Returns every outstanding effect identifier: signing choices, then publications.
    pub(crate) fn effect_ids(&self) -> impl Iterator<Item = EffectId> + '_ {
        self.signing_reservations
            .keys()
            .chain(self.outbox.keys())
            .copied()
    }
}
