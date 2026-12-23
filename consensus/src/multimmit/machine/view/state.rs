//! View state: per-view entries, retirement, and the dispatch of observed facts.

use super::{
    certificate::{CertificateScan, ViewCertificateId, ViewCertificateJob},
    claims::{Claim, ClaimIndex, ClaimKind},
    forward::ForwardCandidates,
    history::{HistoryRecord, HistoryReports, LeaderHistory},
    proposal::{PassRestarts, RegularSignPass, TimeoutCutoff, ViewMetrics},
    slot::{SlotError, ViewSlotSnapshot},
    store::{
        LeaderRecord, MessageRecords, NullificationRecord, NullifyRecord, ParentProof,
        ParentRecord, ProposalRecords, StickyMessage, ViewMessageKind, VqcRecords,
    },
};
#[cfg(test)]
use crate::multimmit::types::LeaderBlock;
use crate::{
    Epochable as _, Viewable,
    multimmit::{
        algebra::{Tips, ValidatedVqc},
        config::{Profile, Role},
        machine::{
            artifact::{Held, LeaderBlockKind, NullificationKind, NullifyKind, VqcKind},
            capability::{Capabilities, Capability, CryptoJob},
            durability::SignRequest,
            job::{Generation, IdSequence, JobTable},
            nullified::NullifiedViews,
            util::{Observed, ObservedList, drain_prefix, same_encoding},
            verification::Observation,
            vote_body::VoteBuilds,
        },
        scheme::Scheme,
        types::{Artifact, ArtifactId, CertificateId, CodecConfig, TipRecord, genesis_history},
    },
    types::{Attributable as _, Epoch, Participant, Round, View},
};
use bytes::Bytes;
use commonware_cryptography::{Digest, Hasher};
use core::time::Duration;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    ops::{Range, RangeBounds},
    sync::Arc,
};

/// A logical view timer interpreted by an attached runtime.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ViewTimer {
    generation: Generation,
    round: Round,
    delay: Duration,
}

impl ViewTimer {
    /// Creates the timer for `round`, owned by `generation`, firing after `delay`.
    pub(crate) const fn new(generation: Generation, round: Round, delay: Duration) -> Self {
        Self {
            generation,
            round,
            delay,
        }
    }

    /// Returns the process generation owning this timer.
    pub(crate) const fn generation(self) -> Generation {
        self.generation
    }

    /// Returns the round whose timeout this timer represents.
    pub(crate) const fn round(self) -> Round {
        self.round
    }

    /// Returns the logical delay requested from the runtime.
    pub(crate) const fn delay(self) -> Duration {
        self.delay
    }
}

/// The floors at which [`ViewState::retire`] drops view state.
pub(crate) struct RetireFloors {
    /// The durably retired view. Slots, records and claims at or below it are dropped.
    pub(crate) transitions: View,
    /// Proposal parents strictly below this view are dropped unless something still reads them.
    pub(crate) parents: View,
    /// The history report floor. Leaders at or below it stop waiting for their parent and lose
    /// their report markers.
    pub(crate) reports: View,
}

/// View-layer facts and this node's view choices for one epoch.
///
/// It owns each retained view's entry, the proposal parents later views may build on, the claims
/// of unverified view-scoped artifacts, certificate jobs and the certificate scan, forwarding
/// marks, the in-flight proposal or vote pass, and the proposal frontier.
pub(crate) struct ViewState<S: Scheme, D: Digest> {
    pub(super) config: CodecConfig,
    /// This node's participant when it validates, or `None` when it observes.
    pub(super) me: Option<Participant>,
    pub(super) epoch: Epoch,
    /// The predecessor this successor epoch adopted, or `None` in a first or opening epoch.
    pub(super) adopted: Option<CertificateId<D>>,
    /// Views at or below this one are retired.
    pub(super) retired_transitions: View,
    /// The current view.
    pub(super) current: View,
    /// The views proven nullified. The current run reaches down as far as this node's evidence has
    /// no break.
    pub(super) nullified: NullifiedViews,
    /// Proposal parents by certificate identifier.
    pub(super) parents: BTreeMap<CertificateId<D>, ParentRecord<S, D>>,
    /// Proposal parent identifiers by the view their V-QC certified.
    pub(super) parents_by_view: BTreeMap<View, Vec<CertificateId<D>>>,
    /// How many leader blocks name each V-QC as their parent: every retained proposal, verified or
    /// not, and every recorded leader. A V-QC can verify before the proposal that names it.
    pub(super) named: BTreeMap<CertificateId<D>, usize>,
    /// Views where a V-QC joined or lost its last name since they were last bounded.
    pub(super) changed_parents: BTreeSet<View>,
    /// Everything retained for each view.
    pub(super) views: BTreeMap<View, ViewEntry<S, D>>,
    /// Slots claimed by artifacts awaiting verification.
    pub(super) claims: ClaimIndex<D>,
    /// Certificate jobs in flight.
    pub(super) certificate_jobs: JobTable<ViewCertificateId, ViewCertificateJob<S, D>>,
    /// Live views whose nullification was forwarded.
    pub(super) forwarded_nullifications: BTreeSet<View>,
    /// The V-QC forwarded for each view.
    pub(super) forwarded_vqcs: BTreeMap<View, CertificateId<D>>,
    /// A verified exit the artifact cache does not hold. It moves there once the node reaches its
    /// view.
    pub(super) parked_exit: Option<ParkedExit<S, D>>,
    /// Live views holding a nullification not yet forwarded that no earlier unresolved exit
    /// holds back. Whether a local assembly holds it back is decided when forwarding is tried.
    pub(super) forwardable_nullifications: BTreeSet<View>,
    /// Live views holding a V-QC not yet forwarded that no earlier unresolved exit holds back.
    pub(super) forwardable_vqcs: BTreeSet<View>,
    /// Forwarding candidates of views whose certificate scan ran since their last change.
    ///
    /// The scan costs a pass over the view's participants, so it runs only when forwarding is
    /// tried, at most once per change of the view.
    pub(super) forward_scans: BTreeMap<View, ForwardCandidates<S, D>>,
    /// Views with enough settled messages or nullify shares for certificate work.
    pub(super) ready_certificate_views: BTreeSet<View>,
    /// The certificate scan in progress, if any.
    pub(super) certificate_scan: Option<CertificateScan<S, D>>,
    /// This node's proposal or vote pass in progress, if any.
    pub(super) regular_sign_pass: Option<RegularSignPass<S, D>>,
    /// Vote-pass lifecycle events not yet drained for tracing.
    pub(super) vote_builds: VoteBuilds,
    /// Header-triggered restarts consumed by the in-flight proposal pass.
    ///
    /// Stored outside the pass because each restart discards the pass.
    pub(super) pass_restarts: PassRestarts,
    /// The latest view whose minimum duration elapsed, so this node may propose in it.
    pub(super) paced: Option<View>,
    /// Proposal diagnostics for metrics.
    pub(super) metrics: ViewMetrics,
    /// Identifiers for certificate jobs.
    pub(super) certificate_ids: IdSequence<ViewCertificateId>,
    /// Certificate work issued and not yet taken.
    pub(super) capabilities: Capabilities<S, D>,
    /// Leader history records reported, awaiting their parent, or not yet drained.
    pub(super) history: HistoryReports<D>,
}

/// A verified V-QC or nullification outside the artifact cache.
pub(crate) struct ParkedExit<S: Scheme, D: Digest> {
    pub(crate) artifact: Arc<Artifact<S, D>>,
    /// What its verification derived, unless an earlier admission used it.
    pub(crate) validated: Option<ValidatedVqc<D>>,
}

/// Everything retained for one view.
pub(super) struct ViewEntry<S: Scheme, D: Digest> {
    /// This node's local choices in the view.
    pub(super) slot: ViewSlotSnapshot<S, D>,
    /// The earliest proposal or certificate designating each leader block, by digest.
    pub(super) leaders: BTreeMap<D, LeaderRecord<S, D>>,
    /// Verified proposals, earliest first.
    pub(super) proposals: ProposalRecords<S, D>,
    /// Each signer's verified votes and novotes.
    pub(super) messages: BTreeMap<Participant, MessageRecords<S, D>>,
    /// The view message settled for each signer once no earlier claim can displace it.
    pub(super) sticky: BTreeMap<Participant, StickyMessage<S, D>>,
    /// Each signer's earliest verified nullify share.
    pub(super) nullifies: BTreeMap<Participant, NullifyRecord<S, D>>,
    /// Signers whose messages or nullify shares oppose this node's vote.
    pub(super) post_vote_evidence: BTreeSet<Participant>,
    /// The choice frozen when the view's timer fired.
    pub(super) timeout: Option<TimeoutCutoff<D>>,
    /// V-QCs, with the latest strictly extending transcript assembled for each target. Per-view
    /// aggregation is serialized, and completing a job invalidates the view's scan before
    /// another candidate is selected.
    pub(super) vqc: VqcTrack<S, D>,
    /// Nullifications, and whether this node assembled one.
    pub(super) nullification: NullificationTrack<S, D>,
}

impl<S: Scheme, D: Digest> Default for ViewEntry<S, D> {
    fn default() -> Self {
        Self {
            slot: ViewSlotSnapshot::default(),
            leaders: BTreeMap::new(),
            proposals: ObservedList::default(),
            messages: BTreeMap::new(),
            sticky: BTreeMap::new(),
            nullifies: BTreeMap::new(),
            post_vote_evidence: BTreeSet::new(),
            timeout: None,
            vqc: CertificateTrack::default(),
            nullification: CertificateTrack::default(),
        }
    }
}

impl<S: Scheme, D: Digest> ViewEntry<S, D> {
    /// Drops the records `artifact` alone supports. A leader block another record also designates
    /// moves to that record. Returns the parent of a leader block that is no longer recorded.
    fn discard(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Arc<Artifact<S, D>>,
    ) -> Option<CertificateId<D>> {
        match artifact.as_ref() {
            Artifact::LeaderBlock(_) => {
                self.proposals.remove(id);
            }
            Artifact::Nullify(share) => {
                if self
                    .nullifies
                    .get(&share.signer())
                    .is_some_and(|held| Arc::ptr_eq(held.value.arc(), artifact))
                {
                    self.nullifies.remove(&share.signer());
                }
                return None;
            }
            Artifact::Nullification(_) => {
                self.nullification.records.take_if(|(held, _)| *held == id);
                return None;
            }
            Artifact::Vqc(_) => {
                self.vqc.records.remove((id.certificate(), id));
            }
            _ => return None,
        }
        let digest = self
            .leaders
            .iter()
            .find(|(_, held)| Arc::ptr_eq(held.value.arc(), artifact))
            .map(|(digest, _)| *digest)?;
        let removed = self
            .leaders
            .remove(&digest)
            .expect("the selected leader must be recorded");
        let proposals = self
            .proposals
            .iter()
            .map(|(_, record)| (record.observation, record.value.widen()));
        let certificates = self
            .vqc
            .records
            .iter()
            .map(|(_, record)| (record.observation, record.value.widen()));
        let source = proposals
            .chain(certificates)
            .filter(|(_, source)| same_encoding(source.get(), removed.value.get()))
            .min_by_key(|(observation, _)| *observation);
        let Some((observation, value)) = source else {
            return Some(removed.value.get().parent());
        };
        self.leaders.insert(digest, Observed { observation, value });
        None
    }

    /// Returns whether nothing is recorded, so the entry equals an absent one.
    fn is_empty(&self) -> bool {
        self.slot == ViewSlotSnapshot::default()
            && self.leaders.is_empty()
            && self.proposals.is_empty()
            && self.messages.is_empty()
            && self.sticky.is_empty()
            && self.nullifies.is_empty()
            && self.post_vote_evidence.is_empty()
            && self.timeout.is_none()
            && self.vqc.records.is_empty()
            && self.vqc.pending.is_none()
            && self.vqc.assembled.is_empty()
            && self.nullification.records.is_none()
            && self.nullification.pending.is_none()
            && !self.nullification.assembled
    }
}

/// V-QCs for a view, with the latest strictly extending transcript assembled for each target.
pub(super) type VqcTrack<S, D> =
    CertificateTrack<VqcRecords<S, D>, BTreeMap<D, Vec<ArtifactId<D>>>>;

/// The nullification of a view, and whether this node assembled one.
pub(super) type NullificationTrack<S, D> =
    CertificateTrack<Option<NullificationRecord<S, D>>, bool>;

/// One exit kind's certificates for a view.
#[derive(Default)]
pub(super) struct CertificateTrack<R, A> {
    /// Verified certificates, earliest first.
    pub(super) records: R,
    /// The observation of the assembly job in flight, if any.
    pub(super) pending: Option<Observation>,
    /// What this node already assembled.
    pub(super) assembled: A,
}

/// A contradictory authenticated view fact or malformed derived transition.
#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ViewError {
    #[error(transparent)]
    Slot(#[from] SlotError),
    #[error("the selected proposal is malformed")]
    Proposal,
    #[error("the selected parent certificate is malformed")]
    Certificate,
    #[error("the selected proposal parent is unavailable")]
    MissingParent,
    #[error("a producer-chain fact required by the view transition is malformed")]
    Chain,
    #[error("a view-certificate completion does not match its issued transcript")]
    CompletionMismatch,
    #[error("a view-certificate identifier overflowed")]
    IdentifierExhausted,
}

impl<S: Scheme, D: Digest> ViewState<S, D> {
    /// Creates the view state of `profile`, seeding the genesis parent at view zero first and
    /// then the profile's other opening bases.
    pub(crate) fn new<H: Hasher<Digest = D>>(profile: &Profile<H::Digest>) -> Self {
        let genesis = profile.protocol().genesis();
        let mut parents = BTreeMap::new();
        let mut ids = Vec::new();
        for genesis in std::iter::once(genesis)
            .chain(profile.protocol().opening_bases().filter(|b| *b != genesis))
        {
            let tips = Tips::new(genesis.tips().to_vec())
                .expect("validated genesis must have one tip per canonical chain");
            let history = genesis_history::<H>(genesis);
            let proposed = genesis
                .tips()
                .iter()
                .map(|tip| tip.height())
                .collect::<Vec<_>>();
            let parent = ParentRecord {
                id: genesis.vqc(),
                view: View::zero(),
                history,
                canonical: Bytes::new(),
                proof: ParentProof::Genesis,
                child_history: TipRecord::new(history, tips.blocks().to_vec(), proposed.clone())
                    .ok()
                    .map(|record| record.commitment::<H>()),
                proposed,
                tips: Arc::new(tips),
                messages: 0,
            };
            ids.push(parent.id);
            parents.insert(parent.id, parent);
        }
        let me = match profile.role() {
            Role::Validator(participant) => Some(participant),
            Role::Observer => None,
        };
        Self {
            config: profile.codec(),
            me,
            epoch: profile.protocol().epoch(),
            adopted: profile.protocol().predecessor(),
            retired_transitions: View::zero(),
            current: View::new(1),
            nullified: NullifiedViews::starting(View::new(1)),
            parents,
            named: BTreeMap::new(),
            changed_parents: BTreeSet::new(),
            parents_by_view: BTreeMap::from([(View::zero(), ids)]),
            views: BTreeMap::new(),
            claims: ClaimIndex::default(),
            certificate_jobs: JobTable::new(),
            forwarded_nullifications: BTreeSet::new(),
            forwarded_vqcs: BTreeMap::new(),
            parked_exit: None,
            forwardable_nullifications: BTreeSet::new(),
            forwardable_vqcs: BTreeSet::new(),
            forward_scans: BTreeMap::new(),
            ready_certificate_views: BTreeSet::new(),
            certificate_scan: None,
            regular_sign_pass: None,
            vote_builds: VoteBuilds::default(),
            pass_restarts: PassRestarts {
                view: View::zero(),
                count: 0,
            },
            paced: None,
            metrics: ViewMetrics::default(),
            certificate_ids: IdSequence::new(),
            capabilities: Vec::new(),
            history: HistoryReports::default(),
        }
    }

    /// Reconstructs the safe-tip opening committed by a leader from its retained parent.
    #[cfg(test)]
    pub(crate) fn leader_history<H: Hasher<Digest = D>>(
        &self,
        leader: &LeaderBlock<S, D>,
    ) -> Result<Arc<TipRecord<D>>, ViewError> {
        let parent = self
            .parents
            .get(&leader.parent())
            .ok_or(ViewError::MissingParent)?;
        let history = Arc::new(parent.tip_record()?);
        (history.commitment::<H>() == leader.history())
            .then_some(history)
            .ok_or(ViewError::Proposal)
    }

    /// Reports the safe-tip opening `source` commits to, unless it was already reported.
    ///
    /// [`HistoryReports`] remembers the leader while its parent is missing and tracks reports
    /// across retirement.
    pub(crate) fn report_history(&mut self, source: LeaderHistory<D>) {
        if self.history.reported(&source) {
            return;
        }
        let Some(parent) = self.parents.get(&source.parent) else {
            self.history.await_parent(source);
            return;
        };

        // The parent caches the commitment of the opening its children name, so a mismatched
        // leader is skipped without reconstructing or hashing the record.
        if parent.child_history != Some(source.history) {
            return;
        }
        let Ok(record) = parent.tip_record() else {
            return;
        };
        self.history.record(source, Arc::new(record));
    }

    /// Takes the history records reconstructed since the last drain.
    pub(crate) fn take_histories(&mut self) -> Vec<HistoryRecord<D>> {
        self.history.take_pending()
    }

    /// Drops the history records not yet drained, leaving their leaders unreported.
    pub(crate) fn discard_histories(&mut self) {
        self.history.discard_pending();
    }

    /// Applies every retirement floor in dependency order and returns the proposal parents it
    /// dropped. `read` says whether state outside the view records still reads a parent.
    pub(crate) fn retire(
        &mut self,
        floors: RetireFloors,
        read: impl Fn(&CertificateId<D>) -> bool,
    ) -> Vec<CertificateId<D>> {
        self.retire_transitions_through(floors.transitions);
        let through = floors.parents.previous().unwrap_or_else(View::zero);
        let retired = self.drop_unread_parents(
            ..=through.max(floors.transitions),
            |views, view| views.collects_parents(view, floors.parents),
            read,
        );
        self.retire_forwarded_through(floors.transitions);
        self.history.retire_through(floors.reports);
        retired
    }

    /// Returns whether this node may still vote, abstain or time out in `view`.
    pub(super) fn can_vote(&self, view: View) -> bool {
        self.entry(view).is_none_or(|entry| entry.slot.can_vote())
    }

    /// Returns whether this node voted in `view`.
    pub(crate) fn has_voted(&self, view: View) -> bool {
        self.entry(view).is_some_and(|entry| entry.slot.has_voted())
    }

    fn slot_mut(&mut self, view: View) -> &mut ViewSlotSnapshot<S, D> {
        &mut self.entry_mut(view).slot
    }

    /// Returns the entry retained for `view`, if any.
    pub(super) fn entry(&self, view: View) -> Option<&ViewEntry<S, D>> {
        self.views.get(&view)
    }

    /// Returns the entry for `view`, creating an empty one if none is retained.
    pub(super) fn entry_mut(&mut self, view: View) -> &mut ViewEntry<S, D> {
        self.views.entry(view).or_default()
    }

    /// Drops every view entry, claim, certificate job, and certificate scan at or below `floor`.
    pub(crate) fn retire_transitions_through(&mut self, floor: View) {
        if floor <= self.retired_transitions {
            return;
        }
        self.retired_transitions = floor;
        let retained = |view: &View| *view > floor;

        let unnamed = drain_prefix(&mut self.views, |view| !retained(view))
            .flat_map(|(_, entry)| entry.leaders.into_values())
            .map(|leader| leader.value.get().parent())
            .collect::<Vec<_>>();
        for parent in unnamed {
            self.unname(parent);
        }
        self.claims.retire_through(floor);
        self.certificate_jobs.retain(|job| retained(&job.view()));
        for views in [
            &mut self.forwardable_nullifications,
            &mut self.forwardable_vqcs,
            &mut self.ready_certificate_views,
        ] {
            views.extract_if(..=floor, |_| true).for_each(drop);
        }
        drain_prefix(&mut self.forward_scans, |view| !retained(view)).for_each(drop);
        if self
            .certificate_scan
            .as_ref()
            .is_some_and(|scan| !retained(&scan.view))
        {
            self.certificate_scan = None;
        }

        // The view state issues only nullification recoveries and V-QC aggregations.
        self.capabilities.retain(|capability| match capability {
            Capability::Crypto(CryptoJob::RecoverNullification(job)) => retained(&job.view),
            Capability::Crypto(CryptoJob::AggregateVqc(job)) => retained(&job.leader().view()),
            _ => true,
        });
    }

    /// Retains forwarding facts for live views and retained proposal parents.
    ///
    /// A proposal may omit a parent V-QC this node already forwarded, so a forwarded V-QC stays
    /// recorded while its parent is retained. Retire parents first so the facts below the floor
    /// stay bounded by the retained parents.
    pub(crate) fn retire_forwarded_through(&mut self, floor: View) {
        self.forwarded_vqcs
            .extract_if(..=floor, |_, id| !self.parents.contains_key(id))
            .for_each(drop);
        self.forwarded_nullifications
            .extract_if(..=floor, |_| true)
            .for_each(drop);
    }

    /// Counts one more leader block that names the V-QC `parent`.
    pub(crate) fn name(&mut self, parent: CertificateId<D>) {
        *self.named.entry(parent).or_default() += 1;
    }

    /// Counts one leader block less that names the V-QC `parent`.
    pub(crate) fn unname(&mut self, parent: CertificateId<D>) {
        let Entry::Occupied(mut named) = self.named.entry(parent) else {
            debug_assert!(false, "a dropped leader block must have been counted");
            return;
        };
        *named.get_mut() -= 1;
        if *named.get() == 0 {
            named.remove();
            if let Some(record) = self.parents.get(&parent) {
                self.changed_parents.insert(record.view);
            }
        }
    }

    /// Returns whether a leader block names the V-QC `id` as its parent, or a reported leader waits
    /// for it to open its history.
    pub(crate) fn named(&self, id: &CertificateId<D>) -> bool {
        self.named.contains_key(id) || self.history.awaits(id)
    }

    /// Takes a view whose V-QCs changed since [`Self::bound_parents`] last saw it.
    pub(crate) fn take_changed_parents(&mut self) -> Option<View> {
        self.changed_parents.pop_first()
    }

    /// Bounds the V-QCs of `view` after one joined it or lost its last reader.
    ///
    /// A live view keeps what fits until the next retirement, so a proposal that arrives just after
    /// its parent still finds it. The common case, a view within its bound, costs two lookups.
    pub(crate) fn bound_parents(
        &mut self,
        view: View,
        floor: View,
        read: impl Fn(&CertificateId<D>) -> bool,
    ) -> Vec<CertificateId<D>> {
        let held = self.parents_by_view.get(&view).map_or(0, Vec::len);
        let collects = view > self.retired_transitions || self.anchors(view, floor);
        if collects && held <= self.config.participants() {
            return Vec::new();
        }
        self.drop_unread_parents(view..=view, |_, _| collects, read)
    }

    /// Returns whether `view` still collects V-QCs that nothing names yet.
    ///
    /// The next proposals build on a view that [`Self::anchors`] them, or on a later live view. A
    /// live view below the floor still has its first V-QC to forward.
    fn collects_parents(&self, view: View, floor: View) -> bool {
        let live = view > self.retired_transitions;
        let forwards = !self.vqc_forwarded(view)
            && self
                .entry(view)
                .is_some_and(|entry| !entry.vqc.records.is_empty());
        self.anchors(view, floor) || live && (view > floor || forwards)
    }

    /// Returns whether the next proposal can build on a V-QC of `view` even if the view is retired:
    /// it is the parent `floor` or lies just below the nullified run.
    fn anchors(&self, view: View, floor: View) -> bool {
        view == floor || view.next() == self.nullified.reach()
    }

    /// Drops the V-QCs in `range` that nothing reads, with their records, and returns their
    /// identifiers in ascending order.
    ///
    /// `read` and the leader blocks that name them keep V-QCs. A view that still
    /// `collects` V-QCs also keeps up to one per validator, since each forwards at most one. Beyond
    /// that the oldest goes, but never the one this node forwards next.
    fn drop_unread_parents(
        &mut self,
        range: impl RangeBounds<View>,
        collects: impl Fn(&Self, View) -> bool,
        read: impl Fn(&CertificateId<D>) -> bool,
    ) -> Vec<CertificateId<D>> {
        let mut dropped = Vec::new();
        for (view, ids) in self.parents_by_view.range(range) {
            if view.is_zero() {
                continue;
            }
            let unread = |id: &CertificateId<D>| !self.named(id) && !read(id);
            if !collects(self, *view) {
                dropped.extend(ids.iter().filter(|id| unread(id)).map(|id| (*view, *id)));
                continue;
            }
            let held = ids.iter().filter(|id| unread(id)).count();
            let surplus = held.saturating_sub(self.config.participants());
            let Some(entry) = self.entry(*view) else {
                // A retired view has no records to order its V-QCs by.
                dropped.extend(
                    ids.iter()
                        .filter(|id| unread(id))
                        .take(surplus)
                        .map(|id| (*view, *id)),
                );
                continue;
            };
            dropped.extend(
                entry
                    .vqc
                    .records
                    .iter()
                    .skip(usize::from(!self.vqc_forwarded(*view)))
                    .map(|((id, _), _)| (*view, id))
                    .filter(|(_, id)| unread(id))
                    .take(surplus),
            );
        }
        for (view, id) in &dropped {
            self.drop_parent(*view, *id);
        }
        let mut dropped = dropped.into_iter().map(|(_, id)| id).collect::<Vec<_>>();
        dropped.sort_unstable();
        dropped
    }

    /// Returns whether the V-QC `id` is retained as a proposal parent.
    pub(crate) fn holds_parent(&self, id: &CertificateId<D>) -> bool {
        self.parents.contains_key(id)
    }

    /// Returns the views proven nullified.
    pub(crate) const fn nullified(&self) -> &NullifiedViews {
        &self.nullified
    }

    /// Moves to the view `current` with `nullified` known.
    pub(crate) fn observe_nullified(&mut self, nullified: NullifiedViews, current: View) {
        self.nullified = nullified;
        self.current = current;
        self.extend_nullified();
    }

    /// Extends the current run down over the views with a recorded nullification.
    fn extend_nullified(&mut self) {
        while self
            .nullified
            .reach()
            .previous()
            .is_some_and(|below| self.nullification_recorded(below))
        {
            self.nullified.extend();
        }
    }

    /// Installs the local view choices of a restored snapshot.
    pub(crate) fn restore_slots(&mut self, slots: BTreeMap<View, ViewSlotSnapshot<S, D>>) {
        for entry in self.views.values_mut() {
            entry.slot = ViewSlotSnapshot::default();
        }
        for (view, slot) in slots {
            self.entry_mut(view).slot = slot;
        }
    }

    /// Records that a durable transition left every view in `views`.
    pub(crate) fn observe_exits(&mut self, views: Range<View>) {
        for view in views.start.get()..views.end.get() {
            self.slot_mut(View::new(view)).observe_exit();
        }
    }

    /// Returns whether a V-QC for `view` was forwarded.
    pub(super) fn vqc_forwarded(&self, view: View) -> bool {
        self.forwarded_vqcs.contains_key(&view)
    }

    /// Returns whether a nullification for `view` was forwarded.
    pub(super) fn nullification_forwarded(&self, view: View) -> bool {
        self.forwarded_nullifications.contains(&view)
    }

    /// Records the view slot an unverified `artifact` claims, so records from later cohorts wait
    /// for its verdict.
    pub(crate) fn claim(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Artifact<S, D>,
    ) {
        let Some(claim) = Claim::for_artifact(artifact) else {
            return;
        };
        self.claims.insert(claim, id, observation);
        self.refresh_view(claim.view);
    }

    /// Releases the claim of an artifact that failed verification, and re-settles its signer's
    /// view message.
    pub(crate) fn reject(&mut self, id: ArtifactId<D>, artifact: &Artifact<S, D>) {
        let Some(claim) = Claim::for_artifact(artifact) else {
            return;
        };
        self.claims.remove(claim, id);
        if let ClaimKind::ViewMessage(participant) = claim.kind {
            let view = claim.view;
            self.remove_message(id, view, participant);
            self.settle_message(view, participant);
            if self.has_voted(view) {
                self.rebuild_post_vote_evidence(view);
            }
        }
        self.refresh_view(claim.view);
    }

    /// Drops every record of the verified `artifact`, whose cache entry is gone.
    pub(crate) fn discard(&mut self, id: ArtifactId<D>, artifact: &Arc<Artifact<S, D>>) {
        let Some(view) = artifact.view() else {
            return;
        };
        if matches!(artifact.as_ref(), Artifact::Vqc(_)) {
            self.drop_parent(view, id.certificate());
        }
        let Some(entry) = self.views.get_mut(&view) else {
            return;
        };
        let parent = entry.discard(id, artifact);
        if entry.is_empty() {
            self.views.remove(&view);
        }
        self.refresh_view(view);
        if let Some(parent) = parent {
            self.unname(parent);
        }
    }

    /// Records a verified artifact and releases its claim.
    ///
    /// A retired view keeps no records. Its V-QC can still be a proposal's parent, and its
    /// nullification can still let a proposal skip it.
    pub(crate) fn observe<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Arc<Artifact<S, D>>,
        validated_vqc: Option<ValidatedVqc<D>>,
    ) -> Result<(), ViewError> {
        let claim = Claim::for_artifact(artifact);
        if let Some(claim) = claim {
            self.claims.remove(claim, id);
        }
        if artifact
            .view()
            .is_some_and(|view| view <= self.retired_transitions)
        {
            match artifact.as_ref() {
                Artifact::Vqc(_) => {
                    self.retain_vqc::<H>(artifact, validated_vqc)?;
                }
                Artifact::Nullification(certificate)
                    if certificate.view().next() == self.nullified.reach() =>
                {
                    self.nullified.extend();
                    self.extend_nullified();
                }
                _ => {}
            }
            return Ok(());
        }
        if let Some(block) = Held::<LeaderBlockKind, S, D>::try_new(artifact) {
            self.observe_proposal::<H>(id, observation, block);
        } else if let Some(message) = Held::<ViewMessageKind, S, D>::try_new(artifact) {
            let (view, signer) = message.author();
            self.observe_message(id, observation, message);
            self.settle_message(view, signer);
        } else if let Some(share) = Held::<NullifyKind, S, D>::try_new(artifact) {
            self.observe_nullify(observation, share);
        } else if let Some(certificate) = Held::<NullificationKind, S, D>::try_new(artifact) {
            self.observe_nullification(id, observation, certificate);
            self.extend_nullified();
        } else if let Some(certificate) = Held::<VqcKind, S, D>::try_new(artifact) {
            self.observe_vqc::<H>(id, observation, certificate, validated_vqc)?;
        }
        if let Some(claim) = claim {
            self.refresh_view(claim.view);
        }
        Ok(())
    }

    /// Applies a durably reserved signing request to the slot of its view.
    pub(crate) fn observe_sign_request(
        &mut self,
        request: &SignRequest<S, D>,
    ) -> Result<(), ViewError> {
        if matches!(request, SignRequest::DaVote(_))
            && matches!(
                self.regular_sign_pass,
                Some(RegularSignPass::Proposal { .. })
            )
        {
            self.regular_sign_pass = None;
        }
        let Some(view) = request.consensus_view() else {
            return Ok(());
        };
        self.slot_mut(view).observe_request(request)?;
        if matches!(request, SignRequest::Vote(_)) {
            self.rebuild_post_vote_evidence(view);
        }
        Ok(())
    }

    /// Applies a durably retained artifact. This node's own signed artifacts update its slot, and
    /// a locally assembled certificate refreshes its view.
    pub(crate) fn observe_durable_artifact(
        &mut self,
        artifact: &Artifact<S, D>,
    ) -> Result<(), ViewError> {
        match artifact {
            Artifact::LeaderBlock(_)
            | Artifact::Vote(_)
            | Artifact::NoVote(_)
            | Artifact::Nullify(_) => {
                let (Some(view), Some(signer)) = (artifact.view(), artifact.signer()) else {
                    return Ok(());
                };
                if self.me != Some(signer) {
                    return Ok(());
                }
                self.slot_mut(view).observe_artifact(artifact)?;
                if matches!(artifact, Artifact::Vote(_)) {
                    self.rebuild_post_vote_evidence(view);
                }
                Ok(())
            }
            Artifact::Nullification(certificate) => {
                self.entry_mut(certificate.view()).nullification.assembled = true;
                self.refresh_view(certificate.view());
                Ok(())
            }
            Artifact::Vqc(certificate) => {
                self.refresh_view(certificate.view());
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Records that a V-QC or nullification was forwarded.
    pub(crate) fn observe_forwarded<H: Hasher<Digest = D>>(&mut self, artifact: &Artifact<S, D>) {
        let view = match artifact {
            Artifact::Vqc(certificate) => {
                self.forwarded_vqcs
                    .insert(certificate.view(), certificate.id::<H>());
                certificate.view()
            }
            Artifact::Nullification(certificate) => {
                self.forwarded_nullifications.insert(certificate.view());
                self.extend_nullified();
                certificate.view()
            }
            _ => return,
        };
        self.refresh_view(view);
    }

    /// Returns how many verified certificates and signed messages the view records and the parent
    /// map hold.
    pub(crate) fn retained_records(&self) -> usize {
        let records = self.views.values().map(|entry| {
            entry.proposals.len()
                + entry
                    .messages
                    .values()
                    .map(ObservedList::len)
                    .sum::<usize>()
                + entry.nullifies.len()
                + entry.vqc.records.len()
                + usize::from(entry.nullification.records.is_some())
        });
        records.sum::<usize>() + self.parents.len()
    }
}

#[cfg(test)]
impl<S: Scheme, D: Digest> ViewState<S, D> {
    /// Returns the number of assembled V-QC transcripts retained.
    pub(crate) fn retained_vqc_transcripts(&self) -> usize {
        self.views
            .values()
            .map(|entry| entry.vqc.assembled.len())
            .sum()
    }

    /// Returns every retained exited view.
    pub(crate) fn retained_exits(&self) -> Vec<View> {
        self.views
            .iter()
            .filter(|(_, entry)| entry.slot.exited())
            .map(|(view, _)| *view)
            .collect()
    }

    /// Returns the number of views with a forwarded V-QC.
    pub(crate) fn retained_forwarded_vqcs(&self) -> usize {
        self.forwarded_vqcs.len()
    }

    /// Returns the views that hold records.
    pub(crate) fn recorded_views(&self) -> Vec<View> {
        self.views.keys().copied().collect()
    }

    /// Returns the number of retained proposal parents.
    pub(crate) fn retained_parents(&self) -> usize {
        self.parents.len()
    }

    /// Reports whether a certificate assembly is marked in flight for the view.
    pub(crate) fn certificate_pending(&self, view: View) -> bool {
        self.entry(view).is_some_and(|entry| {
            entry.vqc.pending.is_some() || entry.nullification.pending.is_some()
        })
    }

    /// Reports whether the view re-derived as ready for certificate work.
    pub(crate) fn certificate_ready(&self, view: View) -> bool {
        self.ready_certificate_views.contains(&view)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Artifact, ArtifactId, Claim, ClaimIndex, ClaimKind, Held, Observation, Participant, View,
        ViewState,
    };
    use crate::multimmit::machine::{
        testing::fixtures::Harness,
        tests::fixtures::{leader, view_vote},
    };
    use commonware_cryptography::{Hasher, Sha256};
    use std::{collections::BTreeMap, sync::Arc};

    fn claim_kinds() -> [ClaimKind; 7] {
        [
            ClaimKind::Proposal,
            ClaimKind::ViewMessage(Participant::new(0)),
            ClaimKind::ViewMessage(Participant::new(u32::MAX)),
            ClaimKind::Nullify(Participant::new(0)),
            ClaimKind::Nullify(Participant::new(u32::MAX)),
            ClaimKind::Nullification,
            ClaimKind::Vqc,
        ]
    }

    #[test]
    fn retirement_preserves_message_and_claim_indices() {
        let insert_claims = |claims: &mut ClaimIndex<_>, view: View| {
            for kind in claim_kinds() {
                for cohort in [7u64, 9] {
                    let id = ArtifactId::new(Sha256::hash(&[&cohort.to_le_bytes()]));
                    claims.insert(Claim::new(view, kind), id, Observation::new(cohort, 0));
                }
            }
        };

        // Record each signer's vote twice in views one to three, and claim every kind in each.
        let (machine, _) = Harness::observer().participants(6).start();
        let mut views = ViewState::new::<Sha256>(machine.profile());
        for view in [1, 2, 3] {
            let block = leader(&machine, view);
            for signer in [0, 1] {
                let artifact = Arc::new(Artifact::Vote(view_vote(&machine, &block, signer)));
                let id = artifact.id::<Sha256>();
                let message = Held::try_new(&artifact).expect("a vote must be a view message");
                views.observe_message(id, Observation::new(9, signer), message.clone());
                views.observe_message(id, Observation::new(7, signer), message);
            }
            insert_claims(&mut views.claims, View::new(view));
        }
        let mut expected_messages = views
            .views
            .iter()
            .flat_map(|(view, entry)| {
                entry.messages.iter().flat_map(move |(signer, records)| {
                    records.iter().map(move |(id, _)| (id, (*view, *signer)))
                })
            })
            .collect::<BTreeMap<_, _>>();

        // Retire through repeated, lower and maximal floors. Only entries above the highest
        // floor so far survive, and each keeps its earliest cohort.
        let mut retired = View::zero();
        for floor in [0, 1, 1, 0, 2, u64::MAX] {
            let floor = View::new(floor);
            views.retire_transitions_through(floor);
            retired = retired.max(floor);
            expected_messages.retain(|_, (view, _)| *view > floor);
            let mut expected_claims = ClaimIndex::default();
            for view in [1, 2, 3]
                .map(View::new)
                .into_iter()
                .filter(|view| *view > retired)
            {
                insert_claims(&mut expected_claims, view);
            }
            assert_eq!(views.claims, expected_claims);
            for view in [1, 2, 3].map(View::new) {
                let expected = (view > retired).then_some(7);
                for kind in claim_kinds() {
                    assert_eq!(views.claims.first_cohort(Claim::new(view, kind)), expected);
                }
                assert_eq!(views.claims.first_message_cohort(view), expected);
                assert_eq!(views.claims.first_nullify_cohort(view), expected);
            }
            let locations = views
                .views
                .iter()
                .flat_map(|(view, entry)| {
                    entry.messages.iter().flat_map(move |(signer, records)| {
                        records.iter().map(move |(id, record)| {
                            // The earlier of the two observations is retained.
                            assert_eq!(record.observation.cohort(), 7);
                            (id, (*view, *signer))
                        })
                    })
                })
                .collect::<BTreeMap<_, _>>();
            assert_eq!(locations, expected_messages);
        }
    }
}
