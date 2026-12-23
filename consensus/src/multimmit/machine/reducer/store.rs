//! The retained artifact store and the indexes admission and retirement keep over it.

use crate::{
    multimmit::{
        config::VERIFIED_BLOCKS_PER_HEIGHT,
        machine::{
            artifact::Dependency,
            durability::Cursor,
            util::remove_indexed,
            verification::{Observation, VerificationTicket},
        },
        scheme::Scheme,
        types::{Artifact, ArtifactId, BlockRef, ChainId, DaVote, TransactionBlockHeader},
    },
    types::{Attributable as _, Height, Participant, View},
};
use commonware_cryptography::Digest;
use core::ops::Bound;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    sync::Arc,
};

/// Admission progress of one retained artifact.
#[derive(Clone, Debug)]
pub(crate) enum ArtifactState<D: Digest> {
    /// Awaiting the verification verdict for this ticket.
    Pending(VerificationTicket<D>),
    /// Authenticated, but waiting for a missing dependency to become available.
    Waiting(Dependency<D>),
    /// Authenticated with every dependency available, and observed by the protocol partitions.
    Ready,
    /// Locally created and not yet placed in [`Self::Ready`] or [`Self::Waiting`].
    Dropped,
}

/// One artifact in the machine's store, with the indexes and flags admission maintains for it.
#[derive(Clone, Debug)]
pub(crate) struct ArtifactEntry<S: Scheme, D: Digest> {
    /// The artifact.
    pub(crate) artifact: Arc<Artifact<S, D>>,
    /// The dependencies this artifact provides to waiting artifacts.
    pub(crate) provisions: Arc<[Dependency<D>]>,
    /// The earliest observation of this artifact. It orders the artifact against its peers.
    pub(crate) observation: Observation,
    /// The artifact's admission progress.
    pub(crate) state: ArtifactState<D>,
    /// For a local artifact, the journal cursor its reports wait for. That cursor records the
    /// covering signature or producer certificate, so reports wait for it even after a delayed
    /// promotion. A local artifact survives rejected dependencies.
    pub(crate) local_exposure: Option<Cursor>,
    /// Set while the artifact's view is above the current view and it sits in the future index.
    pub(crate) future: bool,
    /// Set once the view state observed the artifact, so promotion does not observe it again.
    pub(crate) view_observed: bool,
}

impl<S: Scheme, D: Digest> ArtifactEntry<S, D> {
    /// Returns the signer whose share of early slots the artifact takes.
    ///
    /// A verified message from a peer is early while it waits on a dependency or belongs to a
    /// future view. An unverified one takes no share, because anyone can forge its signer.
    fn early(&self) -> Option<Participant> {
        let held = match self.state {
            ArtifactState::Waiting(_) => true,
            ArtifactState::Ready => self.future,
            ArtifactState::Pending(_) | ArtifactState::Dropped => false,
        };
        (held && self.local_exposure.is_none())
            .then(|| self.artifact.signer())
            .flatten()
    }
}

/// Where an artifact entering the store sits against the retention floors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum FloorPosition {
    /// Above every floor. The sweep of its view or height reaches it once that view or height
    /// retires.
    Above,
    /// At or below a floor whose sweep already passed, so it queues for the next retirement pass.
    Retired,
}

/// A chain position and the signer of one data-availability vote at it.
pub(crate) type VoteSlotKey = (ChainId, Height, Participant);

/// Returns the slot `vote` takes: its chain position and signer.
pub(crate) fn vote_slot_key<S: Scheme, D: Digest>(vote: &DaVote<S, D>) -> VoteSlotKey {
    (vote.header().chain(), vote.header().height(), vote.signer())
}

/// A signer's first retained data-availability vote at one chain position, and one that names
/// another header. An honest signer votes for one header, so two suffice as evidence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct VoteSlot<D: Digest> {
    pub(crate) first: ArtifactId<D>,
    pub(crate) conflicting: Option<ArtifactId<D>>,
}

/// The verified producer blocks retained at one chain position, in verification order.
pub(crate) type VerifiedBlocks<D> = [Option<ArtifactId<D>>; VERIFIED_BLOCKS_PER_HEIGHT];

/// Retained artifacts with the indexes admission and retirement keep over them.
pub(crate) struct ArtifactStore<S: Scheme, D: Digest> {
    /// Retained artifacts by identifier.
    pub(in crate::multimmit::machine) artifacts: BTreeMap<ArtifactId<D>, ArtifactEntry<S, D>>,
    /// Retained view-scoped artifacts by view, so retirement visits only the views it retires.
    pub(in crate::multimmit::machine) by_view: BTreeMap<View, BTreeSet<ArtifactId<D>>>,
    /// Retained chain artifacts by chain and height, so retirement visits only heights at or
    /// below a chain's retention floor.
    pub(in crate::multimmit::machine) by_position:
        BTreeMap<(ChainId, Height), BTreeSet<ArtifactId<D>>>,
    /// Highest view whose retained artifacts retirement has already examined.
    ///
    /// Views at or below it are swept exactly once when they retire. An artifact that stays
    /// retained past that sweep is examined again only when its own state changes.
    pub(in crate::multimmit::machine) swept_view: Option<View>,
    /// Per-chain highest height whose retained artifacts retirement has already examined.
    pub(in crate::multimmit::machine) swept_floors: Vec<Option<Height>>,
    /// Retained artifacts whose state changed in a way that may make them retirable.
    pub(in crate::multimmit::machine) retirement_pending: Vec<ArtifactId<D>>,
    /// Retained artifacts above the current view, by view.
    pub(in crate::multimmit::machine) future: BTreeSet<(View, ArtifactId<D>)>,
    /// Verified messages from peers that cannot act yet, by signer. It bounds how many one signer
    /// holds, so a faulty signer competes only with itself.
    pub(in crate::multimmit::machine) early: BTreeMap<Participant, BTreeSet<(View, ArtifactId<D>)>>,
    /// Verified producer blocks by chain position. It bounds the forks retained at one height.
    pub(in crate::multimmit::machine) verified_blocks:
        BTreeMap<(ChainId, Height), VerifiedBlocks<D>>,
    /// The data-availability votes from peers each signer holds at a chain position.
    pub(in crate::multimmit::machine) vote_slots: BTreeMap<VoteSlotKey, VoteSlot<D>>,
    /// Artifacts promoted to [`ArtifactState::Ready`] since the last drain, in promotion order.
    ///
    /// Admission telemetry needs the set of newly ready artifacts. Tracking promotions as they
    /// happen spares every step and poll a scan of the whole retained map. Steps and polls both
    /// drain these entries, so a promotion is never reported twice.
    pub(in crate::multimmit::machine) newly_ready: Vec<(Observation, ArtifactId<D>)>,
    /// Reused canonical encoding buffer for machine-validated local artifacts.
    pub(in crate::multimmit::machine) id_scratch: Vec<u8>,
    /// The input cohort the next observation belongs to.
    pub(in crate::multimmit::machine) next_cohort: u64,
}

impl<S: Scheme, D: Digest> ArtifactStore<S, D> {
    pub(super) const fn new() -> Self {
        Self {
            artifacts: BTreeMap::new(),
            by_view: BTreeMap::new(),
            by_position: BTreeMap::new(),
            swept_view: None,
            swept_floors: Vec::new(),
            retirement_pending: Vec::new(),
            future: BTreeSet::new(),
            early: BTreeMap::new(),
            verified_blocks: BTreeMap::new(),
            vote_slots: BTreeMap::new(),
            newly_ready: Vec::new(),
            id_scratch: Vec::new(),
            next_cohort: 0,
        }
    }

    /// Retains `entry` under `id` and records it in the retirement and future indices.
    ///
    /// An artifact at a [`FloorPosition::Retired`] position missed the sweep of its view or
    /// height, so it is queued for the next retirement pass.
    pub(super) fn insert(
        &mut self,
        id: ArtifactId<D>,
        entry: ArtifactEntry<S, D>,
        position: FloorPosition,
    ) {
        let view = entry.artifact.view();
        if let Some(view) = view {
            self.by_view.entry(view).or_default().insert(id);
        }
        if let Some(position) = entry.artifact.chain_position() {
            self.by_position.entry(position).or_default().insert(id);
        }
        if position == FloorPosition::Retired {
            self.retirement_pending.push(id);
        }
        if entry.future {
            let view = view.expect("a future artifact must have a view");
            self.future.insert((view, id));
        }
        self.artifacts.insert(id, entry);
    }

    /// Removes the artifact retained under `id` from the store and its retirement, future, and
    /// chain position indices.
    pub(super) fn remove(&mut self, id: ArtifactId<D>) -> Option<ArtifactEntry<S, D>> {
        let entry = self.artifacts.remove(&id)?;
        let view = entry.artifact.view();
        if let Some(view) = view {
            remove_indexed(&mut self.by_view, &view, &id);
        }
        if let Some(position) = entry.artifact.chain_position() {
            remove_indexed(&mut self.by_position, &position, &id);
        }
        match entry.artifact.as_ref() {
            Artifact::TransactionBlock(block) => {
                let position = (block.header().chain(), block.header().height());
                if let Some(blocks) = self.verified_blocks.get_mut(&position) {
                    for held in blocks.iter_mut().filter(|held| **held == Some(id)) {
                        *held = None;
                    }
                    if blocks.iter().all(Option::is_none) {
                        self.verified_blocks.remove(&position);
                    }
                }
            }
            Artifact::DaVote(vote) => {
                if let Entry::Occupied(mut slot) = self.vote_slots.entry(vote_slot_key(vote)) {
                    let VoteSlot { first, conflicting } = *slot.get();
                    if conflicting == Some(id) {
                        slot.get_mut().conflicting = None;
                    } else if first == id {
                        match conflicting {
                            Some(first) => {
                                slot.insert(VoteSlot {
                                    first,
                                    conflicting: None,
                                });
                            }
                            None => {
                                slot.remove();
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        if entry.future {
            let view = view.expect("a future artifact must have a view");
            self.future.remove(&(view, id));
        }
        if let Some((signer, view)) = entry.early().zip(view) {
            remove_indexed(&mut self.early, &signer, &(view, id));
        }
        Some(entry)
    }

    /// Changes the retained artifact `id` and keeps the early index in step.
    ///
    /// Every change to an entry's state, future mark or local exposure goes through here.
    pub(super) fn update<T>(
        &mut self,
        id: ArtifactId<D>,
        change: impl FnOnce(&mut ArtifactEntry<S, D>) -> T,
    ) -> T {
        let entry = self
            .artifacts
            .get_mut(&id)
            .expect("an updated artifact must be retained");
        let before = entry.early();
        let output = change(entry);
        let after = entry.early();
        if before != after
            && let Some(view) = entry.artifact.view()
        {
            if let Some(signer) = before {
                remove_indexed(&mut self.early, &signer, &(view, id));
            }
            if let Some(signer) = after {
                self.early.entry(signer).or_default().insert((view, id));
            }
        }
        output
    }

    /// Clears the future mark on every indexed artifact at or below `view` and returns them.
    pub(in crate::multimmit::machine) fn release_future(
        &mut self,
        view: View,
    ) -> Vec<ArtifactId<D>> {
        let mut released = Vec::new();
        while let Some((future, id)) = self.future.first().copied() {
            if future > view {
                break;
            }
            self.future.pop_first();
            self.update(id, |entry| entry.future = false);
            released.push(id);
        }
        released
    }

    /// Returns the early artifact `signer` loses once it holds more than `limit` in `current`.
    ///
    /// The oldest one from a view already left goes first, then the one farthest ahead, so the
    /// messages of the current view stay longest.
    pub(super) fn surplus_early(
        &self,
        signer: Participant,
        current: View,
        limit: usize,
    ) -> Option<ArtifactId<D>> {
        let held = self.early.get(&signer).filter(|held| held.len() > limit)?;
        held.first()
            .filter(|(view, _)| *view < current)
            .or_else(|| held.last())
            .map(|(_, id)| *id)
    }

    /// Returns whether `signer`, holding `limit` early artifacts, would lose `arriving` first if it
    /// became one more, by the order of [`Self::surplus_early`].
    pub(super) fn exceeds_share(
        &self,
        signer: Participant,
        current: View,
        limit: usize,
        arriving: (View, ArtifactId<D>),
    ) -> bool {
        let Some(held) = self.early.get(&signer).filter(|held| held.len() >= limit) else {
            return false;
        };
        let oldest = held.first().map_or(arriving, |first| arriving.min(*first));
        if oldest.0 < current {
            arriving == oldest
        } else {
            held.last() < Some(&arriving)
        }
    }

    /// Records the verified producer block `id` at `position`.
    pub(super) fn note_verified_block(&mut self, position: (ChainId, Height), id: ArtifactId<D>) {
        let blocks = self
            .verified_blocks
            .entry(position)
            .or_insert([None; VERIFIED_BLOCKS_PER_HEIGHT]);
        let free = blocks.iter_mut().find(|held| held.is_none());
        debug_assert!(
            free.is_some(),
            "a verified block must fit the per-position bound"
        );
        if let Some(free) = free {
            *free = Some(id);
        }
    }

    /// Returns whether `position` already retains the most verified producer blocks.
    pub(super) fn verified_blocks_full(&self, position: (ChainId, Height)) -> bool {
        self.verified_blocks
            .get(&position)
            .is_some_and(|blocks| blocks.iter().all(Option::is_some))
    }

    /// Returns whether a retained verified producer block carries `header`.
    pub(super) fn holds_verified_header(&self, header: &TransactionBlockHeader<D>) -> bool {
        self.verified_blocks
            .get(&(header.chain(), header.height()))
            .into_iter()
            .flatten()
            .flatten()
            .any(|id| {
                self.artifacts.get(id).is_some_and(|entry| {
                    matches!(entry.artifact.as_ref(), Artifact::TransactionBlock(block)
                        if block.header() == header)
                })
            })
    }

    /// Returns the retained vote in `vote`'s slot that names another header, and whether the slot
    /// has room for `vote`.
    ///
    /// `late` votes, at or below the certified tip, may add one conflicting header as evidence.
    pub(super) fn vote_slot(
        &self,
        vote: &DaVote<S, D>,
        late: bool,
    ) -> (Option<&Arc<Artifact<S, D>>>, bool) {
        let Some(slot) = self.vote_slots.get(&vote_slot_key(vote)) else {
            return (None, true);
        };
        let conflicting = [Some(slot.first), slot.conflicting]
            .into_iter()
            .flatten()
            .filter_map(|id| self.artifacts.get(&id))
            .map(|entry| &entry.artifact)
            .find(|held| {
                matches!(held.as_ref(), Artifact::DaVote(held) if held.header() != vote.header())
            });
        let free = late && slot.conflicting.is_none() && conflicting.is_some();
        (conflicting, free)
    }

    /// Records `id` in the vote slot `key`, which must have room.
    pub(super) fn claim_vote_slot(&mut self, key: VoteSlotKey, id: ArtifactId<D>) {
        match self.vote_slots.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(VoteSlot {
                    first: id,
                    conflicting: None,
                });
            }
            Entry::Occupied(mut slot) => {
                let previous = slot.get_mut().conflicting.replace(id);
                debug_assert!(previous.is_none(), "a vote slot must be free when claimed");
            }
        }
    }

    /// Appends the retained artifacts of every view at or below `retired` not swept before.
    pub(super) fn sweep_retired_views(
        &mut self,
        retired: View,
        candidates: &mut Vec<ArtifactId<D>>,
    ) {
        if self.swept_view.is_some_and(|swept| swept >= retired) {
            return;
        }
        let lower = self.swept_view.map_or(Bound::Unbounded, Bound::Excluded);
        candidates.extend(
            self.by_view
                .range((lower, Bound::Included(retired)))
                .flat_map(|(_, ids)| ids.iter().copied()),
        );
        self.swept_view = Some(retired);
    }

    /// Appends the retained artifacts of every chain height at or below its certified tip in
    /// `tips` not swept before.
    pub(in crate::multimmit::machine) fn sweep_retired_floors(
        &mut self,
        tips: &[BlockRef<D>],
        candidates: &mut Vec<ArtifactId<D>>,
    ) {
        self.swept_floors.resize(tips.len(), None);
        for (tip, swept) in tips.iter().zip(self.swept_floors.iter_mut()) {
            let floor = tip.height();
            if swept.is_some_and(|swept| swept >= floor) {
                continue;
            }
            let chain = tip.chain();
            let lower = swept.map_or(Bound::Included((chain, Height::zero())), |swept| {
                Bound::Excluded((chain, swept))
            });
            candidates.extend(
                self.by_position
                    .range((lower, Bound::Included((chain, floor))))
                    .flat_map(|(_, ids)| ids.iter().copied()),
            );
            *swept = Some(floor);
        }
    }
}
