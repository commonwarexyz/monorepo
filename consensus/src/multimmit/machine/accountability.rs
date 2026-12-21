//! Identifies faulty participants from conflicting verified claims.
//!
//! Each faulty participant is reported once through
//! [`Capability::Quarantine`](super::Capability::Quarantine). The voter executes it by blocking the
//! participant at the network layer.

use super::util::retire_prefix;
use crate::{
    Viewable as _,
    multimmit::{
        algebra::CertificateDerivations,
        scheme::Scheme,
        types::{Artifact, BlockRef, ChainId, TransactionBlockHeader, VoteBody},
    },
    types::{Attributable as _, Height, Participant, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The first authenticated claims of one signer in one view.
#[derive(Clone, Debug)]
struct ViewClaims<D: Digest> {
    /// The digest of the leader block the signer proposed.
    leader: Option<D>,
    /// The vote body the signer signed.
    vote: Option<VoteBody<D>>,
    /// Whether the signer signed a no-vote.
    novote: bool,
}

impl<D: Digest> Default for ViewClaims<D> {
    fn default() -> Self {
        Self {
            leader: None,
            vote: None,
            novote: false,
        }
    }
}

type Slot = (ChainId, Height);

/// Retain the first verified header in each producer slot. A sequence number
/// distinguishes a reinserted slot from stale entries in the eviction queue.
struct ProducerEvidence<D: Digest> {
    headers: BTreeMap<Slot, (TransactionBlockHeader<D>, u64)>,
    order: VecDeque<(Slot, u64)>,
    next_seq: u64,
    // First height on each chain that may still contain evidence.
    floors: Vec<Height>,
    capacity: usize,
}

impl<D: Digest> ProducerEvidence<D> {
    const fn new(capacity: usize) -> Self {
        Self {
            headers: BTreeMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
            floors: Vec::new(),
            capacity,
        }
    }

    /// Compare before eviction so even the oldest retained neighbor counts.
    /// The caller attributes a conflict to the authenticated producer.
    fn observe<H: Hasher<Digest = D>>(&mut self, header: &TransactionBlockHeader<D>) -> bool {
        let chain = header.chain();
        let height = header.height();
        let slot = (chain, height);
        let prior = self.headers.get(&slot);
        let conflict = prior.is_some_and(|(prior, _)| prior != header)
            || height
                .previous()
                .and_then(|previous| self.headers.get(&(chain, previous)))
                .is_some_and(|(parent, _)| parent.digest::<H>() != header.parent())
            || height
                .get()
                .checked_add(1)
                .and_then(|next| self.headers.get(&(chain, Height::new(next))))
                .is_some_and(|(child, _)| child.parent() != header.digest::<H>());

        if self.capacity > 0 && prior.is_none() {
            // Late evidence below a previous floor must be revisited on retirement.
            if let Some(floor) = self.floors.get_mut(chain.index()) {
                *floor = (*floor).min(height);
            }
            if self.headers.len() == self.capacity {
                self.evict_oldest();
            }
            let seq = self.next_seq;
            self.next_seq = seq.wrapping_add(1);
            self.headers.insert(slot, (header.clone(), seq));
            self.order.push_back((slot, seq));
        }
        conflict
    }

    fn evict_oldest(&mut self) {
        while let Some((slot, seq)) = self.order.pop_front() {
            if self
                .headers
                .get(&slot)
                .is_some_and(|(_, current)| *current == seq)
            {
                self.headers.remove(&slot);
                return;
            }
        }
        unreachable!("each retained header has a queue entry");
    }

    /// Keep the parent of each certified tip for checking conflicting extensions.
    fn retire(&mut self, floors: &[BlockRef<D>]) {
        for floor in floors {
            let chain = floor.chain();
            let first = floor.height().previous().unwrap_or_else(Height::zero);
            let idx = chain.index();
            if idx >= self.floors.len() {
                self.floors.resize(idx + 1, Height::zero());
            }
            if first <= self.floors[idx] {
                continue;
            }
            self.floors[idx] = first;
            self.headers
                .extract_if((chain, Height::zero())..(chain, first), |_, _| true)
                .for_each(drop);
        }
        // Amortize stale-entry compaction across retirements instead of rescanning on every tip.
        let compact_at = self.capacity.saturating_mul(2).max(64);
        if self.order.len() > compact_at {
            self.order.retain(|(slot, seq)| {
                self.headers
                    .get(slot)
                    .is_some_and(|(_, current)| *current == *seq)
            });
        }
    }
}

/// Bounded evidence retained only long enough to compare live authenticated claims.
///
/// Quarantine requires two claims by one participant that cannot both be honest. For one view,
/// these are two leader blocks, two votes, or a vote and a no-vote. For one producer chain, they
/// are two headers at one height or a header that does not extend its neighbor.
pub(super) struct AccountabilityState<D: Digest> {
    /// The first claims of each signer in each retained view.
    views: BTreeMap<(View, Participant), ViewClaims<D>>,
    producers: ProducerEvidence<D>,
    /// Participants already reported as faulty.
    faulted: BTreeSet<Participant>,
}

impl<D: Digest> AccountabilityState<D> {
    /// Creates empty state retaining at most `producer_capacity` producer headers.
    pub(super) const fn new(producer_capacity: usize) -> Self {
        Self {
            views: BTreeMap::new(),
            producers: ProducerEvidence::new(producer_capacity),
            faulted: BTreeSet::new(),
        }
    }

    /// Records one verified artifact and the votes in its verified transcript, and returns the
    /// participants they newly prove faulty.
    pub(super) fn observe<H: Hasher<Digest = D>, S: Scheme>(
        &mut self,
        artifact: &Artifact<S, D>,
        derivations: Option<&CertificateDerivations<S, D>>,
    ) -> Vec<Participant> {
        let mut proven = BTreeSet::new();
        match artifact {
            Artifact::TransactionBlock(block) => {
                if self.producers.observe::<H>(block.header()) {
                    proven.insert(block.signer());
                }
            }
            Artifact::LeaderBlock(block) => {
                let signer = block.signer();
                let digest = block.block().digest::<H>();
                let claims = self.views.entry((block.view(), signer)).or_default();
                if claims.leader.is_some_and(|prior| prior != digest) {
                    proven.insert(signer);
                }
                claims.leader.get_or_insert(digest);
            }
            Artifact::Vote(vote) => {
                self.observe_vote(vote.signer(), vote.body(), &mut proven);
            }
            Artifact::NoVote(novote) => {
                self.observe_novote(novote.signer(), novote.view(), &mut proven);
            }
            Artifact::Vqc(certificate) => {
                for signer in certificate.novoters().iter() {
                    self.observe_novote(signer, certificate.view(), &mut proven);
                }
            }
            Artifact::DaVote(_)
            | Artifact::DaCertificate(_)
            | Artifact::Nullify(_)
            | Artifact::Nullification(_)
            | Artifact::Lqc(_) => {}
        }
        if let Some(derivations) = derivations {
            for vote in derivations.votes() {
                self.observe_vote(vote.signer, &vote.body, &mut proven);
            }
        }
        proven
            .into_iter()
            .filter(|participant| self.faulted.insert(*participant))
            .collect()
    }

    /// Records a proven fault found elsewhere, such as two DA shares verified off-thread, and
    /// returns whether it is new.
    pub(super) fn record_fault(&mut self, participant: Participant) -> bool {
        self.faulted.insert(participant)
    }

    /// Drops view claims at or below `view` and producer headers more than one height below each
    /// chain's certified tip in `floors`.
    ///
    /// The header just below a tip is kept so a conflicting header at the tip's height can still
    /// be checked against the parent it must extend.
    pub(super) fn retire(&mut self, view: View, floors: &[BlockRef<D>]) {
        retire_prefix(&mut self.views, |(claim_view, _)| *claim_view <= view);
        self.producers.retire(floors);
    }

    fn observe_vote(
        &mut self,
        signer: Participant,
        body: &VoteBody<D>,
        proven: &mut BTreeSet<Participant>,
    ) {
        let claims = self.views.entry((body.view(), signer)).or_default();
        if claims.novote || claims.vote.as_ref().is_some_and(|prior| prior != body) {
            proven.insert(signer);
        }
        claims.vote.get_or_insert_with(|| body.clone());
    }

    fn observe_novote(
        &mut self,
        signer: Participant,
        view: View,
        proven: &mut BTreeSet<Participant>,
    ) {
        let claims = self.views.entry((view, signer)).or_default();
        if claims.vote.is_some() {
            proven.insert(signer);
        }
        claims.novote = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Epoch;
    use commonware_cryptography::{Sha256, sha256};

    #[test]
    fn late_header_survives_its_stale_eviction_entry() {
        let digest = Sha256::hash(&[b"parent"]);
        let header = |chain| {
            TransactionBlockHeader::new(
                Epoch::zero(),
                ChainId::new(chain),
                Height::new(1),
                digest,
                digest,
            )
            .unwrap()
        };
        let mut evidence = ProducerEvidence::new(2);
        let floor = [BlockRef::new(ChainId::new(0), Height::new(3), digest)];
        evidence.observe::<Sha256>(&header(0));
        evidence.observe::<Sha256>(&header(1));
        evidence.retire(&floor);
        evidence.observe::<Sha256>(&header(0));
        evidence.observe::<Sha256>(&header(2));
        let chains: Vec<_> = evidence
            .headers
            .keys()
            .map(|(chain, _)| chain.get())
            .collect();
        assert_eq!(chains, [0, 2]);
        evidence.retire(&floor);
        assert_eq!(evidence.headers.len(), 1);
        assert!(
            evidence
                .headers
                .contains_key(&(ChainId::new(2), Height::new(1)))
        );
    }

    #[test]
    fn retirement_preserves_live_claims_and_producer_order() {
        // Seed claims at views around the retirement view, and headers on three chains inserted
        // from the highest height down.
        let digest = Sha256::hash(&[b"claim"]);
        let mut state = AccountabilityState::<sha256::Digest>::new(usize::MAX);
        for view in [0, 1, 2, u64::MAX] {
            state.views.insert(
                (View::new(view), Participant::new(0)),
                ViewClaims::default(),
            );
        }
        let mut insertion_order = VecDeque::new();
        for height in (1..=7).rev() {
            for chain in 0..3 {
                let slot = (ChainId::new(chain), Height::new(height));
                let header =
                    TransactionBlockHeader::new(Epoch::zero(), slot.0, slot.1, digest, digest)
                        .unwrap();
                state.producers.observe::<Sha256>(&header);
                insertion_order.push_back(slot);
            }
        }
        let floors = [0, 3, 6].map(Height::new);
        let tips: Vec<_> = floors
            .iter()
            .enumerate()
            .map(|(chain, height)| BlockRef::new(ChainId::new(chain as u32), *height, digest))
            .collect();
        let expected: VecDeque<_> = insertion_order
            .into_iter()
            .filter(|(chain, height)| height.get() >= [0, 2, 5][chain.index()])
            .collect();
        for _ in 0..2 {
            state.retire(View::new(1), &tips);
            assert_eq!(
                state
                    .views
                    .keys()
                    .map(|(view, _)| view.get())
                    .collect::<Vec<_>>(),
                [2, u64::MAX]
            );
            let live_order: VecDeque<_> = state
                .producers
                .order
                .iter()
                .filter(|(slot, seq)| {
                    state
                        .producers
                        .headers
                        .get(slot)
                        .is_some_and(|(_, current)| *current == *seq)
                })
                .map(|(slot, _)| *slot)
                .collect();
            assert_eq!(live_order, expected);
            assert_eq!(
                state
                    .producers
                    .headers
                    .keys()
                    .copied()
                    .collect::<BTreeSet<_>>(),
                expected.iter().copied().collect()
            );
        }

        // A claim inserted at a retired view is dropped by the next retirement, and retiring at
        // the maximum view drops every claim.
        state
            .views
            .insert((View::zero(), Participant::new(0)), ViewClaims::default());
        state.retire(View::new(1), &tips);
        assert_eq!(state.views.len(), 2);
        state.retire(View::new(u64::MAX), &tips);
        assert!(state.views.is_empty());
    }
}
