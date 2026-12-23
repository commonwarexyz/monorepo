//! What each participant verifiably stated, and the faults conflicting statements prove.
//!
//! Signatures are randomized, so one statement has any number of valid encodings with distinct
//! identifiers. This ledger recognizes a statement by its meaning. It learns only from verified
//! artifacts, so a forged copy can neither stand in for an honest one nor block it.
//!
//! Each faulty participant is reported once through
//! [`Capability::Quarantine`](super::Capability::Quarantine). The voter executes it by blocking the
//! participant at the network layer.

use super::{
    artifact::{Dependency, leader_digest},
    util::retire_prefix,
};
use crate::{
    Viewable as _,
    multimmit::{
        algebra::CertificateDerivations,
        scheme::Scheme,
        types::{Artifact, ArtifactId, BlockRef, ChainId, TransactionBlockHeader, VoteBody},
    },
    types::{Attributable as _, Height, Participant, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// How a signed statement stands against what its signer already stated in the view.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Standing {
    /// No verified artifact of the signer carries this statement yet.
    New,
    /// A verified artifact already carries it.
    Repeat,
    /// The signer already made two other statements of its kind, which prove it faulty.
    Excess,
}

/// One verified statement.
#[derive(Clone, Debug)]
struct Statement<D: Digest, T> {
    value: T,
    /// The artifact whose own signature carries the statement.
    ///
    /// It is `None` while only a certificate vouches for the statement, because certificate
    /// assembly may still need the signer's own copy.
    carrier: Option<ArtifactId<D>>,
}

/// The first statement of one kind a signer made in a view, and the first that contradicts it.
///
/// An honest signer makes one. Two prove the signer faulty, so further ones are not kept.
#[derive(Clone, Debug)]
struct Statements<D: Digest, T>([Option<Statement<D, T>>; 2]);

impl<D: Digest, T> Default for Statements<D, T> {
    fn default() -> Self {
        Self([None, None])
    }
}

impl<D: Digest, T> Statements<D, T> {
    /// Returns where a signed copy of the statement `same` selects stands.
    fn standing(&self, same: impl Fn(&T) -> bool) -> Standing {
        match self.0.iter().flatten().find(|held| same(&held.value)) {
            Some(held) if held.carrier.is_some() => Standing::Repeat,
            Some(_) => Standing::New,
            None if self.0.iter().all(Option::is_some) => Standing::Excess,
            None => Standing::New,
        }
    }

    /// Records the statement `same` selects, carried by the artifact `carrier` when it has its own
    /// signature, and builds it with `make` only when it is not held yet.
    ///
    /// Returns where that copy stood and whether the statement contradicts another one.
    fn record(
        &mut self,
        same: impl Fn(&T) -> bool,
        make: impl FnOnce() -> T,
        carrier: Option<ArtifactId<D>>,
    ) -> (Standing, bool) {
        let standing = self.standing(&same);
        let conflict = self.0.iter().flatten().any(|held| !same(&held.value));
        if standing == Standing::New {
            if let Some(held) = self.0.iter_mut().flatten().find(|held| same(&held.value)) {
                held.carrier = carrier;
            } else if let Some(free) = self.0.iter_mut().find(|held| held.is_none()) {
                *free = Some(Statement {
                    value: make(),
                    carrier,
                });
            }
        }
        (standing, conflict)
    }

    /// Forgets that the artifact `id` carries its statement, so another copy is new again.
    fn release(&mut self, id: ArtifactId<D>) {
        for held in self.0.iter_mut().flatten() {
            if held.carrier == Some(id) {
                held.carrier = None;
            }
        }
    }
}

/// The verified statements of one signer in one view.
#[derive(Clone, Debug)]
struct ViewClaims<D: Digest> {
    /// The leader blocks the signer proposed, by digest.
    leaders: Statements<D, D>,
    /// The bodies the signer voted for, with `None` for an abstention.
    messages: Statements<D, Option<VoteBody<D>>>,
    /// The signer's nullify share. Every share of a view states the same thing.
    nullify: Statements<D, ()>,
}

impl<D: Digest> Default for ViewClaims<D> {
    fn default() -> Self {
        Self {
            leaders: Statements::default(),
            messages: Statements::default(),
            nullify: Statements::default(),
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

/// The verified statements of every participant, retained only while state still reads their view.
///
/// It decides whether a signed view message or proposal says anything new, both before
/// verification and at the verdict, because copies verified together pass the first check.
///
/// Quarantine requires two claims by one participant that cannot both be honest. For one view,
/// these are two leader blocks, two votes, or a vote and a no-vote. For one producer chain, they
/// are two headers at one height or a header that does not extend its neighbor.
pub(super) struct AccountabilityState<D: Digest> {
    /// The statements of each signer in each retained view.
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

    /// Returns where the signed view statement `artifact` makes stands.
    ///
    /// `provisions` are the artifact's own. They carry a proposal's leader digest. Any artifact
    /// other than a view message or a proposal is new.
    pub(super) fn standing<S: Scheme>(
        &self,
        artifact: &Artifact<S, D>,
        provisions: &[Dependency<D>],
    ) -> Standing {
        let Some(claims) = artifact
            .view()
            .zip(artifact.signer())
            .and_then(|slot| self.views.get(&slot))
        else {
            return Standing::New;
        };
        match artifact {
            Artifact::LeaderBlock(_) => leader_digest(provisions).map_or(Standing::New, |digest| {
                claims.leaders.standing(|held| *held == digest)
            }),
            Artifact::Vote(vote) => claims
                .messages
                .standing(|held| held.as_ref() == Some(vote.body())),
            Artifact::NoVote(_) => claims.messages.standing(Option::is_none),
            Artifact::Nullify(_) => claims.nullify.standing(|()| true),
            _ => Standing::New,
        }
    }

    /// Forgets that the dropped artifact `id` carries its statement, so a later copy is admitted.
    pub(super) fn release<S: Scheme>(&mut self, id: ArtifactId<D>, artifact: &Artifact<S, D>) {
        let Some(claims) = artifact
            .view()
            .zip(artifact.signer())
            .and_then(|slot| self.views.get_mut(&slot))
        else {
            return;
        };
        claims.leaders.release(id);
        claims.messages.release(id);
        claims.nullify.release(id);
    }

    /// Records the verified artifact `id` and the votes in its verified transcript.
    ///
    /// Returns where the artifact's own statement stood before, and the participants it newly
    /// proves faulty.
    pub(super) fn observe<H: Hasher<Digest = D>, S: Scheme>(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
        provisions: &[Dependency<D>],
        derivations: Option<&CertificateDerivations<S, D>>,
    ) -> (Standing, Vec<Participant>) {
        let mut proven = BTreeSet::new();
        let mut standing = Standing::New;
        match artifact {
            Artifact::TransactionBlock(block) => {
                if self.producers.observe::<H>(block.header()) {
                    proven.insert(block.signer());
                }
            }
            Artifact::LeaderBlock(block) => {
                let digest =
                    leader_digest(provisions).unwrap_or_else(|| block.block().digest::<H>());
                let claims = self.claims(block.view(), block.signer());
                let (held, conflict) =
                    claims
                        .leaders
                        .record(|held| *held == digest, || digest, Some(id));
                standing = held;
                if conflict {
                    proven.insert(block.signer());
                }
            }
            Artifact::Vote(vote) => {
                let body = Some(vote.body());
                standing = self.message(vote.view(), vote.signer(), body, Some(id), &mut proven);
            }
            Artifact::NoVote(novote) => {
                standing =
                    self.message(novote.view(), novote.signer(), None, Some(id), &mut proven);
            }
            Artifact::Nullify(share) => {
                let claims = self.claims(share.view(), share.signer());
                standing = claims.nullify.record(|()| true, || (), Some(id)).0;
            }
            Artifact::Vqc(certificate) => {
                for signer in certificate.novoters().iter() {
                    self.message(certificate.view(), signer, None, None, &mut proven);
                }
            }
            Artifact::DaVote(_)
            | Artifact::DaCertificate(_)
            | Artifact::Nullification(_)
            | Artifact::Lqc(_) => {}
        }
        if let Some(derivations) = derivations {
            for vote in derivations.votes() {
                let body = Some(&vote.body);
                self.message(vote.body.view(), vote.signer, body, None, &mut proven);
            }
        }
        let proven = proven
            .into_iter()
            .filter(|participant| self.faulted.insert(*participant))
            .collect();
        (standing, proven)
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

    fn claims(&mut self, view: View, signer: Participant) -> &mut ViewClaims<D> {
        self.views.entry((view, signer)).or_default()
    }

    /// Records a vote for `body`, or an abstention without one, and notes `signer` in `proven` when
    /// it contradicts another.
    fn message(
        &mut self,
        view: View,
        signer: Participant,
        body: Option<&VoteBody<D>>,
        carrier: Option<ArtifactId<D>>,
        proven: &mut BTreeSet<Participant>,
    ) -> Standing {
        let (standing, conflict) = self.claims(view, signer).messages.record(
            |held| held.as_ref() == body,
            || body.cloned(),
            carrier,
        );
        if conflict {
            proven.insert(signer);
        }
        standing
    }
}

#[cfg(test)]
impl<D: Digest> AccountabilityState<D> {
    /// Returns the number of signers and views with a retained claim.
    pub(super) fn retained_claims(&self) -> usize {
        self.views.len()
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
