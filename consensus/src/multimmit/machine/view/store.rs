//! Verified view records: proposals, leaders, view messages, nullify shares, and parents.

use super::{
    claims::{Claim, ClaimKind},
    state::{ViewError, ViewState},
};
use crate::{
    Viewable,
    multimmit::{
        algebra::{Tips, ValidatedVqc, ValidatedVqcParts, validate_vqc},
        machine::{
            artifact::{
                ArtifactKind, DesignatingKind, Held, LeaderBlockKind, NullificationKind,
                NullifyKind, VqcKind,
            },
            util::{Observed, ObservedList},
            verification::Observation,
        },
        scheme::Scheme,
        types::{
            Artifact, ArtifactId, CertificateId, DigestedLeader, LeaderBlock, NoVote, TipRecord,
            Vote, VoteBody,
        },
    },
    types::{Attributable, Height, Participant, View},
};
use bytes::Bytes;
use commonware_cryptography::{Digest, Hasher};
use std::{
    collections::{BTreeSet, btree_map::Entry},
    sync::Arc,
};

/// The earliest proposal or certificate that designated one leader block.
pub(super) type LeaderRecord<S, D> = Observed<Held<DesignatingKind, S, D>>;

/// A view's verified proposals by artifact.
pub(super) type ProposalRecords<S, D> = ObservedList<ArtifactId<D>, Held<LeaderBlockKind, S, D>>;

/// A verified vote or novote at its earliest observation.
type MessageRecord<S, D> = Observed<Held<ViewMessageKind, S, D>>;

/// One signer's verified votes and novotes for a view, by artifact.
pub(super) type MessageRecords<S, D> = ObservedList<ArtifactId<D>, Held<ViewMessageKind, S, D>>;

/// The view message settled for one signer, with its artifact id.
pub(super) type StickyMessage<S, D> = (ArtifactId<D>, MessageRecord<S, D>);

/// A verified nullify share at its earliest observation.
pub(super) type NullifyRecord<S, D> = Observed<Held<NullifyKind, S, D>>;

/// The verified nullification held for a view, with its artifact id. Any other proves the same.
pub(super) type NullificationRecord<S, D> =
    (ArtifactId<D>, Observed<Held<NullificationKind, S, D>>);

/// A view's verified V-QCs by certificate and artifact, so equal observations order by
/// certificate.
pub(super) type VqcRecords<S, D> =
    ObservedList<(CertificateId<D>, ArtifactId<D>), Held<VqcKind, S, D>>;

/// What proves a proposal parent.
#[derive(Clone, Debug)]
pub(super) enum ParentProof<S: Scheme, D: Digest> {
    /// The epoch's genesis anchor. It has no certificate.
    Genesis,
    /// The V-QC that certified the parent.
    Vqc(Held<VqcKind, S, D>),
}

/// A certified block later proposals may build on, with the tips it fixes.
#[derive(Clone, Debug)]
pub(super) struct ParentRecord<S: Scheme, D: Digest> {
    /// The identifier of the certificate that proves the parent.
    pub(super) id: CertificateId<D>,
    /// The view the parent's V-QC certified, or zero for a genesis anchor.
    pub(super) view: View,
    /// The history commitment [`Self::tip_record`] builds on.
    pub(super) history: D,
    /// The canonical encoding of the proof. Two proofs with one identifier must encode equally.
    pub(super) canonical: Bytes,
    /// What proves the parent.
    pub(super) proof: ParentProof<S, D>,
    /// Each chain's tip the parent fixes.
    pub(super) tips: Arc<Tips<D>>,
    /// Each chain's proposed tip height in the view this record's V-QC certified.
    pub(super) proposed: Vec<Height>,
    /// The commitment of [`Self::tip_record`]. A child leader block names it as its history.
    /// Validation computes it once because every proposal validity check compares against it.
    /// `None` when the tips and proposed heights do not form a tip record.
    pub(super) child_history: Option<D>,
    /// The number of view messages the V-QC aggregates, so anchor selection can prefer the
    /// best-supported parent.
    pub(super) messages: usize,
}

impl<S: Scheme, D: Digest> ParentRecord<S, D> {
    /// Returns the safe-tip opening a child leader block commits to as its history.
    pub(super) fn tip_record(&self) -> Result<TipRecord<D>, ViewError> {
        TipRecord::new(
            self.history,
            self.tips.blocks().to_vec(),
            self.proposed.clone(),
        )
        .map_err(|_| ViewError::Proposal)
    }

    /// Returns the history commitment a child leader block names.
    pub(super) fn child_history(&self) -> Result<D, ViewError> {
        self.child_history.ok_or(ViewError::Proposal)
    }
}

/// A borrowed view message.
pub(super) enum MessageRef<'a, S: Scheme, D: Digest> {
    Vote(&'a Vote<S, D>),
    NoVote(&'a NoVote<S>),
}

/// A complete vote or signed abstention.
pub(super) enum ViewMessageKind {}

impl<S: Scheme, D: Digest> ArtifactKind<S, D> for ViewMessageKind {
    type Target<'a> = MessageRef<'a, S, D>;

    fn project(artifact: &Artifact<S, D>) -> Option<Self::Target<'_>> {
        match artifact {
            Artifact::Vote(vote) => Some(MessageRef::Vote(vote)),
            Artifact::NoVote(novote) => Some(MessageRef::NoVote(novote)),
            _ => None,
        }
    }
}

/// How a view message counts toward a V-QC for one target.
#[derive(Copy, Clone)]
pub(super) enum VqcEligibility {
    /// A valid vote for the target.
    Target,
    /// A vote for another leader, or a novote.
    Other,
}

impl<S: Scheme, D: Digest> Held<ViewMessageKind, S, D> {
    /// Returns the message's view and signer.
    pub(super) fn author(&self) -> (View, Participant) {
        match self.get() {
            MessageRef::Vote(vote) => (vote.view(), vote.signer()),
            MessageRef::NoVote(novote) => (novote.view(), novote.signer()),
        }
    }

    /// Returns how the message counts toward a V-QC for `target`, or `None` if it votes for
    /// `target` with a body invalid for `leader`.
    pub(super) fn vqc_eligibility(
        &self,
        target: D,
        leader: &LeaderBlock<S, D>,
    ) -> Option<VqcEligibility> {
        match self.get() {
            MessageRef::Vote(vote) if vote.body().leader() == target => vote
                .body()
                .valid_for(DigestedLeader::with_digest(leader, target))
                .then_some(VqcEligibility::Target),
            MessageRef::Vote(_) | MessageRef::NoVote(_) => Some(VqcEligibility::Other),
        }
    }
}

/// Returns whether `message` is a novote or a vote for a leader other than `voted`'s.
fn message_opposes<S: Scheme, D: Digest>(
    message: MessageRef<'_, S, D>,
    voted: &VoteBody<D>,
) -> bool {
    match message {
        MessageRef::NoVote(_) => true,
        MessageRef::Vote(vote) => vote.body().leader() != voted.leader(),
    }
}

impl<S: Scheme, D: Digest> ViewState<S, D> {
    /// Returns every verified vote and novote retained for `view`, in participant order.
    pub(crate) fn verified_messages(&self, view: View) -> Vec<Arc<Artifact<S, D>>> {
        self.entry(view).map_or_else(Vec::new, |entry| {
            entry
                .messages
                .values()
                .flat_map(ObservedList::iter)
                .map(|(_, record)| Arc::clone(record.value.arc()))
                .collect()
        })
    }

    /// Records a verified proposal and the leader block it designates.
    pub(super) fn observe_proposal<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        block: Held<LeaderBlockKind, S, D>,
    ) {
        let leader = block.get().block();
        let key = (leader.view(), leader.digest::<H>());
        self.record_leader(observation, block.widen(), key);
        self.entry_mut(key.0)
            .proposals
            .upsert_min(id, observation, || block);
    }

    /// Records the earliest `source` designating the leader block `key` names.
    fn record_leader(
        &mut self,
        observation: Observation,
        source: Held<DesignatingKind, S, D>,
        (view, digest): (View, D),
    ) {
        match self.entry_mut(view).leaders.entry(digest) {
            Entry::Vacant(entry) => {
                let parent = source.get().parent();
                entry.insert(Observed {
                    observation,
                    value: source,
                });
                self.name(parent);
            }
            Entry::Occupied(mut entry) => {
                if observation < entry.get().observation {
                    entry.insert(Observed {
                        observation,
                        value: source,
                    });
                }
            }
        }
    }

    /// Records a verified view message at its earliest observation.
    pub(super) fn observe_message(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        message: Held<ViewMessageKind, S, D>,
    ) {
        // A message's identity determines its author, so its records are found by author.
        let (view, signer) = message.author();
        let entry = self.entry_mut(view);
        if let Some(records) = entry
            .messages
            .get_mut(&signer)
            .filter(|records| records.contains(id))
        {
            records.upsert_min(id, observation, || message);
            return;
        }

        let opposes_local_vote = entry
            .slot
            .vote()
            .is_some_and(|voted| message_opposes(message.get(), voted));
        entry
            .messages
            .entry(signer)
            .or_default()
            .upsert_min(id, observation, || message);
        if opposes_local_vote {
            entry.post_vote_evidence.insert(signer);
        }
    }

    /// Removes a view message from the records of `view` and `signer`.
    pub(super) fn remove_message(&mut self, id: ArtifactId<D>, view: View, signer: Participant) {
        let Some(entry) = self.views.get_mut(&view) else {
            return;
        };
        let Some(records) = entry.messages.get_mut(&signer) else {
            return;
        };
        if records.remove(id).is_none() {
            return;
        }
        if records.is_empty() {
            entry.messages.remove(&signer);
        }
        if entry
            .sticky
            .get(&signer)
            .is_some_and(|(held, _)| *held == id)
        {
            entry.sticky.remove(&signer);
        }
    }

    /// Makes the earliest view message of `participant` sticky once no earlier claim can
    /// displace it.
    pub(super) fn settle_message(&mut self, view: View, participant: Participant) {
        if self
            .entry(view)
            .is_some_and(|entry| entry.sticky.contains_key(&participant))
        {
            return;
        }
        let Some((id, record)) = self
            .entry(view)
            .and_then(|entry| entry.messages.get(&participant))
            .and_then(ObservedList::first)
            .map(|(id, record)| (id, record.clone()))
        else {
            return;
        };
        if self
            .claims
            .first_cohort(Claim::new(view, ClaimKind::ViewMessage(participant)))
            .is_some_and(|cohort| cohort <= record.observation.cohort())
        {
            return;
        }
        self.entry_mut(view)
            .sticky
            .insert(participant, (id, record));
    }

    /// Records a verified nullify share, keeping the earliest per signer.
    pub(super) fn observe_nullify(
        &mut self,
        observation: Observation,
        share: Held<NullifyKind, S, D>,
    ) {
        let view = share.get().view();
        let signer = share.get().signer();
        let has_voted = self.has_voted(view);
        let entry = self.entry_mut(view);
        match entry.nullifies.get(&signer) {
            Some(existing) if existing.observation <= observation => {}
            _ => {
                entry.nullifies.insert(
                    signer,
                    Observed {
                        observation,
                        value: share,
                    },
                );
            }
        }
        if has_voted {
            entry.post_vote_evidence.insert(signer);
        }
    }

    /// Records the first verified nullification of a view, at its earliest observation.
    pub(super) fn observe_nullification(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        certificate: Held<NullificationKind, S, D>,
    ) {
        let track = &mut self.entry_mut(certificate.get().view()).nullification;
        match &mut track.records {
            Some((held, record)) if *held == id => {
                record.observation = record.observation.min(observation);
            }
            Some(_) => {}
            None => {
                let value = certificate;
                track.records = Some((id, Observed { observation, value }));
            }
        }
    }

    /// Records a verified V-QC and retains its block as a proposal parent.
    pub(super) fn observe_vqc<H: Hasher<Digest = D>>(
        &mut self,
        artifact_id: ArtifactId<D>,
        observation: Observation,
        certificate: Held<VqcKind, S, D>,
        validated: Option<ValidatedVqc<D>>,
    ) -> Result<(), ViewError> {
        let validated = match validated {
            Some(validated) => validated,
            None => validate_vqc::<H, S, D>(certificate.get(), self.config)
                .map_err(|_| ViewError::Certificate)?,
        };
        let leader = validated.leader();
        let id = self.retain_parent(&certificate, validated)?;
        let view = certificate.get().view();
        self.record_leader(observation, certificate.widen(), (view, leader));
        self.entry_mut(view)
            .vqc
            .records
            .upsert_min((id, artifact_id), observation, || certificate);
        Ok(())
    }

    /// Retains a V-QC as a proposal parent without scheduling standalone forwarding.
    pub(crate) fn retain_vqc_parent<H: Hasher<Digest = D>>(
        &mut self,
        artifact: &Arc<Artifact<S, D>>,
    ) -> Result<CertificateId<D>, ViewError> {
        let Some(certificate) = Held::<VqcKind, S, D>::try_new(artifact) else {
            return Err(ViewError::Certificate);
        };

        // A retained `Arc` already validated this immutable certificate, so the same allocation
        // skips validation. Other allocations, decoded copies included, are validated again.
        if let Some(ids) = self.parents_by_view.get(&certificate.get().view()) {
            for id in ids {
                if matches!(
                    &self.parents[id].proof,
                    ParentProof::Vqc(retained) if Arc::ptr_eq(retained.arc(), artifact)
                ) {
                    return Ok(*id);
                }
            }
        }
        self.retain_vqc::<H>(artifact, None)
    }

    /// Retains the block a V-QC certifies as a proposal parent, validating it unless `validated`
    /// already holds the result.
    pub(crate) fn retain_vqc<H: Hasher<Digest = D>>(
        &mut self,
        artifact: &Arc<Artifact<S, D>>,
        validated: Option<ValidatedVqc<D>>,
    ) -> Result<CertificateId<D>, ViewError> {
        let certificate = Held::<VqcKind, S, D>::try_new(artifact).ok_or(ViewError::Certificate)?;
        let validated = match validated {
            Some(validated) => validated,
            None => validate_vqc::<H, S, D>(certificate.get(), self.config)
                .map_err(|_| ViewError::Certificate)?,
        };
        self.retain_parent(&certificate, validated)
    }

    /// Drops the proposal parent `id` of `view` with its V-QC record.
    ///
    /// The leader block the V-QC designated stays with its view, because a late finality fact still
    /// reports that leader's history.
    pub(super) fn drop_parent(&mut self, view: View, id: CertificateId<D>) {
        self.parents.remove(&id);
        if let Entry::Occupied(mut ids) = self.parents_by_view.entry(view) {
            ids.get_mut().retain(|held| *held != id);
            if ids.get().is_empty() {
                ids.remove();
            }
        }
        if let Some(entry) = self.views.get_mut(&view) {
            entry.vqc.records.remove((id, ArtifactId::new(id.get())));
            self.refresh_view(view);
        }
    }

    fn retain_parent(
        &mut self,
        held: &Held<VqcKind, S, D>,
        validated: ValidatedVqc<D>,
    ) -> Result<CertificateId<D>, ViewError> {
        let certificate = held.get();
        let ValidatedVqcParts {
            id,
            canonical,
            tips,
            child_history,
        } = validated.into_parts();

        // A frozen leader reuses its record's opening, since all closing descendants freeze the
        // same ordered prefix. Before the first successor advance, the inherited tips have one
        // opening however many views select them, so a leader matching its predecessor parent
        // reuses that parent's opening.
        let leader = certificate.leader();
        let initial = leader
            .predecessor()
            .and_then(|id| self.parents.get(&id))
            .filter(|base| base.child_history == Some(leader.history()) && base.tips == tips);
        let (history, proposed, child_history) = match (leader.frozen(), initial) {
            (Some(record), _) => (
                record.parent(),
                record.proposed().to_vec(),
                Some(leader.history()),
            ),
            (None, Some(base)) => (base.history, base.proposed.clone(), base.child_history),
            (None, None) => (leader.history(), leader.proposed_heights(), child_history),
        };
        let record = ParentRecord {
            id,
            view: certificate.view(),
            history,
            canonical,
            proof: ParentProof::Vqc(held.clone()),
            proposed,
            tips,
            child_history,
            messages: certificate.tally().signers().count()
                + certificate.novoters().count()
                + certificate.conflicting_votes().len(),
        };
        if let Some(existing) = self.parents.get(&id) {
            return (existing.canonical == record.canonical)
                .then_some(id)
                .ok_or(ViewError::Certificate);
        }

        self.parents.insert(id, record);
        self.changed_parents.insert(certificate.view());
        let ids = self.parents_by_view.entry(certificate.view()).or_default();
        let index = ids.binary_search(&id).unwrap_or_else(|index| index);
        ids.insert(index, id);
        for source in self.history.take_awaiting(&id) {
            self.report_history(source);
        }
        Ok(id)
    }

    /// Recomputes the signers whose messages or nullify shares oppose this node's vote in `view`.
    pub(super) fn rebuild_post_vote_evidence(&mut self, view: View) {
        let Some(entry) = self.views.get_mut(&view) else {
            return;
        };
        let Some(voted) = entry.slot.vote() else {
            return;
        };
        let mut evidence = entry.nullifies.keys().copied().collect::<BTreeSet<_>>();
        for (participant, records) in &entry.messages {
            if records
                .iter()
                .any(|(_, record)| message_opposes(record.value.get(), voted))
            {
                evidence.insert(*participant);
            }
        }
        entry.post_vote_evidence = evidence;
    }
}

#[cfg(test)]
mod tests {
    use super::{Held, MessageRef, ViewMessageKind};
    use crate::{
        multimmit::{
            machine::{
                artifact::{DesignatingKind, LeaderBlockKind, NullifyKind},
                testing::fixtures::Harness,
                tests::fixtures::{leader, leader_artifact, no_vote, view_vote},
            },
            types::Artifact,
        },
        types::{Participant, View},
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use std::sync::Arc;

    #[test]
    fn held_handles_check_their_kind_at_construction() {
        let (machine, _) = Harness::observer().participants(6).start();
        let block = leader(&machine, 1);
        let vote = Arc::new(Artifact::Vote(view_vote(&machine, &block, 2)));
        let novote = Arc::new(Artifact::<_, Digest>::NoVote(no_vote(
            &machine,
            View::new(1),
            3,
        )));
        let proposal = Arc::new(leader_artifact(&machine, 1));

        // View-message handles project and attribute votes and novotes, and other kinds reject
        // them.
        let message =
            Held::<ViewMessageKind, _, _>::try_new(&vote).expect("a vote must be a view message");
        let MessageRef::Vote(held) = message.get() else {
            panic!("a vote must project as a vote");
        };
        assert_eq!(held.body().leader(), block.digest::<Sha256>());
        assert_eq!(message.author(), (View::new(1), Participant::new(2)));
        let message = Held::<ViewMessageKind, _, _>::try_new(&novote)
            .expect("a novote must be a view message");
        assert_eq!(message.author(), (View::new(1), Participant::new(3)));
        assert!(Held::<ViewMessageKind, _, _>::try_new(&proposal).is_none());
        assert!(Held::<LeaderBlockKind, _, _>::try_new(&vote).is_none());
        assert!(Held::<NullifyKind, _, _>::try_new(&vote).is_none());

        // A leader-block handle widens to a designating handle over the same allocation.
        let held = Held::<LeaderBlockKind, _, _>::try_new(&proposal)
            .expect("a proposal must hold a leader block");
        assert!(Arc::ptr_eq(held.arc(), &proposal));
        let designating: Held<DesignatingKind, _, _> = held.widen();
        assert_eq!(designating.get(), &block);
        assert!(Arc::ptr_eq(designating.arc(), &proposal));
    }
}
