//! Local proposals, votes, timeouts, and proposal validity.

use super::{
    claims::{Claim, ClaimKind},
    state::{ViewError, ViewState},
    store::{ParentProof, ParentRecord},
};
use crate::{
    Epochable,
    multimmit::{
        config::Profile,
        machine::{
            chain::ChainState,
            durability::{ProposalParent, ProposalRequest, SignRequest},
            resolution::ViewRequirement,
            util::Drive,
            vote_body::{VoteBodyPass, VoteBodyProgress, VoteBuild, VoteBuilds},
        },
        scheme::Scheme,
        types::{
            Anchor, Artifact, BlockRef, ChainProposal, CodecConfig, LeaderBlock, SignedLeaderBlock,
            VoteBody,
        },
    },
    types::{Round, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::{mem::take, sync::Arc};

/// The view of a proposal parent and its V-QC, or `None` for a parent the epoch opened with.
type ProvenAnchor<'a, S, D> = (View, Option<&'a Arc<Artifact<S, D>>>);

/// The in-flight construction of this node's regular signing request for one view.
pub(super) enum RegularSignPass<S: Scheme, D: Digest> {
    Vote {
        view: View,
        pass: VoteBodyPass<S, D>,
        ready: Option<VoteBody<D>>,
    },
    Proposal {
        view: View,
        parent: ParentRecord<S, D>,
        attach_parent: bool,
        proposals: Vec<ChainProposal<S, D>>,
    },
}

impl<S: Scheme, D: Digest> RegularSignPass<S, D> {
    const fn view(&self) -> View {
        match self {
            Self::Vote { view, .. } | Self::Proposal { view, .. } => *view,
        }
    }
}

/// A bounded prefix of the regular signing pass and the request it produced, if any.
pub(crate) type RegularSignDrive<S, D> = Drive<Option<SignRequest<S, D>>>;

/// Header-triggered restarts consumed by one view's proposal pass.
#[derive(Copy, Clone, Debug)]
pub(super) struct PassRestarts {
    pub(super) view: View,
    pub(super) count: u8,
}

/// Proposal diagnostics exported as metrics. They never influence protocol decisions.
#[derive(Copy, Clone, Debug, Default)]
pub(super) struct ViewMetrics {
    /// Cumulative verified headers admitted after this leader sealed its proposal, while that
    /// proposal's view was still current.
    headers_after_seal: u64,
    /// Cumulative proposal-pass restarts triggered by verified header admissions. A zero
    /// `headers_after_seal` is meaningful only alongside a low restart count.
    header_restarts: u64,
}

/// The choice frozen for one view when its timer fires.
#[derive(Clone, Debug)]
pub(crate) enum TimeoutCutoff<D: Digest> {
    /// A valid proposal was held, so this node still signs the vote it would have cast.
    Vote(VoteBody<D>),
    /// No valid proposal was held, so this node abstains and nullifies.
    Timeout,
}

impl<S: Scheme, D: Digest> ViewState<S, D> {
    /// Advances this node's proposal or vote pass for `view` by at most `budget` steps.
    ///
    /// The drive produces the signing request once the pass completes. A pass for another view is
    /// discarded first.
    pub(crate) fn drive_regular_sign_request<H: Hasher<Digest = D>>(
        &mut self,
        profile: &Profile<H::Digest>,
        view: View,
        chain: &ChainState<S, D>,
        budget: usize,
    ) -> Result<RegularSignDrive<S, D>, ViewError> {
        if !self.undecided(view) {
            self.discard_regular_sign_pass();
            return Ok(Drive::idle());
        }
        if self
            .regular_sign_pass
            .as_ref()
            .is_some_and(|pass| pass.view() != view)
        {
            self.discard_regular_sign_pass();
        }
        if !self.regular_pass_in_flight(view) {
            self.regular_sign_pass = self.begin_regular_sign_pass::<H>(profile, view, chain)?;
            if let Some(RegularSignPass::Vote { pass, .. }) = &self.regular_sign_pass {
                self.vote_builds.push(pass.started());
            }
        }
        let (epoch, config) = (self.epoch, self.config);
        let drive = match self.regular_sign_pass.as_mut() {
            None => return Ok(Drive::idle()),
            Some(RegularSignPass::Vote { pass, ready, .. }) => {
                Self::step_vote::<H>(chain, pass, ready, &mut self.vote_builds, budget)?
            }
            Some(RegularSignPass::Proposal {
                view,
                parent,
                attach_parent,
                proposals,
            }) => Self::step_proposal(
                chain,
                Round::new(epoch, *view),
                config,
                parent,
                *attach_parent,
                proposals,
                budget,
            )?,
        };
        if matches!(drive.output, Some(SignRequest::LeaderBlock(_))) {
            self.regular_sign_pass = None;
        }
        Ok(drive)
    }

    /// Returns whether this node is a validator that can still vote, abstain or time out in
    /// `view`.
    pub(crate) fn undecided(&self, view: View) -> bool {
        self.me.is_some() && self.can_vote(view)
    }

    /// Returns whether this node's proposal or vote pass for `view` is in flight.
    fn regular_pass_in_flight(&self, view: View) -> bool {
        self.regular_sign_pass
            .as_ref()
            .is_some_and(|pass| pass.view() == view)
    }

    /// Returns whether driving the regular signing request for `view` would begin a vote pass.
    ///
    /// It shares [`Self::drive_regular_sign_request`]'s conditions: this node can still sign, no
    /// pass for the view is in flight, and the view holds a valid proposal, so the pass is a vote.
    pub(crate) fn vote_pass_begins(&self, view: View) -> Result<bool, ViewError> {
        Ok(self.undecided(view)
            && !self.regular_pass_in_flight(view)
            && self.valid_proposal(view)?.is_some())
    }

    /// Discards the in-flight pass, reporting a vote pass that never produced its body.
    fn discard_regular_sign_pass(&mut self) {
        if let Some(RegularSignPass::Vote { ready: None, .. }) = self.regular_sign_pass.take() {
            self.vote_builds.push(VoteBuild::Abandoned);
        }
    }

    /// Advances a vote pass one chain per unit of `budget` until its body is complete.
    ///
    /// A completed body is kept, so later drives return it again without further work.
    fn step_vote<H: Hasher<Digest = D>>(
        chain: &ChainState<S, D>,
        pass: &mut VoteBodyPass<S, D>,
        ready: &mut Option<VoteBody<D>>,
        builds: &mut VoteBuilds,
        budget: usize,
    ) -> Result<RegularSignDrive<S, D>, ViewError> {
        if let Some(body) = ready {
            return Ok(Drive::done(0, Some(SignRequest::Vote(body.clone()))));
        }
        for processed in 1..=budget {
            if let VoteBodyProgress::Complete { body, stats } = chain
                .resume_vote_body_pass::<H>(pass)
                .map_err(|_| ViewError::Chain)?
            {
                builds.push(VoteBuild::Completed(stats));
                *ready = Some(body.clone());
                return Ok(Drive::done(processed, Some(SignRequest::Vote(body))));
            }
        }
        Ok(Drive::yielded(budget, None))
    }

    /// Advances a proposal pass one chain per unit of `budget`, then seals the leader block.
    fn step_proposal(
        chain: &ChainState<S, D>,
        round: Round,
        config: CodecConfig,
        parent: &ParentRecord<S, D>,
        attach_parent: bool,
        proposals: &mut Vec<ChainProposal<S, D>>,
        budget: usize,
    ) -> Result<RegularSignDrive<S, D>, ViewError> {
        for processed in 1..=budget {
            match parent.tips.blocks().get(proposals.len()).copied() {
                Some(tip) => {
                    let entry = if config.closing(round.view()) {
                        ChainProposal::new(
                            tip.chain(),
                            Anchor::Tip(tip),
                            Vec::new(),
                            config.pipeline_depth(),
                        )
                        .map_err(|_| ViewError::Chain)?
                    } else {
                        chain.propose_chain(tip).map_err(|_| ViewError::Chain)?
                    };
                    proposals.push(entry);
                }
                None => {
                    let request = Self::finish_proposal_request(
                        round,
                        config,
                        parent,
                        attach_parent,
                        proposals,
                    )?;
                    return Ok(Drive::done(processed, Some(request)));
                }
            }
        }
        Ok(Drive::yielded(budget, None))
    }

    /// Returns the cumulative count of verified headers admitted after this leader sealed its
    /// proposal, while that proposal's view was still current.
    pub(crate) const fn headers_after_seal(&self) -> u64 {
        self.metrics.headers_after_seal
    }

    /// Returns the cumulative count of header-triggered proposal-pass restarts.
    pub(crate) const fn header_restarts(&self) -> u64 {
        self.metrics.header_restarts
    }

    /// How many times one view's proposal pass may restart on header admissions.
    ///
    /// Each restart re-walks the pass from scratch under the same core credits, so the cap
    /// guarantees a seal after bounded work even under a sustained header stream. Headers
    /// arriving past the cap are referenced by whatever the walk reads when it resumes.
    const HEADER_RESTARTS: u8 = 4;

    /// Reacts to a verified producer header entering chain state.
    ///
    /// An in-flight proposal pass restarts so its next walk can reference the header,
    /// mirroring the restart on reserved DA votes in [`Self::observe_sign_request`], bounded
    /// per view by [`Self::HEADER_RESTARTS`]. Without a pass in flight, a header landing after
    /// this node sealed its proposal for the current `view` is counted in
    /// [`Self::headers_after_seal`]. It missed this leader slot and rides a later proposal.
    pub(crate) fn observe_attested_header(&mut self, view: View) {
        if let Some(RegularSignPass::Proposal {
            view: pass_view, ..
        }) = self.regular_sign_pass
        {
            let consumed = if self.pass_restarts.view == pass_view {
                self.pass_restarts.count
            } else {
                0
            };
            if consumed < Self::HEADER_RESTARTS {
                self.pass_restarts = PassRestarts {
                    view: pass_view,
                    count: consumed + 1,
                };
                self.metrics.header_restarts = self.metrics.header_restarts.saturating_add(1);
                self.regular_sign_pass = None;
            }
            return;
        }
        if self
            .entry(view)
            .is_some_and(|entry| entry.slot.proposal.is_some())
        {
            self.metrics.headers_after_seal = self.metrics.headers_after_seal.saturating_add(1);
        }
    }

    /// Returns whether a vote pass for `view` is in flight.
    pub(crate) fn regular_vote_in_progress(&self, view: View) -> bool {
        matches!(
            self.regular_sign_pass,
            Some(RegularSignPass::Vote { view: pass, .. }) if pass == view
        )
    }

    /// Drains the vote-pass lifecycle events recorded since the last drain.
    pub(crate) fn drain_vote_builds(&mut self) -> VoteBuilds {
        take(&mut self.vote_builds)
    }

    fn begin_regular_sign_pass<H: Hasher<Digest = D>>(
        &self,
        profile: &Profile<H::Digest>,
        view: View,
        chain: &ChainState<S, D>,
    ) -> Result<Option<RegularSignPass<S, D>>, ViewError> {
        let Some(me) = self.me else {
            return Ok(None);
        };
        if let Some(proposal) = self.valid_proposal(view)? {
            let leader = proposal.block().clone();
            let pass = chain.begin_vote_body_pass(leader);
            return Ok(Some(RegularSignPass::Vote {
                view,
                pass,
                ready: None,
            }));
        }

        let leader = profile.protocol().leader(view);
        if me != leader
            || self
                .entry(view)
                .is_some_and(|entry| entry.slot.proposal.is_some())
        {
            return Ok(None);
        }
        if profile.tuning().min_view_duration.is_some() && self.paced != Some(view) {
            return Ok(None);
        }
        let parent = self
            .select_anchor(view)
            .cloned()
            .ok_or(ViewError::MissingParent)?;
        if !self.gap_is_nullified(parent.view) {
            return Ok(None);
        }

        // A skipped view's exit discharges retries for the previous V-QC. A follower
        // may hold a different V-QC for that parent and needs the exact one named here.
        let skipped = view.get().saturating_sub(parent.view.get()) > 1;
        let attach_parent = matches!(parent.proof, ParentProof::Vqc(_))
            && (skipped || self.forwarded_vqcs.get(&parent.view) != Some(&parent.id));
        Ok(Some(RegularSignPass::Proposal {
            view,
            parent,
            attach_parent,
            proposals: Vec::with_capacity(self.config.chains()),
        }))
    }

    fn finish_proposal_request(
        round: Round,
        config: CodecConfig,
        parent: &ParentRecord<S, D>,
        attach_parent: bool,
        proposals: &[ChainProposal<S, D>],
    ) -> Result<SignRequest<S, D>, ViewError> {
        let parent_proof = match &parent.proof {
            ParentProof::Genesis => ProposalParent::Genesis,
            ParentProof::Vqc(certificate) => {
                ProposalParent::Exact(Arc::new(certificate.get().clone()))
            }
        };
        let predecessor = match &parent.proof {
            ParentProof::Genesis => config.successor.then_some(parent.id),
            ParentProof::Vqc(parent) => parent.get().leader().predecessor(),
        };
        let block = if config.closing(round.view()) {
            LeaderBlock::from_frozen(
                round,
                parent.id,
                predecessor,
                parent.child_history()?,
                parent.tip_record()?,
                config,
            )
        } else {
            LeaderBlock::with_predecessor(
                round,
                parent.id,
                predecessor,
                parent.child_history()?,
                proposals.to_vec(),
                config,
            )
        }
        .map_err(|_| ViewError::Proposal)?;
        Ok(SignRequest::LeaderBlock(ProposalRequest::new(
            block,
            parent_proof,
            attach_parent,
        )))
    }

    /// Returns the no-vote and nullify requests owed once `view` timed out without a valid
    /// proposal.
    pub(crate) fn timeout_requests(&self, view: View) -> Option<Arc<[SignRequest<S, D>]>> {
        self.me?;
        if !matches!(self.timeout_cutoff(view), Some(TimeoutCutoff::Timeout))
            || !self.can_vote(view)
        {
            return None;
        }
        let round = Round::new(self.epoch, view);
        Some(Arc::from([
            SignRequest::NoVote { round },
            SignRequest::Nullify { round },
        ]))
    }

    /// Returns the vote frozen when `view` timed out while holding a valid proposal, if this node
    /// can still cast it.
    pub(crate) fn cutoff_vote(&self, view: View) -> Option<SignRequest<S, D>> {
        if !self.can_vote(view) {
            return None;
        }
        let TimeoutCutoff::Vote(request) = self.timeout_cutoff(view)? else {
            return None;
        };
        Some(SignRequest::Vote(request.clone()))
    }

    /// Returns the choice this node froze when `view`'s timer fired, if it has fired.
    pub(crate) fn timeout_cutoff(&self, view: View) -> Option<&TimeoutCutoff<D>> {
        self.entry(view)?.timeout.as_ref()
    }

    /// Returns a nullify request once enough signers opposed this node's vote in `view`.
    pub(crate) fn post_vote_nullify(&self, view: View) -> Option<SignRequest<S, D>> {
        self.me?;
        let entry = self.entry(view)?;
        if !entry.slot.has_voted() || entry.slot.nullified() {
            return None;
        }
        if entry.post_vote_evidence.len() < self.config.designation_quorum() {
            return None;
        }
        Some(SignRequest::Nullify {
            round: Round::new(self.epoch, view),
        })
    }

    /// Records that `view`'s minimum duration elapsed, so this node may propose in it.
    pub(crate) const fn pace(&mut self, view: View) {
        self.paced = Some(view);
    }

    /// Freezes the timeout cutoff of `view` when its timer fires.
    ///
    /// The first cutoff is kept, and nothing is frozen once this node can no longer vote.
    pub(crate) fn fire_timer<H: Hasher<Digest = D>>(
        &mut self,
        view: View,
        chain: &ChainState<S, D>,
    ) -> Result<(), ViewError> {
        if self.timeout_cutoff(view).is_some() || !self.can_vote(view) {
            return Ok(());
        }
        let cutoff = match (self.me, self.valid_proposal(view)?) {
            (Some(_), Some(proposal)) => TimeoutCutoff::Vote(
                chain
                    .vote_body::<H>(proposal.block())
                    .map_err(|_| ViewError::Chain)?,
            ),
            _ => TimeoutCutoff::Timeout,
        };
        self.entry_mut(view).timeout = Some(cutoff);
        Ok(())
    }

    fn valid_proposal(&self, view: View) -> Result<Option<&SignedLeaderBlock<S, D>>, ViewError> {
        let Some(records) = self.entry(view).map(|entry| &entry.proposals) else {
            return Ok(None);
        };
        let Some((_, record)) = records.first() else {
            return Ok(None);
        };

        // Wait for claims that could precede or tie this proposal. Later unverified
        // claims must not let a peer defer a direct vote until timeout.
        if self
            .claims
            .first_cohort(Claim::new(view, ClaimKind::Proposal))
            .is_some_and(|pending| pending <= record.observation.cohort())
        {
            return Ok(None);
        }
        if records.len() > 1 {
            return Ok(None);
        }
        let proposal = record.value.get();
        let block = proposal.block();
        let Some(parent) = self.parents.get(&block.parent()) else {
            return Ok(None);
        };
        if parent.view >= view
            || !self.follows_adopted(block)
            || !self.gap_is_nullified(parent.view)
            || !self.proposal_extends(block, parent)?
        {
            return Ok(None);
        }
        Ok(Some(proposal))
    }

    /// Returns whether `leader` names the predecessor this epoch adopted, or none is adopted.
    ///
    /// Every local vote and every parent this node selects requires this. Admission
    /// refuses other leaders from peers, but choices made while the epoch was opening survive
    /// adoption: an exit, the proposal anchor, or this node's own proposal can name a losing
    /// candidate. They still bind the views they were made in, so such a view passes without a new
    /// choice.
    pub(super) fn follows_adopted(&self, leader: &LeaderBlock<S, D>) -> bool {
        self.adopted
            .is_none_or(|adopted| leader.predecessor() == Some(adopted))
    }

    fn proposal_extends(
        &self,
        block: &LeaderBlock<S, D>,
        parent: &ParentRecord<S, D>,
    ) -> Result<bool, ViewError> {
        if block.proposals().len() != parent.tips.blocks().len() {
            return Ok(false);
        }
        let predecessor = match &parent.proof {
            ParentProof::Genesis => self.config.successor.then_some(parent.id),
            ParentProof::Vqc(parent) => parent.get().leader().predecessor(),
        };
        if block.predecessor() != predecessor || parent.child_history()? != block.history() {
            return Ok(false);
        }
        if let Some(record) = block.frozen() {
            return Ok(record.parent() == parent.history
                && record.proposed() == parent.proposed
                && record.tips() == parent.tips.blocks());
        }
        for (proposal, tip) in block.proposals().iter().zip(parent.tips.blocks()) {
            match proposal.anchor() {
                Anchor::Tip(actual) if actual == tip => {}
                Anchor::Certificate(certificate)
                    if certificate.header().chain() == tip.chain()
                        && certificate.header().height() > tip.height()
                        && certificate.epoch() == self.epoch => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Returns whether every view strictly between `parent` and the current view is nullified.
    ///
    /// A proposal may only skip views that provably could not have finalized. A missing
    /// nullification only makes the node abstain and fetch it.
    pub(crate) fn gap_is_nullified(&self, parent: View) -> bool {
        !self.nullified.open_above(parent)
    }

    /// Returns whether `view` is known to be nullified.
    pub(crate) fn has_nullification(&self, view: View) -> bool {
        self.nullified.contains(view, self.current) || self.nullification_recorded(view)
    }

    /// Returns whether `view` is live and holds a nullification.
    pub(super) fn nullification_recorded(&self, view: View) -> bool {
        self.forwarded_nullifications.contains(&view)
            || self
                .entry(view)
                .is_some_and(|entry| entry.nullification.records.is_some())
    }

    /// Returns the evidence this node lacks to act in its current view: an exit of the view just
    /// below the nullified run, if the run must reach further down.
    ///
    /// The run must reach the parent this validator builds on. Only a node that skipped views
    /// falls short of that. A nullification extends the run, and a V-QC is a later parent, so
    /// either will do. The run must also reach the parent a verified proposal of the view names,
    /// and there only a nullification helps.
    pub(crate) fn missing_exit(&self) -> Option<(View, ViewRequirement)> {
        let view = self.nullified.reach().previous()?;
        let repairs = self.me.is_some()
            && self
                .select_anchor(self.current)
                .is_some_and(|parent| parent.view < view);
        if repairs {
            return Some((view, ViewRequirement::Exit));
        }
        self.named_parents(self.current)
            .any(|parent| parent < view)
            .then_some((view, ViewRequirement::Nullification))
    }

    /// Returns the parent this node would build on in its current view, if every view after it is
    /// nullified.
    pub(crate) fn proven_anchor(&self) -> Option<ProvenAnchor<'_, S, D>> {
        self.select_anchor(self.current)
            .filter(|parent| self.gap_is_nullified(parent.view))
            .map(|parent| {
                let proof = match &parent.proof {
                    ParentProof::Vqc(certificate) => Some(certificate.arc()),
                    ParentProof::Genesis => None,
                };
                (parent.view, proof)
            })
    }

    /// Returns the views of the parents the verified proposals of `child` name.
    fn named_parents(&self, child: View) -> impl Iterator<Item = View> + '_ {
        self.entry(child)
            .into_iter()
            .flat_map(|entry| entry.proposals.iter())
            .filter_map(|(_, record)| self.parents.get(&record.value.get().block().parent()))
            .map(|parent| parent.view)
    }

    /// Returns each chain's tip in the anchor a proposal in `view` would build on. The anchor is
    /// a retained parent at the greatest view below `view` that [follows the adopted
    /// predecessor](Self::follows_adopted).
    pub(crate) fn anchor_tips(&self, view: View) -> Option<&[BlockRef<D>]> {
        self.select_anchor(view).map(|parent| parent.tips.blocks())
    }

    fn parent_follows_adopted(&self, parent: &ParentRecord<S, D>) -> bool {
        !matches!(&parent.proof, ParentProof::Vqc(certificate)
            if !self.follows_adopted(certificate.get().leader()))
    }

    fn select_anchor(&self, view: View) -> Option<&ParentRecord<S, D>> {
        self.parents_by_view
            .range(..view)
            .rev()
            .find_map(|(parent_view, ids)| {
                if parent_view.is_zero() {
                    return self.parents.get(ids.first()?);
                }
                ids.iter()
                    .filter_map(|id| self.parents.get(id))
                    .filter(|parent| self.parent_follows_adopted(parent))
                    .min_by(|left, right| {
                        right.messages.cmp(&left.messages).then_with(|| {
                            left.canonical
                                .cmp(&right.canonical)
                                .then_with(|| left.id.cmp(&right.id))
                        })
                    })
            })
    }
}
