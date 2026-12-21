//! Vote bodies and chain proposals: projecting each producer chain against this node's DA
//! choices.
//!
//! For each chain, a leader proposes the highest certificate this node holds above the parent's
//! tip, followed by its contiguous DA-voted suffix. Under the tip-anchored policy, it proposes the
//! parent's tip instead when the suffix from the tip reaches the same block. A vote body answers a
//! leader block chain by chain. It endorses the position this node's DA choices support and adds
//! any extension beyond it, up to that chain's extension bound.

use super::{
    chain::{ChainError, ChainState},
    da::DaChoice,
};
use crate::{
    multimmit::{
        config::{EpochState, ProposalPolicy},
        scheme::Scheme,
        types::{
            Anchor, BlockRef, ChainProposal, ClosingReport, DigestedLeader, Extension, LeaderBlock,
            PaymentReport, Position, ReportBase, VoteBody,
        },
    },
    types::{Height, Round},
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher};
use std::{collections::BTreeMap, mem::take};

/// A resumable vote-body construction for one leader block.
pub(crate) struct VoteBodyPass<S: Scheme, D: Digest> {
    /// The leader block the body answers.
    leader: LeaderBlock<S, D>,
    /// Each chain's highest DA choice when the pass began.
    ///
    /// A vote decision uses this one immutable frontier even if later validations complete while
    /// its budgeted body construction is still in progress.
    da_frontiers: Vec<Height>,
    /// The index of the next chain to project.
    chain: usize,
    /// The endorsed position of each projected chain.
    positions: Vec<Position>,
    /// The extension of each projected chain.
    extensions: Vec<Extension<D>>,
    /// The largest extension bound of any chain, reported for tracing.
    extension_bound: usize,
}

impl<S: Scheme, D: Digest> VoteBodyPass<S, D> {
    /// Returns the event that reports this pass beginning.
    pub(crate) const fn started(&self) -> VoteBuild {
        VoteBuild::Started {
            round: self.leader.round(),
            extension_bound: self.extension_bound,
        }
    }
}

/// Diagnostics for one completed vote body. They never influence protocol decisions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VoteBuildStats {
    /// Extension entries on chains whose proposal this node endorsed in full.
    pub(crate) eligible_extensions: usize,
    /// Chains whose endorsed position stops short of the proposal.
    pub(crate) short_chains: usize,
    /// Chains whose extension reached the extension bound.
    pub(crate) extension_cap_chains: usize,
    /// Chains whose DA choices advanced past the pass's frozen frontier before it completed.
    pub(crate) late_da_chains: usize,
}

/// One step in the lifecycle of this node's vote-body pass, reported for tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VoteBuild {
    /// A pass began for the leader block of `round`.
    Started {
        round: Round,
        extension_bound: usize,
    },
    /// The in-flight pass produced its body.
    Completed(VoteBuildStats),
    /// The in-flight pass was discarded before producing its body.
    Abandoned,
}

/// The most vote-pass events one poll reports. A poll drives the pass once, so it reports at most
/// one abandonment, one start, and one completion.
const POLL_VOTE_BUILDS: usize = 3;

/// The vote-pass events of one poll, in the order they happened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VoteBuilds {
    events: [Option<VoteBuild>; POLL_VOTE_BUILDS],
}

impl VoteBuilds {
    /// Appends `build` after the events already recorded.
    pub(crate) fn push(&mut self, build: VoteBuild) {
        let slot = self.events.iter_mut().find(|event| event.is_none());
        debug_assert!(
            slot.is_some(),
            "a poll must report at most {POLL_VOTE_BUILDS} vote-pass events"
        );
        if let Some(slot) = slot {
            *slot = Some(build);
        }
    }
}

impl IntoIterator for VoteBuilds {
    type Item = VoteBuild;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<VoteBuild>, POLL_VOTE_BUILDS>>;

    fn into_iter(self) -> Self::IntoIter {
        self.events.into_iter().flatten()
    }
}

/// The result of advancing a vote-body pass.
pub(crate) enum VoteBodyProgress<D: Digest> {
    /// The pass has chains left to project.
    Pending,
    /// The pass finished with this body and its diagnostics.
    Complete {
        body: VoteBody<D>,
        stats: VoteBuildStats,
    },
}

impl<S: Scheme, D: Digest> ChainState<S, D> {
    /// Builds a proposal from the highest certificate held above `tip` and its DA-voted suffix, up
    /// to the chain's pipeline depth. Under the tip-anchored policy, the proposal anchors at `tip`
    /// instead when the suffix from `tip` reaches the same block.
    pub(crate) fn propose_chain(
        &self,
        tip: BlockRef<D>,
    ) -> Result<ChainProposal<S, D>, ChainError> {
        let chain = tip.chain().index();
        let state = self.da.chains.get(chain).ok_or(ChainError::Context)?;
        let certified = state
            .certified
            .range(..)
            .rev()
            .take_while(|(height, _)| **height > tip.height())
            .find_map(|(_, certified)| {
                certified
                    .certificate
                    .clone()
                    .map(|certificate| (certificate, certified.block))
            });
        let depth = self.chain_limits(tip.chain())?.pipeline_depth() as usize;
        let (anchor, payloads) = match certified {
            Some((certificate, block)) => {
                let (payloads, top) = Self::da_voted_path(&state.local_da_votes, block, depth);

                // The tip's path reaches the same block only through the certified one, since
                // each block names its parent. Anchoring there proposes the same tip without
                // carrying the certificate.
                let from_tip = (self.proposal_policy == ProposalPolicy::TipAnchored)
                    .then(|| Self::da_voted_path(&state.local_da_votes, tip, depth))
                    .filter(|(_, reached)| *reached == top);
                match from_tip {
                    Some((payloads, _)) => (Anchor::Tip(tip), payloads),
                    None => (Anchor::Certificate(certificate), payloads),
                }
            }
            None => (
                Anchor::Tip(tip),
                Self::da_voted_path(&state.local_da_votes, tip, depth).0,
            ),
        };
        ChainProposal::new(tip.chain(), anchor, payloads, depth).map_err(|_| ChainError::Context)
    }

    /// Returns the payloads of the contiguous DA choices above `parent`, at most `budget` of
    /// them, and the highest block they reach (`parent` itself when there are none).
    fn da_voted_path(
        votes: &BTreeMap<Height, DaChoice<D>>,
        mut parent: BlockRef<D>,
        budget: usize,
    ) -> (Vec<D>, BlockRef<D>) {
        let mut payloads = Vec::new();
        while payloads.len() < budget {
            let Some(height) = parent.height().get().checked_add(1).map(Height::new) else {
                break;
            };
            let Some(choice) = votes
                .get(&height)
                // A compact path reconstructs headers under the current epoch.
                // Carried blocks enter through a full, current DA certificate.
                .filter(|choice| {
                    choice.header().context().origin().is_none()
                        && choice.header().parent() == parent.digest()
                })
            else {
                break;
            };
            payloads.push(choice.header().body_digest());
            parent = choice.block_ref();
        }
        (payloads, parent)
    }

    /// Encodes the closing reports of every payment chain for a vote on `leader`.
    ///
    /// The reports freeze one complete transcript. They include a reserved vote even while its
    /// private signature is in flight. An older fork contributes nothing once a higher certified
    /// base has displaced it.
    fn closing_reports(&self, leader: &LeaderBlock<S, D>) -> Result<Bytes, ChainError> {
        let mut reports = Vec::new();
        let expected_predecessor = match &self.epoch_state {
            EpochState::Adopted(active) => active.checkpoint.predecessor(),
            EpochState::Root => None,
            EpochState::Opening(opening) => {
                // Before adoption, DA work is disabled. The leader's candidate determines the
                // inherited tips even if this voter prefers another candidate.
                let id = leader.predecessor().ok_or(ChainError::Context)?;
                let genesis = opening.genesis(id).ok_or(ChainError::Context)?;
                for chain in self.config.chain_ids() {
                    if !self.payment_chain(chain) {
                        continue;
                    }
                    let state = &self.da.chains[chain.index()];
                    if state.certified.values().any(|c| c.certificate.is_some())
                        || !state.local_da_votes.is_empty()
                    {
                        return Err(ChainError::Context);
                    }
                    let tip = *genesis.tip(chain).ok_or(ChainError::Context)?;
                    let window = self.chain_limits(chain)?.pipeline_window() as usize;
                    reports.push(
                        PaymentReport::new(ReportBase::Inherited(tip), Vec::new(), window)
                            .map_err(|_| ChainError::Context)?,
                    );
                }
                return Ok(ClosingReport::<S, D>::new(reports).encode());
            }
        };
        if leader.predecessor() != expected_predecessor {
            return Err(ChainError::Context);
        }
        for chain in self.config.chain_ids() {
            if !self.payment_chain(chain) {
                continue;
            }
            let state = &self.da.chains[chain.index()];
            let (_, base) = state
                .certified
                .last_key_value()
                .ok_or(ChainError::Context)?;
            let report_base = match &base.certificate {
                Some(certificate) => ReportBase::Certified(certificate.clone()),
                None => {
                    if base.block != self.da.genesis[chain.index()] {
                        return Err(ChainError::Context);
                    }
                    ReportBase::Inherited(base.block)
                }
            };
            let mut tip = base.block;
            let mut suffix = Vec::new();
            for choice in state
                .local_da_votes
                .range((
                    std::ops::Bound::Excluded(tip.height()),
                    std::ops::Bound::Unbounded,
                ))
                .map(|(_, choice)| choice)
            {
                if choice.header().parent_ref() != tip {
                    break;
                }
                suffix.push(choice.header().clone());
                tip = choice.block_ref();
            }
            let window = self.chain_limits(chain)?.pipeline_window() as usize;
            reports.push(
                PaymentReport::new(report_base, suffix, window).map_err(|_| ChainError::Context)?,
            );
        }
        Ok(ClosingReport::<S, D>::new(reports).encode())
    }

    /// Starts a resumable vote-body pass for `leader` against the current DA frontiers.
    pub(crate) fn begin_vote_body_pass(&self, leader: LeaderBlock<S, D>) -> VoteBodyPass<S, D> {
        VoteBodyPass {
            leader,
            da_frontiers: self
                .da
                .chains
                .iter()
                .map(|chain| {
                    chain
                        .local_da_votes
                        .last_key_value()
                        .map_or(Height::zero(), |(height, _)| *height)
                })
                .collect(),
            chain: 0,
            positions: Vec::with_capacity(self.config.chains()),
            extensions: Vec::with_capacity(self.config.chains()),
            extension_bound: self.config.extension_bound(),
        }
    }

    /// Advances one vote-body pass by one chain, or completes the body once every chain is
    /// projected. A chain's projection is the endorsed proposal prefix, then up to the extension
    /// bound of this node's DA choices above it.
    ///
    /// Each chain costs at most its pipeline depth plus its extension bound in map lookups. A step
    /// therefore stays cheap however deep the proposal reaches, and a body for every chain can
    /// complete within a single drive.
    pub(crate) fn resume_vote_body_pass<H: Hasher<Digest = D>>(
        &self,
        pass: &mut VoteBodyPass<S, D>,
    ) -> Result<VoteBodyProgress<D>, ChainError> {
        if pass.chain == pass.leader.proposals().len() {
            let stats = self.vote_build_stats(pass);
            let body = self.finish_vote_body::<H>(
                &pass.leader,
                take(&mut pass.positions),
                take(&mut pass.extensions),
            )?;
            return Ok(VoteBodyProgress::Complete { body, stats });
        }

        let frontier = *pass
            .da_frontiers
            .get(pass.chain)
            .ok_or(ChainError::Context)?;
        let (position, extension) =
            self.chain_vote_body::<H>(&pass.leader, pass.chain, Some(frontier))?;
        pass.positions.push(position);
        pass.extensions.push(extension);
        pass.chain += 1;
        Ok(VoteBodyProgress::Pending)
    }

    /// Summarizes the body a completed `pass` chose.
    fn vote_build_stats(&self, pass: &VoteBodyPass<S, D>) -> VoteBuildStats {
        let mut stats = VoteBuildStats::default();
        for (((proposal, position), extension), limits) in pass
            .leader
            .proposals()
            .iter()
            .zip(&pass.positions)
            .zip(&pass.extensions)
            .zip(self.limits.iter())
        {
            let full = position.get() as usize == proposal.payloads().len();
            if full {
                stats.eligible_extensions += extension.len();
            }
            stats.short_chains += usize::from(!full);
            let bound = limits.extension_bound() as usize;
            stats.extension_cap_chains += usize::from(bound > 0 && extension.len() == bound);
        }

        // A later DA choice can miss this vote's immutable snapshot even while body construction
        // is still yielding between chains.
        stats.late_da_chains = self
            .da
            .chains
            .iter()
            .zip(&pass.da_frontiers)
            .filter(|(chain, frozen)| {
                chain
                    .local_da_votes
                    .last_key_value()
                    .is_some_and(|(height, _)| height > *frozen)
            })
            .count();
        stats
    }

    /// Projects one chain against contiguous DA choices, ignoring choices above `frontier` when
    /// one is given. The extension holds at most the chain's own extension bound.
    fn chain_vote_body<H: Hasher<Digest = D>>(
        &self,
        leader: &LeaderBlock<S, D>,
        chain: usize,
        frontier: Option<Height>,
    ) -> Result<(Position, Extension<D>), ChainError> {
        if self.config.closing(leader.round().view()) {
            return Ok((Position::new(0), Extension::empty()));
        }
        let proposal = &leader.proposals()[chain];
        let extension_bound = self
            .chain_limits(proposal.anchor().chain())?
            .extension_bound() as usize;
        let votes = &self
            .da
            .chains
            .get(chain)
            .ok_or(ChainError::Context)?
            .local_da_votes;
        let mut parent = proposal.anchor().block_ref::<H>();
        let mut position = 0usize;
        for payload in proposal.payloads() {
            let Some(choice) = Self::next_da_choice(votes, parent, frontier, chain) else {
                break;
            };
            if choice.header().body_digest() != *payload {
                break;
            }
            position += 1;
            parent = choice.block_ref();
        }
        let mut extension_payloads = Vec::with_capacity(extension_bound);
        while extension_payloads.len() < extension_bound {
            let Some(choice) = Self::next_da_choice(votes, parent, frontier, chain) else {
                break;
            };
            extension_payloads.push(choice.header().body_digest());
            parent = choice.block_ref();
        }
        let position = u32::try_from(position).map_err(|_| ChainError::Context)?;
        Ok((
            Position::new(position),
            Extension::new(extension_payloads, extension_bound).map_err(|_| ChainError::Context)?,
        ))
    }

    /// Returns this node's DA choice above `parent` on `chain`, if it is not above `frontier`.
    fn next_da_choice(
        votes: &BTreeMap<Height, DaChoice<D>>,
        parent: BlockRef<D>,
        frontier: Option<Height>,
        chain: usize,
    ) -> Option<&DaChoice<D>> {
        let height = Height::new(parent.height().get().checked_add(1)?);
        if frontier.is_some_and(|frontier| height > frontier) {
            return None;
        }
        let choice = votes.get(&height)?;
        (choice.header().context().origin().is_none()
            && choice.header().chain().index() == chain
            && choice.header().parent() == parent.digest())
        .then_some(choice)
    }

    /// Builds the full vote body for `leader` in one call.
    pub(crate) fn vote_body<H: Hasher<Digest = D>>(
        &self,
        leader: &LeaderBlock<S, D>,
    ) -> Result<VoteBody<D>, ChainError> {
        let mut positions = Vec::with_capacity(self.config.chains());
        let mut extensions = Vec::with_capacity(self.config.chains());
        for chain in 0..leader.proposals().len() {
            let (position, extension) = self.chain_vote_body::<H>(leader, chain, None)?;
            positions.push(position);
            extensions.push(extension);
        }
        self.finish_vote_body::<H>(leader, positions, extensions)
    }

    /// Assembles the vote body for `leader`, with closing reports in a closing view.
    ///
    /// The scheduled, timeout, and V-QC-triggered paths all sign the transcript this builds.
    fn finish_vote_body<H: Hasher<Digest = D>>(
        &self,
        leader: &LeaderBlock<S, D>,
        positions: Vec<Position>,
        extensions: Vec<Extension<D>>,
    ) -> Result<VoteBody<D>, ChainError> {
        let body = VoteBody::for_leader(
            DigestedLeader::new::<H>(leader),
            positions,
            extensions,
            self.config,
        )
        .map_err(|_| ChainError::Context)?;
        if self.config.closing(leader.round().view()) {
            return Ok(body.with_reports(self.closing_reports(leader)?));
        }
        Ok(body)
    }
}
