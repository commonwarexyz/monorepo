//! Transaction-chain state: data availability, the local producer, DA signing reservations, and
//! the capabilities they issue.
//!
//! [`ChainState`] composes the per-chain DA state (`da.rs`), the local producer's pipeline
//! (`producer.rs`), and the DA signing choices (`signing.rs`). Vote bodies and chain proposals are
//! built in `vote_body.rs`. Verified blocks reach their chain plane in `eligibility.rs` through
//! [`ValidatorCommand::Observe`].

use super::{
    accountability::AccountabilityState,
    capability::{
        Capabilities, Capability, ChainCommand, ObservedBlock, ValidatorAnchor, ValidatorCommand,
    },
    da::{DaChoice, DaState},
    durability::{OrdinaryCarry, SignRequest},
    producer::ProducerState,
    signing::{ReservationBook, ReservationError},
    verification::Observation,
};
use crate::{
    Epochable as _, History,
    multimmit::{
        config::{EpochState, Profile, ProposalPolicy, Role},
        scheme::Scheme,
        types::{
            Artifact, ArtifactId, BlockRef, ChainId, ChainLimits, CodecConfig, Context,
            DaCertificate, PathLimits, SignedTransactionBlock,
        },
    },
    types::{Epoch, Height, Participant, View},
};
use commonware_cryptography::{Digest, Hasher};
use std::{collections::BTreeMap, ops::Bound, sync::Arc};

/// Walk to the epoch genesis or join an exact branch at the plane's retired height.
pub(super) fn parent_history<D: Digest>(
    mut block: BlockRef<D>,
    anchor: BlockRef<D>,
    prefixes: Option<&BTreeMap<BlockRef<D>, History<D>>>,
    previous: impl Fn(BlockRef<D>) -> Option<BlockRef<D>>,
) -> History<D> {
    // Leave the last block for the prefix lookup.
    let mut commitments = Vec::new();
    while block.height() > anchor.height() {
        let Some(parent) = previous(block) else {
            break;
        };
        commitments.push(block.digest());
        block = parent;
    }

    // A certificate fixes the voting anchor. A pending validation can still
    // reach a different block at the same height.
    //
    //     G +-- L1 (certified)
    //       +-- R1 -- R2 -- R3 (pending)
    let anchored = if let Some(branches) = prefixes
        && let Some(mut prefix) = branches.get(&block)
    {
        // A late header can connect the selected branch to a link retained
        // only on a rival. All paths end at the same height. Visit longer
        // paths in order so one match can expose the next.
        //
        //     retained    G -> B1 -> L2
        //     selected         B1 -> R2 -> R3
        let mut longer: Vec<&History<D>> = Vec::new();
        if !prefix.is_anchored() {
            let len = prefix.commitments().len();
            longer.extend(branches.values().filter(|p| p.commitments().len() > len));
            longer.sort_unstable_by_key(|p| p.commitments().len());
        }
        if commitments.is_empty() && longer.is_empty() {
            return prefix.clone();
        }

        // Each match contributes only the links below the shared header.
        commitments.extend(prefix.commitments().iter().rev().copied());
        for path in longer {
            let held = path.commitments();
            let selected = prefix.commitments();
            let shared = held.len() - selected.len();
            if held[shared] == selected[0] {
                commitments.extend(held[..shared].iter().rev().copied());
                prefix = path;
            }
        }
        prefix.is_anchored()
    } else {
        commitments.push(block.digest());
        prefixes.is_none() && block == anchor
    };
    commitments.reverse();
    if anchored {
        History::anchored(commitments)
    } else {
        History::suffix(commitments)
    }
}

/// The greatest known, DA-certified, and locally DA-voted heights on one chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainHeights {
    /// The greatest height this node can use: its floor, a certificate, a validated offer, a DA
    /// choice, or its own production.
    pub(crate) known: Height,
    /// The greatest height holding a DA certificate, or zero when none is held.
    pub(crate) certified: Height,
    /// The greatest height this node DA-voted, or its retired frontier when it holds no choice.
    pub(crate) da_voted: Height,
}

/// Returns whether `participant` forwards [`ChainState::unplaced_certificates`] on entry to
/// `view`, among `participants` validators.
///
/// Each view's candidate forwarders are `f + 1` consecutive participants, so the next leader
/// receives at most `f + 1` copies of each certificate per view. A candidate sends only
/// certificates it holds, never sends to itself, and never forwards its own chain's certificates.
/// A view therefore delivers a correct copy only when some candidate is a correct holder.
///
/// When every correct validator holds the certificate, as with a correct producer, at least one
/// candidate is correct. A correct copy then arrives unless every correct candidate is the producer
/// or the next leader.
///
/// The window advances by `f + 1` participants per view, so every validator is a candidate within
/// any `ceil(n / (f + 1))` consecutive views of one pass over the `n`-entry leader schedule. Each
/// pass also shifts the window by `f + 1`. Within `ceil(n / (f + 1))` passes, or at most
/// `n * ceil(n / (f + 1))` views, every validator is therefore a candidate on the entry before
/// every schedule position. A certificate that one correct forwarder holds reaches every scheduled
/// leader, whatever the schedule.
pub(crate) fn forwards_at(view: View, participant: Participant, codec: CodecConfig) -> bool {
    let width = codec.safe_rank() as u64;
    let count = codec.participants() as u64;
    let view = view.get();
    let rotation = ((view % count) + (view / count) % count) % count;
    let start = rotation * width % count;
    (u64::from(participant.get()) + count - start) % count < width
}

/// Chain state owned by the deterministic machine.
///
/// The DA choices, producer headers, and DA signing reservations mirror durable state. Everything
/// else can be rebuilt from admitted artifacts and durable anchors. [`Self::reserve_signing`] and
/// [`Self::replay_signing`] maintain the reservations.
pub(crate) struct ChainState<S: Scheme, D: Digest> {
    /// The epoch's codec configuration.
    pub(super) config: CodecConfig,
    /// Whether the epoch's parameters enable payments.
    pub(super) payments: bool,
    /// The epoch's lifecycle state. Closing reports derive their expected predecessor from it.
    pub(super) epoch_state: EpochState<D>,
    /// The state transferred from the previous epoch. Its DA choices veto conflicting votes.
    pub(super) imported: Option<Arc<crate::multimmit::epoch::seal::Transfer<D>>>,
    /// How this node selects anchors and blocks for its chain proposals.
    pub(super) proposal_policy: ProposalPolicy,
    /// The epoch this state serves.
    pub(super) epoch: Epoch,
    /// This node's participant when it validates, or `None` when it observes.
    pub(super) me: Option<Participant>,
    /// The number of DA votes that certify a block.
    pub(super) da_quorum: usize,
    /// Each chain's path limits.
    pub(super) limits: ChainLimits,
    /// The highest held certificate height each chain had above its placed tip at the last view
    /// entry. [`Self::unplaced_certificates`] reads and updates it.
    unplaced: Vec<Option<Height>>,
    /// Whether any chain is certified-only, so [`Self::unplaced_certificates`] has work to do.
    forwards: bool,
    /// Whether any chain's placement implies a certificate (`d = 0` and `e = 0`), so that
    /// certificates may need to be recovered from peers.
    implies_certificates: bool,
    /// The first authenticated producer header at each retained position
    /// supplies ancestry even after DA has settled it.
    pub(super) accountability: AccountabilityState<D>,
    /// The per-chain DA state.
    pub(super) da: DaState<S, D>,
    /// The local producer's pipeline, when this node produces a chain.
    pub(super) producer: Option<ProducerState<D>>,
    /// Reserved DA signing choices, each keyed by its effect and held as its shared requests.
    pub(super) signing: ReservationBook<Arc<[SignRequest<S, D>]>>,
    /// Work issued since the reducer last took it.
    pub(super) capabilities: Capabilities<S, D>,
}

impl<S: Scheme, D: Digest> ChainState<S, D> {
    /// Creates the chain state for the profile, with a producer pipeline when this validator
    /// produces a chain.
    pub(crate) fn new(profile: &Profile<D>) -> Self {
        let genesis = profile.protocol().genesis().tips().to_vec();
        let me = match profile.role() {
            Role::Validator(participant) => Some(participant),
            Role::Observer => None,
        };
        let producer = me
            .and_then(|participant| profile.protocol().producer_chain(participant))
            .and_then(|chain| {
                let tip = genesis.get(chain.index()).copied()?;
                Some(ProducerState::new(
                    chain,
                    tip,
                    profile.tuning().production_interval,
                ))
            });
        let config = profile.codec();
        Self {
            config,
            epoch_state: profile.protocol().state.clone(),
            imported: profile.protocol().imported(),
            payments: profile.protocol().parameters().payments(),
            proposal_policy: profile.tuning().proposal_policy,
            epoch: profile.protocol().epoch(),
            me,
            da_quorum: config.da_quorum(),
            limits: profile.protocol().chain_limits().clone(),
            unplaced: vec![None; genesis.len()],
            forwards: profile
                .protocol()
                .chain_limits()
                .iter()
                .any(PathLimits::certified_only),
            implies_certificates: profile
                .protocol()
                .chain_limits()
                .iter()
                .any(|limits| limits.certified_only() && limits.extension_bound() == 0),
            accountability: AccountabilityState::new(profile.resources().max_cached_artifacts()),
            da: DaState::new(genesis),
            producer,
            signing: ReservationBook::new(profile.resources().max_outbox_effects()),
            capabilities: Vec::new(),
        }
    }

    /// Returns whether the previous epoch's DA choices permit a vote for `header`.
    ///
    /// A previous choice vetoes a conflicting header but never supplies current availability.
    pub(crate) fn permits_vote<H: Hasher<Digest = D>>(
        &self,
        header: &crate::multimmit::types::TransactionBlockHeader<D>,
    ) -> bool {
        self.imported
            .as_ref()
            .and_then(|previous| previous.choices.get(&(header.chain(), header.height())))
            .is_none_or(|prior| *prior == header.digest::<H>())
    }

    /// Returns whether any chain's placement implies a DA certificate, as
    /// [`Self::placement_implies_certificate`] defines it.
    pub(crate) const fn implies_certificates(&self) -> bool {
        self.implies_certificates
    }

    /// Returns whether placing `chain` above a height implies a DA certificate at or above that
    /// height. This holds when the chain proposes no uncertified blocks (`d = 0`) and votes extend
    /// it by none (`e = 0`).
    pub(crate) fn placement_implies_certificate(&self, chain: ChainId) -> bool {
        self.limits
            .get(chain)
            .is_some_and(|limits| limits.certified_only() && limits.extension_bound() == 0)
    }

    /// Returns the path limits of `chain`.
    pub(super) fn chain_limits(&self, chain: ChainId) -> Result<PathLimits, ChainError> {
        self.limits.get(chain).ok_or(ChainError::Context)
    }

    pub(super) fn payment_chain(&self, chain: ChainId) -> bool {
        self.payments && self.placement_implies_certificate(chain)
    }

    /// Returns `chain`'s pipeline window: how many blocks a producer prepares above its window
    /// base and a validator DA-votes above the certified anchor. A chain outside the epoch takes
    /// the largest window of any chain.
    pub(super) fn pipeline_window(&self, chain: ChainId) -> u64 {
        let limits = self.limits.get(chain).unwrap_or(self.limits.max());
        u64::from(limits.pipeline_window())
    }

    /// Returns whether any chain is certified-only, so its certificates may need forwarding.
    pub(crate) const fn forwards_certificates(&self) -> bool {
        self.forwards
    }

    /// Returns the certificates to forward to an upcoming leader at a view entry, given each
    /// chain's tip in the anchor the view's proposals build on.
    ///
    /// A proposal places a certified-only chain's block only through a certificate the leader
    /// holds, so a producer that withholds its certificate from leaders would stall the chain. For
    /// each such chain, this returns the highest held certificate when a certificate held at the
    /// previous view entry is still above the placed tip. The cost is bounded at one certificate
    /// per certified-only chain per view entry. It is often redundant, since a leader that received
    /// the certificate just after proposing still leaves it unplaced for one more view.
    ///
    /// The chain this node produces is skipped. Its certificates leave only through the producer's
    /// durable publication, and that publication retries until a later certificate supersedes it.
    /// Forwarding therefore sends only certificates this node received or recovered as a
    /// non-producer.
    pub(crate) fn unplaced_certificates(
        &mut self,
        placed: &[BlockRef<D>],
    ) -> Vec<DaCertificate<S, D>> {
        let mut forwards = Vec::new();
        if !self.forwards {
            return forwards;
        }
        let own = self.producer.as_ref().map(|producer| producer.chain);
        for (((da, limits), previous), placed) in self
            .da
            .chains
            .iter()
            .zip(self.limits.iter())
            .zip(&mut self.unplaced)
            .zip(placed)
        {
            if !limits.certified_only() || own == Some(placed.chain()) {
                continue;
            }
            let unplaced = da
                .certified
                .range((Bound::Excluded(placed.height()), Bound::Unbounded))
                .rev()
                .find_map(|(height, certified)| Some((*height, certified.certificate.as_ref()?)));
            if let Some((_, certificate)) = unplaced
                && previous.is_some_and(|height| height > placed.height())
            {
                forwards.push(certificate.clone());
            }
            *previous = unplaced.map(|(height, _)| height);
        }
        forwards
    }

    /// Capture the links a plane will lose when it settles this height.
    pub(super) fn validator_anchor<H: Hasher<Digest = D>>(
        &self,
        block: BlockRef<D>,
        carry: &OrdinaryCarry<S, D>,
    ) -> ValidatorAnchor<D> {
        let da = &self.da.chains[block.chain().index()];
        let mut prefixes = BTreeMap::new();

        // A custodied child can name a rival that the validator never received.
        // After recovery only the child may remain in the producer's active run.
        //
        //     G -> L1 (certified)
        //      \-> R1 -> R2 (custodied)
        let local = self
            .producer
            .as_ref()
            .filter(|p| p.chain == block.chain())
            .and_then(|p| p.headers.range(block.height()..).next())
            .map(|(height, header)| {
                if *height == block.height() {
                    header.block_ref::<H>()
                } else {
                    header.parent_ref()
                }
            })
            .filter(|tip| tip.height() == block.height());
        for tip in std::iter::once(block)
            .chain(da.branches_at(block.height()))
            .chain(local)
        {
            prefixes
                .entry(tip)
                .or_insert_with(|| self.parent_history::<H>(tip, carry));
        }
        ValidatorAnchor { block, prefixes }
    }

    /// Preserve the incomplete paths a validator receives at settlement or restart.
    pub(super) fn remember_branches(&mut self, anchor: &ValidatorAnchor<D>) {
        self.da.chains[anchor.block.chain().index()].suffixes = anchor
            .prefixes
            .iter()
            .filter(|(_, history)| !history.is_anchored())
            .map(|(&tip, history)| (tip, Arc::clone(history.commitments())))
            .collect();
    }

    /// Publish the exact branches that pending descendants can still reference.
    pub(super) fn emit_validator_anchor<H: Hasher<Digest = D>>(
        &mut self,
        block: BlockRef<D>,
        carry: &OrdinaryCarry<S, D>,
    ) {
        let mut position = self.capabilities.len();
        let index = block.chain().index();
        let mut anchor;
        if block.height() > self.da.chains[index].data_retired_through {
            anchor = self.validator_anchor::<H>(block, carry);
            self.remember_branches(&anchor);
        } else {
            // A complete path cannot grow. Each incomplete path already
            // includes every link from its tip down to the first gap.
            anchor = ValidatorAnchor {
                block,
                prefixes: BTreeMap::new(),
            };

            // A late link may outlive its proposal in the validator. Remember up
            // to one pipeline of links below the certified header. Older links
            // can still come from live holders, but successive retired proposals
            // cannot grow this snapshot for the rest of the epoch.
            let limit = (self.pipeline_window(block.chain()) as usize).saturating_add(2);
            let mut suffixes = std::mem::take(&mut self.da.chains[index].suffixes);

            // Join at the oldest exact reference of each surviving path.
            //
            //    late proof   settled paths
            //    G -> B1      B1 -> B2 +-> L3 (certified)
            //                          +-> R3 (retired) -> R4 (pending)
            suffixes.retain_mut(|(tip, suffix)| {
                let (&oldest, tail) = suffix.split_first().expect("a branch includes its tip");
                let height = tip
                    .height()
                    .get()
                    .checked_sub(tail.len() as u64)
                    .expect("a branch cannot extend below height zero");
                let first = BlockRef::new(tip.chain(), Height::new(height), oldest);
                let prefix = self.parent_history::<H>(first, carry);
                if prefix.commitments().len() == 1 {
                    return true;
                }
                let joined =
                    Arc::<[D]>::from_iter(prefix.commitments().iter().chain(tail).copied());
                let history = if prefix.is_anchored() {
                    History::anchored(joined)
                } else {
                    let keep = joined.len().min(limit);
                    if keep > suffix.len() {
                        *suffix = if keep == joined.len() {
                            Arc::clone(&joined)
                        } else {
                            Arc::from(&joined[joined.len() - keep..])
                        };
                    }
                    History::suffix(joined)
                };
                anchor.prefixes.insert(*tip, history);
                !prefix.is_anchored()
            });
            self.da.chains[index].suffixes = suffixes;
            if anchor.prefixes.is_empty() {
                return;
            }

            // A plane can dispatch after each command. Fold a refresh into
            // the queued advance, or publish it before this chain's children.
            // Actual advances and vote choices keep their original order.
            for (i, capability) in self.capabilities.iter_mut().enumerate().rev() {
                let Capability::Validator(chain, command) = capability else {
                    continue;
                };
                if *chain != block.chain() {
                    continue;
                }
                match command {
                    ValidatorCommand::AnchorAdvanced(queued) => {
                        assert_eq!(queued.block, block, "a refresh must name the settled tip");
                        queued.extend(anchor);
                        return;
                    }
                    ValidatorCommand::Observe(_) => position = i,
                    ValidatorCommand::Chosen(_) => {}
                }
            }
        }
        self.capabilities.insert(
            position,
            Capability::Validator(block.chain(), ValidatorCommand::AnchorAdvanced(anchor)),
        );
    }

    /// Prunes chain work made obsolete by a durably recorded DA certificate.
    pub(crate) fn compact_certified<H: Hasher<Digest = D>>(
        &mut self,
        certificate: &DaCertificate<S, D>,
        retired: Height,
        live_carry: Option<&OrdinaryCarry<S, D>>,
    ) -> Result<(), ChainError> {
        let block = certificate.block_ref::<H>();
        let applied = self
            .da
            .chains
            .get(block.chain().index())
            .ok_or(ChainError::Context)?
            .data_retired_through;
        if retired < applied || retired > block.height() {
            return Err(ChainError::Context);
        }

        // Capture live branches before retirement. Recovery seeds each plane once
        // from the authenticated state at the end of replay.
        let window = self.pipeline_window(block.chain());
        self.da.install_certificate(block, certificate.clone())?;
        if let Some(carry) = live_carry {
            self.emit_validator_anchor::<H>(block, carry);
        }
        self.da.retire(block, retired, window);
        if let Some(producer) = self
            .producer
            .as_mut()
            .filter(|producer| producer.chain == block.chain())
        {
            producer
                .headers
                .retain(|height, _| *height > block.height());
            if producer.produced.height() <= block.height() {
                self.advance_produced::<H>(block);
            }
        }

        // Only surviving choices belong in the live plane's eligibility check.
        if live_carry.is_some() {
            self.emit_validator_chosen(block.chain());
        }
        Ok(())
    }

    /// Routes a chain's current durable DA choices above the anchor to its chain plane so the
    /// plane's eligibility read-copy stays a lower-bound mirror of the machine's durable record.
    pub(super) fn emit_validator_chosen(&mut self, chain: ChainId) {
        let choices = self.da.choices_above_floor(chain);
        self.capabilities.push(Capability::Validator(
            chain,
            ValidatorCommand::Chosen(choices),
        ));
    }

    /// Returns the greatest locally usable, DA-certified, and locally DA-voted height on every
    /// chain.
    pub(crate) fn tip_heights(&self) -> Vec<ChainHeights> {
        self.da
            .genesis
            .iter()
            .zip(&self.da.chains)
            .enumerate()
            .map(|(index, (floor, chain))| {
                let certified = chain.certified_height();

                // The chain plane owns the block store. The reach of its offered run is the highest
                // locally validated height the machine still tracks for this chain.
                let locally_valid = Some(chain.ready_through);
                let da_voted = chain
                    .local_da_votes
                    .last_key_value()
                    .map(|(height, _)| *height);
                let produced = self
                    .producer
                    .as_ref()
                    .map(|producer| producer.produced)
                    .filter(|tip| tip.chain().index() == index)
                    .map(|tip| tip.height());
                let known = [
                    Some(floor.height()),
                    Some(certified),
                    locally_valid,
                    da_voted,
                    produced,
                ]
                .into_iter()
                .flatten()
                .max()
                .expect("every chain must have a floor");

                // Retention drops DA votes at or below the retired frontier. An empty vote map
                // therefore reports that frontier, and never a height below the genesis floor.
                let da_voted =
                    da_voted.unwrap_or_else(|| chain.data_retired_through.max(floor.height()));

                ChainHeights {
                    known,
                    certified,
                    da_voted,
                }
            })
            .collect()
    }

    /// Records a verified producer header, DA vote, or DA certificate.
    pub(crate) fn observe<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        artifact: &Artifact<S, D>,
    ) -> Result<(), ChainError> {
        let block_ref = match artifact {
            Artifact::TransactionBlock(block) => Some(block.header().block_ref::<H>()),
            Artifact::DaVote(vote) => Some(vote.header().block_ref::<H>()),
            Artifact::DaCertificate(certificate) => Some(certificate.block_ref::<H>()),
            _ => None,
        };
        if block_ref.is_some_and(|block| {
            self.da
                .genesis
                .get(block.chain().index())
                .is_some_and(|genesis| block.height() <= genesis.height())
        }) {
            return Ok(());
        }
        match artifact {
            Artifact::TransactionBlock(block) => {
                // The machine records producer ancestry before the block leaves for its chain's
                // chain plane, so observation identity and order stay with the machine. The block
                // store and application validation live in the plane. Competing blocks at one
                // height are all routed, and accountability handles the equivocation.
                if !self.da.record_header::<H>(block.header())? {
                    return Err(ChainError::ProducerConflict);
                }

                // Keep the equivocation evidence, but never let an ineligible rival displace the
                // transferable block in the plane's offer.
                if !self.permits_vote::<H>(block.header()) {
                    return Ok(());
                }
                let custodied = self.custody_ancestors(block.header());
                self.capabilities.push(Capability::Validator(
                    block.header().chain(),
                    ValidatorCommand::Observe(ObservedBlock {
                        id,
                        observation,
                        block: Arc::new(block.clone()),
                        custodied,
                    }),
                ));
            }
            Artifact::DaVote(vote) => {
                // Only the chain's producer uses shares. Its DA recovery task pools them and
                // decides recovery, while the machine still assigns their observation identity.
                let chain = vote.header().chain();
                if self.produces(chain) {
                    self.capabilities.push(Capability::ChainDa(
                        chain,
                        ChainCommand::Observe(Arc::new(vote.clone())),
                    ));
                }
            }
            Artifact::DaCertificate(certificate) => {
                if !self.da.record_header::<H>(certificate.header())? {
                    return Err(ChainError::CertifiedConflict);
                }
                self.da
                    .observe_certificate::<H>(id, observation, certificate)?;
            }
            _ => return Ok(()),
        }
        Ok(())
    }

    /// Drops the state an artifact that failed verification left behind.
    pub(crate) fn reject_unverified<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        artifact: &Artifact<S, D>,
    ) -> Result<(), ChainError> {
        match artifact {
            // A block is routed to its chain plane only after producer-signature verification.
            // A block that failed verification was never stored by the machine or routed, so it
            // leaves nothing to drop.
            Artifact::TransactionBlock(_) => {}
            Artifact::DaCertificate(certificate) => {
                self.da.reject_certificate::<H>(id, certificate)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Returns every application payload whose recovered local authority requires reverification.
    pub(crate) fn recovered_payloads(&self) -> Vec<(Context<D>, D)> {
        let mut headers = self
            .producer
            .iter()
            .flat_map(|producer| producer.headers.values())
            .chain(
                self.da
                    .chains
                    .iter()
                    .flat_map(|chain| chain.local_da_votes.values())
                    .map(DaChoice::header),
            )
            .cloned()
            .collect::<Vec<_>>();
        headers.sort_by_key(|header| {
            (
                header.chain(),
                header.height(),
                header.parent(),
                header.body_digest(),
            )
        });
        headers.dedup();
        headers
            .iter()
            .map(|header| (Context::from(header), header.body_digest()))
            .collect()
    }

    /// Returns the eligible DA votes a validator may reserve, as [`DaState::ready_votes`]
    /// describes.
    pub(crate) fn ready_da_votes(
        &self,
        limit: usize,
        run_limit: usize,
        credit: &[usize],
    ) -> (Vec<Arc<SignedTransactionBlock<S, D>>>, bool) {
        if self.me.is_none() {
            return (Vec::new(), false);
        }
        self.da.ready_votes(limit, run_limit, credit)
    }

    /// Returns the chain of the first offered eligible vote `select` accepts, for a validator.
    pub(crate) fn selected_da_chain(
        &self,
        select: impl FnMut(ChainId, Height) -> bool,
    ) -> Option<ChainId> {
        self.me?;
        self.da.selected_chain(select)
    }

    /// Takes the work issued since the last call.
    pub(crate) fn take_capabilities(&mut self) -> Capabilities<S, D> {
        std::mem::take(&mut self.capabilities)
    }
}

/// A malformed application completion or contradictory chain fact.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ChainError {
    #[error("chain object is outside the configured epoch context")]
    Context,
    #[error("chain job identifier exhausted")]
    IdentifierExhausted,
    #[error("chain height overflow")]
    HeightOverflow,
    #[error("application completion does not match its exact job")]
    CompletionMismatch,
    #[error("conflicting data-availability certificates were admitted")]
    CertifiedConflict,
    #[error("local producer choices conflict")]
    ProducerConflict,
    #[error("local data-availability vote choices conflict")]
    DaVoteConflict,
    #[error("signing reservation failed: {0}")]
    Reservation(ReservationError),
}
