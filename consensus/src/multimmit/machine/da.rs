//! DA state per producer chain: this node's DA choices, the certified tips and the certificates
//! offered for them, and producer ancestry.
//!
//! A DA choice is this node's one DA vote at one height of one chain, and the choices mirror
//! durable state. Certificates are offered per block. The earliest verified one becomes the
//! chain's certified tip, and blocks that equivocate at one height keep separate candidates.

use super::{
    chain::ChainError,
    durability::Retained,
    util::{ObservedList, retire_prefix},
    verification::Observation,
};
use crate::{
    multimmit::{
        scheme::Scheme,
        types::{
            ArtifactId, BlockRef, ChainId, DaCertificate, SignedTransactionBlock,
            TransactionBlockHeader,
        },
    },
    types::Height,
};
use commonware_cryptography::{Digest, Hasher};
use core::ops::Bound;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    sync::Arc,
};

/// This node's DA vote at one height of one chain.
#[derive(Clone, Debug)]
pub(crate) struct DaChoice<D: Digest> {
    header: TransactionBlockHeader<D>,
    block_ref: BlockRef<D>,
}

/// Returns the highest height of a chain whose blocks the engine never verifies again once a DA
/// certificate retires the chain through `retired`.
///
/// The live voter keeps recent choices for endorsing proposals with older anchors. Recovery needs
/// only outstanding choices above the certified tip.
pub(crate) const fn released(retired: Height, pipeline_window: u64) -> Height {
    Height::new(retired.get().saturating_sub(pipeline_window))
}

impl<D: Digest> DaChoice<D> {
    /// Returns the voted header.
    pub(crate) const fn header(&self) -> &TransactionBlockHeader<D> {
        &self.header
    }

    /// Returns the voted block reference.
    pub(crate) const fn block_ref(&self) -> BlockRef<D> {
        self.block_ref
    }
}

#[cfg(test)]
impl<D: Digest> DaChoice<D> {
    /// Builds a choice directly, for chain-plane unit tests that seed the read-copy.
    pub(crate) const fn for_test(
        header: TransactionBlockHeader<D>,
        block_ref: BlockRef<D>,
    ) -> Self {
        Self { header, block_ref }
    }
}

/// A certified block and, once held, its certificate.
#[derive(Clone, Debug)]
pub(super) struct Certified<S: Scheme, D: Digest> {
    pub(super) block: BlockRef<D>,
    pub(super) certificate: Option<DaCertificate<S, D>>,
}

/// One certificate offered for a block, and whether its verification completed.
#[derive(Clone, Debug)]
struct CertificateCandidate<S: Scheme, D: Digest> {
    certificate: DaCertificate<S, D>,
    ready: bool,
}

/// Certificates offered for one block by artifact, earliest first.
type CertificateCandidates<S, D> = ObservedList<ArtifactId<D>, CertificateCandidate<S, D>>;

/// DA state for one producer chain.
///
/// `local_da_votes` mirrors the durable DA choices. Every other field is derived from admitted
/// artifacts and durable anchors, so it can be dropped and rebuilt without changing normalized
/// protocol state.
pub(super) struct PerChainDa<S: Scheme, D: Digest> {
    /// This node's DA choices by height, mirroring durable state.
    pub(super) local_da_votes: BTreeMap<Height, DaChoice<D>>,
    /// The last choice connected by parent hashes to the durable certified tip. An intervening
    /// rival certificate can disconnect old votes without clearing their signing heights.
    voted_tip: BlockRef<D>,
    /// The greatest height this node has DA-voted or seen certified. New DA votes start above it.
    pub(super) da_safe_through: Height,
    /// The height through which this chain's state is retired.
    pub(super) data_retired_through: Height,
    /// Reserved DA votes whose signing is in flight, in ascending height order.
    ///
    /// A chain reserves at most one run at a time, and completions consume the queue front in
    /// order. The queue is therefore also the expected application sequence.
    pub(super) pending_da_votes: VecDeque<TransactionBlockHeader<D>>,
    /// Certified blocks by height, with their certificates once held.
    pub(super) certified: BTreeMap<Height, Certified<S, D>>,
    /// Certificates offered for blocks not yet certified, by height and then block, so blocks
    /// that equivocate at one height keep separate candidates.
    candidates: BTreeMap<Height, BTreeMap<BlockRef<D>, CertificateCandidates<S, D>>>,
    /// The parent each observed header names, by height and then block.
    ancestry: BTreeMap<Height, BTreeMap<BlockRef<D>, BlockRef<D>>>,
    /// Incomplete paths shared with the validator. A late certificate can fill
    /// a gap even after an intermediate header retires.
    pub(super) suffixes: Vec<(BlockRef<D>, Arc<[D]>)>,
    /// Parent links and the number of holders that outlive ordinary DA retirement.
    retained: BTreeMap<BlockRef<D>, (BlockRef<D>, usize)>,
    /// The contiguous eligible DA-vote run the chain plane last offered, lowest height first. The
    /// machine drains it in its reservation loop and reads it synchronously at vote and proposal
    /// time as its copy of the plane's eligible frontier.
    offered: Vec<Arc<SignedTransactionBlock<S, D>>>,
    /// The greatest height `offered` reaches, or the certified anchor when empty. It is a safe
    /// lower bound on the plane's true frontier, since the machine mints every durable choice.
    pub(super) ready_through: Height,
}

impl<S: Scheme, D: Digest> PerChainDa<S, D> {
    fn new(genesis: BlockRef<D>) -> Self {
        Self {
            local_da_votes: BTreeMap::new(),
            voted_tip: genesis,
            da_safe_through: genesis.height(),
            data_retired_through: genesis.height(),
            pending_da_votes: VecDeque::new(),
            certified: BTreeMap::from([(
                genesis.height(),
                Certified {
                    block: genesis,
                    certificate: None,
                },
            )]),
            candidates: BTreeMap::new(),
            ancestry: BTreeMap::new(),
            suffixes: Vec::new(),
            retained: BTreeMap::new(),
            offered: Vec::new(),
            ready_through: genesis.height(),
        }
    }

    /// A link below the tip can extend any branch. A link at the tip's height
    /// can extend a rival still named by a custodied descendant.
    pub(super) fn settled_at_or_above(&self, height: Height) -> Option<BlockRef<D>> {
        let settled = self.data_retired_through;
        if height > settled {
            return None;
        }
        self.certified.get(&settled).map(|tip| tip.block)
    }

    /// Pending descendants can follow any observed header at the retiring height.
    pub(super) fn branches_at(&self, height: Height) -> impl Iterator<Item = BlockRef<D>> + '_ {
        self.ancestry
            .get(&height)
            .into_iter()
            .flat_map(|links| links.keys().copied())
    }

    /// Signing and publishing a DA vote keep the exact header of the
    /// recorded choice. A covered vote or a rival can lack that choice.
    fn retained_block<H: Hasher<Digest = D>>(
        &self,
        header: &TransactionBlockHeader<D>,
    ) -> BlockRef<D> {
        self.local_da_votes
            .get(&header.height())
            .filter(|choice| choice.header() == header)
            .map_or_else(|| header.block_ref::<H>(), DaChoice::block_ref)
    }

    /// Recovery restores choices and certified tips without rebuilding every observed link.
    pub(super) fn parent_of(&self, block: BlockRef<D>) -> Option<BlockRef<D>> {
        let height = block.height();
        if let Some(parent) = self
            .ancestry
            .get(&height)
            .and_then(|links| links.get(&block))
        {
            return Some(*parent);
        }
        if let Some(choice) = self.local_da_votes.get(&height)
            && choice.block_ref() == block
        {
            return Some(choice.header().parent_ref());
        }
        if let Some(&(parent, _)) = self.retained.get(&block) {
            return Some(parent);
        }
        let certified = self
            .certified
            .get(&height)
            .filter(|entry| entry.block == block)?;
        Some(certified.certificate.as_ref()?.header().parent_ref())
    }

    /// Returns whether `header` directly extends `voted_tip`.
    fn extends_tip(&self, header: &TransactionBlockHeader<D>) -> bool {
        header.chain() == self.voted_tip.chain()
            && self.voted_tip.height().get().checked_add(1) == Some(header.height().get())
            && header.parent() == self.voted_tip.digest()
    }

    /// Advances `voted_tip` over the choices that extend it by parent hash.
    fn chase_voted_run(&mut self) {
        while let Some(next) = self.voted_tip.height().get().checked_add(1) {
            let Some(choice) = self.local_da_votes.get(&Height::new(next)) else {
                break;
            };
            if choice.header.parent() != self.voted_tip.digest() {
                break;
            }
            self.voted_tip = choice.block_ref;
        }
    }

    /// Returns the greatest height holding a DA certificate, or zero when none is held.
    pub(super) fn certified_height(&self) -> Height {
        self.certified
            .iter()
            .rev()
            .find(|(_, certified)| certified.certificate.is_some())
            .map_or(Height::zero(), |(height, _)| *height)
    }

    /// Returns the certificates offered for `block`.
    fn candidates_mut(&mut self, block: BlockRef<D>) -> &mut CertificateCandidates<S, D> {
        self.candidates
            .entry(block.height())
            .or_default()
            .entry(block)
            .or_default()
    }

    /// Removes and returns the certificates offered for `block`.
    fn take_candidates(&mut self, block: BlockRef<D>) -> Option<CertificateCandidates<S, D>> {
        let at_height = self.candidates.get_mut(&block.height())?;
        let candidates = at_height.remove(&block);
        if at_height.is_empty() {
            self.candidates.remove(&block.height());
        }
        candidates
    }
}

/// DA state for every producer chain, indexed by [`ChainId`].
pub(crate) struct DaState<S: Scheme, D: Digest> {
    /// Each chain's genesis tip, below which nothing is retained.
    pub(super) genesis: Vec<BlockRef<D>>,
    /// Each chain's DA state.
    pub(super) chains: Vec<PerChainDa<S, D>>,
    /// The chain after the last DA-vote reservation, where round-robin selection resumes.
    next_da_chain: usize,
    /// Certificates dropped when another candidate for their block was installed.
    discarded_certificates: Vec<ArtifactId<D>>,
}

impl<S: Scheme, D: Digest> DaState<S, D> {
    /// Creates DA state with each chain certified at its genesis tip.
    pub(super) fn new(genesis: Vec<BlockRef<D>>) -> Self {
        let chains = genesis.iter().copied().map(PerChainDa::new).collect();
        Self {
            genesis,
            chains,
            next_da_chain: 0,
            discarded_certificates: Vec::new(),
        }
    }

    /// Hold a link for one signed proposal, vote or signing reservation.
    /// Return the settled tip when the link can extend its current prefix.
    pub(super) fn retain_link<H: Hasher<Digest = D>>(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) -> Option<BlockRef<D>> {
        let chain = &mut self.chains[header.chain().index()];
        let block = chain.retained_block::<H>(header);
        let refresh = chain
            .settled_at_or_above(block.height())
            .filter(|_| chain.parent_of(block).is_none());
        let (_, holders) = chain
            .retained
            .entry(block)
            .or_insert((header.parent_ref(), 0));
        *holders = holders
            .checked_add(1)
            .expect("history reference count overflow");
        refresh
    }

    pub(super) fn release_history<H: Hasher<Digest = D>>(&mut self, item: Retained<'_, S, D>) {
        item.visit_headers(|header| self.release_link::<H>(header));
    }

    pub(super) fn release_link<H: Hasher<Digest = D>>(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) {
        let chain = &mut self.chains[header.chain().index()];
        let block = chain.retained_block::<H>(header);
        let links = &mut chain.retained;
        let (_, holders) = links
            .get_mut(&block)
            .expect("retained header must have a link");
        *holders = holders
            .checked_sub(1)
            .expect("history reference count underflow");
        if *holders == 0 {
            links.remove(&block);
        }
    }

    /// Installs producer-chain certificates carried by an admitted leader block.
    pub(crate) fn install_anchors<H: Hasher<Digest = D>>(
        &mut self,
        anchors: impl IntoIterator<Item = DaCertificate<S, D>>,
    ) -> Result<(), ChainError> {
        for certificate in anchors {
            let block = certificate.block_ref::<H>();
            let Some(chain) = self.chains.get(block.chain().index()) else {
                return Err(ChainError::Context);
            };
            if let Some((height, certified)) = chain.certified.last_key_value() {
                if *height > block.height() {
                    continue;
                }
                if *height == block.height() && certified.block == block {
                    continue;
                }
            }
            self.install_certificate(block, certificate)?;
        }
        Ok(())
    }

    /// Restores each chain's durable certified tip from `tips` and DA safety height from `safe`.
    /// Together they bound the chain's live suffix.
    pub(crate) fn restore(
        &mut self,
        tips: &[BlockRef<D>],
        safe: &[Height],
    ) -> Result<(), ChainError> {
        if tips.len() != self.genesis.len() || safe.len() != self.genesis.len() {
            return Err(ChainError::Context);
        }
        for (index, tip) in tips.iter().copied().enumerate() {
            let applied = self.genesis[index];
            if tip.chain() != applied.chain()
                || tip.height() < applied.height()
                || tip.height() == applied.height() && tip != applied
                || safe[index] < applied.height()
            {
                return Err(ChainError::Context);
            }
            let chain = &mut self.chains[index];
            chain.da_safe_through = safe[index];
            chain.data_retired_through = tip.height();
            chain.voted_tip = tip;
            if tip != applied {
                chain.certified.insert(
                    tip.height(),
                    Certified {
                        block: tip,
                        certificate: None,
                    },
                );
            }
        }
        Ok(())
    }

    /// Retires one chain's state at or below `retired` after `block` became its durable
    /// certified tip, keeping one pipeline window of DA choices below the floor.
    pub(super) fn retire(&mut self, block: BlockRef<D>, retired: Height, pipeline_window: u64) {
        let index = block.chain().index();
        let genesis = self.genesis[index].height();
        let chain = &mut self.chains[index];
        chain.certified.retain(|height, certified| {
            *height == genesis || *height > retired || certified.block == block
        });

        // A vote reports positions from the leader's anchor, and a leader anchors at the newest
        // certificate it held when it proposed. Certificates keep arriving while the proposal
        // travels, so a voter's own certified floor commonly passes that anchor before it votes.
        // Choices at or below the floor add no availability, but a vote needs exactly them to
        // endorse the leader's payloads, so keep one pipeline window of them.
        let kept = released(retired, pipeline_window);
        chain.local_da_votes.retain(|height, _| *height > kept);

        // The first remaining choice may have been made on a rival branch, so rebuild the voted
        // run from the new tip.
        chain.voted_tip = block;
        chain.chase_voted_run();
        retire_prefix(&mut chain.candidates, |height| *height <= retired);
        retire_prefix(&mut chain.ancestry, |height| *height <= retired);
        chain
            .pending_da_votes
            .retain(|header| header.height() > retired);

        // Only the suffix above the certificate can authorize further DA votes.
        chain.da_safe_through = chain.da_safe_through.max(block.height());
        chain.data_retired_through = retired;
    }

    /// Returns one chain's DA choices above its retired floor.
    pub(super) fn choices_above_floor(&self, chain: ChainId) -> Vec<DaChoice<D>> {
        let state = &self.chains[chain.index()];
        let retired = state.data_retired_through;
        state
            .local_da_votes
            .range(Height::new(retired.get().saturating_add(1))..)
            .map(|(_, choice)| choice.clone())
            .collect()
    }

    /// Returns the DA certificate this node holds for `block`, if any.
    pub(crate) fn held_certificate(&self, block: BlockRef<D>) -> Option<&DaCertificate<S, D>> {
        let certified = self
            .chains
            .get(block.chain().index())?
            .certified
            .get(&block.height())?;
        (certified.block == block)
            .then_some(certified.certificate.as_ref())
            .flatten()
    }

    /// Returns whether any chain holds a certificate above its durable floor.
    pub(crate) fn has_certificate_above(&self, floors: &[BlockRef<D>]) -> bool {
        (0..self.chains.len()).any(|chain| self.certificate_above(floors, chain).is_some())
    }

    /// Returns a held certificate above a chain's tip in `floors`, trying `preferred` first and
    /// then chains in order.
    pub(crate) fn next_certificate_above(
        &self,
        floors: &[BlockRef<D>],
        preferred: Option<ChainId>,
    ) -> Option<DaCertificate<S, D>> {
        let preferred = preferred.map(ChainId::index);
        preferred
            .into_iter()
            .chain(0..self.chains.len())
            .find_map(|chain| self.certificate_above(floors, chain))
            .cloned()
    }

    /// Returns one chain's highest held certificate above its durable floor.
    fn certificate_above(
        &self,
        floors: &[BlockRef<D>],
        chain: usize,
    ) -> Option<&DaCertificate<S, D>> {
        let certificates = &self.chains.get(chain)?.certified;
        let floor = floors.get(chain)?;
        certificates
            .range((Bound::Excluded(floor.height()), Bound::Unbounded))
            .rev()
            .find_map(|(_, certified)| certified.certificate.as_ref())
    }

    /// Records an unverified certificate for its block and returns whether the block still
    /// needs one.
    pub(crate) fn claim_certificate<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        certificate: &DaCertificate<S, D>,
    ) -> Result<bool, ChainError> {
        let block = certificate.block_ref::<H>();
        if block.chain().index() >= self.chains.len() {
            return Err(ChainError::Context);
        }
        if self.certificate_settled(block) {
            return Ok(false);
        }
        self.chains[block.chain().index()]
            .candidates_mut(block)
            .upsert_min(id, observation, || CertificateCandidate {
                certificate: certificate.clone(),
                ready: false,
            });
        Ok(true)
    }

    /// Drops a certificate that failed verification and promotes the next ready candidate.
    pub(super) fn reject_certificate<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        certificate: &DaCertificate<S, D>,
    ) -> Result<(), ChainError> {
        let block = certificate.block_ref::<H>();
        if let Some(chain) = self.chains.get_mut(block.chain().index())
            && let Some(at_height) = chain.candidates.get_mut(&block.height())
            && let Some(candidates) = at_height.get_mut(&block)
        {
            candidates.remove(id);
            if candidates.is_empty() {
                chain.take_candidates(block);
            }
        }
        self.promote_certificate(block)
    }

    /// Marks a verified certificate ready and installs the earliest ready candidate.
    pub(super) fn observe_certificate<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        certificate: &DaCertificate<S, D>,
    ) -> Result<(), ChainError> {
        let block = certificate.block_ref::<H>();
        if self.certificate_settled(block) {
            return Ok(());
        }
        self.chains[block.chain().index()]
            .candidates_mut(block)
            .upsert_min(id, observation, || CertificateCandidate {
                certificate: certificate.clone(),
                ready: true,
            })
            .ready = true;
        self.promote_certificate(block)
    }

    /// Returns whether `block` needs no further certificate, because a higher height on its chain
    /// is already certified or `block` itself holds one.
    fn certificate_settled(&self, block: BlockRef<D>) -> bool {
        let certified = &self.chains[block.chain().index()].certified;
        certified
            .last_key_value()
            .is_some_and(|(height, _)| *height > block.height())
            || certified.get(&block.height()).is_some_and(|certified| {
                certified.block == block && certified.certificate.is_some()
            })
    }

    /// Installs the earliest candidate for `block` once it is verified, and discards the rest.
    fn promote_certificate(&mut self, block: BlockRef<D>) -> Result<(), ChainError> {
        let Some(chain) = self.chains.get_mut(block.chain().index()) else {
            return Ok(());
        };
        let Some(candidates) = chain
            .candidates
            .get(&block.height())
            .and_then(|at_height| at_height.get(&block))
        else {
            return Ok(());
        };
        let Some((selected, first)) = candidates.first() else {
            chain.take_candidates(block);
            return Ok(());
        };
        if !first.value.ready {
            return Ok(());
        }
        let certificate = first.value.certificate.clone();
        let candidates = chain
            .take_candidates(block)
            .expect("the inspected certificate candidates must still be present");
        for (candidate, _) in candidates.iter() {
            if candidate == selected {
                continue;
            }
            self.discarded_certificates.push(candidate);
        }

        self.install_certificate(block, certificate)
    }

    /// Installs `certificate` for `block`, or fails if another block is certified at its height.
    pub(super) fn install_certificate(
        &mut self,
        block: BlockRef<D>,
        certificate: DaCertificate<S, D>,
    ) -> Result<(), ChainError> {
        let chain = &mut self
            .chains
            .get_mut(block.chain().index())
            .ok_or(ChainError::Context)?
            .certified;
        match chain.entry(block.height()) {
            Entry::Occupied(existing) if existing.get().block != block => {
                return Err(ChainError::CertifiedConflict);
            }
            Entry::Occupied(mut existing) => {
                existing.get_mut().certificate = Some(certificate);
            }
            Entry::Vacant(entry) => {
                entry.insert(Certified {
                    block,
                    certificate: Some(certificate),
                });
            }
        }
        Ok(())
    }

    /// Takes the certificate artifacts dropped since the last call.
    pub(crate) fn take_discarded_certificates(&mut self) -> Vec<ArtifactId<D>> {
        std::mem::take(&mut self.discarded_certificates)
    }

    /// Records the parent a header names and returns false when it contradicts the parent
    /// already recorded for that block.
    pub(super) fn record_header<H: Hasher<Digest = D>>(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) -> Result<bool, ChainError> {
        let height = header
            .height()
            .get()
            .checked_sub(1)
            .ok_or(ChainError::Context)?;
        let child = header.block_ref::<H>();
        let chain = self
            .chains
            .get_mut(child.chain().index())
            .ok_or(ChainError::Context)?;
        if child.height() <= chain.data_retired_through {
            return Ok(true);
        }
        let parent = BlockRef::new(header.chain(), Height::new(height), header.parent());
        let recorded = chain.ancestry.entry(child.height()).or_default();
        if recorded
            .get(&child)
            .is_some_and(|existing| *existing != parent)
        {
            return Ok(false);
        }
        recorded.entry(child).or_insert(parent);
        Ok(true)
    }

    /// Replaces every chain's DA choices with the recovered `headers`.
    pub(crate) fn reconcile_choices<H: Hasher<Digest = D>>(
        &mut self,
        headers: impl IntoIterator<Item = TransactionBlockHeader<D>>,
    ) -> Result<(), ChainError> {
        for chain in &mut self.chains {
            chain.local_da_votes.clear();
        }
        for header in headers {
            self.insert_choice::<H>(header)?;
        }

        // Recovered choices arrive in no particular order, so rebuild each chain's voted run once
        // the set is complete.
        for chain in &mut self.chains {
            chain.voted_tip = chain.certified[&chain.data_retired_through].block;
            chain.chase_voted_run();
        }

        // Every height above the retired floor through the DA safety height must hold a recovered
        // choice.
        for chain in &self.chains {
            let first = chain
                .data_retired_through
                .get()
                .checked_add(1)
                .ok_or(ChainError::HeightOverflow)?;
            if !(first..=chain.da_safe_through.get())
                .all(|height| chain.local_da_votes.contains_key(&Height::new(height)))
            {
                return Err(ChainError::DaVoteConflict);
            }
        }
        Ok(())
    }

    /// Records one durable DA choice, consuming the matching in-flight reservation.
    pub(super) fn observe_choice<H: Hasher<Digest = D>>(
        &mut self,
        header: &TransactionBlockHeader<D>,
    ) -> Result<(), ChainError> {
        let chain = header.chain().index();
        if !self.chains[chain].extends_tip(header) {
            return Err(ChainError::DaVoteConflict);
        }
        if self.chains[chain]
            .pending_da_votes
            .front()
            .is_some_and(|pending| pending != header)
        {
            return Err(ChainError::DaVoteConflict);
        }
        self.insert_choice::<H>(header.clone())?;
        if self.chains[chain].pending_da_votes.front() == Some(header) {
            self.chains[chain].pending_da_votes.pop_front();
        }
        Ok(())
    }

    fn insert_choice<H: Hasher<Digest = D>>(
        &mut self,
        header: TransactionBlockHeader<D>,
    ) -> Result<(), ChainError> {
        let chain = header.chain().index();
        let state = self.chains.get_mut(chain).ok_or(ChainError::Context)?;
        if header.height() <= state.data_retired_through {
            return Ok(());
        }
        let safe = state.da_safe_through;
        if header.height() > safe {
            if safe.get().checked_add(1) != Some(header.height().get()) {
                return Err(ChainError::DaVoteConflict);
            }
            state.da_safe_through = header.height();
        }
        match state.local_da_votes.get(&header.height()) {
            Some(existing) if existing.header != header => Err(ChainError::DaVoteConflict),
            Some(_) => Ok(()),
            None => {
                let block_ref = header.block_ref::<H>();
                state
                    .local_da_votes
                    .insert(header.height(), DaChoice { header, block_ref });
                state.chase_voted_run();
                Ok(())
            }
        }
    }

    /// Records one chain's offered eligible run and frontier reach from its chain plane.
    ///
    /// This is the only writer of the offered run the machine reads at vote and proposal time. A
    /// plane's messages are FIFO, so the machine applies every queued offer before the read. The
    /// offered run can lag a plane but never lead it, because the machine alone mints the durable
    /// choice.
    pub(crate) fn note_da_vote_ready(
        &mut self,
        chain: ChainId,
        candidates: Vec<Arc<SignedTransactionBlock<S, D>>>,
        ready_through: Height,
    ) {
        if let Some(state) = self.chains.get_mut(chain.index()) {
            state.offered = candidates;
            state.ready_through = ready_through;
        }
    }

    /// Returns one chain's certified anchor: its highest retained certified block, else its genesis
    /// tip. A chain plane anchors its eligibility here and is re-seeded with it after a restart.
    pub(crate) fn certified_anchor(&self, chain: ChainId) -> BlockRef<D> {
        let index = chain.index();
        self.chains
            .get(index)
            .and_then(|state| state.certified.last_key_value())
            .map(|(_, certified)| certified.block)
            .unwrap_or_else(|| self.genesis[index])
    }

    /// Returns one chain's retained durable DA choices, to re-seed a chain plane's eligibility
    /// read-copy after a restart.
    pub(crate) fn chosen_choices(&self, chain: ChainId) -> Vec<DaChoice<D>> {
        self.chains
            .get(chain.index())
            .map(|state| state.local_da_votes.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns the eligible DA-vote frontier in round-robin chain order.
    ///
    /// Each chain plane computes its contiguous eligible run off-thread and offers it as a
    /// `DaVotesOffer`, and this drains those offers. A chain with a reservation in flight is
    /// skipped, so each chain has at most one unacknowledged run. The already-voted prefix is
    /// filtered, so a lagging offer never re-proposes a durable choice.
    ///
    /// Each chain contributes at most `run_limit` consecutive blocks and at most its `credit`
    /// (indexed by chain), and `limit` bounds the total. A chain without credit is skipped, so its
    /// full duty family never holds back the votes of another chain. Also returns whether a chain
    /// with an eligible vote was skipped for lack of credit.
    pub(super) fn ready_votes(
        &self,
        limit: usize,
        run_limit: usize,
        credit: &[usize],
    ) -> (Vec<Arc<SignedTransactionBlock<S, D>>>, bool) {
        if limit == 0 || run_limit == 0 {
            return (Vec::new(), false);
        }
        let mut ready = Vec::with_capacity(limit.min(self.chains.len()));
        let mut starved = false;
        for index in self.idle_chains_round_robin() {
            let remaining = limit - ready.len();
            let credit = credit.get(index).copied().unwrap_or(0);
            if credit == 0 {
                starved |= self.eligible_offered(index, 1).next().is_some();
                continue;
            }
            ready.extend(
                self.eligible_offered(index, run_limit.min(remaining).min(credit))
                    .cloned(),
            );
            if ready.len() == limit {
                break;
            }
        }
        (ready, starved)
    }

    /// Returns chain indexes without a DA-vote reservation in flight, in round-robin order from the
    /// chain after the last reservation.
    fn idle_chains_round_robin(&self) -> impl Iterator<Item = usize> {
        let chains = self.chains.len();
        (0..chains)
            .map(move |offset| (self.next_da_chain + offset) % chains)
            .filter(move |index| self.chains[*index].pending_da_votes.is_empty())
    }

    /// Returns one chain's offered eligible run above its durable DA-vote frontier, up to `cap`.
    ///
    /// A delayed run may cross a choice or certificate on another branch. This skips its settled
    /// prefix and then requires the remaining run to extend the current linked choices.
    fn eligible_offered(
        &self,
        chain: usize,
        cap: usize,
    ) -> impl Iterator<Item = &Arc<SignedTransactionBlock<S, D>>> {
        let state = &self.chains[chain];
        let start = state
            .offered
            .partition_point(|block| block.header().height() <= state.da_safe_through);
        let suffix = &state.offered[start..];
        let valid = suffix
            .first()
            .is_some_and(|block| state.extends_tip(block.header()));
        suffix.iter().take(if valid { cap } else { 0 })
    }

    /// Returns the chain of the first offered eligible vote `select` accepts, in round-robin order.
    pub(super) fn selected_chain(
        &self,
        mut select: impl FnMut(ChainId, Height) -> bool,
    ) -> Option<ChainId> {
        for index in self.idle_chains_round_robin() {
            let Some(block) = self.eligible_offered(index, 1).next() else {
                continue;
            };
            let header = block.header();
            if select(header.chain(), header.height()) {
                return Some(header.chain());
            }
        }
        None
    }

    /// Queues a reserved DA vote whose signing is in flight, and moves the reservation cursor to
    /// the next chain.
    pub(crate) fn mark_da_vote_reserved(&mut self, header: TransactionBlockHeader<D>) {
        let chain = header.chain().index();
        self.next_da_chain = (chain + 1) % self.chains.len();
        self.chains[chain].pending_da_votes.push_back(header);
    }
}

#[cfg(test)]
impl<S: Scheme, D: Digest> DaState<S, D> {
    /// Returns the number of retained header-parent records.
    pub(crate) fn retained_ancestry(&self) -> usize {
        self.chains
            .iter()
            .flat_map(|chain| chain.ancestry.values())
            .map(BTreeMap::len)
            .sum()
    }

    /// Returns the number of blocks holding offered certificate candidates.
    pub(crate) fn candidate_blocks(&self) -> usize {
        self.chains
            .iter()
            .flat_map(|chain| chain.candidates.values())
            .map(BTreeMap::len)
            .sum()
    }
}
