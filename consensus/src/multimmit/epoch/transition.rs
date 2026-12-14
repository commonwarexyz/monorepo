//! Authenticated candidate logs and their selection.

use crate::{
    Epochable, Viewable,
    multimmit::{
        config::{Parameters, Protocol},
        scheme::{Generic, Scheme},
        types::{
            Anchor, BlockRef, CertificateId, ChainId, EpochGenesis, Lqc, TransactionBlockHeader,
        },
    },
    types::Epoch,
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// A boundary could not be verified or materialized.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The supplied descriptor, epoch or lineage is inconsistent.
    #[error("inconsistent epoch configuration")]
    Configuration,
    /// A quorum, report, anchor or chain link failed verification.
    #[error("invalid epoch proof")]
    Proof,
    /// Transfer has yet to supply an authenticated ancestor or the full log.
    #[error("missing boundary data")]
    Missing,
    /// Transfer needs this exact canonical block reference. Decode the
    /// bytes as `BlockRef<D>` and authenticate the supplied header on retry.
    #[error("missing certified ancestor {0:?}")]
    MissingAncestor(Bytes),
    /// The cumulative output index would overflow.
    #[error("output index overflow")]
    Overflow,
    /// Two authenticated facts conflict.
    #[error("conflicting epoch decisions")]
    Conflict,
}

/// A closing proof with its exact frozen prefix and deterministic payment tail.
/// The tail follows the old committee's slot order even if producers later move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate<D: Digest> {
    epoch: Epoch,
    id: CertificateId<D>,
    proof: Bytes,
    pub(crate) proof_limit: usize,
    history: D,
    frozen: Vec<BlockRef<D>>,
    tail: Vec<BlockRef<D>>,
    tips: Vec<BlockRef<D>>,
    payments: Vec<bool>,
    pub(crate) predecessor: Option<CertificateId<D>>,
    pub(crate) last_seen: BTreeMap<Bytes, Epoch>,
    producers: Vec<Bytes>,
    lineage: Vec<Vec<(Epoch, ChainId)>>,
    through: u64,
}

impl<D: Digest> Candidate<D> {
    /// Verify an exact closing quorum. Supply only the missing ancestors of certified
    /// bases, keyed by their full identity. Voters supply the entire uncertified
    /// suffix themselves. Work is bounded by the input and the epoch's report limits.
    pub fn verify<H: Hasher<Digest = D>, S: Scheme>(
        protocol: &Protocol<D>,
        scheme: &Generic<S>,
        proof: &Lqc<S, D>,
        ancestors: &BTreeMap<BlockRef<D>, TransactionBlockHeader<D>>,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<Arc<Self>, Error> {
        let codec = protocol.codec_config();
        if !protocol.matches_committee(scheme)
            || !codec.closing(proof.view())
            || proof.leader().predecessor() != protocol.predecessor()
        {
            return Err(Error::Configuration);
        }
        let votes = scheme
            .authenticated_lqc_votes::<H>(rng, proof, strategy)
            .ok_or(Error::Proof)?;
        let id = proof.id::<H>();
        let mut through = protocol.start_index();
        let mut frozen = Vec::with_capacity(codec.chains());
        let mut payments = Vec::with_capacity(codec.chains());
        for (entry, initial) in proof
            .leader()
            .proposals()
            .iter()
            .zip(protocol.genesis().tips())
        {
            let Anchor::Tip(tip) = entry.anchor() else {
                return Err(Error::Proof);
            };
            let delta = tip
                .height()
                .get()
                .checked_sub(initial.height().get())
                .ok_or(Error::Proof)?;
            if delta == 0 && tip != initial {
                return Err(Error::Proof);
            }
            through = through.checked_add(delta).ok_or(Error::Overflow)?;
            frozen.push(*tip);
            payments.push(protocol.payment_chain(tip.chain()));
        }

        let mut verified = BTreeSet::new();
        let mut paths = BTreeMap::new();
        let mut coverage = BTreeMap::new();
        for (_, body) in votes.designated {
            scheme
                .visit_reports::<H>(rng, &body, strategy, &mut verified, |report, top| {
                    let floor = frozen[top.chain().index()];
                    if top.height() <= floor.height() {
                        return;
                    }
                    // An inherited reference is terminal. Its signed suffix must
                    // reach the frozen block without a single external lookup.
                    if report.base().is_inherited()
                        && !report
                            .suffix()
                            .iter()
                            .any(|header| header.parent_ref() == floor)
                    {
                        return;
                    }
                    *coverage.entry(top).or_insert(0usize) += 1;
                    let mut block = top;
                    for header in report.suffix().iter().rev() {
                        if block.height() <= floor.height() {
                            break;
                        }
                        paths.insert(block, header.parent_ref());
                        block = header.parent_ref();
                    }
                    if block.height() > floor.height()
                        && let Some(cert) = report.base().certificate()
                    {
                        paths.insert(block, cert.header().parent_ref());
                    }
                })
                .ok_or(Error::Proof)?;
        }
        let threshold = codec.participants() - 3 * codec.max_faults();
        let (tips, tail) = payment_cut(&frozen, threshold, paths, coverage, |block| {
            let header = ancestors
                .get(&block)
                .ok_or_else(|| Error::MissingAncestor(block.encode()))?;
            if header.block_ref::<H>() != block
                || header.epoch() != proof.epoch()
                || header.context().origin().is_some()
            {
                return Err(Error::Proof);
            }
            Ok(header.parent_ref())
        })?;
        through = through
            .checked_add(tail.len() as u64)
            .ok_or(Error::Overflow)?;
        Ok(Arc::new(Self {
            epoch: proof.epoch(),
            id,
            proof: proof.encode(),
            proof_limit: codec
                .max_artifact_bytes::<S, D>()
                .ok_or(Error::Overflow)?
                .get(),
            history: proof.leader().history(),
            frozen,
            tail,
            tips,
            payments,
            through,
            producers: protocol
                .producers()
                .iter()
                .map(|&i| {
                    Bytes::copy_from_slice(
                        scheme
                            .participants()
                            .get(usize::from(i))
                            .expect("validated producer")
                            .as_ref(),
                    )
                })
                .collect(),
            lineage: codec
                .chain_ids()
                .map(|chain| {
                    let mut history = protocol.parameters().origins(chain).to_vec();
                    history.push((protocol.epoch(), chain));
                    history
                })
                .collect(),
            predecessor: protocol.predecessor(),
            last_seen: protocol.signer_epochs(scheme),
        }))
    }

    /// Epoch completed by this candidate.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }
    /// Exact closing certificate named by the successor.
    pub const fn id(&self) -> CertificateId<D> {
        self.id
    }
    /// Native proof including signer-specific reports.
    pub const fn proof(&self) -> &Bytes {
        &self.proof
    }
    /// Last history commitment of the frozen prefix.
    pub const fn history(&self) -> D {
        self.history
    }
    /// Tips through ordinary emission.
    pub fn frozen(&self) -> &[BlockRef<D>] {
        &self.frozen
    }
    /// Additional payment blocks in delivery order.
    pub fn tail(&self) -> &[BlockRef<D>] {
        &self.tail
    }
    /// Last cumulative index, including the payment tail.
    pub const fn through(&self) -> u64 {
        self.through
    }
    /// Last selected block on each source chain, including payment cuts.
    pub fn tips(&self) -> &[BlockRef<D>] {
        &self.tips
    }
}

/// The exact predecessor log selected by a successor L-QC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected<D: Digest> {
    candidate: Arc<Candidate<D>>,
    witness: Bytes,
    parameters: Arc<Parameters>,
    genesis: EpochGenesis<D>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) witness_limit: usize,
}

impl<D: Digest> Selected<D> {
    /// Verify finality of the successor's signed choice. Different witnesses
    /// can name the same predecessor.
    pub fn verify<H: Hasher<Digest = D>, S: Scheme>(
        successor: &Protocol<D>,
        scheme: &Generic<S>,
        proof: &Lqc<S, D>,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<Self, Error> {
        if !successor.matches_committee(scheme) {
            return Err(Error::Configuration);
        }
        let id = proof.leader().predecessor().ok_or(Error::Proof)?;
        if successor.predecessor().is_some_and(|chosen| chosen != id) {
            return Err(Error::Conflict);
        }
        let candidate = successor.candidate(id).ok_or(Error::Missing)?;
        scheme
            .verify_standalone_lqc::<H>(rng, proof, strategy)
            .ok_or(Error::Proof)?;
        let genesis = successor
            .opening
            .as_ref()
            .and_then(|opening| opening.genesis(id))
            .ok_or(Error::Missing)?
            .clone();
        Ok(Self {
            candidate: candidate.clone(),
            witness: proof.encode(),
            parameters: Arc::clone(successor.parameters()),
            genesis,
            #[cfg(not(target_arch = "wasm32"))]
            witness_limit: successor
                .codec_config()
                .max_artifact_bytes::<S, D>()
                .ok_or(Error::Overflow)?
                .get(),
        })
    }

    /// The adopted log.
    pub const fn candidate(&self) -> &Arc<Candidate<D>> {
        &self.candidate
    }
    /// The original successor proof of selection.
    pub const fn witness(&self) -> &Bytes {
        &self.witness
    }
}

type Prepared<D> = (Arc<Candidate<D>>, EpochGenesis<D>);

/// One view-zero consensus parent can have several initial transaction logs.
/// The application has attested local possession for every entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening<D: Digest> {
    prepared: BTreeMap<CertificateId<D>, Prepared<D>>,
    preferred: CertificateId<D>,
    selected: Option<CertificateId<D>>,
    pub(crate) sources: Vec<Option<ChainId>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) imported: Option<Arc<super::Sealed<D>>>,
}

impl<D: Digest> Opening<D> {
    pub fn preferred(&self) -> &EpochGenesis<D> {
        &self.prepared[&self.preferred].1
    }

    pub const fn selected(&self) -> Option<CertificateId<D>> {
        self.selected
    }

    pub fn candidate(&self, id: CertificateId<D>) -> Option<&Arc<Candidate<D>>> {
        self.prepared.get(&id).map(|(candidate, _)| candidate)
    }

    pub fn genesis(&self, id: CertificateId<D>) -> Option<&EpochGenesis<D>> {
        self.prepared.get(&id).map(|(_, genesis)| genesis)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn bases(&self) -> impl Iterator<Item = &EpochGenesis<D>> {
        self.prepared.values().map(|(_, genesis)| genesis)
    }
}

impl<D: Digest> Protocol<D> {
    fn signer_epochs<S: Scheme>(&self, scheme: &Generic<S>) -> BTreeMap<Bytes, Epoch> {
        let mut epochs = self
            .predecessor()
            .and_then(|id| self.candidate(id))
            .map(|c| c.last_seen.clone())
            .unwrap_or_default();
        for signer in scheme.participants().iter() {
            epochs.insert(Bytes::copy_from_slice(signer.as_ref()), self.epoch());
        }
        epochs
    }

    /// Producer identity, unlike a committee slot, survives reordering.
    pub(crate) fn matches_committee<S: Scheme>(&self, scheme: &Generic<S>) -> bool {
        if self.parameters() != scheme.parameters() || !self.parameters().fits_suite::<S, D>() {
            return false;
        }
        let Some(opening) = &self.opening else {
            return true;
        };
        let prior = &opening.prepared[&opening.preferred].0;
        self.producers()
            .iter()
            .zip(&opening.sources)
            .all(|(&participant, source)| {
                let Some(name) = scheme.participants().get(usize::from(participant)) else {
                    return false;
                };
                prior
                    .producers
                    .iter()
                    .position(|p| p.as_ref() == name.as_ref())
                    == source.map(ChainId::index)
            })
    }

    /// Return the old coordinates allowed to authenticate this producer.
    pub(crate) fn lineage(&self, chain: ChainId) -> &[(Epoch, ChainId)] {
        let Some(opening) = &self.opening else {
            return &[];
        };
        let Some(old) = opening.sources[chain.index()] else {
            return &[];
        };
        &opening.prepared[&opening.preferred].0.lineage[old.index()]
    }

    /// Prepare one successor execution. The first candidate is the local proposal
    /// preference. All candidates share one set of signing slots.
    ///
    /// Supply the authenticated producer mapping in successor slot order. A new
    /// producer has no source. As with application block validation, `holds` is a
    /// custody promise: return true only after verifying and durably acquiring
    /// the entire log and all boundary data named by that exact proof. Before
    /// serving another candidate, acquire it and reopen with the expanded set
    /// under the same epoch partition. Never reset voting state.
    pub fn open_successor(
        self,
        sources: &[Option<ChainId>],
        candidates: &[Arc<Candidate<D>>],
        holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<Self, Error> {
        let first = candidates.first().ok_or(Error::Missing)?;
        if self.opening.is_some()
            || candidates.len() > self.codec_config().participants()
            || sources.len() != self.codec_config().chains()
            || first.epoch.get().checked_add(1) != Some(self.epoch().get())
        {
            return Err(Error::Configuration);
        }
        let mut used = BTreeSet::new();
        for source in sources.iter().flatten() {
            if !used.insert(*source) {
                return Err(Error::Configuration);
            }
        }
        let opening = Opening {
            prepared: BTreeMap::new(),
            preferred: first.id,
            selected: None,
            sources: sources.to_vec(),
            #[cfg(not(target_arch = "wasm32"))]
            imported: None,
        };
        self.prepare(opening, first, candidates, holds)
    }

    /// Add acquired logs to an opening engine's held set. Preserve its
    /// proposal preference, committee, slot assignments and imported choices.
    pub fn acquire(
        mut self,
        candidates: &[Arc<Candidate<D>>],
        holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<Self, Error> {
        let prior = self.opening.take().ok_or(Error::Configuration)?;
        if prior.selected.is_some() || candidates.len() > self.codec_config().participants() {
            return Err(Error::Configuration);
        }
        let first = prior.prepared[&prior.preferred].0.clone();
        self.prepare(Arc::unwrap_or_clone(prior), &first, candidates, holds)
    }

    fn prepare(
        self,
        mut opening: Opening<D>,
        first: &Candidate<D>,
        candidates: &[Arc<Candidate<D>>],
        mut holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<Self, Error> {
        for candidate in candidates {
            if let Some(existing) = opening.candidate(candidate.id) {
                if existing != candidate {
                    return Err(Error::Conflict);
                }
                continue;
            }
            if opening.prepared.len() >= self.codec_config().participants()
                || candidate.epoch != first.epoch
                || candidate.predecessor != first.predecessor
                || candidate.frozen != first.frozen
                || candidate.payments != first.payments
                || candidate.last_seen != first.last_seen
                || candidate.producers != first.producers
                || candidate.lineage != first.lineage
            {
                return Err(Error::Configuration);
            }
            let mut tips = self.genesis().tips().to_vec();
            for (tip, source) in tips.iter_mut().zip(&opening.sources) {
                let Some(old) = source else { continue };
                let block = candidate
                    .tips
                    .get(old.index())
                    .ok_or(Error::Configuration)?;
                if candidate.payments[old.index()] != self.payment_chain(tip.chain()) {
                    return Err(Error::Configuration);
                }
                *tip = BlockRef::new(tip.chain(), block.height(), block.digest());
            }
            if !holds(candidate) {
                return Err(Error::Missing);
            }
            let genesis = self.genesis().inherit(candidate.id, tips);
            opening
                .prepared
                .insert(candidate.id, (candidate.clone(), genesis));
        }
        Ok(self.begin(opening))
    }

    /// Activate the chosen log after durably recording its selection. Reopen
    /// the same epoch journal with this descriptor before enabling data work.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn adopt(self, selected: &Selected<D>) -> Result<Self, Error> {
        let mut opening = self.opening.as_deref().ok_or(Error::Configuration)?.clone();
        let id = selected.candidate.id;
        if self.parameters() != &selected.parameters
            || opening.candidate(id) != Some(&selected.candidate)
            || opening.prepared[&id].1 != selected.genesis
            || opening.selected.is_some_and(|old| old != id)
        {
            return Err(Error::Conflict);
        }
        opening.preferred = id;
        opening.selected = Some(id);
        Ok(self.begin(opening))
    }
}

type Paths<D> = BTreeMap<BlockRef<D>, BlockRef<D>>;
type Cut<D> = (Vec<BlockRef<D>>, Vec<BlockRef<D>>);

/// Count one vote for every ancestor of a report top, regardless of the
/// distance between its certified base and the emitted prefix.
pub(crate) fn payment_cut<D: Digest>(
    frozen: &[BlockRef<D>],
    threshold: usize,
    mut paths: Paths<D>,
    mut coverage: BTreeMap<BlockRef<D>, usize>,
    mut fetch: impl FnMut(BlockRef<D>) -> Result<BlockRef<D>, Error>,
) -> Result<Cut<D>, Error> {
    // Descendants sort after parents on each chain. Pass the accumulated
    // signer count down each edge once, including the shared suffix of
    // paths whose bases were at different heights.

    let mut supported = BTreeMap::new();
    while let Some((block, count)) = coverage.pop_last() {
        let i = block.chain().index();
        let floor = frozen[i];
        if block.height() <= floor.height() {
            continue;
        }
        let parent = match paths.remove(&block) {
            Some(parent) => parent,
            None => fetch(block)?,
        };
        // Two qualifying siblings would require more than n - f reports.
        if count >= threshold && supported.insert(parent, block).is_some() {
            return Err(Error::Conflict);
        }
        *coverage.entry(parent).or_default() += count;
    }
    // A report can cover a fork below the emitted tip. Only descendants
    // of the exact emitted block can become part of the completed log.
    let mut tips = frozen.to_vec();
    let mut tail = Vec::new();
    for tip in &mut tips {
        while let Some(child) = supported.remove(tip) {
            tail.push(child);
            *tip = child;
        }
    }

    Ok((tips, tail))
}
