//! Authenticated candidate logs and their selection.

use super::{Checkpoint, cut::PaymentCut};
use crate::{
    Epochable, Viewable,
    multimmit::{
        config::{EpochState, Parameters, Protocol},
        scheme::{Generic, Scheme},
        types::{
            Anchor, Artifact, BlockRef, CertificateId, ChainId, EpochGenesis, Lqc,
            TransactionBlockHeader,
        },
    },
    types::{Epoch, Participant},
};
use bytes::Bytes;
use commonware_codec::Encode;
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::Strategy;
use core::{fmt, future::Future};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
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
    /// Transfer has yet to supply an authenticated ancestor, the full log or the public
    /// material that a signature needs.
    #[error("missing boundary data")]
    Missing,
    /// Transfer needs the header of this exact block. The bytes encode its `BlockRef<D>`,
    /// and the header supplied on retry must be authenticated against it.
    #[error("missing certified ancestor {0:?}")]
    MissingAncestor(Bytes),
    /// The cumulative output index would overflow.
    #[error("output index overflow")]
    Overflow,
    /// Two authenticated facts conflict.
    #[error("conflicting epoch decisions")]
    Conflict,
}

impl Error {
    /// Returns the error to report if `artifact` fails verification under `scheme`.
    ///
    /// Decide before verifying, as [Generic::lacks_evidence] requires.
    pub(crate) fn unverified<H: Hasher, S: Scheme>(
        scheme: &Generic<S>,
        artifact: impl FnOnce() -> Artifact<S, H::Digest>,
    ) -> Self {
        if scheme.lacks_evidence::<H>(artifact) {
            Self::Missing
        } else {
            Self::Proof
        }
    }
}

/// Compact range of selected payment blocks above the frozen prefix on one chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailRange<D: Digest> {
    floor: BlockRef<D>,
    tip: BlockRef<D>,
}

impl<D: Digest> TailRange<D> {
    /// Creates a non-empty tail range above `floor` ending at `tip`.
    pub(crate) fn new(floor: BlockRef<D>, tip: BlockRef<D>) -> Option<Self> {
        if floor.chain() != tip.chain() || tip.height() <= floor.height() {
            return None;
        }
        Some(Self { floor, tip })
    }

    /// Producer chain carrying this tail segment.
    pub const fn chain(&self) -> ChainId {
        self.floor.chain()
    }

    /// Last block already included in the frozen prefix on this chain.
    pub const fn floor(&self) -> BlockRef<D> {
        self.floor
    }

    /// Highest selected payment block on this chain.
    pub const fn tip(&self) -> BlockRef<D> {
        self.tip
    }

    /// Exact number of selected payment blocks on this chain.
    pub const fn blocks(&self) -> u64 {
        self.tip.height().get() - self.floor.height().get()
    }
}

/// Authenticated previous participation for every member of a successor committee.
///
/// The orchestrator accounts for every member of the successor roster:
///
/// - A member of the immediate predecessor epoch (`epoch - 1`) has prior participation
///   `Some(epoch - 1)`.
/// - A member absent from `epoch - 1` is declared fresh (`None`) or returning from an earlier
///   epoch (`Some(earlier)` with `earlier < epoch - 1`).
///
/// Verification fails closed if an absent member is omitted or a member of the immediate
/// predecessor is misdeclared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PriorParticipation {
    /// Every member of the successor committee participated in the immediate predecessor epoch
    /// (`epoch - 1`). Fails closed if any successor member was absent from `epoch - 1`.
    ImmediatePredecessor,
    /// Previous participation epoch of each successor committee member, in roster order. Its
    /// length must equal the successor committee size.
    Explicit(Vec<Option<Epoch>>),
}

impl PriorParticipation {
    /// Declares every member of a `participants`-sized committee fresh, with no prior
    /// participation. Verification fails closed if any member was in `epoch - 1`.
    pub fn fresh(participants: usize) -> Self {
        Self::Explicit(vec![None; participants])
    }

    /// Starts from `Some(predecessor)` for every slot and applies explicit declarations for the
    /// members absent from `predecessor`.
    ///
    /// Returns [`Error::Configuration`] if a participant index is out of range or repeated, or
    /// declares an epoch `>= predecessor`. Verification fails closed if a member without a
    /// declaration was absent from `predecessor`, or a declared member was present in it.
    pub fn with_returning(
        participants: usize,
        predecessor: Epoch,
        non_predecessors: impl IntoIterator<Item = (Participant, Option<Epoch>)>,
    ) -> Result<Self, Error> {
        let mut epochs = vec![Some(predecessor); participants];
        let mut seen = BTreeSet::new();
        for (participant, prior) in non_predecessors {
            let index = usize::from(participant);
            if index >= participants
                || !seen.insert(participant)
                || prior.is_some_and(|epoch| epoch >= predecessor)
            {
                return Err(Error::Configuration);
            }
            epochs[index] = prior;
        }
        Ok(Self::Explicit(epochs))
    }

    fn resolve(
        self,
        participants: usize,
        predecessor: Epoch,
    ) -> Result<Arc<[Option<Epoch>]>, Error> {
        match self {
            Self::ImmediatePredecessor => Ok(vec![Some(predecessor); participants].into()),
            Self::Explicit(epochs) => {
                if epochs.len() != participants
                    || epochs.iter().flatten().any(|&epoch| epoch > predecessor)
                {
                    return Err(Error::Configuration);
                }
                Ok(epochs.into())
            }
        }
    }
}

/// A closing proof with its exact frozen prefix and deterministic payment tail.
/// The tail follows the old committee's slot order even if producers later move.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate<D: Digest> {
    /// Epoch this candidate closes.
    epoch: Epoch,
    /// Digest of the closing epoch's checkpoint.
    pub(crate) checkpoint: D,
    /// Identifier of the closing L-QC.
    id: CertificateId<D>,
    /// Encoded closing L-QC.
    proof: Bytes,
    /// Maximum encoded size of `proof` under the closing epoch's codec.
    pub(crate) proof_limit: usize,
    /// Last history commitment of the frozen prefix.
    history: D,
    /// Tip of each chain through ordinary emission.
    frozen: Vec<BlockRef<D>>,
    /// Last selected block on each chain, set once the payment cut finishes.
    tips: Vec<BlockRef<D>>,
    /// Number of payment blocks selected above `frozen`.
    tail_len: u64,
    /// Verified parent links from headers embedded in the closing reports.
    embedded: BTreeMap<BlockRef<D>, BlockRef<D>>,
    /// Whether each chain is a payment chain.
    payments: Vec<bool>,
    /// Predecessor adopted by the closing epoch, or `None` for a root epoch.
    pub(crate) predecessor: Option<CertificateId<D>>,
    /// Ordered roster identities of `epoch` (`O(roster)`).
    pub(crate) participants: Vec<Bytes>,
    /// Stable producer identity per chain in `epoch` (`O(chains)`).
    producers: Vec<Bytes>,
    /// Earliest epoch of uninterrupted production per chain in `epoch` (`O(chains)`).
    since: Vec<Epoch>,
    /// Last cumulative output index, including the payment tail.
    through: u64,
}

impl<D: Digest> Candidate<D> {
    /// Begins verifying an exact closing L-QC.
    ///
    /// Authenticates the L-QC, frozen prefix, and every embedded closing report
    /// once, then advances the bounded payment cut through embedded report headers.
    /// Supply missing certified ancestors one at a time through the returned
    /// [`CandidateVerifier`], without restarting verification or holding the full
    /// ancestry in memory.
    pub fn verify<H: Hasher<Digest = D>, S: Scheme>(
        protocol: &Protocol<D>,
        scheme: &Generic<S>,
        proof: &Lqc<S, D>,
        rng: &mut impl CryptoRng,
        strategy: &impl Strategy,
    ) -> Result<CandidateVerifier<H>, Error> {
        let codec = protocol.codec_config();
        if !codec.closing(proof.view()) || proof.leader().predecessor() != protocol.predecessor() {
            return Err(Error::Configuration);
        }
        let checkpoint = Checkpoint::from_active(protocol, scheme)?.digest::<H>();
        let unverified = Error::unverified::<H, S>(scheme, || Artifact::Lqc(proof.clone()));
        let votes = scheme
            .authenticated_lqc_votes::<H>(rng, proof, strategy)
            .ok_or_else(|| unverified.clone())?;
        let id = proof.id::<H>();

        // Each proposal anchors its chain's frozen tip at or above the genesis tip. The frozen
        // blocks extend the cumulative output index.
        let mut frozen_through = protocol.start_index();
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
            frozen_through = frozen_through.checked_add(delta).ok_or(Error::Overflow)?;
            frozen.push(*tip);
            payments.push(protocol.payment_chain(tip.chain()));
        }

        // Count each authenticated report toward its top and record the parent links its
        // headers embed.
        let mut verified = BTreeSet::new();
        let mut embedded = BTreeMap::new();
        let mut coverage = BTreeMap::new();
        for (_, body) in votes.designated {
            scheme
                .visit_reports::<H>(rng, &body, strategy, &mut verified, |report, top| {
                    let floor = frozen[top.chain().index()];
                    if top.height() <= floor.height() {
                        return;
                    }

                    // An inherited base is terminal, so its signed suffix must reach the
                    // frozen block without any external lookup. Otherwise the report counts
                    // for nothing.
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
                        embedded.insert(block, header.parent_ref());
                        block = header.parent_ref();
                    }
                    if block.height() > floor.height()
                        && let Some(cert) = report.base().certificate()
                    {
                        embedded.insert(block, cert.header().parent_ref());
                    }
                })
                .ok_or_else(|| unverified.clone())?;
        }

        // A height qualifies once n - 3f reports cover it.
        let threshold = codec.participants() - 3 * codec.max_faults();
        let mut cut = PaymentCut::new(frozen.clone(), threshold, coverage)?;
        cut.advance(&embedded)?;

        // Record the closing epoch's roster, producers, and continuity for successor checks.
        let proof_limit = codec
            .max_artifact_bytes::<S, D>()
            .ok_or(Error::Overflow)?
            .get();
        let participants = scheme
            .participants()
            .iter()
            .map(|key| Bytes::copy_from_slice(key.as_ref()))
            .collect::<Vec<_>>();
        let producers = protocol
            .producers()
            .iter()
            .map(|&i| participants[usize::from(i)].clone())
            .collect();
        let since = codec
            .chain_ids()
            .map(|chain| protocol.parameters().chain_since(chain))
            .collect();
        Ok(CandidateVerifier {
            candidate: Self {
                epoch: proof.epoch(),
                checkpoint,
                id,
                proof: proof.encode(),
                proof_limit,
                history: proof.leader().history(),
                frozen,
                payments,
                predecessor: protocol.predecessor(),
                participants,
                producers,
                since,
                through: frozen_through,
                embedded,
                tips: Vec::new(),
                tail_len: 0,
            },
            cut,
        })
    }

    /// Epoch completed by this candidate.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }
    /// Exact closing certificate named by the successor.
    pub const fn id(&self) -> CertificateId<D> {
        self.id
    }
    /// Encoded closing L-QC, including signer-specific reports.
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
    /// Total number of additional payment blocks selected above [`Self::frozen`].
    pub const fn tail_len(&self) -> u64 {
        self.tail_len
    }
    /// Non-empty payment tail ranges in old committee slot order.
    pub fn tail_ranges(&self) -> impl DoubleEndedIterator<Item = TailRange<D>> + '_ {
        self.frozen
            .iter()
            .zip(&self.tips)
            .filter_map(|(&floor, &tip)| TailRange::new(floor, tip))
    }
    /// Verified parent link for a block whose header was embedded in the closing L-QC reports.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn embedded_parent(&self, block: &BlockRef<D>) -> Option<BlockRef<D>> {
        self.embedded.get(block).copied()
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

/// Resumable, bounded-memory verifier for a closing L-QC's payment cut.
///
/// The verifier holds only a sparse frontier of `O(committee * payment_chains)` entries and
/// the parent links embedded in the closing proof. Supply each ancestor that [`Self::wants`]
/// requests with [`Self::supply`] until it returns `None`, then call [`Self::finish`].
/// [`Self::resolve`] and [`Self::resolve_async`] run this loop with a fetch function.
pub struct CandidateVerifier<H: Hasher> {
    // Kept private until `finish` installs the verified tips and cumulative index.
    candidate: Candidate<H::Digest>,
    cut: PaymentCut<H::Digest>,
}

impl<H: Hasher> fmt::Debug for CandidateVerifier<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CandidateVerifier")
            .field("epoch", &self.candidate.epoch)
            .field("id", &self.candidate.id)
            .field("wants", &self.wants())
            .finish()
    }
}

impl<H: Hasher> CandidateVerifier<H> {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) const fn id(&self) -> CertificateId<H::Digest> {
        self.candidate.id()
    }

    /// Returns the next certified ancestor whose header must be supplied. Returns `None` once
    /// the payment cut is ready for [`Self::finish`] or has failed.
    pub const fn wants(&self) -> Option<BlockRef<H::Digest>> {
        self.cut.wants()
    }

    /// Supplies the header of the exact block that [`Self::wants`] requests.
    ///
    /// Checks the header's canonical digest, chain, height, epoch, and native payment
    /// evidence before advancing. An invalid header returns `Err(Error::Proof)` without
    /// changing verifier state, so the caller can retry with another source.
    pub fn supply(&mut self, header: &TransactionBlockHeader<H::Digest>) -> Result<(), Error> {
        if let Some(error) = self.cut.failed() {
            return Err(error);
        }
        let wanted = self.cut.wants().ok_or(Error::Configuration)?;
        if !self.valid_payment_header(wanted, header) {
            return Err(Error::Proof);
        }
        self.cut
            .supply_parent(header.parent_ref(), &self.candidate.embedded)
    }

    /// Completes verification and returns the compact [`Candidate`].
    ///
    /// Returns `Err(Error::MissingAncestor(_))` if [`Self::wants`] is still `Some`.
    pub fn finish(self) -> Result<Arc<Candidate<H::Digest>>, Error> {
        let cut = self.cut.finish()?;
        let mut candidate = self.candidate;
        candidate.through = candidate
            .through
            .checked_add(cut.tail_len)
            .ok_or(Error::Overflow)?;
        candidate.tips = cut.tips;
        candidate.tail_len = cut.tail_len;
        candidate
            .embedded
            .retain(|block, _| block.height() <= candidate.tips[block.chain().index()].height());
        Ok(Arc::new(candidate))
    }

    /// Drives verification to completion using a synchronous ancestor lookup.
    pub fn resolve<F>(mut self, mut fetch: F) -> Result<Arc<Candidate<H::Digest>>, Error>
    where
        F: FnMut(BlockRef<H::Digest>) -> Result<TransactionBlockHeader<H::Digest>, Error>,
    {
        while let Some(block) = self.wants() {
            let header = fetch(block)?;
            self.supply(&header)?;
        }
        self.finish()
    }

    /// Drives verification to completion using an asynchronous ancestor fetch.
    pub async fn resolve_async<F, Fut, E>(
        mut self,
        mut fetch: F,
    ) -> Result<Arc<Candidate<H::Digest>>, E>
    where
        F: FnMut(BlockRef<H::Digest>) -> Fut,
        Fut: Future<Output = Result<TransactionBlockHeader<H::Digest>, E>>,
        E: From<Error>,
    {
        while let Some(block) = self.wants() {
            let header = fetch(block).await?;
            self.supply(&header)?;
        }
        Ok(self.finish()?)
    }

    fn valid_payment_header(
        &self,
        expected: BlockRef<H::Digest>,
        header: &TransactionBlockHeader<H::Digest>,
    ) -> bool {
        self.candidate.payments.get(expected.chain().index()) == Some(&true)
            && header.block_ref::<H>() == expected
            && header.epoch() == self.candidate.epoch
            && header.context().origin().is_none()
            && header.context().reference().is_some()
    }
}

/// The exact predecessor log selected by a successor L-QC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selected<D: Digest> {
    candidate: Arc<Candidate<D>>,
    witness: Bytes,
    parameters: Arc<Parameters>,
    genesis: EpochGenesis<D>,
    checkpoint: Checkpoint<D>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) witness_limit: usize,
}

impl<D: Digest> Selected<D> {
    /// Verifies finality of the successor's signed choice of predecessor. Different witnesses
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
        let EpochState::Opening(opening) = &successor.state else {
            return Err(Error::Missing);
        };
        let (candidate, genesis) = opening.prepared.get(&id).ok_or(Error::Missing)?;
        let unverified = Error::unverified::<H, S>(scheme, || Artifact::Lqc(proof.clone()));
        scheme
            .verify_standalone_lqc::<H>(rng, proof, strategy)
            .ok_or(unverified)?;
        let identities = scheme
            .participants()
            .iter()
            .map(|identity| Bytes::copy_from_slice(identity.as_ref()))
            .collect();
        let checkpoint = Checkpoint::new_checked(
            Bytes::copy_from_slice(successor.namespace()),
            successor.parameters().profile_commitment(),
            scheme.suite_keys_commitment(),
            identities,
            Some(id),
            genesis.clone(),
            candidate.through(),
            opening.since.to_vec(),
            opening.last_participation.to_vec(),
        )?;
        Ok(Self {
            candidate: candidate.clone(),
            witness: proof.encode(),
            parameters: Arc::clone(successor.parameters()),
            genesis: genesis.clone(),
            checkpoint,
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

    /// The bounded trusted checkpoint representing the adopted successor epoch.
    pub const fn checkpoint(&self) -> &Checkpoint<D> {
        &self.checkpoint
    }
}

/// A held candidate and the successor genesis that inherits from it.
type Prepared<D> = (Arc<Candidate<D>>, EpochGenesis<D>);

/// Opening state of a successor epoch. Its view-zero consensus parent can have several initial
/// transaction logs, and the application has attested local possession of every entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening<D: Digest> {
    pub(crate) prepared: BTreeMap<CertificateId<D>, Prepared<D>>,
    pub(crate) preferred: CertificateId<D>,
    pub(crate) sources: Vec<Option<ChainId>>,
    pub(crate) since: Arc<[Epoch]>,
    pub(crate) last_participation: Arc<[Option<Epoch>]>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) imported: Option<Arc<super::seal::Transfer<D>>>,
}

impl<D: Digest> Opening<D> {
    /// Genesis inherited from the local proposal preference.
    pub fn preferred(&self) -> &EpochGenesis<D> {
        &self.prepared[&self.preferred].1
    }

    /// Held candidate `id`, if any.
    pub fn candidate(&self, id: CertificateId<D>) -> Option<&Arc<Candidate<D>>> {
        self.prepared.get(&id).map(|(candidate, _)| candidate)
    }

    #[cfg(not(target_arch = "wasm32"))]
    /// Genesis inherited from held candidate `id`, if any.
    pub fn genesis(&self, id: CertificateId<D>) -> Option<&EpochGenesis<D>> {
        self.prepared.get(&id).map(|(_, genesis)| genesis)
    }

    #[cfg(not(target_arch = "wasm32"))]
    /// Genesis inherited from each held candidate.
    pub fn bases(&self) -> impl Iterator<Item = &EpochGenesis<D>> {
        self.prepared.values().map(|(_, genesis)| genesis)
    }
}

/// Active epoch state bound to an immutable checkpoint. It keeps no orphan opening candidates
/// or selection witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted<D: Digest> {
    pub(crate) checkpoint: Arc<Checkpoint<D>>,
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) imported: Option<Arc<super::seal::Transfer<D>>>,
}

impl<D: Digest> Protocol<D> {
    /// Returns whether `scheme` matches this protocol's parameters, suite, ordered identities,
    /// producer continuity, and authenticated prior participation.
    pub fn matches_committee<S: Scheme>(&self, scheme: &Generic<S>) -> bool {
        if self.parameters() != scheme.parameters() || !self.parameters().fits_suite::<S, D>() {
            return false;
        }
        match &self.state {
            EpochState::Root => true,
            EpochState::Opening(opening) => {
                // Each successor producer comes from its declared source slot, or is new.
                let prior = &opening.prepared[&opening.preferred].0;
                let previous_slots = prior
                    .producers
                    .iter()
                    .enumerate()
                    .map(|(i, key)| (key.as_ref(), i))
                    .collect::<BTreeMap<_, _>>();
                let producers_match =
                    self.producers()
                        .iter()
                        .zip(&opening.sources)
                        .all(|(&participant, source)| {
                            let Some(name) = scheme.participants().get(usize::from(participant))
                            else {
                                return false;
                            };
                            previous_slots.get(name.as_ref()).copied() == source.map(ChainId::index)
                        });
                if !producers_match {
                    return false;
                }

                // Declared prior participation agrees with the preferred candidate's roster.
                let prev_roster: HashSet<&[u8]> =
                    prior.participants.iter().map(Bytes::as_ref).collect();
                let prev_epoch = prior.epoch;
                scheme
                    .participants()
                    .iter()
                    .zip(opening.last_participation.iter())
                    .all(|(identity, &declared)| {
                        let in_prev = prev_roster.contains(identity.as_ref());
                        match (in_prev, declared) {
                            (true, Some(epoch)) => epoch == prev_epoch,
                            (false, None) => true,
                            (false, Some(epoch)) => epoch < prev_epoch,
                            (true, None) => false,
                        }
                    })
            }
            EpochState::Adopted(adopted) => adopted.checkpoint.matches_scheme(scheme),
        }
    }

    /// Returns the stable producer identity of `chain` if known from opening continuity
    /// or the adopted checkpoint.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn continuous_producer_identity(&self, chain: ChainId) -> Option<&[u8]> {
        match &self.state {
            EpochState::Root => None,
            EpochState::Opening(opening) => {
                let old = (*opening.sources.get(chain.index())?)?;
                let prior = &opening.prepared[&opening.preferred].0;
                prior.producers.get(old.index()).map(Bytes::as_ref)
            }
            EpochState::Adopted(adopted) => {
                let producer = self.producer(chain)?;
                adopted
                    .checkpoint
                    .identities()
                    .get(usize::from(producer))
                    .map(Bytes::as_ref)
            }
        }
    }

    /// Prepares one successor execution. The first candidate is the local proposal
    /// preference. All candidates share one set of signing slots.
    ///
    /// Supply the authenticated producer mapping in successor slot order, where a new producer
    /// has no source, and the authenticated [`PriorParticipation`] of every successor member.
    /// `holds` is a custody promise, as in application block validation. Return true only after
    /// verifying and durably acquiring the entire log and all boundary data named by that exact
    /// proof. Before serving another candidate, acquire it and reopen with the expanded set under
    /// the same epoch partition. Never reset voting state.
    pub fn open_successor(
        self,
        sources: &[Option<ChainId>],
        prior: PriorParticipation,
        candidates: &[Arc<Candidate<D>>],
        holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<Self, Error> {
        let first = candidates.first().ok_or(Error::Missing)?;
        if !matches!(self.state, EpochState::Root)
            || candidates.len() > self.codec_config().candidate_limit()
            || sources.len() != self.codec_config().chains()
            || first.epoch.get().checked_add(1) != Some(self.epoch().get())
        {
            return Err(Error::Configuration);
        }

        // Map each successor chain to its source slot. A continuing producer keeps its `since`,
        // and a new one starts in this epoch.
        let mut used = BTreeSet::new();
        let mut since = Vec::with_capacity(sources.len());
        for source in sources {
            match source {
                Some(old) => {
                    if !used.insert(*old) {
                        return Err(Error::Configuration);
                    }
                    let origin = *first.since.get(old.index()).ok_or(Error::Configuration)?;
                    if origin > first.epoch {
                        return Err(Error::Configuration);
                    }
                    since.push(origin);
                }
                None => since.push(self.epoch()),
            }
        }
        let last_participation = prior.resolve(self.codec_config().participants(), first.epoch)?;
        let opening = Opening {
            prepared: BTreeMap::new(),
            preferred: first.id,
            sources: sources.to_vec(),
            since: since.into(),
            last_participation,
            #[cfg(not(target_arch = "wasm32"))]
            imported: None,
        };
        self.prepare(opening, first, candidates, holds)
    }

    /// Adds acquired logs to an opening engine's held set. Keeps its proposal preference,
    /// committee, slot assignments, and imported choices.
    pub fn acquire(
        mut self,
        candidates: &[Arc<Candidate<D>>],
        holds: impl FnMut(&Candidate<D>) -> bool,
    ) -> Result<Self, Error> {
        let prior = match std::mem::replace(&mut self.state, EpochState::Root) {
            EpochState::Opening(opening) => opening,
            EpochState::Root | EpochState::Adopted(_) => return Err(Error::Configuration),
        };
        if candidates.len() > self.codec_config().candidate_limit() {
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

            // Every candidate closes the same epoch with the same frozen prefix, roster, and
            // producers as the first.
            if opening.prepared.len() >= self.codec_config().candidate_limit()
                || candidate.epoch != first.epoch
                || candidate.checkpoint != first.checkpoint
                || candidate.predecessor != first.predecessor
                || candidate.frozen != first.frozen
                || candidate.payments != first.payments
                || candidate.participants != first.participants
                || candidate.producers != first.producers
                || candidate.since != first.since
            {
                return Err(Error::Configuration);
            }

            // Inherit each continuing chain's selected tip at its successor slot.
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
        Ok(self.begin_opening(opening))
    }

    /// Activates the selected log. Call this after durably recording the selection.
    ///
    /// Discards orphan opening candidates and binds the active protocol to the adopted
    /// checkpoint. Reopen the same epoch journal with this descriptor before enabling data work.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn adopt(self, selected: &Selected<D>) -> Result<Self, Error> {
        match &self.state {
            EpochState::Root => Err(Error::Configuration),
            EpochState::Adopted(existing) => {
                if existing.checkpoint.as_ref() == &selected.checkpoint {
                    Ok(self)
                } else {
                    Err(Error::Conflict)
                }
            }
            EpochState::Opening(opening) => {
                let id = selected.candidate.id;
                if self.parameters() != &selected.parameters
                    || opening.candidate(id) != Some(&selected.candidate)
                    || opening.prepared[&id].1 != selected.genesis
                    || selected.checkpoint.predecessor() != Some(id)
                    || selected.checkpoint.genesis() != &selected.genesis
                    || selected.checkpoint.start_index() != selected.candidate.through()
                    || selected.checkpoint.profile() != self.parameters().profile_commitment()
                    || selected.checkpoint.since() != opening.since.as_ref()
                    || selected.checkpoint.last_participation()
                        != opening.last_participation.as_ref()
                {
                    return Err(Error::Conflict);
                }
                let imported = opening.imported.clone();
                Ok(self.begin_adopted(selected.checkpoint.clone(), imported))
            }
        }
    }
}
