//! Deterministic DA-eligibility state for one producer chain: its block store, validation
//! scheduling, and the contiguous eligible run.
//!
//! A chain plane, the voter task for one producer chain, holds this state. The state performs no
//! I/O. `actors/voter/chain_plane.rs` describes the task that drives it and how authority divides
//! between the plane and the machine.

use super::{
    capability::ValidatorAnchor,
    chain::parent_history,
    da::DaChoice,
    input::DaVotesOffer,
    job::{Generation, IdSequence, Issued, SequenceId},
    verification::Observation,
};
use crate::{
    History,
    multimmit::{
        scheme::Scheme,
        types::{ArtifactId, BlockRef, ChainId, SignedTransactionBlock, TransactionBlockHeader},
    },
    types::Height,
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Digest, Hasher};
use std::{collections::BTreeMap, ops::Bound, sync::Arc};

/// Identifies one deterministic block-validation request.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ValidationId(u64);

impl SequenceId for ValidationId {
    fn at(sequence: u64) -> Self {
        Self(sequence)
    }
}

/// Immutable block metadata whose payload must be validated.
#[derive(Clone, Debug)]
pub(crate) struct ValidationJob<S: Scheme, D: Digest> {
    issued: Issued<ValidationId>,
    block: Arc<SignedTransactionBlock<S, D>>,
}

impl<S: Scheme, D: Digest> ValidationJob<S, D> {
    /// Returns the job's identity and issuing generation.
    pub(crate) const fn issued(&self) -> Issued<ValidationId> {
        self.issued
    }

    /// Creates a validation job.
    pub(crate) const fn new(
        issued: Issued<ValidationId>,
        block: Arc<SignedTransactionBlock<S, D>>,
    ) -> Self {
        Self { issued, block }
    }

    /// Returns the shared authenticated block.
    pub(crate) const fn block_arc(&self) -> &Arc<SignedTransactionBlock<S, D>> {
        &self.block
    }
}

/// Deterministic application verdict for one immutable transaction block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum BlockValidity {
    /// The payload is available and valid under the epoch's application rules.
    Valid,
    /// The available payload is invalid.
    Invalid,
    /// The application closed its response channel without a verdict.
    Unavailable,
}

/// Completion of one block-validation request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidationCompletion {
    issued: Issued<ValidationId>,
    validity: BlockValidity,
}

impl ValidationCompletion {
    /// Creates a validation completion.
    pub(crate) const fn new(issued: Issued<ValidationId>, validity: BlockValidity) -> Self {
        Self { issued, validity }
    }

    /// Returns the validation this completes.
    pub(crate) const fn issued(&self) -> Issued<ValidationId> {
        self.issued
    }

    /// Returns the application verdict.
    pub(crate) const fn validity(&self) -> BlockValidity {
        self.validity
    }
}

/// Where one retained block sits in the application-validation pipeline.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ValidationState {
    /// Producer-authenticated and awaiting an application-validation slot.
    Ready,
    /// Application validation is in flight under this identity.
    Pending(ValidationId),
    /// The application confirmed the payload is available and valid.
    Valid,
    /// The application rejected the block or closed its channel. The record stays until
    /// settlement, so another observation cannot restart this single-shot request.
    Ineligible,
}

/// One producer-authenticated block retained for validation and DA-vote eligibility.
struct BlockRecord<S: Scheme, D: Digest> {
    artifact: ArtifactId<D>,
    observation: Observation,
    block: Arc<SignedTransactionBlock<S, D>>,
    block_ref: BlockRef<D>,
    state: ValidationState,
}

/// One chain's contiguous eligible DA-vote run and how far it reaches.
///
/// The machine keeps a copy of `ready_through` that can only lag this plane by an in-flight
/// message, so the copy is a safe lower bound.
#[cfg(any(test, feature = "mocks"))]
pub(crate) struct EligibleRun<S: Scheme, D: Digest> {
    /// The eligible blocks, lowest height first.
    pub(crate) run: Vec<Arc<SignedTransactionBlock<S, D>>>,
    /// The greatest height the run covers, or the certified anchor when the run is empty.
    pub(crate) ready_through: Height,
}

/// DA-eligibility state for one producer chain: its block copies, application validations, and
/// contiguous eligible DA-vote run.
pub(crate) struct ChainEligibility<S: Scheme, D: Digest> {
    /// The producer chain this plane serves.
    chain: ChainId,
    /// The chain's pipeline window, the greatest distance above the anchor at which a block can be
    /// eligible.
    pipeline_depth: u64,
    /// The most in-flight application validations this chain keeps at once.
    validation_items_limit: usize,
    /// The most in-flight application-validation bytes this chain keeps at once.
    validation_bytes_limit: usize,
    /// Producer-authenticated blocks above the certified anchor, keyed by height and kept in
    /// observation order within a height so an equivocating producer resolves deterministically.
    blocks: BTreeMap<Height, Vec<BlockRecord<S, D>>>,
    /// Parent links from local producer reservations. They confer no DA votes.
    producer_links: BTreeMap<BlockRef<D>, BlockRef<D>>,
    /// In-flight application validations issued by this plane.
    validations: BTreeMap<ValidationId, ValidationRecord<D>>,
    /// The number of in-flight application validations.
    validation_items: usize,
    /// The encoded bytes of the blocks under in-flight application validation.
    validation_bytes: usize,
    /// Validation identities. They are plane-local because their completions never leave the
    /// plane.
    validation_ids: IdSequence<ValidationId>,
    /// The greatest DA-certified block on this chain, as the machine last reported it. The eligible
    /// run extends from here and every retained block sits strictly above it.
    anchor: ValidatorAnchor<D>,
    /// A read-copy of the machine's durable DA choices above the anchor, synced by the machine.
    ///
    /// The machine remains the only minter. This copy lets eligibility skip the already-voted
    /// prefix and verify its parent linkage without a round trip. It can lag the machine but never
    /// lead it.
    chosen: BTreeMap<Height, DaChoice<D>>,
    /// The greatest height through which every height above the anchor holds a local DA choice.
    ///
    /// It is a lower bound. A value below the true run only lengthens a scan and never hides an
    /// eligible block.
    chosen_run: Height,
    /// The process generation this plane serves. Offers carry it so the machine drops stale ones.
    generation: Generation,
}

/// One in-flight application validation, correlated to its retained block.
#[derive(Copy, Clone, Debug)]
struct ValidationRecord<D: Digest> {
    height: Height,
    artifact: ArtifactId<D>,
    bytes: usize,
}

impl<S: Scheme, D: Digest> ChainEligibility<S, D> {
    /// Builds a plane for one chain bound to one process generation.
    pub(crate) const fn new(
        chain: ChainId,
        pipeline_depth: u64,
        validation_items_limit: usize,
        validation_bytes_limit: usize,
        anchor: ValidatorAnchor<D>,
        generation: Generation,
    ) -> Self {
        Self {
            chain,
            pipeline_depth,
            validation_items_limit,
            validation_bytes_limit,
            blocks: BTreeMap::new(),
            producer_links: BTreeMap::new(),
            validations: BTreeMap::new(),
            validation_items: 0,
            validation_bytes: 0,
            validation_ids: IdSequence::new(),
            chosen_run: anchor.block.height(),
            anchor,
            chosen: BTreeMap::new(),
            generation,
        }
    }

    /// Returns the process generation this plane serves.
    pub(crate) const fn generation(&self) -> Generation {
        self.generation
    }

    /// Admits one producer-authenticated block the machine routed to this chain.
    ///
    /// The machine has already minted the observation identity and recorded producer ancestry, so a
    /// block reaches this plane structurally valid and producer-verified. An equivocating
    /// producer's competing blocks all arrive here, ordered by observation within a height.
    /// `custodied` marks the local producer's own block, and such a block is valid without an
    /// application check. Blocks at or below the certified anchor are settled and dropped.
    pub(crate) fn observe<H: Hasher<Digest = D>>(
        &mut self,
        id: ArtifactId<D>,
        observation: Observation,
        block: Arc<SignedTransactionBlock<S, D>>,
        custodied: Option<Vec<BlockRef<D>>>,
    ) {
        let header = block.header();
        if header.chain() != self.chain || header.height() <= self.anchor.block.height() {
            return;
        }
        let block_ref = header.block_ref::<H>();
        let state = if let Some(ancestors) = custodied {
            // Only the delivered block bypasses validation. Its predecessors
            // can fill gaps in history without making any offer eligible.
            let mut child = header.parent_ref();
            for parent in ancestors {
                if child.height() <= self.anchor.block.height() {
                    break;
                }
                self.producer_links.insert(child, parent);
                child = parent;
            }
            ValidationState::Valid
        } else {
            ValidationState::Ready
        };
        let records = self.blocks.entry(header.height()).or_default();

        // A different producer signature over the same header still names the same
        // application request. Only the first envelope needs validation.
        if records.iter().any(|record| record.block.header() == header) {
            return;
        }
        let index = records.partition_point(|record| record.observation < observation);
        records.insert(
            index,
            BlockRecord {
                artifact: id,
                observation,
                block,
                block_ref,
                state,
            },
        );
    }

    /// Returns the next application-validation job this chain is ready to dispatch, if any, marking
    /// its block pending. The task calls this until it returns `None`.
    ///
    /// A block is dispatched only once its parent is certified at the anchor or is itself pending
    /// or valid here. Descendants that arrive first therefore never occupy the slots their missing
    /// parent needs. Lower heights dispatch first.
    pub(crate) fn ready_validation(&mut self) -> Option<ValidationJob<S, D>> {
        if self.validation_items >= self.validation_items_limit {
            return None;
        }
        let candidate = self.blocks.iter().find_map(|(height, records)| {
            records
                .iter()
                .enumerate()
                .find(|(_, record)| {
                    record.state == ValidationState::Ready
                        && self.parent_available(record.block.header())
                })
                .map(|(index, record)| (*height, index, record.artifact))
        });
        let (height, index, artifact) = candidate?;
        let block = Arc::clone(&self.blocks[&height][index].block);
        let bytes = block.encode_size();
        if self
            .validation_bytes
            .checked_add(bytes)
            .is_none_or(|total| total > self.validation_bytes_limit)
        {
            return None;
        }
        let id = self.validation_ids.issue()?;
        self.validation_items += 1;
        self.validation_bytes += bytes;
        self.blocks
            .get_mut(&height)
            .and_then(|records| records.get_mut(index))
            .expect("the selected block must remain retained")
            .state = ValidationState::Pending(id);
        self.validations.insert(
            id,
            ValidationRecord {
                height,
                artifact,
                bytes,
            },
        );
        Some(ValidationJob::new(Issued::new(id, self.generation), block))
    }

    /// Snapshot the exact branch selected by the header, including pending parents.
    pub(crate) fn parent_history(&self, parent: BlockRef<D>) -> History<D> {
        parent_history(
            parent,
            self.anchor.block,
            Some(&self.anchor.prefixes),
            |block| {
                if let Some(previous) = self.producer_links.get(&block) {
                    return Some(*previous);
                }
                let height = block.height();
                if let Some(choice) = self.chosen.get(&height)
                    && choice.block_ref() == block
                {
                    return Some(choice.header().parent_ref());
                }
                self.blocks
                    .get(&height)?
                    .iter()
                    .find(|record| record.block_ref == block)
                    .map(|record| record.block.header().parent_ref())
            },
        )
    }

    /// Returns whether the parent of `header` is certified at the anchor or pending or valid here.
    fn parent_available(&self, header: &TransactionBlockHeader<D>) -> bool {
        let Some(parent_height) = header.height().get().checked_sub(1).map(Height::new) else {
            return false;
        };
        if parent_height == self.anchor.block.height() {
            return header.parent() == self.anchor.block.digest();
        }
        self.blocks.get(&parent_height).is_some_and(|records| {
            records.iter().any(|record| {
                matches!(
                    record.state,
                    ValidationState::Pending(_) | ValidationState::Valid
                ) && record.block_ref.digest() == header.parent()
            })
        })
    }

    /// Applies a live validation and returns its verdict. Stale completions have no effect.
    pub(crate) fn complete_validation(
        &mut self,
        completion: ValidationCompletion,
    ) -> Option<BlockValidity> {
        let issued = completion.issued();
        if issued.generation() != self.generation {
            return None;
        }
        let job = self.validations.remove(&issued.id())?;
        self.validation_items -= 1;
        self.validation_bytes -= job.bytes;
        let record = self
            .blocks
            .get_mut(&job.height)?
            .iter_mut()
            .find(|record| {
                record.artifact == job.artifact
                    && record.state == ValidationState::Pending(issued.id())
            })?;
        record.state = match completion.validity() {
            BlockValidity::Valid => ValidationState::Valid,
            BlockValidity::Invalid | BlockValidity::Unavailable => ValidationState::Ineligible,
        };
        Some(completion.validity())
    }

    /// Advances the certified anchor and drops every block, validation, and choice it settles.
    ///
    /// Retained blocks always sit strictly above the anchor, so a parent lookup needs only the
    /// anchor and the retained set. In-flight validations for settled blocks are released, and
    /// their later completions are dropped as stale. Returns the released validations.
    pub(crate) fn advance_anchor(&mut self, anchor: ValidatorAnchor<D>) -> Vec<ValidationId> {
        let height = anchor.block.height();
        if height <= self.anchor.block.height() {
            self.anchor.extend(anchor);
            return Vec::new();
        }
        self.anchor = anchor;
        let settled: Vec<ValidationId> = self
            .validations
            .iter()
            .filter(|(_, record)| record.height <= height)
            .map(|(id, _)| *id)
            .collect();
        for id in &settled {
            let record = self
                .validations
                .remove(id)
                .expect("a listed validation must still be in flight");
            self.validation_items -= 1;
            self.validation_bytes -= record.bytes;
        }
        self.blocks.retain(|h, _| *h > height);
        self.producer_links
            .retain(|block, _| block.height() > height);
        self.chosen.retain(|h, _| *h > height);
        self.chosen_run = self.chosen_run.max(height);
        settled
    }

    /// Replaces the read-copy of the machine's durable DA choices above the anchor.
    ///
    /// The machine sends the retained choices whenever it mints one, so the plane skips the
    /// voted prefix and checks its parent linkage locally.
    pub(crate) fn note_chosen(&mut self, choices: impl IntoIterator<Item = DaChoice<D>>) {
        self.chosen.clear();
        for choice in choices {
            if choice.header().chain() == self.chain
                && choice.header().height() > self.anchor.block.height()
            {
                self.chosen.insert(choice.header().height(), choice);
            }
        }
        self.chosen_run = self.anchor.block.height();
        self.chase_chosen_run();
    }

    /// Advances the DA-choice cursor over every consecutive height the read-copy holds.
    fn chase_chosen_run(&mut self) {
        while let Some(next) = self.chosen_run.get().checked_add(1).map(Height::new) {
            if !self.chosen.contains_key(&next) {
                break;
            }
            self.chosen_run = next;
        }
    }

    /// Rebinds the plane to a new process generation and certified anchor, dropping volatile state.
    pub(crate) fn reconfigure(&mut self, generation: Generation, anchor: ValidatorAnchor<D>) {
        self.generation = generation;
        self.anchor = anchor;
        self.blocks.clear();
        self.producer_links.clear();
        self.validations.clear();
        self.validation_items = 0;
        self.validation_bytes = 0;
        self.chosen.clear();
        self.chosen_run = self.anchor.block.height();
    }

    /// Returns the contiguous eligible DA-vote run, up to `cap` blocks.
    ///
    /// The run starts at the lowest unvoted height above the anchor whose path from the anchor is
    /// fully DA-voted and validated, and extends with consecutive valid children while they stay
    /// within `pipeline_depth` of the anchor.
    fn eligible_records(&self, cap: usize) -> impl Iterator<Item = &BlockRecord<S, D>> + Clone {
        let scanned = self.anchor.block.height().max(self.chosen_run);
        let first = (cap != 0)
            .then(|| {
                self.blocks
                    .range((Bound::Excluded(scanned), Bound::Unbounded))
                    .find_map(|(&height, records)| {
                        if self.chosen.contains_key(&height) || !self.within_pipeline(height) {
                            return None;
                        }
                        Self::valid_child(records, self.voted_prefix_parent(height)?)
                    })
            })
            .flatten();
        std::iter::successors(first, |record| {
            let parent = record.block_ref;
            let next = Height::new(parent.height().get().checked_add(1)?);
            if !self.within_pipeline(next) {
                return None;
            }
            Self::valid_child(self.blocks.get(&next)?, parent.digest())
        })
        .take(cap)
    }

    /// Returns an offer of the eligible run, up to `cap` blocks, or `None` when the run matches
    /// `previous`.
    ///
    /// The run's cached block identities are compared with `previous` before the offer is
    /// allocated or any block is cloned. An offer replaces `previous` with its run.
    pub(crate) fn offer(
        &self,
        cap: usize,
        previous: &mut Vec<BlockRef<D>>,
    ) -> Option<DaVotesOffer<S, D>> {
        let records = self.eligible_records(cap);
        if records
            .clone()
            .map(|record| record.block_ref)
            .eq(previous.iter().copied())
        {
            return None;
        }
        previous.clear();
        let capacity = cap
            .min(self.blocks.len())
            .min(super::scheduler::DA_VOTE_RUN);
        let mut candidates = Vec::with_capacity(capacity);
        previous.reserve(capacity);
        for record in records {
            previous.push(record.block_ref);
            candidates.push(Arc::clone(&record.block));
        }
        Some(DaVotesOffer {
            generation: self.generation(),
            chain: self.chain,
            candidates,
            ready_through: previous.last().unwrap_or(&self.anchor.block).height(),
        })
    }

    /// Returns the eligible run, up to `cap` blocks, and how far it reaches.
    #[cfg(any(test, feature = "mocks"))]
    pub(crate) fn eligible_run(&self, cap: usize) -> EligibleRun<S, D> {
        let mut ready_through = self.anchor.block.height();
        let run = self
            .eligible_records(cap)
            .map(|record| {
                ready_through = record.block_ref.height();
                Arc::clone(&record.block)
            })
            .collect();
        EligibleRun { run, ready_through }
    }

    /// Returns whether `height` sits within `pipeline_depth` of the certified anchor.
    const fn within_pipeline(&self, height: Height) -> bool {
        height
            .get()
            .saturating_sub(self.anchor.block.height().get())
            <= self.pipeline_depth
    }

    /// Returns the first valid block among one height's `records` that extends `parent`.
    fn valid_child(records: &[BlockRecord<S, D>], parent: D) -> Option<&BlockRecord<S, D>> {
        records.iter().find(|record| {
            record.state == ValidationState::Valid && record.block.header().parent() == parent
        })
    }

    /// Returns the parent digest a candidate at `height` must extend when the voted prefix from the
    /// anchor is contiguous and validated, or `None` when it is not.
    fn voted_prefix_parent(&self, height: Height) -> Option<D> {
        let mut parent = self.anchor.block;
        let mut next = self.anchor.block.height().get().checked_add(1)?;
        while next < height.get() {
            let choice = self.chosen.get(&Height::new(next))?;
            if choice.header().parent() != parent.digest() || !self.has_valid_block(choice.header())
            {
                return None;
            }
            parent = choice.block_ref();
            next = next.checked_add(1)?;
        }
        Some(parent.digest())
    }

    /// Returns whether the voted header is backed by a locally valid block.
    fn has_valid_block(&self, header: &TransactionBlockHeader<D>) -> bool {
        self.blocks.get(&header.height()).is_some_and(|records| {
            records.iter().any(|record| {
                record.block.header() == header && record.state == ValidationState::Valid
            })
        })
    }
}

/// The state a command sequence leaves in one plane's eligibility, for comparing two sequences.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EligibilitySnapshot<D: Digest> {
    /// The generation the plane serves.
    generation: Generation,
    /// The certified anchor.
    anchor: BlockRef<D>,
    /// Retained block identities by height, in observation order.
    blocks: BTreeMap<Height, Vec<ArtifactId<D>>>,
    /// The read-copy's DA choices, lowest height first.
    chosen: Vec<BlockRef<D>>,
    /// The DA-choice cursor.
    chosen_run: Height,
}

#[cfg(test)]
impl<S: Scheme, D: Digest> ChainEligibility<S, D> {
    /// Returns the generation, anchor, retained blocks, and DA-choice read-copy and cursor.
    pub(crate) fn snapshot_for_test(&self) -> EligibilitySnapshot<D> {
        EligibilitySnapshot {
            generation: self.generation,
            anchor: self.anchor.block,
            blocks: self
                .blocks
                .iter()
                .map(|(height, records)| {
                    (
                        *height,
                        records.iter().map(|record| record.artifact).collect(),
                    )
                })
                .collect(),
            chosen: self.chosen.values().map(DaChoice::block_ref).collect(),
            chosen_run: self.chosen_run,
        }
    }

    /// Forces the DA-choice cursor down to the anchor, so a test can compare the indexed eligible
    /// run against the full scan the cursor optimizes.
    pub(crate) const fn reset_chosen_run_for_test(&mut self) {
        self.chosen_run = self.anchor.block.height();
    }

    /// Asserts the plane's invariants: retained blocks and the DA-choice read-copy stay above the
    /// anchor, the choice cursor stays within the pipeline window, and the validation accounting
    /// matches the in-flight set and its bound.
    pub(crate) fn assert_invariants(&self) {
        assert!(
            self.blocks
                .keys()
                .all(|height| *height > self.anchor.block.height()),
            "retained blocks must stay above the certified anchor"
        );
        assert!(
            self.chosen
                .keys()
                .all(|height| *height > self.anchor.block.height()),
            "the DA-choice read-copy must stay above the certified anchor"
        );
        assert!(
            self.chosen_run >= self.anchor.block.height(),
            "the DA-choice cursor must not fall below the anchor"
        );
        assert!(
            self.chosen_run
                .get()
                .saturating_sub(self.anchor.block.height().get())
                <= self.pipeline_depth
                || self.chosen.is_empty(),
            "the voted run must stay within the pipeline window of the anchor"
        );
        let items = self.validations.len();
        let bytes: usize = self.validations.values().map(|record| record.bytes).sum();
        assert_eq!(
            items, self.validation_items,
            "the validation item count must match the in-flight set"
        );
        assert_eq!(
            bytes, self.validation_bytes,
            "the validation byte total must match the in-flight set"
        );
        assert!(
            self.validation_items <= self.validation_items_limit,
            "in-flight validations must stay within the per-chain slot bound"
        );
        let pending = self
            .blocks
            .values()
            .flat_map(|records| records.iter())
            .filter(|record| matches!(record.state, ValidationState::Pending(_)))
            .count();
        assert_eq!(
            pending, self.validation_items,
            "every pending block must have exactly one in-flight validation"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArtifactId, BlockValidity, ChainEligibility, DaChoice, Generation, Observation,
        ValidationCompletion, ValidationJob, ValidatorAnchor,
    };
    use crate::{
        multimmit::{
            machine::{
                capability::{Capability, ValidatorCommand},
                chain::ChainState,
                testing::fixtures::{CountingHasher, Harness, unsigned_da_certificate},
            },
            mocks::{FnDsa, keys},
            types::{
                Attestation, BlockRef, ChainId, SignedTransactionBlock, TransactionBlockHeader,
            },
        },
        types::{Epoch, Height, Participant},
    };
    use commonware_codec::types::lazy::Lazy;
    use commonware_cryptography::{Hasher, Sha256, certificate, sha256::Digest};
    use commonware_utils::test_rng;
    use rand::TryRng as _;
    use std::sync::Arc;

    /// Epoch shared by the anchor and the competing headers.
    const EPOCH: Epoch = Epoch::new(7);

    /// Width of the eligible height range above the anchor.
    const PIPELINE: u64 = 8;

    /// Maximum concurrent validations in the fixture.
    const ITEMS: usize = 64;

    /// Byte budget shared by pending validations.
    const BYTES: usize = 1 << 20;

    fn hash(bytes: &[u8]) -> Digest {
        Sha256::hash(&[bytes])
    }

    fn attestation() -> Attestation<FnDsa> {
        certificate::Attestation {
            signer: Participant::new(0),
            signature: Lazy::from(keys::signature(0)),
        }
    }

    fn header(
        chain: u32,
        height: u64,
        parent: Digest,
        body: &[u8],
    ) -> TransactionBlockHeader<Digest> {
        TransactionBlockHeader::new(
            EPOCH,
            ChainId::new(chain),
            Height::new(height),
            parent,
            hash(body),
        )
        .unwrap()
    }

    fn block(
        header: &TransactionBlockHeader<Digest>,
    ) -> Arc<SignedTransactionBlock<FnDsa, Digest>> {
        Arc::new(SignedTransactionBlock::new(header.clone(), attestation()))
    }

    fn id(header: &TransactionBlockHeader<Digest>) -> ArtifactId<Digest> {
        ArtifactId::new(header.digest::<Sha256>())
    }

    fn anchor(chain: u32) -> BlockRef<Digest> {
        BlockRef::new(ChainId::new(chain), Height::new(0), hash(b"chain genesis"))
    }

    fn eligibility(anchor: BlockRef<Digest>) -> ChainEligibility<FnDsa, Digest> {
        ChainEligibility::new(
            anchor.chain(),
            PIPELINE,
            ITEMS,
            BYTES,
            ValidatorAnchor::from_tip(anchor, anchor),
            Generation::new(0),
        )
    }

    fn observe(
        v: &mut ChainEligibility<FnDsa, Digest>,
        order: u32,
        header: &TransactionBlockHeader<Digest>,
        custodied: bool,
    ) {
        v.observe::<Sha256>(
            id(header),
            Observation::new(1, order),
            block(header),
            custodied.then(Vec::new),
        );
    }

    fn complete(
        v: &mut ChainEligibility<FnDsa, Digest>,
        job: &ValidationJob<FnDsa, Digest>,
        validity: BlockValidity,
    ) -> Option<BlockValidity> {
        v.complete_validation(ValidationCompletion::new(job.issued(), validity))
    }

    fn choice(header: &TransactionBlockHeader<Digest>) -> DaChoice<Digest> {
        DaChoice::for_test(header.clone(), header.block_ref::<Sha256>())
    }

    /// Builds `count` consecutive headers above `anchor` on its chain.
    fn run(
        anchor: BlockRef<Digest>,
        count: u64,
        label: &str,
    ) -> Vec<TransactionBlockHeader<Digest>> {
        let mut parent = anchor.digest();
        (1..=count)
            .map(|height| {
                let header = header(
                    anchor.chain().get(),
                    anchor.height().get() + height,
                    parent,
                    format!("{label} {height}").as_bytes(),
                );
                parent = header.block_ref::<Sha256>().digest();
                header
            })
            .collect()
    }

    fn validate_all(v: &mut ChainEligibility<FnDsa, Digest>) {
        while let Some(job) = v.ready_validation() {
            complete(v, &job, BlockValidity::Valid);
        }
    }

    fn heights(headers: &[Arc<SignedTransactionBlock<FnDsa, Digest>>]) -> Vec<Height> {
        headers
            .iter()
            .map(|block| block.header().height())
            .collect()
    }

    /// The order of two leader anchors cannot hide a link known before retirement.
    #[rstest::rstest]
    #[case::parent_first(true)]
    #[case::child_first(false)]
    fn validation_uses_both_leader_anchors(
        #[case] parent_first: bool,
        #[values(false, true)] rival: bool,
    ) {
        // Only the leader proposals carry these two headers. A DA choice
        // at the same height can name a different producer block.
        let profile = Harness::validator(5).participants(6).profile();
        let mut chain = ChainState::new(&profile);
        let genesis = profile.protocol().genesis().tips()[0];
        let headers = run(genesis, 2, "leader");
        if rival {
            chain
                .da
                .reconcile_choices::<Sha256>(run(genesis, 1, "rival"))
                .unwrap();
        }

        // Retain both links even if the higher certificate arrives first.
        let first = unsigned_da_certificate(headers[0].clone());
        let second = unsigned_da_certificate(headers[1].clone());
        let mut anchors = [first, second.clone()];
        if !parent_first {
            anchors.reverse();
        }
        for certificate in &anchors {
            chain.da.retain_link::<Sha256>(certificate.header());
        }
        chain.da.install_anchors::<Sha256>(anchors).unwrap();

        // The retained proposals supply both links regardless of installation order.
        chain
            .compact_certified::<Sha256>(&second, headers[1].height(), Some(&Default::default()))
            .unwrap();
        let anchor = chain
            .take_capabilities()
            .into_iter()
            .find_map(|command| match command {
                Capability::Validator(_, ValidatorCommand::AnchorAdvanced(anchor)) => Some(anchor),
                _ => None,
            })
            .unwrap();
        let tip = headers[1].block_ref::<Sha256>();
        assert_eq!(anchor.block, tip);
        let prefix = &anchor.prefixes[&tip];
        assert_eq!(
            prefix.commitments().as_ref(),
            &[
                genesis.digest(),
                headers[0].digest::<Sha256>(),
                tip.digest(),
            ]
        );
        assert!(prefix.is_anchored());
    }

    #[test]
    fn validation_history_keeps_a_choice_on_the_other_branch() {
        // The validator chose R1 before the producer certified its sibling.
        //
        //     G +-- L1 (certificate)
        //       +-- R1 (choice) -- R2 -- R3 -- R4
        let profile = Harness::validator(5).participants(6).profile();
        let mut chain = ChainState::new(&profile);
        let genesis = profile.protocol().genesis().tips()[0];
        let right = run(genesis, 4, "right");
        let left = run(genesis, 1, "left").pop().unwrap();
        let mut plane = ChainEligibility::new(
            genesis.chain(),
            chain.pipeline_window(genesis.chain()),
            2,
            BYTES,
            ValidatorAnchor::from_tip(genesis, genesis),
            Generation::new(0),
        );
        chain.da.record_header::<Sha256>(&right[0]).unwrap();
        observe(&mut plane, 0, &right[0], false);
        let first = plane.ready_validation().unwrap();
        complete(&mut plane, &first, BlockValidity::Valid);
        chain
            .da
            .reconcile_choices::<Sha256>([right[0].clone()])
            .unwrap();
        plane.note_chosen(chain.da.chosen_choices(genesis.chain()));

        // R2 and R3 occupy both slots when the certificate retires R1.
        for (index, header) in right.iter().enumerate().skip(1) {
            observe(&mut plane, index as u32, header, false);
        }
        let second = plane.ready_validation().unwrap();
        let third = plane.ready_validation().unwrap();
        assert_eq!(third.block_arc().header(), &right[2]);
        assert!(plane.ready_validation().is_none());
        chain
            .compact_certified::<Sha256>(
                &unsigned_da_certificate(left),
                right[0].height(),
                Some(&Default::default()),
            )
            .unwrap();
        for command in chain.take_capabilities() {
            match command {
                Capability::Validator(_, ValidatorCommand::AnchorAdvanced(anchor)) => {
                    assert!(plane.advance_anchor(anchor).is_empty());
                }
                Capability::Validator(_, ValidatorCommand::Chosen(choices)) => {
                    plane.note_chosen(choices);
                }
                _ => unreachable!(),
            }
        }

        // R4 can use the exact links through R1 without making R2 eligible to vote.
        complete(&mut plane, &second, BlockValidity::Valid);
        let fourth = plane.ready_validation().unwrap();
        assert_eq!(fourth.block_arc().header(), &right[3]);
        assert!(plane.eligible_run(2).run.is_empty());
        let history = plane.parent_history(fourth.block_arc().header().parent_ref());
        assert_eq!(
            history.commitments().as_ref(),
            &[
                genesis.digest(),
                right[0].digest::<Sha256>(),
                right[1].digest::<Sha256>(),
                right[2].digest::<Sha256>(),
            ]
        );
        assert!(history.is_anchored());
    }

    #[test]
    fn validation_history_follows_pending_headers_across_forks() {
        // Two different first blocks have children with the same opaque body.
        let genesis = anchor(0);
        let left = header(0, 1, genesis.digest(), b"left");
        let right = header(0, 1, genesis.digest(), b"right");
        let child = header(0, 2, right.digest::<Sha256>(), b"body");
        let sibling = header(0, 2, left.digest::<Sha256>(), b"body");
        let tip = header(0, 3, child.digest::<Sha256>(), b"body");
        let mut plane = eligibility(genesis);
        for (order, block) in [&left, &right, &sibling, &child, &tip]
            .into_iter()
            .enumerate()
        {
            observe(&mut plane, order as u32, block, false);
        }

        // The first four validations are still pending when the tip becomes ready.
        for _ in 0..4 {
            plane.ready_validation().unwrap();
        }
        let job = plane.ready_validation().unwrap();
        assert_eq!(job.block_arc().header(), &tip);
        let parent = tip.parent_ref();
        let history = plane.parent_history(parent);
        let expected = [
            genesis.digest(),
            right.digest::<Sha256>(),
            child.digest::<Sha256>(),
        ];
        assert_eq!(history.commitments().as_ref(), &expected);
        assert!(history.is_anchored());

        // The certificate extends only its own branch through the retired height.
        let certified = left.block_ref::<Sha256>();
        let prefix = crate::History::anchored([genesis.digest(), certified.digest()]);
        plane.advance_anchor(ValidatorAnchor {
            block: certified,
            prefixes: [(certified, prefix)].into(),
        });
        let joined = plane.parent_history(sibling.block_ref::<Sha256>());
        assert!(joined.is_anchored());
        assert_eq!(
            joined.commitments().as_ref(),
            &[
                genesis.digest(),
                left.digest::<Sha256>(),
                sibling.digest::<Sha256>()
            ]
        );

        // The competing branch stops at the gap and its earlier snapshot stays intact.
        let suffix = plane.parent_history(parent);
        assert_eq!(suffix.commitments().as_ref(), &expected[1..]);
        assert!(!suffix.is_anchored());
        assert_eq!(history.commitments().as_ref(), &expected);
    }

    #[test]
    fn concluded_validation_is_single_shot_across_envelopes() {
        for verdict in [BlockValidity::Invalid, BlockValidity::Unavailable] {
            let a = anchor(1);
            let mut v = eligibility(a);
            let header = header(1, 1, a.digest(), b"body");
            observe(&mut v, 1, &header, false);
            let job = v
                .ready_validation()
                .expect("the block must enter validation");
            assert_eq!(complete(&mut v, &job, verdict), Some(verdict));

            // A concluded rejection ends validation of the header, whichever envelope carries it.
            observe(&mut v, 2, &header, false);
            v.observe::<Sha256>(
                ArtifactId::new(hash(b"another signature")),
                Observation::new(1, 3),
                block(&header),
                None,
            );
            assert!(v.ready_validation().is_none());
            assert!(v.eligible_run(4).run.is_empty());
            v.assert_invariants();

            // A new generation drops the record, so the header can be validated again.
            v.reconfigure(Generation::new(1), ValidatorAnchor::from_tip(a, a));
            observe(&mut v, 4, &header, false);
            assert!(v.ready_validation().is_some());
        }
    }

    #[test]
    fn fork_selection_ignores_validation_completion_order() {
        let a = anchor(1);
        let mut v = eligibility(a);
        let first = header(1, 1, a.digest(), b"first fork");
        let second = header(1, 1, a.digest(), b"second fork");
        observe(&mut v, 1, &first, false);
        observe(&mut v, 2, &second, false);
        let job_a = v.ready_validation().expect("a fork must enter validation");
        let job_b = v
            .ready_validation()
            .expect("its sibling must enter validation");
        let (valid, invalid) = if job_a.block_arc().header() == &second {
            (job_a, job_b)
        } else {
            (job_b, job_a)
        };

        // The later-observed fork completes valid before the earlier one is rejected. The run
        // holds the valid fork although verdicts arrive out of observation order.
        assert_eq!(
            complete(&mut v, &valid, BlockValidity::Valid),
            Some(BlockValidity::Valid)
        );
        complete(&mut v, &invalid, BlockValidity::Invalid);
        assert_eq!(
            v.eligible_run(4)
                .run
                .iter()
                .map(|block| block.header().clone())
                .collect::<Vec<_>>(),
            vec![second]
        );
        v.assert_invariants();
    }

    #[test]
    fn eligible_run_reuses_retained_blocks_without_rehashing() {
        let a = anchor(1);
        let mut v = eligibility(a);
        let headers = run(a, 3, "cached readiness");
        for (index, header) in headers.iter().enumerate() {
            v.observe::<CountingHasher>(
                id(header),
                Observation::new(1, index as u32 + 1),
                block(header),
                None,
            );
        }
        validate_all(&mut v);

        // Offers compare cached identities, so neither a changed nor an unchanged offer rehashes a
        // block.
        let mut previous = Vec::new();
        CountingHasher::reset();
        let offer = v.offer(4, &mut previous).unwrap();
        assert_eq!(
            heights(&offer.candidates),
            vec![Height::new(1), Height::new(2), Height::new(3)]
        );
        assert_eq!(offer.ready_through, Height::new(3));
        assert!(v.offer(4, &mut previous).is_none());
        let shorter = v.offer(2, &mut previous).unwrap();
        assert_eq!(shorter.candidates.len(), 2);
        assert!(v.offer(0, &mut previous).unwrap().candidates.is_empty());
        assert!(v.offer(0, &mut previous).is_none());
        assert_eq!(
            CountingHasher::count(),
            0,
            "an unchanged eligibility scan must reuse retained block identities"
        );
    }

    #[test]
    fn eligible_run_honors_its_cap() {
        let a = anchor(1);
        let mut v = eligibility(a);
        let headers = run(a, 3, "run cap");
        for (index, header) in headers.iter().enumerate() {
            observe(&mut v, index as u32 + 1, header, false);
        }
        validate_all(&mut v);
        let run = v.eligible_run(2);
        assert_eq!(heights(&run.run), vec![Height::new(1), Height::new(2)]);
        assert_eq!(run.ready_through, Height::new(2));
        assert_eq!(
            heights(&v.eligible_run(3).run),
            vec![Height::new(1), Height::new(2), Height::new(3)]
        );
    }

    #[test]
    fn in_flight_validations_are_bounded_and_resume_on_release() {
        let a = anchor(1);
        let mut v = ChainEligibility::<FnDsa, Digest>::new(
            a.chain(),
            PIPELINE,
            1,
            BYTES,
            ValidatorAnchor::from_tip(a, a),
            Generation::new(0),
        );
        let headers = run(a, 2, "saturated");
        observe(&mut v, 1, &headers[0], false);
        observe(&mut v, 2, &headers[1], false);
        let first = v
            .ready_validation()
            .expect("the first block must acquire the only slot");
        assert_eq!(first.block_arc().header().height(), Height::new(1));
        assert!(
            v.ready_validation().is_none(),
            "the per-chain slot bound must hold without a fatal transition"
        );
        complete(&mut v, &first, BlockValidity::Valid);
        let second = v
            .ready_validation()
            .expect("releasing the slot must resume the next block");
        assert_eq!(second.block_arc().header().height(), Height::new(2));
        v.assert_invariants();
    }

    #[test]
    fn a_held_run_is_offered_in_height_order() {
        let mut rng = test_rng();
        for _ in 0..64 {
            // Observe a run of random length in shuffled order. Once validated, it is offered in
            // height order.
            let a = anchor(1);
            let mut v = eligibility(a);
            let count = (rng.try_next_u32().unwrap() % 4 + 1) as u64;
            let headers = run(a, count, "height order");
            let mut order = (0..headers.len()).collect::<Vec<_>>();
            for index in (1..order.len()).rev() {
                let swap = (rng.try_next_u32().unwrap() as usize) % (index + 1);
                order.swap(index, swap);
            }
            for &index in &order {
                observe(&mut v, index as u32 + 1, &headers[index], false);
            }
            validate_all(&mut v);
            assert_eq!(
                heights(&v.eligible_run(count as usize).run),
                (1..=count).map(Height::new).collect::<Vec<_>>()
            );
            v.assert_invariants();
        }
    }

    #[test]
    fn the_choice_cursor_never_hides_an_eligible_block() {
        let mut rng = test_rng();
        let a = anchor(1);
        let mut v = eligibility(a);
        let headers = run(a, 24, "cursor probe");
        let mut observed = 0usize;
        let mut chosen = 0u64;
        let mut anchor_height = 0u64;
        let mut nonempty = false;

        // Drive random observations, choices, anchor advances, and re-seeds.
        for _ in 0..400 {
            match rng.try_next_u32().unwrap() % 4 {
                // Observe the next block, then validate whatever became ready.
                0 => {
                    if observed < headers.len() && (observed as u64) < anchor_height + PIPELINE {
                        observe(&mut v, observed as u32 + 1, &headers[observed], false);
                        observed += 1;
                        validate_all(&mut v);
                    }
                }

                // Grow the voted prefix by one contiguous choice above the anchor.
                1 => {
                    let next = chosen.max(anchor_height) + 1;
                    if next as usize <= observed && next as usize <= headers.len() {
                        let prefix = (anchor_height + 1..=next)
                            .map(|height| choice(&headers[height as usize - 1]))
                            .collect::<Vec<_>>();
                        v.note_chosen(prefix);
                        chosen = next;
                    }
                }

                // Advance the certified anchor over a validated, chosen height.
                2 => {
                    if chosen > anchor_height {
                        let target = chosen.min(observed as u64);
                        if target > anchor_height {
                            v.advance_anchor(ValidatorAnchor::from_tip(
                                headers[target as usize - 1].block_ref::<Sha256>(),
                                a,
                            ));
                            anchor_height = target;
                        }
                    }
                }

                // Re-seed the choice read-copy from the retained prefix, re-chasing the cursor.
                _ => {
                    let prefix = (anchor_height + 1..=chosen)
                        .map(|height| choice(&headers[height as usize - 1]))
                        .collect::<Vec<_>>();
                    v.note_chosen(prefix);
                }
            }

            // The cursor-indexed run must match a full scan from the anchor.
            let indexed = heights(&v.eligible_run(PIPELINE as usize).run);
            v.reset_chosen_run_for_test();
            let scanned = heights(&v.eligible_run(PIPELINE as usize).run);
            assert_eq!(
                indexed, scanned,
                "the choice cursor must not change the eligible frontier"
            );
            nonempty |= !indexed.is_empty();
            v.assert_invariants();
        }
        assert!(
            nonempty,
            "the workload must exercise a non-empty eligible run"
        );
    }

    // The offered run's `ready_through` tracks exactly the contiguous validated, unvoted prefix.
    #[test]
    fn ready_through_tracks_the_validated_prefix() {
        let a = anchor(1);
        let mut v = eligibility(a);
        let headers = run(a, 3, "ready through");
        for (index, header) in headers.iter().enumerate() {
            observe(&mut v, index as u32 + 1, header, false);
        }

        // Validate only the first two heights, so the third stays pending.
        let first = v
            .ready_validation()
            .expect("the first height must enter validation");
        complete(&mut v, &first, BlockValidity::Valid);
        let second = v
            .ready_validation()
            .expect("the second height must enter validation");
        complete(&mut v, &second, BlockValidity::Valid);
        let run = v.eligible_run(8);
        assert_eq!(heights(&run.run), vec![Height::new(1), Height::new(2)]);
        assert_eq!(run.ready_through, Height::new(2));

        // Validating the third height extends the reach.
        let third = v
            .ready_validation()
            .expect("the third height must enter validation");
        complete(&mut v, &third, BlockValidity::Valid);
        assert_eq!(v.eligible_run(8).ready_through, Height::new(3));
        v.assert_invariants();
    }

    // Advancing the anchor settles blocks and choices below it and releases their in-flight
    // validations, holding every plane invariant.
    #[test]
    fn advancing_the_anchor_settles_and_holds_invariants() {
        let a = anchor(1);
        let mut v = eligibility(a);
        let headers = run(a, 4, "anchor advance");
        for (index, header) in headers.iter().enumerate() {
            observe(&mut v, index as u32 + 1, header, false);
        }
        validate_all(&mut v);
        v.note_chosen(vec![choice(&headers[0]), choice(&headers[1])]);
        v.assert_invariants();

        let settled = v.advance_anchor(ValidatorAnchor::from_tip(
            headers[1].block_ref::<Sha256>(),
            a,
        ));
        assert!(
            settled.is_empty(),
            "the settled prefix must have no validation in flight"
        );
        v.assert_invariants();

        // Only the heights above the new anchor remain eligible.
        assert_eq!(
            heights(&v.eligible_run(8).run),
            vec![Height::new(3), Height::new(4)]
        );
    }
}
