//! Consensus [`commonware_consensus::Application`] for marshal's erasure-coded `Marshaled` wrapper.
//!
//! Ordering only: nothing here touches account balances or nonces. Leaders build blocks with
//! the parent's notarization `R` (waiting for it in `propose` when needed), select transactions
//! from the local pool in the block height's key-epoch window, check their own column via
//! `TagChecker::check_block`, and stage the report in [`LeaderReports`] until the coding
//! commitment is known. `Application::verify` checks only public, column-independent block
//! invariants so `Marshaled::certify` succeeds even when a validator's private column was
//! withheld. Follower column checking and report recording live in [`crate::gate::MacVoteGate`].

use crate::{
    checker::{CheckEntry, Mailbox as CheckerMailbox, Stopped},
    pool::SharedPool,
    report::Report,
    tag::{Tag, Tags},
    types::{
        Block, BlockCommitment, Column, ConsensusScheme, SeededBuildHasher, Transaction,
        ValidatorKey,
    },
};
use commonware_codec::Encode as _;
use commonware_consensus::{
    Heightable as _,
    ancestry::Ancestry,
    simplex::types::{Context as SimplexContext, Notarization},
    types::{Epoch, EpochDelta, Epocher as _, FixedEpocher, Height, View},
};
use commonware_cryptography::{Digested, Digestible as _, sha256::Digest as Sha256Digest};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::IoBuf;
use commonware_utils::{
    Participant,
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    sync::Mutex,
};
use futures::StreamExt as _;
use rand_core::CryptoRng;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    future::Future,
    sync::Arc,
};

/// Number of recently built blocks whose per-validator columns are retained for relay.
pub const BUILT_CACHE_CAPACITY: usize = 8;

/// Tag verification oracle used by [`Application`].
///
/// Implemented by [`CheckerMailbox`]. Tests may substitute a faulty implementation to simulate
/// a validator that reports all-yes or all-no.
pub trait TagChecker: Clone + Send + Sync + 'static {
    /// Evaluates every transaction tag in a proposed block for `proposer`.
    fn check_block(
        &self,
        proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send;
}

impl TagChecker for CheckerMailbox {
    fn check_block(
        &self,
        proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send {
        Self::check_block(self, proposer, entries)
    }
}

type BlockNotarization = Notarization<ConsensusScheme, BlockCommitment>;
type NotarizationWaiters =
    HashMap<(View, BlockCommitment), Vec<oneshot::Sender<BlockNotarization>>>;

struct NotarizationState {
    finalized_view: View,
    entries: HashMap<(View, BlockCommitment), BlockNotarization>,
    waiters: NotarizationWaiters,
}

/// In-memory cache of notarizations at or above the last finalized view.
///
/// Fed by [`crate::gate::Gated`] from `Activity::Notarization` and `Activity::Certification`
/// and pruned strictly below the finalized view on `Activity::Finalization`.
#[derive(Clone)]
pub struct NotarizationCache {
    inner: Arc<Mutex<NotarizationState>>,
}

impl NotarizationCache {
    /// Creates an empty notarization cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(NotarizationState {
                finalized_view: View::zero(),
                entries: HashMap::new(),
                waiters: HashMap::new(),
            })),
        }
    }

    /// Inserts `notarization` if its view is at or above the last finalized view and wakes waiters.
    pub fn insert(&self, notarization: Notarization<ConsensusScheme, BlockCommitment>) {
        let view = notarization.proposal.round.view();
        let commitment = notarization.proposal.payload;
        let mut state = self.inner.lock();
        if view < state.finalized_view {
            return;
        }
        state
            .entries
            .entry((view, commitment))
            .or_insert_with(|| notarization.clone());
        if let Some(waiters) = state.waiters.remove(&(view, commitment)) {
            for tx in waiters {
                tx.send_lossy(notarization.clone());
            }
        }
    }

    /// Prunes cached notarizations strictly below `finalized_view`.
    pub fn prune_below(&self, finalized_view: View) {
        let mut state = self.inner.lock();
        if finalized_view <= state.finalized_view {
            return;
        }
        state.finalized_view = finalized_view;
        state.entries.retain(|&(view, _), _| view >= finalized_view);
        state.waiters.retain(|&(view, _), list| {
            if view < finalized_view {
                return false;
            }
            list.retain(|tx| !tx.is_closed());
            !list.is_empty()
        });
    }

    /// Returns a receiver that resolves with the notarization for `(view, commitment)`.
    pub fn get_or_wait(
        &self,
        view: View,
        commitment: BlockCommitment,
    ) -> oneshot::Receiver<Notarization<ConsensusScheme, BlockCommitment>> {
        let (tx, rx) = oneshot::channel();
        let mut state = self.inner.lock();
        if let Some(existing) = state.entries.get(&(view, commitment)) {
            tx.send_lossy(existing.clone());
            return rx;
        }
        state.waiters.retain(|_, list| {
            list.retain(|w| !w.is_closed());
            !list.is_empty()
        });
        state
            .waiters
            .entry((view, commitment))
            .or_default()
            .push(tx);
        rx
    }
}

impl Default for NotarizationCache {
    fn default() -> Self {
        Self::new()
    }
}
/// Shared pre-encoded column frames keyed by recipient validator.
pub type EncodedColumns = Arc<Vec<(ValidatorKey, IoBuf)>>;

struct BuiltState {
    order: VecDeque<Sha256Digest>,
    entries: HashMap<Sha256Digest, Vec<(ValidatorKey, Column)>>,
    encoded: HashMap<Sha256Digest, EncodedColumns>,
}

/// Bounded cache of per-validator columns for the latest [`BUILT_CACHE_CAPACITY`] built blocks.
#[derive(Clone)]
pub struct BuiltColumns {
    inner: Arc<Mutex<BuiltState>>,
}

impl BuiltColumns {
    /// Creates an empty built-block column cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BuiltState {
                order: VecDeque::new(),
                entries: HashMap::new(),
                encoded: HashMap::new(),
            })),
        }
    }

    /// Stores per-validator columns for `digest`, evicting the oldest block past capacity.
    pub fn insert(&self, digest: Sha256Digest, columns: Vec<(ValidatorKey, Column)>) {
        let mut state = self.inner.lock();
        if state.entries.contains_key(&digest) {
            return;
        }
        while state.order.len() >= BUILT_CACHE_CAPACITY {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
                state.encoded.remove(&oldest);
            }
        }
        state.order.push_back(digest);
        state.entries.insert(digest, columns);
    }

    /// Stores per-validator columns alongside pre-encoded frames for `digest`.
    pub fn insert_with_encoded(
        &self,
        digest: Sha256Digest,
        columns: Vec<(ValidatorKey, Column)>,
        encoded: EncodedColumns,
    ) {
        let mut state = self.inner.lock();
        if state.entries.contains_key(&digest) {
            return;
        }
        while state.order.len() >= BUILT_CACHE_CAPACITY {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
                state.encoded.remove(&oldest);
            }
        }
        state.order.push_back(digest);
        state.entries.insert(digest, columns);
        state.encoded.insert(digest, encoded);
    }

    /// Returns the per-validator columns built for `digest`, if still retained.
    pub fn get(&self, digest: &Sha256Digest) -> Option<Vec<(ValidatorKey, Column)>> {
        self.inner.lock().entries.get(digest).cloned()
    }

    /// Returns the pre-encoded per-validator columns for `digest`, if available.
    pub fn get_encoded(&self, digest: &Sha256Digest) -> Option<EncodedColumns> {
        self.inner.lock().encoded.get(digest).cloned()
    }
}

impl Default for BuiltColumns {
    fn default() -> Self {
        Self::new()
    }
}

struct LeaderReportState {
    order: VecDeque<(commonware_consensus::types::Round, Sha256Digest)>,
    entries: HashMap<(commonware_consensus::types::Round, Sha256Digest), Report>,
}

/// Bounded cache of a leader's own checked reports staged before erasure coding produces the
/// block's [`BlockCommitment`].
///
/// `Application::propose` inserts `(round, block_digest) -> report` after
/// [`TagChecker::check_block`] completes. [`crate::gate::MacVoteGate`] promotes the staged
/// report into [`crate::scheme::Reports`] under `(round, commitment)` before delivering the
/// commitment to Simplex.
#[derive(Clone)]
pub struct LeaderReports {
    inner: Arc<Mutex<LeaderReportState>>,
}

impl LeaderReports {
    /// Creates an empty leader report staging cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(LeaderReportState {
                order: VecDeque::new(),
                entries: HashMap::new(),
            })),
        }
    }

    /// Stages `report` for `(round, digest)`, evicting the oldest entry past capacity.
    pub fn insert(
        &self,
        round: commonware_consensus::types::Round,
        digest: Sha256Digest,
        report: Report,
    ) {
        let key = (round, digest);
        let mut state = self.inner.lock();
        if state.entries.contains_key(&key) {
            return;
        }
        while state.order.len() >= BUILT_CACHE_CAPACITY {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            }
        }
        state.order.push_back(key);
        state.entries.insert(key, report);
    }

    /// Returns the staged report for `(round, digest)`, if retained.
    pub fn get(
        &self,
        round: commonware_consensus::types::Round,
        digest: &Sha256Digest,
    ) -> Option<Report> {
        self.inner.lock().entries.get(&(round, *digest)).cloned()
    }
}

impl Default for LeaderReports {
    fn default() -> Self {
        Self::new()
    }
}

/// Maximum ancestors read beyond `parent` during `Application::propose` exclusion.
///
/// Sized to cover the default executor pending-ack window
/// ([`crate::validator::DEFAULT_MAX_PENDING_ACKS`] = 8) plus the unpruned `walk_floor` block
/// and one notarized tip above finalization. Exclusion is an optimization: a transfer included
/// twice settles once as `Applied` and once as `Dropped` under the nonce rule.
pub(crate) const MAX_ANCESTRY_WALK_STEPS: usize = crate::validator::DEFAULT_MAX_PENDING_ACKS + 2;

/// Configuration for [`Application`].
#[derive(Clone)]
pub struct Config<C: TagChecker> {
    /// Local validator identity.
    pub me: ValidatorKey,
    /// Ordered committee public keys.
    pub participants: Set<ValidatorKey>,
    /// Report-carrying Simplex signing scheme.
    pub scheme: ConsensusScheme,
    /// Consensus engine epoch used to validate parent notarizations `R`.
    pub engine_epoch: Epoch,
    /// Height-based key-epoch schedule for the leader's transaction window.
    pub key_epocher: FixedEpocher,
    /// Maximum transactions proposed or accepted in one block (clamped to [`Report::MAX_ENTRIES`]).
    pub max_transactions: usize,
    /// Configured MAC tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Local validator submission pool.
    ///
    /// `Application::propose` skips ancestry reads when no submission is eligible for the block's
    /// allowed key epochs, and otherwise walks down through `pool.processed_height()` (inclusive,
    /// seeded from the resumed executed tip on restart) up to `MAX_ANCESTRY_WALK_STEPS` ancestors
    /// beyond the parent.
    pub pool: SharedPool,
    /// Durable MAC tag checker.
    pub checker: C,
    /// Shared cache of parent notarizations `R` fed by [`crate::gate::Gated`].
    pub notarizations: NotarizationCache,
    /// Shared cache of recently built blocks' per-validator columns.
    pub built: BuiltColumns,
    /// Shared staging cache for the leader's own reports before erasure coding completes.
    pub leader_reports: LeaderReports,
}

/// Ordering-only consensus [`commonware_consensus::Application`] for marshal `Marshaled`.
#[derive(Clone)]
pub struct Application<C: TagChecker, S: Strategy = Sequential> {
    me: ValidatorKey,
    my_index: Participant,
    participants: Set<ValidatorKey>,
    scheme: ConsensusScheme,
    engine_epoch: Epoch,
    key_epocher: FixedEpocher,
    max_transactions: usize,
    tag_bits: u32,
    pool: SharedPool,
    checker: C,
    notarizations: NotarizationCache,
    built: BuiltColumns,
    leader_reports: LeaderReports,
    strategy: S,
}

impl<C: TagChecker> Application<C, Sequential> {
    /// Constructs a new ordering application with [`Sequential`] execution.
    ///
    /// # Panics
    ///
    /// Panics if `config.me` is not present in `config.participants`.
    pub fn new(config: Config<C>) -> Self {
        let pos = config
            .participants
            .position(&config.me)
            .expect("local validator key must be in participants");
        let my_index = Participant::new(u32::try_from(pos).expect("participant index fits u32"));
        Self {
            me: config.me,
            my_index,
            participants: config.participants,
            scheme: config.scheme,
            engine_epoch: config.engine_epoch,
            key_epocher: config.key_epocher,
            max_transactions: Report::clamp_entries(config.max_transactions),
            tag_bits: config.tag_bits,
            pool: config.pool,
            checker: config.checker,
            notarizations: config.notarizations,
            built: config.built,
            leader_reports: config.leader_reports,
            strategy: Sequential,
        }
    }
}

impl<C: TagChecker, S: Strategy> Application<C, S> {
    /// Replaces the parallel execution strategy used for block hashing, column transposes,
    /// and notarization verification.
    pub fn with_strategy<S2: Strategy>(self, strategy: S2) -> Application<C, S2> {
        Application {
            me: self.me,
            my_index: self.my_index,
            participants: self.participants,
            scheme: self.scheme,
            engine_epoch: self.engine_epoch,
            key_epocher: self.key_epocher,
            max_transactions: self.max_transactions,
            tag_bits: self.tag_bits,
            pool: self.pool,
            checker: self.checker,
            notarizations: self.notarizations,
            built: self.built,
            leader_reports: self.leader_reports,
            strategy,
        }
    }
}

/// Validates every public, column-independent invariant on `block` against `parent` and
/// `consensus_context`.
///
/// Returns the leader's [`Participant`] index when valid, or `None` on any permanent defect.
/// Used by both `Application::verify` (for column-independent certification) and
/// [`crate::gate::MacVoteGate`] (before checking the validator's private column).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_public_block<R: CryptoRng, S: Strategy>(
    rng: &mut R,
    scheme: &ConsensusScheme,
    participants: &Set<ValidatorKey>,
    engine_epoch: Epoch,
    max_transactions: usize,
    consensus_context: &SimplexContext<BlockCommitment, ValidatorKey>,
    block: &Digested<Block>,
    parent: &Digested<Block>,
    strategy: &S,
) -> Option<Participant> {
    if block.inner().context != *consensus_context
        || block.height() != parent.height().next()
        || parent.digest() != consensus_context.parent.1.block()
    {
        return None;
    }
    if block.inner().transactions.len() > max_transactions {
        return None;
    }
    let leader_pos = participants.position(&consensus_context.leader)?;
    let proposer = Participant::new(u32::try_from(leader_pos).expect("index fits u32"));
    if consensus_context.parent.0 == View::zero() {
        if parent.height() != Height::zero() || block.inner().notarization.is_some() {
            return None;
        }
    } else {
        let r = block.inner().notarization.as_ref()?;
        if r.proposal.round.epoch() != engine_epoch
            || r.proposal.round.view() != consensus_context.parent.0
            || r.proposal.payload != consensus_context.parent.1
        {
            return None;
        }
        if !r.verify(rng, scheme, strategy) {
            return None;
        }
    }
    Some(proposer)
}

/// Checks `tags` against `block.transactions` through `checker` and inserts the resulting
/// [`Report`] into `scheme.reports()` under `(round, commitment)`.
///
/// Returns `false` if `tags` has the wrong length or bit width, or if `checker` has stopped.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn check_column_and_record_report<C: TagChecker, S: Strategy>(
    scheme: &ConsensusScheme,
    checker: &C,
    tag_bits: u32,
    round: commonware_consensus::types::Round,
    commitment: BlockCommitment,
    proposer: Participant,
    block: &Block,
    tags: &Tags,
    strategy: &S,
) -> bool {
    if tags.len() != block.transactions.len() || tags.bits() != tag_bits {
        return false;
    }
    let txs = &block.transactions;
    let indices: Vec<usize> = (0..txs.len()).collect();
    let entries: Vec<CheckEntry> = strategy.map_collect_vec(&indices, |&i| {
        let tx = &txs[i];
        let tag = tags.get(i).unwrap_or_else(Tag::zero);
        (tx.epoch, tx.account, tx.digest(), tag)
    });
    let Ok(verdicts) = checker.check_block(proposer, entries).await else {
        return false;
    };
    let report = Report::new(&verdicts);
    // First report for (round, commitment) stands. Out-of-window rounds sign nothing.
    let _ = scheme.reports().insert(round, commitment.as_ref(), report);
    true
}

impl<E, C, S> commonware_consensus::Application<E> for Application<C, S>
where
    E: CryptoRng + Send + 'static,
    C: TagChecker,
    S: Strategy,
{
    type SigningScheme = ConsensusScheme;
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;
    type Block = Block;
    type Input = ();

    #[commonware_macros::boxed]
    async fn propose(
        &mut self,
        (_, consensus_context): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Option<Digested<Self::Block>> {
        // Read parent for height, then wait for its notarization R unless building on genesis.
        let parent = ancestry.next().await?;
        let parent_height = parent.height();
        let height = parent_height.next();
        let notarization = if consensus_context.parent.0 == View::zero() {
            None
        } else {
            let rx = self
                .notarizations
                .get_or_wait(consensus_context.parent.0, consensus_context.parent.1);
            Some(rx.await.ok()?)
        };

        // Determine the allowed key-epoch window [E(height) - 1, E(height)].
        // When no submission in the pool is eligible for this window, skip both the ancestry walk
        // and pool selection so lagging nodes propose empty blocks in O(1) without selecting a
        // later arrival unchecked.
        let block_key_epoch = self.key_epocher.containing(height)?.epoch();
        let min_key_epoch = block_key_epoch.saturating_sub(EpochDelta::new(1));
        let submissions = if self.max_transactions == 0
            || !self.pool.has_any_in_epochs(min_key_epoch..=block_key_epoch)
        {
            Vec::new()
        } else {
            // Walk ancestry from parent down through walk_floor (inclusive), bounded to at most
            // MAX_ANCESTRY_WALK_STEPS additional reads beyond parent so deep execution lag cannot
            // exceed the leader timeout. Transactions ordered at height h settle one block later
            // at h + 1, so another leader's block at walk_floor is unpruned until walk_floor + 1
            // executes. Own ancestors exclude every transaction, while other leaders' ancestors
            // exclude only transactions whose notarization R reached 2f + 1 yes.
            let walk_floor = self.pool.processed_height();
            let stop_height = walk_floor.max(Height::new(1));
            let mut exclude: HashSet<Sha256Digest, SeededBuildHasher> =
                HashSet::with_capacity_and_hasher(
                    self.max_transactions.saturating_mul(2),
                    SeededBuildHasher::default(),
                );
            let n = u32::try_from(self.participants.len()).expect("participant count fits u32");
            let record_excluded =
                |ancestor: &Digested<Block>,
                 child_r: Option<&Notarization<ConsensusScheme, BlockCommitment>>,
                 exclude: &mut HashSet<Sha256Digest, SeededBuildHasher>| {
                    if ancestor.height() == Height::zero()
                        || ancestor.inner().transactions.is_empty()
                    {
                        return;
                    }
                    let txs = &ancestor.inner().transactions;
                    if ancestor.inner().context.leader == self.me {
                        let digests = self.strategy.map_collect_vec(txs, |tx| tx.digest());
                        exclude.extend(digests);
                        return;
                    }
                    if let Some(r) = child_r {
                        let statuses = crate::report::status(r.certificate.reports(), n, txs.len());
                        let indices: Vec<usize> = statuses
                            .into_iter()
                            .enumerate()
                            .filter_map(|(i, ok)| ok.then_some(i))
                            .collect();
                        let digests = self
                            .strategy
                            .map_collect_vec(&indices, |&i| txs[i].digest());
                        exclude.extend(digests);
                    }
                };
            record_excluded(&parent, notarization.as_ref(), &mut exclude);
            let mut cursor = parent;
            let mut steps = 0usize;
            while cursor.height() > stop_height && steps < MAX_ANCESTRY_WALK_STEPS {
                let Some(older) = ancestry.next().await else {
                    break;
                };
                steps += 1;
                if older.height() < walk_floor || older.height() == Height::zero() {
                    break;
                }
                record_excluded(&older, cursor.inner().notarization.as_ref(), &mut exclude);
                cursor = older;
            }
            self.pool.select_with_digests(
                self.max_transactions,
                min_key_epoch..=block_key_epoch,
                &exclude,
            )
        };
        let own_idx = self.my_index.get() as usize;
        let (transactions, entries): (Vec<Transaction>, Vec<CheckEntry>) = self
            .strategy
            .map_collect_vec(&submissions, |(tx_digest, sub)| {
                let tag = sub.tags.get(own_idx).unwrap_or_else(Tag::zero);
                (
                    sub.transaction,
                    (
                        sub.transaction.epoch,
                        sub.transaction.account,
                        *tx_digest,
                        tag,
                    ),
                )
            })
            .into_iter()
            .unzip();

        // Overlap block hashing, leader tag checks, and per-validator column transposes.
        let block = Block {
            context: consensus_context.clone(),
            height,
            notarization,
            transactions,
        };
        let tag_bits = self.tag_bits;
        let round = consensus_context.round;
        let n_participants = self.participants.len();
        let row_bytes = Tags::packed_len(tag_bits, n_participants);
        let all_uniform = submissions
            .iter()
            .all(|(_, s)| s.tags.bits() == tag_bits && s.tags.len() == n_participants);
        let indices: Vec<usize> = (0..n_participants).collect();
        let transpose_fut = async {
            if all_uniform && !submissions.is_empty() {
                let mut flat = vec![0u8; submissions.len() * row_bytes];
                for (r, (_, sub)) in submissions.iter().enumerate() {
                    let src = sub.tags.as_bytes();
                    let copy_len = src.len().min(row_bytes);
                    flat[r * row_bytes..r * row_bytes + copy_len].copy_from_slice(&src[..copy_len]);
                }
                self.strategy.map_collect_vec(&indices, |&idx| {
                    Tags::from_flat_column(tag_bits, idx, submissions.len(), row_bytes, &flat)
                })
            } else {
                let sub_tags: Vec<&Tags> = submissions.iter().map(|(_, sub)| &sub.tags).collect();
                self.strategy.map_collect_vec(&indices, |&idx| {
                    Tags::from_column_iter(tag_bits, idx, sub_tags.len(), sub_tags.iter().copied())
                })
            }
        };
        let (digested, verdicts_res, col_tags) = futures::future::join3(
            Digested::compute(block, &self.strategy),
            self.checker.check_block(self.my_index, entries),
            transpose_fut,
        )
        .await;
        let verdicts = verdicts_res.ok()?;
        let digest = digested.digest();

        // Pre-encode per-validator columns in parallel for immediate relay.
        let indexed_tags: Vec<(usize, Tags)> = col_tags.into_iter().enumerate().collect();
        let built_with_enc: Vec<(ValidatorKey, Column, IoBuf)> =
            self.strategy.map_collect_vec(&indexed_tags, |(idx, tags)| {
                let col = Column {
                    round,
                    block: digest,
                    tags: tags.clone(),
                };
                let enc = IoBuf::from(col.encode());
                (self.participants[*idx].clone(), col, enc)
            });
        let mut per_validator = Vec::with_capacity(n_participants);
        let mut encoded_cols = Vec::with_capacity(n_participants);
        for (peer, col, enc) in built_with_enc {
            encoded_cols.push((peer.clone(), enc));
            per_validator.push((peer, col));
        }
        self.built
            .insert_with_encoded(digest, per_validator, Arc::new(encoded_cols));

        let report = Report::new(&verdicts);
        // Stage under (round, block_digest). MacVoteGate promotes it under BlockCommitment once
        // erasure coding finishes and before Simplex receives the proposal.
        self.leader_reports.insert(round, digest, report);
        Some(digested)
    }

    #[commonware_macros::boxed]
    async fn verify(
        &mut self,
        (mut context, consensus_context): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let (Some(block), Some(parent)) = (ancestry.next().await, ancestry.next().await) else {
            return false;
        };
        // Only public, column-independent checks run here so Marshaled::certify never blocks on
        // a withheld private column. Follower column checking and report recording live in
        // crate::gate::MacVoteGate.
        verify_public_block(
            &mut context,
            &self.scheme,
            &self.participants,
            self.engine_epoch,
            self.max_transactions,
            &consensus_context,
            &block,
            &parent,
            &self.strategy,
        )
        .is_some()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        checker::{Checker, Config as CheckerConfig},
        scheme::fixture,
        tag::Binding,
    };
    use commonware_consensus::{
        Application as _,
        ancestry::from_iter,
        marshal::coding::types::coding_config_for_participants,
        simplex::types::{Proposal, Subject},
        types::Round,
    };
    use commonware_cryptography::{Digest as _, certificate::Scheme as _};
    use commonware_runtime::{
        Clock as _, Runner as _, Spawner as _, Supervisor as _, buffer::paged::CacheRef,
        deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty, test_rng};
    use std::time::Duration;

    fn test_coding_cfg() -> commonware_coding::Config {
        coding_config_for_participants(6)
    }

    fn test_commitment(block: Sha256Digest) -> BlockCommitment {
        BlockCommitment::from((
            block,
            Sha256Digest::EMPTY,
            Sha256Digest::EMPTY,
            test_coding_cfg(),
        ))
    }

    #[test]
    fn propose_waits_for_parent_notarization_and_view_zero_does_not_wait() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_TEST", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(89).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "app_wait_r".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _ch = checker.start();
            let notarizations = NotarizationCache::new();
            let built = BuiltColumns::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(10)),
                max_transactions: 16,
                tag_bits: 64,
                pool: SharedPool::new(16, 64),
                checker: checker_mb,
                notarizations: notarizations.clone(),
                built: built.clone(),
                leader_reports: leader_reports.clone(),
            });

            // View 0 parent (genesis): propose resolves immediately with notarization == None.
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b1 = app
                .propose(
                    (context.child("p1"), ctx1),
                    from_iter([genesis.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(b1.height(), Height::new(1));
            assert!(b1.inner().notarization.is_none());
            assert!(built.get(&b1.digest()).is_some());
            assert!(leader_reports.get(r1, &b1.digest()).is_some());

            // View 1 parent: propose stays pending until notarizations receives R for view 1.
            let c1 = test_commitment(b1.digest());
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), c1),
            };
            let mut app2 = app.clone();
            let b1_clone = b1.clone();
            let genesis_clone = genesis.clone();
            let (done_tx, mut done_rx) = oneshot::channel();
            let _task = context.child("p2").spawn(move |pctx| async move {
                let b2 = app2
                    .propose((pctx, ctx2), from_iter([b1_clone, genesis_clone]), ())
                    .await
                    .unwrap();
                done_tx.send_lossy(b2);
            });
            context.sleep(Duration::from_millis(50)).await;
            assert!(
                done_rx.try_recv().is_err(),
                "propose must wait for parent R"
            );

            // Supply R for view 1: propose now resolves with notarization == Some(R).
            let proposal = Proposal {
                round: Round::new(Epoch::zero(), View::new(1)),
                parent: View::zero(),
                payload: c1,
            };
            let subject = Subject::Notarize {
                proposal: &proposal,
            };
            let mut attestations = Vec::new();
            for s in &fix.schemes {
                s.reports()
                    .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
                attestations.push(s.sign(subject).unwrap());
            }
            let cert = fix
                .verifier
                .assemble(non_empty![@attestations], &Sequential)
                .unwrap();
            let r = Notarization {
                proposal,
                certificate: cert,
            };
            notarizations.insert(r.clone());
            let b2 = done_rx.await.unwrap();
            assert_eq!(b2.height(), Height::new(2));
            assert_eq!(b2.inner().notarization, Some(r));
        });
    }

    #[test]
    fn verify_duplicate_copies_one_comparison_and_stopped_checker_stays_pending() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_DUP", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = crate::types::Account::from_bytes([1u8; 32]);
        let bob = crate::types::Account::from_bytes([2u8; 32]);

        deterministic::Runner::seeded(97).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "app_dup".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let checker_handle = checker.start();
            let mut app = Application::new(Config {
                me: fix.participants[1].clone(),
                participants,
                scheme: fix.schemes[1].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(10)),
                max_transactions: 16,
                tag_bits: 64,
                pool: SharedPool::new(16, 64),
                checker: checker_mb.clone(),
                notarizations: NotarizationCache::new(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
            });

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let leader = fix.participants[0].clone();
            let proposer = Participant::new(0);
            let k0 = checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap();

            // Byzantine block with 4 copies of one tx: [bad, good, good, good] -> all 4 false.
            let tx_a = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 5,
            };
            let good_a = k0.tag(
                Binding::Proposer,
                Epoch::zero(),
                proposer,
                &tx_a.digest(),
                64,
            );
            let bad_a = if good_a == Tag::zero() {
                k0.tag(
                    Binding::Proposer,
                    Epoch::zero(),
                    Participant::new(2),
                    &tx_a.digest(),
                    64,
                )
            } else {
                Tag::zero()
            };
            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: leader.clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b1 = Digested::compute(
                Block {
                    context: ctx1.clone(),
                    height: Height::new(1),
                    notarization: None,
                    transactions: vec![tx_a; 4],
                },
                &Sequential,
            )
            .await;
            let c1 = test_commitment(b1.digest());
            // Application::verify passes without a column and writes no report (column-independent certify).
            assert!(
                app.verify(
                    (context.child("v1"), ctx1),
                    from_iter([b1.clone(), genesis.clone()])
                )
                .await
            );
            assert!(fix.schemes[1].reports().get(r1, c1.as_ref()).is_none());
            let mut tags1 = Tags::new(64);
            tags1.push(&bad_a);
            for _ in 0..3 {
                tags1.push(&good_a);
            }
            assert!(
                check_column_and_record_report(
                    &fix.schemes[1],
                    &checker_mb,
                    64,
                    r1,
                    c1,
                    proposer,
                    b1.inner(),
                    &tags1,
                    &Sequential,
                )
                .await
            );
            let rep1 = fix.schemes[1].reports().get(r1, c1.as_ref()).unwrap();
            assert_eq!(rep1.verdicts(4), Some(vec![false; 4]));

            // Second block with 4 copies: [good, bad, bad, bad] -> all 4 true.
            let tx_b = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 5,
            };
            let good_b = k0.tag(
                Binding::Proposer,
                Epoch::zero(),
                proposer,
                &tx_b.digest(),
                64,
            );
            let bad_b = if good_b == Tag::zero() {
                k0.tag(
                    Binding::Proposer,
                    Epoch::zero(),
                    Participant::new(2),
                    &tx_b.digest(),
                    64,
                )
            } else {
                Tag::zero()
            };
            let r2 = Round::new(Epoch::zero(), View::new(2));
            let ctx2 = SimplexContext {
                round: r2,
                leader: leader.clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b2 = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(1),
                    notarization: None,
                    transactions: vec![tx_b; 4],
                },
                &Sequential,
            )
            .await;
            let c2 = test_commitment(b2.digest());
            assert!(
                app.verify(
                    (context.child("v2"), ctx2),
                    from_iter([b2.clone(), genesis.clone()])
                )
                .await
            );
            let mut tags2 = Tags::new(64);
            tags2.push(&good_b);
            for _ in 0..3 {
                tags2.push(&bad_b);
            }
            assert!(
                check_column_and_record_report(
                    &fix.schemes[1],
                    &checker_mb,
                    64,
                    r2,
                    c2,
                    proposer,
                    b2.inner(),
                    &tags2,
                    &Sequential,
                )
                .await
            );
            let rep2 = fix.schemes[1].reports().get(r2, c2.as_ref()).unwrap();
            assert_eq!(rep2.verdicts(4), Some(vec![true; 4]));

            // Permanent defect: context mismatch answers false immediately.
            let wrong_ctx = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: leader.clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            assert!(
                !app.verify(
                    (context.child("v_bad"), wrong_ctx),
                    from_iter([b2.clone(), genesis.clone()])
                )
                .await
            );

            // Stopped Checker returns false from check_column_and_record_report (so MacVoteGate
            // stays pending rather than voting or answering false) and writes no report.
            checker_handle.abort();
            let _ = checker_handle.await;
            let r4 = Round::new(Epoch::zero(), View::new(4));
            let ctx4 = SimplexContext {
                round: r4,
                leader,
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b4 = Digested::compute(
                Block {
                    context: ctx4,
                    height: Height::new(1),
                    notarization: None,
                    transactions: vec![tx_b],
                },
                &Sequential,
            )
            .await;
            let c4 = test_commitment(b4.digest());
            let mut tags4 = Tags::new(64);
            tags4.push(&good_b);
            assert!(
                !check_column_and_record_report(
                    &fix.schemes[1],
                    &checker_mb,
                    64,
                    r4,
                    c4,
                    proposer,
                    b4.inner(),
                    &tags4,
                    &Sequential,
                )
                .await
            );
            assert!(fix.schemes[1].reports().get(r4, c4.as_ref()).is_none());
        });
    }

    #[derive(Clone)]
    struct CountingAncestry {
        items: VecDeque<Digested<Block>>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountingAncestry {
        fn new(
            items: impl IntoIterator<Item = Digested<Block>>,
            reads: Arc<std::sync::atomic::AtomicUsize>,
        ) -> Self {
            Self {
                items: items.into_iter().collect(),
                reads,
            }
        }
    }

    impl futures::Stream for CountingAncestry {
        type Item = Digested<Block>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            if let Some(item) = self.items.pop_front() {
                self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::task::Poll::Ready(Some(item))
            } else {
                std::task::Poll::Ready(None)
            }
        }
    }

    impl Ancestry<Block> for CountingAncestry {
        fn peek(&self) -> Option<&Digested<Block>> {
            self.items.front()
        }
    }

    #[test]
    fn verify_rejects_every_invalid_r_and_permanent_defect_and_accepts_valid() {
        use crate::scheme::Certificate;
        use commonware_cryptography::certificate::Signers;

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_VERIFY_R", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(103).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "app_vr".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _ch = checker.start();
            let cache = NotarizationCache::new();
            let mut app = Application::new(Config {
                me: fix.participants[1].clone(),
                participants,
                scheme: fix.schemes[1].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(10)),
                max_transactions: 2,
                tag_bits: 64,
                pool: SharedPool::new(16, 64),
                checker: checker_mb.clone(),
                notarizations: cache.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
            });

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let leader0 = fix.participants[0].clone();
            let leader2 = fix.participants[2].clone();

            let ctx1 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(1)),
                leader: leader0.clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b1 = Digested::compute(
                Block {
                    context: ctx1.clone(),
                    height: Height::new(1),
                    notarization: None,
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let c1 = test_commitment(b1.digest());

            // Helper to sign a valid notarization for an arbitrary proposal.
            let sign_r = |proposal: Proposal<BlockCommitment>| {
                let subject = Subject::Notarize {
                    proposal: &proposal,
                };
                let mut votes = Vec::new();
                for s in &fix.schemes {
                    s.reports()
                        .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
                    votes.push(s.sign(subject).unwrap());
                }
                let cert = fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap();
                Notarization {
                    proposal,
                    certificate: cert,
                }
            };

            let good_p1 = Proposal {
                round: Round::new(Epoch::zero(), View::new(1)),
                parent: View::zero(),
                payload: c1,
            };
            let good_r1 = sign_r(good_p1.clone());

            // 1. Height-1 block on view-0 genesis with R = Some(...) -> false.
            let b1_with_r = Digested::compute(
                Block {
                    context: ctx1.clone(),
                    height: Height::new(1),
                    notarization: Some(good_r1.clone()),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_gen_r"), ctx1),
                    from_iter([b1_with_r, genesis.clone()])
                )
                .await
            );

            let r2 = Round::new(Epoch::zero(), View::new(2));
            let ctx2 = SimplexContext {
                round: r2,
                leader: leader2.clone(),
                parent: (View::new(1), c1),
            };

            // 2. Height-2 block on view-1 parent with R = None -> false.
            let b2_none = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: None,
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_none"), ctx2.clone()),
                    from_iter([b2_none, b1.clone()])
                )
                .await
            );

            // 3. R with wrong view (view 2 instead of view 1) -> false.
            let r_wrong_view = sign_r(Proposal {
                round: r2,
                parent: View::zero(),
                payload: c1,
            });
            let b2_wv = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(r_wrong_view),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_wv"), ctx2.clone()),
                    from_iter([b2_wv, b1.clone()])
                )
                .await
            );

            // 4. R with wrong payload -> false.
            let r_wrong_payload = sign_r(Proposal {
                round: Round::new(Epoch::zero(), View::new(1)),
                parent: View::zero(),
                payload: test_commitment(Sha256Digest::from([99u8; 32])),
            });
            let b2_wp = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(r_wrong_payload),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_wp"), ctx2.clone()),
                    from_iter([b2_wp, b1.clone()])
                )
                .await
            );

            // 5. R with wrong epoch (epoch 1 instead of engine_epoch 0) -> false.
            let r_wrong_epoch = sign_r(Proposal {
                round: Round::new(Epoch::new(1), View::new(1)),
                parent: View::zero(),
                payload: c1,
            });
            let b2_we = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(r_wrong_epoch),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_we"), ctx2.clone()),
                    from_iter([b2_we, b1.clone()])
                )
                .await
            );

            // 6. R below quorum (4 < 5 signers constructed by hand) -> false.
            let small_signers = Signers::new(6, (0..4u32).map(Participant::new)).unwrap();
            let r_subquorum = Notarization {
                proposal: good_p1.clone(),
                certificate: Certificate {
                    signers: small_signers,
                    votes: good_r1.certificate.votes[..4].to_vec(),
                },
            };
            let b2_sq = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(r_subquorum),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_sq"), ctx2.clone()),
                    from_iter([b2_sq, b1.clone()])
                )
                .await
            );

            // 7. R with one vote's report flipped after signing (fails signature verify) -> false.
            let mut tampered_r = good_r1.clone();
            tampered_r.certificate.votes[0].report = Report::new(&[false]);
            let b2_tamp = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(tampered_r),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_tamp"), ctx2.clone()),
                    from_iter([b2_tamp, b1.clone()])
                )
                .await
            );

            // 8. Other permanent defects: > max_transactions and wrong height -> false.
            let dummy_tx = Transaction {
                account: crate::types::Account::from_bytes([1u8; 32]),
                epoch: Epoch::zero(),
                nonce: 0,
                to: crate::types::Account::from_bytes([2u8; 32]),
                amount: 1,
            };
            let b2_many = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(good_r1.clone()),
                    transactions: vec![dummy_tx; 3],
                },
                &Sequential,
            )
            .await;
            assert!(
                !app.verify(
                    (context.child("v_many"), ctx2.clone()),
                    from_iter([b2_many, b1.clone()])
                )
                .await
            );
            let b2_bad_h = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(3),
                    notarization: Some(good_r1.clone()),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let raw_bad_h = CountingAncestry::new(
                [b2_bad_h, b1.clone()],
                Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            );
            assert!(
                !app.verify((context.child("v_bad_h"), ctx2.clone()), raw_bad_h)
                    .await
            );

            // 9. Wrong column tag count returns false from check_column_and_record_report.
            let b2_ok = Digested::compute(
                Block {
                    context: ctx2.clone(),
                    height: Height::new(2),
                    notarization: Some(good_r1.clone()),
                    transactions: vec![dummy_tx],
                },
                &Sequential,
            )
            .await;
            let c2_ok = test_commitment(b2_ok.digest());
            assert!(
                !check_column_and_record_report(
                    &fix.schemes[1],
                    &checker_mb,
                    64,
                    r2,
                    c2_ok,
                    Participant::new(2),
                    b2_ok.inner(),
                    &Tags::new(64),
                    &Sequential,
                )
                .await
            );

            // 10. Positive case: valid height-2 block with valid R passes Application::verify
            // without needing a column.
            let r3 = Round::new(Epoch::zero(), View::new(3));
            let ctx3 = SimplexContext {
                round: r3,
                leader: leader2,
                parent: (View::new(1), c1),
            };
            let b2_good = Digested::compute(
                Block {
                    context: ctx3.clone(),
                    height: Height::new(2),
                    notarization: Some(good_r1.clone()),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            assert!(
                app.verify(
                    (context.child("v_ok"), ctx3),
                    from_iter([b2_good, b1.clone()])
                )
                .await
            );

            // 11. NotarizationCache keeps a Notarization arriving after Finalization of the same view.
            cache.prune_below(View::new(1));
            cache.insert(good_r1.clone());
            assert_eq!(
                cache.get_or_wait(View::new(1), c1).try_recv().unwrap(),
                good_r1
            );
        });
    }

    #[test]
    fn propose_checks_own_report_walks_ancestry_and_bounds_restart_walk() {
        use crate::types::Submission;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let counting = |items: VecDeque<Digested<Block>>, reads: Arc<AtomicUsize>| {
            CountingAncestry::new(items, reads)
        };

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_WALK", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = crate::types::Account::from_bytes([1u8; 32]);
        let bob = crate::types::Account::from_bytes([2u8; 32]);

        deterministic::Runner::seeded(107).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "app_walk".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _ch = checker.start();
            let pool = SharedPool::new(16, 64);
            let notarizations = NotarizationCache::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: participants.clone(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker_mb.clone(),
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: leader_reports.clone(),
            });

            let sign_r = |view: u64, payload: BlockCommitment| {
                let proposal = Proposal {
                    round: Round::new(Epoch::zero(), View::new(view)),
                    parent: View::new(view.saturating_sub(1)),
                    payload,
                };
                let subject = Subject::Notarize {
                    proposal: &proposal,
                };
                let mut votes = Vec::new();
                for s in &fix.schemes {
                    s.reports()
                        .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
                    votes.push(s.sign(subject).unwrap());
                }
                let cert = fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap();
                Notarization {
                    proposal,
                    certificate: cert,
                }
            };

            let k0 = checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let make_sub = |nonce: u64, good_own: bool| {
                let tx = Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce,
                    to: bob,
                    amount: 1,
                };
                let good = k0.tag(
                    Binding::Proposer,
                    Epoch::zero(),
                    Participant::new(0),
                    &tx.digest(),
                    64,
                );
                let bad = if good == Tag::zero() {
                    k0.tag(
                        Binding::Proposer,
                        Epoch::zero(),
                        Participant::new(1),
                        &tx.digest(),
                        64,
                    )
                } else {
                    Tag::zero()
                };
                let zero = Tag::zero();
                let mut tags = Tags::new(64);
                for i in 0..6 {
                    tags.push(if i == 0 && good_own {
                        &good
                    } else if i == 0 {
                        &bad
                    } else {
                        &zero
                    });
                }
                (
                    Submission {
                        transaction: tx,
                        tags,
                    },
                    good,
                )
            };

            // Part A: Leader's own report goes through check_block and records rejection on bad own tag.
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let (sub_bad, good_tag_bad) = make_sub(0, false);
            pool.insert(sub_bad.clone());
            let r1 = Round::new(Epoch::zero(), View::new(1));
            let ctx1 = SimplexContext {
                round: r1,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let b1 = app
                .propose(
                    (context.child("p1"), ctx1),
                    from_iter([genesis.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(b1.inner().transactions, vec![sub_bad.transaction]);
            let own_report = leader_reports.get(r1, &b1.digest()).unwrap();
            assert_eq!(own_report.verdicts(1), Some(vec![false]));
            // Rejection was durably recorded in Checker so even the valid tag is now refused.
            assert_eq!(
                checker_mb
                    .check_block(
                        Participant::new(0),
                        vec![(
                            Epoch::zero(),
                            alice,
                            sub_bad.transaction.digest(),
                            good_tag_bad
                        )]
                    )
                    .await
                    .unwrap(),
                vec![false],
            );

            // Part B: Ancestry walk excludes own unprocessed ancestor (b1) and another leader's
            // accepted transaction (sub_other_ok), while keeping another leader's rejected
            // transaction (sub_other_rej) so an honest leader can rescue it.
            let (sub_other_ok, _) = make_sub(1, true);
            let (sub_other_rej, _) = make_sub(2, true);
            let (sub_fresh, _) = make_sub(3, true);
            pool.insert(sub_other_ok.clone());
            pool.insert(sub_other_rej.clone());
            pool.insert(sub_fresh.clone());
            let c_b1 = test_commitment(b1.digest());
            let r_b1 = sign_r(1, c_b1);
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[1].clone(),
                parent: (View::new(1), c_b1),
            };
            let b2 = Digested::compute(
                Block {
                    context: ctx2,
                    height: Height::new(2),
                    notarization: Some(r_b1),
                    transactions: vec![sub_other_ok.transaction, sub_other_rej.transaction],
                },
                &Sequential,
            )
            .await;
            let c_b2 = test_commitment(b2.digest());
            let r_b2 = {
                let proposal = Proposal {
                    round: Round::new(Epoch::zero(), View::new(2)),
                    parent: View::new(1),
                    payload: c_b2,
                };
                let subject = Subject::Notarize {
                    proposal: &proposal,
                };
                let mut votes = Vec::new();
                for s in &fix.schemes {
                    s.reports().insert(
                        proposal.round,
                        proposal.payload.as_ref(),
                        Report::new(&[true, false]),
                    );
                    votes.push(s.sign(subject).unwrap());
                }
                let cert = fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap();
                Notarization {
                    proposal,
                    certificate: cert,
                }
            };
            notarizations.insert(r_b2);
            let ctx3 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(2), c_b2),
            };
            let b3 = app
                .propose(
                    (context.child("p3"), ctx3),
                    from_iter([b2, b1, genesis.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(
                b3.inner().transactions,
                vec![sub_other_rej.transaction, sub_fresh.transaction]
            );

            // Part C: Restarted Application seeded with resumed executed tip 40 reads O(1) ancestors.
            let mut chain = vec![genesis];
            for h in 1..=40u64 {
                let parent_d = chain.last().unwrap().digest();
                let blk = Digested::compute(
                    Block {
                        context: SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        },
                        height: Height::new(h),
                        notarization: None,
                        transactions: Vec::new(),
                    },
                    &Sequential,
                )
                .await;
                chain.push(blk);
            }
            let top40 = chain.last().unwrap().clone();
            let c_top40 = test_commitment(top40.digest());
            let r_40 = sign_r(40, c_top40);
            let restart_notarizations = NotarizationCache::new();
            restart_notarizations.insert(r_40);
            let restart_pool = SharedPool::new(16, 64);
            restart_pool.on_executed(Height::new(40), std::iter::empty());
            // Use key_epoch_length = 20 so height 41 sits in key epoch 2 (allowed: epochs 1 and 2).
            let mut restarted_app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(20)),
                max_transactions: 16,
                tag_bits: 64,
                pool: restart_pool.clone(),
                checker: checker_mb,
                notarizations: restart_notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
            });
            let rev_chain: VecDeque<Digested<Block>> = chain.iter().rev().cloned().collect();

            // C1: Empty pool after restart reads only parent (1 read).
            let reads_empty = Arc::new(AtomicUsize::new(0));
            let ctx41_empty = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(41)),
                leader: fix.participants[0].clone(),
                parent: (View::new(40), c_top40),
            };
            let _ = restarted_app
                .propose(
                    (context.child("pr_empty"), ctx41_empty),
                    counting(rev_chain.clone(), Arc::clone(&reads_empty)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(reads_empty.load(Ordering::SeqCst), 1);

            // C2: Without pruning the pool, propose at height 41 (epoch 2) skips epoch-0 submissions
            // while including epoch-1 and epoch-2 submissions, and reads only 1 ancestor.
            let zero_tags = {
                let mut t = Tags::new(64);
                let z = Tag::zero();
                for _ in 0..6 {
                    t.push(&z);
                }
                t
            };
            let sub_stale_ep0 = Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 49,
                    to: bob,
                    amount: 1,
                },
                tags: zero_tags.clone(),
            };
            let sub_post = Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::new(1),
                    nonce: 50,
                    to: bob,
                    amount: 1,
                },
                tags: zero_tags.clone(),
            };
            let sub_cur_ep2 = Submission {
                transaction: Transaction {
                    account: bob,
                    epoch: Epoch::new(2),
                    nonce: 51,
                    to: alice,
                    amount: 1,
                },
                tags: zero_tags,
            };
            restart_pool.insert(sub_stale_ep0.clone());
            restart_pool.insert(sub_post.clone());
            restart_pool.insert(sub_cur_ep2.clone());
            let reads_fresh = Arc::new(AtomicUsize::new(0));
            let ctx41_fresh = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(42)),
                leader: fix.participants[0].clone(),
                parent: (View::new(40), c_top40),
            };
            let b41 = restarted_app
                .propose(
                    (context.child("pr_fresh"), ctx41_fresh),
                    counting(rev_chain.clone(), Arc::clone(&reads_fresh)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(reads_fresh.load(Ordering::SeqCst), 1);
            assert_eq!(
                b41.inner().transactions,
                vec![sub_post.transaction, sub_cur_ep2.transaction]
            );
            assert!(restart_pool.contains(&sub_stale_ep0.transaction.digest()));

            // C3: Next propose on parent 42 (above b41) walks 42 -> 41 -> stops at floor 40 (3 reads, O(1)) and excludes b41's tx.
            let b42 = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(43)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(42), test_commitment(b41.digest())),
                    },
                    height: Height::new(42),
                    notarization: None,
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let c_b42 = test_commitment(b42.digest());
            restart_notarizations.insert(sign_r(43, c_b42));
            let mut ext_rev = VecDeque::new();
            ext_rev.push_back(b42.clone());
            ext_rev.push_back(b41);
            ext_rev.extend(rev_chain);
            let reads_next = Arc::new(AtomicUsize::new(0));
            let ctx43 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(44)),
                leader: fix.participants[0].clone(),
                parent: (View::new(43), c_b42),
            };
            let b43 = restarted_app
                .propose(
                    (context.child("pr_next"), ctx43),
                    counting(ext_rev, Arc::clone(&reads_next)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(reads_next.load(Ordering::SeqCst), 3);
            assert!(b43.inner().transactions.is_empty());
        });
    }

    #[test]
    fn propose_checks_other_led_grandparent_at_walk_floor() {
        use crate::types::{Account, Submission};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_D1", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([22u8; 32]);

        deterministic::Runner::seeded(201).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("checker"),
                CheckerConfig {
                    partition_prefix: "app_d1_chk".to_string(),
                    binding: Binding::None,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();

            let sign_report = |view: u64, payload: BlockCommitment, report: Report| {
                let proposal = Proposal {
                    round: Round::new(Epoch::zero(), View::new(view)),
                    parent: View::new(view - 1),
                    payload,
                };
                let subject = Subject::Notarize {
                    proposal: &proposal,
                };
                let mut votes = Vec::new();
                for s in &fix.schemes {
                    s.reports()
                        .insert(proposal.round, proposal.payload.as_ref(), report.clone());
                    votes.push(s.sign(subject).unwrap());
                }
                let certificate = fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap();
                Notarization {
                    proposal,
                    certificate,
                }
            };

            let zero_tags = {
                let mut t = Tags::new(64);
                let z = Tag::zero();
                for _ in 0..6 {
                    t.push(&z);
                }
                t
            };
            let sub_yes = Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 10,
                },
                tags: zero_tags.clone(),
            };
            let sub_no = Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 1,
                    to: bob,
                    amount: 20,
                },
                tags: zero_tags,
            };

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let b1 = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    height: Height::new(1),
                    notarization: None,
                    transactions: vec![sub_yes.transaction, sub_no.transaction],
                },
                &Sequential,
            )
            .await;
            let c_b1 = test_commitment(b1.digest());
            let r_b1 = sign_report(1, c_b1, Report::new(&[true, false]));
            let b2 = Digested::compute(
                Block {
                    context: SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[2].clone(),
                        parent: (View::new(1), c_b1),
                    },
                    height: Height::new(2),
                    notarization: Some(r_b1),
                    transactions: Vec::new(),
                },
                &Sequential,
            )
            .await;
            let c_b2 = test_commitment(b2.digest());
            let r_b2 = sign_report(2, c_b2, Report::empty());

            for (label, executed_grandparent) in
                [("with_on_executed", true), ("without_on_executed", false)]
            {
                let pool = SharedPool::new(16, 64);
                pool.insert(sub_yes.clone());
                pool.insert(sub_no.clone());
                if executed_grandparent {
                    // Block 1 executed locally, but its transactions settle one block later at height 2.
                    pool.on_executed(Height::new(1), std::iter::empty());
                }
                let notarizations = NotarizationCache::new();
                notarizations.insert(r_b2.clone());
                let mut app = Application::new(Config {
                    me: fix.participants[0].clone(),
                    participants: participants.clone(),
                    scheme: fix.schemes[0].clone(),
                    engine_epoch: Epoch::zero(),
                    key_epocher: FixedEpocher::new(NZU64!(100)),
                    max_transactions: 16,
                    tag_bits: 64,
                    pool,
                    checker: checker_mb.clone(),
                    notarizations,
                    built: BuiltColumns::new(),
                    leader_reports: LeaderReports::new(),
                });
                let ctx3 = SimplexContext {
                    round: Round::new(Epoch::zero(), View::new(3)),
                    leader: fix.participants[0].clone(),
                    parent: (View::new(2), c_b2),
                };
                let b3 = app
                    .propose(
                        (context.child(label), ctx3),
                        from_iter([b2.clone(), b1.clone(), genesis.clone()]),
                        (),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    b3.inner().transactions,
                    vec![sub_no.transaction],
                    "case {label}: accepted grandparent tx must be excluded and rejected tx kept",
                );
            }
        });
    }

    #[test]
    fn restarted_propose_with_non_empty_pool_reads_bounded_ancestors() {
        use crate::types::{Account, Submission};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_D2", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([22u8; 32]);

        deterministic::Runner::seeded(202).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("checker"),
                CheckerConfig {
                    partition_prefix: "app_d2_chk".to_string(),
                    binding: Binding::None,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let mut chain = vec![genesis];
            for h in 1..=40u64 {
                let parent_d = chain.last().unwrap().digest();
                let blk = Digested::compute(
                    Block {
                        context: SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        },
                        height: Height::new(h),
                        notarization: None,
                        transactions: Vec::new(),
                    },
                    &Sequential,
                )
                .await;
                chain.push(blk);
            }
            let top40 = chain.last().unwrap().clone();
            let c_top40 = test_commitment(top40.digest());
            let proposal = Proposal {
                round: Round::new(Epoch::zero(), View::new(40)),
                parent: View::new(39),
                payload: c_top40,
            };
            let subject = Subject::Notarize {
                proposal: &proposal,
            };
            let mut votes = Vec::new();
            for s in &fix.schemes {
                s.reports()
                    .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
                votes.push(s.sign(subject).unwrap());
            }
            let r_40 = Notarization {
                proposal,
                certificate: fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap(),
            };
            let notarizations = NotarizationCache::new();
            notarizations.insert(r_40);
            let pool = SharedPool::new(16, 64);
            // Executor::init seeds the pool with the resumed executed tip before sessions start.
            pool.on_executed(Height::new(40), std::iter::empty());
            let mut zero_tags = Tags::new(64);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            // Submission arrives before the first proposal after restart.
            pool.insert(Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::new(2),
                    nonce: 0,
                    to: bob,
                    amount: 5,
                },
                tags: zero_tags,
            });
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(20)),
                max_transactions: 16,
                tag_bits: 64,
                pool,
                checker: checker_mb,
                notarizations,
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
            });
            let rev_chain: VecDeque<Digested<Block>> = chain.iter().rev().cloned().collect();
            let reads = Arc::new(AtomicUsize::new(0));
            let ctx41 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(41)),
                leader: fix.participants[0].clone(),
                parent: (View::new(40), c_top40),
            };
            let _ = app
                .propose(
                    (context.child("pr_nonempty"), ctx41),
                    CountingAncestry::new(rev_chain, Arc::clone(&reads)),
                    (),
                )
                .await
                .unwrap();
            assert!(
                reads.load(Ordering::SeqCst) <= 2,
                "first propose with a non-empty pool after restart must not walk to height 1 (reads={})",
                reads.load(Ordering::SeqCst),
            );
        });
    }

    #[test]
    fn propose_bounds_ancestry_walk_when_execution_lags() {
        use crate::types::{Account, Submission};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_R1", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([22u8; 32]);

        deterministic::Runner::seeded(203).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("checker"),
                CheckerConfig {
                    partition_prefix: "app_r1_chk".to_string(),
                    binding: Binding::None,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();

            // Chain is at height 50 while local execution is lagging at height 5 (45 blocks behind).
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let mut chain = vec![genesis];
            for h in 1..=50u64 {
                let parent_d = chain.last().unwrap().digest();
                let blk = Digested::compute(
                    Block {
                        context: SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        },
                        height: Height::new(h),
                        notarization: None,
                        transactions: Vec::new(),
                    },
                    &Sequential,
                )
                .await;
                chain.push(blk);
            }
            let top50 = chain.last().unwrap().clone();
            let c_top50 = test_commitment(top50.digest());
            let proposal = Proposal {
                round: Round::new(Epoch::zero(), View::new(50)),
                parent: View::new(49),
                payload: c_top50,
            };
            let subject = Subject::Notarize {
                proposal: &proposal,
            };
            let mut votes = Vec::new();
            for s in &fix.schemes {
                s.reports()
                    .insert(proposal.round, proposal.payload.as_ref(), Report::empty());
                votes.push(s.sign(subject).unwrap());
            }
            let r_50 = Notarization {
                proposal,
                certificate: fix
                    .verifier
                    .assemble(non_empty![@votes], &Sequential)
                    .unwrap(),
            };
            let notarizations = NotarizationCache::new();
            notarizations.insert(r_50);
            let pool = SharedPool::new(16, 64);
            pool.on_executed(Height::new(5), std::iter::empty());

            // key_epoch_length = 20 => height 51 is in epoch 2, allowed epochs = [1, 2].
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(20)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker_mb,
                notarizations,
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
            });
            let rev_chain: VecDeque<Digested<Block>> = chain.iter().rev().cloned().collect();
            let ctx51 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(51)),
                leader: fix.participants[0].clone(),
                parent: (View::new(50), c_top50),
            };

            // (i) Empty pool: must read only parent (1 read) and propose an empty block.
            let reads_empty = Arc::new(AtomicUsize::new(0));
            let b_empty = app
                .propose(
                    (context.child("r1_empty"), ctx51.clone()),
                    CountingAncestry::new(rev_chain.clone(), Arc::clone(&reads_empty)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(
                reads_empty.load(Ordering::SeqCst),
                1,
                "(i) empty pool must not walk past parent"
            );
            assert!(b_empty.inner().transactions.is_empty());

            // (ii) Pool with only out-of-window epochs (0 and 3): must read only parent (1 read).
            let mut zero_tags = Tags::new(64);
            for _ in 0..6 {
                zero_tags.push(&Tag::zero());
            }
            pool.insert(Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::zero(),
                    nonce: 0,
                    to: bob,
                    amount: 1,
                },
                tags: zero_tags.clone(),
            });
            pool.insert(Submission {
                transaction: Transaction {
                    account: bob,
                    epoch: Epoch::new(3),
                    nonce: 0,
                    to: alice,
                    amount: 1,
                },
                tags: zero_tags.clone(),
            });
            let reads_ineligible = Arc::new(AtomicUsize::new(0));
            let b_ineligible = app
                .propose(
                    (context.child("r1_ineligible"), ctx51.clone()),
                    CountingAncestry::new(rev_chain.clone(), Arc::clone(&reads_ineligible)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(
                reads_ineligible.load(Ordering::SeqCst),
                1,
                "(ii) pool with only ineligible epochs must not walk past parent"
            );
            assert!(b_ineligible.inner().transactions.is_empty());

            // (iii) Pool with one eligible submission (epoch 2): must cap ancestry reads well
            // below the 45-block execution lag and still include the eligible submission.
            let eligible = Submission {
                transaction: Transaction {
                    account: alice,
                    epoch: Epoch::new(2),
                    nonce: 1,
                    to: bob,
                    amount: 5,
                },
                tags: zero_tags,
            };
            pool.insert(eligible.clone());
            let reads_eligible = Arc::new(AtomicUsize::new(0));
            let b_eligible = app
                .propose(
                    (context.child("r1_eligible"), ctx51),
                    CountingAncestry::new(rev_chain, Arc::clone(&reads_eligible)),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(
                reads_eligible.load(Ordering::SeqCst),
                1 + MAX_ANCESTRY_WALK_STEPS,
                "(iii) eligible pool must cap ancestry reads at 1 + MAX_ANCESTRY_WALK_STEPS",
            );
            assert_eq!(b_eligible.inner().transactions, vec![eligible.transaction]);
        });
    }
}
