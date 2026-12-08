//! Consensus [`commonware_consensus::Application`] for marshal's erasure-coded `Marshaled` wrapper.
//!
//! Ordering only: nothing here touches account balances or nonces. Leaders build blocks with
//! the parent's notarization `R` (waiting for it in `propose` when needed), select transactions
//! from the local pool in the block height's key-epoch window, check their own column via
//! `TagChecker::check_block`, and stage the report in [`LeaderReports`] until the coding
//! commitment is known. `Application::verify` checks only public, column-independent block
//! invariants so `Marshaled::certify` succeeds even when a validator's private column was
//! withheld. Follower column checking and report recording live in [`crate::gate::MacVoteGate`].
//!
//! # Speculative prefix preparation and top-up
//!
//! After the upcoming leader broadcasts its own notarize vote for the parent (or receives the
//! parent's notarization first), Simplex invokes `Application::prepare`. It builds a local
//! prefix under strict exclusion (all transactions of the parent plus `R`-based exclusion on
//! older unexecuted ancestors) and answers `Handoff::Wait`. Because the voter sends `propose`
//! once both `Handoff::Wait` arrives and the parent is certified, the block is ready at
//! `max(certification, vote + build)` without duplicating work. Speculative tag checks rely on
//! the pool admission invariant that every pooled submission already passed this validator's own
//! MAC tag check at admission.
//!
//! Once `R` arrives, `Application::propose` keeps the prefix unless `(round, parent)` differs,
//! or `prepare`'s ancestry walk stopped at `MAX_ANCESTRY_WALK_STEPS` and `pool.removal_epoch()`
//! advanced since selection. When the walk reached the executed floor, every transfer an
//! execution can remove was already excluded, so concurrent executions keep the prefix. When
//! the prefix is below `max_transactions`, `propose` tops it up from entries inserted after the
//! prefix's `insert_epoch` and any foreign-parent transfers rejected by `R`, checking own tags,
//! appending body bytes, and extending columns in place for the added suffix only. Relative
//! transaction order can differ from a cold build (late or released entries follow prefix
//! entries of the same account, valid within the 64-slot nonce window), and a full prefix
//! postpones late arrivals and a foreign parent's `R`-rejected transfers until a later leader
//! holding them proposes (or this validator's next turn).

use crate::{
    checker::{CheckEntry, Mailbox as CheckerMailbox, Stopped},
    column::ColumnSender,
    pool::SharedPool,
    report::Report,
    tag::{Tag, Tags},
    types::{
        Block, BlockCommitment, Column, ColumnMessage, CompactTxBody, ConsensusScheme, EarlyId,
        Submission, Transaction, ValidatorKey,
    },
};
use ahash::RandomState;
use commonware_codec::{Encode as _, EncodeSize as _, Write as _};
use commonware_consensus::{
    Handoff, Heightable as _,
    ancestry::Ancestry,
    simplex::types::{Context as SimplexContext, Notarization},
    types::{Epoch, EpochDelta, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, sha256::Digest as Sha256Digest};
use commonware_p2p::Recipients;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{IoBuf, Spawner};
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

enum TailSource {
    Own(Tags),
    Frame(IoBuf),
}

struct SplitAssembleJob {
    digest: Sha256Digest,
    tag_bits: u32,
    tail_len: usize,
    items: Vec<(ValidatorKey, Tags, Option<TailSource>)>,
}

impl SplitAssembleJob {
    fn encode(self) -> EncodedColumns {
        let packed_tail_bytes = self
            .tail_len
            .checked_mul(self.tag_bits as usize)
            .expect("tail bit length fits usize")
            .div_ceil(8);
        let out = self
            .items
            .into_iter()
            .map(|(peer, mut tags, tail_src)| {
                if self.tail_len > 0
                    && let Some(src) = tail_src
                {
                    match src {
                        TailSource::Own(own_tail) => tags.extend_from_tags(&own_tail),
                        TailSource::Frame(frame) => {
                            let bytes = frame.as_ref();
                            let start = bytes
                                .len()
                                .checked_sub(packed_tail_bytes)
                                .expect("Final frame carries packed tail bytes");
                            let tail = Tags::from_packed_bytes(
                                self.tag_bits,
                                self.tail_len,
                                bytes[start..].to_vec(),
                            );
                            tags.extend_from_tags(&tail);
                        }
                    }
                }
                let msg = ColumnMessage::Full(Column {
                    block: self.digest,
                    tags,
                });
                (peer, IoBuf::from(msg.encode()))
            })
            .collect();
        Arc::new(out)
    }
}

enum BuiltEntry {
    Full(EncodedColumns),
    Split {
        digest: Sha256Digest,
        tag_bits: u32,
        tail_len: usize,
        participants: Set<ValidatorKey>,
        own_idx: usize,
        prefix_tags: Vec<Tags>,
        // Leader's own tail tags (used by get_encoded), while remote peers' tails live once
        // at the end of their pre-encoded ColumnFinal frames in propose_frames.
        own_tail: Option<Tags>,
        propose_frames: EncodedColumns,
        propose_priority: bool,
        propose_taken: bool,
    },
}

impl BuiltEntry {
    #[allow(clippy::too_many_arguments)]
    fn snapshot_split(
        digest: Sha256Digest,
        tag_bits: u32,
        tail_len: usize,
        participants: &Set<ValidatorKey>,
        own_idx: usize,
        prefix_tags: &[Tags],
        own_tail: Option<&Tags>,
        propose_frames: &EncodedColumns,
        filter: Option<(&Recipients<ValidatorKey>, &ValidatorKey)>,
    ) -> SplitAssembleJob {
        let mut items = Vec::new();
        for (idx, peer) in participants.iter().enumerate() {
            if let Some((recipients, me)) = filter {
                if peer == me {
                    continue;
                }
                let keep = match recipients {
                    Recipients::All => true,
                    Recipients::One(target) => peer == target,
                    Recipients::Some(list) => list.contains(peer),
                };
                if !keep {
                    continue;
                }
            }
            let tail_src = if tail_len == 0 {
                None
            } else if idx == own_idx {
                own_tail.cloned().map(TailSource::Own)
            } else {
                let frame_idx = if idx < own_idx { idx } else { idx - 1 };
                let (frame_peer, frame) = &propose_frames[frame_idx];
                assert_eq!(
                    frame_peer, peer,
                    "propose_frames order matches participants"
                );
                Some(TailSource::Frame(frame.clone()))
            };
            items.push((peer.clone(), prefix_tags[idx].clone(), tail_src));
        }
        SplitAssembleJob {
            digest,
            tag_bits,
            tail_len,
            items,
        }
    }
}

struct BuiltState {
    order: VecDeque<Sha256Digest>,
    entries: HashMap<Sha256Digest, BuiltEntry>,
}

/// Bounded cache of per-validator column frames for the latest [`BUILT_CACHE_CAPACITY`] built
/// blocks.
///
/// Prepared proposals store their proposal-time `ColumnFinal` frames alongside raw prefix tags
/// and the leader's own tail tags so `Plan::Propose` transmits only the finalizer while
/// `Plan::Forward` assembles complete `ColumnMessage::Full` frames on demand for silent voters.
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
            })),
        }
    }

    fn insert_entry(&self, digest: Sha256Digest, entry: BuiltEntry) {
        let mut state = self.inner.lock();
        if state.entries.contains_key(&digest) {
            return;
        }
        while state.order.len() >= BUILT_CACHE_CAPACITY {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            }
        }
        state.order.push_back(digest);
        state.entries.insert(digest, entry);
    }

    /// Encodes and stores full per-validator columns for `digest`, evicting the oldest block
    /// past capacity.
    pub fn insert(&self, digest: Sha256Digest, columns: Vec<(ValidatorKey, Column)>) {
        let encoded: Vec<(ValidatorKey, IoBuf)> = columns
            .into_iter()
            .map(|(peer, col)| (peer, IoBuf::from(ColumnMessage::Full(col).encode())))
            .collect();
        self.insert_encoded(digest, Arc::new(encoded));
    }

    /// Stores pre-encoded `ColumnMessage::Full` frames for `digest`, evicting the oldest block
    /// past capacity.
    pub fn insert_encoded(&self, digest: Sha256Digest, encoded: EncodedColumns) {
        self.insert_entry(digest, BuiltEntry::Full(encoded));
    }

    /// Stores proposal-time `ColumnFinal` frames alongside raw prefix tags so `Plan::Forward`
    /// can assemble `ColumnMessage::Full` for silent voters without duplicating tail tags.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_split(
        &self,
        digest: Sha256Digest,
        tag_bits: u32,
        tail_len: usize,
        participants: Set<ValidatorKey>,
        own_idx: usize,
        prefix_tags: Vec<Tags>,
        own_tail: Option<Tags>,
        propose_frames: EncodedColumns,
        propose_priority: bool,
    ) {
        self.insert_entry(
            digest,
            BuiltEntry::Split {
                digest,
                tag_bits,
                tail_len,
                participants,
                own_idx,
                prefix_tags,
                own_tail,
                propose_frames,
                propose_priority,
                propose_taken: false,
            },
        );
    }

    /// Takes the initial proposal-time column frames and their p2p priority for `digest`.
    ///
    /// For split proposals, returns the pre-encoded `ColumnFinal` frames on first take and
    /// assembles `ColumnMessage::Full` outside the mutex on any subsequent call.
    pub(crate) fn take_propose(&self, digest: &Sha256Digest) -> Option<(EncodedColumns, bool)> {
        let job = {
            let mut state = self.inner.lock();
            match state.entries.get_mut(digest)? {
                BuiltEntry::Full(encoded) => return Some((Arc::clone(encoded), false)),
                BuiltEntry::Split {
                    digest,
                    tag_bits,
                    tail_len,
                    participants,
                    own_idx,
                    prefix_tags,
                    own_tail,
                    propose_frames,
                    propose_priority,
                    propose_taken,
                } => {
                    if !*propose_taken {
                        *propose_taken = true;
                        return Some((Arc::clone(propose_frames), *propose_priority));
                    }
                    BuiltEntry::snapshot_split(
                        *digest,
                        *tag_bits,
                        *tail_len,
                        participants,
                        *own_idx,
                        prefix_tags,
                        own_tail.as_ref(),
                        propose_frames,
                        None,
                    )
                }
            }
        };
        Some((job.encode(), false))
    }

    /// Returns complete `ColumnMessage::Full` frames for `recipients` on `Plan::Forward`.
    ///
    /// Clones only the matching peers' prefix tags and `IoBuf` handles under the mutex and
    /// runs tag concatenation and encoding outside the lock.
    pub(crate) fn forward_columns(
        &self,
        digest: &Sha256Digest,
        recipients: &Recipients<ValidatorKey>,
        me: &ValidatorKey,
    ) -> Option<EncodedColumns> {
        let job = {
            let state = self.inner.lock();
            match state.entries.get(digest)? {
                BuiltEntry::Full(encoded) => return Some(Arc::clone(encoded)),
                BuiltEntry::Split {
                    digest,
                    tag_bits,
                    tail_len,
                    participants,
                    own_idx,
                    prefix_tags,
                    own_tail,
                    propose_frames,
                    ..
                } => BuiltEntry::snapshot_split(
                    *digest,
                    *tag_bits,
                    *tail_len,
                    participants,
                    *own_idx,
                    prefix_tags,
                    own_tail.as_ref(),
                    propose_frames,
                    Some((recipients, me)),
                ),
            }
        };
        Some(job.encode())
    }

    /// Returns full `ColumnMessage::Full` frames for every participant, if still retained.
    pub fn get_encoded(&self, digest: &Sha256Digest) -> Option<EncodedColumns> {
        let job = {
            let state = self.inner.lock();
            match state.entries.get(digest)? {
                BuiltEntry::Full(encoded) => return Some(Arc::clone(encoded)),
                BuiltEntry::Split {
                    digest,
                    tag_bits,
                    tail_len,
                    participants,
                    own_idx,
                    prefix_tags,
                    own_tail,
                    propose_frames,
                    ..
                } => BuiltEntry::snapshot_split(
                    *digest,
                    *tag_bits,
                    *tail_len,
                    participants,
                    *own_idx,
                    prefix_tags,
                    own_tail.as_ref(),
                    propose_frames,
                    None,
                ),
            }
        };
        Some(job.encode())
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
    /// Shared cache of per-block transaction digests populated when a block is proposed or a
    /// follower column check starts.
    pub block_digests: BlockDigests,
}

/// Number of recent blocks whose transaction digests are retained so ancestry walks avoid
/// re-hashing parent and grandparent transfers.
const BLOCK_DIGESTS_CAPACITY: usize = 16;

struct BlockDigestsState {
    order: VecDeque<Sha256Digest>,
    entries: HashMap<Sha256Digest, Arc<Vec<Sha256Digest>>>,
}

/// Bounded cache of per-block transaction digests shared between [`Application`] and
/// [`crate::gate::MacVoteGate`].
///
/// Holds up to 16 recent blocks (evicted FIFO). An entry exists for any non-empty block proposed
/// by this validator or for which a follower column check started (valid or not), because each
/// entry maps a block digest to the SHA-256 digests of its own transfers in block order.
#[derive(Clone)]
pub struct BlockDigests {
    inner: Arc<Mutex<BlockDigestsState>>,
}

impl BlockDigests {
    /// Creates an empty block transaction digest cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BlockDigestsState {
                order: VecDeque::new(),
                entries: HashMap::new(),
            })),
        }
    }

    /// Hashes `block`'s own transfers and caches them under `block.digest()`.
    pub fn record(&self, block: &Digested<Block>) {
        let txs = block.inner().transactions();
        if txs.is_empty() {
            return;
        }
        let digests: Vec<Sha256Digest> = txs.iter().map(|tx| tx.digest()).collect();
        self.insert(block.digest(), Arc::new(digests));
    }

    /// Stores `tx_digests` for `block_digest`, evicting the oldest entry past capacity.
    pub(crate) fn insert(&self, block_digest: Sha256Digest, tx_digests: Arc<Vec<Sha256Digest>>) {
        let mut state = self.inner.lock();
        if state.entries.contains_key(&block_digest) {
            return;
        }
        while state.order.len() >= BLOCK_DIGESTS_CAPACITY {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            }
        }
        state.order.push_back(block_digest);
        state.entries.insert(block_digest, tx_digests);
    }

    /// Returns the cached transaction digests for `block_digest`, if retained.
    pub(crate) fn get(&self, block_digest: &Sha256Digest) -> Option<Arc<Vec<Sha256Digest>>> {
        self.inner.lock().entries.get(block_digest).cloned()
    }
}

impl Default for BlockDigests {
    fn default() -> Self {
        Self::new()
    }
}

type PreparedKey = (Round, View, BlockCommitment);

struct PreparedPrefix {
    height: Height,
    parent_leader_is_me: bool,
    walk_bounded: bool,
    parent_digests: Arc<Vec<Sha256Digest>>,
    older_excluded: Vec<Arc<Vec<Sha256Digest>>>,
    removal_epoch: u64,
    insert_epoch: u64,
    transactions: Vec<Transaction>,
    tx_digests: Arc<Vec<Sha256Digest>>,
    body_parts: CompactTxBody,
    col_tags: Vec<Tags>,
    early_id: Option<EarlyId>,
    rejected: Vec<u32>,
}

struct PreparedState {
    next_id: u64,
    active_id: u64,
    ready: Option<(PreparedKey, PreparedPrefix)>,
    #[cfg(test)]
    prepare_completed: usize,
    #[cfg(test)]
    prepare_hits: usize,
    #[cfg(test)]
    prepare_hit_records: Vec<(Round, Sha256Digest, usize)>,
}

/// Single-slot cache of a speculatively pre-built block prefix keyed by `(round, parent)`.
///
/// Simplex issues `propose` only after `prepare` returns `Handoff::Wait`, so only the ready
/// prefix is retained. A monotonic token keeps any superseded `prepare` from overwriting a
/// newer `prepare` or `propose`.
#[derive(Clone)]
struct PreparedCache {
    inner: Arc<Mutex<PreparedState>>,
}

impl PreparedCache {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(PreparedState {
                next_id: 1,
                active_id: 0,
                ready: None,
                #[cfg(test)]
                prepare_completed: 0,
                #[cfg(test)]
                prepare_hits: 0,
                #[cfg(test)]
                prepare_hit_records: Vec::new(),
            })),
        }
    }

    fn begin(&self) -> u64 {
        let mut state = self.inner.lock();
        let id = state.next_id;
        state.next_id += 1;
        state.active_id = id;
        state.ready = None;
        id
    }

    fn finish(&self, id: u64, key: PreparedKey, prefix: PreparedPrefix) -> bool {
        let mut state = self.inner.lock();
        if state.active_id != id {
            return false;
        }
        #[cfg(test)]
        {
            state.prepare_completed += 1;
        }
        state.ready = Some((key, prefix));
        true
    }

    fn take(&self, key: PreparedKey) -> Option<PreparedPrefix> {
        let mut state = self.inner.lock();
        let id = state.next_id;
        state.next_id += 1;
        state.active_id = id;
        match state.ready.take() {
            Some((ready_key, prefix)) if ready_key == key => Some(prefix),
            _ => None,
        }
    }

    #[cfg(test)]
    fn record_hit(&self, round: Round, digest: Sha256Digest, tx_count: usize) {
        let mut state = self.inner.lock();
        state.prepare_hits += 1;
        state.prepare_hit_records.push((round, digest, tx_count));
    }
}

/// Offloads CPU-intensive work onto the runtime's shared blocking pool and aborts it on cancel.
async fn run_blocking<E, T, F>(context: &E, label: &'static str, f: F) -> Option<T>
where
    E: Spawner,
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    context
        .child(label)
        .shared(true)
        .spawn(move |_| async move { f() })
        .abort_on_drop()
        .join()
        .await
        .ok()
}

/// Rows per L2-sized transpose tile. Must be a multiple of 8 so every non-final tile ends on
/// an exact byte boundary for any tag width in 1..=256.
const TRANSPOSE_TILE_ROWS: usize = 1024;

fn transpose_columns_with<S: Strategy>(
    tag_bits: u32,
    n_participants: usize,
    submissions: &[(Sha256Digest, Arc<Submission>)],
    strategy: &S,
) -> Vec<Tags> {
    if submissions.is_empty() {
        return (0..n_participants).map(|_| Tags::new(tag_bits)).collect();
    }
    let row_bytes = Tags::packed_len(tag_bits, n_participants);
    let tile_count = submissions.len().div_ceil(TRANSPOSE_TILE_ROWS);
    let tile_ranges: Vec<std::ops::Range<usize>> = (0..tile_count)
        .map(|t| {
            let start = t * TRANSPOSE_TILE_ROWS;
            start..(start + TRANSPOSE_TILE_ROWS).min(submissions.len())
        })
        .collect();
    // Transpose each L2-sized tile of rows in parallel so no full-block flat matrix is allocated
    // or filled serially. Because TRANSPOSE_TILE_ROWS is a multiple of 8, every non-final tile
    // ends on an exact byte boundary for any tag width in 1..=256. Pass average tile bytes as
    // the work multiplier so small blocks cannot pin large multi-tile transposes to serial.
    let per_tile_bytes = (submissions.len().saturating_mul(row_bytes)).div_ceil(tile_count);
    let tiles: Vec<Vec<Tags>> = strategy.map_init_collect_vec_with_multiplier(
        &tile_ranges,
        per_tile_bytes,
        || Vec::<u8>::with_capacity(TRANSPOSE_TILE_ROWS * row_bytes),
        |flat, range| {
            let slice = &submissions[range.clone()];
            let uniform = slice
                .iter()
                .all(|(_, s)| s.tags.bits() == tag_bits && s.tags.len() == n_participants);
            if uniform {
                flat.resize(slice.len() * row_bytes, 0);
                for (r, (_, sub)) in slice.iter().enumerate() {
                    let src = sub.tags.as_bytes();
                    let copy_len = src.len().min(row_bytes);
                    let dst = &mut flat[r * row_bytes..r * row_bytes + row_bytes];
                    dst[..copy_len].copy_from_slice(&src[..copy_len]);
                    if copy_len < row_bytes {
                        dst[copy_len..].fill(0);
                    }
                }
                (0..n_participants)
                    .map(|idx| Tags::from_flat_column(tag_bits, idx, slice.len(), row_bytes, flat))
                    .collect()
            } else {
                let sub_tags: Vec<&Tags> = slice.iter().map(|(_, sub)| &sub.tags).collect();
                (0..n_participants)
                    .map(|idx| {
                        Tags::from_column_iter(
                            tag_bits,
                            idx,
                            sub_tags.len(),
                            sub_tags.iter().copied(),
                        )
                    })
                    .collect()
            }
        },
    );
    if tiles.len() == 1 {
        return tiles.into_iter().next().expect("single tile");
    }
    let total_col_bytes = Tags::packed_len(tag_bits, submissions.len());
    let col_indices: Vec<usize> = (0..n_participants).collect();
    strategy.map_collect_vec_with_multiplier(&col_indices, total_col_bytes, |&idx| {
        let mut out = Vec::with_capacity(total_col_bytes);
        for tile in &tiles {
            out.extend_from_slice(tile[idx].as_bytes());
        }
        Tags::from_packed_bytes(tag_bits, submissions.len(), out)
    })
}

fn extract_txs_and_entries<S: Strategy>(
    submissions: &[(Sha256Digest, Arc<Submission>)],
    own_idx: usize,
    strategy: &S,
) -> (Vec<Transaction>, Vec<CheckEntry>, Arc<Vec<Sha256Digest>>) {
    if submissions.is_empty() {
        return (Vec::new(), Vec::new(), Arc::new(Vec::new()));
    }
    // Collect each output vector directly through Strategy::map_collect_vec so Rayon writes
    // into uninitialized capacity in parallel without a serial zero-fill pass or concatenation.
    let transactions = strategy.map_collect_vec(submissions, |(_, sub)| sub.transaction);
    let entries = strategy.map_collect_vec(submissions, |(tx_digest, sub)| {
        let tx = sub.transaction;
        let tag = sub.tags.get(own_idx).unwrap_or_else(Tag::zero);
        (tx.epoch, tx.account, *tx_digest, tag)
    });
    let tx_digests = strategy.map_collect_vec(submissions, |(tx_digest, _)| *tx_digest);
    (transactions, entries, Arc::new(tx_digests))
}

fn encode_columns_with<S: Strategy>(
    participants: &Set<ValidatorKey>,
    digest: Sha256Digest,
    col_tags: Vec<Tags>,
    strategy: &S,
) -> EncodedColumns {
    let per_col_bytes = col_tags.first().map_or(0, |t| t.as_bytes().len());
    let indexed_tags: Vec<(usize, Tags)> = col_tags.into_iter().enumerate().collect();
    let encoded_cols: Vec<(ValidatorKey, IoBuf)> =
        strategy.map_collect_vec_with_multiplier(indexed_tags, per_col_bytes, |(idx, tags)| {
            let msg = ColumnMessage::Full(Column {
                block: digest,
                tags,
            });
            (participants[idx].clone(), IoBuf::from(msg.encode()))
        });
    Arc::new(encoded_cols)
}

fn encode_early_columns_with<S: Strategy>(
    participants: &Set<ValidatorKey>,
    own_idx: usize,
    early_id: EarlyId,
    col_tags: &[Tags],
    strategy: &S,
) -> EncodedColumns {
    let per_col_bytes = col_tags.first().map_or(0, |t| t.as_bytes().len());
    let frames: Vec<Option<(ValidatorKey, IoBuf)>> =
        strategy.map_collect_vec_with_multiplier(0..col_tags.len(), per_col_bytes, |idx| {
            if idx == own_idx {
                return None;
            }
            let tags = &col_tags[idx];
            let mut buf = Vec::with_capacity(1 + early_id.encode_size() + tags.encode_size());
            1u8.write(&mut buf);
            early_id.write(&mut buf);
            tags.write(&mut buf);
            Some((participants[idx].clone(), IoBuf::from(buf)))
        });
    Arc::new(frames.into_iter().flatten().collect())
}

fn encode_final_columns_with<S: Strategy>(
    participants: &Set<ValidatorKey>,
    own_idx: usize,
    block: Sha256Digest,
    early_id: EarlyId,
    tag_bits: u32,
    tail_cols: Option<&[Tags]>,
    strategy: &S,
) -> EncodedColumns {
    let empty_tail = Tags::new(tag_bits);
    let tail_bytes = tail_cols
        .and_then(|cols| cols.first())
        .map_or(0, |t| t.as_bytes().len());
    let frames: Vec<Option<(ValidatorKey, IoBuf)>> =
        strategy.map_collect_vec_with_multiplier(0..participants.len(), tail_bytes, |idx| {
            if idx == own_idx {
                return None;
            }
            let tail = tail_cols.map_or(&empty_tail, |cols| &cols[idx]);
            let mut buf = Vec::with_capacity(
                1 + block.encode_size() + early_id.encode_size() + tail.encode_size(),
            );
            2u8.write(&mut buf);
            block.write(&mut buf);
            early_id.write(&mut buf);
            tail.write(&mut buf);
            Some((participants[idx].clone(), IoBuf::from(buf)))
        });
    Arc::new(frames.into_iter().flatten().collect())
}

fn record_excluded_ancestor_with<S: Strategy>(
    me: &ValidatorKey,
    n_participants: u32,
    block_digests: &BlockDigests,
    ancestor: &Digested<Block>,
    child_r: Option<&Notarization<ConsensusScheme, BlockCommitment>>,
    strategy: &S,
    excluded: &mut Vec<Arc<Vec<Sha256Digest>>>,
) {
    if ancestor.height() == Height::zero() || ancestor.inner().transactions().is_empty() {
        return;
    }
    let txs = ancestor.inner().transactions();
    if ancestor.inner().consensus_context().leader == *me {
        if let Some(cached) = block_digests.get(&ancestor.digest()) {
            excluded.push(cached);
            return;
        }
        let digests = Arc::new(strategy.map_collect_vec(txs, |tx| tx.digest()));
        excluded.push(digests);
        return;
    }
    if let Some(r) = child_r {
        if crate::report::all_yes(r.certificate.reports(), n_participants, txs.len()) {
            if let Some(cached) = block_digests.get(&ancestor.digest()) {
                excluded.push(cached);
            } else {
                let digests = Arc::new(strategy.map_collect_vec(txs, |tx| tx.digest()));
                excluded.push(digests);
            }
        } else {
            let statuses =
                crate::report::status(r.certificate.reports(), n_participants, txs.len());
            let accepted: Vec<Sha256Digest> =
                if let Some(cached) = block_digests.get(&ancestor.digest()) {
                    cached
                        .iter()
                        .zip(&statuses)
                        .filter_map(|(&d, &ok)| ok.then_some(d))
                        .collect()
                } else {
                    let indices: Vec<usize> = statuses
                        .into_iter()
                        .enumerate()
                        .filter_map(|(i, ok)| ok.then_some(i))
                        .collect();
                    strategy.map_collect_vec(&indices, |&i| txs[i].digest())
                };
            if !accepted.is_empty() {
                excluded.push(Arc::new(accepted));
            }
        }
    }
}

/// Removes from `candidates` every digest present in `older_excluded`, any accepted position
/// of `parent_digests`, or `prefix_digests`.
///
/// Scans flat digest slices in parallel against the small candidate set so `prepare` pays
/// nothing to construct exclusion hash sets when no top-up occurs.
fn filter_topup_candidates<S: Strategy>(
    candidates: &mut HashSet<Sha256Digest, RandomState>,
    older_excluded: &[Arc<Vec<Sha256Digest>>],
    parent_digests: &[Sha256Digest],
    parent_statuses: Option<&[bool]>,
    prefix_digests: &[Sha256Digest],
    strategy: &S,
) {
    if candidates.is_empty() {
        return;
    }
    let collect_hits = |slice: &[Sha256Digest], set: &HashSet<Sha256Digest, RandomState>| {
        strategy.fold(
            slice,
            Vec::new,
            |mut hits, d| {
                if set.contains(d) {
                    hits.push(*d);
                }
                hits
            },
            |mut a, b| {
                a.extend(b);
                a
            },
        )
    };
    for slice in older_excluded {
        for d in collect_hits(slice, candidates) {
            candidates.remove(&d);
        }
        if candidates.is_empty() {
            return;
        }
    }
    for d in collect_hits(prefix_digests, candidates) {
        candidates.remove(&d);
    }
    if candidates.is_empty() {
        return;
    }
    let parent_hits = parent_statuses.map_or_else(
        || collect_hits(parent_digests, candidates),
        |statuses| {
            strategy.fold(
                0..parent_digests.len(),
                Vec::new,
                |mut hits, i| {
                    if statuses[i] && candidates.contains(&parent_digests[i]) {
                        hits.push(parent_digests[i]);
                    }
                    hits
                },
                |mut a, b| {
                    a.extend(b);
                    a
                },
            )
        },
    );
    for d in parent_hits {
        candidates.remove(&d);
    }
}

fn report_from_rejected(total_len: usize, rejected: &[u32]) -> Report {
    if rejected.is_empty() {
        return Report::empty();
    }
    let mut verdicts = vec![true; total_len];
    for &pos in rejected {
        verdicts[pos as usize] = false;
    }
    Report::new(&verdicts)
}

fn report_from_prefix_and_added(
    prefix_len: usize,
    prefix_rejected: &[u32],
    added_verdicts: &[bool],
) -> Report {
    if prefix_rejected.is_empty() && added_verdicts.iter().all(|&v| v) {
        return Report::empty();
    }
    let mut verdicts = vec![true; prefix_len + added_verdicts.len()];
    for &pos in prefix_rejected {
        verdicts[pos as usize] = false;
    }
    verdicts[prefix_len..].copy_from_slice(added_verdicts);
    Report::new(&verdicts)
}

type EarlyColumnSenderFn = Arc<dyn Fn(&[(ValidatorKey, IoBuf)], &ValidatorKey) + Send + Sync>;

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
    block_digests: BlockDigests,
    prepared: PreparedCache,
    early_sender: Option<EarlyColumnSenderFn>,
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
            block_digests: config.block_digests,
            prepared: PreparedCache::new(),
            early_sender: None,
            strategy: Sequential,
        }
    }
}

impl<C: TagChecker, S: Strategy> Application<C, S> {
    /// Attaches a [`ColumnSender`] used to transmit [`crate::types::EarlyColumn`] frames at
    /// low priority as soon as `Application::prepare` finishes a non-empty prefix.
    pub fn with_early_column_sender<Col: ColumnSender>(mut self, sender: Col) -> Self {
        self.early_sender = Some(Arc::new(move |items, me| {
            sender.send_encoded_columns(items, me, None, false);
        }));
        self
    }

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
            block_digests: self.block_digests,
            prepared: self.prepared,
            early_sender: self.early_sender,
            strategy,
        }
    }

    /// Returns `(completed_prepares, propose_hits)` for tests verifying speculative preparation.
    #[cfg(test)]
    pub(crate) fn prepare_stats(&self) -> (usize, usize) {
        let state = self.prepared.inner.lock();
        (state.prepare_completed, state.prepare_hits)
    }

    /// Returns `(round, block_digest, tx_count)` for each proposal that reused a prepared prefix.
    #[cfg(test)]
    pub(crate) fn prepare_hit_records(&self) -> Vec<(Round, Sha256Digest, usize)> {
        self.prepared.inner.lock().prepare_hit_records.clone()
    }

    async fn build_prepared_prefix<E: Spawner + CryptoRng>(
        &self,
        mut context: E,
        consensus_context: SimplexContext<BlockCommitment, ValidatorKey>,
        mut ancestry: impl Ancestry<Block>,
    ) -> Option<(PreparedPrefix, Option<EncodedColumns>)> {
        let parent = ancestry.next().await?;
        if parent.digest() != consensus_context.parent.1.block() {
            return None;
        }
        let height = parent.height().next();
        let parent_leader_is_me = parent.inner().consensus_context().leader == self.me;
        let block_key_epoch = self.key_epocher.containing(height)?.epoch();
        let min_key_epoch = block_key_epoch.saturating_sub(EpochDelta::new(1));

        // Leave the prepared slot empty when nothing is eligible so idle views stay O(1) and a
        // late admission before propose still walks ancestry cleanly.
        if self.max_transactions == 0
            || !self.pool.has_any_in_epochs(min_key_epoch..=block_key_epoch)
        {
            return None;
        }

        let walk_floor = self.pool.processed_height();
        let stop_height = walk_floor.max(Height::new(1));
        let mut older_ancestors: Vec<(Digested<Block>, Option<BlockNotarization>)> = Vec::new();
        let mut cursor = parent.clone();
        let mut steps = 0usize;
        while cursor.height() > stop_height && steps < MAX_ANCESTRY_WALK_STEPS {
            let Some(older) = ancestry.next().await else {
                break;
            };
            steps += 1;
            if older.height() < walk_floor || older.height() == Height::zero() {
                break;
            }
            older_ancestors.push((older.clone(), cursor.inner().notarization().cloned()));
            cursor = older;
        }
        let walk_bounded = cursor.height() > stop_height;

        let me = self.me.clone();
        let n_participants =
            u32::try_from(self.participants.len()).expect("participant count fits u32");
        let block_digests = self.block_digests.clone();
        let pool = self.pool.clone();
        let max_transactions = self.max_transactions;
        let own_idx = self.my_index.get() as usize;
        let strategy = self.strategy.clone();

        // Look up or hash unexecuted ancestors, select the strict prefix, and unpack checker
        // entries off the async worker thread in one blocking task.
        let (parent_digests, older_excluded, selection, extracted) =
            run_blocking(&context, "prepare_select", move || {
                let parent_digests: Arc<Vec<Sha256Digest>> = if parent.height() == Height::zero()
                    || parent.inner().transactions().is_empty()
                {
                    Arc::new(Vec::new())
                } else if let Some(cached) = block_digests.get(&parent.digest()) {
                    cached
                } else {
                    Arc::new(
                        strategy.map_collect_vec(parent.inner().transactions(), |tx| tx.digest()),
                    )
                };
                let mut older_excluded: Vec<Arc<Vec<Sha256Digest>>> =
                    Vec::with_capacity(older_ancestors.len());
                for (older, child_r) in &older_ancestors {
                    record_excluded_ancestor_with(
                        &me,
                        n_participants,
                        &block_digests,
                        older,
                        child_r.as_ref(),
                        &strategy,
                        &mut older_excluded,
                    );
                }
                let mut excluded_slices: Vec<&[Sha256Digest]> =
                    Vec::with_capacity(1 + older_excluded.len());
                if !parent_digests.is_empty() {
                    excluded_slices.push(&parent_digests);
                }
                for slice in &older_excluded {
                    excluded_slices.push(slice);
                }
                let selection = pool.select_excluding_slices_snapshot(
                    max_transactions,
                    min_key_epoch..=block_key_epoch,
                    &excluded_slices,
                    &strategy,
                );
                let extracted = (!selection.submissions.is_empty())
                    .then(|| extract_txs_and_entries(&selection.submissions, own_idx, &strategy));
                (parent_digests, older_excluded, selection, extracted)
            })
            .await?;

        let Some((transactions, entries, tx_digests)) = extracted else {
            return Some((
                PreparedPrefix {
                    height,
                    parent_leader_is_me,
                    walk_bounded,
                    parent_digests,
                    older_excluded,
                    removal_epoch: selection.removal_epoch,
                    insert_epoch: selection.insert_epoch,
                    transactions: Vec::new(),
                    tx_digests: Arc::new(Vec::new()),
                    body_parts: CompactTxBody::new(),
                    col_tags: (0..self.participants.len())
                        .map(|_| Tags::new(self.tag_bits))
                        .collect(),
                    early_id: None,
                    rejected: Vec::new(),
                },
                None,
            ));
        };
        let submissions = selection.submissions;
        let acct_slots = selection.acct_slots;
        let max_acct_slot = selection.max_acct_slot;

        // Draw one fresh 128-bit EarlyId per non-empty prefix build from the runtime CryptoRng
        // (never derived from round, parent, or block content).
        let early_id = self.early_sender.is_some().then(|| {
            let mut id: EarlyId = [0u8; 16];
            context.fill_bytes(&mut id);
            id
        });

        // Poll the checker alongside blocking body assembly, column transposes, and early
        // column encoding. Speculative tag checks rely on the pool admission invariant that
        // every pooled submission already passed this validator's own MAC tag check at admission.
        let check_fut = self.checker.check_block(self.my_index, entries);
        let tag_bits = self.tag_bits;
        let participants = self.participants.clone();
        let strategy = self.strategy.clone();
        let body_and_cols_fut = run_blocking(&context, "prepare_body", move || {
            let body_parts = CompactTxBody::from_transactions_with_slots(
                &transactions,
                &acct_slots,
                max_acct_slot,
                &strategy,
            );
            let col_tags =
                transpose_columns_with(tag_bits, participants.len(), &submissions, &strategy);
            let early_frames = early_id.map(|id| {
                encode_early_columns_with(&participants, own_idx, id, &col_tags, &strategy)
            });
            (transactions, body_parts, col_tags, early_frames)
        });
        let (verdicts_res, body_and_cols_opt) =
            futures::future::join(check_fut, body_and_cols_fut).await;
        let verdicts = verdicts_res.ok()?;
        let (transactions, body_parts, col_tags, early_frames) = body_and_cols_opt?;
        let rejected: Vec<u32> = verdicts
            .into_iter()
            .enumerate()
            .filter_map(|(i, ok)| (!ok).then_some(i as u32))
            .collect();

        Some((
            PreparedPrefix {
                height,
                parent_leader_is_me,
                walk_bounded,
                parent_digests,
                older_excluded,
                removal_epoch: selection.removal_epoch,
                insert_epoch: selection.insert_epoch,
                transactions,
                tx_digests,
                body_parts,
                col_tags,
                early_id,
                rejected,
            },
            early_frames,
        ))
    }

    async fn prepare_inner<E: Spawner + CryptoRng>(
        &mut self,
        context: E,
        consensus_context: SimplexContext<BlockCommitment, ValidatorKey>,
        ancestry: impl Ancestry<Block>,
    ) -> Handoff<Digested<Block>> {
        // Non-leaders never prepare speculative prefixes.
        if consensus_context.leader != self.me {
            return Handoff::Wait;
        }
        let key = (
            consensus_context.round,
            consensus_context.parent.0,
            consensus_context.parent.1,
        );
        let id = self.prepared.begin();
        if let Some((prefix, early_frames)) = self
            .build_prepared_prefix(context, consensus_context, ancestry)
            .await
            && self.prepared.finish(id, key, prefix)
            && let (Some(sender), Some(frames)) = (self.early_sender.as_ref(), early_frames)
        {
            sender(&frames, &self.me);
        }
        Handoff::Wait
    }

    async fn propose_inner<E: Spawner>(
        &mut self,
        context: E,
        consensus_context: SimplexContext<BlockCommitment, ValidatorKey>,
        mut ancestry: impl Ancestry<Block>,
    ) -> Option<Digested<Block>> {
        // Claim any matching prepared prefix while waiting for parent notarization R. Any
        // prefix for a different key is discarded and its transfers stay in the read-only pool.
        let key = (
            consensus_context.round,
            consensus_context.parent.0,
            consensus_context.parent.1,
        );
        let prepared_prefix = self.prepared.take(key);
        let notarization = if consensus_context.parent.0 == View::zero() {
            None
        } else {
            let rx = self
                .notarizations
                .get_or_wait(consensus_context.parent.0, consensus_context.parent.1);
            Some(rx.await.ok()?)
        };
        let n_participants =
            u32::try_from(self.participants.len()).expect("participant count fits u32");

        // Drop the prepared prefix only when prepare's ancestry walk stopped at the step bound
        // and execution or pruning removed a pooled entry since selection. When the walk
        // reached the executed floor, every transfer an execution can remove was already
        // excluded from the prefix.
        let fresh_prefix = prepared_prefix.filter(|prefix| {
            !prefix.walk_bounded || self.pool.removal_epoch() == prefix.removal_epoch
        });
        if let Some(prefix) = fresh_prefix {
            return self
                .finish_prepared_propose(
                    context,
                    consensus_context,
                    notarization,
                    n_participants,
                    prefix,
                )
                .await;
        }

        // Cold build: read parent and unexecuted ancestors, select, check, transpose, and encode.
        let parent = ancestry.next().await?;
        let height = parent.height().next();

        // Determine the allowed key-epoch window [E(height) - 1, E(height)].
        // When no submission in the pool is eligible for this window, skip both the ancestry walk
        // and pool selection so lagging nodes propose empty blocks in O(1).
        let block_key_epoch = self.key_epocher.containing(height)?.epoch();
        let min_key_epoch = block_key_epoch.saturating_sub(EpochDelta::new(1));
        let selected_batch = if self.max_transactions == 0
            || !self.pool.has_any_in_epochs(min_key_epoch..=block_key_epoch)
        {
            None
        } else {
            // Walk ancestry from parent down through walk_floor (inclusive), bounded to at most
            // MAX_ANCESTRY_WALK_STEPS additional reads beyond parent so deep execution lag cannot
            // exceed the leader timeout. Transactions ordered at height h settle one block later
            // at h + 1, so another leader's block at walk_floor is unpruned until walk_floor + 1
            // executes. Own ancestors exclude every transaction, while other leaders' ancestors
            // exclude only transactions whose notarization R reached 2f + 1 yes.
            let walk_floor = self.pool.processed_height();
            let stop_height = walk_floor.max(Height::new(1));
            let mut ancestors: Vec<(Digested<Block>, Option<BlockNotarization>)> = Vec::new();
            ancestors.push((parent.clone(), notarization.clone()));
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
                ancestors.push((older.clone(), cursor.inner().notarization().cloned()));
                cursor = older;
            }

            let me = self.me.clone();
            let block_digests = self.block_digests.clone();
            let pool = self.pool.clone();
            let max_transactions = self.max_transactions;
            let own_idx = self.my_index.get() as usize;
            let strategy = self.strategy.clone();
            run_blocking(&context, "propose_select", move || {
                let mut excluded_arcs: Vec<Arc<Vec<Sha256Digest>>> =
                    Vec::with_capacity(ancestors.len());
                for (ancestor, child_r) in &ancestors {
                    record_excluded_ancestor_with(
                        &me,
                        n_participants,
                        &block_digests,
                        ancestor,
                        child_r.as_ref(),
                        &strategy,
                        &mut excluded_arcs,
                    );
                }
                let excluded_slices: Vec<&[Sha256Digest]> =
                    excluded_arcs.iter().map(|s| s.as_slice()).collect();
                let selection = pool.select_excluding_slices_snapshot(
                    max_transactions,
                    min_key_epoch..=block_key_epoch,
                    &excluded_slices,
                    &strategy,
                );
                if selection.submissions.is_empty() {
                    return None;
                }
                let (transactions, entries, tx_digests) =
                    extract_txs_and_entries(&selection.submissions, own_idx, &strategy);
                Some((
                    selection.submissions,
                    selection.acct_slots,
                    selection.max_acct_slot,
                    transactions,
                    entries,
                    tx_digests,
                ))
            })
            .await?
        };

        let round = consensus_context.round;
        let Some((submissions, acct_slots, max_acct_slot, transactions, entries, tx_digests)) =
            selected_batch
        else {
            let block = Block::new(consensus_context, height, notarization, Vec::new());
            let digested = Digested::compute(block, &self.strategy).await;
            let digest = digested.digest();
            let empty_cols = (0..self.participants.len())
                .map(|_| Tags::new(self.tag_bits))
                .collect();
            let encoded =
                encode_columns_with(&self.participants, digest, empty_cols, &self.strategy);
            self.built.insert_encoded(digest, encoded);
            self.leader_reports.insert(round, digest, Report::empty());
            return Some(digested);
        };

        // Poll the checker alongside blocking body encoding, block hashing, and column work.
        let check_fut = self.checker.check_block(self.my_index, entries);
        let tag_bits = self.tag_bits;
        let participants = self.participants.clone();
        let strategy = self.strategy.clone();
        let build_fut = run_blocking(&context, "propose_cold_build", move || {
            let encoded_body = CompactTxBody::from_transactions_with_slots(
                &transactions,
                &acct_slots,
                max_acct_slot,
                &strategy,
            )
            .into_encoded();
            let block = Block::with_encoded_body(
                consensus_context,
                height,
                notarization,
                transactions,
                encoded_body,
            );
            let digest = block.digest();
            let digested = Digested::precomputed(block, digest);
            let col_tags =
                transpose_columns_with(tag_bits, participants.len(), &submissions, &strategy);
            let encoded = encode_columns_with(&participants, digest, col_tags, &strategy);
            (digested, encoded)
        });
        let (verdicts_res, build_opt) = futures::future::join(check_fut, build_fut).await;
        let verdicts = verdicts_res.ok()?;
        let (digested, encoded) = build_opt?;
        let digest = digested.digest();
        self.block_digests.insert(digest, tx_digests);
        self.built.insert_encoded(digest, encoded);

        let report = if verdicts.iter().all(|&v| v) {
            Report::empty()
        } else {
            Report::new(&verdicts)
        };
        // Stage under (round, block_digest). MacVoteGate promotes it under BlockCommitment once
        // erasure coding finishes and before Simplex receives the proposal.
        self.leader_reports.insert(round, digest, report);
        Some(digested)
    }

    async fn finish_prepared_propose<E: Spawner>(
        &self,
        context: E,
        consensus_context: SimplexContext<BlockCommitment, ValidatorKey>,
        notarization: Option<BlockNotarization>,
        n_participants: u32,
        mut prefix: PreparedPrefix,
    ) -> Option<Digested<Block>> {
        let round = consensus_context.round;
        let remaining = self
            .max_transactions
            .saturating_sub(prefix.transactions.len());
        let parent_has_rejection = !prefix.parent_leader_is_me
            && !prefix.parent_digests.is_empty()
            && notarization.as_ref().is_some_and(|r| {
                !crate::report::all_yes(
                    r.certificate.reports(),
                    n_participants,
                    prefix.parent_digests.len(),
                )
            });
        let needs_topup = remaining > 0
            && (self.pool.insert_epoch() != prefix.insert_epoch || parent_has_rejection);

        let added_batch = if needs_topup {
            let block_key_epoch = self.key_epocher.containing(prefix.height)?.epoch();
            let min_key_epoch = block_key_epoch.saturating_sub(EpochDelta::new(1));
            let pool = self.pool.clone();
            let own_idx = self.my_index.get() as usize;
            let strategy = self.strategy.clone();
            let older_excluded = std::mem::take(&mut prefix.older_excluded);
            let parent_digests = Arc::clone(&prefix.parent_digests);
            let prefix_digests = Arc::clone(&prefix.tx_digests);
            let since_insert_epoch = prefix.insert_epoch;
            let r_for_topup = parent_has_rejection.then(|| notarization.clone()).flatten();

            run_blocking(&context, "propose_topup_select", move || {
                let (parent_statuses, released_digests) = if let Some(r) = r_for_topup {
                    let statuses = crate::report::status(
                        r.certificate.reports(),
                        n_participants,
                        parent_digests.len(),
                    );
                    let released: Vec<Sha256Digest> = parent_digests
                        .iter()
                        .zip(&statuses)
                        .filter_map(|(&digest, &ok)| (!ok).then_some(digest))
                        .collect();
                    (Some(statuses), released)
                } else {
                    (None, Vec::new())
                };

                let mut candidates = pool.collect_topup_candidate_digests(
                    min_key_epoch..=block_key_epoch,
                    since_insert_epoch,
                    &released_digests,
                );
                filter_topup_candidates(
                    &mut candidates,
                    &older_excluded,
                    &parent_digests,
                    parent_statuses.as_deref(),
                    &prefix_digests,
                    &strategy,
                );
                if candidates.is_empty() {
                    return None;
                }
                let added = pool.select_topup(
                    remaining,
                    min_key_epoch..=block_key_epoch,
                    since_insert_epoch,
                    &released_digests,
                    |d| !candidates.contains(d),
                );
                if added.is_empty() {
                    return None;
                }
                let (txs, entries, digests) = extract_txs_and_entries(&added, own_idx, &strategy);
                Some((added, txs, entries, digests))
            })
            .await?
        } else {
            None
        };

        let own_idx = self.my_index.get() as usize;
        let Some((added, added_txs, added_entries, added_digests)) = added_batch else {
            let tx_len = prefix.transactions.len();
            let report = report_from_rejected(tx_len, &prefix.rejected);
            let participants = self.participants.clone();
            let tag_bits = self.tag_bits;
            let strategy = self.strategy.clone();
            let prefix_height = prefix.height;
            let transactions = prefix.transactions;
            let encoded_body = prefix.body_parts.into_encoded();
            let col_tags = prefix.col_tags;
            let early_id = prefix.early_id;
            let (digested, split_or_full) = run_blocking(&context, "propose_finalize", move || {
                let block = Block::with_encoded_body(
                    consensus_context,
                    prefix_height,
                    notarization,
                    transactions,
                    encoded_body,
                );
                let digest = block.digest();
                let digested = Digested::precomputed(block, digest);
                if let Some(early_id) = early_id {
                    let propose = encode_final_columns_with(
                        &participants,
                        own_idx,
                        digest,
                        early_id,
                        tag_bits,
                        None,
                        &strategy,
                    );
                    (digested, Ok((participants, col_tags, propose)))
                } else {
                    let encoded = encode_columns_with(&participants, digest, col_tags, &strategy);
                    (digested, Err(encoded))
                }
            })
            .await?;
            let digest = digested.digest();
            if !prefix.tx_digests.is_empty() {
                self.block_digests.insert(digest, prefix.tx_digests);
            }
            match split_or_full {
                Ok((participants, col_tags, propose)) => {
                    // Empty-tail ColumnFinal (50 B) uses high priority. It is sent when our own
                    // Notarize is reported, normally behind the shard and the vote.
                    self.built.insert_split(
                        digest,
                        self.tag_bits,
                        0,
                        participants,
                        own_idx,
                        col_tags,
                        None,
                        propose,
                        true,
                    );
                }
                Err(encoded) => self.built.insert_encoded(digest, encoded),
            }
            self.leader_reports.insert(round, digest, report);
            #[cfg(test)]
            self.prepared.record_hit(round, digest, tx_len);
            return Some(digested);
        };

        let prefix_len = prefix.transactions.len();
        #[cfg(test)]
        let tx_len = prefix_len + added_txs.len();
        let mut combined_digests =
            Vec::with_capacity(prefix.tx_digests.len() + added_digests.len());
        combined_digests.extend_from_slice(&prefix.tx_digests);
        combined_digests.extend_from_slice(&added_digests);
        let combined_digests = Arc::new(combined_digests);

        // Poll the checker alongside incremental body assembly, block hashing, and column work.
        let check_fut = self.checker.check_block(self.my_index, added_entries);
        let tag_bits = self.tag_bits;
        let participants = self.participants.clone();
        let strategy = self.strategy.clone();
        let prefix_height = prefix.height;
        let mut transactions = prefix.transactions;
        let body_parts = prefix.body_parts;
        let prefix_col_tags = prefix.col_tags;
        let early_id = prefix.early_id;
        let build_fut = run_blocking(&context, "propose_topup_build", move || {
            let encoded_body = body_parts.append_and_encode(&added_txs, &strategy);
            transactions.extend(added_txs);
            let block = Block::with_encoded_body(
                consensus_context,
                prefix_height,
                notarization,
                transactions,
                encoded_body,
            );
            let digest = block.digest();
            let digested = Digested::precomputed(block, digest);
            let added_len = added.len();
            let mut added_cols =
                transpose_columns_with(tag_bits, participants.len(), &added, &strategy);
            if let Some(early_id) = early_id {
                let propose = encode_final_columns_with(
                    &participants,
                    own_idx,
                    digest,
                    early_id,
                    tag_bits,
                    Some(&added_cols),
                    &strategy,
                );
                // Keep only own_tail because remote peers' tails live once inside propose.
                let own_tail = added_cols.swap_remove(own_idx);
                drop(added_cols);
                return (
                    digested,
                    Ok((participants, prefix_col_tags, added_len, own_tail, propose)),
                );
            }
            let encoded = if prefix_col_tags.is_empty() {
                encode_columns_with(&participants, digest, added_cols, &strategy)
            } else {
                let combined_col_bytes = Tags::packed_len(tag_bits, prefix_len + added_len);
                let pairs: Vec<(usize, (Tags, Tags))> = prefix_col_tags
                    .into_iter()
                    .zip(added_cols)
                    .enumerate()
                    .collect();
                let encoded_cols: Vec<(ValidatorKey, IoBuf)> = strategy
                    .map_collect_vec_with_multiplier(
                        pairs,
                        combined_col_bytes,
                        |(idx, (mut base, extra))| {
                            let tags = if base.is_empty() {
                                extra
                            } else {
                                base.extend_from_tags(&extra);
                                base
                            };
                            let msg = ColumnMessage::Full(Column {
                                block: digest,
                                tags,
                            });
                            (participants[idx].clone(), IoBuf::from(msg.encode()))
                        },
                    );
                Arc::new(encoded_cols)
            };
            (digested, Err(encoded))
        });
        let (verdicts_res, build_opt) = futures::future::join(check_fut, build_fut).await;
        let added_verdicts = verdicts_res.ok()?;
        let (digested, split_or_full) = build_opt?;
        let digest = digested.digest();
        let report = report_from_prefix_and_added(prefix_len, &prefix.rejected, &added_verdicts);
        self.block_digests.insert(digest, combined_digests);
        match split_or_full {
            Ok((participants, prefix_col_tags, tail_len, own_tail, propose)) => {
                // Non-empty top-up ColumnFinal uses low priority so tail bytes normally stay
                // behind votes.
                self.built.insert_split(
                    digest,
                    self.tag_bits,
                    tail_len,
                    participants,
                    own_idx,
                    prefix_col_tags,
                    Some(own_tail),
                    propose,
                    false,
                );
            }
            Err(encoded) => self.built.insert_encoded(digest, encoded),
        }
        self.leader_reports.insert(round, digest, report);
        #[cfg(test)]
        self.prepared.record_hit(round, digest, tx_len);
        Some(digested)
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
    if block.inner().consensus_context() != consensus_context
        || block.height() != parent.height().next()
        || parent.digest() != consensus_context.parent.1.block()
    {
        return None;
    }
    if block.inner().transactions().len() > max_transactions {
        return None;
    }
    let leader_pos = participants.position(&consensus_context.leader)?;
    let proposer = Participant::new(u32::try_from(leader_pos).expect("index fits u32"));
    if consensus_context.parent.0 == View::zero() {
        if parent.height() != Height::zero() || block.inner().notarization().is_some() {
            return None;
        }
    } else {
        let r = block.inner().notarization()?;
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

/// Checks `tags` against `block.transactions` through `checker`, records the block's
/// transaction digests in `block_digests` before awaiting the checker (so an entry exists for any
/// non-empty block whose column check started, valid or not), and inserts the resulting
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
    block_digests: &BlockDigests,
    strategy: &S,
) -> bool {
    if tags.len() != block.transactions().len() || tags.bits() != tag_bits {
        return false;
    }
    let txs = block.transactions();
    let n = txs.len();
    let entries: Vec<CheckEntry> = strategy.map_collect_vec(0..n, |i| {
        let tx = &txs[i];
        let tag = tags.get(i).unwrap_or_else(Tag::zero);
        (tx.epoch, tx.account, tx.digest(), tag)
    });
    if n > 0 {
        let tx_digests = Arc::new(strategy.map_collect_vec(&entries, |entry| entry.2));
        block_digests.insert(block.digest(), tx_digests);
    }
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
    E: Spawner + CryptoRng,
    C: TagChecker,
    S: Strategy,
{
    type SigningScheme = ConsensusScheme;
    type Context = SimplexContext<BlockCommitment, ValidatorKey>;
    type Block = Block;
    type Input = ();

    #[commonware_macros::boxed]
    async fn prepare(
        &mut self,
        (context, consensus_context): (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Handoff<Digested<Self::Block>> {
        self.prepare_inner(context, consensus_context, ancestry)
            .await
    }

    #[commonware_macros::boxed]
    async fn propose(
        &mut self,
        (context, consensus_context): (E, Self::Context),
        ancestry: impl Ancestry<Self::Block>,
        (): Self::Input,
    ) -> Option<Digested<Self::Block>> {
        self.propose_inner(context, consensus_context, ancestry)
            .await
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
        types::{Account, Submission},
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
        Clock as _, Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty, test_rng};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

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
                block_digests: BlockDigests::new(),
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
            assert!(b1.inner().notarization().is_none());
            assert!(built.get_encoded(&b1.digest()).is_some());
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
            assert_eq!(b2.inner().notarization().cloned(), Some(r));
        });
    }

    #[test]
    fn verify_duplicate_copies_one_comparison_and_stopped_checker_returns_false() {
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
                block_digests: BlockDigests::new(),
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
                Block::new(ctx1.clone(), Height::new(1), None, vec![tx_a; 4]),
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
                    &BlockDigests::new(),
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
                Block::new(ctx2.clone(), Height::new(1), None, vec![tx_b; 4]),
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
                    &BlockDigests::new(),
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
                Block::new(ctx4, Height::new(1), None, vec![tx_b]),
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
                    &BlockDigests::new(),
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
                block_digests: BlockDigests::new(),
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
                Block::new(ctx1.clone(), Height::new(1), None, Vec::new()),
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
                Block::new(
                    ctx1.clone(),
                    Height::new(1),
                    Some(good_r1.clone()),
                    Vec::new(),
                ),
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
                Block::new(ctx2.clone(), Height::new(2), None, Vec::new()),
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
                Block::new(ctx2.clone(), Height::new(2), Some(r_wrong_view), Vec::new()),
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
                Block::new(
                    ctx2.clone(),
                    Height::new(2),
                    Some(r_wrong_payload),
                    Vec::new(),
                ),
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
                Block::new(
                    ctx2.clone(),
                    Height::new(2),
                    Some(r_wrong_epoch),
                    Vec::new(),
                ),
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
                Block::new(ctx2.clone(), Height::new(2), Some(r_subquorum), Vec::new()),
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
                Block::new(ctx2.clone(), Height::new(2), Some(tampered_r), Vec::new()),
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
                Block::new(
                    ctx2.clone(),
                    Height::new(2),
                    Some(good_r1.clone()),
                    vec![dummy_tx; 3],
                ),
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
                Block::new(
                    ctx2.clone(),
                    Height::new(3),
                    Some(good_r1.clone()),
                    Vec::new(),
                ),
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
                Block::new(
                    ctx2.clone(),
                    Height::new(2),
                    Some(good_r1.clone()),
                    vec![dummy_tx],
                ),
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
                    &BlockDigests::new(),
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
                Block::new(
                    ctx3.clone(),
                    Height::new(2),
                    Some(good_r1.clone()),
                    Vec::new(),
                ),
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
                block_digests: BlockDigests::new(),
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
            assert_eq!(b1.inner().transactions(), vec![sub_bad.transaction]);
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
                Block::new(
                    ctx2,
                    Height::new(2),
                    Some(r_b1),
                    vec![sub_other_ok.transaction, sub_other_rej.transaction],
                ),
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
                b3.inner().transactions(),
                vec![sub_other_rej.transaction, sub_fresh.transaction]
            );

            // Part C: Restarted Application seeded with resumed executed tip 40 reads O(1) ancestors.
            let mut chain = vec![genesis];
            for h in 1..=40u64 {
                let parent_d = chain.last().unwrap().digest();
                let blk = Digested::compute(
                    Block::new(
                        SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        },
                        Height::new(h),
                        None,
                        Vec::new(),
                    ),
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
                block_digests: BlockDigests::new(),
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
                b41.inner().transactions(),
                vec![sub_post.transaction, sub_cur_ep2.transaction]
            );
            assert!(restart_pool.contains(&sub_stale_ep0.transaction.digest()));

            // C3: Next propose on parent 42 (above b41) walks 42 -> 41 -> stops at floor 40 (3 reads, O(1)) and excludes b41's tx.
            let b42 = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(43)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(42), test_commitment(b41.digest())),
                    },
                    Height::new(42),
                    None,
                    Vec::new(),
                ),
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
            assert!(b43.inner().transactions().is_empty());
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
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_yes.transaction, sub_no.transaction],
                ),
                &Sequential,
            )
            .await;
            let c_b1 = test_commitment(b1.digest());
            let r_b1 = sign_report(1, c_b1, Report::new(&[true, false]));
            let b2 = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[2].clone(),
                        parent: (View::new(1), c_b1),
                    },
                    Height::new(2),
                    Some(r_b1),
                    Vec::new(),
                ),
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
                    block_digests: BlockDigests::new(),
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
                    b3.inner().transactions(),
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
                    Block::new(SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        }, Height::new(h), None, Vec::new()),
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
                block_digests: BlockDigests::new(),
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
                    Block::new(
                        SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[(h as usize) % 6].clone(),
                            parent: (View::new(h - 1), test_commitment(parent_d)),
                        },
                        Height::new(h),
                        None,
                        Vec::new(),
                    ),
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
                block_digests: BlockDigests::new(),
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
            assert!(b_empty.inner().transactions().is_empty());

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
            assert!(b_ineligible.inner().transactions().is_empty());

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
            assert_eq!(
                b_eligible.inner().transactions(),
                vec![eligible.transaction]
            );
        });
    }

    /// Programmable checker that can pause `prepare` and record call counts and entry sizes.
    #[derive(Clone)]
    struct GateChecker {
        calls: Arc<AtomicUsize>,
        checked_counts: Arc<Mutex<Vec<usize>>>,
        release: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
        entered: Arc<Mutex<Option<oneshot::Sender<()>>>>,
        verdicts: Arc<Mutex<Option<Vec<bool>>>>,
    }

    impl GateChecker {
        fn new() -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
                checked_counts: Arc::new(Mutex::new(Vec::new())),
                release: Arc::new(Mutex::new(None)),
                entered: Arc::new(Mutex::new(None)),
                verdicts: Arc::new(Mutex::new(None)),
            }
        }

        fn arm_pause(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let (rel_tx, rel_rx) = oneshot::channel();
            *self.entered.lock() = Some(entered_tx);
            *self.release.lock() = Some(rel_rx);
            (entered_rx, rel_tx)
        }
    }

    impl TagChecker for GateChecker {
        fn check_block(
            &self,
            _proposer: Participant,
            entries: Vec<CheckEntry>,
        ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send {
            let this = self.clone();
            async move {
                this.calls.fetch_add(1, Ordering::SeqCst);
                this.checked_counts.lock().push(entries.len());
                let entered = this.entered.lock().take();
                if let Some(tx) = entered {
                    tx.send_lossy(());
                }
                let release = this.release.lock().take();
                if let Some(rx) = release {
                    let _ = rx.await;
                }
                let custom = this.verdicts.lock().take();
                if let Some(custom) = custom {
                    return Ok(custom);
                }
                Ok(vec![true; entries.len()])
            }
        }
    }

    /// Checker that sleeps for `delay` on the deterministic clock for every call.
    #[derive(Clone)]
    struct SlowChecker {
        clock: Arc<deterministic::Context>,
        delay: Duration,
        calls: Arc<AtomicUsize>,
    }

    impl TagChecker for SlowChecker {
        fn check_block(
            &self,
            _proposer: Participant,
            entries: Vec<CheckEntry>,
        ) -> impl Future<Output = Result<Vec<bool>, Stopped>> + Send {
            let this = self.clone();
            async move {
                this.calls.fetch_add(1, Ordering::SeqCst);
                this.clock.sleep(this.delay).await;
                Ok(vec![true; entries.len()])
            }
        }
    }

    fn make_test_submission(sender_byte: u8, nonce: u64, epoch: u64) -> Submission {
        let mut tags = Tags::new(64);
        for _ in 0..6 {
            tags.push(&Tag::zero());
        }
        Submission {
            transaction: Transaction {
                account: Account::from_bytes([sender_byte; 32]),
                epoch: Epoch::new(epoch),
                nonce,
                to: Account::from_bytes([99u8; 32]),
                amount: 10 + nonce,
            },
            tags,
        }
    }

    fn sign_notarization_with_report(
        fix: &crate::scheme::Fixture,
        view: u64,
        parent: u64,
        payload: BlockCommitment,
        report: &Report,
    ) -> Notarization<ConsensusScheme, BlockCommitment> {
        let proposal = Proposal {
            round: Round::new(Epoch::zero(), View::new(view)),
            parent: View::new(parent),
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
        Notarization {
            proposal,
            certificate: fix
                .verifier
                .assemble(non_empty![@votes], &Sequential)
                .unwrap(),
        }
    }

    fn sign_empty_notarization(
        fix: &crate::scheme::Fixture,
        view: u64,
        parent: u64,
        payload: BlockCommitment,
    ) -> Notarization<ConsensusScheme, BlockCommitment> {
        sign_notarization_with_report(fix, view, parent, payload, &Report::empty())
    }

    #[test]
    fn prepare_excludes_unexecuted_ancestors_and_stages_leader_report() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_INV12", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(101).start(move |context| async move {
            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            let sub_gp = make_test_submission(1, 0, 0);
            let sub_parent = make_test_submission(2, 0, 0);
            let sub_new_a = make_test_submission(3, 0, 0);
            let sub_new_b = make_test_submission(4, 0, 0);
            for s in [&sub_gp, &sub_parent, &sub_new_a, &sub_new_b] {
                pool.insert(s.clone());
            }

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let gp = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_gp.transaction],
                ),
                &Sequential,
            )
            .await;
            let gp_commit = test_commitment(gp.digest());
            let gp_r = sign_empty_notarization(&fix, 1, 0, gp_commit);

            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[2].clone(),
                        parent: (View::new(1), gp_commit),
                    },
                    Height::new(2),
                    Some(gp_r),
                    vec![sub_parent.transaction],
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 2, 1, parent_commit);

            let notarizations = NotarizationCache::new();
            let built = BuiltColumns::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: built.clone(),
                leader_reports: leader_reports.clone(),
                block_digests: BlockDigests::new(),
            });

            // Simulate one failed tag on sub_new_b so the staged report is non-empty and
            // unambiguously verifiable.
            *checker.verdicts.lock() = Some(vec![true, false]);

            let ctx3 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(2), parent_commit),
            };
            // Prepare runs BEFORE parent_r is inserted into notarizations and answers Wait.
            let handoff = app
                .prepare(
                    (context.child("prep3"), ctx3.clone()),
                    from_iter([parent.clone(), gp.clone()]),
                    (),
                )
                .await;
            assert!(matches!(handoff, Handoff::Wait));
            assert_eq!(app.prepare_stats(), (1, 0));
            assert_eq!(checker.calls.load(Ordering::SeqCst), 1);

            // Now parent_r arrives and propose runs on the prepared body.
            notarizations.insert(parent_r);
            let b3 = app
                .propose(
                    (context.child("prop3"), ctx3.clone()),
                    from_iter([parent.clone(), gp.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app.prepare_stats(), (1, 1));
            // Propose reused the prepared check and did not re-run check_block.
            assert_eq!(checker.calls.load(Ordering::SeqCst), 1);
            // Neither unexecuted ancestor transfer may appear in b3.
            let txs = b3.inner().transactions();
            assert!(!txs.contains(&sub_gp.transaction));
            assert!(!txs.contains(&sub_parent.transaction));
            assert_eq!(txs, &[sub_new_a.transaction, sub_new_b.transaction]);
            // Leader's own report and columns are staged before propose returns.
            let staged = leader_reports
                .get(ctx3.round, &b3.digest())
                .expect("leader report must be staged before propose returns");
            assert_eq!(staged, Report::new(&[true, false]));
            assert!(built.get_encoded(&b3.digest()).is_some());
        });
    }

    #[test]
    fn prepare_wrong_parent_discarded_and_transfers_return_to_selection() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_INV3", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(102).start(move |context| async move {
            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            let sub_a = make_test_submission(1, 0, 0);
            let sub_b = make_test_submission(2, 0, 0);
            pool.insert(sub_a.clone());
            pool.insert(sub_b.clone());

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let guessed_parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_a.transaction],
                ),
                &Sequential,
            )
            .await;
            let guessed_commit = test_commitment(guessed_parent.digest());

            let actual_parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[2].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let actual_commit = test_commitment(actual_parent.digest());
            let actual_r = sign_empty_notarization(&fix, 1, 0, actual_commit);

            let notarizations = NotarizationCache::new();
            notarizations.insert(actual_r);
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations,
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            // Prepare speculatively on guessed_parent (which contains sub_a, so prepared body only
            // has sub_b).
            let ctx_guess = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), guessed_commit),
            };
            assert!(matches!(
                app.prepare(
                    (context.child("prep_guess"), ctx_guess),
                    from_iter([guessed_parent]),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            assert_eq!(app.prepare_stats(), (1, 0));

            // Actual proposal builds on actual_parent (empty): prepared body must be discarded
            // and both sub_a and sub_b must be selectable and included.
            let ctx_actual = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), actual_commit),
            };
            let b = app
                .propose(
                    (context.child("prop_actual"), ctx_actual),
                    from_iter([actual_parent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app.prepare_stats(), (1, 0));
            assert_eq!(
                b.inner().transactions(),
                &[sub_a.transaction, sub_b.transaction]
            );
            assert_eq!(pool.len(), 2);
        });
    }

    #[test]
    fn prepare_consumed_on_match_and_superseded_on_mismatch_without_double_inclusion() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_INV4", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(103).start(move |context| async move {
            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            let sub_p = make_test_submission(1, 0, 0);
            let sub_1 = make_test_submission(2, 0, 0);
            let sub_2 = make_test_submission(3, 0, 0);
            for s in [&sub_p, &sub_1, &sub_2] {
                pool.insert(s.clone());
            }

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let parent_a = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_p.transaction],
                ),
                &Sequential,
            )
            .await;
            let commit_a = test_commitment(parent_a.digest());
            let r_a = sign_empty_notarization(&fix, 1, 0, commit_a);

            let parent_b = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[2].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_1.transaction],
                ),
                &Sequential,
            )
            .await;
            let commit_b = test_commitment(parent_b.digest());
            let r_b = sign_empty_notarization(&fix, 1, 0, commit_b);

            let notarizations = NotarizationCache::new();
            notarizations.insert(r_b);
            let app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            // (a) Matching (round, parent): prepare runs to completion and returns Wait before
            // Simplex issues propose, and propose consumes the ready prefix with 1 check call.
            let ctx_a = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), commit_a),
            };
            let (entered_rx, release_tx) = checker.arm_pause();
            let mut app_prep = app.clone();
            let ctx_a_prep = ctx_a.clone();
            let pa_prep = parent_a.clone();
            let prep_h = context.child("p_match").spawn(move |c| async move {
                app_prep
                    .prepare((c, ctx_a_prep), from_iter([pa_prep]), ())
                    .await
            });
            entered_rx.await.unwrap();
            assert_eq!(checker.calls.load(Ordering::SeqCst), 1);
            notarizations.insert(r_a.clone());
            release_tx.send_lossy(());
            assert!(matches!(prep_h.await.unwrap(), Handoff::Wait));

            let mut app_prop = app.clone();
            let blk_a = app_prop
                .propose(
                    (context.child("prop_match"), ctx_a),
                    from_iter([parent_a.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(checker.calls.load(Ordering::SeqCst), 1);
            assert_eq!(app.prepare_stats(), (1, 1));
            assert_eq!(
                blk_a.inner().transactions(),
                &[sub_1.transaction, sub_2.transaction]
            );

            // (b) Mismatched (round, parent): prepare is in flight on parent_a2 when propose
            // arrives for parent_b. Propose supersedes it and builds fresh without double
            // including sub_1 from parent_b.
            let notarizations2 = NotarizationCache::new();
            notarizations2.insert(sign_empty_notarization(&fix, 1, 0, commit_b));
            let app2 = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations2.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            let (entered_rx2, release_tx2) = checker.arm_pause();
            let mut app_prep2 = app2.clone();
            let ctx_a3 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), commit_a),
            };
            let pa_prep2 = parent_a.clone();
            let prep_h2 = context.child("p_mis").spawn(move |c| async move {
                app_prep2
                    .prepare((c, ctx_a3), from_iter([pa_prep2]), ())
                    .await
            });
            entered_rx2.await.unwrap();

            let mut app_prop2 = app2.clone();
            let ctx_b3 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), commit_b),
            };
            let blk_b = app_prop2
                .propose(
                    (context.child("prop_mis"), ctx_b3),
                    from_iter([parent_b]),
                    (),
                )
                .await
                .unwrap();
            assert!(!blk_b.inner().transactions().contains(&sub_1.transaction));
            assert_eq!(
                blk_b.inner().transactions(),
                &[sub_p.transaction, sub_2.transaction]
            );
            // Releasing the superseded prepare completes cleanly and discards its stale prefix.
            release_tx2.send_lossy(());
            assert!(matches!(prep_h2.await.unwrap(), Handoff::Wait));
            assert_eq!(app2.prepare_stats(), (0, 0));

            // (c) Cancelled prepare leaves the slot empty so propose builds cold cleanly.
            let (entered_rx3, _release_tx3) = checker.arm_pause();
            let mut app_prep3 = app2.clone();
            let ctx_a4 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(4)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), commit_a),
            };
            let pa_prep3 = parent_a.clone();
            let ctx_a4_p = ctx_a4.clone();
            let prep_h3 = context.child("p_cancel").spawn(move |c| async move {
                app_prep3
                    .prepare((c, ctx_a4_p), from_iter([pa_prep3]), ())
                    .await
            });
            entered_rx3.await.unwrap();
            prep_h3.abort();
            let _ = prep_h3.await;

            notarizations2.insert(r_a);
            let mut app_prop3 = app2.clone();
            let blk_c = app_prop3
                .propose(
                    (context.child("prop_cancel"), ctx_a4),
                    from_iter([parent_a]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(
                blk_c.inner().transactions(),
                &[sub_1.transaction, sub_2.transaction]
            );
        });
    }

    #[test]
    fn prepare_non_leader_does_no_extra_work() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_INV5", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(104).start(move |context| async move {
            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            pool.insert(make_test_submission(1, 0, 0));

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool,
                checker: checker.clone(),
                notarizations: NotarizationCache::new(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            let reads = Arc::new(AtomicUsize::new(0));
            let ctx_other_leader = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[1].clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let handoff = app
                .prepare(
                    (context.child("prep_non_leader"), ctx_other_leader),
                    CountingAncestry::new(VecDeque::from([genesis]), Arc::clone(&reads)),
                    (),
                )
                .await;
            assert!(matches!(handoff, Handoff::Wait));
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert_eq!(checker.calls.load(Ordering::SeqCst), 0);
            assert_eq!(app.prepare_stats(), (0, 0));
        });
    }

    #[test]
    fn prepare_r_not_all_yes_foreign_vs_own_parent_and_full_prefix() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_R_REJ", 6);

        deterministic::Runner::seeded(105).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let sub_parent_rej = make_test_submission(1, 0, 0);
            let sub_parent_ok = make_test_submission(2, 0, 0);
            let sub_extra = make_test_submission(3, 0, 0);

            // (a) Foreign parent, sub-cap prefix: R rejects sub_parent_rej and accepts
            // sub_parent_ok. Propose keeps the prepared prefix [sub_extra] and tops up
            // [sub_parent_rej] while checking only the 1 added entry.
            let foreign_parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_parent_rej.transaction, sub_parent_ok.transaction],
                ),
                &Sequential,
            )
            .await;
            let foreign_commit = test_commitment(foreign_parent.digest());
            let rejecting_r = sign_notarization_with_report(
                &fix,
                1,
                0,
                foreign_commit,
                &Report::new(&[false, true]),
            );

            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            for s in [&sub_parent_rej, &sub_parent_ok, &sub_extra] {
                pool.insert(s.clone());
            }
            let notarizations = NotarizationCache::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 4,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: leader_reports.clone(),
                block_digests: BlockDigests::new(),
            });
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), foreign_commit),
            };
            assert!(matches!(
                app.prepare(
                    (context.child("prep_foreign"), ctx2.clone()),
                    from_iter([foreign_parent.clone()]),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            notarizations.insert(rejecting_r.clone());
            let blk = app
                .propose(
                    (context.child("prop_foreign"), ctx2.clone()),
                    from_iter([foreign_parent.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app.prepare_stats(), (1, 1));
            assert_eq!(*checker.checked_counts.lock(), vec![1, 1]);
            assert_eq!(
                blk.inner().transactions(),
                &[sub_extra.transaction, sub_parent_rej.transaction]
            );
            assert!(
                !blk.inner()
                    .transactions()
                    .contains(&sub_parent_ok.transaction)
            );
            assert_eq!(
                leader_reports.get(ctx2.round, &blk.digest()),
                Some(Report::empty())
            );

            // (b) Foreign parent, FULL prefix (max_transactions == 1): full prefix is kept
            // without top-up (postponing sub_parent_rej by one view) and without re-checking.
            let checker_full = GateChecker::new();
            let notarizations_full = NotarizationCache::new();
            let mut app_full = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 1,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker_full.clone(),
                notarizations: notarizations_full.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            assert!(matches!(
                app_full
                    .prepare(
                        (context.child("prep_full"), ctx2.clone()),
                        from_iter([foreign_parent.clone()]),
                        (),
                    )
                    .await,
                Handoff::Wait
            ));
            notarizations_full.insert(rejecting_r);
            let blk_full = app_full
                .propose(
                    (context.child("prop_full"), ctx2),
                    from_iter([foreign_parent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app_full.prepare_stats(), (1, 1));
            assert_eq!(*checker_full.checked_counts.lock(), vec![1]);
            assert_eq!(blk_full.inner().transactions(), &[sub_extra.transaction]);

            // (c) Own parent with rejecting R: own ancestors always exclude every transaction
            // regardless of R, so propose reuses the prefix with zero top-up.
            let own_parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[0].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_parent_rej.transaction, sub_parent_ok.transaction],
                ),
                &Sequential,
            )
            .await;
            let own_commit = test_commitment(own_parent.digest());
            let own_rejecting_r = sign_notarization_with_report(
                &fix,
                1,
                0,
                own_commit,
                &Report::new(&[false, false]),
            );
            let checker_own = GateChecker::new();
            let notarizations_own = NotarizationCache::new();
            let mut app_own = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 4,
                tag_bits: 64,
                pool,
                checker: checker_own.clone(),
                notarizations: notarizations_own.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            let ctx_own = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), own_commit),
            };
            assert!(matches!(
                app_own
                    .prepare(
                        (context.child("prep_own"), ctx_own.clone()),
                        from_iter([own_parent.clone()]),
                        (),
                    )
                    .await,
                Handoff::Wait
            ));
            notarizations_own.insert(own_rejecting_r);
            let blk_own = app_own
                .propose(
                    (context.child("prop_own"), ctx_own),
                    from_iter([own_parent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app_own.prepare_stats(), (1, 1));
            assert_eq!(*checker_own.checked_counts.lock(), vec![1]);
            assert_eq!(blk_own.inner().transactions(), &[sub_extra.transaction]);

            // (d) Byzantine foreign parent duplicating sub_parent_ok (pos 0 accepted, pos 1
            // rejected) plus an absent rejected tx: sub_parent_ok stays excluded because one
            // position was accepted, and the absent rejected tx costs zero extra check calls.
            let sub_absent = make_test_submission(9, 0, 0);
            let dup_parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![
                        sub_parent_ok.transaction,
                        sub_parent_ok.transaction,
                        sub_absent.transaction,
                    ],
                ),
                &Sequential,
            )
            .await;
            let dup_commit = test_commitment(dup_parent.digest());
            let dup_r = sign_notarization_with_report(
                &fix,
                1,
                0,
                dup_commit,
                &Report::new(&[true, false, false]),
            );
            let checker_dup = GateChecker::new();
            let pool_dup = SharedPool::new(16, 64);
            pool_dup.insert(sub_parent_ok.clone());
            pool_dup.insert(sub_extra.clone());
            let notarizations_dup = NotarizationCache::new();
            let mut app_dup = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 4,
                tag_bits: 64,
                pool: pool_dup,
                checker: checker_dup.clone(),
                notarizations: notarizations_dup.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            let ctx_dup = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), dup_commit),
            };
            assert!(matches!(
                app_dup
                    .prepare(
                        (context.child("prep_dup"), ctx_dup.clone()),
                        from_iter([dup_parent.clone()]),
                        (),
                    )
                    .await,
                Handoff::Wait
            ));
            notarizations_dup.insert(dup_r);
            let blk_dup = app_dup
                .propose(
                    (context.child("prop_dup"), ctx_dup),
                    from_iter([dup_parent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app_dup.prepare_stats(), (1, 1));
            assert_eq!(*checker_dup.checked_counts.lock(), vec![1]);
            assert_eq!(blk_dup.inner().transactions(), &[sub_extra.transaction]);
        });
    }

    #[test]
    fn prepare_overlapping_tokens_finished_in_both_orders_and_superseded() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_OVERLAP", 6);

        deterministic::Runner::seeded(106).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let key_a: PreparedKey = (
                Round::new(Epoch::zero(), View::new(2)),
                View::new(1),
                test_commitment(genesis.digest()),
            );
            let key_b: PreparedKey = (
                Round::new(Epoch::zero(), View::new(3)),
                View::new(2),
                test_commitment(Sha256Digest::from([7u8; 32])),
            );
            let make_prefix = |h: u64| PreparedPrefix {
                height: Height::new(h),
                parent_leader_is_me: false,
                walk_bounded: false,
                parent_digests: Arc::new(Vec::new()),
                older_excluded: Vec::new(),
                removal_epoch: 0,
                insert_epoch: 0,
                transactions: Vec::new(),
                tx_digests: Arc::new(Vec::new()),
                body_parts: CompactTxBody::new(),
                col_tags: Vec::new(),
                early_id: None,
                rejected: Vec::new(),
            };

            // Order 1: A begins, B supersedes A, A finishes first (discarded), B finishes second
            // (stored and hit by key_b).
            let cache1 = PreparedCache::new();
            let id_a = cache1.begin();
            let id_b = cache1.begin();
            cache1.finish(id_a, key_a, make_prefix(10));
            cache1.finish(id_b, key_b, make_prefix(20));
            let p1 = cache1
                .take(key_b)
                .expect("expected Hit for key_b after A-then-B finish");
            assert_eq!(p1.height, Height::new(20));

            // Order 2: A begins, B supersedes A, B finishes first (stored), A finishes second
            // (must NOT overwrite or clear B's Ready slot).
            let cache2 = PreparedCache::new();
            let id_a2 = cache2.begin();
            let id_b2 = cache2.begin();
            cache2.finish(id_b2, key_b, make_prefix(30));
            cache2.finish(id_a2, key_a, make_prefix(40));
            let p2 = cache2
                .take(key_b)
                .expect("expected Hit for key_b after B-then-A finish");
            assert_eq!(p2.height, Height::new(30));

            // Superseded by propose: A begins, propose calls take(key_b) returning None, then A
            // finishes later and must be discarded so a subsequent take(key_a) also misses.
            let cache3 = PreparedCache::new();
            let id_a3 = cache3.begin();
            assert!(cache3.take(key_b).is_none());
            cache3.finish(id_a3, key_a, make_prefix(50));
            assert!(cache3.take(key_a).is_none());
            let _ = (context, fix);
        });
    }

    #[test]
    fn prepare_with_real_checker_and_proposer_binding_verifies_leader_own_verdict() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_REAL_CHK", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(107).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("checker"),
                CheckerConfig {
                    partition_prefix: "prep_real_chk".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();

            let alice = Account::from_bytes([11u8; 32]);
            let bob = Account::from_bytes([12u8; 32]);
            let key_alice = checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let key_bob = checker_mb.key(Epoch::zero(), bob).await.unwrap().unwrap();

            // Valid submission bound to validator 0 (the leader).
            let tx_good = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([99u8; 32]),
                amount: 10,
            };
            let d_good = tx_good.digest();
            let tag_good = key_alice.tag(
                Binding::Proposer,
                Epoch::zero(),
                Participant::new(0),
                &d_good,
                64,
            );
            let mut tags_good = Tags::new(64);
            tags_good.push(&tag_good);
            for _ in 1..6 {
                tags_good.push(&Tag::zero());
            }

            // Submission bound to validator 1 (wrong proposer for leader 0) must fail check_block.
            let tx_wrong_proposer = Transaction {
                account: bob,
                epoch: Epoch::zero(),
                nonce: 0,
                to: Account::from_bytes([99u8; 32]),
                amount: 20,
            };
            let d_wrong = tx_wrong_proposer.digest();
            let tag_wrong = key_bob.tag(
                Binding::Proposer,
                Epoch::zero(),
                Participant::new(1),
                &d_wrong,
                64,
            );
            let mut tags_wrong = Tags::new(64);
            tags_wrong.push(&tag_wrong);
            for _ in 1..6 {
                tags_wrong.push(&Tag::zero());
            }

            let pool = SharedPool::new(16, 64);
            pool.insert(Submission {
                transaction: tx_good,
                tags: tags_good,
            });
            pool.insert(Submission {
                transaction: tx_wrong_proposer,
                tags: tags_wrong,
            });

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 1, 0, parent_commit);

            let notarizations = NotarizationCache::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool,
                checker: checker_mb,
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: leader_reports.clone(),
                block_digests: BlockDigests::new(),
            });

            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), parent_commit),
            };
            assert!(matches!(
                app.prepare(
                    (context.child("prep_real"), ctx2.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            notarizations.insert(parent_r);
            let blk = app
                .propose(
                    (context.child("prop_real"), ctx2.clone()),
                    from_iter([parent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app.prepare_stats(), (1, 1));
            assert_eq!(blk.inner().transactions(), &[tx_good, tx_wrong_proposer]);
            assert_eq!(
                leader_reports.get(ctx2.round, &blk.digest()),
                Some(Report::new(&[true, false]))
            );
        });
    }

    #[test]
    fn prepare_late_admitted_transfers_included_by_topup() {
        use commonware_codec::{Copying, Read as _};

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_TOPUP", 6);

        deterministic::Runner::seeded(108).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            // Build submissions with distinct non-zero per-validator tags via Tags::from_tags.
            let sub_with_tags = |sender: u8, nonce: u64, seed_byte: u8| -> Submission {
                let mut tags = Tags::new(25);
                for v in 0..6u8 {
                    let key = crate::tag::TagKey::new([seed_byte.wrapping_add(v); 32]);
                    let tag = key.tag(
                        Binding::None,
                        Epoch::zero(),
                        Participant::new(0),
                        &Sha256Digest::from([seed_byte; 32]),
                        25,
                    );
                    tags.push(&tag);
                }
                Submission {
                    transaction: Transaction {
                        account: Account::from_bytes([sender; 32]),
                        epoch: Epoch::zero(),
                        nonce,
                        to: Account::from_bytes([99u8; 32]),
                        amount: 10 + nonce,
                    },
                    tags,
                }
            };

            let sub_gp = sub_with_tags(5, 0, 5);
            let sub_parent = sub_with_tags(1, 0, 1);
            let sub_prefix = sub_with_tags(2, 0, 2);
            let sub_late1 = sub_with_tags(3, 0, 3);
            let sub_late2 = sub_with_tags(4, 0, 4);

            let grandparent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[2].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_gp.transaction],
                ),
                &Sequential,
            )
            .await;
            let gp_commit = test_commitment(grandparent.digest());
            let gp_r = sign_empty_notarization(&fix, 1, 0, gp_commit);

            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), gp_commit),
                    },
                    Height::new(2),
                    Some(gp_r),
                    vec![sub_parent.transaction],
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 2, 1, parent_commit);

            // (a) Partial prefix [sub_prefix], then late admissions [sub_gp, sub_late1, sub_late2].
            // sub_gp is accepted in the unexecuted grandparent, so top-up must keep it out.
            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            pool.insert(sub_parent.clone());
            pool.insert(sub_prefix.clone());
            let notarizations = NotarizationCache::new();
            let built = BuiltColumns::new();
            let leader_reports = LeaderReports::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 25,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: built.clone(),
                leader_reports: leader_reports.clone(),
                block_digests: BlockDigests::new(),
            });

            // Prefix entry fails own check, and second late entry fails own check: combined report
            // must reject positions 0 and 2 and accept position 1.
            *checker.verdicts.lock() = Some(vec![false]);
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(2), parent_commit),
            };
            assert!(matches!(
                app.prepare(
                    (context.child("prep_topup"), ctx2.clone()),
                    from_iter([parent.clone(), grandparent.clone()]),
                    (),
                )
                .await,
                Handoff::Wait
            ));

            pool.insert(sub_gp.clone());
            pool.insert(sub_late1.clone());
            pool.insert(sub_late2.clone());
            *checker.verdicts.lock() = Some(vec![true, false]);
            notarizations.insert(parent_r.clone());

            let blk = app
                .propose(
                    (context.child("prop_topup"), ctx2.clone()),
                    from_iter([parent.clone(), grandparent.clone()]),
                    (),
                )
                .await
                .unwrap();
            assert!(!blk.inner().transactions().contains(&sub_gp.transaction));
            assert_eq!(app.prepare_stats(), (1, 1));
            assert_eq!(*checker.checked_counts.lock(), vec![1, 2]);
            assert_eq!(
                blk.inner().transactions(),
                &[
                    sub_prefix.transaction,
                    sub_late1.transaction,
                    sub_late2.transaction
                ]
            );
            assert_eq!(
                leader_reports.get(ctx2.round, &blk.digest()),
                Some(Report::new(&[false, true, false]))
            );

            // Verify every validator's extended column carries the exact tags of all 3 transfers.
            let encoded_cols = built.get_encoded(&blk.digest()).unwrap();
            assert_eq!(encoded_cols.len(), 6);
            let subs_order = [&sub_prefix, &sub_late1, &sub_late2];
            for (v, (_, raw)) in encoded_cols.iter().enumerate() {
                let mut cur = Copying(raw.as_ref());
                let ColumnMessage::Full(col) =
                    ColumnMessage::read_cfg(&mut cur, &(25, 16)).unwrap()
                else {
                    panic!("get_encoded must return ColumnMessage::Full");
                };
                assert_eq!(col.tags.len(), 3);
                for (i, sub) in subs_order.iter().enumerate() {
                    assert_eq!(col.tags.get(i), sub.tags.get(v));
                }
            }

            // (b) Empty pool at prepare time, then parent's tx and sub_late1 admitted before
            // propose: propose must include sub_late1 and still exclude sub_parent.
            let pool_empty = SharedPool::new(16, 64);
            let notarizations_empty = NotarizationCache::new();
            let mut app_empty = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 25,
                pool: pool_empty.clone(),
                checker: GateChecker::new(),
                notarizations: notarizations_empty.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            assert!(matches!(
                app_empty
                    .prepare(
                        (context.child("prep_empty"), ctx2.clone()),
                        from_iter([parent.clone(), grandparent.clone()]),
                        (),
                    )
                    .await,
                Handoff::Wait
            ));
            pool_empty.insert(sub_gp);
            pool_empty.insert(sub_parent.clone());
            pool_empty.insert(sub_late1.clone());
            notarizations_empty.insert(parent_r);
            let blk_empty = app_empty
                .propose(
                    (context.child("prop_empty"), ctx2),
                    from_iter([parent, grandparent]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(blk_empty.inner().transactions(), &[sub_late1.transaction]);
        });
    }

    #[test]
    fn prepare_dropped_on_removal_only_when_walk_hit_step_bound() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_STALE", 6);

        deterministic::Runner::seeded(109).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let sub_1 = make_test_submission(1, 0, 0);
            let sub_2 = make_test_submission(2, 0, 0);
            let sub_3 = make_test_submission(3, 0, 0);

            // (a) Deep execution lag past MAX_ANCESTRY_WALK_STEPS: height 1 holds sub_1 beyond
            // the step bound, so prepare selects sub_1. When height 1 executes between prepare
            // and propose, removal_epoch changes on a bounded walk and forces a cold rebuild.
            let chain_len = (MAX_ANCESTRY_WALK_STEPS + 2) as u64;
            let mut chain_blocks: Vec<Digested<Block>> = Vec::new();
            let mut prev_view = View::zero();
            let mut prev_commit = test_commitment(genesis.digest());
            let mut prev_r: Option<BlockNotarization> = None;
            for h in 1..=chain_len {
                let txs = if h == 1 {
                    vec![sub_1.transaction]
                } else {
                    Vec::new()
                };
                let blk = Digested::compute(
                    Block::new(
                        SimplexContext {
                            round: Round::new(Epoch::zero(), View::new(h)),
                            leader: fix.participants[1].clone(),
                            parent: (prev_view, prev_commit),
                        },
                        Height::new(h),
                        prev_r.clone(),
                        txs,
                    ),
                    &Sequential,
                )
                .await;
                let commit = test_commitment(blk.digest());
                prev_r = Some(sign_empty_notarization(&fix, h, h - 1, commit));
                prev_view = View::new(h);
                prev_commit = commit;
                chain_blocks.push(blk);
            }
            let parent_commit = prev_commit;
            let parent_r = prev_r.unwrap();
            let ancestry_vec: Vec<Digested<Block>> = chain_blocks.into_iter().rev().collect();

            let checker = GateChecker::new();
            let pool = SharedPool::new(16, 64);
            pool.insert(sub_1.clone());
            pool.insert(sub_2.clone());
            let notarizations = NotarizationCache::new();
            let mut app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool.clone(),
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            let ctx_deep = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(chain_len + 1)),
                leader: fix.participants[0].clone(),
                parent: (View::new(chain_len), parent_commit),
            };
            assert!(matches!(
                app.prepare(
                    (context.child("prep_stale"), ctx_deep.clone()),
                    from_iter(ancestry_vec.clone()),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            assert_eq!(app.prepare_stats(), (1, 0));

            pool.on_executed(Height::new(1), [sub_1.transaction.digest()]);
            notarizations.insert(parent_r);

            let blk = app
                .propose(
                    (context.child("prop_stale"), ctx_deep),
                    from_iter(ancestry_vec),
                    (),
                )
                .await
                .unwrap();
            // Bounded walk + removal_epoch change dropped the prefix and rebuilt without sub_1.
            assert_eq!(app.prepare_stats(), (1, 0));
            assert_eq!(checker.calls.load(Ordering::SeqCst), 2);
            assert_eq!(blk.inner().transactions(), &[sub_2.transaction]);

            // (b) Unbounded walk (reached executed floor): executing an older ancestor between
            // prepare and propose must keep the prefix because prepare already excluded it.
            let gp = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[2].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    vec![sub_1.transaction],
                ),
                &Sequential,
            )
            .await;
            let gp_commit = test_commitment(gp.digest());
            let gp_r = sign_empty_notarization(&fix, 1, 0, gp_commit);
            let p2 = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[1].clone(),
                        parent: (View::new(1), gp_commit),
                    },
                    Height::new(2),
                    Some(gp_r),
                    vec![sub_2.transaction],
                ),
                &Sequential,
            )
            .await;
            let p2_commit = test_commitment(p2.digest());
            let p2_r = sign_empty_notarization(&fix, 2, 1, p2_commit);

            let checker2 = GateChecker::new();
            let pool2 = SharedPool::new(16, 64);
            pool2.insert(sub_1.clone());
            pool2.insert(sub_2.clone());
            pool2.insert(sub_3.clone());
            let notarizations2 = NotarizationCache::new();
            let mut app2 = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: pool2.clone(),
                checker: checker2.clone(),
                notarizations: notarizations2.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            let ctx_unbounded = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(2), p2_commit),
            };
            assert!(matches!(
                app2.prepare(
                    (context.child("prep_unbounded"), ctx_unbounded.clone()),
                    from_iter([p2.clone(), gp.clone()]),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            // Execute grandparent between prepare and propose, bumping removal_epoch.
            let rem_before = pool2.removal_epoch();
            pool2.on_executed(Height::new(1), [sub_1.transaction.digest()]);
            assert!(pool2.removal_epoch() > rem_before);
            notarizations2.insert(p2_r);

            let blk2 = app2
                .propose(
                    (context.child("prop_unbounded"), ctx_unbounded),
                    from_iter([p2, gp]),
                    (),
                )
                .await
                .unwrap();
            assert_eq!(app2.prepare_stats(), (1, 1));
            assert_eq!(checker2.calls.load(Ordering::SeqCst), 1);
            assert_eq!(blk2.inner().transactions(), &[sub_3.transaction]);
            assert!(!blk2.inner().transactions().contains(&sub_1.transaction));
        });
    }

    #[test]
    fn prepare_slow_build_finishes_before_propose_without_duplicate_work() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_PREP_TIMING", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();

        deterministic::Runner::seeded(110).start(move |context| async move {
            let slow_delay = Duration::from_millis(200);
            let checker = SlowChecker {
                clock: Arc::new(context.child("slow_chk")),
                delay: slow_delay,
                calls: Arc::new(AtomicUsize::new(0)),
            };
            let pool = SharedPool::new(16, 64);
            let sub = make_test_submission(1, 0, 0);
            pool.insert(sub.clone());

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 1, 0, parent_commit);

            let notarizations = NotarizationCache::new();
            let app = Application::new(Config {
                me: fix.participants[0].clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool,
                checker: checker.clone(),
                notarizations: notarizations.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });

            // Case 1: parent notarizes/certifies at t = 50 ms while slow prepare (200 ms) is
            // running. Prepare finishes at t = 200 ms, propose immediately reuses it at
            // max(cert, build) = 200 ms, and never starts a second build (calls == 1).
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), parent_commit),
            };
            let t0 = context.current();
            let mut app_prep = app.clone();
            let ctx_prep = ctx2.clone();
            let parent_prep = parent.clone();
            let prep_h = context.child("prep_slow").spawn(move |c| async move {
                app_prep
                    .prepare((c, ctx_prep), from_iter([parent_prep]), ())
                    .await
            });

            let r_early = Duration::from_millis(50);
            context.sleep(r_early).await;
            notarizations.insert(parent_r.clone());
            assert!(matches!(prep_h.await.unwrap(), Handoff::Wait));
            let t_wait = context.current().duration_since(t0).unwrap();
            let slack = Duration::from_millis(10);
            assert!(
                t_wait >= slow_delay && t_wait <= slow_delay + slack,
                "prepare must complete its build before returning Wait (took {t_wait:?})"
            );

            let mut app_prop = app.clone();
            let blk = app_prop
                .propose(
                    (context.child("prop_slow"), ctx2),
                    from_iter([parent.clone()]),
                    (),
                )
                .await
                .unwrap();
            let t_done = context.current().duration_since(t0).unwrap();
            assert!(
                t_done <= slow_delay + slack,
                "propose must reuse completed prefix at max(cert, build) without a cold build (took {t_done:?})"
            );
            assert_eq!(checker.calls.load(Ordering::SeqCst), 1);
            assert_eq!(app.prepare_stats(), (1, 1));
            assert_eq!(blk.inner().transactions(), &[sub.transaction]);

            // Case 2: parent notarizes at t = 250 ms (after the 200 ms build finishes).
            // Propose resolves as soon as R arrives at max(cert, build) = 250 ms with 1 check.
            let notarizations2 = NotarizationCache::new();
            let checker2 = SlowChecker {
                clock: Arc::new(context.child("slow_chk2")),
                delay: slow_delay,
                calls: Arc::new(AtomicUsize::new(0)),
            };
            let mut app2 = Application::new(Config {
                me: fix.participants[0].clone(),
                participants: fix.participants.clone().try_into().unwrap(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 64,
                pool: app.pool.clone(),
                checker: checker2.clone(),
                notarizations: notarizations2.clone(),
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            });
            let ctx3 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(3)),
                leader: fix.participants[0].clone(),
                parent: (View::new(1), parent_commit),
            };
            let t1 = context.current();
            assert!(matches!(
                app2.prepare(
                    (context.child("prep_slow2"), ctx3.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await,
                Handoff::Wait
            ));
            let r_late = Duration::from_millis(250);
            let notarizations2_bg = notarizations2.clone();
            context.child("late_r").spawn(move |c| async move {
                c.sleep(r_late - slow_delay).await;
                notarizations2_bg.insert(parent_r);
            });
            let blk2 = app2
                .propose(
                    (context.child("prop_slow2"), ctx3),
                    from_iter([parent]),
                    (),
                )
                .await
                .unwrap();
            let t_done2 = context.current().duration_since(t1).unwrap();
            assert!(
                t_done2 >= r_late && t_done2 <= r_late + slack,
                "propose must return when R arrives at max(cert, build) (took {t_done2:?})"
            );
            assert_eq!(checker2.calls.load(Ordering::SeqCst), 1);
            assert_eq!(app2.prepare_stats(), (1, 1));
            assert_eq!(blk2.inner().transactions(), &[sub.transaction]);
        });
    }

    #[test]
    fn filter_topup_candidates_rejects_older_ancestor_accepted_parent_and_prefix() {
        let d_older = Sha256Digest::from([1u8; 32]);
        let d_prefix = Sha256Digest::from([2u8; 32]);
        let d_parent_ok = Sha256Digest::from([3u8; 32]);
        let d_parent_dup = Sha256Digest::from([4u8; 32]);
        let d_parent_rej = Sha256Digest::from([5u8; 32]);
        let d_fresh = Sha256Digest::from([6u8; 32]);

        // With rejecting parent R: d_parent_dup is accepted at pos 0 and rejected at pos 1,
        // so it must be excluded, while d_parent_rej is rejected only and stays eligible.
        let mut cands: HashSet<Sha256Digest, RandomState> =
            HashSet::with_hasher(RandomState::new());
        for d in [
            d_older,
            d_prefix,
            d_parent_ok,
            d_parent_dup,
            d_parent_rej,
            d_fresh,
        ] {
            cands.insert(d);
        }
        let older_arc = Arc::new(vec![d_older]);
        filter_topup_candidates(
            &mut cands,
            std::slice::from_ref(&older_arc),
            &[d_parent_dup, d_parent_dup, d_parent_ok, d_parent_rej],
            Some(&[true, false, true, false]),
            &[d_prefix],
            &Sequential,
        );
        assert!(!cands.contains(&d_older));
        assert!(!cands.contains(&d_prefix));
        assert!(!cands.contains(&d_parent_ok));
        assert!(!cands.contains(&d_parent_dup));
        assert!(cands.contains(&d_parent_rej));
        assert!(cands.contains(&d_fresh));

        // With all-yes parent R (statuses = None): every parent digest is excluded.
        let mut cands_all_yes: HashSet<Sha256Digest, RandomState> =
            HashSet::with_hasher(RandomState::new());
        for d in [d_older, d_prefix, d_parent_rej, d_fresh] {
            cands_all_yes.insert(d);
        }
        filter_topup_candidates(
            &mut cands_all_yes,
            std::slice::from_ref(&older_arc),
            &[d_parent_rej],
            None,
            &[d_prefix],
            &Sequential,
        );
        assert_eq!(cands_all_yes.len(), 1);
        assert!(cands_all_yes.contains(&d_fresh));

        // Parallel 2-thread Rayon pass over several thousand digests so Rayon splits slices and
        // invokes the fold reduce closures on older, prefix, and status-filtered parent scans.
        let parallel = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(2)),
        )
        .unwrap();
        let make_d = |tag: u8, idx: u32| -> Sha256Digest {
            let mut raw = [0u8; 32];
            raw[0] = tag;
            raw[1..5].copy_from_slice(&idx.to_le_bytes());
            Sha256Digest::from(raw)
        };
        let older_large = Arc::new((0..4096u32).map(|i| make_d(1, i)).collect());
        let prefix_large: Vec<Sha256Digest> = (0..4096u32).map(|i| make_d(2, i)).collect();
        let parent_large: Vec<Sha256Digest> = (0..4096u32).map(|i| make_d(3, i)).collect();
        let parent_statuses: Vec<bool> = (0..4096u32).map(|i| i % 2 == 0).collect();

        let mut par_cands: HashSet<Sha256Digest, RandomState> =
            HashSet::with_hasher(RandomState::new());
        let mut expected_kept: HashSet<Sha256Digest, RandomState> =
            HashSet::with_hasher(RandomState::new());
        for i in (0..4096u32).step_by(17) {
            par_cands.insert(make_d(1, i));
            par_cands.insert(make_d(2, i));
            let pd = make_d(3, i);
            par_cands.insert(pd);
            if i % 2 == 1 {
                expected_kept.insert(pd);
            }
            let fresh = make_d(4, i);
            par_cands.insert(fresh);
            expected_kept.insert(fresh);
        }
        filter_topup_candidates(
            &mut par_cands,
            std::slice::from_ref(&older_large),
            &parent_large,
            Some(&parent_statuses),
            &prefix_large,
            &parallel,
        );
        assert_eq!(par_cands, expected_kept);
    }

    #[test]
    fn transpose_columns_with_tiled_matches_column_iter() {
        let parallel = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(2)),
        )
        .unwrap();
        let n_participants = 17usize;
        let key = crate::tag::TagKey::new([0x5au8; 32]);
        for (tag_bits, count) in [(13u32, 2100usize), (25, 2048), (25, 2500), (64, 1025)] {
            let mut submissions = Vec::with_capacity(count);
            for i in 0..count {
                let acct = Account::from_bytes([(i & 0xff) as u8; 32]);
                let tx = Transaction {
                    account: acct,
                    epoch: Epoch::zero(),
                    nonce: i as u64,
                    to: acct,
                    amount: 1,
                };
                let digest = tx.digest();
                let mut tags = Tags::new(tag_bits);
                for v in 0..n_participants {
                    let tag = key.tag(
                        crate::tag::Binding::Proposer,
                        Epoch::zero(),
                        Participant::new(v as u32),
                        &digest,
                        tag_bits,
                    );
                    tags.push(&tag);
                }
                submissions.push((
                    digest,
                    Arc::new(Submission {
                        transaction: tx,
                        tags,
                    }),
                ));
            }
            let got = transpose_columns_with(tag_bits, n_participants, &submissions, &parallel);
            assert_eq!(got.len(), n_participants);
            let sub_tags: Vec<&Tags> = submissions.iter().map(|(_, s)| &s.tags).collect();
            for (v, col) in got.iter().enumerate() {
                let expected =
                    Tags::from_column_iter(tag_bits, v, sub_tags.len(), sub_tags.iter().copied());
                assert_eq!(
                    *col, expected,
                    "mismatch for tag_bits={tag_bits} count={count} col={v}"
                );
            }
        }

        // Mixed uniform first tile (0..1024) and non-uniform second tile (row 1200 short by 2).
        let tag_bits = 25u32;
        let count = 1500usize;
        let mut mixed = Vec::with_capacity(count);
        for i in 0..count {
            let acct = Account::from_bytes([(i & 0xff) as u8; 32]);
            let tx = Transaction {
                account: acct,
                epoch: Epoch::zero(),
                nonce: i as u64,
                to: acct,
                amount: 1,
            };
            let digest = tx.digest();
            let row_len = if i == 1200 {
                n_participants - 2
            } else {
                n_participants
            };
            let mut tags = Tags::new(tag_bits);
            for v in 0..row_len {
                let tag = key.tag(
                    crate::tag::Binding::Proposer,
                    Epoch::zero(),
                    Participant::new(v as u32),
                    &digest,
                    tag_bits,
                );
                tags.push(&tag);
            }
            mixed.push((
                digest,
                Arc::new(Submission {
                    transaction: tx,
                    tags,
                }),
            ));
        }
        let got_mixed = transpose_columns_with(tag_bits, n_participants, &mixed, &parallel);
        let mixed_tags: Vec<&Tags> = mixed.iter().map(|(_, s)| &s.tags).collect();
        for (v, col) in got_mixed.iter().enumerate() {
            let expected =
                Tags::from_column_iter(tag_bits, v, mixed_tags.len(), mixed_tags.iter().copied());
            assert_eq!(*col, expected, "mixed-tile mismatch for col={v}");
        }
    }

    #[test]
    fn check_column_populates_block_digests_reused_by_foreign_ancestor() {
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_BD_TEST", 6);
        deterministic::Runner::seeded(509).start(move |context| async move {
            let (checker, checker_mb) = Checker::init(
                context.child("chk"),
                CheckerConfig {
                    partition_prefix: "blk_digests".into(),
                    binding: Binding::Proposer,
                    tag_bits: 64,
                    page_cache: CacheRef::new(NZU16!(1024), NZUsize!(16)),
                    write_buffer: NZUsize!(4096),
                    replay_buffer: NZUsize!(4096),
                    mailbox_size: NZUsize!(64),
                },
            )
            .await;
            let _chk_h = checker.start();
            let alice = Account::from_bytes([0x11; 32]);
            let bob = Account::from_bytes([0x22; 32]);
            let k0 = checker_mb.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let proposer = Participant::new(0);
            let tx0 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 0,
                to: bob,
                amount: 10,
            };
            let tx1 = Transaction {
                account: alice,
                epoch: Epoch::zero(),
                nonce: 1,
                to: bob,
                amount: 20,
            };
            let d0 = tx0.digest();
            let d1 = tx1.digest();
            let mut tags = Tags::new(64);
            tags.push(&k0.tag(Binding::Proposer, Epoch::zero(), proposer, &d0, 64));
            tags.push(&k0.tag(Binding::Proposer, Epoch::zero(), proposer, &d1, 64));

            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let round = Round::new(Epoch::zero(), View::new(1));
            let ctx = SimplexContext {
                round,
                leader: fix.participants[0].clone(),
                parent: (View::zero(), test_commitment(genesis.digest())),
            };
            let blk = Digested::compute(
                Block::new(ctx, Height::new(1), None, vec![tx0, tx1]),
                &Sequential,
            )
            .await;
            let commit = test_commitment(blk.digest());
            let cache = BlockDigests::new();
            assert!(cache.get(&blk.digest()).is_none());
            assert!(
                check_column_and_record_report(
                    &fix.schemes[1],
                    &checker_mb,
                    64,
                    round,
                    commit,
                    proposer,
                    blk.inner(),
                    &tags,
                    &cache,
                    &Sequential,
                )
                .await
            );
            let cached = cache
                .get(&blk.digest())
                .expect("vote-gate column check must populate BlockDigests");
            assert_eq!(cached.as_slice(), &[d0, d1]);

            let make_r = |r_round: Round, report: Report| {
                let proposal = Proposal {
                    round: r_round,
                    parent: View::zero(),
                    payload: commit,
                };
                let subject = Subject::Notarize {
                    proposal: &proposal,
                };
                let mut atts = Vec::new();
                for s in &fix.schemes {
                    s.reports()
                        .insert(proposal.round, proposal.payload.as_ref(), report.clone());
                    atts.push(s.sign(subject).unwrap());
                }
                let cert = fix
                    .verifier
                    .assemble(non_empty![@atts], &Sequential)
                    .unwrap();
                Notarization {
                    proposal,
                    certificate: cert,
                }
            };

            // Foreign ancestor exclusion reuses the cached Arc directly on an all-yes R.
            let r_all_yes = make_r(Round::new(Epoch::zero(), View::new(2)), Report::empty());
            let mut excluded = Vec::new();
            record_excluded_ancestor_with(
                &fix.participants[1],
                6,
                &cache,
                &blk,
                Some(&r_all_yes),
                &Sequential,
                &mut excluded,
            );
            assert_eq!(excluded.len(), 1);
            assert!(Arc::ptr_eq(&excluded[0], &cached));

            // Foreign ancestor with a rejection filters the cached slice without re-hashing.
            let r_rej0 = make_r(
                Round::new(Epoch::zero(), View::new(3)),
                Report::new(&[false, true]),
            );
            let mut excluded_rej = Vec::new();
            record_excluded_ancestor_with(
                &fix.participants[1],
                6,
                &cache,
                &blk,
                Some(&r_rej0),
                &Sequential,
                &mut excluded_rej,
            );
            assert_eq!(excluded_rej.len(), 1);
            assert_eq!(excluded_rej[0].as_slice(), &[d1]);
        });
    }

    #[test]
    fn block_digests_evicts_oldest_past_capacity_and_records_block() {
        let cache = BlockDigests::new();
        let keys: Vec<Sha256Digest> = (0..(BLOCK_DIGESTS_CAPACITY + 3))
            .map(|i| Sha256Digest::from([i as u8 + 1; 32]))
            .collect();
        for (i, &k) in keys.iter().take(BLOCK_DIGESTS_CAPACITY).enumerate() {
            cache.insert(k, Arc::new(vec![Sha256Digest::from([i as u8; 32])]));
        }
        // Duplicate insert for an already-present key does not evict or reorder.
        cache.insert(keys[0], Arc::new(vec![Sha256Digest::from([0xff; 32])]));
        assert_eq!(
            cache.get(&keys[0]).unwrap().as_slice(),
            &[Sha256Digest::from([0u8; 32])]
        );
        for &k in &keys[..BLOCK_DIGESTS_CAPACITY] {
            assert!(cache.get(&k).is_some());
        }

        // Inserting 3 more entries evicts keys[0], keys[1], keys[2] in strict FIFO order.
        for (offset, &k) in keys[BLOCK_DIGESTS_CAPACITY..].iter().enumerate() {
            cache.insert(
                k,
                Arc::new(vec![Sha256Digest::from([100 + offset as u8; 32])]),
            );
            assert!(cache.get(&keys[offset]).is_none());
            assert!(cache.get(&keys[offset + 1]).is_some());
            assert!(cache.get(&k).is_some());
        }

        // Public record(&Digested<Block>) hashes and caches a non-empty block's transfers and
        // skips empty blocks.
        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_BD_REC_TEST", 6);
        let genesis = futures::executor::block_on(Digested::compute(
            Block::genesis(test_coding_cfg()),
            &Sequential,
        ));
        let rec_cache = BlockDigests::new();
        rec_cache.record(&genesis);
        assert!(rec_cache.get(&genesis.digest()).is_none());

        let tx = Transaction {
            account: Account::from_bytes([0x33; 32]),
            epoch: Epoch::zero(),
            nonce: 7,
            to: Account::from_bytes([0x44; 32]),
            amount: 99,
        };
        let ctx = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(1)),
            leader: fix.participants[0].clone(),
            parent: (View::zero(), test_commitment(genesis.digest())),
        };
        let blk = futures::executor::block_on(Digested::compute(
            Block::new(ctx, Height::new(1), None, vec![tx]),
            &Sequential,
        ));
        rec_cache.record(&blk);
        assert_eq!(
            rec_cache.get(&blk.digest()).unwrap().as_slice(),
            &[tx.digest()]
        );
    }

    #[test]
    fn early_column_sent_on_prepare_topup_dropped_prefix_and_superseded() {
        use commonware_codec::Decode as _;

        type RecordedBatch = (Vec<(ValidatorKey, IoBuf)>, bool);

        #[derive(Clone, Default)]
        struct RecordingEarlySender {
            batches: Arc<Mutex<Vec<RecordedBatch>>>,
        }

        impl ColumnSender for RecordingEarlySender {
            fn send_encoded_columns(
                &self,
                items: &[(ValidatorKey, IoBuf)],
                _me: &ValidatorKey,
                _filter: Option<&Recipients<ValidatorKey>>,
                priority: bool,
            ) {
                self.batches.lock().push((items.to_vec(), priority));
            }
        }

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_APP_EARLY_COL", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let me = fix.participants[0].clone();

        deterministic::Runner::seeded(142).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 1, 0, parent_commit);

            let sub_with_tags = |sender_byte: u8, nonce: u64, seed_byte: u8| -> Submission {
                let mut tags = Tags::new(25);
                for v in 0..6u8 {
                    let key = crate::tag::TagKey::new([seed_byte.wrapping_add(v); 32]);
                    let tag = key.tag(
                        Binding::None,
                        Epoch::zero(),
                        Participant::new(0),
                        &Sha256Digest::from([seed_byte; 32]),
                        25,
                    );
                    tags.push(&tag);
                }
                Submission {
                    transaction: Transaction {
                        account: Account::from_bytes([sender_byte; 32]),
                        epoch: Epoch::zero(),
                        nonce,
                        to: Account::from_bytes([99u8; 32]),
                        amount: 10 + nonce,
                    },
                    tags,
                }
            };

            let early_tx_sender = RecordingEarlySender::default();
            let pool = SharedPool::new(16, 64);
            let notarizations = NotarizationCache::new();
            notarizations.insert(parent_r.clone());
            let built = BuiltColumns::new();
            let mut app = Application::new(Config {
                me: me.clone(),
                participants: participants.clone(),
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 25,
                pool: pool.clone(),
                checker: GateChecker::new(),
                notarizations: notarizations.clone(),
                built: built.clone(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            })
            .with_early_column_sender(early_tx_sender.clone());

            // 1. Empty pool prepare sends no Early frames.
            let r2 = Round::new(Epoch::zero(), View::new(2));
            let ctx2 = SimplexContext {
                round: r2,
                leader: me.clone(),
                parent: (View::new(1), parent_commit),
            };
            let _ = app
                .prepare(
                    (context.child("prep_empty"), ctx2.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await;
            assert!(early_tx_sender.batches.lock().is_empty());

            // 2. Non-empty prepare sends low-priority Early with one shared random EarlyId and
            // exact per-recipient tag columns. A 0%-top-up propose stores high-priority empty-tail
            // Final carrying that same EarlyId, and Plan::Forward builds matching Full.
            let s1 = sub_with_tags(1, 0, 1);
            pool.insert(s1.clone());
            let _ = app
                .prepare(
                    (context.child("prep_hit"), ctx2.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await;
            let (early_items, early_prio) = early_tx_sender.batches.lock().remove(0);
            assert!(!early_prio, "Early columns must use low priority");
            assert_eq!(early_items.len(), 5, "Early frames skip self");

            let blk2 = app
                .propose(
                    (context.child("prop_hit"), ctx2.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await
                .unwrap();
            let (final_items, final_prio) = built.take_propose(&blk2.digest()).unwrap();
            assert!(final_prio, "empty-tail Final must use high priority");
            assert_eq!(final_items.len(), 5);
            let mut id_prep2: Option<EarlyId> = None;
            let mut seen_cols = Vec::with_capacity(5);
            for ((ep, eb), (fp, fb)) in early_items.iter().zip(final_items.iter()) {
                assert_eq!(ep, fp);
                let recip_idx = participants.position(ep).expect("known recipient");
                assert_ne!(recip_idx, 0, "self must not appear in remote Early frames");
                let ColumnMessage::Early(e) =
                    ColumnMessage::decode_cfg(eb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Early");
                };
                let ColumnMessage::Final(f) =
                    ColumnMessage::decode_cfg(fb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Final");
                };
                let expected_id = *id_prep2.get_or_insert(e.id);
                assert_eq!(
                    e.id, expected_id,
                    "all Early frames of a prepare share one id"
                );
                assert_eq!(
                    f.early_id, expected_id,
                    "Final must carry prepare's EarlyId"
                );
                assert_eq!(f.block, blk2.digest());
                assert!(f.tail_tags.is_empty());
                let mut expected_col = Tags::new(25);
                expected_col.push(&s1.tags.get(recip_idx).unwrap());
                assert_eq!(
                    e.tags, expected_col,
                    "recipient {recip_idx} must receive its own tag column"
                );
                seen_cols.push(e.tags);
            }
            for i in 0..seen_cols.len() {
                for j in (i + 1)..seen_cols.len() {
                    assert_ne!(
                        seen_cols[i], seen_cols[j],
                        "test fixture must assign distinct columns per recipient"
                    );
                }
            }
            let id_prep2 = id_prep2.unwrap();

            // Preparing a second time for the exact same (round, parent) and pool content must
            // draw a fresh random EarlyId (catches deriving EarlyId from round, parent, or tags).
            let _ = app
                .prepare(
                    (context.child("prep_hit_repeat"), ctx2),
                    from_iter([parent.clone()]),
                    (),
                )
                .await;
            let (early_repeat, _) = early_tx_sender.batches.lock().remove(0);
            assert_eq!(early_repeat.len(), 5);
            let mut id_prep2_repeat: Option<EarlyId> = None;
            for (_, eb) in &early_repeat {
                let ColumnMessage::Early(e) =
                    ColumnMessage::decode_cfg(eb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Early");
                };
                let expected = *id_prep2_repeat.get_or_insert(e.id);
                assert_eq!(e.id, expected);
            }
            assert_ne!(
                id_prep2_repeat.unwrap(),
                id_prep2,
                "same (round, parent) and pool prepare must draw a fresh random EarlyId"
            );

            let fwd = built
                .forward_columns(
                    &blk2.digest(),
                    &Recipients::One(fix.participants[2].clone()),
                    &me,
                )
                .unwrap();
            assert_eq!(fwd.len(), 1);
            assert!(matches!(
                ColumnMessage::decode_cfg(fwd[0].1.clone(), &(25, 16)).unwrap(),
                ColumnMessage::Full(ref c) if c.block == blk2.digest() && c.tags.len() == 1
            ));

            // 3. Top-up propose draws a fresh EarlyId and produces low-priority Final with
            // per-recipient tail tags matching Full.
            let r3 = Round::new(Epoch::zero(), View::new(3));
            let ctx3 = SimplexContext {
                round: r3,
                leader: me.clone(),
                parent: (View::new(1), parent_commit),
            };
            let _ = app
                .prepare(
                    (context.child("prep_topup"), ctx3.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await;
            let (early3, _) = early_tx_sender.batches.lock().remove(0);
            let s2 = sub_with_tags(2, 0, 2);
            pool.insert(s2.clone());
            let blk3 = app
                .propose(
                    (context.child("prop_topup"), ctx3),
                    from_iter([parent.clone()]),
                    (),
                )
                .await
                .unwrap();
            let (final3, final3_prio) = built.take_propose(&blk3.digest()).unwrap();
            assert!(!final3_prio, "top-up Final with tail must use low priority");
            let full3 = built.get_encoded(&blk3.digest()).unwrap();
            let mut id_prep3: Option<EarlyId> = None;
            for (((ep, eb), (_, fb)), (_, fullb)) in early3
                .iter()
                .zip(final3.iter())
                .zip(full3.iter().filter(|(p, _)| p != &me))
            {
                let recip_idx = participants.position(ep).expect("known recipient");
                let ColumnMessage::Early(e) =
                    ColumnMessage::decode_cfg(eb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Early");
                };
                let ColumnMessage::Final(f) =
                    ColumnMessage::decode_cfg(fb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Final");
                };
                let ColumnMessage::Full(full) =
                    ColumnMessage::decode_cfg(fullb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Full");
                };
                let expected_id = *id_prep3.get_or_insert(e.id);
                assert_eq!(e.id, expected_id);
                assert_eq!(f.early_id, expected_id);
                assert_eq!(e.tags.len(), 1);
                assert_eq!(f.tail_tags.len(), 1);
                let mut exp_early = Tags::new(25);
                exp_early.push(&s1.tags.get(recip_idx).unwrap());
                let mut exp_tail = Tags::new(25);
                exp_tail.push(&s2.tags.get(recip_idx).unwrap());
                assert_eq!(e.tags, exp_early);
                assert_eq!(f.tail_tags, exp_tail);
                let mut combined = e.tags;
                combined.extend_from_tags(&f.tail_tags);
                assert_eq!(
                    combined, full.tags,
                    "peer {ep:?} Early+Final must equal Full"
                );
            }
            let id_prep3 = id_prep3.unwrap();
            assert_ne!(
                id_prep3, id_prep2,
                "distinct prepares must draw distinct EarlyIds"
            );

            // Forward resend after take_propose reconstructs Full from propose_frames tail bytes.
            let fwd3 = built
                .forward_columns(
                    &blk3.digest(),
                    &Recipients::One(fix.participants[3].clone()),
                    &me,
                )
                .unwrap();
            assert_eq!(fwd3.len(), 1);
            let ColumnMessage::Full(fwd_col) =
                ColumnMessage::decode_cfg(fwd3[0].1.clone(), &(25, 16)).unwrap()
            else {
                panic!("expected Full from forward_columns");
            };
            let ColumnMessage::Full(exp_col) =
                ColumnMessage::decode_cfg(full3[3].1.clone(), &(25, 16)).unwrap()
            else {
                panic!("expected Full from get_encoded");
            };
            assert_eq!(fwd_col, exp_col);

            // 3b. Parent switch prepare draws yet another fresh EarlyId with matching recipient
            // columns across all remote peers.
            let parent2 = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(2)),
                        leader: fix.participants[2].clone(),
                        parent: (View::new(1), parent_commit),
                    },
                    Height::new(2),
                    Some(parent_r.clone()),
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let parent2_commit = test_commitment(parent2.digest());
            let parent2_r = sign_empty_notarization(&fix, 2, 0, parent2_commit);
            notarizations.insert(parent2_r);
            let ctx_p2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(4)),
                leader: me.clone(),
                parent: (View::new(2), parent2_commit),
            };
            let _ = app
                .prepare(
                    (context.child("prep_parent_switch"), ctx_p2),
                    from_iter([parent2, parent.clone()]),
                    (),
                )
                .await;
            let (early_p2, early_p2_prio) = early_tx_sender.batches.lock().remove(0);
            assert!(!early_p2_prio);
            assert_eq!(early_p2.len(), 5);
            let mut id_p2: Option<EarlyId> = None;
            for (ep, eb) in &early_p2 {
                let recip_idx = participants.position(ep).expect("known recipient");
                let ColumnMessage::Early(e) =
                    ColumnMessage::decode_cfg(eb.clone(), &(25, 16)).unwrap()
                else {
                    panic!("expected Early");
                };
                let expected_id = *id_p2.get_or_insert(e.id);
                assert_eq!(e.id, expected_id);
                let mut exp_col = Tags::new(25);
                exp_col.push(&s1.tags.get(recip_idx).unwrap());
                exp_col.push(&s2.tags.get(recip_idx).unwrap());
                assert_eq!(e.tags, exp_col);
            }
            let id_p2 = id_p2.unwrap();
            assert_ne!(id_p2, id_prep2);
            assert_ne!(id_p2, id_prep3);

            // 4. Dropped prefix (cold propose for different round) stores low-priority Full.
            let r4 = Round::new(Epoch::zero(), View::new(5));
            let ctx4 = SimplexContext {
                round: r4,
                leader: me.clone(),
                parent: (View::new(1), parent_commit),
            };
            let blk4 = app
                .propose(
                    (context.child("prop_cold"), ctx4),
                    from_iter([parent.clone()]),
                    (),
                )
                .await
                .unwrap();
            let (cold_items, cold_prio) = built.take_propose(&blk4.digest()).unwrap();
            assert!(!cold_prio, "cold Full must use low priority");
            for (_, buf) in cold_items.iter() {
                assert!(matches!(
                    ColumnMessage::decode_cfg(buf.clone(), &(25, 16)).unwrap(),
                    ColumnMessage::Full(_)
                ));
            }

            // 5. Superseded prepare sends no Early frames once superseded.
            let checker_slow = GateChecker::new();
            let (entered_rx, release_tx) = checker_slow.arm_pause();
            let early_sup = RecordingEarlySender::default();
            let app_sup = Application::new(Config {
                me: me.clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 25,
                pool,
                checker: checker_slow,
                notarizations,
                built,
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            })
            .with_early_column_sender(early_sup.clone());
            let r5 = Round::new(Epoch::zero(), View::new(6));
            let ctx5 = SimplexContext {
                round: r5,
                leader: me,
                parent: (View::new(1), parent_commit),
            };
            let mut app_a = app_sup.clone();
            let app_b = app_sup;
            let h_a = context.child("sup_a").spawn(move |ctx| async move {
                let _ = app_a.prepare((ctx, ctx5), from_iter([parent]), ()).await;
            });
            let _ = entered_rx.await;
            // Calling take on a different key supersedes the in-flight prepare.
            let _ = app_b.prepared.take((r4, View::new(1), parent_commit));
            release_tx.send_lossy(());
            let _ = h_a.await;
            assert!(
                early_sup.batches.lock().is_empty(),
                "superseded prepare must not send Early columns"
            );
        });
    }

    #[test]
    fn per_column_passes_supply_byte_work_multipliers() {
        #[derive(Clone, Debug, Default)]
        struct RecordingStrategy {
            calls: Arc<Mutex<Vec<(usize, usize)>>>,
        }

        impl Strategy for RecordingStrategy {
            fn spawn<F, T>(
                &self,
                _len: usize,
                f: F,
            ) -> impl core::future::Future<Output = T> + Send + 'static + use<F, T>
            where
                F: FnOnce(Self) -> T + Send + 'static,
                T: Send + 'static,
            {
                let res = f(self.clone());
                async move { res }
            }

            fn run<R, SEQ, PAR>(&self, len: usize, serial: SEQ, parallel: PAR) -> R
            where
                R: Send,
                SEQ: FnOnce() -> R + Send,
                PAR: FnOnce() -> R + Send,
            {
                Sequential.run(len, serial, parallel)
            }

            fn try_run<R, E, SEQ, PAR>(
                &self,
                len: usize,
                serial: SEQ,
                parallel: PAR,
            ) -> Result<R, E>
            where
                R: Send,
                E: Send,
                SEQ: FnOnce() -> Result<R, E> + Send,
                PAR: FnOnce() -> Result<R, E> + Send,
            {
                Sequential.try_run(len, serial, parallel)
            }

            fn fold_init<I, INIT, T, R, ID, F, RD>(
                &self,
                iter: I,
                init: INIT,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> R
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                R: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, &mut T, I::Item) -> R + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                Sequential.fold_init(iter, init, identity, fold_op, reduce_op)
            }

            fn try_fold<I, R, E, ID, F, RD>(
                &self,
                iter: I,
                identity: ID,
                fold_op: F,
                reduce_op: RD,
            ) -> Result<R, E>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                R: Send,
                E: Send,
                ID: Fn() -> R + Send + Sync,
                F: Fn(R, I::Item) -> Result<R, E> + Send + Sync,
                RD: Fn(R, R) -> R + Send + Sync,
            {
                Sequential.try_fold(iter, identity, fold_op, reduce_op)
            }

            fn map_init_collect_vec_with_multiplier<I, INIT, T, F, R>(
                &self,
                iter: I,
                multiplier: usize,
                init: INIT,
                map_op: F,
            ) -> Vec<R>
            where
                I: IntoIterator<IntoIter: Send, Item: Send> + Send,
                INIT: Fn() -> T + Send + Sync,
                T: Send,
                F: Fn(&mut T, I::Item) -> R + Send + Sync,
                R: Send,
            {
                let items: Vec<I::Item> = iter.into_iter().collect();
                self.calls.lock().push((items.len(), multiplier));
                Sequential.map_init_collect_vec(items, init, map_op)
            }

            fn join<A, B, RA, RB>(&self, a: A, b: B) -> (RA, RB)
            where
                A: FnOnce() -> RA + Send,
                B: FnOnce() -> RB + Send,
                RA: Send,
                RB: Send,
            {
                Sequential.join(a, b)
            }

            fn sort_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                Sequential.sort_by(items, compare)
            }

            fn sort_unstable_by<T, C>(&self, items: &mut [T], compare: C)
            where
                T: Send,
                C: Fn(&T, &T) -> std::cmp::Ordering + Send + Sync,
            {
                Sequential.sort_unstable_by(items, compare)
            }
        }

        let mut rng = test_rng();
        let fix = fixture(&mut rng, b"_COMMONWARE_MAC_MULT_TEST", 6);
        let participants: Set<ValidatorKey> = fix.participants.clone().try_into().unwrap();
        let me = fix.participants[0].clone();
        let strategy = RecordingStrategy::default();
        let make_sub = |sender_byte: u8, nonce: u64| -> Submission {
            let mut tags = Tags::new(25);
            for v in 0..6u8 {
                let key = crate::tag::TagKey::new([sender_byte.wrapping_add(v); 32]);
                let tag = key.tag(
                    Binding::None,
                    Epoch::zero(),
                    Participant::new(0),
                    &Sha256Digest::from([nonce as u8; 32]),
                    25,
                );
                tags.push(&tag);
            }
            Submission {
                transaction: Transaction {
                    account: Account::from_bytes([sender_byte; 32]),
                    epoch: Epoch::zero(),
                    nonce,
                    to: Account::from_bytes([99u8; 32]),
                    amount: 1 + nonce,
                },
                tags,
            }
        };

        // 1. transpose_columns_with tile and gather passes (needs > 1 tile for the gather pass).
        let gather_len = TRANSPOSE_TILE_ROWS + 16;
        let subs: Vec<(Sha256Digest, Arc<Submission>)> = (0..gather_len as u64)
            .map(|i| {
                let s = make_sub(1, i);
                (s.transaction.digest(), Arc::new(s))
            })
            .collect();
        let cols = transpose_columns_with(25, 6, &subs, &strategy);
        let row_bytes = Tags::packed_len(25, 6);
        let expected_tile = (gather_len * row_bytes).div_ceil(2);
        let expected_gather = Tags::packed_len(25, gather_len);
        assert_eq!(
            *strategy.calls.lock(),
            vec![(2, expected_tile), (6, expected_gather)]
        );
        strategy.calls.lock().clear();

        // 2. encode_early_columns_with pass.
        let _ = encode_early_columns_with(&participants, 0, [0x42; 16], &cols, &strategy);
        assert_eq!(*strategy.calls.lock(), vec![(6, expected_gather)]);
        strategy.calls.lock().clear();

        // 3. encode_final_columns_with: empty tail passes multiplier 0, and a 4-tx tail passes
        // its packed byte length.
        let _ = encode_final_columns_with(
            &participants,
            0,
            Sha256Digest::from([1u8; 32]),
            [0x42; 16],
            25,
            None,
            &strategy,
        );
        assert_eq!(*strategy.calls.lock(), vec![(6, 0)]);
        strategy.calls.lock().clear();

        let tail_subs: Vec<(Sha256Digest, Arc<Submission>)> = (0..4u64)
            .map(|i| {
                let s = make_sub(2, i);
                (s.transaction.digest(), Arc::new(s))
            })
            .collect();
        let tail_cols = transpose_columns_with(25, 6, &tail_subs, &strategy);
        strategy.calls.lock().clear();
        let expected_4 = Tags::packed_len(25, 4);
        let _ = encode_final_columns_with(
            &participants,
            0,
            Sha256Digest::from([1u8; 32]),
            [0x42; 16],
            25,
            Some(&tail_cols),
            &strategy,
        );
        assert_eq!(*strategy.calls.lock(), vec![(6, expected_4)]);
        strategy.calls.lock().clear();

        // 4. encode_columns_with (cold Full).
        let _ = encode_columns_with(
            &participants,
            Sha256Digest::from([1u8; 32]),
            cols,
            &strategy,
        );
        assert_eq!(*strategy.calls.lock(), vec![(6, expected_gather)]);
        strategy.calls.lock().clear();

        // 5. Top-up Full pairs map in Application::propose without an early sender.
        deterministic::Runner::seeded(143).start(move |context| async move {
            let genesis = Digested::compute(Block::genesis(test_coding_cfg()), &Sequential).await;
            let parent = Digested::compute(
                Block::new(
                    SimplexContext {
                        round: Round::new(Epoch::zero(), View::new(1)),
                        leader: fix.participants[1].clone(),
                        parent: (View::zero(), test_commitment(genesis.digest())),
                    },
                    Height::new(1),
                    None,
                    Vec::new(),
                ),
                &Sequential,
            )
            .await;
            let parent_commit = test_commitment(parent.digest());
            let parent_r = sign_empty_notarization(&fix, 1, 0, parent_commit);
            let notarizations = NotarizationCache::new();
            notarizations.insert(parent_r);
            let pool = SharedPool::new(16, 64);
            for i in 0..3u64 {
                pool.insert(make_sub(10, i));
            }
            let mut app = Application::new(Config {
                me: me.clone(),
                participants,
                scheme: fix.schemes[0].clone(),
                engine_epoch: Epoch::zero(),
                key_epocher: FixedEpocher::new(NZU64!(100)),
                max_transactions: 16,
                tag_bits: 25,
                pool: pool.clone(),
                checker: GateChecker::new(),
                notarizations,
                built: BuiltColumns::new(),
                leader_reports: LeaderReports::new(),
                block_digests: BlockDigests::new(),
            })
            .with_strategy(strategy.clone());

            let ctx2 = SimplexContext {
                round: Round::new(Epoch::zero(), View::new(2)),
                leader: me,
                parent: (View::new(1), parent_commit),
            };
            let _ = app
                .prepare(
                    (context.child("prep_mult"), ctx2.clone()),
                    from_iter([parent.clone()]),
                    (),
                )
                .await;
            strategy.calls.lock().clear();

            for i in 0..2u64 {
                pool.insert(make_sub(20, i));
            }
            let _ = app
                .propose((context.child("prop_mult"), ctx2), from_iter([parent]), ())
                .await
                .unwrap();
            let calls = strategy.calls.lock().clone();
            // Top-up invokes: CompactTxBody::encode_entry_chunks (1 chunk of 2 txs),
            // transpose_columns_with tile pass (1 tile of 2 rows x row_bytes), and the combined
            // 5-tx Full pairs map.
            assert_eq!(
                calls,
                vec![(1, 2), (1, 2 * row_bytes), (6, Tags::packed_len(25, 5)),]
            );
        });
    }

    #[test]
    fn extract_txs_and_entries_matches_serial_reference_across_sizes_and_strategies() {
        let par = commonware_parallel::Rayon::new(
            commonware_parallel::rayon::ThreadPoolBuilder::new(NZUsize!(4)),
        )
        .unwrap();
        let make_sub = |i: u64, short_tags: bool| -> (Sha256Digest, Arc<Submission>) {
            let mut tags = Tags::new(25);
            let tag_count = if short_tags { 1 } else { 4 };
            for v in 0..tag_count {
                let key = crate::tag::TagKey::new([(i as u8).wrapping_add(v); 32]);
                let tag = key.tag(
                    Binding::None,
                    Epoch::new(i % 3),
                    Participant::new(v as u32),
                    &Sha256Digest::from([i as u8; 32]),
                    25,
                );
                tags.push(&tag);
            }
            let sub = Submission {
                transaction: Transaction {
                    account: Account::from_bytes([(i % 19) as u8; 32]),
                    epoch: Epoch::new(i % 3),
                    nonce: i,
                    to: Account::from_bytes([77u8; 32]),
                    amount: 10 + i,
                },
                tags,
            };
            (sub.transaction.digest(), Arc::new(sub))
        };

        for n in [0usize, 1, 255, 256, 600] {
            let subs: Vec<_> = (0..n as u64).map(|i| make_sub(i, i % 11 == 0)).collect();
            let own_idx = 2usize;
            let expected_txs: Vec<Transaction> = subs.iter().map(|(_, s)| s.transaction).collect();
            let expected_entries: Vec<CheckEntry> = subs
                .iter()
                .map(|(d, s)| {
                    (
                        s.transaction.epoch,
                        s.transaction.account,
                        *d,
                        s.tags.get(own_idx).unwrap_or_else(Tag::zero),
                    )
                })
                .collect();
            let expected_digests: Vec<Sha256Digest> = subs.iter().map(|(d, _)| *d).collect();

            let (seq_txs, seq_entries, seq_digests) =
                extract_txs_and_entries(&subs, own_idx, &Sequential);
            let (par_txs, par_entries, par_digests) = extract_txs_and_entries(&subs, own_idx, &par);

            assert_eq!(seq_txs, expected_txs);
            assert_eq!(seq_entries, expected_entries);
            assert_eq!(*seq_digests, expected_digests);
            assert_eq!(par_txs, expected_txs);
            assert_eq!(par_entries, expected_entries);
            assert_eq!(*par_digests, expected_digests);
        }
    }
}
