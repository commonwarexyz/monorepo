//! Durable per-epoch seed, floor, and rejection actor (`Chk`).
//!
//! One actor owns every secret and mutable store touched by MAC tag checks:
//!
//! ```text
//!  epoch window:   T-2 and below |  T-1  |   T   |  T+1  | T+2 and above
//!  seed / key()       refused    | open  | open  | open  |    refused
//!  check_block()         no      |  yes  |  yes  |  yes  |       no
//!  rejections         pruned     | kept  | kept  | kept  |       -
//!                                ^
//!                              floor = T.saturating_sub(1)
//! ```
//!
//! Metadata persists the tip and open epoch seeds atomically. A fixed-size segmented journal
//! stores rejected `(proposer, digest)` pairs in one section per epoch. Any storage error is
//! fatal for the validator and panics.

use crate::{
    tag::{Binding, MAX_TAG_BITS, Tag, TagKey},
    types::Account,
};
use bytes::BufMut;
use commonware_actor::mailbox::{self as actor_mailbox, Policy, Receiver, Sender};
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt as _, Write,
};
use commonware_consensus::types::{Epoch, EpochDelta};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_macros::select_loop;
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{
    ContextCell, Handle, ReadOptions, Spawner, buffer::paged::CacheRef, spawn_cell,
};
use commonware_storage::{
    Context as StorageContext,
    journal::segmented::fixed::{Config as JournalConfig, Journal},
    metadata::{self, Metadata},
};
use commonware_utils::{
    Participant,
    channel::{fallible::OneshotExt as _, oneshot},
    sequence::FixedBytes,
    sync::RwLock,
};
use rand_core::CryptoRng;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    fmt,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tracing::debug;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// One transaction entry `(epoch, account, digest, tag)` passed to [`Mailbox::check_block`].
///
/// Callers must pass a `digest` that commits to both `account` and `epoch` (as
/// [`crate::types::Transaction`]'s `digest` does), because deduplication and rejection records
/// key on `(epoch, digest)` and `(epoch, proposer, digest)` without repeating `account`.
pub type CheckEntry = (Epoch, Account, Sha256Digest, Tag);

const TIP_TAG: u8 = 0x00;
const SEED_TAG: u8 = 0x01;

/// Metadata key for the durable tip epoch.
const fn tip_key() -> FixedBytes<9> {
    FixedBytes::new([TIP_TAG, 0, 0, 0, 0, 0, 0, 0, 0])
}

/// Metadata key for the 32-byte seed of `epoch`.
fn seed_key(epoch: Epoch) -> FixedBytes<9> {
    let mut bytes = [0u8; 9];
    bytes[0] = SEED_TAG;
    bytes[1..].copy_from_slice(&epoch.get().to_be_bytes());
    FixedBytes::new(bytes)
}

/// Extracts the epoch from a seed metadata key, returning `None` for non-seed keys.
fn parse_seed_key(key: &FixedBytes<9>) -> Option<Epoch> {
    if key[0] != SEED_TAG {
        return None;
    }
    let raw: [u8; 8] = key[1..9].try_into().expect("seed key holds 8 epoch bytes");
    Some(Epoch::new(u64::from_be_bytes(raw)))
}

/// Returns the inclusive lower epoch bound `tip - 1` (saturating at 0).
pub(crate) const fn epoch_floor(tip: Epoch) -> Epoch {
    tip.saturating_sub(EpochDelta::new(1))
}

/// Returns `(floor, ceiling)` for the open epoch window around `tip`.
const fn open_window(tip: Epoch) -> (Epoch, Epoch) {
    (epoch_floor(tip), tip.saturating_add(EpochDelta::new(1)))
}

/// Secret 32-byte per-epoch seed used to derive user MAC keys.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Seed([u8; 32]);

/// Immutable snapshot of the open epoch window and its seeds for lock-free parallel reads.
struct OpenSeeds {
    tip: Epoch,
    binding: Binding,
    tag_bits: u32,
    seeds: Vec<(Epoch, Seed)>,
}

impl OpenSeeds {
    fn from_map(
        tip: Epoch,
        seeds: &BTreeMap<Epoch, Seed>,
        binding: Binding,
        tag_bits: u32,
    ) -> Self {
        Self {
            tip,
            binding,
            tag_bits,
            seeds: seeds.iter().map(|(&e, s)| (e, s.clone())).collect(),
        }
    }

    fn derive_key(&self, epoch: Epoch, account: &Account) -> Option<TagKey> {
        let (floor, ceiling) = open_window(self.tip);
        if epoch < floor || epoch > ceiling {
            return None;
        }
        self.seeds
            .iter()
            .find(|(e, _)| *e == epoch)
            .map(|(_, seed)| seed.derive_key(account))
    }

    fn compare_tag(
        &self,
        epoch: Epoch,
        account: &Account,
        digest: &Sha256Digest,
        proposer: Participant,
        tag: &Tag,
    ) -> Option<bool> {
        let key = self.derive_key(epoch, account)?;
        let expected = key.tag(self.binding, epoch, proposer, digest, self.tag_bits);
        Some(*tag == expected)
    }
}

impl Seed {
    /// Derives `K_{account, epoch} = BLAKE3_keyed(seed, account)`.
    fn derive_key(&self, account: &Account) -> TagKey {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(account.as_ref());
        let mut hash = hasher.finalize();
        let key = TagKey::new(*hash.as_bytes());
        hash.zeroize();
        hasher.zeroize();
        key
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed([redacted])")
    }
}

/// Value stored in the checker's metadata partition.
#[derive(Zeroize, ZeroizeOnDrop)]
enum MetaValue {
    Tip(u64),
    Seed([u8; 32]),
}

impl fmt::Debug for MetaValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tip(tip) => f.debug_tuple("Tip").field(tip).finish(),
            Self::Seed(_) => f.write_str("Seed([redacted])"),
        }
    }
}

impl Write for MetaValue {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Tip(tip) => {
                TIP_TAG.write(buf);
                tip.write(buf);
            }
            Self::Seed(seed) => {
                SEED_TAG.write(buf);
                seed.write(buf);
            }
        }
    }
}

impl EncodeSize for MetaValue {
    fn encode_size(&self) -> usize {
        match self {
            Self::Tip(_) => u8::SIZE + u64::SIZE,
            Self::Seed(_) => u8::SIZE + 32,
        }
    }
}

impl Read for MetaValue {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            TIP_TAG => Ok(Self::Tip(u64::read(buf)?)),
            SEED_TAG => Ok(Self::Seed(<[u8; 32]>::read(buf)?)),
            tag => Err(CodecError::InvalidEnum(tag)),
        }
    }
}

/// Fixed-size rejection entry stored in the segmented journal section for its epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RejectionRecord {
    proposer: Participant,
    digest: Sha256Digest,
}

impl Write for RejectionRecord {
    fn write(&self, buf: &mut impl BufMut) {
        self.proposer.get().write(buf);
        self.digest.write(buf);
    }
}

impl FixedSize for RejectionRecord {
    const SIZE: usize = u32::SIZE + Sha256Digest::SIZE;
}

impl Read for RejectionRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            proposer: Participant::new(u32::read(buf)?),
            digest: Sha256Digest::read(buf)?,
        })
    }
}

/// Configuration for [`Checker`].
#[derive(Clone)]
pub struct Config {
    /// Partition prefix for the metadata store and rejections journal.
    pub partition_prefix: String,
    /// Tag input binding mode.
    pub binding: Binding,
    /// Tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Page cache shared by the segmented rejections journal.
    pub page_cache: CacheRef,
    /// Write buffer size per journal section.
    pub write_buffer: NonZeroUsize,
    /// Replay buffer size used on startup.
    pub replay_buffer: NonZeroUsize,
    /// Bounded mailbox capacity.
    pub mailbox_size: NonZeroUsize,
}

/// Requests handled by [`Checker`].
enum Message {
    /// Read the current durable tip epoch.
    Tip { response: oneshot::Sender<Epoch> },
    /// Verify all entries of a proposed block and durably persist new rejections.
    CheckBlock {
        proposer: Participant,
        entries: Vec<CheckEntry>,
        response: oneshot::Sender<Vec<bool>>,
    },
    /// Monotonically raise the durable tip epoch and prune stale state below the new floor.
    Raise {
        tip: Epoch,
        response: oneshot::Sender<bool>,
    },
    /// Inspect in-memory seed and rejection epoch keys (tests only).
    #[cfg(test)]
    Stats {
        response: oneshot::Sender<(Vec<Epoch>, Vec<Epoch>)>,
    },
    /// Snapshot the full in-memory rejection map (tests only).
    #[cfg(test)]
    RejectionSnapshot {
        response: oneshot::Sender<BTreeMap<Epoch, BTreeSet<(Participant, Sha256Digest)>>>,
    },
}

/// Overflow policy that drops canceled read-only requests while retaining state-mutating calls.
impl Policy for Message {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut Self::Overflow, message: Self) {
        match &message {
            Self::Tip { response } if response.is_closed() => return,
            #[cfg(test)]
            Self::Stats { response } if response.is_closed() => return,
            #[cfg(test)]
            Self::RejectionSnapshot { response } if response.is_closed() => return,
            _ => {}
        }
        overflow.push_back(message);
    }
}

/// Error returned by [`Mailbox`] when the [`Checker`] actor has stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("checker actor stopped")]
pub struct Stopped;

/// Handle for querying and advancing the [`Checker`] actor.
#[derive(Clone)]
pub struct Mailbox {
    sender: Sender<Message>,
    open_seeds: Arc<RwLock<Arc<OpenSeeds>>>,
    closed: Arc<AtomicBool>,
}

impl Mailbox {
    /// Returns the checker's current durable tip epoch.
    pub async fn tip(&self) -> Result<Epoch, Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Tip { response });
        receiver.await.map_err(|_| Stopped)
    }

    /// Derives the MAC key for `(epoch, account)` if `epoch` is within `[floor, tip + 1]`.
    #[allow(clippy::unused_async)]
    pub async fn key(&self, epoch: Epoch, account: Account) -> Result<Option<TagKey>, Stopped> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Stopped);
        }
        let snap = Arc::clone(&self.open_seeds.read());
        Ok(snap.derive_key(epoch, &account))
    }

    /// Checks one user tag without recording a rejection on mismatch.
    ///
    /// Returns `Ok(None)` when `epoch` is outside `[floor, tip + 1]`, `Ok(Some(true))` on
    /// match, and `Ok(Some(false))` on mismatch.
    #[allow(clippy::unused_async)]
    pub async fn own_tag(
        &self,
        epoch: Epoch,
        account: Account,
        digest: Sha256Digest,
        proposer: Participant,
        tag: Tag,
    ) -> Result<Option<bool>, Stopped> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Stopped);
        }
        let snap = Arc::clone(&self.open_seeds.read());
        Ok(snap.compare_tag(epoch, &account, &digest, proposer, &tag))
    }

    /// Evaluates every transaction tag in a proposed block and durably records new rejections.
    ///
    /// Each entry's digest must commit to both its account and epoch.
    pub async fn check_block(
        &self,
        proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> Result<Vec<bool>, Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::CheckBlock {
            proposer,
            entries,
            response,
        });
        receiver.await.map_err(|_| Stopped)
    }

    /// Advances the tip epoch to `tip` if greater than the current tip.
    ///
    /// Returns `Ok(true)` if the tip increased. When this returns `Ok(true)`, open seeds in
    /// `[tip.saturating_sub(1), tip.saturating_add(1)]` are durable and stale seeds and
    /// rejections below `tip.saturating_sub(1)` have been pruned.
    pub async fn raise(&self, tip: Epoch) -> Result<bool, Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Raise { tip, response });
        receiver.await.map_err(|_| Stopped)
    }

    /// Returns the sorted in-memory `(seed_epochs, rejection_epochs)` keys.
    #[cfg(test)]
    pub(crate) async fn stats(&self) -> Result<(Vec<Epoch>, Vec<Epoch>), Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::Stats { response });
        receiver.await.map_err(|_| Stopped)
    }

    /// Returns a full snapshot of the in-memory rejection sets by epoch.
    #[cfg(test)]
    pub(crate) async fn rejection_snapshot(
        &self,
    ) -> Result<BTreeMap<Epoch, BTreeSet<(Participant, Sha256Digest)>>, Stopped> {
        let (response, receiver) = oneshot::channel();
        let _ = self.sender.enqueue(Message::RejectionSnapshot { response });
        receiver.await.map_err(|_| Stopped)
    }
}

/// Actor owning the validator's per-epoch MAC seeds, epoch floor, and durable rejections.
pub struct Checker<E: StorageContext + Spawner + CryptoRng, Par: Strategy = Sequential> {
    context: ContextCell<E>,
    mailbox: Receiver<Message>,
    binding: Binding,
    tag_bits: u32,
    tip: Epoch,
    seeds: BTreeMap<Epoch, Seed>,
    open_seeds: Arc<RwLock<Arc<OpenSeeds>>>,
    closed: Arc<AtomicBool>,
    rejections: BTreeMap<Epoch, HashSet<(Participant, Sha256Digest)>>,
    metadata: Option<Metadata<E, FixedBytes<9>, MetaValue>>,
    journal: Option<Journal<E, RejectionRecord>>,
    strategy: Par,
}

impl<E: StorageContext + Spawner + CryptoRng, Par: Strategy> Drop for Checker<E, Par> {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
    }
}

impl<E: StorageContext + Spawner + CryptoRng> Checker<E, Sequential> {
    /// Opens storage, creates missing open-window seeds, finishes any interrupted prune, and
    /// replays retained rejections before returning the actor and its mailbox.
    ///
    /// # Panics
    ///
    /// Panics if `config.tag_bits` is outside `1..=256` or on any storage error.
    pub async fn init(context: E, config: Config) -> (Self, Mailbox) {
        Self::init_with_strategy(context, config, Sequential).await
    }
}

impl<E: StorageContext + Spawner + CryptoRng, Par: Strategy> Checker<E, Par> {
    /// Like [`Checker::init`], using `strategy` to parallelize per-block MAC tag checks.
    pub async fn init_with_strategy(
        mut context: E,
        config: Config,
        strategy: Par,
    ) -> (Self, Mailbox) {
        assert!(
            (1..=MAX_TAG_BITS).contains(&config.tag_bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );

        // Load durable tip and seeds from metadata.
        let mut metadata = Metadata::<E, FixedBytes<9>, MetaValue>::init(
            context.child("metadata"),
            metadata::Config {
                partition: format!("{}_meta", config.partition_prefix),
                codec_config: (),
            },
        )
        .await
        .expect("failed to open checker metadata");

        let (tip, mut meta_dirty) = match metadata.get(&tip_key()) {
            Some(MetaValue::Tip(raw)) => (Epoch::new(*raw), false),
            Some(MetaValue::Seed(_)) => panic!("corrupt checker tip entry"),
            None => (Epoch::zero(), true),
        };
        let (floor, ceiling) = open_window(tip);

        // Retain seeds in [floor, ceiling], prune stale seeds, and sample missing ones.
        let existing_keys: Vec<FixedBytes<9>> = metadata.keys().cloned().collect();
        let mut seeds = BTreeMap::new();
        for key in existing_keys {
            let Some(epoch) = parse_seed_key(&key) else {
                continue;
            };
            if epoch < floor || epoch > ceiling {
                metadata.remove(&key);
                meta_dirty = true;
                continue;
            }
            match metadata.get(&key) {
                Some(MetaValue::Seed(bytes)) => {
                    seeds.insert(epoch, Seed(*bytes));
                }
                _ => panic!("corrupt checker seed entry"),
            }
        }
        for raw_epoch in floor.get()..=ceiling.get() {
            let epoch = Epoch::new(raw_epoch);
            if seeds.contains_key(&epoch) {
                continue;
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            context.fill_bytes(raw.as_mut());
            metadata.put(seed_key(epoch), MetaValue::Seed(*raw));
            seeds.insert(epoch, Seed(*raw));
            meta_dirty = true;
        }
        if meta_dirty {
            metadata.put(tip_key(), MetaValue::Tip(tip.get()));
            metadata = metadata
                .sync()
                .await
                .expect("failed to sync checker metadata");
        }

        // Replay retained rejection sections and finish any interrupted prune below floor.
        let mut recovery = Journal::<E, RejectionRecord>::preflight_floors(
            context.child("rejections"),
            JournalConfig {
                partition: format!("{}_rejections", config.partition_prefix),
                page_cache: config.page_cache,
                write_buffer: config.write_buffer,
                replay_buffer: config.replay_buffer,
            },
            &BTreeMap::new(),
            ReadOptions::default(),
        )
        .await
        .expect("failed to preflight checker rejections journal");

        let mut rejections: BTreeMap<Epoch, HashSet<(Participant, Sha256Digest)>> = BTreeMap::new();
        while let Some(item) = recovery.next().await {
            let (section, _pos, record) = item.expect("failed to replay checker rejections");
            let epoch = Epoch::new(section);
            if epoch >= floor && epoch <= ceiling {
                rejections
                    .entry(epoch)
                    .or_default()
                    .insert((record.proposer, record.digest));
            }
        }
        let journal = recovery
            .finish()
            .await
            .expect("failed to finish checker rejections recovery");
        let (journal, _) = journal
            .prune(floor.get())
            .await
            .expect("failed to prune stale checker rejections");

        let (sender, mailbox) = actor_mailbox::new(context.child("mailbox"), config.mailbox_size);
        let open_seeds = Arc::new(RwLock::new(Arc::new(OpenSeeds::from_map(
            tip,
            &seeds,
            config.binding,
            config.tag_bits,
        ))));
        let closed = Arc::new(AtomicBool::new(false));
        let actor = Self {
            context: ContextCell::new(context),
            mailbox,
            binding: config.binding,
            tag_bits: config.tag_bits,
            tip,
            seeds,
            open_seeds: Arc::clone(&open_seeds),
            closed: Arc::clone(&closed),
            rejections,
            metadata: Some(metadata),
            journal: Some(journal),
            strategy,
        };
        (
            actor,
            Mailbox {
                sender,
                open_seeds,
                closed,
            },
        )
    }

    /// Spawns the checker actor loop.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("checker stopped");
            },
            Some(message) = self.mailbox.recv() else break => {
                self.handle(message).await;
            },
        }
    }

    async fn handle(&mut self, message: Message) {
        match message {
            Message::Tip { response } => {
                response.send_lossy(self.tip);
            }
            Message::CheckBlock {
                proposer,
                entries,
                response,
            } => {
                let verdicts = self.handle_check_block(proposer, entries).await;
                response.send_lossy(verdicts);
            }
            Message::Raise { tip, response } => {
                let raised = self.handle_raise(tip).await;
                response.send_lossy(raised);
            }
            #[cfg(test)]
            Message::Stats { response } => {
                let seed_epochs = self.seeds.keys().copied().collect();
                let rejection_epochs = self.rejections.keys().copied().collect();
                response.send_lossy((seed_epochs, rejection_epochs));
            }
            #[cfg(test)]
            Message::RejectionSnapshot { response } => {
                let snap = self
                    .rejections
                    .iter()
                    .map(|(&epoch, set)| (epoch, set.iter().copied().collect()))
                    .collect();
                response.send_lossy(snap);
            }
        }
    }

    async fn handle_check_block(
        &mut self,
        proposer: Participant,
        entries: Vec<CheckEntry>,
    ) -> Vec<bool> {
        // Evaluate MAC comparisons in parallel across open epochs.
        let snap = Arc::clone(&self.open_seeds.read());
        let tag_matches: Vec<bool> =
            self.strategy
                .map_collect_vec(&entries, |(epoch, account, digest, tag)| {
                    snap.compare_tag(*epoch, account, digest, proposer, tag) == Some(true)
                });

        // Fast path: compare_tag returns Some(true) only for epochs inside the open window, so
        // when every entry matched and no stored rejection hits (epoch, proposer, digest), every
        // entry (including duplicates) evaluates to true with no durable state changes.
        if tag_matches.iter().all(|&ok| ok) {
            let rejections = &self.rejections;
            let any_prior_rejection = !rejections.is_empty()
                && self.strategy.fold(
                    &entries,
                    || false,
                    |hit, (epoch, _, digest, _)| {
                        hit || rejections
                            .get(epoch)
                            .is_some_and(|set| set.contains(&(proposer, *digest)))
                    },
                    |a, b| a || b,
                );
            if !any_prior_rejection {
                return tag_matches;
            }
        }

        let (floor, ceiling) = open_window(self.tip);
        let mut seen: HashMap<(Epoch, Sha256Digest), bool, ahash::RandomState> =
            HashMap::with_capacity_and_hasher(entries.len(), ahash::RandomState::new());
        let mut verdicts = Vec::with_capacity(entries.len());
        let mut new_rejections: Vec<(Epoch, RejectionRecord)> = Vec::new();
        let mut dirty_sections: BTreeSet<u64> = BTreeSet::new();

        for ((epoch, _account, digest, _tag), tag_ok) in entries.into_iter().zip(tag_matches) {
            if epoch < floor || epoch > ceiling {
                verdicts.push(false);
                continue;
            }
            if let Some(&verdict) = seen.get(&(epoch, digest)) {
                verdicts.push(verdict);
                continue;
            }
            if self
                .rejections
                .get(&epoch)
                .is_some_and(|set| set.contains(&(proposer, digest)))
            {
                seen.insert((epoch, digest), false);
                verdicts.push(false);
                continue;
            }
            if tag_ok {
                seen.insert((epoch, digest), true);
                verdicts.push(true);
            } else {
                seen.insert((epoch, digest), false);
                self.rejections
                    .entry(epoch)
                    .or_default()
                    .insert((proposer, digest));
                new_rejections.push((epoch, RejectionRecord { proposer, digest }));
                dirty_sections.insert(epoch.get());
                verdicts.push(false);
            }
        }

        // Append all new rejections and sync once before returning verdicts.
        if !new_rejections.is_empty() {
            let mut journal = self.journal.take().expect("checker journal is open");
            for (epoch, record) in new_rejections {
                let (next, _) = journal
                    .append(epoch.get(), &record)
                    .await
                    .expect("failed to append checker rejection");
                journal = next;
            }
            let sections: Vec<u64> = dirty_sections.into_iter().collect();
            journal = journal
                .sync(sections.as_slice())
                .await
                .expect("failed to sync checker rejections");
            self.journal = Some(journal);
        }

        verdicts
    }

    async fn handle_raise(&mut self, new_tip: Epoch) -> bool {
        if new_tip <= self.tip {
            return false;
        }
        let (new_floor, new_ceiling) = open_window(new_tip);

        // Crash-safe commit order:
        //   1. metadata.sync()  -> new tip + open seeds + stale seed deletions (atomic)
        //   2. RAM update       -> tip, seeds, rejections.retain >= new_floor
        //   3. journal.prune()  -> drop sections < new_floor (retried on init if interrupted)
        let mut metadata = self.metadata.take().expect("checker metadata is open");
        metadata.put(tip_key(), MetaValue::Tip(new_tip.get()));
        let stale: Vec<Epoch> = self
            .seeds
            .keys()
            .copied()
            .filter(|&epoch| epoch < new_floor)
            .collect();
        for epoch in &stale {
            metadata.remove(&seed_key(*epoch));
        }
        let mut added: Vec<(Epoch, Seed)> = Vec::new();
        for raw_epoch in new_floor.get()..=new_ceiling.get() {
            let epoch = Epoch::new(raw_epoch);
            if self.seeds.contains_key(&epoch) {
                continue;
            }
            let mut raw = Zeroizing::new([0u8; 32]);
            self.context.fill_bytes(raw.as_mut());
            metadata.put(seed_key(epoch), MetaValue::Seed(*raw));
            added.push((epoch, Seed(*raw)));
        }
        metadata = metadata
            .sync()
            .await
            .expect("failed to sync checker metadata on raise");
        self.metadata = Some(metadata);

        // Commit in-memory state once metadata is durable, then prune stale journal sections.
        self.tip = new_tip;
        for epoch in stale {
            self.seeds.remove(&epoch);
        }
        for (epoch, seed) in added {
            self.seeds.insert(epoch, seed);
        }
        self.rejections.retain(|&epoch, _| epoch >= new_floor);
        *self.open_seeds.write() = Arc::new(OpenSeeds::from_map(
            self.tip,
            &self.seeds,
            self.binding,
            self.tag_bits,
        ));

        let journal = self.journal.take().expect("checker journal is open");
        let (journal, _) = journal
            .prune(new_floor.get())
            .await
            .expect("failed to prune checker rejections on raise");
        self.journal = Some(journal);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_runtime::{
        Clock as _, Runner as _, Storage as _, Supervisor as _, deterministic,
        mocks::{MutationFaultContext, MutationFaults},
        utils::reschedule,
    };
    use commonware_utils::{NZU16, NZUsize};
    use std::time::Duration;

    const PAGE_SIZE: std::num::NonZeroU16 = NZU16!(1024);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(16);

    fn checker_config(prefix: &str, binding: Binding, tag_bits: u32) -> Config {
        Config {
            partition_prefix: prefix.into(),
            binding,
            tag_bits,
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            mailbox_size: NZUsize!(64),
        }
    }

    fn sample_digest(label: &[u8]) -> Sha256Digest {
        Sha256::hash(&[label])
    }

    fn wrong_tag(good: Tag, bits: u32) -> Tag {
        let candidate = TagKey::new([0xff; 32]).tag(
            Binding::None,
            Epoch::zero(),
            Participant::new(0),
            &sample_digest(b"wrong-tag"),
            bits,
        );
        if candidate == good {
            Tag::zero()
        } else {
            candidate
        }
    }

    #[test]
    fn rule_table_duplicates_own_tag_and_restart_persistence() {
        for binding in [Binding::None, Binding::Proposer] {
            let tag_bits = 64;
            let alice = Account::from_bytes([1u8; 32]);
            let p0 = Participant::new(0);
            let p1 = Participant::new(1);
            let d_match = sample_digest(b"match-then-mismatch");
            let d_reject = sample_digest(b"reject-persists");
            let d_dup_bad = sample_digest(b"dup-bad-first");
            let d_dup_good = sample_digest(b"dup-good-first");
            let d_future = sample_digest(b"out-of-window-future");
            let d_own = sample_digest(b"own-tag-no-record");

            let runner = deterministic::Runner::seeded(7);
            let ((k0, k1), checkpoint) = runner.start_and_recover(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("checker"),
                    checker_config("rule_table", binding, tag_bits),
                )
                .await;
                let handle = checker.start();
                assert_eq!(mailbox.tip().await.unwrap(), Epoch::zero());

                let e0 = Epoch::zero();
                let e1 = Epoch::new(1);
                let e2 = Epoch::new(2);
                let k0 = mailbox.key(e0, alice).await.unwrap().expect("epoch 0 open");
                let k1 = mailbox.key(e1, alice).await.unwrap().expect("epoch 1 open");
                assert!(mailbox.key(e2, alice).await.unwrap().is_none());

                // own_tag verifies without recording mismatches.
                let own_good = k0.tag(binding, e0, p0, &d_own, tag_bits);
                let own_bad = wrong_tag(own_good, tag_bits);
                assert_eq!(
                    mailbox
                        .own_tag(e0, alice, d_own, p0, own_good)
                        .await
                        .unwrap(),
                    Some(true)
                );
                assert_eq!(
                    mailbox
                        .own_tag(e0, alice, d_own, p0, own_bad)
                        .await
                        .unwrap(),
                    Some(false)
                );
                assert_eq!(
                    mailbox
                        .own_tag(e2, alice, d_own, p0, own_good)
                        .await
                        .unwrap(),
                    None
                );
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_own, own_good)])
                        .await
                        .unwrap(),
                    vec![true]
                );

                // A match is not stored, so a later mismatch for the same pair is rejected.
                let good_m = k0.tag(binding, e0, p0, &d_match, tag_bits);
                let bad_m = wrong_tag(good_m, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_match, good_m)])
                        .await
                        .unwrap(),
                    vec![true]
                );
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_match, bad_m)])
                        .await
                        .unwrap(),
                    vec![false]
                );
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_match, good_m)])
                        .await
                        .unwrap(),
                    vec![false]
                );

                // A mismatch is refused later for the same proposer even with the right tag,
                // while a different proposer remains unaffected.
                let good_r_p0 = k0.tag(binding, e0, p0, &d_reject, tag_bits);
                let bad_r_p0 = wrong_tag(good_r_p0, tag_bits);
                let good_r_p1 = k0.tag(binding, e0, p1, &d_reject, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_reject, bad_r_p0)])
                        .await
                        .unwrap(),
                    vec![false]
                );
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_reject, good_r_p0)])
                        .await
                        .unwrap(),
                    vec![false]
                );
                assert_eq!(
                    mailbox
                        .check_block(p1, vec![(e0, alice, d_reject, good_r_p1)])
                        .await
                        .unwrap(),
                    vec![true]
                );

                // Duplicates in one call take the first entry's verdict (no 2^t-guess oracle).
                let good_db = k0.tag(binding, e0, p0, &d_dup_bad, tag_bits);
                let bad_db = wrong_tag(good_db, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(
                            p0,
                            vec![
                                (e0, alice, d_dup_bad, bad_db),
                                (e0, alice, d_dup_bad, good_db),
                                (e0, alice, d_dup_bad, good_db),
                            ],
                        )
                        .await
                        .unwrap(),
                    vec![false, false, false]
                );
                let good_dg = k0.tag(binding, e0, p0, &d_dup_good, tag_bits);
                let bad_dg = wrong_tag(good_dg, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(
                            p0,
                            vec![
                                (e0, alice, d_dup_good, good_dg),
                                (e0, alice, d_dup_good, bad_dg),
                            ],
                        )
                        .await
                        .unwrap(),
                    vec![true, true]
                );
                // Because the first entry matched, no rejection was stored for d_dup_good.
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e0, alice, d_dup_good, good_dg)])
                        .await
                        .unwrap(),
                    vec![true]
                );

                // Out-of-window epoch (> T + 1) answers no and stores nothing.
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e2, alice, d_future, Tag::zero())])
                        .await
                        .unwrap(),
                    vec![false]
                );
                // Raise tip to 1 so epoch 2 opens: the right tag for d_future now succeeds.
                assert!(mailbox.raise(e1).await.unwrap());
                let k2 = mailbox
                    .key(e2, alice)
                    .await
                    .unwrap()
                    .expect("epoch 2 open after raise");
                let good_f = k2.tag(binding, e2, p0, &d_future, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(e2, alice, d_future, good_f)])
                        .await
                        .unwrap(),
                    vec![true]
                );

                drop(mailbox);
                handle.await.unwrap();
                (k0, k1)
            });

            // Restart: keys match, durable rejections survive, and right tag is still refused.
            deterministic::Runner::from(checkpoint).start(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("checker_restart"),
                    checker_config("rule_table", binding, tag_bits),
                )
                .await;
                let handle = checker.start();
                assert_eq!(mailbox.tip().await.unwrap(), Epoch::new(1));
                assert_eq!(
                    mailbox
                        .key(Epoch::zero(), alice)
                        .await
                        .unwrap()
                        .unwrap()
                        .as_bytes(),
                    k0.as_bytes()
                );
                assert_eq!(
                    mailbox
                        .key(Epoch::new(1), alice)
                        .await
                        .unwrap()
                        .unwrap()
                        .as_bytes(),
                    k1.as_bytes()
                );

                let good_r = k0.tag(binding, Epoch::zero(), p0, &d_reject, tag_bits);
                let good_db = k0.tag(binding, Epoch::zero(), p0, &d_dup_bad, tag_bits);
                assert_eq!(
                    mailbox
                        .check_block(
                            p0,
                            vec![
                                (Epoch::zero(), alice, d_reject, good_r),
                                (Epoch::zero(), alice, d_dup_bad, good_db),
                            ],
                        )
                        .await
                        .unwrap(),
                    vec![false, false]
                );
                drop(mailbox);
                handle.await.unwrap();
            });
        }
    }

    #[test]
    fn keys_differ_across_epochs_accounts_validators_and_debug_is_redacted() {
        let seed = Seed([0xab; 32]);
        assert_eq!(format!("{seed:?}"), "Seed([redacted])");
        let meta_seed = MetaValue::Seed([0xcd; 32]);
        assert_eq!(format!("{meta_seed:?}"), "Seed([redacted])");

        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        deterministic::Runner::seeded(11).start(|context| async move {
            let (c1, m1) = Checker::init(
                context.child("v1"),
                checker_config("val1", Binding::Proposer, 64),
            )
            .await;
            let (c2, m2) = Checker::init(
                context.child("v2"),
                checker_config("val2", Binding::Proposer, 64),
            )
            .await;
            let h1 = c1.start();
            let h2 = c2.start();

            let k_v1_e0_a = m1.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let k_v1_e1_a = m1.key(Epoch::new(1), alice).await.unwrap().unwrap();
            let k_v1_e0_b = m1.key(Epoch::zero(), bob).await.unwrap().unwrap();
            let k_v2_e0_a = m2.key(Epoch::zero(), alice).await.unwrap().unwrap();

            assert_ne!(k_v1_e0_a.as_bytes(), k_v1_e1_a.as_bytes());
            assert_ne!(k_v1_e0_a.as_bytes(), k_v1_e0_b.as_bytes());
            assert_ne!(k_v1_e0_a.as_bytes(), k_v2_e0_a.as_bytes());

            let stopped_m1 = m1.clone();
            drop(m1);
            drop(m2);
            h1.abort();
            let _ = h1.await;
            assert_eq!(stopped_m1.tip().await, Err(Stopped));
            h2.await.unwrap();
        });
    }

    #[test]
    fn raise_jumps_epochs_persists_seeds_and_prunes_below_floor() {
        let alice = Account::from_bytes([3u8; 32]);
        let p0 = Participant::new(0);
        let digest = sample_digest(b"pruned-epoch");

        let runner = deterministic::Runner::seeded(19);
        let (keys_after_jump, checkpoint) = runner.start_and_recover(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker"),
                checker_config("raise_jump", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();

            // Raise at or below current tip is a no-op.
            assert!(!mailbox.raise(Epoch::zero()).await.unwrap());
            assert_eq!(mailbox.tip().await.unwrap(), Epoch::zero());

            // Record a rejection in epoch 0, then jump tip straight to epoch 5 (floor = 4).
            assert_eq!(
                mailbox
                    .check_block(p0, vec![(Epoch::zero(), alice, digest, Tag::zero())])
                    .await
                    .unwrap(),
                vec![false]
            );
            assert!(mailbox.raise(Epoch::new(5)).await.unwrap());
            assert!(!mailbox.raise(Epoch::new(4)).await.unwrap());
            assert!(!mailbox.raise(Epoch::new(5)).await.unwrap());
            assert_eq!(mailbox.tip().await.unwrap(), Epoch::new(5));

            // Epochs below floor (0..=3) and above tip+1 (7) are closed. Only [4, 5, 6] are open.
            for closed in [0, 1, 2, 3, 7] {
                assert!(
                    mailbox
                        .key(Epoch::new(closed), alice)
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(Epoch::new(closed), alice, digest, Tag::zero())])
                        .await
                        .unwrap(),
                    vec![false]
                );
            }
            let k4 = mailbox.key(Epoch::new(4), alice).await.unwrap().unwrap();
            let k5 = mailbox.key(Epoch::new(5), alice).await.unwrap().unwrap();
            let k6 = mailbox.key(Epoch::new(6), alice).await.unwrap().unwrap();

            // Stale journal section 0 has been pruned from storage.
            let blobs = context
                .scan("raise_jump_rejections")
                .await
                .unwrap_or_default();
            assert!(
                blobs.is_empty(),
                "expected epoch 0 section pruned, found {blobs:?}"
            );

            drop(mailbox);
            handle.await.unwrap();
            (k4, k5, k6)
        });

        // After restart, tip and [4, 5, 6] seeds are durable and pruned epochs stay closed.
        deterministic::Runner::from(checkpoint).start(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker_restart"),
                checker_config("raise_jump", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();
            assert_eq!(mailbox.tip().await.unwrap(), Epoch::new(5));
            assert!(mailbox.key(Epoch::zero(), alice).await.unwrap().is_none());
            assert!(mailbox.key(Epoch::new(3), alice).await.unwrap().is_none());
            assert_eq!(
                mailbox
                    .key(Epoch::new(4), alice)
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                keys_after_jump.0.as_bytes()
            );
            assert_eq!(
                mailbox
                    .key(Epoch::new(5), alice)
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                keys_after_jump.1.as_bytes()
            );
            assert_eq!(
                mailbox
                    .key(Epoch::new(6), alice)
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                keys_after_jump.2.as_bytes()
            );
            assert!(mailbox.key(Epoch::new(7), alice).await.unwrap().is_none());
            drop(mailbox);
            handle.await.unwrap();
        });
    }

    #[test]
    fn crash_cuts_across_raise_metadata_sync_and_prune() {
        let alice = Account::from_bytes([4u8; 32]);
        let p0 = Participant::new(0);
        let digest = sample_digest(b"cut-raise");

        // Sweep every storage mutation boundary inside raise(2): before metadata sync,
        // after metadata sync and before journal prune, and after prune.
        let mut saw_after_sync_before_prune = false;
        let mut saw_completed = false;
        for cut in 0..16u64 {
            let runner = deterministic::Runner::seeded(23);
            let ((k0_pre, parked), checkpoint) = runner.start_and_recover(|context| async move {
                let faults = MutationFaults::default();
                let wrapped = MutationFaultContext {
                    inner: context.child("checker"),
                    faults: faults.clone(),
                };
                let (checker, mailbox) =
                    Checker::init(wrapped, checker_config("cut_raise", Binding::Proposer, 64))
                        .await;
                let _handle = checker.start();
                let k0 = mailbox.key(Epoch::zero(), alice).await.unwrap().unwrap();

                // Persist a rejection in epoch 0 so section 0 exists on disk.
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(Epoch::zero(), alice, digest, Tag::zero())])
                        .await
                        .unwrap(),
                    vec![false]
                );
                assert_eq!(context.scan("cut_raise_rejections").await.unwrap().len(), 1);

                // Park raise(2) at mutation `cut`.
                faults.park_after(cut);
                let mb = mailbox.clone();
                let (done_tx, mut done_rx) = oneshot::channel();
                let _raiser = context.child("raiser").spawn(move |_| async move {
                    let _ = done_tx.send(mb.raise(Epoch::new(2)).await.unwrap());
                });
                while !faults.parked() && done_rx.try_recv().is_err() {
                    reschedule().await;
                    context.sleep(Duration::from_millis(1)).await;
                }
                (k0, faults.parked())
            });

            let after_sync_before_prune =
                deterministic::Runner::from(checkpoint).start(|context| async move {
                    let pre_blobs = context
                        .scan("cut_raise_rejections")
                        .await
                        .unwrap_or_default();
                    if !parked {
                        // Post-condition of Mailbox::raise(Ok(true)): stale section 0 is already pruned.
                        assert!(
                            pre_blobs.is_empty(),
                            "completed raise left stale section on disk"
                        );
                    }
                    let (checker, mailbox) = Checker::init(
                        context.child("checker_recover"),
                        checker_config("cut_raise", Binding::Proposer, 64),
                    )
                    .await;
                    let handle = checker.start();
                    let tip = mailbox.tip().await.unwrap();
                    assert!(tip == Epoch::zero() || tip == Epoch::new(2));
                    let post_blobs = context
                        .scan("cut_raise_rejections")
                        .await
                        .unwrap_or_default();
                    let hit_between = if tip == Epoch::new(2) {
                        // Startup must have finished any interrupted prune.
                        assert!(post_blobs.is_empty(), "stale section 0 survived recovery");
                        assert!(mailbox.key(Epoch::zero(), alice).await.unwrap().is_none());
                        assert!(mailbox.key(Epoch::new(1), alice).await.unwrap().is_some());
                        assert!(mailbox.key(Epoch::new(2), alice).await.unwrap().is_some());
                        assert!(mailbox.key(Epoch::new(3), alice).await.unwrap().is_some());
                        // No comparison ever happens below the durable floor.
                        assert_eq!(
                            mailbox
                                .check_block(p0, vec![(Epoch::zero(), alice, digest, Tag::zero())])
                                .await
                                .unwrap(),
                            vec![false]
                        );
                        assert!(
                            context
                                .scan("cut_raise_rejections")
                                .await
                                .unwrap_or_default()
                                .is_empty()
                        );
                        !pre_blobs.is_empty()
                    } else {
                        // Metadata sync had not landed: tip 0, seed 0, and rejection 0 stay intact.
                        assert_eq!(
                            mailbox
                                .key(Epoch::zero(), alice)
                                .await
                                .unwrap()
                                .unwrap()
                                .as_bytes(),
                            k0_pre.as_bytes()
                        );
                        let good = k0_pre.tag(Binding::Proposer, Epoch::zero(), p0, &digest, 64);
                        assert_eq!(
                            mailbox
                                .check_block(p0, vec![(Epoch::zero(), alice, digest, good)])
                                .await
                                .unwrap(),
                            vec![false]
                        );
                        false
                    };
                    drop(mailbox);
                    handle.await.unwrap();
                    hit_between
                });

            if after_sync_before_prune {
                saw_after_sync_before_prune = true;
            }
            if !parked {
                saw_completed = true;
                break;
            }
        }
        assert!(
            saw_after_sync_before_prune,
            "never hit crash cut between metadata sync and prune"
        );
        assert!(
            saw_completed,
            "raise(2) did not complete within mutation sweep"
        );
    }

    #[test]
    fn crash_cuts_across_check_block_append_and_sync() {
        let alice = Account::from_bytes([5u8; 32]);
        let p0 = Participant::new(0);
        let digest = sample_digest(b"cut-check-block");

        let mut parked_cuts = 0usize;
        let mut saw_returned_persisted = false;
        for cut in 0..16u64 {
            let runner = deterministic::Runner::seeded(29);
            let ((k0_pre, parked, returned), checkpoint) =
                runner.start_and_recover(|context| async move {
                    let faults = MutationFaults::default();
                    let wrapped = MutationFaultContext {
                        inner: context.child("checker"),
                        faults: faults.clone(),
                    };
                    let mut cfg = checker_config("cut_check", Binding::Proposer, 64);
                    // Force append to write into the section blob before sync runs.
                    cfg.write_buffer = NZUsize!(1);
                    let (checker, mailbox) = Checker::init(wrapped, cfg).await;
                    let _handle = checker.start();
                    let k0 = mailbox.key(Epoch::zero(), alice).await.unwrap().unwrap();
                    let good = k0.tag(Binding::Proposer, Epoch::zero(), p0, &digest, 64);
                    let bad = wrong_tag(good, 64);

                    faults.park_after(cut);
                    let mb = mailbox.clone();
                    let (done_tx, mut done_rx) = oneshot::channel();
                    let _caller = context.child("caller").spawn(move |_| async move {
                        let v = mb
                            .check_block(p0, vec![(Epoch::zero(), alice, digest, bad)])
                            .await
                            .unwrap();
                        let _ = done_tx.send(v);
                    });
                    let mut returned = false;
                    while !faults.parked() {
                        if let Ok(v) = done_rx.try_recv() {
                            assert_eq!(v, vec![false]);
                            returned = true;
                            break;
                        }
                        reschedule().await;
                        context.sleep(Duration::from_millis(1)).await;
                    }
                    if faults.parked() {
                        assert!(
                            done_rx.try_recv().is_err(),
                            "check_block returned before sync"
                        );
                    }
                    (k0, faults.parked(), returned)
                });

            deterministic::Runner::from(checkpoint).start(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("checker_recover"),
                    checker_config("cut_check", Binding::Proposer, 64),
                )
                .await;
                let handle = checker.start();
                assert_eq!(mailbox.tip().await.unwrap(), Epoch::zero());
                assert_eq!(
                    mailbox
                        .key(Epoch::zero(), alice)
                        .await
                        .unwrap()
                        .unwrap()
                        .as_bytes(),
                    k0_pre.as_bytes()
                );
                let good = k0_pre.tag(Binding::Proposer, Epoch::zero(), p0, &digest, 64);
                if returned {
                    // Any rejection whose check_block returned is never lost.
                    assert_eq!(
                        mailbox
                            .check_block(p0, vec![(Epoch::zero(), alice, digest, good)])
                            .await
                            .unwrap(),
                        vec![false]
                    );
                }
                drop(mailbox);
                handle.await.unwrap();
            });

            if parked {
                parked_cuts += 1;
            }
            if returned {
                saw_returned_persisted = true;
                break;
            }
        }
        assert!(
            parked_cuts >= 2,
            "expected multiple mutation cuts before sync, got {parked_cuts}"
        );
        assert!(
            saw_returned_persisted,
            "check_block did not complete within mutation sweep"
        );
    }

    #[test]
    fn long_run_rejections_and_seeds_stay_bounded_by_three_epochs() {
        let alice = Account::from_bytes([6u8; 32]);
        let p0 = Participant::new(0);
        deterministic::Runner::seeded(37).start(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker"),
                checker_config("bounded", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();

            let mut saw_three_sections = false;
            for e in 0..12u64 {
                if e > 0 {
                    assert!(mailbox.raise(Epoch::new(e)).await.unwrap());
                }
                let (floor, ceiling) = open_window(Epoch::new(e));
                // Reject one entry in every open epoch (including tip + 1) so all 3 sections exist.
                let mut entries = Vec::new();
                for open in floor.get()..=ceiling.get() {
                    let label = format!("forged-{e}-{open}");
                    entries.push((
                        Epoch::new(open),
                        alice,
                        sample_digest(label.as_bytes()),
                        Tag::zero(),
                    ));
                }
                assert_eq!(
                    mailbox.check_block(p0, entries).await.unwrap(),
                    vec![false; (ceiling.get() - floor.get() + 1) as usize]
                );
                let blobs = context.scan("bounded_rejections").await.unwrap();
                let expected_open: Vec<Epoch> =
                    (floor.get()..=ceiling.get()).map(Epoch::new).collect();
                assert_eq!(blobs.len(), expected_open.len());
                if blobs.len() == 3 {
                    saw_three_sections = true;
                }
                let (seed_epochs, rej_epochs) = mailbox.stats().await.unwrap();
                assert_eq!(seed_epochs, expected_open);
                assert_eq!(rej_epochs, expected_open);
            }
            assert!(
                saw_three_sections,
                "never observed 3 open sections simultaneously"
            );

            for e in 0..10u64 {
                assert!(mailbox.key(Epoch::new(e), alice).await.unwrap().is_none());
            }
            for e in 10..=12u64 {
                assert!(mailbox.key(Epoch::new(e), alice).await.unwrap().is_some());
            }

            drop(mailbox);
            handle.await.unwrap();

            // Directly inspect on-disk metadata without running Checker::init to verify stale seeds were deleted.
            let meta = Metadata::<_, FixedBytes<9>, MetaValue>::init(
                context.child("inspect_meta"),
                metadata::Config {
                    partition: "bounded_meta".into(),
                    codec_config: (),
                },
            )
            .await
            .unwrap();
            let mut disk_seeds: Vec<Epoch> = meta.keys().filter_map(parse_seed_key).collect();
            disk_seeds.sort();
            assert_eq!(
                disk_seeds,
                vec![Epoch::new(10), Epoch::new(11), Epoch::new(12)]
            );
            assert_eq!(meta.keys().count(), 4);
        });
    }

    #[test]
    fn derive_key_known_answer_matches_blake3_keyed_hash() {
        let seed_bytes = [0x42u8; 32];
        let account = Account::from_bytes([0x99u8; 32]);
        let expected = blake3::keyed_hash(&seed_bytes, account.as_ref());
        let seed = Seed(seed_bytes);
        assert_eq!(seed.derive_key(&account).as_bytes(), expected.as_bytes());
    }

    #[test]
    fn stopped_actor_returns_stopped_error_for_all_mailbox_methods() {
        let alice = Account::from_bytes([7u8; 32]);
        let p0 = Participant::new(0);
        let digest = sample_digest(b"stopped-path");
        deterministic::Runner::seeded(61).start(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker"),
                checker_config("stop_path", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();
            assert_eq!(mailbox.tip().await, Ok(Epoch::zero()));

            // Clean runtime stop terminates Checker without dropping mailbox clones.
            context.stop(0, None).await.unwrap();
            handle.await.unwrap();

            assert_eq!(mailbox.tip().await, Err(Stopped));
            assert!(matches!(
                mailbox.key(Epoch::zero(), alice).await,
                Err(Stopped)
            ));
            assert_eq!(
                mailbox
                    .own_tag(Epoch::zero(), alice, digest, p0, Tag::zero())
                    .await,
                Err(Stopped)
            );
            assert_eq!(
                mailbox
                    .check_block(p0, vec![(Epoch::zero(), alice, digest, Tag::zero())])
                    .await,
                Err(Stopped)
            );
            assert_eq!(mailbox.raise(Epoch::new(1)).await, Err(Stopped));
        });
    }

    #[test]
    fn multi_epoch_check_block_own_tag_below_floor_and_u64_max_epochs() {
        let alice = Account::from_bytes([8u8; 32]);
        let p0 = Participant::new(0);
        let d0 = sample_digest(b"multi-e0");
        let d1 = sample_digest(b"multi-e1");
        let d_max = sample_digest(b"max-epoch");

        // Multi-epoch check_block syncs rejections across epochs 0 and 1 in one call and survives crash.
        let runner = deterministic::Runner::seeded(67);
        let ((k0, k1), checkpoint) = runner.start_and_recover(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker"),
                checker_config("multi", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();
            let k0 = mailbox.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let k1 = mailbox.key(Epoch::new(1), alice).await.unwrap().unwrap();
            let bad0 = wrong_tag(k0.tag(Binding::Proposer, Epoch::zero(), p0, &d0, 64), 64);
            let bad1 = wrong_tag(k1.tag(Binding::Proposer, Epoch::new(1), p0, &d1, 64), 64);
            assert_eq!(
                mailbox
                    .check_block(
                        p0,
                        vec![
                            (Epoch::zero(), alice, d0, bad0),
                            (Epoch::new(1), alice, d1, bad1)
                        ]
                    )
                    .await
                    .unwrap(),
                vec![false, false]
            );
            drop(mailbox);
            handle.await.unwrap();
            (k0, k1)
        });

        let (k_max, cp2) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("checker_r"),
                    checker_config("multi", Binding::Proposer, 64),
                )
                .await;
                let handle = checker.start();
                let good0 = k0.tag(Binding::Proposer, Epoch::zero(), p0, &d0, 64);
                let good1 = k1.tag(Binding::Proposer, Epoch::new(1), p0, &d1, 64);
                assert_eq!(
                    mailbox
                        .check_block(
                            p0,
                            vec![
                                (Epoch::zero(), alice, d0, good0),
                                (Epoch::new(1), alice, d1, good1)
                            ]
                        )
                        .await
                        .unwrap(),
                    vec![false, false]
                );

                // Raise to u64::MAX - 1 (window [MAX-2, MAX]), test own_tag below floor, then raise to u64::MAX.
                let near_max = Epoch::new(u64::MAX - 1);
                let max_ep = Epoch::new(u64::MAX);
                assert!(mailbox.raise(near_max).await.unwrap());
                assert_eq!(
                    mailbox
                        .own_tag(Epoch::zero(), alice, d0, p0, good0)
                        .await
                        .unwrap(),
                    None
                );
                assert!(
                    mailbox
                        .key(Epoch::new(u64::MAX - 2), alice)
                        .await
                        .unwrap()
                        .is_some()
                );
                assert!(mailbox.key(near_max, alice).await.unwrap().is_some());
                assert!(mailbox.key(max_ep, alice).await.unwrap().is_some());

                assert!(mailbox.raise(max_ep).await.unwrap());
                assert!(!mailbox.raise(max_ep).await.unwrap());
                assert_eq!(
                    mailbox
                        .own_tag(Epoch::new(u64::MAX - 2), alice, d0, p0, good0)
                        .await
                        .unwrap(),
                    None
                );
                let k_max = mailbox.key(max_ep, alice).await.unwrap().unwrap();
                let bad_max = wrong_tag(k_max.tag(Binding::Proposer, max_ep, p0, &d_max, 64), 64);
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(max_ep, alice, d_max, bad_max)])
                        .await
                        .unwrap(),
                    vec![false]
                );
                drop(mailbox);
                handle.await.unwrap();
                k_max
            });

        // Restart at tip == u64::MAX: key and rejection survive without overflow.
        deterministic::Runner::from(cp2).start(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker_max"),
                checker_config("multi", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();
            let max_ep = Epoch::new(u64::MAX);
            assert_eq!(mailbox.tip().await.unwrap(), max_ep);
            assert_eq!(
                mailbox
                    .key(max_ep, alice)
                    .await
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                k_max.as_bytes()
            );
            let good_max = k_max.tag(Binding::Proposer, max_ep, p0, &d_max, 64);
            assert_eq!(
                mailbox
                    .check_block(p0, vec![(max_ep, alice, d_max, good_max)])
                    .await
                    .unwrap(),
                vec![false]
            );
            drop(mailbox);
            handle.await.unwrap();
        });
    }
    #[test]
    fn dropped_caller_futures_complete_writes_and_init_crash_cuts_recover() {
        let alice = Account::from_bytes([9u8; 32]);
        let p0 = Participant::new(0);
        let digest = sample_digest(b"dropped-caller");

        // Dropping caller futures mid-check_block and mid-raise leaves actor writes intact.
        deterministic::Runner::seeded(71).start(|context| async move {
            let (checker, mailbox) = Checker::init(
                context.child("checker"),
                checker_config("drop_fut", Binding::Proposer, 64),
            )
            .await;
            let handle = checker.start();
            let k0 = mailbox.key(Epoch::zero(), alice).await.unwrap().unwrap();
            let good = k0.tag(Binding::Proposer, Epoch::zero(), p0, &digest, 64);
            let bad = wrong_tag(good, 64);

            // Poll check_block past enqueue, then drop its future before the actor replies.
            {
                let fut = mailbox.check_block(p0, vec![(Epoch::zero(), alice, digest, bad)]);
                futures::pin_mut!(fut);
                assert!(futures::poll!(fut).is_pending());
            }
            // Subsequent call runs after the enqueued check_block and sees the persisted rejection.
            assert_eq!(
                mailbox
                    .check_block(p0, vec![(Epoch::zero(), alice, digest, good)])
                    .await
                    .unwrap(),
                vec![false]
            );

            // Same for raise: poll past enqueue and drop before reply, actor still completes raise(2).
            {
                let fut = mailbox.raise(Epoch::new(2));
                futures::pin_mut!(fut);
                assert!(futures::poll!(fut).is_pending());
            }
            assert_eq!(mailbox.tip().await.unwrap(), Epoch::new(2));
            assert!(
                context
                    .scan("drop_fut_rejections")
                    .await
                    .unwrap()
                    .is_empty()
            );

            drop(mailbox);
            handle.await.unwrap();
        });

        // Crash cuts during first Checker::init metadata sync.
        let mut init_parked = 0usize;
        for cut in 0..12u64 {
            let runner = deterministic::Runner::seeded(73);
            let (parked, cp) = runner.start_and_recover(|context| async move {
                let faults = MutationFaults::default();
                faults.park_after(cut);
                let wrapped = MutationFaultContext {
                    inner: context.child("init_cut"),
                    faults: faults.clone(),
                };
                let (done_tx, mut done_rx) = oneshot::channel();
                let _h = context.child("starter").spawn(move |_| async move {
                    let _ =
                        Checker::init(wrapped, checker_config("init_first", Binding::Proposer, 64))
                            .await;
                    let _ = done_tx.send(());
                });
                while !faults.parked() && done_rx.try_recv().is_err() {
                    reschedule().await;
                    context.sleep(Duration::from_millis(1)).await;
                }
                faults.parked()
            });
            deterministic::Runner::from(cp).start(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("recover"),
                    checker_config("init_first", Binding::Proposer, 64),
                )
                .await;
                let handle = checker.start();
                assert_eq!(mailbox.tip().await.unwrap(), Epoch::zero());
                assert!(mailbox.key(Epoch::zero(), alice).await.unwrap().is_some());
                assert!(mailbox.key(Epoch::new(1), alice).await.unwrap().is_some());
                drop(mailbox);
                handle.await.unwrap();
            });
            if parked {
                init_parked += 1;
            } else {
                break;
            }
        }
        assert!(
            init_parked >= 1,
            "expected at least one crash cut during initial init"
        );

        // Crash cuts during startup prune (metadata already at tip 2, stale section 0 on disk).
        let mut prune_parked = 0usize;
        for cut in 0..12u64 {
            let runner = deterministic::Runner::seeded(79);
            let ((), pre_cp) = runner.start_and_recover(|context| async move {
                // Create tip 2 metadata and an unpruned section 0 journal blob to simulate interrupted raise.
                let (checker, mailbox) = Checker::init(
                    context.child("setup"),
                    checker_config("init_prune", Binding::Proposer, 64),
                )
                .await;
                let handle = checker.start();
                assert_eq!(
                    mailbox
                        .check_block(p0, vec![(Epoch::zero(), alice, digest, Tag::zero())])
                        .await
                        .unwrap(),
                    vec![false]
                );
                drop(mailbox);
                handle.await.unwrap();
                let mut meta = Metadata::<_, FixedBytes<9>, MetaValue>::init(
                    context.child("bump_meta"),
                    metadata::Config {
                        partition: "init_prune_meta".into(),
                        codec_config: (),
                    },
                )
                .await
                .unwrap();
                meta.put(tip_key(), MetaValue::Tip(2));
                let _ = meta.sync().await.unwrap();
            });
            let (parked, cp) =
                deterministic::Runner::from(pre_cp).start_and_recover(|context| async move {
                    let faults = MutationFaults::default();
                    faults.park_after(cut);
                    let wrapped = MutationFaultContext {
                        inner: context.child("init_prune_cut"),
                        faults: faults.clone(),
                    };
                    let (done_tx, mut done_rx) = oneshot::channel();
                    let _h = context.child("starter").spawn(move |_| async move {
                        let _ = Checker::init(
                            wrapped,
                            checker_config("init_prune", Binding::Proposer, 64),
                        )
                        .await;
                        let _ = done_tx.send(());
                    });
                    while !faults.parked() && done_rx.try_recv().is_err() {
                        reschedule().await;
                        context.sleep(Duration::from_millis(1)).await;
                    }
                    faults.parked()
                });
            deterministic::Runner::from(cp).start(|context| async move {
                let (checker, mailbox) = Checker::init(
                    context.child("recover"),
                    checker_config("init_prune", Binding::Proposer, 64),
                )
                .await;
                let handle = checker.start();
                assert_eq!(mailbox.tip().await.unwrap(), Epoch::new(2));
                assert!(
                    context
                        .scan("init_prune_rejections")
                        .await
                        .unwrap()
                        .is_empty()
                );
                drop(mailbox);
                handle.await.unwrap();
            });
            if parked {
                prune_parked += 1;
            } else {
                break;
            }
        }
        assert!(
            prune_parked >= 1,
            "expected at least one crash cut during startup prune"
        );
    }

    #[test]
    fn rayon_strategy_matches_sequential_for_duplicates_and_rejections() {
        use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};

        let alice = Account::from_bytes([1u8; 32]);
        let bob = Account::from_bytes([2u8; 32]);
        let p0 = Participant::new(0);
        let e0 = Epoch::zero();
        let e_future = Epoch::new(5);
        let d_good = sample_digest(b"rayon-good");
        let d_bad = sample_digest(b"rayon-bad");
        let d_dup_bad_first = sample_digest(b"rayon-dup-bad-first");
        let d_dup_good_first = sample_digest(b"rayon-dup-good-first");

        deterministic::Runner::seeded(42).start(move |context| async move {
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2)))
                .expect("rayon pool must initialize");
            let (checker, mailbox) = Checker::init_with_strategy(
                context.child("checker_rayon"),
                checker_config("rayon_check", Binding::Proposer, 64),
                strategy,
            )
            .await;
            let handle = checker.start();
            let k_alice = mailbox.key(e0, alice).await.unwrap().unwrap();
            let k_bob = mailbox.key(e0, bob).await.unwrap().unwrap();

            let t_good = k_alice.tag(Binding::Proposer, e0, p0, &d_good, 64);
            let t_bad = wrong_tag(k_bob.tag(Binding::Proposer, e0, p0, &d_bad, 64), 64);
            let t_dup_bf_good = k_alice.tag(Binding::Proposer, e0, p0, &d_dup_bad_first, 64);
            let t_dup_bf_bad = wrong_tag(t_dup_bf_good, 64);
            let t_dup_gf_good = k_alice.tag(Binding::Proposer, e0, p0, &d_dup_good_first, 64);
            let t_dup_gf_bad = wrong_tag(t_dup_gf_good, 64);

            let verdicts = mailbox
                .check_block(
                    p0,
                    vec![
                        (e0, alice, d_good, t_good),
                        (e0, bob, d_bad, t_bad),
                        (e0, alice, d_dup_bad_first, t_dup_bf_bad),
                        (e0, alice, d_dup_bad_first, t_dup_bf_good),
                        (e0, alice, d_dup_good_first, t_dup_gf_good),
                        (e0, alice, d_dup_good_first, t_dup_gf_bad),
                        (e_future, alice, d_good, t_good),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(verdicts, vec![true, false, false, false, true, true, false]);

            // Previously rejected digests stay rejected even when a valid tag arrives later.
            let retry = mailbox
                .check_block(
                    p0,
                    vec![
                        (
                            e0,
                            bob,
                            d_bad,
                            k_bob.tag(Binding::Proposer, e0, p0, &d_bad, 64),
                        ),
                        (e0, alice, d_dup_bad_first, t_dup_bf_good),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(retry, vec![false, false]);

            // After stopping the actor, lock-free reads report Stopped.
            handle.abort();
            let _ = handle.await;
            assert!(matches!(mailbox.key(e0, alice).await, Err(Stopped)));
            assert_eq!(
                mailbox.own_tag(e0, alice, d_good, p0, t_good).await,
                Err(Stopped)
            );
        });
    }

    #[test]
    fn fast_path_matches_slow_path_with_duplicates_prior_rejections_and_out_of_window_epochs() {
        use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};

        let alice = Account::from_bytes([11u8; 32]);
        let bob = Account::from_bytes([12u8; 32]);
        let p0 = Participant::new(0);
        let p1 = Participant::new(1);

        deterministic::Runner::seeded(77).start(move |context| async move {
            let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2)))
                .expect("rayon pool must initialize");
            let (checker, mailbox) = Checker::init_with_strategy(
                context.child("checker_fast"),
                checker_config("fast_path_equiv", Binding::Proposer, 64),
                strategy,
            )
            .await;
            let handle = checker.start();

            // Advance tip to epoch 2 so the open window is [1, 3], leaving epoch 0 below floor
            // and epoch 4 above ceiling.
            assert!(mailbox.raise(Epoch::new(2)).await.unwrap());
            let e0 = Epoch::zero();
            let e1 = Epoch::new(1);
            let e2 = Epoch::new(2);
            let e3 = Epoch::new(3);
            let e4 = Epoch::new(4);

            let k_a1 = mailbox.key(e1, alice).await.unwrap().unwrap();
            let k_a2 = mailbox.key(e2, alice).await.unwrap().unwrap();
            let k_b3 = mailbox.key(e3, bob).await.unwrap().unwrap();

            let d1 = sample_digest(b"fp-1");
            let d2 = sample_digest(b"fp-2");
            let d3 = sample_digest(b"fp-3");
            let d_rej = sample_digest(b"fp-rej");

            let t1 = k_a1.tag(Binding::Proposer, e1, p0, &d1, 64);
            let t2 = k_a2.tag(Binding::Proposer, e2, p0, &d2, 64);
            let t3 = k_b3.tag(Binding::Proposer, e3, p0, &d3, 64);

            // Empty rejections + all valid tags + duplicate entries take the fast path.
            let v_all_pass_dups = mailbox
                .check_block(
                    p0,
                    vec![
                        (e1, alice, d1, t1),
                        (e2, alice, d2, t2),
                        (e1, alice, d1, t1),
                        (e3, bob, d3, t3),
                        (e2, alice, d2, t2),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(v_all_pass_dups, vec![true, true, true, true, true]);
            let (_, rej_epochs) = mailbox.stats().await.unwrap();
            assert!(rej_epochs.is_empty());

            // Record one prior rejection for (e2, p0, d_rej).
            let t_rej_good = k_a2.tag(Binding::Proposer, e2, p0, &d_rej, 64);
            let t_rej_bad = wrong_tag(t_rej_good, 64);
            let v_seed_rej = mailbox
                .check_block(p0, vec![(e2, alice, d_rej, t_rej_bad)])
                .await
                .unwrap();
            assert_eq!(v_seed_rej, vec![false]);

            // Non-empty rejections that do NOT match any entry in this block (different digest,
            // and also different proposer p1 with the same digest) still return all-true.
            let t_rej_p1 = k_a2.tag(Binding::Proposer, e2, p1, &d_rej, 64);
            let v_other_proposer = mailbox
                .check_block(
                    p1,
                    vec![(e2, alice, d_rej, t_rej_p1), (e2, alice, d_rej, t_rej_p1)],
                )
                .await
                .unwrap();
            assert_eq!(v_other_proposer, vec![true, true]);

            let v_unrelated_p0 = mailbox
                .check_block(
                    p0,
                    vec![
                        (e1, alice, d1, t1),
                        (e2, alice, d2, t2),
                        (e1, alice, d1, t1),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(v_unrelated_p0, vec![true, true, true]);

            // Block where every tag cryptographically matches, but one entry (duplicated) hits the
            // stored rejection for (e2, p0, d_rej) must drop to the slow path and return false for
            // every occurrence of d_rej without disturbing valid entries.
            let v_hit_prior = mailbox
                .check_block(
                    p0,
                    vec![
                        (e1, alice, d1, t1),
                        (e2, alice, d_rej, t_rej_good),
                        (e2, alice, d2, t2),
                        (e2, alice, d_rej, t_rej_good),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(v_hit_prior, vec![true, false, true, false]);

            // Out-of-window epochs (below floor e0 and above ceiling e4) mixed with valid entries
            // must return false for the out-of-window entries and never record rejections for them.
            let v_window = mailbox
                .check_block(
                    p0,
                    vec![
                        (e0, alice, d1, t1),
                        (e1, alice, d1, t1),
                        (e4, bob, d3, t3),
                        (e3, bob, d3, t3),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(v_window, vec![false, true, false, true]);
            let (_, rej_epochs_after) = mailbox.stats().await.unwrap();
            assert_eq!(rej_epochs_after, vec![e2]);

            // Duplicate entry with first valid and second bad vs first bad and second valid must
            // follow first-occurrence block order.
            let d_gf = sample_digest(b"fp-gf");
            let d_bf = sample_digest(b"fp-bf");
            let t_gf_good = k_a2.tag(Binding::Proposer, e2, p0, &d_gf, 64);
            let t_gf_bad = wrong_tag(t_gf_good, 64);
            let t_bf_good = k_a2.tag(Binding::Proposer, e2, p0, &d_bf, 64);
            let t_bf_bad = wrong_tag(t_bf_good, 64);
            let v_dups = mailbox
                .check_block(
                    p0,
                    vec![
                        (e2, alice, d_gf, t_gf_good),
                        (e2, alice, d_gf, t_gf_bad),
                        (e2, alice, d_bf, t_bf_bad),
                        (e2, alice, d_bf, t_bf_good),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(v_dups, vec![true, true, false, false]);

            drop(mailbox);
            handle.await.unwrap();
        });
    }

    #[test]
    fn checker_fast_path_differential_against_sequential_reference() {
        use commonware_parallel::{Rayon, rayon::ThreadPoolBuilder};
        use commonware_utils::test_rng;
        use rand::RngExt as _;

        fn reference_check_block(
            tip: Epoch,
            binding: Binding,
            tag_bits: u32,
            keys: &HashMap<(Epoch, Account), TagKey>,
            rejections: &mut BTreeMap<Epoch, BTreeSet<(Participant, Sha256Digest)>>,
            proposer: Participant,
            entries: &[CheckEntry],
        ) -> Vec<bool> {
            let (floor, ceiling) = open_window(tip);
            let mut seen: HashMap<(Epoch, Sha256Digest), bool> = HashMap::new();
            let mut verdicts = Vec::with_capacity(entries.len());
            for &(epoch, account, digest, tag) in entries {
                if epoch < floor || epoch > ceiling {
                    verdicts.push(false);
                    continue;
                }
                if let Some(&v) = seen.get(&(epoch, digest)) {
                    verdicts.push(v);
                    continue;
                }
                if rejections
                    .get(&epoch)
                    .is_some_and(|set| set.contains(&(proposer, digest)))
                {
                    seen.insert((epoch, digest), false);
                    verdicts.push(false);
                    continue;
                }
                let expected = keys
                    .get(&(epoch, account))
                    .expect("open window key must exist")
                    .tag(binding, epoch, proposer, &digest, tag_bits);
                if tag == expected {
                    seen.insert((epoch, digest), true);
                    verdicts.push(true);
                } else {
                    seen.insert((epoch, digest), false);
                    rejections
                        .entry(epoch)
                        .or_default()
                        .insert((proposer, digest));
                    verdicts.push(false);
                }
            }
            verdicts
        }

        for (binding_idx, binding) in [Binding::None, Binding::Proposer].into_iter().enumerate() {
            deterministic::Runner::seeded(900 + binding_idx as u64).start(
                move |context| async move {
                    let mut rng = test_rng();
                    let strategy = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2)))
                        .expect("rayon pool must initialize");
                    let (checker, mailbox) = Checker::init_with_strategy(
                        context.child("checker_diff"),
                        checker_config(&format!("diff_{binding_idx}"), binding, 64),
                        strategy,
                    )
                    .await;
                    let handle = checker.start();

                    let accounts: Vec<Account> =
                        (1..=8u8).map(|b| Account::from_bytes([b; 32])).collect();
                    let proposers = [
                        Participant::new(0),
                        Participant::new(1),
                        Participant::new(2),
                    ];
                    let digests: Vec<Sha256Digest> = (0..64u32)
                        .map(|i| sample_digest(&i.to_be_bytes()))
                        .collect();

                    let mut tip = Epoch::new(2);
                    assert!(mailbox.raise(tip).await.unwrap());
                    let mut ref_rejections: BTreeMap<Epoch, BTreeSet<(Participant, Sha256Digest)>> =
                        BTreeMap::new();
                    let mut keys: HashMap<(Epoch, Account), TagKey> = HashMap::new();
                    for e in 1..=3u64 {
                        let epoch = Epoch::new(e);
                        for &acct in &accounts {
                            keys.insert(
                                (epoch, acct),
                                mailbox.key(epoch, acct).await.unwrap().unwrap(),
                            );
                        }
                    }

                    // 1. Empty block.
                    let empty_v = mailbox.check_block(proposers[0], Vec::new()).await.unwrap();
                    assert!(empty_v.is_empty());
                    assert_eq!(mailbox.rejection_snapshot().await.unwrap(), ref_rejections);

                    // 2. Stored rejection in the LAST position of a 2,048-entry all-valid-tag block
                    //    (catches any fast-path scan that stops early or drops the tail chunk).
                    let tail_digest = sample_digest(b"tail-stored-rej");
                    let tail_epoch = Epoch::new(2);
                    let tail_acct = accounts[0];
                    let tail_good = keys[&(tail_epoch, tail_acct)].tag(
                        binding,
                        tail_epoch,
                        proposers[0],
                        &tail_digest,
                        64,
                    );
                    let tail_bad = wrong_tag(tail_good, 64);
                    let seed_entry = vec![(tail_epoch, tail_acct, tail_digest, tail_bad)];
                    let got_seed = mailbox
                        .check_block(proposers[0], seed_entry.clone())
                        .await
                        .unwrap();
                    let exp_seed = reference_check_block(
                        tip,
                        binding,
                        64,
                        &keys,
                        &mut ref_rejections,
                        proposers[0],
                        &seed_entry,
                    );
                    assert_eq!(got_seed, exp_seed);

                    let mut large_entries = Vec::with_capacity(2048);
                    for i in 0..2047usize {
                        let e = Epoch::new(1 + (i % 3) as u64);
                        let acct = accounts[i % accounts.len()];
                        let d = digests[i % digests.len()];
                        let tag = keys[&(e, acct)].tag(binding, e, proposers[0], &d, 64);
                        large_entries.push((e, acct, d, tag));
                    }
                    large_entries.push((tail_epoch, tail_acct, tail_digest, tail_good));
                    let got_large = mailbox
                        .check_block(proposers[0], large_entries.clone())
                        .await
                        .unwrap();
                    let exp_large = reference_check_block(
                        tip,
                        binding,
                        64,
                        &keys,
                        &mut ref_rejections,
                        proposers[0],
                        &large_entries,
                    );
                    assert_eq!(got_large, exp_large);
                    assert!(!got_large[2047]);
                    assert!(got_large[..2047].iter().all(|&ok| ok));
                    assert_eq!(mailbox.rejection_snapshot().await.unwrap(), ref_rejections);

                    // 3. Same (proposer, digest) in a DIFFERENT epoch (e1 vs stored rejection in e2)
                    //    must pass through the fast path cleanly.
                    let other_epoch = Epoch::new(1);
                    let other_tag = keys[&(other_epoch, tail_acct)].tag(
                        binding,
                        other_epoch,
                        proposers[0],
                        &tail_digest,
                        64,
                    );
                    let other_entries = vec![(other_epoch, tail_acct, tail_digest, other_tag)];
                    let got_other = mailbox
                        .check_block(proposers[0], other_entries.clone())
                        .await
                        .unwrap();
                    let exp_other = reference_check_block(
                        tip,
                        binding,
                        64,
                        &keys,
                        &mut ref_rejections,
                        proposers[0],
                        &other_entries,
                    );
                    assert_eq!(got_other, exp_other);
                    assert_eq!(got_other, vec![true]);

                    // 4. Randomized multi-block differential workload covering all-valid fast-path
                    //    blocks, mixed valid/bad blocks, duplicates, out-of-window epochs, and raises.
                    for step in 0..40usize {
                        if step == 20 {
                            tip = Epoch::new(3);
                            assert!(mailbox.raise(tip).await.unwrap());
                            let (floor, ceiling) = open_window(tip);
                            ref_rejections.retain(|&e, _| e >= floor);
                            for &acct in &accounts {
                                keys.insert(
                                    (ceiling, acct),
                                    mailbox.key(ceiling, acct).await.unwrap().unwrap(),
                                );
                            }
                        }

                        let (floor, ceiling) = open_window(tip);
                        let proposer = proposers[rng.random_range(0..proposers.len())];
                        let all_valid_mode = step % 3 == 0;
                        let n_entries = rng.random_range(1usize..=96);
                        let mut entries = Vec::with_capacity(n_entries);
                        for _ in 0..n_entries {
                            let epoch = if all_valid_mode || rng.random_range(0..10u8) != 0 {
                                Epoch::new(rng.random_range(floor.get()..=ceiling.get()))
                            } else if rng.random::<bool>() {
                                Epoch::new(floor.get().saturating_sub(1))
                            } else {
                                Epoch::new(ceiling.get() + 1)
                            };
                            let acct = accounts[rng.random_range(0..accounts.len())];
                            let digest = digests[rng.random_range(0..24)];
                            let tag = keys.get(&(epoch, acct)).map_or_else(Tag::zero, |k| {
                                let good = k.tag(binding, epoch, proposer, &digest, 64);
                                if all_valid_mode || rng.random_range(0..8u8) != 0 {
                                    good
                                } else {
                                    wrong_tag(good, 64)
                                }
                            });
                            entries.push((epoch, acct, digest, tag));
                        }

                        let got = mailbox
                            .check_block(proposer, entries.clone())
                            .await
                            .unwrap();
                        let expected = reference_check_block(
                            tip,
                            binding,
                            64,
                            &keys,
                            &mut ref_rejections,
                            proposer,
                            &entries,
                        );
                        assert_eq!(
                            got, expected,
                            "verdict mismatch at step {step} ({binding:?})"
                        );
                        assert_eq!(
                            mailbox.rejection_snapshot().await.unwrap(),
                            ref_rejections,
                            "rejection set mismatch at step {step} ({binding:?})"
                        );
                    }

                    drop(mailbox);
                    handle.await.unwrap();
                },
            );
        }
    }
}
