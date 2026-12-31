//! Statically dispatched database backends for the database-adapter matrix.
//!
//! A backend owns only what differs between adapter classes: the concrete
//! database type and its configuration, the valid workload one block applies
//! to a batch, the extraction of a block's [`StateCommitment`] from a
//! merkleized batch, its conversion to the adapter's exact sync target, the
//! canonical root of the applied database, and the read-back that I14
//! judges. The keyed adapters, `any` and `current`, read their keys back and
//! judge them against the keyed workload's closed form; the standard
//! append-only adapters, immutable and keyless, read their writes back from
//! the operation log and judge them against the append-only closed form; the
//! compact adapters support no historical reads and judge only their log's
//! size and their root. The commitment itself is one
//! type for every backend, so the block consensus carries does not vary with
//! the backend. Everything else (runtime setup, networking, scheduling,
//! waiters, reporting, and the invariants) is shared, and the stateful actor
//! and its adapter are monomorphized per backend, so no trait object sits on
//! the path through the system under test.
//!
//! Every backend uses a fixed-size QMDB variant, which covers the adapter
//! class without multiplying the search space.

use super::{
    Digest, IO_BUFFER_SIZE, QMDB_INIT_BUFFER, QMDB_INIT_CONCURRENCY,
    storage_io::{Partition, StorageFaultContext},
    yielding_sync::YieldingSyncContext,
};
#[cfg(any(
    feature = "stateful-cert-mock-restarts",
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-cert-mock-state-sync",
    feature = "stateful-cert-mock-twins",
    feature = "stateful-cert-mock-twins-coding",
    feature = "stateful-db-sync",
    feature = "stateful-probe"
))]
pub(super) use any_backend::Any;
use commonware_codec::{
    Buf, Codec, EncodeSize, Error as CodecError, FixedSize, MaxEncodeSize, Read, ReadExt as _,
    Write,
};
use commonware_consensus::types::{Height, View};
use commonware_cryptography::{Hasher, Sha256};
use commonware_glue::stateful::{
    ExecutionError,
    db::{
        ManagedDb, Merkleized as _, Reader, Single, StateSyncDb, Unmerkleized as _,
        p2p as qmdb_resolver,
    },
};
use commonware_parallel::Sequential;
use commonware_runtime::{BufMut, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{fixed::Config as FixedLogConfig, variable::Config as VariableLogConfig},
    },
    merkle::Location,
    mmr,
    qmdb::{
        self, ProofExt as _,
        sync::{Source, Target},
    },
};
use commonware_utils::{NZU64, non_empty_range, range::NonEmptyRange};
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
pub(super) use current_backend::Current;
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
pub(super) use immutable_backend::{ImmutableCompact, ImmutableStandard};
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
pub(super) use keyless_backend::{KeylessCompact, KeylessStandard};
use std::{
    collections::BTreeMap,
    fmt::{self, Debug},
    future::Future,
    iter,
    num::{NonZeroU16, NonZeroU64},
};

/// Items per storage blob of the standard adapters' operation logs.
const LOG_BLOB_ITEMS: NonZeroU64 = NZU64!(7);

/// Witness entries per journal section of the compact adapters.
const WITNESS_SECTION_ITEMS: NonZeroU64 = NZU64!(7);

/// The runtime every database runs under: the deterministic runtime, with
/// syncs that wait the turns of the driver's [`super::yielding_sync::scope`],
/// under the storage faults of a victim node's plan
/// ([`super::storage_io::wrap`]) or none ([`super::storage_io::passthrough`]).
pub(super) type Runtime = StorageFaultContext<YieldingSyncContext<deterministic::Context>>;

/// The resolver mailbox the stateful actor hands a backend's database.
pub(super) type Resolver<B> = qmdb_resolver::Mailbox<mmr::Family, <B as Backend>::Op, Digest>;

/// Unmerkleized batches handed to the application.
pub(super) type Batches<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Unmerkleized;

/// Merkleized batches produced by the application.
pub(super) type MerkleizedBatches<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Merkleized;

/// The adapter's exact sync target.
pub(super) type SyncTarget<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::SyncTarget;

/// The database configuration.
pub(super) type Config<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Config;

/// The single-database set every node manages.
pub(super) type Databases<B> = Single<<B as Backend>::Db>;

/// Read-only database handles handed to `finalized`.
pub(super) type Readers<B> = Reader<<B as Backend>::Db>;

/// What a block commits to: the canonical state its execution produced and
/// the exact sync target the stateful actor checks it against, in one shape
/// every backend fills. The canonical root and the sync target's root may
/// coincide, as they do for `any`, or be distinct, as they are for `current`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StateCommitment {
    /// The canonical root of the state, the observable I2 compares.
    pub(super) root: Digest,
    /// The root the sync target names. The operations root for `current`;
    /// the canonical root everywhere else.
    pub(super) sync_root: Digest,
    /// The operation range the sync target covers, ending at the database
    /// size. A compact adapter's target covers only its last commit.
    pub(super) range: NonEmptyRange<Location<mmr::Family>>,
}

impl StateCommitment {
    /// A commitment over a sync target whose canonical root is the target's
    /// root, as it is for every adapter but `current`.
    fn from_target(target: Target<mmr::Family, Digest>) -> Self {
        Self {
            root: target.root,
            sync_root: target.root,
            range: target.range,
        }
    }

    /// A commitment over a compact adapter whose last commit ends at `size`
    /// with canonical root `root`. Its sync target covers only that commit,
    /// and a compact database always holds at least its initial commit, so
    /// `size` is never zero.
    fn compact(root: Digest, size: Location<mmr::Family>) -> Self {
        Self {
            root,
            sync_root: root,
            range: NonEmptyRange::new(size - 1..size).expect("compact database size is never zero"),
        }
    }

    /// The journaled sync target this commitment names.
    fn journaled_target(&self) -> Target<mmr::Family, Digest> {
        Target {
            root: self.sync_root,
            range: self.range.clone(),
        }
    }

    /// The compact sync target this commitment names.
    fn compact_target(&self) -> Target<mmr::Family, Digest> {
        self.journaled_target()
    }
}

impl Write for StateCommitment {
    fn write(&self, buf: &mut impl BufMut) {
        self.root.write(buf);
        self.sync_root.write(buf);
        self.range.write(buf);
    }
}

impl EncodeSize for StateCommitment {
    fn encode_size(&self) -> usize {
        self.root.encode_size() + self.sync_root.encode_size() + self.range.encode_size()
    }
}

impl MaxEncodeSize for StateCommitment {
    const MAX_ENCODE_SIZE: usize =
        Digest::SIZE + Digest::SIZE + NonEmptyRange::<Location<mmr::Family>>::MAX_ENCODE_SIZE;
}

impl Read for StateCommitment {
    type Cfg = ();

    /// Decoding enforces what construction guarantees: a non-empty range of
    /// valid locations, so a commitment off the wire always names a target.
    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let root = Digest::read(buf)?;
        let sync_root = Digest::read(buf)?;
        let range = NonEmptyRange::<Location<mmr::Family>>::read(buf)?;
        if !range.start().is_valid() || !range.end().is_valid() {
            return Err(CodecError::Invalid(
                "StateCommitment",
                "range exceeds the maximum location",
            ));
        }
        Ok(Self {
            root,
            sync_root,
            range,
        })
    }
}

/// The inputs one block's execution is a pure function of.
#[derive(Clone, Debug)]
pub(super) struct Transition {
    /// The view of the block being executed.
    pub(super) view: View,
    /// The parent block's digest.
    pub(super) parent: Digest,
    /// The height of the block being executed.
    pub(super) height: Height,
    /// The state transition to apply. The correct application and the
    /// faulty one differ only here.
    pub(super) bump: u64,
    /// Whether the workload records the block's [`branch_tag`]: under the
    /// branch key in a keyed workload, beside the value in the others.
    pub(super) branch_key: bool,
}

impl Transition {
    /// The same block under a different state transition.
    pub(super) fn with_bump(&self, bump: u64) -> Self {
        Self {
            bump,
            ..self.clone()
        }
    }

    /// A key no valid finalized history writes twice: it names the block's
    /// view, parent, and height, all of which are unique along a chain.
    fn fresh_key(&self) -> Digest {
        Sha256::hash(&[
            b"fresh",
            self.parent.as_ref(),
            &self.height.get().to_be_bytes(),
            &self.view.get().to_be_bytes(),
        ])
    }

    /// The value one block records under an append-only workload, with the
    /// block's [`branch_tag`] beside it under the branch key.
    fn value(&self) -> Digest {
        #[allow(unused_mut)]
        let mut value = self.height.get().wrapping_add(self.bump);
        #[cfg(test)]
        if let Some(plant::Workload::ValueAbove(_)) = plant::workload(self.height.get()) {
            value += 1;
        }
        if self.branch_key {
            tagged(value, branch_tag(&self.parent, self.view))
        } else {
            u64_to_digest(value)
        }
    }
}

/// The tag of the block with parent `parent` at view `view`. Two siblings at
/// one height differ in their parent or their view, so they record different
/// tags, and their states differ.
pub(super) fn branch_tag(parent: &Digest, view: View) -> u64 {
    digest_to_u64(&Sha256::hash(&[
        b"branch",
        parent.as_ref(),
        &view.get().to_be_bytes(),
    ]))
}

/// `value` with `tag` in the eight bytes after it.
fn tagged(value: u64, tag: u64) -> Digest {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&value.to_be_bytes());
    bytes[8..16].copy_from_slice(&tag.to_be_bytes());
    Digest::from(bytes)
}

/// `digest` without the tag [`tagged`] puts in it.
fn untagged(digest: Digest) -> Digest {
    let mut bytes: [u8; 32] = digest.as_ref().try_into().expect("digest is 32 bytes");
    bytes[8..16].fill(0);
    Digest::from(bytes)
}

/// One database-adapter class.
pub(super) trait Backend: Clone + Send + Sync + 'static {
    /// Label this backend reports under.
    const NAME: &'static str;

    /// The operation the database serves to state-syncing peers.
    type Op: Codec<Cfg = ()> + FixedSize + Send + Sync + Clone + 'static;

    /// The concrete database.
    type Db: StateSyncDb<
            Runtime,
            Resolver<Self>,
            Snapshot: Source<
                Family = mmr::Family,
                Digest = Digest,
                Op = Self::Op,
                Error = qmdb::Error<mmr::Family>,
            >,
        > + Source<
            Family = mmr::Family,
            Digest = Digest,
            Op = Self::Op,
            Error = qmdb::Error<mmr::Family>,
        > + 'static;

    /// The database configuration for one engine's storage partitions.
    fn config(prefix: &str, page_cache: CacheRef) -> Config<Self>;

    /// Every storage partition of the database [`Self::config`] configures
    /// under `prefix`, with the page size of its paged blobs when the
    /// configuration's page cache holds pages of `page_size`; a partition of
    /// a metadata store is one only a flip of both copies lands in
    /// ([`Partition::metadata`]).
    fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition>;

    /// The commitment the genesis block carries, matching a freshly
    /// initialized database.
    fn initial() -> StateCommitment;

    /// Execute one block against its batches and merkleize the result.
    fn execute(
        transition: Transition,
        batches: Batches<Self>,
    ) -> impl Future<Output = Result<MerkleizedBatches<Self>, ExecutionError>> + Send;

    /// The commitment a merkleized batch produces.
    fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment;

    /// The exact sync target a block commitment names.
    fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self>;

    /// The canonical root of the applied database, the observable I2 compares.
    fn canonical_root(db: &Self::Db) -> Digest;

    /// The oldest operation location the applied database still retains, or
    /// `None` for an adapter that keeps no operation history to observe.
    fn oldest_retained(db: &Self::Db) -> Option<u64>;

    /// The location pruning to this commitment's sync target retains from,
    /// or `None` for an adapter whose retention is not observable.
    fn prune_floor(commitment: &StateCommitment) -> Option<u64>;

    /// Whether I14 reads the workload's state back from this adapter.
    const READS_BACK: bool;

    /// Read the applied database's state back and judge it against the
    /// closed form of `plan`. `None` means the adapter has nothing to read
    /// back.
    fn read_back(db: &Self::Db, plan: &FoldPlan) -> impl Future<Output = Option<StateFold>> + Send;
}

/// The retention observables of a journaled adapter: its operation log's
/// lower bound, and the sync target's range start pruning retains from.
macro_rules! journaled_retention {
    () => {
        fn oldest_retained(db: &Self::Db) -> Option<u64> {
            Some(db.bounds().start.as_u64())
        }

        fn prune_floor(commitment: &StateCommitment) -> Option<u64> {
            Some(commitment.range.start().as_u64())
        }
    };
}

/// The retention observables of a compact adapter, which keeps only Merkle
/// peaks and witnesses and exposes no operation history.
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
macro_rules! compact_retention {
    () => {
        fn oldest_retained(_db: &Self::Db) -> Option<u64> {
            None
        }

        fn prune_floor(_commitment: &StateCommitment) -> Option<u64> {
            None
        }
    };
}

/// The read-back of a compact adapter, which supports no historical reads:
/// it reads no write, and judges the log's size and the root
/// ([`FoldPlan::judge_compact`]).
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
macro_rules! compact_read_back {
    () => {
        const READS_BACK: bool = true;

        async fn read_back(db: &Self::Db, plan: &FoldPlan) -> Option<StateFold> {
            Some(plan.judge_compact(db.size().as_u64(), proof_root(plan.height, db.root())))
        }
    };
}

/// The keyed workload of `any` and `current`, and its read-back. The module
/// that expands it defines `prove`, which proves the state a sweep reads
/// against the database's root.
macro_rules! keyed_state {
    () => {
        /// Bump a counter, record the height, open the accounts at height 1
        /// or move a balance between two of them, and insert or delete one
        /// pool key.
        async fn execute(
            transition: Transition,
            mut batches: Batches<Self>,
        ) -> Result<MerkleizedBatches<Self>, ExecutionError> {
            let height = transition.height.get();
            #[allow(unused_mut)]
            let (mut bump, mut record, mut credit, mut pool) =
                (transition.bump, true, true, Some(pool_write(height)));
            #[cfg(test)]
            match plant::workload(height) {
                Some(plant::Workload::CounterAbove(_)) => bump += 1,
                Some(plant::Workload::SkipHeightKey(_)) => record = false,
                Some(plant::Workload::DebitOnly(_)) => credit = false,
                Some(plant::Workload::KeepPooled(_)) => {
                    pool = pool.filter(|(_, value)| value.is_some())
                }
                Some(plant::Workload::SkipReinsert(_)) => {
                    pool = pool.filter(|(_, value)| value.is_none())
                }
                Some(plant::Workload::ValueAbove(_) | plant::Workload::RewriteAccount(_))
                | None => {}
            }
            let read = async |batches: &Batches<Self>, key: Digest| {
                Ok::<_, ExecutionError>(
                    batches
                        .get(&key)
                        .await?
                        .map_or(0, |value| digest_to_u64(&value)),
                )
            };
            let counter = read(&batches, counter_key()).await?;
            batches = batches.write(
                counter_key(),
                Some(u64_to_digest(counter.wrapping_add(bump))),
            );
            if record {
                batches = batches.write(height_key(height), Some(u64_to_digest(height)));
            }
            if height == 1 {
                for account in 0..ACCOUNTS {
                    batches =
                        batches.write(account_key(account), Some(u64_to_digest(INITIAL_BALANCE)));
                }
            } else {
                let (from, to, amount) = transfer(height);
                let debited = read(&batches, account_key(from))
                    .await?
                    .wrapping_sub(amount);
                let credited = read(&batches, account_key(to)).await?.wrapping_add(amount);
                batches = batches.write(account_key(from), Some(u64_to_digest(debited)));
                if credit {
                    batches = batches.write(account_key(to), Some(u64_to_digest(credited)));
                }
                #[cfg(test)]
                if let Some(plant::Workload::RewriteAccount(_)) = plant::workload(height) {
                    let untouched = account_key((from + 2) % ACCOUNTS);
                    let balance = read(&batches, untouched).await?;
                    batches = batches.write(untouched, Some(u64_to_digest(balance)));
                }
            }
            if let Some((slot, value)) = pool {
                batches = batches.write(pool_key(slot), value.map(u64_to_digest));
            }
            if transition.branch_key {
                let tag = branch_tag(&transition.parent, transition.view);
                batches = batches.write(branch_key(), Some(u64_to_digest(tag)));
            }
            batches.merkleize().await.map_err(Into::into)
        }

        const READS_BACK: bool = true;

        /// Read every key of the plan, and on a sweep prove the state with
        /// the module's `prove`.
        async fn read_back(db: &Self::Db, plan: &FoldPlan) -> Option<StateFold> {
            let read = observed(
                plan.height,
                Ok(db
                    .get_many(&plan.keys())
                    .await
                    .unwrap_or_else(|error| read_failed(error))),
            );
            let proved = if plan.sweep {
                prove(db, plan).await
            } else {
                Ok(())
            };
            Some(plan.judge(read, proved))
        }
    };
}

/// The key the keyed workload keeps its counter under.
pub(super) fn counter_key() -> Digest {
    Sha256::hash(&[b"counter"])
}

/// The key the keyed workload keeps the last block's [`branch_tag`] under.
pub(super) fn branch_key() -> Digest {
    Sha256::hash(&[b"branch"])
}

/// The key the keyed workload records height `height` under.
pub(super) fn height_key(height: u64) -> Digest {
    Sha256::hash(&[&height.to_be_bytes()])
}

/// The accounts the keyed workload moves balances between.
const ACCOUNTS: u64 = 4;

/// The balance every account opens with at height 1, so the accounts hold
/// `ACCOUNTS * INITIAL_BALANCE` together at every height from 1 on.
const INITIAL_BALANCE: u64 = 1_000_000;

/// The keys the keyed workload inserts, deletes, and re-inserts in turn.
const POOL: u64 = 3;

/// The key the keyed workload keeps account `account` under.
pub(super) fn account_key(account: u64) -> Digest {
    Sha256::hash(&[b"account", &account.to_be_bytes()])
}

/// The key the keyed workload keeps pool slot `slot` under.
pub(super) fn pool_key(slot: u64) -> Digest {
    Sha256::hash(&[b"pool", &slot.to_be_bytes()])
}

/// The transfer of height `height`, above 1: the account debited, the
/// account credited, and the amount.
const fn transfer(height: u64) -> (u64, u64, u64) {
    (height % ACCOUNTS, (height + 1) % ACCOUNTS, 1 + height % 3)
}

/// The pool write of height `height`, from 1: the slot, and the value it
/// inserts, or `None` for a delete. Each slot is written every `POOL`
/// heights, inserted and deleted in turn, so a delete never meets an absent
/// key and a re-insert brings a new value.
const fn pool_write(height: u64) -> (u64, Option<u64>) {
    let (slot, phase) = ((height - 1) % POOL, (height - 1) / POOL);
    (slot, if phase % 2 == 0 { Some(height) } else { None })
}

/// The balance of `account` once `height` is applied, a function of the
/// height alone.
fn balance(account: u64, height: u64) -> Option<u64> {
    (height >= 1).then(|| {
        (2..=height).fold(INITIAL_BALANCE, |balance, at| {
            let (from, to, amount) = transfer(at);
            match account {
                _ if account == from => balance.wrapping_sub(amount),
                _ if account == to => balance.wrapping_add(amount),
                _ => balance,
            }
        })
    })
}

/// The value pool slot `slot` holds once `height` is applied: its last
/// write at or below the height.
const fn pooled(slot: u64, height: u64) -> Option<u64> {
    if height <= slot {
        return None;
    }
    pool_write(height - (height - 1 - slot) % POOL).1
}

/// One key or write the read-back of I14 judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FoldKey {
    /// The counter key.
    Counter,
    /// The key of an account.
    Account(u64),
    /// The key of a pool slot.
    Pool(u64),
    /// The height key of a height.
    Height(u64),
    /// The branch key.
    Branch,
    /// The write of a height in an append-only workload.
    Write(u64),
}

impl fmt::Display for FoldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Counter => f.write_str("the counter key"),
            Self::Account(account) => write!(f, "the key of account {account}"),
            Self::Pool(slot) => write!(f, "the key of pool slot {slot}"),
            Self::Height(height) => write!(f, "the height key of {height}"),
            Self::Branch => f.write_str("the branch key"),
            Self::Write(height) => write!(f, "the write of height {height}"),
        }
    }
}

/// A value as a mismatch shows it: the integer the workload wrote when the
/// digest encodes one, with its branch tag when it carries one, its hex
/// otherwise, or "nothing".
fn shown(value: Option<Digest>) -> String {
    match value {
        None => "nothing".to_string(),
        Some(digest) if digest == u64_to_digest(digest_to_u64(&digest)) => {
            digest_to_u64(&digest).to_string()
        }
        Some(digest) if untagged(digest) == u64_to_digest(digest_to_u64(&digest)) => {
            let tag: [u8; 8] = digest.as_ref()[8..16]
                .try_into()
                .expect("digest is 32 bytes");
            format!(
                "{} tagged {:016x}",
                digest_to_u64(&digest),
                u64::from_be_bytes(tag)
            )
        }
        Some(digest) => digest.to_string(),
    }
}

/// How a read-back departed from the closed form of its workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FoldMismatch {
    /// The read failed, or returned a value count other than the key count.
    Read(String),
    /// The accounts read held another total than the one they opened with.
    Conservation { found: u64 },
    /// A key held a value other than the closed form's. `None` means absent.
    Value {
        key: FoldKey,
        expected: Option<u64>,
        found: Option<Digest>,
    },
    /// A proof against the database's root failed, or the state it proved
    /// departed from the closed form.
    Proof(String),
    /// The append-only log did not have the size or layout the closed form
    /// gives it.
    Log(String),
    /// The database's root was not the root the applied block committed to.
    Root { committed: Digest, found: Digest },
}

impl fmt::Display for FoldMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(f, "the read-back failed: {error}"),
            Self::Conservation { found } => write!(
                f,
                "the accounts held {found} together, expected {}",
                ACCOUNTS * INITIAL_BALANCE
            ),
            Self::Value {
                key,
                expected,
                found,
            } => write!(
                f,
                "{key} held {}, expected {}",
                shown(*found),
                shown(expected.map(u64_to_digest)),
            ),
            Self::Proof(error) => write!(f, "the proof failed: {error}"),
            Self::Log(error) => write!(f, "the log departed from its layout: {error}"),
            Self::Root { committed, found } => write!(
                f,
                "the database's root is {found}, the block committed to {committed}"
            ),
        }
    }
}

/// What one read-back of a workload's state found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StateFold {
    /// The height the database held.
    pub(super) height: u64,
    /// The value the counter key held, if any.
    pub(super) counter: Option<u64>,
    /// The keys or writes read.
    pub(super) keys: usize,
    /// The first departure from the closed form, in the order the checks run.
    pub(super) mismatch: Option<FoldMismatch>,
}

/// What an append-only read-back found for its writes, in height order: the
/// values of the operations a proof authenticated, then the values read back
/// through the database's own reads.
type Writes = (Vec<Option<Digest>>, Vec<Option<Digest>>);

/// The keys one read-back covers and the closed form of I14 they are judged
/// against. A database that applied `height` under the correct bump holds:
/// - in the keyed workload, the counter key with `height`, every account
///   with its [`balance`], every pool slot with its [`pooled`] value, the
///   height key of every `k` in `1..=height` with `k`, and no height key
///   above `height`;
/// - in an append-only workload, the write of every `k` in `1..=height` at
///   location `2k - 1` with `k + 1`, behind the initial commit and with a
///   commit after each write, and nothing beyond location `2 * height`.
///
/// A compact adapter keeps no history, so its read-back judges only the
/// log's size and, when the plan names one, the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FoldPlan {
    height: u64,
    /// The lowest height key or write read.
    lowest: u64,
    /// The highest height key read; the keys above `height` must be absent.
    highest: u64,
    /// Whether this read-back covers every height and proves what it reads.
    sweep: bool,
    /// Under the branch key, the [`branch_tag`] of the block at `height`.
    branch: Option<u64>,
    /// The root the block at `height` committed to, which a compact
    /// adapter's database must hold.
    root: Option<Digest>,
}

impl FoldPlan {
    /// A read-back at `height` of the counter, the accounts, the pool, every
    /// height key or write in `1..=height` if `sweep` and that of `height`
    /// alone otherwise, and of the height keys `height + 1..=absent_through`.
    /// A sweep also proves what it reads against the database's root.
    pub(super) fn new(height: u64, absent_through: u64, sweep: bool) -> Self {
        Self {
            height,
            lowest: if sweep { 1 } else { height.max(1) },
            highest: absent_through.max(height),
            sweep,
            branch: None,
            root: None,
        }
    }

    /// This read-back under the branch key, with `branch` the
    /// [`branch_tag`] of the block at its height; `None` without the key.
    /// The keyed workload's branch key must hold it, and an append-only
    /// workload's write of the height must carry it. An older write carries
    /// the tag of a block the plan does not name, so only its value is
    /// judged.
    pub(super) const fn with_branch(mut self, branch: Option<u64>) -> Self {
        self.branch = branch;
        self
    }

    /// This read-back of the database that applied the block committing to
    /// `root`. Only a compact adapter judges it: the others prove what they
    /// read against the database's root instead.
    pub(super) const fn with_root(mut self, root: Digest) -> Self {
        self.root = Some(root);
        self
    }

    /// Every key the keyed workload's read-back reads, in order, with the
    /// value the closed form gives it.
    fn expected(&self) -> impl Iterator<Item = (FoldKey, Option<u64>)> + '_ {
        let height = self.height;
        iter::once((FoldKey::Counter, (height > 0).then_some(height)))
            .chain(
                (0..ACCOUNTS)
                    .map(move |account| (FoldKey::Account(account), balance(account, height))),
            )
            .chain((0..POOL).map(move |slot| (FoldKey::Pool(slot), pooled(slot, height))))
            .chain(
                self.branch
                    .filter(|_| height > 0)
                    .map(|tag| (FoldKey::Branch, Some(tag))),
            )
            .chain(
                (self.lowest..=self.highest)
                    .map(move |key| (FoldKey::Height(key), (key <= height).then_some(key))),
            )
    }

    /// The keyed workload's whole state once the height is applied: every
    /// key it holds, with its value.
    fn active(&self) -> BTreeMap<Digest, (FoldKey, u64)> {
        let height = self.height;
        let mut active = BTreeMap::new();
        if height == 0 {
            return active;
        }
        let mut hold = |key: FoldKey, value: Option<u64>| {
            if let Some(value) = value {
                active.insert(key.digest(), (key, value));
            }
        };
        hold(FoldKey::Counter, Some(height));
        for account in 0..ACCOUNTS {
            hold(FoldKey::Account(account), balance(account, height));
        }
        for slot in 0..POOL {
            hold(FoldKey::Pool(slot), pooled(slot, height));
        }
        hold(FoldKey::Branch, self.branch);
        for key in 1..=height {
            hold(FoldKey::Height(key), Some(key));
        }
        active
    }

    /// The first departure of a proven state, every key with its value, from
    /// the keyed workload's whole state.
    fn departure(&self, proved: &BTreeMap<Digest, Digest>) -> Option<String> {
        let active = self.active();
        active
            .iter()
            .find(|(digest, (_, value))| proved.get(*digest) != Some(&u64_to_digest(*value)))
            .map(|(digest, (key, value))| {
                format!(
                    "{key} proved {}, expected {value}",
                    shown(proved.get(digest).copied())
                )
            })
            .or_else(|| {
                proved
                    .keys()
                    .find(|digest| !active.contains_key(*digest))
                    .map(|digest| format!("the key {digest} proved present, expected absent"))
            })
    }

    /// The keys to read, in the order [`Self::judge`] expects their values.
    pub(super) fn keys(&self) -> Vec<Digest> {
        self.expected().map(|(key, _)| key.digest()).collect()
    }

    /// [`Self::keys`], each with the key it names.
    #[cfg(test)]
    pub(super) fn named_keys(&self) -> Vec<(FoldKey, Digest)> {
        self.expected()
            .map(|(key, _)| (key, key.digest()))
            .collect()
    }

    /// Judge the values [`Self::keys`] held, and the verdict of the proofs
    /// the backend took of them, against the closed form: first the read,
    /// then the accounts' total, then each key in order, then the proofs.
    pub(super) fn judge(
        &self,
        read: Result<Vec<Option<Digest>>, qmdb::Error<mmr::Family>>,
        proved: Result<(), String>,
    ) -> StateFold {
        let keys = self.expected().count();
        let mut fold = StateFold {
            height: self.height,
            counter: None,
            keys,
            mismatch: None,
        };
        let values = match read {
            Ok(values) if values.len() == keys => values,
            Ok(values) => {
                fold.mismatch = Some(FoldMismatch::Read(format!(
                    "{} values for {keys} keys",
                    values.len()
                )));
                return fold;
            }
            Err(error) => {
                fold.mismatch = Some(FoldMismatch::Read(error.to_string()));
                return fold;
            }
        };
        fold.counter = values[0].map(|value| digest_to_u64(&value));
        let balances: Option<Vec<u64>> = values[1..=ACCOUNTS as usize]
            .iter()
            .map(|value| value.map(|value| digest_to_u64(&value)))
            .collect();
        fold.mismatch = balances
            .map(|balances| balances.into_iter().fold(0u64, u64::wrapping_add))
            .filter(|total| self.height > 0 && *total != ACCOUNTS * INITIAL_BALANCE)
            .map(|found| FoldMismatch::Conservation { found })
            .or_else(|| {
                self.expected()
                    .zip(values)
                    .find(|((_, expected), found)| *found != expected.map(u64_to_digest))
                    .map(|((key, expected), found)| FoldMismatch::Value {
                        key,
                        expected,
                        found,
                    })
            })
            .or_else(|| proved.err().map(FoldMismatch::Proof));
        fold
    }

    /// Judge an append-only log of `size` operations whose writes from height
    /// `first` on, in order, held `read`: the values of the operations a
    /// proof authenticated (`None` for one that is not a write), then the
    /// values read back through the database's own reads. Writes below
    /// `first` were pruned and are not judged.
    fn judge_writes(&self, size: u64, first: u64, read: Result<Writes, FoldMismatch>) -> StateFold {
        let writes = (self.height + 1).saturating_sub(first);
        let mut fold = StateFold {
            height: self.height,
            counter: None,
            keys: writes as usize,
            mismatch: None,
        };
        let expected_size = 2 * self.height + 1;
        if size != expected_size {
            fold.mismatch = Some(FoldMismatch::Log(format!(
                "{size} operations, expected {expected_size}"
            )));
            return fold;
        }
        let (proved, values) = match read {
            Ok(read) => read,
            Err(mismatch) => {
                fold.mismatch = Some(mismatch);
                return fold;
            }
        };
        let departure = |found: Vec<Option<Digest>>| {
            (first..=self.height)
                .zip(found)
                .find(|(height, found)| !self.write_holds(*height, *found))
                .map(|(height, found)| FoldMismatch::Value {
                    key: FoldKey::Write(height),
                    expected: Some(height + 1),
                    found,
                })
        };
        fold.mismatch = if proved.len() as u64 != writes {
            Some(FoldMismatch::Proof(format!(
                "{} writes proved of {writes}",
                proved.len()
            )))
        } else if let Some(mismatch) = departure(proved) {
            Some(mismatch)
        } else if values.len() as u64 != writes {
            Some(FoldMismatch::Read(format!(
                "{} values for {writes} writes",
                values.len()
            )))
        } else {
            departure(values)
        };
        fold
    }

    /// Judge a compact append-only log of `size` operations whose root is
    /// `root`: first its size against the closed form, then, when the plan
    /// names one, its root against the block's committed root. It reads no
    /// write.
    fn judge_compact(&self, size: u64, root: Digest) -> StateFold {
        let expected_size = 2 * self.height + 1;
        let mismatch = if size == expected_size {
            self.root
                .filter(|committed| *committed != root)
                .map(|committed| FoldMismatch::Root {
                    committed,
                    found: root,
                })
        } else {
            Some(FoldMismatch::Log(format!(
                "{size} operations, expected {expected_size}"
            )))
        };
        StateFold {
            height: self.height,
            counter: None,
            keys: 0,
            mismatch,
        }
    }

    /// Whether `found` is the append-only write of `height`: its value
    /// `height + 1`, tagged under the branch key as [`Self::with_branch`]
    /// says.
    fn write_holds(&self, height: u64, found: Option<Digest>) -> bool {
        let value = u64_to_digest(height + 1);
        match (self.branch, found) {
            (_, None) => false,
            (None, Some(found)) => found == value,
            (Some(tag), Some(found)) if height == self.height => found == tagged(height + 1, tag),
            (Some(_), Some(found)) => untagged(found) == value,
        }
    }

    /// The height of the first write an append-only read-back reads: its
    /// lowest height, or the lowest whose write lies at or above `floor`, the
    /// database's inactivity floor (what `get_many` serves from); `None` if it
    /// reads no write. A log pruned above the floor fails the read.
    fn first_write(&self, floor: u64) -> Option<u64> {
        let lowest = self.lowest.max(floor / 2 + 1);
        (lowest <= self.height).then_some(lowest)
    }
}

impl FoldKey {
    /// The key the keyed workload keeps this entry under.
    fn digest(self) -> Digest {
        match self {
            Self::Counter => counter_key(),
            Self::Account(account) => account_key(account),
            Self::Pool(slot) => pool_key(slot),
            Self::Height(height) => height_key(height),
            Self::Branch => branch_key(),
            Self::Write(_) => unreachable!("a write has no key"),
        }
    }
}

/// The root a proof, or a compact adapter's committed root, is checked
/// against: the database's, unless a test plants a corrupted one at this
/// height.
fn proof_root(height: u64, root: Digest) -> Digest {
    #[cfg(test)]
    if let Some(corrupted) = plant::corrupted_root(height, root) {
        return corrupted;
    }
    let _ = height;
    root
}

/// The values a read-back observes: what the database returned, unless a
/// test plants a wrong first value at this height.
fn observed<E>(
    height: u64,
    read: Result<Vec<Option<Digest>>, E>,
) -> Result<Vec<Option<Digest>>, E> {
    #[cfg(test)]
    let read = plant::observed(height, read);
    let _ = height;
    read
}

/// Panics on a database error a read-back meets: it reads the node's own
/// durable state, and a storage failure there, a stored page that fails
/// validation included, is fatal. A read the closed form calls absent is not
/// an error.
fn read_failed(error: impl std::fmt::Display) -> ! {
    panic!("read-back failed to read the database: {error}")
}

/// What an append-only read-back read through the database's own reads;
/// tests count these reads, so a read-back that skips them is caught.
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
fn read_through<T>(read: T) -> T {
    #[cfg(test)]
    plant::note_read_through();
    read
}

/// Faults planted in the workloads and their read-backs for the negative
/// controls of I14, and in what engines and the probe report for those of
/// I1-I3 and I7-I13, reachable from tests only, so no fuzz input changes.
#[cfg(test)]
pub(super) mod plant {
    use super::{Digest, digest_to_u64, u64_to_digest};
    use crate::stateful::{app::Block, invariants::Startup, marshal::Marshal};
    use commonware_consensus::types::{Epoch, Height, Round, View};
    use std::{cell::Cell, thread::LocalKey};

    /// A fault in a workload at one height, on every database that executes
    /// it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Workload {
        /// Write the counter one above its value at this height.
        CounterAbove(u64),
        /// Skip the write of this height's key.
        SkipHeightKey(u64),
        /// Debit this height's transfer without crediting it.
        DebitOnly(u64),
        /// Skip this height's pool delete, so the key it deletes stays.
        KeepPooled(u64),
        /// Skip this height's pool re-insert, so the key stays deleted.
        SkipReinsert(u64),
        /// Append or set this height's value one above the correct one.
        ValueAbove(u64),
        /// Rewrite the account this height's transfer leaves alone, two
        /// above its sender, with its own balance: the state is unchanged,
        /// and the operation log gains one update, which moves the root.
        RewriteAccount(u64),
    }

    impl Workload {
        pub(in super::super) const fn height(self) -> u64 {
            match self {
                Self::CounterAbove(at)
                | Self::SkipHeightKey(at)
                | Self::DebitOnly(at)
                | Self::KeepPooled(at)
                | Self::SkipReinsert(at)
                | Self::ValueAbove(at)
                | Self::RewriteAccount(at) => at,
            }
        }
    }

    /// A fault at the observation boundary of I14: in the first read-back
    /// at one height on this thread, after the database answered.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Observed {
        /// The first value read is one above what the database returned.
        ValueAbove(u64),
        /// The root the proofs, or a compact adapter's committed root, are
        /// checked against has one byte flipped.
        RootCorrupted(u64),
    }

    /// A fault where what an engine reported becomes what the checks read:
    /// the engine and the report it hands on are unchanged, only the record
    /// departs. The first matching report on this thread spends it, so it
    /// reaches one engine.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Reported {
        /// The block delivered at this height is recorded with one bit of its
        /// parent flipped (I1).
        ForkedBlock(u64),
        /// The root applied at this height is recorded with one bit flipped
        /// (I2).
        ForkedRoot(u64),
        /// An accepted block is recorded as rejected (I3).
        Rejected,
        /// The application of this height is recorded retaining operations
        /// only from past the height's own prune floor, where no prune can
        /// reach (I9).
        PrematurePrune(u64),
        /// A start that declined a requested peer sync, which only a
        /// completed sync makes it do, is recorded choosing one, to a floor
        /// above every other (I10).
        SyncedAgain,
        /// A start that resumed an interrupted peer sync is recorded resuming
        /// it from the first view of its floor's epoch, below the floor the
        /// interrupted sync started from (I10).
        FloorBelow,
        /// A start that recovered a marshal processed height above genesis is
        /// recorded recovering none (I13).
        LostProcessed,
        /// A start that recovered a marshal processed height is recorded
        /// recovering one [`INFLATION`] above it (I13).
        InflatedProcessed,
        /// The roots of a converged synced set are read with one bit of the
        /// first flipped (I11).
        SyncedRoot,
        /// The first floor the discovering probe emits is recorded one view
        /// above the finalization it carries (I7).
        FloorAbove,
        /// The first block the discovering probe places goes unrecorded (I8).
        BlockUnseen,
        /// The first message the discovering probe takes is recorded as
        /// blocked as well (I8).
        BlockPhantom,
        /// The first payload checked against its limit is measured one byte
        /// over it (I12).
        PayloadOver,
        /// The named eligible node is isolated at GST by removing all of its
        /// links right at the heal barrier (I16).
        StallAfterGst(usize),
        /// Once the run's network starts, identity `blocker` blocks identity
        /// `blocked` through its network control, as an engine that judged
        /// what the peer sent invalid does (I20).
        Blocks { blocker: usize, blocked: usize },
    }

    /// How far [`Reported::InflatedProcessed`] raises a processed height:
    /// above any height a run applies.
    pub(in super::super) const INFLATION: u64 = 1 << 32;

    thread_local! {
        static WORKLOAD: Cell<Option<Workload>> = const { Cell::new(None) };
        static OBSERVED: Cell<Option<Observed>> = const { Cell::new(None) };
        static REPORTED: Cell<Option<Reported>> = const { Cell::new(None) };
        static READS_THROUGH: Cell<usize> = const { Cell::new(0) };
        static SIBLING: Cell<Option<Sibling>> = const { Cell::new(None) };
    }

    /// The ancestry control of the branch key: at one height, one engine
    /// builds and processes every block as a sibling on the same parent in
    /// the next view would, and takes the result as the block's, as an engine
    /// that reused a build of a losing sibling does. The first engine to
    /// execute the height on this thread becomes that engine.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) struct Sibling {
        height: u64,
        engine: Option<usize>,
    }

    /// Plant a [`Sibling`] at `height` on this thread until the returned
    /// guard drops, as [`arm`] does.
    pub(in super::super) fn sibling(height: u64) -> Armed<Sibling> {
        Armed {
            slot: &SIBLING,
            previous: SIBLING.replace(Some(Sibling {
                height,
                engine: None,
            })),
        }
    }

    /// The view `engine` executes a block at `height` of view `view` as:
    /// the next one if it is the planted [`Sibling`], `view` otherwise.
    pub(in super::super) fn sibling_view(height: Height, engine: usize, view: View) -> View {
        let Some(mut planted) = SIBLING.get() else {
            return view;
        };
        if planted.height != height.get() {
            return view;
        }
        let chosen = *planted.engine.get_or_insert(engine);
        SIBLING.set(Some(planted));
        if chosen == engine { view.next() } else { view }
    }

    /// Plant `workload` in every execution on this thread until the returned
    /// guard drops, which restores what was planted before, also when the
    /// test unwinds.
    pub(in super::super) fn arm(workload: Workload) -> Armed<Workload> {
        Armed {
            slot: &WORKLOAD,
            previous: WORKLOAD.replace(Some(workload)),
        }
    }

    /// Plant `observed` in the read-backs on this thread until the returned
    /// guard drops, as [`arm`] does.
    pub(in super::super) fn observe(observed: Observed) -> Armed<Observed> {
        Armed {
            slot: &OBSERVED,
            previous: OBSERVED.replace(Some(observed)),
        }
    }

    /// Plant `reported` in what the engines on this thread report until the
    /// returned guard drops, as [`arm`] does.
    pub(in super::super) fn report(reported: Reported) -> Armed<Reported> {
        Armed {
            slot: &REPORTED,
            previous: REPORTED.replace(Some(reported)),
        }
    }

    /// Guard of [`arm`], [`observe`] and [`report`]: restores the previous
    /// plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(in super::super) struct Armed<T: Copy + 'static> {
        slot: &'static LocalKey<Cell<Option<T>>>,
        previous: Option<T>,
    }

    impl<T: Copy + 'static> Drop for Armed<T> {
        fn drop(&mut self) {
            self.slot.set(self.previous);
        }
    }

    /// Count one append-only read through the database's own reads.
    pub(super) fn note_read_through() {
        READS_THROUGH.set(READS_THROUGH.get() + 1);
    }

    /// The append-only reads through the database counted on this thread.
    pub(in super::super) fn reads_through() -> usize {
        READS_THROUGH.get()
    }

    /// The fault planted at `height`, if any.
    pub(in super::super) fn workload(height: u64) -> Option<Workload> {
        WORKLOAD.get().filter(|planted| planted.height() == height)
    }

    /// The corrupted root the first proof or committed-root check at
    /// `height` sees, if planted; the plant is then spent.
    pub(super) fn corrupted_root(height: u64, root: Digest) -> Option<Digest> {
        (OBSERVED.get() == Some(Observed::RootCorrupted(height))).then(|| {
            OBSERVED.set(None);
            flipped(root)
        })
    }

    /// `digest` with its last bit flipped.
    pub(super) fn flipped(digest: Digest) -> Digest {
        let mut bytes: [u8; 32] = digest.as_ref().try_into().expect("digest is 32 bytes");
        bytes[31] ^= 1;
        Digest::from(bytes)
    }

    /// Spend the reported plant if it is `planted`.
    pub(in super::super) fn spend(planted: Reported) -> bool {
        let hit = REPORTED.get() == Some(planted);
        if hit {
            REPORTED.set(None);
        }
        hit
    }

    /// The pair of identities to block if [`Reported::Blocks`] is planted;
    /// the plant is then spent.
    pub(in super::super) fn blocks() -> Option<(usize, usize)> {
        match REPORTED.get() {
            Some(Reported::Blocks { blocker, blocked }) => {
                REPORTED.set(None);
                Some((blocker, blocked))
            }
            _ => None,
        }
    }

    /// The node to isolate at GST if [`Reported::StallAfterGst`] is planted;
    /// the plant is then spent.
    pub(in super::super) fn stall_after_gst() -> Option<usize> {
        match REPORTED.get() {
            Some(Reported::StallAfterGst(node)) => {
                REPORTED.set(None);
                Some(node)
            }
            _ => None,
        }
    }

    /// The block to record for one delivered at its height: a copy with a
    /// forked parent if planted there, else `None`; the plant is then spent.
    pub(in super::super) fn forked_block<M: Marshal>(block: &Block<M>) -> Option<Block<M>> {
        spend(Reported::ForkedBlock(block.height.get())).then(|| {
            let mut forked = block.clone();
            forked.parent = flipped(forked.parent);
            forked
        })
    }

    /// The verdict to record for one an application reached.
    pub(in super::super) fn verdict(accepted: bool) -> bool {
        accepted && !spend(Reported::Rejected)
    }

    /// The root and oldest retained location to record for an application
    /// of `height` with prune floor `floor`.
    pub(in super::super) fn applied(
        height: u64,
        root: Digest,
        oldest_retained: Option<u64>,
        floor: Option<u64>,
    ) -> (Digest, Option<u64>) {
        if spend(Reported::ForkedRoot(height)) {
            return (flipped(root), oldest_retained);
        }
        if oldest_retained.is_some()
            && let Some(floor) = floor
            && spend(Reported::PrematurePrune(height))
        {
            return (root, Some(floor + 1));
        }
        (root, oldest_retained)
    }

    /// What to record of a start the plan decided as `startup`.
    pub(in super::super) fn started(mut startup: Startup) -> Startup {
        if startup.requested && !startup.should_sync && spend(Reported::SyncedAgain) {
            startup.should_sync = true;
            // A later floor than any the engine synced to, so the floor checks
            // pass and only the check of a second sync can fire.
            startup.floor_round = Some(Round::new(Epoch::new(u64::MAX), View::new(u64::MAX)));
        }
        if startup.resumed
            && let Some(round) = startup.floor_round
            && round.view() > View::zero()
            && spend(Reported::FloorBelow)
        {
            startup.floor_round = Some(Round::new(round.epoch(), View::zero()));
        }
        if let Some(processed) = startup.marshal_processed {
            if processed > Height::zero() && spend(Reported::LostProcessed) {
                startup.marshal_processed = None;
            } else if spend(Reported::InflatedProcessed) {
                startup.marshal_processed = Some(Height::new(processed.get() + INFLATION));
            }
        }
        startup
    }

    /// The length to check of a payload of `len` bytes against `limit`.
    pub(in super::super) fn payload_len(len: usize, limit: usize) -> usize {
        if spend(Reported::PayloadOver) {
            limit + 1
        } else {
            len
        }
    }

    /// The roots of a converged synced set as read: `roots`, with the first
    /// one flipped if planted; the plant is then spent.
    pub(in super::super) fn synced_roots(mut roots: Vec<Digest>) -> Vec<Digest> {
        if let Some(first) = roots.first_mut()
            && spend(Reported::SyncedRoot)
        {
            *first = flipped(*first);
        }
        roots
    }

    /// The values the first read-back at `height` observes: what the
    /// database returned, with the first value one above it if planted; the
    /// plant is then spent.
    pub(super) fn observed<E>(
        height: u64,
        mut read: Result<Vec<Option<Digest>>, E>,
    ) -> Result<Vec<Option<Digest>>, E> {
        if OBSERVED.get() == Some(Observed::ValueAbove(height)) {
            OBSERVED.set(None);
            if let Ok(values) = &mut read
                && let Some(first) = values.first_mut()
            {
                *first = Some(u64_to_digest(
                    first.map_or(0, |value| digest_to_u64(&value)) + 1,
                ));
            }
        }
        read
    }
}

/// The values of the writes among `ops`, an append-only log's operations
/// from the write of height `first` on, in which a commit follows every
/// write: `value` gives an operation's written value, and `None` for a
/// commit. A commit where a write belongs yields `None`, which the closed
/// form judges; a write where a commit belongs departs from the layout.
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
fn written<O>(
    first: u64,
    ops: &[O],
    value: impl Fn(&O) -> Option<Digest>,
) -> Result<Vec<Option<Digest>>, FoldMismatch> {
    let mut writes = Vec::with_capacity(ops.len() / 2);
    for (index, op) in ops.iter().enumerate() {
        match (index % 2, value(op)) {
            (0, found) => writes.push(found),
            (_, None) => {}
            (_, Some(_)) => {
                return Err(FoldMismatch::Log(format!(
                    "location {} holds a write, expected a commit",
                    2 * first + index as u64 - 1
                )));
            }
        }
    }
    Ok(writes)
}

/// Prove `ops`, the operations from location `start` on, against `root`.
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
fn proven<O: commonware_codec::Encode>(
    proof: &commonware_storage::merkle::Proof<mmr::Family, Digest>,
    start: u64,
    count: u64,
    ops: &[O],
    root: Digest,
) -> Result<(), FoldMismatch> {
    if ops.len() as u64 != count {
        return Err(FoldMismatch::Proof(format!(
            "{} operations proved of {count}",
            ops.len()
        )));
    }
    if !proof.verify::<Sha256, _>(Location::new(start), ops, &root) {
        return Err(FoldMismatch::Proof(format!(
            "the operations from location {start} did not verify against the root"
        )));
    }
    Ok(())
}

pub(super) fn u64_to_digest(value: u64) -> Digest {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&value.to_be_bytes());
    Digest::from(bytes)
}

fn digest_to_u64(digest: &Digest) -> u64 {
    let bytes: &[u8] = digest.as_ref();
    u64::from_be_bytes(bytes[..8].try_into().expect("digest is 32 bytes"))
}

/// The partitions of [`merkle_config`] and [`log_config`]: every partition
/// of a standard adapter but the grafted metadata of `current`. The log keeps
/// its blobs and its metadata in partitions of its own name and a suffix.
fn standard_partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
    let log = log_partition(prefix);
    vec![
        Partition::metadata(merkle_partition(prefix)),
        Partition::sliced(format!("{log}-blobs"), page_size),
        Partition::metadata(format!("{log}-metadata")),
        Partition::sliced(log, page_size),
    ]
}

/// The partition of [`merkle_config`].
fn merkle_partition(prefix: &str) -> String {
    format!("{prefix}-qmdb-mmr-metadata")
}

/// The partition of [`log_config`].
fn log_partition(prefix: &str) -> String {
    format!("{prefix}-qmdb-log-journal")
}

/// The partition of [`witness_config`].
fn witness_partition(prefix: &str) -> String {
    format!("{prefix}-qmdb-witness")
}

/// Every partition of a compact adapter: the witness journal keeps its data
/// and its offsets, with their blobs and metadata, in partitions of its name
/// and a suffix.
fn compact_partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
    let witness = witness_partition(prefix);
    vec![
        Partition::sliced(format!("{witness}_data"), page_size),
        Partition::sliced(format!("{witness}_offsets"), page_size),
        Partition::sliced(format!("{witness}_offsets-blobs"), page_size),
        Partition::metadata(format!("{witness}_offsets-metadata")),
    ]
}

/// The partition of the blobs of the operation log of the adapter `B` under
/// `prefix`: the fixed log's blobs of a standard adapter, the witness
/// journal's data of a compact adapter, which keeps it in place of a log.
#[cfg(test)]
pub(super) fn operation_log_partition<B: Backend>(prefix: &str) -> String {
    let partitions: Vec<String> = B::partitions(prefix, super::QMDB_PAGE_SIZE)
        .into_iter()
        .map(|partition| partition.name)
        .collect();
    [
        format!("{}-blobs", log_partition(prefix)),
        format!("{}_data", witness_partition(prefix)),
    ]
    .into_iter()
    .find(|partition| partitions.contains(partition))
    .expect("an adapter keeps an operation log or a witness journal")
}

/// The grafted metadata partition of the `current` adapter.
fn grafted_partition(prefix: &str) -> String {
    format!("{prefix}-qmdb-grafted-metadata")
}

/// Configuration of the authenticated journal every standard adapter keeps.
fn merkle_config(prefix: &str) -> MerkleConfig<Sequential> {
    MerkleConfig {
        partition: merkle_partition(prefix),
        replay_buffer: IO_BUFFER_SIZE,
        strategy: Sequential,
        resident_height: Default::default(),
    }
}

/// Configuration of the fixed-size operation log every standard adapter keeps.
fn log_config(prefix: &str, page_cache: CacheRef) -> FixedLogConfig {
    FixedLogConfig {
        partition: log_partition(prefix),
        items_per_blob: LOG_BLOB_ITEMS,
        page_cache,
        write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// Configuration of the witness journal every compact adapter keeps in place
/// of an operation log.
fn witness_config(prefix: &str, page_cache: CacheRef) -> VariableLogConfig<()> {
    VariableLogConfig {
        partition: witness_partition(prefix),
        items_per_section: WITNESS_SECTION_ITEMS,
        compression: None,
        codec_config: (),
        page_cache,
        write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

mod any_backend {
    //! The `any` adapter: keyed reads and writes over an unordered fixed-value QMDB.

    use super::*;
    use commonware_storage::{
        qmdb::{any, any::unordered::Update},
        translator::TwoCap,
    };

    /// The `any` adapter.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct Any;

    type Db =
        any::unordered::fixed::Db<mmr::Family, Runtime, Digest, Digest, Sha256, TwoCap, Sequential>;

    /// Prove every operation from the inactivity floor to the tip against
    /// the root, and fold them in order into the state they leave: every
    /// operation below the floor is inactive, so that is the whole state,
    /// and it must equal the closed form's.
    pub(super) async fn prove(db: &Db, plan: &FoldPlan) -> Result<(), String> {
        let (floor, end) = (db.inactivity_floor(), db.bounds().end);
        let count = end.as_u64().saturating_sub(floor.as_u64());
        let Some(max_ops) = NonZeroU64::new(count) else {
            return Err(format!(
                "no operation from the floor {floor} to the end {end}"
            ));
        };
        let (proof, ops) = db
            .proof(floor, max_ops)
            .await
            .unwrap_or_else(|error| read_failed(error));
        if ops.len() as u64 != count {
            return Err(format!("{} operations proved of {count}", ops.len()));
        }
        if !proof.verify::<Sha256, _>(floor, &ops, &proof_root(plan.height, db.root())) {
            return Err(format!(
                "the operations from the floor {floor} did not verify against the root"
            ));
        }
        let mut proved = BTreeMap::new();
        for op in ops {
            match op {
                any::unordered::fixed::Operation::Update(Update(key, value)) => {
                    proved.insert(key, value);
                }
                any::unordered::fixed::Operation::Delete(key) => {
                    proved.remove(&key);
                }
                any::unordered::fixed::Operation::Commit(..) => {}
            }
        }
        plan.departure(&proved).map_or(Ok(()), Err)
    }

    impl Backend for Any {
        const NAME: &'static str = "any";
        type Op = any::unordered::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = Db;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            any::unordered::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                translator: TwoCap,
                init_buffer: QMDB_INIT_BUFFER,
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            standard_partitions(prefix, page_size)
        }

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<Db as ManagedDb<Runtime>>::initial_sync_target())
        }

        keyed_state!();

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            let bounds = merkleized.bounds();
            StateCommitment::from_target(Target {
                root: merkleized.root(),
                range: non_empty_range!(bounds.inactivity_floor, bounds.tip.size),
            })
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.journaled_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        journaled_retention!();
    }
}

#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
mod current_backend {
    //! The `current` adapter: the keyed workload over a grafted QMDB whose
    //! canonical root is distinct from the operations root state sync uses.

    use super::*;
    use commonware_cryptography::Digest as _;
    use commonware_storage::{
        qmdb::{any, current, value::FixedEncoding},
        translator::TwoCap,
    };

    /// Bitmap chunk size, in bytes.
    const CHUNK_BYTES: usize = 64;

    /// The `current` adapter. The canonical root is what the database-state
    /// invariant compares; the operations root and range are the sync target
    /// the stateful actor checks. They differ, so a block carries and the
    /// application verifies both.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct Current;

    type Db = current::unordered::fixed::Db<
        mmr::Family,
        Runtime,
        Digest,
        Digest,
        Sha256,
        TwoCap,
        CHUNK_BYTES,
        Sequential,
    >;

    /// Prove every key the plan reads against the canonical root: a key the
    /// closed form holds proves its value, and a key it does not hold has no
    /// proof.
    pub(super) async fn prove(db: &Db, plan: &FoldPlan) -> Result<(), String> {
        let root = proof_root(plan.height, db.root());
        for (key, expected) in plan.expected() {
            let digest = key.digest();
            match (db.key_value_proof(&digest).await, expected) {
                (Ok((proof, value)), Some(expected)) => {
                    if value != u64_to_digest(expected) {
                        return Err(format!(
                            "{key} proved {}, expected {expected}",
                            shown(Some(value))
                        ));
                    }
                    if !proof.verify::<Sha256, FixedEncoding<Digest>, _>(digest, value, &root) {
                        return Err(format!(
                            "the proof of {key} did not verify against the root"
                        ));
                    }
                }
                (Ok((_, value)), None) => {
                    return Err(format!(
                        "{key} proved {}, expected absent",
                        shown(Some(value))
                    ));
                }
                (Err(qmdb::Error::KeyNotFound), None) => {}
                (Err(error @ qmdb::Error::KeyNotFound), Some(_)) => {
                    return Err(format!("the proof of {key} failed: {error}"));
                }
                (Err(error), _) => read_failed(error),
            }
        }
        Ok(())
    }

    impl Backend for Current {
        const NAME: &'static str = "current";
        type Op = any::unordered::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = Db;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            current::unordered::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                grafted_metadata_partition: grafted_partition(prefix),
                translator: TwoCap,
                init_buffer: QMDB_INIT_BUFFER,
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            let mut partitions = standard_partitions(prefix, page_size);
            partitions.push(Partition::metadata(grafted_partition(prefix)));
            partitions
        }

        /// The genesis block is never verified against its canonical root,
        /// which has no static form for a grafted database, so it carries a
        /// placeholder there and the real initial sync target.
        fn initial() -> StateCommitment {
            let ops = <Db as ManagedDb<Runtime>>::initial_sync_target();
            StateCommitment {
                root: Digest::EMPTY,
                sync_root: ops.root,
                range: ops.range,
            }
        }

        keyed_state!();

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            StateCommitment {
                root: merkleized.root(),
                sync_root: merkleized.ops_root(),
                range: non_empty_range!(merkleized.sync_boundary(), merkleized.bounds().tip.size),
            }
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.journaled_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        journaled_retention!();
    }
}

#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
mod immutable_backend {
    //! The immutable adapters: fresh-key inserts only, over the journaled and
    //! the compact database.

    use super::*;
    use commonware_storage::{qmdb::immutable, translator::TwoCap};

    /// The journaled immutable adapter.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct ImmutableStandard;

    type StandardDb =
        immutable::fixed::Db<mmr::Family, Runtime, Digest, Digest, Sha256, TwoCap, Sequential>;

    impl Backend for ImmutableStandard {
        const NAME: &'static str = "immutable-standard";
        type Op = immutable::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = StandardDb;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            immutable::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                translator: TwoCap,
                init_buffer: QMDB_INIT_BUFFER,
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            standard_partitions(prefix, page_size)
        }

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<StandardDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Insert one key the block is the only writer of. Nothing is read:
        /// the workload must also fit the compact adapter.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> Result<MerkleizedBatches<Self>, ExecutionError> {
            batches
                .set(transition.fresh_key(), transition.value())
                .merkleize()
                .await
                .map_err(Into::into)
        }

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            let bounds = merkleized.bounds();
            StateCommitment::from_target(Target {
                root: merkleized.root(),
                range: non_empty_range!(bounds.inactivity_floor, bounds.tip.size),
            })
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.journaled_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        journaled_retention!();

        const READS_BACK: bool = true;

        /// Prove the writes of the plan's heights from the log, check each
        /// value and the log's size against the closed form, and read every
        /// proven key back through the index.
        async fn read_back(db: &Self::Db, plan: &FoldPlan) -> Option<StateFold> {
            let first = plan.first_write(db.inactivity_floor().as_u64());
            let read = async |first: u64| {
                let (start, count) = (2 * first - 1, 2 * (plan.height + 1 - first));
                let (proof, ops) = db
                    .proof(Location::new(start), NZU64!(count))
                    .await
                    .unwrap_or_else(|error| read_failed(error));
                proven(
                    &proof,
                    start,
                    count,
                    &ops,
                    proof_root(plan.height, db.root()),
                )?;
                let keys: Vec<Digest> = ops
                    .iter()
                    .filter_map(|op| match op {
                        immutable::fixed::Operation::Set(key, _) => Some(*key),
                        immutable::fixed::Operation::Commit(..) => None,
                    })
                    .collect();
                let proved = written(first, &ops, |op| match op {
                    immutable::fixed::Operation::Set(_, value) => Some(*value),
                    immutable::fixed::Operation::Commit(..) => None,
                })?;
                let values = observed(plan.height, read_through(db.get_many(&keys).await))
                    .unwrap_or_else(|error| read_failed(error));
                Ok((proved, values))
            };
            let read = match first {
                Some(first) => read(first).await,
                None => Ok((Vec::new(), Vec::new())),
            };
            Some(plan.judge_writes(
                db.bounds().end.as_u64(),
                first.unwrap_or(plan.height + 1),
                read,
            ))
        }
    }

    /// The compact immutable adapter, which retains only the current Merkle
    /// peaks and supports no historical reads; its read-back judges its
    /// size and root.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct ImmutableCompact;

    type CompactDb =
        immutable::fixed::CompactDb<mmr::Family, Runtime, Digest, Digest, Sha256, Sequential>;

    impl Backend for ImmutableCompact {
        const NAME: &'static str = "immutable-compact";
        type Op = immutable::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = CompactDb;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            immutable::fixed::CompactConfig {
                strategy: Sequential,
                witness: witness_config(prefix, page_cache),
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            compact_partitions(prefix, page_size)
        }

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<CompactDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Insert one key the block is the only writer of.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> Result<MerkleizedBatches<Self>, ExecutionError> {
            batches
                .set(transition.fresh_key(), transition.value())
                .merkleize()
                .await
                .map_err(Into::into)
        }

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            StateCommitment::compact(merkleized.root(), merkleized.bounds().tip.size)
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.compact_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        compact_retention!();

        compact_read_back!();
    }
}

#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
mod keyless_backend {
    //! The keyless adapters: appends only, over the journaled and the compact
    //! database.

    use super::*;
    use commonware_storage::qmdb::keyless;

    /// The journaled keyless adapter.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct KeylessStandard;

    type StandardDb = keyless::fixed::Db<mmr::Family, Runtime, Digest, Sha256, Sequential>;

    impl Backend for KeylessStandard {
        const NAME: &'static str = "keyless-standard";
        type Op = keyless::fixed::Operation<mmr::Family, Digest>;
        type Db = StandardDb;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            keyless::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            standard_partitions(prefix, page_size)
        }

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<StandardDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Append the block's value.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> Result<MerkleizedBatches<Self>, ExecutionError> {
            batches
                .append(transition.value())
                .merkleize()
                .await
                .map_err(Into::into)
        }

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            let bounds = merkleized.bounds();
            StateCommitment::from_target(Target {
                root: merkleized.root(),
                range: non_empty_range!(bounds.inactivity_floor, bounds.tip.size),
            })
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.journaled_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        journaled_retention!();

        const READS_BACK: bool = true;

        /// Prove the writes of the plan's heights from the log, check each
        /// value and the log's size against the closed form, and read every
        /// write back by its location.
        async fn read_back(db: &Self::Db, plan: &FoldPlan) -> Option<StateFold> {
            let first = plan.first_write(db.inactivity_floor().as_u64());
            let read = async |first: u64| {
                let (start, count) = (2 * first - 1, 2 * (plan.height + 1 - first));
                let (proof, ops) = db
                    .proof(Location::new(start), NZU64!(count))
                    .await
                    .unwrap_or_else(|error| read_failed(error));
                proven(
                    &proof,
                    start,
                    count,
                    &ops,
                    proof_root(plan.height, db.root()),
                )?;
                let proved = written(first, &ops, |op| match op {
                    keyless::fixed::Operation::Append(value) => Some(*value),
                    keyless::fixed::Operation::Commit(..) => None,
                })?;
                let locations: Vec<Location<mmr::Family>> = (first..=plan.height)
                    .map(|height| Location::new(2 * height - 1))
                    .collect();
                let values = observed(plan.height, read_through(db.get_many(&locations).await))
                    .unwrap_or_else(|error| read_failed(error));
                Ok((proved, values))
            };
            let read = match first {
                Some(first) => read(first).await,
                None => Ok((Vec::new(), Vec::new())),
            };
            Some(plan.judge_writes(
                db.bounds().end.as_u64(),
                first.unwrap_or(plan.height + 1),
                read,
            ))
        }
    }

    /// The compact keyless adapter, which retains only the current Merkle
    /// peaks and supports no historical reads; its read-back judges its
    /// size and root.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct KeylessCompact;

    type CompactDb = keyless::fixed::CompactDb<mmr::Family, Runtime, Digest, Sha256, Sequential>;

    impl Backend for KeylessCompact {
        const NAME: &'static str = "keyless-compact";
        type Op = keyless::fixed::Operation<mmr::Family, Digest>;
        type Db = CompactDb;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            keyless::fixed::CompactConfig {
                strategy: Sequential,
                witness: witness_config(prefix, page_cache),
            }
        }

        fn partitions(prefix: &str, page_size: NonZeroU16) -> Vec<Partition> {
            compact_partitions(prefix, page_size)
        }

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<CompactDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Append the block's value.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> Result<MerkleizedBatches<Self>, ExecutionError> {
            batches
                .append(transition.value())
                .merkleize()
                .await
                .map_err(Into::into)
        }

        fn commitment(merkleized: &MerkleizedBatches<Self>) -> StateCommitment {
            StateCommitment::compact(merkleized.root(), merkleized.bounds().tip.size)
        }

        fn sync_target(commitment: &StateCommitment) -> SyncTarget<Self> {
            commitment.compact_target()
        }

        fn canonical_root(db: &Self::Db) -> Digest {
            db.root()
        }

        compact_retention!();

        compact_read_back!();
    }
}

#[cfg(all(
    test,
    any(
        feature = "stateful-cert-mock-restarts-db",
        feature = "stateful-cert-mock-rollback-db",
        feature = "stateful-db-sync"
    )
))]
mod tests {
    use super::*;
    use crate::stateful::{
        PAGE_CACHE_SIZE, PAGE_SIZE, QMDB_PAGE_SIZE, stack, storage_io, yielding_sync,
    };
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::Digest as _;
    use commonware_glue::stateful::db::DatabaseSet;
    use commonware_runtime::{
        Blob as _, ReadOptions, Runner as _, Storage as _, Supervisor as _, buffer::paged::page_len,
    };

    /// Execute one block against a fresh database of backend `B` through the
    /// same batch, merkleize, and apply path the stateful actor drives, and
    /// return the commitment alongside the applied database's canonical root.
    async fn one_block<B: Backend>(
        context: &deterministic::Context,
    ) -> (StateCommitment, Digest, bool) {
        let (databases, commitment, matches) = applied_block::<B>(context, "backend-test").await;
        let root = B::canonical_root(
            &*databases
                .reader()
                .read()
                .await
                .expect("database writer is live"),
        );
        (commitment, root, matches)
    }

    /// Apply one block to a fresh database of backend `B` on partitions named
    /// by `prefix`, and return the database with the block's commitment and
    /// whether the merkleized batch matched its sync target.
    async fn applied_block<B: Backend>(
        context: &deterministic::Context,
        prefix: &str,
    ) -> (Databases<B>, StateCommitment, bool) {
        let page_cache = CacheRef::new(QMDB_PAGE_SIZE, PAGE_CACHE_SIZE);
        let databases = Databases::<B>::init(
            storage_io::passthrough(YieldingSyncContext::new(
                context.child("db"),
                yielding_sync::turns(),
            )),
            B::config(&format!("{prefix}-{}", B::NAME), page_cache),
            None,
        )
        .await;
        let batches = Databases::<B>::new_batches(&databases.reader())
            .await
            .expect("database writer is live");
        let merkleized = B::execute(
            Transition {
                view: View::new(1),
                parent: Digest::EMPTY,
                height: Height::new(1),
                bump: 1,
                branch_key: false,
            },
            batches,
        )
        .await
        .expect("serial execution must succeed");
        let commitment = B::commitment(&merkleized);
        let matches =
            Databases::<B>::matches_sync_targets(&merkleized, &B::sync_target(&commitment));
        let databases = databases.apply(merkleized).await;
        (databases, commitment, matches)
    }

    /// Apply heights `1..=heights` to a fresh database of backend `B` on
    /// partitions named by `prefix`, under the correct bump, and return the
    /// read-back of `plan(height)` after each height.
    async fn read_backs<B: Backend>(
        context: &deterministic::Context,
        prefix: &str,
        heights: u64,
        plan: impl Fn(u64) -> FoldPlan,
    ) -> Vec<Option<StateFold>> {
        read_backs_with::<B>(context, prefix, heights, false, plan).await
    }

    /// [`read_backs`] with the branch key `branch_key`.
    async fn read_backs_with<B: Backend>(
        context: &deterministic::Context,
        prefix: &str,
        heights: u64,
        branch_key: bool,
        plan: impl Fn(u64) -> FoldPlan,
    ) -> Vec<Option<StateFold>> {
        let mut databases = fresh::<B>(context, prefix).await;
        let mut folds = Vec::new();
        for height in 1..=heights {
            databases = apply_height_with::<B>(databases, height, branch_key).await;
            let reader = databases.reader();
            let db = reader.read().await.expect("database writer is live");
            folds.push(B::read_back(&db, &plan(height)).await);
        }
        folds
    }

    /// A fresh database of backend `B` on partitions named by `prefix`.
    async fn fresh<B: Backend>(context: &deterministic::Context, prefix: &str) -> Databases<B> {
        let page_cache = CacheRef::new(QMDB_PAGE_SIZE, PAGE_CACHE_SIZE);
        Databases::<B>::init(
            storage_io::passthrough(YieldingSyncContext::new(
                context.child("db"),
                yielding_sync::turns(),
            )),
            B::config(&format!("{prefix}-{}", B::NAME), page_cache),
            None,
        )
        .await
    }

    /// Execute `height` under the correct bump and apply it, through the
    /// batch, merkleize, and apply path the stateful actor drives.
    async fn apply_height<B: Backend>(databases: Databases<B>, height: u64) -> Databases<B> {
        apply_height_with::<B>(databases, height, false).await
    }

    /// [`apply_height`] with the branch key `branch_key`.
    async fn apply_height_with<B: Backend>(
        databases: Databases<B>,
        height: u64,
        branch_key: bool,
    ) -> Databases<B> {
        let batches = Databases::<B>::new_batches(&databases.reader())
            .await
            .expect("database writer is live");
        let merkleized = B::execute(
            Transition {
                view: View::new(height),
                parent: u64_to_digest(height - 1),
                height: Height::new(height),
                bump: 1,
                branch_key,
            },
            batches,
        )
        .await
        .expect("serial execution must succeed");
        databases.apply(merkleized).await
    }

    /// The departure of the first read-back that departs, which must be the
    /// one at `at`, over heights `1..=heights` of backend `B` on partitions
    /// named by `prefix`, every read-back a sweep.
    async fn departure<B: Backend>(
        context: &deterministic::Context,
        prefix: &str,
        heights: u64,
        at: u64,
    ) -> FoldMismatch {
        let folds = read_backs::<B>(context, prefix, heights, |height| {
            FoldPlan::new(height, heights, true)
        })
        .await;
        let mut departures = folds
            .into_iter()
            .map(|fold| fold.expect("the backend reads back"))
            .filter_map(|fold| fold.mismatch.map(|mismatch| (fold.height, mismatch)));
        let (height, mismatch) = departures.next().expect("a read-back departs");
        assert_eq!(height, at, "{mismatch}");
        mismatch
    }

    /// The planted account rewrite keeps the closed form at every height on
    /// both keyed adapters, and moves the root from its height on.
    #[test]
    fn a_planted_account_rewrite_keeps_the_state_and_moves_the_root() {
        async fn roots<B: Backend>(
            context: &deterministic::Context,
            prefix: &str,
        ) -> Vec<(Digest, Option<FoldMismatch>)> {
            let mut databases = fresh::<B>(context, prefix).await;
            let mut roots = Vec::new();
            for height in 1..=5 {
                databases = apply_height::<B>(databases, height).await;
                let reader = databases.reader();
                let db = reader.read().await.expect("database writer is live");
                let fold = B::read_back(&db, &FoldPlan::new(height, 5, true))
                    .await
                    .expect("the backend reads back");
                roots.push((B::canonical_root(&db), fold.mismatch));
            }
            roots
        }
        async fn check<B: Backend>(context: &deterministic::Context) {
            let clean = roots::<B>(context, "rewrite-clean").await;
            let planted = {
                let _planted = plant::arm(plant::Workload::RewriteAccount(3));
                roots::<B>(context, "rewrite-planted").await
            };
            for (height, ((clean, kept), (planted, found))) in (1..).zip(clean.iter().zip(&planted))
            {
                assert_eq!((kept, found), (&None, &None), "{} at {height}", B::NAME);
                assert_eq!(clean == planted, height < 3, "{} at {height}", B::NAME);
            }
        }
        deterministic::Runner::default().start(|context| async move {
            check::<Any>(&context).await;
            check::<Current>(&context).await;
        });
    }

    /// The read-back of I14 on every adapter, after every one of nine
    /// heights, which open and move every account and insert, delete, and
    /// re-insert every pool slot: the four adapters that keep history hold
    /// the closed form on a sweep and on a read of one height, and the
    /// compact adapters, which read no key or write, hold its size.
    #[test]
    fn every_adapter_reads_back_its_closed_form() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context, keys: Option<u64>) {
                for sweep in [true, false] {
                    let prefix = format!("read-back-{sweep}");
                    let folds = read_backs::<B>(context, &prefix, 9, |height| {
                        FoldPlan::new(height, height + 2, sweep)
                    })
                    .await;
                    for (height, fold) in (1..).zip(folds) {
                        let fold = fold.expect("the backend reads back");
                        assert_eq!(fold.mismatch, None, "{} at {height}", B::NAME);
                        let read = match keys {
                            Some(keys) => keys + if sweep { height } else { 1 },
                            None => 0,
                        };
                        assert_eq!(fold.keys as u64, read, "{} at {height}", B::NAME);
                    }
                }
            }
            check::<Any>(&context, Some(1 + ACCOUNTS + POOL + 2)).await;
            check::<Current>(&context, Some(1 + ACCOUNTS + POOL + 2)).await;
            check::<ImmutableStandard>(&context, Some(0)).await;
            check::<KeylessStandard>(&context, Some(0)).await;
            check::<ImmutableCompact>(&context, None).await;
            check::<KeylessCompact>(&context, None).await;
        });
    }

    /// The compact read-back after every one of five heights: it holds when
    /// the plan names the database's root or none, and departs with the
    /// root when the plan names another, and with the log's size when the
    /// plan names a height the database does not hold.
    #[test]
    fn compact_adapters_judge_their_size_and_root() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let mut databases = fresh::<B>(context, "compact").await;
                for height in 1..=5 {
                    databases = apply_height::<B>(databases, height).await;
                    let reader = databases.reader();
                    let db = reader.read().await.expect("database writer is live");
                    let root = B::canonical_root(&db);
                    let judged = async |plan: FoldPlan| {
                        B::read_back(&db, &plan)
                            .await
                            .expect("the backend reads back")
                            .mismatch
                    };
                    let plan = FoldPlan::new(height, height, true);
                    assert_eq!(judged(plan).await, None, "{} at {height}", B::NAME);
                    assert_eq!(
                        judged(plan.with_root(root)).await,
                        None,
                        "{} at {height}",
                        B::NAME
                    );
                    let other = plant::flipped(root);
                    assert_eq!(
                        judged(plan.with_root(other)).await,
                        Some(FoldMismatch::Root {
                            committed: other,
                            found: root,
                        }),
                        "{} at {height}",
                        B::NAME
                    );
                    let size = 2 * height + 1;
                    assert_eq!(
                        judged(FoldPlan::new(height + 1, height + 1, true).with_root(root)).await,
                        Some(FoldMismatch::Log(format!(
                            "{size} operations, expected {}",
                            size + 2
                        ))),
                        "{} at {height}",
                        B::NAME
                    );
                }
            }
            check::<ImmutableCompact>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// Under the branch key, the read-back of I14 holds on every adapter after
    /// every height, on a sweep and on a read of one height, when the plan
    /// names the tag of the block at its height, and departs at the first
    /// height when it names another on every adapter that reads a key or
    /// write; a compact adapter reads none.
    #[test]
    fn every_adapter_reads_back_its_branch_key() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context, reads: bool) {
                let tag = |height: u64| branch_tag(&u64_to_digest(height - 1), View::new(height));
                for sweep in [true, false] {
                    let prefix = format!("branch-{sweep}");
                    let folds = read_backs_with::<B>(context, &prefix, 9, true, |height| {
                        FoldPlan::new(height, height + 2, sweep).with_branch(Some(tag(height)))
                    })
                    .await;
                    for (height, fold) in (1..).zip(folds) {
                        let fold = fold.expect("the backend reads back");
                        assert_eq!(fold.mismatch, None, "{} at {height}", B::NAME);
                    }
                }
                let folds = read_backs_with::<B>(context, "branch-other", 1, true, |height| {
                    FoldPlan::new(height, height, true).with_branch(Some(tag(height) ^ 1))
                })
                .await;
                let fold = folds
                    .into_iter()
                    .next()
                    .flatten()
                    .expect("the backend reads back");
                assert_eq!(fold.mismatch.is_some(), reads, "{}", B::NAME);
            }
            check::<Any>(&context, true).await;
            check::<Current>(&context, true).await;
            check::<ImmutableStandard>(&context, true).await;
            check::<KeylessStandard>(&context, true).await;
            check::<ImmutableCompact>(&context, false).await;
            check::<KeylessCompact>(&context, false).await;
        });
    }

    /// Two siblings on one parent, in two views, leave different roots on
    /// every adapter under the branch key; without it, only the immutable
    /// adapters, whose fresh key names the view, tell them apart.
    #[test]
    fn the_branch_key_separates_siblings() {
        deterministic::Runner::default().start(|context| async move {
            async fn root<B: Backend>(
                context: &deterministic::Context,
                view: u64,
                branch_key: bool,
            ) -> Digest {
                let databases = fresh::<B>(context, &format!("sibling-{view}-{branch_key}")).await;
                let batches = Databases::<B>::new_batches(&databases.reader())
                    .await
                    .expect("database writer is live");
                let merkleized = B::execute(
                    Transition {
                        view: View::new(view),
                        parent: Digest::EMPTY,
                        height: Height::new(1),
                        bump: 1,
                        branch_key,
                    },
                    batches,
                )
                .await
                .expect("serial execution must succeed");
                B::commitment(&merkleized).root
            }
            async fn check<B: Backend>(context: &deterministic::Context, apart_without: bool) {
                assert_ne!(
                    root::<B>(context, 1, true).await,
                    root::<B>(context, 2, true).await,
                    "{}",
                    B::NAME
                );
                assert_eq!(
                    root::<B>(context, 1, false).await != root::<B>(context, 2, false).await,
                    apart_without,
                    "{}",
                    B::NAME
                );
            }
            check::<Any>(&context, false).await;
            check::<Current>(&context, false).await;
            check::<ImmutableStandard>(&context, true).await;
            check::<ImmutableCompact>(&context, true).await;
            check::<KeylessStandard>(&context, false).await;
            check::<KeylessCompact>(&context, false).await;
        });
    }

    /// The accounts hold their opening total at every height, each transfer
    /// moves a balance between two distinct accounts, and every pool slot is
    /// inserted, deleted, and re-inserted with a new value, a delete never
    /// meeting an absent key.
    #[test]
    fn the_closed_form_conserves_and_cycles_the_pool() {
        assert!((0..ACCOUNTS).all(|account| balance(account, 0).is_none()));
        assert!((0..POOL).all(|slot| pooled(slot, 0).is_none()));
        for height in 1..=200 {
            let total = (0..ACCOUNTS)
                .map(|account| balance(account, height).expect("opened at height 1"))
                .fold(0u64, u64::wrapping_add);
            assert_eq!(total, ACCOUNTS * INITIAL_BALANCE, "at {height}");
            let (slot, value) = pool_write(height);
            assert_eq!(pooled(slot, height), value, "at {height}");
            if value.is_none() {
                assert!(pooled(slot, height - 1).is_some(), "at {height}");
            }
        }
        assert_ne!(balance(2, 2), Some(INITIAL_BALANCE));
        let (from, to, _) = transfer(3);
        assert_ne!(from, to);
        assert_eq!(
            (1..=9).map(|height| pooled(0, height)).collect::<Vec<_>>(),
            [1, 1, 1]
                .map(Some)
                .into_iter()
                .chain([None, None, None])
                .chain([7, 7, 7].map(Some))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            FoldPlan::new(5, 5, true).active().len() as u64,
            1 + ACCOUNTS + 1 + 5
        );
    }

    /// An append-only read-back starts at the write of its lowest height, or
    /// at the first write the log still retains.
    #[test]
    fn an_append_only_read_back_skips_pruned_writes() {
        let sweep = FoldPlan::new(5, 5, true);
        assert_eq!(sweep.first_write(0), Some(1));
        assert_eq!(sweep.first_write(1), Some(1));
        assert_eq!(sweep.first_write(2), Some(2));
        assert_eq!(sweep.first_write(4), Some(3));
        assert_eq!(sweep.first_write(10), None);
        assert_eq!(FoldPlan::new(5, 5, false).first_write(0), Some(5));
        assert_eq!(FoldPlan::new(0, 0, true).first_write(0), None);
    }

    /// Each planted workload fault, on every database that executes it,
    /// departs from the closed form at its height with the departure it
    /// names; the faults of the keyed workload on both keyed adapters.
    #[test]
    fn planted_workload_faults_depart_from_the_closed_form() {
        let value = |key, expected, found: Option<u64>| FoldMismatch::Value {
            key,
            expected,
            found: found.map(u64_to_digest),
        };
        let keyed = [
            (
                plant::Workload::CounterAbove(1),
                value(FoldKey::Counter, Some(1), Some(2)),
            ),
            (
                plant::Workload::SkipHeightKey(1),
                value(FoldKey::Height(1), Some(1), None),
            ),
            (
                plant::Workload::DebitOnly(2),
                FoldMismatch::Conservation {
                    found: ACCOUNTS * INITIAL_BALANCE - 3,
                },
            ),
            (
                plant::Workload::KeepPooled(4),
                value(FoldKey::Pool(0), None, Some(1)),
            ),
            (
                plant::Workload::SkipReinsert(7),
                value(FoldKey::Pool(0), Some(7), None),
            ),
        ];
        for (planted, expected) in keyed {
            let _planted = plant::arm(planted);
            let at = planted.height();
            deterministic::Runner::default().start(|context| async move {
                assert_eq!(departure::<Any>(&context, "planted", 9, at).await, expected);
                assert_eq!(
                    departure::<Current>(&context, "planted", 9, at).await,
                    expected
                );
            });
        }
        let _planted = plant::arm(plant::Workload::ValueAbove(2));
        deterministic::Runner::default().start(|context| async move {
            let expected = value(FoldKey::Write(2), Some(3), Some(4));
            assert_eq!(
                departure::<ImmutableStandard>(&context, "planted", 4, 2).await,
                expected
            );
            assert_eq!(
                departure::<KeylessStandard>(&context, "planted", 4, 2).await,
                expected
            );
        });
    }

    /// A root corrupted where the proofs are checked fails the proof of every
    /// adapter that keeps history, and a value perturbed after the database
    /// answered fails the read of each append-only adapter.
    #[test]
    fn planted_observations_depart_from_the_closed_form() {
        deterministic::Runner::default().start(|context| async move {
            async fn proof<B: Backend>(context: &deterministic::Context) {
                let _planted = plant::observe(plant::Observed::RootCorrupted(3));
                let mismatch = departure::<B>(context, "root", 4, 3).await;
                assert!(matches!(mismatch, FoldMismatch::Proof(_)), "{mismatch}");
                assert!(
                    mismatch
                        .to_string()
                        .contains("did not verify against the root"),
                    "{mismatch}"
                );
            }
            proof::<Any>(&context).await;
            proof::<Current>(&context).await;
            proof::<ImmutableStandard>(&context).await;
            proof::<KeylessStandard>(&context).await;
            async fn value<B: Backend>(context: &deterministic::Context) {
                let _planted = plant::observe(plant::Observed::ValueAbove(3));
                assert_eq!(
                    departure::<B>(context, "value", 4, 3).await,
                    FoldMismatch::Value {
                        key: FoldKey::Write(1),
                        expected: Some(2),
                        found: Some(u64_to_digest(3)),
                    }
                );
            }
            value::<ImmutableStandard>(&context).await;
            value::<KeylessStandard>(&context).await;
        });
    }

    /// The proofs of the keyed adapters find a key kept past its delete and
    /// a key never re-inserted by themselves, whatever the reads found: on
    /// `any` the proven state has a key too many or one missing, and on
    /// `current` the absent key has a proof, or the present one has none.
    #[test]
    fn keyed_proofs_find_a_kept_or_a_missing_key() {
        for (planted, any, current) in [
            (
                plant::Workload::KeepPooled(4),
                format!("the key {} proved present, expected absent", pool_key(0)),
                "the key of pool slot 0 proved 1, expected absent".to_string(),
            ),
            (
                plant::Workload::SkipReinsert(7),
                "the key of pool slot 0 proved nothing, expected 7".to_string(),
                format!(
                    "the proof of the key of pool slot 0 failed: {}",
                    qmdb::Error::<mmr::Family>::KeyNotFound
                ),
            ),
        ] {
            let _planted = plant::arm(planted);
            deterministic::Runner::default().start(|context| async move {
                async fn proved<B: Backend>(
                    context: &deterministic::Context,
                    at: u64,
                ) -> Databases<B> {
                    let mut databases = fresh::<B>(context, "prove").await;
                    for height in 1..=at {
                        databases = apply_height::<B>(databases, height).await;
                    }
                    databases
                }
                let at = planted.height();
                let plan = FoldPlan::new(at, at, true);
                let databases = proved::<Any>(&context, at).await;
                let reader = databases.reader();
                let db = reader.read().await.expect("database writer is live");
                assert_eq!(any_backend::prove(&db, &plan).await, Err(any));
                let databases = proved::<Current>(&context, at).await;
                let reader = databases.reader();
                let db = reader.read().await.expect("database writer is live");
                assert_eq!(current_backend::prove(&db, &plan).await, Err(current));
            });
        }
    }

    /// Every append-only read-back that reads a write reads it back through
    /// the database's own reads, once: the index of immutable standard and
    /// the locations of keyless standard.
    #[test]
    fn append_only_read_backs_read_through_the_database() {
        deterministic::Runner::default().start(|context| async move {
            async fn reads<B: Backend>(context: &deterministic::Context) -> usize {
                let before = plant::reads_through();
                for sweep in [true, false] {
                    let prefix = format!("through-{sweep}");
                    read_backs::<B>(context, &prefix, 4, |height| {
                        FoldPlan::new(height, height, sweep)
                    })
                    .await;
                }
                plant::reads_through() - before
            }
            assert_eq!(reads::<ImmutableStandard>(&context).await, 8);
            assert_eq!(reads::<KeylessStandard>(&context).await, 8);
            assert_eq!(reads::<Any>(&context).await, 0);
        });
    }

    /// A planted fault is removed when the control that planted it panics, so
    /// it cannot reach a later test on the same thread.
    #[test]
    fn a_planted_fault_is_removed_when_its_control_panics() {
        let unwound = std::panic::catch_unwind(|| {
            let _planted = plant::arm(plant::Workload::CounterAbove(1));
            let _observed = plant::observe(plant::Observed::RootCorrupted(1));
            let _reported = plant::report(plant::Reported::Rejected);
            assert!(plant::workload(1).is_some());
            panic!("a control fails");
        });
        assert!(unwound.is_err());
        assert_eq!(plant::workload(1), None);
        assert_eq!(plant::corrupted_root(1, Digest::EMPTY), None);
        assert!(plant::verdict(true));
    }

    /// A reported plant reaches the first matching report alone, so one
    /// engine, and leaves the reports it does not match as they were.
    #[test]
    fn a_reported_fault_is_spent_by_its_first_match() {
        let _reported = plant::report(plant::Reported::Rejected);
        assert!(!plant::verdict(false));
        assert!(!plant::verdict(true));
        assert!(plant::verdict(true));
        let _reported = plant::report(plant::Reported::ForkedRoot(2));
        let root = Digest::EMPTY;
        assert_eq!(plant::applied(1, root, Some(5), Some(5)), (root, Some(5)));
        assert_ne!(plant::applied(2, root, Some(5), Some(5)).0, root);
        assert_eq!(plant::applied(2, root, Some(5), Some(5)), (root, Some(5)));
    }

    /// The closed form judges the accounts' total before any key, then every
    /// key it reads, in order, then the proofs, and a read that returns
    /// another number of values than keys.
    #[test]
    fn the_closed_form_judges_every_key() {
        let plan = FoldPlan::new(2, 3, false);
        let fixed: Vec<Digest> = iter::once(counter_key())
            .chain((0..ACCOUNTS).map(account_key))
            .chain((0..POOL).map(pool_key))
            .collect();
        assert_eq!(
            plan.keys(),
            [fixed.clone(), vec![height_key(2), height_key(3)]].concat()
        );
        assert_eq!(
            FoldPlan::new(2, 0, true).keys(),
            [fixed, vec![height_key(1), height_key(2)]].concat()
        );
        let correct: Vec<Option<u64>> = plan.expected().map(|(_, value)| value).collect();
        let judged = |values: &[Option<u64>], proved: Result<(), String>| {
            plan.judge(
                Ok(values
                    .iter()
                    .map(|value| value.map(u64_to_digest))
                    .collect()),
                proved,
            )
            .mismatch
        };
        let with = |index: usize, value: Option<u64>| {
            let mut values = correct.clone();
            values[index] = value;
            values
        };
        let departure = |key, expected, found: Option<u64>| {
            Some(FoldMismatch::Value {
                key,
                expected,
                found: found.map(u64_to_digest),
            })
        };
        assert_eq!(judged(&correct, Ok(())), None);
        assert_eq!(
            judged(&with(0, Some(3)), Ok(())),
            departure(FoldKey::Counter, Some(2), Some(3))
        );
        let account = balance(2, 2);
        assert_eq!(
            judged(&with(3, account.map(|balance| balance + 1)), Ok(())),
            Some(FoldMismatch::Conservation {
                found: ACCOUNTS * INITIAL_BALANCE + 1
            })
        );
        assert_eq!(
            judged(&with(3, None), Ok(())),
            departure(FoldKey::Account(2), account, None)
        );
        assert_eq!(
            judged(&with(6, Some(9)), Ok(())),
            departure(FoldKey::Pool(1), Some(2), Some(9))
        );
        assert_eq!(
            judged(&with(9, Some(3)), Ok(())),
            departure(FoldKey::Height(3), None, Some(3))
        );
        assert_eq!(
            judged(&with(0, Some(3)), Err("forged".to_string())),
            departure(FoldKey::Counter, Some(2), Some(3))
        );
        assert_eq!(
            judged(&correct, Err("forged".to_string())),
            Some(FoldMismatch::Proof("forged".to_string()))
        );
        assert_eq!(
            plan.judge(Ok(vec![None]), Ok(())).mismatch,
            Some(FoldMismatch::Read("1 values for 10 keys".to_string()))
        );
        assert_eq!(
            departure(FoldKey::Height(3), None, Some(3))
                .expect("a departure")
                .to_string(),
            "the height key of 3 held 3, expected nothing"
        );
        assert_eq!(
            FoldMismatch::Conservation { found: 7 }.to_string(),
            "the accounts held 7 together, expected 4000000"
        );
    }

    /// The closed form of an append-only log judges its size first, then the
    /// proven writes, then the writes read back.
    #[test]
    fn the_closed_form_judges_every_write() {
        let plan = FoldPlan::new(2, 2, true);
        let writes = |values: [u64; 2]| values.map(|value| Some(u64_to_digest(value))).to_vec();
        let judged = |size, proved, values| {
            plan.judge_writes(size, 1, Ok((writes(proved), writes(values))))
                .mismatch
        };
        assert_eq!(judged(5, [2, 3], [2, 3]), None);
        assert_eq!(
            judged(7, [2, 3], [2, 3]),
            Some(FoldMismatch::Log("7 operations, expected 5".to_string()))
        );
        let departure = |height, found| {
            Some(FoldMismatch::Value {
                key: FoldKey::Write(height),
                expected: Some(height + 1),
                found: Some(u64_to_digest(found)),
            })
        };
        assert_eq!(judged(5, [2, 4], [2, 9]), departure(2, 4));
        assert_eq!(judged(5, [2, 3], [9, 3]), departure(1, 9));
        assert_eq!(
            plan.judge_writes(5, 2, Ok((writes([3, 4]), Vec::new())))
                .mismatch,
            Some(FoldMismatch::Proof("2 writes proved of 1".to_string()))
        );
    }

    /// `current` commits to two distinct values: the canonical root the
    /// database-state invariant compares, and the operations root and range
    /// the stateful actor checks as the sync target.
    #[test]
    fn current_commits_canonical_and_ops_roots_separately() {
        deterministic::Runner::default().start(|context| async move {
            let (commitment, root, matches) = one_block::<Current>(&context).await;
            assert!(matches, "the ops target must match the merkleized batch");
            assert_ne!(
                commitment.root, commitment.sync_root,
                "the canonical root must differ from the operations root"
            );
            assert_eq!(
                root, commitment.root,
                "the applied database exposes the canonical root"
            );
            assert_ne!(
                <Current as Backend>::sync_target(&commitment).root,
                root,
                "the sync target must not be the canonical root"
            );
        });
    }

    /// For every other backend the canonical root is the sync target's root,
    /// and both survive apply.
    #[test]
    fn other_backends_commit_to_their_sync_target_root() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let (commitment, root, matches) = one_block::<B>(context).await;
                assert!(matches, "{}", B::NAME);
                assert_eq!(commitment.root, root, "{}", B::NAME);
                assert_eq!(commitment.sync_root, root, "{}", B::NAME);
            }
            check::<Any>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// Losing the writer is a closed execution, including for append-only batches.
    #[test]
    fn execution_reports_a_closed_database() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let databases = fresh::<B>(context, "closed-execution").await;
                let batches = Databases::<B>::new_batches(&databases.reader())
                    .await
                    .unwrap();
                drop(databases);
                let result = B::execute(
                    Transition {
                        view: View::new(1),
                        parent: Digest::EMPTY,
                        height: Height::new(1),
                        bump: 1,
                        branch_key: false,
                    },
                    batches,
                )
                .await;
                assert!(matches!(result, Err(ExecutionError::Closed)), "{}", B::NAME);
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// A competing apply invalidates a batch without turning it into an application panic.
    #[test]
    fn execution_reports_a_discarded_branch() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let databases = fresh::<B>(context, "stale-execution").await;
                let transition = Transition {
                    view: View::new(1),
                    parent: Digest::EMPTY,
                    height: Height::new(1),
                    bump: 1,
                    branch_key: false,
                };
                let batches = Databases::<B>::new_batches(&databases.reader())
                    .await
                    .unwrap();
                let first = B::execute(transition.clone(), batches).await.unwrap();
                let child = Databases::<B>::fork_batches(&first);
                let batches = Databases::<B>::new_batches(&databases.reader())
                    .await
                    .unwrap();
                let competing = B::execute(transition.with_bump(2), batches).await.unwrap();
                let _databases = databases.apply(competing).await;
                let result = B::execute(
                    Transition {
                        view: View::new(2),
                        parent: B::commitment(&first).root,
                        height: Height::new(2),
                        bump: 1,
                        branch_key: false,
                    },
                    child,
                )
                .await;
                assert!(matches!(result, Err(ExecutionError::Stale)), "{}", B::NAME);
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// The shared commitment survives the wire: a block decoded off the
    /// network names the same exact sync target the proposer computed.
    #[test]
    fn commitment_round_trips_through_the_codec() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let (commitment, _, _) = one_block::<B>(context).await;
                let decoded =
                    StateCommitment::decode(commitment.encode()).expect("commitment must decode");
                assert_eq!(decoded, commitment, "{}", B::NAME);
                assert!(
                    B::sync_target(&decoded) == B::sync_target(&commitment),
                    "{}: the decoded commitment must name the same target",
                    B::NAME
                );
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// A commitment off the wire never names an empty or out-of-range target,
    /// so converting it to a sync target cannot fail later.
    #[test]
    fn decoding_rejects_invalid_ranges() {
        fn decoded(start: u64, end: u64) -> Result<StateCommitment, CodecError> {
            let mut bytes = Vec::new();
            Digest::EMPTY.write(&mut bytes);
            Digest::EMPTY.write(&mut bytes);
            Location::<mmr::Family>::new(start).write(&mut bytes);
            Location::<mmr::Family>::new(end).write(&mut bytes);
            StateCommitment::decode(bytes)
        }
        assert!(decoded(0, 1).is_ok());
        assert!(decoded(1, 1).is_err());
        assert!(decoded(2, 1).is_err());
        assert!(decoded(0, u64::MAX).is_err());
    }

    /// The canonical root of the applied database of `databases`.
    async fn root_of<B: Backend>(databases: &Databases<B>) -> Digest {
        B::canonical_root(
            &*databases
                .reader()
                .read()
                .await
                .expect("database writer is live"),
        )
    }

    /// The read-back of a sweep over heights `1..=height` from `databases`.
    async fn sweep_of<B: Backend>(databases: &Databases<B>, height: u64) -> Option<StateFold> {
        let reader = databases.reader();
        let db = reader.read().await.expect("database writer is live");
        B::read_back(&db, &FoldPlan::new(height, height, true)).await
    }

    /// Every adapter appends, syncs, proves, prunes and recovers on logical
    /// pages of [`QMDB_PAGE_SIZE`]: after heights made durable and a prune to
    /// the last, every blob of its paged partitions is whole physical pages of
    /// that size with valid checksums, a blob of its operation log spans more
    /// than one page, and a reopen restores the committed targets, the
    /// canonical root and the read-back.
    #[test]
    fn every_adapter_runs_on_the_database_page_size() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                const HEIGHTS: u64 = 9;
                let prefix = format!("paged-{}", B::NAME);
                let mut databases = fresh::<B>(context, "paged").await;
                for height in 1..=HEIGHTS {
                    databases = apply_height::<B>(databases, height).await;
                }
                let (databases, _, barrier) = databases.finalize().await;
                assert!(barrier.durable().await, "{}", B::NAME);
                let targets = databases.committed_targets().await;
                let databases = databases.prune(&targets).await;
                assert!(
                    databases.committed_targets().await == targets,
                    "{}: the prune changed the committed targets",
                    B::NAME
                );
                let root = root_of::<B>(&databases).await;
                let fold = sweep_of::<B>(&databases, HEIGHTS).await;
                if B::READS_BACK {
                    let fold = fold.as_ref().expect("the backend reads back");
                    assert_eq!(fold.mismatch, None, "{}", B::NAME);
                }
                drop(databases);

                let page = QMDB_PAGE_SIZE.get() as usize;
                let physical = storage_io::physical_page_size(QMDB_PAGE_SIZE);
                let log = operation_log_partition::<B>(&prefix);
                let mut log_spans = false;
                for partition in B::partitions(&prefix, QMDB_PAGE_SIZE) {
                    let storage_io::PartitionKind::Sliced(page_size) = partition.kind else {
                        continue;
                    };
                    assert_eq!(page_size, QMDB_PAGE_SIZE);
                    let partition = partition.name;
                    let names = match context.scan(&partition).await {
                        Ok(names) => names,
                        Err(commonware_runtime::Error::PartitionMissing(_)) => continue,
                        Err(error) => panic!("{}: unable to scan {partition}: {error}", B::NAME),
                    };
                    for name in names {
                        let (blob, len) = context.open(&partition, &name).await.unwrap();
                        assert!(len > 0 && len % physical == 0, "{partition}: {len}");
                        let bytes = blob
                            .read_at(0, len as usize, ReadOptions::DONT_CACHE)
                            .await
                            .unwrap()
                            .coalesce();
                        for chunk in bytes.as_ref().chunks(physical as usize) {
                            assert!(page_len(chunk, page).is_some(), "{partition}");
                        }
                        log_spans |= partition == log && len > physical;
                    }
                }
                assert!(log_spans, "{}: no blob of {log} spans two pages", B::NAME);

                let reopened = Databases::<B>::init(
                    storage_io::passthrough(YieldingSyncContext::new(
                        context.child("reopened"),
                        yielding_sync::turns(),
                    )),
                    B::config(&prefix, CacheRef::new(QMDB_PAGE_SIZE, PAGE_CACHE_SIZE)),
                    Some(targets.clone()),
                )
                .await;
                assert!(
                    reopened.committed_targets().await == targets,
                    "{}: the reopen changed the committed targets",
                    B::NAME
                );
                assert_eq!(root_of::<B>(&reopened).await, root, "{}", B::NAME);
                assert_eq!(sweep_of::<B>(&reopened, HEIGHTS).await, fold, "{}", B::NAME);
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// For every adapter, the live flip selector over an engine's partitions
    /// and page sizes ([`stack::partitions`]) offers at least one closed blob
    /// of the adapter's operation log of two or more physical pages of
    /// [`QMDB_PAGE_SIZE`]. Under [`PAGE_SIZE`], it offers none.
    #[test]
    fn every_adapter_offers_an_operation_log_blob_to_a_flip() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let mut databases = fresh::<B>(context, "eligible").await;
                for height in 1..=3 {
                    databases = apply_height::<B>(databases, height).await;
                }
                let (databases, _, barrier) = databases.finalize().await;
                assert!(barrier.durable().await, "{}", B::NAME);
                drop(databases);
                let prefix = format!("eligible-{}", B::NAME);
                let log = operation_log_partition::<B>(&prefix);
                let physical = storage_io::physical_page_size(QMDB_PAGE_SIZE);
                let partitions = stack::partitions::<B>(&prefix);
                let candidates = storage_io::flip_candidates(context, &partitions).await;
                assert!(
                    candidates.iter().any(|candidate| candidate.partition == log
                        && candidate.physical == physical
                        && candidate.len >= 2 * physical),
                    "{}: {candidates:?}",
                    B::NAME
                );
                let engine_sized: Vec<_> = partitions
                    .into_iter()
                    .map(|partition| storage_io::Partition {
                        kind: match partition.kind {
                            storage_io::PartitionKind::Sliced(_) => {
                                storage_io::PartitionKind::Sliced(PAGE_SIZE)
                            }
                            kind => kind,
                        },
                        ..partition
                    })
                    .collect();
                let candidates = storage_io::flip_candidates(context, &engine_sized).await;
                assert!(
                    candidates
                        .iter()
                        .all(|candidate| candidate.partition != log),
                    "{}: {candidates:?}",
                    B::NAME
                );
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }

    /// The genesis commitment matches a freshly initialized database, which is
    /// what lets startup reconciliation accept genesis without a rewind.
    #[test]
    fn initial_commitment_matches_a_fresh_database() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let page_cache = CacheRef::new(QMDB_PAGE_SIZE, PAGE_CACHE_SIZE);
                let databases = Databases::<B>::init(
                    storage_io::passthrough(YieldingSyncContext::new(
                        context.child("db"),
                        yielding_sync::turns(),
                    )),
                    B::config(&format!("initial-{}", B::NAME), page_cache),
                    None,
                )
                .await;
                assert!(
                    databases.committed_targets().await == B::sync_target(&B::initial()),
                    "{}: a fresh database must match the genesis sync target",
                    B::NAME
                );
            }
            check::<Any>(&context).await;
            check::<Current>(&context).await;
            check::<ImmutableStandard>(&context).await;
            check::<ImmutableCompact>(&context).await;
            check::<KeylessStandard>(&context).await;
            check::<KeylessCompact>(&context).await;
        });
    }
}
