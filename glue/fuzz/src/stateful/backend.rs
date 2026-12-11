//! Statically dispatched database backends for the database-adapter matrix.
//!
//! A backend owns only what differs between adapter classes: the concrete
//! database type and its configuration, the valid workload one block applies
//! to a batch, the extraction of a block's [`StateCommitment`] from a
//! merkleized batch, its conversion to the adapter's exact sync target, the
//! canonical root of the applied database, and the read-back of the keyed
//! workload's state that I14 judges. The commitment itself is one
//! type for every backend, so the block consensus carries does not vary with
//! the backend. Everything else (runtime setup, networking, scheduling,
//! waiters, reporting, and the invariants) is shared, and the stateful actor
//! and its adapter are monomorphized per backend, so no trait object sits on
//! the path through the system under test.
//!
//! Every backend uses a fixed-size QMDB variant, which covers the adapter
//! class without multiplying the search space.

use super::{
    Digest, IO_BUFFER_SIZE, QMDB_INIT_BUFFER, QMDB_INIT_CACHE, QMDB_INIT_CONCURRENCY,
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
use commonware_glue::stateful::db::{
    ManagedDb, Merkleized as _, Reader, Shared, StateSyncDb, Unmerkleized as _,
    p2p as qmdb_resolver,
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
        self,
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
    fmt::{self, Debug},
    future::Future,
    iter,
    num::NonZeroU64,
};

/// Items per storage blob of the standard adapters' operation logs.
const LOG_BLOB_ITEMS: NonZeroU64 = NZU64!(7);

/// Witness entries per journal section of the compact adapters.
const WITNESS_SECTION_ITEMS: NonZeroU64 = NZU64!(7);

/// The runtime every database runs under: the deterministic runtime, with
/// syncs that wait the turns of the driver's [`super::yielding_sync::scope`].
pub(super) type Runtime = YieldingSyncContext<deterministic::Context>;

/// The resolver mailbox the stateful actor hands a backend's database.
pub(super) type Resolver<B> =
    qmdb_resolver::Mailbox<<B as Backend>::Db, mmr::Family, <B as Backend>::Op, Digest>;

/// Unmerkleized batches handed to the application.
pub(super) type Batches<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Unmerkleized;

/// Merkleized batches produced by the application.
pub(super) type MerkleizedBatches<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Merkleized;

/// The adapter's exact sync target.
pub(super) type SyncTarget<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::SyncTarget;

/// The database configuration.
pub(super) type Config<B> = <<B as Backend>::Db as ManagedDb<Runtime>>::Config;

/// The single-database set every node manages.
pub(super) type Databases<B> = Shared<<B as Backend>::Db>;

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

    /// The value one block records under an append-only workload.
    fn value(&self) -> Digest {
        u64_to_digest(self.height.get().wrapping_add(self.bump))
    }
}

/// One database-adapter class.
pub(super) trait Backend: Clone + Send + Sync + 'static {
    /// Label this backend reports under.
    const NAME: &'static str;

    /// The operation the database serves to state-syncing peers.
    type Op: Codec<Cfg = ()> + FixedSize + Send + Sync + Clone + 'static;

    /// The concrete database.
    type Db: StateSyncDb<Runtime, Resolver<Self>>
        + Source<
            Family = mmr::Family,
            Digest = Digest,
            Op = Self::Op,
            Error = qmdb::Error<mmr::Family>,
        > + 'static;

    /// The database configuration for one engine's storage partitions.
    fn config(prefix: &str, page_cache: CacheRef) -> Config<Self>;

    /// The commitment the genesis block carries, matching a freshly
    /// initialized database.
    fn initial() -> StateCommitment;

    /// Execute one block against its batches and merkleize the result.
    fn execute(
        transition: Transition,
        batches: Batches<Self>,
    ) -> impl Future<Output = MerkleizedBatches<Self>> + Send;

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

    /// Whether the workload keeps the keyed state that I14 reads back.
    const KEYED: bool;

    /// The values `keys` hold in the applied database, in order, or `None`
    /// for an adapter whose workload keeps no keyed state, which reads
    /// nothing.
    fn read_back(
        db: &Self::Db,
        keys: &[Digest],
    ) -> impl Future<Output = Option<Result<Vec<Option<Digest>>, qmdb::Error<mmr::Family>>>> + Send;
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

/// The read-back of an adapter whose workload keeps no keyed state.
#[cfg(any(
    feature = "stateful-cert-mock-restarts-db",
    feature = "stateful-cert-mock-rollback-db",
    feature = "stateful-db-sync"
))]
macro_rules! no_keyed_state {
    () => {
        const KEYED: bool = false;

        async fn read_back(
            _db: &Self::Db,
            _keys: &[Digest],
        ) -> Option<Result<Vec<Option<Digest>>, qmdb::Error<mmr::Family>>> {
            None
        }
    };
}

/// The keyed workload of `any` and `current`, and its read-back.
macro_rules! keyed_state {
    () => {
        /// Bump a counter and record the height.
        async fn execute(
            transition: Transition,
            mut batches: Batches<Self>,
        ) -> MerkleizedBatches<Self> {
            let height = transition.height.get();
            #[allow(unused_mut)]
            let (mut bump, mut record) = (transition.bump, true);
            #[cfg(test)]
            match plant::workload(height) {
                Some(plant::Workload::CounterAbove(_)) => bump += 1,
                Some(plant::Workload::SkipHeightKey(_)) => record = false,
                None => {}
            }
            let counter = counter_key();
            let current = batches
                .get(&counter)
                .await
                .expect("counter read must succeed")
                .map_or(0, |value| digest_to_u64(&value));
            batches = batches.write(counter, Some(u64_to_digest(current + bump)));
            if record {
                batches = batches.write(height_key(height), Some(u64_to_digest(height)));
            }
            batches.merkleize().await.expect("merkleize must succeed")
        }

        const KEYED: bool = true;

        async fn read_back(
            db: &Self::Db,
            keys: &[Digest],
        ) -> Option<Result<Vec<Option<Digest>>, qmdb::Error<mmr::Family>>> {
            Some(db.get_many(keys).await)
        }
    };
}

/// The key the keyed workload keeps its counter under.
pub(super) fn counter_key() -> Digest {
    Sha256::hash(&[b"counter"])
}

/// The key the keyed workload records height `height` under.
pub(super) fn height_key(height: u64) -> Digest {
    Sha256::hash(&[&height.to_be_bytes()])
}

/// One key the keyed workload writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FoldKey {
    /// The counter key.
    Counter,
    /// The height key of a height.
    Height(u64),
}

impl fmt::Display for FoldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Counter => f.write_str("the counter key"),
            Self::Height(height) => write!(f, "the height key of {height}"),
        }
    }
}

/// How a read-back departed from the closed form of the keyed workload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum FoldMismatch {
    /// The read failed, or returned a value count other than the key count.
    Read(String),
    /// A key held a value other than the closed form's. `None` means absent.
    Value {
        key: FoldKey,
        expected: Option<u64>,
        found: Option<Digest>,
    },
}

impl fmt::Display for FoldMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |value: Option<Digest>| match value {
            None => "nothing".to_string(),
            Some(digest) if digest == u64_to_digest(digest_to_u64(&digest)) => {
                digest_to_u64(&digest).to_string()
            }
            Some(digest) => digest.to_string(),
        };
        match self {
            Self::Read(error) => write!(f, "the read-back failed: {error}"),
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
        }
    }
}

/// What one read-back of the keyed workload's state found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StateFold {
    /// The height the database held.
    pub(super) height: u64,
    /// The value the counter key held, if any.
    pub(super) counter: Option<u64>,
    /// The keys read.
    pub(super) keys: usize,
    /// The first key, in read order, that departed from the closed form.
    pub(super) mismatch: Option<FoldMismatch>,
}

/// The keys one read-back covers and the closed form of I14 they are judged
/// against: a database that applied `height` under the correct bump holds the
/// counter key with `height` and the height key of every `k` in `1..=height`
/// with `k`, and no height key above `height`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FoldPlan {
    height: u64,
    /// The lowest height key read.
    lowest: u64,
    /// The highest height key read; the keys above `height` must be absent.
    highest: u64,
}

impl FoldPlan {
    /// A read-back at `height` of the counter, of every height key in
    /// `1..=height` if `sweep` and of the height key of `height` alone
    /// otherwise, and of the height keys `height + 1..=absent_through`.
    pub(super) fn new(height: u64, absent_through: u64, sweep: bool) -> Self {
        Self {
            height,
            lowest: if sweep { 1 } else { height.max(1) },
            highest: absent_through.max(height),
        }
    }

    /// Every key read, in order, with the value the closed form gives it.
    fn expected(&self) -> impl Iterator<Item = (FoldKey, Option<u64>)> + '_ {
        iter::once((FoldKey::Counter, (self.height > 0).then_some(self.height))).chain(
            (self.lowest..=self.highest)
                .map(|key| (FoldKey::Height(key), (key <= self.height).then_some(key))),
        )
    }

    /// The keys to read, in the order [`Self::judge`] expects their values.
    pub(super) fn keys(&self) -> Vec<Digest> {
        self.expected()
            .map(|(key, _)| match key {
                FoldKey::Counter => counter_key(),
                FoldKey::Height(height) => height_key(height),
            })
            .collect()
    }

    /// Judge the values [`Self::keys`] held against the closed form.
    pub(super) fn judge(
        &self,
        read: Result<Vec<Option<Digest>>, qmdb::Error<mmr::Family>>,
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
        fold.mismatch = self
            .expected()
            .zip(values)
            .find(|((_, expected), found)| *found != expected.map(u64_to_digest))
            .map(|((key, expected), found)| FoldMismatch::Value {
                key,
                expected,
                found,
            });
        fold
    }
}

/// Faults planted in the keyed workload for the negative controls of I14,
/// reachable from tests only, so no fuzz input changes.
#[cfg(test)]
pub(super) mod plant {
    use std::cell::Cell;

    /// A fault in the keyed workload at one height, on every database that
    /// executes it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in super::super) enum Workload {
        /// Write the counter one above its value at this height.
        CounterAbove(u64),
        /// Skip the write of this height's key.
        SkipHeightKey(u64),
    }

    thread_local! {
        static WORKLOAD: Cell<Option<Workload>> = const { Cell::new(None) };
    }

    /// Plant `workload` in every execution on this thread until the returned
    /// guard drops, which restores what was planted before, also when the
    /// test unwinds.
    pub(in super::super) fn arm(workload: Workload) -> Armed {
        Armed {
            previous: WORKLOAD.replace(Some(workload)),
        }
    }

    /// Guard of [`arm`]: restores the previous plant on drop.
    #[must_use = "the plant is removed when the guard drops"]
    pub(in super::super) struct Armed {
        previous: Option<Workload>,
    }

    impl Drop for Armed {
        fn drop(&mut self) {
            WORKLOAD.set(self.previous);
        }
    }

    /// The fault planted at `height`, if any.
    pub(super) fn workload(height: u64) -> Option<Workload> {
        WORKLOAD.get().filter(|planted| match planted {
            Workload::CounterAbove(at) | Workload::SkipHeightKey(at) => *at == height,
        })
    }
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

/// Configuration of the authenticated journal every standard adapter keeps.
fn merkle_config(prefix: &str) -> MerkleConfig<Sequential> {
    MerkleConfig {
        partition: format!("{prefix}-qmdb-mmr-metadata"),
        replay_buffer: IO_BUFFER_SIZE,
        strategy: Sequential,
        resident_height: Default::default(),
    }
}

/// Configuration of the fixed-size operation log every standard adapter keeps.
fn log_config(prefix: &str, page_cache: CacheRef) -> FixedLogConfig {
    FixedLogConfig {
        partition: format!("{prefix}-qmdb-log-journal"),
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
        partition: format!("{prefix}-qmdb-witness"),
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
    use commonware_storage::{qmdb::any, translator::TwoCap};

    /// The `any` adapter.
    #[derive(Clone, Copy, Debug, Default)]
    pub(in super::super) struct Any;

    type Db =
        any::unordered::fixed::Db<mmr::Family, Runtime, Digest, Digest, Sha256, TwoCap, Sequential>;

    impl Backend for Any {
        const NAME: &'static str = "any";
        type Op = any::unordered::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = Db;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            any::unordered::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                translator: TwoCap,
                init_cache: Some(QMDB_INIT_CACHE),
                init_buffer: QMDB_INIT_BUFFER,
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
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
        qmdb::{any, current},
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

    impl Backend for Current {
        const NAME: &'static str = "current";
        type Op = any::unordered::fixed::Operation<mmr::Family, Digest, Digest>;
        type Db = Db;

        fn config(prefix: &str, page_cache: CacheRef) -> Config<Self> {
            current::unordered::fixed::Config {
                merkle: merkle_config(prefix),
                log: log_config(prefix, page_cache),
                grafted_metadata_partition: format!("{prefix}-qmdb-grafted-metadata"),
                translator: TwoCap,
                init_cache: Some(QMDB_INIT_CACHE),
                init_buffer: QMDB_INIT_BUFFER,
                init_concurrency: QMDB_INIT_CONCURRENCY,
            }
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

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<StandardDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Insert one key the block is the only writer of. Nothing is read:
        /// the workload must also fit the compact adapter.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> MerkleizedBatches<Self> {
            batches
                .set(transition.fresh_key(), transition.value())
                .merkleize()
                .await
                .expect("merkleize must succeed")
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

        no_keyed_state!();
    }

    /// The compact immutable adapter, which retains only the current Merkle
    /// peaks and supports no historical reads.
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

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<CompactDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Insert one key the block is the only writer of.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> MerkleizedBatches<Self> {
            batches
                .set(transition.fresh_key(), transition.value())
                .merkleize()
                .await
                .expect("merkleize must succeed")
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

        no_keyed_state!();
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

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<StandardDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Append the block's value.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> MerkleizedBatches<Self> {
            batches
                .append(transition.value())
                .merkleize()
                .await
                .expect("merkleize must succeed")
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

        no_keyed_state!();
    }

    /// The compact keyless adapter, which retains only the current Merkle
    /// peaks and supports no historical reads.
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

        fn initial() -> StateCommitment {
            StateCommitment::from_target(<CompactDb as ManagedDb<Runtime>>::initial_sync_target())
        }

        /// Append the block's value.
        async fn execute(
            transition: Transition,
            batches: Batches<Self>,
        ) -> MerkleizedBatches<Self> {
            batches
                .append(transition.value())
                .merkleize()
                .await
                .expect("merkleize must succeed")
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

        no_keyed_state!();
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
    use crate::stateful::{PAGE_CACHE_SIZE, PAGE_SIZE, yielding_sync};
    use commonware_codec::{DecodeExt as _, Encode as _};
    use commonware_cryptography::Digest as _;
    use commonware_glue::stateful::db::DatabaseSet;
    use commonware_runtime::{Runner as _, Supervisor as _};

    /// Execute one block against a fresh database of backend `B` through the
    /// same batch, merkleize, and apply path the stateful actor drives, and
    /// return the commitment alongside the applied database's canonical root.
    async fn one_block<B: Backend>(
        context: &deterministic::Context,
    ) -> (StateCommitment, Digest, bool) {
        let (databases, commitment, matches) = applied_block::<B>(context, "backend-test").await;
        let root = B::canonical_root(&*databases.read().await);
        (commitment, root, matches)
    }

    /// Apply one block to a fresh database of backend `B` on partitions named
    /// by `prefix`, and return the database with the block's commitment and
    /// whether the merkleized batch matched its sync target.
    async fn applied_block<B: Backend>(
        context: &deterministic::Context,
        prefix: &str,
    ) -> (Databases<B>, StateCommitment, bool) {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        let databases = Databases::<B>::init(
            YieldingSyncContext::new(context.child("db"), yielding_sync::turns()),
            B::config(&format!("{prefix}-{}", B::NAME), page_cache),
            None,
        )
        .await;
        let batches = databases.new_batches().await;
        let merkleized = B::execute(
            Transition {
                view: View::new(1),
                parent: Digest::EMPTY,
                height: Height::new(1),
                bump: 1,
            },
            batches,
        )
        .await;
        let commitment = B::commitment(&merkleized);
        let matches =
            Databases::<B>::matches_sync_targets(&merkleized, &B::sync_target(&commitment));
        databases.apply(merkleized).await;
        (databases, commitment, matches)
    }

    /// The read-back of I14 after one block: the keyed adapters hold the
    /// closed form, read through `get_many`, with the height keys above the
    /// block absent; the other adapters read nothing.
    #[test]
    fn one_block_reads_back_its_closed_form() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) -> Option<StateFold> {
                let (databases, _, _) = applied_block::<B>(context, "read-back").await;
                let plan = FoldPlan::new(1, 3, true);
                let db = databases.read().await;
                B::read_back(&db, &plan.keys())
                    .await
                    .map(|read| plan.judge(read))
            }
            let closed = Some(StateFold {
                height: 1,
                counter: Some(1),
                keys: 4,
                mismatch: None,
            });
            assert_eq!(check::<Any>(&context).await, closed);
            assert_eq!(check::<Current>(&context).await, closed);
            assert_eq!(check::<ImmutableStandard>(&context).await, None);
            assert_eq!(check::<ImmutableCompact>(&context).await, None);
            assert_eq!(check::<KeylessStandard>(&context).await, None);
            assert_eq!(check::<KeylessCompact>(&context).await, None);
        });
    }

    /// Each planted workload fault changes the key it names, and the
    /// read-back finds the change.
    #[test]
    fn planted_workload_faults_depart_from_the_closed_form() {
        for (planted, departure) in [
            (
                plant::Workload::CounterAbove(1),
                FoldMismatch::Value {
                    key: FoldKey::Counter,
                    expected: Some(1),
                    found: Some(u64_to_digest(2)),
                },
            ),
            (
                plant::Workload::SkipHeightKey(1),
                FoldMismatch::Value {
                    key: FoldKey::Height(1),
                    expected: Some(1),
                    found: None,
                },
            ),
        ] {
            let _planted = plant::arm(planted);
            deterministic::Runner::default().start(|context| async move {
                let (databases, _, _) = applied_block::<Any>(&context, "planted").await;
                let plan = FoldPlan::new(1, 1, true);
                let db = databases.read().await;
                let read = Any::read_back(&db, &plan.keys())
                    .await
                    .expect("any keeps keyed state");
                assert_eq!(plan.judge(read).mismatch, Some(departure));
            });
        }
    }

    /// A planted workload fault is removed when the control that planted it
    /// panics, so it cannot reach a later test on the same thread.
    #[test]
    fn a_planted_workload_is_removed_when_its_control_panics() {
        let unwound = std::panic::catch_unwind(|| {
            let _planted = plant::arm(plant::Workload::CounterAbove(1));
            assert!(plant::workload(1).is_some());
            panic!("a control fails");
        });
        assert!(unwound.is_err());
        assert_eq!(plant::workload(1), None);
    }

    /// The closed form judges every key it reads, in order, and a read that
    /// returns another number of values than keys.
    #[test]
    fn the_closed_form_judges_every_key() {
        let plan = FoldPlan::new(2, 3, false);
        assert_eq!(
            plan.keys(),
            vec![counter_key(), height_key(2), height_key(3)]
        );
        assert_eq!(
            FoldPlan::new(2, 0, true).keys(),
            vec![counter_key(), height_key(1), height_key(2)]
        );
        let judged = |values: [Option<u64>; 3]| {
            plan.judge(Ok(values.map(|value| value.map(u64_to_digest)).to_vec()))
                .mismatch
        };
        let departure = |key, expected, found: Option<u64>| {
            Some(FoldMismatch::Value {
                key,
                expected,
                found: found.map(u64_to_digest),
            })
        };
        assert_eq!(judged([Some(2), Some(2), None]), None);
        assert_eq!(
            judged([Some(3), Some(2), None]),
            departure(FoldKey::Counter, Some(2), Some(3))
        );
        assert_eq!(
            judged([Some(2), None, None]),
            departure(FoldKey::Height(2), Some(2), None)
        );
        assert_eq!(
            judged([Some(2), Some(2), Some(3)]),
            departure(FoldKey::Height(3), None, Some(3))
        );
        assert_eq!(
            plan.judge(Ok(vec![None])).mismatch,
            Some(FoldMismatch::Read("1 values for 3 keys".to_string()))
        );
        assert_eq!(
            departure(FoldKey::Height(3), None, Some(3))
                .expect("a departure")
                .to_string(),
            "the height key of 3 held 3, expected nothing"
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

    /// The genesis commitment matches a freshly initialized database, which is
    /// what lets startup reconciliation accept genesis without a rewind.
    #[test]
    fn initial_commitment_matches_a_fresh_database() {
        deterministic::Runner::default().start(|context| async move {
            async fn check<B: Backend>(context: &deterministic::Context) {
                let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
                let databases = Databases::<B>::init(
                    YieldingSyncContext::new(context.child("db"), yielding_sync::turns()),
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
