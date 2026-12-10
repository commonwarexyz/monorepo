//! A _Current_ authenticated database provides succinct proofs of _any_ value ever associated with
//! a key, and also whether that value is the _current_ value associated with it.
//!
//! # Examples
//!
//! See [`crate::qmdb::any`] for batch API examples (forking, sequential commit, staleness). The
//! Current layer uses the same batch API.
//!
//! # Batch validity
//!
//! Reads through a batch succeed only while the DB is at a state of the batch's chain: its
//! recorded database boundary, an ancestor's tip, or the batch's own tip. Once the DB moves to any
//! other state, for example because a sibling or one of the batch's own descendants was applied,
//! the batch is stale, as is each of its descendants whose chain does not include the new state.
//! Reads through a stale batch return `StaleRead`, and merkleizing or applying it returns
//! `StaleBatch` (see [`crate::qmdb::chain`]).
//!
//! For example:
//! - If `A` is applied and `B` is then built from `A`, `B` reads and merkleizes normally.
//! - If siblings `B1` and `B2` are built and `B1` is applied, `B2.get()` returns `StaleRead`, and
//!   `apply_batch(B2)` and merkleizing a child of `B2` return `StaleBatch`.
//! - If `view = db.to_batch()` is held while another batch is applied, reads through `view`
//!   return `StaleRead`.
//!
//! # Motivation
//!
//! An [crate::qmdb::any] ("Any") database can prove that a key had a particular value at some
//! point, but it cannot prove that the value is still current. Some later operation may have
//! updated or deleted it. A Current database adds exactly this capability by maintaining a bitmap
//! that tracks which operations are _active_ (i.e. represent the current state of their key).
//!
//! To make this useful, a verifier needs both the operation and its activity status authenticated
//! under a single root. We achieve this by _grafting_ bitmap chunks onto the operations tree.
//!
//! # Data structures
//!
//! A Current database ([Db]) wraps an Any database and adds:
//!
//! - **Status bitmap** ([BitMap]): One bit per operation in the log. Bit _i_ is 1 if operation _i_
//!   is active, 0 otherwise. The bitmap is divided into fixed-size chunks of `N` bytes (i.e. `N *
//!   8` bits each). `N` must be a power of two.
//!
//!   One exception by convention: the *current* last commit carries bit = 1 even though a
//!   Commit is not an active update. Earlier (intermediate) Commits carry bit = 0.
//!   Maintaining this makes the chunk containing the latest commit deterministic across init and
//!   `apply_batch`.
//!
//!   The bitmap lives on the inner `any::Db.bitmap`; `current::Db` reads through it for
//!   grafted-tree leaves and proofs.
//!
//! - **Grafted tree**: An in-memory Merkle structure of digests at and above the _grafting height_
//!   in the ops tree. This is the core of how bitmap and ops state are combined into a single
//!   authenticated structure (see below).
//!
//! - **Graft roots**: The ops-tree root at the grafting height of each graftable bitmap chunk not
//!   wholly below the inactivity floor, held in memory by chunk index whatever the ops tree's
//!   resident height, so merkleization recomputes a dirty chunk's grafted leaf without reading the
//!   ops tree from storage. Startup and state sync rebuild them with the grafted tree, and a root
//!   is released once the inactivity floor passes its chunk. With 32-byte chunks and 32-byte
//!   digests, that is 32 bytes per 256 operations.
//!
//! - **Bitmap metadata** (`Metadata`): Persists the pruning boundary and "pinned" digests needed to
//!   restore the grafted tree after pruning old bitmap chunks.
//!
//! # Grafting: combining the activity status bitmap and the ops tree
//!
//! ## The problem
//!
//! Naively authenticating the bitmap and ops tree as two independent Merkle structures would
//! require two separate proofs per operation: one for the operation's value, one for its activity
//! status. This doubles proof sizes.
//!
//! ## The solution
//!
//! We combine ("graft") the two structures at a specific height in the ops tree called the
//! _grafting height_. The grafting height `h = log2(N * 8)` is chosen so that each subtree of
//! height `h` in the ops tree covers exactly one bitmap chunk's worth of operations.
//!
//! At the grafting height, instead of using the ops tree's own subtree root, we replace it with a
//! _grafted leaf_ digest that incorporates both the bitmap chunk and the ops subtree root:
//!
//! ```text
//! grafted_leaf = hash(bitmap_chunk || ops_subtree_root)   // non-zero chunk
//! grafted_leaf = ops_subtree_root                         // all-zero chunk (identity)
//! ```
//!
//! The all-zero identity means that for pruned regions (where every operation is inactive), the
//! grafted tree is structurally identical to the ops tree at and above the grafting height.
//!
//! Above the grafting height, internal nodes use standard hashing over the grafted leaves. Below
//! the grafting height, the ops tree is unchanged.
//!
//! Not every complete chunk is graftable. A chunk is _graftable_ when its height-`h` ancestor
//! exists as a single node in the ops tree. In MMR every complete chunk is immediately graftable.
//! In MMB, delayed merges can leave a chunk bit-complete before its height-`h` ancestor is born;
//! that chunk is _pending_ and its digest is hashed directly into the canonical root until the
//! merge happens, at which point it migrates into the grafted tree. See [Pending and partial
//! chunks](#pending-and-partial-chunks).
//!
//! ## Example
//!
//! Consider 8 operations with `N = 1` (8-bit chunks, so `h = log2(8) = 3`). But to illustrate the
//! structure more clearly, let's use a smaller example: 8 operations with chunk size 4 bits (`h =
//! 2`), yielding 2 complete bitmap chunks:
//!
//! ```text
//! Ops tree positions (8 leaves):
//!
//!   Height
//!     3              14                    <-- peak: digest commits to ops tree and bitmap chunks
//!                  /    \
//!                 /      \
//!                /        \
//!     2  [G]    6          13    [G]       <-- grafting height: grafted leaves
//!             /   \      /    \
//!     1      2     5    9     12           <-- below grafting height: pure ops tree nodes
//!           / \   / \  / \   /  \
//!     0    0   1 3   4 7  8 10  11
//!          ^           ^
//!          |           |
//!      ops 0-3     ops 4-7
//!      chunk 0     chunk 1
//! ```
//!
//! Positions 6 and 13 are at the grafting height. Their digests are:
//! - `pos 6: hash(chunk_0 || ops_subtree_root(pos 6))`
//! - `pos 13: hash(chunk_1 || ops_subtree_root(pos 13))`
//!
//! Position 14 (above grafting height) is a standard internal node:
//! - `pos 14: hash(14 || digest(pos 6) || digest(pos 13))`
//!
//! The grafted tree stores positions 6, 13, and 14. The ops tree stores everything below (positions
//! 0-5 and 7-12). Together they form a single virtual Merkle structure whose root authenticates
//! both the operations and their activity status.
//!
//! ## Proof generation and verification
//!
//! To prove that operation _i_ is active, we provide:
//! 1. An inclusion proof for the operation's leaf, using the virtual (grafted) storage.
//! 2. The bitmap chunk containing bit _i_.
//!
//! The verifier (see `grafting::Verifier`) walks the proof from leaf to root. Below the grafting
//! height, it uses standard hashing. At the grafting height, it detects the boundary and
//! reconstructs the grafted leaf from the chunk and the ops subtree root. For non-zero chunks the
//! grafted leaf is `hash(chunk || ops_subtree_root)`, and for all-zero chunks it is the ops subtree
//! root itself (the identity optimization in `grafting::Verifier::node_digest`). Above the grafting
//! height, it resumes standard hashing. If the reconstructed root matches the expected root and bit
//! _i_ is set in the chunk, the operation is proven active.
//!
//! This is a single proof path, not two independent ones. The bitmap chunk is embedded in the
//! proof verification at the grafting boundary.
//!
//! Range proofs over a window that includes the trailing pending or partial chunk additionally
//! carry that chunk's digest in the proof and have the verifier re-derive it from the supplied
//! chunk bytes. Graftable-chunk reconstruction is always single-peak: the height-`gh` ancestor
//! exists in the ops tree and yields a single grafted leaf to fold against the bitmap chunk.
//!
//! ## Pending and partial chunks
//!
//! Two kinds of bitmap chunk are not grafted into the overlay at height `gh`; instead, their
//! digests are hashed into the canonical root directly alongside `ops_root` and `grafted_root`.
//!
//! - **Partial chunk.** The trailing bitmap chunk is usually incomplete (fewer than `N * 8` bits).
//!   It has no grafted leaf because no corresponding subtree exists in the ops tree.
//!
//! - **Pending chunk.** A chunk whose bits are complete but whose height-`gh` ancestor has not yet
//!   been born in the ops tree. Its leaves are split across multiple sub-`gh` peaks, so there is no
//!   single ops node to graft onto. The chunk is _deferred_ until the merge happens, at which point
//!   it migrates into the grafted tree.
//!
//! Pending chunks only arise in families with delayed merges (MMB). Define `birth_chunk_0` as the
//! value of `ops_leaves` at which chunk 0's height-`gh` ancestor is first born in the ops tree.
//! Then chunk `i` is graftable when `ops_leaves >= i * 2^gh + birth_chunk_0`.
//!
//! - In MMR, `birth_chunk_0 = 2^gh`, so a chunk is graftable the moment it is bit-complete and
//!   pending chunks never exist.
//! - In MMB, `birth_chunk_0 = 3 * 2^(gh-1) - 1`, which exceeds the chunk size `2^gh` by `2^(gh-1) -
//!   1`. That gap is the **pending window** for chunk `i`: ops_leaves values for which chunk `i` is
//!   bit-complete but not yet graftable.
//!
//! The pending window is strictly narrower than one chunk stride, so **at most one chunk is pending
//! at any time**. The pending and partial chunks are independent: at `gh >= 3` both can be present;
//! at `gh == 1` the pending window is empty and only a partial chunk is ever present.
//!
//! ### Chunk lifecycle (MMB)
//!
//! ```text
//!                       ops_leaves N grows --->
//!
//!   chunk i state:    incomplete    pending          graftable
//!                    (bits being   (bits set;       (h=gh ancestor born;
//!                     appended)    ancestor not      chunk grafted onto
//!                                  yet born)         that ops node)
//!
//!   N reaches:                    (i+1)*2^gh     i*2^gh + birth_chunk_0
//!                                 ^                  ^
//!                                 |                  |
//!                                 chunk completes    chunk becomes graftable
//!
//!   Where chunk i's bytes live:
//!     incomplete -> canonical root, as partial_chunk_digest
//!     pending    -> canonical root, as pending_chunk_digest
//!     graftable  -> grafted tree
//!
//!   At any moment, the canonical root may include zero, one, or both of {pending, partial};
//!   the grafted tree commits to every chunk in [pruned_chunks, graftable_chunks).
//! ```
//!
//! ### Worked example: pending + partial coexistence (MMB, `gh = 3`)
//!
//! For `gh = 3` MMB, `birth_chunk_0 = 3 * 2^(gh-1) - 1 = 11`. Chunk 0 fills at `N = 8` but
//! does not activate until `N = 11`. The pending window is `N` in `[8, 10]`.
//!
//! ```text
//!   State at N = 10 (chunk 0 bit-complete; chunk 1 has 2 of 8 bits):
//!
//!     chunks (8 bits each)     chunk 0       chunk 1
//!     ops index range          0..7          8..15
//!     bits set                 11111111      11
//!     state                    pending       incomplete
//!
//!     graftable_chunks = 0      (chunk 0's h=3 ancestor is not yet born)
//!     grafted_root           no graftable substitutions; equals ops-tree bagged root
//!     pending_chunk_digest   = H(chunk_0_bytes)
//!     partial_chunk_digest   = (next_bit = 2, H(chunk_1_bytes))
//!     canonical_root         = hash(ops_root || grafted_root || pending
//!                                                            || next_bit || partial)
//!
//!   At N = 11, chunk 0's h=3 ancestor is born:
//!     graftable_chunks becomes 1, the pending slot is dropped, chunk 0 migrates
//!     into the grafted tree.
//! ```
//!
//! See [Root structure](#root-structure) below for the canonical root layout.
//!
//! ## Incremental updates
//!
//! When operations are added or bits change (e.g. an operation becomes inactive during floor
//! raising), only the affected chunks are marked "dirty". During `merkleize`, only dirty grafted
//! leaves are recomputed and their ancestors are propagated upward through the cache. This avoids
//! recomputing the entire grafted tree.
//!
//! ## Pruning
//!
//! Old bitmap chunks (below the inactivity floor) can be pruned. Before pruning, the grafted tree's
//! peak digests covering the pruned region are persisted to metadata as "pinned nodes". On
//! recovery, these pinned nodes are loaded and serve as opaque siblings during upward propagation,
//! allowing the grafted tree to be rebuilt without the pruned chunks.
//!
//! ### Delayed-merge settlement
//!
//! For families with delayed merges (e.g. MMB), pruning is slightly more conservative than the
//! inactivity floor alone would allow.
//!
//! The grafted root is computed by iterating the _ops tree's_ peaks and looking up the
//! corresponding nodes in the grafted tree. After pruning, only the grafted tree's pinned peaks are
//! available in the pruned region; interior nodes (including individual grafted leaves) are
//! discarded. If the ops tree has a peak that maps to a discarded grafted node, root computation
//! fails.
//!
//! In an MMR the ops tree's peaks within the pruned region always coincide with the grafted tree's
//! pinned peaks, so this is never a problem. In an MMB, delayed merges cause the ops tree's peak
//! structure to lag behind: a chunk pair's parent node at height `gh+1` is not created until some
//! number of leaves after the pair's last leaf. Until that merge happens, the ops tree still has
//! individual height-`gh` peaks for each chunk in the pair, and those map to grafted _leaves_
//! (height 0 in the grafted tree), which are not pinned peaks.
//!
//! To avoid this, [`Db::prune`] rejects locations that would prune a chunk whose chunk-pair
//! parent has not yet been born in the ops tree (see `Db::sync_boundary`). Once the parent is born,
//! every ops peak within the pruned region is at height `gh+1` or above, and maps to a pinned peak
//! or an ancestor of pinned peaks that can be reconstructed by hashing children (see
//! `grafting::Storage::reconstruct_grafted_node`).
//!
//! The same birth threshold also defines a recovery floor. Selecting a size where the chunk-pair
//! parent has not been born would re-expose the individual ops peaks and break reconstruction.
//! Bounded initialization rejects sizes below this floor. The floor is a pure function of the
//! pruned chunk count and the family geometry, so it does not need to be persisted. It is
//! recomputed on startup from the pruned chunk count stored in metadata.
//!
//! The pruning lag is small: at most `2^(gh+1) - 1` ops beyond the chunk boundary (just under 2
//! chunks for the default chunk size).
//!
//! # Root structure
//!
//! The canonical root of a `current` database is:
//!
//! ```text
//! root = hash(
//!     ops_root
//!     || grafted_root
//!     [|| pending_chunk_digest]
//!     [|| next_bit || partial_chunk_digest]
//! )
//! ```
//!
//! Components:
//!
//! - **Ops root**: The root of the raw operations tree (the inner [crate::qmdb::any] database's
//!   root). Used for state sync, where a client downloads operations and verifies each batch
//!   against this root using ops-tree range proofs.
//!
//! - **Grafted root**: The bagged root of the virtual overlay (see `grafting::Storage`) that shares
//!   the ops-tree topology but substitutes graftable chunks at height `gh`. When no chunks are
//!   graftable, `grafted_root` still reflects the ops-tree peak structure. Used for proofs about
//!   operation values and their activity status. See [RangeProof](proof::RangeProof) and
//!   [OperationProof](proof::constant::OperationProof).
//!
//! - **Pending chunk digest** (optional): `H(pending_chunk_bytes)` when a chunk's bits are complete
//!   but its height-`gh` ancestor has not yet been born in the ops tree. Absent in MMR and in the
//!   steady state of MMB.
//!
//! - **Partial chunk** (optional): When the bitmap length is not chunk-aligned, the trailing
//!   incomplete chunk's digest and bit count are folded in.
//!
//! Pending and partial slots are independent. When both are present, pending hashes in before
//! partial.
//!
//! The canonical root is returned by [`Db::root`]. State sync uses [`Db::ops_root`], the root of
//! the [`sync::Database::target`](crate::qmdb::sync::Database::target).
//!
//! For state sync, the sync engine targets the ops root and verifies each batch against it. Callers
//! verifying ops proofs directly should use [`crate::qmdb::ProofExt::verify`]. After sync, the
//! bitmap and grafted tree are reconstructed deterministically from the operations, and the
//! canonical root is computed. [proof::OpsRootWitness] can be used to validate that a particular
//! ops root is committed by a trusted canonical root; the sync engine does not perform this check
//! itself.

use crate::{
    Context,
    index::{Factory as IndexFactory, Ordered as OrderedIndex},
    journal::{authenticated, authenticated::Config as MerkleConfig},
    merkle::{self, Location},
    qmdb::{
        Error,
        any::{
            self, Config as AnyConfig,
            operation::{
                Operation, Update,
                update::{Ordered as OrderedUpdate, Unordered as UnorderedUpdate},
            },
        },
        operation::Key,
        value::ValueEncoding,
    },
    translator::Translator,
};
use commonware_codec::{Codec, FixedSize};
use commonware_cryptography::Hasher;
use commonware_macros::boxed;
use commonware_parallel::Strategy;
use commonware_runtime::Spawner;
use commonware_utils::bitmap::Prunable as BitMap;
use core::num::NonZeroUsize;
use std::sync::Arc;
use tracing::warn;

pub mod batch;
mod db;
pub use db::Db;
pub mod grafting;

pub mod ordered;
pub mod proof;
pub(crate) mod sync;
#[cfg(any(test, feature = "test-traits"))]
mod test_trait_impls;
pub mod unordered;

use self::db::Metrics;

/// Configuration for a `Current` authenticated db.
#[derive(Clone)]
pub struct Config<T: Translator, J, S: Strategy> {
    /// Configuration for the Merkle structure backing the authenticated journal.
    pub merkle: MerkleConfig<S>,

    /// Configuration for the operations log journal.
    pub log: J,

    /// The name of the storage partition used for grafted tree metadata.
    pub grafted_metadata_partition: String,

    /// The translator used by the compressed index. Ordered databases require an
    /// [OrderedTranslator](crate::translator::OrderedTranslator).
    pub translator: T,

    /// Maximum number of entries in the `(location -> key)` cache used during init to resolve
    /// index collisions without re-reading the log; `None` disables it.
    pub init_cache: Option<NonZeroUsize>,

    /// Size (in bytes) of the read buffer used to replay the log during init.
    pub init_buffer: NonZeroUsize,

    /// Tasks that initialization spawns to scan the log at once. A partitioned index decodes on
    /// them, beside fewer insert tasks, and any other index builds on the calling task. With 1,
    /// initialization spawns nothing, and the calling task scans the log while the strategy hashes
    /// it.
    pub init_concurrency: NonZeroUsize,
}

impl<T: Translator, J, S: Strategy> From<Config<T, J, S>> for AnyConfig<T, J, S> {
    fn from(cfg: Config<T, J, S>) -> Self {
        Self {
            merkle: cfg.merkle,
            log: cfg.log,
            translator: cfg.translator,
            init_cache: cfg.init_cache,
            init_buffer: cfg.init_buffer,
            init_concurrency: cfg.init_concurrency,
        }
    }
}

impl<F, E, K, V, C, I, H, const N: usize, S> db::Db<F, E, C, I, H, UnorderedUpdate<K, V>, N, S>
where
    F: merkle::Graftable,
    E: Context + Spawner,
    K: Key,
    V: ValueEncoding,
    C: authenticated::Backing<E, Item = Operation<F, UnorderedUpdate<K, V>>> + 'static,
    I: IndexFactory<Value = Location<F>> + crate::qmdb::IndexBuild<F>,
    H: Hasher,
    S: Strategy,
    Operation<F, UnorderedUpdate<K, V>>: Codec,
{
    /// Initialize an unordered `Current` authenticated db from the given config.
    ///
    /// The configured [`Strategy`] is used to parallelize merkleization. `Some(max_size)` selects
    /// the latest retained commit with at most `max_size` operations, while `None` selects the
    /// latest retained state. Initialization fails with [Error::HistoricalFloorPruned]
    /// if the log or bitmap has pruned the commit's inactivity floor, and with
    /// [Error::NoRetainedCommit] if no retained commit fits under the bound.
    pub async fn init(
        context: E,
        cfg: Config<I::Translator, C::Config, S>,
        max_size: Option<Location<F>>,
    ) -> Result<Self, Error<F>> {
        init_db(context, cfg, max_size).await
    }
}

impl<F, E, K, V, C, I, H, const N: usize, S> db::Db<F, E, C, I, H, OrderedUpdate<K, V>, N, S>
where
    F: merkle::Graftable,
    E: Context + Spawner,
    K: Key,
    V: ValueEncoding,
    C: authenticated::Backing<E, Item = Operation<F, OrderedUpdate<K, V>>> + 'static,
    I: IndexFactory<Value = Location<F>> + OrderedIndex + crate::qmdb::IndexBuild<F>,
    H: Hasher,
    S: Strategy,
    Operation<F, OrderedUpdate<K, V>>: Codec,
{
    /// Initialize an ordered `Current` authenticated db from the given config.
    ///
    /// The configured [`Strategy`] is used to parallelize merkleization. `Some(max_size)` selects
    /// the latest retained commit with at most `max_size` operations, while `None` selects the
    /// latest retained state. Initialization fails with [Error::HistoricalFloorPruned]
    /// if the log or bitmap has pruned the commit's inactivity floor, and with
    /// [Error::NoRetainedCommit] if no retained commit fits under the bound.
    pub async fn init(
        context: E,
        cfg: Config<I::Translator, C::Config, S>,
        max_size: Option<Location<F>>,
    ) -> Result<Self, Error<F>> {
        init_db(context, cfg, max_size).await
    }
}

/// Initialize a `Current` authenticated db from the given config.
#[boxed]
pub(crate) async fn init_db<F, E, U, H, I, J, const N: usize, S>(
    context: E,
    cfg: Config<I::Translator, J::Config, S>,
    max_size: Option<Location<F>>,
) -> Result<db::Db<F, E, J, I, H, U, N, S>, Error<F>>
where
    F: merkle::Graftable,
    E: Context + Spawner,
    U: Update,
    H: Hasher,
    I: IndexFactory<Value = Location<F>> + crate::qmdb::IndexBuild<F>,
    J: authenticated::Backing<E, Item = Operation<F, U>> + 'static,
    S: Strategy,
    Operation<F, U>: Codec,
{
    // TODO: Re-evaluate assertion placement after `generic_const_exprs` is stable.
    const {
        // A compile-time assertion that the chunk size is some multiple of digest size. A multiple
        // of 1 is optimal with respect to proof size, but a higher multiple allows for a smaller
        // (RAM resident) merkle tree over the structure.
        assert!(
            N.is_multiple_of(H::Digest::SIZE),
            "chunk size must be some multiple of the digest size",
        );
        // A compile-time assertion that chunk size is a power of 2, which is necessary to allow
        // the status bitmap tree to be aligned with the underlying operations tree.
        assert!(N.is_power_of_two(), "chunk size must be a power of 2");
    }

    let strategy = cfg.merkle.strategy.clone();

    // Load bitmap metadata (pruned_chunks + pinned nodes for the grafted tree).
    let (mut metadata, mut pruned_chunks, mut pinned_nodes) =
        db::init_metadata(context.child("metadata"), &cfg.grafted_metadata_partition).await?;

    // An interrupted destroy can leave pruning metadata from the old database beside a log reset
    // to position zero. Normal pruning never produces that combination.
    if pruned_chunks > 0 && J::span(context.child("span"), &cfg.log).await? == (0..0) {
        warn!("crash repair: discarding grafted metadata beside an empty log");
        metadata.clear();
        metadata = metadata.sync().await?;
        pruned_chunks = 0;
        pinned_nodes.clear();
    }

    // Pre-build the activity-status bitmap with the known pruned-chunk count from grafted metadata.
    let bitmap = BitMap::<N>::new_with_pruned_chunks(pruned_chunks)
        .map_err(|_| Error::<F>::DataCorrupted("pruned chunks overflow"))?;

    // The persisted bitmap boundary and delayed-pair absorption threshold constrain which retained
    // commit can be reconstructed. The underlying `any` database takes sole ownership of the
    // bitmap, validates both constraints before publishing the selected journal prefix, then
    // populates the bitmap during index rebuild.
    let any = any::init_with_bitmap(
        context.child("any"),
        cfg.into(),
        Some(bitmap),
        max_size,
        db::pair_absorption_threshold::<F, N>(pruned_chunks as u64),
    )
    .await?;

    // Rebuild the grafted tree, graft roots, and ops root witness from the persisted pins and
    // selected operation tree.
    let (grafted_tree, graft_roots, ops_root_witness) = db::rebuild_grafted_tree::<F, H, S, N>(
        &any.bitmap,
        pinned_nodes,
        &any.log,
        any.inactivity_floor_loc,
        &strategy,
    )
    .await?;

    let root = ops_root_witness.root::<H>(&any.root());
    let metrics = Metrics::new(context);
    let db = db::Db {
        any,
        grafted_tree: Arc::new(grafted_tree),
        graft_roots,
        metadata,
        strategy,
        root,
        ops_root_witness,
        metrics,
        #[cfg(test)]
        halt_before_prune_log: false,
    };
    db.update_metrics();
    Ok(db)
}

/// Extension trait for Current QMDB types that exposes bitmap information for testing.
#[cfg(any(test, feature = "test-traits"))]
pub trait BitmapPrunedBits {
    /// Returns the number of bits that have been pruned from the bitmap.
    fn pruned_bits(&self) -> u64;

    /// Returns the value of the bit at the given index.
    fn get_bit(&self, index: u64) -> bool;
}

#[cfg(test)]
pub mod tests {
    //! Shared test utilities for Current QMDB variants.

    pub use super::BitmapPrunedBits;
    use super::{
        Codec, Config, IndexFactory, MerkleConfig, Operation, Strategy, Update, authenticated,
        batch, db, grafting, init_db, ordered, unordered,
    };
    use crate::{
        index::{Ordered as OrderedIndex, Unordered as UnorderedIndex},
        journal::contiguous::{
            Mutable, Snapshottable, fixed::Config as FConfig, variable::Config as VConfig,
        },
        merkle::{self, mmb, mmr, storage::Storage as _},
        qmdb::{
            IndexBuild, ProofExt as _,
            any::{
                batch::Slot,
                operation::update,
                test::{
                    Changes, Choice, Inspect, Links, Neighbors, Script, assert_bits, assert_exact,
                    build, colliding_digest, counter, hold, hold_batch, live, replay,
                    test_any_activity_depths, test_any_db_prefetch, test_any_db_prefetch_floor,
                    test_any_ordered_policy_eviction_matrix,
                    test_any_ordered_policy_repair_across_ancestors,
                    test_any_policy_ancestor_twins, test_any_policy_decisions_match_writes,
                    test_any_policy_evicts_parent_created_key, test_any_policy_hold,
                    test_any_policy_keep_evict_and_recover,
                    test_any_policy_limits_after_colliding_writes,
                    test_any_policy_limits_with_writes, test_any_policy_matches_proportional,
                    test_any_policy_own_writes, test_any_proportional_bound,
                    test_any_proportional_one_batch, test_ordered_db_prefetch_neighbors,
                },
                traits::{BatchableDb, DbAny, MerkleizedBatch as _, UnmerkleizedBatch as _},
            },
            chain::Bounds,
            current::batch::BitmapView,
            floor::{Bounded, Hold},
            store::tests::{TestKey, TestValue},
            sync::{
                Request,
                source::tests::{assert_snapshot_serves, serve_encoded, snapshot_requests},
            },
            value::{FixedEncoding, ValueEncoding, VariableEncoding},
        },
        translator::Translator,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{self, Context},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, TestRng, bitmap::Readable};
    use core::{future::Future, marker::PhantomData};
    use ordered::tests::test_build_small_close_reopen as test_ordered_build_small_close_reopen;
    use rand::Rng;
    use rstest::rstest;
    use std::{
        collections::BTreeMap,
        num::{NonZeroU16, NonZeroUsize},
        ops::Range,
        pin::Pin,
        sync::Arc,
    };
    use tracing::warn;
    use unordered::tests::test_build_small_close_reopen as test_unordered_build_small_close_reopen;

    type Error<F> = crate::qmdb::Error<F>;
    type Location<F> = merkle::Location<F>;
    type WriteVec<C> = Vec<(<C as BatchableDb>::Key, Option<<C as BatchableDb>::Value>)>;

    // Janky page & cache sizes to exercise boundary conditions.
    const PAGE_SIZE: NonZeroU16 = NZU16!(88);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(8);

    /// Instantiate the staged-merkleize parity test for one current DB kind, with `$open_db` as
    /// the kind's test DB constructor.
    ///
    /// The staged path (`stage` + `Staged::merkleize`) must produce a root byte-identical to an
    /// explicit `get_many` + `write` + `merkleize` over the current layer, across updates, deletes
    /// (which, for the ordered kind, rewrite predecessors via an index-bucket scan), unstaged
    /// writes, duplicate read slots, missing keys, and prefix-then-suffix expansion, rooted at the
    /// DB (D=0) and through one or two unapplied ancestors (D=1/D=2). This guards the current-layer
    /// threading of `bitmap_parent`/`grafted_parent`, global slot assignment across `expand`, and
    /// `compute_current_layer` for non-empty staged updates. Collision-prone translators in
    /// `$open_db` (e.g. `OneCap`) stress predecessor rewrites.
    macro_rules! staged_merkleize_parity_test {
        ($name:ident, $open_db:path) => {
            #[test_traced("WARN")]
            pub fn $name() {
                fn key(i: u64) -> Digest {
                    Sha256::hash(&[&i.to_be_bytes()])
                }
                fn val(i: u64) -> Digest {
                    Sha256::hash(&[&(i + 10000).to_be_bytes()])
                }

                deterministic::Runner::default().start(|ctx| async move {
                    let db = $open_db(ctx.child("current"), "staged-parity".to_string()).await;

                    let mut seed = db.new_batch();
                    for i in 0..2000u64 {
                        seed = seed.write(key(i), Some(val(i)));
                    }
                    let seed = seed.merkleize(&db).await.unwrap();
                    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

                    for depth in [0u8, 1u8, 2u8] {
                        // Hold every unapplied ancestor until the child is merkleized, which
                        // captures their operations and Merkle records.
                        let mut stack = Vec::new();
                        match depth {
                            0 => {}
                            1 => {
                                let mut p = db.new_batch();
                                for i in 0..50u64 {
                                    p = p.write(key(i), Some(val(i + 1_000)));
                                }
                                for i in 100..110u64 {
                                    p = p.write(key(i), None);
                                }
                                stack.push(
                                    p.merkleize(&db)
                                        .await
                                        .unwrap(),
                                );
                            }
                            2 => {
                                let mut grandparent = db.new_batch();
                                for i in 0..10u64 {
                                    grandparent = grandparent.write(key(i), Some(val(i + 1_000)));
                                }
                                for i in 100..110u64 {
                                    grandparent = grandparent.write(key(i), None);
                                }
                                let grandparent = grandparent
                                    .merkleize(&db)
                                    .await
                                    .unwrap();

                                let mut p = grandparent.new_batch::<Sha256>();
                                for i in 20..30u64 {
                                    p = p.write(key(i), Some(val(i + 2_000)));
                                }
                                let p = p.merkleize(&db).await.unwrap();
                                stack.push(grandparent);
                                stack.push(p);
                            }
                            _ => unreachable!("covered depths"),
                        };
                        let new_batch = || {
                            stack
                                .last()
                                .map_or_else(|| db.new_batch(), |p| p.new_batch::<Sha256>())
                        };

                        // key(60) is untouched by the depth-1/2 ancestors, so its staged read
                        // stays database-resolved and exercises staged cached-location reuse
                        // behind stacked batches.
                        let keys = [
                            key(5),
                            key(6),
                            key(9000),
                            key(5),
                            key(0),
                            key(20),
                            key(60),
                            key(105),
                        ];
                        let slots = vec![
                            Slot::Put(val(5_000)),
                            Slot::Keep,
                            Slot::Put(val(5_001)),
                            Slot::Put(val(5_002)),
                            Slot::Put(val(5_003)),
                            Slot::Delete,
                            Slot::Put(val(5_004)),
                            Slot::Put(val(5_005)),
                        ];
                        let unstaged = vec![
                            (key(7000), Some(val(6_000))),
                            (key(30), Some(val(6_001))),
                            (key(5), Some(val(6_002))),
                            (key(31), None),
                        ];

                        // Metadata is set before staging on one staged path and after expansion on
                        // the other, and must reach every root.
                        let metadata = val(8_000);
                        let mut explicit = new_batch().with_metadata(metadata);
                        let explicit_values = explicit.get_many(&keys, &db).await.unwrap();
                        for (key, slot) in keys.iter().zip(&slots) {
                            match slot {
                                Slot::Keep => {}
                                Slot::Put(value) => explicit = explicit.write(*key, Some(*value)),
                                Slot::Delete => explicit = explicit.write(*key, None),
                            }
                        }
                        for (k, v) in &unstaged {
                            explicit = explicit.write(*k, *v);
                        }
                        let explicit_root = explicit
                            .merkleize(&db)
                            .await
                            .unwrap()
                            .root();

                        let (staged, staged_values) = new_batch()
                            .with_metadata(metadata)
                            .stage(&keys, &db)
                            .await
                            .unwrap();
                        let staged_root = staged
                            .merkleize(slots.clone(), unstaged.clone(), &db)
                            .await
                            .unwrap()
                            .root();

                        assert_eq!(
                            explicit_values, staged_values,
                            "value mismatch at depth={depth}"
                        );
                        assert_eq!(explicit_root, staged_root, "root mismatch at depth={depth}");

                        let split = 3;
                        let (staged, mut expanded_values) =
                            new_batch().stage(&keys[..split], &db).await.unwrap();
                        let (staged, range, suffix_values) =
                            staged.expand(&keys[split..], &db).await.unwrap();
                        assert_eq!(range, split..keys.len());
                        assert_eq!(staged.len(), keys.len());
                        assert!(!staged.is_empty());
                        expanded_values.extend(suffix_values);
                        let expanded_root = staged
                            .with_metadata(metadata)
                            .merkleize(slots.clone(), unstaged.clone(), &db)
                            .await
                            .unwrap()
                            .root();

                        assert_eq!(
                            explicit_values, expanded_values,
                            "expanded value mismatch at depth={depth}"
                        );
                        assert_eq!(
                            explicit_root, expanded_root,
                            "expanded root mismatch at depth={depth}"
                        );

                        let planned = val(7_000);
                        let duplicate_update = val(7_001);
                        let (staged, first_values) =
                            new_batch().stage(&keys[..1], &db).await.unwrap();
                        let (staged, duplicate_range, duplicate_values) =
                            staged.expand(&keys[..1], &db).await.unwrap();
                        assert_eq!(duplicate_range, 1..2);
                        assert_eq!(
                            first_values[0], duplicate_values[0],
                            "duplicate expansion must assign a new slot without changing the base read"
                        );
                        assert_ne!(
                            duplicate_values[0],
                            Some(planned),
                            "expand must not observe values computed for earlier staged slots"
                        );

                        let duplicate_root = staged
                            .merkleize(
                                vec![Slot::Put(planned), Slot::Put(duplicate_update)],
                                Vec::new(),
                                &db,
                            )
                            .await
                            .unwrap()
                            .root();
                        let expected_duplicate_root = new_batch()
                            .write(keys[0], Some(planned))
                            .write(keys[0], Some(duplicate_update))
                            .merkleize(&db)
                            .await
                            .unwrap()
                            .root();
                        assert_eq!(
                            expected_duplicate_root, duplicate_root,
                            "duplicate expanded slots should use normal update-order semantics"
                        );
                    }
                });
            }
        };
    }
    pub(crate) use staged_merkleize_parity_test;

    /// Shared config factory for fixed-value Current QMDB tests.
    pub(crate) fn fixed_config<T: Translator + Default>(
        partition_prefix: &str,
    ) -> Config<T, FConfig, Sequential> {
        fixed_config_full(partition_prefix, NZUsize!(2))
    }

    /// Shared config construction for every fixed-value flavor.
    pub(crate) fn fixed_config_full<T: Translator + Default>(
        partition_prefix: &str,
        init_concurrency: NonZeroUsize,
    ) -> Config<T, FConfig, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: MerkleConfig {
                partition: format!("{partition_prefix}-metadata-partition"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: FConfig {
                partition: format!("{partition_prefix}-partition-prefix"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            grafted_metadata_partition: format!("{partition_prefix}-grafted-metadata-partition"),
            translator: T::default(),
            init_cache: Some(NZUsize!(1024)),
            init_buffer: NZUsize!(1 << 21),
            init_concurrency,
        }
    }

    /// Shared config factory for variable-value Current QMDB tests with unit codec config.
    pub(crate) fn variable_config<T: Translator + Default>(
        partition_prefix: &str,
    ) -> Config<T, VConfig<((), ())>, Sequential> {
        variable_config_full(partition_prefix, NZUsize!(2))
    }

    /// Shared config construction for every variable-value flavor.
    pub(crate) fn variable_config_full<T: Translator + Default>(
        partition_prefix: &str,
        init_concurrency: NonZeroUsize,
    ) -> Config<T, VConfig<((), ())>, Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: MerkleConfig {
                partition: format!("{partition_prefix}-metadata-partition"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::journal::authenticated::low_resident_height(),
            },
            log: VConfig {
                partition: format!("{partition_prefix}-partition-prefix"),
                items_per_section: NZU64!(7),
                compression: None,
                codec_config: ((), ()),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            grafted_metadata_partition: format!("{partition_prefix}-grafted-metadata-partition"),
            translator: T::default(),
            init_cache: Some(NZUsize!(1024)),
            init_buffer: NZUsize!(1 << 21),
            init_concurrency,
        }
    }

    /// Like [fixed_config], but initializes serially.
    pub(crate) fn fixed_config_partitioned<T: Translator + Default>(
        partition_prefix: &str,
    ) -> Config<T, FConfig, Sequential> {
        fixed_config_full(partition_prefix, NZUsize!(1))
    }

    /// Like [variable_config], but initializes serially.
    pub(crate) fn variable_config_partitioned<T: Translator + Default>(
        partition_prefix: &str,
    ) -> Config<T, VConfig<((), ())>, Sequential> {
        variable_config_full(partition_prefix, NZUsize!(1))
    }

    /// Apply a set of writes as a single batch, without committing it.
    ///
    /// Returns a boxed future so the merkleize/apply chain does not inflate the futures (and poll
    /// frames) of every test composing batches, which overflow the stack on platforms with small
    /// defaults.
    fn apply_writes<'a, F: merkle::Graftable, C: DbAny<Family = F> + 'a>(
        db: C,
        writes: impl IntoIterator<Item = (C::Key, Option<C::Value>)> + 'a,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<C, Error<F>>> + 'a>> {
        Box::pin(async move {
            let mut batch = db.new_batch();
            for (k, v) in writes {
                batch = batch.write(k, v);
            }
            let merkleized = batch.merkleize(&db).await?;
            db.apply_batch(merkleized).await
        })
    }

    /// Commit a set of writes as a single batch.
    fn commit_writes<'a, F: merkle::Graftable, C: DbAny<Family = F> + 'a>(
        db: C,
        writes: impl IntoIterator<Item = (C::Key, Option<C::Value>)> + 'a,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<C, Error<F>>> + 'a>> {
        Box::pin(async move { apply_writes(db, writes).await?.commit().await })
    }

    /// Seed of the key at history index 0. Its key shares its first three bytes with the key at
    /// index [COLLIDING_INDEX], so every translated index holds both keys in one bucket.
    const COLLIDING_SEED: u64 = 74149;

    /// History index whose key shares its translated bucket with the key at index 0.
    const COLLIDING_INDEX: u64 = 21;

    /// Key at index `i` of the history built by [apply_random_ops].
    fn history_key<K: TestKey>(i: u64) -> K {
        K::from_seed(if i == 0 { COLLIDING_SEED } else { i })
    }

    /// Apply random operations to the database over the keys [history_key] maps `0..num_elements`
    /// to, committing periodically and at the end. `num_elements` must exceed [COLLIDING_INDEX]
    /// and stay below [COLLIDING_SEED], so the history holds both colliding keys and seed
    /// `num_elements` is not a history key.
    #[boxed]
    pub async fn apply_random_ops<F, C>(
        num_elements: u64,
        rng_seed: u64,
        mut db: C,
    ) -> Result<C, Error<F>>
    where
        F: merkle::Graftable,
        C: DbAny<Family = F>,
        C::Key: TestKey,
        C::Value: TestValue,
    {
        // Log the seed with high visibility to make failures reproducible.
        warn!("rng_seed={}", rng_seed);
        let mut rng = TestRng::new(rng_seed);

        // Keep two distinct history keys in one translated bucket. Three bytes cover the longest
        // translated prefix of the test configurations.
        assert!(
            (COLLIDING_INDEX + 1..COLLIDING_SEED).contains(&num_elements),
            "history must hold both colliding keys and no repeated seed"
        );
        let first: C::Key = history_key(0);
        let colliding: C::Key = history_key(COLLIDING_INDEX);
        assert_eq!(
            first[..3],
            colliding[..3],
            "colliding history keys must share their first three bytes"
        );

        // First loop: all initial writes in one batch.
        let writes: Vec<_> = (0u64..num_elements)
            .map(|i| {
                let k = history_key(i);
                let v = TestValue::from_seed(rng.next_u64());
                (k, Some(v))
            })
            .collect();
        db = commit_writes(db, writes).await?;

        // Randomly update / delete them. We use a delete frequency that is 1/7th of the update
        // frequency. Accumulate writes and commit periodically.
        let mut pending: WriteVec<C> = Vec::new();
        for _ in 0u64..num_elements * 10 {
            let rand_key = history_key(rng.next_u64() % num_elements);
            if rng.next_u32().is_multiple_of(7) {
                pending.push((rand_key, None));
                continue;
            }
            let v = TestValue::from_seed(rng.next_u64());
            pending.push((rand_key, Some(v)));
            if rng.next_u32().is_multiple_of(20) {
                db = commit_writes(db, pending.drain(..)).await?;
            }
        }
        commit_writes(db, pending).await
    }

    /// Build a random history over `num_keys` keys, sync and reopen the database,
    /// verify its root, and return the runtime auditor state.
    #[boxed]
    async fn build_random_close_reopen_round<M, C, F, Fut>(
        mut context: Context,
        mut open_db: F,
        num_keys: u64,
    ) -> String
    where
        M: merkle::Graftable + 'static,
        C: DbAny<Family = M> + 'static,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut,
        Fut: Future<Output = C>,
    {
        let partition = "build-random".to_string();
        let rng_seed = context.next_u64();
        let db: C = open_db(context.child("first"), partition.clone()).await;
        let db = apply_random_ops::<M, C>(num_keys, rng_seed, db)
            .await
            .unwrap();
        let merkleized = db.new_batch().merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.sync().await.unwrap();

        // Drop and reopen the db
        let root = db.root();
        drop(db);
        let db: C = open_db(context.child("second"), partition).await;

        // Ensure the root matches
        assert_eq!(db.root(), root);

        db.destroy().await.unwrap();
        context.auditor().state()
    }

    /// Build the same random history over `num_keys` keys twice, checking each time that the root
    /// survives a reopen, and require both runs to leave the same runtime audit hash. The history
    /// puts two keys in one translated bucket (see [apply_random_ops]). The second run uses a
    /// fresh default runner, so `context` must come from one too.
    ///
    /// The factory should return a database when given a context and partition name.
    /// The factory will be called multiple times to test reopening.
    pub async fn test_build_random_close_reopen<M, C, F, Fut>(
        context: Context,
        open_db: F,
        num_keys: u64,
    ) where
        M: merkle::Graftable,
        C: DbAny<Family = M> + 'static,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        // Run on the provided runner.
        let state1 =
            build_random_close_reopen_round::<M, C, F, Fut>(context, open_db.clone(), num_keys)
                .await;

        // Run again on a fresh runner to verify determinism.
        let executor = deterministic::Runner::default();
        let state2 = executor.start(|context| {
            build_random_close_reopen_round::<M, C, F, Fut>(context, open_db, num_keys)
        });

        assert_eq!(state1, state2);
    }

    /// Run `test_commit_after_sync_recovery` against a database factory.
    pub async fn test_commit_after_sync_recovery<M, C, F, Fut>(context: Context, mut open_db: F)
    where
        M: merkle::Graftable,
        C: DbAny<Family = M> + 'static,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        let mut open_db_clone = open_db.clone();
        let partition = "commit-after-sync".to_string();
        let db: C = Box::pin(open_db_clone(context.child("first"), partition.clone())).await;
        let key0 = <C::Key as TestKey>::from_seed(0);
        let key1 = <C::Key as TestKey>::from_seed(1);
        let value0 = C::Value::from_seed(100);
        let value1 = C::Value::from_seed(200);

        // Establish a synced baseline so metadata and journal recovery start from it.
        let db = commit_writes::<M, C>(db, [(key0, Some(value0.clone()))])
            .await
            .unwrap();
        let db = db.sync().await.unwrap();

        // Commit a later batch without syncing metadata; reopen must rebuild it from the log.
        let db = commit_writes::<M, C>(db, [(key1, Some(value1.clone()))])
            .await
            .unwrap();
        let committed_root = db.root();
        let committed_size = db.bounds().end;
        drop(db);

        let db: C = Box::pin(open_db(context.child("second"), partition)).await;
        assert_eq!(db.root(), committed_root);
        assert_eq!(db.bounds().end, committed_size);
        assert_eq!(db.get(&key0).await.unwrap(), Some(value0));
        assert_eq!(db.get(&key1).await.unwrap(), Some(value1));

        db.destroy().await.unwrap();
    }

    /// Reopen a pruned database after applying a batch without committing it, and require every
    /// key to read as if the whole batch or none of it was committed. Then commit more history and
    /// a last batch that deletes a key inserted by an earlier commit, reopen without syncing
    /// Current's bitmap metadata, and compare with an uninterrupted database.
    pub async fn test_simulate_write_failures<M, C, F, Fut>(
        mut context: Context,
        mut open_db: F,
        num_keys: u64,
    ) where
        M: merkle::Graftable,
        C: DbAny<Family = M> + 'static,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        let partition = "build-random-fail-commit".to_string();
        let rng_seed = context.next_u64();
        let db: C = Box::pin(open_db(context.child("first"), partition.clone())).await;
        let db = apply_random_ops::<M, C>(num_keys, rng_seed, db)
            .await
            .unwrap();

        // Use a key outside the random histories so its value is known at both reopens. Seed
        // `num_keys` is not a history key (see [apply_random_ops]).
        let key = <C::Key as TestKey>::from_seed(num_keys);
        let value = C::Value::from_seed(0);
        let db = commit_writes(db, [(key, Some(value.clone()))])
            .await
            .unwrap();
        let committed_root = db.root();
        let committed_bounds = db.bounds();
        let boundary = db.sync_boundary();
        let db = db.prune(boundary).await.unwrap();
        assert!(
            db.bounds().start > committed_bounds.start,
            "fixture must prune operation history"
        );

        // Apply, but don't commit, a batch that deletes `key` and rewrites every history key. The
        // log then holds however much of the batch storage took before the drop, so the reopen
        // must recover the whole batch or none of it.
        let rewrite: WriteVec<C> = core::iter::once((key, None))
            .chain((0..num_keys).map(|i| (history_key(i), Some(TestValue::from_seed(i)))))
            .collect();
        let mut committed_values: WriteVec<C> = Vec::with_capacity(rewrite.len());
        for (k, _) in &rewrite {
            committed_values.push((*k, db.get(k).await.unwrap()));
        }
        let db = apply_writes(db, rewrite.clone()).await.unwrap();
        let applied_root = db.root();
        let applied_end = db.bounds().end;
        drop(db);
        let db: C = Box::pin(open_db(
            context.child("scenario").with_attribute("index", 1),
            partition.clone(),
        ))
        .await;
        let recovered_batch = db.root() == applied_root;
        if recovered_batch {
            assert_eq!(db.bounds().end, applied_end);
            assert_eq!(db.get(&key).await.unwrap(), None);
        } else {
            assert_eq!(db.root(), committed_root);
            assert_eq!(db.bounds().end, committed_bounds.end);
            assert_eq!(db.get(&key).await.unwrap(), Some(value.clone()));
        }

        // Check each key of the batch because the root does not cover the in-memory key index.
        let expected = if recovered_batch {
            &rewrite
        } else {
            &committed_values
        };
        for (k, v) in expected {
            assert_eq!(
                &db.get(k).await.unwrap(),
                v,
                "reopen must recover each key of the whole batch or none of it"
            );
        }

        // Re-insert `key`, commit the second history, then delete `key` in the last commit. Drop
        // before sync or prune so the journal is durable but Current must recover using the older
        // bitmap metadata.
        let reinserted = C::Value::from_seed(1);
        let db = commit_writes(db, [(key, Some(reinserted.clone()))])
            .await
            .unwrap();
        let db = apply_random_ops::<M, C>(num_keys, rng_seed + 1, db)
            .await
            .unwrap();
        assert_eq!(
            db.get(&key).await.unwrap(),
            Some(reinserted.clone()),
            "the last commit must delete a live key"
        );
        let db = commit_writes(db, [(key, None)]).await.unwrap();
        let committed_op_count = db.bounds().end;
        drop(db);
        let db: C = Box::pin(open_db(
            context.child("scenario").with_attribute("index", 2),
            partition,
        ))
        .await;
        assert_eq!(db.bounds().end, committed_op_count);
        assert_eq!(db.get(&key).await.unwrap(), None);
        let recovered = db;

        // An uninterrupted database with the same commits must have the same root and op count.
        // It commits the rewrite only if the first reopen recovered it.
        let fresh_partition = "build-random-fail-commit-fresh".to_string();
        let db: C = Box::pin(open_db(context.child("fresh"), fresh_partition)).await;
        let db = apply_random_ops::<M, C>(num_keys, rng_seed, db)
            .await
            .unwrap();
        let mut db = commit_writes(db, [(key, Some(value))]).await.unwrap();
        if recovered_batch {
            db = commit_writes(db, rewrite).await.unwrap();
        }
        let db = commit_writes(db, [(key, Some(reinserted))]).await.unwrap();
        let db = apply_random_ops::<M, C>(num_keys, rng_seed + 1, db)
            .await
            .unwrap();
        let db = commit_writes(db, [(key, None)]).await.unwrap();
        let boundary = db.sync_boundary();
        let db = db.prune(boundary).await.unwrap();
        assert_eq!(db.bounds().end, committed_op_count);
        assert_eq!(db.root(), recovered.root());

        // Check each key because the root does not cover the in-memory key index.
        for k in (0..num_keys).map(history_key::<C::Key>).chain([key]) {
            assert_eq!(recovered.get(&k).await.unwrap(), db.get(&k).await.unwrap());
        }

        db.destroy().await.unwrap();
    }

    /// Run `test_different_pruning_delays_same_root` against a database factory.
    ///
    /// This test verifies that pruning operations do not affect the root hash. Two databases
    /// with identical operations but different pruning schedules should have the same root.
    pub async fn test_different_pruning_delays_same_root<M, C, F, Fut>(
        context: Context,
        mut open_db: F,
    ) where
        M: merkle::Graftable,
        C: DbAny<Family = M>,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        const NUM_OPERATIONS: u64 = 1000;

        let mut open_db_clone = open_db.clone();
        // Create two databases that are identical other than how they are pruned.
        let mut db_no_pruning: C = Box::pin(open_db_clone(
            context.child("no_pruning"),
            "no-pruning-test".into(),
        ))
        .await;
        let mut db_pruning: C =
            Box::pin(open_db(context.child("pruning"), "pruning-test".into())).await;

        // Apply identical operations to both databases, but only prune one.
        // Accumulate writes between commits.
        let mut pending_no_pruning: WriteVec<C> = Vec::new();
        let mut pending_pruning: WriteVec<C> = Vec::new();
        for i in 0..NUM_OPERATIONS {
            let key: C::Key = TestKey::from_seed(i);
            let value: C::Value = TestValue::from_seed(i * 1000);

            pending_no_pruning.push((key, Some(value.clone())));
            pending_pruning.push((key, Some(value)));

            // Commit periodically
            if i % 50 == 49 {
                db_no_pruning = commit_writes(db_no_pruning, pending_no_pruning.drain(..))
                    .await
                    .unwrap();
                db_pruning = commit_writes(db_pruning, pending_pruning.drain(..))
                    .await
                    .unwrap();
                db_pruning = db_pruning
                    .prune(db_no_pruning.sync_boundary())
                    .await
                    .unwrap();
            }
        }

        // Final commit for remaining writes.
        let db_no_pruning = commit_writes(db_no_pruning, pending_no_pruning)
            .await
            .unwrap();
        let db_pruning = commit_writes(db_pruning, pending_pruning).await.unwrap();

        // Get roots from both databases. They should match.
        let root_no_pruning = db_no_pruning.root();
        let root_pruning = db_pruning.root();
        assert_eq!(root_no_pruning, root_pruning);

        // Also verify inactivity floors match
        assert_eq!(
            db_no_pruning.inactivity_floor(),
            db_pruning.inactivity_floor()
        );

        db_no_pruning.destroy().await.unwrap();
        db_pruning.destroy().await.unwrap();
    }

    /// Run `test_current_db_build_big` against a database factory.
    ///
    /// This test builds a database with 1000 keys, updates some, deletes some, and verifies that
    /// the final state matches an independently computed HashMap. It also verifies that the state
    /// persists correctly after close and reopen.
    pub async fn test_current_db_build_big<M, C, F, Fut>(context: Context, mut open_db: F)
    where
        M: merkle::Graftable,
        C: DbAny<Family = M>,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        const ELEMENTS: u64 = 1000;

        let mut open_db_clone = open_db.clone();
        let db: C = Box::pin(open_db_clone(context.child("first"), "build-big".into())).await;

        let mut map = std::collections::HashMap::<C::Key, C::Value>::default();

        // All creates, updates, and deletes in one batch.
        let mut batch = db.new_batch();

        // Initial creates
        for i in 0u64..ELEMENTS {
            let k: C::Key = TestKey::from_seed(i);
            let v: C::Value = TestValue::from_seed(i * 1000);
            batch = batch.write(k, Some(v.clone()));
            map.insert(k, v);
        }

        // Update every 3rd key
        for i in 0u64..ELEMENTS {
            if i % 3 != 0 {
                continue;
            }
            let k: C::Key = TestKey::from_seed(i);
            let v: C::Value = TestValue::from_seed((i + 1) * 10000);
            batch = batch.write(k, Some(v.clone()));
            map.insert(k, v);
        }

        // Delete every 7th key
        for i in 0u64..ELEMENTS {
            if i % 7 != 1 {
                continue;
            }
            let k: C::Key = TestKey::from_seed(i);
            batch = batch.write(k, None);
            map.remove(&k);
        }

        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        // Sync and prune.
        let db = db.sync().await.unwrap();
        let boundary = db.sync_boundary();
        let db = db.prune(boundary).await.unwrap();

        // Record root before dropping.
        let root = db.root();
        db.sync().await.unwrap();

        // Reopen the db and verify it has exactly the same state.
        let db: C = Box::pin(open_db(context.child("second"), "build-big".into())).await;
        assert_eq!(root, db.root());

        // Confirm the db's state matches that of the separate map we computed independently.
        for i in 0u64..ELEMENTS {
            let k: C::Key = TestKey::from_seed(i);
            if let Some(map_value) = map.get(&k) {
                let Some(db_value) = db.get(&k).await.unwrap() else {
                    panic!("key not found in db: {k}");
                };
                assert_eq!(*map_value, db_value);
            } else {
                assert!(db.get(&k).await.unwrap().is_none());
            }
        }
    }

    /// Run `test_stale_batch_side_effect_free` against a database factory.
    ///
    /// The stale batch must be rejected without mutating the committed state.
    pub async fn test_stale_batch_side_effect_free<M, C, F, Fut>(context: Context, mut open_db: F)
    where
        M: merkle::Graftable,
        C: DbAny<Family = M>,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut,
        Fut: Future<Output = C>,
    {
        let db: C = Box::pin(open_db(
            context.child("db"),
            "stale-side-effect-free".into(),
        ))
        .await;

        let key1 = <C::Key as TestKey>::from_seed(1);
        let key2 = <C::Key as TestKey>::from_seed(2);
        let value1 = <C::Value as TestValue>::from_seed(10);
        let value2 = <C::Value as TestValue>::from_seed(20);

        let mut batch = db.new_batch();
        batch = batch.write(key1, Some(value1.clone()));
        let batch_a = batch.merkleize(&db).await.unwrap();
        let mut batch = db.new_batch();
        batch = batch.write(key2, Some(value2));
        let batch_b = batch.merkleize(&db).await.unwrap();

        let db = db.apply_batch(batch_a).await.unwrap();
        let db = db.commit().await.unwrap();
        let expected_root = db.root();
        let expected_bounds = db.bounds();
        let expected_metadata = db.get_metadata().await.unwrap();
        assert_eq!(db.get(&key1).await.unwrap(), Some(value1.clone()));
        assert_eq!(db.get(&key2).await.unwrap(), None);

        let Err(err) = db.apply_batch(batch_b).await else {
            panic!("expected StaleBatch error");
        };
        assert!(
            matches!(err, Error::StaleBatch),
            "expected StaleBatch error, got {err:?}"
        );

        // Reopen and confirm the stale batch left the committed state untouched.
        let db: C = Box::pin(open_db(
            context.child("reopen"),
            "stale-side-effect-free".into(),
        ))
        .await;
        assert_eq!(db.root(), expected_root);
        assert_eq!(db.bounds(), expected_bounds);
        assert_eq!(db.get_metadata().await.unwrap(), expected_metadata);
        assert_eq!(db.get(&key1).await.unwrap(), Some(value1));
        assert_eq!(db.get(&key2).await.unwrap(), None);

        db.destroy().await.unwrap();
    }

    /// Root, bounds, floor, and activity bits of a current db.
    struct Observed<M: merkle::Family> {
        /// Root.
        root: Digest,
        /// Retained operation range.
        bounds: Range<Location<M>>,
        /// Inactivity floor.
        floor: Location<M>,
        /// Bits pruned from the bitmap.
        pruned: u64,
        /// Activity bits in `[pruned, bounds.end)`.
        bits: Vec<bool>,
    }

    impl<M: merkle::Family> Observed<M> {
        /// Observe `db`.
        fn capture<C>(db: &C) -> Self
        where
            C: DbAny<Family = M, Digest = Digest> + BitmapPrunedBits,
        {
            let bounds = db.bounds();
            let pruned = db.pruned_bits();
            Self {
                root: db.root(),
                floor: db.inactivity_floor(),
                bits: (pruned..*bounds.end).map(|i| db.get_bit(i)).collect(),
                pruned,
                bounds,
            }
        }

        /// Assert the bits of `self` equal those of `expected` above both pruned prefixes.
        fn assert_bits(&self, expected: &Self, label: &str) {
            assert_eq!(
                self.bounds.end, expected.bounds.end,
                "{label}: size diverged",
            );
            let from = self.pruned.max(expected.pruned);
            assert_eq!(
                self.bits[(from - self.pruned) as usize..],
                expected.bits[(from - expected.pruned) as usize..],
                "{label}: activity bits diverged",
            );
        }
    }

    /// Key `i` of [test_chained_schedules_match_sequential], for `i < 1024`. Keys sort by index,
    /// so a batch writes them in index order, and four consecutive indices share a translated
    /// bucket.
    fn indexed(i: u64) -> Digest {
        colliding_digest((i / 4) as u8, i)
    }

    /// A chain applied under different apply, drop, and prune schedules must leave the root,
    /// size, floor, activity bits, and grafted tree that applying its batches one at a time
    /// leaves, and the same bounds when the schedule does not prune. A follow-on batch checks
    /// the DB's grafted tree, which a reopen rebuilds.
    pub async fn test_chained_schedules_match_sequential<M, U, const N: usize, S, C, F, Fut>(
        context: Context,
        mut open_db: F,
    ) where
        M: merkle::Graftable,
        U: Update,
        S: Strategy,
        Operation<M, U>: Codec,
        C: DbAny<
                Family = M,
                Key = Digest,
                Value = Digest,
                Digest = Digest,
                Merkleized = Arc<batch::MerkleizedBatch<M, Digest, U, N, S>>,
                Batch = batch::UnmerkleizedBatch<M, Sha256, U, N, S>,
            > + BitmapPrunedBits,
        F: FnMut(Context, String) -> Fut,
        Fut: Future<Output = C>,
    {
        const SEED: u64 = 2 * CHUNK_BITS + 50;
        let k0 = indexed(0);
        let k1 = indexed(2 * CHUNK_BITS + 10);
        let kx = indexed(SEED);
        let c1 = indexed(CHUNK_BITS + 50);
        let fresh = SEED + 1;
        let keys: Vec<_> = (0..=fresh + CHUNK_BITS).map(indexed).collect();

        // The seed places `c1` in chunk 1. A's floor raise moves it into A's tail, in a complete
        // chunk that F leaves untouched. F's root then reads C's overwrite of that grafted leaf
        // from the DB's grafted tree.
        let seed: WriteVec<C> = (0..SEED).map(|i| (indexed(i), Some(val(i)))).collect();

        // A overwrites keys `0..CHUNK_BITS`, deletes k1, and creates kx.
        let mut a: WriteVec<C> = (0..CHUNK_BITS)
            .map(|i| (indexed(i), Some(val(SEED + i))))
            .collect();
        a.extend([(k1, None), (kx, Some(val(5000)))]);

        // B updates k0, recreates k1, deletes kx, and creates enough keys to complete a chunk.
        let mut b: WriteVec<C> = vec![(k0, Some(val(5001))), (k1, Some(val(5002))), (kx, None)];
        b.extend((fresh..fresh + CHUNK_BITS).map(|i| (indexed(i), Some(val(i)))));

        // E is empty. C updates k0, deletes k1, and updates c1. D updates k0 and recreates kx.
        let e: WriteVec<C> = Vec::new();
        let c: WriteVec<C> = vec![(k0, Some(val(5003))), (k1, None), (c1, Some(val(5004)))];
        let d: WriteVec<C> = vec![(k0, Some(val(5005))), (kx, Some(val(5006)))];

        // F follows D: it updates k0 and c1 and creates one key.
        let f: WriteVec<C> = vec![
            (k0, Some(val(5007))),
            (c1, Some(val(5008))),
            (indexed(fresh + CHUNK_BITS), Some(val(5009))),
        ];

        // Reference: apply A, B, E, C, and D one at a time.
        let reference: C =
            Box::pin(open_db(context.child("reference"), "chained-ref".into())).await;
        let reference = commit_writes(reference, seed.clone()).await.unwrap();
        let reference = commit_writes(reference, a.clone()).await.unwrap();
        let size_a = *reference.bounds().end;
        let reference = commit_writes(reference, b.clone()).await.unwrap();
        let size_b = *reference.bounds().end;
        let reference = commit_writes(reference, e.clone()).await.unwrap();
        let reference = commit_writes(reference, c.clone()).await.unwrap();
        let size_c = *reference.bounds().end;
        let reference = commit_writes(reference, d.clone()).await.unwrap();

        // B appends a grafted leaf, while E and C only overwrite leaves.
        assert!(
            size_b / CHUNK_BITS > size_a / CHUNK_BITS,
            "B must complete a chunk",
        );
        assert_eq!(
            size_c / CHUNK_BITS,
            size_b / CHUNK_BITS,
            "E and C must not complete a chunk",
        );
        let expected = Observed::capture(&reference);

        // Merkleize and apply F on the reference, then record every value.
        let f_batch = build(&reference, reference.new_batch(), &f).await;
        let f_root = f_batch.root();
        let reference = reference.apply_batch(f_batch).await.unwrap();
        let expected_f = Observed::capture(&reference);
        let mut values = Vec::with_capacity(keys.len());
        for key in &keys {
            values.push(reference.get(key).await.unwrap());
        }
        reference.destroy().await.unwrap();

        for schedule in 1..=5u64 {
            let partition = format!("chained-{schedule}");
            let db: C = Box::pin(open_db(
                context.child("schedule").with_attribute("index", schedule),
                partition.clone(),
            ))
            .await;
            let db = commit_writes(db, seed.clone()).await.unwrap();

            // Build A <- B <- E <- C on the seeded db.
            let a_batch = build(&db, db.new_batch(), &a).await;
            let b_batch = build(&db, a_batch.new_batch::<Sha256>(), &b).await;
            let e_batch = build(&db, b_batch.new_batch::<Sha256>(), &e).await;
            let c_batch = build(&db, e_batch.new_batch::<Sha256>(), &c).await;

            // Apply D under the schedule. Only S5 prunes, which moves the retained start.
            let (db, pruned) = match schedule {
                // S1: apply D over all-unapplied ancestors.
                1 => {
                    let d_batch = build(&db, c_batch.new_batch::<Sha256>(), &d).await;
                    (db.apply_batch(d_batch).await.unwrap(), false)
                }

                // S2: apply A, then a D built before A was applied.
                2 => {
                    let d_batch = build(&db, c_batch.new_batch::<Sha256>(), &d).await;
                    let db = db.apply_batch(a_batch).await.unwrap();
                    (db.apply_batch(d_batch).await.unwrap(), false)
                }

                // S3: apply A and drop it, then merkleize D on C and apply it.
                3 => {
                    let db = db.apply_batch(a_batch).await.unwrap();
                    let d_batch = build(&db, c_batch.new_batch::<Sha256>(), &d).await;
                    (db.apply_batch(d_batch).await.unwrap(), false)
                }

                // S4: as S3, but apply B before D.
                4 => {
                    let db = db.apply_batch(a_batch).await.unwrap();
                    let d_batch = build(&db, c_batch.new_batch::<Sha256>(), &d).await;
                    let db = db.apply_batch(b_batch).await.unwrap();
                    (db.apply_batch(d_batch).await.unwrap(), false)
                }

                // S5: apply A and prune to the sync boundary, then apply a D built before the
                // prune.
                5 => {
                    let d_batch = build(&db, c_batch.new_batch::<Sha256>(), &d).await;
                    let db = db.apply_batch(a_batch).await.unwrap();
                    let db = db.commit().await.unwrap();
                    let boundary = db.sync_boundary();
                    let db = db.prune(boundary).await.unwrap();
                    assert!(db.pruned_bits() > 0, "S5 must prune bitmap bits");
                    (db.apply_batch(d_batch).await.unwrap(), true)
                }
                _ => unreachable!("five schedules"),
            };

            // D leaves the reference's root, size, floor, and bits, and its bounds unless the
            // schedule pruned.
            let label = format!("S{schedule}");
            let observed = Observed::capture(&db);
            assert_eq!(observed.root, expected.root, "{label}: root diverged");
            if !pruned {
                assert_eq!(observed.bounds, expected.bounds, "{label}: bounds diverged");
            }
            assert_eq!(observed.floor, expected.floor, "{label}: floor diverged");
            observed.assert_bits(&expected, &label);

            // F merkleizes to the reference's root only if the DB's grafted tree matches.
            let f_batch = build(&db, db.new_batch(), &f).await;
            assert_eq!(f_batch.root(), f_root, "{label}: follow-on root diverged");
            let db = db.apply_batch(f_batch).await.unwrap();
            let observed_f = Observed::capture(&db);
            observed_f.assert_bits(&expected_f, &format!("{label} after F"));

            // Sync, drop, and reopen. The root, activity bits, and pruning boundary survive,
            // and every value matches the reference.
            db.sync().await.unwrap();
            let db: C = Box::pin(open_db(
                context.child("reopen").with_attribute("index", schedule),
                partition,
            ))
            .await;
            let reopened = Observed::capture(&db);
            assert_eq!(
                reopened.root, observed_f.root,
                "{label}: root diverged on reopen",
            );
            assert_eq!(
                reopened.pruned, observed_f.pruned,
                "{label}: bitmap pruning boundary changed on reopen",
            );
            reopened.assert_bits(&observed_f, &format!("{label} on reopen"));
            for (key, value) in keys.iter().zip(&values) {
                assert_eq!(
                    &db.get(key).await.unwrap(),
                    value,
                    "{label}: value of {key} diverged on reopen",
                );
            }
            db.destroy().await.unwrap();
        }
    }

    use crate::translator::OneCap;
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
    use commonware_macros::{boxed, test_group, test_traced};

    type OrderedFixedDb =
        ordered::fixed::Db<mmr::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type OrderedVariableDb =
        ordered::variable::Db<mmr::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type UnorderedFixedDb =
        unordered::fixed::Db<mmr::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type UnorderedVariableDb = unordered::variable::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        32,
        Sequential,
    >;
    type OrderedFixedP1Db = ordered::fixed::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type OrderedVariableP1Db = ordered::variable::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type UnorderedFixedP1Db = unordered::fixed::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type UnorderedVariableP1Db = unordered::variable::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type OrderedFixedP2Db = ordered::fixed::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type OrderedVariableP2Db = ordered::variable::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type UnorderedFixedP2Db = unordered::fixed::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type UnorderedVariableP2Db = unordered::variable::partitioned::Db<
        mmr::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;

    type OrderedFixedMmbDb =
        ordered::fixed::Db<mmb::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type OrderedVariableMmbDb =
        ordered::variable::Db<mmb::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type UnorderedFixedMmbDb =
        unordered::fixed::Db<mmb::Family, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
    type UnorderedVariableMmbDb = unordered::variable::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        32,
        Sequential,
    >;
    type OrderedFixedMmbP1Db = ordered::fixed::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type OrderedVariableMmbP1Db = ordered::variable::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type UnorderedFixedMmbP1Db = unordered::fixed::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type UnorderedVariableMmbP1Db = unordered::variable::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        1,
        32,
        Sequential,
    >;
    type OrderedFixedMmbP2Db = ordered::fixed::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type OrderedVariableMmbP2Db = ordered::variable::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type UnorderedFixedMmbP2Db = unordered::fixed::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;
    type UnorderedVariableMmbP2Db = unordered::variable::partitioned::Db<
        mmb::Family,
        Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        2,
        32,
        Sequential,
    >;

    #[test_traced]
    fn test_reconstruction_views_expose_all_chunk_states() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = UnorderedFixedMmbDb::init(
                context.child("db"),
                fixed_config::<OneCap>("reconstruction-views"),
                None,
            )
            .await
            .unwrap();

            // At this size, MMB has a grafted chunk, a complete pending chunk, and a trailing
            // partial chunk.
            let mut batch = db.new_batch();
            for i in 0u64..512 {
                let key = Sha256::hash(&[&i.to_be_bytes()]);
                let value = Sha256::hash(&[&(i + 1_000).to_be_bytes()]);
                batch = batch.write(key, Some(value));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap();

            // The exposed bitmap must describe the same operation boundary as the DB and surface
            // both reconstruction chunks that remain outside the grafted tree.
            let end = db.bounds().end;
            let bitmap = db.bitmap();
            assert_eq!(bitmap.len(), *end);
            assert_eq!(bitmap.pruned_chunks(), 0);

            let first = bitmap.get_chunk(0);
            let chunk_bits = first.len() as u64 * 8;
            let grafting_height = chunk_bits.trailing_zeros();
            let complete = bitmap.complete_chunks() as u64;
            let graftable =
                grafting::graftable_chunks::<mmb::Family>(*end, grafting_height).min(complete);
            assert_eq!(complete - graftable, 1, "expected one pending chunk");
            assert!(first.iter().any(|byte| *byte != 0));
            let pending = bitmap.get_chunk(graftable as usize);
            assert!(pending.iter().any(|byte| *byte != 0));

            let (partial, partial_bits) = bitmap.last_chunk();
            assert!(partial_bits > 0 && partial_bits < chunk_bits);
            assert!(partial.iter().any(|byte| *byte != 0));

            // Tie the extracted bytes to the digests authenticated by the existing root witness.
            let witness = db.ops_root_witness();
            assert_eq!(
                witness.pending_chunk_digest,
                Some(Sha256::hash(&[pending.as_slice()]))
            );
            assert_eq!(
                witness.partial_chunk,
                Some((partial_bits, Sha256::hash(&[partial.as_slice()])))
            );

            // The virtual storage remains in ops-tree coordinates even where it substitutes
            // bitmap-authenticated grafted nodes.
            let storage = db.grafted_storage();
            assert_eq!(
                storage.size(),
                <mmb::Family as merkle::Family>::location_to_position(end)
            );

            let ops_pos = <mmb::Family as merkle::Family>::subtree_root_position(
                Location::new(0),
                grafting_height,
            );
            assert!(storage.get_node(ops_pos).await.unwrap().is_some());

            // Reconstruction frontiers use the raw ops-tree pin ordering. The virtual digest at
            // the grafting boundary must differ because the corresponding bitmap chunk is nonzero.
            let pinned_positions =
                <mmb::Family as merkle::Family>::nodes_to_pin(end).collect::<Vec<_>>();
            let raw_pinned = db.ops_pinned_nodes_at(end).await.unwrap();
            assert_eq!(pinned_positions.len(), raw_pinned.len());
            let mut checked_grafted_node = false;
            for (pos, raw_digest) in pinned_positions.into_iter().zip(raw_pinned) {
                let digest = storage.get_node(pos).await.unwrap().unwrap();
                if pos == ops_pos {
                    assert_ne!(digest, raw_digest);
                    checked_grafted_node = true;
                }
            }
            assert!(checked_grafted_node);

            drop(storage);
            db.destroy().await.unwrap();
        });
    }

    // Regression test for a forged exclusion proof against the ordered partitioned index with
    // variable-length keys shorter than the partition prefix. Order-preserving routing keeps a
    // short key in lexicographic position, so an authenticated neighbor span cannot cover an
    // active key and prove it absent.
    #[test_traced]
    fn test_partitioned_ordered_short_key_exclusion_not_forgeable() {
        type ForgedExclusionDb = ordered::variable::partitioned::Db<
            mmr::Family,
            Context,
            Vec<u8>,
            Vec<u8>,
            Sha256,
            OneCap,
            2,
            32,
            Sequential,
        >;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
            let cfg = Config {
                merkle: MerkleConfig {
                    partition: "forged-exclusion-metadata".to_string(),
                    replay_buffer: NZUsize!(1024),
                    strategy: Sequential,
                    resident_height: Default::default(),
                },
                log: VConfig {
                    partition: "forged-exclusion-log".to_string(),
                    items_per_section: NZU64!(7),
                    compression: None,
                    codec_config: (((0..=8).into(), ()), ((0..=8).into(), ())),
                    page_cache,
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
                grafted_metadata_partition: "forged-exclusion-grafted".to_string(),
                translator: OneCap,
                init_cache: Some(NZUsize!(1024)),
                init_buffer: NZUsize!(1 << 21),
                init_concurrency: NZUsize!(1),
            };
            let db = ForgedExclusionDb::init(context.child("db"), cfg, None)
                .await
                .unwrap();

            // `b` is shorter than the 2-byte prefix and lexicographically falls between `a` and `c`
            // (`b` is a proper prefix of `c`). The bug routed `b` to partition 0x0001 instead of
            // 0x0100, below `a` at 0x0080.
            let a = vec![0x00u8, 0x80];
            let b = vec![0x01u8];
            let c = vec![0x01u8, 0x00];
            let (va, vb, vc) = (vec![0x0au8], vec![0x0bu8], vec![0x0cu8]);

            // Commit `a` and `b` (ring a -> b -> a), then `c` in a later batch.
            let merkleized = db
                .new_batch()
                .write(a.clone(), Some(va.clone()))
                .write(b.clone(), Some(vb.clone()))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let merkleized = db
                .new_batch()
                .write(c.clone(), Some(vc.clone()))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let root = db.root();

            // All three keys are active.
            assert_eq!(db.get(&a).await.unwrap(), Some(va));
            assert_eq!(db.get(&b).await.unwrap(), Some(vb));
            assert_eq!(db.get(&c).await.unwrap(), Some(vc));

            // Root cause: the ring must link keys in lexicographic order, so `b`'s successor is `c`
            // (pre-fix it wrapped around to `a`).
            let (_, span_b) = db.get_span(&b).await.unwrap().unwrap();
            assert_eq!(
                span_b.next_key, c,
                "b.next_key must be c, not the wrapped-around a"
            );

            // Honest exclusion proving rejects an active key.
            assert!(matches!(
                db.exclusion_proof(&c).await,
                Err(Error::KeyExists)
            ));

            // Forge attempt: package `b`'s authenticated update as an exclusion proof for `c`. The
            // span [b, c) does not cover `c`, so the verifier rejects it (pre-fix the span was
            // [b, a), which cyclically covered `c` and verified).
            let (kvp, _) = db.key_value_proof(&b).await.unwrap();
            let forged = ordered::proof::constant::ExclusionProof::KeyValue(kvp.proof, span_b);
            assert!(!forged.verify::<Sha256>(&c, &root));

            db.destroy().await.unwrap();
        });
    }

    // Helper macro to create an open_db closure for a specific variant.
    macro_rules! open_db_fn {
        ($db:ty, $cfg:ident) => {
            |ctx: Context, partition: String| async move {
                <$db>::init(ctx.child("storage"), $cfg::<OneCap>(&partition), None)
                    .await
                    .unwrap()
            }
        };
    }

    // Ordered variants. The last field sets the history size in keys for both the write-recovery
    // and close/reopen determinism tests.
    // The four long histories across both lists cover every
    // ordered/unordered and fixed/variable combination, both Merkle families, and all index layouts.
    macro_rules! with_ordered_variants {
        ($cb:ident!($($args:tt)*)) => {
            $cb!($($args)*, of, OrderedFixedDb, fixed_config, 1000);
            $cb!($($args)*, ov, OrderedVariableDb, variable_config, 128);
            $cb!($($args)*, ofp1, OrderedFixedP1Db, fixed_config_partitioned, 128);
            $cb!($($args)*, ovp1, OrderedVariableP1Db, variable_config_partitioned, 128);
            $cb!($($args)*, ofp2, OrderedFixedP2Db, fixed_config_partitioned, 128);
            $cb!($($args)*, ovp2, OrderedVariableP2Db, variable_config_partitioned, 128);
            $cb!($($args)*, of_mmb, OrderedFixedMmbDb, fixed_config, 128);
            $cb!($($args)*, ov_mmb, OrderedVariableMmbDb, variable_config, 128);
            $cb!($($args)*, ofp1_mmb, OrderedFixedMmbP1Db, fixed_config_partitioned, 128);
            $cb!($($args)*, ovp1_mmb, OrderedVariableMmbP1Db, variable_config_partitioned, 128);
            $cb!($($args)*, ofp2_mmb, OrderedFixedMmbP2Db, fixed_config_partitioned, 128);
            $cb!($($args)*, ovp2_mmb, OrderedVariableMmbP2Db, variable_config_partitioned, 1000);
        };
    }

    // Unordered variants, with the same history size field.
    macro_rules! with_unordered_variants {
        ($cb:ident!($($args:tt)*)) => {
            $cb!($($args)*, uf, UnorderedFixedDb, fixed_config, 128);
            $cb!($($args)*, uv, UnorderedVariableDb, variable_config, 128);
            $cb!($($args)*, ufp1, UnorderedFixedP1Db, fixed_config_partitioned, 128);
            $cb!($($args)*, uvp1, UnorderedVariableP1Db, variable_config_partitioned, 1000);
            $cb!($($args)*, ufp2, UnorderedFixedP2Db, fixed_config_partitioned, 128);
            $cb!($($args)*, uvp2, UnorderedVariableP2Db, variable_config_partitioned, 128);
            $cb!($($args)*, uf_mmb, UnorderedFixedMmbDb, fixed_config, 1000);
            $cb!($($args)*, uv_mmb, UnorderedVariableMmbDb, variable_config, 128);
            $cb!($($args)*, ufp1_mmb, UnorderedFixedMmbP1Db, fixed_config_partitioned, 128);
            $cb!($($args)*, uvp1_mmb, UnorderedVariableMmbP1Db, variable_config_partitioned, 128);
            $cb!($($args)*, ufp2_mmb, UnorderedFixedMmbP2Db, fixed_config_partitioned, 128);
            $cb!($($args)*, uvp2_mmb, UnorderedVariableMmbP2Db, variable_config_partitioned, 128);
        };
    }

    // Defines all variants across both supported Merkle families.
    macro_rules! with_all_variants {
        ($cb:ident!($($args:tt)*)) => {
            with_ordered_variants!($cb!($($args)*));
            with_unordered_variants!($cb!($($args)*));
        };
    }

    // Emit one slow test per variant. Each gets a fresh runner and database opener.
    // Pass the optional key count to the test and include it in its name.
    macro_rules! run_variant {
        ($f:ident, $traced:literal, $label:ident, $db:ty, $cfg:ident $(, $keys:literal)?) => {
            paste::paste! {
                #[test_group("slow")]
                #[test_traced($traced)]
                fn [<$f _ $label $(_ $keys _keys)?>]() {
                    let executor = deterministic::Runner::default();
                    executor.start(|context| async move {
                        // Box the future to prevent stack overflow when
                        // monomorphized across DB variants.
                        Box::pin($f(context, open_db_fn!($db, $cfg) $(, $keys)?)).await
                    });
                }
            }
        };
    }

    // Other tests choose their own workload.
    macro_rules! test_for_variant {
        ($f:ident, $traced:literal, $label:ident, $db:ty, $cfg:ident, $_history_keys:literal) => {
            run_variant!($f, $traced, $label, $db, $cfg);
        };
    }

    // Generate one slow test per variant across all 24 variants.
    macro_rules! test_for_all_variants {
        ($f:ident, $traced:literal) => {
            with_all_variants!(test_for_variant!($f, $traced));
        };
    }

    // Generate one slow test per variant across the 12 ordered variants.
    macro_rules! test_for_ordered_variants {
        ($f:ident, $traced:literal) => {
            with_ordered_variants!(test_for_variant!($f, $traced));
        };
    }

    // Generate one slow test per variant across the 12 unordered variants.
    macro_rules! test_for_unordered_variants {
        ($f:ident, $traced:literal) => {
            with_unordered_variants!(test_for_variant!($f, $traced));
        };
    }

    // Wrapper functions for build_big tests with ordered/unordered expected values.
    async fn test_ordered_build_big<M, C, F, Fut>(context: Context, open_db: F)
    where
        M: merkle::Graftable,
        C: DbAny<Family = M>,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        test_current_db_build_big::<M, C, F, Fut>(context, open_db).await;
    }

    async fn test_unordered_build_big<M, C, F, Fut>(context: Context, open_db: F)
    where
        M: merkle::Graftable,
        C: DbAny<Family = M>,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        test_current_db_build_big::<M, C, F, Fut>(context, open_db).await;
    }

    /// Prefetching a key's operations lets merkleization change a graftable bitmap chunk
    /// without reading storage. `cache` is the database's page cache.
    async fn test_merkleize_prefetched_key_reads_no_storage<M, C>(
        context: Context,
        db: C,
        cache: CacheRef,
    ) where
        M: merkle::Graftable,
        C: DbAny<Family = M, Key = Digest, Value = Digest>,
    {
        let digest = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);

        // Seed keys, then update the later half so every seeded key's chunk is graftable.
        // Holding the floor keeps the seeded operations in place, and updates of existing keys
        // leave other keys' operations in place in ordered variants too.
        let seed: Vec<_> = (0..1200)
            .map(|i| (digest(i), Some(digest(i + 10_000))))
            .collect();
        let updates: Vec<_> = (600..1200).map(|i| (digest(i), Some(digest(i)))).collect();
        let db = hold(db, &seed).await;
        let db = hold(db, &updates).await;
        let db = db.sync().await.unwrap();

        let key = digest(7);
        let change = [(key, Some(digest(20_000)))];
        let reads = || counter(&context, "runtime_storage_reads_total");

        // The cold key requires storage reads before it is prefetched.
        cache.clear();
        let before = reads();
        drop(hold_batch(&db, db.new_batch(), &change).await);
        assert!(reads() > before, "the cold key must require a read");

        // Warming the key is enough: the graft input is already in memory.
        cache.clear();
        db.prefetch(&[key]).await;
        let before = reads();
        drop(hold_batch(&db, db.new_batch(), &change).await);
        assert_eq!(reads(), before, "merkleizing must not read storage");

        db.destroy().await.unwrap();
    }

    // Instantiate the prefetch tests for one variant over a page cache the tests can clear. The
    // tests expect prefetched keys to be served from the cache, so each prefetch's page budget,
    // half of the cache's Main section, must cover every page they warm.
    macro_rules! prefetch_tests {
        ($label:ident, $db:ty, $cfg:ident) => {
            paste::paste! {
                #[test_traced("WARN")]
                fn [<test_prefetch_ $label>]() {
                    deterministic::Runner::default().start(|context| async move {
                        let (db, cache) = prefetch_tests!(@open context, $db, $cfg);
                        let make_value = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);
                        test_any_db_prefetch(context.child("test"), db, cache, make_value).await;
                    });
                }

                #[test_traced("WARN")]
                fn [<test_prefetch_floor_ $label>]() {
                    deterministic::Runner::default().start(|context| async move {
                        let (db, cache) = prefetch_tests!(@open context, $db, $cfg);
                        test_any_db_prefetch_floor(context.child("test"), db, cache).await;
                    });
                }

                #[test_traced("WARN")]
                fn [<test_merkleize_prefetched_key_reads_no_storage_ $label>]() {
                    deterministic::Runner::default().start(|context| async move {
                        let (db, cache) = prefetch_tests!(@open context, $db, $cfg);
                        test_merkleize_prefetched_key_reads_no_storage(
                            context.child("test"), db, cache
                        ).await;
                    });
                }
            }
        };
        (@open $context:ident, $db:ty, $cfg:ident) => {{
            let cache = CacheRef::new(PAGE_SIZE, NZUsize!(512));
            let mut cfg = $cfg::<OneCap>("prefetch");
            cfg.log.page_cache = cache.clone();
            let db = <$db>::init($context.child("storage"), cfg, None)
                .await
                .unwrap();
            (db, cache)
        }};
    }

    prefetch_tests!(uf, UnorderedFixedDb, fixed_config);
    prefetch_tests!(uv, UnorderedVariableDb, variable_config);
    prefetch_tests!(of, OrderedFixedDb, fixed_config);
    prefetch_tests!(ov, OrderedVariableDb, variable_config);
    prefetch_tests!(ufp1, UnorderedFixedP1Db, fixed_config_partitioned);
    prefetch_tests!(ovp2, OrderedVariableP2Db, variable_config_partitioned);
    prefetch_tests!(uf_mmb, UnorderedFixedMmbDb, fixed_config);
    prefetch_tests!(ov_mmb, OrderedVariableMmbDb, variable_config);

    // The partition prefix gives the test's creates no candidates in the index.
    #[test_traced("WARN")]
    fn test_prefetch_neighbors_ovp2() {
        deterministic::Runner::default().start(|context| async move {
            let (db, cache) =
                prefetch_tests!(@open context, OrderedVariableP2Db, variable_config_partitioned);
            test_ordered_db_prefetch_neighbors(
                context.child("test"),
                db,
                cache,
                OrderedVariableP2Db::prefetch_neighbors::<Digest, Digest>,
            )
            .await;
        });
    }

    with_all_variants!(run_variant!(test_build_random_close_reopen, "WARN"));
    with_all_variants!(run_variant!(test_simulate_write_failures, "WARN"));
    test_for_all_variants!(test_different_pruning_delays_same_root, "WARN");
    test_for_all_variants!(test_commit_after_sync_recovery, "WARN");
    test_for_all_variants!(test_stale_batch_side_effect_free, "WARN");
    test_for_all_variants!(test_chained_schedules_match_sequential, "WARN");

    test_for_ordered_variants!(test_ordered_build_big, "WARN");
    test_for_ordered_variants!(test_ordered_build_small_close_reopen, "DEBUG");

    test_for_unordered_variants!(test_unordered_build_big, "WARN");
    test_for_unordered_variants!(test_unordered_build_small_close_reopen, "DEBUG");

    //
    // These exercise the current wrapper's batch methods (root, ops_root,
    // MerkleizedBatch::get, batch chaining) which layer bitmap and grafted tree
    // computation on top of the `any` batch.

    #[test_traced]
    fn test_current_foreign_db_merkleize_rejected() {
        deterministic::Runner::default().start(|context| async move {
            let db_a = UnorderedFixedDb::init(
                context.child("a"),
                fixed_config::<OneCap>("foreign-a"),
                None,
            )
            .await
            .unwrap();
            let db_b = UnorderedFixedDb::init(
                context.child("b"),
                fixed_config::<OneCap>("foreign-b"),
                None,
            )
            .await
            .unwrap();

            let seed_a = db_a
                .new_batch()
                .write(key(1), Some(val(1)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let db_a = db_a.apply_batch(seed_a).await.unwrap();
            let seed_b = db_b
                .new_batch()
                .write(key(2), Some(val(2)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let db_b = db_b.apply_batch(seed_b).await.unwrap();

            assert_eq!(db_a.bounds().end, db_b.bounds().end);
            assert_ne!(db_a.ops_root(), db_b.ops_root());
            assert_ne!(db_a.root(), db_b.root());

            let staged_keys = [key(1)];
            assert!(matches!(
                db_a.new_batch().stage(&staged_keys, &db_b).await,
                Err(Error::StaleRead)
            ));

            let batch = db_a.new_batch().write(key(1), Some(val(3)));
            assert!(matches!(
                batch.merkleize(&db_b).await,
                Err(Error::StaleBatch)
            ));
        });
    }

    fn current_unordered_merkleize_uses_supplied_bitmap<F: merkle::Graftable>() {
        type TestDb<F> =
            unordered::fixed::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        deterministic::Runner::default().start(|context| async move {
            let config_b = fixed_config::<OneCap>("supplied-bitmap-unordered-b");
            let db_a = TestDb::<F>::init(
                context.child("a"),
                fixed_config::<OneCap>("supplied-bitmap-unordered-a"),
                None,
            )
            .await
            .unwrap();
            let db_b = TestDb::<F>::init(context.child("b"), config_b.clone(), None)
                .await
                .unwrap();

            // Identical committed states span complete and partial bitmap chunks.
            let mut seed_a = db_a.new_batch();
            let mut seed_b = db_b.new_batch();
            for i in 0..300 {
                seed_a = seed_a.write(key(i), Some(val(i)));
                seed_b = seed_b.write(key(i), Some(val(i)));
            }
            let seed_a = seed_a.merkleize(&db_a).await.unwrap();
            let seed_b = seed_b.merkleize(&db_b).await.unwrap();
            let db_a = db_a.apply_batch(seed_a).await.unwrap();
            let db_b = db_b.apply_batch(seed_b).await.unwrap();
            assert_eq!(db_a.root(), db_b.root());
            assert_eq!(db_a.ops_root(), db_b.ops_root());

            // A merkleized parent carries a bitmap overlay and a grafted batch built on A's state.
            let parent = db_a
                .new_batch()
                .write(key(3), Some(val(303)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let child = parent.new_batch::<Sha256>().write(key(4), Some(val(304)));
            let pending = db_a.new_batch().write(key(2), Some(val(302)));
            let staged_keys = [key(2)];
            let (staged, _) = db_a.new_batch().stage(&staged_keys, &db_a).await.unwrap();

            // A advances on a sibling while B keeps the batches' original commitment.
            let sibling = db_a
                .new_batch()
                .write(key(1), Some(val(301)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let db_a = db_a.apply_batch(sibling).await.unwrap();
            assert_ne!(db_a.root(), db_b.root());

            // Each batch created on A merkleizes against B as if B had created it.
            let expected = db_b
                .new_batch()
                .write(key(2), Some(val(302)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let pending = pending.merkleize(&db_b).await.unwrap();
            let staged = staged
                .merkleize(vec![Slot::Put(val(302))], Vec::new(), &db_b)
                .await
                .unwrap();
            for actual in [&pending, &staged] {
                assert_eq!(actual.root(), expected.root());
                assert_eq!(actual.ops_root(), expected.ops_root());
            }
            let parent_b = db_b
                .new_batch()
                .write(key(3), Some(val(303)))
                .merkleize(&db_b)
                .await
                .unwrap();
            assert_eq!(parent.root(), parent_b.root());
            let expected = parent_b
                .new_batch::<Sha256>()
                .write(key(4), Some(val(304)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let child = child.merkleize(&db_b).await.unwrap();
            assert_eq!(child.root(), expected.root());
            assert_eq!(child.ops_root(), expected.ops_root());

            // Applying the child also applies its parent. Reopening recomputes the root from
            // persisted operations and bitmap state.
            let db_b = db_b.apply_batch(child).await.unwrap();
            let db_b = db_b.commit().await.unwrap();
            drop(db_b);
            let reopened = TestDb::<F>::init(context.child("reopen"), config_b, None)
                .await
                .unwrap();
            assert_eq!(reopened.root(), expected.root());
            assert_eq!(reopened.ops_root(), expected.ops_root());
            assert_eq!(reopened.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(reopened.get(&key(2)).await.unwrap(), Some(val(2)));
            assert_eq!(reopened.get(&key(3)).await.unwrap(), Some(val(303)));
            assert_eq!(reopened.get(&key(4)).await.unwrap(), Some(val(304)));
            reopened.destroy().await.unwrap();
            db_a.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_current_unordered_merkleize_uses_supplied_bitmap_mmr() {
        current_unordered_merkleize_uses_supplied_bitmap::<mmr::Family>();
    }

    #[test_traced]
    fn test_current_unordered_merkleize_uses_supplied_bitmap_mmb() {
        current_unordered_merkleize_uses_supplied_bitmap::<mmb::Family>();
    }

    fn current_ordered_merkleize_uses_supplied_bitmap<F: merkle::Graftable>() {
        type TestDb<F> =
            ordered::fixed::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        deterministic::Runner::default().start(|context| async move {
            let config_b = fixed_config::<OneCap>("supplied-bitmap-ordered-b");
            let db_a = TestDb::<F>::init(
                context.child("a"),
                fixed_config::<OneCap>("supplied-bitmap-ordered-a"),
                None,
            )
            .await
            .unwrap();
            let db_b = TestDb::<F>::init(context.child("b"), config_b.clone(), None)
                .await
                .unwrap();

            // Identical committed states span complete and partial bitmap chunks.
            let mut seed_a = db_a.new_batch();
            let mut seed_b = db_b.new_batch();
            for i in 0..300 {
                seed_a = seed_a.write(key(i), Some(val(i)));
                seed_b = seed_b.write(key(i), Some(val(i)));
            }
            let seed_a = seed_a.merkleize(&db_a).await.unwrap();
            let seed_b = seed_b.merkleize(&db_b).await.unwrap();
            let db_a = db_a.apply_batch(seed_a).await.unwrap();
            let db_b = db_b.apply_batch(seed_b).await.unwrap();
            assert_eq!(db_a.root(), db_b.root());
            assert_eq!(db_a.ops_root(), db_b.ops_root());

            // A merkleized parent carries a bitmap overlay and a grafted batch built on A's state.
            let parent = db_a
                .new_batch()
                .write(key(3), Some(val(303)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let child = parent.new_batch::<Sha256>().write(key(4), Some(val(304)));
            let pending = db_a.new_batch().write(key(2), Some(val(302)));
            let staged_keys = [key(2)];
            let (staged, _) = db_a.new_batch().stage(&staged_keys, &db_a).await.unwrap();

            // A advances on a sibling while B keeps the batches' original commitment.
            let sibling = db_a
                .new_batch()
                .write(key(1), Some(val(301)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let db_a = db_a.apply_batch(sibling).await.unwrap();
            assert_ne!(db_a.root(), db_b.root());

            // Each batch created on A merkleizes against B as if B had created it.
            let expected = db_b
                .new_batch()
                .write(key(2), Some(val(302)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let pending = pending.merkleize(&db_b).await.unwrap();
            let staged = staged
                .merkleize(vec![Slot::Put(val(302))], Vec::new(), &db_b)
                .await
                .unwrap();
            for actual in [&pending, &staged] {
                assert_eq!(actual.root(), expected.root());
                assert_eq!(actual.ops_root(), expected.ops_root());
            }
            let parent_b = db_b
                .new_batch()
                .write(key(3), Some(val(303)))
                .merkleize(&db_b)
                .await
                .unwrap();
            assert_eq!(parent.root(), parent_b.root());
            let expected = parent_b
                .new_batch::<Sha256>()
                .write(key(4), Some(val(304)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let child = child.merkleize(&db_b).await.unwrap();
            assert_eq!(child.root(), expected.root());
            assert_eq!(child.ops_root(), expected.ops_root());

            // Applying the child also applies its parent. Reopening recomputes the root from
            // persisted operations and bitmap state.
            let db_b = db_b.apply_batch(child).await.unwrap();
            let db_b = db_b.commit().await.unwrap();
            drop(db_b);
            let reopened = TestDb::<F>::init(context.child("reopen"), config_b, None)
                .await
                .unwrap();
            assert_eq!(reopened.root(), expected.root());
            assert_eq!(reopened.ops_root(), expected.ops_root());
            assert_eq!(reopened.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(reopened.get(&key(2)).await.unwrap(), Some(val(2)));
            assert_eq!(reopened.get(&key(3)).await.unwrap(), Some(val(303)));
            assert_eq!(reopened.get(&key(4)).await.unwrap(), Some(val(304)));
            reopened.destroy().await.unwrap();
            db_a.destroy().await.unwrap();
        });
    }

    #[test_traced]
    fn test_current_ordered_merkleize_uses_supplied_bitmap_mmr() {
        current_ordered_merkleize_uses_supplied_bitmap::<mmr::Family>();
    }

    #[test_traced]
    fn test_current_ordered_merkleize_uses_supplied_bitmap_mmb() {
        current_ordered_merkleize_uses_supplied_bitmap::<mmb::Family>();
    }

    #[test_traced]
    fn test_current_merkleize_rejects_stale_sibling() {
        deterministic::Runner::default().start(|context| async move {
            let db = OrderedFixedDb::init(
                context.child("db"),
                fixed_config::<OneCap>("stale-unmerkleized"),
                None,
            )
            .await
            .unwrap();

            let seed = db
                .new_batch()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            let stale = db.new_batch().write(key(1), Some(val(2)));
            let sibling = db
                .new_batch()
                .write(key(1), Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(sibling).await.unwrap();

            assert!(matches!(stale.merkleize(&db).await, Err(Error::StaleBatch)));
        });
    }

    #[test_traced]
    fn test_current_staged_merkleize_rejects_stale_sibling() {
        deterministic::Runner::default().start(|context| async move {
            let db = UnorderedFixedDb::init(
                context.child("db"),
                fixed_config::<OneCap>("stale-staged"),
                None,
            )
            .await
            .unwrap();
            let target = key(1);

            let seed = db
                .new_batch()
                .write(target, Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();

            let staged_keys = [&target];
            let (staged, _) = db.new_batch().stage(&staged_keys, &db).await.unwrap();
            let sibling = db
                .new_batch()
                .write(target, Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(sibling).await.unwrap();

            assert!(matches!(
                staged
                    .merkleize(vec![Slot::Put(val(3))], Vec::new(), &db)
                    .await,
                Err(Error::StaleBatch)
            ));
        });
    }

    /// Bitmap chunk size in bits for the `N = 32` database aliases above.
    const CHUNK_BITS: u64 = commonware_utils::bitmap::BitMap::<32>::CHUNK_SIZE_BITS;

    fn key(i: u64) -> Digest {
        Sha256::hash(&[&i.to_be_bytes()])
    }

    fn val(i: u64) -> Digest {
        Sha256::hash(&[&(i + 10000).to_be_bytes()])
    }

    #[boxed]
    async fn mmb_commit(
        db: UnorderedVariableMmbDb,
        writes: impl IntoIterator<Item = (Digest, Option<Digest>)>,
    ) -> UnorderedVariableMmbDb {
        let mut batch = db.new_batch();
        for (k, v) in writes {
            batch = batch.write(k, v);
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        db.commit().await.unwrap()
    }

    #[boxed]
    async fn commit_writes_with_metadata(
        db: UnorderedVariableDb,
        writes: impl IntoIterator<Item = (Digest, Option<Digest>)>,
        metadata: Option<Digest>,
    ) -> UnorderedVariableDb {
        let mut batch = db.new_batch();
        for (k, v) in writes {
            batch = batch.write(k, v);
        }
        let merkleized = batch.with_metadata(metadata).merkleize(&db).await.unwrap();
        let expected_end = merkleized.bounds().tip.size;
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.bounds().end, expected_end);
        db.commit().await.unwrap()
    }

    /// State observed after one generation of [build_generations].
    struct Generation {
        /// Exclusive operation-log end after this generation's commit.
        size: Location<mmr::Family>,
        /// Logical inactivity floor recorded with this generation.
        floor: Location<mmr::Family>,
        /// Latest safe chunk boundary for pruning and state synchronization.
        sync_boundary: Location<mmr::Family>,
        /// Canonical root after this generation's commit.
        root: Digest,
    }

    /// Commit `generations` batches that each rewrite the same 384 keys. Every key stays active,
    /// so each commit's floor lags its size by more than one bitmap chunk, and each generation
    /// moves the floor past the previous generation's writes.
    async fn build_generations(
        ctx: &Context,
        partition: &str,
        generations: u64,
    ) -> (UnorderedVariableDb, Vec<Generation>) {
        let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
            ctx.child("storage"),
            variable_config::<OneCap>(partition),
            None,
        )
        .await
        .unwrap();
        let mut history = Vec::new();
        for generation in 0..generations {
            db = commit_writes_with_metadata(
                db,
                (0..384).map(|i| (key(i), Some(val(generation * 1_000 + i)))),
                None,
            )
            .await;
            history.push(Generation {
                size: db.bounds().end,
                floor: db.inactivity_floor(),
                sync_boundary: db.sync_boundary(),
                root: db.root(),
            });
        }
        (db, history)
    }

    /// Operations whose first length query reports `first`, and later ones their true length.
    struct DriftingOps<I> {
        inner: I,
        first: core::cell::Cell<Option<usize>>,
    }

    impl<I: ExactSizeIterator> Iterator for DriftingOps<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            self.first
                .take()
                .map_or_else(|| self.inner.size_hint(), |len| (len, Some(len)))
        }
    }

    impl<I: ExactSizeIterator> ExactSizeIterator for DriftingOps<I> {}

    /// A range proof rejects operations whose reported count changes between length queries, so
    /// it never proves operations beyond the bitmap chunks checked against the first count.
    #[test_traced("INFO")]
    fn test_current_range_proof_rejects_changing_operation_count() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("db"),
                variable_config::<OneCap>("range-proof-count"),
                None,
            )
            .await
            .unwrap();
            let db =
                commit_writes_with_metadata(db, (0..300).map(|i| (key(i), Some(val(i)))), None)
                    .await;
            let root = db.root();

            // Four operations straddling the first chunk boundary need both chunks.
            let start = Location::new(CHUNK_BITS - 2);
            let (proof, ops, chunks) = db.range_proof(start, NZU64!(4)).await.unwrap();
            assert_eq!(ops.len(), 4);
            assert_eq!(chunks.len(), 2);
            assert!(proof.verify::<Sha256, _, 32>(start, &ops, &chunks, &root));

            // A first length query that hides the operations past the boundary lets the first
            // chunk alone pass the chunk count check.
            let drifting = || DriftingOps {
                inner: ops.iter(),
                first: core::cell::Cell::new(Some(2)),
            };
            let first_chunk = &chunks[..1];
            assert!(!proof.verify::<Sha256, _, 32>(start, drifting(), first_chunk, &root));
            assert!(!proof.verify_with_chunk_size::<Sha256, _>(
                start,
                drifting(),
                first_chunk,
                32,
                &root,
            ));
            assert!(
                proof
                    .verify_and_extract_digests::<Sha256, _, 32>(
                        start,
                        drifting(),
                        first_chunk,
                        &root
                    )
                    .is_err()
            );
            assert!(
                proof
                    .verify_and_extract_digests_with_chunk_size::<Sha256, _>(
                        start,
                        drifting(),
                        first_chunk,
                        32,
                        &root,
                    )
                    .is_err()
            );

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_bounded_initialization_recovery() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let partition = "current-rewind-recovery";
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            let initial_size = db.bounds().end;
            let initial_root = db.root();
            let initial_ops_root = db.ops_root();
            let initial_floor = db.inactivity_floor();

            let metadata_a = val(900);
            let db = commit_writes_with_metadata(
                db,
                [(key(0), Some(val(0))), (key(1), Some(val(1)))],
                Some(metadata_a),
            )
            .await;
            let size_before = db.bounds().end;
            let root_before = db.root();
            let ops_root_before = db.ops_root();
            let floor_before = db.inactivity_floor();

            let metadata_b = val(901);
            let db = commit_writes_with_metadata(
                db,
                [
                    (key(0), Some(val(100))),
                    (key(1), None),
                    (key(2), Some(val(2))),
                ],
                Some(metadata_b),
            )
            .await;
            assert_ne!(db.root(), root_before);
            assert_eq!(db.get_metadata().await.unwrap(), Some(val(901)));
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(100)));
            assert_eq!(db.get(&key(1)).await.unwrap(), None);
            assert_eq!(db.get(&key(2)).await.unwrap(), Some(val(2)));

            let db = {
                _ = db.sync().await.unwrap();
                UnorderedVariableDb::init(
                    ctx.child("cap"),
                    variable_config::<OneCap>(partition),
                    Some(size_before),
                )
                .await
            }
            .unwrap();
            assert_eq!(db.bounds().end, size_before);
            assert_eq!(db.root(), root_before);
            assert_eq!(db.ops_root(), ops_root_before);
            assert_eq!(db.inactivity_floor(), floor_before);
            assert_eq!(db.get_metadata().await.unwrap(), Some(metadata_a));
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(db.get(&key(2)).await.unwrap(), None);

            let db = db.commit().await.unwrap();
            drop(db);

            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.bounds().end, size_before);
            assert_eq!(reopened.root(), root_before);
            assert_eq!(reopened.ops_root(), ops_root_before);
            assert_eq!(reopened.inactivity_floor(), floor_before);
            assert_eq!(reopened.get_metadata().await.unwrap(), Some(val(900)));
            assert_eq!(reopened.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(reopened.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(reopened.get(&key(2)).await.unwrap(), None);

            let reopened = {
                _ = reopened.sync().await.unwrap();
                UnorderedVariableDb::init(
                    ctx.child("cap"),
                    variable_config::<OneCap>(partition),
                    Some(initial_size),
                )
                .await
            }
            .unwrap();
            assert_eq!(reopened.bounds().end, initial_size);
            assert_eq!(reopened.root(), initial_root);
            assert_eq!(reopened.ops_root(), initial_ops_root);
            assert_eq!(reopened.inactivity_floor(), initial_floor);
            assert_eq!(reopened.get_metadata().await.unwrap(), None);
            assert_eq!(reopened.get(&key(0)).await.unwrap(), None);
            assert_eq!(reopened.get(&key(1)).await.unwrap(), None);
            assert_eq!(reopened.get(&key(2)).await.unwrap(), None);

            let reopened = reopened.commit().await.unwrap();
            drop(reopened);

            let reopened_initial: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen_initial"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened_initial.bounds().end, initial_size);
            assert_eq!(reopened_initial.root(), initial_root);
            assert_eq!(reopened_initial.ops_root(), initial_ops_root);
            assert_eq!(reopened_initial.inactivity_floor(), initial_floor);
            assert_eq!(reopened_initial.get_metadata().await.unwrap(), None);
            assert_eq!(reopened_initial.get(&key(0)).await.unwrap(), None);
            assert_eq!(reopened_initial.get(&key(1)).await.unwrap(), None);
            assert_eq!(reopened_initial.get(&key(2)).await.unwrap(), None);

            reopened_initial.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_bounded_initialization_recovery_pruned_repeated_updates() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 200;

            let partition = "current-rewind-pruned-recovery";
            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let key0 = key(0);
            let mut history = Vec::new();
            for round in 0..COMMITS {
                db = commit_writes_with_metadata(db, [(key0, Some(val(20_000 + round)))], None)
                    .await;
                history.push((
                    db.bounds().end,
                    db.inactivity_floor(),
                    db.root(),
                    db.ops_root(),
                    val(20_000 + round),
                ));
            }

            // Prune to the chunk boundary below the floor of a commit three rounds back: the log
            // keeps the last few commits, and the whole chunks below them leave the bitmap, so
            // bounded initialization uses pinned-node reconstruction (`pruned_chunks > 0` path).
            let (_, older_floor, _, _, _) = history[history.len() - 4];
            let prune_loc = Location::new(*older_floor / CHUNK_BITS * CHUNK_BITS);
            let db = db.prune(prune_loc).await.unwrap();
            let pruned_bits = db.pruned_bits();
            assert!(
                pruned_bits > 0,
                "expected bitmap pruning: prune_loc={prune_loc} bounds={:?}",
                db.bounds()
            );
            assert_eq!(pruned_bits, *prune_loc);
            let bounds = db.bounds();

            let (target_size, target_root, target_ops_root, target_value) = history
                .iter()
                .enumerate()
                .find_map(|(idx, (size, floor, root, ops_root, value))| {
                    let removed_commits = history.len() - idx - 1;
                    if removed_commits >= 3 && *size > bounds.start && *floor >= pruned_bits {
                        Some((*size, *root, *ops_root, *value))
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| {
                    panic!(
                        "expected recoverable pruned target with repeated updates. \
                         bounds={bounds:?}, pruned_bits={pruned_bits}, latest_floor={:?}, \
                         history={history:?}",
                        db.inactivity_floor()
                    )
                });

            _ = db.sync().await.unwrap();
            let db = UnorderedVariableDb::init(
                ctx.child("cap"),
                variable_config::<OneCap>(partition),
                Some(target_size),
            )
            .await
            .unwrap();
            assert_eq!(db.root(), target_root);
            assert_eq!(db.ops_root(), target_ops_root);
            assert_eq!(db.bounds().end, target_size);
            assert_eq!(db.get(&key0).await.unwrap(), Some(target_value));

            let db = db.commit().await.unwrap();
            drop(db);

            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen_pruned_recovery"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.root(), target_root);
            assert_eq!(reopened.ops_root(), target_ops_root);
            assert_eq!(reopened.bounds().end, target_size);
            assert_eq!(reopened.get(&key0).await.unwrap(), Some(target_value));

            let metadata_after_reopen = val(30_000);
            let new_key = key(1);
            let new_value = val(30_001);
            let reopened = commit_writes_with_metadata(
                reopened,
                [(new_key, Some(new_value))],
                Some(metadata_after_reopen),
            )
            .await;
            let size_after_new_write = reopened.bounds().end;
            let root_after_new_write = reopened.root();
            let ops_root_after_new_write = reopened.ops_root();
            assert_eq!(
                reopened.get_metadata().await.unwrap(),
                Some(metadata_after_reopen)
            );
            assert_eq!(reopened.get(&key0).await.unwrap(), Some(target_value));
            assert_eq!(reopened.get(&new_key).await.unwrap(), Some(new_value));

            drop(reopened);
            let reopened_after_new_write: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen_pruned_after_new_write"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened_after_new_write.root(), root_after_new_write);
            assert_eq!(
                reopened_after_new_write.ops_root(),
                ops_root_after_new_write
            );
            assert_eq!(reopened_after_new_write.bounds().end, size_after_new_write);
            assert_eq!(
                reopened_after_new_write.get_metadata().await.unwrap(),
                Some(metadata_after_reopen)
            );
            assert_eq!(
                reopened_after_new_write.get(&key0).await.unwrap(),
                Some(target_value)
            );
            assert_eq!(
                reopened_after_new_write.get(&new_key).await.unwrap(),
                Some(new_value)
            );

            reopened_after_new_write.destroy().await.unwrap();
        });
    }

    /// Verify that the delayed-merge settlement guard holds `sync_boundary` at 0 during the
    /// unsettled window, so `prune` rejects any non-zero `prune_loc`.
    #[test_traced("INFO")]
    fn test_current_mmb_settlement_guard_defers_pruning() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 100;

            let partition = "current-mmb-reopen-prove-after-prune";
            let ctx = context.child("db");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let k = key(0);
            let mut expected = None;
            for round in 0..COMMITS {
                expected = Some(val(50_000 + round));
                let mut batch = db.new_batch();
                batch = batch.write(k, expected);
                let merkleized = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(merkleized).await.unwrap();
                db = db.commit().await.unwrap();
            }

            let root_before = db.root();
            assert!(
                *db.inactivity_floor() >= 256,
                "expected inactivity floor past chunk 0"
            );
            assert_eq!(
                *db.sync_boundary(),
                0,
                "settlement guard should hold boundary at 0 during unsettled window"
            );

            // `prune` must reject any non-zero loc because sync_boundary is still 0.
            let Err(err) = db.prune(Location::<mmb::Family>::new(1)).await else {
                panic!("expected PruneBeyondMinRequired");
            };
            assert!(
                matches!(err, Error::PruneBeyondMinRequired(_, _)),
                "expected PruneBeyondMinRequired, got {err:?}"
            );

            // Reopen: no pruning occurred, state is unchanged.
            let reopened: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                context.child("reopen"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            assert_eq!(reopened.pruned_bits(), 0);
            assert_eq!(reopened.root(), root_before);
            assert_eq!(reopened.get(&k).await.unwrap(), expected);

            // key_value_proof: RangeProof::new must also handle pruned chunk 0.
            let (_proof, value) = reopened.key_value_proof(&k).await.unwrap();
            assert_eq!(Some(value), expected);

            reopened.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_mmb_bounded_initialization_rejects_unsettled_pruned_window() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 320;
            const N: usize = 32;

            let partition = "current-mmb-rewind-unsettled-window";
            let ctx = context.child("db");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let key0 = key(0);
            let mut history = Vec::new();
            for round in 0..COMMITS {
                let mut batch = db.new_batch();
                batch = batch.write(key0, Some(val(60_000 + round)));
                let merkleized = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(merkleized).await.unwrap();
                db = db.commit().await.unwrap();
                history.push((db.bounds().end, db.inactivity_floor()));
            }

            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();
            let pruned_bits = db.pruned_bits();
            assert!(pruned_bits > 0, "expected MMB bitmap pruning to be active");
            let db = db.sync().await.unwrap();

            let chunk_bits = commonware_utils::bitmap::BitMap::<N>::CHUNK_SIZE_BITS;
            let pruned_chunks = (pruned_bits / chunk_bits) as u64;
            let gh = super::grafting::height::<N>();
            let youngest = pruned_chunks - 1;
            let pair_chunk = youngest & !1;
            let pair_start = pair_chunk << gh;
            let pair_pos = <mmb::Family as merkle::Family>::subtree_root_position(
                merkle::Location::<mmb::Family>::new(pair_start),
                gh + 1,
            );
            let absorbed_after =
                <mmb::Family as merkle::Graftable>::peak_birth_size(pair_pos, gh + 1);

            let unsafe_target = history
                .iter()
                .filter_map(|(size, floor)| {
                    let s = **size;
                    if s >= pruned_bits && s < absorbed_after && **floor >= pruned_bits {
                        Some(s)
                    } else {
                        None
                    }
                })
                .max()
                .unwrap_or_else(|| {
                    panic!(
                        "expected initialization target in unsettled window. \
                         pruned_bits={pruned_bits}, absorbed_after={absorbed_after}, \
                         history={history:?}"
                    )
                });

            let original_root = db.root();
            _ = db.sync().await.unwrap();
            let Err(err) = UnorderedVariableMmbDb::init(
                ctx.child("cap"),
                variable_config::<OneCap>(partition),
                Some(merkle::Location::<mmb::Family>::new(unsafe_target)),
            )
            .await
            else {
                panic!("expected initialization rejection in unsettled delayed-merge window");
            };
            assert!(
                matches!(err, Error::HistoricalFloorPruned(_)),
                "unexpected bounded initialization error for unsettled delayed-merge window. \
                 {err:?}"
            );
            let db = UnorderedVariableMmbDb::init(
                ctx.child("unchanged"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(db.root(), original_root);
        });
    }

    /// Verify that `Db::prune` never advances the ops journal past the settled bitmap
    /// pruning boundary on a delayed-merge (MMB) family. The journal's lower bound must be
    /// less than or equal to `sync_boundary()`, and the test setup must force the lag to
    /// be strictly active so the assertion is not vacuous.
    #[test_traced]
    fn test_current_mmb_prune_respects_sync_boundary() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 320;

            let ctx = context.child("db");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("prune-clip-mmb"),
                None,
            )
            .await
            .unwrap();

            let k = key(0);
            for round in 0..COMMITS {
                db = mmb_commit(db, [(k, Some(val(70_000 + round)))]).await;
            }

            let prune_boundary = db.sync_boundary();
            let db = db.prune(prune_boundary).await.unwrap();

            let boundary = db.sync_boundary();
            let floor = db.inactivity_floor();
            assert!(
                boundary < floor,
                "delayed-merge lag must be strictly active: boundary={boundary}, floor={floor}"
            );
            assert!(
                db.bounds().start <= boundary,
                "ops journal was pruned past the settled bitmap boundary: \
                 bounds.start={}, boundary={boundary}",
                db.bounds().start
            );

            db.destroy().await.unwrap();
        });
    }

    /// Verify that on a non-delayed-merge (MMR) family `sync_boundary()` lags the inactivity
    /// floor only by chunk alignment (less than one chunk), never by a delayed-merge absorption
    /// window. Guards against an accidental regression that would introduce a larger lag on
    /// families that don't need it.
    #[test_traced]
    fn test_current_mmr_prune_boundary_lag_is_only_chunk_alignment() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 320;
            const N: usize = 32;

            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("prune-clip-mmr"), None,
            )
            .await
            .unwrap();

            for round in 0..COMMITS {
                db = commit_writes_with_metadata(
                    db,
                    [(key(0), Some(val(80_000 + round)))],
                    None,
                )
                .await;
            }

            // The batch and the database agree on the chunk-aligned sync target.
            let merkleized = db
                .new_batch()
                .write(key(0), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let expected = crate::qmdb::sync::MerkleizedBatch::target(&*merkleized);
            db = db.apply_batch(merkleized).await.unwrap();
            assert_eq!(crate::qmdb::sync::Database::target(&db), expected);
            assert!(*expected.range.start() > 0, "expected a nonzero sync boundary");

            let prune_boundary = db.sync_boundary();
            let db = db.prune(prune_boundary).await.unwrap();

            let boundary = db.sync_boundary();
            let floor = db.inactivity_floor();
            let chunk_bits = commonware_utils::bitmap::BitMap::<N>::CHUNK_SIZE_BITS;
            assert!(
                boundary <= floor && *floor - *boundary < chunk_bits,
                "MMR lag should be only chunk alignment: boundary={boundary}, floor={floor}, chunk_bits={chunk_bits}"
            );
            assert!(
                db.bounds().start <= boundary,
                "ops journal bounds must be <= sync_boundary: bounds.start={}, boundary={boundary}",
                db.bounds().start
            );

            db.destroy().await.unwrap();
        });
    }

    /// Verify that `prune(loc)` with `loc < sync_boundary()` prunes the ops journal only as far
    /// as the caller requested.
    #[test_traced]
    fn test_current_prune_below_settled_boundary_is_honored() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 100;

            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("prune-below-boundary"), None,
            )
            .await
            .unwrap();

            for round in 0..COMMITS {
                db = commit_writes_with_metadata(db, [(key(0), Some(val(90_000 + round)))], None)
                    .await;
            }

            assert!(*db.inactivity_floor() > 1);
            let small = Location::new(1);
            let db = db.prune(small).await.unwrap();

            assert!(
                db.bounds().start <= small,
                "journal pruning exceeded the caller-supplied target: bounds.start={}, requested={small}",
                db.bounds().start
            );

            db.destroy().await.unwrap();
        });
    }

    /// Prune, then grow without pruning again so delayed MMB merges occur inside the
    /// already-pruned region. Verify proof + reopen correctness.
    #[test_traced]
    fn test_current_mmb_reopen_and_prove_after_prune_delayed_merge() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db_ctx = context.child("db_init");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                db_ctx.child("db"),
                variable_config::<OneCap>("test_prune_delayed_merge"),
                None,
            )
            .await
            .unwrap();

            let k = key(0);

            for round in 0..200u64 {
                db = mmb_commit(db, [(k, Some(val(60_000 + round)))]).await;
            }

            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            db = db.sync().await.unwrap();

            // Keep growing without pruning: delayed merges now occur in the pruned region.
            for round in 200..300u64 {
                db = mmb_commit(db, [(key(1), Some(val(round)))]).await;
            }

            let (proof, value) = db.key_value_proof(&k).await.unwrap();
            assert_eq!(value, val(60_000 + 199));
            assert!(proof.verify::<Sha256, VariableEncoding<Digest>, _>(k, value, &db.root()));

            let target_root = db.root();
            drop(db);

            let reopen_ctx = context.child("db_reopen");
            let reopened: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                reopen_ctx.child("db"),
                variable_config::<OneCap>("test_prune_delayed_merge"),
                None,
            )
            .await
            .unwrap();

            assert_eq!(reopened.root(), target_root);

            let (proof, value) = reopened.key_value_proof(&k).await.unwrap();
            assert_eq!(value, val(60_000 + 199));
            assert!(proof.verify::<Sha256, VariableEncoding<Digest>, _>(
                k,
                value,
                &reopened.root()
            ));

            reopened.destroy().await.unwrap();
        });
    }

    /// Grow past 2 full pruned chunks, prune, reopen, verify root + value.
    #[test_traced]
    fn test_current_mmb_reopen_after_prune_two_chunks() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db_ctx = context.child("db");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                db_ctx.child("db"),
                variable_config::<OneCap>("test_prune_two"),
                None,
            )
            .await
            .unwrap();

            let k = key(0);
            // Always assigned before the loop breaks.
            let mut expected;

            // Keep growing until the settle guard allows 2+ pruned chunks.
            // The absorber for chunk pair [0,1] at gh=8 needs ~766 ops leaves.
            let mut round = 0u64;
            loop {
                expected = Some(val(60_000 + round));
                db = mmb_commit(db, [(k, expected)]).await;
                round += 1;
                let boundary = db.sync_boundary();
                db = db.prune(boundary).await.unwrap();
                if db.pruned_bits() >= 512 {
                    break;
                }
                assert!(
                    round < 500,
                    "failed to reach 2 pruned chunks after {round} commits"
                );
            }
            let db = db.sync().await.unwrap();

            let target_root = db.root();
            drop(db);

            let reopen_ctx = context.child("db_reopen");
            let reopened: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                reopen_ctx.child("db"),
                variable_config::<OneCap>("test_prune_two"),
                None,
            )
            .await
            .unwrap();

            assert_eq!(reopened.root(), target_root);
            assert_eq!(reopened.get(&k).await.unwrap(), expected);
            reopened.destroy().await.unwrap();
        });
    }

    /// Three rounds of grow + prune + reopen. Verifies repeated prune cycles don't diverge.
    #[test_traced]
    fn test_current_mmb_repeated_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut db_ctx = context.child("db_init");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                db_ctx.child("db"),
                variable_config::<OneCap>("test_repeated_prune"),
                None,
            )
            .await
            .unwrap();

            for round in 0..3u64 {
                let k = key(round * 1000);
                let mut expected = None;
                for i in 0..90 {
                    expected = Some(val(round * 1000 + i));
                    db = mmb_commit(db, [(k, expected)]).await;
                }

                let boundary = db.sync_boundary();
                db = db.prune(boundary).await.unwrap();
                db = db.sync().await.unwrap();

                let root_before = db.root();
                db_ctx = context.child("db").with_attribute("round", round);

                drop(db);
                db = UnorderedVariableMmbDb::init(
                    db_ctx.child("db"),
                    variable_config::<OneCap>("test_repeated_prune"),
                    None,
                )
                .await
                .unwrap();

                assert_eq!(db.root(), root_before);
                assert_eq!(db.get(&k).await.unwrap(), expected);
            }

            db.destroy().await.unwrap();
        });
    }

    /// Step-by-step growth after prune, comparing roots against an unpruned reference.
    #[test_traced]
    fn test_current_mmb_stepwise_growth_matches_unpruned_reference() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db_ctx = context.child("db_stepwise");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                db_ctx.child("db"),
                variable_config::<OneCap>("test_stepwise"),
                None,
            )
            .await
            .unwrap();

            let ref_ctx = context.child("ref_stepwise");
            let mut ref_db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                ref_ctx.child("db"),
                variable_config::<OneCap>("test_stepwise_ref"),
                None,
            )
            .await
            .unwrap();

            let k = key(0);
            let mut commit_idx = 0u64;

            // Grow until the inactivity floor reaches 4 chunks.
            while *db.inactivity_floor() < 1024 {
                let value = Some(val(80_000 + commit_idx));
                db = mmb_commit(db, [(k, value)]).await;
                ref_db = mmb_commit(ref_db, [(k, value)]).await;
                commit_idx += 1;
            }

            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            db = db.sync().await.unwrap();
            assert_eq!(
                db.root(),
                ref_db.root(),
                "root mismatch immediately after prune"
            );

            // Step-by-step growth through the delayed-merge window.
            loop {
                let db_leaves =
                    *Location::<mmb::Family>::try_from(db.any.log.merkle.size()).unwrap();
                if db_leaves >= 1560 {
                    break;
                }

                let value = Some(val(80_000 + commit_idx));
                db = mmb_commit(db, [(k, value)]).await;
                ref_db = mmb_commit(ref_db, [(k, value)]).await;
                commit_idx += 1;

                let db_leaves =
                    *Location::<mmb::Family>::try_from(db.any.log.merkle.size()).unwrap();
                assert_eq!(
                    db.root(),
                    ref_db.root(),
                    "stepwise root mismatch: leaves={db_leaves}, commit_idx={commit_idx}"
                );
            }

            db.destroy().await.unwrap();
            ref_db.destroy().await.unwrap();
        });
    }

    /// Multi-round prune + reopen + proof against an unpruned reference.
    #[test_traced]
    fn test_current_mmb_large_repeated_prune_matches_unpruned_reference() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const ROUNDS: u64 = 8;
            const COMMITS_PER_ROUND: u64 = 120;

            let mut db_ctx = context.child("db_init");
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                db_ctx.child("db"),
                variable_config::<OneCap>("test_large_prune"),
                None,
            )
            .await
            .unwrap();

            let ref_ctx = context.child("ref");
            let mut ref_db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                ref_ctx.child("db"),
                variable_config::<OneCap>("test_large_prune_ref"),
                None,
            )
            .await
            .unwrap();

            let k = key(0);
            let mut expected = None;

            for round in 0..ROUNDS {
                for i in 0..COMMITS_PER_ROUND {
                    let value = Some(val(round * 10_000 + i));
                    expected = value;
                    db = mmb_commit(db, [(k, value)]).await;
                    ref_db = mmb_commit(ref_db, [(k, value)]).await;
                }

                assert_eq!(
                    db.root(),
                    ref_db.root(),
                    "root mismatch before prune at round {round}"
                );

                let boundary = db.sync_boundary();
                db = db.prune(boundary).await.unwrap();
                db = db.sync().await.unwrap();

                assert_eq!(
                    db.root(),
                    ref_db.root(),
                    "root mismatch after prune at round {round}"
                );

                let (proof, value) = db.key_value_proof(&k).await.unwrap();
                assert_eq!(Some(value), expected);
                assert!(
                    proof.verify::<Sha256, VariableEncoding<Digest>, _>(k, value, &db.root()),
                    "proof verification failed at round {round}"
                );

                db_ctx = context.child("db_reopen").with_attribute("round", round);
                drop(db);
                db = UnorderedVariableMmbDb::init(
                    db_ctx.child("db"),
                    variable_config::<OneCap>("test_large_prune"),
                    None,
                )
                .await
                .unwrap();

                assert_eq!(
                    db.root(),
                    ref_db.root(),
                    "root mismatch after reopen at round {round}"
                );
                assert_eq!(
                    db.get(&k).await.unwrap(),
                    expected,
                    "value mismatch after reopen at round {round}"
                );

                let (proof, value) = db.key_value_proof(&k).await.unwrap();
                assert_eq!(Some(value), expected);
                assert!(
                    proof.verify::<Sha256, VariableEncoding<Digest>, _>(k, value, &db.root()),
                    "proof verification failed after reopen at round {round}"
                );
            }

            db.destroy().await.unwrap();
            ref_db.destroy().await.unwrap();
        });
    }

    /// Verify that prune beyond the sync boundary is rejected without mutating state.
    #[test_traced]
    fn test_current_prune_rejects_beyond_sync_boundary_without_mutation() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 160;

            let partition = "current-prune-beyond-boundary";
            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let key0 = key(0);
            for round in 0..COMMITS {
                db = commit_writes_with_metadata(db, [(key0, Some(val(40_000 + round)))], None)
                    .await;
            }

            let expected_root = db.root();
            let expected_ops_root = db.ops_root();
            let expected_boundary = db.sync_boundary();
            let expected_pruned_bits = db.pruned_bits();
            let expected_value = db.get(&key0).await.unwrap();

            // 32 * 8 = 256 bits per chunk for N=32.
            let invalid_prune_loc = expected_boundary + 256;
            let Err(err) = db.prune(invalid_prune_loc).await else {
                panic!("expected prune rejection above sync boundary");
            };
            assert!(
                matches!(err, Error::PruneBeyondMinRequired(loc, boundary)
                    if loc == invalid_prune_loc && boundary == expected_boundary),
                "expected prune rejection above sync boundary, got {err:?}"
            );

            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.root(), expected_root);
            assert_eq!(reopened.ops_root(), expected_ops_root);
            assert_eq!(reopened.pruned_bits(), expected_pruned_bits);
            assert_eq!(reopened.get(&key0).await.unwrap(), expected_value);

            reopened.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_bounded_initialization_small_delta_large_history() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 200;

            let partition = "current-rewind-small-delta";
            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let key0 = key(0);
            let key1 = key(1);
            let mut history = Vec::new();

            for round in 0..COMMITS {
                let key0_value = val(40_000 + round);
                let key1_value = if round % 3 == 1 {
                    None
                } else {
                    Some(val(50_000 + round))
                };

                db = commit_writes_with_metadata(
                    db,
                    [(key0, Some(key0_value)), (key1, key1_value)],
                    None,
                )
                .await;

                history.push((
                    db.bounds().end,
                    db.root(),
                    db.ops_root(),
                    key0_value,
                    key1_value,
                ));
            }

            let target = *history
                .get(history.len() - 3)
                .expect("history should contain at least three commits");
            let (target_size, target_root, target_ops_root, target_key0, target_key1) = target;

            let db = {
                _ = db.sync().await.unwrap();
                UnorderedVariableDb::init(
                    ctx.child("cap"),
                    variable_config::<OneCap>(partition),
                    Some(target_size),
                )
                .await
            }
            .unwrap();
            assert_eq!(db.bounds().end, target_size);
            assert_eq!(db.root(), target_root);
            assert_eq!(db.ops_root(), target_ops_root);
            assert_eq!(db.get(&key0).await.unwrap(), Some(target_key0));
            assert_eq!(db.get(&key1).await.unwrap(), target_key1);

            let db = db.commit().await.unwrap();
            drop(db);

            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen_small_delta"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.bounds().end, target_size);
            assert_eq!(reopened.root(), target_root);
            assert_eq!(reopened.ops_root(), target_ops_root);
            assert_eq!(reopened.get(&key0).await.unwrap(), Some(target_key0));
            assert_eq!(reopened.get(&key1).await.unwrap(), target_key1);

            reopened.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_bounded_initialization_pruned_target_errors() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const KEYS: u64 = 384;

            let partition = "current-rewind-pruned";
            let ctx = context.child("db");
            let db: UnorderedVariableDb =
                UnorderedVariableDb::init(
                    ctx.child("storage"),
                    variable_config::<OneCap>(partition), None,
                )
                    .await
                    .unwrap();

            let first_start = db.bounds().end;
            let db = commit_writes_with_metadata(
                db,
                (0..KEYS).map(|i| (key(i), Some(val(i)))),
                None,
            )
            .await;
            let db = commit_writes_with_metadata(
                db,
                (0..KEYS).map(|i| (key(i), Some(val(1000 + i)))),
                None,
            )
            .await;

            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();
            let pruned_bits = db.pruned_bits();
            assert!(
                pruned_bits > *first_start,
                "expected bitmap pruning boundary above initialization bound: pruned_bits={pruned_bits}, target={:?}",
                first_start
            );

            let oldest_retained = db.bounds().start;
            _ = db.sync().await.unwrap();
            let Err(boundary_err) = UnorderedVariableDb::init(
                ctx.child("cap"),
                variable_config::<OneCap>(partition),
                Some(oldest_retained),
            )
            .await else {
                panic!("expected initialization rejection at retained boundary");
            };
            assert!(
                matches!(
                    boundary_err,
                    Error::NoRetainedCommit(cap) if cap == oldest_retained
                ),
                "unexpected bounded initialization error at retained boundary: {boundary_err:?}"
            );

            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("reopen"),
                variable_config::<OneCap>(partition), None,
            )
            .await
            .unwrap();
            _ = db.sync().await.unwrap();
            let Err(err) = UnorderedVariableDb::init(
                ctx.child("cap"),
                variable_config::<OneCap>(partition),
                Some(first_start),
            )
            .await else {
                panic!("expected initialization rejection at pruned target");
            };
            assert!(
                matches!(
                    err,
                    Error::NoRetainedCommit(cap) if cap == first_start
                ),
                "unexpected bounded initialization error: {err:?}"
            );
        });
    }

    /// A retained commit is rejected when its inactivity floor lies at or above the log's
    /// retained start but below the chunk-aligned bitmap boundary: the log holds the commit's
    /// whole active range, but the bitmap chunk covering its floor is gone.
    #[test_traced("INFO")]
    fn test_current_bounded_initialization_rejects_target_below_bitmap_floor() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            const COMMITS: u64 = 120;

            let partition = "current-rewind-bitmap-floor";
            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            // Each round updates one key, moves the previous write and commits, so every commit
            // keeps a floor two operations below its size.
            let mut history = Vec::new();
            for round in 0..COMMITS {
                db = commit_writes_with_metadata(db, [(key(0), Some(val(10_000 + round)))], None)
                    .await;
                history.push((db.bounds().end, db.inactivity_floor()));
            }

            // Prune to the first chunk boundary. The bitmap lands exactly there, while the log
            // keeps whole sections and retains from below it.
            let prune_loc = Location::new(CHUNK_BITS);
            assert!(prune_loc <= db.sync_boundary());
            let db = db.prune(prune_loc).await.unwrap();
            let pruned_bits = db.pruned_bits();
            assert_eq!(pruned_bits, CHUNK_BITS);
            let retained_start = db.bounds().start;
            assert!(retained_start < prune_loc);

            // Pick a commit the log retains in full whose floor the bitmap has pruned.
            let (target_size, target_floor) = history
                .iter()
                .copied()
                .find(|(size, floor)| {
                    **size >= pruned_bits && *floor >= retained_start && **floor < pruned_bits
                })
                .unwrap_or_else(|| {
                    panic!(
                        "expected initialization target below bitmap boundary. \
                         retained_start={retained_start:?}, pruned_bits={pruned_bits}, \
                         history={history:?}"
                    )
                });
            assert!(retained_start <= target_floor);
            assert!(*target_floor < pruned_bits);
            assert!(pruned_bits <= *target_size);

            let original_root = db.root();
            _ = db.sync().await.unwrap();
            let Err(err) = UnorderedVariableDb::init(
                ctx.child("cap"),
                variable_config::<OneCap>(partition),
                Some(target_size),
            )
            .await
            else {
                panic!("expected initialization rejection below bitmap floor");
            };
            assert!(
                matches!(err, Error::HistoricalFloorPruned(loc) if loc == target_size),
                "unexpected bounded initialization error: {err:?}"
            );
            let db = UnorderedVariableDb::init(
                ctx.child("unchanged"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(db.root(), original_root);
        });
    }

    /// Model the glue maintenance prune: four generations rewrite the same keys, the database
    /// is pruned to the second generation's sync boundary, every generation from there up must
    /// still initialize bounded with its recorded root and sync boundary, and the first
    /// generation, below the retained start, is rejected.
    #[test_traced("INFO")]
    fn test_current_prune_keeps_retained_checkpoints_initializable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let partition = "current-prune-retained-checkpoints";
            let ctx = context.child("db");
            let (db, history) = build_generations(&ctx, partition, 4).await;

            // The database's sync boundary sits above the older generations' floors, so pruning the
            // bitmap to it instead of to `prune_loc` would reject them.
            assert!(history[2].floor < db.sync_boundary());

            // Prune as the glue adapter does, to the oldest retained generation's sync boundary.
            // That boundary is a whole chunk above zero, so the prune moves both the log and the
            // bitmap, and the bitmap lands on the requested boundary rather than the log's
            // section boundary.
            let prune_loc = history[1].sync_boundary;
            assert!(prune_loc >= Location::new(CHUNK_BITS));
            let db = db.prune(prune_loc).await.unwrap();
            assert_eq!(db.pruned_bits(), *prune_loc);
            let retained_start = db.bounds().start;
            assert!(retained_start > Location::new(0));
            assert!(history[0].size <= retained_start);
            let db = db.sync().await.unwrap();
            drop(db);

            for (label, generation) in [
                ("gen3", &history[3]),
                ("gen2", &history[2]),
                ("gen1", &history[1]),
            ] {
                let db = UnorderedVariableDb::init(
                    ctx.child(label),
                    variable_config::<OneCap>(partition),
                    Some(generation.size),
                )
                .await
                .unwrap();
                assert_eq!(db.bounds().end, generation.size);
                assert_eq!(db.root(), generation.root);
                assert_eq!(db.sync_boundary(), generation.sync_boundary);
            }

            let Err(err) = UnorderedVariableDb::init(
                ctx.child("gen0"),
                variable_config::<OneCap>(partition),
                Some(history[0].size),
            )
            .await
            else {
                panic!("expected initialization rejection below the retained start");
            };
            assert!(
                matches!(
                    err,
                    Error::NoRetainedCommit(cap) if cap == history[0].size
                ),
                "unexpected bounded initialization error: {err:?}"
            );
        });
    }

    /// Pruning an MMB database to an earlier generation's sync boundary leaves it and each later
    /// generation initializable at its size with its recorded root and sync boundary.
    #[test_traced("INFO")]
    fn test_current_mmb_prune_keeps_retained_checkpoints_initializable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Write the same keys in six synced generations and record each one's checkpoint.
            let partition = "current-mmb-prune-retained-checkpoints";
            let mut db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                context.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            let mut history = Vec::new();
            for generation in 0..6u64 {
                let mut batch = db.new_batch();
                for i in 0..384 {
                    batch = batch.write(key(i), Some(val(generation * 1_000 + i)));
                }
                let merkleized = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(merkleized).await.unwrap();
                db = db.sync().await.unwrap();
                history.push((
                    db.bounds().end,
                    db.inactivity_floor(),
                    db.sync_boundary(),
                    db.root(),
                ));
            }

            // Prune to the first sync boundary of at least one bitmap chunk that lags its floor's
            // chunk. Only MMB's delayed merges cause that lag, and this prune moves the bitmap.
            let oldest = history
                .iter()
                .position(|(_, floor, boundary, _)| {
                    **boundary >= CHUNK_BITS && **boundary < **floor / CHUNK_BITS * CHUNK_BITS
                })
                .expect("some generation's sync boundary must lag its floor's chunk");
            assert!(
                oldest + 1 < history.len(),
                "a generation must follow the pruned one"
            );
            let prune_loc = history[oldest].2;
            let db = db.prune(prune_loc).await.unwrap();
            assert_eq!(db.pruned_bits(), *prune_loc);
            let db = db.sync().await.unwrap();
            drop(db);

            // Reopen each retained generation bounded at its size, newest first.
            let labels = ["gen0", "gen1", "gen2", "gen3", "gen4", "gen5"];
            for index in (oldest..history.len()).rev() {
                let (size, _, boundary, root) = history[index];
                let db: UnorderedVariableMmbDb = UnorderedVariableMmbDb::init(
                    context.child(labels[index]),
                    variable_config::<OneCap>(partition),
                    Some(size),
                )
                .await
                .unwrap();
                assert_eq!(db.bounds().end, size);
                assert_eq!(db.root(), root);
                assert_eq!(db.sync_boundary(), boundary);
                assert_eq!(db.pruned_bits(), *prune_loc);
            }
        });
    }

    /// Verify that the speculative canonical root from a merkleized batch matches the root
    /// recomputed from committed state after sync + reopen.
    ///
    /// Uses enough operations to cross a chunk boundary (CHUNK_SIZE_BITS = N*8), which exercises
    /// the grafted root computation for newly completed chunks.
    pub async fn test_speculative_root_matches_committed<M, C, F, Fut>(
        context: Context,
        mut open_db: F,
    ) where
        M: merkle::Graftable,
        C: DbAny<Family = M> + 'static,
        C::Key: TestKey,
        C::Value: TestValue,
        F: FnMut(Context, String) -> Fut + Clone,
        Fut: Future<Output = C>,
    {
        let mut open_db_clone = open_db.clone();
        let partition = "speculative-root".to_string();

        // Write enough operations to cross a chunk boundary. With N=32 (CHUNK_SIZE_BITS=256),
        // 260 writes + 1 Commit = 261 operations, completing one chunk with 5 ops in the
        // next partial chunk. This ensures the grafted root computation must handle the
        // newly completed chunk.
        let db: C = Box::pin(open_db_clone(context.child("init"), partition.clone())).await;
        let mut batch = db.new_batch();
        for i in 0..260 {
            batch = batch.write(TestKey::from_seed(i), Some(TestValue::from_seed(i + 1000)));
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let speculative_root = db.root();

        // Sync, close, and reopen to get the root recomputed from committed state.
        db.sync().await.unwrap();

        let db: C = Box::pin(open_db(context.child("reopen"), partition)).await;
        assert_eq!(db.root(), speculative_root);

        db.destroy().await.unwrap();
    }

    test_for_all_variants!(test_speculative_root_matches_committed, "INFO");

    /// MerkleizedBatch::get() at the current level reads the batch's diff, then the database.
    #[test_traced("INFO")]
    fn test_current_batch_merkleized_get() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let mut db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("mg"),
                None,
            )
            .await
            .unwrap();

            let ka = key(0);
            let kb = key(1);
            let kc = key(2);

            // Pre-populate A.
            {
                let mut batch = db.new_batch();
                batch = batch.write(ka, Some(val(0)));
                let merkleized = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(merkleized).await.unwrap();
            }

            // Batch: update A, delete nothing, create B.
            let va2 = val(100);
            let vb = val(1);
            let mut batch = db.new_batch();
            batch = batch.write(ka, Some(va2));
            batch = batch.write(kb, Some(vb));
            let merkleized = batch.merkleize(&db).await.unwrap();

            assert_eq!(merkleized.get(&ka, &db).await.unwrap(), Some(va2));
            assert_eq!(merkleized.get(&kb, &db).await.unwrap(), Some(vb));
            assert_eq!(merkleized.get(&kc, &db).await.unwrap(), None);

            db.destroy().await.unwrap();
        });
    }

    /// Batch chaining at the current level: parent -> merkleize -> child -> merkleize.
    /// Child's canonical root matches db.root() after apply.
    #[test_traced("INFO")]
    fn test_current_batch_chaining() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("ch"),
                None,
            )
            .await
            .unwrap();

            // Parent batch writes keys 0..5.
            let mut parent = db.new_batch();
            for i in 0..5 {
                parent = parent.write(key(i), Some(val(i)));
            }
            let parent_m = parent.merkleize(&db).await.unwrap();

            // Child batch writes keys 5..10 and overrides key 0.
            let mut child = parent_m.new_batch::<Sha256>();
            for i in 5..10 {
                child = child.write(key(i), Some(val(i)));
            }
            child = child.write(key(0), Some(val(999)));
            let child_m = child.merkleize(&db).await.unwrap();

            let child_root = child_m.root();

            // Child get reads through all layers.
            assert_eq!(child_m.get(&key(0), &db).await.unwrap(), Some(val(999)));
            assert_eq!(child_m.get(&key(3), &db).await.unwrap(), Some(val(3)));
            assert_eq!(child_m.get(&key(7), &db).await.unwrap(), Some(val(7)));

            let db = db.apply_batch(child_m).await.unwrap();
            assert_eq!(db.root(), child_root);

            // Verify all keys are correct.
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(999)));
            for i in 1..10 {
                assert_eq!(db.get(&key(i)).await.unwrap(), Some(val(i)));
            }

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_unordered_root_matches_between_pending_and_committed_paths() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedFixedDb =
                UnorderedFixedDb::init(ctx.child("storage"), fixed_config::<OneCap>("ucr"), None)
                    .await
                    .unwrap();
            let key_a = colliding_digest(0xAA, 1);
            let key_b = colliding_digest(0xAA, 0);

            // Seed four colliding committed keys, then update only key_a.
            // The specific 4 / 1 / 0 shape is a concrete counterexample:
            // key_b remains outside the parent diff and is still resolved
            // through the committed index in the child.
            let mut initial = db.new_batch();
            for i in 0..4 {
                initial = initial.write(colliding_digest(0xAA, i), Some(colliding_digest(0xBB, i)));
            }
            let merkleized = initial.merkleize(&db).await.unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let db = db.commit().await.unwrap();

            // Update only key_a so the colliding sibling key_b remains outside
            // the parent diff and must still be resolved through the committed
            // index in the child.
            let parent = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xCC, 1)))
                .merkleize(&db)
                .await
                .unwrap();

            // Build the child while the parent is unapplied, then rebuild
            // the same logical child after committing the parent and compare
            // both canonical and ops roots.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            let pending_root = pending_child.root();
            let pending_ops_root = pending_child.ops_root();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_root, committed_child.root());
            assert_eq!(pending_ops_root, committed_child.ops_root());

            // Apply `pending_child` onto the committed parent and ensure the applied wrapper roots
            // still match.
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());
            assert_eq!(db.ops_root(), committed_child.ops_root());

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_ordered_root_matches_between_pending_and_committed_paths() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: OrderedFixedDb =
                OrderedFixedDb::init(ctx.child("storage"), fixed_config::<OneCap>("ocr"), None)
                    .await
                    .unwrap();
            let key_a = colliding_digest(0xAA, 1);
            let key_b = colliding_digest(0xAA, 0);

            // Match the unordered counterexample shape on the ordered path so
            // both wrappers exercise the same collision pattern.
            let mut initial = db.new_batch();
            for i in 0..4 {
                initial = initial.write(colliding_digest(0xAA, i), Some(colliding_digest(0xBB, i)));
            }
            let merkleized = initial.merkleize(&db).await.unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let db = db.commit().await.unwrap();

            // Update only key_a so the colliding sibling key_b remains outside
            // the parent diff and must still be resolved through the committed
            // index in the child.
            let parent = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xCC, 1)))
                .merkleize(&db)
                .await
                .unwrap();

            // Build the child while the parent is unapplied, then rebuild
            // the same logical child after committing the parent.
            let pending_child = parent
                .new_batch::<Sha256>()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            let pending_root = pending_child.root();
            let pending_ops_root = pending_child.ops_root();

            let db = db.apply_batch(parent).await.unwrap();
            let db = db.commit().await.unwrap();

            let committed_child = db
                .new_batch()
                .write(key_a, Some(colliding_digest(0xDD, 1)))
                .write(key_b, Some(colliding_digest(0xDD, 0)))
                .merkleize(&db)
                .await
                .unwrap();

            assert_eq!(pending_root, committed_child.root());
            assert_eq!(pending_ops_root, committed_child.ops_root());

            // Apply `pending_child` onto the committed parent and compare the applied wrapper roots
            // with the committed-path child roots.
            let db = db.apply_batch(pending_child).await.unwrap();
            assert_eq!(db.root(), committed_child.root());
            assert_eq!(db.ops_root(), committed_child.ops_root());

            db.destroy().await.unwrap();
        });
    }

    /// Applying without `commit()` publishes in memory but is not recovered after reopen.
    #[test_traced("INFO")]
    fn test_current_batch_apply_requires_commit_for_recovery() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let partition = "apply_requires_commit";
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            let committed_root = db.root();

            let merkleized = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));

            drop(db);

            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                context.child("reopen"),
                variable_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.root(), committed_root);
            assert_eq!(reopened.get(&key(0)).await.unwrap(), None);

            reopened.destroy().await.unwrap();
        });
    }

    /// One-stage pipelining lets the next batch be built while the prior batch commits.
    #[test_traced("INFO")]
    fn test_current_batch_single_stage_pipeline() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("pipe"),
                None,
            )
            .await
            .unwrap();

            let mut batch = db.new_batch();
            batch = batch.write(key(0), Some(val(0)));
            let parent_merkleized = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(parent_merkleized).await.unwrap();

            let child_merkleized = {
                assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
                let mut child = db.new_batch();
                child = child.write(key(1), Some(val(1)));
                child.merkleize(&db).await.unwrap()
            };
            let db = db.commit().await.unwrap();

            let db = db.apply_batch(child_merkleized).await.unwrap();
            let db = db.commit().await.unwrap();

            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));

            db.destroy().await.unwrap();
        });
    }

    /// Apply parent then child sequentially. Both keys
    /// present and canonical root matches a fresh single-batch build.
    #[test_traced("INFO")]
    fn test_current_sequential_commit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("ff"),
                None,
            )
            .await
            .unwrap();

            // Parent batch: insert key(0).
            let parent_m = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();

            // Child batch on parent: insert key(1).
            let child_m = parent_m
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent_m).await.unwrap();
            let db = db.apply_batch(child_m).await.unwrap();

            // Both keys present.
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));

            // Build the same result via two sequential plain batches in a fresh DB
            // and verify the roots match.
            let ctx2 = context.child("db").with_attribute("index", 2);
            let db2: UnorderedVariableDb =
                UnorderedVariableDb::init(ctx2.child("db"), variable_config::<OneCap>("ff2"), None)
                    .await
                    .unwrap();
            let m1 = db2
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db2)
                .await
                .unwrap();
            let db2 = db2.apply_batch(m1).await.unwrap();
            let m2 = db2
                .new_batch()
                .write(key(1), Some(val(1)))
                .merkleize(&db2)
                .await
                .unwrap();
            let db2 = db2.apply_batch(m2).await.unwrap();

            assert_eq!(db.root(), db2.root());

            db.destroy().await.unwrap();
            db2.destroy().await.unwrap();
        });
    }

    /// to_batch() produces a MerkleizedBatch that can be used to chain further
    /// batches via new_batch().
    #[test_traced("INFO")]
    fn test_current_to_batch_then_chain() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("tb"),
                None,
            )
            .await
            .unwrap();

            // Apply an initial batch.
            let m = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(m).await.unwrap();

            // Get an owned batch at the DB's current state.
            let view = db.to_batch();
            assert_eq!(view.root(), db.root());

            // Chain a child batch from `view`.
            let child = view
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();

            // The child's root should differ from `view`'s.
            assert_ne!(child.root(), view.root());

            // Apply child.
            let db = db.apply_batch(child).await.unwrap();
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));

            db.destroy().await.unwrap();
        });
    }

    /// A held batch built on the DB must remain readable and applicable after [`Db::prune`]
    /// advances the DB bitmap's pruning boundary. Pruning only discards chunks for inactive
    /// bits (below the inactivity floor), and the batch's own chain and overlays operate at or
    /// above the floor, so no reads should land in the pruned region.
    #[test_traced("INFO")]
    fn test_current_live_batch_safe_across_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("prune-live"),
                None,
            )
            .await
            .unwrap();

            // Seed enough ops to span multiple bitmap chunks.
            let mut seed = db.new_batch();
            for i in 0u64..300 {
                seed = seed.write(key(i), Some(val(i)));
            }
            let seed_m = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed_m).await.unwrap();
            let db = db.commit().await.unwrap();

            // Overwrite keys 0..250 so the inactivity floor advances past chunk 0.
            let mut p = db.new_batch();
            for i in 0u64..250 {
                p = p.write(key(i), Some(val(i + 10_000)));
            }
            let p_m = p.merkleize(&db).await.unwrap();
            let db = db.apply_batch(Arc::clone(&p_m)).await.unwrap();
            let db = db.commit().await.unwrap();

            // Build c off p_m and hold it across the prune.
            let c = p_m
                .new_batch::<Sha256>()
                .write(key(250), Some(val(99_999)))
                .merkleize(&db)
                .await
                .unwrap();

            // Prune with c still held. This advances pruned_chunks on the DB's bitmap.
            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();

            // Sanity: c's pending write is still readable via the any-layer diff chain.
            assert_eq!(c.get(&key(250), &db).await.unwrap(), Some(val(99_999)));

            // The actual prune-interaction test: apply c after prune. apply_batch skips overlay
            // chunks below the current pruned boundary.
            let db = db.apply_batch(c).await.unwrap();
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(10_000)));
            assert_eq!(db.get(&key(250)).await.unwrap(), Some(val(99_999)));

            db.destroy().await.unwrap();
        });
    }

    /// Regression: extending a batch after it has been applied (building a child off the
    /// just-applied parent) must produce correct data.
    ///
    /// Applying `A` mutates the DB's bitmap in place. Reads through `A`'s overlays after apply
    /// resolve them over the DB's bitmap (which now reflects `A`'s state), and the two agree. So
    /// `A.new_batch()` followed by merkleize + apply is the right-by-construction case, and this
    /// test locks it in.
    #[test_traced("INFO")]
    fn test_current_extend_applied_batch() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("xtend"),
                None,
            )
            .await
            .unwrap();

            // Apply A, retaining our Arc so we can extend it post-apply.
            let a = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a)).await.unwrap();

            // Build B off A after A was applied. Merkleizing B trims A's now-applied overlay, so
            // B's bitmap is its own overlay directly over the DB's bitmap (now post-A).
            let b = a
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(b.bitmap.len(), 1);
            let db = db.apply_batch(b).await.unwrap();

            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));

            // Extend once more to lock in multi-generation behavior.
            let c = db
                .new_batch()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(c).await.unwrap();

            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(db.get(&key(2)).await.unwrap(), Some(val(2)));

            db.destroy().await.unwrap();
        });
    }

    /// Build a child batch from a held parent whose apply was followed by a prune, then
    /// merkleize and apply the child. The parent's overlays are read over the DB's bitmap, and
    /// `prune` mutates that bitmap's pruning boundary in place. The child's view must reflect the
    /// advanced boundary, merkleize and apply must then produce correct state for keys at and
    /// beyond the advanced floor, and a reopen must rebuild the same root.
    #[test_traced("INFO")]
    fn test_current_live_batch_child_after_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("child-after-prune"),
                None,
            )
            .await
            .unwrap();

            // Seed enough ops to span multiple bitmap chunks.
            let mut seed = db.new_batch();
            for i in 0u64..300 {
                seed = seed.write(key(i), Some(val(i)));
            }
            let seed_m = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed_m).await.unwrap();
            let db = db.commit().await.unwrap();

            // Overwrite keys 0..250 so the inactivity floor advances past chunk 0.
            let mut a_batch = db.new_batch();
            for i in 0u64..250 {
                a_batch = a_batch.write(key(i), Some(val(i + 10_000)));
            }
            let a = a_batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(Arc::clone(&a)).await.unwrap();
            let db = db.commit().await.unwrap();

            // Prune while `a` is still held. Mutates the DB bitmap's pruning boundary in place.
            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();

            // Extend `a` into `b` AFTER the prune. `b`'s view over the DB's bitmap must see the
            // advanced pruning boundary.
            let b = a
                .new_batch::<Sha256>()
                .write(key(300), Some(val(300)))
                .merkleize(&db)
                .await
                .unwrap();
            let b_root = b.root();

            let db = db.apply_batch(b).await.unwrap();
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(10_000)));
            assert_eq!(db.get(&key(249)).await.unwrap(), Some(val(10_249)));
            assert_eq!(db.get(&key(300)).await.unwrap(), Some(val(300)));

            // `apply_batch` installs the batch's root unverified. A reopen recomputes it.
            let db = db.commit().await.unwrap();
            drop(db);
            let reopened: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("reopen"),
                variable_config::<OneCap>("child-after-prune"),
                None,
            )
            .await
            .unwrap();
            assert_eq!(reopened.root(), b_root);
            assert_eq!(reopened.get(&key(300)).await.unwrap(), Some(val(300)));

            reopened.destroy().await.unwrap();
        });
    }

    /// Builds a variant's config for a partition.
    type ConfigFor<T, J> = fn(&str) -> Config<T, J, Sequential>;

    /// A snapshot serves what the operations log served at capture, including a batch applied
    /// and not committed, while the database updates the captured keys, flipping their activity
    /// bits and raising the floor past a bitmap chunk, and prunes past them.
    #[rstest]
    #[case::unordered_fixed(PhantomData::<UnorderedFixedDb>, fixed_config)]
    #[case::unordered_variable(PhantomData::<UnorderedVariableDb>, variable_config)]
    #[case::ordered_fixed(PhantomData::<OrderedFixedDb>, fixed_config)]
    #[case::ordered_variable(PhantomData::<OrderedVariableDb>, variable_config)]
    #[case::unordered_fixed_mmb(PhantomData::<UnorderedFixedMmbDb>, fixed_config)]
    #[case::unordered_variable_mmb(PhantomData::<UnorderedVariableMmbDb>, variable_config)]
    #[case::ordered_fixed_mmb(PhantomData::<OrderedFixedMmbDb>, fixed_config)]
    #[case::ordered_variable_mmb(PhantomData::<OrderedVariableMmbDb>, variable_config)]
    #[test_traced]
    fn test_snapshot_serves_like_live_log<F, C, I, U>(
        #[case] _db: PhantomData<db::Db<F, Context, C, I, Sha256, U, 32, Sequential>>,
        #[case] config: ConfigFor<I::Translator, C::Config>,
    ) where
        F: merkle::Graftable,
        C: authenticated::Backing<Context, Item = Operation<F, U>> + Snapshottable + 'static,
        I: IndexFactory<Value = Location<F>> + IndexBuild<F>,
        U: Update<Key = Digest, Value = Digest>,
        Operation<F, U>: Codec,
        db::Db<F, Context, C, I, Sha256, U, 32, Sequential>:
            DbAny<Family = F, Key = Digest, Value = Digest>,
    {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Commit one batch, then apply a second without committing it.
            let writes = |keys: Range<u64>| keys.map(|i| (key(i), Some(val(i))));
            let db: db::Db<F, Context, C, I, Sha256, U, 32, Sequential> =
                init_db(context.child("storage"), config("snapshot-churn"), None)
                    .await
                    .unwrap();
            let db = commit_writes(db, writes(0..10)).await.unwrap();
            let earlier = db.bounds().end;
            let db = apply_writes(db, writes(10..20)).await.unwrap();
            let latest = db.bounds().end;

            // Capture the snapshot beside what the log serves. The last request reads operations
            // that only the uncommitted batch appended.
            let mut requests = snapshot_requests(earlier, latest);
            requests.push(Request::Operations {
                size: latest,
                start: earlier,
                max_ops: NZU64!(4),
            });
            let expected = serve_encoded(&db.any, &requests).await;
            let (mut db, snapshot) = db.snapshot().await.unwrap();

            // Update the captured keys until the floor passes them, then prune past them.
            let mut rounds = 0;
            while db.sync_boundary() <= latest {
                rounds += 1;
                assert!(
                    rounds <= 64,
                    "floor never rose past the captured operations"
                );
                db = commit_writes(db, writes(0..20)).await.unwrap();
            }
            let boundary = db.sync_boundary();
            db = db.prune(boundary).await.unwrap();
            assert!(db.bounds().start >= latest);

            // The snapshot serves what the log served at capture.
            assert_snapshot_serves(&snapshot, &requests, &expected, latest).await;

            db.destroy().await.unwrap();
        });
    }

    /// Reopening at an ancestor state keeps a held descendant on its chain, but its overlays were
    /// built on the later DB bitmap. Merkleizing a child must return `StaleBatch` rather than read
    /// those overlays over the recovered bitmap.
    fn child_merkleize_after_bounded_reopen_is_stale<F: merkle::Graftable>() {
        type TestDb<F> =
            unordered::variable::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let config = variable_config::<OneCap>("reopen-onto-ancestor");
            let db = TestDb::<F>::init(ctx.child("storage"), config.clone(), None)
                .await
                .unwrap();

            // S0 <- A1 <- A2, both durable. `a1` stays held so `p`'s chain records it.
            let a1 = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a1)).await.unwrap();
            let db = db.commit().await.unwrap();
            let a1_size = db.bounds().end;
            let a2 = a1
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a2)).await.unwrap();
            let db = db.commit().await.unwrap();

            // `p` is merkleized at A2, so its overlay was built on the post-A2 bitmap.
            let p = a2
                .new_batch::<Sha256>()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();

            // Reopen at A1: still one of `p`'s chain states, but not the one its overlay was
            // built on.
            drop(db);
            let db = TestDb::<F>::init(ctx.child("reopen"), config, Some(a1_size))
                .await
                .unwrap();
            assert_eq!(db.bounds().end, a1_size);
            assert_eq!(db.root(), a1.root());
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), None);
            let err = p
                .new_batch::<Sha256>()
                .write(key(3), Some(val(3)))
                .merkleize(&db)
                .await
                .err();
            assert!(matches!(err, Some(Error::StaleBatch)));

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_after_bounded_reopen_is_stale_mmr() {
        child_merkleize_after_bounded_reopen_is_stale::<mmr::Family>();
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_after_bounded_reopen_is_stale_mmb() {
        child_merkleize_after_bounded_reopen_is_stale::<mmb::Family>();
    }

    /// A same-size fork after a bounded reopen keeps a held descendant's overlay through the trim,
    /// because its size matches the state the overlay was built on. Merkleizing a child must still
    /// return `StaleBatch`, since the fork is not a state of the descendant's chain.
    fn child_merkleize_on_same_size_fork_is_stale<F: merkle::Graftable>() {
        type TestDb<F> =
            unordered::variable::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let config = variable_config::<OneCap>("same-size-fork");
            let db = TestDb::<F>::init(ctx.child("storage"), config.clone(), None)
                .await
                .unwrap();

            // S0 <- A1 <- A2, both durable, and `p` merkleized at A2.
            let a1 = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a1)).await.unwrap();
            let db = db.commit().await.unwrap();
            let a1_size = db.bounds().end;
            let a2 = a1
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a2)).await.unwrap();
            let db = db.commit().await.unwrap();
            let p = a2
                .new_batch::<Sha256>()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();

            // Reopen at A1 and apply a sibling of A2 with the same size but other operations.
            drop(db);
            let db = TestDb::<F>::init(ctx.child("reopen"), config, Some(a1_size))
                .await
                .unwrap();
            let fork = db
                .new_batch()
                .write(key(1), Some(val(101)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(fork).await.unwrap();
            assert_eq!(db.bounds().end, a2.bounds().tip.size);
            assert_ne!(db.root(), a2.root());

            let err = p
                .new_batch::<Sha256>()
                .write(key(3), Some(val(3)))
                .merkleize(&db)
                .await
                .err();
            assert!(matches!(err, Some(Error::StaleBatch)));

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_on_same_size_fork_is_stale_mmr() {
        child_merkleize_on_same_size_fork_is_stale::<mmr::Family>();
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_on_same_size_fork_is_stale_mmb() {
        child_merkleize_on_same_size_fork_is_stale::<mmb::Family>();
    }

    /// Reopening at an ancestor and applying the batches above it again restores the state a held
    /// batch was merkleized over, so its child merkleizes as if the DB had built it.
    fn child_merkleize_after_reopen_and_reapply<F: merkle::Graftable>() {
        type TestDb<F> =
            unordered::variable::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let config = variable_config::<OneCap>("reopen-and-reapply");
            let db = TestDb::<F>::init(ctx.child("storage"), config.clone(), None)
                .await
                .unwrap();

            // `p` is merkleized over unapplied A1 and A2, so it carries their overlays.
            let a1 = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let a2 = a1
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let p = a2
                .new_batch::<Sha256>()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a1)).await.unwrap();
            let db = db.commit().await.unwrap();
            let a1_size = db.bounds().end;
            let db = db.apply_batch(Arc::clone(&a2)).await.unwrap();
            let db = db.commit().await.unwrap();

            // Reopen at A1 and apply A2 again.
            drop(db);
            let db = TestDb::<F>::init(ctx.child("reopen"), config, Some(a1_size))
                .await
                .unwrap();
            let db = db.apply_batch(Arc::clone(&a2)).await.unwrap();
            assert_eq!(db.root(), a2.root());

            let child = p
                .new_batch::<Sha256>()
                .write(key(3), Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();
            let native = db
                .new_batch()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(native.root(), p.root());
            let expected = native
                .new_batch::<Sha256>()
                .write(key(3), Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(child.root(), expected.root());
            assert_eq!(child.ops_root(), expected.ops_root());

            let db = db.apply_batch(child).await.unwrap();
            assert_eq!(db.root(), expected.root());
            assert_eq!(db.get(&key(2)).await.unwrap(), Some(val(2)));
            assert_eq!(db.get(&key(3)).await.unwrap(), Some(val(3)));

            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_after_reopen_and_reapply_mmr() {
        child_merkleize_after_reopen_and_reapply::<mmr::Family>();
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_after_reopen_and_reapply_mmb() {
        child_merkleize_after_reopen_and_reapply::<mmb::Family>();
    }

    /// A child built on one instance merkleizes against another instance that applied its parent
    /// and is pruned to a different boundary. The trim drops the parent's overlay, and the result
    /// matches a batch built on the second instance.
    fn child_merkleize_on_instance_that_applied_parent<F: merkle::Graftable>() {
        type TestDb<F> =
            unordered::variable::Db<F, Context, Digest, Digest, Sha256, OneCap, 32, Sequential>;
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db_a = TestDb::<F>::init(
                context.child("a"),
                variable_config::<OneCap>("applied-parent-a"),
                None,
            )
            .await
            .unwrap();
            let db_b = TestDb::<F>::init(
                context.child("b"),
                variable_config::<OneCap>("applied-parent-b"),
                None,
            )
            .await
            .unwrap();

            // Identical states whose inactivity floor is past the first bitmap chunk.
            let (mut db_a, mut db_b) = (db_a, db_b);
            for round in 0..2u64 {
                let mut batch_a = db_a.new_batch();
                let mut batch_b = db_b.new_batch();
                for i in 0..300 {
                    batch_a = batch_a.write(key(i), Some(val(i + round * 1_000)));
                    batch_b = batch_b.write(key(i), Some(val(i + round * 1_000)));
                }
                let batch_a = batch_a.merkleize(&db_a).await.unwrap();
                let batch_b = batch_b.merkleize(&db_b).await.unwrap();
                db_a = db_a.apply_batch(batch_a).await.unwrap();
                db_a = db_a.commit().await.unwrap();
                db_b = db_b.apply_batch(batch_b).await.unwrap();
                db_b = db_b.commit().await.unwrap();
            }

            // A prunes and B does not, so their bitmaps keep different chunks.
            let boundary = db_a.sync_boundary();
            let db_a = db_a.prune(boundary).await.unwrap();
            assert!(db_a.any.bitmap.pruned_chunks() > db_b.any.bitmap.pruned_chunks());
            assert_eq!(db_a.root(), db_b.root());

            // `child` is built on A over `parent`, which B then applies.
            let parent = db_a
                .new_batch()
                .write(key(0), Some(val(5_000)))
                .merkleize(&db_a)
                .await
                .unwrap();
            let child = parent.new_batch::<Sha256>().write(key(1), Some(val(5_001)));
            let db_b = db_b.apply_batch(Arc::clone(&parent)).await.unwrap();
            assert_eq!(db_b.root(), parent.root());

            let expected = db_b
                .new_batch()
                .write(key(1), Some(val(5_001)))
                .merkleize(&db_b)
                .await
                .unwrap();
            let child = child.merkleize(&db_b).await.unwrap();
            assert_eq!(child.root(), expected.root());
            assert_eq!(child.ops_root(), expected.ops_root());

            let db_b = db_b.apply_batch(child).await.unwrap();
            assert_eq!(db_b.root(), expected.root());
            assert_eq!(db_b.get(&key(1)).await.unwrap(), Some(val(5_001)));

            db_a.destroy().await.unwrap();
            db_b.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_on_instance_that_applied_parent_mmr() {
        child_merkleize_on_instance_that_applied_parent::<mmr::Family>();
    }

    #[test_traced("INFO")]
    fn test_current_child_merkleize_on_instance_that_applied_parent_mmb() {
        child_merkleize_on_instance_that_applied_parent::<mmb::Family>();
    }

    /// Regression: applying a batch after its ancestor Arc is dropped (without
    /// committing) must still apply the ancestor's bitmap pushes/clears and
    /// index diffs.
    #[test_traced("WARN")]
    fn test_current_apply_after_ancestor_dropped() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("adrop"),
                None,
            )
            .await
            .unwrap();

            // Chain: DB <- A <- B <- C
            let mut a = db.new_batch();
            for i in 0..3 {
                a = a.write(key(i), Some(val(i)));
            }
            let a_m = a.merkleize(&db).await.unwrap();

            let mut b = a_m.new_batch::<Sha256>();
            for i in 3..6 {
                b = b.write(key(i), Some(val(i)));
            }
            let b_m = b.merkleize(&db).await.unwrap();

            let mut c = b_m.new_batch::<Sha256>();
            for i in 6..9 {
                c = c.write(key(i), Some(val(i)));
            }
            let c_m = c.merkleize(&db).await.unwrap();

            // Drop A and B without committing. Their Weak refs in C are now dead.
            drop(a_m);
            drop(b_m);

            // Apply only the tip. This is !skip_ancestors (DB hasn't changed).
            let db = db.apply_batch(c_m).await.unwrap().commit().await.unwrap();

            // All nine keys must be accessible.
            for i in 0..9 {
                assert_eq!(
                    db.get(&key(i)).await.unwrap(),
                    Some(val(i)),
                    "key({i}) missing after apply_batch with dropped ancestors"
                );
            }

            db.destroy().await.unwrap();
        });
    }

    /// Regression: applying a 3-deep chain as a single batch must leave the
    /// bitmap in the same state as applying the same operations sequentially.
    /// This fails if ancestor bitmap pushes are concatenated in the wrong order
    /// (tip-to-root instead of root-to-tip), because Delete operations produce
    /// false bitmap bits, and wrong ordering puts the false at the wrong
    /// position. We detect this by building a NEW batch on top of the
    /// (possibly corrupted) bitmap and comparing its root against the
    /// sequential path.
    #[test_traced("WARN")]
    fn test_current_chain_bitmap_order_matches_sequential() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx1 = context.child("db").with_attribute("index", 1);
            let db1: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx1.child("db"),
                variable_config::<OneCap>("ord1"),
                None,
            )
            .await
            .unwrap();

            // Seed some committed data so there's a base bitmap to clear.
            let db1 = commit_writes_with_metadata(
                db1,
                [(key(10), Some(val(10))), (key(11), Some(val(11)))],
                None,
            )
            .await;

            // Chain: DB <- A <- B <- C
            // A: updates key(10) and DELETES key(11). The delete produces a
            //    false bitmap bit. If A's bits end up at B's positions (wrong
            //    order), the false bit lands at the wrong journal location.
            // B: updates key(12) and key(13). All true bits.
            // C: updates key(14). All true bits.
            let a = db1
                .new_batch()
                .write(key(10), Some(val(100)))
                .write(key(11), None) // DELETE
                .merkleize(&db1)
                .await
                .unwrap();

            let b = a
                .new_batch::<Sha256>()
                .write(key(12), Some(val(120)))
                .write(key(13), Some(val(130)))
                .merkleize(&db1)
                .await
                .unwrap();

            let c = b
                .new_batch::<Sha256>()
                .write(key(14), Some(val(140)))
                .merkleize(&db1)
                .await
                .unwrap();

            let db1 = db1.apply_batch(c).await.unwrap().commit().await.unwrap();

            // Build one more batch on top to exercise the bitmap state.
            let d1 = db1
                .new_batch()
                .write(key(20), Some(val(200)))
                .merkleize(&db1)
                .await
                .unwrap();
            let chain_then_d_root = d1.root();

            let ctx2 = context.child("db").with_attribute("index", 2);
            let db2: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx2.child("db"),
                variable_config::<OneCap>("ord2"),
                None,
            )
            .await
            .unwrap();

            let db2 = commit_writes_with_metadata(
                db2,
                [(key(10), Some(val(10))), (key(11), Some(val(11)))],
                None,
            )
            .await;

            let a2 = db2
                .new_batch()
                .write(key(10), Some(val(100)))
                .write(key(11), None)
                .merkleize(&db2)
                .await
                .unwrap();
            let db2 = db2.apply_batch(a2).await.unwrap().commit().await.unwrap();

            let b2 = db2
                .new_batch()
                .write(key(12), Some(val(120)))
                .write(key(13), Some(val(130)))
                .merkleize(&db2)
                .await
                .unwrap();
            let db2 = db2.apply_batch(b2).await.unwrap().commit().await.unwrap();

            let c2 = db2
                .new_batch()
                .write(key(14), Some(val(140)))
                .merkleize(&db2)
                .await
                .unwrap();
            let db2 = db2.apply_batch(c2).await.unwrap().commit().await.unwrap();

            let d2 = db2
                .new_batch()
                .write(key(20), Some(val(200)))
                .merkleize(&db2)
                .await
                .unwrap();
            let sequential_then_d_root = d2.root();

            assert_eq!(
                chain_then_d_root, sequential_then_d_root,
                "batch D's root on top of chain-applied state must match sequential state"
            );

            db1.destroy().await.unwrap();
            db2.destroy().await.unwrap();
        });
    }

    /// Regression: C's diff entry has a stale `base_old_loc` (255) pointing into a chunk that
    /// was pruned after parent P was committed. Applied-ancestor diff precedence in
    /// `any::Db::apply_batch` must override the stale value with P's rewrite location, so the
    /// `set_bit(false)` call targets P's post-walk loc, not the pruned chunk.
    ///
    /// With N=32, CHUNK_SIZE_BITS=256. Seed places key(0) at loc 255 (end of chunk 0). P
    /// overwrites keys 1..254. P's floor walk moves key(0) from 255 to a fresh loc above 255.
    /// C is built from P and writes key(0) again. After committing P and pruning chunk 0, C's
    /// pre-merkleize `base_old_loc=255` is no longer the right clear target. P's applied diff
    /// supplies its rewrite loc instead. If that precedence path broke, apply would panic
    /// (`set_bit` on a pruned bit).
    #[test_traced("WARN")]
    fn test_current_stale_bitmap_clears_after_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("stale-clears"),
                None,
            )
            .await
            .unwrap();

            // Seed: 255 keys in one batch. key(0) lands at loc 255 (chunk 0).
            let mut seed = db.new_batch();
            for i in 0u64..255 {
                seed = seed.write(key(i), Some(val(i)));
            }
            let seed_m = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed_m).await.unwrap();
            let db = db.commit().await.unwrap();

            // P: overwrite keys 1..254. Does NOT touch key(0), but P's floor
            // walk moves key(0) from 255, advancing the floor past chunk 0.
            let mut p = db.new_batch();
            for i in 1u64..255 {
                p = p.write(key(i), Some(val(i + 10000)));
            }
            let p_m = p.merkleize(&db).await.unwrap();

            // C: built from P. Writes key(0). base_old_loc = 255 (chunk 0).
            let c_m = p_m
                .new_batch::<Sha256>()
                .write(key(0), Some(val(9999)))
                .merkleize(&db)
                .await
                .unwrap();

            // Commit P, prune chunk 0, then apply C.
            let db = db.apply_batch(p_m).await.unwrap().commit().await.unwrap();

            let floor = *db.inactivity_floor();
            assert!(floor >= 256, "floor must be past chunk 0: floor={floor}",);

            let boundary = db.sync_boundary();
            let db = db.prune(boundary).await.unwrap();
            let db = db.apply_batch(c_m).await.unwrap();

            db.destroy().await.unwrap();
        });
    }

    /// Apply C (grandchild of A) after only A is applied. B's data (any-layer
    /// index diff + current-layer bitmap) must still be applied.
    #[test_traced("INFO")]
    fn test_current_partial_ancestor_commit() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("pac"),
                None,
            )
            .await
            .unwrap();

            let a = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let b = a
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let c = b
                .new_batch::<Sha256>()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();

            let expected_root = c.root();

            let db = db.apply_batch(a).await.unwrap();
            let db = db.apply_batch(c).await.unwrap();

            assert_eq!(db.root(), expected_root);
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(val(0)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(val(1)));
            assert_eq!(db.get(&key(2)).await.unwrap(), Some(val(2)));

            db.destroy().await.unwrap();
        });
    }

    /// Regression: bitmap ancestor skip logic must correctly pair each ancestor's
    /// bitmap data with its batch_end. Requires a 3-ancestor chain (A->B->C->D)
    /// to expose ordering bugs.
    #[test_traced("INFO")]
    fn test_current_partial_ancestor_bitmap_ordering() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("bmo"),
                None,
            )
            .await
            .unwrap();

            // Build A -> B -> C -> D. Each writes a distinct key.
            let a = db
                .new_batch()
                .write(key(0), Some(val(0)))
                .merkleize(&db)
                .await
                .unwrap();
            let b = a
                .new_batch::<Sha256>()
                .write(key(1), Some(val(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let c = b
                .new_batch::<Sha256>()
                .write(key(2), Some(val(2)))
                .merkleize(&db)
                .await
                .unwrap();
            let d = c
                .new_batch::<Sha256>()
                .write(key(3), Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();

            // Apply A only, then apply D (B and C unapplied).
            // D has 3 ancestors: [C, B, A] (parent-first) with batch_ends [C.total, B.total, A.total].
            // Bitmap ancestors are also parent-first: [C, B, A].
            let db = db.apply_batch(a).await.unwrap();
            let db = db.apply_batch(d.clone()).await.unwrap();

            // Build a new batch E on top of the current state. If the bitmap was
            // corrupted by the ordering bug (A's pushes duplicated or B/C's pushes
            // missing), merkleize will compute a different root than a reference
            // that applied all ancestors sequentially.
            let e = db
                .new_batch()
                .write(key(4), Some(val(4)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(e).await.unwrap();

            // Reference: apply all five sequentially.
            let ref_ctx = context.child("ref");
            let mut ref_db: UnorderedVariableDb = UnorderedVariableDb::init(
                ref_ctx.child("db"),
                variable_config::<OneCap>("bmo_ref"),
                None,
            )
            .await
            .unwrap();
            for i in 0..5 {
                let batch = ref_db
                    .new_batch()
                    .write(key(i), Some(val(i)))
                    .merkleize(&ref_db)
                    .await
                    .unwrap();
                ref_db = ref_db.apply_batch(batch).await.unwrap();
            }

            assert_eq!(
                db.root(),
                ref_db.root(),
                "root mismatch: bitmap ordering bug"
            );

            db.destroy().await.unwrap();
            ref_db.destroy().await.unwrap();
        });
    }

    /// Regression: the bitmap chunks produced by the speculative bitmap overlays during
    /// merkleize must equal the bytes that `any::Db::apply_batch` writes via diff-driven
    /// updates. `current::Db::apply_batch` relies on this equivalence to install the precomputed
    /// `batch.grafted` against the now-current bitmap.
    ///
    /// The workload spans multiple bitmap chunks and exercises:
    /// - parent/child same-key overwrite (applied-ancestor diff precedence in `apply_batch`),
    /// - parent-create then child-delete (unapplied-ancestor precedence),
    /// - mixed deletes and overwrites in different chunks (clear-bit + set-bit paths).
    #[test_traced("INFO")]
    fn test_current_apply_chunks_match_speculative_chunks() {
        const N: usize = 32;
        const CHUNK_SIZE_BITS: u64 = commonware_utils::bitmap::Prunable::<N>::CHUNK_SIZE_BITS;
        // Seed enough keys to cross at least one chunk boundary. Each batch also produces a
        // Commit op, so the bitmap grows past the user-visible key count.
        const SEED_KEYS: u64 = CHUNK_SIZE_BITS + 50;

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedVariableDb = UnorderedVariableDb::init(
                ctx.child("storage"),
                variable_config::<OneCap>("spec_eq"),
                None,
            )
            .await
            .unwrap();

            // Seed all keys in one committed batch.
            let seed = (0..SEED_KEYS).fold(db.new_batch(), |b, i| b.write(key(i), Some(val(i))));
            let seed = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // Setup sanity: the DB's bitmap spans at least two chunks.
            assert!(
                Readable::<N>::len(&db.any.bitmap) > CHUNK_SIZE_BITS,
                "setup must cross a chunk boundary",
            );

            // Parent (unapplied): overwrites + delete + creates spread across the bitmap.
            let parent = db
                .new_batch()
                .write(key(10), Some(val(110))) // overwrite (low chunk)
                .write(key(50), None) // delete (low chunk)
                .write(key(CHUNK_SIZE_BITS + 5), Some(val(120))) // overwrite (high chunk)
                .write(key(SEED_KEYS), Some(val(130))) // create new key
                .write(key(SEED_KEYS + 1), Some(val(131))) // create new key
                .merkleize(&db)
                .await
                .unwrap();

            // Child (unapplied, descendant of parent):
            //   - same-key overwrite of parent's key(10)        -> applied-ancestor precedence
            //   - delete of parent's just-created key(SEED_KEYS) -> unapplied-create-child-delete
            //   - additional delete + overwrite in mixed chunks -> set-bit + clear-bit coverage
            let child = parent
                .new_batch::<Sha256>()
                .write(key(10), Some(val(210)))
                .write(key(SEED_KEYS), None)
                .write(key(75), None)
                .write(key(CHUNK_SIZE_BITS + 30), Some(val(220)))
                .merkleize(&db)
                .await
                .unwrap();

            // Snapshot every chunk of the speculative bitmap (read through child).
            let speculative_chunks: Vec<[u8; N]> = {
                let bitmap = BitmapView::over(child.bitmap.clone(), &db.any.bitmap);
                let len = Readable::<N>::len(&bitmap);
                let chunk_count = len.div_ceil(CHUNK_SIZE_BITS) as usize;
                (0..chunk_count)
                    .map(|idx| Readable::<N>::get_chunk(&bitmap, idx))
                    .collect()
            };
            // Setup sanity: speculative state spans at least two chunks.
            assert!(speculative_chunks.len() >= 2);

            // Apply child (applies parent + child) and re-read every chunk from the DB's
            // bitmap. The two views must be byte-identical; otherwise the precomputed
            // `batch.canonical_root` is no longer valid against the post-apply state.
            let db = db.apply_batch(child).await.unwrap();
            let committed_chunks: Vec<[u8; N]> = {
                let len = Readable::<N>::len(&db.any.bitmap);
                let chunk_count = len.div_ceil(CHUNK_SIZE_BITS) as usize;
                (0..chunk_count)
                    .map(|idx| Readable::<N>::get_chunk(&db.any.bitmap, idx))
                    .collect()
            };

            assert_eq!(
                speculative_chunks, committed_chunks,
                "speculative chunks must equal post-apply committed chunks across all chunks",
            );

            db.destroy().await.unwrap();
        });
    }

    /// Regression: `ops_historical_proof` must verify with QMDB's ops-tree hasher configuration.
    #[test_traced("INFO")]
    fn test_current_mmb_ops_historical_proof_verifies_with_backward_bagging() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedFixedMmbDb = UnorderedFixedMmbDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("mmb-ops-proof"),
                None,
            )
            .await
            .unwrap();

            // Apply a batch and commit so an ops historical proof exists.
            let writes: Vec<(Digest, Option<Digest>)> =
                (0u64..16).map(|i| (key(i), Some(val(i)))).collect();
            let db = commit_writes(db, writes).await.unwrap();

            let ops_root = db.ops_root();
            let historical_size = db.bounds().end;
            let (proof, ops) = db
                .ops_historical_proof(historical_size, Location::new(0), NZU64!(32))
                .await
                .unwrap();

            // Verifies under the QMDB ops-tree hasher configuration.
            assert!(proof.verify::<Sha256, _>(Location::new(0), &ops, &ops_root));

            db.destroy().await.unwrap();
        });
    }

    /// A child policy over an unapplied parent replaces and evicts applied updates and passes the
    /// update the parent superseded. The applied chain proves the results.
    #[test_traced("INFO")]
    fn test_current_ordered_policy_replace_and_ancestor_proofs() {
        deterministic::Runner::default().start(|context| async move {
            let ctx = context.child("db");
            let partition = "current-ordered-policy-ancestor";
            let db: OrderedFixedDb = OrderedFixedDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>(partition),
                None,
            )
            .await
            .unwrap();

            // Seed three keys in key order with a held floor.
            let mut keys = [key(1), key(2), key(3)];
            keys.sort();
            let seed = keys
                .into_iter()
                .enumerate()
                .fold(db.new_batch(), |batch, (i, key)| {
                    batch.write(key, Some(val(i as u64)))
                });
            let seed = seed.merkleize_with(&db, &mut Hold).await.unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // An unapplied ancestor supersedes the middle base operation.
            let parent = db
                .new_batch()
                .write(keys[1], Some(val(11)))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();

            // The child passes the initial commit, replaces the oldest key, passes the update the
            // parent superseded, and evicts the last base key. The parent's update lies past the
            // remaining skips.
            let oldest = keys[0];
            let mut policy = Script::new(usize::MAX, 2, move |key: &Digest| {
                if *key == oldest {
                    Choice::Replace(val(10))
                } else {
                    Choice::Evict
                }
            });
            let child = parent
                .new_batch::<Sha256>()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            let first = policy.visited[0].0;
            assert_eq!(
                policy.visited,
                [
                    (first, keys[0], val(0)),
                    (Location::new(*first + 2), keys[2], val(2)),
                ]
            );
            assert_eq!(child.bounds().inactivity_floor, Location::new(*first + 3));

            // The applied chain matches the speculative root, proves the active keys and their
            // links, and proves the evicted key excluded.
            let speculative_root = child.root();
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.apply_batch(child).await.unwrap();
            let root = db.root();
            assert_eq!(root, speculative_root);
            let (proof, value) = db.key_value_proof(&keys[0]).await.unwrap();
            assert_eq!(value, val(10));
            assert_eq!(proof.next_key, keys[1]);
            assert!(proof.verify::<Sha256, FixedEncoding<Digest>>(keys[0], value, &root));
            let (proof, value) = db.key_value_proof(&keys[1]).await.unwrap();
            assert_eq!(value, val(11));
            assert_eq!(proof.next_key, keys[0]);
            assert!(proof.verify::<Sha256, FixedEncoding<Digest>>(keys[1], value, &root));
            let exclusion = db.exclusion_proof(&keys[2]).await.unwrap();
            assert!(exclusion.verify::<Sha256>(&keys[2], &root));

            // The state survives reopen.
            let db = db.sync().await.unwrap();
            assert_eq!(db.root(), root);
            drop(db);
            let reopened: OrderedFixedDb =
                OrderedFixedDb::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
                    .await
                    .unwrap();
            assert_eq!(reopened.root(), root);
            assert!(
                reopened
                    .exclusion_proof(&keys[2])
                    .await
                    .unwrap()
                    .verify::<Sha256>(&keys[2], &root)
            );
            reopened.destroy().await.unwrap();
        });
    }

    /// Evicting the only key empties an ordered database. The empty database proves the key's
    /// exclusion through the commit.
    #[test_traced("INFO")]
    fn test_current_ordered_policy_to_empty_proves_exclusion() {
        deterministic::Runner::default().start(|context| async move {
            let ctx = context.child("db");
            let db: OrderedFixedDb = OrderedFixedDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("current-ordered-policy-empty"),
                None,
            )
            .await
            .unwrap();

            // Seed one key.
            let k = key(7);
            let seed = db
                .new_batch()
                .write(k, Some(val(7)))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            assert!(!db.is_empty());

            // Evict the only key.
            let mut policy = Script::new(usize::MAX, u64::MAX, |_: &Digest| Choice::Evict);
            let batch = db
                .new_batch()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            assert_eq!(policy.visited.len(), 1);
            assert_eq!((policy.visited[0].1, policy.visited[0].2), (k, val(7)));

            // The empty database proves exclusion through the commit.
            let db = db.apply_batch(batch).await.unwrap();
            assert_eq!(db.get(&k).await.unwrap(), None);
            assert!(db.is_empty());
            let proof = db.exclusion_proof(&k).await.unwrap();
            assert!(matches!(
                proof,
                ordered::proof::constant::ExclusionProof::Commit(..)
            ));
            assert!(proof.verify::<Sha256>(&k, &db.root()));
            db.destroy().await.unwrap();
        });
    }

    /// The speculative bitmap lets a child policy pass applied updates that an unapplied parent
    /// superseded without reading them.
    #[test_traced("INFO")]
    fn test_current_policy_skips_updates_superseded_by_pending_parent() {
        deterministic::Runner::default().start(|context| async move {
            let ctx = context.child("db");
            let db: UnorderedFixedDb = UnorderedFixedDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("current-policy-speculative-skip"),
                None,
            )
            .await
            .unwrap();

            // Commit ten keys in key order after the initial commit.
            let mut keys: Vec<_> = (40..50).map(key).collect();
            keys.sort();
            let seed = keys
                .iter()
                .enumerate()
                .fold(db.new_batch(), |batch, (i, key)| {
                    batch.write(*key, Some(val(i as u64)))
                })
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // An unapplied parent supersedes every applied key except the last.
            let parent = keys[..9]
                .iter()
                .fold(db.new_batch(), |batch, key| {
                    batch.write(*key, Some(val(100)))
                })
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();

            // The child's policy reads only the remaining applied update before deciding it.
            let items_read = || counter(&context, "log_journal_items_read_total");
            let before = items_read();
            let mut reads = Vec::new();
            let mut policy = Script::new(1, u64::MAX, |_: &Digest| {
                reads.push(items_read());
                Choice::Keep
            });
            let child = parent
                .new_batch::<Sha256>()
                .merkleize_with(&db, &mut policy)
                .await
                .unwrap();
            assert_eq!(policy.visited.len(), 1);
            assert_eq!(policy.visited[0].1, keys[9]);
            assert_eq!(reads, [before + 1]);

            drop((child, parent));
            db.destroy().await.unwrap();
        });
    }

    /// A staged proportional walk over an unapplied parent continues into the parent's operations
    /// over a pruned bitmap when the applied candidates run out before its entries do. The staged
    /// batch matches the unstaged one and a twin merkleized after the parent is applied.
    #[test_traced("INFO")]
    fn test_current_staged_walk_continues_past_applied_candidates() {
        deterministic::Runner::default().start(|context| async move {
            let ctx = context.child("db");
            let mut db: UnorderedFixedDb = UnorderedFixedDb::init(
                ctx.child("storage"),
                fixed_config::<OneCap>("current-staged-walk"),
                None,
            )
            .await
            .unwrap();

            // Rewrite one key until the floor passes a bitmap chunk, then prune the chunks below
            // it. Each rewrite's walk moves the written update, so the floor ends at the moved
            // update.
            let rounds = CHUNK_BITS / 2;
            for i in 0..rounds {
                let batch = db
                    .new_batch()
                    .write(key(0), Some(val(i)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                db = db.apply_batch(batch).await.unwrap();
            }
            let db = db.commit().await.unwrap();
            let floor = db.inactivity_floor();
            let db = db
                .prune(Location::new(*floor / CHUNK_BITS * CHUNK_BITS))
                .await
                .unwrap();
            assert!(db.pruned_bits() > 0);

            // Seed four more keys in key order with a held floor, and rewrite them all in an
            // unapplied parent, so the only applied update the parent leaves active is the
            // rewritten key's.
            let mut keys: Vec<_> = (1..5).map(key).collect();
            keys.sort();
            let seed = keys
                .iter()
                .fold(db.new_batch(), |batch, k| batch.write(*k, Some(val(1))))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();
            let db = db.apply_batch(seed).await.unwrap();
            let parent = keys
                .iter()
                .fold(db.new_batch(), |batch, k| batch.write(*k, Some(val(2))))
                .merkleize_with(&db, &mut Hold)
                .await
                .unwrap();

            // A child that stages and rewrites the parent's first key has two entries, one for
            // the update it supersedes and one for the previous commit. The walk spends them on
            // the applied update at the floor and the parent's update of the second key.
            let (staged, _) = parent
                .new_batch::<Sha256>()
                .stage(&[&keys[0]], &db)
                .await
                .unwrap();
            let staged = staged
                .merkleize(vec![Slot::Put(val(3))], Vec::new(), &db)
                .await
                .unwrap();
            let direct = parent
                .new_batch::<Sha256>()
                .write(keys[0], Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(staged.root(), direct.root());
            let (_, operations) = staged.operations();
            assert_eq!(
                operations[1..3],
                [
                    Operation::Update(update::Unordered(key(0), val(rounds - 1))),
                    Operation::Update(update::Unordered(keys[1], val(2))),
                ]
            );

            // A twin merkleized after the parent is applied produces the same root.
            let db = db.apply_batch(parent).await.unwrap();
            let twin = db
                .new_batch()
                .write(keys[0], Some(val(3)))
                .merkleize(&db)
                .await
                .unwrap();
            assert_eq!(twin.root(), staged.root());
            drop((staged, direct, twin));
            db.destroy().await.unwrap();
        });
    }

    /// Proof checks for one current DB kind.
    trait Proves {
        /// Assert that each key in `live` proves its value against the canonical root, and that
        /// each key in `evicted` is absent.
        async fn assert_proves(&self, live: &BTreeMap<Digest, Digest>, evicted: &[Digest]);
    }

    /// Implement [`Proves`] for unordered current DB kinds.
    macro_rules! unordered_proves {
        ($($db:ty),+) => {$(
            impl Proves for $db {
                async fn assert_proves(&self, live: &BTreeMap<Digest, Digest>, evicted: &[Digest]) {
                    let root = self.root();
                    for (key, value) in live {
                        let (proof, proved_value) = self.key_value_proof(key).await.unwrap();
                        assert_eq!(proved_value, *value);
                        assert!(
                            proof.verify::<Sha256, FixedEncoding<Digest>, _>(
                                *key,
                                proved_value,
                                &root,
                            ),
                            "{key} fails to prove its value",
                        );
                    }
                    for key in evicted {
                        assert_eq!(self.get(key).await.unwrap(), None, "{key} is live");
                        assert!(matches!(
                            self.key_value_proof(key).await,
                            Err(Error::KeyNotFound)
                        ));
                    }
                }
            }
        )+};
    }

    /// Implement [`Proves`] for ordered current DB kinds. Each active key also proves its link to
    /// the next active key in key order, and each evicted key proves its exclusion.
    macro_rules! ordered_proves {
        ($($db:ty),+) => {$(
            impl Proves for $db {
                async fn assert_proves(&self, live: &BTreeMap<Digest, Digest>, evicted: &[Digest]) {
                    let keys: Vec<_> = live.keys().copied().collect();
                    for (i, (key, value)) in live.iter().enumerate() {
                        self.assert_link(*key, *value, keys[(i + 1) % keys.len()])
                            .await;
                    }
                    for key in evicted {
                        self.assert_absent(*key).await;
                    }
                }
            }
        )+};
    }

    unordered_proves!(UnorderedFixedDb, UnorderedFixedMmbDb);
    ordered_proves!(OrderedFixedDb, OrderedFixedMmbDb);

    /// Instantiate the policy consistency test for one current DB kind.
    ///
    /// A child over an unapplied parent evicts an applied update and an update of the parent,
    /// replaces another update of the parent, and keeps, replaces, and evicts its own writes,
    /// including a key it creates. Its operations complete the bitmap's first chunk. The layered
    /// bitmap before apply and the database's bitmap after apply mark exactly the final active
    /// updates and the commit, active keys prove against the canonical root, evicted keys are
    /// absent, and the root survives reopen. A twin merkleized after the parent applies makes the
    /// same decisions, operations, and root.
    macro_rules! policy_consistency_test {
        ($name:ident, $db:ty) => {
            #[test_traced("WARN")]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    let ctx = context.child("db");
                    let partition = stringify!($name);
                    let mut db: $db = <$db>::init(
                        ctx.child("storage"),
                        fixed_config::<OneCap>(partition),
                        None,
                    )
                    .await
                    .unwrap();

                    // Seed seven policy keys and ten fillers, then rewrite the fillers with a
                    // held floor until the log ends 6 locations short of the first chunk's end.
                    let keys: Vec<Digest> = (0..7).map(key).collect();
                    let created = [key(7), key(8)];
                    let fillers: Vec<Digest> = (100..110).map(key).collect();
                    let mut values = BTreeMap::new();
                    let mut round = 0;
                    while *db.bounds().end + 11 <= CHUNK_BITS - 6 {
                        let writes: Vec<Digest> = if round == 0 {
                            keys.iter().chain(&fillers).copied().collect()
                        } else {
                            fillers.clone()
                        };
                        let batch = writes
                            .iter()
                            .fold(db.new_batch(), |batch, key| {
                                batch.write(*key, Some(val(round)))
                            })
                            .merkleize_with(&db, &mut Hold)
                            .await
                            .unwrap();
                        db = db.apply_batch(batch).await.unwrap();
                        for key in writes {
                            values.insert(key, val(round));
                        }
                        round += 1;
                    }
                    assert_eq!(*db.bounds().end, CHUNK_BITS - 6);

                    // An unapplied parent rewrites two policy keys with a held floor.
                    let parent_writes = [(keys[2], val(1002)), (keys[3], val(1003))];
                    let parent = parent_writes
                        .iter()
                        .fold(db.new_batch(), |batch, (key, value)| {
                            batch.write(*key, Some(*value))
                        })
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    values.extend(parent_writes);

                    // The child rewrites three policy keys and creates two.
                    let child_writes = [
                        (keys[4], val(2004)),
                        (keys[5], val(2005)),
                        (keys[6], val(2006)),
                        (created[0], val(2007)),
                        (created[1], val(2008)),
                    ];
                    let write = |batch: <$db as crate::qmdb::any::traits::BatchableDb>::Batch| {
                        child_writes
                            .iter()
                            .fold(batch, |batch, (key, value)| batch.write(*key, Some(*value)))
                    };
                    values.extend(child_writes);

                    // The policy evicts an applied update, an update of the parent, a rewrite of
                    // its own, and a key it creates. It replaces an update of the parent and a
                    // rewrite of its own, and keeps every other update.
                    let evict = [keys[0], keys[2], keys[6], created[0]];
                    let replace = [(keys[3], val(3003)), (keys[5], val(3005))];
                    let choose = move |key: &Digest| {
                        if evict.contains(key) {
                            Choice::Evict
                        } else if let Some((_, value)) = replace.iter().find(|(k, _)| k == key) {
                            Choice::Replace(*value)
                        } else {
                            Choice::Keep
                        }
                    };

                    // A held twin locates the child's writes. The policy decides every update
                    // active after them, in location order, and the floor reaches the tip of the
                    // writes, past the first chunk's end.
                    let mut live = db.live().await;
                    let (start, ops) = parent.operations();
                    replay(&mut live, start, &ops);
                    let held = write(parent.new_batch::<Sha256>())
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let (start, ops) = held.operations();
                    let tip = start + (ops.len() as u64 - 1);
                    assert!(*parent.bounds().tip.size < CHUNK_BITS && CHUNK_BITS < *tip);
                    let mut written = live.clone();
                    replay(&mut written, start, &ops);
                    let mut expected: Vec<_> = written
                        .iter()
                        .map(|(key, loc)| (*loc, *key, values[key]))
                        .collect();
                    expected.sort();
                    drop(held);
                    let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                    let child = write(parent.new_batch::<Sha256>())
                        .merkleize_with(&db, &mut policy)
                        .await
                        .unwrap();
                    assert_eq!(policy.visited, expected);
                    assert_eq!(child.bounds().inactivity_floor, tip);

                    // Before apply, the layered bitmap marks exactly the final active updates and
                    // the commit, and the batch serves the final values.
                    let mut model = values.clone();
                    for key in &evict {
                        model.remove(key);
                    }
                    model.extend(replace);
                    let (start, ops) = child.operations();
                    replay(&mut live, start, &ops);
                    assert!(live.keys().eq(model.keys()));
                    let bitmap = BitmapView::over(child.bitmap.clone(), &db.any.bitmap);
                    assert_eq!(Readable::<32>::len(&bitmap), *child.bounds().tip.size);
                    assert_bits(&bitmap, &live);
                    for key in values.keys() {
                        assert_eq!(db.read(&child, key).await, model.get(key).copied());
                    }

                    // A twin merkleized after the parent applies makes the same decisions,
                    // operations, floor, and root.
                    let root = child.root();
                    let db = db.apply_batch(parent).await.unwrap();
                    let mut twin_policy = Script::new(usize::MAX, u64::MAX, choose);
                    let twin = write(db.new_batch())
                        .merkleize_with(&db, &mut twin_policy)
                        .await
                        .unwrap();
                    assert_eq!(twin_policy.visited, policy.visited);
                    assert_eq!(twin.operations(), child.operations());
                    assert_eq!(twin.bounds().inactivity_floor, tip);
                    assert_eq!(twin.root(), root);
                    assert_bits(
                        &BitmapView::over(twin.bitmap.clone(), &db.any.bitmap),
                        &live,
                    );
                    drop(twin);

                    // After apply, the database's bitmap matches the same state, active keys prove
                    // against the canonical root, and evicted keys are absent.
                    let db = db.apply_batch(child).await.unwrap();
                    assert_eq!(db.root(), root);
                    assert_eq!(db.inactivity_floor(), tip);
                    assert_eq!(db.live().await, live);
                    assert_bits(db.bitmap(), &live);
                    db.assert_exact().await;
                    db.assert_proves(&model, &evict).await;

                    // The canonical root and the proofs survive reopen.
                    let db = db.sync().await.unwrap();
                    drop(db);
                    let db: $db =
                        <$db>::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
                            .await
                            .unwrap();
                    assert_eq!(db.root(), root);
                    assert_bits(db.bitmap(), &live);
                    db.assert_exact().await;
                    db.assert_proves(&model, &evict).await;
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    policy_consistency_test!(
        test_current_unordered_policy_bits_and_proofs,
        UnorderedFixedDb
    );
    policy_consistency_test!(test_current_ordered_policy_bits_and_proofs, OrderedFixedDb);

    /// Instantiate the policy pruning test for one current DB kind of Merkle family `$family`.
    /// Once the grandparent below applies, the log ends one location past the third bitmap chunk,
    /// and `$pending` complete chunks remain ungrafted: MMB grafts chunk `k` only once the log
    /// reaches `256 * k + 383` operations, while MMR grafts each chunk as it completes. After the
    /// child applies, prune can remove `$pruned` chunks: MMB holds its boundary until the
    /// height-9 subtree over the youngest pruned chunk pair is born, and chunks 2 and 3 have none
    /// below 1279 operations.
    ///
    /// A child of an unapplied parent, whose own parent (the grandparent) applies and is dropped
    /// before the child merkleizes, evicts and replaces applied updates, updates of both ancestors,
    /// and its own writes, and stops at its last write. It decides every update active after its
    /// writes up to that stop, in location order, and makes the same operations, floor, and root as
    /// a twin merkleized over both unapplied ancestors. Applying it grafts every complete chunk.
    /// After sync, prune to the sync boundary, and reopen, the root survives, the activity bitmap
    /// marks exactly the model's active updates, active keys prove their values against the
    /// canonical root, and evicted keys are absent.
    macro_rules! policy_prune_test {
        ($name:ident, $db:ty, $family:ty, $pending:literal, $pruned:literal) => {
            #[test_traced("WARN")]
            fn $name() {
                deterministic::Runner::default().start(|context| async move {
                    let ctx = context.child("db");
                    let partition = stringify!($name);
                    let mut db: $db = <$db>::init(
                        ctx.child("storage"),
                        fixed_config::<OneCap>(partition),
                        None,
                    )
                    .await
                    .unwrap();

                    // Seed eight policy keys and 120 fillers at 1..129, then rewrite at most ten
                    // fillers per batch with a held floor until the log ends at 760, 8 locations
                    // short of the third chunk's end.
                    let keys: Vec<Digest> = (0..8).map(key).collect();
                    let created = [key(8), key(9)];
                    let fillers: Vec<Digest> = (100..220).map(key).collect();
                    let start = 3 * CHUNK_BITS - 8;
                    let mut values = BTreeMap::new();
                    let mut round = 0;
                    while *db.bounds().end < start {
                        let writes: Vec<Digest> = if round == 0 {
                            keys.iter().chain(&fillers).copied().collect()
                        } else {
                            fillers[..(start - *db.bounds().end - 1).min(10) as usize].to_vec()
                        };
                        let batch = writes
                            .iter()
                            .fold(db.new_batch(), |batch, key| {
                                batch.write(*key, Some(val(round)))
                            })
                            .merkleize_with(&db, &mut Hold)
                            .await
                            .unwrap();
                        db = db.apply_batch(batch).await.unwrap();
                        for key in writes {
                            values.insert(key, val(round));
                        }
                        round += 1;
                    }
                    assert_eq!(*db.bounds().end, start);

                    // An unapplied grandparent rewrites two policy keys and six fillers at 760..768
                    // and commits at 768. An unapplied parent rewrites two more policy keys.
                    let grand_writes: Vec<_> = [keys[1], keys[2]]
                        .iter()
                        .chain(&fillers[10..16])
                        .zip(1000..)
                        .map(|(key, i)| (*key, val(i)))
                        .collect();
                    let parent_writes = [(keys[3], val(2003)), (keys[7], val(2007))];
                    let grandparent = grand_writes
                        .iter()
                        .fold(db.new_batch(), |batch, (key, value)| {
                            batch.write(*key, Some(*value))
                        })
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    let parent = parent_writes
                        .iter()
                        .fold(grandparent.new_batch::<Sha256>(), |batch, (key, value)| {
                            batch.write(*key, Some(*value))
                        })
                        .merkleize_with(&db, &mut Hold)
                        .await
                        .unwrap();
                    values.extend(grand_writes.iter().copied());
                    values.extend(parent_writes);

                    // The child rewrites three policy keys and creates two. Each of its three
                    // twins is created while both ancestors are unapplied.
                    let child_writes = [
                        (keys[4], val(3004)),
                        (keys[5], val(3005)),
                        (keys[6], val(3006)),
                        (created[0], val(3008)),
                        (created[1], val(3009)),
                    ];
                    values.extend(child_writes);
                    let [held, pending, child] = [(); 3].map(|_| {
                        child_writes
                            .iter()
                            .fold(parent.new_batch::<Sha256>(), |batch, (key, value)| {
                                batch.write(*key, Some(*value))
                            })
                    });

                    // A held twin locates the child's writes and the updates active after them.
                    let mut live = db.live().await;
                    for batch in [&grandparent, &parent] {
                        let (start, ops) = batch.operations();
                        replay(&mut live, start, &ops);
                    }
                    let held = held.merkleize_with(&db, &mut Hold).await.unwrap();
                    let (child_start, ops) = held.operations();
                    let mut written = live.clone();
                    replay(&mut written, child_start, &ops);
                    drop(held);

                    // The policy evicts the seeded update of the first policy key and the
                    // ancestors' updates of the third and fourth, and replaces the ancestors'
                    // updates of the second and eighth. Of the child's writes, in location order,
                    // it evicts the first and third, replaces the second, keeps the fourth, and
                    // stops at the fifth.
                    let mut own: Vec<_> = child_writes
                        .iter()
                        .map(|(key, _)| (written[key], *key))
                        .collect();
                    own.sort();
                    let (stopped, stop) = own[4];
                    let choices: BTreeMap<Digest, Choice> = [
                        (keys[0], Choice::Evict),
                        (keys[2], Choice::Evict),
                        (keys[3], Choice::Evict),
                        (keys[1], Choice::Replace(val(4001))),
                        (keys[7], Choice::Replace(val(4007))),
                        (own[0].1, Choice::Evict),
                        (own[1].1, Choice::Replace(val(4100))),
                        (own[2].1, Choice::Evict),
                        (stop, Choice::Stop),
                    ]
                    .into_iter()
                    .collect();
                    for key in [keys[0], keys[1], keys[2], keys[3], keys[7]] {
                        assert!(written[&key] < child_start, "the child rewrites {key}");
                    }
                    let choose = |key: &Digest| choices.get(key).copied().unwrap_or(Choice::Keep);

                    // The walk decides every update active after the writes, up to the stop, and
                    // leaves the floor at the stopped write.
                    let mut expected: Vec<_> = written
                        .iter()
                        .filter(|(_, loc)| **loc <= stopped)
                        .map(|(key, loc)| (*loc, *key, values[key]))
                        .collect();
                    expected.sort();
                    let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                    let pending = pending.merkleize_with(&db, &mut policy).await.unwrap();
                    assert_eq!(policy.visited, expected);
                    assert_eq!(pending.bounds().inactivity_floor, stopped);

                    // The grandparent applies and is dropped. It completes the third chunk, which
                    // MMB cannot graft yet.
                    let ungrafted = |db: &$db| {
                        let complete = db.bitmap().complete_chunks() as u64;
                        let graftable = grafting::graftable_chunks::<$family>(
                            *db.bounds().end,
                            grafting::height::<32>(),
                        );
                        complete - graftable.min(complete)
                    };
                    let freed = Arc::downgrade(&grandparent.inner);
                    let db = db.apply_batch(grandparent).await.unwrap();
                    assert!(freed.upgrade().is_none());
                    assert_eq!(*db.bounds().end, 3 * CHUNK_BITS + 1);
                    assert_eq!(ungrafted(&db), $pending);

                    // The child merkleized over the applied grandparent matches the twin merkleized
                    // over both unapplied ancestors.
                    let mut policy = Script::new(usize::MAX, u64::MAX, choose);
                    let child = child.merkleize_with(&db, &mut policy).await.unwrap();
                    assert_eq!(policy.visited, expected);
                    assert_eq!(child.operations(), pending.operations());
                    assert_eq!(child.bounds().inactivity_floor, stopped);
                    let root = child.root();
                    assert_eq!(pending.root(), root);
                    drop(pending);

                    // The model applies the decisions to the written values.
                    let mut model = values.clone();
                    let mut evicted = Vec::new();
                    for (key, choice) in &choices {
                        match choice {
                            Choice::Evict => {
                                model.remove(key);
                                evicted.push(*key);
                            }
                            Choice::Replace(value) => {
                                model.insert(*key, *value);
                            }
                            Choice::Keep | Choice::Stop => {}
                        }
                    }
                    let (start, ops) = child.operations();
                    replay(&mut live, start, &ops);
                    assert!(live.keys().eq(model.keys()));

                    // Applying the child with its parent still unapplied grafts every complete
                    // chunk, and the state matches the model.
                    let db = db.apply_batch(child).await.unwrap();
                    drop(parent);
                    assert_eq!(db.root(), root);
                    assert_eq!(db.inactivity_floor(), stopped);
                    assert_eq!(db.bitmap().complete_chunks(), 3);
                    assert_eq!(ungrafted(&db), 0);
                    assert_eq!(db.live().await, live);
                    assert_bits(db.bitmap(), &live);
                    db.assert_exact().await;
                    db.assert_proves(&model, &evicted).await;

                    // Sync and prune whole chunks without changing the root or the state.
                    let db = db.sync().await.unwrap();
                    let boundary = db.sync_boundary();
                    assert_eq!(*boundary, $pruned * CHUNK_BITS);
                    let db = db.prune(boundary).await.unwrap();
                    assert_eq!(db.pruned_bits(), *boundary);
                    assert!(*db.bounds().start > 0 && db.bounds().start <= boundary);
                    assert_eq!(db.root(), root);
                    assert_eq!(db.live().await, live);
                    assert_bits(db.bitmap(), &live);
                    db.assert_exact().await;
                    db.assert_proves(&model, &evicted).await;

                    // The pruned state survives reopen.
                    let bounds = db.bounds();
                    drop(db);
                    let db: $db =
                        <$db>::init(ctx.child("reopen"), fixed_config::<OneCap>(partition), None)
                            .await
                            .unwrap();
                    assert_eq!(db.root(), root);
                    assert_eq!(db.bounds(), bounds);
                    assert_eq!(db.inactivity_floor(), stopped);
                    assert_eq!(db.pruned_bits(), *boundary);
                    assert_eq!(db.live().await, live);
                    assert_bits(db.bitmap(), &live);
                    db.assert_exact().await;
                    db.assert_proves(&model, &evicted).await;
                    db.destroy().await.unwrap();
                });
            }
        };
    }

    policy_prune_test!(
        test_current_unordered_policy_prune,
        UnorderedFixedDb,
        mmr::Family,
        0,
        3
    );
    policy_prune_test!(
        test_current_ordered_policy_prune,
        OrderedFixedDb,
        mmr::Family,
        0,
        3
    );
    policy_prune_test!(
        test_current_unordered_mmb_policy_prune,
        UnorderedFixedMmbDb,
        mmb::Family,
        1,
        2
    );
    policy_prune_test!(
        test_current_ordered_mmb_policy_prune,
        OrderedFixedMmbDb,
        mmb::Family,
        1,
        2
    );

    /// Over the same history and an unapplied parent that supersedes applied updates, `any` and
    /// `current` decide the same updates, reach the same floors, and merkleize the same operations.
    /// This holds for policies that keep, evict, replace, stop, or mix those choices, under
    /// unbounded limits and under entry, skip, combined, and zero-entry limits.
    async fn assert_policy_matches_any<M, A, C>(mut any: A, mut current: C)
    where
        M: merkle::Graftable,
        A: Inspect<M>,
        C: Inspect<M, Update = A::Update>,
        Operation<M, A::Update>: PartialEq + core::fmt::Debug,
    {
        // Apply the same held-floor history to both databases.
        let seed: Vec<_> = (0..24).map(|i| (key(i), Some(val(i)))).collect();
        let churn: Vec<_> = (0..24)
            .step_by(4)
            .map(|i| (key(i), Some(val(i + 100))))
            .collect();
        for writes in [&seed, &churn] {
            any = hold(any, writes).await;
            current = hold(current, writes).await;
        }

        // Each database's unapplied parent supersedes a third of its applied updates.
        let parent: Vec<_> = (1..24)
            .step_by(3)
            .map(|i| (key(i), Some(val(i + 200))))
            .collect();
        let any_parent = hold_batch(&any, any.new_batch(), &parent).await;
        let current_parent = hold_batch(&current, current.new_batch(), &parent).await;

        // The stopping policy keeps every update before key 5's, which the parent leaves in
        // place, and the mixed policy chooses by the key's first byte.
        let stop = key(5);
        let choose = |action: usize| {
            move |k: &Digest| match action {
                0 => Choice::Keep,
                1 => Choice::Evict,
                2 => Choice::Replace(val(1000)),
                3 if *k == stop => Choice::Stop,
                3 => Choice::Keep,
                _ => match k.as_ref()[0] % 3 {
                    0 => Choice::Keep,
                    1 => Choice::Evict,
                    _ => Choice::Replace(val(1001)),
                },
            }
        };
        for (entries, skips) in [
            (usize::MAX, u64::MAX),
            (5, u64::MAX),
            (usize::MAX, 6),
            (3, 2),
            (0, 4),
        ] {
            for action in 0..5 {
                let label = format!("action={action} entries={entries} skips={skips}");
                let mut any_policy = Script::new(entries, skips, choose(action));
                let any_batch = A::child(&any_parent)
                    .merkleize_with(&any, &mut any_policy)
                    .await
                    .unwrap();
                let mut current_policy = Script::new(entries, skips, choose(action));
                let current_batch = C::child(&current_parent)
                    .merkleize_with(&current, &mut current_policy)
                    .await
                    .unwrap();
                assert_eq!(any_policy.visited, current_policy.visited, "{label}");
                assert_eq!(
                    A::span(&any_batch).inactivity_floor,
                    C::span(&current_batch).inactivity_floor,
                    "{label}"
                );
                assert_eq!(A::ops(&any_batch), C::ops(&current_batch), "{label}");

                // Without limits, the stopping policy stops at key 5 and the mixed policy makes
                // every choice.
                if (entries, skips) == (usize::MAX, u64::MAX) {
                    let keys: Vec<_> = any_policy.visited.iter().map(|(_, k, _)| *k).collect();
                    match action {
                        3 => assert_eq!(keys.last(), Some(&stop)),
                        4 => assert!((0..3).all(|r| keys.iter().any(|k| k.as_ref()[0] % 3 == r))),
                        _ => assert_eq!(keys.len(), 24),
                    }
                }
            }
        }

        drop((any_parent, current_parent));
        any.destroy().await.unwrap();
        current.destroy().await.unwrap();
    }

    /// [`assert_policy_matches_any`] on unordered and ordered databases.
    #[test_traced("INFO")]
    fn test_current_policy_matches_any() {
        type UnorderedAny = crate::qmdb::any::unordered::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            Digest,
            Sha256,
            OneCap,
            Sequential,
        >;
        type OrderedAny = crate::qmdb::any::ordered::fixed::Db<
            mmr::Family,
            Context,
            Digest,
            Digest,
            Sha256,
            OneCap,
            Sequential,
        >;

        deterministic::Runner::default().start(|context| async move {
            let any_config = |name: &str| crate::qmdb::any::test::fixed_db_config::<OneCap>(name);
            let any = UnorderedAny::init(
                context.child("unordered_any"),
                any_config("unordered-any"),
                None,
            )
            .await
            .unwrap();
            let current = UnorderedFixedDb::init(
                context.child("unordered_current"),
                fixed_config::<OneCap>("unordered-current"),
                None,
            )
            .await
            .unwrap();
            assert_policy_matches_any(any, current).await;

            let any = OrderedAny::init(
                context.child("ordered_any"),
                any_config("ordered-any"),
                None,
            )
            .await
            .unwrap();
            let current = OrderedFixedDb::init(
                context.child("ordered_current"),
                fixed_config::<OneCap>("ordered-current"),
                None,
            )
            .await
            .unwrap();
            assert_policy_matches_any(any, current).await;
        });
    }

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_policy_futures_are_send(
        unordered: &UnorderedFixedDb,
        ordered: &OrderedFixedDb,
        key: Digest,
    ) {
        let mut policy = Bounded {
            entries: 1,
            skips: 1,
        };
        is_send(unordered.new_batch().merkleize(unordered));
        is_send(ordered.new_batch().merkleize(ordered));
        is_send(unordered.new_batch().merkleize_with(unordered, &mut policy));
        is_send(ordered.new_batch().merkleize_with(ordered, &mut policy));
        is_send(async move {
            let (staged, _) = unordered.new_batch().stage(&[&key], unordered).await?;
            staged.merkleize(Vec::new(), Vec::new(), unordered).await
        });
        is_send(async move {
            let (staged, _) = ordered.new_batch().stage(&[&key], ordered).await?;
            staged.merkleize(Vec::new(), Vec::new(), ordered).await
        });
        is_send(async move {
            let (staged, _) = unordered.new_batch().stage(&[&key], unordered).await?;
            staged
                .merkleize_with(Vec::new(), Vec::new(), unordered, &mut policy)
                .await
        });
        is_send(async move {
            let (staged, _) = ordered.new_batch().stage(&[&key], ordered).await?;
            staged
                .merkleize_with(Vec::new(), Vec::new(), ordered, &mut policy)
                .await
        });
    }

    impl<F, C, I, U, const N: usize, S> Inspect<F> for db::Db<F, Context, C, I, Sha256, U, N, S>
    where
        F: merkle::Graftable,
        C: Mutable<Item = Operation<F, U>>,
        I: UnorderedIndex<Value = Location<F>> + 'static,
        U: Update<Key = Digest, Value = Digest>,
        S: Strategy,
        Operation<F, U>: Codec,
        Self: DbAny<
                Family = F,
                Key = Digest,
                Value = Digest,
                Digest = Digest,
                Merkleized = Arc<batch::MerkleizedBatch<F, Digest, U, N, S>>,
                Batch = batch::UnmerkleizedBatch<F, Sha256, U, N, S>,
            >,
    {
        type Update = U;

        async fn assert_exact(&self) {
            assert_exact(&self.any).await;
        }

        async fn live(&self) -> BTreeMap<Digest, Location<F>> {
            live(&self.any).await
        }

        fn child(batch: &Self::Merkleized) -> Self::Batch {
            batch.new_batch::<Sha256>()
        }

        fn span(batch: &Self::Merkleized) -> &Bounds<F, Digest> {
            batch.bounds()
        }

        fn ops(batch: &Self::Merkleized) -> (Location<F>, Arc<Vec<Operation<F, U>>>) {
            batch.operations()
        }

        async fn read(&self, batch: &Self::Merkleized, key: &Digest) -> Option<Digest> {
            batch.get(key, self).await.unwrap()
        }
    }

    impl<F, C, I, V, const N: usize, S> Links<F>
        for db::Db<F, Context, C, I, Sha256, update::Ordered<Digest, V>, N, S>
    where
        F: merkle::Graftable,
        C: Mutable<Item = Operation<F, update::Ordered<Digest, V>>>,
        I: OrderedIndex<Value = Location<F>> + 'static,
        V: ValueEncoding<Value = Digest>,
        S: Strategy,
        Operation<F, update::Ordered<Digest, V>>: Codec,
        Self: Inspect<F>,
    {
        async fn assert_link(&self, key: Digest, value: Digest, next: Digest) {
            assert_eq!(self.get(&key).await.unwrap(), Some(value), "{key} diverged");
            let (proof, proved_value) = self.key_value_proof(&key).await.unwrap();
            assert_eq!(proved_value, value, "{key} diverged");
            assert_eq!(proof.next_key, next, "{key} links to the wrong key");
            assert!(
                proof.verify::<Sha256, V>(key, value, &self.root()),
                "{key} fails to prove its link",
            );
        }

        async fn assert_absent(&self, key: Digest) {
            assert_eq!(self.get(&key).await.unwrap(), None, "{key} is live");
            let proof = self.exclusion_proof(&key).await.unwrap();
            assert!(
                proof.verify::<Sha256>(&key, &self.root()),
                "{key} fails to prove its exclusion",
            );
        }
    }

    impl<F, C, I, V, const N: usize, S> Neighbors<F>
        for db::Db<F, Context, C, I, Sha256, update::Ordered<Digest, V>, N, S>
    where
        F: merkle::Graftable,
        C: Mutable<Item = Operation<F, update::Ordered<Digest, V>>>,
        I: OrderedIndex<Value = Location<F>> + 'static,
        V: ValueEncoding<Value = Digest>,
        S: Strategy,
        Operation<F, update::Ordered<Digest, V>>: Codec,
        Self: Links<F>
            + DbAny<
                Family = F,
                Merkleized = Arc<
                    batch::MerkleizedBatch<F, Digest, update::Ordered<Digest, V>, N, S>,
                >,
            >,
    {
        async fn neighbors(
            &self,
            batch: Option<&Self::Merkleized>,
            key: &Digest,
        ) -> (Option<Digest>, Option<Digest>) {
            match batch {
                Some(batch) => (
                    batch.get_next_key(key, self).await.unwrap(),
                    batch.get_prev_key(key, self).await.unwrap(),
                ),
                None => (
                    self.get_next_key(key).await.unwrap(),
                    self.get_prev_key(key).await.unwrap(),
                ),
            }
        }
    }

    /// Open a current database in `partition` with `context` and return it with a function that
    /// reopens it.
    async fn current_db<C, F, Fut>(
        context: Context,
        open_db: F,
        partition: &'static str,
    ) -> (
        C,
        impl Fn(Context) -> Pin<Box<dyn Future<Output = C> + Send>> + Clone,
    )
    where
        F: Fn(Context, String) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = C> + Send + 'static,
    {
        let db = open_db(context, partition.into()).await;
        let reopen = move |ctx: Context| -> Pin<Box<dyn Future<Output = C> + Send>> {
            Box::pin(open_db(ctx, partition.into()))
        };
        (db, reopen)
    }

    /// Define `$name` to run the Any test `$any` on a current database bounded by `$bound`
    /// and opened in `$partition`, for each variant `$variants` selects. With `reopen`, the
    /// test also receives a function that reopens the database.
    macro_rules! current_test {
        ($variants:ident, $name:ident, $any:ident, $partition:literal, $bound:ident) => {
            current_test!(@define $variants, $name, $partition, $bound, |context, db, _| {
                $any(context, db, val)
            });
        };
        ($variants:ident, $name:ident, $any:ident, $partition:literal, $bound:ident, reopen) => {
            current_test!(@define $variants, $name, $partition, $bound, |context, db, reopen| {
                $any(context, db, reopen, val)
            });
        };
        (@define $variants:ident, $name:ident, $partition:literal, $bound:ident, $run:expr) => {
            async fn $name<M, C, F, Fut>(context: Context, open_db: F)
            where
                M: merkle::Graftable,
                C: $bound<M>,
                C::Merkleized: Clone,
                Operation<M, C::Update>: Codec,
                F: Fn(Context, String) -> Fut + Clone + Send + 'static,
                Fut: Future<Output = C> + Send + 'static,
            {
                let (db, reopen) = current_db(context.child("db"), open_db, $partition).await;
                ($run)(context, db, reopen).await;
            }

            $variants!($name, "WARN");
        };
    }

    // Each Any test also runs on every current variant, whose walks draw candidates from the
    // speculative bitmap.
    current_test!(
        test_for_all_variants,
        test_current_activity_depths,
        test_any_activity_depths,
        "activity",
        Inspect,
        reopen
    );
    current_test!(
        test_for_all_variants,
        test_current_proportional_bound,
        test_any_proportional_bound,
        "bound",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_matches_proportional,
        test_any_policy_matches_proportional,
        "proportional",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_decisions_match_writes,
        test_any_policy_decisions_match_writes,
        "decisions",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_limits_after_colliding_writes,
        test_any_policy_limits_after_colliding_writes,
        "colliding",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_hold,
        test_any_policy_hold,
        "hold",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_limits_with_writes,
        test_any_policy_limits_with_writes,
        "writes",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_proportional_one_batch,
        test_any_proportional_one_batch,
        "one-batch",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_own_writes,
        test_any_policy_own_writes,
        "own",
        Inspect,
        reopen
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_evicts_parent_created_key,
        test_any_policy_evicts_parent_created_key,
        "parent-created",
        Changes,
        reopen
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_ancestor_twins,
        test_any_policy_ancestor_twins,
        "twins",
        Inspect
    );
    current_test!(
        test_for_all_variants,
        test_current_policy_keep_evict_and_recover,
        test_any_policy_keep_evict_and_recover,
        "recover",
        Inspect,
        reopen
    );

    // On a current database, the ordered tests also prove each link and each evicted key's
    // exclusion.
    current_test!(
        test_for_ordered_variants,
        test_current_ordered_policy_eviction_matrix,
        test_any_ordered_policy_eviction_matrix,
        "matrix",
        Neighbors,
        reopen
    );
    current_test!(
        test_for_ordered_variants,
        test_current_ordered_policy_repair_across_ancestors,
        test_any_ordered_policy_repair_across_ancestors,
        "repair",
        Neighbors,
        reopen
    );
}
