//! The keyless [Db] allows for append-only storage of data that can later be retrieved by its
//! location. Both fixed-size and variable-size values are supported via the [fixed] and [variable]
//! submodules.
//!
//! An unmerkleized batch reads using the inactivity floor it inherits from the database or its
//! parent batch. By default, its commit records that same floor. If you advance the floor with
//! [`with_inactivity_floor`](batch::UnmerkleizedBatch::with_inactivity_floor), the new floor
//! applies to reads from the merkleized batch. The database adopts it when you apply the batch.
//!
//! `get` and `get_many` reject locations below the applicable floor with
//! [`BelowInactivityFloor`](crate::qmdb::Error::BelowInactivityFloor), even before pruning.
//!
//! # Examples
//!
//! ```ignore
//! // Simple mode: apply a batch, then durably commit it.
//! let batch = db.new_batch().append(value);
//! let merkleized = batch.merkleize(&db).await?;
//! let db = db.apply_batch(merkleized).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Several batches can be built on one parent before any is applied.
//! let parent = db.new_batch().append(value_a);
//! let parent = parent.merkleize(&db).await?;
//!
//! let child_a = parent.new_batch();
//! let child_a = child_a.append(value_b);
//! let child_a = child_a.merkleize(&db).await?;
//!
//! let child_b = parent.new_batch();
//! let child_b = child_b.append(value_c);
//! let child_b = child_b.merkleize(&db).await?;
//!
//! let db = db.apply_batch(child_a).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Sequential commit: apply parent then child.
//! let parent = db.new_batch().append(value_a);
//! let parent_m = parent.merkleize(&db).await?;
//! let child = parent_m.new_batch().append(value_b);
//! let child_m = child.merkleize(&db).await?;
//!
//! let db = db.apply_batch(parent_m).await?;
//! let db = db.apply_batch(child_m).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Advance the inactivity floor, retiring every operation before `floor`.
//! let batch = db.new_batch().append(value).with_inactivity_floor(floor);
//! let merkleized = batch.merkleize(&db).await?;
//! let db = db.apply_batch(merkleized).await?.commit().await?;
//! ```

use crate::{
    journal::authenticated::Config as MerkleConfig,
    merkle::Family,
    qmdb::{operation::Committable as _, single_operation_root, value::ValueEncoding},
};
use commonware_codec::EncodeShared;
use commonware_cryptography::Hasher;
use commonware_parallel::Strategy;
use core::num::NonZeroUsize;

pub mod batch;
mod compact;
mod db;
pub mod fixed;
mod operation;
pub(crate) mod sync;
pub mod variable;
pub use compact::{
    Config as CompactConfig, Db as CompactDb, MerkleizedBatch as CompactMerkleizedBatch,
    UnmerkleizedBatch as CompactUnmerkleizedBatch,
};
pub use db::Db;
pub use operation::{APPEND_CONTEXT, COMMIT_CONTEXT, Operation};

/// Compute the authenticated root of a newly initialized database without opening storage.
///
/// The initial commit never carries metadata, so this root always represents `Commit(None, 0)`.
pub fn initial_root<F, V, H>() -> H::Digest
where
    F: Family,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, V>: EncodeShared,
{
    single_operation_root::<F, H>(&Operation::<F, V>::initial_commit())
}

/// Configuration for a [Db].
#[derive(Clone)]
pub struct Config<J, S: Strategy> {
    /// Configuration for the Merkle structure backing the authenticated journal.
    pub merkle: MerkleConfig<S>,

    /// Configuration for the operations log journal.
    pub log: J,

    /// Tasks that initialization spawns to scan the log at once. With 1, initialization spawns
    /// nothing, and the calling task scans the log while the strategy hashes it.
    pub init_concurrency: NonZeroUsize,
}
