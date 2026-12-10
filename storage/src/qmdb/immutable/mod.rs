//! An authenticated database that only supports adding new keyed values (no updates or
//! deletions).
//!
//! Two variants are available based on value encoding:
//! - [fixed]: For fixed-size values.
//! - [variable]: For variable-size values.
//!
//! # Inactivity floor
//!
//! Each commit carries an inactivity floor: a location before which the application
//! declares operations are no longer needed. The floor is embedded in the operation
//! log and included in the Merkle root, so all replicas processing the same operations
//! arrive at the same floor.
//!
//! - **Key lookups**: [`Db::get`] and [`Db::get_many`] return only values set at or above the floor.
//! - **Pruning**: [`Db::prune`] only allows pruning up to the floor.
//! - **Reconstruction**: on restart or sync, the index is rebuilt from the floor
//!   onward. Keys set before the floor are not loaded into memory.
//!
//! At the same commitment, key lookups give the same results on live, pruned, reopened, and
//! synced databases. A retired key must not be set again.
//!
//! The floor must be monotonically non-decreasing across commits and must not exceed
//! the batch's commit location. New batches inherit the database or parent batch's floor. Use
//! [`with_inactivity_floor`](batch::UnmerkleizedBatch::with_inactivity_floor) to advance it.
//!
//! # Examples
//!
//! ```ignore
//! // Simple mode: apply a batch, then durably commit it.
//! let merkleized = db.new_batch()
//!     .set(key, value)
//!     .merkleize(&db).await.unwrap();
//! let db = db.apply_batch(merkleized).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Several batches can be built on one parent before any is applied.
//! let parent = db.new_batch()
//!     .set(key_a, value_a)
//!     .merkleize(&db).await.unwrap();
//!
//! let child_a = parent.new_batch::<Sha256>()
//!     .set(key_b, value_b)
//!     .merkleize(&db).await.unwrap();
//!
//! let child_b = parent.new_batch::<Sha256>()
//!     .set(key_c, value_c)
//!     .merkleize(&db).await.unwrap();
//!
//! let db = db.apply_batch(child_a).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Apply a parent batch, commit, then build a child batch from the newly
//! // published state and apply it.
//! let parent = db.new_batch()
//!     .set(key_a, value_a)
//!     .merkleize(&db).await.unwrap();
//! let db = db.apply_batch(parent).await?.commit().await?;
//!
//! let child = db.new_batch()
//!     .set(key_b, value_b)
//!     .merkleize(&db).await.unwrap();
//! let db = db.apply_batch(child).await?.commit().await?;
//! ```
//!
//! ```ignore
//! // Advance the inactivity floor, retiring every operation before `floor`.
//! let merkleized = db.new_batch()
//!     .set(key, value)
//!     .with_inactivity_floor(floor)
//!     .merkleize(&db).await.unwrap();
//! let db = db.apply_batch(merkleized).await?.commit().await?;
//! ```

use crate::{
    journal::authenticated::Config as MerkleConfig,
    merkle::Family,
    qmdb::{
        operation::{Committable as _, Key},
        single_operation_root,
        value::ValueEncoding,
    },
    translator::Translator,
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
pub use operation::{COMMIT_CONTEXT, Operation, SET_CONTEXT};

/// Compute the authenticated root of a newly initialized database without opening storage.
///
/// The initial commit never carries metadata, so this root always represents `Commit(None, 0)`.
pub fn initial_root<F, K, V, H>() -> H::Digest
where
    F: Family,
    K: Key,
    V: ValueEncoding,
    H: Hasher,
    Operation<F, K, V>: EncodeShared,
{
    single_operation_root::<F, H>(&Operation::<F, K, V>::initial_commit())
}

/// Configuration for a [Db].
#[derive(Clone)]
pub struct Config<T: Translator, J, S: Strategy> {
    /// Configuration for the Merkle structure backing the authenticated journal.
    pub merkle: MerkleConfig<S>,

    /// Configuration for the operations log journal.
    pub log: J,

    /// The translator used by the compressed index.
    pub translator: T,

    /// Size (in bytes) of the read buffer used to replay the log during init.
    pub init_buffer: NonZeroUsize,

    /// Tasks that initialization spawns to scan the log at once, beside the calling task's index
    /// build. With 1, initialization spawns nothing, and the calling task scans the log while the
    /// strategy hashes it.
    pub init_concurrency: NonZeroUsize,
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        journal::contiguous::Mutable,
        merkle::{Family, Location},
        qmdb::Error,
        translator::TwoCap,
    };
    use commonware_codec::EncodeShared;
    use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
    use commonware_macros::boxed;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Supervisor as _, deterministic};
    use core::{future::Future, pin::Pin};
    use std::sync::Arc;

    type TestDb<F, V, C> = Db<F, deterministic::Context, Digest, V, C, Sha256, TwoCap, Sequential>;

    async fn commit_sets<F: Family, V, C>(
        db: TestDb<F, V, C>,
        sets: impl IntoIterator<Item = (Digest, V::Value)>,
        metadata: Option<V::Value>,
    ) -> TestDb<F, V, C>
    where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let floor = db.inactivity_floor();
        commit_sets_with_floor(db, sets, metadata, floor).await
    }

    async fn commit_sets_with_floor<F: Family, V, C>(
        db: TestDb<F, V, C>,
        sets: impl IntoIterator<Item = (Digest, V::Value)>,
        metadata: Option<V::Value>,
        floor: Location<F>,
    ) -> TestDb<F, V, C>
    where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let mut batch = db.new_batch();
        for (key, value) in sets {
            batch = batch.set(key, value);
        }
        let batch = batch.with_metadata(metadata).with_inactivity_floor(floor);
        let merkleized = batch.merkleize(&db).await.unwrap();
        let expected_end = merkleized.bounds().tip.size;
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.bounds().end, expected_end);
        db.commit().await.unwrap()
    }

    /// What happens to the oldest batch of a chain before its leaf is merkleized.
    #[derive(Clone, Copy)]
    enum Oldest {
        /// It stays unapplied and held.
        Pending,
        /// It is applied and kept only as a detached clone, so the leaf retains its operations,
        /// but they end at the database's size and reads skip them.
        Detached,
        /// It is applied and still held, so reads still consult its operations.
        Applied,
    }

    /// Reads through the leaf of each chain shape find each key in the newest retained chunk that
    /// sets it. A leaf that raises the floor into the middle of the chain hides exactly the keys
    /// set below the floor.
    #[boxed]
    pub(crate) async fn run_retained_operations_serve_reads<F: Family, V, C>(
        context: deterministic::Context,
        open_db: impl Fn(
            deterministic::Context,
        ) -> Pin<Box<dyn Future<Output = TestDb<F, V, C>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let key = |i: u8| Sha256::hash(&[&[b'k', i]]);
        let value = |batch: u8, i: u8| Sha256::hash(&[&[b'v', batch, i]]);
        let keys: Vec<_> = (0..15).map(key).collect();

        // The keys each batch of the chain sets. The counts differ, so a chunk whose first
        // location is computed from the wrong lengths puts a key on the wrong side of a raised
        // floor. The third batch sets nothing, the last batch is the leaf the reads go through,
        // and key 14 is never set.
        let batches: [&[u8]; 6] = [
            &[1, 2, 3, 4, 5],
            &[6, 7],
            &[],
            &[8, 9, 10],
            &[11],
            &[12, 13],
        ];

        // The location of each key's set, from the operations of the batch that set it.
        let record = |locations: &mut Vec<Option<u64>>,
                      start: Location<F>,
                      ops: &[Operation<F, Digest, V>]| {
            for (offset, op) in ops.iter().enumerate() {
                if let Operation::Set(k, _) = op {
                    let i = keys.iter().position(|candidate| candidate == k).unwrap();
                    locations[i] = Some(*start + offset as u64);
                }
            }
        };

        // A floored leaf raises the floor to the second operation of the fourth batch, so that
        // batch's first set falls below it and its other sets do not.
        for (name, view, oldest, cloned, floored) in [
            ("direct", false, Oldest::Pending, false, false),
            ("direct_detached", false, Oldest::Detached, false, false),
            ("direct_applied", false, Oldest::Applied, false, false),
            ("direct_cloned", false, Oldest::Pending, true, false),
            ("direct_floored", false, Oldest::Pending, false, true),
            ("view", true, Oldest::Pending, false, false),
            ("view_detached", true, Oldest::Detached, false, false),
            ("view_applied", true, Oldest::Applied, false, false),
            ("view_detached_floored", true, Oldest::Detached, false, true),
        ] {
            let mut db = open_db(context.child(name)).await;

            // Seed the database with a key the chain never sets.
            let mut expected = vec![None; keys.len()];
            let mut locations = vec![None; keys.len()];
            expected[0] = Some(value(0, 0));
            let seed = db
                .new_batch()
                .set(key(0), value(0, 0))
                .merkleize(&db)
                .await
                .unwrap();
            let (start, ops) = seed.operations();
            record(&mut locations, start, &ops);
            db = db.apply_batch(seed).await.unwrap();

            let mut held = Vec::new();
            if view {
                held.push(db.to_batch());
            }
            let mut detached = None;
            let mut floor = None;
            for (n, sets) in (1u8..).zip(batches) {
                // Before the leaf is built, apply the oldest batch as `oldest` says.
                if usize::from(n) == batches.len() {
                    match oldest {
                        Oldest::Pending => {}
                        Oldest::Detached => {
                            let first = held.remove(usize::from(view));
                            db = db.apply_batch(Arc::clone(&first)).await.unwrap();
                            detached = Some(Arc::new((*first).clone()));
                        }
                        Oldest::Applied => {
                            let first = Arc::clone(&held[usize::from(view)]);
                            db = db.apply_batch(first).await.unwrap();
                        }
                    }
                }
                let batch = held
                    .last()
                    .map_or_else(|| db.new_batch(), |parent| parent.new_batch::<Sha256>());
                let batch = sets.iter().fold(batch, |batch, &i| {
                    expected[usize::from(i)] = Some(value(n, i));
                    batch.set(key(i), value(n, i))
                });
                let batch = match floor {
                    Some(floor) if usize::from(n) == batches.len() => {
                        batch.with_inactivity_floor(Location::new(floor))
                    }
                    _ => batch,
                };
                let batch = batch.merkleize(&db).await.unwrap();
                let (start, ops) = batch.operations();
                record(&mut locations, start, &ops);
                if floored && n == 4 {
                    floor = Some(*start + 1);
                }

                // A clone replaces the fourth batch, so the fifth is built on the clone. The clone
                // shares the original's operations and keeps its link to the third batch.
                if cloned && n == 4 {
                    held.push(Arc::new((*batch).clone()));
                } else {
                    held.push(batch);
                }
            }
            let leaf = held.pop().unwrap();

            // A raised floor hides every key set below it, the seeded key included.
            if let Some(floor) = floor {
                for (expected, location) in expected.iter_mut().zip(&locations) {
                    if location.is_some_and(|location| location < floor) {
                        *expected = None;
                    }
                }
                assert!(expected[..8].iter().all(Option::is_none));
                assert_eq!(expected[8..11].iter().flatten().count(), 2);
            }

            // The batch from `to_batch` has no operations chunk. The detached clone's
            // operations stay retained beyond `bounds.ancestors`.
            let ancestors = leaf.bounds.ancestors.len();
            let chunks = leaf.journal_batch.ancestor_items.len();
            match (view, oldest) {
                (false, Oldest::Pending | Oldest::Applied) => assert_eq!(chunks, ancestors),
                (true, Oldest::Pending | Oldest::Applied) => assert_eq!(chunks + 1, ancestors),
                (_, Oldest::Detached) => assert_eq!(chunks, ancestors + 1),
            }

            // Reads stay exact with every handle held, after the other handles are dropped, and
            // after the leaf is applied.
            for phase in 0..3 {
                if phase == 1 {
                    held.clear();
                    drop(detached.take());
                } else if phase == 2 {
                    db = db.apply_batch(Arc::clone(&leaf)).await.unwrap();
                }

                // While the handles are held, reads consult the leaf's own chunk and every
                // non-empty retained ancestor chunk, including an applied oldest batch's (and
                // excluding a detached clone). A raised floor also leaves out the chunks that end
                // at or below it, so only the leaf's, the fifth batch's and the fourth batch's
                // remain.
                if phase == 0 {
                    let expected_chunks = match (floored, view, oldest) {
                        (true, ..) => 3,
                        (false, true, Oldest::Pending | Oldest::Applied) => ancestors,
                        (false, ..) => ancestors + 1,
                    };
                    let (db_size, floor) = (db.bounds().end, leaf.bounds.inactivity_floor);
                    assert_eq!(leaf.read_chunks(db_size, floor).count(), expected_chunks);
                }
                let child = leaf.new_batch::<Sha256>();
                for (k, v) in keys.iter().zip(&expected) {
                    assert_eq!(leaf.get(k, &db).await.unwrap(), *v);
                    assert_eq!(child.get(k, &db).await.unwrap(), *v);
                }
                assert_eq!(leaf.get_many(&keys, &db).await.unwrap(), expected);
                assert_eq!(child.get_many(&keys, &db).await.unwrap(), expected);
            }

            // The applied chain leaves exactly the values the reads reported.
            for (k, v) in keys.iter().zip(&expected) {
                assert_eq!(db.get(k).await.unwrap(), *v);
            }
            db.destroy().await.unwrap();
        }
    }

    /// Opening an earlier commit rebuilds the index from that commit's floor, even when
    /// the database was previously opened at a later floor.
    #[boxed]
    pub(crate) async fn run_bounded_initialization_after_reopen_partial_floor_gap<F: Family, V, C>(
        context: deterministic::Context,
        open_db: impl Fn(
            deterministic::Context,
            Option<Location<F>>,
        )
            -> Pin<Box<dyn Future<Output = Result<TestDb<F, V, C>, Error<F>>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let db = open_db(context.child("first"), None).await.unwrap();

        let k1 = Sha256::fill(1u8);
        let v1 = Sha256::fill(11u8);

        // Commit A: 1 key, floor=0.
        let db = commit_sets(db, [(k1, v1)], None).await;
        let first_size = db.bounds().end;
        let first_root = db.root();

        // Commit B: 1 key, floor=first_size.
        let k2 = Sha256::fill(2u8);
        let v2 = Sha256::fill(12u8);
        let db = commit_sets_with_floor(db, [(k2, v2)], None, first_size).await;
        let second_size = db.bounds().end;

        // Commit C: 1 key, floor=second_size. This raises the floor
        // above commit B's keys, so reopen excludes both A and B keys.
        let k3 = Sha256::fill(3u8);
        let v3 = Sha256::fill(13u8);
        let db = commit_sets_with_floor(db, [(k3, v3)], None, second_size).await;
        db.sync().await.unwrap();

        // Reopen: index rebuilt from floor=second_size. Only k3 is in index.
        let db = open_db(context.child("second"), None).await.unwrap();
        assert_eq!(db.index.len(), 1);
        assert!(db.get(&k1).await.unwrap().is_none());
        assert!(db.get(&k2).await.unwrap().is_none());
        assert_eq!(db.get(&k3).await.unwrap(), Some(v3));

        // Commit B's index contains k2. Its floor excludes k1, and its end excludes k3.
        _ = db.sync().await.unwrap();
        let db = open_db(context.child("cap"), Some(second_size))
            .await
            .unwrap();
        assert_eq!(db.index.len(), 1);
        assert!(db.get(&k1).await.unwrap().is_none()); // below B's floor
        assert_eq!(db.get(&k2).await.unwrap(), Some(v2));
        assert!(db.get(&k3).await.unwrap().is_none()); // in suffix, removed

        // Open commit A and rebuild its index from floor zero.
        _ = db.sync().await.unwrap();
        let db = open_db(context.child("cap"), Some(first_size))
            .await
            .unwrap();
        assert_eq!(db.get(&k1).await.unwrap(), Some(v1));
        assert!(db.get(&k2).await.unwrap().is_none()); // above first_size, truncated
        assert_eq!(db.root(), first_root);
        assert_eq!(db.inactivity_floor(), Location::new(0));

        db.destroy().await.unwrap();
    }

    /// After committing with `floor = commit_loc` and pruning down to it, exactly one operation,
    /// the commit itself, is at or above the floor. This is the smallest nonempty such set the
    /// per-commit bound allows. The DB must remain fully usable:
    ///
    /// - `prune(commit_loc + 1)` is rejected (the floor is a hard ceiling).
    /// - `prune` does not affect the root (documented invariant).
    /// - Reopen reconstructs `inactivity_floor_loc` from the sole remaining commit op, and the
    ///   in-memory index is empty (all Sets were below the floor).
    /// - A follow-on batch applies cleanly on top from the floor-at-max state.
    #[boxed]
    pub(crate) async fn run_single_commit_live_set<F: Family, V, C>(
        context: deterministic::Context,
        open_db: impl Fn(
            deterministic::Context,
        ) -> Pin<Box<dyn Future<Output = TestDb<F, V, C>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let db = open_db(context.child("test")).await;

        // Initial commit is at loc 0. 3 sets + 1 commit -> commit lands at loc 4.
        // Declare floor = 4 (= commit_loc), the tight maximum.
        let metadata = Sha256::fill(42u8);
        let commit_loc = Location::<F>::new(4);
        let k1 = Sha256::fill(1u8);
        let k2 = Sha256::fill(2u8);
        let k3 = Sha256::fill(3u8);
        let v1 = Sha256::fill(11u8);
        let v2 = Sha256::fill(12u8);
        let v3 = Sha256::fill(13u8);
        let merkleized = db
            .new_batch()
            .set(k1, v1)
            .set(k2, v2)
            .set(k3, v3)
            .with_metadata(Some(metadata))
            .with_inactivity_floor(commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        let root_after_commit = db.root();

        // All three keys are in the in-memory index pre-prune, and the floor has already
        // retired them from reads.
        assert_eq!(db.index.len(), 3);
        assert_eq!(
            db.get_many(&[&k1, &k2, &k3]).await.unwrap(),
            vec![None, None, None]
        );

        // Prune at the floor, the maximum prune allowed.
        // Pruning is blob-aligned, so `bounds.start` may not physically advance all the way
        // to `commit_loc`. What matters semantically is that the floor authorizes pruning
        // of everything below the commit and that any further prune is rejected.
        let db = db.prune(commit_loc).await.unwrap();
        let bounds = db.bounds();
        assert!(
            bounds.start <= commit_loc,
            "prune must not advance bounds.start past the floor"
        );
        assert_eq!(bounds.end, commit_loc + 1);

        // State preserved across the prune; root unchanged; commit metadata still readable.
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        assert_eq!(db.root(), root_after_commit);
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata));

        // Persist, then verify pruning one past the floor is rejected, because the floor is
        // the hard ceiling.
        let db = db.sync().await.unwrap();
        let Err(err) = db.prune(commit_loc + 1).await else {
            panic!("expected prune to fail");
        };
        assert!(matches!(err, Error::PruneBeyondMinRequired(p, f)
                if *p == *commit_loc + 1 && *f == *commit_loc));

        // Reopening rebuilds the index from the inactivity floor. Only the commit
        // remains at or above that floor, so the rebuilt index contains no keys.
        let db = open_db(context.child("reopened")).await;
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        assert_eq!(db.root(), root_after_commit);

        // The commit op at `commit_loc` is the anchor that survived pruning. Its metadata
        // must come back through `get_metadata` after the index rebuild.
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata));

        // Keys set below the floor are excluded from the rebuilt index.
        assert!(db.get(&k1).await.unwrap().is_none());
        assert!(db.get(&k2).await.unwrap().is_none());
        assert!(db.get(&k3).await.unwrap().is_none());

        // A follow-on batch applies on top. Monotonicity requires the new floor to be at
        // least `commit_loc` (= 4). Advancing to the new tight max (= 6) exercises the
        // floor-at-max -> new-batch transition.
        let k4 = Sha256::fill(4u8);
        let v4 = Sha256::fill(14u8);
        let next_commit_loc = Location::<F>::new(6);
        let merkleized = db
            .new_batch()
            .set(k4, v4)
            .with_inactivity_floor(next_commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.bounds().end - 1, next_commit_loc);
        assert_eq!(db.inactivity_floor(), next_commit_loc);

        // The floor at the new commit retires the new key too, though it stays indexed until it
        // is pruned. Keys from the pre-prune batch remain excluded.
        assert_eq!(db.index.len(), 1);
        assert!(db.get(&k4).await.unwrap().is_none());
        assert!(db.get(&k1).await.unwrap().is_none());
        // Follow-on commit replaced the anchor: its metadata was `None`, so `get_metadata`
        // should no longer return the original metadata.
        assert_eq!(db.get_metadata().await.unwrap(), None);

        db.destroy().await.unwrap();
    }

    /// Two keys that collide under the translator are set in sequential applied batches. Pruning
    /// the first write retires only its location, and `get()` still serves the second key.
    ///
    /// `open_db_small_sections` must return a DB whose log has `items_per_section=1`
    /// so pruning is per-item.
    #[boxed]
    pub(crate) async fn run_prune_collision_bucket<F: Family, V, C>(
        context: deterministic::Context,
        open_db_small_sections: impl Fn(
            deterministic::Context,
        )
            -> Pin<Box<dyn Future<Output = TestDb<F, V, C>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let db = open_db_small_sections(context.child("db")).await;

        // Two keys sharing the first two bytes collide under TwoCap.
        let mut k1_bytes = [0u8; 32];
        let mut k2_bytes = [0u8; 32];
        k1_bytes[0] = 0xAA;
        k1_bytes[1] = 0xBB;
        k2_bytes[0] = 0xAA;
        k2_bytes[1] = 0xBB;
        k1_bytes[31] = 0x01;
        k2_bytes[31] = 0x02;
        let key1 = Digest::from(k1_bytes);
        let key2 = Digest::from(k2_bytes);
        let key3 = Sha256::fill(3u8);
        let v1 = Sha256::fill(1u8);
        let v2 = Sha256::fill(2u8);
        let v3 = Sha256::fill(3u8);

        // The log holds 0=initial commit, 1=Set(key1,v1), 2=Commit, 3-4=Set(key2,v2) and
        // Set(key3,v3), 5=Commit(floor=3). Floor=3 retires key1 and permits prune(2).
        let merkleized = db.new_batch().set(key1, v1).merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let merkleized = db
            .new_batch()
            .set(key2, v2)
            .set(key3, v3)
            .with_inactivity_floor(Location::new(3))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        // The floor retires key1 from reads, and it stays indexed until it is pruned.
        assert_eq!(db.get(&key1).await.unwrap(), None);
        assert_eq!(db.get(&key2).await.unwrap(), Some(v2));
        assert_eq!(db.index.len(), 3);

        // Prune past the first Set (loc 1). With items_per_section=1, pruning to loc 2 removes
        // the blob containing loc 1 and retires only that location from the index.
        let db = db.prune(Location::new(2)).await.unwrap();
        assert_eq!(db.bounds().start, Location::new(2));
        assert_eq!(db.index.len(), 2);
        assert_eq!(db.get(&key1).await.unwrap(), None);
        assert_eq!(db.get(&key2).await.unwrap(), Some(v2));
        assert_eq!(db.get(&key3).await.unwrap(), Some(v3));

        db.destroy().await.unwrap();
    }

    /// Every prune retires exactly the sets below the retained start from the index, and a set at
    /// the retained start survives. It is readable when it is at or above the floor.
    ///
    /// `open_db_small_sections` must return a DB whose log has `items_per_section=1`
    /// so pruning is per-item.
    #[boxed]
    pub(crate) async fn run_prune_retires_pruned_sets<F: Family, V, C>(
        context: deterministic::Context,
        open_db_small_sections: impl Fn(
            deterministic::Context,
        )
            -> Pin<Box<dyn Future<Output = TestDb<F, V, C>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let mut db = open_db_small_sections(context.child("db")).await;

        // The log holds 0=initial commit, then Set(key i) at 2i+1 and Commit at 2i+2.
        for i in 0..10u8 {
            let floor = db.bounds().end;
            let merkleized = db
                .new_batch()
                .set(Sha256::fill(i), Sha256::fill(i))
                .with_inactivity_floor(floor)
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        assert_eq!(db.bounds(), Location::new(0)..Location::new(21));
        assert_eq!(db.index.len(), 10);

        // Pruning to a commit retires the sets before it: one per two pruned operations.
        for loc in [2u64, 4, 6] {
            db = db.prune(Location::new(loc)).await.unwrap();
            assert_eq!(db.bounds().start, Location::new(loc));
            assert_eq!(db.index.len(), 10 - loc as usize / 2);
        }
        assert!(db.get(&Sha256::fill(0)).await.unwrap().is_none());

        // The set at 9 stays indexed at the pruning boundary, though it is below the floor.
        let key4 = Sha256::fill(4);
        db = db.prune(Location::new(9)).await.unwrap();
        assert_eq!(db.index.len(), 6);
        assert!(db.index.get(&key4).eq([9]));
        assert!(db.get(&key4).await.unwrap().is_none());

        // Pruning past it retires it from the index too.
        db = db.prune(Location::new(10)).await.unwrap();
        assert_eq!(db.index.len(), 5);
        assert!(db.index.get(&key4).next().is_none());

        // Pruning to the floor keeps the set there, which stays readable.
        assert_eq!(db.inactivity_floor(), Location::new(19));
        db = db.prune(Location::new(19)).await.unwrap();
        assert_eq!(db.bounds().start, Location::new(19));
        assert_eq!(db.index.len(), 1);
        assert!(db.get(&Sha256::fill(8)).await.unwrap().is_none());
        assert_eq!(
            db.get(&Sha256::fill(9)).await.unwrap(),
            Some(Sha256::fill(9))
        );

        db.destroy().await.unwrap();
    }

    /// Applying a batch over an applied ancestor and unapplied ones, including an empty one,
    /// inserts one index location per key, matching the index rebuilt on reopen.
    #[boxed]
    pub(crate) async fn run_partial_ancestor_commit<F: Family, V, C>(
        context: deterministic::Context,
        open_db: impl Fn(
            deterministic::Context,
        ) -> Pin<Box<dyn Future<Output = TestDb<F, V, C>> + Send>>,
    ) where
        V: ValueEncoding<Value = Digest>,
        C: Mutable<Item = Operation<F, Digest, V>>,
        C::Item: EncodeShared,
    {
        let db = open_db(context.child("db")).await;

        let key1 = Sha256::hash(&[&[1]]);
        let key2 = Sha256::hash(&[&[2]]);
        let key3 = Sha256::hash(&[&[3]]);
        let v1 = Sha256::fill(1u8);
        let v2 = Sha256::fill(2u8);
        let v3 = Sha256::fill(3u8);

        // Chain: DB <- A <- E <- B <- C, where E is empty.
        let a = db.new_batch().set(key1, v1).merkleize(&db).await.unwrap();
        let e = a.new_batch::<Sha256>().merkleize(&db).await.unwrap();
        let b = e
            .new_batch::<Sha256>()
            .set(key2, v2)
            .merkleize(&db)
            .await
            .unwrap();
        let c = b
            .new_batch::<Sha256>()
            .set(key3, v3)
            .merkleize(&db)
            .await
            .unwrap();

        let expected_root = c.root();

        // Apply only A, then apply C directly (E and B unapplied).
        let db = db.apply_batch(a).await.unwrap();
        let db = db.apply_batch(c).await.unwrap();

        assert_eq!(db.root(), expected_root);
        assert_eq!(db.get(&key1).await.unwrap(), Some(v1));
        assert_eq!(db.get(&key2).await.unwrap(), Some(v2));
        assert_eq!(db.get(&key3).await.unwrap(), Some(v3));

        // The index holds one location per key.
        let keys = [key1, key2, key3];
        let locations = |db: &TestDb<F, V, C>| {
            keys.iter()
                .map(|key| {
                    let mut locations: Vec<_> = db.index.get(key).collect();
                    locations.sort();
                    locations
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(db.index.len(), keys.len());
        let live = locations(&db);

        // Reopen: the rebuilt index holds the same locations.
        db.sync().await.unwrap();
        let db = open_db(context.child("reopen")).await;
        assert_eq!(db.index.len(), keys.len());
        assert_eq!(locations(&db), live);

        db.destroy().await.unwrap();
    }
}
