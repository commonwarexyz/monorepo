//! An authenticated database that provides succinct proofs of _any_ value ever associated
//! with a key, maintains a next-key ordering for each active key, and allows values to have
//! variable sizes.
//!
//! _If the values you wish to store all have the same size, use [crate::qmdb::any::ordered::fixed]
//! instead for better performance._

use crate::{
    index::ordered::Index,
    journal::contiguous::variable::{Config as JournalConfig, Journal},
    merkle::Location,
    qmdb::{
        any::{self, ordered},
        value::VariableEncoding,
    },
};

pub type Update<K, V> = ordered::Update<K, VariableEncoding<V>>;
pub type Operation<F, K, V> = ordered::Operation<F, K, VariableEncoding<V>>;

/// A key-value QMDB based on an authenticated log of operations, supporting authentication of any
/// value ever associated with a key.
pub type Db<F, E, K, V, H, T, S> =
    super::Db<F, E, Journal<E, Operation<F, K, V>>, Index<T, Location<F>>, H, Update<K, V>, S>;

/// Configuration for a [Db].
pub type Config<T, C, S> = any::Config<T, JournalConfig<C>, S>;

/// Partitioned index variants that divide the key space into `2^(P*8)` partitions.
///
/// See [partitioned::Db] for the generic type, or use the convenience aliases:
/// - [partitioned::p256::Db] for 256 partitions (P=1)
/// - [partitioned::p64k::Db] for 65,536 partitions (P=2)
///
/// `p256` uses fewer partition headers. At larger scales, `p64k` can keep more
/// partitions in a single [leaf](crate::index::partitioned::ordered).
pub mod partitioned {
    pub use super::{Config, Operation, Update};
    use crate::{
        index::partitioned::ordered::Index, journal::contiguous::variable::Journal,
        merkle::Location,
    };

    /// An ordered key-value QMDB with a partitioned key index and variable-size values.
    ///
    /// This is the partitioned variant of [super::Db]. The const generic `P` specifies
    /// the number of prefix bytes used for partitioning:
    /// - `P = 1`: 256 partitions
    /// - `P = 2`: 65,536 partitions
    /// - `P = 3`: ~16 million partitions
    ///
    /// Use partitioned indices when you have a large number of keys (>> 2^(P*8)) and memory
    /// efficiency is important. Keys should be uniformly distributed across the prefix space.
    pub type Db<F, E, K, V, H, T, const P: usize, S> = crate::qmdb::any::ordered::Db<
        F,
        E,
        Journal<E, Operation<F, K, V>>,
        Index<T, Location<F>, P>,
        H,
        Update<K, V>,
        S,
    >;

    /// Convenience type aliases for 256 partitions (P=1).
    pub mod p256 {
        /// Variable-value DB with 256 partitions.
        pub type Db<F, E, K, V, H, T, S> = super::Db<F, E, K, V, H, T, 1, S>;
        pub use super::Config;
    }

    /// Convenience type aliases for 65,536 partitions (P=2).
    pub mod p64k {
        /// Variable-value DB with 65,536 partitions.
        pub type Db<F, E, K, V, H, T, S> = super::Db<F, E, K, V, H, T, 2, S>;
        pub use super::Config;
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use crate::{
        mmr,
        qmdb::{
            Error,
            any::{
                batch::{DiffEntry, Slot, lookup_sorted},
                ordered::test::{
                    test_ordered_any_db_basic, test_ordered_any_db_empty,
                    test_ordered_any_update_collision_edge_case,
                },
                test::variable_db_config,
            },
            floor::Bounded,
        },
        translator::TwoCap,
    };
    use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_math::algebra::Random;
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{self, Context},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, TestRng, sequence::FixedBytes};
    use core::num::NonZeroUsize;
    use rand::Rng;
    // Janky page & cache sizes to exercise boundary conditions.
    const PAGE_SIZE: u16 = 103;
    const PAGE_CACHE_SIZE: usize = 13;

    pub(crate) type VarConfig = any::Config<
        TwoCap,
        JournalConfig<((), (commonware_codec::RangeCfg<usize>, ()))>,
        Sequential,
    >;

    /// Type alias for the concrete [Db] type used in these unit tests.
    pub(crate) type AnyTest =
        Db<mmr::Family, deterministic::Context, Digest, Vec<u8>, Sha256, TwoCap, Sequential>;

    pub(crate) fn create_test_config(seed: u64, init_concurrency: NonZeroUsize) -> VarConfig {
        let page_cache = CacheRef::new(NZU16!(PAGE_SIZE), NZUsize!(PAGE_CACHE_SIZE));
        any::Config {
            merkle: crate::journal::authenticated::Config {
                partition: format!("mmr-metadata-{seed}"),
                replay_buffer: NZUsize!(64),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: crate::journal::contiguous::variable::Config {
                partition: format!("log-journal-{seed}"),
                items_per_section: NZU64!(14), // intentionally small and janky size
                write_buffer: NZUsize!(64),
                replay_buffer: NZUsize!(64),
                compression: None,
                codec_config: ((), ((0..=10000).into(), ())),
                page_cache,
            },
            translator: TwoCap,
            init_buffer: NZUsize!(1 << 21),
            init_concurrency,
        }
    }

    /// Create a test database with unique partition names
    pub(crate) async fn create_test_db(mut context: Context) -> AnyTest {
        let seed = context.next_u64();
        let config = create_test_config(seed, NZUsize!(2));
        AnyTest::init(context, config, None).await.unwrap()
    }

    #[test_traced]
    fn test_foreign_db_merkleize_rejected() {
        deterministic::Runner::default().start(|context| async move {
            let db_a = create_test_db(context.child("a")).await;
            let db_b = create_test_db(context.child("b")).await;

            let seed_a = db_a
                .new_batch()
                .write(Sha256::hash(&[b"a"]), Some(vec![1]))
                .merkleize(&db_a)
                .await
                .unwrap();
            let db_a = db_a.apply_batch(seed_a).await.unwrap();
            let seed_b = db_b
                .new_batch()
                .write(Sha256::hash(&[b"b"]), Some(vec![2]))
                .merkleize(&db_b)
                .await
                .unwrap();
            let db_b = db_b.apply_batch(seed_b).await.unwrap();

            assert_eq!(db_a.bounds().end, db_b.bounds().end);
            assert_ne!(db_a.root(), db_b.root());

            let batch = db_a.new_batch().write(Sha256::hash(&[b"a"]), Some(vec![3]));
            assert!(matches!(
                batch.merkleize(&db_b).await,
                Err(Error::StaleBatch)
            ));
        });
    }

    /// Serial-vs-parallel init equivalence for the variable-value partitioned db, with and without
    /// compression. The parallel build streams variable-size ops through the shared log, which the
    /// fixed-value equivalence tests cannot cover.
    #[test_traced("WARN")]
    fn test_ordered_partitioned_variable_parallel_init_equivalence() {
        deterministic::Runner::default().start(|context| async move {
            type PartDb<S> = partitioned::Db<
                mmr::Family,
                deterministic::Context,
                [u8; 32],
                Vec<u8>,
                Sha256,
                TwoCap,
                1,
                S,
            >;

            // Raw arrays provide key bytes through AsRef without implementing Deref.
            fn key(i: u64) -> [u8; 32] {
                Sha256::hash(&[&i.to_be_bytes()]).0
            }

            /// The value each key holds after the two commits below.
            fn expected_value(i: u64) -> Option<Vec<u8>> {
                if i % 7 == 1 {
                    None
                } else if i.is_multiple_of(3) {
                    Some(vec![0xAB; (i % 17 + 1) as usize])
                } else {
                    Some(vec![(i % 251) as u8; (i % 40 + 1) as usize])
                }
            }

            for (seed, compression) in [(77, None), (78, Some(3))] {
                let config = |concurrency| {
                    let mut cfg = create_test_config(seed, concurrency);
                    cfg.log.compression = compression;
                    cfg
                };

                // Commit 1: insert every key.
                let ctx = context.child("populate").with_attribute("seed", seed);
                let db = PartDb::<Sequential>::init(ctx, config(NZUsize!(1)), None)
                    .await
                    .unwrap();
                let mut batch = db.new_batch();
                for i in 0u64..500 {
                    let v = vec![(i % 251) as u8; (i % 40 + 1) as usize];
                    batch = batch.write(key(i), Some(v));
                }
                let merkleized = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(merkleized).await.unwrap();
                let db = db.commit().await.unwrap();

                // Commit 2: update a third and delete a seventh so the replay carries churn.
                let mut batch = db.new_batch();
                for i in (0u64..500).step_by(3) {
                    batch = batch.write(key(i), Some(vec![0xAB; (i % 17 + 1) as usize]));
                }
                for i in (1u64..500).step_by(7) {
                    batch = batch.write(key(i), None);
                }
                let merkleized = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(merkleized).await.unwrap();
                let db = db.commit().await.unwrap();
                let db = db.sync().await.unwrap();
                let root = db.root();
                drop(db);

                for concurrency in [1usize, 4] {
                    let cfg = config(core::num::NonZeroUsize::new(concurrency).unwrap());
                    let ctx = context
                        .child("reopen")
                        .with_attribute("seed", seed)
                        .with_attribute("concurrency", concurrency);
                    let db = PartDb::<Sequential>::init(ctx, cfg, None).await.unwrap();
                    assert_eq!(
                        db.root(),
                        root,
                        "root mismatch at concurrency={concurrency}"
                    );
                    for i in 0u64..500 {
                        assert_eq!(
                            db.get(&key(i)).await.unwrap(),
                            expected_value(i),
                            "value mismatch for key {i}"
                        );
                    }
                    let indices = [4, 1, 3, 4];
                    assert_eq!(
                        db.get_many(&indices.map(key)).await.unwrap(),
                        indices.map(expected_value)
                    );
                    drop(db);
                }
            }
        });
    }

    /// Parallel init hashes the operations it replays without decoding their values, so it opens
    /// a log holding an inactive value that a tighter configuration rejects. Single-task init
    /// decodes every operation and fails.
    #[test_traced("WARN")]
    fn test_parallel_init_skips_inactive_values() {
        deterministic::Runner::default().start(|context| async move {
            let config = |max_value: usize, concurrency| {
                let mut cfg = create_test_config(79, concurrency);
                cfg.log.codec_config = ((), ((0..=max_value).into(), ()));
                cfg
            };
            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);

            // A value longer than the tighter limit allows, then a shorter one that replaces it,
            // followed by enough operations that the longer one is outside the last section.
            let ctx = context.child("populate");
            let db = AnyTest::init(ctx, config(100, NZUsize!(1)), None)
                .await
                .unwrap();
            let batch = db.new_batch().write(key(0), Some(vec![1; 100]));
            let merkleized = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let db = db.commit().await.unwrap();
            let mut batch = db.new_batch().write(key(0), Some(vec![2; 10]));
            for i in 1u64..100 {
                batch = batch.write(key(i), Some(vec![3; 10]));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            let db = db.commit().await.unwrap();
            let db = db.sync().await.unwrap();
            let root = db.root();
            drop(db);

            let ctx = context.child("serial");
            assert!(matches!(
                AnyTest::init(ctx, config(50, NZUsize!(1)), None).await,
                Err(Error::Journal(crate::journal::Error::Codec(_)))
            ));
            let ctx = context.child("parallel");
            let db = AnyTest::init(ctx, config(50, NZUsize!(4)), None)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(&key(0)).await.unwrap(), Some(vec![2; 10]));
        });
    }

    /// Deterministic byte vector generator for variable-value tests.
    fn to_bytes(i: u64) -> Vec<u8> {
        let len = ((i % 13) + 7) as usize;
        vec![(i % 255) as u8; len]
    }

    /// Create n random operations using the default seed (0). Some portion of
    /// the updates are deletes. create_test_ops(n) is a prefix of
    /// create_test_ops(n') for n < n'.
    pub(crate) fn create_test_ops(n: usize) -> Vec<Operation<mmr::Family, Digest, Vec<u8>>> {
        create_test_ops_seeded(n, 0)
    }

    /// Create n random operations using a specific seed. Use different seeds
    /// when you need non-overlapping keys in the same test.
    pub(crate) fn create_test_ops_seeded(
        n: usize,
        seed: u64,
    ) -> Vec<Operation<mmr::Family, Digest, Vec<u8>>> {
        let mut rng = TestRng::new(seed);
        let mut prev_key = Digest::random(&mut rng);
        let mut ops = Vec::new();
        for i in 0..n {
            if i % 10 == 0 && i > 0 {
                ops.push(Operation::Delete(prev_key));
            } else {
                let key = Digest::random(&mut rng);
                let next_key = Digest::random(&mut rng);
                let value = to_bytes(rng.next_u64());
                ops.push(Operation::Update(ordered::Update {
                    key,
                    value,
                    next_key,
                }));
                prev_key = key;
            }
        }
        ops
    }

    /// Applies the given operations to the database.
    pub(crate) async fn apply_ops(
        db: AnyTest,
        ops: Vec<Operation<mmr::Family, Digest, Vec<u8>>>,
    ) -> AnyTest {
        let mut batch = db.new_batch();
        for op in ops {
            match op {
                Operation::Update(data) => {
                    batch = batch.write(data.key, Some(data.value));
                }
                Operation::Delete(key) => {
                    batch = batch.write(key, None);
                }
                Operation::Commit(_, _) => {
                    // Commit consumes self, so this helper does not support it.
                    // Test data from create_test_ops never includes Commit.
                    panic!("Commit not supported in apply_ops");
                }
            }
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        db.apply_batch(merkleized).await.unwrap()
    }

    // Tests using FixedBytes<4> keys (for edge cases that require specific key patterns)

    /// Type alias for a variable db with FixedBytes<4> keys.
    type VariableDb = Db<mmr::Family, Context, FixedBytes<4>, Digest, Sha256, TwoCap, Sequential>;

    /// Return a variable db with FixedBytes<4> keys.
    async fn open_variable_db(context: Context) -> VariableDb {
        let cfg = variable_db_config("fixed-bytes-var-partition");
        VariableDb::init(context, cfg, None).await.unwrap()
    }

    #[test_traced("WARN")]
    fn test_ordered_any_variable_db_empty() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = open_variable_db(context.child("initial")).await;
            test_ordered_any_db_empty(context, db, |ctx| Box::pin(open_variable_db(ctx))).await;
        });
    }

    #[test_traced("WARN")]
    fn test_ordered_any_variable_db_basic() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = open_variable_db(context.child("initial")).await;
            test_ordered_any_db_basic(context, db, |ctx| Box::pin(open_variable_db(ctx))).await;
        });
    }

    #[test_traced("WARN")]
    fn test_ordered_any_update_collision_edge_case_variable() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = open_variable_db(context.child("storage")).await;
            test_ordered_any_update_collision_edge_case(db).await;
        });
    }

    /// Builds a db with two colliding keys, and creates a new one between them using a batch
    /// update.
    #[test_traced("WARN")]
    fn test_ordered_any_update_batch_create_between_collisions() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = open_variable_db(context.child("storage")).await;

            // This DB uses a TwoCap so we use equivalent two byte prefixes for each key to ensure
            // collisions.
            let key1 = FixedBytes::from([0xFFu8, 0xFFu8, 5u8, 5u8]);
            let key2 = FixedBytes::from([0xFFu8, 0xFFu8, 6u8, 6u8]);
            let key3 = FixedBytes::from([0xFFu8, 0xFFu8, 7u8, 0u8]);
            let val = Sha256::fill(1u8);

            let merkleized = db
                .new_batch()
                .write(key1.clone(), Some(val))
                .write(key3.clone(), Some(val))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            assert_eq!(db.get(&key1).await.unwrap().unwrap(), val);
            assert!(db.get(&key2).await.unwrap().is_none());
            assert_eq!(db.get(&key3).await.unwrap().unwrap(), val);

            // Batch-insert the middle key.
            let merkleized = db
                .new_batch()
                .write(key2.clone(), Some(val))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            assert_eq!(db.get(&key1).await.unwrap().unwrap(), val);
            assert_eq!(db.get(&key2).await.unwrap().unwrap(), val);
            assert_eq!(db.get(&key3).await.unwrap().unwrap(), val);

            let span1 = db.get_span(&key1).await.unwrap().unwrap();
            assert_eq!(span1.1.next_key, key2);
            let span2 = db.get_span(&key2).await.unwrap().unwrap();
            assert_eq!(span2.1.next_key, key3);
            let span3 = db.get_span(&key3).await.unwrap().unwrap();
            assert_eq!(span3.1.next_key, key1);

            db.destroy().await.unwrap();
        });
    }

    /// Batch create/delete cases where the deleted key is the previous key of a newly created key,
    /// and vice-versa.
    #[test_traced("WARN")]
    fn test_ordered_any_batch_create_delete_prev_links() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let key1 = FixedBytes::from([0x10u8, 0x00, 0x00, 0x00]);
            let key2 = FixedBytes::from([0x20u8, 0x00, 0x00, 0x00]);
            let key3 = FixedBytes::from([0x30u8, 0x00, 0x00, 0x00]);
            let val1 = Sha256::fill(1u8);
            let val2 = Sha256::fill(2u8);
            let val3 = Sha256::fill(3u8);

            // Delete the previous key of a newly created key.
            let db = open_variable_db(context.child("first")).await;
            let merkleized = db
                .new_batch()
                .write(key1.clone(), Some(val1))
                .write(key3.clone(), Some(val3))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            let merkleized = db
                .new_batch()
                .write(key1.clone(), None)
                .write(key2.clone(), Some(val2))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            assert!(db.get(&key1).await.unwrap().is_none());
            assert_eq!(db.get(&key2).await.unwrap(), Some(val2));
            assert_eq!(db.get(&key3).await.unwrap(), Some(val3));
            let span2 = db.get_span(&key2).await.unwrap().unwrap();
            assert_eq!(span2.1.next_key, key3);
            let span3 = db.get_span(&key3).await.unwrap().unwrap();
            assert_eq!(span3.1.next_key, key2);
            db.destroy().await.unwrap();

            // Create a key that becomes the previous key of a concurrently deleted key.
            let db = open_variable_db(context.child("second")).await;
            let merkleized = db
                .new_batch()
                .write(key1.clone(), Some(val1))
                .write(key3.clone(), Some(val3))
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            let merkleized = db
                .new_batch()
                .write(key2.clone(), Some(val2))
                .write(key3.clone(), None)
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();

            assert_eq!(db.get(&key1).await.unwrap(), Some(val1));
            assert_eq!(db.get(&key2).await.unwrap(), Some(val2));
            assert!(db.get(&key3).await.unwrap().is_none());
            let span1 = db.get_span(&key1).await.unwrap().unwrap();
            assert_eq!(span1.1.next_key, key2);
            let span2 = db.get_span(&key2).await.unwrap().unwrap();
            assert_eq!(span2.1.next_key, key1);
            db.destroy().await.unwrap();
        });
    }

    /// Applying and dropping the grandparent must preserve the locations
    /// and successor links the staged read captured.
    #[test_traced("WARN")]
    fn ordered_variable_staged_ancestor_applied_before_merkleize() {
        deterministic::Runner::default().start(|context| async move {
            let db = create_test_db(context.child("staged_ancestor")).await;

            let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);

            // Committed base state, so the grandparent's write of key(0) supersedes a
            // committed location. Its create of key(100) supersedes none.
            let mut seed = db.new_batch();
            for i in 0..8u64 {
                seed = seed.write(key(i), Some(to_bytes(i)));
            }
            let seed = seed.merkleize(&db).await.unwrap();
            let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

            // Grandparent -> parent chain. The parent touches neither staged key, so the
            // staged reads resolve in the grandparent's diff.
            let grandparent = db
                .new_batch()
                .write(key(0), Some(to_bytes(1_000)))
                .write(key(100), Some(to_bytes(1_001)))
                .merkleize(&db)
                .await
                .unwrap();
            let parent = grandparent
                .new_batch()
                .write(key(1), Some(to_bytes(1_002)))
                .merkleize(&db)
                .await
                .unwrap();

            // Stage both keys through the parent. Each must resolve in the grandparent's diff.
            let read_keys = [key(0), key(100)];
            let keys: Vec<&Digest> = read_keys.iter().collect();
            let (staged, values) = parent.new_batch().stage(&keys, &db).await.unwrap();
            assert_eq!(values, vec![Some(to_bytes(1_000)), Some(to_bytes(1_001))]);
            for (resolved, key) in staged.resolved_locs().into_iter().zip(&read_keys) {
                let written =
                    lookup_sorted(grandparent.diff.as_slice(), key).and_then(DiffEntry::loc);
                assert_eq!(
                    resolved,
                    Some(written.expect("ancestor wrote the staged key"))
                );
            }

            // Publish the staged locations before merkleizing the child.
            let db = db.apply_batch(grandparent).await.unwrap();

            // Merkleize the staged writes over the applied state.
            let slots = vec![Slot::Put(to_bytes(2_000)), Slot::Put(to_bytes(2_001))];
            let staged = staged.merkleize(slots, Vec::new(), &db).await.unwrap();

            // The explicit path over the same applied state must agree.
            let explicit_root = parent
                .new_batch()
                .write(key(0), Some(to_bytes(2_000)))
                .write(key(100), Some(to_bytes(2_001)))
                .merkleize(&db)
                .await
                .unwrap()
                .root();
            assert_eq!(staged.root(), explicit_root);

            // Apply the rest of the chain and read the writes back.
            let db = db.apply_batch(parent).await.unwrap();
            let db = db.apply_batch(staged).await.unwrap();
            let db = db.commit().await.unwrap();

            assert_eq!(db.get(&key(0)).await.unwrap(), Some(to_bytes(2_000)));
            assert_eq!(db.get(&key(100)).await.unwrap(), Some(to_bytes(2_001)));
            assert_eq!(db.get(&key(1)).await.unwrap(), Some(to_bytes(1_002)));

            db.destroy().await.unwrap();
        });
    }

    /// The same staged updates and delete must apply separately or together
    /// with the ancestors that created and updated the affected keys.
    #[test_traced("WARN")]
    fn ordered_variable_staged_ancestor_alive_through_apply() {
        deterministic::Runner::default().start(|context| async move {
            for apply_ancestors_first in [false, true] {
                let label = if apply_ancestors_first {
                    "staged_ancestor_alive_separate"
                } else {
                    "staged_ancestor_alive_combined"
                };
                let db = create_test_db(context.child(label)).await;

                let key = |i: u64| Sha256::hash(&[&i.to_be_bytes()]);

                // Seed a committed base state. The grandparent's write of key(0) and the parent's
                // write of key(1) supersede committed locations. key(100) is created by the
                // grandparent, so it has no previous location. Enough keys are seeded that key(3)
                // stays in the database.
                let mut seed = db.new_batch();
                for i in 0..64u64 {
                    seed = seed.write(key(i), Some(to_bytes(i)));
                }
                let seed = seed.merkleize(&db).await.unwrap();
                let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

                let grandparent = db
                    .new_batch()
                    .write(key(0), Some(to_bytes(1_000)))
                    .write(key(100), Some(to_bytes(1_001)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let parent = grandparent
                    .new_batch()
                    .write(key(1), Some(to_bytes(1_002)))
                    .merkleize(&db)
                    .await
                    .unwrap();

                // key(3) is untouched by the ancestors (their floor raises and relinks move
                // other keys), so its staged read stays committed-resolved.
                let read_keys = [key(0), key(100), key(1), key(3)];
                let keys: Vec<&Digest> = read_keys.iter().collect();
                let (staged, values) = parent.new_batch().stage(&keys, &db).await.unwrap();
                assert_eq!(
                    values,
                    vec![
                        Some(to_bytes(1_000)),
                        Some(to_bytes(1_001)),
                        Some(to_bytes(1_002)),
                        Some(to_bytes(3)),
                    ]
                );

                // Each ancestor-written key must resolve in the diff that wrote it, and key(3)
                // in the database.
                let resolved = staged.resolved_locs();
                for (slot, written) in [
                    lookup_sorted(grandparent.diff.as_slice(), &key(0)),
                    lookup_sorted(grandparent.diff.as_slice(), &key(100)),
                    lookup_sorted(parent.diff.as_slice(), &key(1)),
                ]
                .into_iter()
                .enumerate()
                {
                    let written = written.and_then(DiffEntry::loc);
                    assert_eq!(
                        resolved[slot],
                        Some(written.expect("ancestor wrote the staged key"))
                    );
                }
                assert!(
                    resolved[3].is_some_and(|loc| loc < db.bounds().end),
                    "a key no ancestor wrote must resolve in the database"
                );

                // Keep both ancestors alive while deleting the key in slot 2.
                let slots = vec![
                    Slot::Put(to_bytes(2_000)),
                    Slot::Put(to_bytes(2_001)),
                    Slot::Delete,
                    Slot::Put(to_bytes(2_002)),
                ];
                let staged = staged.merkleize(slots, Vec::new(), &db).await.unwrap();

                // The explicit path over the same chain must agree.
                let explicit_root = parent
                    .new_batch()
                    .write(key(0), Some(to_bytes(2_000)))
                    .write(key(100), Some(to_bytes(2_001)))
                    .write(key(1), None)
                    .write(key(3), Some(to_bytes(2_002)))
                    .merkleize(&db)
                    .await
                    .unwrap()
                    .root();
                assert_eq!(staged.root(), explicit_root);

                // Apply under the chosen shape and read the writes back.
                let db = if apply_ancestors_first {
                    let db = db.apply_batch(grandparent).await.unwrap();
                    db.apply_batch(parent).await.unwrap()
                } else {
                    db
                };
                let db = db.apply_batch(staged).await.unwrap();
                let db = db.commit().await.unwrap();

                assert_eq!(db.get(&key(0)).await.unwrap(), Some(to_bytes(2_000)));
                assert_eq!(db.get(&key(100)).await.unwrap(), Some(to_bytes(2_001)));
                assert_eq!(db.get(&key(1)).await.unwrap(), None);
                assert_eq!(db.get(&key(3)).await.unwrap(), Some(to_bytes(2_002)));

                db.destroy().await.unwrap();
            }
        });
    }

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_non_trait_futures_are_send(db: &mut AnyTest, key: Digest) {
        is_send(db.get_with_next_key(&key));
        is_send(db.get_with_loc(&key));
        is_send(db.get_span(&key));
        let mut policy = Bounded {
            entries: 1,
            skips: 1,
        };
        is_send(db.new_batch().merkleize_with(db, &mut policy));
        is_send(async move {
            let (staged, _) = db.new_batch().stage(&[&key], db).await?;
            staged
                .merkleize_with(vec![Slot::Keep], Vec::new(), db, &mut policy)
                .await
        });
    }

    /// Parent inserts a key, child inserts another; commit parent then
    /// apply child sequentially. Verifies next-key pointers
    /// are correct after both commits.
    #[test_traced("WARN")]
    fn test_ordered_sequential_commit_basic() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = create_test_db(context).await;

            // Seed with initial data so the ordered index is non-trivial.
            let db = apply_ops(db, create_test_ops(10)).await;
            let db = db.commit().await.unwrap();

            let base = db.to_batch();

            // Parent batch: insert key_a.
            let key_a = Digest::random(TestRng::new(800));
            let val_a = vec![1u8; 10];
            let parent_batch = base
                .new_batch()
                .write(key_a, Some(val_a.clone()))
                .merkleize(&db)
                .await
                .unwrap();

            // Child batch: insert key_b.
            let key_b = Digest::random(TestRng::new(801));
            let val_b = vec![2u8; 10];
            let child_batch = parent_batch
                .new_batch()
                .write(key_b, Some(val_b.clone()))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent_batch).await.unwrap();
            let db = db.commit().await.unwrap();

            // Commit child.
            let db = db.apply_batch(child_batch).await.unwrap();
            let db = db.commit().await.unwrap();

            // Both keys should be readable.
            assert_eq!(db.get(&key_a).await.unwrap().unwrap(), val_a);
            assert_eq!(db.get(&key_b).await.unwrap().unwrap(), val_b);

            db.destroy().await.unwrap();
        });
    }

    /// Parent inserts key_x, child deletes key_x. After committing parent
    /// then child sequentially, key_x should be gone and the
    /// next-key ring should exclude it.
    #[test_traced("WARN")]
    fn test_ordered_sequential_commit_delete_after_insert() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = create_test_db(context).await;

            let db = apply_ops(db, create_test_ops(5)).await;
            let db = db.commit().await.unwrap();

            let base = db.to_batch();

            let key_x = Digest::random(TestRng::new(810));
            let val_x = vec![10u8; 8];
            let parent_batch = base
                .new_batch()
                .write(key_x, Some(val_x.clone()))
                .merkleize(&db)
                .await
                .unwrap();

            let child_batch = parent_batch
                .new_batch()
                .write(key_x, None)
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent_batch).await.unwrap();
            let db = db.commit().await.unwrap();
            assert_eq!(db.get(&key_x).await.unwrap().unwrap(), val_x);

            // Commit child.
            let db = db.apply_batch(child_batch).await.unwrap();
            let db = db.commit().await.unwrap();

            // key_x should be deleted.
            assert!(db.get(&key_x).await.unwrap().is_none());

            db.destroy().await.unwrap();
        });
    }

    /// Parent and child both modify the same key. After committing parent
    /// then child sequentially, the child's value wins.
    #[test_traced("WARN")]
    fn test_ordered_sequential_commit_overlapping_keys() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let db = create_test_db(context).await;

            let db = apply_ops(db, create_test_ops(5)).await;
            let db = db.commit().await.unwrap();

            let base = db.to_batch();

            let key_x = Digest::random(TestRng::new(820));
            let val_a = vec![10u8; 8];
            let parent_batch = base
                .new_batch()
                .write(key_x, Some(val_a.clone()))
                .merkleize(&db)
                .await
                .unwrap();

            let val_b = vec![20u8; 8];
            let child_batch = parent_batch
                .new_batch()
                .write(key_x, Some(val_b.clone()))
                .merkleize(&db)
                .await
                .unwrap();

            let db = db.apply_batch(parent_batch).await.unwrap();
            let db = db.commit().await.unwrap();
            assert_eq!(db.get(&key_x).await.unwrap().unwrap(), val_a);

            // Commit child.
            let db = db.apply_batch(child_batch).await.unwrap();
            let db = db.commit().await.unwrap();

            assert_eq!(db.get(&key_x).await.unwrap().unwrap(), val_b);

            db.destroy().await.unwrap();
        });
    }

    // FromSyncTestable implementation for from_sync_result tests
    mod from_sync_testable {
        use super::*;
        use crate::{
            merkle::{Family, Location},
            qmdb::any::sync::tests::FromSyncTestable,
        };

        impl<F: Family> FromSyncTestable
            for Db<F, deterministic::Context, Digest, Vec<u8>, Sha256, TwoCap, Sequential>
        {
            type Frontier =
                crate::journal::authenticated::Frontier<F, deterministic::Context, Digest>;

            fn into_log_components(self) -> (Self::Frontier, Self::Journal) {
                (self.log.frontier, self.log.journal)
            }

            async fn pinned_nodes_at(&self, loc: Location<F>) -> Vec<Digest> {
                self.log.pinned_nodes_at(loc).await.unwrap()
            }
        }
    }
}
