//! An _ordered_ variant of a [crate::qmdb::current] authenticated database for variable-size values
//!
//! This variant maintains the lexicographic-next active key for each active key, enabling exclusion
//! proofs (proving a key is currently inactive). Use [crate::qmdb::current::unordered::variable] if
//! exclusion proofs are not needed.
//!
//! See [Db] for the main database type and
//! [ExclusionProof](super::proof::constant::ExclusionProof) for proving key inactivity.

pub use crate::qmdb::any::ordered::variable::{Operation, Update};
use crate::{
    index::ordered::Index,
    journal::contiguous::variable::{Config as JournalConfig, Journal},
    merkle::Location,
    qmdb::{current, value::VariableEncoding},
};

pub type Db<F, E, K, V, H, T, const N: usize, S> = super::db::Db<
    F,
    E,
    Journal<E, Operation<F, K, V>>,
    K,
    VariableEncoding<V>,
    Index<T, Location<F>>,
    H,
    N,
    S,
>;

/// Configuration for a [Db].
pub type Config<T, C, S> = current::Config<T, JournalConfig<C>, S>;

pub mod partitioned {
    //! A variant of [super] whose key index divides the key space into `2^(P*8)` partitions.
    //! See [Any's counterpart] for when to use one.
    //!
    //! See [Db] for the generic type, or use the convenience aliases:
    //! - [p256::Db] for 256 partitions (P=1)
    //! - [p64k::Db] for 65,536 partitions (P=2)
    //!
    //! `p256` uses fewer partition headers. At larger scales, `p64k` can keep more
    //! partitions in a single [leaf](crate::index::partitioned::ordered).
    //!
    //! [Any's counterpart]: crate::qmdb::any::ordered::variable::partitioned

    use super::*;
    pub use super::{Config, Operation, Update};
    use crate::index::partitioned::ordered::Index;

    /// A partitioned variant of [super::Db].
    ///
    /// The const generic `P` specifies the number of prefix bytes used for partitioning:
    /// - `P = 1`: 256 partitions
    /// - `P = 2`: 65,536 partitions
    /// - `P = 3`: ~16 million partitions
    pub type Db<F, E, K, V, H, T, const P: usize, const N: usize, S> =
        crate::qmdb::current::ordered::db::Db<
            F,
            E,
            Journal<E, Operation<F, K, V>>,
            K,
            VariableEncoding<V>,
            Index<T, Location<F>, P>,
            H,
            N,
            S,
        >;

    /// Convenience type aliases for 256 partitions (P=1).
    pub mod p256 {
        /// Variable-value DB with 256 partitions.
        pub type Db<F, E, K, V, H, T, const N: usize, S> = super::Db<F, E, K, V, H, T, 1, N, S>;
        pub use super::Config;
    }

    /// Convenience type aliases for 65,536 partitions (P=2).
    pub mod p64k {
        /// Variable-value DB with 65,536 partitions.
        pub type Db<F, E, K, V, H, T, const N: usize, S> = super::Db<F, E, K, V, H, T, 2, N, S>;
        pub use super::Config;
    }
}

#[cfg(test)]
mod test {
    use crate::{
        merkle::Graftable,
        mmb, mmr,
        qmdb::current::{ordered::tests as shared, tests::variable_config},
        translator::OneCap,
    };
    use commonware_cryptography::{Sha256, sha256::Digest};
    use commonware_macros::test_traced;
    use commonware_runtime::deterministic;

    /// A type alias for the concrete [Db] type used in these unit tests.
    type CurrentTest<F = mmr::Family> = super::Db<
        F,
        deterministic::Context,
        Digest,
        Digest,
        Sha256,
        OneCap,
        32,
        commonware_parallel::Sequential,
    >;

    /// Return a [Db] database initialized with a variable config.
    async fn open_db<F: Graftable>(
        context: deterministic::Context,
        partition_prefix: String,
    ) -> CurrentTest<F> {
        let cfg = variable_config::<OneCap>(&partition_prefix);
        CurrentTest::<F>::init(context, cfg, None).await.unwrap()
    }

    #[test_traced]
    fn test_prepared_append_shared_by_clones() {
        use crate::qmdb::any::test::counter;
        use commonware_cryptography::Hasher as _;
        use commonware_runtime::{Runner as _, Supervisor as _};

        deterministic::Runner::default().start(|ctx| async move {
            let first = open_db::<mmb::Family>(ctx.child("first"), "first".into()).await;
            let second = open_db::<mmb::Family>(ctx.child("second"), "second".into()).await;
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let batch = first
                .new_batch()
                .write(key, Some(value))
                .merkleize_prepared(&first)
                .await
                .unwrap();

            // Both databases are at the same base, so both applies are valid.
            // Only one can use the encoding. The other must append the same operations.
            let before = counter(&ctx, "append_prepared_calls_total");
            let (first, second) = futures::join!(
                first.apply_batch(batch.clone()),
                second.apply_batch(batch.clone())
            );
            assert_eq!(counter(&ctx, "append_prepared_calls_total") - before, 1);
            for db in [first.unwrap(), second.unwrap()] {
                assert_eq!(db.root(), batch.root());
                assert_eq!(db.get(&key).await.unwrap(), Some(value));
            }
        });
    }

    #[test_traced]
    fn test_prepared_append_different_compression() {
        use crate::qmdb::any::test::counter;
        use commonware_cryptography::Hasher as _;
        use commonware_runtime::{Runner as _, Supervisor as _};

        deterministic::Runner::default().start(|ctx| async move {
            let source = open_db::<mmb::Family>(ctx.child("source"), "source".into()).await;
            let mut cfg = variable_config::<OneCap>("target");
            cfg.log.compression = Some(1);
            let target = CurrentTest::<mmb::Family>::init(ctx.child("target"), cfg, None)
                .await
                .unwrap();
            let key = Sha256::hash(&[b"key"]);
            let value = Sha256::hash(&[b"value"]);
            let batch = source
                .new_batch()
                .write(key, Some(value))
                .merkleize_prepared(&source)
                .await
                .unwrap();
            let before = counter(&ctx, "append_prepared_calls_total");
            let target = target.apply_batch(batch.clone()).await.unwrap();
            assert_eq!(counter(&ctx, "append_prepared_calls_total"), before);
            assert_eq!(target.root(), batch.root());
            assert_eq!(target.get(&key).await.unwrap(), Some(value));
        });
    }

    #[test_traced]
    fn test_merkleize_prepared_matches_speculation() {
        use crate::qmdb::{any::test::counter, current::batch::Slot};
        use commonware_cryptography::Hasher as _;
        use commonware_runtime::{Runner as _, Supervisor as _};

        deterministic::Runner::default().start(|ctx| async move {
            let key = |i: u32| Sha256::hash(&[&i.to_be_bytes()]);
            let mut db = open_db::<mmb::Family>(ctx.child("combined"), "combined".into()).await;
            let all: Vec<_> = (0..300).map(key).collect();
            for round in 0..24u32 {
                let fill = |i: u32| key(300 + round * 700 + i);
                let mut source = db.new_batch();
                for j in 0..65u32 {
                    source = source.write(key((round * 7 + j) % 300), Some(fill(j)));
                }
                let p = source.merkleize(&db).await.unwrap();
                let q = p
                    .new_batch()
                    .write(key(5), None)
                    .write(key(256), Some(fill(3)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let parent = match round % 4 {
                    0 => None,
                    1 => Some(p.clone()),
                    _ => Some(q.clone()),
                };
                let make = || {
                    parent
                        .as_ref()
                        .map_or_else(|| db.new_batch(), |b| b.new_batch())
                };
                let (mut reference, mut trial) = (make(), make());
                if round % 4 == 3 {
                    db = db.apply_batch(p.clone()).await.unwrap();
                }

                let mut keys: Vec<_> = (0..151).map(|i| key((round * 13 + i * 5) % 300)).collect();
                keys.push(keys[0]);
                for (i, &k) in keys.iter().enumerate() {
                    let op = if i % 7 == 0 {
                        None
                    } else {
                        Some(fill(i as u32))
                    };
                    reference = reference.write(k, op);
                    if (round / 4) % 2 == 0 {
                        trial = trial.write(k, op);
                    }
                }
                let expected = reference.merkleize(&db).await.unwrap();
                let values = expected.get_many(&all, &db).await.unwrap();
                let old_root = db.root();
                let old_bounds = db.bounds();
                let tip = if (round / 4) % 2 == 1 {
                    let (staged, _) = trial.stage(&keys, &db).await.unwrap();
                    let slots = (0..keys.len())
                        .map(|i| {
                            if i % 7 == 0 {
                                Slot::Delete
                            } else {
                                Slot::Put(fill(i as u32))
                            }
                        })
                        .collect();
                    staged
                        .merkleize_prepared(slots, Vec::new(), &db)
                        .await
                        .unwrap()
                } else {
                    trial.merkleize_prepared(&db).await.unwrap()
                };
                assert_eq!(db.root(), old_root);
                assert_eq!(db.bounds(), old_bounds);
                assert_eq!(tip.root(), expected.root());

                // The encoded entries are appended only when no ancestor is still pending.
                let before = counter(&ctx, "append_prepared_calls_total");
                db = db.apply_batch(tip.clone()).await.unwrap();
                assert_eq!(
                    counter(&ctx, "append_prepared_calls_total") - before,
                    u64::from(parent.is_none())
                );
                drop((p, q, parent));
                assert_eq!(tip.root(), expected.root());
                assert_eq!(tip.ops_root(), expected.ops_root());
                assert_eq!(tip.ops_root_witness(), expected.ops_root_witness());
                assert_eq!(db.root(), expected.root());
                assert_eq!(db.ops_root(), expected.ops_root());
                assert_eq!(db.ops_root_witness(), expected.ops_root_witness());
                assert_eq!(db.get_many(&all).await.unwrap(), values);
                assert_eq!(tip.get_many(&all, &db).await.unwrap(), values);
                let from_db = db
                    .new_batch()
                    .write(key(8), Some(fill(5)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let child = tip
                    .new_batch()
                    .write(key(8), Some(fill(5)))
                    .merkleize(&db)
                    .await
                    .unwrap();
                assert_eq!(child.root(), from_db.root());
                if round % 6 == 5 {
                    db = db.sync().await.unwrap();
                    let prune = db.sync_boundary();
                    db = db.prune(prune).await.unwrap();
                    db = db.sync().await.unwrap();
                    drop((tip, expected, db));
                    db = open_db::<mmb::Family>(ctx.child("reopened"), "combined".into()).await;
                    assert_eq!(db.get_many(&all).await.unwrap(), values);
                    assert_eq!(
                        db.new_batch()
                            .write(key(8), Some(fill(5)))
                            .merkleize(&db)
                            .await
                            .unwrap()
                            .root(),
                        child.root()
                    );
                }
            }

            // On this revision, a lost pending grandparent invalidates both paths.
            let p = db
                .new_batch()
                .write(key(500), Some(key(1)))
                .merkleize(&db)
                .await
                .unwrap();
            let q = p
                .new_batch()
                .write(key(501), Some(key(2)))
                .merkleize(&db)
                .await
                .unwrap();
            let regular = q.new_batch().write(key(502), Some(key(3)));
            let prepared = q.new_batch().write(key(502), Some(key(3)));
            drop(p);
            assert!(matches!(
                regular.merkleize(&db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));
            assert!(matches!(
                prepared.merkleize_prepared(&db).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));
            drop(q);
            let old = db.root();
            let rejected = db
                .new_batch()
                .write(key(3), None)
                .merkleize_prepared(&db)
                .await
                .unwrap();
            drop(rejected);
            assert_eq!(db.root(), old);
            let parent = db
                .new_batch()
                .write(key(111), Some(key(440)))
                .merkleize(&db)
                .await
                .unwrap();
            let child = parent
                .new_batch()
                .write(key(112), Some(key(441)))
                .merkleize_prepared(&db)
                .await
                .unwrap();
            let expected = child.root();
            db = db.apply_batch(parent).await.unwrap();

            // The parent is no longer pending, so the encoded entries are appended.
            let before = counter(&ctx, "append_prepared_calls_total");
            db = db.apply_batch(child).await.unwrap();
            assert_eq!(counter(&ctx, "append_prepared_calls_total") - before, 1);
            assert_eq!(db.root(), expected);
            db = db.sync().await.unwrap();
            drop(db);
            let db = open_db::<mmb::Family>(ctx.child("after_parent"), "combined".into()).await;
            assert_eq!(db.root(), expected);
            assert_eq!(db.get(&key(111)).await.unwrap(), Some(key(440)));
            assert_eq!(db.get(&key(112)).await.unwrap(), Some(key(441)));
            let stale = db
                .new_batch()
                .write(key(1), None)
                .merkleize_prepared(&db)
                .await
                .unwrap();
            let sibling = db
                .new_batch()
                .write(key(2), None)
                .merkleize(&db)
                .await
                .unwrap();
            let db = db.apply_batch(sibling).await.unwrap();
            assert!(matches!(
                db.apply_batch(stale).await,
                Err(crate::qmdb::Error::StaleBatch)
            ));
        });
    }

    #[test_traced("DEBUG")]
    pub fn test_current_db_verify_proof_over_bits_in_uncommitted_chunk() {
        shared::test_verify_proof_over_bits_in_uncommitted_chunk(open_db::<mmr::Family>);
    }

    #[test_traced("DEBUG")]
    pub fn test_current_db_range_proofs() {
        shared::test_range_proofs(open_db::<mmr::Family>);
    }

    #[test_traced("DEBUG")]
    pub fn test_current_db_key_value_proof() {
        shared::test_key_value_proof(open_db::<mmr::Family>);
    }

    #[test_traced("DEBUG")]
    fn test_current_db_dynamic_key_value_proof_mmb() {
        shared::test_key_value_proof(open_db::<mmb::Family>);
    }

    #[test_traced("DEBUG")]
    fn test_current_db_dynamic_exclusion_proofs_mmb() {
        shared::test_exclusion_proofs(open_db::<mmb::Family>);
    }

    #[test_traced("DEBUG")]
    fn test_current_db_dynamic_inactive_proof_mmb() {
        shared::test_verify_proof_over_bits_in_uncommitted_chunk(open_db::<mmb::Family>);
    }

    #[test_traced("WARN")]
    pub fn test_current_db_proving_repeated_updates() {
        shared::test_proving_repeated_updates(open_db::<mmr::Family>);
    }

    #[test_traced("DEBUG")]
    pub fn test_current_db_exclusion_proofs() {
        shared::test_exclusion_proofs(open_db::<mmr::Family>);
    }
}
