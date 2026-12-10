#![cfg(feature = "std")]

mod common;

mod suite {
    use crate::common::{assert_snapshot_serves, serve_encoded, snapshot_requests};
    use commonware_codec::EncodeShared;
    use commonware_cryptography::{Hasher, Sha256};
    use commonware_macros::boxed;
    use commonware_parallel::Strategy;
    use commonware_runtime::{Supervisor as _, deterministic};
    use commonware_storage::{
        journal::contiguous::{Mutable, Snapshottable},
        merkle::{Family, Location},
        qmdb::{Error, ProofExt as _, keyless::*, value::ValueEncoding},
    };
    use commonware_utils::NZU64;
    use std::{future::Future, ops::Range, pin::Pin, sync::Arc};

    pub(super) type Reopen<D> =
        Box<dyn Fn(deterministic::Context) -> Pin<Box<dyn Future<Output = D> + Send>>>;

    pub(super) type BoundedOpen<D, F> = Box<
        dyn Fn(
            deterministic::Context,
            Location<F>,
        ) -> Pin<Box<dyn Future<Output = Result<D, Error<F>>> + Send>>,
    >;

    type TestDb<F, V, C, H, S> = Db<F, deterministic::Context, V, C, H, S>;

    /// Test value factory: creates distinct values from an index.
    pub(super) trait TestValue: Clone + PartialEq + std::fmt::Debug + Send + Sync {
        fn make(i: u64) -> Self;
    }

    impl TestValue for Vec<u8> {
        fn make(i: u64) -> Self {
            vec![(i % 255) as u8; ((i % 13) + 7) as usize]
        }
    }

    impl TestValue for commonware_utils::sequence::U64 {
        fn make(i: u64) -> Self {
            Self::new(i * 10 + 1)
        }
    }

    /// Emits the named test against `mmr::Family` and `mmb::Family`.
    macro_rules! keyless_tests {
        ($($name:ident => $scenario:ident, $fixture:ident;)*) => {
            $(
                #[test_traced]
                fn $name() {
                    deterministic::Runner::default().start(|ctx| async move {
                        keyless_tests!(@fixture $fixture, $scenario, mmr, ctx);
                    });
                }
            )*
            paste::paste! {
                $(
                    #[test_traced]
                    fn [<$name _mmb>]() {
                        deterministic::Runner::default().start(|ctx| async move {
                            keyless_tests!(@fixture $fixture, $scenario, mmb, ctx);
                        });
                    }
                )*
            }
        };
        (@fixture bounded, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db")).await;
            tests::$scenario($ctx, db, reopen::<$family::Family>(), bounded_open::<$family::Family>()).await;
        };
        (@fixture bounded_floor, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db")).await;
            tests::$scenario($ctx, db, bounded_open::<$family::Family>()).await;
        };
        (@fixture bounded_indexed, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db").with_attribute("index", 1)).await;
            tests::$scenario($ctx, db, reopen::<$family::Family>(), bounded_open::<$family::Family>()).await;
        };
        (@fixture db, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db")).await;
            tests::$scenario(db).await;
        };
        (@fixture pair, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db")).await;
            let foreign = open_db_with_suffix::<$family::Family>("foreign", $ctx.child("foreign")).await;
            tests::$scenario(db, foreign).await;
        };
        (@fixture reopen, $scenario:ident, $family:ident, $ctx:ident) => {
            let db = open_db::<$family::Family>($ctx.child("db")).await;
            tests::$scenario($ctx, db, reopen::<$family::Family>()).await;
        };
        (@fixture reopen_indexed, $scenario:ident, $family:ident, $ctx:ident) => {
            let db =
                open_db::<$family::Family>($ctx.child("db").with_attribute("index", 1)).await;
            tests::$scenario($ctx, db, reopen::<$family::Family>()).await;
        };
    }

    pub(super) use keyless_tests;

    /// Reads stay exact after the ancestor batches are dropped, because the
    /// journal batch retains every ancestor's items.
    #[boxed]
    pub(super) async fn run_dropped_ancestor_reads<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        // Commit one value so the chain has committed state below it.
        let seed = db
            .new_batch()
            .append(V::Value::make(0))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(seed).await.unwrap();
        db = db.commit().await.unwrap();

        // A three-level unapplied chain, two appends per level. Each level's
        // appends start at its parent's tip.
        let base_a = db.bounds().end;
        let a = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        let base_b = a.bounds().tip.size;
        let b = a
            .new_batch::<Sha256>()
            .append(V::Value::make(3))
            .append(V::Value::make(4))
            .merkleize(&db)
            .await
            .unwrap();
        let base_c = b.bounds().tip.size;
        let c = b
            .new_batch::<Sha256>()
            .append(V::Value::make(5))
            .merkleize(&db)
            .await
            .unwrap();
        let child = c.new_batch::<Sha256>();
        drop(a);
        drop(b);

        // Appended values across all three levels resolve from the retained items.
        let locs = [base_a, base_a + 1, base_b, base_b + 1, base_c];
        let expected: Vec<_> = (1..=5u64).map(|i| Some(V::Value::make(i))).collect();
        for (loc, expected) in locs.iter().zip(&expected) {
            assert_eq!(&c.get(*loc, &db).await.unwrap(), expected);
            assert_eq!(&child.get(*loc, &db).await.unwrap(), expected);
        }
        assert_eq!(c.get_many(&locs, &db).await.unwrap(), expected);
        assert_eq!(child.get_many(&locs, &db).await.unwrap(), expected);

        // Merkleizing the child returns `StaleBatch`, because its dropped ancestors are unapplied.
        assert!(matches!(child.merkleize(&db).await, Err(Error::StaleBatch)));

        // Applying the chain lands the same values the reads reported.
        let db = db.apply_batch(c).await.unwrap();
        for (loc, expected) in locs.iter().zip(&expected) {
            assert_eq!(&db.get(*loc).await.unwrap(), expected);
        }
        db.destroy().await.unwrap();
    }

    /// Reads below the inactivity floor, through the database or a batch, return
    /// `BelowInactivityFloor` however far the database has pruned, and a merkleized batch returns
    /// `LocationOutOfBounds` at or past its tip, like an unmerkleized one.
    #[boxed]
    pub(super) async fn run_reads_below_floor_refused<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        // Locations 1 and 2 hold appends, and the commit at 3 raises the floor to 2.
        let seed = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(2))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(seed).await.unwrap();
        db = db.commit().await.unwrap();

        // The database refuses a location below its floor that its journal still holds.
        assert_eq!(db.bounds().start, Location::new(0));
        assert!(matches!(
            db.get(Location::new(1)).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(1)
        ));
        assert_eq!(
            db.get(Location::new(2)).await.unwrap(),
            Some(V::Value::make(2))
        );
        assert!(matches!(
            db.get_many(&[Location::new(1), Location::new(2)]).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(1)
        ));
        assert_eq!(
            db.get_many(&[Location::new(2)]).await.unwrap(),
            vec![Some(V::Value::make(2))]
        );

        // Unordered locations are reported before a location below the floor.
        assert!(matches!(
            db.get_many(&[Location::new(1), Location::new(0)]).await,
            Err(Error::LocationOutOfOrder(first, second))
                if first == Location::new(1) && second == Location::new(0)
        ));

        // A batch built on the database uses its floor.
        let batch = db.new_batch();
        assert!(matches!(
            batch.get(Location::new(1), &db).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(1)
        ));
        assert_eq!(
            batch.get(Location::new(2), &db).await.unwrap(),
            Some(V::Value::make(2))
        );
        assert!(matches!(
            batch
                .get_many(&[Location::new(1), Location::new(2)], &db)
                .await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(1)
        ));

        // Unordered locations are reported before a location below the floor.
        assert!(matches!(
            batch
                .get_many(&[Location::new(1), Location::new(0)], &db)
                .await,
            Err(Error::LocationOutOfOrder(first, second))
                if first == Location::new(1) && second == Location::new(0)
        ));

        // A merkleized batch appending at 4 and raising the floor to 4 returns
        // `BelowInactivityFloor` for location 2.
        let parent = db
            .new_batch()
            .append(V::Value::make(3))
            .with_inactivity_floor(Location::new(4))
            .merkleize(&db)
            .await
            .unwrap();
        assert!(matches!(
            parent.get(Location::new(2), &db).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(2)
        ));
        assert_eq!(
            parent.get(Location::new(4), &db).await.unwrap(),
            Some(V::Value::make(3))
        );
        assert!(matches!(
            parent
                .get_many(&[Location::new(2), Location::new(4)], &db)
                .await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(2)
        ));
        assert!(matches!(
            parent
                .get_many(&[Location::new(3), Location::new(2)], &db)
                .await,
            Err(Error::LocationOutOfOrder(first, second))
                if first == Location::new(3) && second == Location::new(2)
        ));

        // A merkleized batch bounds reads by its own tip, like an unmerkleized one.
        let tip = parent.bounds().tip.size;
        assert!(matches!(
            parent.get(tip, &db).await,
            Err(Error::LocationOutOfBounds(loc, end)) if loc == tip && end == tip
        ));
        assert!(matches!(
            parent.get_many(&[Location::new(4), tip], &db).await,
            Err(Error::LocationOutOfBounds(loc, end)) if loc == tip && end == tip
        ));

        // Its unmerkleized child builds on the parent's floor.
        let child = parent.new_batch::<Sha256>();
        assert!(matches!(
            child.get(Location::new(3), &db).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(3)
        ));
        assert_eq!(
            child.get(Location::new(4), &db).await.unwrap(),
            Some(V::Value::make(3))
        );
        drop(child);

        // A pruned instance returns `BelowInactivityFloor` for the location, not `ItemPruned`.
        db = db.apply_batch(parent).await.unwrap();
        let mut batch = db.new_batch();
        for i in 10..22 {
            batch = batch.append(V::Value::make(i));
        }
        let floor = db.bounds().end + 12;
        let batch = batch.with_inactivity_floor(floor);
        let batch = batch.merkleize(&db).await.unwrap();
        db = db.apply_batch(batch).await.unwrap();
        db = db.commit().await.unwrap();
        db = db.prune(floor).await.unwrap();
        assert!(db.bounds().start > Location::new(2));
        assert!(matches!(
            db.new_batch().get(Location::new(2), &db).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(2)
        ));
        assert!(matches!(
            db.get(Location::new(2)).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(2)
        ));
        assert!(matches!(
            db.get_many(&[Location::new(2), floor]).await,
            Err(Error::BelowInactivityFloor(loc)) if loc == Location::new(2)
        ));
        db.destroy().await.unwrap();
    }

    /// A child built before its parent was applied merkleizes to the same root after the
    /// database prunes past the chain's recorded database boundary.
    #[boxed]
    pub(super) async fn run_merkleize_across_prune<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        // Seed committed state so the chain's recorded boundary sits above zero.
        let mut seed = db.new_batch();
        for i in 0..80 {
            seed = seed.append(V::Value::make(i));
        }
        let seed = seed.merkleize(&db).await.unwrap();
        db = db.apply_batch(seed).await.unwrap();
        db = db.commit().await.unwrap();

        // The parent declares a floor at its own commit, past the chain's recorded boundary.
        let parent_floor = db.bounds().end + 1;
        let parent = db
            .new_batch()
            .append(V::Value::make(100))
            .with_inactivity_floor(parent_floor)
            .merkleize(&db)
            .await
            .unwrap();

        // Two identical children built before the apply, appending enough that their merkleize
        // merges deep over the database's Merkle nodes.
        let build = |parent: &Arc<batch::MerkleizedBatch<F, _, V, S>>| {
            let mut child = parent.new_batch::<Sha256>();
            for i in 200..280 {
                child = child.append(V::Value::make(i));
            }
            child
        };
        let child = build(&parent);
        let expected = build(&parent).merkleize(&db).await.unwrap().root();

        // Apply the parent and prune to its floor.
        let db = db.apply_batch(parent).await.unwrap();
        let db = db.commit().await.unwrap();
        let floor = db.inactivity_floor();
        let db = db.prune(floor).await.unwrap();
        assert!(*db.bounds().start > 0, "the prune must remove history");

        // The child built before the apply still merkleizes to the same root.
        let merkleized = child.merkleize(&db).await.unwrap();
        assert_eq!(merkleized.root(), expected);
        db.destroy().await.unwrap();
    }

    /// Once a sibling batch is applied, reads through the other sibling and its child return
    /// `StaleRead`, while merkleizing the child and applying the other sibling return `StaleBatch`.
    #[boxed]
    pub(super) async fn run_stale_fork_refuses<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        // Commit one value so the siblings have committed state to read.
        let merkleized = db
            .new_batch()
            .append(V::Value::make(0))
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(merkleized).await.unwrap();
        db = db.commit().await.unwrap();

        let winner = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let loser = db
            .new_batch()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        assert_eq!(winner.bounds().tip.size, loser.bounds().tip.size);
        assert_ne!(winner.root(), loser.root());

        let child = loser.new_batch::<Sha256>().append(V::Value::make(3));
        let direct = db.new_batch().append(V::Value::make(4));
        let committed = Location::new(0);
        let db = db.apply_batch(winner).await.unwrap();

        // A batch built directly on the database before the apply is stale too.
        assert!(matches!(
            direct.get(committed, &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            direct.get_many(&[committed], &db).await,
            Err(Error::StaleRead)
        ));

        assert!(matches!(
            child.get(committed, &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            child.get_many(&[committed], &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            loser.get(committed, &db).await,
            Err(Error::StaleRead)
        ));

        // The compatibility check precedes every other read argument check, so reads of no
        // locations, of a location at the reader's end, and of unordered locations all return
        // `StaleRead`.
        assert!(matches!(
            child.get_many(&[], &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            loser.get_many(&[], &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            child.get(child.size(), &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            loser.get(loser.bounds().tip.size, &db).await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(
            child
                .get_many(&[Location::new(1), Location::new(0)], &db)
                .await,
            Err(Error::StaleRead)
        ));
        assert!(matches!(child.merkleize(&db).await, Err(Error::StaleBatch)));
        assert!(matches!(db.validate_batch(&loser), Err(Error::StaleBatch)));
        db.destroy().await.unwrap();
    }

    /// A snapshot serves what the database served at capture while the database raises its
    /// inactivity floor past the captured operations and prunes past them.
    #[boxed]
    pub(super) async fn run_snapshot<F: Family, V, C, S: Strategy>(db: TestDb<F, V, C, Sha256, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>> + Snapshottable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        let append = async |db: TestDb<F, V, C, Sha256, S>, values: Range<u64>, floor| {
            let mut batch = db.new_batch().with_inactivity_floor(floor);
            for i in values {
                batch = batch.append(V::Value::make(i));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db.apply_batch(merkleized).await.unwrap()
        };
        let floor = db.inactivity_floor();
        let db = append(db, 0..10, floor).await;
        let earlier = db.bounds().end;
        let db = append(db, 10..20, floor).await;
        let latest = db.bounds().end;
        let requests = snapshot_requests(earlier, latest);
        let expected = serve_encoded(&db, &requests).await;
        let (db, snapshot) = db.snapshot().await.unwrap();

        let db = append(db, 20..40, latest).await;
        let db = db.commit().await.unwrap();
        let boundary = db.sync_boundary();
        let db = db.prune(boundary).await.unwrap();
        assert!(db.bounds().start > Location::new(4));
        assert_snapshot_serves(&snapshot, &requests, &expected, latest).await;

        db.destroy().await.unwrap();
    }
    /// Applying a batch's child moves the database to a state outside the parent's chain, so
    /// reads through the parent return `StaleRead` while the child keeps reading.
    #[boxed]
    pub(super) async fn run_descendant_apply_makes_parent_reads_stale<
        F: Family,
        V,
        C,
        S: Strategy,
    >(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let loc = Location::new(1);
        assert_eq!(parent.get(loc, &db).await.unwrap(), Some(V::Value::make(1)));
        let child = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(child.clone()).await.unwrap();
        assert_eq!(child.get(loc, &db).await.unwrap(), Some(V::Value::make(1)));
        assert!(matches!(parent.get(loc, &db).await, Err(Error::StaleRead)));
        assert!(matches!(
            parent.get_many(&[loc], &db).await,
            Err(Error::StaleRead)
        ));
        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_merkleize_foreign_db<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
        foreign: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let batch = db
            .new_batch()
            .append(V::Value::make(11))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(batch).await.unwrap();
        let batch = foreign
            .new_batch()
            .append(V::Value::make(99))
            .merkleize(&foreign)
            .await
            .unwrap();
        let foreign = foreign.apply_batch(batch).await.unwrap();
        assert_eq!(db.bounds().end, foreign.bounds().end);
        assert_ne!(db.root(), foreign.root());

        let batch = db.new_batch().append(V::Value::make(22));
        assert!(matches!(
            batch.merkleize(&foreign).await,
            Err(Error::StaleBatch)
        ));

        // A child must also reject a database outside its ancestor chain.
        let parent = db
            .new_batch()
            .append(V::Value::make(33))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent.new_batch::<Sha256>().append(V::Value::make(44));
        assert!(matches!(
            child.merkleize(&foreign).await,
            Err(Error::StaleBatch)
        ));
        db.destroy().await.unwrap();
        foreign.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_merkleize_stale_sibling<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let direct = db.new_batch().append(V::Value::make(11));
        let sibling = db
            .new_batch()
            .append(V::Value::make(22))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(sibling).await.unwrap();
        let direct_result = direct.merkleize(&db).await;

        let parent = db
            .new_batch()
            .append(V::Value::make(33))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent.new_batch::<Sha256>().append(V::Value::make(44));
        let sibling = db
            .new_batch()
            .append(V::Value::make(55))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(sibling).await.unwrap();
        let child_result = child.merkleize(&db).await;

        db.destroy().await.unwrap();
        assert!(matches!(direct_result, Err(Error::StaleBatch)));
        assert!(matches!(child_result, Err(Error::StaleBatch)));
    }

    #[boxed]
    pub(super) async fn run_merkleize_ancestor_states<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let grandparent = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let parent = grandparent
            .new_batch::<Sha256>()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        let pending = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(3))
            .merkleize(&db)
            .await
            .unwrap();

        // The database may advance to a held intermediate ancestor.
        let db = db.apply_batch(Arc::clone(&grandparent)).await.unwrap();
        let applied = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(3))
            .merkleize(&db)
            .await
            .unwrap();
        assert_eq!(pending.root(), applied.root());

        // Once that ancestor is dropped, its commitment becomes the effective boundary.
        drop(grandparent);
        let retired = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(3))
            .merkleize(&db)
            .await
            .unwrap();
        assert_eq!(retired.bounds().db, db.to_batch().bounds().db);
        assert_eq!(pending.root(), retired.root());

        // A child created before its immediate parent is applied still merkleizes and applies
        // afterward.
        let child = parent.new_batch::<Sha256>().append(V::Value::make(3));
        let db = db.apply_batch(parent).await.unwrap();
        let child = child.merkleize(&db).await.unwrap();
        assert_eq!(pending.root(), child.root());
        let db = db.apply_batch(child).await.unwrap();
        let (proof, ops) = db.proof(Location::new(0), NZU64!(100)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(Location::new(0), &ops, &db.root()));
        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_empty<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let bounds = db.bounds();
        assert_eq!(bounds.end, 1); // initial commit should exist
        assert_eq!(bounds.start, Location::new(0));
        assert_eq!(db.get_metadata().await.unwrap(), None);
        assert_eq!(db.bounds().end - 1, Location::new(0));

        // Make sure closing/reopening gets us back to the same state, even after adding an uncommitted op.
        let root = db.root();
        {
            db.new_batch().append(V::Value::make(1));

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);

        let db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(db.root(), root);
        assert_eq!(db.bounds().end, 1);
        assert_eq!(db.get_metadata().await.unwrap(), None);

        // Test calling commit on an empty db which should make it (durably) non-empty.
        let metadata = V::Value::make(99);
        let merkleized = db
            .new_batch()
            .with_metadata(Some(metadata.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.bounds().end, 2); // 2 commit ops
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata.clone()));
        assert_eq!(
            db.get(Location::new(1)).await.unwrap(),
            Some(metadata.clone())
        ); // the commit op
        let root = db.root();

        // Commit op should remain after reopen even without clean shutdown.
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 3)).await;
        assert_eq!(db.bounds().end, 2); // commit op should remain after re-open.
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata));
        assert_eq!(db.root(), root);
        assert_eq!(db.bounds().end - 1, Location::new(1));

        db.destroy().await.unwrap();
    }

    /// `operations()` must cover exactly the batch's own applied range and match the
    /// operations a post-apply `historical_proof` recovers from the log, for a db-based
    /// batch and for a chained batch applied after its ancestor.
    #[boxed]
    pub(super) async fn run_operations_match_applied_log<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared + PartialEq + core::fmt::Debug,
    {
        let seed = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        let (seed_start, seed_ops) = seed.operations();
        let seed_root = seed.root();
        let seed_proof = seed.proof(&db).unwrap();
        let seed_pins = seed.pinned_nodes(&db).unwrap();
        let applied_start = db.bounds().end;
        let db = db.apply_batch(seed).await.unwrap();
        let seed_range = applied_start..db.bounds().end;
        assert_eq!(seed_start, seed_range.start);
        assert_eq!(*seed_start + seed_ops.len() as u64, *seed_range.end);

        // A chained batch's operations are its own suffix only.
        let parent = db
            .new_batch()
            .append(V::Value::make(3))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent
            .new_batch::<H>()
            .append(V::Value::make(4))
            .merkleize(&db)
            .await
            .unwrap();
        let (parent_start, parent_ops) = parent.operations();
        let (child_start, child_ops) = child.operations();
        let (parent_root, child_root) = (parent.root(), child.root());
        let (parent_pins, child_pins) = (
            parent.pinned_nodes(&db).unwrap(),
            child.pinned_nodes(&db).unwrap(),
        );
        let (parent_proof, child_proof) = (parent.proof(&db).unwrap(), child.proof(&db).unwrap());
        let applied_start = db.bounds().end;
        let db = db.apply_batch(parent).await.unwrap();
        let parent_range = applied_start..db.bounds().end;

        // With the database at the parent's tip, the child's proof and pinned nodes are
        // unchanged.
        assert_eq!(child.proof(&db).unwrap(), child_proof);
        assert_eq!(child.pinned_nodes(&db).unwrap(), child_pins);
        let applied_start = db.bounds().end;
        let db = db.apply_batch(child).await.unwrap();
        let child_range = applied_start..db.bounds().end;
        assert_eq!(parent_start, parent_range.start);
        assert_eq!(*parent_start + parent_ops.len() as u64, *parent_range.end);
        assert_eq!(child_start, child_range.start);
        assert_eq!(*child_start + child_ops.len() as u64, *child_range.end);

        // A write-free batch still captures its commit-only suffix.
        let empty = db.new_batch().merkleize(&db).await.unwrap();
        let (empty_start, empty_ops) = empty.operations();
        let (empty_root, empty_proof) = (empty.root(), empty.proof(&db).unwrap());
        let empty_pins = empty.pinned_nodes(&db).unwrap();
        let applied_start = db.bounds().end;
        let db = db.apply_batch(empty).await.unwrap();
        let empty_range = applied_start..db.bounds().end;
        assert_eq!(empty_start, empty_range.start);
        assert_eq!(*empty_start + empty_ops.len() as u64, *empty_range.end);

        // Every captured delta and proof must match what the log recovers for its
        // range, and verify against the batch's own root with and without the pins.
        for (start, ops, proof, pins, root) in [
            (seed_start, seed_ops, seed_proof, seed_pins, seed_root),
            (
                parent_start,
                parent_ops,
                parent_proof,
                parent_pins,
                parent_root,
            ),
            (child_start, child_ops, child_proof, child_pins, child_root),
            (empty_start, empty_ops, empty_proof, empty_pins, empty_root),
        ] {
            let len = core::num::NonZeroU64::new(ops.len() as u64).unwrap();
            let end = Location::new(*start + ops.len() as u64);
            let (log_proof, log_ops) = db.historical_proof(end, start, len).await.unwrap();
            assert_eq!(log_ops, *ops);
            assert_eq!(log_proof, proof);
            assert!(proof.verify::<H, _>(start, ops.iter(), &root));
            assert!(proof.verify_with_pinned_nodes::<H, _>(start, ops.iter(), &pins, &root));
        }

        // Flushing the applied batch prunes the store to its peaks. The late batch's base is
        // mid-mountain, so its artifacts return `ElementPruned` rather than unverifiable data.
        let late = db
            .new_batch()
            .append(V::Value::make(5))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(Arc::clone(&late)).await.unwrap();
        let db = db.commit().await.unwrap();
        assert!(matches!(
            late.proof(&db),
            Err(commonware_storage::qmdb::Error::Merkle(
                commonware_storage::merkle::Error::ElementPruned(_)
            ))
        ));
        assert!(matches!(
            late.pinned_nodes(&db),
            Err(commonware_storage::qmdb::Error::Merkle(
                commonware_storage::merkle::Error::ElementPruned(_)
            ))
        ));

        // A batch built on the flushed store reads every node below it from the pinned peaks.
        let flushed = db
            .new_batch()
            .append(V::Value::make(6))
            .merkleize(&db)
            .await
            .unwrap();
        let (flushed_start, flushed_ops) = flushed.operations();
        let flushed_root = flushed.root();
        let flushed_proof = flushed.proof(&db).unwrap();
        let flushed_pins = flushed.pinned_nodes(&db).unwrap();
        assert!(flushed_proof.verify_with_pinned_nodes::<H, _>(
            flushed_start,
            flushed_ops.iter(),
            &flushed_pins,
            &flushed_root
        ));
        let applied_start = db.bounds().end;
        let db = db.apply_batch(flushed).await.unwrap();
        let flushed_range = applied_start..db.bounds().end;
        assert_eq!(flushed_start, flushed_range.start);
        assert_eq!(
            *flushed_start + flushed_ops.len() as u64,
            *flushed_range.end
        );

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_commit_after_sync_recovery<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let value0 = V::Value::make(10);
        let value1 = V::Value::make(20);

        // Commit and sync the first append so recovery has an older durable boundary.
        let first_loc = Location::new(1);
        let merkleized = db
            .new_batch()
            .append(value0.clone())
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        let db = db.sync().await.unwrap();

        // Commit the next append without syncing; reopen must replay it from the journal.
        let second_loc = db.bounds().end;
        let merkleized = db
            .new_batch()
            .append(value1.clone())
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        let committed_bounds = db.bounds();
        let committed_root = db.root();
        drop(db);

        let db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(db.bounds(), committed_bounds);
        assert_eq!(db.root(), committed_root);
        assert_eq!(db.get(first_loc).await.unwrap(), Some(value0));
        assert_eq!(db.get(second_loc).await.unwrap(), Some(value1));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_build_basic<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        mut db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Build a db with 2 values and make sure we can get them back.
        let v1 = V::Value::make(1);
        let v2 = V::Value::make(2);

        {
            let batch = db.new_batch();
            let loc1 = batch.size();
            let batch = batch.append(v1.clone());
            let loc2 = batch.size();
            let batch = batch.append(v2.clone());
            assert_eq!(loc1, Location::new(1));
            assert_eq!(loc2, Location::new(2));
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }

        // Make sure closing/reopening gets us back to the same state.
        assert_eq!(db.bounds().end, 4); // 2 appends, 1 commit + 1 initial commit
        assert_eq!(db.get_metadata().await.unwrap(), None);
        assert_eq!(db.get(Location::new(3)).await.unwrap(), None); // the commit op
        let root = db.root();
        db.sync().await.unwrap();

        let db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(db.bounds().end, 4);
        assert_eq!(db.root(), root);
        assert_eq!(db.get(Location::new(1)).await.unwrap().unwrap(), v1);
        assert_eq!(db.get(Location::new(2)).await.unwrap().unwrap(), v2);

        // Make sure commit operation remains after drop/reopen.
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 3)).await;
        assert_eq!(db.bounds().end, 4);
        assert_eq!(db.root(), root);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_recovery<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let root = db.root();
        const ELEMENTS: u64 = 100;

        // Create uncommitted appends then simulate failure.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        // Should rollback to the previous root.
        let mut db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(root, db.root());

        // Apply the updates and commit them this time.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 100));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();
        let root = db.root();

        // Create uncommitted appends then simulate failure.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 200));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        // Should rollback to the previous root.
        let mut db = reopen(context.child("db").with_attribute("index", 3)).await;
        assert_eq!(root, db.root());

        // Apply the updates and commit them this time.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 300));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();
        let root = db.root();

        // Make sure we can reopen and get back to the same state.
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 4)).await;
        assert_eq!(db.bounds().end, 2 * ELEMENTS + 3);
        assert_eq!(db.root(), root);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_proof<F: Family, V, C, S: Strategy>(mut db: TestDb<F, V, C, Sha256, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        const ELEMENTS: u64 = 50;

        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let root = db.root();

        let (proof, ops) = db.proof(Location::new(0), NZU64!(100)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(Location::new(0), &ops, &root));
        assert_eq!(ops.len() as u64, 1 + ELEMENTS + 1);

        let (proof, ops) = db.proof(Location::new(10), NZU64!(5)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(Location::new(10), &ops, &root));
        assert_eq!(ops.len(), 5);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_metadata<F: Family, V, C, H, S: Strategy>(db: TestDb<F, V, C, H, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let metadata = V::Value::make(99);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .with_metadata(Some(metadata.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata));

        let merkleized = db.new_batch().merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.get_metadata().await.unwrap(), None);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_pruning<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Initial floor is 0, so pruning past 0 should fail.
        assert_eq!(db.inactivity_floor(), Location::new(0));
        let result = db.prune(Location::new(1)).await;
        assert!(
            matches!(result, Err(Error::PruneBeyondMinRequired(prune_loc, floor))
                if prune_loc == Location::new(1) && floor == Location::new(0))
        );

        let db = reopen(context.child("reopen_empty")).await;

        // Add values and commit, advancing the floor to the new commit location.
        let first_commit_loc = Location::<F>::new(3);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(first_commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.bounds().end - 1, first_commit_loc);
        assert_eq!(db.inactivity_floor(), first_commit_loc);

        // Append one more, advancing the floor with it.
        let second_commit_loc = Location::<F>::new(5);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(3))
            .with_inactivity_floor(second_commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        // Valid prune: up to the floor (previous commit location).
        let root = db.root();
        let db = db.prune(first_commit_loc).await.unwrap();
        assert_eq!(db.root(), root);

        // Pruning beyond the current floor fails.
        let new_floor = db.inactivity_floor();
        let beyond = new_floor + 1;
        let result = db.prune(beyond).await;
        assert!(
            matches!(result, Err(Error::PruneBeyondMinRequired(prune_loc, floor))
                if prune_loc == beyond && floor == new_floor)
        );
    }

    #[boxed]
    pub(super) async fn run_empty_db_recovery<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let root = db.root();
        const ELEMENTS: u64 = 200;

        // Reopen DB without clean shutdown and make sure the state is the same.
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(db.bounds().end, 1); // initial commit should exist
        assert_eq!(db.root(), root);

        // Simulate failure after inserting operations without a commit.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 3)).await;
        assert_eq!(db.bounds().end, 1); // initial commit should exist
        assert_eq!(db.root(), root);

        // Repeat: simulate failure after inserting operations without a commit.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 500));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 4)).await;
        assert_eq!(db.bounds().end, 1); // initial commit should exist
        assert_eq!(db.root(), root);

        // One last check: multiple batches of uncommitted appends.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS * 3 {
                batch = batch.append(V::Value::make(i + 1000));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        let mut db = reopen(context.child("db").with_attribute("index", 5)).await;
        assert_eq!(db.bounds().end, 1); // initial commit should exist
        assert_eq!(db.root(), root);
        assert_eq!(db.bounds().end - 1, Location::new(0));

        // Apply the ops one last time but fully commit them this time, then clean up.
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 2000));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        db.commit().await.unwrap();
        let db = reopen(context.child("db").with_attribute("index", 6)).await;
        assert!(db.bounds().end > 1);
        assert_ne!(db.root(), root);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_replay_with_trailing_appends<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        mut db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Add some initial operations and commit.
        {
            let mut batch = db.new_batch();
            for i in 0..10u64 {
                batch = batch.append(V::Value::make(i));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();
        let committed_root = db.root();
        let committed_size = db.bounds().end;

        // Add exactly one more append (uncommitted).
        {
            db.new_batch().append(V::Value::make(99));

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);

        // Reopen and verify correct recovery.
        let mut db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(
            db.bounds().end,
            committed_size,
            "Should recover to last commit"
        );
        assert_eq!(db.root(), committed_root, "Root should match last commit");
        assert_eq!(
            db.bounds().end - 1,
            committed_size - 1,
            "Last commit location should be correct"
        );

        // Verify we can append and commit new data after recovery.
        let new_value = V::Value::make(77);
        {
            let batch = db.new_batch();
            let loc = batch.size();
            let batch = batch.append(new_value.clone());
            assert_eq!(
                loc, committed_size,
                "New append should get the expected location"
            );
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();

        assert_eq!(db.get(committed_size).await.unwrap(), Some(new_value));

        let new_committed_root = db.root();
        let new_committed_size = db.bounds().end;

        // Add multiple uncommitted appends.
        {
            let mut batch = db.new_batch();
            for i in 0..5u64 {
                batch = batch.append(V::Value::make(200 + i));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);

        // Reopen and verify correct recovery.
        let db = reopen(context.child("db").with_attribute("index", 3)).await;
        assert_eq!(
            db.bounds().end,
            new_committed_size,
            "Should recover to last commit with multiple trailing appends"
        );
        assert_eq!(
            db.root(),
            new_committed_root,
            "Root should match last commit after multiple appends"
        );
        assert_eq!(
            db.bounds().end - 1,
            new_committed_size - 1,
            "Last commit location should be correct after multiple appends"
        );

        db.destroy().await.unwrap();
    }

    /// `get_many` on the DB and on unmerkleized/merkleized batches returns
    /// results consistent with individual `get` calls, and rejects locations that
    /// are not strictly increasing or out of bounds.
    #[boxed]
    pub(super) async fn run_get_many<F: Family, V, C, S: Strategy>(db: TestDb<F, V, C, Sha256, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let v1 = V::Value::make(1);
        let v2 = V::Value::make(2);
        let v3 = V::Value::make(3);

        // Commit v1 and v2 to disk.
        let batch = db.new_batch();
        let loc1 = batch.size();
        let batch = batch.append(v1.clone());
        let loc2 = batch.size();
        let batch = batch.append(v2.clone());
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();

        // DB-level get_many.
        let results = db.get_many(&[loc1, loc2]).await.unwrap();
        assert_eq!(results, vec![Some(v1.clone()), Some(v2.clone())]);

        // Empty input.
        let results = db.get_many(&[]).await.unwrap();
        assert!(results.is_empty());

        // Decreasing and repeated locations are rejected.
        assert!(matches!(
            db.get_many(&[loc2, loc1]).await,
            Err(Error::LocationOutOfOrder(first, second)) if first == loc2 && second == loc1
        ));
        assert!(matches!(
            db.get_many(&[loc1, loc1]).await,
            Err(Error::LocationOutOfOrder(..))
        ));

        // An out-of-bounds location is rejected even when it follows valid ones.
        let end = db.bounds().end;
        assert!(matches!(
            db.get_many(&[loc1, end]).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == end && bound == end
        ));

        // Unmerkleized batch: pending appends + DB fallthrough.
        let batch = db.new_batch();
        let loc3 = batch.size();
        let batch = batch.append(v3.clone());
        let results = batch.get_many(&[loc1, loc3], &db).await.unwrap();
        assert_eq!(results, vec![Some(v1.clone()), Some(v3.clone())]);
        assert!(matches!(
            batch.get_many(&[loc3, loc1], &db).await,
            Err(Error::LocationOutOfOrder(..))
        ));
        let end = batch.size();
        assert!(matches!(
            batch.get_many(&[loc1, end], &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == end && bound == end
        ));

        // Merkleized batch: parent chain + DB fallthrough.
        let parent = db.new_batch();
        let parent_loc = parent.size();
        let parent = parent.append(v3.clone()).merkleize(&db).await.unwrap();
        let results = parent.get_many(&[loc1, parent_loc], &db).await.unwrap();
        assert_eq!(results, vec![Some(v1.clone()), Some(v3.clone())]);
        assert!(matches!(
            parent.get_many(&[parent_loc, loc1], &db).await,
            Err(Error::LocationOutOfOrder(..))
        ));
        let end = parent.bounds().tip.size;
        assert!(matches!(
            parent.get_many(&[loc1, end], &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == end && bound == end
        ));
        let child = parent.new_batch::<Sha256>().append(V::Value::make(4));
        let results = child.get_many(&[loc1, loc2], &db).await.unwrap();
        assert_eq!(results, vec![Some(v1.clone()), Some(v2.clone())]);
        assert!(matches!(
            child.get_many(&[loc2, loc1], &db).await,
            Err(Error::LocationOutOfOrder(..))
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_chained<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let v1 = V::Value::make(10);
        let v2 = V::Value::make(20);
        let v3 = V::Value::make(30);

        let parent = db.new_batch();
        let loc1 = parent.size();
        let parent = parent.append(v1.clone());
        let parent_m = parent.merkleize(&db).await.unwrap();

        let child = parent_m.new_batch::<Sha256>();
        let loc2 = child.size();
        let child = child.append(v2.clone());
        let loc3 = child.size();
        let child = child.append(v3.clone());
        let child_m = child.merkleize(&db).await.unwrap();
        let child_root = child_m.root();

        let db = db.apply_batch(child_m).await.unwrap();
        let db = db.commit().await.unwrap();

        assert_eq!(db.root(), child_root);
        assert_eq!(db.get(loc1).await.unwrap(), Some(v1));
        assert_eq!(db.get(loc2).await.unwrap(), Some(v2));
        assert_eq!(db.get(loc3).await.unwrap(), Some(v3));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_stale_batch<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let batch_a = db
            .new_batch()
            .append(V::Value::make(10))
            .merkleize(&db)
            .await
            .unwrap();
        let batch_b = db
            .new_batch()
            .append(V::Value::make(20))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(batch_a).await.unwrap();
        let db = db.commit().await.unwrap();
        let root = db.root();
        let last_commit_loc = db.bounds().end - 1;

        let result = db.apply_batch(batch_b).await;
        assert!(matches!(result, Err(Error::StaleBatch)));

        // The rejection mutated nothing: reopening recovers the committed state.
        let db = reopen(context.child("reopen")).await;
        assert_eq!(db.root(), root);
        assert_eq!(db.bounds().end - 1, last_commit_loc);
        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_partial_ancestor_commit<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Chain: DB <- A <- B <- C
        let a = db
            .new_batch()
            .append(V::Value::make(10))
            .merkleize(&db)
            .await
            .unwrap();
        let b = a
            .new_batch::<H>()
            .append(V::Value::make(20))
            .merkleize(&db)
            .await
            .unwrap();
        let c = b
            .new_batch::<H>()
            .append(V::Value::make(30))
            .merkleize(&db)
            .await
            .unwrap();

        let expected_root = c.root();

        // Apply only A, then apply C directly (B's items applied via ancestor batches).
        let db = db.apply_batch(a).await.unwrap();
        let db = db.apply_batch(c).await.unwrap();

        // Root must match what the full chain produces.
        assert_eq!(db.root(), expected_root);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_delayed_merkleize_after_ancestor_apply<
        F: Family,
        V,
        C,
        H,
        S: Strategy,
    >(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let a = db
            .new_batch()
            .append(V::Value::make(10))
            .merkleize(&db)
            .await
            .unwrap();
        let b = a
            .new_batch::<H>()
            .append(V::Value::make(20))
            .merkleize(&db)
            .await
            .unwrap();
        let c = b.new_batch::<H>().append(V::Value::make(30));

        let db = db.apply_batch(a).await.unwrap();
        let c = c.merkleize(&db).await.unwrap();
        let expected_root = c.root();
        let db = db.apply_batch(c).await.unwrap();

        assert_eq!(db.root(), expected_root);
        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_to_batch<F: Family, V, C, S: Strategy>(db: TestDb<F, V, C, Sha256, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let batch = db.new_batch();
        let loc1 = batch.size();
        let batch = batch.append(V::Value::make(10));
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        let view = db.to_batch();
        assert_eq!(view.root(), db.root());

        let child_batch = view.new_batch::<Sha256>();
        let loc2 = child_batch.size();
        let child_batch = child_batch.append(V::Value::make(20));
        let merkleized = child_batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        assert_eq!(db.get(loc1).await.unwrap(), Some(V::Value::make(10)));
        assert_eq!(db.get(loc2).await.unwrap(), Some(V::Value::make(20)));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_non_empty_recovery<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        mut db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Append many values then commit, advancing the floor to the new commit so we can
        // later prune up to it.
        const ELEMENTS: u64 = 200;
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }
            let new_commit = db.bounds().end + ELEMENTS;
            let batch = batch.with_inactivity_floor(new_commit);
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();
        let root = db.root();
        let op_count = db.bounds().end;

        // Reopen DB without clean shutdown and make sure the state is the same.
        drop(db);
        let db = reopen(context.child("db").with_attribute("index", 2)).await;
        assert_eq!(db.bounds().end, op_count);
        assert_eq!(db.root(), root);
        assert_eq!(db.bounds().end - 1, op_count - 1);
        drop(db);

        // Insert many operations without commit, then simulate failure.
        let db = reopen(context.child("recovery_a")).await;
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 1000));
            }

            // Don't merkleize/apply, to simulate a failed commit
        }
        drop(db);
        let db = reopen(context.child("recovery_b")).await;
        assert_eq!(db.bounds().end, op_count);
        assert_eq!(db.root(), root);
        drop(db);

        // Repeat after pruning to the last commit.
        let db = reopen(context.child("db").with_attribute("index", 3)).await;
        let last_commit = db.bounds().end - 1;
        let db = db.prune(last_commit).await.unwrap();
        assert_eq!(db.bounds().end, op_count);
        assert_eq!(db.root(), root);
        db.sync().await.unwrap();

        let db = reopen(context.child("recovery_c")).await;
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 2000));
            }
        }
        drop(db);
        let db = reopen(context.child("recovery_d")).await;
        assert_eq!(db.bounds().end, op_count);
        assert_eq!(db.root(), root);
        drop(db);

        // Apply the ops one last time but fully commit them this time, then clean up.
        let mut db = reopen(context.child("db").with_attribute("index", 4)).await;
        {
            let mut batch = db.new_batch();
            for i in 0..ELEMENTS {
                batch = batch.append(V::Value::make(i + 3000));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        db.commit().await.unwrap();
        let db = reopen(context.child("db").with_attribute("index", 5)).await;
        let bounds = db.bounds();
        assert!(bounds.end > op_count);
        assert_ne!(db.root(), root);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_proof_comprehensive<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        // Build a db with some values.
        const ELEMENTS: u64 = 100;
        {
            let mut batch = db.new_batch();
            for i in 0u64..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }

        // Size two ends at the first append.
        for size in [Location::new(0), Location::new(2)] {
            let result = db.historical_proof(size, Location::new(0), NZU64!(1)).await;
            assert!(
                matches!(result, Err(Error::NotCommitBoundary(actual)) if actual == size),
                "expected NotCommitBoundary({size}), got {result:?}"
            );
        }

        // Test that historical proof fails with op_count > number of operations.
        assert!(matches!(
            db.historical_proof(db.bounds().end + 1, Location::new(5), NZU64!(10))
                .await,
            Err(Error::<F>::Merkle(
                commonware_storage::merkle::Error::RangeOutOfBounds(_)
            ))
        ));

        let root = db.root();

        for (start_loc, max_ops) in [
            (0, 10),
            (10, 5),
            (50, 20),
            (90, 15),
            (0, 1),
            (ELEMENTS - 1, 1),
            (ELEMENTS, 1),
        ] {
            let (proof, ops) = db
                .proof(Location::new(start_loc), NZU64!(max_ops))
                .await
                .unwrap();
            assert!(
                proof.verify::<Sha256, _>(Location::new(start_loc), &ops, &root),
                "Failed to verify proof for range starting at {start_loc} with max {max_ops} ops",
            );
            let expected_ops = std::cmp::min(max_ops, *db.bounds().end - start_loc);
            assert_eq!(ops.len() as u64, expected_ops);

            let wrong_root = Sha256::hash(&[&[0xFF; 32]]);
            assert!(!proof.verify::<Sha256, _>(Location::new(start_loc), &ops, &wrong_root));
            if start_loc > 0 {
                assert!(!proof.verify::<Sha256, _>(Location::new(start_loc - 1), &ops, &root));
            }
        }

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_proof_with_pruning<F: Family, V, C, S: Strategy>(
        context: deterministic::Context,
        mut db: TestDb<F, V, C, Sha256, S>,
        reopen: Reopen<TestDb<F, V, C, Sha256, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        const ELEMENTS: u64 = 100;
        {
            let mut batch = db.new_batch();
            for i in 0u64..ELEMENTS {
                batch = batch.append(V::Value::make(i));
            }
            let new_commit = db.bounds().end + ELEMENTS;
            let batch = batch.with_inactivity_floor(new_commit);
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }

        {
            let mut batch = db.new_batch();
            for i in ELEMENTS..ELEMENTS * 2 {
                batch = batch.append(V::Value::make(i));
            }
            let new_commit = db.bounds().end + ELEMENTS;
            let batch = batch.with_inactivity_floor(new_commit);
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let root = db.root();

        const PRUNE_LOC: u64 = 30;
        let db = db.prune(Location::new(PRUNE_LOC)).await.unwrap();
        let oldest_retained = db.bounds().start;
        assert_eq!(db.root(), root);

        db.sync().await.unwrap();
        let db = reopen(context).await;
        assert_eq!(db.root(), root);

        for (start_loc, max_ops) in [
            (oldest_retained, 10),
            (Location::new(50), 20),
            (Location::new(150), 10),
            (Location::new(190), 15),
        ] {
            if start_loc < oldest_retained {
                continue;
            }
            let (proof, ops) = db.proof(start_loc, NZU64!(max_ops)).await.unwrap();
            assert!(proof.verify::<Sha256, _>(start_loc, &ops, &root));
        }

        let aggressive_prune: Location<F> = Location::new(150);
        let db = db.prune(aggressive_prune).await.unwrap();

        let new_oldest = db.bounds().start;
        let (proof, ops) = db.proof(new_oldest, NZU64!(20)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(new_oldest, &ops, &root));

        let almost_all = db.bounds().end - 5;
        let db = db.prune(almost_all).await.unwrap();
        let final_oldest = db.bounds().start;
        if final_oldest < db.bounds().end {
            let (final_proof, final_ops) = db.proof(final_oldest, NZU64!(10)).await.unwrap();
            assert!(final_proof.verify::<Sha256, _>(final_oldest, &final_ops, &root));
        }

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_get_out_of_bounds<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        assert!(db.get(Location::new(0)).await.unwrap().is_none());

        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        assert_eq!(
            db.get(Location::new(1)).await.unwrap(),
            Some(V::Value::make(1))
        );
        assert!(db.get(Location::new(3)).await.unwrap().is_none());
        assert!(matches!(
            db.get(Location::new(4)).await,
            Err(Error::LocationOutOfBounds(loc, size))
                if loc == Location::new(4) && size == Location::new(4)
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_get_pruned<F: Family, V, C, H, S: Strategy>(
        mut db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let mut round = 0u64;
        while db.bounds().start == Location::new(0) {
            round += 1;
            assert!(round <= 64, "failed to prune any history");
            db = commit_appends(db, (0..16).map(|i| V::Value::make(round * 100 + i)), None).await;
            let last_commit = db.bounds().end - 1;
            db = db.prune(last_commit).await.unwrap();
        }

        // A pruned location and the last location below the floor, which pruning may have left
        // in the journal, are refused alike.
        let floor = db.inactivity_floor();
        let pruned = db.bounds().start - 1;
        for loc in [pruned, floor - 1] {
            assert!(matches!(
                db.get(loc).await,
                Err(Error::BelowInactivityFloor(refused)) if refused == loc
            ));
            assert!(matches!(
                db.get_many(&[loc, floor]).await,
                Err(Error::BelowInactivityFloor(refused)) if refused == loc
            ));
        }
        db.get(floor).await.unwrap();
        db.get_many(&[floor]).await.unwrap();

        db.destroy().await.unwrap();
    }

    /// A database opened at an earlier commit can have its floor below its retained start. Reads
    /// of a location between the two return `ItemPruned`, not `BelowInactivityFloor`.
    #[boxed]
    pub(super) async fn run_get_pruned_above_floor<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        mut db: TestDb<F, V, C, H, S>,
        bounded: BoundedOpen<TestDb<F, V, C, H, S>, F>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Two commits hold the floor at zero.
        for round in 0..2u64 {
            let mut batch = db.new_batch();
            for i in 0..16 {
                batch = batch.append(V::Value::make(round * 100 + i));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        db = db.commit().await.unwrap();
        let earlier_size = db.bounds().end;
        let earlier_commit = earlier_size - 1;

        // A third commit raises the floor to the second, and pruning there drops early appends.
        let merkleized = db
            .new_batch()
            .with_inactivity_floor(earlier_commit)
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(merkleized).await.unwrap();
        db = db.commit().await.unwrap();
        db = db.prune(earlier_commit).await.unwrap();
        drop(db);

        // Opening at the second commit restores its floor of zero, below the retained start.
        let db = bounded(context.child("earlier"), earlier_size)
            .await
            .unwrap();
        assert_eq!(db.inactivity_floor(), Location::new(0));
        let start = db.bounds().start;
        assert!(start > Location::new(1), "failed to prune any appends");
        let pruned = start - 1;
        assert!(matches!(
            db.get(pruned).await,
            Err(Error::Journal(commonware_storage::journal::Error::ItemPruned(loc))) if loc == *pruned
        ));
        assert!(matches!(
            db.get_many(&[pruned, start]).await,
            Err(Error::Journal(commonware_storage::journal::Error::ItemPruned(loc))) if loc == *pruned
        ));
        db.get(start).await.unwrap();
        db.get_many(&[start]).await.unwrap();

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_get<F: Family, V, C, H, S: Strategy>(
        mut db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let base_vals: Vec<V::Value> = (0..3).map(|i| V::Value::make(10 + i)).collect();
        let mut base_locs = Vec::new();
        {
            let mut batch = db.new_batch();
            for v in &base_vals {
                let loc = batch.size();
                batch = batch.append(v.clone());
                base_locs.push(loc);
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }

        let batch = db.new_batch();
        for (i, loc) in base_locs.iter().enumerate() {
            assert_eq!(
                batch.get(*loc, &db).await.unwrap(),
                Some(base_vals[i].clone()),
            );
        }

        let new_val = V::Value::make(99);
        let new_loc = batch.size();
        let batch = batch.append(new_val.clone());
        assert_eq!(batch.get(new_loc, &db).await.unwrap(), Some(new_val));
        let end = new_loc + 1;
        assert!(matches!(
            batch.get(end, &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == end && bound == end
        ));
        assert!(matches!(
            batch.get_many(&[base_locs[0], end], &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == end && bound == end
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_stacked_get<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let v1 = V::Value::make(1);
        let v2 = V::Value::make(2);

        let parent = db.new_batch();
        let loc1 = parent.size();
        let parent = parent.append(v1.clone());
        let parent_m = parent.merkleize(&db).await.unwrap();

        let child = parent_m.new_batch::<Sha256>();
        assert_eq!(child.get(loc1, &db).await.unwrap(), Some(v1));

        let loc2 = child.size();
        let child = child.append(v2.clone());
        assert_eq!(child.get(loc2, &db).await.unwrap(), Some(v2));
        assert!(matches!(
            child.get(Location::new(9999), &db).await,
            Err(Error::LocationOutOfBounds(loc, bound))
                if loc == Location::new(9999) && bound == loc2 + 1
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_speculative_root<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let mut batch = db.new_batch();
        for i in 0u64..10 {
            batch = batch.append(V::Value::make(i));
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let speculative = merkleized.root();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.root(), speculative);

        let merkleized = db
            .new_batch()
            .append(V::Value::make(100))
            .with_metadata(Some(V::Value::make(55)))
            .merkleize(&db)
            .await
            .unwrap();
        let speculative = merkleized.root();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.root(), speculative);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_merkleized_batch_get<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let base_val = V::Value::make(10);
        let merkleized = db
            .new_batch()
            .append(base_val.clone())
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        let new_val = V::Value::make(20);
        let merkleized = db
            .new_batch()
            .append(new_val.clone())
            .merkleize(&db)
            .await
            .unwrap();

        assert_eq!(
            merkleized.get(Location::new(1), &db).await.unwrap(),
            Some(base_val),
        );
        assert_eq!(
            merkleized.get(Location::new(3), &db).await.unwrap(),
            Some(new_val),
        );
        assert_eq!(merkleized.get(Location::new(4), &db).await.unwrap(), None);
        assert!(matches!(
            merkleized.get(Location::new(5), &db).await,
            Err(Error::LocationOutOfBounds(loc, bound))
                if loc == Location::new(5) && bound == Location::new(5)
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_chained_apply_sequential<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let v1 = V::Value::make(1);
        let v2 = V::Value::make(2);

        let parent = db.new_batch();
        let loc1 = parent.size();
        let parent = parent.append(v1.clone());
        let parent_m = parent.merkleize(&db).await.unwrap();
        let parent_root = parent_m.root();

        let db = db.apply_batch(parent_m).await.unwrap();
        assert_eq!(db.root(), parent_root);
        assert_eq!(db.get(loc1).await.unwrap(), Some(v1));

        let batch2 = db.new_batch();
        let loc2 = batch2.size();
        let batch2 = batch2.append(v2.clone());
        let batch2_m = batch2.merkleize(&db).await.unwrap();
        let batch2_root = batch2_m.root();
        let db = db.apply_batch(batch2_m).await.unwrap();
        assert_eq!(db.root(), batch2_root);
        assert_eq!(db.get(loc2).await.unwrap(), Some(v2));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_many_sequential<F: Family, V, C, S: Strategy>(
        mut db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        const BATCHES: u64 = 20;
        const APPENDS_PER_BATCH: u64 = 5;
        let mut all_values: Vec<V::Value> = Vec::new();
        let mut all_locs: Vec<Location<F>> = Vec::new();

        for batch_idx in 0..BATCHES {
            let mut batch = db.new_batch();
            for j in 0..APPENDS_PER_BATCH {
                let v = V::Value::make(batch_idx * 10 + j);
                let loc = batch.size();
                batch = batch.append(v.clone());
                all_values.push(v);
                all_locs.push(loc);
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }

        for (i, loc) in all_locs.iter().enumerate() {
            assert_eq!(db.get(*loc).await.unwrap(), Some(all_values[i].clone()));
        }

        let root = db.root();
        let (proof, ops) = db.proof(Location::new(0), NZU64!(1000)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(Location::new(0), &ops, &root));
        assert_eq!(db.bounds().end, 1 + BATCHES * (APPENDS_PER_BATCH + 1));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_empty<F: Family, V, C, H, S: Strategy>(db: TestDb<F, V, C, H, S>)
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let root_before = db.root();
        let size_before = db.bounds().end;

        let merkleized = db.new_batch().merkleize(&db).await.unwrap();
        let speculative = merkleized.root();
        let db = db.apply_batch(merkleized).await.unwrap();

        assert_ne!(db.root(), root_before);
        assert_eq!(db.root(), speculative);
        assert_eq!(db.bounds().end, size_before + 1);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_chained_merkleized_get<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let base_val = V::Value::make(10);
        let merkleized = db
            .new_batch()
            .append(base_val.clone())
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        let v1 = V::Value::make(1);
        let parent = db.new_batch();
        let loc1 = parent.size();
        let parent_m = parent.append(v1.clone()).merkleize(&db).await.unwrap();

        let v2 = V::Value::make(2);
        let child = parent_m.new_batch::<Sha256>();
        let loc2 = child.size();
        let child_m = child.append(v2.clone()).merkleize(&db).await.unwrap();

        assert_eq!(
            child_m.get(Location::new(1), &db).await.unwrap(),
            Some(base_val),
        );
        assert_eq!(child_m.get(loc1, &db).await.unwrap(), Some(v1.clone()));
        assert_eq!(child_m.get(loc2, &db).await.unwrap(), Some(v2.clone()));
        let child_end = child_m.bounds().tip.size;
        assert!(matches!(
            child_m.get(child_end, &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == child_end && bound == child_end
        ));

        // An ancestor's view ends at its own tip.
        let parent_end = parent_m.bounds().tip.size;
        assert!(matches!(
            parent_m.get(loc2, &db).await,
            Err(Error::LocationOutOfBounds(loc, bound)) if loc == loc2 && bound == parent_end
        ));

        // Applying the descendant moves the database off the ancestor's chain states.
        let db = db.apply_batch(Arc::clone(&parent_m)).await.unwrap();
        let db = db.apply_batch(child_m).await.unwrap();
        assert_eq!(db.get(loc2).await.unwrap(), Some(v2));
        assert!(matches!(
            parent_m.get(loc1, &db).await,
            Err(Error::StaleRead)
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_batch_large<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared + std::fmt::Debug,
    {
        const N: u64 = 500;
        let mut values = Vec::new();
        let mut locs = Vec::new();

        let mut batch = db.new_batch();
        for i in 0..N {
            let v = V::Value::make(i);
            locs.push(batch.size());
            batch = batch.append(v.clone());
            values.push(v);
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();

        for (i, loc) in locs.iter().enumerate() {
            assert_eq!(db.get(*loc).await.unwrap(), Some(values[i].clone()));
        }

        let root = db.root();
        let (proof, ops) = db.proof(Location::new(0), NZU64!(1000)).await.unwrap();
        assert!(proof.verify::<Sha256, _>(Location::new(0), &ops, &root));
        assert_eq!(db.bounds().end, 1 + N + 1);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_stale_batch_chained<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let common_parent = db
            .new_batch()
            .append(V::Value::make(10))
            .merkleize(&db)
            .await
            .unwrap();
        let sibling_a = common_parent
            .new_batch::<Sha256>()
            .append(V::Value::make(11))
            .merkleize(&db)
            .await
            .unwrap();
        let sibling_b = common_parent
            .new_batch::<Sha256>()
            .append(V::Value::make(12))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(sibling_a).await.unwrap();
        assert!(matches!(
            db.validate_batch(&sibling_b),
            Err(Error::StaleBatch)
        ));

        let parent_a = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let parent_b = db
            .new_batch()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();
        let child_b = parent_b
            .new_batch::<Sha256>()
            .append(V::Value::make(3))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(parent_a).await.unwrap();
        assert!(matches!(
            db.validate_batch(&child_b),
            Err(Error::StaleBatch)
        ));
        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_sequential_commit_parent_then_child<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(parent).await.unwrap();
        let db = db.apply_batch(child).await.unwrap();

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_stale_batch_child_before_parent<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(child).await.unwrap();
        assert!(matches!(
            db.apply_batch(parent).await,
            Err(Error::StaleBatch)
        ));
    }

    #[boxed]
    pub(super) async fn run_child_root_matches_pending_and_committed<F: Family, V, C, S: Strategy>(
        db: TestDb<F, V, C, Sha256, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        Operation<F, V>: EncodeShared,
    {
        // Build the child while the parent is unapplied.
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .merkleize(&db)
            .await
            .unwrap();
        let pending_child = parent
            .new_batch::<Sha256>()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();

        // Commit the parent, then rebuild the same logical child from the
        // committed DB state and compare roots.
        let db = db.apply_batch(parent).await.unwrap();
        let db = db.commit().await.unwrap();

        let committed_child = db
            .new_batch()
            .append(V::Value::make(2))
            .merkleize(&db)
            .await
            .unwrap();

        assert_eq!(pending_child.root(), committed_child.root());

        db.destroy().await.unwrap();
    }

    async fn commit_appends<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
        values: impl IntoIterator<Item = V::Value>,
        metadata: Option<V::Value>,
    ) -> TestDb<F, V, C, H, S>
    where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Tests that don't specifically exercise floor behavior advance the floor to the new
        // commit location, so pruning up to the last commit works analogously to the pre-floor
        // semantics.
        let base_size = *db.bounds().end;
        let appends_iter: Vec<_> = values.into_iter().collect();
        let new_commit_loc = Location::new(base_size + appends_iter.len() as u64);
        let mut batch = db.new_batch();
        for value in appends_iter {
            batch = batch.append(value);
        }
        let merkleized = batch
            .with_metadata(metadata)
            .with_inactivity_floor(new_commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let expected_end = merkleized.bounds().tip.size;
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.bounds().end, expected_end);
        db.commit().await.unwrap()
    }

    #[boxed]
    pub(super) async fn run_bounded_initialization_recovery<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
        bounded: BoundedOpen<TestDb<F, V, C, H, S>, F>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let initial_root = db.root();
        let initial_size = db.bounds().end;

        // Both commits hold the floor at zero, so the appends stay readable.
        let value_a = V::Value::make(1);
        let value_b = V::Value::make(2);
        let metadata_a = V::Value::make(3);
        let merkleized = db
            .new_batch()
            .append(value_a.clone())
            .append(value_b.clone())
            .with_metadata(Some(metadata_a.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();

        let root_before = db.root();
        let size_before = db.bounds().end;
        let commit_before = db.bounds().end - 1;

        let metadata_b = V::Value::make(5);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(4))
            .with_metadata(Some(metadata_b.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_ne!(db.root(), root_before);
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata_b));

        drop(db);
        let db = bounded(context.child("cap"), size_before).await.unwrap();
        assert_eq!(db.root(), root_before);
        assert_eq!(db.bounds().end, size_before);
        assert_eq!(db.bounds().end - 1, commit_before);
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata_a.clone()));
        assert_eq!(
            db.get(Location::new(1)).await.unwrap(),
            Some(value_a.clone())
        );
        assert_eq!(
            db.get(Location::new(2)).await.unwrap(),
            Some(value_b.clone())
        );
        assert!(
            matches!(
                db.get(Location::new(4)).await,
                Err(Error::LocationOutOfBounds(_, size)) if size == size_before
            ),
            "discarded append should be out of bounds",
        );

        drop(db);
        let db = reopen(context.child("reopen")).await;
        assert_eq!(db.root(), root_before);
        assert_eq!(db.bounds().end, size_before);
        assert_eq!(db.bounds().end - 1, commit_before);
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata_a));
        assert_eq!(
            db.get(Location::new(1)).await.unwrap(),
            Some(value_a.clone())
        );
        assert_eq!(
            db.get(Location::new(2)).await.unwrap(),
            Some(value_b.clone())
        );
        assert!(matches!(
            db.get(Location::new(4)).await,
            Err(Error::LocationOutOfBounds(_, size)) if size == size_before
        ));

        drop(db);
        let db = bounded(context.child("cap"), initial_size).await.unwrap();
        assert_eq!(db.root(), initial_root);
        assert_eq!(db.bounds().end, initial_size);
        assert_eq!(db.get_metadata().await.unwrap(), None);
        assert!(matches!(
            db.get(Location::new(1)).await,
            Err(Error::LocationOutOfBounds(_, size)) if size == initial_size
        ));

        drop(db);
        let db = reopen(context.child("reopen_initial_boundary")).await;
        assert_eq!(db.root(), initial_root);
        assert_eq!(db.bounds().end, initial_size);
        assert_eq!(db.get_metadata().await.unwrap(), None);
        assert!(matches!(
            db.get(Location::new(1)).await,
            Err(Error::LocationOutOfBounds(_, size)) if size == initial_size
        ));

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_bounded_initialization_pruned_target_errors<
        F: Family,
        V,
        C,
        H,
        S: Strategy,
    >(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
        bounded: BoundedOpen<TestDb<F, V, C, H, S>, F>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let first_start = db.bounds().end;
        let mut db = commit_appends(db, (0..16).map(V::Value::make), None).await;

        let mut round = 0u64;
        loop {
            round += 1;
            assert!(
                round <= 64,
                "failed to prune enough history for the initialization test"
            );

            db = commit_appends(db, (0..16).map(|i| V::Value::make(round * 100 + i)), None).await;
            let last_commit = db.bounds().end - 1;
            db = db.prune(last_commit).await.unwrap();

            if db.bounds().start > first_start {
                break;
            }
        }

        let oldest_retained = db.bounds().start;
        drop(db);
        let Err(boundary_err) = bounded(context.child("cap_error"), oldest_retained).await else {
            panic!("expected bounded initialization to fail");
        };
        assert!(
            matches!(
                boundary_err,
                Error::NoRetainedCommit(cap) if cap == oldest_retained
            ),
            "unexpected bounded initialization error at retained boundary: {boundary_err:?}"
        );

        let db = reopen(context.child("reopen_boundary")).await;
        drop(db);
        let Err(err) = bounded(context.child("cap_error"), first_start).await else {
            panic!("expected bounded initialization to fail");
        };
        assert!(
            matches!(err, Error::NoRetainedCommit(cap) if cap == first_start),
            "unexpected bounded initialization error: {err:?}"
        );
    }

    #[boxed]
    pub(super) async fn run_floor_tracking<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Freshly created db has floor = 0.
        assert_eq!(db.inactivity_floor(), Location::new(0));

        // Apply a batch with a declared floor; the db's floor should update.
        let floor_a = Location::<F>::new(2);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(floor_a)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.inactivity_floor(), floor_a);

        // Reopen: floor should survive restart (it's part of the last commit operation).
        drop(db);
        let db = reopen(context.child("reopen")).await;
        assert_eq!(db.inactivity_floor(), floor_a);

        // Floor may stay the same across a commit (monotonic non-decreasing).
        let merkleized = db
            .new_batch()
            .append(V::Value::make(3))
            .with_inactivity_floor(floor_a)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.inactivity_floor(), floor_a);

        // Floor may advance further.
        let floor_b = Location::<F>::new(5);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(4))
            .with_inactivity_floor(floor_b)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.inactivity_floor(), floor_b);

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_floor_regression_rejected<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Advance floor to 3 and commit so the state is durable.
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(3))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.inactivity_floor(), Location::new(3));

        // Merkleize rejects a commit with a lower floor.
        let Err(err) = db
            .new_batch()
            .append(V::Value::make(3))
            .with_inactivity_floor(Location::new(1))
            .merkleize(&db)
            .await
        else {
            panic!("merkleize must reject the invalid floor");
        };
        assert!(
            matches!(err, Error::FloorRegressed(new, current) if *new == 1 && *current == 3),
            "unexpected error: {err:?}"
        );

        db.destroy().await.unwrap();
    }

    #[boxed]
    pub(super) async fn run_floor_beyond_commit_loc_rejected<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Batch of 2 appends + 1 commit lands at locations [1..4); commit at 3, total_size = 4.
        // A floor > 3 (the commit location) is invalid. Even floor == 4 (one past the commit)
        // is rejected so a subsequent prune cannot remove the last readable commit.
        let Err(err) = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(999))
            .merkleize(&db)
            .await
        else {
            panic!("merkleize must reject the invalid floor");
        };
        assert!(
            matches!(err, Error::FloorBeyondCommit(floor, commit) if *floor == 999 && *commit == 3),
            "unexpected error: {err:?}"
        );

        // Boundary: floor == total_size (= commit_loc + 1) is also rejected.
        let Err(err) = db
            .new_batch()
            .append(V::Value::make(3))
            .append(V::Value::make(4))
            .with_inactivity_floor(Location::new(4))
            .merkleize(&db)
            .await
        else {
            panic!("merkleize must reject the invalid floor");
        };
        assert!(
            matches!(err, Error::FloorBeyondCommit(floor, commit) if *floor == 4 && *commit == 3),
            "unexpected error: {err:?}"
        );
    }

    #[boxed]
    pub(super) async fn run_bounded_initialization_restores_floor<F: Family, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        bounded: BoundedOpen<TestDb<F, V, C, H, S>, F>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // First commit: floor advances to 3 (= commit location).
        let floor_a = Location::<F>::new(3);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(floor_a)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        let initialization_bound = db.bounds().end;

        // Second commit: floor advances to 6.
        let floor_b = Location::<F>::new(6);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(3))
            .append(V::Value::make(4))
            .with_inactivity_floor(floor_b)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.inactivity_floor(), floor_b);

        // Reopen at the first commit. The floor should restore to floor_a.
        drop(db);
        let db = bounded(context.child("cap"), initialization_bound)
            .await
            .unwrap();
        assert_eq!(db.inactivity_floor(), floor_a);

        // Prune is now gated at floor_a: pruning up to the floor works.
        let db = db.prune(floor_a).await.unwrap();

        // Pruning past the floor fails.
        let beyond = floor_a + 1;
        let Err(err) = db.prune(beyond).await else {
            panic!("expected prune to fail");
        };
        assert!(matches!(err, Error::PruneBeyondMinRequired(_, _)));
    }

    /// Floor is embedded in the Commit operation and therefore in the Merkle root: two databases
    /// with identical appends but different floors must produce different roots.
    #[boxed]
    pub(super) async fn run_floor_changes_root<F: Family, V, C, H, S: Strategy>(
        db_a: TestDb<F, V, C, H, S>,
        db_b: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        let appends = [V::Value::make(1), V::Value::make(2)];

        // db_a commits with floor=0.
        let mut batch_a = db_a.new_batch();
        for v in appends.iter() {
            batch_a = batch_a.append(v.clone());
        }
        let merkleized = batch_a.merkleize(&db_a).await.unwrap();
        let db_a = db_a.apply_batch(merkleized).await.unwrap();

        // db_b commits the same appends but with floor=3 (= commit location).
        let mut batch_b = db_b.new_batch();
        for v in appends.iter() {
            batch_b = batch_b.append(v.clone());
        }
        let merkleized = batch_b
            .with_inactivity_floor(Location::new(3))
            .merkleize(&db_b)
            .await
            .unwrap();
        let db_b = db_b.apply_batch(merkleized).await.unwrap();

        assert_ne!(db_a.root(), db_b.root());

        db_a.destroy().await.unwrap();
        db_b.destroy().await.unwrap();
    }

    /// A floor equal to the commit operation's location is on the tight boundary of acceptance.
    #[boxed]
    pub(super) async fn run_floor_at_commit_loc_accepted<F: Family, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // 2 appends + 1 commit on top of the initial commit: commit lands at location 3.
        // floor == 3 (= commit_loc) is the maximum accepted value under the per-commit bound.
        let commit_loc = Location::<F>::new(3);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        assert_eq!(db.inactivity_floor(), commit_loc);

        db.destroy().await.unwrap();
    }

    /// Commit, reinitialize at an earlier bound, then verify the restored floor survives another
    /// reopen.
    #[boxed]
    pub(super) async fn run_bounded_initialization_after_reopen_with_floor<
        F: Family,
        V,
        C,
        H,
        S: Strategy,
    >(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
        bounded: BoundedOpen<TestDb<F, V, C, H, S>, F>,
    ) where
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // First commit: 2 appends + commit, floor advances to 3.
        let floor_a = Location::<F>::new(3);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .with_inactivity_floor(floor_a)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        let initialization_bound = db.bounds().end;

        // Second commit: 2 appends + commit, floor advances to 6.
        let floor_b = Location::<F>::new(6);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(3))
            .append(V::Value::make(4))
            .with_inactivity_floor(floor_b)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        db.commit().await.unwrap();

        // Reopen to simulate a crash after both commits were durable.
        let db = reopen(context.child("reopen")).await;
        assert_eq!(db.inactivity_floor(), floor_b);

        // Reopen at the first commit. The floor should restore to floor_a.
        drop(db);
        let db = bounded(context.child("cap"), initialization_bound)
            .await
            .unwrap();
        assert_eq!(db.inactivity_floor(), floor_a);
        assert_eq!(db.bounds().end - 1, Location::new(3));

        // Bounded initialization is durable. Reopen and confirm the floor again.
        drop(db);
        let db = reopen(context.child("reopen").with_attribute("index", 2)).await;
        assert_eq!(db.inactivity_floor(), floor_a);

        db.destroy().await.unwrap();
    }

    /// Merkleize returns `FloorRegressed` for a chained batch whose floor is below its parent's
    /// floor, even though that floor is still at or above the database's floor.
    #[boxed]
    pub(super) async fn run_chained_floor_regression_rejected<F, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        F: Family,
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // parent: 1 append + commit at loc 2 with floor=2 (the parent's commit_loc).
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .with_inactivity_floor(Location::new(2))
            .merkleize(&db)
            .await
            .unwrap();

        // child: 1 append + commit at loc 4 with floor=1 (regressed from parent's floor=2).
        let Err(err) = parent
            .new_batch::<H>()
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(1))
            .merkleize(&db)
            .await
        else {
            panic!("merkleize must reject the invalid floor");
        };
        assert!(
            matches!(err, Error::FloorRegressed(new, prev) if *new == 1 && *prev == 2),
            "unexpected error: {err:?}"
        );

        db.destroy().await.unwrap();
    }

    /// Merkleize returns `FloorBeyondCommit` for a chained batch whose floor exceeds its own commit
    /// location. The commit location includes the parent's operations.
    #[boxed]
    pub(super) async fn run_chained_floor_beyond_commit_rejected<F, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        F: Family,
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // parent: 1 append + commit at loc 2 with floor=2.
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .with_inactivity_floor(Location::new(2))
            .merkleize(&db)
            .await
            .unwrap();

        // child: 1 append + commit at loc 4, declaring floor=5 (one past its commit). The error
        // names commit location 4, so the bound counts the parent's operations.
        let Err(err) = parent
            .new_batch::<H>()
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(5))
            .merkleize(&db)
            .await
        else {
            panic!("merkleize must reject the invalid floor");
        };
        assert!(
            matches!(err, Error::FloorBeyondCommit(floor, commit) if *floor == 5 && *commit == 4),
            "unexpected error: {err:?}"
        );
    }

    /// After committing with `floor = commit_loc` and pruning down to it, exactly one operation,
    /// the commit itself, is at or above the floor. This is the smallest nonempty such set the
    /// per-commit bound allows. The DB must remain fully usable: the commit is readable, the root
    /// is preserved, reopen recovers `inactivity_floor_loc` from the sole remaining op, and a
    /// follow-on batch applies cleanly on top.
    #[boxed]
    pub(super) async fn run_single_commit_live_set<F, V, C, H, S: Strategy>(
        context: deterministic::Context,
        db: TestDb<F, V, C, H, S>,
        reopen: Reopen<TestDb<F, V, C, H, S>>,
    ) where
        F: Family,
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // Initial commit is at loc 0. 3 appends + commit -> commit lands at loc 4.
        // Declare floor = 4 (= commit_loc), the tight maximum.
        let metadata = V::Value::make(42);
        let commit_loc = Location::<F>::new(4);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(1))
            .append(V::Value::make(2))
            .append(V::Value::make(3))
            .with_metadata(Some(metadata.clone()))
            .with_inactivity_floor(commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        let root_after_commit = db.root();

        // Prune at the floor, the maximum prune allowed under the invariant. Pruning is
        // blob-aligned, so `bounds.start` may not physically advance all the way to `commit_loc`.
        // What matters semantically is that the floor has authorized pruning of everything below
        // the commit and that any further prune is rejected.
        let db = db.prune(commit_loc).await.unwrap();
        let bounds = db.bounds();
        assert!(
            bounds.start <= commit_loc,
            "prune must not advance bounds.start past the floor"
        );
        assert_eq!(bounds.end, commit_loc + 1);

        // The commit op remains readable; its metadata is intact.
        assert_eq!(db.get(commit_loc).await.unwrap(), Some(metadata.clone()));
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata.clone()));
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        // Prune does not affect the root (documented invariant on `prune`).
        assert_eq!(db.root(), root_after_commit);

        // Persist the prune, then verify pruning one past the floor is rejected. The
        // floor is the hard ceiling.
        let db = db.sync().await.unwrap();
        let Err(err) = db.prune(commit_loc + 1).await else {
            panic!("expected prune to fail");
        };
        assert!(matches!(err, Error::PruneBeyondMinRequired(p, f)
                if *p == *commit_loc + 1 && *f == *commit_loc));

        // Reopening restores the inactivity floor from the last commit.
        let db = reopen(context.child("reopened")).await;
        let reopened_bounds = db.bounds();
        assert_eq!(reopened_bounds.end, commit_loc + 1);
        assert_eq!(db.bounds().end - 1, commit_loc);
        assert_eq!(db.inactivity_floor(), commit_loc);
        assert_eq!(db.root(), root_after_commit);
        assert_eq!(db.get_metadata().await.unwrap(), Some(metadata.clone()));

        // A follow-on batch applies on top. Monotonicity requires the new floor to be at
        // least `commit_loc` (= 4); advancing to the new tight max (= 7) exercises the
        // ancestor-to-tip floor transition from a single-commit starting point.
        let next_commit_loc = Location::<F>::new(7);
        let merkleized = db
            .new_batch()
            .append(V::Value::make(5))
            .append(V::Value::make(6))
            .with_inactivity_floor(next_commit_loc)
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let db = db.commit().await.unwrap();
        assert_eq!(db.bounds().end - 1, next_commit_loc);
        assert_eq!(db.inactivity_floor(), next_commit_loc);

        // The floor at the new commit retires the original commit and the new appends. The
        // journal still holds all three (it was not pruned again), and reads refuse them.
        for loc in [commit_loc, Location::new(5), Location::new(6)] {
            assert!(matches!(
                db.get(loc).await,
                Err(Error::BelowInactivityFloor(refused)) if refused == loc
            ));
        }
        assert_eq!(db.get(next_commit_loc).await.unwrap(), None);

        db.destroy().await.unwrap();
    }

    /// A multi-level chain with strictly-monotonic, within-bounds floors applies cleanly.
    #[boxed]
    pub(super) async fn run_chained_apply_with_valid_floors_succeeds<F, V, C, H, S: Strategy>(
        db: TestDb<F, V, C, H, S>,
    ) where
        F: Family,
        V: ValueEncoding<Value: TestValue>,
        C: Mutable<Item = Operation<F, V>>,
        H: Hasher,
        Operation<F, V>: EncodeShared,
    {
        // parent:     1 append, commit at loc 2, floor = 2.
        // child:      1 append, commit at loc 4, floor = 3.
        // grandchild: 1 append, commit at loc 6, floor = 5.
        let parent = db
            .new_batch()
            .append(V::Value::make(1))
            .with_inactivity_floor(Location::new(2))
            .merkleize(&db)
            .await
            .unwrap();
        let child = parent
            .new_batch::<H>()
            .append(V::Value::make(2))
            .with_inactivity_floor(Location::new(3))
            .merkleize(&db)
            .await
            .unwrap();
        let grandchild = child
            .new_batch::<H>()
            .append(V::Value::make(3))
            .with_inactivity_floor(Location::new(5))
            .merkleize(&db)
            .await
            .unwrap();

        let db = db.apply_batch(grandchild).await.unwrap();

        // Grandchild's commit is the last op, and the tip's floor is the database's floor.
        assert_eq!(db.bounds().end - 1, Location::new(6));
        assert_eq!(db.inactivity_floor(), Location::new(5));

        db.destroy().await.unwrap();
    }
}

mod fixed {
    use super::suite::{self as tests, keyless_tests};
    use crate::common::{SPAWNED, tasks};
    use commonware_codec::FixedSize;
    use commonware_cryptography::Sha256;
    use commonware_macros::{boxed, test_traced};
    use commonware_parallel::{Rayon, Sequential, Strategy};
    use commonware_runtime::{
        Metrics as _, Runner as _, Spawner as _, Strategizer as _, Supervisor as _,
        buffer::paged::CacheRef,
        deterministic::{
            self, Config as DeterministicConfig, FaultConfig, PartialWriteMode, WriteConfig,
        },
        mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs, next_pending_sync},
        reschedule,
    };
    use commonware_storage::{
        merkle::{Family, Location, mmb, mmr},
        qmdb::{Error, ProofExt as _, keyless::fixed::*, sync},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range, probability, sequence::U64};
    use core::future::Future;
    use futures::FutureExt as _;
    use std::{
        num::{NonZeroU16, NonZeroUsize},
        sync::Arc,
    };

    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    fn db_config<S: Strategy>(suffix: &str, strategy: S) -> Config<S> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: commonware_storage::journal::authenticated::Config {
                partition: format!("fixed-metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy,
                resident_height: crate::common::low_resident_height(),
            },
            log: commonware_storage::journal::contiguous::fixed::Config {
                partition: format!("fixed-log-journal-{suffix}"),
                items_per_blob: NZU64!(7),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            init_concurrency: NZUsize!(2),
        }
    }

    type TestDb<F> =
        Db<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Sequential>;
    type TestRayonDb<F> =
        Db<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Rayon>;
    type TestCompactDb<F> =
        CompactDb<F, deterministic::Context, commonware_utils::sequence::U64, Sha256, Sequential>;

    /// A rejected bounded reopen leaves the latest durable commit recoverable after a failed prune.
    async fn bounded_init_preserves_latest_after_missing_commit<F: Family>(
        context: deterministic::Context,
    ) {
        // Fill the first blob with commits that retain the full history.
        let cfg = db_config("bounded-missing-commit", Sequential);
        let mut db = TestDb::<F>::init(context.child("initial"), cfg.clone(), None)
            .await
            .unwrap();
        for _ in 0..6 {
            let batch = db
                .new_batch()
                .with_inactivity_floor(Location::new(0))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap();
        }
        let old_end = db.bounds().end;
        assert_eq!(*old_end, 7);

        // Make the next commit eligible to prune the first blob.
        let batch = db
            .new_batch()
            .with_inactivity_floor(old_end)
            .merkleize(&db)
            .await
            .unwrap();
        db = db.apply_batch(batch).await.unwrap();
        let latest_root = db.root();
        let latest_end = db.bounds().end;

        // Fail deletion after the prune has made the latest commit and frontier durable.
        let faults = context.storage_fault_config();
        faults.write().remove_rate = Some(probability!(1.0));
        assert!(db.prune(old_end).await.is_err());
        faults.write().remove_rate = None;

        // The bounded selection has no commit at or above the durable frontier.
        let result = TestDb::<F>::init(context.child("bounded"), cfg.clone(), Some(old_end)).await;
        assert!(matches!(
            result,
            Err(Error::NoRetainedCommit(cap)) if cap == old_end
        ));

        // Rejecting the selection must leave the latest durable state available.
        let db = TestDb::<F>::init(context.child("latest"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.bounds().end, latest_end);
        assert_eq!(db.root(), latest_root);
        db.destroy().await.unwrap();
    }

    #[test_traced]
    fn test_bounded_init_preserves_latest_after_missing_commit_mmr() {
        // A failed prune must not let a bounded reopen discard the latest durable commit.
        deterministic::Runner::default()
            .start(bounded_init_preserves_latest_after_missing_commit::<mmr::Family>);
    }

    #[test_traced]
    fn test_bounded_init_preserves_latest_after_missing_commit_mmb() {
        // A failed prune must not let a bounded reopen discard the latest durable commit.
        deterministic::Runner::default()
            .start(bounded_init_preserves_latest_after_missing_commit::<mmb::Family>);
    }

    async fn open_db<F: Family>(context: deterministic::Context) -> TestDb<F> {
        open_db_with_suffix("partition", context).await
    }

    async fn open_db_with_suffix<F: Family>(
        suffix: &str,
        context: deterministic::Context,
    ) -> TestDb<F> {
        let cfg = db_config(suffix, Sequential);
        TestDb::init(context, cfg, None).await.unwrap()
    }

    async fn open_rayon_db<F: Family>(context: deterministic::Context) -> TestRayonDb<F> {
        let strategy = context.strategy(NZUsize!(2));
        let cfg = db_config("rayon", strategy);
        TestRayonDb::init(context, cfg, None).await.unwrap()
    }

    /// New batches inherit the parent's or database's inactivity floor but never its metadata, in
    /// both the standard and compact variants.
    #[test_traced]
    fn test_batch_inherits_floor_but_not_metadata() {
        deterministic::Runner::default().start(|context| async move {
            // `$($await)*` is `.await.unwrap()` for the standard variant, whose `get_metadata` is
            // async, and empty for the compact variant.
            macro_rules! check {
                ($db:expr, $($await:tt)*) => {{
                    let db = $db;
                    let parent = db
                        .new_batch()
                        .append(U64::new(9))
                        .with_metadata(U64::new(9))
                        .with_inactivity_floor(Location::new(1));
                    let parent = parent.merkleize(&db).await.unwrap();
                    let child = parent.new_batch::<Sha256>().merkleize(&db).await.unwrap();
                    let explicit = parent
                        .new_batch::<Sha256>()
                        .with_metadata(U64::new(9))
                        .with_metadata(None)
                        .with_inactivity_floor(Location::new(1));
                    let explicit = explicit.merkleize(&db).await.unwrap();
                    assert_eq!(child.root(), explicit.root());
                    assert_eq!(child.bounds().inactivity_floor, Location::new(1));
                    let regressed = parent
                        .new_batch::<Sha256>()
                        .with_inactivity_floor(Location::new(0))
                        .merkleize(&db)
                        .await;
                    assert!(matches!(regressed, Err(Error::FloorRegressed(..))));
                    let db = db.apply_batch(parent).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, Some(U64::new(9)));
                    // A batch from the database matches `explicit` only if it skipped the
                    // database's metadata and inherited its floor.
                    let fresh = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(fresh.root(), explicit.root());
                    let db = db.apply_batch(explicit).await.unwrap();
                    assert_eq!(db.get_metadata()$($await)*, None);
                    let next = db.new_batch().merkleize(&db).await.unwrap();
                    assert_eq!(next.bounds().inactivity_floor, Location::new(1));
                    db.destroy().await.unwrap();
                }};
            }
            check!(open_db::<mmr::Family>(context.child("standard")).await, .await.unwrap());
            check!(open_compact::<mmr::Family>(context.child("compact")).await,);
        });
    }

    async fn open_compact<F: commonware_storage::merkle::Family>(
        context: deterministic::Context,
    ) -> TestCompactDb<F> {
        let cfg = CompactConfig {
            strategy: Sequential,
            witness: commonware_storage::journal::contiguous::variable::Config {
                partition: "compact-keyless-fixed-witness".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: (),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        };
        TestCompactDb::init(context, cfg, None).await.unwrap()
    }

    /// A batch's proof and pinned nodes return `StaleRead` after a bounded initialization and
    /// another batch bring the database to the batch's base size with a different root.
    async fn proof_refused_after_off_chain_reopen<F: Family>(context: deterministic::Context) {
        let cfg = db_config("off-chain-proof", Sequential);
        let db = TestDb::<F>::init(context.child("db"), cfg.clone(), None)
            .await
            .unwrap();
        let mut seed = db.new_batch();
        for value in 1..=6 {
            seed = seed.append(U64::new(value));
        }
        let seed = seed.merkleize(&db).await.unwrap();
        let db = db.apply_batch(seed).await.unwrap();
        let db = db.sync().await.unwrap();
        let batch = db
            .new_batch()
            .append(U64::new(100))
            .merkleize(&db)
            .await
            .unwrap();
        let (start, ops) = batch.operations();
        let root = batch.root();
        let original_proof = batch.proof(&db).unwrap();
        let original_pins = batch.pinned_nodes(&db).unwrap();
        assert!(original_proof.verify_with_pinned_nodes::<Sha256, _>(
            start,
            ops.iter(),
            &original_pins,
            &root
        ));
        drop(db);

        let db = TestDb::<F>::init(context.child("reopen"), cfg, Some(Location::new(1)))
            .await
            .unwrap();
        let mut other = db.new_batch();
        for value in 11..=16 {
            other = other.append(U64::new(value));
        }
        let other = other.merkleize(&db).await.unwrap();
        let db = db.apply_batch(other).await.unwrap();
        assert_eq!(db.bounds().end, start);
        assert!(matches!(
            batch.new_batch::<Sha256>().merkleize(&db).await,
            Err(Error::StaleBatch)
        ));

        let proof = batch.proof(&db);
        let pins = batch.pinned_nodes(&db);
        assert!(
            matches!(proof, Err(Error::StaleRead)),
            "proof must return StaleRead at a state outside the batch's chain"
        );
        assert!(
            matches!(pins, Err(Error::StaleRead)),
            "pinned nodes must return StaleRead at a state outside the batch's chain"
        );
    }

    #[test]
    fn standard_mmr_proof_refused_after_off_chain_reopen() {
        deterministic::Runner::default().start(proof_refused_after_off_chain_reopen::<mmr::Family>);
    }

    #[test]
    fn standard_mmb_proof_refused_after_off_chain_reopen() {
        deterministic::Runner::default().start(proof_refused_after_off_chain_reopen::<mmb::Family>);
    }

    /// A live snapshot keeps the log's blobs open: reopening the partitions fails until the
    /// snapshot drops, even after the database itself is gone.
    async fn snapshot_blocks_reopen<F: Family>(context: deterministic::Context) {
        let cfg = db_config("snapshot-reopen", Sequential);
        let db = TestDb::<F>::init(context.child("db"), cfg.clone(), None)
            .await
            .unwrap();
        let batch = db
            .new_batch()
            .append(U64::new(1))
            .merkleize(&db)
            .await
            .unwrap();
        let db = db.apply_batch(batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let root = db.root();
        let (db, snapshot) = db.snapshot().await.unwrap();
        drop(db);

        let Err(err) = TestDb::<F>::init(context.child("blocked"), cfg.clone(), None).await else {
            panic!("reopen must fail while the snapshot holds the log's blobs");
        };
        assert!(
            format!("{err:?}").contains("BlobAlreadyOpen"),
            "unexpected error: {err:?}"
        );

        drop(snapshot);
        let db = TestDb::<F>::init(context.child("reopen"), cfg, None)
            .await
            .unwrap();
        assert_eq!(db.root(), root);
        db.destroy().await.unwrap();
    }
    #[test]
    fn snapshot_blocks_reopen_mmr() {
        deterministic::Runner::default().start(snapshot_blocks_reopen::<mmr::Family>);
    }
    #[test]
    fn snapshot_blocks_reopen_mmb() {
        deterministic::Runner::default().start(snapshot_blocks_reopen::<mmb::Family>);
    }
    async fn bounded_standard<F: Family>(context: deterministic::Context) {
        for cap in [0, 1, 2, 3, 4, 6, 7, 8, 12, 13, 14, 100] {
            let cfg = db_config(&format!("caps-{cap}"), Sequential);
            let mut db = TestDb::<F>::init(context.child("create"), cfg.clone(), None)
                .await
                .unwrap();
            let mut commits = vec![(db.bounds().end, db.root())];
            for count in [1, 3, 5] {
                let mut batch = db.new_batch();
                for value in 0..count {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(batch).await.unwrap();
                commits.push((db.bounds().end, db.root()));
            }
            db = db.sync().await.unwrap();
            let tip = *commits.last().unwrap();
            drop(db);
            let opened =
                TestDb::<F>::init(context.child("cap"), cfg.clone(), Some(Location::new(cap)))
                    .await;
            if cap == 0 {
                assert!(matches!(opened, Err(Error::InvalidInitializationBound)));
                let db = TestDb::<F>::init(context.child("unchanged"), cfg, None)
                    .await
                    .unwrap();
                assert_eq!((db.bounds().end, db.root()), tip);
                continue;
            }
            let expected = *commits
                .iter()
                .rev()
                .find(|(size, _)| **size <= cap)
                .unwrap();
            let db = opened.unwrap();
            assert_eq!((db.bounds().end, db.root()), expected);
            drop(db);
            let mut db = TestDb::<F>::init(context.child("restart"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!((db.bounds().end, db.root()), expected);
            let batch = db
                .new_batch()
                .append(U64::new(999))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap().sync().await.unwrap();
            let appended = (db.bounds().end, db.root());
            drop(db);
            let db = TestDb::<F>::init(context.child("appended"), cfg, None)
                .await
                .unwrap();
            assert_eq!((db.bounds().end, db.root()), appended);
        }
    }

    #[test_traced]
    fn test_standard_bounded_initialization_mmr() {
        deterministic::Runner::default().start(bounded_standard::<mmr::Family>);
    }

    #[test_traced]
    fn test_standard_bounded_initialization_mmb() {
        deterministic::Runner::default().start(bounded_standard::<mmb::Family>);
    }

    async fn bounded_compact<F: Family>(context: deterministic::Context) {
        for cap in [0, 1, 2, 3, 4, 6, 7, 8, 12, 13, 14, 100] {
            let cfg = CompactConfig {
                strategy: Sequential,
                witness: commonware_storage::journal::contiguous::variable::Config {
                    partition: format!("caps-{cap}"),
                    items_per_section: NZU64!(3),
                    compression: None,
                    codec_config: (),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
            };
            let mut db = TestCompactDb::<F>::init(context.child("create"), cfg.clone(), None)
                .await
                .unwrap();
            let mut commits = vec![(db.size(), db.root())];
            for count in [1, 3, 5] {
                let mut batch = db.new_batch();
                for value in 0..count {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(batch).await.unwrap();
                commits.push((db.size(), db.root()));
            }
            db = db.sync().await.unwrap();
            let tip = *commits.last().unwrap();
            drop(db);
            let opened = TestCompactDb::<F>::init(
                context.child("cap"),
                cfg.clone(),
                Some(Location::new(cap)),
            )
            .await;
            if cap == 0 {
                assert!(matches!(opened, Err(Error::InvalidInitializationBound)));
                let db = TestCompactDb::<F>::init(context.child("unchanged"), cfg, None)
                    .await
                    .unwrap();
                assert_eq!((db.size(), db.root()), tip);
                continue;
            }
            let expected = *commits
                .iter()
                .rev()
                .find(|(size, _)| **size <= cap)
                .unwrap();
            let db = opened.unwrap();
            assert_eq!((db.size(), db.root()), expected);
            drop(db);
            let mut db = TestCompactDb::<F>::init(context.child("restart"), cfg.clone(), None)
                .await
                .unwrap();
            assert_eq!((db.size(), db.root()), expected);
            let batch = db
                .new_batch()
                .append(U64::new(999))
                .merkleize(&db)
                .await
                .unwrap();
            db = db.apply_batch(batch).await.unwrap().sync().await.unwrap();
            let appended = (db.size(), db.root());
            drop(db);
            let db = TestCompactDb::<F>::init(context.child("appended"), cfg, None)
                .await
                .unwrap();
            assert_eq!((db.size(), db.root()), appended);
        }
    }

    #[test_traced]
    fn test_compact_bounded_initialization_mmr() {
        deterministic::Runner::default().start(bounded_compact::<mmr::Family>);
    }

    #[test_traced]
    fn test_compact_bounded_initialization_mmb() {
        deterministic::Runner::default().start(bounded_compact::<mmb::Family>);
    }

    /// Retained chunks preserve value and commit boundaries for chains rooted at a batch from
    /// `to_batch` and for chains with a detached clone.
    /// A synchronized suffix reopens from the same history while a chain retains omitted values.
    #[test_traced]
    fn test_keyless_synced_range_reopens() {
        deterministic::Runner::default().start(|context| async move {
            // Build and persist the source history.
            let source_cfg = db_config("synced-range-source", Sequential);
            let source = TestDb::<mmr::Family>::init(context.child("source"), source_cfg, None)
                .await
                .unwrap();
            let mut batch = source.new_batch();
            for value in 0..10 {
                batch = batch.append(U64::new(value));
            }
            let batch = batch.merkleize(&source).await.unwrap();

            // The descendant must serve omitted operations after its parent is dropped.
            let retained = batch
                .new_batch::<Sha256>()
                .merkleize(&source)
                .await
                .unwrap();
            let parent = Arc::downgrade(&batch);
            let source = source.apply_batch(batch).await.unwrap();
            assert!(parent.upgrade().is_none());
            let source = Arc::new(source.sync().await.unwrap());
            let source_root = source.root();
            let source_end = source.bounds().end;

            // Import a suffix whose logical inactivity floor precedes its retained start.
            let client_cfg = db_config("synced-range-client", Sequential);
            let client: TestDb<mmr::Family> = sync::sync(sync::Config {
                context: context.child("client"),
                db_config: client_cfg.clone(),
                target: sync::Target {
                    root: source_root,
                    range: non_empty_range!(Location::new(5), source_end),
                },
                source,
                apply_batch_size: NZU64!(10),
                fetch_batch_size: NZU64!(5),
                max_outstanding_requests: NZUsize!(1),
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            })
            .await
            .unwrap();
            assert_eq!(*client.bounds().start, 5);
            assert_eq!(*client.inactivity_floor(), 0);

            // Persist and reopen the imported suffix without requiring replay from its floor.
            _ = client.sync().await.unwrap();
            let client = TestDb::<mmr::Family>::init(context.child("reopened"), client_cfg, None)
                .await
                .unwrap();
            assert_eq!(client.bounds(), Location::new(5)..source_end);
            assert_eq!(*client.sync_boundary(), 0);
            assert_eq!(client.root(), source_root);

            // The imported commitment is one of this chain's states, and the batch's retained
            // chunks cover the gap below the client journal's retained start.
            assert_eq!(
                retained.get(Location::new(2), &client).await.unwrap(),
                Some(U64::new(1))
            );
            assert_eq!(
                retained
                    .get_many(&[Location::new(2), Location::new(5)], &client)
                    .await
                    .unwrap(),
                vec![Some(U64::new(1)), Some(U64::new(4))]
            );

            // The client and a batch built on it return `ItemPruned` for a location between the
            // floor and the retained start, not `BelowInactivityFloor`.
            assert!(matches!(
                client.get(Location::new(2)).await,
                Err(commonware_storage::qmdb::Error::Journal(
                    commonware_storage::journal::Error::ItemPruned(2)
                ))
            ));
            assert!(matches!(
                client.get_many(&[Location::new(2), Location::new(5)]).await,
                Err(commonware_storage::qmdb::Error::Journal(
                    commonware_storage::journal::Error::ItemPruned(2)
                ))
            ));
            let batch = client.new_batch();
            assert!(matches!(
                batch.get(Location::new(2), &client).await,
                Err(commonware_storage::qmdb::Error::Journal(
                    commonware_storage::journal::Error::ItemPruned(2)
                ))
            ));
            assert!(
                batch
                    .get(Location::new(5), &client)
                    .await
                    .unwrap()
                    .is_some()
            );
        });
    }

    fn bounded_open<F: Family>() -> tests::BoundedOpen<TestDb<F>, F> {
        Box::new(|ctx, cap| {
            Box::pin(async move {
                let cfg = db_config("partition", Sequential);
                TestDb::init(ctx, cfg, Some(cap)).await
            })
        })
    }

    fn reopen<F: Family>() -> tests::Reopen<TestDb<F>> {
        Box::new(|ctx| Box::pin(open_db(ctx)))
    }

    /// A keyless db over a delayed-sync storage backend.
    type DelayedDb =
        Db<mmr::Family, DelayedSyncContext<deterministic::Context>, U64, Sha256, Sequential>;

    /// Open a [DelayedDb] whose blob syncs park on `pending`.
    ///
    /// Init durably persists the recovered database, so while syncs park the returned future
    /// must be driven with [drive_pending_syncs] (or the mock unblocked first). The journal
    /// uses large pages and blobs: an apply that fills the write buffer or rolls the blob over
    /// waits for the in-flight sync, so mid-sync applies must stay clear of both.
    fn open_delayed_db(
        context: deterministic::Context,
        suffix: &str,
        pending: &PendingSyncs,
    ) -> impl Future<Output = Result<DelayedDb, Error<mmr::Family>>> {
        open_delayed_db_with_blobs(context, suffix, pending, NZU64!(1000))
    }

    /// [open_delayed_db] with `items_per_blob` operations per blob.
    fn open_delayed_db_with_blobs(
        context: deterministic::Context,
        suffix: &str,
        pending: &PendingSyncs,
        items_per_blob: std::num::NonZeroU64,
    ) -> impl Future<Output = Result<DelayedDb, Error<mmr::Family>>> {
        let mut cfg = db_config(suffix, Sequential);
        let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(8));
        cfg.log.items_per_blob = items_per_blob;
        cfg.log.page_cache = page_cache;
        DelayedDb::init(
            DelayedSyncContext {
                inner: context,
                pending: pending.clone(),
            },
            cfg,
            None,
        )
    }

    /// Apply a single-append batch with inactivity floor `floor`, returning the appended
    /// value's location.
    async fn apply_append(
        db: DelayedDb,
        value: U64,
        floor: Location<mmr::Family>,
    ) -> (DelayedDb, Location<mmr::Family>) {
        let batch = db
            .new_batch()
            .append(value)
            .with_inactivity_floor(floor)
            .merkleize(&db)
            .await
            .unwrap();
        let location = db.bounds().end;
        let db = db.apply_batch(batch).await.unwrap();
        (db, location)
    }

    /// A sync handle must not block database use while the backend sync is pending.
    #[test_traced]
    fn test_keyless_fixed_start_sync_overlaps_work() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db(ctx.child("delayed"), "start-sync-overlap", &pending);
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            let value0 = U64::new(1);
            let loc0;
            let floor = db.inactivity_floor();
            (db, loc0) = apply_append(db, value0.clone(), floor).await;

            let starts_before = pending.starts();
            let entered_before = pending.entered();
            let completions_before = pending.completions();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);
            assert_eq!(pending.completions(), completions_before);

            // Observe the sync while the database keeps working.
            let waiter = ctx
                .child("await_sync")
                .spawn(|_| async move { handle.await.unwrap() });
            while pending.entered() == entered_before {
                reschedule().await;
            }

            // Reads and applies complete before the sync does.
            assert_eq!(db.get(loc0).await.unwrap(), Some(value0));
            let value1 = U64::new(2);
            let loc1;
            let floor = db.inactivity_floor();
            (db, loc1) = apply_append(db, value1.clone(), floor).await;
            assert_eq!(
                pending.completions(),
                completions_before,
                "the database made progress while the sync was still in flight"
            );

            pending.unblock();
            waiter.await.unwrap();

            // The mid-sync batch is durable after the next start_sync completes.
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(ctx.child("reopen"), "start-sync-overlap", &pending)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(loc1).await.unwrap(), Some(value1));
            db.destroy().await.unwrap();
        });
    }

    /// A sync begun by `start_sync` that fails in flight surfaces the error through both the
    /// returned handle and the next durability operation.
    #[test_traced]
    fn test_keyless_fixed_start_sync_failure_propagates() {
        deterministic::Runner::default().start(|ctx| async move {
            // Pass syncs through so opening the database doesn't park.
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(ctx.child("delayed"), "start-sync-fail", &pending)
                .await
                .unwrap();
            let floor = db.inactivity_floor();
            (db, _) = apply_append(db, U64::new(1), floor).await;

            // Arm all future syncs to resolve to an injected error.
            pending.arm_fail();

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(
                handle.await.is_err(),
                "the sync handle surfaces the failure"
            );
            let starts_before = pending.starts();
            // A failed mutable method consumes the database per the failures-are-fatal contract.
            assert!(
                db.commit().await.is_err(),
                "the next durability op surfaces the failed in-flight sync"
            );
            assert_eq!(
                pending.starts(),
                starts_before,
                "the surfaced error is the retained failure, not a fresh sync's"
            );
        });
    }

    /// State persisted via an awaited start_sync handle is recovered on reopen.
    #[test_traced]
    fn test_keyless_fixed_start_sync_recovery() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            pending.unblock();
            let mut db = open_delayed_db(ctx.child("delayed"), "start-sync-recovery", &pending)
                .await
                .unwrap();
            let value = U64::new(1);
            let loc;
            let floor = db.inactivity_floor();
            (db, loc) = apply_append(db, value.clone(), floor).await;

            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let root = db.root();
            drop(db);

            let db = open_delayed_db(ctx.child("reopen"), "start-sync-recovery", &pending)
                .await
                .unwrap();
            assert_eq!(db.root(), root);
            assert_eq!(db.get(loc).await.unwrap(), Some(value));
            db.destroy().await.unwrap();
        });
    }

    /// An interrupted sibling sync must recover operations and a root from the same history.
    #[test_traced]
    fn test_keyless_fixed_rebranch_sync_crash() {
        for completed in [true, false] {
            let ((root_p, root_b), checkpoint) = deterministic::Runner::default()
                .start_and_recover(move |ctx| async move {
                    let pending = PendingSyncs::default();

                    // Keep both branches in one blob while placing each operation on its own page,
                    // so selecting the genesis commit discards two complete pages.
                    let mut cfg = db_config("rebranch-sync-crash", Sequential);
                    cfg.log.items_per_blob = NZU64!(7);
                    cfg.log.page_cache = CacheRef::new(NZU16!(18), PAGE_CACHE_SIZE);
                    let open = DelayedDb::init(
                        DelayedSyncContext {
                            inner: ctx.child("first"),
                            pending: pending.clone(),
                        },
                        cfg.clone(),
                        None,
                    );
                    let mut db = drive_pending_syncs(&pending, open).await.unwrap();
                    let root_p = db.root();
                    let floor = db.inactivity_floor();
                    (db, _) = apply_append(db, U64::new(11), floor).await;
                    db = drive_pending_syncs(&pending, db.sync()).await.unwrap();
                    let root_a = db.root();
                    assert_eq!(db.bounds().end, Location::new(3));
                    drop(db);

                    // Replace the first branch with a second branch from the genesis commit.
                    let open = DelayedDb::init(
                        DelayedSyncContext {
                            inner: ctx.child("bounded"),
                            pending: pending.clone(),
                        },
                        cfg,
                        Some(Location::new(1)),
                    );
                    let mut db = drive_pending_syncs(&pending, open).await.unwrap();
                    assert_eq!(db.bounds().end, Location::new(1));
                    assert_eq!(db.root(), root_p);
                    let floor = db.inactivity_floor();
                    let loc;
                    (db, loc) = apply_append(db, U64::new(22), floor).await;
                    assert_eq!(loc, Location::new(1));
                    assert_eq!(db.bounds().end, Location::new(3));
                    let root_b = db.root();
                    assert_ne!(root_a, root_b);

                    // Complete or park the operation sync before crashing.
                    let starts = pending.starts();
                    let completions = pending.completions();
                    let handle;
                    (db, handle) = db.start_sync().await.unwrap();
                    assert_eq!(pending.starts() - starts, 1);
                    let operation_data = next_pending_sync(&pending);
                    let _waiter = ctx.child("partial_sync").spawn(|_| handle);
                    if completed {
                        operation_data.release.send(Ok(())).unwrap();
                        while pending.completions() < completions + 1 {
                            reschedule().await;
                        }
                        assert_eq!(pending.completions(), completions + 1);
                    }
                    drop(db);
                    (root_p, root_b)
                });

            // Recovery publishes the new branch only if its operation sync completed. Otherwise it
            // stays on the genesis state.
            deterministic::Runner::from(checkpoint).start(move |ctx| async move {
                let pending = PendingSyncs::default();
                let mut cfg = db_config("rebranch-sync-crash", Sequential);
                cfg.log.items_per_blob = NZU64!(7);
                cfg.log.page_cache = CacheRef::new(NZU16!(18), PAGE_CACHE_SIZE);
                let open = DelayedDb::init(
                    DelayedSyncContext {
                        inner: ctx.child("reopen"),
                        pending: pending.clone(),
                    },
                    cfg,
                    None,
                );
                let db = drive_pending_syncs(&pending, open).await.unwrap();
                let (size, root) = if completed { (3, root_b) } else { (1, root_p) };
                assert_eq!(db.bounds().end, Location::new(size));
                assert_eq!(db.root(), root);
                if completed {
                    assert_eq!(db.get(Location::new(1)).await.unwrap(), Some(U64::new(22)));
                }
                let (proof, operations) = db.proof(Location::new(0), NZU64!(size)).await.unwrap();
                assert!(proof.verify::<Sha256, _>(Location::new(0), &operations, &root));
            });
        }
    }

    /// Pruning drains the in-flight sync before mutating storage.
    #[test_traced]
    fn test_keyless_fixed_start_sync_prune_waits() {
        deterministic::Runner::default().start(|ctx| async move {
            let pending = PendingSyncs::default();
            let open = open_delayed_db_with_blobs(
                ctx.child("delayed"),
                "start-sync-prune",
                &pending,
                NZU64!(7),
            );
            let mut db = drive_pending_syncs(&pending, open).await.unwrap();
            // Each batch's floor is the previous append, so the prune below crosses a blob.
            let mut floor = Location::new(0);
            for i in 0..10 {
                (db, floor) =
                    drive_pending_syncs(&pending, apply_append(db, U64::new(i), floor)).await;
            }

            let starts_before = pending.starts();
            let handle;
            (db, handle) = db.start_sync().await.unwrap();
            assert!(pending.starts() > starts_before);

            let floor = db.inactivity_floor();
            assert!(*floor > 0);
            let db = {
                pending.arm();
                let mut prune = std::pin::pin!(db.prune(floor));
                assert!(
                    prune.as_mut().now_or_never().is_none(),
                    "prune proceeded while the started sync was pending"
                );
                assert_eq!(
                    pending.calls(),
                    0,
                    "prune synced while the started sync was pending"
                );
                pending.unblock();
                prune.await.unwrap()
            };
            handle.await.unwrap();
            db.destroy().await.unwrap();
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_metrics() {
        deterministic::Runner::default().start(|ctx| async move {
            let db = open_db::<mmr::Family>(ctx.child("db")).await;
            let value = commonware_utils::sequence::U64::new(7);
            let batch = db
                .new_batch()
                .append(value.clone())
                .merkleize(&db)
                .await
                .unwrap();
            let location = db.bounds().end;
            let db = db.apply_batch(batch).await.unwrap();
            assert_eq!(db.get(location).await.unwrap(), Some(value.clone()));
            assert_eq!(db.get_many(&[location]).await.unwrap(), vec![Some(value)]);
            let db = db.commit().await.unwrap();
            let db = db.sync().await.unwrap();
            let (db, handle) = db.start_sync().await.unwrap();
            handle.await.unwrap();
            let _db = db
                .prune(commonware_storage::merkle::Location::new(0))
                .await
                .unwrap();

            let metrics = ctx.encode();
            for expected in [
                "db_size 3",
                "db_pruning_boundary 0",
                "db_retained 3",
                "db_inactivity_floor 0",
                "db_last_commit 2",
                "db_get_calls_total 1",
                "db_get_many_calls_total 1",
                "db_lookups_requested_total 2",
                "db_apply_batch_calls_total 1",
                "db_operations_applied_total 2",
                "db_commit_calls_total 1",
                "db_sync_calls_total 1",
                "db_start_sync_calls_total 1",
                "db_prune_calls_total 1",
                "db_get_duration_count 1",
                "db_get_many_duration_count 1",
                "db_apply_batch_duration_count 1",
                "db_commit_duration_count 1",
                "db_sync_duration_count 1",
                "db_prune_duration_count 1",
            ] {
                assert!(metrics.contains(expected), "missing {expected}\n{metrics}");
            }
        });
    }

    keyless_tests! {
        test_keyless_fixed_empty => run_empty, reopen_indexed;
        test_keyless_fixed_merkleize_foreign_db => run_merkleize_foreign_db, pair;
        test_keyless_fixed_merkleize_stale_sibling => run_merkleize_stale_sibling, db;
        test_keyless_fixed_merkleize_ancestor_states => run_merkleize_ancestor_states, db;
        test_keyless_fixed_build_basic => run_build_basic, reopen_indexed;
        test_keyless_fixed_recovery => run_recovery, reopen_indexed;
        test_keyless_fixed_non_empty_recovery => run_non_empty_recovery, reopen_indexed;
        test_keyless_fixed_proof => run_proof, db;
        test_keyless_fixed_proof_comprehensive => run_proof_comprehensive, db;
        test_keyless_fixed_proof_with_pruning => run_proof_with_pruning, reopen_indexed;
        test_keyless_fixed_empty_db_recovery => run_empty_db_recovery, reopen_indexed;
        test_keyless_fixed_replay_with_trailing_appends => run_replay_with_trailing_appends, reopen_indexed;
        test_keyless_fixed_get_out_of_bounds => run_get_out_of_bounds, db;
        test_keyless_fixed_get_pruned => run_get_pruned, db;
        test_keyless_fixed_get_pruned_above_floor => run_get_pruned_above_floor, bounded_floor;
        test_keyless_fixed_metadata => run_metadata, db;
        test_keyless_fixed_pruning => run_pruning, reopen;
        test_keyless_fixed_batch_get => run_batch_get, db;
        test_keyless_fixed_batch_stacked_get => run_batch_stacked_get, db;
        test_keyless_fixed_batch_speculative_root => run_batch_speculative_root, db;
        test_keyless_fixed_merkleized_batch_get => run_merkleized_batch_get, db;
        test_keyless_fixed_batch_chained => run_batch_chained, db;
        test_keyless_fixed_operations_match_applied_log => run_operations_match_applied_log, db;
        test_keyless_fixed_batch_chained_apply_sequential => run_batch_chained_apply_sequential, db;
        test_keyless_fixed_batch_many_sequential => run_batch_many_sequential, db;
        test_keyless_fixed_batch_empty => run_batch_empty, db;
        test_keyless_fixed_batch_chained_merkleized_get => run_batch_chained_merkleized_get, db;
        test_keyless_fixed_batch_large => run_batch_large, db;
        test_keyless_fixed_stale_batch => run_stale_batch, reopen;
        test_keyless_fixed_stale_batch_chained => run_stale_batch_chained, db;
        test_keyless_fixed_sequential_commit_parent_then_child => run_sequential_commit_parent_then_child, db;
        test_keyless_fixed_stale_batch_child_before_parent => run_stale_batch_child_before_parent, db;
        test_keyless_fixed_to_batch => run_to_batch, db;
        test_keyless_fixed_child_root_matches_pending_and_committed => run_child_root_matches_pending_and_committed, db;
        test_keyless_fixed_bounded_initialization_recovery => run_bounded_initialization_recovery, bounded;
        test_keyless_fixed_bounded_initialization_pruned_target_errors =>
            run_bounded_initialization_pruned_target_errors, bounded;
        test_keyless_fixed_floor_tracking => run_floor_tracking, reopen_indexed;
        test_keyless_fixed_floor_regression_rejected => run_floor_regression_rejected, db;
        test_keyless_fixed_floor_beyond_commit_loc_rejected => run_floor_beyond_commit_loc_rejected, db;
        test_keyless_fixed_bounded_initialization_restores_floor =>
            run_bounded_initialization_restores_floor, bounded_floor;
        test_keyless_fixed_floor_at_commit_loc_accepted => run_floor_at_commit_loc_accepted, db;
        test_keyless_fixed_bounded_initialization_after_reopen_with_floor =>
            run_bounded_initialization_after_reopen_with_floor, bounded_indexed;
        test_keyless_fixed_chained_floor_regression_rejected => run_chained_floor_regression_rejected, db;
        test_keyless_fixed_chained_floor_beyond_commit_rejected => run_chained_floor_beyond_commit_rejected, db;
        test_keyless_fixed_chained_apply_with_valid_floors_succeeds => run_chained_apply_with_valid_floors_succeeds, db;
        test_keyless_fixed_single_commit_live_set => run_single_commit_live_set, reopen_indexed;
        test_keyless_fixed_commit_after_sync_recovery => run_commit_after_sync_recovery, reopen_indexed;
        test_keyless_fixed_get_many => run_get_many, db;
        test_keyless_fixed_dropped_ancestor_reads => run_dropped_ancestor_reads, db;
        test_keyless_fixed_merkleize_across_prune => run_merkleize_across_prune, db;
        test_keyless_fixed_stale_fork_refuses => run_stale_fork_refuses, db;
        test_keyless_fixed_snapshot => run_snapshot, db;
        test_keyless_fixed_descendant_apply_makes_parent_reads_stale =>
            run_descendant_apply_makes_parent_reads_stale, db;
        test_keyless_fixed_reads_below_floor_refused => run_reads_below_floor_refused, db;
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_shared_helper_accepts_rayon_strategy() {
        deterministic::Runner::default().start(|ctx| async move {
            let db = open_rayon_db::<mmr::Family>(ctx.child("db").with_attribute("index", 1)).await;
            tests::run_metadata(db).await;
        });
    }

    #[boxed]
    async fn assert_compact_root_compatibility<F: commonware_storage::merkle::Family>(
        ctx: deterministic::Context,
    ) {
        let db = open_db::<F>(ctx.child("db")).await;
        let compact = open_compact::<F>(ctx.child("compact")).await;
        assert_eq!(db.root(), compact.root());

        let v1 = commonware_utils::sequence::U64::new(1);
        let v2 = commonware_utils::sequence::U64::new(2);
        let metadata = commonware_utils::sequence::U64::new(99);

        let retained = db
            .new_batch()
            .append(v1.clone())
            .append(v2.clone())
            .with_metadata(Some(metadata.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let compact_batch = compact
            .new_batch()
            .append(v1)
            .append(v2)
            .with_metadata(Some(metadata.clone()))
            .merkleize(&compact)
            .await
            .unwrap();

        assert_eq!(retained.root(), compact_batch.root());

        let db = db.apply_batch(retained).await.unwrap();
        let compact = compact.apply_batch(compact_batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let compact = compact.sync().await.unwrap();

        assert_eq!(db.root(), compact.root());
        assert_eq!(compact.get_metadata(), Some(metadata.clone()));

        drop(compact);
        let reopened = open_compact::<F>(ctx.child("reopen")).await;
        assert_eq!(db.root(), reopened.root());
        assert_eq!(reopened.get_metadata(), Some(metadata));

        reopened.destroy().await.unwrap();
        db.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_compact_root_compatibility() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmr::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_compact_root_compatibility_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmb::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_floor_changes_root() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmr::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmr::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_fixed_floor_changes_root_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmb::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmb::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    /// Smoke test: verify the sync engine works end-to-end with a fixed-size keyless database.
    /// The full sync test suite runs against the variable variant via the harness in
    /// The sync tests in `commonware_storage::qmdb::sync`; this test covers the fixed-size code path.
    #[test_traced("WARN")]
    fn test_keyless_fixed_sync() {
        use commonware_storage::{
            merkle::Location,
            qmdb::sync::{self, Config, Target},
        };
        use commonware_utils::{non_empty_range, sequence::U64};
        use std::sync::Arc;

        deterministic::Runner::default().start(|ctx| async move {
            let target_config = db_config("sync-target", Sequential);
            let target_db: TestDb<mmr::Family> =
                TestDb::init(ctx.child("target"), target_config, None)
                    .await
                    .unwrap();

            let mut batch = target_db.new_batch();
            for i in 0..20u64 {
                batch = batch.append(U64::new(i * 10 + 1));
            }
            let merkleized = batch.merkleize(&target_db).await.unwrap();
            let target_db = target_db.apply_batch(merkleized).await.unwrap();

            let target_root = target_db.root();
            let bounds = target_db.bounds();
            let lower_bound = bounds.start;
            let upper_bound = bounds.end;

            let client_config = db_config("sync-client", Sequential);
            let target_db = Arc::new(target_db);
            let config = Config {
                db_config: client_config,
                fetch_batch_size: NZU64!(5),
                target: Target {
                    root: target_root,
                    range: non_empty_range!(lower_bound, upper_bound),
                },
                context: ctx.child("client"),
                source: target_db.clone(),
                apply_batch_size: NZU64!(1024),
                max_outstanding_requests: NZUsize!(1),
                update_rx: None,
                finish_rx: None,
                reached_target_tx: None,
            };
            let synced_db: TestDb<mmr::Family> = sync::sync(config).await.unwrap();

            assert_eq!(synced_db.root(), target_root);
            let bounds = synced_db.bounds();
            assert_eq!(bounds.end, upper_bound);
            assert_eq!(bounds.start, lower_bound);

            for i in 0..20u64 {
                let got = synced_db.get(Location::new(i + 1)).await.unwrap();
                assert_eq!(got, Some(U64::new(i * 10 + 1)));
            }

            synced_db.destroy().await.unwrap();
            let target_db =
                Arc::try_unwrap(target_db).unwrap_or_else(|_| panic!("failed to unwrap Arc"));
            target_db.destroy().await.unwrap();
        });
    }

    /// Initialization replays the log on tasks of its own above an `init_concurrency` of 1, and
    /// with 1 it spawns none.
    #[test_traced]
    fn test_init_concurrency_spawns_replay_tasks() {
        deterministic::Runner::default().start(|context| async move {
            // Commit operations for a reopen to replay, then close the database.
            let cfg = |concurrency| Config {
                init_concurrency: NonZeroUsize::new(concurrency).unwrap(),
                ..db_config("replay-tasks", Sequential)
            };
            let db = TestDb::<mmr::Family>::init(context.child("initial"), cfg(1), None)
                .await
                .unwrap();
            let mut batch = db.new_batch();
            for value in 0..200u64 {
                batch = batch.append(U64::new(value));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
            drop(db);

            // With an `init_concurrency` of 2, initialization replays the log on tasks of its own.
            let chunks = tasks(&context.encode(), SPAWNED, "replay_chunk");
            let db = TestDb::<mmr::Family>::init(context.child("two"), cfg(2), None)
                .await
                .unwrap();
            assert!(tasks(&context.encode(), SPAWNED, "replay_chunk") > chunks);
            drop(db);

            // One task: nothing is spawned.
            let spawned = tasks(&context.encode(), SPAWNED, "");
            let db = TestDb::<mmr::Family>::init(context.child("one"), cfg(1), None)
                .await
                .unwrap();
            assert_eq!(tasks(&context.encode(), SPAWNED, ""), spawned);
            db.destroy().await.unwrap();
        });
    }

    /// Reopen at an earlier commit, apply an uncommitted batch over the discarded suffix, then
    /// crash before any sync. Recovery must yield one legitimate history and never splice the new
    /// batch onto the discarded suffix.
    #[test_traced]
    fn test_keyless_fixed_bounded_init_then_append_crash_recovers_history() {
        // One operation per page makes the initialization truncation page aligned and one blob
        // keeps both histories' writes overlapping.
        fn config() -> Config<Sequential> {
            let page_size =
                NonZeroU16::new(<Operation<mmr::Family, U64> as FixedSize>::SIZE as u16).unwrap();
            Config {
                merkle: commonware_storage::journal::authenticated::Config {
                    partition: "rebranch-merkle-metadata".into(),
                    replay_buffer: NZUsize!(1024),
                    strategy: Sequential,
                    resident_height: Default::default(),
                },
                log: commonware_storage::journal::contiguous::fixed::Config {
                    partition: "rebranch-log".into(),
                    items_per_blob: NZU64!(100_000),
                    page_cache: CacheRef::new(page_size, PAGE_CACHE_SIZE),
                    write_buffer: NZUsize!(1024),
                    replay_buffer: NZUsize!(1024),
                },
                init_concurrency: NZUsize!(2),
            }
        }

        // Keep unsynced writes and drop unsynced resizes at the crash.
        let runtime = DeterministicConfig::default().with_storage_fault_config(
            FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(1.0),
                mode: PartialWriteMode::Prefix,
            }),
        );
        let ((root_a, root_b, root_n), checkpoint) = deterministic::Runner::new(runtime)
            .start_and_recover(|context| async move {
                let db = TestDb::<mmr::Family>::init(context.child("initial"), config(), None)
                    .await
                    .unwrap();

                // A: append 1..=100 and commit.
                let mut batch = db.new_batch();
                for value in 1..=100u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 102);
                let root_a = db.root();

                // B: append 1001..=1100 and commit.
                let mut batch = db.new_batch();
                for value in 1001..=1100u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                assert_eq!(*db.bounds().end, 203);
                let root_b = db.root();
                drop(db);

                // Reopen at A, discarding B.
                let db = TestDb::<mmr::Family>::init(
                    context.child("bounded"),
                    config(),
                    Some(Location::new(102)),
                )
                .await
                .unwrap();
                assert_eq!(*db.bounds().end, 102);
                assert_eq!(db.root(), root_a);

                // N: append 2001..=2050 without committing, then crash. The batch fits in the
                // write buffer, so the crash must not resurrect B from its discarded pages. A
                // commit would sync the log and hide a missing initialization sync.
                let mut batch = db.new_batch();
                for value in 2001..=2050u64 {
                    batch = batch.append(U64::new(value));
                }
                let batch = batch.merkleize(&db).await.unwrap();
                let root_n = batch.root();
                let applied_start = db.bounds().end;
                let db = db.apply_batch(batch).await.unwrap();
                let range = applied_start..db.bounds().end;
                assert_eq!((*range.start, *range.end), (102, 153));
                drop(db);

                (root_a, root_b, root_n)
            });

        let ((size, root), checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let db = TestDb::<mmr::Family>::init(context.child("reopen"), config(), None)
                    .await
                    .unwrap();

                // Only A, or N applied on A, is a legitimate history. A splice would keep B's tail.
                let size = *db.bounds().end;
                let root = db.root();
                assert_ne!(root, root_b);
                for value in 1..=100u64 {
                    assert_eq!(
                        db.get(Location::new(value)).await.unwrap(),
                        Some(U64::new(value))
                    );
                }
                match size {
                    102 => assert_eq!(root, root_a),
                    153 => {
                        assert_eq!(root, root_n);
                        for (offset, value) in (2001..=2050u64).enumerate() {
                            assert_eq!(
                                db.get(Location::new(102 + offset as u64)).await.unwrap(),
                                Some(U64::new(value))
                            );
                        }
                    }
                    other => panic!("recovered {other} operations from neither history"),
                }

                // Commit on the recovered history so the next restart must reproduce it.
                let batch = db
                    .new_batch()
                    .append(U64::new(9999))
                    .merkleize(&db)
                    .await
                    .unwrap();
                let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                let size = *db.bounds().end;
                let root = db.root();
                drop(db);
                (size, root)
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let db = TestDb::<mmr::Family>::init(context.child("restart"), config(), None)
                .await
                .unwrap();
            assert_eq!(*db.bounds().end, size);
            assert_eq!(db.root(), root);
            assert_eq!(
                db.get(Location::new(size - 2)).await.unwrap(),
                Some(U64::new(9999))
            );
            db.destroy().await.unwrap();
        });
    }
}

mod variable {
    use super::suite::{self as tests, keyless_tests};
    use commonware_cryptography::Sha256;
    use commonware_macros::{boxed, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Runner as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
    };
    use commonware_storage::{
        merkle::{Family, mmb, mmr},
        qmdb::{Error, keyless::variable::*},
    };
    use commonware_utils::{NZU16, NZU64, NZUsize};
    use std::num::{NonZeroU16, NonZeroUsize};

    // Use some weird sizes here to test boundary conditions.
    const PAGE_SIZE: NonZeroU16 = NZU16!(101);
    const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(11);

    fn db_config(suffix: &str) -> Config<(commonware_codec::RangeCfg<usize>, ()), Sequential> {
        let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
        Config {
            merkle: commonware_storage::journal::authenticated::Config {
                partition: format!("metadata-{suffix}"),
                replay_buffer: NZUsize!(1024),
                strategy: Sequential,
                resident_height: crate::common::low_resident_height(),
            },
            log: commonware_storage::journal::contiguous::variable::Config {
                partition: format!("log-journal-{suffix}"),
                items_per_section: NZU64!(7),
                compression: None,
                codec_config: ((0..=10000).into(), ()),
                page_cache,
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
            init_concurrency: NZUsize!(2),
        }
    }

    type TestDb<F> = Db<F, deterministic::Context, Vec<u8>, Sha256, Sequential>;
    type TestCompactDb<F> = CompactDb<F, deterministic::Context, Vec<u8>, Sha256, Sequential>;

    /// Return a [Db] database initialized with a fixed config.
    async fn open_db<F: Family>(context: deterministic::Context) -> TestDb<F> {
        open_db_with_suffix("partition", context).await
    }

    async fn open_db_with_suffix<F: Family>(
        suffix: &str,
        context: deterministic::Context,
    ) -> TestDb<F> {
        let cfg = db_config(suffix);
        TestDb::init(context, cfg, None).await.unwrap()
    }

    async fn open_compact<F: commonware_storage::merkle::Family>(
        context: deterministic::Context,
    ) -> TestCompactDb<F> {
        let cfg = CompactConfig {
            strategy: Sequential,
            witness: commonware_storage::journal::contiguous::variable::Config {
                partition: "compact-keyless-variable-witness".into(),
                items_per_section: NZU64!(64),
                compression: None,
                codec_config: ((0..=10000usize).into(), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: NZUsize!(1024),
                replay_buffer: NZUsize!(1024),
            },
        };
        TestCompactDb::init(context, cfg, None).await.unwrap()
    }

    fn bounded_open<F: Family>() -> tests::BoundedOpen<TestDb<F>, F> {
        Box::new(|ctx, cap| {
            Box::pin(async move {
                let cfg = db_config("partition");
                TestDb::init(ctx, cfg, Some(cap)).await
            })
        })
    }

    fn reopen<F: Family>() -> tests::Reopen<TestDb<F>> {
        Box::new(|ctx| Box::pin(open_db(ctx)))
    }

    keyless_tests! {
        test_keyless_variable_empty => run_empty, reopen_indexed;
        test_keyless_variable_merkleize_foreign_db => run_merkleize_foreign_db, pair;
        test_keyless_variable_merkleize_stale_sibling => run_merkleize_stale_sibling, db;
        test_keyless_variable_merkleize_ancestor_states => run_merkleize_ancestor_states, db;
        test_keyless_variable_build_basic => run_build_basic, reopen_indexed;
        test_keyless_variable_recovery => run_recovery, reopen_indexed;
        test_keyless_variable_non_empty_recovery => run_non_empty_recovery, reopen_indexed;
        test_keyless_variable_proof => run_proof, db;
        test_keyless_variable_proof_comprehensive => run_proof_comprehensive, db;
        test_keyless_variable_proof_with_pruning => run_proof_with_pruning, reopen_indexed;
        test_keyless_variable_empty_db_recovery => run_empty_db_recovery, reopen_indexed;
        test_keyless_variable_replay_with_trailing_appends => run_replay_with_trailing_appends, reopen_indexed;
        test_keyless_variable_get_out_of_bounds => run_get_out_of_bounds, db;
        test_keyless_variable_get_pruned => run_get_pruned, db;
        test_keyless_variable_get_pruned_above_floor => run_get_pruned_above_floor, bounded_floor;
        test_keyless_variable_metadata => run_metadata, db;
        test_keyless_variable_pruning => run_pruning, reopen;
        test_keyless_variable_batch_get => run_batch_get, db;
        test_keyless_variable_batch_stacked_get => run_batch_stacked_get, db;
        test_keyless_variable_batch_speculative_root => run_batch_speculative_root, db;
        test_keyless_variable_merkleized_batch_get => run_merkleized_batch_get, db;
        test_keyless_variable_batch_chained => run_batch_chained, db;
        test_keyless_variable_operations_match_applied_log => run_operations_match_applied_log, db;
        test_keyless_variable_batch_chained_apply_sequential => run_batch_chained_apply_sequential, db;
        test_keyless_variable_batch_many_sequential => run_batch_many_sequential, db;
        test_keyless_variable_batch_empty => run_batch_empty, db;
        test_keyless_variable_batch_chained_merkleized_get => run_batch_chained_merkleized_get, db;
        test_keyless_variable_batch_large => run_batch_large, db;
        test_keyless_variable_stale_batch => run_stale_batch, reopen;
        test_keyless_variable_stale_batch_chained => run_stale_batch_chained, db;
        test_keyless_variable_sequential_commit_parent_then_child => run_sequential_commit_parent_then_child, db;
        test_keyless_variable_stale_batch_child_before_parent => run_stale_batch_child_before_parent, db;
        test_keyless_variable_to_batch => run_to_batch, db;
        test_keyless_variable_child_root_matches_pending_and_committed => run_child_root_matches_pending_and_committed, db;
        test_keyless_variable_bounded_initialization_recovery => run_bounded_initialization_recovery, bounded;
        test_keyless_variable_bounded_initialization_pruned_target_errors =>
            run_bounded_initialization_pruned_target_errors, bounded;
        test_keyless_variable_floor_tracking => run_floor_tracking, reopen_indexed;
        test_keyless_variable_floor_regression_rejected => run_floor_regression_rejected, db;
        test_keyless_variable_floor_beyond_commit_loc_rejected => run_floor_beyond_commit_loc_rejected, db;
        test_keyless_variable_bounded_initialization_restores_floor =>
            run_bounded_initialization_restores_floor, bounded_floor;
        test_keyless_variable_floor_at_commit_loc_accepted => run_floor_at_commit_loc_accepted, db;
        test_keyless_variable_bounded_initialization_after_reopen_with_floor =>
            run_bounded_initialization_after_reopen_with_floor, bounded_indexed;
        test_keyless_variable_chained_floor_regression_rejected => run_chained_floor_regression_rejected, db;
        test_keyless_variable_chained_floor_beyond_commit_rejected => run_chained_floor_beyond_commit_rejected, db;
        test_keyless_variable_chained_apply_with_valid_floors_succeeds => run_chained_apply_with_valid_floors_succeeds, db;
        test_keyless_variable_single_commit_live_set => run_single_commit_live_set, reopen_indexed;
        test_keyless_variable_commit_after_sync_recovery => run_commit_after_sync_recovery, reopen_indexed;
        test_keyless_variable_get_many => run_get_many, db;
        test_keyless_variable_partial_ancestor_commit => run_partial_ancestor_commit, db;
        test_keyless_variable_delayed_merkleize_after_ancestor_apply => run_delayed_merkleize_after_ancestor_apply, db;
        test_keyless_variable_snapshot => run_snapshot, db;
        test_keyless_variable_dropped_ancestor_reads => run_dropped_ancestor_reads, db;
        test_keyless_variable_merkleize_across_prune => run_merkleize_across_prune, db;
        test_keyless_variable_stale_fork_refuses => run_stale_fork_refuses, db;
        test_keyless_variable_descendant_apply_makes_parent_reads_stale =>
            run_descendant_apply_makes_parent_reads_stale, db;
        test_keyless_variable_reads_below_floor_refused => run_reads_below_floor_refused, db;
    }

    /// Distinguish a pruned commit from a retained append at the pruning boundary.
    #[test_traced("INFO")]
    fn test_keyless_variable_historical_proof_across_prune() {
        use commonware_storage::merkle::Location;
        deterministic::Runner::default().start(|ctx| async move {
            let mut db = open_db::<mmr::Family>(ctx.child("db")).await;

            // Build commits at 0, 4, 8, 12, ... (3 appends + 1 commit per batch).
            for batch_idx in 0u64..15 {
                let mut batch = db.new_batch();
                for j in 0..3 {
                    batch = batch.append(<Vec<u8> as super::suite::TestValue>::make(
                        batch_idx * 10 + j,
                    ));
                }
                let new_commit_loc = db.bounds().end + 3;
                let batch = batch.with_inactivity_floor(new_commit_loc);
                let merkleized = batch.merkleize(&db).await.unwrap();
                db = db.apply_batch(merkleized).await.unwrap();
            }

            // Prune to loc=8: blob 0 ([0,7)) end=7 <= 8 -> pruned. bounds.start = 7, first retained
            // commit is at 8.
            let db = db.prune(Location::new(8)).await.unwrap();
            let bounds = db.bounds();
            assert_eq!(*bounds.start, 7);

            // Size 5 ends at the pruned commit at 4. Size 8 ends at the retained append at 7.
            let result = db
                .historical_proof(Location::new(5), Location::new(4), NZU64!(1))
                .await;
            assert!(
                matches!(
                    result,
                    Err(Error::Journal(
                        commonware_storage::journal::Error::ItemPruned(4)
                    ))
                ),
                "expected ItemPruned(4), got {result:?}"
            );
            let result = db
                .historical_proof(Location::new(8), bounds.start, NZU64!(1))
                .await;
            assert!(
                matches!(result, Err(Error::NotCommitBoundary(size)) if size == Location::new(8)),
                "expected NotCommitBoundary(8), got {result:?}"
            );

            // Size 9 ends at the first retained commit.
            db.historical_proof(Location::new(9), Location::new(8), NZU64!(1))
                .await
                .expect("commit-boundary historical_proof should succeed");

            db.destroy().await.unwrap();
        });
    }

    #[boxed]
    async fn assert_compact_root_compatibility<F: commonware_storage::merkle::Family>(
        ctx: deterministic::Context,
    ) {
        let db = open_db::<F>(ctx.child("db")).await;
        let compact = open_compact::<F>(ctx.child("compact")).await;
        assert_eq!(db.root(), compact.root());

        let v1 = b"hello".to_vec();
        let v2 = b"world".to_vec();
        let metadata = b"metadata".to_vec();

        let retained = db
            .new_batch()
            .append(v1.clone())
            .append(v2.clone())
            .with_metadata(Some(metadata.clone()))
            .merkleize(&db)
            .await
            .unwrap();
        let compact_batch = compact
            .new_batch()
            .append(v1)
            .append(v2)
            .with_metadata(Some(metadata.clone()))
            .merkleize(&compact)
            .await
            .unwrap();

        assert_eq!(retained.root(), compact_batch.root());

        let db = db.apply_batch(retained).await.unwrap();
        let compact = compact.apply_batch(compact_batch).await.unwrap();
        let db = db.commit().await.unwrap();
        let compact = compact.sync().await.unwrap();

        assert_eq!(db.root(), compact.root());
        assert_eq!(compact.get_metadata(), Some(metadata.clone()));

        drop(compact);
        let reopened = open_compact::<F>(ctx.child("reopen")).await;
        assert_eq!(db.root(), reopened.root());
        assert_eq!(reopened.get_metadata(), Some(metadata));

        reopened.destroy().await.unwrap();
        db.destroy().await.unwrap();
    }

    #[test_traced("INFO")]
    fn test_keyless_variable_compact_root_compatibility() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmr::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_variable_compact_root_compatibility_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            assert_compact_root_compatibility::<mmb::Family>(ctx).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_variable_floor_changes_root_mmb() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmb::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmb::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    #[test_traced("INFO")]
    fn test_keyless_variable_floor_changes_root() {
        deterministic::Runner::default().start(|ctx| async move {
            let db_a = open_db_with_suffix::<mmr::Family>("root-a", ctx.child("a")).await;
            let db_b = open_db_with_suffix::<mmr::Family>("root-b", ctx.child("b")).await;
            tests::run_floor_changes_root(db_a, db_b).await;
        });
    }

    fn is_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn assert_db_futures_are_send(
        db: TestDb<mmr::Family>,
        loc: commonware_storage::merkle::Location<mmr::Family>,
    ) {
        is_send(db.get_metadata());
        is_send(db.proof(loc, NZU64!(1)));
        is_send(db.get(loc));
        is_send(db.sync());
    }
}
