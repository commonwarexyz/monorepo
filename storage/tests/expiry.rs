//! Cross-check the expiry prototype against the ordinary full ordered Current database.

#![cfg(feature = "std")]

#[path = "../examples/expiry/input.rs"]
mod input;

use bytes::Bytes;
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Blob as _, Runner as _, Storage as _, Supervisor as _, WriteOptions, buffer::paged::CacheRef,
    deterministic,
};
use commonware_storage::{
    journal::{authenticated, contiguous::variable::Config as JournalConfig},
    mmb,
    qmdb::{
        current::{
            self,
            ordered::{
                expiry::{
                    Action::{self, Delete, Put, Read},
                    Archive, Db, Error, MAX_VALUE, Operation, Policy, Store, Transaction,
                },
                variable,
            },
        },
        floor::Hold,
    },
    translator::FourCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize, TestRng};
use rand::Rng;
use std::{collections::BTreeMap, env, fs::File, io::BufReader};

const SHORT: Policy = Policy {
    renewal: 2,
    lifetime: 4,
};

const fn k(n: u8) -> Digest {
    Digest([n; 32])
}

fn put(n: u8) -> Action {
    Put(k(n), Bytes::from(vec![n; 32]))
}

const fn tx(actions: Vec<Action>) -> Transaction {
    Transaction {
        actions,
        revert: false,
    }
}

fn step<const N: usize>(db: &mut Db<N>, archive: &mut Archive<N>, actions: Vec<Action>) {
    let txs = [tx(actions)];
    let witnesses = db.build(&txs, archive).unwrap();
    let batch = db.prepare(&txs, &witnesses).unwrap();
    archive.apply(&batch).unwrap();
    db.apply(batch).unwrap();
}

fn cold() -> (Db<1>, Archive<1>) {
    let mut db = Db::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(
        &mut db,
        &mut archive,
        (1..=8).map(|i| put(i * 10)).collect(),
    );
    for _ in 0..3 {
        step(&mut db, &mut archive, vec![put(10), put(40)]);
    }
    assert_eq!(db.log_start(), 8);
    assert_eq!(db.header().live_boundary, 10);
    assert_eq!((db.live_keys(), db.active_keys()), (2, 8));
    (db, archive)
}

#[test]
fn gate_parent_edges_before_splicing() {
    let (mut db, mut archive) = cold();
    // A live candidate at 10 cannot authorize crossing 20 or 30.
    for action in [put(35), Read(k(35)), Read(k(30)), put(30)] {
        assert!(matches!(
            db.prepare(&[tx(vec![action])], &[]),
            Err(Error::Missing(_))
        ));
    }
    let missing = Transaction {
        actions: vec![Delete(k(40)), put(40)],
        revert: true,
    };
    assert!(matches!(
        db.prepare(&[missing], &[]),
        Err(Error::Predecessor(_))
    ));
    let own = archive.witness(&k(30)).unwrap();
    assert!(matches!(
        db.prepare(&[tx(vec![Delete(k(30))])], &[own]),
        Err(Error::Predecessor(_))
    ));
    step(
        &mut db,
        &mut archive,
        vec![Delete(k(20)), Delete(k(30)), put(25), put(35)],
    );
    for (prev, next) in [(10, 25), (25, 35), (35, 40)] {
        assert_eq!(db.live(&k(prev)).unwrap().1.next_key, k(next));
    }
    // The greatest key wraps back to the least. The straddling chunk is still cold.
    assert!(matches!(
        db.prepare(&[tx(vec![put(5)])], &[]),
        Err(Error::Missing(_))
    ));
    step(&mut db, &mut archive, vec![put(5)]);
    assert_eq!(db.live(&k(80)).unwrap().1.next_key, k(5));
}

#[test]
fn cached_witness_is_location_bound_and_invalidated_by_repair() {
    let (mut db, mut archive) = cold();
    let saved = archive.witness(&k(20)).unwrap();
    assert_eq!(saved.siblings.len(), 3);
    let wire = saved.to_bytes();
    assert_eq!(wire.len(), saved.size());
    assert_eq!(db.decode_witness(wire.clone()).unwrap(), saved);
    for end in 0..wire.len() {
        assert!(db.decode_witness(wire.slice(..end)).is_err());
    }
    let mut extra = wire.to_vec();
    extra.push(0);
    assert!(db.decode_witness(extra).is_err());
    for _ in 0..30 {
        step(&mut db, &mut archive, vec![put(40)]);
        assert!(db.verify(&saved));
    }
    let mut bad = saved.clone();
    bad.location = u64::MAX;
    assert!(!db.verify(&bad));
    bad = saved.clone();
    bad.location += 1;
    assert!(!db.verify(&bad));
    bad = saved.clone();
    bad.record.value = Bytes::new();
    assert!(!db.verify(&bad));
    bad = saved.clone();
    bad.record.next_key = k(35);
    assert!(!db.verify(&bad));
    bad = saved.clone();
    bad.siblings[0] = k(0);
    assert!(!db.verify(&bad));
    bad = saved.clone();
    bad.siblings.pop();
    assert!(!db.verify(&bad));
    let reads = [tx(vec![Read(k(20))])];
    assert!(matches!(
        db.prepare(&reads, &[saved.clone(), saved.clone()]),
        Err(Error::Witness)
    ));
    assert!(matches!(
        db.prepare(&reads, &[saved.clone(), archive.witness(&k(30)).unwrap()]),
        Err(Error::Witness)
    ));
    step(&mut db, &mut archive, vec![put(25)]);
    assert!(!db.verify(&saved));
    assert!(db.prepare(&[tx(vec![put(24)])], &[]).is_ok());
    for _ in 0..3 {
        step(&mut db, &mut archive, vec![]);
    }
    assert!(matches!(db.prepare(&reads, &[saved]), Err(Error::Witness)));
    assert!(
        db.prepare(&reads, &[archive.witness(&k(20)).unwrap()])
            .is_ok()
    );
}

#[test]
fn cancellations_rollbacks_and_charging() {
    let (mut db, archive) = cold();
    let mut revert = tx(vec![Read(k(20)), put(20), Delete(k(30))]);
    revert.revert = true;
    let txs = [
        tx(vec![put(25)]),
        tx(vec![Read(k(25)), Delete(k(25))]),
        revert,
    ];
    let witnesses = db.build(&txs, &archive).unwrap();
    let batch = db.prepare(&txs, &witnesses).unwrap();
    assert_eq!(batch.operations().len(), 1);
    assert_eq!(batch.header(), db.prepare(&[], &[]).unwrap().header());
    assert_eq!(
        batch.receipts()[1].reads,
        vec![Some(Bytes::from(vec![25; 32]))]
    );
    let mut txs = txs.to_vec();
    txs.push(tx(vec![Read(k(20)), Read(k(20))]));
    txs.push(tx(vec![Read(k(20))]));
    let active = db.prepare(&txs, &witnesses).unwrap();
    let charge = archive.witness(&k(20)).unwrap().size();
    for i in [0, 3, 4] {
        assert_eq!(active.receipts()[i].charged_bytes, charge);
    }
    assert_eq!(active.operations().len(), 2);
    assert!(db.live(&k(20)).is_none());
    db.apply(active).unwrap();
    assert!(db.live(&k(20)).is_some());
    assert!(matches!(db.apply(batch), Err(Error::Stale)));
}

#[test]
fn missing_read_renews_the_span_once_on_the_normal_schedule() {
    let (mut db, archive) = cold();
    let misses = [tx(vec![Read(k(21)), Read(k(25))]), tx(vec![Read(k(29))])];
    let proof = db.build(&misses, &archive).unwrap();
    assert_eq!(proof.len(), 1);
    assert!(proof[0].location < db.log_start());
    let batch = db.prepare(&misses, &proof).unwrap();
    let direct = db.prepare(&[tx(vec![Read(k(20))])], &proof).unwrap();
    assert_eq!(batch.operations(), direct.operations());
    assert_eq!(batch.receipts()[0].reads, [None, None]);
    assert_eq!(batch.receipts()[1].reads, [None]);
    for receipt in batch.receipts() {
        assert_eq!(receipt.cold, [k(20)]);
        assert_eq!(receipt.charged_bytes, proof[0].size());
    }
    db.apply(batch).unwrap();
    assert!(!db.verify(&proof[0]));
    assert_eq!(db.live(&k(20)).unwrap().1.next_key, k(30));
    assert!(db.live(&k(25)).is_none());

    // Age one needs neither a witness nor a rewrite. Age two renews the span.
    let young = db.prepare(&misses, &[]).unwrap();
    assert_eq!(young.operations().len(), 1);
    db.apply(young).unwrap();
    let due = db.prepare(&misses, &[]).unwrap();
    assert_eq!(due.operations().len(), 2);
    assert_eq!(
        due.header(),
        db.prepare(&[tx(vec![Read(k(20))])], &[]).unwrap().header()
    );
}

#[test]
fn missing_read_preserves_pending_changes_and_rolls_back() {
    let (db, archive) = cold();
    let miss = Read(k(25));
    let mut reverted = tx(vec![miss.clone()]);
    reverted.revert = true;
    let proof = [archive.witness(&k(20)).unwrap()];
    let batch = db.prepare(&[reverted], &proof).unwrap();
    assert_eq!(batch.header(), db.prepare(&[], &[]).unwrap().header());
    assert_eq!(batch.receipts()[0].cold, [k(20)]);

    // A miss must never overwrite a new value or resurrect a deleted span owner.
    for mutation in [Put(k(20), Bytes::from_static(b"new")), Delete(k(20))] {
        let expected = db.prepare(&[tx(vec![mutation.clone()])], &proof).unwrap();
        for txs in [
            vec![tx(vec![mutation.clone(), miss.clone()])],
            vec![tx(vec![mutation.clone()]), tx(vec![miss.clone()])],
            vec![tx(vec![miss.clone()]), tx(vec![mutation])],
        ] {
            assert_eq!(
                db.prepare(&txs, &proof).unwrap().header(),
                expected.header()
            );
        }
    }

    // A cancelled create alone has no effect. A later miss uses the parent span.
    let txs = [tx(vec![put(25), Delete(k(25))]), tx(vec![miss])];
    let batch = db.prepare(&txs, &proof).unwrap();
    assert_eq!(
        batch.header(),
        db.prepare(&[tx(vec![Read(k(20))])], &proof)
            .unwrap()
            .header()
    );
    assert_eq!(
        db.prepare(&[tx(vec![Delete(k(25))])], &proof)
            .unwrap()
            .operations()
            .len(),
        1
    );
}

#[test]
fn repeated_absence_proofs_are_charged_after_cancellation() {
    let (db, archive) = cold();
    let txs = [
        tx(vec![put(25), Delete(k(25))]),
        tx(vec![Read(k(25))]),
        tx(vec![put(25)]),
        tx(vec![Read(k(25))]),
    ];
    let evidence = db.build(&txs, &archive).unwrap();
    assert_eq!(evidence.len(), 1);
    let batch = db.prepare(&txs, &evidence).unwrap();
    for receipt in &batch.receipts()[..3] {
        assert_eq!(receipt.cold, vec![k(20)]);
    }
    assert!(batch.receipts()[3].cold.is_empty());
}

#[test]
fn empty_live_index_is_not_an_empty_ring() {
    let (mut db, mut archive) = cold();
    for _ in 0..5 {
        step(&mut db, &mut archive, vec![]);
    }
    assert_eq!((db.live_keys(), db.active_keys(), db.floor()), (0, 8, 0));
    assert!(matches!(
        db.prepare(&[tx(vec![put(5)])], &[]),
        Err(Error::Missing(_))
    ));
    step(
        &mut db,
        &mut archive,
        (1..=8).map(|i| Delete(k(i * 10))).collect(),
    );
    assert_eq!(db.active_keys(), 0);
    assert_eq!(db.floor() + 1, db.header().size);
    step(&mut db, &mut archive, vec![put(1)]);
    assert_eq!(db.live(&k(1)).unwrap().1.next_key, k(1));
    for _ in 0..3 {
        step(&mut db, &mut archive, vec![]);
    }
    step(&mut db, &mut archive, vec![Delete(k(1))]);
    assert_eq!(db.floor() + 1, db.header().size);
    assert!(matches!(
        db.prepare(
            &[tx(vec![Put(k(1), Bytes::from(vec![0; MAX_VALUE + 1]))])],
            &[]
        ),
        Err(Error::Value)
    ));
}

#[test]
fn sync_authenticates_pruned_chunks_pending_and_partial_tail() {
    let (mut db, mut archive) = cold();
    while db.header().size % 8 != 1 {
        step(&mut db, &mut archive, vec![]);
    }
    let header = db.header();
    let state = db.snapshot();
    assert!(state.roots.len() >= 2);
    let packed = state.summary_bytes();
    let mut synced = Db::<1>::sync_packed(header, &packed, state.log.clone()).unwrap();
    for i in 0..packed.len() {
        assert!(Db::<1>::sync_packed(header, &packed[..i], state.log.clone()).is_err());
    }
    let mut invalid = packed.to_vec();
    invalid.push(0);
    assert!(Db::<1>::sync_packed(header, &invalid, state.log.clone()).is_err());
    assert_eq!(synced.header(), header);
    assert_eq!(synced.active_keys(), db.active_keys());
    for loc in [2, header.size - 2, header.size - 1] {
        let mut bad = state.clone();
        bad.bits.set_bit(loc, !bad.bits.get_bit(loc));
        assert!(Db::sync(header, bad).is_err());
    }
    let mut bad = state.clone();
    bad.roots[0] = k(0);
    assert!(Db::sync(header, bad).is_err());
    let mut bad = state.clone();
    bad.log.pop_front();
    assert!(Db::sync(header, bad).is_err());
    let mut bad = state;
    bad.log[0] = Operation::Delete(k(2));
    assert!(Db::sync(header, bad).is_err());
    let txs = [tx(vec![put(25), Read(k(40))])];
    let witnesses = db.build(&txs, &archive).unwrap();
    let batch = synced.prepare(&txs, &witnesses).unwrap();
    assert_eq!(
        batch.header(),
        db.prepare(&txs, &witnesses).unwrap().header()
    );
    synced.apply(batch).unwrap();
}

fn random_blocks(n: u64) -> impl Iterator<Item = Vec<Transaction>> {
    let mut rng = TestRng::new(813);
    (1..=n).map(move |h| {
        (0..h % 5)
            .map(|_| {
                let revert = rng.next_u32().is_multiple_of(6);
                let actions = (0..8)
                    .map(|_| {
                        let key = k((rng.next_u32() % 96) as u8);
                        match rng.next_u32() % 5 {
                            0 => Delete(key),
                            1 | 2 => Put(
                                key,
                                Bytes::from(vec![key.0[0]; (rng.next_u32() % 4 + 1) as usize]),
                            ),
                            _ => Read(key),
                        }
                    })
                    .collect();
                Transaction { actions, revert }
            })
            .collect()
    })
}

#[test]
fn full_current_agrees_after_every_block() {
    oracle::<32>(SHORT, random_blocks(400));
    oracle::<512>(SHORT, random_blocks(1100));
}

#[test]
#[ignore = "set EXPIRY_TRACE to a statedump trace.bin and run in release mode"]
fn recorded_trace_agrees_with_full_current() {
    let path = env::var_os("EXPIRY_TRACE").expect("EXPIRY_TRACE");
    let policy = Policy {
        renewal: 64,
        lifetime: 128,
    };
    let blocks = || {
        let mut trace = input::Trace::new(BufReader::new(File::open(&path).unwrap())).unwrap();
        std::iter::from_fn(move || trace.block().unwrap())
    };
    oracle::<32>(policy, blocks());
    oracle::<512>(policy, blocks());
}

// Derive renewals independently from explicit last-write heights. Ordinary
// Current discovers and applies all link repairs without the validator's help.
fn oracle<const N: usize>(
    policy: Policy,
    blocks: impl Iterator<Item = Vec<Transaction>> + Send + 'static,
) {
    deterministic::Runner::default().start(move |context| async move {
        type Full<const N: usize> = variable::partitioned::p256::Db<
            mmb::Family,
            deterministic::Context,
            Digest,
            Bytes,
            Sha256,
            FourCap,
            N,
            Sequential,
        >;
        let cfg = current::Config {
            merkle: authenticated::Config {
                partition: "frontier".into(),
                replay_buffer: NZUsize!(4096),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: JournalConfig {
                partition: "operations".into(),
                items_per_section: NZU64!(4096),
                compression: None,
                codec_config: ((), (0..=MAX_VALUE).into()),
                page_cache: CacheRef::new(NZU16!(4096), NZUsize!(32768)),
                write_buffer: NZUsize!(4096),
                replay_buffer: NZUsize!(4096),
            },
            grafted_metadata_partition: "grafts".into(),
            translator: FourCap,
            init_buffer: NZUsize!(4096),
            init_concurrency: NZUsize!(1),
        };
        let mut full = Full::<N>::init(context.child("full"), cfg, None)
            .await
            .unwrap();
        let mut db = Db::<N>::new(policy).unwrap();
        let mut archive = Archive::new(&db).unwrap();
        assert_eq!(db.header().root, full.root());
        let mut model = BTreeMap::<Digest, (Bytes, u64)>::new();
        for (h, txs) in (1u64..).zip(blocks) {
            let mut changes = BTreeMap::new();
            let mut reads = Vec::new();
            for t in &txs {
                let mut local = BTreeMap::new();
                let mut observed = Vec::new();
                for action in &t.actions {
                    match action {
                        Delete(key) => {
                            local.insert(*key, None);
                        }
                        Put(key, v) => {
                            local.insert(*key, Some(v.clone()));
                        }
                        Read(key) => {
                            let pending = local.get(key).or_else(|| changes.get(key));
                            if let Some(Some(v)) = pending {
                                observed.push(Some(v.clone()));
                                continue;
                            }
                            // The full parent ring gives the owner of [key, next_key)
                            // directly, including the wraparound span.
                            let Some((&owner, (v, last))) = model
                                .range(..=*key)
                                .next_back()
                                .or_else(|| model.last_key_value())
                            else {
                                observed.push(None);
                                continue;
                            };
                            observed.push((pending.is_none() && owner == *key).then(|| v.clone()));
                            if h - last >= policy.renewal && !changes.contains_key(&owner) {
                                local.entry(owner).or_insert_with(|| Some(v.clone()));
                            }
                        }
                    }
                }
                if !t.revert {
                    changes.extend(local);
                }
                reads.push(observed);
            }
            let mut reference = full.new_batch();
            for (key, value) in changes {
                reference = reference.write(key, value);
            }
            let reference = reference.merkleize_with(&full, &mut Hold).await.unwrap();
            let witnesses = db.build(&txs, &archive).unwrap();
            let batch = db.prepare(&txs, &witnesses).unwrap();
            for (receipt, expected) in batch.receipts().iter().zip(reads) {
                assert_eq!(receipt.reads, expected, "height {h}");
            }
            assert_eq!(
                batch.operations(),
                reference.operations().1.as_slice(),
                "height {h}"
            );
            assert_eq!(batch.header().root, reference.root(), "height {h}");
            for op in reference.operations().1.iter() {
                match op {
                    Operation::Update(record) => {
                        model.insert(record.key, (record.value.clone(), h));
                    }
                    Operation::Delete(key) => {
                        model.remove(key);
                    }
                    Operation::Commit(..) => {}
                }
            }
            full = full.apply_batch(reference).await.unwrap();
            archive.apply(&batch).unwrap();
            db.apply(batch).unwrap();
            assert_eq!(db.active_keys(), model.len() as u64);
            if model.len() > 1024 && h % 200 != 0 {
                continue;
            }
            if h % 13 == 0 || h % 200 == 0 {
                db = Db::sync(db.header(), db.snapshot()).unwrap();
            }
            for (key, (value, last)) in &model {
                assert_eq!(
                    db.live(key).map(|(_, r)| &r.value),
                    (h + 1 - last < policy.lifetime).then_some(value)
                );
            }
        }
        assert!(db.log_start() >= (N * 8) as u64);
        eprintln!(
            "width={} blocks={} root={}",
            N * 8,
            db.header().height,
            db.header().root
        );
    });
}

#[test]
fn pruned_live_clear_survives_unpublished_checkpoint_and_cold_revival() {
    let ((expected, saved, old_size, mut archive), checkpoint) = deterministic::Runner::default()
        .start_and_recover(|context| async move {
            let mut db = Db::<1>::new(SHORT).unwrap();
            let mut archive = Archive::new(&db).unwrap();
            step(&mut db, &mut archive, (1..=20).map(put).collect());
            let saved = archive.witness(&k(1)).unwrap();
            let old_size = db.header().size;
            let mut store = Store::create(context, "test".into(), db).await.unwrap();
            // The old location is still live at this clear. Its bytes are
            // pruned before another checkpoint is published.
            for i in 2..=4 {
                let actions = if i == 2 { vec![put(1)] } else { vec![] };
                let batch = store.db().prepare(&[tx(actions)], &[]).unwrap();
                archive.apply(&batch).unwrap();
                store = store.commit(batch).await.unwrap();
                if i == 3 {
                    store = store.stage_checkpoint().await.unwrap();
                }
            }
            store = store.prune().await.unwrap();
            assert_eq!(store.log_start(), 16);
            assert!(saved.location < store.log_start());
            assert!(!store.db().verify(&saved));
            (store.db().header(), saved, old_size, archive)
        });
    let (after_revival, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(move |context| async move {
            assert!(matches!(
                Store::<_, 1>::open(context.child("bounded"), "test".into(), Some(old_size)).await,
                Err(Error::Pruned)
            ));
            let store = Store::<_, 1>::open(context.child("restored"), "test".into(), None)
                .await
                .unwrap();
            assert_eq!(store.db().header(), expected);
            assert!(!store.db().verify(&saved));
            assert_eq!(store.db().active_keys(), 20);
            assert_eq!(store.db().live_keys(), 1);
            let txs = [tx(vec![Read(k(4))])];
            let proof = store.db().build(&txs, &archive).unwrap();
            assert!(proof[0].location < store.log_start());
            let batch = store.db().prepare(&txs, &proof).unwrap();
            archive.apply(&batch).unwrap();
            let store = store.commit(batch).await.unwrap();
            store.db().header()
        });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let store = Store::<_, 1>::open(context, "test".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), after_revival);
        assert!(store.db().live(&k(4)).is_some());
        assert_eq!(store.db().active_keys(), 20);
    });
}

#[test]
fn publish_keeps_intervening_diffs_and_bounded_reopen_discards_the_suffix() {
    deterministic::Runner::default().start(|context| async move {
        let db = Db::<32>::new(SHORT).unwrap();
        let mut store = Store::create(context.child("writer"), "bounded".into(), db)
            .await
            .unwrap();
        let mut tips = vec![store.db().header()];
        for h in 1..=5 {
            let batch = store
                .db()
                .prepare(&[tx(vec![put(1), put(2)])], &[])
                .unwrap();
            store = store.commit(batch).await.unwrap();
            tips.push(store.db().header());
            if h == 2 {
                store = store.stage_checkpoint().await.unwrap();
            }
            if h == 4 {
                store = store.publish_checkpoint().await.unwrap();
            }
        }
        drop(store);
        assert!(matches!(
            Store::<_, 32>::open(context.child("early"), "bounded".into(), Some(tips[1].size))
                .await,
            Err(Error::Pruned)
        ));
        let store = Store::<_, 32>::open(
            context.child("bound"),
            "bounded".into(),
            Some(tips[4].size - 1),
        )
        .await
        .unwrap();
        assert_eq!(store.db().header(), tips[3]);
        drop(store);
        let store = Store::<_, 32>::open(context.child("reopen"), "bounded".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), tips[3]);
        let fork = store.db().prepare(&[tx(vec![put(3)])], &[]).unwrap();
        assert_ne!(fork.header(), tips[4]);
        let fork_tip = fork.header();
        drop(store.commit(fork).await.unwrap());
        let store = Store::<_, 32>::open(context.child("fork"), "bounded".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), fork_tip);
    });
}

#[test]
fn activation_uses_synthetic_slices_and_preserves_the_existing_root() {
    let mut db = Db::<32>::new(Policy::default()).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, (1..=40).map(put).collect());
    for _ in 0..5 {
        step(&mut db, &mut archive, vec![]);
    }
    let original = db.header();
    let mut db = Db::activate(SHORT, original.root, db.snapshot()).unwrap();
    assert_eq!(db.header().root, original.root);
    for i in 1..=4 {
        assert_eq!(
            db.header().live_boundary,
            i * original.size / SHORT.lifetime
        );
        db = Db::sync(db.header(), db.snapshot()).unwrap();
        db.apply(db.prepare(&[], &[]).unwrap()).unwrap();
    }
    assert_eq!(db.live_keys(), 0);
    assert_eq!(db.active_keys(), 40);
}

#[test]
#[ignore = "one million blocks, run in release mode"]
fn default_lifetime_without_an_archive() {
    let policy = Policy::default();
    let mut db = Db::<512>::new(policy).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, vec![put(1)]);
    let mut proof = None;
    for age in 1..=policy.lifetime {
        if age == 6200 {
            let saved = archive.witness(&k(1)).unwrap();
            assert_eq!(saved.siblings.len(), 12);
            assert_eq!(saved.to_bytes().len(), 490);
            proof = Some(saved);
        }
        if [499_999, 500_000, 999_999, 1_000_000].contains(&age) {
            let txs = [tx(vec![Read(k(1))])];
            // The only key also owns the span wrapping around zero.
            let miss = [tx(vec![Read(k(0))])];
            let saved = proof.as_ref().unwrap();
            assert!(db.verify(saved));
            if age < policy.lifetime {
                let batch = db.prepare(&txs, &[]).unwrap();
                assert_eq!(db.prepare(&miss, &[]).unwrap().header(), batch.header());
                assert_eq!(
                    batch.operations().len(),
                    1 + usize::from(age >= policy.renewal)
                );
            } else {
                assert!(db.live(&k(1)).is_none());
                assert!(matches!(db.prepare(&txs, &[]), Err(Error::Missing(_))));
                assert!(matches!(db.prepare(&miss, &[]), Err(Error::Missing(_))));
                let proof = std::slice::from_ref(saved);
                let revived = db.prepare(&miss, proof).unwrap();
                assert_eq!(revived.header(), db.prepare(&txs, proof).unwrap().header());
                assert_eq!(revived.receipts()[0].reads, [None]);
                db.apply(revived).unwrap();
                assert!(!db.verify(saved));
                assert!(db.live(&k(1)).is_some());
                break;
            }
        }
        let batch = db.prepare(&[], &[]).unwrap();
        if proof.is_none() {
            archive.apply(&batch).unwrap();
        }
        db.apply(batch).unwrap();
    }
}

#[test]
fn recovery_rejects_damage_to_the_published_checkpoint() {
    deterministic::Runner::default().start(|context| async move {
        let db = Db::<32>::new(SHORT).unwrap();
        let store = Store::create(context.child("create"), "damage".into(), db)
            .await
            .unwrap();
        drop(store);
        let (blob, _) = context.open("damage-bitmap", &[0]).await.unwrap();
        blob.write_at(0, vec![0xff], WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        assert!(matches!(
            Store::<_, 32>::open(context.child("open"), "damage".into(), None).await,
            Err(Error::Storage("checkpoint checksum mismatch"))
        ));
    });
}

#[test]
fn aligned_live_boundary_survives_loss_of_the_boundary_commit() {
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    // Genesis plus six updates plus a commit fills the first chunk exactly.
    step(&mut db, &mut archive, (1..=6).map(put).collect());
    for _ in 0..3 {
        step(&mut db, &mut archive, vec![put(6)]);
    }
    assert_eq!((db.log_start(), db.header().live_boundary), (8, 8));
    let mut header = db.header();
    let mut copy = Db::sync(header, db.snapshot()).unwrap();
    header.live_boundary += 1;
    assert!(Db::sync(header, db.snapshot()).is_err());
    for _ in 0..10 {
        let txs = [tx(vec![Read(k(1))])];
        let witnesses = db.build(&txs, &archive).unwrap();
        let batch = db.prepare(&txs, &witnesses).unwrap();
        let other = copy.prepare(&txs, &witnesses).unwrap();
        assert_eq!(batch.header(), other.header());
        archive.apply(&batch).unwrap();
        db.apply(batch).unwrap();
        copy.apply(other).unwrap();
    }
}
