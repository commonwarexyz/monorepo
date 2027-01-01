//! Cross-check the expiry prototype against the ordinary full ordered Current database.

#![cfg(feature = "std")]

#[path = "../examples/expiry/input.rs"]
mod input;

use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Blob as _, Error as RuntimeError, Runner as _, Storage as _, Supervisor as _, WriteOptions,
    buffer::paged::CacheRef,
    deterministic,
    mocks::{
        DelayedSyncContext, PendingSyncs, ReadGateContext, drive_pending_syncs, next_pending_sync,
    },
    reschedule,
};
use commonware_storage::{
    Error as _,
    journal::{self, authenticated, contiguous::variable::Config as JournalConfig},
    metadata, mmb,
    qmdb::{
        self,
        current::{
            self,
            ordered::{
                expiry::{
                    Action::{self, Delete, Put, Read},
                    Archive, Db, Error, Header, MAX_VALUE, Operation, Policy, Snapshot, Store,
                    Transaction,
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
use std::{collections::BTreeMap, env, fs::File, io::BufReader, time::Duration};

const SHORT: Policy = Policy {
    renewal: 2,
    lifetime: 4,
    max_witness_bytes: 4 * 1024 * 1024,
    short_witnesses_from: None,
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
    let prune = batch.prunable_end();
    archive.apply(&batch).unwrap();
    db.apply(batch).unwrap();
    assert_eq!(db.log_start(), prune);
}

fn cold() -> (Db<1>, Archive<1>) {
    cold_with_policy(SHORT)
}

fn cold_with_policy(policy: Policy) -> (Db<1>, Archive<1>) {
    let mut db = Db::new(policy).unwrap();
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
fn a_witnessed_delete_cannot_shadow_the_next_live_span() {
    deterministic::Runner::default().start(|context| async move {
        let mut eager = Db::<1>::new(SHORT).unwrap();
        let mut archive = Archive::new(&eager).unwrap();
        let mut delayed = Store::create(
            context.child("new"),
            "lag".into(),
            Db::<1>::new(SHORT).unwrap(),
        )
        .await
        .unwrap();
        for actions in [
            (1..=8).map(|i| put(i * 10)).collect(),
            vec![put(10), put(40)],
            vec![put(10), put(40)],
            vec![put(10), put(40)],
            vec![Delete(k(20))],
            vec![put(25)],
        ] {
            let txs = [tx(actions)];
            let proof = eager.build(&txs, &archive).unwrap();
            assert_eq!(delayed.db().build(&txs, &archive).unwrap(), proof);
            if eager.header().height == 4 {
                // The slow replica still indexes 20. Both need the same full proof.
                assert_eq!((eager.log_start(), delayed.log_start()), (8, 0));
                assert_eq!((eager.indexed_keys(), delayed.db().indexed_keys()), (3, 8));
                assert_eq!(proof.len(), 1);
                assert_eq!(proof[0].siblings.len(), 3);
                assert!(delayed.db().prepare(&txs, &[]).is_err());
            } else if eager.header().height == 5 {
                // A lingering entry for 20 would hide the live span 10 -> 30.
                assert_eq!(delayed.db().indexed_keys(), 7);
                assert!(proof.is_empty());
            }
            let a = eager.prepare(&txs, &proof).unwrap();
            let b = delayed.db().prepare(&txs, &proof).unwrap();
            assert_eq!(a.header(), b.header());
            archive.apply(&a).unwrap();
            eager.apply(a).unwrap();
            delayed = delayed.commit(b).await.unwrap();
            assert_eq!(eager.live_keys(), delayed.db().live_keys());
        }
        // Opening the unpruned suffix rebuilds exactly the retained active set.
        drop(delayed);
        let delayed = Store::<_, 1>::open(context.child("reopen"), "lag".into(), None)
            .await
            .unwrap();
        assert_eq!(delayed.db().indexed_keys(), 8);
        let delayed = delayed
            .stage_checkpoint(eager.header())
            .await
            .unwrap()
            .publish_checkpoint()
            .await
            .unwrap()
            .prune()
            .await
            .unwrap();
        assert_eq!(delayed.log_start(), eager.log_start());
        assert_eq!(delayed.db().indexed_keys(), eager.indexed_keys());
        assert_eq!(
            delayed.db().snapshot().summary_bytes(),
            eager.snapshot().summary_bytes()
        );
        assert_eq!(delayed.db().live(&k(10)).unwrap().1.next_key, k(25));
    });
}

#[test]
fn a_record_cannot_expire_before_its_proof_is_permanent() {
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, vec![put(1)]);
    // With eight leaves per chunk the first MMB subtree is born at size 11.
    // The record reaches its nominal lifetime at size 6, while still in the tail.
    while db.header().size < 11 {
        assert!(db.live(&k(1)).is_some());
        assert!(archive.witness(&k(1)).is_none());
        assert!(db.prepare(&[tx(vec![Read(k(1))])], &[]).is_ok());
        let mut bad = db.header();
        bad.live_boundary = 3;
        assert!(Db::sync(bad, db.snapshot()).is_err());
        step(&mut db, &mut archive, vec![]);
    }
    let proof = archive.witness(&k(1)).unwrap();
    assert_eq!(proof.siblings.len(), 3);
    assert!(db.live(&k(1)).is_none());
    for _ in 0..16 {
        assert!(db.verify(&proof));
        step(&mut db, &mut archive, vec![]);
    }
    assert!(db.prepare(&[tx(vec![Read(k(1))])], &[proof]).is_ok());
}

#[test]
fn submissions_survive_expiry_and_skip_stale_or_unused_proofs() {
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(
        &mut db,
        &mut archive,
        (1..=12).map(|i| put(i * 10)).collect(),
    );
    let request = tx(vec![put(25), Read(k(40))]);
    let txs = std::slice::from_ref(&request);
    assert!(
        db.submission_witnesses(&request, &archive, 2)
            .unwrap()
            .is_empty()
    );
    let mut attached = db.submission_witnesses(&request, &archive, 3).unwrap();
    assert_eq!(attached.len(), 2);
    assert_eq!(
        db.submission_witnesses(&request, &archive, u64::MAX)
            .unwrap(),
        attached
    );
    // Even a very long delay cannot produce a permanent proof for the tail.
    assert!(
        db.submission_witnesses(&tx(vec![Read(k(120))]), &archive, u64::MAX)
            .unwrap()
            .is_empty()
    );
    assert!(db.select_witnesses(txs, &attached).unwrap().is_empty());
    assert!(db.prepare(txs, &attached).is_err());
    attached.push(archive.witness(&k(50)).unwrap());
    attached.reverse();
    attached.push(attached[1].clone());
    for _ in 0..3 {
        step(&mut db, &mut archive, vec![]);
    }
    assert!(db.select_witnesses(txs, &[]).is_err());
    let selected = db.select_witnesses(txs, &attached).unwrap();
    assert_eq!(selected.len(), 2);
    assert_eq!(selected, db.build(txs, &archive).unwrap());
    db.prepare(txs, &selected).unwrap();
    // The insertion replaces the owner of the old span. The new owner is live.
    step(&mut db, &mut archive, vec![put(23)]);
    let selected = db.select_witnesses(txs, &attached).unwrap();
    assert_eq!(selected, db.build(txs, &archive).unwrap());
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].record.key, k(40));
    db.prepare(txs, &selected).unwrap();
}

#[test]
fn archive_must_be_complete_and_follow_the_same_parent() {
    let (db, _) = cold();
    assert!(matches!(Archive::new(&db), Err(Error::Snapshot)));
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, vec![put(1), put(2)]);
    step(&mut db, &mut archive, vec![put(1), Delete(k(2))]);
    let mut copy = Archive::new(&db).unwrap();
    assert_eq!(copy.records().map(|r| r.key).collect::<Vec<_>>(), [k(1)]);
    let batch = db.prepare(&[tx(vec![put(3)])], &[]).unwrap();
    copy.apply(&batch).unwrap();
    assert!(matches!(copy.apply(&batch), Err(Error::Stale)));
    assert!(matches!(db.build(&[], &copy), Err(Error::Stale)));
}

#[test]
fn require_bounded_update_witnesses_at_settled_locations() {
    let (db, archive) = cold();
    let mut proof = archive.witness(&k(20)).unwrap();
    let mut delete = proof.location.to_be_bytes().to_vec();
    delete.extend_from_slice(&Operation::Delete(k(20)).encode());
    assert!(matches!(db.decode_witness(delete), Err(Error::Witness)));
    assert!(matches!(
        db.prepare(&[], std::slice::from_ref(&proof)),
        Err(Error::Witness)
    ));
    proof.record.value = Bytes::from(vec![0; MAX_VALUE + 1]);
    assert!(!db.verify(&proof));
    assert!(matches!(
        db.prepare(&[tx(vec![Read(k(20))])], &[proof]),
        Err(Error::Witness)
    ));

    let mut proof = archive.witness(&k(20)).unwrap();
    for location in [db.live(&k(10)).unwrap().0, db.header().size - 1] {
        proof.location = location;
        assert!(!db.verify(&proof));
        assert!(matches!(
            db.decode_witness(proof.to_bytes()),
            Err(Error::Witness)
        ));
    }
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
    // Wait for the repaired record's own chunk to settle.
    for _ in 0..11 {
        step(&mut db, &mut archive, vec![]);
    }
    assert!(matches!(db.prepare(&reads, &[saved]), Err(Error::Witness)));
    assert!(
        db.prepare(&reads, &[archive.witness(&k(20)).unwrap()])
            .is_ok()
    );
}

#[test]
fn canonical_order_follows_keys_even_when_locations_run_backwards() {
    let (mut db, mut archive) = cold();
    for _ in 0..8 {
        step(&mut db, &mut archive, vec![]);
    }
    let txs = [tx(vec![Read(k(20)), Read(k(10))])];
    let mut proofs = db.build(&txs, &archive).unwrap();
    assert_eq!(proofs.len(), 2);
    assert!(proofs[0].record.key < proofs[1].record.key);
    assert!(proofs[0].location > proofs[1].location);
    db.prepare(&txs, &proofs).unwrap();
    proofs.reverse();
    assert!(matches!(db.prepare(&txs, &proofs), Err(Error::Witness)));
    assert_eq!(
        db.select_witnesses(&txs, &proofs).unwrap(),
        db.build(&txs, &archive).unwrap()
    );
}

#[test]
fn canonical_witnesses_share_one_block_budget() {
    let (db, archive) = cold();
    // An existing cold key and its cold predecessor are both needed.
    let txs = [tx(vec![Delete(k(30))]), tx(vec![Read(k(20))])];
    let proofs = db.build(&txs, &archive).unwrap();
    assert_eq!(proofs.len(), 2);
    assert_eq!((proofs[0].record.key, proofs[1].record.key), (k(20), k(30)));
    let bytes = proofs
        .iter()
        .map(|w| w.to_bytes().len() as u32)
        .sum::<u32>();
    let mut backwards = proofs.clone();
    backwards.reverse();
    assert!(matches!(db.prepare(&txs, &backwards), Err(Error::Witness)));
    for limit in [bytes - 1, bytes, bytes + 1] {
        let (db, archive) = cold_with_policy(Policy {
            max_witness_bytes: limit,
            ..SHORT
        });
        if limit < bytes {
            assert!(matches!(
                db.select_witnesses(&txs, &proofs),
                Err(Error::WitnessBudget)
            ));
            assert!(matches!(
                db.build(&txs, &archive),
                Err(Error::WitnessBudget)
            ));
            assert!(matches!(
                db.prepare(&txs, &proofs),
                Err(Error::WitnessBudget)
            ));
        } else {
            assert_eq!(db.select_witnesses(&txs, &proofs).unwrap(), proofs);
            assert_eq!(db.build(&txs, &archive).unwrap(), proofs);
            let batch = db.prepare(&txs, &proofs).unwrap();
            assert_eq!(batch.receipts()[0].charged_bytes, bytes as usize);
            assert_eq!(batch.receipts()[1].charged_bytes, proofs[0].size());
        }
    }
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
fn delete_then_recreate_still_checks_the_parent_edge() {
    let (db, archive) = cold();
    let actions = [tx(vec![Delete(k(30))]), tx(vec![Read(k(30)), put(30)])];
    let proofs = db.build(&actions, &archive).unwrap();
    assert_eq!(proofs.len(), 2);
    assert!(matches!(
        db.prepare(&actions, &proofs[1..]),
        Err(Error::Predecessor(_))
    ));
    let batch = db.prepare(&actions, &proofs).unwrap();
    assert_eq!(batch.receipts()[1].reads, [None]);
    // Net membership never changed. The predecessor stays cold.
    let put_only = db.prepare(&[tx(vec![put(30)])], &proofs[1..]).unwrap();
    assert_eq!(batch.operations(), put_only.operations());
    assert_eq!(batch.header(), put_only.header());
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
    for _ in 0..8 {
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

// A zero bitmap makes the grafted leaf equal to the supplied subtree root.
// Change both fields together so the grafted leaf stays exactly the same.
fn check_chunk_binding<const N: usize>(db: &Db<N>, index: usize) {
    let header = db.header();
    let mut state = db.snapshot();
    let chunk = state.bits.pruned_chunks() + index;
    let bits = state.bits.get_chunk(chunk);
    assert_ne!(*bits, [0; N]);
    state.roots[index] = Sha256::hash(&[bits, state.roots[index].as_ref()]);
    state.bits.set_chunk_by_index(chunk, &[0; N]);
    let packed = Db::<N>::sync_packed(header, &state.summary_bytes(), state.log.clone());
    let direct = Db::sync(header, state);
    assert!(matches!(direct, Err(Error::Snapshot)), "chunk {chunk}");
    assert!(
        matches!(packed, Err(Error::Snapshot)),
        "packed chunk {chunk}"
    );
}

#[test]
fn sync_binds_each_pruned_chunk_to_the_operations_peaks() {
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, (1..=80).map(put).collect());
    // Supersede all updates in chunk zero. Its genuine zero bitmap is valid.
    step(&mut db, &mut archive, (1..=7).map(put).collect());
    for _ in 0..2 {
        step(&mut db, &mut archive, vec![]);
    }
    let state = db.snapshot();
    assert_eq!(state.roots.len(), 10);
    assert_eq!(state.bits.get_chunk(0), &[0]);
    let synced = Db::sync(db.header(), state).unwrap();
    assert_eq!(synced.active_keys(), 80);
    // Exercise both sides of internal nodes, multiple peaks and the last
    // chunk whose root only materializes when replaying the suffix.
    for index in 1..10 {
        check_chunk_binding(&db, index);
    }
}

#[test]
fn sync_authenticates_pruned_chunks_pending_and_partial_tail() {
    let (mut db, mut archive) = cold();
    // Six more operations put the tip in a partial chunk with a pending
    // chunk before it. Keep every cold key in a fully grafted chunk.
    for _ in 0..2 {
        step(&mut db, &mut archive, vec![put(10), put(40)]);
    }
    let header = db.header();
    assert_eq!((header.size, header.live_boundary), (25, 16));
    let state = db.snapshot();
    let mut missing = state.clone();
    missing.roots.pop();
    assert!(matches!(Db::sync(header, missing), Err(Error::Snapshot)));
    let mut short = state.clone();
    short.log.push_front(Operation::Delete(k(1)));
    assert!(matches!(
        Db::sync(header, short.clone()),
        Err(Error::Snapshot)
    ));
    assert!(matches!(
        Db::<1>::sync_packed(header, &short.summary_bytes(), short.log),
        Err(Error::Snapshot)
    ));
    assert!(state.roots.len() >= 2);
    assert!(!state.pinned_nodes.is_empty());
    for i in 0..state.pinned_nodes.len() {
        let mut bad = state.clone();
        bad.pinned_nodes[i] = k(0);
        assert!(Db::sync(header, bad).is_err());
    }
    let mut bad = state.clone();
    bad.pinned_nodes.pop();
    assert!(Db::sync(header, bad).is_err());
    let packed = state.summary_bytes();
    let mut synced = Db::<1>::sync_packed(header, &packed, state.log.clone()).unwrap();
    for i in 0..packed.len() {
        assert!(Db::<1>::sync_packed(header, &packed[..i], state.log.clone()).is_err());
    }
    let mut invalid = packed.to_vec();
    invalid.push(0);
    assert!(Db::<1>::sync_packed(header, &invalid, state.log.clone()).is_err());
    // Only the first bit of the final byte is a real operation.
    let mut padding = packed.to_vec();
    *padding.last_mut().unwrap() |= 0x80;
    assert!(matches!(
        Db::<1>::sync_packed(header, &padding, state.log.clone()),
        Err(Error::Snapshot)
    ));
    assert_eq!(synced.header(), header);
    assert_eq!(synced.active_keys(), db.active_keys());
    check_chunk_binding(&db, 0);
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
    let txs = [tx(vec![put(25), Read(k(30))])];
    let witnesses = db.build(&txs, &archive).unwrap();
    assert_eq!(witnesses.len(), 2);
    assert!(witnesses.iter().all(|w| w.siblings.len() == 3));
    let batch = synced.prepare(&txs, &witnesses).unwrap();
    assert_eq!(
        batch.header(),
        db.prepare(&txs, &witnesses).unwrap().header()
    );
    synced.apply(batch).unwrap();
}

#[test]
fn sync_rejects_inconsistent_boundaries_and_oversized_log_entries() {
    for renewal in [0, SHORT.lifetime] {
        assert!(matches!(
            Db::<1>::new(Policy { renewal, ..SHORT }),
            Err(Error::Policy)
        ));
    }
    let mut db = Db::<1>::new(SHORT).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, vec![put(1), put(2)]);
    let h = db.header();
    for invalid in [
        Header {
            size: h.size + 1,
            ..h
        },
        Header {
            live_boundary: h.size + 1,
            ..h
        },
        Header {
            activation_floor: 1,
            ..h
        },
        Header {
            activation_size: 0,
            ..h
        },
        Header {
            activation_size: h.size + 1,
            ..h
        },
        Header { height: 0, ..h },
        Header { height: 2, ..h },
        Header {
            height: h.size,
            ..h
        },
    ] {
        assert!(matches!(
            Db::sync(invalid, db.snapshot()),
            Err(Error::Snapshot)
        ));
    }
    let mut state = db.snapshot();
    state.log.pop_back();
    assert!(matches!(Db::sync(h, state), Err(Error::Snapshot)));
    for i in [1, h.size as usize - 1] {
        let mut state = db.snapshot();
        let value = Bytes::from(vec![0; MAX_VALUE + 1]);
        match &mut state.log[i] {
            Operation::Update(record) => record.value = value,
            Operation::Commit(metadata, _) => *metadata = Some(value),
            Operation::Delete(_) => unreachable!(),
        }
        assert!(matches!(Db::sync(h, state), Err(Error::Value)));
    }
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
fn shorter_paths_preserve_the_root_across_the_cutover_and_recovery() {
    deterministic::Runner::default().start(|context| async move {
        let policy = Policy {
            short_witnesses_from: Some(1),
            ..SHORT
        };
        assert!(matches!(Db::<32>::new(policy), Err(Error::Policy)));
        let key = |n: u16| {
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(&n.to_be_bytes());
            Digest(bytes)
        };
        let mut full = Db::<512>::new(SHORT).unwrap();
        let mut archive = Archive::new(&full).unwrap();
        let db = Db::<512>::new(policy).unwrap();
        let mut short = Archive::new(&db).unwrap();
        let mut store = Store::create(context.child("create"), "mixed".into(), db)
            .await
            .unwrap();
        let seed = (1..=11000)
            .map(|n| Put(key(n), Bytes::from(vec![0; 32])))
            .collect();
        for actions in [seed, vec![], vec![], vec![]] {
            let txs = [tx(actions)];
            let reference = full.prepare(&txs, &[]).unwrap();
            let batch = store.db().prepare(&txs, &[]).unwrap();
            assert_eq!(batch.header().root, reference.header().root);
            archive.apply(&reference).unwrap();
            full.apply(reference).unwrap();
            short.apply(&batch).unwrap();
            store = store.commit(batch).await.unwrap();
        }
        let tip = store.db().header();
        let store = store
            .stage_checkpoint(tip)
            .await
            .unwrap()
            .publish_checkpoint()
            .await
            .unwrap()
            .prune()
            .await
            .unwrap();
        assert_eq!(store.log_start(), 8192);
        let state = store.db().snapshot();
        assert_eq!(state.roots.len(), 17);
        // The last short root, like its enclosing chunk, is still pending
        // at the log cut. The suffix must authenticate both delayed merges.
        for i in [7, 16] {
            let mut bad = state.clone();
            bad.roots[i] = k(0);
            assert!(Db::sync(tip, bad).is_err());
        }
        let synced = Db::<512>::sync_packed(tip, &state.summary_bytes(), state.log).unwrap();
        drop(store);
        let store = Store::<_, 512>::open(context.child("open"), "mixed".into(), None)
            .await
            .unwrap();
        let reads = [tx(vec![Read(key(4095)), Read(key(4096)), Read(key(8191))])];
        let wide = full.build(&reads, &archive).unwrap();
        let proofs = store.db().build(&reads, &short).unwrap();
        assert_eq!(proofs[0], wide[0]);
        assert_eq!(proofs[0].size(), 490);
        for i in [1, 2] {
            assert_eq!(proofs[i].size(), 362);
            assert_eq!(proofs[i].siblings, wide[i].siblings[..8]);
            assert!(!synced.verify(&wide[i]));
            assert!(synced.decode_witness(wide[i].to_bytes()).is_err());
            assert_eq!(
                synced.decode_witness(proofs[i].to_bytes()).unwrap(),
                proofs[i]
            );
        }
        let reference = full.prepare(&reads, &wide).unwrap();
        let batch = store.db().prepare(&reads, &proofs).unwrap();
        assert_eq!(
            batch.header(),
            synced.prepare(&reads, &proofs).unwrap().header()
        );
        assert_eq!(reference.header().root, batch.header().root);
        let expected = batch.header();
        drop(store.commit(batch).await.unwrap());
        let reopened = Store::<_, 512>::open(context.child("reopen"), "mixed".into(), None)
            .await
            .unwrap();
        assert_eq!(reopened.db().header(), expected);
        assert!(!reopened.db().verify(&proofs[1]));
    });
}

#[test]
fn full_current_agrees_after_every_block() {
    oracle::<32>(SHORT, random_blocks(400));
    oracle::<512>(SHORT, random_blocks(1100));
    oracle::<512>(
        Policy {
            short_witnesses_from: Some(0),
            ..SHORT
        },
        random_blocks(1100),
    );
}

#[test]
#[ignore = "set EXPIRY_TRACE to a statedump trace.bin and run in release mode"]
fn recorded_trace_agrees_with_full_current() {
    let path = env::var_os("EXPIRY_TRACE").expect("EXPIRY_TRACE");
    let policy = Policy {
        renewal: 64,
        lifetime: 128,
        ..Policy::default()
    };
    let blocks = || {
        let mut trace = input::Trace::new(BufReader::new(File::open(&path).unwrap())).unwrap();
        std::iter::from_fn(move || trace.block().unwrap())
    };
    oracle::<32>(policy, blocks());
    oracle::<512>(policy, blocks());
    oracle::<512>(
        Policy {
            short_witnesses_from: Some(0),
            ..policy
        },
        blocks(),
    );
}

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
async fn current_db<const N: usize>(context: deterministic::Context) -> Full<N> {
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
    Full::<N>::init(context, cfg, None).await.unwrap()
}

#[test]
fn activation_imports_only_the_suffix_of_a_pruned_current_database() {
    deterministic::Runner::default().start(|context| async move {
        let mut full = current_db::<512>(context.child("full")).await;
        let key = |n: u16| {
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(&n.to_be_bytes());
            Digest(bytes)
        };
        // Emptying Current advances the floor past the first chunk. Populate
        // enough subsequent chunks that activation itself prunes another one.
        for (n, value) in [
            (2200, Some(Bytes::new())),
            (2200, None),
            (16000, Some(Bytes::new())),
        ] {
            let mut batch = full.new_batch();
            for i in 1..=n {
                batch = batch.write(key(i), value.clone());
            }
            let batch = batch.merkleize_with(&full, &mut Hold).await.unwrap();
            full = full.apply_batch(batch).await.unwrap();
        }
        let cut = full.sync_boundary();
        assert_eq!(*cut, 4096);
        full = full.prune(cut).await.unwrap();
        assert_eq!(full.bounds().start, cut);
        let root = full.root();
        let state = Snapshot::from_current(&full).await.unwrap();
        assert_eq!(state.bits.pruned_bits(), *cut);
        assert!(state.roots.is_empty());
        assert_eq!(state.log.len() as u64, *full.bounds().end - *cut);
        // At the third chunk boundary the first operations peak spans both
        // the inactive activation prefix and a supplied, still-active chunk.
        let mut wide = Db::activate(SHORT, root, state.clone()).unwrap();
        wide.apply(wide.prepare(&[], &[]).unwrap()).unwrap();
        assert_eq!(wide.log_start(), 3 * 4096);
        let synced = Db::sync(wide.header(), wide.snapshot()).unwrap();
        assert_eq!(synced.active_keys(), wide.active_keys());
        check_chunk_binding(&wide, 0);
        let policy = Policy {
            short_witnesses_from: Some(0),
            ..SHORT
        };
        let mut bad = state.clone();
        bad.grafted_pins[0] = k(0);
        assert!(Db::activate(policy, root, bad).is_err());
        let (db, archive) = Db::activate_with_archive(policy, root, state).unwrap();
        assert_eq!(db.header().root, root);
        assert_eq!(db.log_start(), 8192);
        let snapshot = db.snapshot();
        assert_eq!(snapshot.roots.len(), 16);
        // The root alone cannot authorize omitting chunks beyond the
        // authenticated activation floor.
        let mut bad = db.header();
        bad.activation_floor = 0;
        assert!(matches!(
            Db::sync(bad, snapshot.clone()),
            Err(Error::Snapshot)
        ));
        assert!(matches!(
            Db::<512>::sync_packed(bad, &snapshot.summary_bytes(), snapshot.log.clone()),
            Err(Error::Snapshot)
        ));
        let synced =
            Db::<512>::sync_packed(db.header(), &snapshot.summary_bytes(), snapshot.log).unwrap();
        let reads = [tx(vec![Read(key(1))])];
        let proofs = db.build(&reads, &archive).unwrap();
        assert_eq!(proofs.len(), 1);
        assert!(proofs[0].location < db.log_start());
        let mut invalid = proofs[0].clone();
        invalid.location = 0;
        assert!(!synced.verify(&invalid));
        let batch = synced.prepare(&reads, &proofs).unwrap();
        let expected = batch.header();
        let reference = full
            .new_batch()
            .write(key(1), Some(Bytes::new()))
            .merkleize_with(&full, &mut Hold)
            .await
            .unwrap();
        assert_eq!(expected.root, reference.root());
        let store = Store::create(context.child("install"), "import".into(), db)
            .await
            .unwrap();
        let store = store
            .commit(batch)
            .await
            .unwrap()
            .stage_checkpoint(expected)
            .await
            .unwrap()
            .publish_checkpoint()
            .await
            .unwrap()
            .prune()
            .await
            .unwrap();
        drop(store);
        let restored = Store::<_, 512>::open(context.child("reopen"), "import".into(), None)
            .await
            .unwrap();
        assert_eq!(restored.db().header(), expected);
        assert_eq!(restored.db().active_keys(), 16000);
        assert!(restored.db().live(&key(1)).is_some());
    });
}

// Derive renewals independently from explicit last-write heights. Ordinary
// Current discovers and applies all link repairs without the validator's help.
fn oracle<const N: usize>(
    policy: Policy,
    blocks: impl Iterator<Item = Vec<Transaction>> + Send + 'static,
) {
    deterministic::Runner::default().start(move |context| async move {
        let mut full = current_db::<N>(context.child("full")).await;
        let mut db = Db::<N>::new(policy).unwrap();
        let mut archive = Archive::new(&db).unwrap();
        assert_eq!(db.header().root, full.root());
        let mut model = BTreeMap::<Digest, (Bytes, u64, u64)>::new();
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
                            let Some((&owner, (v, last, _))) = model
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
            for (loc, op) in (db.header().size..).zip(reference.operations().1.iter()) {
                match op {
                    Operation::Update(record) => {
                        model.insert(record.key, (record.value.clone(), h, loc));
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
            let settled = current::grafting::graftable_chunks::<mmb::Family>(
                db.header().size,
                current::grafting::height::<N>(),
            ) * (8 * N) as u64;
            for (key, (value, last, loc)) in &model {
                assert_eq!(
                    db.live(key).map(|(_, r)| &r.value),
                    (h + 1 - last < policy.lifetime || *loc >= settled).then_some(value)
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
fn pruning_preserves_the_oldest_recoverable_commit() {
    let (oldest, checkpoint) =
        deterministic::Runner::default().start_and_recover(|context| async move {
            let mut db = Db::<1>::new(SHORT).unwrap();
            let mut archive = Archive::new(&db).unwrap();
            step(&mut db, &mut archive, (1..=20).map(put).collect());
            let oldest = db.header();
            let mut store = Store::create(context, "rollback".into(), db).await.unwrap();
            for actions in [vec![put(1), Delete(k(2))], vec![], vec![]] {
                let batch = store.db().prepare(&[tx(actions)], &[]).unwrap();
                store = store.commit(batch).await.unwrap();
            }
            assert!(store.db().header().live_boundary >= 16);
            let store = store.prune().await.unwrap();
            assert_eq!(store.log_start(), 0);
            oldest
        });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let store = Store::<_, 1>::open(context, "rollback".into(), Some(oldest.size))
            .await
            .unwrap();
        assert_eq!(store.db().header(), oldest);
        assert_eq!(store.db().live(&k(1)).unwrap().0, 1);
        assert!(store.db().live(&k(2)).is_some());
    });
}

#[test]
fn unpublished_checkpoint_preserves_live_clear_and_cold_revival() {
    let ((expected, saved, mut archive), checkpoint) = deterministic::Runner::default()
        .start_and_recover(|context| async move {
            let mut db = Db::<1>::new(SHORT).unwrap();
            let mut archive = Archive::new(&db).unwrap();
            step(&mut db, &mut archive, (1..=21).map(put).collect());
            let saved = archive.witness(&k(1)).unwrap();
            let mut store = Store::create(context, "test".into(), db).await.unwrap();
            // The old location is live at the clear and cold by the crash.
            // An unpublished checkpoint cannot authorize dropping its log.
            for i in 2..=4 {
                let actions = if i == 2 { vec![put(1)] } else { vec![] };
                let batch = store.db().prepare(&[tx(actions)], &[]).unwrap();
                archive.apply(&batch).unwrap();
                store = store.commit(batch).await.unwrap();
                if i == 3 {
                    let oldest = store.db().header();
                    store = store.stage_checkpoint(oldest).await.unwrap();
                }
            }
            store = store.prune().await.unwrap();
            assert_eq!(store.log_start(), 0);
            assert!(!store.db().verify(&saved));
            (store.db().header(), saved, archive)
        });
    let (after_revival, checkpoint) =
        deterministic::Runner::from(checkpoint).start_and_recover(move |context| async move {
            let store = Store::<_, 1>::open(context.child("restored"), "test".into(), None)
                .await
                .unwrap();
            assert_eq!(store.db().header(), expected);
            assert!(!store.db().verify(&saved));
            assert_eq!(store.db().active_keys(), 21);
            assert_eq!(store.db().live_keys(), 1);
            let store = store
                .stage_checkpoint(expected)
                .await
                .unwrap()
                .publish_checkpoint()
                .await
                .unwrap()
                .prune()
                .await
                .unwrap();
            assert!(saved.location < store.log_start());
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
        assert_eq!(store.db().active_keys(), 21);
    });
}

#[test]
fn exact_checkpoint_behind_tip_survives_prune_and_reopen() {
    let ((oldest, latest), checkpoint) =
        deterministic::Runner::default().start_and_recover(|context| async move {
            let db = Db::<1>::new(SHORT).unwrap();
            let mut archive = Archive::new(&db).unwrap();
            let mut store = Store::create(context, "exact".into(), db).await.unwrap();
            let mut tips = vec![store.db().header()];
            for actions in [
                (1..=20).map(put).collect(),
                vec![Delete(k(2)), put(5)],
                vec![put(6)],
                vec![put(7)],
                vec![Delete(k(5)), put(6)],
                vec![put(8)],
                vec![Delete(k(7))],
                vec![put(9)],
            ] {
                let txs = [tx(actions)];
                let proofs = store.db().build(&txs, &archive).unwrap();
                let batch = store.db().prepare(&txs, &proofs).unwrap();
                archive.apply(&batch).unwrap();
                store = store.commit(batch).await.unwrap();
                tips.push(store.db().header());
                if tips.len() == 7 {
                    store = store.stage_checkpoint(tips[4]).await.unwrap();
                }
            }
            // No pin or bitmap from a later commit may leak into this image.
            let oldest = tips[4];
            let latest = store.db().header();
            assert!(latest.live_boundary > oldest.live_boundary);
            let store = store
                .publish_checkpoint()
                .await
                .unwrap()
                .prune()
                .await
                .unwrap();
            assert_eq!(store.log_start(), 16);
            assert_eq!(store.db().active_keys(), 17);
            (oldest, latest)
        });
    deterministic::Runner::from(checkpoint).start(move |context| async move {
        let store = Store::<_, 1>::open(context.child("tip"), "exact".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), latest);
        assert_eq!(store.db().active_keys(), 17);
        drop(store);
        let store = Store::<_, 1>::open(context.child("bound"), "exact".into(), Some(oldest.size))
            .await
            .unwrap();
        assert_eq!(store.db().header(), oldest);
        assert_eq!(store.db().active_keys(), 19);
        assert_eq!(
            store.db().live(&k(5)).unwrap().1.value,
            Bytes::from(vec![5; 32])
        );
        assert!(store.db().live(&k(7)).is_some());
        assert_eq!(store.log_start(), 16);
        // The fork can reuse journal positions freed by the bounded reopen.
        let fork = store.db().prepare(&[tx(vec![put(7)])], &[]).unwrap();
        let head = fork.header();
        drop(store.commit(fork).await.unwrap());
        let store = Store::<_, 1>::open(context.child("fork"), "exact".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), head);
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
            if h == 3 {
                store = store.stage_checkpoint(tips[2]).await.unwrap();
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
fn checkpoints_cross_diff_sections_and_reject_a_fork() {
    deterministic::Runner::default().start(|context| async move {
        let mut eager = Db::<32>::new(SHORT).unwrap();
        let mut archive = Archive::new(&eager).unwrap();
        let mut store = Store::create(
            context.child("writer"),
            "sections".into(),
            Db::<32>::new(SHORT).unwrap(),
        )
        .await
        .unwrap();
        let mut tips = vec![eager.header()];
        let mut saw_retained_witness = false;
        for txs in random_blocks(530) {
            let delayed = store.db();
            let witnesses = eager.build(&txs, &archive).unwrap();
            let mut other_witnesses = delayed.build(&txs, &archive).unwrap();
            assert_eq!(witnesses, other_witnesses);
            let batch = eager.prepare(&txs, &witnesses).unwrap();
            let other = delayed.prepare(&txs, &other_witnesses).unwrap();
            assert_eq!(batch.header(), other.header());
            assert_eq!(batch.receipts(), other.receipts());
            assert_eq!(batch.operations(), other.operations());
            assert_eq!(batch.clears(), other.clears());

            // Even a replica that still holds a cold record must require its proof.
            for i in 0..witnesses.len() {
                let omitted = other_witnesses.remove(i);
                saw_retained_witness |=
                    (delayed.log_start()..eager.log_start()).contains(&omitted.location);
                for db in [&eager, delayed] {
                    assert!(
                        matches!(
                            db.prepare(&txs, &other_witnesses),
                            Err(Error::Missing(_) | Error::Predecessor(_))
                        ),
                        "block {}, omitted location {}, log start {}",
                        batch.header().height,
                        omitted.location,
                        db.log_start()
                    );
                }
                other_witnesses.insert(i, omitted);
            }
            archive.apply(&batch).unwrap();
            eager.apply(batch).unwrap();
            store = store.commit(other).await.unwrap();
            tips.push(eager.header());
            let h = eager.header().height as usize;
            // Each publication retires a complete 256-diff journal section.
            if h == 264 || h == 520 {
                store = store
                    .stage_checkpoint(tips[h - 8])
                    .await
                    .unwrap()
                    .publish_checkpoint()
                    .await
                    .unwrap()
                    .prune()
                    .await
                    .unwrap();
                drop(store);
                store = Store::open(context.child("reopen"), "sections".into(), None)
                    .await
                    .unwrap();
                assert_eq!(store.db().header(), eager.header());
                assert_eq!(store.db().live_keys(), eager.live_keys());
            }
        }
        assert!(saw_retained_witness);
        let mut fork = tips[525];
        fork.root = k(0);
        assert!(matches!(
            store.stage_checkpoint(fork).await,
            Err(Error::Snapshot)
        ));
        // Every published commit back to the checkpoint must be recoverable.
        // Walk backwards because each bounded reopen discards its suffix.
        for tip in tips[512..].iter().rev() {
            let restored =
                Store::<_, 32>::open(context.child("rewind"), "sections".into(), Some(tip.size))
                    .await
                    .unwrap();
            assert_eq!(restored.db().header(), *tip);
        }
        let store = Store::<_, 32>::open(context.child("last"), "sections".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), tips[512]);
        assert!(matches!(
            store.stage_checkpoint(tips[511]).await,
            Err(Error::Pruned)
        ));
    });
}

#[test]
fn activation_uses_synthetic_slices_and_preserves_the_existing_root() {
    let mut db = Db::<1>::new(Policy::default()).unwrap();
    let mut archive = Archive::new(&db).unwrap();
    step(&mut db, &mut archive, (1..=40).map(put).collect());
    for _ in 0..5 {
        step(&mut db, &mut archive, vec![]);
    }
    let original = db.header();
    let activated = Db::activate(SHORT, original.root, db.snapshot()).unwrap();
    let (mut db, archive) = Db::activate_with_archive(SHORT, original.root, db.snapshot()).unwrap();
    assert_eq!(activated.header(), db.header());
    assert_eq!(db.log_start(), 8);
    let cold = [tx(vec![Read(k(1))])];
    let proof = db.build(&cold, &archive).unwrap();
    assert_eq!(proof.len(), 1);
    activated.prepare(&cold, &proof).unwrap();
    assert_eq!(db.header().root, original.root);
    for i in 1..=4 {
        assert_eq!(
            db.header().live_boundary,
            (i * original.size / SHORT.lifetime).min(40)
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
fn expiry_distinguishes_interruption_from_storage_damage() {
    for cause in [
        RuntimeError::Closed,
        RuntimeError::Aborted,
        RuntimeError::ReadFailed,
    ] {
        let metadata = metadata::Error::Runtime(cause.clone());
        let interrupted = cause.is_closed_or_aborted();
        for error in [
            Error::Runtime(cause.clone()),
            Error::Current(qmdb::Error::Runtime(cause.clone())),
            Error::Journal(journal::Error::Runtime(cause.clone())),
            Error::Metadata(metadata),
            Error::Merkle(mmb::Error::Metadata(metadata::Error::Runtime(cause))),
        ] {
            assert_eq!(error.is_closed_or_aborted(), interrupted);
        }
    }
    assert!(!Error::Snapshot.is_closed_or_aborted());
}

#[test]
fn both_journals_sync_before_publication() {
    for failed in 0..2 {
        deterministic::Runner::timed(Duration::from_secs(10)).start(move |context| async move {
            let pending = PendingSyncs::default();
            let writer = DelayedSyncContext {
                inner: context.child("writer"),
                pending: pending.clone(),
            };
            let db = Db::<32>::new(SHORT).unwrap();
            let parent = db.header();
            let create = Store::create(writer, "parallel".into(), db);
            let store = drive_pending_syncs(&pending, create).await.unwrap();
            let batch = store.db().prepare(&[tx(vec![put(1)])], &[]).unwrap();
            pending.arm();
            let mut commit = Box::pin(store.commit(batch));
            // Both journal syncs must start before either is released.
            while pending.calls() < 2 {
                assert!(futures::poll!(&mut commit).is_pending());
                reschedule().await;
            }
            assert_eq!(pending.calls(), 2);
            let failure = pending.lock().remove(failed);
            let success = next_pending_sync(&pending);
            success.release.send(Ok(())).unwrap();
            assert!(futures::poll!(&mut commit).is_pending());
            failure.release.send(Err(RuntimeError::Closed)).unwrap();
            let Err(err @ Error::Journal(_)) = commit.await else {
                panic!("failed journal sync must reach the caller");
            };
            assert!(err.is_closed_or_aborted());
            assert_eq!(pending.calls(), 2, "manifest must remain untouched");
            let reopened = Store::<_, 32>::open(context.child("recover"), "parallel".into(), None)
                .await
                .unwrap();
            assert_eq!(reopened.db().header(), parent);
        });
    }
}

#[test]
fn lost_published_diff_is_not_a_shorter_valid_history() {
    deterministic::Runner::default().start(|context| async move {
        let db = Db::<32>::new(SHORT).unwrap();
        let store = Store::create(context.child("writer"), "lost".into(), db)
            .await
            .unwrap();
        let batch = store.db().prepare(&[tx(vec![put(1)])], &[]).unwrap();
        drop(store.commit(batch).await.unwrap());

        // The journal can recover a complete prefix of zero diffs. The
        // published tip is the independent evidence that one must exist.
        let (blob, len) = context
            .open("lost-clears_data", &0u64.to_be_bytes())
            .await
            .unwrap();
        assert!(len > 0);
        blob.resize(0).await.unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        assert!(matches!(
            Store::<_, 32>::open(context.child("recover"), "lost".into(), None).await,
            Err(Error::Storage("missing durable clear list"))
        ));
    });
}

#[test]
fn dropping_a_checkpoint_releases_the_bitmap_and_diff_snapshot() {
    deterministic::Runner::default().start(|context| async move {
        let (writer, gate) = ReadGateContext::new(context.child("writer"), "cancel-bitmap".into());
        let db = Db::<32>::new(SHORT).unwrap();
        let store = Store::create(writer, "cancel".into(), db).await.unwrap();
        let batch = store.db().prepare(&[tx(vec![put(1)])], &[]).unwrap();
        let tip = batch.header();
        let store = store.commit(batch).await.unwrap();
        gate.arm();
        let parked = gate.parked();
        let store = store.stage_checkpoint(tip).await.unwrap();
        parked.await.unwrap();
        drop(store);
        // Reopen without yielding to the cancelled worker.
        let store = Store::<_, 32>::open(context.child("recover"), "cancel".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), tip);
        let store = store.stage_checkpoint(tip).await.unwrap();
        store.publish_checkpoint().await.unwrap();
    });
}

#[test]
fn cancelling_publication_releases_the_unpublished_slot() {
    deterministic::Runner::default().start(|context| async move {
        let pending = PendingSyncs::default();
        pending.unblock();
        let writer = DelayedSyncContext {
            inner: context.child("writer"),
            pending: pending.clone(),
        };
        let db = Db::<32>::new(SHORT).unwrap();
        let tip = db.header();
        let store = Store::create(writer, "cancel".into(), db).await.unwrap();
        pending.arm();
        let sync = next_pending_sync(&pending);
        let store = store.stage_checkpoint(tip).await.unwrap();
        sync.blocked.await.unwrap();
        let mut publish = Box::pin(store.publish_checkpoint());
        assert!(futures::poll!(&mut publish).is_pending());
        drop(publish);
        // The next checkpoint can reuse the same slot immediately.
        drop(context.open("cancel-bitmap", &[1]).await.unwrap());
        assert!(sync.release.send(Ok(())).is_err());
        let store = Store::<_, 32>::open(context.child("recover"), "cancel".into(), None)
            .await
            .unwrap();
        assert_eq!(store.db().header(), tip);
        let store = store.stage_checkpoint(tip).await.unwrap();
        store.publish_checkpoint().await.unwrap();
    });
}

#[test]
fn invalid_checkpoint_transitions_leave_the_published_tip_intact() {
    deterministic::Runner::default().start(|context| async move {
        let create = || {
            Store::create(
                context.child("writer"),
                "transitions".into(),
                Db::<32>::new(SHORT).unwrap(),
            )
        };
        let open = || Store::<_, 32>::open(context.child("open"), "transitions".into(), None);
        assert!(matches!(
            open().await,
            Err(Error::Storage("no published tip"))
        ));
        let store = create().await.unwrap();
        let genesis = store.db().header();
        let batch = store.db().prepare(&[], &[]).unwrap();
        let stale = store.db().prepare(&[], &[]).unwrap();
        let tip = batch.header();
        let store = store.commit(batch).await.unwrap();
        assert!(matches!(store.commit(stale).await, Err(Error::Stale)));
        assert!(matches!(
            create().await,
            Err(Error::Storage("store already exists"))
        ));
        assert!(matches!(
            open().await.unwrap().publish_checkpoint().await,
            Err(Error::Storage("no staged checkpoint"))
        ));
        let store = open().await.unwrap();
        let future = store.db().prepare(&[], &[]).unwrap().header();
        assert!(matches!(
            store.stage_checkpoint(future).await,
            Err(Error::Stale)
        ));
        let store = open()
            .await
            .unwrap()
            .stage_checkpoint(genesis)
            .await
            .unwrap();
        assert!(matches!(
            store.stage_checkpoint(tip).await,
            Err(Error::Storage("checkpoint already in progress"))
        ));
        assert_eq!(open().await.unwrap().db().header(), tip);
    });
}

#[test]
fn recovery_rejects_damage_to_the_published_checkpoint() {
    deterministic::Runner::default().start(|context| async move {
        let db = Db::<32>::new(SHORT).unwrap();
        let store = Store::create(context.child("create"), "damage".into(), db)
            .await
            .unwrap();
        let (blob, _) = context.open("damage-bitmap", &[0]).await.unwrap();
        blob.write_at(0, vec![0xff], WriteOptions::default())
            .await
            .unwrap();
        blob.sync().await.unwrap();
        drop(blob);
        // Staging only freezes the inputs. The failing read happens on the
        // checkpoint worker and must reach the caller before publication.
        let tip = store.db().header();
        let store = store.stage_checkpoint(tip).await.unwrap();
        assert!(matches!(
            store.publish_checkpoint().await,
            Err(Error::Storage("checkpoint checksum mismatch"))
        ));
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
