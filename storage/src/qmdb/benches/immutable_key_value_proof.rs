//! Benchmarks for proving and verifying the value of a key in an immutable QMDB.
//!
//! `proof=operation` is the inclusion proof of the key's set operation alone. `proof=key_value`
//! also proves the last commit, which lets the verifier reject a set below the inactivity floor.

use crate::common::{Digest, ImmFixDb, imm_fix_cfg_with, make_fixed_value};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_runtime::{
    Supervisor,
    benchmarks::{context, tokio},
    tokio::{Config, Context},
};
use commonware_storage::{merkle::mmb::Family as Mmb, qmdb::ProofExt as _};
use commonware_utils::{NZU64, TestRng};
use criterion::{Criterion, criterion_group};
use rand::Rng;
use std::{
    hint::black_box,
    num::NonZeroU64,
    time::{Duration, Instant},
};

const NUM_KEYS: u64 = 65_536;
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(10_000_000);

type ImmDb = ImmFixDb<Mmb>;

#[derive(Clone, Copy)]
enum Op {
    Prove,
    Verify,
}

fn key(index: u64) -> Digest {
    Sha256::hash(&[&index.to_be_bytes()])
}

async fn bench_proof(ctx: &Context, op: Op, key_value: bool, iters: u64) -> Duration {
    let cfg = imm_fix_cfg_with(ctx, ITEMS_PER_BLOB);
    let db = ImmDb::init(ctx.child("storage"), cfg, None).await.unwrap();
    let mut rng = TestRng::new(7);
    let mut seed = db.new_batch();
    for index in 0..NUM_KEYS {
        seed = seed.set(key(index), make_fixed_value(&mut rng));
    }
    let seed = seed.merkleize(&db).await.unwrap();
    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();
    let root = db.root();

    let mut total = Duration::ZERO;
    for _ in 0..iters {
        let key = key(rng.next_u64() % NUM_KEYS);
        let (proof, value) = db.key_value_proof(&key).await.unwrap();
        let loc = proof.loc;
        match (op, key_value) {
            (Op::Prove, true) => {
                let start = Instant::now();
                black_box(db.key_value_proof(&key).await.unwrap());
                total += start.elapsed();
            }
            (Op::Prove, false) => {
                let start = Instant::now();
                black_box(db.proof(loc, NZU64!(1)).await.unwrap());
                total += start.elapsed();
            }
            (Op::Verify, true) => {
                let start = Instant::now();
                assert!(black_box(proof.verify::<Sha256>(key, value, &root)));
                total += start.elapsed();
            }
            (Op::Verify, false) => {
                let (proof, ops) = db.proof(loc, NZU64!(1)).await.unwrap();
                let start = Instant::now();
                assert!(black_box(proof.verify::<Sha256, _>(loc, &ops, &root)));
                total += start.elapsed();
            }
        }
    }

    db.destroy().await.unwrap();
    total
}

fn bench_immutable_key_value_proof(c: &mut Criterion) {
    let runner = tokio::Runner::new(Config::default());
    for (op, op_label) in [(Op::Prove, "prove"), (Op::Verify, "verify")] {
        for (key_value, proof_label) in [(false, "operation"), (true, "key_value")] {
            c.bench_function(
                &format!(
                    "{}/op={op_label} proof={proof_label} keys={NUM_KEYS}",
                    module_path!(),
                ),
                |b| {
                    b.to_async(&runner).iter_custom(|iters| async move {
                        let ctx = context::get::<Context>();
                        bench_proof(&ctx, op, key_value, iters).await
                    });
                },
            );
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_immutable_key_value_proof
}
