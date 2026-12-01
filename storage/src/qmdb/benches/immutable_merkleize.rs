//! Benchmarks for merkleizing an immutable QMDB batch, with and without the new-key check.
//!
//! Each iteration builds a batch of fresh keys on a seeded database and times `merkleize`. The
//! translator sets what the check reads: `EightCap` gives almost every key its own index bucket,
//! so a new key costs an index probe, while `TwoCap` makes keys share buckets, so a new key also
//! costs a log read for each key in its bucket.

use crate::common::{Digest, imm_fix_cfg_with, make_fixed_value};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Supervisor,
    benchmarks::{context, tokio},
    tokio::{Config, Context},
};
use commonware_storage::{
    merkle::mmb::Family as Mmb,
    qmdb::immutable::fixed::{Config as ImmConfig, Db},
    translator::{EightCap, Translator, TwoCap},
};
use commonware_utils::{NZU64, TestRng};
use criterion::{Criterion, criterion_group};
use std::{
    hint::black_box,
    num::NonZeroU64,
    time::{Duration, Instant},
};

const NUM_KEYS: u64 = 65_536;
const SETS: u64 = 16_384;
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(10_000_000);

type ImmDb<T> = Db<Mmb, Context, Digest, Digest, Sha256, T, Rayon>;

fn key(index: u64) -> Digest {
    Sha256::hash(&[&index.to_be_bytes()])
}

async fn bench_merkleize<T: Translator>(
    ctx: &Context,
    translator: T,
    check: bool,
    iters: u64,
) -> Duration {
    let cfg = imm_fix_cfg_with(ctx, ITEMS_PER_BLOB);
    let cfg = ImmConfig {
        merkle: cfg.merkle,
        log: cfg.log,
        translator,
        init_buffer: cfg.init_buffer,
        init_concurrency: cfg.init_concurrency,
    };
    let db = ImmDb::<T>::init(ctx.child("storage"), cfg, None)
        .await
        .unwrap();
    let mut rng = TestRng::new(7);
    let mut seed = db.new_batch();
    for index in 0..NUM_KEYS {
        seed = seed.set(key(index), make_fixed_value(&mut rng));
    }
    let seed = seed.merkleize(&db).await.unwrap();
    let db = db.apply_batch(seed).await.unwrap().commit().await.unwrap();

    let mut total = Duration::ZERO;
    for _ in 0..iters {
        let mut batch = db.new_batch();
        for index in NUM_KEYS..NUM_KEYS + SETS {
            batch = batch.set(key(index), make_fixed_value(&mut rng));
        }
        if check {
            batch = batch.require_new_keys();
        }

        let start = Instant::now();
        let batch = batch.merkleize(&db).await.unwrap();
        black_box(batch.root());
        total += start.elapsed();
    }

    db.destroy().await.unwrap();
    total
}

fn bench_immutable_merkleize(c: &mut Criterion) {
    let runner = tokio::Runner::new(Config::default());
    for check in [false, true] {
        macro_rules! case {
            ($label:literal, $translator:expr) => {
                c.bench_function(
                    &format!(
                        "{}/translator={} check={check} keys={NUM_KEYS} sets={SETS}",
                        module_path!(),
                        $label
                    ),
                    |b| {
                        b.to_async(&runner).iter_custom(|iters| async move {
                            let ctx = context::get::<Context>();
                            bench_merkleize(&ctx, $translator, check, iters).await
                        });
                    },
                );
            };
        }
        case!("eight_cap", EightCap);
        case!("two_cap", TwoCap);
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_immutable_merkleize
}
