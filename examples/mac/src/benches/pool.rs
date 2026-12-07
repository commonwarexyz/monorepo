use crate::common::{VALIDATORS, cases, fleet_tag_bits, make_accounts, make_transactions};
use commonware_consensus::types::Height;
use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
use commonware_mac::{
    pool::Pool,
    tag::{Tag, Tags},
    types::Submission,
};
use criterion::{BatchSize, Criterion, criterion_group};
use std::{hint::black_box, time::Duration};

fn bench_pool(c: &mut Criterion) {
    let tag_bits = fleet_tag_bits();
    let empty_tags = Tags::from_tags(tag_bits, (0..VALIDATORS).map(|_| Tag::zero()));

    for case in cases() {
        let senders = make_accounts(case.senders);
        let txs = make_transactions(&senders, case.pool_entries, 0);
        let submissions: Vec<Submission> = txs
            .into_iter()
            .map(|tx| Submission {
                transaction: tx,
                tags: empty_tags.clone(),
            })
            .collect();
        let executed_digests: Vec<Sha256Digest> = submissions[..case.txs]
            .iter()
            .map(|sub| sub.transaction.digest())
            .collect();

        c.bench_function(
            &format!(
                "{}::on_executed/txs={} senders={} pool={}",
                module_path!(),
                case.txs,
                case.senders,
                case.pool_entries,
            ),
            |b| {
                b.iter_batched(
                    || {
                        let mut pool = Pool::new(65, case.pool_entries + 1024);
                        for sub in &submissions {
                            pool.insert(sub.clone());
                        }
                        pool
                    },
                    |mut pool| {
                        pool.on_executed(Height::new(1), executed_digests.iter().copied());
                        let remaining = pool.len();
                        // Return the pool so Criterion drops it outside the timed section.
                        black_box((pool, remaining))
                    },
                    BatchSize::PerIteration,
                );
            },
        );
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(10)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(3));
    targets = bench_pool,
}
