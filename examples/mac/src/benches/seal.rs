use crate::common::{
    VALIDATORS, build_all_yes_notarization, cases, committee, dummy_commitment, make_accounts,
    make_block, make_strategy, make_transactions,
};
use commonware_codec::{EncodeSize as _, Write as _};
use commonware_consensus::marshal::coding::types::coding_config_for_participants;
use commonware_cryptography::{Digested, sha256::Digest as Sha256Digest};
use commonware_mac::types::CodedBlock;
use criterion::{BatchSize, Criterion, criterion_group};
use std::{hint::black_box, time::Duration};

fn bench_seal(c: &mut Criterion) {
    let comm = committee();
    let coding_cfg = coding_config_for_participants(VALIDATORS as u16);

    for case in cases() {
        let strategy = make_strategy(case.threads);
        let senders = make_accounts(case.senders);
        let txs = make_transactions(&senders, case.txs, 0);
        let parent_commit = dummy_commitment(Sha256Digest::from([7u8; 32]));
        let parent_r = build_all_yes_notarization(comm, 2, 1, parent_commit);
        let template = make_block(comm, 0, 3, 2, parent_commit, 3, Some(parent_r), txs);

        // Block digest alone (Digested::compute).
        c.bench_function(
            &format!(
                "{}::digest/txs={} senders={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                case.threads,
            ),
            |b| {
                b.iter_batched(
                    || template.clone(),
                    |blk| {
                        black_box(futures::executor::block_on(Digested::compute(
                            blk, &strategy,
                        )))
                    },
                    BatchSize::LargeInput,
                );
            },
        );

        // CodedBlock::encode after Digested::compute (marshal post-propose seal).
        let digested_template =
            futures::executor::block_on(Digested::compute(template.clone(), &strategy));
        c.bench_function(
            &format!(
                "{}::coded_encode/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter_batched(
                    || digested_template.clone(),
                    |d| {
                        black_box(futures::executor::block_on(CodedBlock::encode(
                            d, coding_cfg, &strategy,
                        )))
                    },
                    BatchSize::LargeInput,
                );
            },
        );

        // Combined Digested::compute + CodedBlock::encode (fresh block -> sealed CodedBlock).
        c.bench_function(
            &format!(
                "{}::digest_and_encode/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter_batched(
                    || template.clone(),
                    |blk| {
                        black_box(futures::executor::block_on(async {
                            let d = Digested::compute(blk, &strategy).await;
                            CodedBlock::encode(d, coding_cfg, &strategy).await
                        }))
                    },
                    BatchSize::LargeInput,
                );
            },
        );

        // Block encode_size + write (marshal cache/archive write path on an already-built block).
        c.bench_function(
            &format!(
                "{}::write_size/txs={} senders={}",
                module_path!(),
                case.txs,
                case.senders,
            ),
            |b| {
                b.iter(|| {
                    let size = digested_template.inner().encode_size();
                    let mut buf = Vec::with_capacity(size);
                    digested_template.inner().write(&mut buf);
                    black_box(buf)
                });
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
    targets = bench_seal,
}
