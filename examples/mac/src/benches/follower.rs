use crate::common::{
    BenchChecker, VALIDATORS, build_all_yes_notarization, build_check_entries, cases, committee,
    derive_sender_keys, dummy_commitment, make_accounts, make_block, make_strategy,
    make_transactions,
};
use commonware_codec::{Encode as _, Read as _, Viewing};
use commonware_consensus::types::{Epoch, Round, View};
use commonware_cryptography::{Digestible as _, sha256::Digest as Sha256Digest};
use commonware_mac::{
    report::Report,
    scheme::Reports,
    tag::{Tag, Tags},
    types::{Block, BlockCfg},
};
use commonware_parallel::Strategy as _;
use commonware_utils::Participant;
use criterion::{BatchSize, Criterion, criterion_group};
use std::{
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

fn bench_follower(c: &mut Criterion) {
    let comm = committee();

    for case in cases() {
        let strategy = make_strategy(case.threads);
        let checker = BenchChecker::start(comm.tag_bits, strategy.clone());
        let senders = make_accounts(case.senders);
        let keys = derive_sender_keys(&checker.mailbox, &senders);
        let txs = make_transactions(&senders, case.txs, 0);
        let parent_commit = dummy_commitment(Sha256Digest::from([9u8; 32]));
        let parent_r = build_all_yes_notarization(comm, 2, 1, parent_commit);
        let block = make_block(comm, 1, 3, 2, parent_commit, 3, Some(parent_r), txs.clone());
        let block_cfg = BlockCfg {
            participants: VALIDATORS,
            max_transactions: case.txs,
        };
        let encoded = block.encode();

        // Block decode alone via public Block::read_cfg.
        c.bench_function(
            &format!(
                "{}::decode/txs={} senders={} v={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
            ),
            |b| {
                b.iter(|| {
                    let mut view = Viewing::new(&encoded);
                    let decoded =
                        Block::read_cfg(&mut view, &block_cfg).expect("decode valid block");
                    black_box(decoded)
                });
            },
        );

        // Block decode + digest_across (shards::Engine::decode -> validate_reconstruction).
        c.bench_function(
            &format!(
                "{}::decode_and_digest/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter(|| {
                    let mut view = Viewing::new(&encoded);
                    let decoded =
                        Block::read_cfg(&mut view, &block_cfg).expect("decode valid block");
                    let digest = decoded.digest_across(&strategy);
                    black_box((decoded, digest))
                });
            },
        );

        // Checker::check_block for one valid column.
        let proposer = Participant::new(1);
        let entries =
            build_check_entries(&senders, &keys, &txs, proposer, comm.tag_bits, &strategy);
        c.bench_function(
            &format!(
                "{}::check_block/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter_batched(
                    || entries.clone(),
                    |e| {
                        let verdicts =
                            futures::executor::block_on(checker.mailbox.check_block(proposer, e))
                                .expect("checker running");
                        black_box(verdicts)
                    },
                    BatchSize::LargeInput,
                );
            },
        );

        // Gate column check path: per-block index allocation, parallel tx.digest() + tag unpack,
        // checker.check_block, Report::new, and scheme.reports().insert.
        let column_tags = Tags::from_tags(comm.tag_bits, entries.iter().map(|(_, _, _, tag)| *tag));
        let commitment = dummy_commitment(block.digest());
        let follower_reports = Reports::default();
        let next_view = AtomicU64::new(100);
        c.bench_function(
            &format!(
                "{}::check_column/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter(|| {
                    let block_txs = block.transactions();
                    let indices: Vec<usize> = (0..block_txs.len()).collect();
                    let check_entries = strategy.map_collect_vec(&indices, |&i| {
                        let tx = &block_txs[i];
                        let tag = column_tags.get(i).unwrap_or_else(Tag::zero);
                        (tx.epoch, tx.account, tx.digest(), tag)
                    });
                    let verdicts = futures::executor::block_on(
                        checker.mailbox.check_block(proposer, check_entries),
                    )
                    .expect("checker running");
                    let report = Report::new(&verdicts);
                    let round = Round::new(
                        Epoch::zero(),
                        View::new(next_view.fetch_add(1, Ordering::Relaxed)),
                    );
                    let inserted = follower_reports.insert(round, commitment.as_ref(), report);
                    black_box(inserted)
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
    targets = bench_follower,
}
