use crate::common::{
    BenchChecker, VALIDATORS, build_all_yes_notarization, build_valid_submissions, cases,
    committee, derive_sender_keys, dummy_commitment, make_accounts, make_block, make_strategy,
};
use commonware_consensus::{
    Application as _,
    ancestry::from_iter,
    simplex::types::Context as SimplexContext,
    types::{Epoch, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::{Digested, Digestible as _, sha256::Digest as Sha256Digest};
use commonware_mac::{
    application::{
        Application, BlockDigests, BuiltColumns, Config as AppConfig, LeaderReports,
        NotarizationCache,
    },
    pool::{Pool, SharedPool},
    report,
};
use commonware_utils::NZU64;
use criterion::{BatchSize, Criterion, criterion_group};
use std::{hint::black_box, time::Duration};

fn bench_propose(c: &mut Criterion) {
    let comm = committee();

    for case in cases() {
        let strategy = make_strategy(case.threads);
        let checker = BenchChecker::start(comm.tag_bits, strategy.clone());
        let senders = make_accounts(case.senders);
        let keys = derive_sender_keys(&checker.mailbox, &senders);
        let subs =
            build_valid_submissions(&senders, &keys, case.pool_entries, comm.tag_bits, &strategy);

        // Fill pool with all submissions across 16k senders.
        let shared_pool = SharedPool::new(65, case.pool_entries + 1024);
        let mut raw_pool = Pool::new(65, case.pool_entries + 1024);
        for (_, sub) in &subs {
            shared_pool.insert(sub.clone());
            raw_pool.insert(sub.clone());
        }

        // Two unexecuted ancestors of size `case.txs`:
        // grandparent (height 1, view 1, leader 2) and parent (height 2, view 2, leader 1).
        let gp_txs: Vec<_> = subs[..case.txs]
            .iter()
            .map(|(_, s)| s.transaction)
            .collect();
        let parent_txs: Vec<_> = subs[case.txs..2 * case.txs]
            .iter()
            .map(|(_, s)| s.transaction)
            .collect();

        let gp_block = make_block(
            comm,
            2,
            1,
            0,
            dummy_commitment(Sha256Digest::from([1u8; 32])),
            1,
            None,
            gp_txs,
        );
        let gp_digested = futures::executor::block_on(Digested::compute(gp_block, &strategy));
        let gp_commit = dummy_commitment(gp_digested.digest());
        let gp_notarization = build_all_yes_notarization(comm, 1, 0, gp_commit);

        let parent_block = make_block(
            comm,
            1,
            2,
            1,
            gp_commit,
            2,
            Some(gp_notarization),
            parent_txs,
        );
        let parent_digested =
            futures::executor::block_on(Digested::compute(parent_block, &strategy));
        let parent_commit = dummy_commitment(parent_digested.digest());
        let parent_notarization = build_all_yes_notarization(comm, 2, 1, parent_commit);

        let ctx = SimplexContext {
            round: Round::new(Epoch::zero(), View::new(3)),
            leader: comm.participants[0].clone(),
            parent: (View::new(2), parent_commit),
        };

        // Populate BlockDigests for grandparent and parent as MacVoteGate does when a follower
        // column check starts before Application::prepare fires.
        let block_digests = BlockDigests::new();
        block_digests.record(&gp_digested);
        block_digests.record(&parent_digested);

        // Cold Application::propose with parent notarization already available (no prior prepare).
        let cold_notarizations = NotarizationCache::new();
        cold_notarizations.insert(parent_notarization.clone());
        let cold_app = Application::new(AppConfig {
            me: comm.participants[0].clone(),
            participants: comm.participants.clone(),
            scheme: comm.schemes[0].clone(),
            engine_epoch: Epoch::zero(),
            key_epocher: FixedEpocher::new(NZU64!(100_000)),
            max_transactions: case.txs,
            tag_bits: comm.tag_bits,
            pool: shared_pool.clone(),
            checker: checker.mailbox.clone(),
            notarizations: cold_notarizations,
            built: BuiltColumns::new(),
            leader_reports: LeaderReports::new(),
            block_digests: block_digests.clone(),
        })
        .with_strategy(strategy.clone());

        c.bench_function(
            &format!(
                "{}::cold/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter(|| {
                    let mut app = cold_app.clone();
                    let ctx_i = ctx.clone();
                    let p = parent_digested.clone();
                    let gp = gp_digested.clone();
                    let blk = checker.block_on("cold_propose", move |rt| async move {
                        app.propose((rt, ctx_i), from_iter([p, gp]), ()).await
                    });
                    black_box(blk.expect("propose returns block"))
                });
            },
        );

        // Speculative Application::prepare prefix build with two unexecuted ancestors (parent
        // and grandparent) and the full pool.
        c.bench_function(
            &format!(
                "{}::prepare_build/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter(|| {
                    let mut app = cold_app.clone();
                    let ctx_i = ctx.clone();
                    let p = parent_digested.clone();
                    let gp = gp_digested.clone();
                    let handoff = checker.block_on("prep_build", move |rt| async move {
                        app.prepare((rt, ctx_i), from_iter([p, gp]), ()).await
                    });
                    black_box(handoff)
                });
            },
        );

        // Prepared Application::propose (0% top-up): prepare finishes before R arrives, and the
        // timed section measures R arrival through block return.
        c.bench_function(
            &format!(
                "{}::prepared/txs={} senders={} v={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                VALIDATORS,
                case.threads,
            ),
            |b| {
                b.iter_batched(
                    || {
                        let notarizations = NotarizationCache::new();
                        let mut app = Application::new(AppConfig {
                            me: comm.participants[0].clone(),
                            participants: comm.participants.clone(),
                            scheme: comm.schemes[0].clone(),
                            engine_epoch: Epoch::zero(),
                            key_epocher: FixedEpocher::new(NZU64!(100_000)),
                            max_transactions: case.txs,
                            tag_bits: comm.tag_bits,
                            pool: shared_pool.clone(),
                            checker: checker.mailbox.clone(),
                            notarizations: notarizations.clone(),
                            built: BuiltColumns::new(),
                            leader_reports: LeaderReports::new(),
                            block_digests: block_digests.clone(),
                        })
                        .with_strategy(strategy.clone());
                        let ctx_i = ctx.clone();
                        let p = parent_digested.clone();
                        let gp = gp_digested.clone();
                        let app_ready = checker.block_on("prep_0", move |rt| async move {
                            let _ = app.prepare((rt, ctx_i), from_iter([p, gp]), ()).await;
                            app
                        });
                        (app_ready, notarizations)
                    },
                    |(mut app, notarizations)| {
                        notarizations.insert(parent_notarization.clone());
                        let ctx_i = ctx.clone();
                        let p = parent_digested.clone();
                        let gp = gp_digested.clone();
                        let blk = checker.block_on("prop_0", move |rt| async move {
                            app.propose((rt, ctx_i), from_iter([p, gp]), ()).await
                        });
                        black_box(blk.expect("prepared propose returns block"))
                    },
                    BatchSize::PerIteration,
                );
            },
        );

        // Prepared prefix + top-up at 10% and 50% late-admitted transfers: prepare builds a
        // (100 - pct)% prefix, the remaining pct% arrives before R, and the timed section
        // measures R arrival through block return.
        for pct in [10usize, 50usize] {
            let topup_count = (case.txs * pct) / 100;
            let prefix_count = case.txs - topup_count;
            let topup_pool = SharedPool::new(65, 3 * case.txs + 1024);
            for (_, sub) in &subs[..2 * case.txs + prefix_count] {
                topup_pool.insert(sub.clone());
            }
            let late_subs = &subs[2 * case.txs + prefix_count..3 * case.txs];
            let late_digests: Vec<Sha256Digest> = late_subs.iter().map(|(d, _)| *d).collect();

            c.bench_function(
                &format!(
                    "{}::topup/txs={} pct={} senders={} v={} t={}",
                    module_path!(),
                    case.txs,
                    pct,
                    case.senders,
                    VALIDATORS,
                    case.threads,
                ),
                |b| {
                    b.iter_batched(
                        || {
                            topup_pool.on_executed(Height::zero(), late_digests.iter().copied());
                            let notarizations = NotarizationCache::new();
                            let mut app = Application::new(AppConfig {
                                me: comm.participants[0].clone(),
                                participants: comm.participants.clone(),
                                scheme: comm.schemes[0].clone(),
                                engine_epoch: Epoch::zero(),
                                key_epocher: FixedEpocher::new(NZU64!(100_000)),
                                max_transactions: case.txs,
                                tag_bits: comm.tag_bits,
                                pool: topup_pool.clone(),
                                checker: checker.mailbox.clone(),
                                notarizations: notarizations.clone(),
                                built: BuiltColumns::new(),
                                leader_reports: LeaderReports::new(),
                                block_digests: block_digests.clone(),
                            })
                            .with_strategy(strategy.clone());
                            let ctx_i = ctx.clone();
                            let p = parent_digested.clone();
                            let gp = gp_digested.clone();
                            let app_ready = checker.block_on("prep_topup", move |rt| async move {
                                let _ = app.prepare((rt, ctx_i), from_iter([p, gp]), ()).await;
                                app
                            });
                            for (_, sub) in late_subs {
                                topup_pool.insert(sub.clone());
                            }
                            (app_ready, notarizations)
                        },
                        |(mut app, notarizations)| {
                            notarizations.insert(parent_notarization.clone());
                            let ctx_i = ctx.clone();
                            let p = parent_digested.clone();
                            let gp = gp_digested.clone();
                            let blk = checker.block_on("prop_topup", move |rt| async move {
                                app.propose((rt, ctx_i), from_iter([p, gp]), ()).await
                            });
                            let blk = blk.expect("topup propose returns block");
                            debug_assert_eq!(blk.inner().transactions().len(), case.txs);
                            black_box(blk)
                        },
                        BatchSize::PerIteration,
                    );
                },
            );
        }

        // Isolated pool selection with 2*txs exclusions.
        let excluded_digests: Vec<Sha256Digest> =
            subs[..2 * case.txs].iter().map(|(d, _)| *d).collect();
        c.bench_function(
            &format!(
                "{}::select/txs={} senders={} pool={}",
                module_path!(),
                case.txs,
                case.senders,
                case.pool_entries,
            ),
            |b| {
                b.iter(|| {
                    black_box(raw_pool.select_excluding(
                        case.txs,
                        Epoch::zero()..=Epoch::zero(),
                        excluded_digests.iter().copied(),
                    ))
                });
            },
        );

        // Parallel SharedPool::select_excluding_with_strategy with 2*txs exclusions.
        c.bench_function(
            &format!(
                "{}::select_parallel/txs={} senders={} pool={} t={}",
                module_path!(),
                case.txs,
                case.senders,
                case.pool_entries,
                case.threads,
            ),
            |b| {
                b.iter(|| {
                    black_box(shared_pool.select_excluding_with_strategy(
                        case.txs,
                        Epoch::zero()..=Epoch::zero(),
                        &excluded_digests,
                        &strategy,
                    ))
                });
            },
        );

        // Isolated report::status over quorum all-yes reports.
        c.bench_function(
            &format!(
                "{}::report_status/txs={} v={}",
                module_path!(),
                case.txs,
                VALIDATORS,
            ),
            |b| {
                b.iter(|| {
                    black_box(report::status(
                        parent_notarization.certificate.reports(),
                        VALIDATORS as u32,
                        case.txs,
                    ))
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
    targets = bench_propose,
}
