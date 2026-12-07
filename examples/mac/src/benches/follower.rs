use crate::common::{
    BenchChecker, VALIDATORS, build_all_yes_notarization, build_check_entries, cases, committee,
    derive_sender_keys, dummy_commitment, make_accounts, make_block, make_strategy,
    make_transactions,
};
use commonware_actor::Feedback;
use commonware_codec::{Encode as _, Read as _, Viewing};
use commonware_consensus::{
    marshal::{coding::types::coding_config_for_participants, core::CommitmentFallback},
    simplex::types::Context as SimplexContext,
    types::{Epoch, Round, View},
};
use commonware_cryptography::{
    Committable as _, Digested, Digestible as _, sha256::Digest as Sha256Digest,
};
use commonware_mac::{
    application::{BlockDigests, LeaderReports},
    column::{Columns, ReceiverActor as ColumnReceiver},
    gate::{BlockSubscriber, MacVoteGate, VoteGate as _, VoteGateConfig},
    tag::Tags,
    types::{Block, BlockCfg, BlockCommitment, CodedBlock, Column, ValidatorKey},
};
use commonware_p2p::{
    BlockedSubscription, Blocker, Message as P2pMessage, Receiver as P2pReceiver,
};
use commonware_runtime::IoBuf;
use commonware_utils::{
    NZUsize, Participant,
    channel::{fallible::OneshotExt as _, oneshot},
};
use criterion::{BatchSize, Criterion, criterion_group};
use std::{collections::HashMap, hint::black_box, num::NonZeroUsize, sync::Arc, time::Duration};

#[derive(Clone)]
struct StaticSubscriber {
    blocks: Arc<HashMap<BlockCommitment, Arc<CodedBlock>>>,
}

impl BlockSubscriber for StaticSubscriber {
    fn subscribe_by_commitment(
        &self,
        commitment: BlockCommitment,
        _fallback: CommitmentFallback,
    ) -> oneshot::Receiver<Arc<CodedBlock>> {
        let (tx, rx) = oneshot::channel();
        if let Some(block) = self.blocks.get(&commitment) {
            tx.send_lossy(Arc::clone(block));
        }
        rx
    }
}

#[derive(Clone)]
struct NoopBlocker;

impl Blocker for NoopBlocker {
    type PublicKey = ValidatorKey;

    fn block(&mut self, _peer: Self::PublicKey) -> Feedback {
        unimplemented!("benchmark column input is valid")
    }

    fn blocked(&mut self) -> BlockedSubscription<Self::PublicKey> {
        unimplemented!("benchmark does not subscribe to blocked peers")
    }
}

#[derive(Debug)]
struct SingleColumnP2p {
    item: Option<(ValidatorKey, IoBuf)>,
}

impl P2pReceiver for SingleColumnP2p {
    type Error = std::io::Error;
    type PublicKey = ValidatorKey;

    async fn recv(&mut self) -> Result<P2pMessage<Self::PublicKey>, Self::Error> {
        if let Some(msg) = self.item.take() {
            return Ok(msg);
        }
        std::future::pending().await
    }

    fn capacity(&self) -> NonZeroUsize {
        NZUsize!(1)
    }
}

fn bench_follower(c: &mut Criterion) {
    let comm = committee();
    let coding_cfg = coding_config_for_participants(VALIDATORS as u16);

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

        // Real MacVoteGate::gate_verify column check path (parent = genesis so verify_public_block
        // performs no signature verification and times check_column_and_record_report,
        // BlockDigests::insert, Checker::check_block, Report::new, and scheme.reports().insert).
        let column_tags = Tags::from_tags(comm.tag_bits, entries.iter().map(|(_, _, _, tag)| *tag));
        let genesis_digested =
            futures::executor::block_on(Digested::compute(Block::genesis(coding_cfg), &strategy));
        let genesis_coded = Arc::new(futures::executor::block_on(CodedBlock::encode(
            genesis_digested,
            coding_cfg,
            &strategy,
        )));
        let genesis_commit = genesis_coded.commitment();
        let gate_block = make_block(comm, 1, 1, 0, genesis_commit, 1, None, txs);
        let gate_digested = futures::executor::block_on(Digested::compute(gate_block, &strategy));
        let gate_coded = Arc::new(futures::executor::block_on(CodedBlock::encode(
            gate_digested,
            coding_cfg,
            &strategy,
        )));
        let gate_commit = gate_coded.commitment();
        let gate_round = Round::new(Epoch::zero(), View::new(1));
        let gate_ctx = SimplexContext {
            round: gate_round,
            leader: comm.participants[1].clone(),
            parent: (View::zero(), genesis_commit),
        };
        let mut block_map = HashMap::new();
        block_map.insert(genesis_commit, genesis_coded);
        block_map.insert(gate_commit, Arc::clone(&gate_coded));
        let subscriber = StaticSubscriber {
            blocks: Arc::new(block_map),
        };

        let col_frame = IoBuf::from(
            Column {
                round: gate_round,
                block: gate_coded.inner().digest(),
                tags: column_tags,
            }
            .encode(),
        );
        let leader_pk = comm.participants[1].clone();
        let participants = comm.participants.clone();
        let tag_bits = comm.tag_bits;
        let max_txs = case.txs;
        let block_digest = gate_coded.inner().digest();
        let columns: Columns = checker.block_on("setup_col", move |rt| async move {
            let (actor, cols) = ColumnReceiver::new(
                rt,
                SingleColumnP2p {
                    item: Some((leader_pk.clone(), col_frame)),
                },
                NoopBlocker,
                participants,
                tag_bits,
                max_txs,
            );
            let handle = actor.start();
            let _ = cols.subscribe(leader_pk, gate_round, block_digest).await;
            handle.abort();
            cols
        });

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
                    let sub = subscriber.clone();
                    let cols = columns.clone();
                    let chk = checker.mailbox.clone();
                    let strat = strategy.clone();
                    let ctx = gate_ctx.clone();
                    let participants = comm.participants.clone();
                    let scheme = comm.schemes[0].clone();
                    let ok = checker.block_on("check_col", move |rt| async move {
                        let gate = MacVoteGate::new(
                            rt,
                            VoteGateConfig {
                                participants,
                                scheme,
                                engine_epoch: Epoch::zero(),
                                max_transactions: case.txs,
                                tag_bits: comm.tag_bits,
                                marshal: sub,
                                columns: cols,
                                checker: chk,
                                leader_reports: LeaderReports::new(),
                                block_digests: BlockDigests::new(),
                            },
                        )
                        .with_strategy(strat);
                        let (tx, rx) = oneshot::channel();
                        tx.send_lossy(true);
                        gate.gate_verify(ctx, gate_commit, rx)
                            .await
                            .expect("gate_verify resolves")
                    });
                    assert!(ok);
                    black_box(ok)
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
