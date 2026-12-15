use super::*;
use crate::{
    checkpoint::{Authority, Pin, tests::committee},
    executor::driver::Message as Wire,
};
use commonware_codec::Decode as _;
use commonware_consensus::multimmit::{
    epoch::{Candidate, Checkpoint, CheckpointConfig as EpochConfig, Error, PriorParticipation},
    marshal::handoff::{Delivery as Boundary, Handoff},
    mocks::{Committee, Ed25519, Fixture as _},
    types::{BlockRef, TransactionBlockHeader},
};
use commonware_cryptography::certificate::Verifier as _;
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{Faults, N3f1, ordered::Set, sequence::U64, test_rng};

const OLD: Epoch = Epoch::new(7);
const NEXT: Epoch = Epoch::new(8);
const FROZEN: OutputIndex = OutputIndex::new(3);
const BASE: Height = Height::new(1);
const NAMESPACE: &[u8] = b"_COMMONWARE_GLUE_EXECUTOR_ROTATION_TEST";
const INTERVAL: std::num::NonZeroU64 = NZU64!(2);
const PREFIX: &str = "rotation";
const PROOF_LIMIT: usize = 1 << 20;

type Replay = Metadata<deterministic::Context, U64, Input>;
type Pinned = Pin<deterministic::Context, Total>;

async fn history(
    context: &deterministic::Context,
    bounds: EpochConfig,
) -> Metadata<deterministic::Context, U64, Checkpoint<Digest>> {
    Metadata::init(
        context.child("history"),
        metadata::Config {
            partition: "rotation_history".into(),
            codec_config: bounds,
        },
    )
    .await
    .unwrap()
}

async fn pin(context: &deterministic::Context) -> Pinned {
    Pin::open(
        context.child("pin"),
        "rotation_pin".into(),
        OLD,
        (),
        PROOF_LIMIT,
    )
    .await
    .unwrap()
}

async fn replay(context: &deterministic::Context) -> Replay {
    Metadata::init(
        context.child("replay"),
        metadata::Config {
            partition: "rotation_replay".into(),
            codec_config: (),
        },
    )
    .await
    .unwrap()
}

fn checkpoint_verifier(committee: &Committee<Ed25519>) -> TestScheme {
    let names = Set::try_from(committee.identities.clone()).unwrap();
    TestScheme::verifier(NAMESPACE, names.into())
}

fn checkpoint_signer(committee: &Committee<Ed25519>, index: usize) -> TestScheme {
    let names = Set::try_from(committee.identities.clone()).unwrap();
    TestScheme::signer(
        NAMESPACE,
        names.into(),
        committee.network_keys[index].clone(),
    )
    .unwrap()
}

fn retained(
    replay: &Replay,
    mut tip: BlockRef<Digest>,
    base: &Total,
    candidate: &Candidate<Digest>,
) -> Option<OutputIndex> {
    let first = Input {
        height: BASE,
        amount: 1,
    };
    if base.height != BASE
        || base.input != Some(first.digest())
        || candidate.through() != FROZEN.get()
        || candidate.tail_len() != 0
    {
        return None;
    }
    for height in BASE.get()..=FROZEN.get() {
        let input = if height == BASE.get() {
            &first
        } else {
            replay.get(&U64::new(height))?
        };
        if input.height.get() != height {
            return None;
        }
        // The fixture commits to the amount's big-endian encoding on producer chain 0.
        let payload = Sha256::hash(&[&input.amount.to_be_bytes()]);
        tip = TransactionBlockHeader::new(OLD, tip.chain(), input.height, tip.digest(), payload)
            .ok()?
            .block_ref::<Sha256>();
    }
    (candidate.frozen()[0] == tip).then_some(OutputIndex::new(BASE.get()))
}

async fn certify_tip(
    context: &mut deterministic::Context,
    checkpoints: &TestCheckpoints,
    next: &Committee<Ed25519>,
    digest: Digest,
) -> Certificate<TestScheme, Digest> {
    const QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);
    const CHANNEL: u64 = 0;
    const LINK: Link = Link {
        latency: Duration::from_millis(2),
        jitter: Duration::ZERO,
        success_rate: probability!(1.0),
    };

    let (network, oracle) = Network::new_with_peers(
        context.child("network"),
        simulated::Config {
            max_size: 1024,
            max_peers_per_set: NZUsize!(next.identities.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        next.identities.clone(),
    )
    .await;
    network.start();
    let local = next.identities[0].clone();
    let control = oracle.control(local.clone());
    let channel = control.register(CHANNEL, QUOTA).await.unwrap();
    let quorum = N3f1::quorum(next.identities.len() as u32) as usize;
    let mut channels = Vec::new();
    for peer in &next.identities[1..quorum] {
        oracle
            .add_link(local.clone(), peer.clone(), LINK)
            .await
            .unwrap();
        oracle
            .add_link(peer.clone(), local.clone(), LINK)
            .await
            .unwrap();
        channels.push(
            oracle
                .control(peer.clone())
                .register(CHANNEL, QUOTA)
                .await
                .unwrap(),
        );
    }

    let scheme = checkpoint_signer(next, 0);
    let codec = scheme.certificate_codec_config();
    let driver = CheckpointDriver::new(
        context.child("driver"),
        CheckpointConfig {
            checkpoints: checkpoints.clone(),
            scheme: scheme.clone(),
            blocker: control,
            strategy: Sequential,
            window: NZU64!(1),
            retry_timeout: NZDuration!(Duration::from_millis(50)),
        },
    )
    .start(channel);

    let item = Item {
        epoch: NEXT,
        height: Height::new(2),
        digest,
    };
    // A window of one must first vote for global checkpoint 2, which certifies block 5.
    loop {
        let (peer, message) = channels[0].1.recv().await.unwrap();
        assert_eq!(peer, local);
        if let Wire::<TestScheme, Digest>::Ack(ack) = Wire::decode_cfg(message, &codec).unwrap() {
            assert_eq!(ack.item, item);
            assert!(ack.verify(context, &scheme, &Sequential));
            break;
        }
    }
    // Supply exactly the remaining votes. No peer sends a certificate that could advance the window.
    for (index, (sender, _)) in channels.iter_mut().enumerate() {
        let ack = Ack::sign(&checkpoint_signer(next, index + 1), item.clone()).unwrap();
        let message = Wire::<TestScheme, Digest>::Ack(ack).encode();
        assert_eq!(
            sender.send(Recipients::One(local.clone()), message, false),
            vec![local.clone()]
        );
    }
    until(context, || checkpoints.latest().is_some()).await;
    let (proof, block) = checkpoints.latest_retained().unwrap();
    assert_eq!(proof.item, item);
    assert_eq!(block.height(), Height::new(5));
    assert_eq!(block.digest(), digest);
    assert!(proof.verify(context, &checkpoint_verifier(next), &Sequential));
    driver.abort();
    let _ = driver.await;
    proof
}

#[test]
fn disjoint_successor_replays_the_frozen_prefix_and_restores_its_checkpoint() {
    let runner = deterministic::Runner::new(
        deterministic::Config::default().with_timeout(Some(Duration::from_secs(5))),
    );
    let ((mut epochs, next, initial), recovery) =
        runner.start_and_recover(|mut context| async move {
            let fixture = committee::Fixture::with_prefix(FROZEN.get());
            let initial = fixture.old.config.genesis().tips()[0];
            let genesis = Digested::compute(Adder::default().genesis().await, &Sequential).await;
            let base = child(&genesis, 1);
            let item = Item {
                epoch: OLD,
                height: Height::zero(),
                digest: base.digest(),
            };
            let quorum = N3f1::quorum(fixture.old.identities.len() as u32) as usize;
            let votes = (0..quorum)
                .map(|i| Ack::sign(&checkpoint_signer(&fixture.old, i), item.clone()).unwrap())
                .collect::<Vec<_>>();
            let verifier = checkpoint_verifier(&fixture.old);
            let proof =
                Certificate::from_acks(&verifier, non_empty![@&votes], &Sequential).unwrap();
            let authority = Authority {
                epoch: OLD,
                heights: BASE..=BASE,
                interval: INTERVAL,
                verifier,
            };
            let offer = (base.inner().clone(), proof.encode());
            let candidate = &fixture.candidate;
            let replay = replay(&context).await;
            let replay = replay
                .put_sync(
                    U64::new(2),
                    Input {
                        height: Height::new(2),
                        amount: 2,
                    },
                )
                .await
                .unwrap();
            let pinned = pin(&context).await;
            let pinned = pinned
                .certified(
                    candidate,
                    offer.clone(),
                    |base, c| retained(&replay, initial, base, c),
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap();
            assert!(pinned.get().is_none());
            assert!(matches!(
                fixture
                    .open(|c| pinned.holds(c, |base, c| { retained(&replay, initial, base, c) })),
                Err(Error::Missing)
            ));

            let replay = replay
                .put_sync(
                    U64::new(3),
                    Input {
                        height: Height::new(3),
                        amount: 3,
                    },
                )
                .await
                .unwrap();
            let pinned = pinned
                .certified(
                    candidate,
                    offer,
                    |base, c| retained(&replay, initial, base, c),
                    &authority,
                    &mut context,
                    &Sequential,
                )
                .await
                .unwrap();
            let (_, selected) = fixture
                .open(|c| pinned.holds(c, |base, c| retained(&replay, initial, base, c)))
                .unwrap();
            let handoff = Handoff::open::<Sha256, _, _>(
                context.child("boundary"),
                PREFIX,
                selected,
                FROZEN,
                |_| async { unreachable!() },
            )
            .await
            .unwrap();
            assert!(matches!(
                handoff.pending(),
                Some(Boundary::End {
                    through: FROZEN,
                    ..
                })
            ));
            (fixture.registry(), fixture.next, initial)
        });

    let ((verifier, expected, bounds), recovery) = deterministic::Runner::from(recovery)
        .start_and_recover(|mut context| async move {
            let pinned = pin(&context).await;
            let replay = replay(&context).await;
            let (closing, witness) =
                Handoff::<_, Digest>::proofs(context.child("proofs"), PREFIX, OLD, PROOF_LIMIT)
                    .await
                    .unwrap()
                    .unwrap();
            let candidate = epochs
                .close(closing, &mut test_rng(), &Sequential)
                .unwrap()
                .finish()
                .unwrap();
            let opening = next
                .config
                .clone()
                .open_successor(
                    &vec![None; next.codec().chains()],
                    PriorParticipation::fresh(next.identities.len()),
                    std::slice::from_ref(&candidate),
                    |c| pinned.holds(c, |base, c| retained(&replay, initial, base, c)),
                )
                .unwrap();
            let (_, verifier) =
                Ed25519::committee(&mut test_rng(), opening.parameters(), &next.network_keys);
            epochs.register(opening, verifier).unwrap();
            let selected = epochs
                .select(witness, &mut test_rng(), &Sequential)
                .unwrap();
            assert_eq!(selected.candidate().id(), candidate.id());

            let parts = Parts {
                checkpoint: true,
                ..Parts::default()
            };
            let (executor, mut inbox, chain) = parts.init_in(&context, NEXT).await;
            let (_executor, attach) = executor.start_replay();
            let opening = selected.checkpoint().clone();
            let off_cadence =
                TestCheckpoints::successor(chain.clone(), NZU64!(3), &opening).unwrap();
            assert_eq!(off_cadence.first(), Height::new(1));
            assert_eq!(off_cadence.height(Height::new(1)), Some(Height::new(5)));
            let checkpoints =
                TestCheckpoints::successor(chain.clone(), INTERVAL, &opening).unwrap();
            assert_eq!(checkpoints.first(), Height::new(2));
            let handoff = Handoff::open::<Sha256, _, _>(
                context.child("boundary"),
                PREFIX,
                selected,
                FROZEN,
                |_| async { unreachable!() },
            )
            .await
            .unwrap();
            assert!(!pinned.seed(&chain, &handoff, |_, _| Some(FROZEN)).await);
            assert!(parts.adder.synced.lock().is_empty());
            assert!(
                pinned
                    .seed(&chain, &handoff, |base, c| retained(
                        &replay, initial, base, c
                    ))
                    .await
            );
            until(&context, || *parts.adder.resumed.lock() == vec![1]).await;
            assert_eq!(*parts.adder.synced.lock(), vec![1]);
            assert!(checkpoints.latest().is_none());

            let inputs = [2, 3].map(|index| {
                let input = replay.get(&U64::new(index)).unwrap();
                (input.height.get(), input.amount)
            });
            let mut waiters = report(&mut inbox, &inputs);
            until(&context, || parts.consumer.heights() == vec![2, 3]).await;
            assert_eq!(parts.consumer.totals(), vec![3, 6]);
            for (height, waiter) in (2..=3).zip(&mut waiters) {
                parts.consumer.apply(height);
                until_acknowledged(&context, waiter).await;
            }
            let end = handoff.pending().unwrap();
            assert_eq!(
                end,
                Boundary::End {
                    epoch: OLD,
                    through: FROZEN,
                    proof: candidate.id()
                }
            );
            let handoff = handoff.acknowledge(end).await.unwrap();
            let active = epochs.activate(NEXT, &handoff).unwrap();
            assert_eq!(active.start_index(), FROZEN.get());
            attach(parts.marshal.clone());

            let mut waiters = report(&mut inbox, &[(4, 4), (5, 5)]);
            until(&context, || parts.consumer.heights() == vec![2, 3, 4, 5]).await;
            assert_eq!(parts.consumer.totals(), vec![3, 6, 10, 15]);
            for (height, waiter) in (4..=5).zip(&mut waiters) {
                parts.consumer.apply(height);
                until_acknowledged(&context, waiter).await;
            }
            let proof = certify_tip(
                &mut context,
                &checkpoints,
                &next,
                parts.consumer.block(5).digest(),
            )
            .await;
            let tip = OutputIndex::new(5);
            chain.prune(tip).await.unwrap();
            until(&context, || !parts.marshal.pruned.lock().is_empty()).await;
            assert_eq!(*parts.marshal.pruned.lock(), vec![tip]);
            let bounds = EpochConfig::for_parameters::<PublicKey>(active.parameters());
            let _history = history(&context, bounds)
                .await
                .put_sync(U64::new(NEXT.get()), opening)
                .await
                .unwrap();
            pinned.destroy().await.unwrap();
            (checkpoint_verifier(&next), proof, bounds)
        });

    deterministic::Runner::from(recovery).start(|mut context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _inbox, chain) = parts.init_in(&context, NEXT).await;
        let _executor = executor.start(parts.marshal.clone());
        let history = history(&context, bounds).await;
        let opening = history.get(&U64::new(NEXT.get())).unwrap();
        let mut checkpoints = TestCheckpoints::successor(chain, INTERVAL, opening).unwrap();
        checkpoints
            .restore(&mut context, &verifier, &Sequential)
            .await
            .unwrap();
        let (restored, block) = checkpoints.latest_retained().unwrap();
        assert_eq!(restored.encode(), expected.encode());
        assert_eq!(block.height(), Height::new(5));
        assert_eq!(block.digest(), expected.item.digest);
        assert_eq!(block.inner().total, 15);
        assert_eq!(*parts.adder.resumed.lock(), vec![5]);
        assert!(parts.adder.synced.lock().is_empty());
    });
}

#[test]
fn a_genesis_pin_requires_the_same_local_genesis() {
    deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
        let fixture = committee::Fixture::new();
        let held = |_: &Total, _: &Candidate<Digest>| Some(OutputIndex::new(0));
        let genesis = Adder::default().genesis().await;
        let pinned = pin(&context)
            .await
            .genesis(&fixture.candidate, genesis.clone(), held)
            .await
            .unwrap();
        let (_, selected) = fixture
            .open(|candidate| pinned.holds(candidate, held))
            .unwrap();
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("boundary"),
            PREFIX,
            selected,
            OutputIndex::new(0),
            |_| async { unreachable!() },
        )
        .await
        .unwrap();
        let parts = Parts::default();
        let (executor, _inbox, chain) = parts.init_in(&context, NEXT).await;
        let (_executor, _attach) = executor.start_replay();
        assert!(pinned.seed(&chain, &handoff, held).await);
        let other = Pin::open(context.child("other"), "other".into(), OLD, (), PROOF_LIMIT)
            .await
            .unwrap()
            .genesis(
                &fixture.candidate,
                Total {
                    total: 1,
                    ..genesis
                },
                held,
            )
            .await
            .unwrap();
        assert!(other.get().is_some());
        assert!(!other.seed(&chain, &handoff, held).await);
        assert!(parts.adder.synced.lock().is_empty());
    });
}
