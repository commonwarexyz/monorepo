mod live;
mod transfer;

use super::*;
use crate::{
    checkpoint::{Authority, Pin, tests::committee},
    executor::driver::Message as Wire,
};
use commonware_codec::Decode as _;
use commonware_consensus::{
    aggregation::scheme::Scheme,
    multimmit::{
        checkpoint,
        config::Protocol,
        epoch::{
            Candidate, Checkpoint, CheckpointConfig as EpochConfig, Error, PriorParticipation,
        },
        faults::N5f1Nullification,
        marshal::{
            epochs::Epochs,
            handoff::{Delivery as Boundary, Handoff},
        },
        mocks::{Committee, Fixture as _, MlDsa},
        scheme::Generic,
        types::TransactionBlockHeader,
    },
};
use commonware_cryptography::{
    Signer as _,
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{sharing::Mode, variant::MinSig},
    },
};
use commonware_cryptography_fn_dsa::{FnDsa512, PrivateKey};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{
    TryCollect as _,
    ordered::{BiMap, Quorum as _, Set},
    sequence::U64,
    test_rng,
};

const OLD: Epoch = Epoch::new(7);
const NEXT: Epoch = Epoch::new(8);
const FROZEN: OutputIndex = OutputIndex::new(3);
const THROUGH: OutputIndex = OutputIndex::new(4);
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

/// Returns Ed25519 checkpoint schemes for the committee's network identities.
fn signers(committee: &Committee<MlDsa>) -> Fixture<TestScheme> {
    let names = Set::try_from(committee.identities.clone()).unwrap();
    Fixture {
        participants: committee.identities.clone(),
        private_keys: committee.network_keys.clone(),
        schemes: committee
            .network_keys
            .iter()
            .map(|key| TestScheme::signer(NAMESPACE, names.clone().into(), key.clone()).unwrap())
            .collect(),
        verifier: TestScheme::verifier(NAMESPACE, names.into()),
    }
}

fn old_authority<V>(verifier: V) -> Authority<V> {
    Authority {
        epoch: OLD,
        heights: BASE..=BASE,
        interval: INTERVAL,
        verifier,
    }
}

fn certify<S: Scheme<Digest>>(fixture: &Fixture<S>, item: Item<Digest>) -> Certificate<S, Digest> {
    let quorum = fixture.verifier.participants().quorum::<S::Faults>() as usize;
    let votes = fixture.schemes[..quorum]
        .iter()
        .map(|scheme| Ack::sign(scheme, item.clone()).unwrap())
        .collect::<Vec<_>>();
    Certificate::from_acks(&fixture.verifier, non_empty![@&votes], &Sequential).unwrap()
}

fn retained(
    replay: &Replay,
    old: &Protocol<Digest>,
    base: &Total,
    candidate: &Candidate<Digest>,
) -> Option<OutputIndex> {
    let mut tip = old.genesis().tips()[0];
    let first = Input {
        height: BASE,
        amount: 1,
    };
    if base.height != BASE
        || base.input != Some(first.digest())
        || candidate.through() != THROUGH.get()
        || candidate.tail_len() != 1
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
    let payment = replay.get(&U64::new(THROUGH.get()))?;
    if payment.height.get() != THROUGH.get() || candidate.frozen()[0] != tip {
        return None;
    }
    let digest = Sha256::hash(&[&payment.amount.to_be_bytes()]);
    committee::payment(candidate, old.genesis().lqc(), digest)?;
    Some(OutputIndex::new(BASE.get()))
}

async fn certify_tip<S: Scheme<Digest, Name = PublicKey>>(
    context: &mut deterministic::Context,
    checkpoints: &Checkpoints<S, Total>,
    next: &Fixture<S>,
    digest: Digest,
) -> Certificate<S, Digest> {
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
            max_size: 4096,
            max_peers_per_set: NZUsize!(next.participants.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        next.participants.clone(),
    )
    .await;
    network.start();
    let local = next.participants[0].clone();
    let control = oracle.control(local.clone());
    let channel = control.register(CHANNEL, QUOTA).await.unwrap();
    let scheme = next.schemes[0].clone();
    let quorum = scheme.participants().quorum::<S::Faults>() as usize;
    let mut channels = Vec::new();
    for peer in &next.participants[1..quorum] {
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
        if let Wire::<S, Digest>::Ack(ack) = Wire::decode_cfg(message, &codec).unwrap() {
            assert_eq!(ack.item, item);
            assert!(ack.verify(context, &scheme, &Sequential));
            break;
        }
    }
    // Supply exactly the remaining votes. No peer sends a certificate that could advance the window.
    for (index, (sender, _)) in channels.iter_mut().enumerate() {
        let ack = Ack::sign(&next.schemes[index + 1], item.clone()).unwrap();
        let message = Wire::<S, Digest>::Ack(ack).encode();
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
    assert!(proof.verify(context, &next.verifier, &Sequential));
    driver.abort();
    let _ = driver.await;
    proof
}

// Only public predecessor configuration survives the transfer.
#[derive(Clone)]
struct Trusted {
    old: Protocol<Digest>,
    verifier: Generic<MlDsa>,
    next: Committee<MlDsa>,
}

struct Run<A> {
    epochs: Epochs<Sha256>,
    handoff: Handoff<deterministic::Context, Digest>,
    pinned: Pinned,
    replay: Replay,
    parts: Parts,
    inbox: TestInbox,
    chain: TestMailbox,
    _executor: Handle<Result<(), Halt>>,
    attach: A,
}

impl Trusted {
    async fn reopen(
        &self,
        context: &deterministic::Context,
    ) -> Run<impl FnOnce(live::LiveLedger) + use<>> {
        let pinned = pin(context).await;
        let replay = replay(context).await;
        let (closing, witness) =
            Handoff::<_, Digest>::proofs(context.child("proofs"), PREFIX, OLD, PROOF_LIMIT)
                .await
                .unwrap()
                .unwrap();
        let mut epochs = Epochs::<Sha256>::default();
        epochs
            .register(self.old.clone(), self.verifier.clone())
            .unwrap();
        let candidate = epochs
            .close(closing, &mut test_rng(), &Sequential)
            .unwrap()
            .finish()
            .unwrap();
        let held = |base: &Total, c: &Candidate<Digest>| retained(&replay, &self.old, base, c);
        let opening = self
            .next
            .config
            .clone()
            .open_successor(
                &vec![None; self.next.codec().chains()],
                PriorParticipation::fresh(self.next.identities.len()),
                std::slice::from_ref(&candidate),
                |c| pinned.holds(c, held),
            )
            .unwrap();
        let (_, verifier) = MlDsa::committee(
            &mut commonware_utils::TestRng::new(opening.genesis().epoch().get()),
            opening.parameters(),
            &self.next.network_keys,
        );
        epochs.register::<MlDsa>(opening, verifier).unwrap();
        let selected = epochs
            .select(witness, &mut test_rng(), &Sequential)
            .unwrap();
        assert_eq!(selected.candidate().id(), candidate.id());
        let handoff = Handoff::open::<Sha256, _, _>(
            context.child("boundary"),
            PREFIX,
            selected,
            FROZEN,
            |_| async { panic!("the predecessor is offline") },
        )
        .await
        .unwrap();
        let payment = replay.get(&U64::new(THROUGH.get())).unwrap();
        let digest = Sha256::hash(&[&payment.amount.to_be_bytes()]);
        let block = committee::payment(&candidate, self.old.genesis().lqc(), digest).unwrap();
        assert_eq!(
            handoff.pending(),
            Some(Boundary::Payment {
                index: THROUGH,
                block
            })
        );

        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, inbox, chain) = parts.init_in::<live::LiveLedger>(context, NEXT).await;
        let (handle, attach) = executor.start_replay();
        assert!(!pinned.seed(&chain, &handoff, |_, _| Some(FROZEN)).await);
        assert!(parts.adder.synced.lock().is_empty());
        assert!(pinned.seed(&chain, &handoff, held).await);
        Run {
            epochs,
            handoff,
            pinned,
            replay,
            parts,
            inbox,
            chain,
            _executor: handle,
            attach,
        }
    }
}

impl<A> Run<A> {
    async fn replay(&mut self, context: &deterministic::Context, applied: u64, through: u64) {
        let adder = &self.parts.adder;
        until(context, || *adder.resumed.lock() == vec![applied]).await;
        assert!(adder.synced.lock().is_empty());
        let consumer = &self.parts.consumer;
        // Resend the full retained prefix. Only unapplied inputs reach the consumer.
        for index in 2..=through {
            let input = self.replay.get(&U64::new(index)).unwrap();
            let mut waiters = report(&mut self.inbox, &[(index, input.amount)]);
            if index > applied {
                until(context, || consumer.heights().last() == Some(&index)).await;
                assert_eq!(consumer.block(index).inner().total, index * (index + 1) / 2);
                consumer.apply(index);
            }
            until_acknowledged(context, &mut waiters[0]).await;
        }
        assert_eq!(
            consumer.heights(),
            (applied + 1..=through).collect::<Vec<_>>()
        );
    }
}

/// Each committee signs checkpoints with its own scheme. The predecessor's certificate pins the
/// base and the successor's certificate survives a restart.
fn rotates<O: Scheme<Digest, Name = PublicKey>, N: Scheme<Digest, Name = PublicKey>>(
    schemes: impl FnOnce(&committee::Fixture) -> (Fixture<O>, Fixture<N>),
) {
    let runner = deterministic::Runner::new(
        deterministic::Config::default().with_timeout(Some(Duration::from_secs(5))),
    );
    let ((trusted, successor), recovery) = runner.start_and_recover(|mut context| async move {
        let mut fixture = committee::Fixture::with_payment();
        let (predecessor, successor) = schemes(&fixture);
        assert!(
            predecessor
                .verifier
                .participants()
                .iter()
                .eq(&fixture.old.identities)
        );
        assert!(
            successor
                .verifier
                .participants()
                .iter()
                .eq(&fixture.next.identities)
        );
        let genesis = Digested::compute(Adder::default().genesis().await, &Sequential).await;
        let base = child(&genesis, 1);
        let item = Item {
            epoch: OLD,
            height: Height::zero(),
            digest: base.digest(),
        };
        let proof = certify(&predecessor, item);
        let authority = old_authority(predecessor.verifier.clone());
        let offer = (base.inner().clone(), proof.encode());
        let inputs = (2..=THROUGH.get())
            .map(|amount| Input {
                height: Height::new(amount),
                amount,
            })
            .collect();
        let (offer, closing, mut inputs) = transfer::acquire(
            &mut context,
            &fixture.old,
            &fixture.next,
            offer,
            fixture.candidate.proof().clone(),
            inputs,
        )
        .await;
        // Use only the received proof and the predecessor's public configuration.
        fixture.candidate = fixture
            .registry()
            .close(closing, &mut context, &Sequential)
            .unwrap()
            .finish()
            .unwrap();
        let candidate = &fixture.candidate;
        let old = &fixture.old.config;
        let payment = inputs.pop().unwrap();
        let mut replay = replay(&context).await;
        for input in inputs {
            replay = replay
                .put_sync(U64::new(input.height.get()), input)
                .await
                .unwrap();
        }
        let pinned = pin(&context).await;
        let pinned = pinned
            .certified(
                candidate,
                offer.clone(),
                |base, c| retained(&replay, old, base, c),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(pinned.get().is_none());
        assert!(matches!(
            fixture.open(|c| pinned.holds(c, |base, c| { retained(&replay, old, base, c) })),
            Err(Error::Missing)
        ));

        let replay = replay
            .put_sync(U64::new(THROUGH.get()), payment)
            .await
            .unwrap();
        // The successor's verifier cannot authenticate the predecessor's proof.
        let pinned = pinned
            .certified(
                candidate,
                offer.clone(),
                |base, c| retained(&replay, old, base, c),
                &old_authority(successor.verifier.clone()),
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(pinned.get().is_none());
        let pinned = pinned
            .certified(
                candidate,
                offer,
                |base, c| retained(&replay, old, base, c),
                &authority,
                &mut context,
                &Sequential,
            )
            .await
            .unwrap();
        let (_, selected) = fixture
            .open(|c| pinned.holds(c, |base, c| retained(&replay, old, base, c)))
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
            Some(Boundary::Payment { index: THROUGH, .. })
        ));
        // The selected opening and retained base are valid only for the next executor.
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _inbox, chain) = parts.init_in::<Marshal>(&context, OLD).await;
        let (_executor, _attach) = executor.start_replay();
        assert!(
            TestCheckpoints::successor(chain.clone(), INTERVAL, handoff.selected().checkpoint())
                .is_none()
        );
        assert!(
            !pinned
                .seed(&chain, &handoff, |base, c| retained(&replay, old, base, c))
                .await
        );
        assert_eq!(chain.join_progress().await, Some(JoinProgress::Waiting));

        let trusted = Trusted {
            old: fixture.old.config,
            verifier: fixture.old.verifier,
            next: fixture.next,
        };
        (trusted, successor)
    });

    // Crash after the seed is durable, before delivering any replay inputs.
    let restart = trusted.clone();
    let (_, recovery) =
        deterministic::Runner::from(recovery).start_and_recover(|context| async move {
            let run = restart.reopen(&context).await;
            until(&context, || *run.parts.adder.resumed.lock() == vec![1]).await;
            assert_eq!(*run.parts.adder.synced.lock(), vec![1]);
            assert!(run.parts.consumer.heights().is_empty());
        });

    // Crash once inside the frozen prefix and once after applying the payment
    // but before recording its handoff acknowledgement.
    let mut recovery = recovery;
    for (applied, stop) in [(1, 2), (2, 4)] {
        let restart = trusted.clone();
        let (_, recovered) =
            deterministic::Runner::from(recovery).start_and_recover(|context| async move {
                let mut run = restart.reopen(&context).await;
                run.replay(&context, applied, stop).await;
                assert!(matches!(
                    run.handoff.pending(),
                    Some(Boundary::Payment { index: THROUGH, .. })
                ));
                assert!(matches!(
                    run.epochs.activate(NEXT, &run.handoff),
                    Err(Error::Missing)
                ));
            });
        recovery = recovered;
    }

    let ((verifier, expected, bounds), recovery) = deterministic::Runner::from(recovery)
        .start_and_recover(|mut context| async move {
            let mut run = trusted.reopen(&context).await;
            run.replay(&context, 4, 4).await;
            let Run {
                mut epochs,
                handoff,
                pinned,
                parts,
                inbox,
                chain,
                attach,
                ..
            } = run;
            let opening = handoff.selected().checkpoint().clone();
            let aligned =
                Checkpoints::<N, Total>::successor(chain.clone(), NZU64!(5), &opening).unwrap();
            assert_eq!(aligned.first(), Height::new(1));
            assert_eq!(aligned.height(Height::new(1)), Some(Height::new(9)));
            let checkpoints =
                Checkpoints::<N, Total>::successor(chain.clone(), INTERVAL, &opening).unwrap();
            assert_eq!(checkpoints.first(), Height::new(2));
            assert!(checkpoints.latest().is_none());
            let payment = handoff.pending().unwrap();
            let handoff = handoff.acknowledge(payment).await.unwrap();
            let end = handoff.pending().unwrap();
            assert_eq!(
                end,
                Boundary::End {
                    epoch: OLD,
                    through: THROUGH,
                    proof: handoff.selected().candidate().id()
                }
            );
            let handoff = handoff.acknowledge(end).await.unwrap();
            let active = epochs.activate(NEXT, &handoff).unwrap();
            assert_eq!(active.start_index(), THROUGH.get());
            let next = &trusted.next;
            let ledger =
                live::start(&context, next, &active, handoff.selected().witness(), inbox).await;
            attach(ledger.clone());
            until(&context, || parts.consumer.heights() == vec![5]).await;
            assert_eq!(parts.consumer.totals(), vec![15]);
            parts.consumer.apply(5);
            ledger.wait_acknowledged(OutputIndex::new(5)).await;
            let proof = certify_tip(
                &mut context,
                &checkpoints,
                &successor,
                parts.consumer.block(5).digest(),
            )
            .await;
            let tip = OutputIndex::new(5);
            let floor = ledger.wait_floor(&context, tip).await;
            chain.prune(tip).await.unwrap();
            ledger.wait_pruned(floor).await;
            let bounds = EpochConfig::for_parameters::<PublicKey>(active.parameters());
            let _history = history(&context, bounds)
                .await
                .put_sync(U64::new(NEXT.get()), opening)
                .await
                .unwrap();
            pinned.destroy().await.unwrap();
            (successor.verifier, proof, bounds)
        });

    deterministic::Runner::from(recovery).start(|mut context| async move {
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _inbox, chain) = parts.init_in::<Marshal>(&context, NEXT).await;
        let _executor = executor.start(parts.marshal.clone());
        let history = history(&context, bounds).await;
        let opening = history.get(&U64::new(NEXT.get())).unwrap();
        let mut checkpoints = Checkpoints::<N, Total>::successor(chain, INTERVAL, opening).unwrap();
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
#[should_panic(expected = "stored checkpoint does not certify the retained block")]
fn restore_rejects_a_successor_signature_at_a_predecessor_position() {
    deterministic::Runner::timed(Duration::from_secs(5)).start(|mut context| async move {
        let (next, selected) = committee::Fixture::with_payment().open(|_| true).unwrap();
        let parts = Parts {
            checkpoint: true,
            ..Parts::default()
        };
        let (executor, _inbox, chain) = parts.init_in::<Marshal>(&context, NEXT).await;
        let _executor = executor.start(parts.marshal.clone());
        let mut checkpoints =
            TestCheckpoints::successor(chain.clone(), INTERVAL, selected.checkpoint()).unwrap();
        assert_eq!(checkpoints.first(), Height::new(2));

        let base = certified(3, 2, 100);
        let item = Item {
            epoch: NEXT,
            height: Height::new(1),
            digest: base.digest(),
        };
        let schemes = signers(&next);
        let proof = certify(&schemes, item);
        assert!(proof.verify(&mut context, &schemes.verifier, &Sequential));
        assert!(chain.sync_to_with_proof(base, proof.encode()).await);
        checkpoints
            .restore(&mut context, &schemes.verifier, &Sequential)
            .await
            .unwrap();
    });
}

#[test]
fn disjoint_successor_replays_the_frozen_prefix_and_restores_its_checkpoint() {
    rotates(|fixture| (signers(&fixture.old), signers(&fixture.next)));
}

#[test]
fn post_quantum_successor_pins_a_threshold_bls_checkpoint_and_restores_its_own() {
    rotates(|fixture| {
        let old = &fixture.old;
        let names = Set::try_from(old.identities.clone()).unwrap();
        let (output, shares) =
            deal::<MinSig, _, N5f1Nullification>(test_rng(), Mode::NonZeroCounter, names.clone())
                .unwrap();
        let public = output.public();
        let predecessor = Fixture {
            participants: old.identities.clone(),
            private_keys: old.network_keys.clone(),
            schemes: shares
                .into_iter()
                .map(|(_, share)| {
                    checkpoint::Scheme::signer(NAMESPACE, names.clone(), public.clone(), share)
                        .unwrap()
                })
                .collect(),
            verifier: checkpoint::Scheme::verifier(NAMESPACE, names, public.clone()),
        };

        let next = &fixture.next;
        let keys = (0..next.identities.len() as u64)
            .map(PrivateKey::<FnDsa512>::from_seed)
            .collect::<Vec<_>>();
        let roster = |keys: &[PrivateKey<FnDsa512>]| -> BiMap<_, _> {
            next.identities
                .iter()
                .cloned()
                .zip(keys.iter().map(|key| key.public_key()))
                .try_collect()
                .unwrap()
        };
        let mapping = roster(&keys);
        let successor = Fixture {
            participants: next.identities.clone(),
            private_keys: next.network_keys.clone(),
            schemes: keys
                .iter()
                .map(|key| {
                    checkpoint::fn_dsa::Scheme::signer(NAMESPACE, mapping.clone(), key.clone())
                        .unwrap()
                })
                .collect(),
            verifier: checkpoint::fn_dsa::Scheme::verifier(NAMESPACE, mapping),
        };

        let item = Item {
            epoch: NEXT,
            height: Height::new(2),
            digest: Digest::EMPTY,
        };
        let vote = Ack::sign(&successor.schemes[0], item).unwrap();
        let mut rng = test_rng();
        assert!(vote.verify(&mut rng, &successor.verifier, &Sequential));
        let mut swapped = keys;
        swapped.swap(0, 1);
        let wrong = checkpoint::fn_dsa::Scheme::verifier(NAMESPACE, roster(&swapped));
        assert!(!vote.verify(&mut rng, &wrong, &Sequential));
        (predecessor, successor)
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
        let (executor, _inbox, chain) = parts.init_in::<Marshal>(&context, NEXT).await;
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
