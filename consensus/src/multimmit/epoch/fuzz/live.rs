//! Fuzzes one producer's block carried across epochs through real seals and journals.
//!
//! Until the final epoch, the continuing producer reaches only one other voter, so its block
//! cannot be certified. Each seal carries the original block and the validators' DA choices
//! into the next epoch, and the final epoch certifies the block.
//!
//! Another scenario adopts one member of a payment epoch at a time, while the others are still
//! opening and payments build.

use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::{Profile, Protocol, Role},
        epoch::{
            Candidate, PriorParticipation, SealConfig, SealLimits, Sealed, Selected,
            fixtures::{close, configure, payment_committee, payment_committee_until},
            seal_for,
        },
        fuzz::ByteSchedule,
        machine::ChainState,
        marshal::{
            OutputIndex,
            epochs::Epochs,
            handoff::{Delivery, Handoff},
        },
        mocks::{
            Committee, Fixture, FnDsa, Mock, RecordingReporter,
            cluster::{Cluster, ClusterOptions, LaunchSpec, page_cache},
            keys::digest,
        },
        types::{Activity, Artifact, ChainId, PathLimits, TransactionBlockHeader},
    },
    types::{Height, Participant, View},
};
use commonware_cryptography::{Sha256, Signer as _, ed25519, sha256::Digest as D};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Supervisor as _,
    deterministic::{self, Context},
    utils::reschedule,
};
#[cfg(test)]
use commonware_utils::TestRng;
use commonware_utils::{NZU64, NZUsize, test_rng};
#[cfg(test)]
use rand_core::Rng as _;
use std::{collections::BTreeMap, sync::Arc, task::Poll, time::Duration};

/// Upper bound on each wait for a view, readiness, or finalization.
const TIMEOUT: Duration = Duration::from_secs(12);

/// Chain of the continuing producer.
const CHAIN: ChainId = ChainId::new(0);

/// Committee size of every epoch.
const N: usize = 6;

/// State carried from one fuzzed epoch to the next.
#[derive(Default)]
struct History {
    /// Closing candidates of the previous epoch.
    endings: Vec<Arc<Candidate<D>>>,
    /// Each validator's seal from the last epoch it participated in.
    seals: BTreeMap<ed25519::PublicKey, Sealed<D>>,
    /// Verifiers of every epoch run so far.
    verifiers: Epochs<Sha256>,
    /// The producer's first signed block, carried through every epoch.
    original: Option<TransactionBlockHeader<D>>,
}

/// Builds an epoch committee of the producer and `N - 1` validators sampled from `keys`.
fn roster<S: Fixture>(
    epoch: u64,
    keys: &[ed25519::PrivateKey],
    schedule: &mut ByteSchedule<'_>,
) -> Committee<S> {
    let mut c = Committee::<S>::builder(epoch, N as u32)
        .producers(vec![Participant::new(0)])
        .limits(PathLimits::new(0, 0))
        .build();

    // The producer is stable. Sample the other members without replacement,
    // allowing an absent validator to return at a different committee index.
    let mut pool = keys[1..].to_vec();
    schedule.shuffle(&mut pool);
    pool.truncate(N - 1);
    pool.push(keys[0].clone());
    pool.sort_by_key(|key| key.public_key());
    c.identities = pool.iter().map(|key| key.public_key()).collect();
    c.network_keys = pool;
    let parameters = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<S, D>(NZU64!(10))
        .unwrap();
    let protocol =
        Protocol::from_parameters(Arc::new(parameters), c.config.genesis().clone()).unwrap();
    configure(&mut c, protocol);
    c
}

/// Opens the successor from the previous epoch's candidates and activates it through Marshal.
async fn open<S: Fixture>(
    context: &Context,
    cluster: &mut Cluster<S>,
    c: &mut Committee<S>,
    history: &History,
    schedule: &mut ByteSchedule<'_>,
) {
    // Each member opens with its own candidate order behind a random partition. The partition
    // then heals.
    let prior = PriorParticipation::Explicit(
        c.identities
            .iter()
            .map(|key| history.seals.get(key).map(Sealed::epoch))
            .collect(),
    );
    let mut choices = history.endings.clone();
    let mut reporters = Vec::new();
    let mut members = cluster.all_nodes();
    schedule.shuffle(&mut members);
    let split = 1 + schedule.index() % (N - 1);
    cluster
        .partition(&members[..split], &members[split..])
        .await;
    let template = c.config.clone();
    for i in 0..N {
        schedule.shuffle(&mut choices);
        let opening = template
            .clone()
            .open_successor(&[Some(CHAIN)], prior.clone(), &choices, |_| true)
            .unwrap();
        configure(c, opening);
        cluster.use_committee(c.clone());
        let reporter = RecordingReporter::default();
        cluster
            .launch(LaunchSpec::new(i).reporter(reporter.clone()))
            .await;
        reporters.push(reporter);
    }
    cluster.await_ready(&members).await;
    context
        .sleep(Duration::from_millis(u64::from(schedule.byte())))
        .await;
    cluster.heal().await;
    cluster.wait_view(&members, View::new(4), TIMEOUT).await;

    // Every member must prove finality of the same candidate.
    let mut chosen: Option<Selected<D>> = None;
    for (i, reporter) in reporters.into_iter().enumerate() {
        cluster.crash(i).await;
        let mut proven = false;
        for event in reporter.activities() {
            if let Activity::Proven { proof, .. } = event {
                let selected = Selected::verify::<Sha256, _>(
                    &c.config,
                    &c.verifier,
                    proof.lqc(),
                    &mut test_rng(),
                    &Sequential,
                )
                .unwrap();
                let id = selected.candidate().id();
                assert_eq!(chosen.get_or_insert(selected).candidate().id(), id);
                proven = true;
            }
        }
        assert!(
            proven,
            "member {i} must prove successor finality after healing"
        );
    }

    // Ordinary chains hand off no payment suffix, so Marshal ends the predecessor at output
    // index zero and activates the successor.
    let selected = chosen.unwrap();
    let mut handoff = Handoff::open::<Sha256, _, _>(
        context.child("handoff"),
        "ordinary",
        selected.clone(),
        OutputIndex::zero(),
        |_| async { unreachable!("ordinary chains must not request a payment suffix") },
    )
    .await
    .unwrap();
    let end = Delivery::End {
        epoch: selected.candidate().epoch(),
        through: OutputIndex::zero(),
        proof: selected.candidate().id(),
    };
    assert_eq!(handoff.pending(), Some(end));
    handoff = handoff.acknowledge(end).await.unwrap();
    let active = handoff.activate(c.config.clone()).unwrap();
    configure(c, active);
    cluster.use_committee(c.clone());
}

/// Runs one epoch and, unless it is the last, seals every member for the next.
async fn run_epoch<S: Fixture>(
    context: Context,
    mut c: Committee<S>,
    history: &mut History,
    schedule: &mut ByteSchedule<'_>,
    last: bool,
) {
    // Start the cluster and, after the first epoch, open it from the previous candidates.
    let options = ClusterOptions {
        min_view_duration: Some(Duration::from_millis(120)),
        jitter: Duration::from_millis(u64::from(schedule.byte() % 4)),
        ..ClusterOptions::new(c.config.epoch().get(), N as u32)
    };
    let mut cluster = Cluster::from_committee(&context, options, c.clone()).await;
    let nodes = cluster.all_nodes();
    if !history.endings.is_empty() {
        Box::pin(open(&context, &mut cluster, &mut c, history, schedule)).await;
    }
    history
        .verifiers
        .register(c.config.clone(), c.verifier.clone())
        .unwrap();

    // Until the last epoch, the producer reaches only voter 1, so its block cannot gather a
    // DA certificate.
    if !last {
        for peer in 2..N {
            cluster.set_directed_success_rate(0, peer, 0.0).await;
        }
    }

    // Launch every member. A returning member imports its seal, and one that chose the
    // original block may vote for its carried header but not for a rival.
    let events = RecordingReporter::default();
    for (i, key) in c.identities.iter().enumerate() {
        let mut spec = LaunchSpec::new(i).reporter(events.clone());
        if let Some(seal) = history.seals.get(key) {
            let imported = c.config.clone().import(seal).unwrap();
            if seal.transfer.choices.contains_key(&(CHAIN, Height::new(1))) {
                let profile = Profile::new::<S>(
                    imported,
                    Role::Validator(Participant::from_usize(i)),
                    cluster.tuning(),
                )
                .unwrap();
                let state = ChainState::<S, D>::new(&profile);
                let carried = history
                    .original
                    .as_ref()
                    .unwrap()
                    .carry(c.config.epoch(), CHAIN)
                    .unwrap();
                assert!(state.permits_vote::<Sha256>(&carried));
                let rival = carried
                    .context()
                    .header(digest(b"rival", c.config.epoch().get()));
                assert!(!state.permits_vote::<Sha256>(&rival));
            }
            spec = spec.transfer(seal.clone());
        }
        cluster.launch(spec).await;
    }
    cluster.await_ready(&nodes).await;

    // In the first epoch, produce one block and wait until voter 1 has DA-voted for it, so
    // recovery covers both the producer's envelope and an independent vote.
    if history.original.is_none() {
        cluster.produce_once();
        assert!(
            cluster
                .wait_until(&[1], TIMEOUT, Duration::from_millis(10), |state| {
                    state.chain_progress()[0].da_voted() == Height::new(1)
                })
                .await
        );
        let (ctx, payload) = cluster.app(0).log().lock().builds[0];
        history.original = Some(ctx.header(payload));
    }
    let original = history.original.as_ref().unwrap();

    // Crash at a variable point in data renewal. Recovery must load the
    // imported choices from this partition without a second transfer.
    let restart = schedule.index() % N;
    context
        .sleep(Duration::from_millis(u64::from(schedule.byte() % 90)))
        .await;
    cluster.crash(restart).await;
    cluster
        .launch(LaunchSpec::new(restart).reporter(events.clone()))
        .await;
    cluster.await_ready(&[restart]).await;

    // The last epoch finalizes the carried block. Earlier epochs run past the closing view.
    if last {
        cluster.wait_finalized_all(1, TIMEOUT).await;
    } else {
        cluster.wait_view(&nodes[1..], View::new(15), TIMEOUT).await;
    }
    for &i in &nodes {
        cluster.crash(i).await;
    }

    // Every DA vote a member casts and every certificate carries the original block, and only the
    // last epoch certifies it. Collect the distinct closing L-QCs.
    let mut closings = BTreeMap::new();
    let mut voted = false;
    let mut certified = false;
    for event in events.activities() {
        match event {
            Activity::ProtocolAccepted { artifact, .. } => match artifact.as_ref() {
                Artifact::DaVote(vote) => {
                    assert_eq!(vote.header().original(), *original);
                    voted = true;
                }
                Artifact::DaCertificate(cert) => {
                    assert_eq!(cert.epoch(), c.config.epoch());
                    assert_eq!(cert.header().original(), *original);
                    certified = true;
                }
                _ => {}
            },
            Activity::Proven { proof, .. } if c.codec().closing(proof.lqc().view()) => {
                closings.entry(proof.id()).or_insert(proof);
            }
            _ => {}
        }
    }
    assert!(voted);
    assert_eq!(certified, last);
    if last {
        return;
    }

    // Carry two closing candidates into the next epoch and seal every member.
    history.endings = closings
        .values()
        .take(2)
        .map(|proof| {
            let candidate = Candidate::verify::<Sha256, _>(
                &c.config,
                &c.verifier,
                proof.lqc(),
                &mut test_rng(),
                &Sequential,
            )
            .unwrap()
            .finish()
            .unwrap();
            assert_eq!(candidate.through(), 0);
            candidate
        })
        .collect();
    assert_eq!(history.endings.len(), 2);
    Box::pin(seal_members(&context, &cluster, &c, history, schedule)).await;
}

/// Seals every member after interrupting a first attempt, and checks the restored seals.
async fn seal_members<S: Fixture>(
    context: &Context,
    cluster: &Cluster<S>,
    c: &Committee<S>,
    history: &mut History,
    schedule: &mut ByteSchedule<'_>,
) {
    let original = history.original.as_ref().unwrap();
    for (i, key) in c.identities.iter().enumerate() {
        let prefix = cluster.partition_prefix(i);
        let ending = (schedule.byte() & 1 == 0).then_some(history.endings[0].as_ref());
        let seal = || {
            seal_for::<_, Sha256, S>(
                context.child("seal"),
                SealConfig {
                    prefix: &prefix,
                    protocol: &c.config,
                    scheme: &c.signers[i],
                    tuning: cluster.tuning(),
                    page_cache: page_cache(),
                    max_choices: NZUsize!(8),
                    max_bytes: NZUsize!(65536),
                },
                ending,
                Participant::from_usize(i),
            )
        };

        // Drop a seal at a bounded suspension point and retry from storage.
        let polls = schedule.index() % 32;
        if polls != 0 {
            let mut attempt = Box::pin(seal());
            for _ in 0..polls {
                if let Poll::Ready(result) = futures::poll!(&mut attempt) {
                    result.unwrap();
                    break;
                }
                reschedule().await;
            }
        }

        // The restored seal matches. Voter 1 keeps its DA choice for the original block, and
        // the producer keeps its signed envelope.
        let sealed = seal().await.unwrap();
        let limits = SealLimits::new(NZUsize!(1), NZUsize!(8), NZUsize!(65536));
        let restored = Sealed::load(context.child("load"), &prefix, limits)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sealed, restored);
        if i == 1 {
            assert_eq!(
                restored.transfer.choices.get(&(CHAIN, Height::new(1))),
                Some(&original.digest::<Sha256>())
            );
        }
        if i == 0 {
            let bytes = restored
                .signed_blocks()
                .next()
                .unwrap_or_else(|| {
                    panic!(
                        "producer seal must keep its envelope at epoch {}",
                        c.config.epoch().get()
                    )
                })
                .clone();
            assert_eq!(
                history
                    .verifiers
                    .ordinary(bytes, &mut test_rng(), &Sequential)
                    .unwrap(),
                *original
            );
        }
        history.seals.insert(key.clone(), restored);
    }
}

/// Opens a payment epoch on two rival candidates and then adopts one member at a time.
///
/// Adopted members build and certify payments while the others are still opening, so each kind sees
/// the other's proposals. Every member keeps running, and once all have adopted the chain is
/// finalized and proven.
fn adopt_one_at_a_time(input: &[u8]) {
    let mut schedule = ByteSchedule::cycling(&input[1..]);
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take());
    let config = deterministic::Config::new()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(120)));
    deterministic::Runner::new(config).start(|context| async move {
        let old = payment_committee::<Mock>(8, 1);
        let rivals = [close(&old, 2), close(&old, 3)];
        let mut c = payment_committee_until::<Mock>(9, 1, 1_000);
        c.network_keys.clone_from(&old.network_keys);
        c.identities.clone_from(&old.identities);
        let base = c.config.clone();
        let options = ClusterOptions {
            min_view_duration: Some(Duration::from_millis(40)),
            jitter: Duration::from_millis(u64::from(schedule.byte() % 4)),
            ..ClusterOptions::new(9, N as u32)
        };
        let mut openings = Vec::new();
        for _ in 0..N {
            let mut choices = rivals.clone();
            schedule.shuffle(&mut choices);
            openings.push(
                base.clone()
                    .open_successor(
                        &[Some(CHAIN)],
                        PriorParticipation::ImmediatePredecessor,
                        &choices,
                        |_| true,
                    )
                    .unwrap(),
            );
        }
        configure(&mut c, openings[0].clone());
        let mut cluster = Cluster::from_committee(&context, options, c.clone()).await;
        let events = RecordingReporter::default();
        for (i, opening) in openings.into_iter().enumerate() {
            configure(&mut c, opening);
            cluster.use_committee(c.clone());
            cluster
                .launch(LaunchSpec::new(i).reporter(events.clone()))
                .await;
        }
        let mut members = cluster.all_nodes();
        cluster.await_ready(&members).await;
        cluster.produce_once();

        // Losses let views end in a V-QC on either candidate. After they stop, the first proven
        // leader selects one.
        cluster
            .set_network_conditions(Duration::from_millis(2), Duration::ZERO, 0.6)
            .await;
        cluster
            .wait_view(
                &members,
                View::new(1 + u64::from(schedule.byte() % 8)),
                TIMEOUT,
            )
            .await;
        cluster
            .set_network_conditions(Duration::from_millis(2), Duration::ZERO, 1.0)
            .await;
        assert!(
            cluster
                .wait_until(&members, TIMEOUT, Duration::from_millis(10), |state| {
                    !state.finality_floor().is_zero()
                })
                .await
        );
        let selected = events
            .activities()
            .into_iter()
            .find_map(|event| match event {
                Activity::Proven { proof, .. } => Selected::verify::<Sha256, _>(
                    &c.config,
                    &c.verifier,
                    proof.lqc(),
                    &mut test_rng(),
                    &Sequential,
                )
                .ok(),
                _ => None,
            })
            .expect("a proven successor leader must select a candidate");
        let adopted = c.config.clone().adopt(&selected).unwrap();
        configure(&mut c, adopted);
        cluster.use_committee(c.clone());

        // The producer is among the first members to adopt. Once enough have, they certify its
        // payments and place them in proposals the members still opening vote on. The first one is
        // placed alone, at the height where the losing candidate can hold another block.
        let tip = c.config.genesis().tips()[CHAIN.index()].height().get();
        let quorum = c.codec().da_quorum();
        schedule.shuffle(&mut members);
        let producer = members.iter().position(|&i| i == 0).unwrap();
        members.swap(producer, schedule.index() % quorum);
        for (adopted, &i) in members.iter().enumerate() {
            if adopted == quorum {
                cluster
                    .wait_finalized(&members[..adopted], &[CHAIN.get()], tip + 1, TIMEOUT)
                    .await;
                cluster.produce();
            }
            cluster.observe_finality(&members).await;
            let seal = seal_for::<_, Sha256, _>(
                context.child("seal"),
                SealConfig {
                    prefix: &format!("predecessor_{i}"),
                    protocol: &old.config,
                    scheme: &old.signers[i],
                    tuning: cluster.tuning(),
                    page_cache: page_cache(),
                    max_choices: NZUsize!(8),
                    max_bytes: NZUsize!(65536),
                },
                Some(selected.candidate()),
                Participant::from_usize(i),
            )
            .await
            .unwrap();
            cluster.crash(i).await;
            cluster.launch(LaunchSpec::new(i).transfer(seal)).await;
            cluster.await_ready(&[i]).await;
            context
                .sleep(Duration::from_millis(u64::from(schedule.byte())))
                .await;
        }
        cluster.wait_finalized_all(tip + 8, TIMEOUT).await;
    });
}

/// Runs two to five epochs, each with an FN-DSA parameter set chosen by `input`, or the staggered
/// adoption of one payment epoch.
pub(crate) fn exercise(input: &[u8]) {
    if input.first().is_some_and(|byte| byte & 0x80 != 0) {
        return adopt_one_at_a_time(input);
    }
    let mut schedule = ByteSchedule::cycling(input);
    let seed = u64::from_le_bytes(ByteSchedule::padded(input).take());
    let epochs = 2 + schedule.index() % 4;
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(120))),
    )
    .start(|context| async move {
        let mut history = History::default();
        let mut keys = (0..12)
            .map(ed25519::PrivateKey::from_seed)
            .collect::<Vec<_>>();
        keys.sort_by_key(|key| key.public_key());
        for epoch in 1..=epochs {
            let step = context.child("committee").with_attribute("epoch", epoch);
            let last = epoch == epochs;
            if schedule.byte() & 1 == 0 {
                let c = roster::<FnDsa<FnDsa1024>>(epoch as u64, &keys, &mut schedule);
                Box::pin(run_epoch(step, c, &mut history, &mut schedule, last)).await;
            } else {
                let c = roster::<FnDsa>(epoch as u64, &keys, &mut schedule);
                Box::pin(run_epoch(step, c, &mut history, &mut schedule, last)).await;
            }
        }
    });
}

#[test]
fn live_carry_survives_restarts_and_rotations() {
    for input in [&[][..], &[1, 0, 1, 7, 9, 8], &[3, 1, 8, 0, 2, 4, 5]] {
        exercise(input);
    }
}

#[test]
fn members_adopt_one_at_a_time_while_payments_build() {
    for seed in 0..3 {
        let mut input = [0; 64];
        TestRng::new(seed).fill_bytes(&mut input);
        input[0] |= 0x80;
        exercise(&input);
    }
}
