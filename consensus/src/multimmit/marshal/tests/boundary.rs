//! Validators that missed epoch decisions acquire them from archival peers and recover the old
//! segments.

use super::{
    delivery::{body, built},
    harness::*,
};
use crate::{
    Epochable as _, Reporter as _, Viewable as _,
    multimmit::{
        config::Tuning,
        epoch::{
            Candidate, PriorParticipation, SealConfig, Selected, seal_for,
            tests::{configure, payment_committee},
        },
        marshal::{
            OutputIndex,
            boundary::{Archive, Client, Request},
            epochs::Epochs,
            handoff::{
                Delivery, Handoff,
                tests::{build_selected, make_quorum},
            },
        },
        mocks::{
            Committee, Fixture, FnDsa, MlDsa, RecordingReporter,
            cluster::{
                BOUNDED_QUOTA, Cluster, ClusterOptions, LaunchSpec, link_all, page_cache,
                start_network,
            },
        },
        types::{Activity, ClosingReport, Context as BlockContext, PaymentReport, ReportBase},
    },
    types::{Epoch, Height, Participant, View},
};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::{Digestible as _, Sha256, Signer as _, ed25519};
use commonware_cryptography_fn_dsa::FnDsa1024;
use commonware_p2p::simulated::{Link, Oracle};
use commonware_parallel::Sequential;
use commonware_resolver::p2p::{self, Producer};
use commonware_runtime::{Clock as _, Runner as _, Supervisor as _, deterministic::Context};
use commonware_utils::{
    NZDuration, NZUsize, channel::oneshot, probability, sequence::U64, sync::Mutex, test_rng,
};
use std::{sync::Arc, time::Duration};

mod bootstrap;

/// Longest wait for a cluster to reach a milestone.
const TIMEOUT: Duration = Duration::from_secs(15);

/// The epoch 8 validator that misses the following decisions.
const OFFLINE: usize = 5;

/// Returns the single-chain payment committee of `epoch`, with identities distinct from every
/// other epoch's.
fn roster<N: Fixture>(epoch: u64) -> Committee<N> {
    let mut c = payment_committee::<N>(epoch, 1);

    // Draw keys from a seed spaced by epoch, since adjacent fixture seeds produce overlapping
    // identities.
    let keys = Committee::<N>::builder(epoch * 32, PARTICIPANTS).build();
    c.network_keys = keys.network_keys;
    c.identities = keys.identities;
    let protocol = c.config.clone();
    configure(&mut c, protocol);
    c
}

/// Marks only `returning` as a participant of epoch 8.
fn prior<N: Fixture>(c: &Committee<N>, returning: &ed25519::PublicKey) -> PriorParticipation {
    PriorParticipation::Explicit(
        c.identities
            .iter()
            .map(|id| (id == returning).then_some(Epoch::new(8)))
            .collect(),
    )
}

async fn cluster<N: Fixture>(context: &Context, c: &Committee<N>) -> Cluster<N> {
    Cluster::from_committee(
        context,
        ClusterOptions {
            min_view_duration: Some(Duration::from_millis(160)),
            ..ClusterOptions::new(c.config.epoch().get(), PARTICIPANTS)
        },
        c.clone(),
    )
    .await
}

async fn stop<N: Fixture>(cluster: &mut Cluster<N>, nodes: &[usize]) {
    for &i in nodes {
        cluster.crash(i).await;
    }
}

/// Runs the old committee to its close and lets the successor select the ending by voting. The
/// decision is published to `archive`, and the returning validator receives no proof. Returns
/// the old segment, the activated successor and the handoff items.
async fn advance<C: Fixture, N: Fixture>(
    context: Context,
    archive: &Archive,
    old: Committee<C>,
    mut next: Committee<N>,
    returning: &ed25519::PublicKey,
) -> (Harness<C>, Committee<N>, Vec<Delivery<D>>) {
    assert!(
        old.identities
            .iter()
            .all(|id| !next.identities.contains(id))
    );

    // Run one old-segment marshal beside the live old committee.
    let mut segment = Harness::with_script(
        context.child("segments"),
        Script::from_committee(old.clone()),
        2,
    )
    .await;
    segment.start(0).await;
    let mut mailbox = segment.mailbox(0);
    let active_context = context.child("active");
    let mut active = cluster(&active_context, &old).await;
    let reporter = RecordingReporter::default();
    active
        .launch(LaunchSpec::new(0).reporter(reporter.clone()))
        .await;
    for i in 1..6 {
        active.start_one(i).await;
    }
    let mut live = active.all_nodes();
    active.await_ready(&live).await;
    if old.config.epoch() == Epoch::new(8) {
        active.crash(OFFLINE).await;
        live.pop();
    }

    // Produce one block and run to view 8, feeding every activity to the segment and keeping
    // each closing candidate.
    active.app(0).log().lock().body = Some(|ctx| body(ctx).digest());
    active.app(0).permit_builds(1);
    active.wait_produced(&[0], 1, TIMEOUT).await;
    mailbox.put_block(built(&active, 0, 0)).await.unwrap();
    active.wait_view(&[0], View::new(8), TIMEOUT).await;
    let mut closings = Vec::new();
    for activity in reporter.activities() {
        if let Activity::Proven { proof, .. } = &activity
            && old.codec().closing(proof.lqc().view())
        {
            closings.push(
                Candidate::verify::<Sha256, _>(
                    &old.config,
                    &old.verifier,
                    proof.lqc(),
                    &mut test_rng(),
                    &Sequential,
                )
                .unwrap()
                .finish()
                .unwrap(),
            );
        }
        assert!(mailbox.report(activity).accepted());
    }

    // The last closing proof is the candidate. Wait until the segment acknowledges its frozen
    // record.
    let candidate = closings.pop().unwrap();
    assert_eq!(candidate.through(), old.config.start_index() + 1);
    let through = OutputIndex::new(candidate.through() - candidate.tail_len());
    segment
        .wait_progress(0, |p| {
            p.closed_history == Some(candidate.history()) && p.acknowledged == through
        })
        .await;

    // Every successor voter except the returning validator selects the ending.
    let opening = next
        .config
        .clone()
        .open_successor(
            &[None],
            prior(&next, returning),
            std::slice::from_ref(&candidate),
            |_| true,
        )
        .unwrap();
    configure(&mut next, opening.clone());
    let opening_context = context.child("opening");
    let mut incoming = cluster(&opening_context, &next).await;
    let voters = incoming
        .all_nodes()
        .into_iter()
        .filter(|&i| next.identities[i] != *returning)
        .collect::<Vec<_>>();
    let observer = voters[0];
    let reports = RecordingReporter::default();
    for &i in &voters {
        incoming
            .launch(LaunchSpec::new(i).reporter(reports.clone()))
            .await;
    }
    incoming.await_ready(&voters).await;
    incoming.wait_view(&[observer], View::new(3), TIMEOUT).await;
    let witness = reports
        .activities()
        .into_iter()
        .find_map(|event| match event {
            Activity::Proven { proof, .. } => Some(proof.lqc().clone()),
            _ => None,
        })
        .expect("successor must finalize an opening leader");
    let selected = Selected::verify::<Sha256, _>(
        &opening,
        &next.verifier,
        &witness,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();

    // Neither another closing proof nor a forged witness verifies as the selected pair.
    let request = Request::<Sha256, _, _>::new(&old.config, &old.verifier, &next.verifier).unwrap();
    let other = closings
        .into_iter()
        .find(|c| c.id() != candidate.id())
        .unwrap();
    assert!(
        request
            .verify(
                other.proof().clone(),
                witness.encode(),
                &mut test_rng(),
                &Sequential
            )
            .is_err()
    );
    let mut forged = witness.encode().to_vec();
    *forged.last_mut().unwrap() ^= 1;
    assert!(
        request
            .verify(
                candidate.proof().clone(),
                forged.into(),
                &mut test_rng(),
                &Sequential
            )
            .is_err()
    );

    // Deliver and publish the handoff, then stop both committees.
    let mut link = Handoff::open::<Sha256, _, _>(
        context.child("handoff"),
        "online",
        selected,
        through,
        |_| async { unreachable!() },
    )
    .await
    .unwrap();
    let mut items = Vec::new();
    while let Some(item) = link.pending() {
        items.push(item);
        link = link.acknowledge(item).await.unwrap();
    }
    assert!(archive.publish(&link));
    configure(&mut next, link.activate(opening).unwrap());
    stop(&mut active, &live).await;
    stop(&mut incoming, &voters).await;
    (segment, next, items)
}

/// Serves the archive only on the second consecutive request for a key, so a client must
/// reassert its demand. A corrupt peer answers every request with garbage.
#[derive(Clone)]
struct ArchivePeer {
    corrupt: bool,
    archive: Archive,
    last: Arc<Mutex<Option<U64>>>,
}

impl Producer for ArchivePeer {
    type Key = U64;

    fn produce(&mut self, key: U64) -> oneshot::Receiver<Bytes> {
        if self.corrupt {
            let (tx, rx) = oneshot::channel();
            tx.send(Bytes::from_static(&[1, 1, 1, 1])).unwrap();
            return rx;
        }
        let mut last = self.last.lock();
        if last.as_ref() != Some(&key) {
            *last = Some(key);
            return oneshot::channel().1;
        }
        self.archive.produce(key)
    }
}

type Endpoint = (Client, p2p::Mailbox<U64, ed25519::PublicKey>);

/// Connects three boundary resolvers. Peer 0 serves `archive`, peer 1 corrupts every response,
/// and peer 2 holds an empty archive.
async fn network(
    context: Context,
    archive: Archive,
) -> ([Endpoint; 3], Oracle<ed25519::PublicKey, Context>) {
    let peers = roster::<S>(90).identities[..3].to_vec();
    let oracle = start_network(&context, peers.clone(), 4 * 1024 * 1024).await;
    link_all(&oracle, &peers).await;
    let mut endpoints = Vec::new();
    for (i, peer) in peers.into_iter().enumerate() {
        let control = oracle.control(peer.clone());
        let channel = control.register(0, BOUNDED_QUOTA).await.unwrap();
        let (client, consumer) = Client::new();
        let (engine, resolver) = p2p::Engine::new(
            context.child("resolver").with_attribute("node", i),
            p2p::Config {
                peer_provider: oracle.manager(),
                blocker: control,
                consumer,
                producer: ArchivePeer {
                    corrupt: i == 1,
                    archive: if i == 0 {
                        archive.clone()
                    } else {
                        Archive::new(NZUsize!(1))
                    },
                    last: Arc::default(),
                },
                mailbox_size: NZUsize!(16),
                me: Some(peer),
                fetch_timeout: NZDuration!(Duration::from_millis(100)),
                fetch_retry_delay: Duration::from_millis(50),
                priority_requests: false,
                priority_responses: false,
            },
        );
        engine.start(channel);
        endpoints.push((client, resolver));
    }
    (endpoints.try_into().ok().unwrap(), oracle)
}

/// Acquires and opens the boundary link from the last adopted protocol, the next public roster
/// and durable state alone. No selection is an input.
async fn open_link<C: Fixture, N: Fixture>(
    mut context: Context,
    (client, resolver): &mut Endpoint,
    mailbox: &mut TestMailbox<C>,
    old: &Committee<C>,
    next: &Committee<N>,
    participation: PriorParticipation,
) -> (Epochs<Sha256>, Handoff<Context, D>) {
    let request = Request::<Sha256, _, _>::new(&old.config, &old.verifier, &next.verifier).unwrap();
    assert_eq!(request.sources(), &[None]);
    let boundary = client
        .acquire(&mut context, "returning", resolver, &request, &Sequential)
        .await
        .unwrap();
    let (candidate, witness) = boundary.recover(mailbox).await.unwrap();
    let opening = next
        .config
        .clone()
        .open_successor(request.sources(), participation, &[candidate], |_| true)
        .unwrap();
    let mut verifier = next.clone();
    configure(&mut verifier, opening.clone());
    let mut index = Epochs::<Sha256>::default();
    index.register(opening, verifier.verifier).unwrap();
    let selected = index.select(witness, &mut test_rng(), &Sequential).unwrap();
    let through = mailbox.progress().await.unwrap().acknowledged;
    let link = Handoff::open::<Sha256, _, _>(
        context.child("link"),
        "returning",
        selected,
        through,
        |reference| {
            let mailbox = mailbox.clone();
            async move {
                let block = mailbox.get_block(reference).await.unwrap().unwrap();
                Ok(block.header().clone())
            }
        },
    )
    .await
    .unwrap();
    (index, link)
}

/// Brings node 1 of `segment` back over a lossy link and acquires the link. After the archive
/// retires the link, it restarts and completes the handoff from local state alone.
async fn replay<C: Fixture, N: Fixture>(
    context: Context,
    endpoint: &mut Endpoint,
    archive: &Archive,
    segment: &mut Harness<C>,
    old: Committee<C>,
    mut next: Committee<N>,
    returning: &ed25519::PublicKey,
) -> (Committee<N>, Arc<Candidate<D>>, Vec<Delivery<D>>) {
    // Restart the lagging node over a lossy link and acquire the link.
    segment.script.committee = old.clone();
    segment
        .oracle
        .remove_link(segment.identity(0), segment.identity(1))
        .await
        .unwrap();
    segment
        .oracle
        .add_link(
            segment.identity(0),
            segment.identity(1),
            Link {
                latency: Duration::from_millis(3),
                jitter: Duration::from_millis(1),
                success_rate: probability!(0.65),
            },
        )
        .await
        .unwrap();
    segment.start(1).await;
    {
        let (_, link) = open_link(
            context.child("pull"),
            endpoint,
            &mut segment.mailbox(1),
            &old,
            &next,
            prior(&next, returning),
        )
        .await;
        assert!(link.pending().is_some());
    }
    segment.crash(1).await;

    // No peer serves this link after retirement. Start again with no candidate or witness in
    // memory, using only the local decision and the old segment.
    assert!(archive.retire(old.config.epoch()));
    segment.start(1).await;
    let (mut index, mut link) = open_link(
        context.child("restart"),
        endpoint,
        &mut segment.mailbox(1),
        &old,
        &next,
        prior(&next, returning),
    )
    .await;

    // Deliver every handoff item, each payment held by the old segment. The lagging node then
    // matches the online one.
    let candidate = link.selected().candidate().clone();
    let mut items = Vec::new();
    while let Some(item) = link.pending() {
        if let Delivery::Payment { block, .. } = item {
            assert!(segment.mailbox(1).get_block(block).await.unwrap().is_some());
        }
        items.push(item);
        link = link.acknowledge(item).await.unwrap();
    }
    let active = index.activate(next.config.epoch(), &link).unwrap();
    configure(&mut next, active);
    assert_eq!(
        stream(&segment.applications[1].delivered()),
        stream(&segment.applications[0].delivered())
    );
    assert_eq!(
        segment.applications[1].boundaries(),
        segment.applications[0].boundaries()
    );
    segment.crash(1).await;
    (next, candidate, items)
}

#[test]
fn offline_validator_catches_up_across_fn_dsa_parameter_changes() {
    catch_up::<FnDsa<FnDsa1024>>();
}

#[test]
fn offline_validator_catches_up_across_fn_dsa_and_ml_dsa() {
    catch_up::<MlDsa>();
}

fn catch_up<Alternate: Fixture>() {
    runner(800).start(|context| async move {
        let old = roster::<S>(8);
        let returning = old.identities[OFFLINE].clone();

        // The last roster gives the returning validator's network key a slot under the alternate
        // suite.
        let mut last = roster::<Alternate>(11);
        last.network_keys[0] = old.network_keys[OFFLINE].clone();
        last.network_keys.sort_by_key(|k| k.public_key());
        last.identities = last.network_keys.iter().map(|k| k.public_key()).collect();
        let template = last.config.clone();
        configure(&mut last, template);

        // Three decisions pass while the validator is offline.
        let archive = Archive::new(NZUsize!(3));
        let (mut e8, online9, first) = Box::pin(advance(
            context.child("eight"),
            &archive,
            old.clone(),
            roster::<Alternate>(9),
            &returning,
        ))
        .await;
        let (mut e9, online10, second) = Box::pin(advance(
            context.child("nine"),
            &archive,
            online9,
            roster::<S>(10),
            &returning,
        ))
        .await;
        let (mut e10, online11, third) = Box::pin(advance(
            context.child("ten"),
            &archive,
            online10,
            last.clone(),
            &returning,
        ))
        .await;

        // The validator pulls the first decision from the one archival server.
        let ([_server, _faulty, mut endpoint], _) =
            network(context.child("links"), archive.clone()).await;
        let (nine, ending, delivered) = Box::pin(replay(
            context.child("pull_eight"),
            &mut endpoint,
            &archive,
            &mut e8,
            old.clone(),
            roster::<Alternate>(9),
            &returning,
        ))
        .await;
        assert_eq!(delivered, first);

        // The network identities alone cannot authenticate the successor witness.
        let wrong = roster::<S>(9);
        assert_eq!(wrong.identities, nine.identities);
        let (close, witness) = Handoff::<_, D>::proofs(
            context.child("wrong_suite"),
            "returning",
            old.config.epoch(),
            Request::<Sha256, _, _>::new(&old.config, &old.verifier, &nine.verifier)
                .unwrap()
                .max_size()
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let request =
            Request::<Sha256, _, _>::new(&old.config, &old.verifier, &wrong.verifier).unwrap();
        assert!(
            request
                .verify(close, witness, &mut test_rng(), &Sequential)
                .is_err()
        );

        // Seal the returning validator's transfer from the epoch 8 ending, then pull the other
        // two decisions.
        let transfer = seal_for::<_, Sha256, _>(
            context.child("seal"),
            SealConfig {
                prefix: "cluster_8_5",
                protocol: &old.config,
                scheme: &old.verifier,
                tuning: Tuning::default(),
                page_cache: page_cache(),
                max_choices: NZUsize!(64),
                max_bytes: NZUsize!(65536),
            },
            Some(&ending),
            Participant::from_usize(OFFLINE),
        )
        .await
        .unwrap();
        let (ten, _, delivered) = Box::pin(replay(
            context.child("pull_nine"),
            &mut endpoint,
            &archive,
            &mut e9,
            nine,
            roster::<S>(10),
            &returning,
        ))
        .await;
        assert_eq!(delivered, second);
        let (recovered, _, delivered) = Box::pin(replay(
            context.child("last"),
            &mut endpoint,
            &archive,
            &mut e10,
            ten,
            last,
            &returning,
        ))
        .await;
        assert_eq!(third, delivered);
        assert_eq!(online11.config.genesis(), recovered.config.genesis());
        assert_eq!(recovered.config.start_index(), 3);

        // The validator joins the latest committee and finalizes with it.
        let slot = recovered
            .identities
            .iter()
            .position(|id| id == &returning)
            .unwrap();
        let joined_context = context.child("joined");
        let mut joined = cluster(&joined_context, &recovered).await;
        for i in joined.all_nodes() {
            if i != slot {
                joined.start_one(i).await;
            }
        }
        joined
            .launch(LaunchSpec::new(slot).transfer(transfer))
            .await;
        joined.await_ready(&joined.all_nodes()).await;
        joined.produce_once();
        joined.wait_finalized(&[slot], &[0], 1, TIMEOUT).await;
    });
}

#[test]
fn a_retained_link_recovers_missing_ancestors_and_waits_for_the_empty_boundary() {
    runner(801).start(|mut context| async move {
        let old = roster::<S>(8);
        let mut next = roster::<S>(9);
        next.network_keys.clone_from(&old.network_keys);
        let template = next.config.clone();
        configure(&mut next, template);
        let mut segment = Harness::with_script(
            context.child("segments"),
            Script::from_committee(old.clone()),
            2,
        )
        .await;
        segment.start(0).await;

        // Hold six payment blocks on the online segment.
        let mut tip = old.config.genesis().tips()[0];
        let mut headers = Vec::new();
        for height in 1..=6 {
            let ctx = BlockContext::new(
                old.config.epoch(),
                tip.chain(),
                Height::new(height),
                tip.digest(),
            )
            .unwrap()
            .payment(old.config.genesis().lqc());
            let block = TestBlock::from_context(ctx, body(ctx));
            tip = block.header().block_ref::<Sha256>();
            headers.push(block.header().clone());
            segment.mailbox(0).put_block(block).await.unwrap();
        }

        // Only the last block and its certified parent are embedded in the closing proof.
        let (_, selected, ancestors) = build_selected(&old, &[headers], 1);
        let link = Handoff::open::<Sha256, _, _>(
            context.child("online"),
            "holder",
            selected,
            OutputIndex::zero(),
            |block| std::future::ready(Ok(ancestors[&block].clone())),
        )
        .await
        .unwrap();
        let archive = Archive::new(NZUsize!(1));
        let ([_server, _faulty, (mut client, mut resolver)], oracle) =
            network(context.child("link"), archive.clone()).await;
        let request =
            Request::<Sha256, _, _>::new(&old.config, &old.verifier, &next.verifier).unwrap();
        assert_eq!(request.sources(), &[Some(tip.chain())]);

        // No server holds a link yet. Cancellation must release the demand,
        // and the same epoch must be fetchable on restart without a hint.
        let timer = context.sleep(Duration::from_millis(500));
        let missed = client.acquire(
            &mut context,
            "lagging",
            &mut resolver,
            &request,
            &Sequential,
        );
        commonware_macros::select! {
            _ = missed => panic!("acquisition must wait while no link is published"),
            _ = timer => {},
        }
        assert_eq!(oracle.blocked().await.unwrap().len(), 1);

        // Republish the link from the holder's storage, so the client acquires it.
        drop(link);
        assert!(
            archive
                .restore(
                    context.child("republish"),
                    "holder",
                    old.config.epoch(),
                    request.max_size().unwrap()
                )
                .await
                .unwrap()
        );
        let boundary = client
            .acquire(
                &mut context,
                "lagging",
                &mut resolver,
                &request,
                &Sequential,
            )
            .await
            .unwrap();
        assert!(archive.retire(old.config.epoch()));

        // Recovery waits for the held boundary of the empty opening.
        segment.applications[1].hold_boundaries(true);
        segment.start(1).await;
        let mut mailbox = segment.mailbox(1);
        let mut recovery = Box::pin(boundary.recover(&mut mailbox));
        commonware_macros::select! {
            _ = &mut recovery => panic!("recovery must wait for the empty opening's acknowledgement"),
            _ = context.sleep(Duration::from_secs(1)) => {},
        }
        assert!(segment.applications[1].release_boundary());
        let (candidate, _) = recovery.await.unwrap();
        assert_eq!(candidate.tail_len(), 6);
        assert_eq!(candidate.tips(), &[tip]);

        // The recovered ancestors stay held across a restart.
        segment.crash(0).await;
        segment.crash(1).await;
        segment.start(1).await;
        for (reference, header) in ancestors {
            let held = segment
                .mailbox(1)
                .get_block(reference)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(held.header(), &header);
        }
    });
}

/// With all the rosters known up front, the same client can walk any number
/// of links. Every epoch ends with a payment outside its frozen prefix.
#[test]
fn backfill_from_epoch_zero_through_twenty_with_known_rosters() {
    runner(802).start(|context| async move {
        let rosters = (0..=20).map(roster::<S>).collect::<Vec<_>>();
        let mut online = rosters[0].clone();
        let archive = Archive::new(NZUsize!(20));
        let mut retained = Vec::new();

        // Close each epoch with one payment beyond its frozen prefix, and publish every decision.
        for template in &rosters[1..] {
            let epoch = online.config.epoch();
            let initial = online.config.genesis().tips()[0];
            let ctx = BlockContext::new(epoch, initial.chain(), Height::new(1), initial.digest())
                .unwrap()
                .payment(online.config.genesis().lqc());
            let block = TestBlock::from_context(ctx, TestBody(epoch.get()));
            let report = ClosingReport::<S, D>::new(vec![
                PaymentReport::new(
                    ReportBase::Inherited(initial),
                    vec![block.header().clone()],
                    1,
                )
                .unwrap(),
            ])
            .encode();
            let closing = make_quorum(&online, 5, &vec![report; online.codec().view_quorum()]);
            let ending = Candidate::verify::<Sha256, _>(
                &online.config,
                &online.verifier,
                &closing,
                &mut test_rng(),
                &Sequential,
            )
            .unwrap()
            .finish()
            .unwrap();
            let mut next = template.clone();
            let opening = next
                .config
                .clone()
                .open_successor(&[None], PriorParticipation::fresh(6), &[ending], |_| true)
                .unwrap();
            configure(&mut next, opening.clone());
            let witness = make_quorum(&next, 1, &[]);
            let selected = Selected::verify::<Sha256, _>(
                &opening,
                &next.verifier,
                &witness,
                &mut test_rng(),
                &Sequential,
            )
            .unwrap();
            let mut link = Handoff::open::<Sha256, _, _>(
                context.child("online").with_attribute("epoch", epoch.get()),
                "online",
                selected,
                OutputIndex::new(epoch.get()),
                |_| async { unreachable!() },
            )
            .await
            .unwrap();
            while let Some(item) = link.pending() {
                link = link.acknowledge(item).await.unwrap();
            }
            assert!(archive.publish(&link));
            retained.push(block);
            configure(&mut next, link.activate(opening).unwrap());
            online = next;
        }

        // One client walks every link in order, recovering each payment from the old segment.
        let ([_server, _faulty, mut endpoint], _) =
            network(context.child("network"), archive).await;
        let mut current = rosters[0].clone();
        for (mut next, block) in rosters.into_iter().skip(1).zip(retained) {
            let epoch = current.config.epoch();
            let hop = context.child("hop").with_attribute("epoch", epoch.get());
            let mut segment = Harness::with_script(
                hop.child("segment"),
                Script::from_committee(current.clone()),
                2,
            )
            .await;
            segment.start(0).await;
            let expected = block.reference();
            segment.mailbox(0).put_block(block).await.unwrap();
            segment.start(1).await;
            let (mut index, mut link) = open_link(
                hop,
                &mut endpoint,
                &mut segment.mailbox(1),
                &current,
                &next,
                PriorParticipation::fresh(6),
            )
            .await;
            let through = OutputIndex::new(next.config.epoch().get());
            let payment = Delivery::Payment {
                index: through,
                block: expected,
            };
            assert_eq!(link.pending(), Some(payment));
            assert!(
                segment
                    .mailbox(1)
                    .get_block(expected)
                    .await
                    .unwrap()
                    .is_some()
            );
            link = link.acknowledge(payment).await.unwrap();
            let end = link.pending().unwrap();
            assert_eq!(
                end,
                Delivery::End {
                    epoch,
                    through,
                    proof: link.selected().candidate().id(),
                }
            );
            link = link.acknowledge(end).await.unwrap();
            let active = index.activate(next.config.epoch(), &link).unwrap();
            assert_eq!(active.start_index(), through.get());
            configure(&mut next, active);
            current = next;
            segment.crash(0).await;
            segment.crash(1).await;
        }
        assert_eq!(current.config.epoch(), Epoch::new(20));
        assert_eq!(current.config.genesis(), online.config.genesis());
    });
}
