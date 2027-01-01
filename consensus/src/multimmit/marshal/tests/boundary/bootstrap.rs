//! Incoming validators follow the old committee as secondaries, then open a disjoint committee
//! from local observations and peer requests alone. The test hands no successor a candidate.

use super::{super::owner::counter, *};
use crate::{
    Reporters,
    multimmit::{
        epoch::{
            fixtures::vote_body_for,
            tests::{empty_report, quorum},
        },
        marshal::{Key, boundary::Bootstrap, wire},
        mocks::cluster::Plane,
        types::{Artifact, DigestedLeader, LeaderBlock, Lqc, TipRecord, genesis_history},
    },
    types::Round,
};
use commonware_p2p::{
    Manager as _, TrackedPeers,
    simulated::{Config, Network},
};
use commonware_resolver::{Consumer as _, Delivery as Response, Outcome};
use commonware_utils::{ordered::Set, vec::NonEmptyVec};

/// Participants of each committee.
const N: usize = PARTICIPANTS as usize;

type Incoming = FnDsa<FnDsa1024>;
type Pull<'a> = Request<'a, Sha256, S, Incoming>;

fn options(epoch: u64) -> ClusterOptions {
    ClusterOptions {
        min_view_duration: Some(Duration::from_millis(180)),
        ..ClusterOptions::new(epoch, PARTICIPANTS)
    }
}

fn prefix(slot: usize) -> String {
    format!("joining_{slot}")
}

/// Returns `next` opened with the `held` candidates.
fn opening(next: &Committee<Incoming>, held: &[Arc<Candidate<D>>]) -> Committee<Incoming> {
    let mut member = next.clone();
    let protocol = next
        .config
        .clone()
        .open_successor(&[None], PriorParticipation::fresh(N), held, |_| true)
        .unwrap();
    configure(&mut member, protocol);
    member
}

/// Authenticates `proof` as a closing, recovers it from `segment`, and records the candidate in
/// `bootstrap`.
async fn acquire(
    request: &Pull<'_>,
    segment: &mut TestMailbox,
    bootstrap: &mut Bootstrap<Context, D>,
    proof: Lqc<S, D>,
) -> Arc<Candidate<D>> {
    let closing = request
        .closing(proof, &mut test_rng(), &Sequential)
        .unwrap();
    let candidate = closing.recover(segment).await.unwrap();
    bootstrap.remember(&candidate).await.unwrap();
    candidate
}

/// Holds the voters' verification until the producer has sent its block, then cuts the
/// producer's outbound traffic before it can send the DA certificate or propose the block.
/// Returns the block once the producer assembles its receipt.
async fn withhold(
    old: &Cluster<S>,
    segments: &Harness,
    producer: &RecordingReporter<S, D>,
    context: &Context,
) -> crate::multimmit::types::BlockRef<D> {
    let mut gates = (1..N)
        .map(|i| old.app(i).gate_verification())
        .collect::<Vec<_>>();
    old.app(0).log().lock().body = Some(|ctx| body(ctx).digest());
    old.app(0).permit_builds(1);
    for gate in &mut gates {
        gate.wait_started().await;
    }
    for i in 1..2 * N {
        for plane in [
            Plane::Data,
            Plane::Consensus,
            Plane::Certificates,
            Plane::Resolver,
        ] {
            old.block(plane, 0, i);
        }
    }
    let block = built(old, 0, 0);
    let reference = block.header().block_ref::<Sha256>();
    segments.broadcast(0, &block);
    let named = block.header().context().reference().unwrap();
    let named = old.app(0).reference(named);
    let staged = segments.mailbox(0).stage_block(block, named).await.unwrap();
    staged.wait().await.unwrap();
    for (i, gate) in gates.iter_mut().enumerate() {
        let mailbox = segments.mailbox(i + 1);
        mailbox.subscribe_block(reference).await.unwrap();
        gate.release();
    }
    let mut seen = 0;
    for _ in 0..200 {
        for activity in producer.since(seen) {
            seen += 1;
            if let Activity::Receipt { receipt } = activity {
                assert!(old.fixture().verifier.verify_receipt(
                    &mut test_rng(),
                    &receipt,
                    &Sequential
                ));
                assert_eq!(receipt.block_ref::<Sha256>(), reference);
                return reference;
            }
        }
        context.sleep(Duration::from_millis(5)).await;
    }
    panic!("producer must assemble a receipt before closing");
}

#[test]
fn a_closing_query_verifies_only_the_close_and_returns_before_history_connects() {
    runner(819).start(|context| async move {
        // A closing proof over a frozen record whose parent no node holds, and an earlier proof.
        let old = roster::<S>(8);
        let genesis = old.config.genesis();
        let first = TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
            .unwrap();
        let frozen =
            TipRecord::at_tips(first.commitment::<Sha256>(), genesis.tips().to_vec()).unwrap();
        let leader = LeaderBlock::closing::<Sha256>(
            Round::new(old.config.epoch(), View::new(5)),
            genesis.vqc(),
            None,
            frozen.clone(),
            old.codec(),
        )
        .unwrap();
        let closing = quorum(
            &old,
            leader,
            &vec![empty_report(&old); old.codec().view_quorum()],
        );
        let id = closing.id::<Sha256>();
        let early = make_quorum(&old, 1, &[]);

        // A pending closing query asks peers for proofs. A proof that is not a close leaves it
        // unresolved without any verification.
        let mut segments =
            Harness::with_script(context.child("segments"), Script::from_committee(old), 1).await;
        segments.start(0).await;
        let mailbox = segments.mailbox(0);
        let mut fetch = Box::pin(mailbox.fetch_closing());
        assert!(futures::poll!(&mut fetch).is_pending());
        segments.settle(Duration::from_millis(50)).await;
        let node = segments.nodes[0].as_ref().unwrap();
        let mut bridge = node.bridge.clone();
        let mut respond = |proof, record| {
            bridge.deliver(
                Response {
                    key: Key::Proofs { after: None },
                    subscribers: NonEmptyVec::new(((), tracing::Span::none())),
                },
                wire::encode(&wire::Proof {
                    lqc: Arc::new(proof),
                    record: Arc::new(record),
                }),
            )
        };
        assert_eq!(respond(early, first).await.unwrap(), Outcome::Unresolved);
        assert_eq!(node.verifier.total(), 0);

        // The close resolves the query even though its parent record is withheld.
        assert!(matches!(
            respond(closing, frozen).await.unwrap(),
            Outcome::Resolved(_)
        ));
        commonware_macros::select! {
            proof = fetch => assert_eq!(proof.unwrap().id::<Sha256>(), id),
            _ = context.sleep(Duration::from_secs(1)) => panic!("closing query must return before history connects"),
        }
        assert_eq!(node.verifier.total(), 1);

        // After a restart, the durable close answers without another verification.
        segments.crash(0).await;
        segments.start(0).await;
        let reopened = segments.mailbox(0);
        commonware_macros::select! {
            proof = reopened.fetch_closing() => assert_eq!(proof.unwrap().id::<Sha256>(), id),
            _ = context.sleep(Duration::from_secs(1)) => panic!("a restart must keep the unconnected close"),
        }
        assert_eq!(segments.nodes[0].as_ref().unwrap().verifier.total(), 0);
    });
}

/// An idle epoch closes over the history and the output its earlier proofs already reached.
#[test]
fn a_close_that_proves_no_more_output_still_answers_an_observer() {
    runner(821).start(|context| async move {
        let old = roster::<S>(8);
        let genesis = old.config.genesis();
        let frozen =
            TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                .unwrap();
        let leader = LeaderBlock::closing::<Sha256>(
            Round::new(old.config.epoch(), View::new(5)),
            genesis.vqc(),
            None,
            frozen.clone(),
            old.codec(),
        )
        .unwrap();
        let reports = vec![empty_report(&old); old.codec().view_quorum()];
        let closing = quorum(&old, leader, &reports);
        let id = closing.id::<Sha256>();
        let ordinary = make_quorum(&old, 1, &[]);
        assert_eq!(ordinary.leader().history(), closing.leader().history());

        let script = Script::from_committee(old);
        let mut segments = Harness::with_script(context.child("segments"), script, 2).await;
        segments.start(0).await;
        for lqc in [ordinary, closing] {
            let certified = Certified {
                lqc: Arc::new(lqc),
                history: Arc::new(frozen.clone()),
                blocks: vec![Vec::new()],
                payment: Arc::new([true]),
            };
            let mailbox = segments.mailbox(0);
            segments.script.prove_certified(&mailbox, &certified);
            segments.settle(Duration::from_millis(100)).await;
        }

        segments.start(1).await;
        let observer = segments.mailbox(1);
        commonware_macros::select! {
            proof = observer.fetch_closing() => assert_eq!(proof.unwrap().id::<Sha256>(), id),
            _ = context.sleep(Duration::from_secs(10)) => {
                panic!("the server must hold and serve its close");
            },
        }
    });
}

#[test]
fn reported_closes_are_bounded_and_a_recovered_one_is_served() {
    runner(820).start(|context| async move {
        let old = roster::<S>(8);
        let next = roster::<Incoming>(9);
        let genesis = old.config.genesis();
        let frozen = Arc::new(
            TipRecord::at_tips(genesis_history::<Sha256>(genesis), genesis.tips().to_vec())
                .unwrap(),
        );

        // Every quorum of either closing leader forms its own candidate.
        let codec = old.codec();
        let report = empty_report(&old);
        let mut closes = Vec::new();
        for view in [5, 6] {
            let leader = LeaderBlock::closing::<Sha256>(
                Round::new(old.config.epoch(), View::new(view)),
                genesis.vqc(),
                None,
                frozen.as_ref().clone(),
                codec,
            )
            .unwrap();
            let body = vote_body_for(codec, DigestedLeader::new::<Sha256>(&leader), Some(&report));
            for absent in 0..N {
                let mut votes = old
                    .signers
                    .iter()
                    .map(|signer| signer.sign_vote(body.clone()).unwrap())
                    .collect::<Vec<_>>();
                votes.remove(absent);
                let lqc = old
                    .verifier
                    .assemble_lqc::<_, Sha256, _>(
                        &mut test_rng(),
                        leader.clone(),
                        &votes,
                        &Sequential,
                    )
                    .unwrap();
                closes.push(Certified {
                    lqc: Arc::new(lqc),
                    history: Arc::clone(&frozen),
                    blocks: vec![Vec::new()],
                    payment: Arc::new([true]),
                });
            }
        }

        // They all prove the same frozen prefix, so one is enough.
        let script = Script::from_committee(old.clone());
        let mut segments = Harness::with_script(context.child("segments"), script, 2).await;
        segments.start(0).await;
        let mut mailbox = segments.mailbox(0);
        for close in &closes {
            segments.script.prove_certified(&mailbox, close);
        }
        segments.settle(Duration::from_millis(50)).await;
        assert_eq!(counter(&context, "ledger_lqcs_total"), 1);

        // An observer can still open its successor with any of them, and serves it afterwards.
        let lqc = closes.pop().unwrap().lqc;
        let id = lqc.id::<Sha256>();
        assert!(mailbox.get_certificate(id).await.unwrap().is_none());
        let request = Pull::new(&old.config, &old.verifier, &next.verifier).unwrap();
        let closing = request
            .closing(lqc.as_ref().clone(), &mut test_rng(), &Sequential)
            .unwrap();
        assert_eq!(closing.recover(&mut mailbox).await.unwrap().id(), id);
        segments.crash(0).await;
        segments.start(0).await;
        segments.start(1).await;
        let fetched = segments.mailbox(1).fetch_certificate(id).await.unwrap();
        assert_eq!(fetched, lqc);
    });
}

#[test]
fn secondary_observers_bootstrap_a_disjoint_committee_and_recover_a_withheld_payment() {
    runner(818).start(|context| async move {
        // The old and incoming committees share one network with split peer sets.
        let old = roster::<S>(8);
        let next = roster::<Incoming>(9);
        let mut peers = old.identities.clone();
        peers.extend_from_slice(&next.identities);
        let (network, oracle) = Network::new_with_split_peers(
            context.child("network"),
            Config {
                max_size: 4 * 1024 * 1024,
                max_peers_per_set: NZUsize!(2*N),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            old.identities.clone(), next.identities.clone(),
        ).await;
        network.start();
        link_all(&oracle, &peers).await;

        // Run the old committee beside a marshal segment for each node.
        let old_context = context.child("old");
        let mut active = Cluster::on_network(
            &old_context, options(8), old.clone(), oracle.clone(), peers.clone(),
        );
        let mut segments = Harness::on_network(
            context.child("segments"), Script::from_committee(old.clone()), oracle.clone(), peers,
        );

        // The last secondary misses all the live traffic.
        let live = (0..2*N-1).collect::<Vec<_>>();
        let mut reports = Vec::new();
        for &i in &live {
            segments.start(i).await;
            let events = RecordingReporter::default();
            active.launch(LaunchSpec::new(i).reporter(
                Reporters::from((events.clone(), segments.mailbox(i)))
            )).await;
            reports.push(events);
        }
        active.await_ready(&live).await;

        // The producer's payment block reaches the segments, but its DA certificate never
        // reaches any peer before the old committee closes.
        let payment = Box::pin(withhold(&active, &segments, &reports[0], &context)).await;
        active.crash(0).await;
        segments.crash(0).await;
        active.wait_view(&live[1..], View::new(9), TIMEOUT).await;
        stop(&mut active, &live[1..]).await;
        for report in &reports[1..] {
            assert!(!report.activities().iter().any(|a| matches!(a,
                Activity::ProtocolAccepted { artifact, .. } if matches!(artifact.as_ref(), Artifact::DaCertificate(_))
            )));
        }

        // Each incoming validator acquires a closing candidate through its own segment.
        let request = Pull::new(&old.config, &old.verifier, &next.verifier).unwrap();
        let mut members = Vec::new();
        let mut books = Vec::new();
        for i in 0..N {
            let slot = N+i;
            let mut book = request.bootstrap(context.child("bootstrap"), &prefix(i)).await.unwrap();
            let proof = if slot == live.len() {
                // No live engine or selected witness remains to notify this follower.
                segments.start(slot).await;
                let proof = segments.mailbox(slot).fetch_closing().await.unwrap();
                segments.crash(slot).await;
                segments.start(slot).await;
                assert_eq!(segments.mailbox(slot).fetch_closing().await.unwrap().id::<Sha256>(), proof.id::<Sha256>());
                Arc::unwrap_or_clone(proof)
            } else {
                // Different observers can notice different closing views first.
                reports[slot].activities().into_iter().filter_map(|a| match a {
                    Activity::Proven {proof, ..} if old.codec().closing(proof.lqc().view()) =>
                        Some(proof.lqc().clone()),
                    _ => None,
                }).nth(i%2).expect("observer must produce a closing proof")
            };
            let mut mailbox = segments.mailbox(slot);
            let candidate = acquire(&request, &mut mailbox, &mut book, proof).await;
            assert_eq!(candidate.tail_len(), 1);
            assert_eq!(candidate.tips(), &[payment]);
            assert!(mailbox.get_block(payment).await.unwrap().is_some());
            assert!(segments.applications[slot].delivered().is_empty());
            members.push(opening(&next, &[candidate]));
            books.push(book);
        }
        assert_ne!(books[0].held().unwrap(), books[1].held().unwrap());

        // Track the incoming committee for epoch 9 and keep the old holders reachable.
        oracle.manager().track(1, TrackedPeers::new(
            Set::from_iter_dedup(next.identities.clone()),
            Set::from_iter_dedup(old.identities.clone()),
        ));
        let incoming_context = context.child("incoming");
        let mut incoming = Cluster::on_network(
            &incoming_context, options(9), members[0].clone(), oracle, next.identities.clone(),
        );
        let mut events = Vec::new();
        for (i, member) in members.iter().enumerate() {
            incoming.use_committee(member.clone());
            let reporter = RecordingReporter::default();
            incoming.launch(LaunchSpec::new(i).reporter(reporter.clone())).await;
            events.push(reporter);
        }
        incoming.await_ready(&incoming.all_nodes()).await;
        Box::pin(converge(&context, &request, &segments, &mut incoming, &events, &mut members, &mut books)).await;

        // Reopen one validator from the old segment and its acquisition record
        // alone. Its journal can already name a parent on a competing ending.
        let slot = books.iter().position(|b| b.held().unwrap().len() > 1).unwrap();
        incoming.crash(slot).await;
        drop(books);
        let mut restored = request.bootstrap(context.child("restore"), &prefix(slot)).await.unwrap();
        let mut mailbox = segments.mailbox(N + slot);
        let mut held = Vec::new();
        for id in restored.held().unwrap().to_vec() {
            let proof = mailbox.get_certificate(id).await.unwrap().expect("held closing proof must be durable");
            held.push(acquire(&request, &mut mailbox, &mut restored, Arc::unwrap_or_clone(proof)).await);
        }
        members[slot] = opening(&next, &held);
        incoming.use_committee(members[slot].clone());
        events[slot] = RecordingReporter::default();
        incoming.launch(LaunchSpec::new(slot).reporter(events[slot].clone())).await;
        incoming.await_ready(&[slot]).await;
        incoming.wait_view(&[slot], View::new(6), TIMEOUT).await;

        // Every member selects the same ending and delivers the withheld payment across a reopen.
        let mut chosen = None;
        for (i, member) in members.into_iter().enumerate() {
            let witness = events[i].activities().into_iter().find_map(|a| match a {
                Activity::Proven { proof, .. } => Some(proof.lqc().clone()),
                _ => None,
            }).expect("each new member must finalize");
            let selected = Selected::verify::<Sha256, _>(
                &member.config, &member.verifier, &witness, &mut test_rng(), &Sequential,
            ).unwrap();
            let id = selected.candidate().id();
            assert_eq!(*chosen.get_or_insert(id), id);
            let mut handoff = Handoff::open::<Sha256, _, _>(
                context.child("handoff"), &prefix(i), selected.clone(), OutputIndex::zero(),
                |_| async { unreachable!() },
            ).await.unwrap();
            let item = Delivery::Payment {index: OutputIndex::new(1), block: payment};
            assert_eq!(handoff.pending(), Some(item));
            handoff = handoff.acknowledge(item).await.unwrap();
            drop(handoff);
            let reopened = Handoff::open::<Sha256, _, _>(
                context.child("reopen"), &prefix(i), selected, OutputIndex::zero(),
                |_| async { unreachable!() },
            ).await.unwrap();
            let end = Delivery::End {epoch: old.config.epoch(), through: OutputIndex::new(1), proof: id};
            assert_eq!(reopened.pending(), Some(end));
            let finished = reopened.acknowledge(end).await.unwrap();
            assert_eq!(finished.activate(member.config).unwrap().start_index(), 1);
        }
    });
}

/// Feeds each incoming validator's candidate requests to its bootstrap record and restarts it
/// with every admitted candidate, until all members finalize. At least one candidate must come
/// from a peer.
async fn converge(
    context: &Context,
    request: &Pull<'_>,
    segments: &Harness,
    incoming: &mut Cluster<Incoming>,
    events: &[RecordingReporter<Incoming, D>],
    members: &mut [Committee<Incoming>],
    books: &mut [Bootstrap<Context, D>],
) {
    let mut cursors = [0; N];
    let mut fetched_from_peer = false;
    for _ in 0..500 {
        context.sleep(Duration::from_millis(20)).await;
        let mut finalized = 0;
        for i in 0..N {
            if events[i]
                .activities()
                .iter()
                .any(|a| matches!(a, Activity::Proven { .. }))
            {
                finalized += 1;
                continue;
            }
            for event in events[i].since(cursors[i]) {
                cursors[i] += 1;
                let Some(id) = books[i].needed(&event).await.unwrap() else {
                    continue;
                };
                let mut mailbox = segments.mailbox(N + i);
                fetched_from_peer |= mailbox.get_certificate(id).await.unwrap().is_none();
                let proof = mailbox.fetch_certificate(id).await.unwrap();
                let candidate = acquire(
                    request,
                    &mut mailbox,
                    &mut books[i],
                    Arc::unwrap_or_clone(proof),
                )
                .await;
                incoming.crash(i).await;
                let member = &mut members[i];
                let expanded = member
                    .config
                    .clone()
                    .acquire(&[candidate], |_| true)
                    .unwrap();
                configure(member, expanded);
                incoming.use_committee(member.clone());
                incoming
                    .launch(LaunchSpec::new(i).reporter(events[i].clone()))
                    .await;
                incoming.await_ready(&[i]).await;
                assert!(books[i].held().unwrap().contains(&id));
            }
        }
        if finalized == N {
            assert!(
                fetched_from_peer,
                "at least one competing ending must come from a peer"
            );
            return;
        }
    }
    panic!("successors must converge");
}
