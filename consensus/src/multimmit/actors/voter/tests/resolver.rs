//! Resolver port and view-proof resolution tests.

use super::harness::{Node, NodeBuilder, Requested, tuning};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        actors::resolver::{ResolveRequest, ResolverKey},
        config::Role,
        machine::ViewRequirement,
        mocks::{Committee, FnDsa, cluster::start_network},
        types::{Artifact, Nullification, ViewMessage, ViewProof, Vote, Vqc},
        wire::{CertificateMessage, ConsensusMessage, Envelope},
    },
    types::{Attributable as _, Participant, Round, View},
};
use bytes::BytesMut;
use commonware_codec::{Copying, Decode as _, Encode as _, ReadExt as _, Write as _};
use commonware_cryptography::{Sha256, ed25519, sha256::Digest as D};
use commonware_macros::{select, test_traced};
use commonware_p2p::{Receiver, Recipients, Sender as _, simulated::Link};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Runner as _, Spawner as _, Supervisor as _,
    deterministic::{Config, Context, Runner as DeterministicRunner},
};
use commonware_utils::{NZDuration, probability, test_rng};
use std::{collections::BTreeMap, time::Duration};

type Suite = FnDsa;

/// Returns a V-QC and a nullification that both exit view one.
///
/// Three votes designate a proposal, while the two abstainers and one faulty voter can also
/// nullify the same view. The recovering validator is outside both sets.
fn exits(committee: &Committee<Suite>) -> (Vqc<Suite, D>, Nullification<Suite>) {
    let view = View::new(1);
    let block = committee.leader_block(view);
    let mut messages = [1, 2, 3]
        .map(|i| ViewMessage::Vote(committee.vote(Participant::new(i), &block)))
        .to_vec();
    messages
        .extend([4, 5].map(|i| ViewMessage::NoVote(committee.novote(Participant::new(i), view))));
    let shares = [3, 4, 5].map(|i| committee.nullify(Participant::new(i), view));
    let verifier = &committee.verifier;
    let vqc = verifier
        .assemble_vqc::<_, Sha256, _>(
            &mut test_rng(),
            block.block().clone(),
            &messages,
            &Sequential,
        )
        .unwrap();
    let nullification = verifier
        .assemble_nullification(&mut test_rng(), &shares, &Sequential)
        .unwrap();
    (vqc, nullification)
}

/// Returns the node's next view-two vote on `replies`.
async fn second_view_vote(
    node: &Node,
    replies: &mut impl Receiver<Name = ed25519::PublicKey>,
) -> Vote<Suite, D> {
    loop {
        let (sender, bytes) = replies.recv().await.unwrap();
        assert_eq!(sender, node.me);
        let envelope = Envelope::<ConsensusMessage<Suite, D>>::decode_cfg(
            bytes,
            &node.envelope_cfg(node.committee.codec()),
        )
        .unwrap();
        if let ConsensusMessage::Vote(vote) = envelope.into_payload()
            && vote.view() == View::new(2)
        {
            return vote;
        }
    }
}

/// Enters view two on a V-QC, then sends a proposal that skips view one above genesis.
///
/// Returns the proposal's digest and the peer's receiver of the node's replies.
async fn skip_first_view(
    context: &Context,
    node: &mut Node,
    vqc: Vqc<Suite, D>,
) -> (D, impl Receiver<Name = ed25519::PublicKey> + use<>) {
    let (mut consensus, replies) = node.peer(2, 1).await;
    let (mut certificates, _) = node.peer(2, 2).await;
    certificates.send(
        Recipients::One(node.me.clone()),
        node.envelope(CertificateMessage::Vqc(vqc)).encode(),
        true,
    );
    context.sleep(Duration::from_millis(20)).await;
    assert_eq!(node.inspect().await.view(), View::new(2));
    let block = node.committee.leader_block(View::new(2));
    let digest = block.block().digest::<Sha256>();
    let proposal = ConsensusMessage::Proposal {
        block: Box::new(block),
        parent: None,
    };
    consensus.send(
        Recipients::One(node.me.clone()),
        node.envelope(proposal).encode(),
        true,
    );
    (digest, replies)
}

#[test_traced]
fn resolver_port_receives_machine_issued_requests() {
    DeterministicRunner::timed(Duration::from_secs(5)).start(|context| async move {
        let mut node = NodeBuilder::new(47, Role::Validator(Participant::new(0)), "primary")
            .start(&context).await;
        let (vqc, _) = exits(&node.committee);
        let (_, mut replies) = skip_first_view(&context, &mut node, vqc).await;
        select! {
            request = node.resolver.recv() => {
                let Requested(ResolveRequest { job, .. }) = request.expect("the voter must keep running");
                assert_eq!(job.view(), View::new(1));
                assert_eq!(job.requirement, ViewRequirement::Nullification);
            },
            () = context.sleep(Duration::from_millis(200)) => panic!("the voter must request the skipped view's proof"),
        }

        // The scripted resolver withholds the proof, so no vote can follow yet.
        select! {
            _ = second_view_vote(&node, &mut replies) => panic!("a vote must wait for the skipped-view nullification"),
            () = context.sleep(Duration::from_millis(50)) => {},
        }
    });
}

#[test_traced]
fn skipped_view_nullification_resolves_from_a_peer_node() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let seed = 48;
        let committee = Committee::<Suite>::builder(seed, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 1024 * 1024).await;
        let (vqc, nullification) = exits(&committee);
        let expected = Artifact::<Suite, D>::Nullification(nullification.clone()).id::<Sha256>();
        let voter = NodeBuilder::new(seed, Role::Validator(Participant::new(0)), "voter")
            .network(committee, oracle.clone(), 0)
            // Only one of five possible peers serves, so a short fetch timeout allows retries
            // within the 500 ms view.
            .limits(|limits| limits.fetch_timeout = NZDuration!(Duration::from_millis(15)))
            .production_resolver();
        let mut node = Box::pin(voter.start(&context)).await;

        // Seed only resolver custody. A broadcast cannot satisfy the test.
        let mut builder = NodeBuilder::new(seed + 1, Role::Observer, "server")
            .network(Committee::<Suite>::builder(seed, 6).build(), oracle.clone(), 1)
            .production_resolver();
        builder.resolver_custody = vec![
            ViewProof::Nullification(Box::new(nullification)),
            ViewProof::Vqc(Box::new(vqc.clone())),
        ];
        let server = Box::pin(builder.start(&context)).await;
        let link = Link {
            latency: Duration::from_millis(1),
            jitter: Duration::ZERO,
            success_rate: probability!(1.0),
        };
        oracle.add_link(node.me.clone(), server.me.clone(), link.clone()).await.unwrap();
        oracle.add_link(server.me.clone(), node.me.clone(), link).await.unwrap();
        assert!(!node.inspect().await.ready_artifacts().contains(&expected));
        let (leader, mut replies) = skip_first_view(&context, &mut node, vqc).await;
        select! {
            vote = second_view_vote(&node, &mut replies) => {
                assert_eq!(vote.signer(), Participant::new(0));
                assert_eq!(vote.body().leader(), leader);
                assert!(node.committee.verifier.verify_vote::<_,commonware_cryptography::Sha256,_>(&mut test_rng(), &vote, &Sequential));
            },
            () = context.sleep(Duration::from_millis(450)) => panic!("gap retrieval must enable a vote before the view times out"),
        }
        assert!(node.inspect().await.ready_artifacts().contains(&expected));
    });
}

/// A node that missed four exits recovers them from its peers although one of the five answers
/// correctly once and then with signatures that do not verify.
#[test_traced]
fn a_faulty_peer_does_not_starve_recovery() {
    for seed in 0..4 {
        recover_past_a_faulty_peer(seed);
    }
}

fn recover_past_a_faulty_peer(seed: u64) {
    const FAULTY: usize = 1;
    const AHEAD: u64 = 5;
    let config = Config::default()
        .with_seed(seed)
        .with_timeout(Some(Duration::from_secs(10)));
    DeterministicRunner::new(config).start(|context| async move {
        let mut node = NodeBuilder::new(49, Role::Validator(Participant::new(0)), "voter")
            .production_resolver()
            .start(&context)
            .await;
        let other = Committee::<Suite>::builder(50, 6).build();
        let epoch = node.committee.config.epoch();
        let views = (1..=AHEAD).map(View::new);
        let encode = |proof| ViewProof::<Suite, D>::Nullification(Box::new(proof)).encode();
        let correct = views
            .clone()
            .map(|view| (view, encode(node.committee.nullification(view))))
            .collect::<BTreeMap<_, _>>();
        let wrong = views
            .map(|view| {
                let foreign = other.nullification(view);
                let proof =
                    Nullification::new(Round::new(epoch, view), foreign.certificate().clone())
                        .unwrap();
                (view, encode(proof))
            })
            .collect::<BTreeMap<_, _>>();
        for peer in 1..6 {
            let (mut sender, mut receiver) = node.peer(peer, 3).await;
            let me = node.me.clone();
            let (correct, wrong) = (correct.clone(), wrong.clone());
            context.child("peer").spawn(move |_| async move {
                let mut truthful = if peer == FAULTY { 1 } else { usize::MAX };
                while let Ok((_, request)) = receiver.recv().await {
                    let mut request = Copying(request.as_ref());
                    let id = u64::read(&mut request).unwrap();
                    if u8::read(&mut request).unwrap() != 0 {
                        continue;
                    }
                    let (ResolverKey::View(view) | ResolverKey::Nullification(view)) =
                        ResolverKey::read(&mut request).unwrap()
                    else {
                        continue;
                    };
                    let proofs = if truthful > 0 { &correct } else { &wrong };
                    truthful = truthful.saturating_sub(1);
                    let mut response = BytesMut::new();
                    id.write(&mut response);
                    match proofs.get(&view) {
                        Some(proof) => {
                            1u8.write(&mut response);
                            proof.write(&mut response);
                        }
                        None => 2u8.write(&mut response),
                    }
                    sender.send(Recipients::One(me.clone()), response.freeze(), true);
                }
            });
        }

        // The node only hears the exit of the last view. Until its first timer fires it could still
        // vote, so it leaves no view without that view's exit and must fetch the others.
        let started = context.current();
        let (mut certificates, _) = node.peer(2, 2).await;
        let last = node.committee.nullification(View::new(AHEAD));
        certificates.send(
            Recipients::One(node.me.clone()),
            node.envelope(CertificateMessage::<Suite, D>::Nullification(last))
                .encode(),
            true,
        );
        while node.inspect().await.view() <= View::new(AHEAD) {
            context.sleep(Duration::from_millis(5)).await;
        }
        let elapsed = context.current().duration_since(started).unwrap();
        assert!(elapsed < tuning().view_timeout, "{elapsed:?}");
    });
}
