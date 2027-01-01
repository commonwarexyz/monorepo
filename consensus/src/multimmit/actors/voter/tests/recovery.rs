//! Attached observer, broadcast-parent, and recovery reissue tests.

use super::harness::{Attachments, NodeBuilder, TestRelay, next_block, profile, voter_limits};
use crate::{
    Viewable as _,
    multimmit::{
        actors::{
            testing::CoreDriver,
            voter::{VoterLimits, actor::TestHooks, persistence::TestGates},
        },
        config::Role,
        machine::{CoreState, Input, Inspection},
        mocks::{Committee, FnDsa, MockApplication, cluster::start_network},
        storage::{RecoveryConfig, partitions, recover},
        testing::{expect_before, expect_within},
        types::{Artifact, ViewMessage},
        wire::{CertificateMessage, ConsensusMessage, Envelope},
    },
    types::{Participant, View},
};
use commonware_actor::Feedback;
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::{select, test_traced};
use commonware_p2p::{Receiver as _, Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Metrics as _, Runner as _, Storage as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic::{Config as DeterministicConfig, Runner as DeterministicRunner},
    mocks::{DeferredSync, PendingSyncs, next_pending_sync},
    telemetry::metrics::count_running_tasks,
};
use commonware_utils::{NZU64, NZUsize, test_rng};
use std::time::Duration;

#[test_traced]
fn attached_observer_matches_the_synchronous_core() {
    // The runtime seed fixes one interleaving of the concurrent V-QC and L-QC aggregations. This
    // seed completes the L-QC first, the order the synchronous driver uses.
    let executor = DeterministicRunner::new(DeterministicConfig::default().with_seed(1));
    executor.start(|context| async move {
        let mut node = NodeBuilder::new(45, Role::Observer, "primary")
            .start(&context)
            .await;
        let (mut consensus_tx, _) = node.peer(1, 1).await;

        // One leader block and a finalizing vote quorum, in one deterministic arrival order.
        let block = node.committee.leader_block(View::new(1));
        let votes = (0..node.committee.codec().view_quorum())
            .map(|signer| node.committee.vote(Participant::from_usize(signer), &block))
            .collect::<Vec<_>>();
        let mut artifacts = vec![Artifact::LeaderBlock(block.clone())];
        consensus_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(ConsensusMessage::Proposal {
                block: Box::new(block),
                parent: None,
            })
            .encode(),
            true,
        );
        for vote in &votes {
            artifacts.push(Artifact::Vote(vote.clone()));
            consensus_tx.send(
                Recipients::One(node.me.clone()),
                node.envelope(ConsensusMessage::Vote(vote.clone())).encode(),
                true,
            );
        }

        // Drive the synchronous Core over the identical cohort.
        let committee = Committee::<FnDsa>::builder(45, 6).build();
        let mut core = CoreState::fresh(profile(&committee, Role::Observer)).unwrap();
        core.enqueue(Input::Start).unwrap();
        let mut driver = CoreDriver::new(&committee.verifier);
        driver.settle(&mut core);
        driver.observe(&mut core, artifacts);
        driver.settle(&mut core);
        let expected = core.machine().inspect();

        // The attached machine converges to the same normalized projection.
        let mut attached = node.inspect().await;
        for _ in 0..200 {
            if matches_protocol_projection(&attached, &expected) {
                break;
            }
            context.sleep(Duration::from_millis(25)).await;
            attached = node.inspect().await;
        }
        assert!(
            matches_protocol_projection(&attached, &expected),
            "the attached projection {attached:?} must match the pure projection {expected:?}"
        );
    });
}

#[test_traced]
fn updated_broadcast_parent_is_attached_to_a_live_proposal() {
    broadcast_parent_proposal(ParentCase::Updated);
}

#[test_traced]
fn exact_broadcast_parent_is_omitted_from_a_live_proposal() {
    broadcast_parent_proposal(ParentCase::Live);
}

#[test_traced]
fn exact_broadcast_parent_is_reattached_after_a_gap() {
    broadcast_parent_proposal(ParentCase::Retired);
}

/// The state of the view-1 V-QC broadcast when the leader proposes on it.
enum ParentCase {
    /// The broadcast is still live in view 2, so the proposal omits its parent.
    Live,
    /// A view-2 nullification retired the broadcast, so the view-3 proposal reattaches it.
    Retired,
    /// A fuller V-QC arrived after the broadcast, so the view-3 proposal attaches the fuller one.
    Updated,
}

/// Checks the V-QC parent a live proposal carries in `case`.
fn broadcast_parent_proposal(case: ParentCase) {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let seed = 79;
        let committee = Committee::<FnDsa>::builder(seed, 6).build();
        let oracle = start_network(&context, committee.identities.clone(), 1024 * 1024).await;
        let proposal_view = View::new(if matches!(case, ParentCase::Live) {
            2
        } else {
            3
        });
        let participant = committee.config.leader(proposal_view);
        let role = Role::Validator(participant);
        let application = MockApplication::new();
        application.pause_building();
        let mut node = NodeBuilder::new(seed, role, "updated_parent")
            .network(
                Committee::<FnDsa>::builder(seed, 6).build(),
                oracle,
                participant.get() as usize,
            )
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (mut consensus_tx, mut consensus_rx) = node.peer(1, 1).await;
        let (mut certificate_tx, mut certificate_rx) = node.peer(1, 2).await;

        // A quorum of votes on the view-1 leader block forms a V-QC that the node publishes.
        let block = committee.leader_block(View::new(1));
        consensus_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(ConsensusMessage::Proposal {
                block: Box::new(block.clone()),
                parent: None,
            })
            .encode(),
            true,
        );

        let messages = (0..6)
            .map(|signer| {
                ViewMessage::Vote(committee.vote(Participant::from_usize(signer), &block))
            })
            .collect::<Vec<_>>();
        let votes = messages[..committee.codec().view_quorum()]
            .iter()
            .map(|message| {
                let ViewMessage::Vote(vote) = message else {
                    unreachable!("the test must use only votes");
                };
                node.envelope(ConsensusMessage::Vote(vote.clone())).encode()
            })
            .collect::<Vec<_>>();
        for vote in &votes {
            consensus_tx.send(Recipients::One(node.me.clone()), vote.clone(), true);
        }
        let deadline = context.current() + Duration::from_secs(2);
        let mut published = None;
        while published.is_none() {
            let (_, bytes) = expect_before(
                &context,
                deadline,
                certificate_rx.recv(),
                "the first V-QC must be published",
            )
            .await
            .expect("the network must stay up");
            let envelope = Envelope::<CertificateMessage<FnDsa, Sha256Digest>>::decode_cfg(
                bytes,
                &node.envelope_cfg(node.committee.codec()),
            )
            .expect("the node must emit canonical certificate envelopes");
            if let CertificateMessage::Vqc(certificate) = envelope.into_payload() {
                published = Some(certificate);
            }
        }
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(node.inspect().await.view(), View::new(2));

        // In the updated case, deliver a fuller V-QC carrying every vote.
        let updated = matches!(case, ParentCase::Updated).then(|| {
            committee
                .verifier
                .assemble_vqc::<_, Sha256, _>(
                    &mut test_rng(),
                    block.block().clone(),
                    &messages,
                    &Sequential,
                )
                .expect("all participants must form a fuller V-QC")
        });
        if let Some(parent) = &updated {
            assert_ne!(
                parent.id::<Sha256>(),
                published.as_ref().unwrap().id::<Sha256>()
            );
            certificate_tx.send(
                Recipients::One(node.me.clone()),
                node.envelope(CertificateMessage::Vqc(parent.clone()))
                    .encode(),
                true,
            );
            context.sleep(Duration::from_millis(100)).await;
        }

        if proposal_view == View::new(3) {
            // Forwarding the nullification retires the original V-QC broadcast.
            certificate_tx.send(
                Recipients::One(node.me.clone()),
                node.envelope(CertificateMessage::<FnDsa, Sha256Digest>::Nullification(
                    committee.nullification(View::new(2)),
                ))
                .encode(),
                true,
            );
        }

        // The proposal for `proposal_view` carries the parent this case expects.
        let deadline = context.current() + Duration::from_secs(2);
        loop {
            let (_, bytes) = select! {
                result = consensus_rx.recv() => result.expect("the network must stay up"),
                result = certificate_rx.recv() => {
                    let (_, bytes) = result.expect("the network must stay up");
                    let envelope = Envelope::<CertificateMessage<FnDsa, Sha256Digest>>::decode_cfg(
                        bytes,
                        &node.envelope_cfg(node.committee.codec()),
                    )
                    .expect("the node must emit canonical certificate envelopes");
                    if let CertificateMessage::Vqc(certificate) = envelope.into_payload()
                        && certificate.view() == View::new(1)
                    {
                        published = Some(certificate);
                    }
                    continue;
                },
                () = context.sleep_until(deadline) => {
                    panic!("the proposal for view {proposal_view} must arrive")
                },
            };
            let envelope = Envelope::<ConsensusMessage<FnDsa, Sha256Digest>>::decode_cfg(
                bytes,
                &node.envelope_cfg(node.committee.codec()),
            )
            .expect("the node must emit canonical consensus envelopes");
            let ConsensusMessage::Proposal { block, parent } = envelope.into_payload() else {
                continue;
            };
            if block.view() != proposal_view {
                continue;
            }
            let published = published.expect("a view-1 V-QC must be published");
            let Some(updated) = &updated else {
                assert_eq!(block.block().parent(), published.id::<Sha256>());
                if matches!(case, ParentCase::Live) {
                    assert!(
                        parent.is_none(),
                        "the proposal must omit a parent whose exact broadcast is still live"
                    );
                } else {
                    assert_eq!(parent.as_deref(), Some(&published));
                }
                break;
            };
            let parent = parent.expect("the fuller parent must accompany the proposal");
            assert_eq!(parent.as_ref(), updated);
            assert_eq!(block.block().parent(), parent.id::<Sha256>());
            assert_eq!(parent.leader(), published.leader());
            assert!(
                parent.tally().signers().count() >= published.tally().signers().count(),
                "the attached parent must keep every vote the broadcast certificate carried"
            );
            assert!(
                published.tally().signers().iter().all(|signer| parent
                    .tally()
                    .signers()
                    .iter()
                    .any(|s| s == signer)),
                "the attached parent must be a superset of the broadcast certificate"
            );
            break;
        }
    });
}

/// Compares protocol state, excluding scheduling-dependent outbox IDs and pending barriers.
fn matches_protocol_projection(
    left: &Inspection<Sha256Digest>,
    right: &Inspection<Sha256Digest>,
) -> bool {
    left.outbox().len() == right.outbox().len()
        && left.epoch() == right.epoch()
        && left.view() == right.view()
        && left.generation() == right.generation()
        && left.cursor() == right.cursor()
        && left.is_live() == right.is_live()
        && left.is_recovering() == right.is_recovering()
        && left.cached_artifacts() == right.cached_artifacts()
        && left.pending_artifacts() == right.pending_artifacts()
        && left.waiting_artifacts() == right.waiting_artifacts()
        && left.ready_artifacts() == right.ready_artifacts()
        && left.dropped_artifacts() == right.dropped_artifacts()
        && left.future_artifacts() == right.future_artifacts()
        && left.verification_jobs() == right.verification_jobs()
        && left.local_artifacts() == right.local_artifacts()
        && left.finality_floor() == right.finality_floor()
        && left.produced_blocks() == right.produced_blocks()
        && left.resolution_jobs() == right.resolution_jobs()
        && left.chain_progress() == right.chain_progress()
        && left.pools() == right.pools()
        && left.finality() == right.finality()
        && left.retained_artifact_references() == right.retained_artifact_references()
        && left.nullification_suffix() == right.nullification_suffix()
        && left.retired_view() == right.retired_view()
        && left.finality_floor() == right.finality_floor()
}

#[test_traced]
fn recovery_reissues_unsuperseded_publications() {
    // Run one validator until it has two distinct durable publications, then crash the whole
    // runtime uncleanly and recover only its synced storage.
    let seed = 46;
    let role = Role::Validator(Participant::new(0));
    let initial_relay = TestRelay::default();
    let first_relay = initial_relay.clone();
    let runner = DeterministicRunner::timed(Duration::from_secs(60));
    let (obligations, checkpoint) = runner.start_and_recover(move |context| async move {
        let node = NodeBuilder::new(seed, role, "first")
            .attachments(Attachments {
                relay: first_relay,
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        let mut obligations = Vec::new();
        while obligations.len() < 2 {
            let header = next_block(&node, &mut data_rx).await;
            if !obligations.contains(&header) {
                obligations.push(header);
            }
        }
        obligations
    });
    for header in &obligations {
        assert!(
            initial_relay
                .broadcasts()
                .iter()
                .any(|(attempted, _)| *attempted == header.digest::<Sha256>()),
            "the initial publication must be relayed: {header:?}"
        );
    }

    // Close the first recovered attempt for both obligations. Each must remain installed, retry
    // Relay, and publish its original signed header only after Relay accepts it.
    let relay = TestRelay::scripted([Feedback::Closed, Feedback::Closed], Feedback::Ok);
    let runner = DeterministicRunner::from(checkpoint);
    runner.start(move |context| async move {
        let mut node = NodeBuilder::new(seed, role, "second")
            .attachments(Attachments {
                relay: relay.clone(),
                ..Attachments::default()
            })
            .start(&context)
            .await;

        // The production gauge reflects the recovered machine state.
        let inspection = node.inspect().await;
        assert!(inspection.produced_blocks() > 0);
        let expected = format!(
            "second_voter_produced_blocks {}",
            inspection.produced_blocks()
        );
        assert!(
            context.encode().lines().any(|line| line == expected),
            "the recovered production gauge must reflect machine state"
        );

        // Recovery republishes each original header.
        let (_, mut data_rx) = node.peer(1, 0).await;
        let deadline = context.current() + Duration::from_secs(2);
        let mut recovered = Vec::new();
        while recovered.len() < obligations.len() {
            let header = select! {
                header = next_block(&node, &mut data_rx) => header,
                () = context.sleep_until(deadline) => {
                    panic!("recovery must republish every exact obligation: {recovered:?}");
                },
            };
            let Some(expected) = obligations
                .iter()
                .find(|expected| expected.digest::<Sha256>() == header.digest::<Sha256>())
            else {
                continue;
            };
            assert_eq!(
                &header, expected,
                "recovery must reconstruct the original header"
            );
            if !recovered.contains(&header) {
                recovered.push(header);
            }
        }

        // Each obligation retries Relay after its first attempt closes.
        for expected in &obligations {
            let attempts = relay
                .broadcasts()
                .into_iter()
                .filter_map(|(attempted, feedback)| {
                    (attempted == expected.digest::<Sha256>()).then_some(feedback)
                })
                .collect::<Vec<_>>();
            assert_eq!(attempts.first(), Some(&Feedback::Closed));
            assert!(
                attempts.contains(&Feedback::Ok),
                "a recovered obligation must be retried after Relay closes: {expected:?}"
            );
        }
    });
}

#[test_traced]
fn recovery_ready_waits_for_the_exact_drain_acknowledgement() {
    // Hold the recovery barrier while checking that readiness stays pending.
    const RECOVERY_DELAY: Duration = Duration::from_millis(250);

    let seed = 83;
    let role = Role::Validator(Participant::new(0));
    let runner = DeterministicRunner::timed(Duration::from_secs(30));
    let (expected, checkpoint) = runner.start_and_recover(move |context| async move {
        let (node, ready) = NodeBuilder::new(seed, role, "recovery_source")
            .start_pending(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        ready.await.expect("the source voter must become ready");
        next_block(&node, &mut data_rx).await
    });

    DeterministicRunner::from(checkpoint).start(move |context| async move {
        // Hold the sync that drains recovery.
        let gates = TestGates::default();
        let mut drain = gates.arm_next_start_sync();
        let (node, ready) = NodeBuilder::new(seed, role, "recovery_target")
            .attachments(Attachments {
                hooks: TestHooks::default().with_gates(gates),
                ..Attachments::default()
            })
            .start_pending(&context)
            .await;
        let mut ready = Box::pin(ready);
        drain.wait_entered().await;
        let (_, mut data_rx) = node.peer(1, 0).await;

        // Neither readiness nor a recovered publication escapes while the drain is held.
        select! {
            result = &mut ready => panic!("ready must wait for the recovery drain: {result:?}"),
            result = data_rx.recv() => {
                panic!("a recovered publication must wait for ready: {result:?}")
            },
            () = context.sleep(RECOVERY_DELAY) => {},
        }

        // Releasing the drain readies the voter and republishes the original block.
        drain.release();
        ready.await.expect("the recovered voter must become ready");
        let recovered = expect_within(
            &context,
            Duration::from_secs(1),
            next_block(&node, &mut data_rx),
            "the pre-ack recovery publication must be preserved",
        )
        .await;
        assert_eq!(recovered, expected);
    });
}

#[test_traced]
fn repeated_pre_ack_recovery_crashes_keep_the_suffix_bounded() {
    // Reopen the same store repeatedly without acknowledging a new generation.
    const SEED: u64 = 108;
    const RESTARTS: usize = 5;

    let role = Role::Validator(Participant::new(0));

    // Run until the first generation is durable, then crash.
    let runner = DeterministicRunner::timed(Duration::from_secs(30));
    let (_, mut checkpoint) = runner.start_and_recover(move |context| async move {
        let mut node = NodeBuilder::new(SEED, role, "bounded_recovery")
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        let _ = next_block(&node, &mut data_rx).await;
        for _ in 0..100 {
            if node.inspect().await.pending_barrier().is_none() {
                node.crash(&context).await;
                return;
            }
            context.sleep(Duration::from_millis(10)).await;
        }
        panic!("the source generation must become durable");
    });

    // Each restart compacts its recovery base before any actor exists, then crashes before its
    // generation acknowledgement.
    for _ in 0..RESTARTS {
        let gates = TestGates::default();
        let mut synced_generation = gates.arm_next_after_sync();
        let checkpoint_syncs = PendingSyncs::default();
        checkpoint_syncs.arm();
        let DeferredSync {
            release: release_startup_sync,
            blocked: startup_sync_blocked,
        } = next_pending_sync(&checkpoint_syncs);
        let runner = DeterministicRunner::from(checkpoint);
        let (_, next_checkpoint) = runner.start_and_recover(move |context| async move {
            let limits = VoterLimits {
                checkpoint_interval: NZU64!(1),
                ..voter_limits()
            };
            let mut starting = Box::pin(
                NodeBuilder::new(SEED, role, "bounded_recovery")
                    .attachments(Attachments {
                        checkpoint_syncs: checkpoint_syncs.clone(),
                        hooks: TestHooks::default().with_gates(gates),
                        ..Attachments::default()
                    })
                    .limits(move |actor_limits| actor_limits.voter = limits)
                    .start_pending(&context),
            );
            select! {
                result = startup_sync_blocked => {
                    result.expect("recovery compaction must reach the storage fence");
                },
                _ = &mut starting => {
                    panic!("recovery must construct actors only after its compacted base is durable");
                },
                () = context.sleep(Duration::from_secs(2)) => {
                    panic!("recovery must reach its actor-free storage fence");
                },
            }
            assert_eq!(
                count_running_tasks(&context, "bounded_recovery"),
                0,
                "actors must not run while recovery storage is fenced"
            );
            release_startup_sync
                .send(Ok(()))
                .expect("the startup storage fence must still be pending");
            checkpoint_syncs.unblock();
            let (node, ready) = starting.await;
            let mut ready = Box::pin(ready);
            select! {
                () = synced_generation.wait_entered() => {},
                result = &mut ready => {
                    panic!("recovery must not become ready before its generation acknowledgement: {result:?}");
                },
                () = context.sleep(Duration::from_secs(2)) => {
                    panic!("the recovery generation must reach the post-sync crash cut");
                },
            }
            node.crash(&context).await;
        });
        checkpoint = next_checkpoint;
    }

    // Recovery replays one event and keeps at most two journal sections.
    DeterministicRunner::from(checkpoint).start(move |context| async move {
        let committee = Committee::<FnDsa>::builder(SEED, 6).build();
        let mut store_context = context.child("bounded_recovery_stores");
        let recovered = Box::pin(recover::<_, Sha256, _, _, _>(
            &mut store_context,
            RecoveryConfig {
                profile: profile(&committee, role),
                partition_prefix: &format!("node_{SEED}"),
                scheme: &committee.signers[0],
                strategy: &Sequential,
                page_cache: CacheRef::new(paged::page_size(4_096), NZUsize!(8)),
                checkpoint_interval: voter_limits().checkpoint_interval,
                inflight_application: NZUsize!(4),
            },
            &MockApplication::new(),
        ))
        .await
        .expect("stores must recover after repeated pre-ack crashes");
        assert_eq!(
            recovered.replayed,
            Some(1),
            "each restart must replace, rather than extend, the replay suffix"
        );

        let sections = context
            .scan(&partitions(&format!("node_{SEED}")).journal)
            .await
            .expect("the journal partition must remain readable");
        assert!(
            sections.len() <= 2,
            "repeated recovery must not retain obsolete journal sections: {sections:?}"
        );
    });
}
