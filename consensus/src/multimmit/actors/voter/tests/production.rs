//! Local block building, custody, checkpointing, and signed-publication tests.

use super::harness::{
    Attachments, NodeBuilder, TestReporter, da_certificate, next_block, voter_limits,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::voter::{VoterLimits, actor::TestHooks, persistence::TestGates},
        config::Role,
        mocks::{Committee, FnDsa, MockApplication},
        storage::partitions,
        testing::{expect_before, expect_within},
        types::{Activity, Artifact, ChainId, Context},
        wire::{CertificateMessage, DataMessage, Envelope, EnvelopeConfig},
    },
    types::{Participant, View},
};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::{select, test_collect_traces, test_traced};
use commonware_p2p::{Receiver as _, Recipients, Sender as _};
use commonware_runtime::{
    Clock as _, Error as RuntimeError, Metrics as _, Runner as _, Spawner as _, Storage as _,
    Supervisor as _,
    deterministic::{Config as DeterministicConfig, Runner as DeterministicRunner},
    telemetry::traces::collector::TraceStorage,
};
use commonware_utils::NZU64;
use std::time::Duration;
use tracing::Level;

#[test_traced]
fn fresh_validator_requests_a_block_without_work_update() {
    let executor = DeterministicRunner::default();
    executor.start(|context| async move {
        let application = MockApplication::new();
        let mut build = application.gate_build();
        let log = application.log();
        let _node = NodeBuilder::new(61, Role::Validator(Participant::new(0)), "primary")
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;

        select! {
            () = build.wait_started() => {},
            () = context.sleep(Duration::from_millis(250)) => {
                panic!("a fresh validator must request a block on its own");
            },
        }
        assert_eq!(log.lock().proposed, 1);
        build.release();
    });
}

#[test_traced]
fn declined_build_is_retried_without_another_work_update() {
    let executor = DeterministicRunner::default();
    executor.start(|context| async move {
        let application = MockApplication::builder().decline(1).build();
        let log = application.log();
        let node = NodeBuilder::new(62, Role::Validator(Participant::new(0)), "primary")
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;

        let header = expect_within(
            &context,
            Duration::from_millis(500),
            next_block(&node, &mut data_rx),
            "a declined application build must be retried after the production interval",
        )
        .await;
        assert_eq!(
            header.body_digest(),
            MockApplication::block_digest(Context::from(&header), b"mock payload 1")
        );

        // The producer may already have requested its next pipelined block, so compare the
        // counts. Exactly one request, the first, went unbuilt.
        let log = log.lock();
        assert!(log.built >= 1);
        assert_eq!(
            log.proposed,
            log.built + 1,
            "exactly one request must be declined"
        );
    });
}

#[test_traced]
fn checkpoints_interleave_with_pipelined_barriers() {
    // Barriers pipeline behind staged application, so a checkpoint must never observe a batch
    // the machine emitted but the journal has not appended. A one-event interval forces a
    // checkpoint attempt at every acknowledgement, exactly where that window would open.
    let executor = DeterministicRunner::default();
    executor.start(|context| async move {
        // Every acknowledged event is due for a checkpoint.
        let mut node = NodeBuilder::new(53, Role::Validator(Participant::new(0)), "primary")
            .limits(|limits| limits.voter.checkpoint_interval = NZU64!(1))
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;

        // Two blocks fill the solo producer's pipeline window. Every event in between forces a
        // checkpoint attempt against the live barrier pipeline.
        for _ in 0..2 {
            next_block(&node, &mut data_rx).await;
        }
        let inspection = node.inspect().await;
        assert!(inspection.produced_blocks() >= 2);
    });
}

#[test_traced]
fn checkpoint_roll_and_prune_keep_control_live() {
    // Use the same committee across checkpoint rolls and leave room for several appends per cut.
    const SEED: u64 = 89;
    const CHECKPOINT_INTERVAL: u64 = 32;

    DeterministicRunner::timed(Duration::from_secs(20)).start(|context| async move {
        let application = MockApplication::new();
        let application_log = application.log();
        let gates = TestGates::default();
        let mut roll = gates.arm_next_roll();
        let mut before_prune = gates.arm_next_before_prune();
        let mut after_prune = gates.arm_next_after_prune();
        let limits = VoterLimits {
            checkpoint_interval: NZU64!(CHECKPOINT_INTERVAL),
            ..voter_limits()
        };
        let mut node = NodeBuilder::new(
            SEED,
            Role::Validator(Participant::new(0)),
            "checkpoint_fence",
        )
        .attachments(Attachments {
            application,
            hooks: TestHooks::default().with_gates(gates.clone()),
            ..Attachments::default()
        })
        .limits(move |actor_limits| actor_limits.voter = limits)
        .start(&context)
        .await;
        let (mut data_tx, mut data_rx) = node.peer(1, 0).await;

        // Certify every produced block through the real peer and ingress path. Each certificate
        // reopens the bounded producer window, so authority-producing work stays available until
        // the checkpoint fence pauses its admission.
        let feeder_committee = Committee::<FnDsa>::builder(SEED, 6).build();
        let feeder_me = node.me.clone();
        let feeder = context
            .child("checkpoint_feeder")
            .spawn(move |_| async move {
                while let Ok((_, bytes)) = data_rx.recv().await {
                    let envelope = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
                        bytes,
                        &EnvelopeConfig {
                            max_frame_bytes: usize::MAX,
                            epoch: feeder_committee.config.epoch(),
                            payload: feeder_committee.codec(),
                        },
                    )
                    .expect("the node must emit canonical data envelopes");
                    let DataMessage::Block(block) = envelope.into_payload() else {
                        continue;
                    };
                    let header = block.header().clone();
                    let certificate = da_certificate(&feeder_committee, &header);
                    data_tx.send(
                        Recipients::One(feeder_me.clone()),
                        Envelope::new(
                            feeder_committee.config.epoch(),
                            DataMessage::<FnDsa, Sha256Digest>::DaCertificate(certificate),
                        )
                        .encode(),
                        false,
                    );
                }
            });

        // The roll follows sustained production. Post-cut authority waits for it while inspection
        // still answers.
        select! {
            () = roll.wait_entered() => {},
            () = context.sleep(Duration::from_secs(5)) => {
                panic!("continuous authority load must not starve the journal roll");
            },
        }
        assert!(
            application_log.lock().built >= 3,
            "the checkpoint must follow sustained certificate-driven production"
        );
        let roll_appends = gates.appends().len();
        expect_within(
            &context,
            Duration::from_secs(1),
            node.inspect(),
            "journal rolling must not block read-only inspection",
        )
        .await;
        assert_eq!(
            gates.appends().len(),
            roll_appends,
            "post-cut authority must wait for the journal roll"
        );
        roll.release();

        // A stalled prune holds journal growth after a durable checkpoint while inspection still
        // answers.
        select! {
            () = before_prune.wait_entered() => {},
            () = context.sleep(Duration::from_secs(5)) => {
                panic!("continuous authority load must not starve checkpoint pruning");
            },
        }
        let prune_appends = gates.appends().len();
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(
            gates.appends().len(),
            prune_appends,
            "a stalled prune must not reopen post-cut journal growth"
        );
        expect_within(
            &context,
            Duration::from_secs(1),
            node.inspect(),
            "the prune fence must not block read-only inspection",
        )
        .await;
        let checkpoint_partition = partitions(&format!("node_{SEED}")).checkpoints;
        assert!(
            !context
                .scan(&checkpoint_partition)
                .await
                .unwrap()
                .is_empty(),
            "pruning must follow a durable checkpoint"
        );
        before_prune.release();

        // The completed prune removes the checkpoint-covered journal section.
        select! {
            () = after_prune.wait_entered() => {},
            () = context.sleep(Duration::from_secs(5)) => {
                panic!("the admitted prune must complete");
            },
        }
        let journal_partition = partitions(&format!("node_{SEED}")).journal;
        let sections = context
            .scan(&journal_partition)
            .await
            .expect("the journal partition must remain readable");
        assert!(
            sections
                .iter()
                .all(|name| name.as_slice() != 0u64.to_be_bytes()),
            "pruning must remove the checkpoint-covered journal section"
        );
        after_prune.release();

        feeder.abort();
        let _ = feeder.await;
    });
}

#[test_traced]
fn fresh_validator_builds_signs_and_publishes_a_block() {
    let executor = DeterministicRunner::default();
    executor.start(|context| async move {
        let mut node = NodeBuilder::new(41, Role::Validator(Participant::new(0)), "primary")
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;

        let header = next_block(&node, &mut data_rx).await;
        assert_eq!(header.chain().get(), 0);
        assert!(
            [b"mock payload 1".as_slice(), b"mock payload 2".as_slice()]
                .into_iter()
                .map(|payload| MockApplication::block_digest(Context::from(&header), payload))
                .any(|commitment| commitment == header.body_digest())
        );

        // The producer keeps building while its certificate window remains open.
        let inspection = node.inspect().await;
        assert!(inspection.produced_blocks() >= 1);

        // Progress and data traffic are exported, with only finality kept per chain.
        let metrics = context.encode();
        assert!(
            !metrics.contains("primary_voter_view_advances_total"),
            "current_view must be the single source of leader-view progress: {metrics}"
        );
        for metric in ["transmissions_total", "transmitted_bytes_total"] {
            assert!(
                metrics.lines().any(|line| {
                    line.contains(metric)
                        && line.contains("plane=\"Data\"")
                        && !line.ends_with(" 0")
                }),
                "published data traffic must be counted in {metric}: {metrics}"
            );
        }
        for name in [
            "primary_voter_current_view",
            "primary_voter_proposal_anchor_view",
            "primary_voter_produced_blocks",
            "primary_voter_producer_pipeline_blocked",
            "primary_voter_invalid_blocks",
            "primary_voter_unavailable_validations",
            "primary_voter_validation_latency",
            "primary_voter_build_active",
            "primary_voter_custody_active",
            "primary_voter_build_latency",
            "primary_voter_vqc_latency",
            "primary_voter_lqc_latency",
            "primary_voter_chains_finalized{chain=\"0\"}",
            "primary_voter_chain_certified_floor",
            "primary_voter_chain_da_voted_floor",
            "primary_voter_chain_known_floor",
            "primary_voter_lagging_chains",
        ] {
            assert!(
                metrics.contains(name),
                "metric {name} must be exported: {metrics}"
            );
        }

        // Per-chain series scale with the validator count, so only finality stays per chain.
        for name in [
            "primary_voter_chains_known",
            "primary_voter_chains_certified",
            "primary_voter_chains_da_voted",
        ] {
            assert!(
                !metrics.contains(name),
                "metric {name} must not be exported: {metrics}"
            );
        }
    });
}

#[test_collect_traces]
fn delayed_custody_failure_is_recorded_once_on_its_original_root(traces: TraceStorage) {
    let config = DeterministicConfig::new()
        .with_timeout(Some(Duration::from_secs(10)))
        .with_catch_panics(true);
    DeterministicRunner::new(config).start(|context| async move {
        let application = MockApplication::builder()
            .verify_result(Some(false))
            .build();
        let mut custody = application.gate_verification();
        application.permit_builds(1);
        let mut node = NodeBuilder::new(76, Role::Validator(Participant::new(0)), "fatal_root")
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;
        custody.wait_started().await;

        // Advance to view 2 while the view-1 custody is still pending.
        let (mut certificates, _) = node.peer(1, 2).await;
        certificates.send(
            Recipients::One(node.me.clone()),
            node.envelope(CertificateMessage::<FnDsa, Sha256Digest>::Nullification(
                node.committee.nullification(View::new(1)),
            ))
            .encode(),
            true,
        );
        while node.inspect().await.view() == View::new(1) {
            context.sleep(Duration::from_millis(1)).await;
        }

        // The failed custody ends the voter with one error on its original view-1 root.
        custody.release();
        assert!(matches!(
            node.tasks.remove(1).await,
            Err(RuntimeError::Exited)
        ));
        let mut errors = traces.get_by_level(Level::ERROR);
        errors.retain(|event| event.metadata.content == "voter failed");
        assert_eq!(
            errors.len(),
            1,
            "exactly one terminal error must be recorded: {errors:?}"
        );
        let error = &errors[0];
        assert_eq!(
            error.spans.len(),
            1,
            "the error must be recorded directly on its root"
        );
        assert_eq!(error.spans[0].content, "multimmit.voter.round");
        error.spans[0].expect_field_exact("view", "1").unwrap();
    });
}

/// One signed publication must not reach the wire before the barrier sync covering it.
#[test_traced]
fn publication_waits_for_the_covering_barrier_sync() {
    // Hold the sync long enough to detect an early publication.
    const STORAGE_DELAY: Duration = Duration::from_millis(250);

    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let application = MockApplication::new();
        let mut build = application.gate_build();
        application.permit_builds(1);
        let gates = TestGates::default();
        let reporter = TestReporter::default();
        let node = NodeBuilder::new(
            81,
            Role::Validator(Participant::new(0)),
            "publication_barrier",
        )
        .attachments(Attachments {
            application,
            reporter: reporter.clone(),
            hooks: TestHooks::default().with_gates(gates.clone()),
            ..Attachments::default()
        })
        .start(&context)
        .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        build.wait_started().await;

        // Hold the authorization append after it reaches the journal. Private signing can finish
        // while the journal owner is paused, but the owner cannot append the signed completion
        // yet.
        let mut authorization_append = gates.arm_after_append();
        build.release();
        authorization_append.wait_entered().await;

        // Catch the signed completion after it appends, then arm the one sync that covers both the
        // non-exposing authorization and the ready signature.
        let mut signature_append = gates.arm_after_append();
        authorization_append.release();
        signature_append.wait_entered().await;
        let mut publication_sync = gates.arm_next_start_sync();
        signature_append.release();
        publication_sync.wait_entered().await;

        // One sync is necessary and sufficient for this causally ready authorization and
        // signature wave. Nothing reaches the wire while it is held, however long it takes.
        select! {
            result = data_rx.recv() => {
                panic!("a signed publication must wait for the covering barrier sync: {result:?}");
            },
            () = context.sleep(STORAGE_DELAY) => {},
        }

        // The block is proposed but not reported as accepted until the release publishes it.
        let reported = || {
            reporter
                .activities()
                .into_iter()
                .filter(|activity| {
                    matches!(
                        activity, Activity::ProtocolAccepted { artifact, .. }
                            if matches!(artifact.as_ref(), Artifact::TransactionBlock(_))
                    )
                })
                .count()
        };
        assert_eq!(reported(), 0);
        assert!(
            reporter
                .activities()
                .iter()
                .any(|a| matches!(a, Activity::TransactionProposed { .. }))
        );
        publication_sync.release();
        expect_within(
            &context,
            Duration::from_secs(1),
            next_block(&node, &mut data_rx),
            "the durable signed wave must reach the wire",
        )
        .await;
        assert_eq!(reported(), 1);
    });
}

#[test_traced]
fn verified_block_signing_reaches_wire_without_application_correlation() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let application = MockApplication::new();
        let mut verification = application.gate_verification();
        application.pause_building();
        let node = NodeBuilder::new(82, Role::Validator(Participant::new(0)), "verify_timing")
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (mut peer_tx, mut peer_data_rx) = node.peer(1, 0).await;
        let commitment = Sha256::hash(&[b"timed remote payload"]);
        let block = node.committee.signed_block(ChainId::new(1), commitment);
        peer_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(DataMessage::Block(block)).encode(),
            false,
        );
        verification.wait_started().await;
        verification.release();

        // The verified block's DA vote reaches the wire.
        let deadline = context.current() + Duration::from_secs(1);
        loop {
            let (_, bytes) = expect_before(
                &context,
                deadline,
                peer_data_rx.recv(),
                "the DA vote must be published",
            )
            .await
            .expect("the network must stay up");
            let envelope = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
                bytes,
                &node.envelope_cfg(node.committee.codec()),
            )
            .expect("the node must emit canonical envelopes");
            if let DataMessage::DaVote(vote) = envelope.into_payload()
                && vote.header().body_digest() == commitment
            {
                break;
            }
        }
    });
}

#[test_traced]
fn cancel_custody_race_with_queued_completion_recovers_production() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let application = MockApplication::builder()
            .gate_chain(ChainId::new(0))
            .build();
        let mut custody = application.gate_verification();
        let gates = TestGates::default();
        let mut node = NodeBuilder::new(87, Role::Validator(Participant::new(0)), "custody_race")
            .attachments(Attachments {
                application,
                hooks: TestHooks::default().with_gates(gates.clone()),
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (mut peer_tx, mut peer_data_rx) = node.peer(1, 0).await;

        // Wait until the local producer has built height 1 on chain 0 and paused in custody.
        custody.wait_started().await;

        // Deliver a certified sibling header at height 1 on chain 0 and hold its non-exposing
        // persistence append so persistence completion and custody completion land together.
        let sibling_header = node
            .committee
            .transaction_header(ChainId::new(0), Sha256::hash(&[b"certified sibling"]));
        let sibling_cert = da_certificate(&node.committee, &sibling_header);
        let mut persist_append = gates.arm_after_append();
        peer_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(DataMessage::DaCertificate(sibling_cert))
                .encode(),
            false,
        );
        persist_append.wait_entered().await;

        // CancelCustody must fire immediately when DaCertificateRecorded stages, before
        // persistence finishes, so custody is cancelled without waiting on the barrier.
        custody.wait_cancelled().await;
        persist_append.release();

        // The voter must survive the race, settle the cancellation, and publish height 2
        // extending the certified sibling rather than stalling or panicking.
        let next = expect_within(
            &context,
            Duration::from_secs(2),
            next_block(&node, &mut peer_data_rx),
            "production must resume on the certified sibling after the custody cancellation race",
        )
        .await;
        assert_eq!(next.chain(), ChainId::new(0));
        assert_eq!(next.height().get(), 2);
        assert_eq!(next.parent(), sibling_header.block_ref::<Sha256>().digest());

        let inspection = node.inspect().await;
        assert!(inspection.produced_blocks() >= 1);
    });
}

#[test_collect_traces]
fn panicking_application_task_fails_voter_instead_of_stopping_quietly(traces: TraceStorage) {
    let config = DeterministicConfig::new()
        .with_timeout(Some(Duration::from_secs(10)))
        .with_catch_panics(true);
    DeterministicRunner::new(config).start(|context| async move {
        let application = MockApplication::new();
        application.log().lock().validate = Some(std::sync::Arc::new(|_, _| {
            Box::pin(async { panic!("injected custody panic") })
        }));
        let mut node = NodeBuilder::new(88, Role::Validator(Participant::new(0)), "app_panic")
            .attachments(Attachments {
                application,
                ..Attachments::default()
            })
            .start(&context)
            .await;

        assert!(matches!(
            node.tasks.remove(1).await,
            Err(RuntimeError::Exited)
        ));
        let mut errors = traces.get_by_level(Level::ERROR);
        errors.retain(|event| event.metadata.content == "voter failed");
        assert_eq!(
            errors.len(),
            1,
            "panicking application task must log fatal voter failure instead of stopping quietly: {errors:?}"
        );
    });
}
