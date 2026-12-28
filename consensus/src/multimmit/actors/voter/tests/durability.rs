//! Journal stall and durability-cut exposure tests.

use super::harness::{
    Attachments, DurableLedger, ExposureLedger, Node, NodeBuilder, TestReporter, next_block,
    profile, slot_publications, voter_limits, wait_for_live_publication, wait_for_slot_block,
};
use crate::{
    multimmit::{
        actors::voter::{
            VoterLimits,
            actor::{TestDurableAttempt, TestEvent, TestHooks},
            persistence::TestGates,
        },
        config::Role,
        machine::{
            Cursor, DurableEffect, EffectId, Generation, MAX_STAGED_BARRIERS, Publication,
            SendRequest, SignRequest,
            testing::{EffectExt, fixtures::BarrierCut, signing::SigningCase},
        },
        mocks::{Committee, FnDsa, MockApplication, RecordingReporter, cluster::start_network},
        storage::partitions,
        testing::{expect_within, metric_total},
        types::{
            Activity, Artifact, ChainId, Context, PathLimits, SignedTransactionBlock, ViewMessage,
        },
        wire::{CertificateMessage, ConsensusMessage, DataMessage, Envelope},
    },
    types::{Attributable as _, Participant, View},
};
use commonware_codec::{Decode as _, Encode as _};
use commonware_cryptography::{
    Hasher as _, Sha256, ed25519::PublicKey as Ed25519PublicKey, sha256::Digest as Sha256Digest,
};
use commonware_macros::{select, test_traced};
use commonware_p2p::{Receiver as P2pReceiver, Recipients, Sender as _};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Metrics as _, Runner as _, Storage as _,
    deterministic::{Context as DeterministicContext, Runner as DeterministicRunner},
    telemetry::metrics::metric_sum,
};
use commonware_utils::{NZU64, test_rng};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// The journal storage call a stall test holds.
#[derive(Copy, Clone)]
enum JournalStall {
    /// The next append.
    Append,
    /// The next sync start.
    StartSync,
}

/// Holds one journal storage call and checks that voter control, peer verification, and the view
/// timer keep running.
async fn assert_journal_stall_does_not_block_voter(
    context: &DeterministicContext,
    seed: u64,
    instance: &'static str,
    stall: JournalStall,
) {
    let application = MockApplication::default();
    application.pause_building();
    let gates = TestGates::default();
    let mut node = NodeBuilder::new(seed, Role::Validator(Participant::new(0)), instance)
        .attachments(Attachments {
            application,
            hooks: TestHooks::default().with_gates(gates.clone()),
            ..Attachments::default()
        })
        .start(context)
        .await;

    // Hold the next journal call, and drive the voter into it with a remote block.
    let mut gate = match stall {
        JournalStall::Append => gates.arm_next_append(),
        JournalStall::StartSync => gates.arm_next_start_sync(),
    };
    let (mut data_tx, _) = node.peer(1, 0).await;
    let (mut consensus_tx, _) = node.peer(2, 1).await;

    let remote = node.committee.signed_block(
        ChainId::new(1),
        Sha256::hash(&[b"journal stall remote payload"]),
    );
    data_tx.send(
        Recipients::One(node.me.clone()),
        node.envelope(DataMessage::Block(remote)).encode(),
        false,
    );
    select! {
        () = gate.wait_entered() => {},
        () = context.sleep(Duration::from_secs(1)) => {
            panic!("the voter must reach the armed journal storage call");
        },
    }

    // Voter control answers, and a peer vote still reaches the machine.
    let baseline = expect_within(
        context,
        Duration::from_millis(100),
        node.inspect(),
        "pending journal storage must not block voter control",
    )
    .await
    .waiting_artifacts();
    let leader = node.committee.leader_block(View::new(1));
    let vote = node.committee.vote(Participant::new(2), &leader);
    consensus_tx.send(
        Recipients::One(node.me.clone()),
        node.envelope(ConsensusMessage::Vote(vote)).encode(),
        true,
    );

    let peer_deadline = context.current() + Duration::from_secs(1);
    loop {
        let inspection = expect_within(
            context,
            Duration::from_millis(100),
            node.inspect(),
            "pending journal storage must not block voter control",
        )
        .await;
        if inspection.waiting_artifacts() > baseline {
            break;
        }
        select! {
            () = context.sleep(Duration::from_millis(10)) => {},
            () = context.sleep_until(peer_deadline) => {
                panic!(
                    "pending journal storage must not block peer verification or machine service"
                );
            },
        }
    }

    // The view timer still fires, and voter control still answers afterwards.
    let metric = format!("{instance}_voter_view_timeouts_total 1");
    let timer_deadline = context.current() + Duration::from_secs(1);
    loop {
        let metrics = context.encode();
        if metrics.lines().any(|line| line == metric) {
            break;
        }
        select! {
            () = context.sleep(Duration::from_millis(10)) => {},
            () = context.sleep_until(timer_deadline) => {
                panic!("pending journal storage must not block the view timer: {metrics}");
            },
        }
    }
    expect_within(
        context,
        Duration::from_millis(100),
        node.inspect(),
        "voter control must keep running after servicing the timer",
    )
    .await;

    gate.release();
}

#[test_traced]
fn pending_journal_append_does_not_starve_voter_progress() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        assert_journal_stall_does_not_block_voter(
            &context,
            77,
            "append_stall",
            JournalStall::Append,
        )
        .await;
    });
}

#[test_traced]
fn pending_journal_start_sync_does_not_starve_voter_progress() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        assert_journal_stall_does_not_block_voter(
            &context,
            78,
            "start_sync_stall",
            JournalStall::StartSync,
        )
        .await;
    });
}

#[test_traced]
fn stalled_journal_sync_bounds_staged_persistence() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let gates = TestGates::default();
        let mut node = NodeBuilder::new(79, Role::Observer, "staged_bound")
            .attachments(Attachments {
                hooks: TestHooks::default().with_gates(gates.clone()),
                ..Attachments::default()
            })
            .start(&context)
            .await;

        // Hold the next journal sync, then enter view 2 with an L-QC.
        let mut sync = gates.arm_next_start_sync();
        let (mut certificates_tx, _) = node.peer(2, 2).await;
        certificates_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(CertificateMessage::Lqc(node.committee.lqc(View::new(1)))).encode(),
            true,
        );

        // Feed chained L-QCs until staged persistence reaches its ceiling, then two more views.
        let metric = "staged_bound_voter_staged_batches";
        let ceiling = MAX_STAGED_BARRIERS as f64;
        let mut parent = node.committee.vqc(View::new(1));
        let mut ceiling_view = None;
        let mut last_submitted_view = 0;
        for view in 2..=128 {
            let block = node.committee.leader_block_with_parent(View::new(view), &parent);
            let votes = (0..node.committee.codec().view_quorum())
                .map(|signer| node.committee.vote(Participant::from_usize(signer), &block))
                .collect::<Vec<_>>();
            let messages = votes
                .iter()
                .cloned()
                .map(ViewMessage::Vote)
                .collect::<Vec<_>>();
            let lqc = node
                .committee
                .verifier
                .assemble_lqc::<_, Sha256, _>(&mut test_rng(), block.block().clone(), &votes, &Sequential)
                .expect("a quorum of chained votes must aggregate");
            parent = node
                .committee
                .verifier
                .assemble_vqc::<_, Sha256, _>(&mut test_rng(), block.block().clone(), &messages, &Sequential)
                .expect("a quorum of chained view messages must aggregate");
            certificates_tx.send(
                Recipients::One(node.me.clone()),
                node.envelope(CertificateMessage::Lqc(lqc)).encode(),
                true,
            );

            if let Some(first_fenced_view) = ceiling_view {
                last_submitted_view = view;
                context.sleep(Duration::from_millis(1)).await;
                let encoded = context.encode();
                assert_eq!(metric_sum(&encoded, metric, &[]), ceiling, "{encoded}");
                if view == first_fenced_view + 2 {
                    break;
                }
                continue;
            }

            let deadline = context.current() + Duration::from_secs(1);
            loop {
                let encoded = context.encode();
                if metric_sum(&encoded, metric, &[]) == ceiling {
                    ceiling_view = Some(view);
                    last_submitted_view = view;
                    break;
                }
                if metric_sum(&encoded, "staged_bound_voter_current_view", &[]) > view as f64 {
                    break;
                }
                select! {
                    () = context.sleep(Duration::from_millis(1)) => {},
                    () = context.sleep_until(deadline) => {
                        let inspection = node.inspect().await;
                        panic!("the chained L-QC must advance view {view}: {inspection:?}");
                    },
                }
            }
        }

        // While the sync is held, staged persistence stays at its ceiling and the view stays
        // fenced.
        select! {
            () = sync.wait_entered() => {},
            () = context.sleep(Duration::from_secs(1)) => {
                panic!("the voter must reach the armed journal sync");
            },
        }

        let ceiling_view = ceiling_view.expect("staged persistence must reach its ceiling");
        assert_eq!(last_submitted_view, ceiling_view + 2);
        let encoded = context.encode();
        assert_eq!(metric_sum(&encoded, metric, &[]), ceiling, "{encoded}");
        let fenced_view = metric_sum(&encoded, "staged_bound_voter_current_view", &[]);

        context.sleep(Duration::from_secs(2)).await;
        let encoded = context.encode();
        assert_eq!(metric_sum(&encoded, metric, &[]), ceiling, "{encoded}");
        assert_eq!(
            metric_sum(&encoded, "staged_bound_voter_current_view", &[]),
            fenced_view,
            "{encoded}"
        );
        expect_within(
            &context,
            Duration::from_millis(100),
            node.inspect(),
            "the persistence fence must not block voter control",
        )
        .await;

        // Releasing the sync drains staged persistence and resumes view progress.
        sync.release();
        let deadline = context.current() + Duration::from_secs(2);
        loop {
            let encoded = context.encode();
            if metric_sum(&encoded, metric, &[]) == 0.0
                && metric_sum(&encoded, "staged_bound_voter_current_view", &[]) > fenced_view
            {
                break;
            }
            select! {
                () = context.sleep(Duration::from_millis(10)) => {},
                () = context.sleep_until(deadline) => {
                    panic!("persistence must fully drain and resume after the sync completes: {encoded}");
                },
            }
        }
    });
}

#[test_traced]
fn quiet_voter_syncs_its_buffered_journal_prefix_on_demand() {
    DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
        let mut node = NodeBuilder::new(80, Role::Observer, "quiet_prefix")
            .start(&context)
            .await;
        let (mut certificates_tx, _) = node.peer(2, 2).await;
        certificates_tx.send(
            Recipients::One(node.me.clone()),
            node.envelope(CertificateMessage::Lqc(node.committee.lqc(View::new(1))))
                .encode(),
            true,
        );

        // An observer signs nothing, so entering the next view stages only reconstructible
        // records, and no later input demands their durability.
        let deadline = context.current() + Duration::from_secs(1);
        loop {
            let inspection = node.inspect().await;
            if inspection.view() > View::new(1) {
                break;
            }
            select! {
                () = context.sleep(Duration::from_millis(1)) => {},
                () = context.sleep_until(deadline) => {
                    panic!("the L-QC must advance the view: {inspection:?}");
                },
            }
        }
        context.sleep(Duration::from_secs(5)).await;
        let inspection = node.inspect().await;
        assert!(inspection.persistence_pending(), "{inspection:?}");

        // Repeated requests collapse into one demand for the whole buffered prefix.
        let start_syncs = "quiet_prefix_voter_driver_journal_start_syncs_total";
        let baseline = metric_sum(&context.encode(), start_syncs, &[]);
        for _ in 0..8 {
            node.flusher.flush().unwrap();
        }
        let deadline = context.current() + Duration::from_millis(100);
        loop {
            let inspection = node.inspect().await;
            if !inspection.persistence_pending() {
                break;
            }
            select! {
                () = context.sleep(Duration::from_millis(1)) => {},
                () = context.sleep_until(deadline) => {
                    panic!("the flush must sync the journal prefix: {inspection:?}");
                },
            }
        }
        context.sleep(Duration::from_millis(100)).await;
        assert_eq!(
            metric_sum(&context.encode(), start_syncs, &[]),
            baseline + 1.0
        );
    });
}

/// A crash point in the lifecycle of the first signed block.
#[derive(Clone, Copy, Debug)]
enum DurabilityCut {
    /// A cut from the machine's barrier matrix.
    Journal(BarrierCut),
    /// After the publication's append, before the sync that covers it starts.
    AppendBeforeSync,
    /// Before the checkpoint roll that follows the published block.
    BeforeCheckpoint,
    /// After the checkpoint snapshot, before its prune.
    CheckpointBeforePrune,
    /// After the checkpoint prune completes.
    AfterSuccessfulPrune,
}

impl DurabilityCut {
    /// Returns whether the cut lies in the checkpoint lifecycle.
    const fn checkpointing(self) -> bool {
        matches!(
            self,
            Self::BeforeCheckpoint | Self::CheckpointBeforePrune | Self::AfterSuccessfulPrune
        )
    }

    /// Returns whether the signed block's subject is durable at the cut.
    const fn durable_subject(self) -> bool {
        matches!(
            self,
            Self::Journal(BarrierCut::AfterAppend | BarrierCut::AfterAck)
                | Self::BeforeCheckpoint
                | Self::CheckpointBeforePrune
                | Self::AfterSuccessfulPrune
        )
    }
}

/// The calibrated signing case and the durable effects expected before publication.
#[derive(Clone)]
struct DurableScenario {
    signing: SigningCase,
    before_publication: DurableLedger,
}

/// Records every data-plane exposure for `duration`.
async fn collect_data_exposure(
    context: &DeterministicContext,
    node: &Node,
    receiver: &mut impl P2pReceiver<Name = Ed25519PublicKey>,
    exposure: &mut ExposureLedger,
    duration: Duration,
) {
    let deadline = context.current() + duration;
    loop {
        select! {
            result = receiver.recv() => {
                let (_, bytes) = result.expect("the network must stay up");
                let envelope = Envelope::<DataMessage<FnDsa, Sha256Digest>>::decode_cfg(
                    bytes,
                    &node.envelope_cfg(node.committee.codec()),
                )
                .expect("the node must emit canonical envelopes");
                exposure.record(node, envelope.into_payload());
            },
            () = context.sleep_until(deadline) => return,
        }
    }
}

/// Returns the ledger of one block broadcast in `generation`.
fn exact_block_publication(
    id: EffectId,
    generation: u64,
    block: SignedTransactionBlock<FnDsa, Sha256Digest>,
) -> DurableLedger {
    BTreeMap::from([(
        id,
        vec![TestDurableAttempt {
            generation: Generation::new(generation),
            effect: DurableEffect::broadcast(Arc::new(Artifact::TransactionBlock(block))),
        }],
    )])
}

/// Returns the exact durable effects of producing and DA-voting `block` in `generation`.
fn exact_durable_ledger(
    committee: &Committee<FnDsa>,
    block: &SignedTransactionBlock<FnDsa, Sha256Digest>,
    generation: u64,
) -> DurableLedger {
    let attempt = |effect| {
        vec![TestDurableAttempt {
            generation: Generation::new(generation),
            effect,
        }]
    };
    let block = Arc::new(block.clone());
    let vote = committee.da_vote(Participant::new(0), block.header().clone());
    BTreeMap::from([
        (
            EffectId::from_cursor(Cursor::new(2)),
            attempt(DurableEffect::sign(SignRequest::TransactionBlock(
                block.header().clone(),
            ))),
        ),
        (
            EffectId::from_cursor(Cursor::new(3)),
            attempt(DurableEffect::broadcast(Arc::new(
                Artifact::TransactionBlock(block.as_ref().clone()),
            ))),
        ),
        (
            EffectId::from_cursor(Cursor::new(4)),
            attempt(DurableEffect::sign(SignRequest::DaVote(block))),
        ),
        (
            EffectId::from_cursor(Cursor::new(5)),
            attempt(DurableEffect::Publish(Publication::Send(Arc::from([
                SendRequest::new(Participant::new(0), Arc::new(Artifact::DaVote(vote))),
            ])))),
        ),
    ])
}

/// Returns the effects of [`exact_durable_ledger`] that publish nothing.
fn exact_private_ledger(
    committee: &Committee<FnDsa>,
    block: &SignedTransactionBlock<FnDsa, Sha256Digest>,
    generation: u64,
) -> DurableLedger {
    exact_durable_ledger(committee, block, generation)
        .into_iter()
        .filter(|(_, attempts)| {
            attempts
                .iter()
                .all(|attempt| attempt.effect.publication().is_none())
        })
        .collect()
}

/// Runs an uninterrupted node to fix the expected block and durable effect ledger.
fn calibrate_durable_scenario(seed: u64) -> DurableScenario {
    let role = Role::Validator(Participant::new(0));
    let application = MockApplication::new();
    application.pause_building();
    let gates = TestGates::default();
    let hooks = TestHooks::default();
    let committee = Committee::<FnDsa>::builder(seed, 6).build();
    let context =
        Context::from(&committee.transaction_header(ChainId::new(0), Sha256::hash(&[b"context"])));
    let expected_block = committee.signed_block(
        ChainId::new(0),
        MockApplication::block_digest(context, b"mock payload 1"),
    );
    let signing = SigningCase::first(expected_block.clone());
    let generation = signing.generation;
    let expected_ledger = exact_durable_ledger(&committee, &expected_block, generation);
    let before_publication = exact_private_ledger(&committee, &expected_block, generation);
    let runner = DeterministicRunner::timed(Duration::from_secs(10));
    runner.start(move |context| async move {
        let node = NodeBuilder::new(seed, role, "durability_node")
            .attachments(Attachments {
                application: application.clone(),
                hooks: hooks.clone().with_gates(gates.clone()),
                ..Attachments::default()
            })
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        application.permit_builds(1);
        let mut exposure = ExposureLedger::default();
        let block = wait_for_slot_block(
            &context,
            &node,
            &mut data_rx,
            &mut exposure,
            expected_block.header().chain(),
            expected_block.header().height(),
            expected_block.signer(),
        )
        .await;
        assert_eq!(block, expected_block);
        wait_for_live_publication(&context, &hooks, |effect| {
            matches!(effect.send_one(), Some(request)
                if matches!(request.artifact().as_ref(), Artifact::DaVote(vote)
                    if vote.header() == block.header()))
        })
        .await;

        let ledger = hooks.durable_effects();
        assert_eq!(
            ledger, expected_ledger,
            "the durable ledger must match the fixture"
        );
        DurableScenario {
            signing,
            before_publication,
        }
    })
}

/// Crashes a node at `cut`, then recovers it and checks its exposure and obligations.
fn exercise_durability_cut(cut: DurabilityCut, scenario: DurableScenario, seed: u64) {
    let application = MockApplication::new();
    application.pause_building();
    let first_app = application.clone();
    let first = scenario.clone();
    let runner = DeterministicRunner::timed(Duration::from_secs(10));
    let (exposure, checkpoint) = runner.start_and_recover(move |context| async move {
        first.crash_at(context, cut, seed, first_app).await
    });

    application.permit_builds(1);
    DeterministicRunner::from(checkpoint).start(move |context| async move {
        scenario
            .recover(context, cut, seed, application, exposure)
            .await;
    });
}

impl DurableScenario {
    async fn crash_at(
        &self,
        context: DeterministicContext,
        cut: DurabilityCut,
        seed: u64,
        application: MockApplication,
    ) -> ExposureLedger {
        let role = Role::Validator(Participant::new(0));
        let first_gates = TestGates::default();
        let first_hooks = TestHooks::default();
        let reporter = TestReporter::default();
        let expected = &self.signing.block;
        let limits = VoterLimits {
            checkpoint_interval: if cut.checkpointing() {
                NZU64!(1)
            } else {
                voter_limits().checkpoint_interval
            },
            ..voter_limits()
        };
        let node = NodeBuilder::new(seed, role, "durability_node")
            .attachments(Attachments {
                application: application.clone(),
                reporter: reporter.clone(),
                hooks: first_hooks.clone().with_gates(first_gates.clone()),
                ..Attachments::default()
            })
            .production_resolver()
            .limits(move |actor_limits| actor_limits.voter = limits)
            .start(&context)
            .await;
        let (_, mut data_rx) = node.peer(1, 0).await;
        let mut exposure = ExposureLedger::default();

        // Checkpoint cuts and the after-acknowledgement cut first let the block publish. The
        // other journal cuts gate the publication's own storage call.
        let mut gate = if cut.checkpointing()
            || matches!(cut, DurabilityCut::Journal(BarrierCut::AfterAck))
        {
            application.permit_builds(1);
            let block = wait_for_slot_block(
                &context,
                &node,
                &mut data_rx,
                &mut exposure,
                expected.header().chain(),
                expected.header().height(),
                expected.signer(),
            )
            .await;
            self.signing
                .check_outputs(BarrierCut::AfterAck, &reporter.activities(), Some(&block));
            if !cut.checkpointing() {
                node.crash(&context).await;
                return exposure;
            }
            assert_eq!(
                slot_publications(
                    &first_hooks.durable_effects(),
                    expected.header().chain(),
                    expected.header().height(),
                ),
                exact_block_publication(
                    self.signing.publication,
                    self.signing.generation,
                    expected.clone(),
                )
            );
            match cut {
                DurabilityCut::BeforeCheckpoint => first_gates.arm_next_roll(),
                DurabilityCut::CheckpointBeforePrune => first_gates.arm_next_before_prune(),
                DurabilityCut::AfterSuccessfulPrune => first_gates.arm_next_after_prune(),
                _ => unreachable!("this branch must handle only checkpoint cuts"),
            }
        } else {
            let generation = Generation::new(self.signing.generation);
            let cursor = Cursor::new(self.signing.publication.get());
            let gate = match cut {
                DurabilityCut::Journal(BarrierCut::BeforeAppend) => {
                    first_gates.arm_append_covering(generation, cursor)
                }
                DurabilityCut::AppendBeforeSync => {
                    first_gates.arm_start_sync_covering(generation, cursor)
                }
                DurabilityCut::Journal(BarrierCut::AfterAppend) => {
                    first_gates.arm_after_sync_covering(generation, cursor)
                }
                _ => unreachable!("this branch must handle only journal cuts"),
            };
            application.permit_builds(1);
            gate
        };

        // Crash at the gate after collecting what the node exposed.
        select! {
            () = gate.wait_entered() => {},
            () = context.sleep(Duration::from_secs(2)) => {
                panic!("{cut:?} must reach its exact storage coordinate");
            },
        }

        collect_data_exposure(
            &context,
            &node,
            &mut data_rx,
            &mut exposure,
            Duration::from_millis(50),
        )
        .await;
        if !cut.checkpointing() {
            self.check_private(cut, &reporter, &exposure, &first_hooks);
        }
        node.crash(&context).await;
        drop(gate);
        exposure
    }

    fn check_private(
        &self,
        cut: DurabilityCut,
        reporter: &TestReporter,
        exposure: &ExposureLedger,
        first_hooks: &TestHooks<FnDsa, Sha256Digest>,
    ) {
        let expected = &self.signing.block;
        let journal_cut = match cut {
            DurabilityCut::Journal(cut) => cut,
            DurabilityCut::AppendBeforeSync => BarrierCut::BeforeAppend,
            _ => unreachable!(),
        };
        self.signing.check_outputs(
            journal_cut,
            &reporter.activities(),
            exposure.block(
                expected.header().chain(),
                expected.header().height(),
                expected.signer(),
            ),
        );
        assert_eq!(
            first_hooks.durable_effects(),
            self.before_publication,
            "{cut:?} must execute only the calibrated pre-release effects"
        );
        assert!(
            slot_publications(
                &first_hooks.durable_effects(),
                expected.header().chain(),
                expected.header().height(),
            )
            .is_empty(),
            "{cut:?} must not execute its publication before acknowledgement"
        );
    }

    async fn recover(
        &self,
        context: DeterministicContext,
        cut: DurabilityCut,
        seed: u64,
        recovered_application: MockApplication,
        mut exposure: ExposureLedger,
    ) {
        let role = Role::Validator(Participant::new(0));
        let expected = &self.signing.block;
        let recovered_hooks = TestHooks::default();
        let node = NodeBuilder::new(seed, role, "durability_node")
            .attachments(Attachments {
                application: recovered_application,
                hooks: recovered_hooks.clone(),
                ..Attachments::default()
            })
            .production_resolver()
            .start(&context)
            .await;
        if matches!(cut, DurabilityCut::CheckpointBeforePrune) {
            let partition = partitions(&format!("node_{seed}")).journal;
            let sections = context
                .scan(&partition)
                .await
                .expect("the recovered journal partition must remain readable");
            assert!(
                sections
                    .iter()
                    .all(|name| name.as_slice() != 0u64.to_be_bytes()),
                "startup must complete checkpoint-covered pruning"
            );
        }
        let (_, mut data_rx) = node.peer(1, 0).await;
        let block = wait_for_slot_block(
            &context,
            &node,
            &mut data_rx,
            &mut exposure,
            expected.header().chain(),
            expected.header().height(),
            expected.signer(),
        )
        .await;
        collect_data_exposure(
            &context,
            &node,
            &mut data_rx,
            &mut exposure,
            Duration::from_millis(50),
        )
        .await;

        self.check_recovered(cut, &node, &exposure, &recovered_hooks, block);
    }

    fn check_recovered(
        &self,
        cut: DurabilityCut,
        node: &Node,
        exposure: &ExposureLedger,
        recovered_hooks: &TestHooks<FnDsa, Sha256Digest>,
        block: SignedTransactionBlock<FnDsa, Sha256Digest>,
    ) {
        let expected = self.signing.block.clone();
        let alternate = node.committee.signed_block(
            ChainId::new(0),
            MockApplication::block_digest(Context::from(expected.header()), b"mock payload 2"),
        );
        if cut.durable_subject() {
            assert_eq!(
                block, expected,
                "{cut:?} must keep its durable signing subject"
            );
        } else {
            assert!(
                block == expected || block == alternate,
                "{cut:?} must expose one of the two independently constructed subjects"
            );
        }
        assert_eq!(
            exposure
                .blocks
                .iter()
                .filter(|((chain, height, signer), _)| {
                    *chain == expected.header().chain()
                        && *height == expected.header().height()
                        && *signer == expected.signer()
                })
                .count(),
            1,
            "{cut:?} must expose exactly one artifact for the signing slot"
        );

        let publications = slot_publications(
            &recovered_hooks.durable_effects(),
            block.header().chain(),
            block.header().height(),
        );
        if cut.durable_subject() {
            assert_eq!(
                publications,
                exact_block_publication(
                    self.signing.publication,
                    self.signing.generation + 1,
                    expected,
                ),
                "{cut:?} must reissue the exact durable obligation"
            );
        } else {
            let publication_entries = publications.iter().collect::<Vec<_>>();
            let [(id, attempts)] = publication_entries.as_slice() else {
                panic!(
                    "{cut:?} must issue exactly one recovered slot obligation: {publications:?}"
                );
            };
            assert_eq!(attempts.len(), 1);
            assert_eq!(
                attempts[0].generation,
                Generation::new(self.signing.generation + 1)
            );
            assert_eq!(
                attempts[0].effect,
                DurableEffect::broadcast(Arc::new(Artifact::TransactionBlock(block)))
            );
            assert!(id.get() >= self.signing.publication.get());
        }
    }
}

#[test_traced]
fn durability_cut_matrix_reissues_and_retires_exact_obligations() {
    let seed = 80;
    let scenario = calibrate_durable_scenario(seed);
    let committee = Committee::<FnDsa>::builder(seed, 6).build();
    let profile = profile(&committee, Role::Validator(Participant::new(0)));
    for cut in BarrierCut::ALL {
        scenario.signing.exercise_machine(profile.clone(), cut);
        exercise_durability_cut(DurabilityCut::Journal(cut), scenario.clone(), seed);
    }
    for cut in [
        DurabilityCut::AppendBeforeSync,
        DurabilityCut::BeforeCheckpoint,
        DurabilityCut::CheckpointBeforePrune,
        DurabilityCut::AfterSuccessfulPrune,
    ] {
        exercise_durability_cut(cut, scenario.clone(), seed);
    }
}

#[test_traced]
fn payment_receipt_waits_for_the_da_advance_after_signing() {
    for crash in [true, false] {
        DeterministicRunner::timed(Duration::from_secs(10)).start(|context| async move {
            type Payments = FnDsa;
            let mut limits = vec![PathLimits::new(2, 1); 6];
            limits[0] = PathLimits::new(0, 0);
            let committee = Committee::<Payments>::builder(89, 6)
                .chain_limits(limits)
                .payments(true)
                .build();
            let oracle = start_network(&context, committee.identities.clone(), 1024 * 1024).await;
            let application = MockApplication::new();
            application.pause_building();
            let reporter = RecordingReporter::default();
            let hooks = TestHooks::default();
            let gates = TestGates::default();
            let node = NodeBuilder::<Payments>::for_suite(
                89,
                Role::Validator(Participant::new(0)),
                "payment",
            )
            .network(committee, oracle, 0)
            .attachments(Attachments {
                application: application.clone(),
                reporter: reporter.clone(),
                hooks: hooks.clone().with_gates(gates.clone()),
                ..Attachments::default()
            })
            .start(&context)
            .await;

            // The producer signs a block and publishes its own DA vote.
            let (_, mut data) = node.peer(5, 0).await;
            application.permit_builds(1);
            let header = next_block(&node, &mut data).await;
            let (signed, _) = wait_for_live_publication(&context, &hooks, |effect| {
                matches!(effect.send_one(), Some(request)
                    if matches!(request.artifact().as_ref(), Artifact::DaVote(vote)
                        if vote.header() == &header))
            })
            .await;

            // Assemble the expected receipt from a receipt quorum of DA votes.
            let votes = (0..node.committee.verifier.receipt_quorum())
                .map(|signer| {
                    node.committee
                        .da_vote(Participant::from_usize(signer), header.clone())
                })
                .collect::<Vec<_>>();
            let expected = node
                .committee
                .verifier
                .assemble_receipt(&mut test_rng(), &votes, &Sequential)
                .unwrap();
            let receipts = || {
                reporter
                    .activities()
                    .into_iter()
                    .filter_map(|activity| match activity {
                        Activity::Receipt { receipt } => Some(receipt),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };

            // The producer already contributed its durable share. Stop at the smaller
            // certificate quorum before supplying the final receipt share.
            let mut advance = gates.arm_next_after_sync();
            for (signer, vote) in votes.into_iter().enumerate().skip(1) {
                let (mut peer, _) = node.peer(signer, 0).await;
                peer.send(
                    Recipients::One(node.me.clone()),
                    node.envelope(DataMessage::DaVote(vote)).encode(),
                    false,
                );
                if signer + 1 == node.committee.codec().da_quorum() {
                    advance.wait_entered().await;
                }
            }

            // The DA advance is held after its sync. The voter assembles the receipt but withholds
            // it until that advance is acknowledged.
            let point = *gates.appends().last().unwrap();
            assert_eq!(point.previous.get(), signed.get());
            while metric_total(&context.encode(), "voter_receipts_total") == 0 {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(receipts().is_empty());
            if crash {
                node.crash(&context).await;
                drop(advance);
                assert!(receipts().is_empty());
                return;
            }

            // Once the advance is acknowledged, the reporter receives exactly the expected receipt.
            advance.release();
            while receipts().is_empty() {
                context.sleep(Duration::from_millis(1)).await;
            }
            assert!(hooks.events().iter().any(|event| matches!(event,
                TestEvent::Acknowledged { ack } if ack.cursor() == point.result)));
            node.crash(&context).await;
            assert_eq!(receipts(), [expected]);
        });
    }
}
