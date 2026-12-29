//! Gray-failure runs of the Standard Simplex runner
//! (`exp_simplex_cert_mock_gray_failure`).
//!
//! Four to seven honest validators run on a connected, loss-free network, and
//! one of them, the victim, is degraded as its [`GrayFailurePlan`] says
//! ([`gray_failure`]). The run has two phases:
//!
//! 1. Under the gray failure, the other validators must finalize the run's
//!    target within the post-GST window (`post_gst_window`): a quorum without
//!    the victim.
//! 2. The controller heals every pair of the victim; then all of them must
//!    finalize one above the highest view any of them had finalized
//!    ([`TargetPolicy::AdvanceGlobalMax`]) within the same window, so the victim
//!    catches up.
//!
//! A phase that misses its window panics with each watched node's state and the
//! plan ([`commonware_consensus_fuzz_core::progress::wait`]). The run then checks the Standard runner's safety
//! invariants over all engines and that no validator blocked another.

use crate::{
    NO_PROGRESS, join_finalizers, post_gst_window, run_standard_once, spawn_finalizers,
    with_fault_summary,
};
use arbitrary::{Arbitrary as _, Unstructured};
use commonware_consensus::{
    Monitor,
    simplex::ForwardPolicy,
    types::{TermLength, View},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, FUZZ_LOG_ENV, FuzzInput, MAX_TERM_LENGTH, Mode,
    ReporterWiring, draw_lookahead_and_handoff, fault_log, fuzz_mailbox_size,
    gray_failure::{
        self, GrayController, GrayFailureInput, GrayFailurePlan, Reached, StartTrigger,
    },
    knobs::reject_override,
    print_fuzz_input,
    progress::{HealMode, Phase, TargetPolicy},
    simplex,
    utils::Partition,
};
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{Clock as _, deterministic};
use commonware_utils::Array;
use futures::future::select_all;
use rand::RngExt as _;
use std::{num::NonZeroU32, ops::RangeInclusive, time::SystemTime};

/// The progress target of a gray-failure run: low enough that a marshal run
/// keeps headroom below its epoch boundary for the second phase.
pub const TARGETS: RangeInclusive<u64> = 2..=12;

/// The Standard input and the plan of a gray-failure input.
///
/// The base stream gives the target ([`TARGETS`]), the term length, the
/// forwarding policy, the mailbox size, the reporter wiring, the seed of the
/// runtime's tape, the lookahead and handoff ([`draw_lookahead_and_handoff`])
/// and last the committee (`draw_committee`): four honest validators
/// ([`N4F0C4`](commonware_consensus_fuzz_core::N4F0C4)) for the
/// empty input, otherwise four to seven. The rest is fixed: a connected
/// network without degraded links, every validator certifies, no block is
/// withheld, and the 1 s and 2 s timeouts of the runner. The gray stream gives
/// the plan, of the committee's size.
pub fn decode(input: &GrayFailureInput) -> (FuzzInput, GrayFailurePlan) {
    let mut base = input.base();
    let mut run =
        FuzzInput::arbitrary_take_rest(Unstructured::new(&[])).expect("the empty input decodes");
    run.partition = Partition::Connected;
    run.degraded_network = false;
    run.certify = CertifyChoice::Always;
    run.block_filter = BlockFilterChoice::None;
    run.slow_certifiers = false;
    run.required_containers = base.random_range(TARGETS);
    run.term_length = TermLength::new(
        NonZeroU32::new(base.random_range(1..=MAX_TERM_LENGTH)).expect("at least one view"),
    );
    run.forwarding = match base.random_range(0..3u8) {
        0 => ForwardPolicy::Disabled,
        1 => ForwardPolicy::SilentVoters,
        _ => ForwardPolicy::SilentLeader,
    };
    let knobs = base.random_range(0..=u64::MAX).to_le_bytes();
    run.mailbox_size =
        fuzz_mailbox_size(&mut Unstructured::new(&knobs[..4])).expect("a short input decodes");
    run.reporting = ReporterWiring::arbitrary(&mut Unstructured::new(&knobs[4..]))
        .expect("a short input decodes");
    run.raw_bytes = base.random_range(0..=u64::MAX).to_le_bytes().to_vec();
    (run.optimistic_views, run.handoff) = draw_lookahead_and_handoff(&mut base, run.term_length);
    run.configuration = crate::draw_committee(input.bytes(), &mut base);
    let nodes = run.configuration.n as usize;
    // This decoder draws neither the size gate nor a degraded victim: every
    // run may arm the fuzzed sizes, and the victim is the last node.
    run.sizes_enable = true;
    run.degraded_victim = nodes - 1;
    let plan = GrayFailurePlan::draw_for(&mut input.gray(), nodes, run.required_containers);
    (run, plan)
}

/// Fuzz entry of `exp_simplex_cert_mock_gray_failure`: runs the Standard
/// runner on the input of [`decode`] with its plan armed and the fault summary
/// armed (printed on a panic). With `CONSENSUS_FUZZ_LOG` set it prints the
/// input and the plan first.
pub fn fuzz<P: simplex::Simplex>(input: GrayFailureInput) {
    reject_override("gray::fuzz");
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    let (run, plan) = decode(&input);
    print_fuzz_input::<P>(Mode::Standard, &run);
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("gray failure plan: {plan}");
    }
    gray_failure::run(plan, || {
        with_fault_summary(|| {
            let _ = run_standard_once::<P>(run, false, false, false, None, None);
        });
    });
}

/// Starts the task of a [`StartTrigger::AfterProgress`] plan
/// ([`GrayController::after_progress`]) with a future that ends when the first
/// reporter of `reporters` has finalized the plan's view, or at `deadline`
/// when one is given ([`GrayController::after_progress_by`]). Does nothing
/// for a [`StartTrigger::Genesis`] plan.
pub(crate) async fn start_after_progress<K, R>(
    context: &deterministic::Context,
    controller: &mut GrayController<K>,
    reporters: &mut [(K, R)],
    deadline: Option<SystemTime>,
) where
    K: Array,
    R: Monitor<Index = View>,
{
    let StartTrigger::AfterProgress(progress) = controller.plan().start else {
        return;
    };
    let mut subscriptions = Vec::with_capacity(reporters.len());
    for (_, reporter) in reporters.iter_mut() {
        subscriptions.push(reporter.subscribe().await);
    }
    let reached: Reached = Box::pin(async move {
        let reached = subscriptions.into_iter().map(|(mut latest, mut monitor)| {
            Box::pin(async move {
                while latest.get() < progress {
                    match monitor.recv().await {
                        Some(view) => latest = view,
                        None => std::future::pending::<()>().await,
                    }
                }
            })
        });
        select_all(reached).await;
    });
    match deadline {
        Some(deadline) => controller.after_progress_by(context, reached, deadline),
        None => controller.after_progress(context, reached),
    }
}

/// The two phases of a gray-failure run whose engines run (see the module
/// docs). `reporters` holds the honest engines' reporters in participant
/// order; `target` is the run's target.
///
/// # Panics
///
/// Panics when a phase misses its window, or when a validator blocked another.
pub(crate) async fn phases<K, R>(
    context: &deterministic::Context,
    oracle: &Oracle<K, deterministic::Context>,
    controller: &mut GrayController<K>,
    participants: &[K],
    reporters: &mut [(K, R)],
    target: u64,
) where
    K: Array,
    R: Monitor<Index = View>,
{
    let plan = *controller.plan();
    let window = post_gst_window(target);
    start_after_progress(context, controller, reporters, None).await;
    #[cfg(test)]
    tests::plant_phase1(oracle, participants).await;

    // Phase 1: the others finalize the target without the victim.
    let (finalizers, watches) = spawn_finalizers(
        context,
        participants,
        reporters,
        target,
        Some(&participants[plan.victim]),
        None,
    )
    .await;
    let phase = Phase {
        failure: NO_PROGRESS,
        name: "gray-1",
        since: context.current(),
        window,
        mode: HealMode::Progress,
    };
    join_finalizers(
        context,
        &phase,
        finalizers,
        &watches,
        participants,
        reporters,
    )
    .await;
    gray_failure::record_phase("gray-1", &watches, fault_log::now(context));

    // Phase 2: heal the victim; all finalize one above the highest view.
    controller.heal(context).await;
    #[cfg(test)]
    tests::plant_phase2(oracle, participants, plan.victim).await;
    let mut baselines = Vec::with_capacity(reporters.len());
    for (_, reporter) in reporters.iter_mut() {
        baselines.push(reporter.subscribe().await.0.get());
    }
    let caught_up = TargetPolicy::AdvanceGlobalMax { cap: None }
        .targets(&baselines)
        .first()
        .copied()
        .expect("the run has reporters");
    let (finalizers, watches) = spawn_finalizers(
        context,
        participants,
        reporters,
        caught_up,
        None,
        Some(&baselines),
    )
    .await;
    let phase = Phase {
        failure: NO_PROGRESS,
        name: "gray-2",
        since: context.current(),
        window,
        mode: HealMode::Progress,
    };
    join_finalizers(
        context,
        &phase,
        finalizers,
        &watches,
        participants,
        reporters,
    )
    .await;
    gray_failure::record_phase("gray-2", &watches, fault_log::now(context));

    let blocked = oracle.blocked().await.expect("the network runs");
    assert!(
        blocked.is_empty(),
        "simplex gray failure: a validator blocked another: {blocked:?} gray={plan}"
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{DRAWN_COMMITTEES, RunAudit, SimplexCertificateMock};
    use commonware_consensus_fuzz_core::{
        N4F0C4, N7F0C7,
        gray_failure::{Direction, Event, GrayKind, Pattern},
    };
    use commonware_macros::test_group;
    use std::{
        cell::Cell,
        collections::BTreeSet,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    thread_local! {
        /// A healthy participant that the next run on this thread cuts from
        /// every other one when its first phase starts.
        static CUT_HEALTHY: Cell<Option<usize>> = const { Cell::new(None) };
        /// Whether the next run on this thread cuts the victim again after the
        /// heal.
        static RECUT_VICTIM: Cell<bool> = const { Cell::new(false) };
    }

    async fn cut<K: Array>(
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        node: usize,
    ) {
        for (other, peer) in participants.iter().enumerate() {
            if other == node {
                continue;
            }
            for (sender, receiver) in [(&participants[node], peer), (peer, &participants[node])] {
                oracle
                    .remove_link(sender.clone(), receiver.clone())
                    .await
                    .ok();
            }
        }
    }

    pub(super) async fn plant_phase1<K: Array>(
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
    ) {
        if let Some(node) = CUT_HEALTHY.take() {
            cut(oracle, participants, node).await;
        }
    }

    pub(super) async fn plant_phase2<K: Array>(
        oracle: &Oracle<K, deterministic::Context>,
        participants: &[K],
        victim: usize,
    ) {
        if RECUT_VICTIM.take() {
            cut(oracle, participants, victim).await;
        }
    }

    type P = SimplexCertificateMock;

    /// A gray-failure input of the run with the given target and term length
    /// and the runtime seed `seed`.
    fn run_input(target: u64, term_length: u32, seed: u64) -> FuzzInput {
        let (mut run, _) = decode(&GrayFailureInput::new(Vec::new()));
        run.required_containers = target;
        run.term_length = TermLength::new(NonZeroU32::new(term_length).unwrap());
        run.raw_bytes = seed.to_le_bytes().to_vec();
        run
    }

    /// [`run_input`] on seven honest validators, the victim the last, as the
    /// decoder draws them.
    fn seven_node_input(target: u64, seed: u64) -> FuzzInput {
        let mut run = run_input(target, 1, seed);
        run.configuration = N7F0C7;
        run.degraded_victim = N7F0C7.n as usize - 1;
        run
    }

    /// A plan of seven participants that degrades `victim`'s pairs with the
    /// peers of `peer_mask` from genesis for the whole phase.
    fn seven_node_plan(
        victim: usize,
        kind: GrayKind,
        direction: Direction,
        peer_mask: u8,
    ) -> GrayFailurePlan {
        GrayFailurePlan {
            nodes: 7,
            ..plan(
                victim,
                kind,
                direction,
                peer_mask,
                StartTrigger::Genesis,
                Pattern::Continuous,
            )
        }
    }

    /// Runs `run` with `plan` armed and returns its audit.
    fn gray_run(run: FuzzInput, plan: GrayFailurePlan) -> RunAudit {
        gray_failure::run(plan, || {
            run_standard_once::<P>(run, false, true, false, None, None).expect("a valid run")
        })
    }

    fn plan(
        victim: usize,
        kind: GrayKind,
        direction: Direction,
        peer_mask: u8,
        start: StartTrigger,
        pattern: Pattern,
    ) -> GrayFailurePlan {
        GrayFailurePlan {
            nodes: gray_failure::NODES,
            victim,
            kind,
            direction,
            peer_mask,
            start,
            pattern,
        }
    }

    /// Checks the report of a passing run of `plan`: the pairs were degraded
    /// before the first phase passed, only pairs of the victim were touched,
    /// and the second phase watched every node, the victim below its target at
    /// the start.
    fn check_report(plan: GrayFailurePlan) {
        let report = gray_failure::report();
        assert_eq!(report.plan, Some(plan));
        assert_eq!(report.phases.len(), 2, "{report:?}");
        let phase1 = &report.phases[0];
        let phase2 = &report.phases[1];
        assert_eq!((phase1.0, phase2.0), ("gray-1", "gray-2"));
        assert_eq!(
            phase1.1.iter().map(|watch| watch.node).collect::<Vec<_>>(),
            plan.healthy()
        );
        let degraded = report
            .events
            .iter()
            .find_map(|event| match event {
                Event::Degrade { at } => Some(*at),
                _ => None,
            })
            .expect("the plan degraded its pairs");
        assert!(degraded <= phase1.2, "{report:?}");
        assert!(matches!(report.events.last(), Some(Event::Heal { .. })));
        assert!(
            report
                .touched
                .iter()
                .all(|(sender, receiver)| *sender == plan.victim || *receiver == plan.victim),
            "{report:?}"
        );
        assert_eq!(phase2.1.len(), plan.nodes);
        let victim = phase2
            .1
            .iter()
            .find(|watch| watch.node == plan.victim)
            .unwrap();
        assert!(victim.baseline < victim.target, "{report:?}");
        assert!(phase2.2 >= phase1.2);
    }

    #[test]
    fn the_empty_input_runs_both_phases() {
        let input = GrayFailureInput::new(Vec::new());
        let (_, plan) = decode(&input);
        fuzz::<P>(input);
        check_report(plan);
    }

    #[test]
    fn decoding_keeps_the_run_honest_and_connected() {
        assert_eq!(
            decode(&GrayFailureInput::new(Vec::new())).0.configuration,
            N4F0C4
        );
        let mut sizes = BTreeSet::new();
        for seed in 0u16..200 {
            let (run, plan) = decode(&GrayFailureInput::new(seed.to_le_bytes().to_vec()));
            assert!(DRAWN_COMMITTEES.contains(&run.configuration));
            assert_eq!(run.configuration.faults, 0);
            assert_eq!(plan.nodes, run.configuration.n as usize);
            assert!(plan.victim < plan.nodes);
            assert_eq!(run.degraded_victim, plan.nodes - 1);
            sizes.insert(plan.nodes);
            assert!(run.partition.is_connected());
            assert!(!run.degraded_network);
            assert!(TARGETS.contains(&run.required_containers));
            assert!((1..=u64::from(MAX_TERM_LENGTH)).contains(&run.term_length.get()));
            assert!(run.optimistic_views.get() <= run.term_length.get() + 2);
            assert_eq!(run.raw_bytes.len(), 8);
            if let StartTrigger::AfterProgress(k) = plan.start {
                assert!(k < run.required_containers);
            }
        }
        assert_eq!(sizes, BTreeSet::from([4, 5, 6, 7]));
    }

    /// Every value of every plan dimension, each in a passing run.
    #[test]
    fn every_plan_dimension_passes() {
        let ms = |latency_ms, jitter_ms| GrayKind::Slow {
            latency_ms,
            jitter_ms,
        };
        let cases = [
            (
                plan(
                    0,
                    GrayKind::Hold,
                    Direction::Both,
                    7,
                    StartTrigger::Genesis,
                    Pattern::Continuous,
                ),
                1,
            ),
            (
                plan(
                    1,
                    ms(4000, 500),
                    Direction::Inbound,
                    0b001,
                    StartTrigger::AfterProgress(2),
                    Pattern::Continuous,
                ),
                2,
            ),
            (
                plan(
                    2,
                    GrayKind::Lossy {
                        drop_pct: 95,
                        latency_ms: 500,
                    },
                    Direction::Outbound,
                    0b110,
                    StartTrigger::Genesis,
                    Pattern::Flap {
                        degraded_ms: 3000,
                        open_ms: 50,
                    },
                ),
                3,
            ),
            (
                plan(
                    3,
                    GrayKind::Hold,
                    Direction::Inbound,
                    0b010,
                    StartTrigger::AfterProgress(4),
                    Pattern::Flap {
                        degraded_ms: 500,
                        open_ms: 400,
                    },
                ),
                5,
            ),
        ];
        for (plan, term_length) in cases {
            gray_run(run_input(6, term_length, 7), plan);
            check_report(plan);
        }
    }

    #[test]
    fn a_held_victim_holds_messages_in_the_first_phase() {
        let plan = plan(
            1,
            GrayKind::Hold,
            Direction::Both,
            7,
            StartTrigger::Genesis,
            Pattern::Continuous,
        );
        gray_run(run_input(4, 1, 3), plan);
        check_report(plan);
        assert!(commonware_consensus_fuzz_core::clog::held_messages() > 0);
    }

    /// Seven validators run each kind of gray failure without a failed check.
    #[test]
    fn seven_validators_run_every_kind() {
        let plans = [
            seven_node_plan(6, GrayKind::Hold, Direction::Both, 0b11_1111),
            seven_node_plan(
                2,
                GrayKind::Slow {
                    latency_ms: 4000,
                    jitter_ms: 500,
                },
                Direction::Inbound,
                0b10_0101,
            ),
            seven_node_plan(
                4,
                GrayKind::Lossy {
                    drop_pct: 95,
                    latency_ms: 500,
                },
                Direction::Outbound,
                0b01_1010,
            ),
        ];
        for plan in plans {
            gray_run(seven_node_input(3, 7), plan);
        }
    }

    #[test]
    fn replaying_a_seven_validator_run_gives_the_same_run() {
        let plan = seven_node_plan(5, GrayKind::Hold, Direction::Both, 0b01_0110);
        let first = gray_run(seven_node_input(3, 11), plan);
        let report = gray_failure::report();
        let second = gray_run(seven_node_input(3, 11), plan);
        assert_eq!(first.auditor_state, second.auditor_state);
        assert_eq!(report, gray_failure::report());
    }

    #[test]
    fn replaying_an_input_gives_the_same_run() {
        let input = GrayFailureInput::new((0u8..64).collect());
        let (run, plan) = decode(&input);
        let first = gray_run(run.clone(), plan);
        let report = gray_failure::report();
        let second = gray_run(run, plan);
        assert_eq!(first.auditor_state, second.auditor_state);
        assert_eq!(report, gray_failure::report());
    }

    /// The panic message of `run`.
    fn panic_of(run: impl FnOnce()) -> String {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("the run must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// A healthy validator cut from the others while the victim is held: no
    /// quorum is left, so the first phase fails, naming the plan and each
    /// healthy node's state.
    #[test]
    fn a_cut_healthy_peer_fails_the_first_phase() {
        let plan = plan(
            0,
            GrayKind::Hold,
            Direction::Both,
            7,
            StartTrigger::Genesis,
            Pattern::Continuous,
        );
        CUT_HEALTHY.set(Some(2));
        let message = panic_of(|| {
            gray_run(run_input(4, 1, 5), plan);
        });
        assert!(
            message.starts_with("simplex: no progress within 300s: phase=gray-1;"),
            "{message}"
        );
        for node in 1..=3 {
            assert!(
                message.contains(&format!(" node{node}={{baseline=0 target=4 current=")),
                "{message}"
            );
        }
        assert!(!message.contains(" node0={baseline="), "{message}");
        assert!(
            message.contains(" voter={node1={current_view="),
            "{message}"
        );
        assert!(message.contains(" tracked_views="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(message.ends_with(&format!(" gray={plan}")), "{message}");
    }

    /// A victim cut again after the heal: the first phase passes, and the
    /// second fails with the victim below its target.
    #[test_group("slow")]
    #[test]
    fn a_victim_cut_after_the_heal_fails_the_second_phase() {
        let plan = plan(
            3,
            GrayKind::Hold,
            Direction::Both,
            7,
            StartTrigger::Genesis,
            Pattern::Continuous,
        );
        RECUT_VICTIM.set(true);
        let message = panic_of(|| {
            gray_run(run_input(4, 1, 5), plan);
        });
        assert!(
            message.starts_with("simplex: no progress within 300s: phase=gray-2;"),
            "{message}"
        );
        let report = gray_failure::report();
        assert_eq!(report.phases.len(), 1, "{report:?}");
        assert_eq!(report.phases[0].0, "gray-1");
        let victim = message
            .split(" node3={")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("the victim is watched");
        let field = |name: &str| -> u64 {
            victim
                .split(' ')
                .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
                .and_then(|value| value.parse().ok())
                .unwrap_or_else(|| panic!("{name} in {victim}"))
        };
        assert!(field("current") < field("target"), "{message}");
        assert!(message.contains(" tracked_views="), "{message}");
        assert!(!message.contains("=?"), "{message}");
        assert!(message.ends_with(&format!(" gray={plan}")), "{message}");
    }
}
