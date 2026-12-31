//! Gray-failure runs of the end-to-end marshal runners
//! (`exp_marshal_e2e_standard_deferred_cert_mock_gray_failure` and
//! `exp_marshal_e2e_coding_cert_mock_gray_failure`).
//!
//! Four honest validators, each with the full marshal stack (standard deferred
//! or coding) and the term length, lookahead and handoff the input draws, run
//! on a connected, loss-free network, and one of them, the victim, is degraded
//! as its [`GrayFailurePlan`] says ([`gray_failure`]). The run has two phases,
//! each checked on every run:
//!
//! 1. Under the gray failure, the three other validators must deliver the run's
//!    target height within the marshal liveness window
//!    (`MARSHAL_LIVENESS_WINDOW`): a quorum without the victim.
//! 2. The controller heals every pair of the victim; then all four must deliver
//!    one above the highest height any of them had delivered, capped at
//!    `MAX_REQUIRED` ([`TargetPolicy::AdvanceGlobalMax`]), within the same
//!    window, so the victim catches up.
//!
//! A phase that misses its window panics with each watched node's state and the
//! plan ([`progress::conclude`]). No validator may block another. The runners'
//! safety checks then run over all four nodes.

use super::{
    MAX_REQUIRED,
    app::ApplicationChoice,
    block_disrupter::HeightOffset,
    crash::MAX_ACK_DELAY,
    input::{LAST_VALIDATOR, MarshalDisrupterInput},
    runner::{
        MARSHAL_LIVENESS_WINDOW, POLL, delivered, highest_delivered, run_coding_disrupter,
        run_standard_disrupter, wait_for_targets,
    },
    twins::stack::{DEFAULT_MAX_PENDING_ACKS, stall_state},
};
use commonware_consensus::{
    Block,
    simplex::{ForwardPolicy, marshal::mocks::application::Application},
    types::TermLength,
};
use commonware_consensus_fuzz_core::{
    FUZZ_LOG_ENV,
    clog::CLOG_STEP,
    continuation::MARSHAL_MAX_TERM_LENGTH,
    draw_lookahead_and_handoff, fault_log,
    gray_failure::{self, GrayController, GrayFailureInput, GrayFailurePlan, StartTrigger},
    ingress,
    knobs::reject_override,
    progress::{self, HealMode, Phase, TargetPolicy},
    reach,
    simplex::Simplex,
    state_bounds,
    strategy::StrategyChoice,
    utils::Partition,
};
use commonware_p2p::simulated::Oracle;
use commonware_runtime::{Clock as _, Supervisor as _, deterministic};
use commonware_utils::{Array, NZUsize};
use rand::RngExt as _;
use std::{
    cell::Cell,
    num::{NonZeroU32, NonZeroUsize},
    ops::RangeInclusive,
    time::Duration,
};

/// The progress target of a gray-failure run: at most 12, so the second phase
/// keeps headroom below the epoch boundary (`MAX_REQUIRED`).
pub const TARGETS: RangeInclusive<u64> = 2..=12;

/// The term lengths a gray-failure run draws from: those the other marshal
/// targets explore.
pub const TERM_LENGTHS: RangeInclusive<u32> = 1..=MARSHAL_MAX_TERM_LENGTH;

/// The pending-acknowledgement bounds a gray-failure run draws from.
pub const PENDING_ACKS: [NonZeroUsize; 4] = [
    NZUsize!(1),
    NZUsize!(2),
    NZUsize!(8),
    DEFAULT_MAX_PENDING_ACKS,
];

/// The failure a gray-failure phase names when it misses its window.
pub(super) const NO_PROGRESS: &str = "marshal: no progress";

/// The marshal settings of a gray-failure run that its runner input does not
/// carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Knobs {
    /// Each node's bound on blocks dispatched but not yet acknowledged.
    pub max_pending_acks: NonZeroUsize,
    /// How long each node's application waits before acknowledging a block,
    /// in steps of [`CLOG_STEP`] up to [`MAX_ACK_DELAY`].
    pub ack_delay: Duration,
}

thread_local! {
    static KNOBS: Cell<Option<Knobs>> = const { Cell::new(None) };
}

/// The knobs of the gray-failure run on this thread, if one runs.
pub(super) fn knobs() -> Option<Knobs> {
    KNOBS.get()
}

/// Clears the knobs when the run ends, a panicking one included.
struct Armed;

impl Drop for Armed {
    fn drop(&mut self) {
        KNOBS.set(None);
    }
}

/// The runner input, the plan and the knobs of a gray-failure input.
///
/// The base stream gives the target ([`TARGETS`]), the forwarding policy, the
/// knobs ([`PENDING_ACKS`], an acknowledgement delay of 0 to [`MAX_ACK_DELAY`]),
/// the seed of the runtime's tape, the term length ([`TERM_LENGTHS`]) and the
/// lookahead and handoff ([`draw_lookahead_and_handoff`]). The rest is fixed to
/// settings under which marshal promises progress for every term length,
/// lookahead and handoff: a connected network without degraded links, the
/// always-accepting application and no forged heights. The gray stream gives
/// the plan.
pub fn decode(input: &GrayFailureInput) -> (MarshalDisrupterInput, GrayFailurePlan, Knobs) {
    let mut base = input.base();
    let required_containers = base.random_range(TARGETS);
    let forwarding = match base.random_range(0..3u8) {
        0 => ForwardPolicy::Disabled,
        1 => ForwardPolicy::SilentVoters,
        _ => ForwardPolicy::SilentLeader,
    };
    let max_pending_acks = PENDING_ACKS[base.random_range(0..PENDING_ACKS.len())];
    let steps = (MAX_ACK_DELAY.as_millis() / CLOG_STEP.as_millis()) as u32;
    let ack_delay = CLOG_STEP * base.random_range(0..=steps);
    let raw_bytes = base.random_range(0..=u64::MAX).to_le_bytes().to_vec();
    let term_length = TermLength::new(
        NonZeroU32::new(base.random_range(TERM_LENGTHS)).expect("at least one view"),
    );
    let (optimistic_views, handoff) = draw_lookahead_and_handoff(&mut base, term_length);
    let run = MarshalDisrupterInput {
        raw_bytes,
        required_containers,
        term_length,
        optimistic_views,
        handoff,
        height_offset: HeightOffset::Zero,
        application: ApplicationChoice::AlwaysAccept,
        degraded_network: false,
        degraded_victim: LAST_VALIDATOR,
        partition: Partition::Connected,
        strategy: StrategyChoice::AnyScope,
        forwarding,
    };
    let plan = GrayFailurePlan::draw(&mut input.gray(), required_containers);
    let knobs = Knobs {
        max_pending_acks,
        ack_delay,
    };
    (run, plan, knobs)
}

/// Runs `f` with `plan` and `knobs` armed on this thread, printing them and
/// `input` first with `CONSENSUS_FUZZ_LOG` set.
fn run<R>(
    input: &MarshalDisrupterInput,
    plan: GrayFailurePlan,
    knobs: Knobs,
    f: impl FnOnce() -> R,
) -> R {
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal gray failure: input={input:?} knobs={knobs:?} plan={plan}");
    }
    KNOBS.set(Some(knobs));
    let _armed = Armed;
    gray_failure::run(plan, f)
}

/// Fuzz entry of `exp_marshal_e2e_standard_deferred_cert_mock_gray_failure`:
/// the standard runner with the deferred wrapper on the input of [`decode`],
/// its plan and its knobs armed. Crypto: `P`.
///
/// RD-2 is checked ([`ingress::checked`]): no honest node drops a decoded
/// message at a full ingress mailbox. Its precondition holds here. The only
/// such mailbox is the buffered broadcast engine's, which handles each block
/// without waiting on the network. Blocks come only from leaders, about one per
/// view through the simulated network's quota, far below the mailbox's
/// capacity. All four nodes are honest; a held pair releases what it holds
/// paced, at most four messages at one instant; a slow or lossy pair changes
/// only the simulated network's link, and each receiver paces what that link
/// makes ready at once past one quota burst per origin; a slow acknowledgement
/// holds marshal, not the engine.
pub fn fuzz_marshal_standard_gray_failure<P: Simplex>(input: GrayFailureInput) {
    reject_override("fuzz_marshal_standard_gray_failure");
    let (input, plan, knobs) = decode(&input);
    ingress::checked(|| {
        run(&input.clone(), plan, knobs, move || {
            let _ = run_standard_disrupter::<P>(input, None, None, None);
        });
    });
}

/// Fuzz entry of `exp_marshal_e2e_coding_cert_mock_gray_failure`: the coding
/// runner on the input of [`decode`], its plan and its knobs armed. Crypto:
/// `P`.
pub fn fuzz_marshal_coding_gray_failure<P>(input: GrayFailureInput)
where
    P: Simplex,
    super::twins::SchemeOf<P>:
        commonware_consensus::simplex::scheme::Scheme<super::coding_stack::CommitmentOf<P>>,
{
    reject_override("fuzz_marshal_coding_gray_failure");
    let (input, plan, knobs) = decode(&input);
    run(&input.clone(), plan, knobs, move || {
        let _ = run_coding_disrupter::<P>(input, false, None);
    });
}

/// The two phases of a gray-failure run whose four honest nodes run (see the
/// module docs). `apps` holds their applications by participant index;
/// `required` is the run's target; `stack` names the marshal stack in a
/// stall's message.
///
/// # Panics
///
/// Panics when a phase misses its window, or when a validator blocked another.
pub(super) async fn phases<BL, K>(
    context: &deterministic::Context,
    oracle: &Oracle<K, deterministic::Context>,
    controller: &mut GrayController<K>,
    participants: &[K],
    apps: &[(usize, Application<BL>)],
    required: u64,
    stack: &str,
) where
    BL: Block,
    K: Array,
{
    let plan = *controller.plan();
    if let StartTrigger::AfterProgress(progress) = plan.start {
        let apps = apps.to_vec();
        let clock = context.child("gray_progress");
        controller.after_progress(
            context,
            Box::pin(async move {
                while !apps
                    .iter()
                    .any(|(_, app)| highest_delivered(app) >= progress)
                {
                    clock.sleep(POLL).await;
                }
            }),
        );
    }
    #[cfg(test)]
    tests::plant_phase1(oracle, participants).await;
    let stall = |_: &progress::Stall<'_>| {
        Some(stall_state(
            context,
            apps,
            |node| state_bounds::Node::public_key(&participants[node]),
            stack,
        ))
    };

    // Phase 1: the three others deliver the target without the victim.
    let healthy = plan.healthy();
    let baselines: Vec<u64> = healthy.iter().map(|node| delivered(apps, *node)).collect();
    let watches = progress::watch(&healthy, &baselines, TargetPolicy::Fixed(required));
    check(context, "gray-1", &watches, apps, stall).await;

    // Phase 2: heal the victim; all four deliver one above the highest height.
    controller.heal(context).await;
    #[cfg(test)]
    tests::plant_phase2(oracle, participants, plan.victim).await;
    let nodes: Vec<usize> = (0..participants.len()).collect();
    let baselines: Vec<u64> = nodes.iter().map(|node| delivered(apps, *node)).collect();
    let watches = progress::watch(
        &nodes,
        &baselines,
        TargetPolicy::AdvanceGlobalMax {
            cap: Some(MAX_REQUIRED),
        },
    );
    check(context, "gray-2", &watches, apps, stall).await;
    reach::record(reach::labels::oracle::LIVENESS_CHECKED);

    let blocked = oracle.blocked().await.expect("the network runs");
    assert!(
        blocked.is_empty(),
        "marshal gray failure: a validator blocked another: {blocked:?} stack={{{stack}}} gray={plan}"
    );
}

/// Waits up to [`MARSHAL_LIVENESS_WINDOW`] for each of `watches` to reach its
/// target, judges the phase `name` and records it.
async fn check<BL: Block>(
    context: &deterministic::Context,
    name: &'static str,
    watches: &[progress::Watch],
    apps: &[(usize, Application<BL>)],
    stall: impl FnOnce(&progress::Stall<'_>) -> Option<String>,
) {
    let phase = Phase {
        failure: NO_PROGRESS,
        name,
        since: context.current(),
        window: MARSHAL_LIVENESS_WINDOW,
        mode: HealMode::Progress,
    };
    let targets: Vec<(usize, u64)> = watches
        .iter()
        .map(|watch| (watch.node, watch.target))
        .collect();
    let reached = wait_for_targets(context, apps, &targets, MARSHAL_LIVENESS_WINDOW).await;
    progress::conclude(
        &phase,
        watches,
        reached,
        |node| delivered(apps, node),
        stall,
    );
    gray_failure::record_phase(name, watches, fault_log::now(context));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{super::invariants::Liveness, *};
    use commonware_consensus::{Handoff, types::ViewDelta};
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock, clog,
        gray_failure::{Direction, Event, GrayKind, Pattern},
        reach::labels::mode,
    };
    use commonware_macros::test_group;
    use commonware_utils::NZU32;
    use std::{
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

    #[derive(Clone, Copy)]
    enum Stack {
        Standard,
        Coding,
    }

    /// The input of a run with the given target and runtime seed, single-view
    /// terms, no lookahead and handoff `Wait`.
    fn run_input(target: u64, seed: u64) -> MarshalDisrupterInput {
        let (mut run, _, _) = decode(&GrayFailureInput::new(Vec::new()));
        run.required_containers = target;
        run.raw_bytes = seed.to_le_bytes().to_vec();
        run.term_length = TermLength::ONE;
        run.optimistic_views = ViewDelta::zero();
        run.handoff = Handoff::Wait;
        run
    }

    /// Runs `input` on `stack` with `plan` and `knobs` armed; returns the
    /// auditor state.
    fn gray_run(
        stack: Stack,
        input: MarshalDisrupterInput,
        plan: GrayFailurePlan,
        knobs: Knobs,
    ) -> String {
        run(&input.clone(), plan, knobs, || match stack {
            Stack::Standard => run_standard_disrupter::<P>(input, None, None, None).0,
            Stack::Coding => run_coding_disrupter::<P>(input, false, None).0,
        })
    }

    const PLAIN: Knobs = Knobs {
        max_pending_acks: DEFAULT_MAX_PENDING_ACKS,
        ack_delay: Duration::ZERO,
    };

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

    fn held(victim: usize) -> GrayFailurePlan {
        plan(
            victim,
            GrayKind::Hold,
            Direction::Both,
            7,
            StartTrigger::Genesis,
            Pattern::Continuous,
        )
    }

    /// Checks the report of a passing run of `plan`: the pairs were degraded
    /// before the first phase passed, only pairs of the victim were touched,
    /// the second phase watched all four nodes, the victim below its target
    /// at the start, and the run counted one checked liveness oracle.
    fn check_report(plan: GrayFailurePlan) {
        assert_eq!(reach::count(reach::labels::oracle::LIVENESS_CHECKED), 1);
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
        assert_eq!(phase2.1.len(), 4);
        let victim = phase2
            .1
            .iter()
            .find(|watch| watch.node == plan.victim)
            .unwrap();
        assert!(victim.baseline < victim.target, "{report:?}");
        assert!(victim.target <= MAX_REQUIRED, "{report:?}");
    }

    #[test]
    fn the_empty_input_runs_both_phases() {
        for entry in [
            fuzz_marshal_standard_gray_failure::<P> as fn(GrayFailureInput),
            fuzz_marshal_coding_gray_failure::<P>,
        ] {
            let input = GrayFailureInput::new(Vec::new());
            let (_, plan, _) = decode(&input);
            entry(input);
            check_report(plan);
            assert!(knobs().is_none());
        }
    }

    #[test]
    fn decoding_keeps_the_run_on_marshal_liveness_settings() {
        let mut pending = BTreeSet::new();
        let mut delays = BTreeSet::new();
        let mut terms = BTreeSet::new();
        let mut lookaheads = BTreeSet::new();
        let mut handoffs = BTreeSet::new();
        for seed in 0u16..400 {
            let (run, plan, knobs) = decode(&GrayFailureInput::new(seed.to_le_bytes().to_vec()));
            assert!(TARGETS.contains(&run.required_containers));
            let term = u32::try_from(run.term_length.get()).expect("a small term length");
            assert!(TERM_LENGTHS.contains(&term), "{run:?}");
            let views = run.optimistic_views.get();
            assert!(views <= run.term_length.get() + 2, "{run:?}");
            assert_eq!(
                Liveness::sampled(run.handoff, run.optimistic_views, run.term_length),
                Liveness::Checked,
                "{run:?}"
            );
            terms.insert(term);
            lookaheads.insert((term, views));
            handoffs.insert(format!("{:?}", run.handoff));
            assert_eq!(run.application, ApplicationChoice::AlwaysAccept);
            assert_eq!(run.height_offset, HeightOffset::Zero);
            assert_eq!(run.partition, Partition::Connected);
            assert!(!run.degraded_network);
            assert!(knobs.ack_delay <= MAX_ACK_DELAY);
            pending.insert(knobs.max_pending_acks);
            delays.insert(knobs.ack_delay);
            if let StartTrigger::AfterProgress(k) = plan.start {
                assert!(k < run.required_containers);
            }
        }
        assert_eq!(pending.len(), PENDING_ACKS.len());
        assert!(delays.contains(&Duration::ZERO) && delays.contains(&MAX_ACK_DELAY));
        assert_eq!(terms, TERM_LENGTHS.collect::<BTreeSet<_>>());
        for term in TERM_LENGTHS {
            assert!(lookaheads.contains(&(term, 0)), "{lookaheads:?}");
            assert!(
                lookaheads.contains(&(term, u64::from(term) + 2)),
                "{lookaheads:?}"
            );
        }
        assert_eq!(handoffs.len(), 3, "{handoffs:?}");
    }

    /// A held victim on both stacks at the longest term the decoder draws,
    /// with the longest lookahead, the largest target and each early handoff:
    /// the runner records those modes, and both phases pass within their
    /// windows.
    #[test]
    fn multi_view_terms_with_lookahead_and_early_handoffs_pass() {
        for stack in [Stack::Standard, Stack::Coding] {
            for (handoff, label) in [
                (Handoff::Stage(()), mode::HANDOFF_STAGE),
                (Handoff::Vote(()), mode::HANDOFF_VOTE),
            ] {
                let mut input = run_input(*TARGETS.end(), 7);
                input.term_length = TermLength::new(NZU32!(MARSHAL_MAX_TERM_LENGTH));
                input.optimistic_views = ViewDelta::new(input.term_length.get() + 2);
                input.handoff = handoff;
                gray_run(stack, input, held(1), PLAIN);
                for label in [mode::TERM_MULTI, mode::LOOKAHEAD_ABOVE, label] {
                    assert_eq!(reach::count(label), 1, "{label}");
                }
                check_report(held(1));
            }
        }
    }

    /// Every value of every plan dimension, each in a passing run of both
    /// stacks, with the smallest pending-acknowledgement bound and the
    /// largest acknowledgement delay in some.
    #[test]
    fn every_plan_dimension_passes() {
        let slow = |latency_ms, jitter_ms| GrayKind::Slow {
            latency_ms,
            jitter_ms,
        };
        let cases = [
            (held(0), PLAIN),
            (
                plan(
                    1,
                    slow(4000, 500),
                    Direction::Inbound,
                    0b001,
                    StartTrigger::AfterProgress(2),
                    Pattern::Continuous,
                ),
                Knobs {
                    max_pending_acks: NZUsize!(1),
                    ack_delay: MAX_ACK_DELAY,
                },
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
                PLAIN,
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
                Knobs {
                    max_pending_acks: NZUsize!(2),
                    ack_delay: CLOG_STEP,
                },
            ),
        ];
        for stack in [Stack::Standard, Stack::Coding] {
            for (plan, knobs) in cases {
                gray_run(stack, run_input(6, 7), plan, knobs);
                check_report(plan);
            }
        }
    }

    /// A slow inbound link to node 1 from the second progress on, the plan
    /// of the acknowledgement controls.
    fn slow_inbound() -> GrayFailurePlan {
        plan(
            1,
            GrayKind::Slow {
                latency_ms: 4000,
                jitter_ms: 500,
            },
            Direction::Inbound,
            0b001,
            StartTrigger::AfterProgress(2),
            Pattern::Continuous,
        )
    }

    /// The marshal settings of the acknowledgement controls: the widest
    /// window and the longest acknowledgement delay.
    const DELAYED: Knobs = Knobs {
        max_pending_acks: DEFAULT_MAX_PENDING_ACKS,
        ack_delay: MAX_ACK_DELAY,
    };

    /// A live control of the acknowledgement check on the standard disrupter
    /// runner: a check that holds marshal to one pending block, below the
    /// window marshal runs with, fails once acknowledgements lag.
    #[test]
    #[should_panic(expected = "max_pending_acks backpressure violated")]
    fn a_dispatch_past_the_checked_window_fails_the_standard_run() {
        let _plant = super::super::invariants::plant::checked_window(NZUsize!(1));
        gray_run(Stack::Standard, run_input(6, 7), slow_inbound(), DELAYED);
    }

    /// The coding side of
    /// [a_dispatch_past_the_checked_window_fails_the_standard_run].
    #[test]
    #[should_panic(expected = "max_pending_acks backpressure violated")]
    fn a_dispatch_past_the_checked_window_fails_the_coding_run() {
        let _plant = super::super::invariants::plant::checked_window(NZUsize!(1));
        gray_run(Stack::Coding, run_input(6, 7), slow_inbound(), DELAYED);
    }

    /// The healthy side of the acknowledgement controls: the same runs, with
    /// the check at the window marshal runs with, pass on both stacks.
    #[test]
    fn a_dispatch_within_the_window_passes_both_runs() {
        for stack in [Stack::Standard, Stack::Coding] {
            gray_run(stack, run_input(6, 7), slow_inbound(), DELAYED);
        }
    }

    /// The standard run of [`held`] on node 1 with RD-2 checked and every held
    /// receiver reporting a capacity of 2, its release paced or not
    /// (`unpaced`). The three other nodes finalize while node 1 holds their
    /// blocks, so the release frees more blocks than the mailbox holds.
    fn planted_hold_run(unpaced: bool) {
        let run = || {
            ingress::checked(|| {
                gray_run(Stack::Standard, run_input(12, 3), held(1), PLAIN);
            })
        };
        clog::capacity(NZUsize!(2), || {
            if unpaced { clog::unpaced(run) } else { run() }
        });
    }

    /// The paced side of the RD-2 control on the standard disrupter runner,
    /// which runs the disrupter clog, compound, gray-failure and rollback
    /// targets: with the small mailbox the run passes.
    #[test]
    fn a_paced_release_keeps_rd2_at_a_small_capacity() {
        planted_hold_run(false);
    }

    /// Planted-fault control of RD-2 on the standard disrupter runner: the
    /// same run with a release that frees everything held in one poll fails.
    #[test]
    #[should_panic(expected = "RD-2 violated")]
    fn an_unpaced_release_fails_rd2() {
        planted_hold_run(true);
    }

    #[test]
    fn a_held_victim_holds_messages_in_the_first_phase() {
        for stack in [Stack::Standard, Stack::Coding] {
            gray_run(stack, run_input(4, 3), held(1), PLAIN);
            check_report(held(1));
            assert!(clog::held_messages() > 0);
        }
    }

    #[test]
    fn replaying_an_input_gives_the_same_run() {
        let input = GrayFailureInput::new((0u8..64).collect());
        let (run, plan, knobs) = decode(&input);
        for stack in [Stack::Standard, Stack::Coding] {
            let first = gray_run(stack, run.clone(), plan, knobs);
            let report = gray_failure::report();
            let second = gray_run(stack, run.clone(), plan, knobs);
            assert_eq!(first, second);
            assert_eq!(report, gray_failure::report());
        }
    }

    /// The panic message of `run`.
    fn panic_of(run: impl FnOnce()) -> String {
        let payload = catch_unwind(AssertUnwindSafe(run)).expect_err("the run must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// Planted-fault control of the honest-profile block-context check on both
    /// stacks: a refused certification whose block has no registered context
    /// fails the run.
    #[test]
    fn an_unregistered_refused_block_fails_the_honest_run() {
        for stack in [Stack::Standard, Stack::Coding] {
            let _planted = super::super::invariants::seams::plant_unregistered_refusal();
            let message = panic_of(|| {
                gray_run(stack, run_input(4, 3), held(1), PLAIN);
            });
            assert!(
                message.starts_with(super::super::invariants::UNREGISTERED_BLOCK_CONTEXTS),
                "{message}"
            );
        }
    }

    /// A healthy validator cut from the others while the victim is held: no
    /// quorum is left, so the first phase fails, naming the plan and each
    /// healthy node's state.
    #[test]
    fn a_cut_healthy_peer_fails_the_first_phase() {
        for stack in [Stack::Standard, Stack::Coding] {
            CUT_HEALTHY.set(Some(2));
            let message = panic_of(|| {
                gray_run(stack, run_input(4, 5), held(0), PLAIN);
            });
            assert!(
                message.starts_with("marshal: no progress within 360s: phase=gray-1;"),
                "{message}"
            );
            for node in 1..=3 {
                assert!(
                    message.contains(&format!(" node{node}={{baseline=0 target=4 current=")),
                    "{message}"
                );
            }
            assert!(!message.contains(" node0={baseline="), "{message}");
            assert!(message.contains(" pending_acks={"), "{message}");
            assert!(message.contains(" current_view={"), "{message}");
            assert!(!message.contains("=?"), "{message}");
            assert!(
                message.ends_with(&format!(" gray={}", held(0))),
                "{message}"
            );
            assert!(knobs().is_none());
        }
    }

    /// A victim cut again after the heal: the first phase passes, and the
    /// second fails with the victim below its target.
    #[test_group("slow")]
    #[test]
    fn a_victim_cut_after_the_heal_fails_the_second_phase() {
        for stack in [Stack::Standard, Stack::Coding] {
            RECUT_VICTIM.set(true);
            let message = panic_of(|| {
                gray_run(stack, run_input(4, 5), held(3), PLAIN);
            });
            assert!(
                message.starts_with("marshal: no progress within 360s: phase=gray-2;"),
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
            assert!(
                message.ends_with(&format!(" gray={}", held(3))),
                "{message}"
            );
        }
    }
}
