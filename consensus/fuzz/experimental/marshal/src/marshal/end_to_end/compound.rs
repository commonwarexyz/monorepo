//! Compound runs of the end-to-end disrupter
//! (`exp_marshal_e2e_standard_deferred_cert_mock_compound` and
//! `exp_marshal_e2e_coding_cert_mock_compound`): clogs, slow links and one
//! crash stacked on one run, coordinated by the fault budget.
//!
//! The ring workload's compound targets run the same faults through
//! [`run_with`], over an input that holds a [`MarshalDisrupterInput`].
//!
//! The input is a [`FaultEnvelope`] around [`MarshalDisrupterInput`]. Its third
//! axis is a crash ([`Crash::draw`] over the envelope's crash stream), run as a
//! `_crash` target runs it: a cut from the end of the lead-in, an honest node
//! on a side without a quorum crashed and restarted on its own storage before
//! GST, its votes and finalizations judged at the crash and at the restart
//! (the durability bracket). A run with a crash or safety-only slow links lasts
//! until GST, [`FAULT_PHASE`] after setup; a checked slow run without a crash
//! can heal at the epoch-headroom trigger. Every clog ends by the fixed GST.
//!
//! Before the run `prepare` builds the run's [`FaultBudget`] of four
//! validators and one tolerated fault, with its barrier at [`FAULT_PHASE`]:
//! - an input with no axis gets reliable links, so the empty input runs the
//!   fault-free baseline;
//! - a run that checks only safety (a faulty application on the standard
//!   stack, or a `Vote` handoff) enters [`Phase::SafetyOnly`] first;
//! - the Byzantine node is a persistent fault; a crash makes its victim
//!   [`Fault::Crashed`] until the restart and every node
//!   [`Fault::Partitioned`] until GST, as does the input's own cut without a
//!   crash; degraded links make the last node [`Fault::Slowed`] until GST; the
//!   clogs and slow links go through [`FaultEnvelope::admit`].
//!
//! A run with an axis also draws a channel cut over its disrupter input
//! (`channel_cut`), asked for after every other fault: a persistent cut
//! moves the budget to [`Phase::SafetyOnly`], a temporary cut makes each honest
//! target [`Fault::ChannelCut`] until GST, and the run gets no cut if the
//! budget refuses one of them.
//!
//! The runner records the restart ([`fault_budget::healed`]) and, at the
//! heal, opens the budget's measured window (`progress::open_window`), which
//! panics if a temporary fault is still recorded. A run that reaches its
//! targets before GST without a crash or slow links ends without a heal and
//! leaves the window closed.

use super::{
    Crash, Crashed, MarshalDisrupterInput,
    app::ApplicationChoice,
    channel_cut,
    coding_stack::CommitmentOf,
    invariants::Liveness,
    runner::{run_coding_disrupter, run_standard_disrupter},
    twins::SchemeOf,
};
use commonware_consensus::simplex::{
    marshal::mocks::harness::{LINK, NUM_VALIDATORS},
    scheme::Scheme as SimplexScheme,
};
use commonware_consensus_fuzz_core::{
    BYZANTINE_IDX, FAULT_PHASE,
    channel_cut::ChannelCutPlan,
    clog,
    fault_budget::{self, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::{Axes, CRASH_TAG, FaultEnvelope, Heal, grant},
    ingress,
    simplex::Simplex,
    slow,
};
use commonware_utils::{Faults as _, N3f1};
use std::fmt;

/// What one compound run did, read at its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The axes of the run.
    pub axes: Axes,
    /// The crash of the run, if the budget admitted one.
    pub crash: Option<Crash>,
    /// The messages the clogs held.
    pub held: usize,
    /// The links the slow plan changed before GST: the slower class links and
    /// every link a spell installed. With degraded links the degraded pairs
    /// count too, as their links differ from the default.
    pub slowed: usize,
    /// The validators the budget recorded as faulty before GST.
    pub faulty_before_gst: usize,
    /// Whether the crash met a victim that had delivered a block above the
    /// genesis anchor ([`super::crashed_with_state`]); `None` without a crash.
    /// Left out of the display, which pins the run.
    pub crashed_with_state: Option<bool>,
    /// The channel cut of the run, as the budget admitted it.
    pub channel_cut: ChannelCutPlan,
    /// The budget at the end of the run.
    pub budget: FaultBudget,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "axes={} crash={} held={} slowed={} faulty_before_gst={} {} {}",
            self.axes,
            self.crash.is_some(),
            self.held,
            self.slowed,
            self.faulty_before_gst,
            self.channel_cut,
            self.budget
        )
    }
}

/// The entry of `exp_marshal_e2e_standard_deferred_cert_mock_compound`: the
/// standard deferred disrupter run of `envelope`'s input with its stacked
/// faults (see the module documentation).
///
/// RD-2 is checked ([`ingress::checked`]): no honest node drops a decoded
/// message at a full ingress mailbox. Its precondition holds here. The only
/// such mailbox is the buffered broadcast engine's, which handles each block
/// without waiting on the network. Blocks come only from leaders, about one per
/// view through the simulated network's quota, far below the mailbox's
/// capacity. The disrupter sends no blocks; the clog layer releases what
/// it holds paced, one message per poll; slow links and the cut change only the
/// simulated network's links, and each receiver paces what an origin's link
/// makes ready at once past one quota burst; a channel cut only drops
/// messages; the crashed node is checked before its abort. Under a persistent
/// channel cut of the broadcast or of the votes the end-of-run check needs no
/// decoded message (`channel_cut::end_sample`): the cut can keep every block
/// from every honest node for the whole run.
pub fn fuzz_marshal_standard_compound<P: Simplex>(
    envelope: FaultEnvelope<MarshalDisrupterInput>,
) -> Report {
    ingress::checked(|| {
        run(envelope, false, |input| {
            let _ = run_standard_disrupter::<P>(input, None, None, None);
        })
    })
}

/// The entry of `exp_marshal_e2e_coding_cert_mock_compound`: the coding
/// disrupter run of `envelope`'s input with its stacked faults.
///
/// RD-1 is checked as in every coding run. The stacked faults keep its
/// precondition as RD-2's above: the clog layer and each receiver pace what
/// they release, so a slow spell's backlog reaches the shard mailbox no more
/// than one quota burst per origin at once. Under a persistent channel cut of
/// the shards or of the votes RD-1, as RD-2, needs no decoded shard at the end
/// of the run.
pub fn fuzz_marshal_coding_compound<P>(envelope: FaultEnvelope<MarshalDisrupterInput>) -> Report
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    run(envelope, true, |input| {
        let _ = run_coding_disrupter::<P>(input, false, None);
    })
}

/// The run `f` of the prepared input; `coding` names the coding stack.
pub(crate) fn run(
    envelope: FaultEnvelope<MarshalDisrupterInput>,
    coding: bool,
    f: impl FnOnce(MarshalDisrupterInput),
) -> Report {
    let (envelope, crash, budget, cut) = prepare(envelope, coding);
    run_prepared(envelope, crash, budget, cut, f)
}

/// [`run`] for an input `I` that holds a disrupter input, which `base` gives:
/// the crash, the budget and the network plans come from that input as
/// [`prepare_with`] takes them, and `f` runs on the whole input.
pub(crate) fn run_with<I>(
    envelope: FaultEnvelope<I>,
    coding: bool,
    base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
    f: impl FnOnce(I),
) -> Report {
    let (envelope, crash, budget, cut) = prepare_with(envelope, coding, base);
    run_prepared(envelope, crash, budget, cut, f)
}

/// The run of [`run`] or [`run_with`] after its preparation, with `cut`
/// armed ([`channel_cut::arm`]).
pub(crate) fn run_prepared<I>(
    envelope: FaultEnvelope<I>,
    crash: Option<Crash>,
    budget: FaultBudget,
    cut: ChannelCutPlan,
    f: impl FnOnce(I),
) -> Report {
    let axes = envelope.axes;
    let faulty_before_gst = budget.faulty();
    let (held, slowed, budget, crashed_with_state) = envelope.run_gated(budget, |inner| {
        let _cut = channel_cut::arm(cut);
        Crashed { inner, crash }.run(f);
        let crashed_with_state = super::crashed_with_state();
        let slowed = slow::log()
            .iter()
            .filter(|call| {
                call.spell.is_some()
                    || (!call.after_gst
                        && (call.latency, call.jitter) != (LINK.latency, LINK.jitter))
            })
            .count();
        let budget = fault_budget::peek().expect("the budget is armed");
        (clog::held_this_run(), slowed, budget, crashed_with_state)
    });
    Report {
        axes,
        crash,
        held,
        slowed,
        faulty_before_gst,
        crashed_with_state,
        channel_cut: cut,
        budget,
    }
}

/// Whether the disrupter run of `input` checks progress: as the runners
/// decide it for the plain disrupter.
fn liveness(input: &MarshalDisrupterInput, coding: bool) -> Liveness {
    if !coding && input.application == ApplicationChoice::Faulty {
        return Liveness::SafetyOnly;
    }
    Liveness::sampled(input.handoff, input.optimistic_views, input.term_length)
}

/// The run's crash, budget and channel cut, with every planned fault asked
/// for; the envelope keeps the clogs and slow links the budget grants.
pub(crate) fn prepare(
    envelope: FaultEnvelope<MarshalDisrupterInput>,
    coding: bool,
) -> (
    FaultEnvelope<MarshalDisrupterInput>,
    Option<Crash>,
    FaultBudget,
    ChannelCutPlan,
) {
    prepare_with(envelope, coding, |input| input)
}

/// [`prepare`] for an input `I` that holds the disrupter input `base` gives:
/// that input alone decides the baseline links, the liveness contract, the
/// crash's cut, the channel cut and the faults of its cut and links.
pub(crate) fn prepare_with<I>(
    mut envelope: FaultEnvelope<I>,
    coding: bool,
    base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
) -> (FaultEnvelope<I>, Option<Crash>, FaultBudget, ChannelCutPlan) {
    let n = NUM_VALIDATORS as usize;
    let until_gst = Lifetime::Temporary {
        heal_by: FAULT_PHASE,
    };
    let third = envelope.third(CRASH_TAG);
    let input = base(&mut envelope.inner);
    // An input with no axis runs the fault-free baseline: the inner decoder
    // gives the empty input degraded links, which are a fault.
    if envelope.axes.bits() == 0 {
        input.degraded_network = false;
    }
    let input = &*input;
    let mut budget = FaultBudget::new(
        n,
        N3f1::max_faults(commonware_utils::NZU32!(
            u32::try_from(n).expect("committee size fits in u32")
        )) as usize,
    )
    .with_barrier(FAULT_PHASE);
    if liveness(input, coding) == Liveness::SafetyOnly {
        budget.enter(Phase::SafetyOnly);
    }
    grant(
        &mut budget,
        BYZANTINE_IDX,
        Fault::Byzantine,
        Lifetime::Persistent,
    );

    let crash = third
        .and_then(|stream| Crash::draw(&stream))
        .filter(|crash| {
            let plan = crash.plan(&input.partition);
            let restart = Lifetime::Temporary {
                heal_by: super::MAX_START + plan.isolate + plan.down,
            };
            budget.request(plan.victim, Fault::Crashed, restart) == fault_budget::Decision::Granted
        });
    if crash.is_some() || input.partition.set_partition().is_some() {
        for node in 0..n {
            grant(&mut budget, node, Fault::Partitioned, until_gst);
        }
    }
    if input.degraded_network {
        grant(&mut budget, n - 1, Fault::Slowed, until_gst);
    }
    envelope.admit(
        &mut budget,
        n,
        Heal {
            clogs_by: Some(FAULT_PHASE),
            slow_by: FAULT_PHASE,
        },
    );
    let cut = channel_cut::plan_of(envelope.axes, &base(&mut envelope.inner).raw_bytes);
    let cut = channel_cut::admit(cut, &mut budget, n);
    (envelope, crash, budget, cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::{HeightOffset, runner::seams};
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus::{
        Handoff,
        simplex::ForwardPolicy,
        types::{TermLength, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        SimplexCertificateMock,
        channel_cut::{ChannelCutMode, ChannelMask, Direction, Scope},
        fault_envelope::Plans,
        strategy::StrategyChoice,
        utils::Partition,
    };
    use commonware_utils::TestRng;
    use rand::Rng as _;
    use std::{collections::BTreeMap, panic, time::Duration};

    fn decode(data: &[u8]) -> FaultEnvelope<MarshalDisrupterInput> {
        FaultEnvelope::arbitrary_take_rest(Unstructured::new(data)).expect("decodes")
    }

    fn bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        TestRng::new(seed).fill_bytes(&mut data);
        data
    }

    /// The entry of the stack, with the restarts the run recorded.
    fn entry(data: &[u8], coding: bool) -> (Report, usize) {
        seams::reset();
        let report = if coding {
            fuzz_marshal_coding_compound::<SimplexCertificateMock>(decode(data))
        } else {
            fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(data))
        };
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .count();
        (report, restarts)
    }

    /// The checked disrupter input of the runner's tests: single-view terms,
    /// no lookahead, handoff `Wait`, the always-accepting application.
    fn checked(raw_bytes: Vec<u8>, required_containers: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            raw_bytes,
            required_containers,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            height_offset: HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: false,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// The budget follows the liveness contract: a `Stage` run over a multi-view
    /// term with lookahead keeps the measured window on both stacks, while a
    /// `Vote` run, and a faulty application on the standard stack, check safety
    /// only. The coding stack always runs the always-accepting application.
    #[test]
    fn prepare_keeps_checked_budget_for_stage_and_stable_terms() {
        let stage = MarshalDisrupterInput {
            term_length: TermLength::new(commonware_utils::NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Stage(()),
            ..checked(Vec::new(), 3)
        };
        let vote = MarshalDisrupterInput {
            handoff: Handoff::Vote(()),
            ..stage.clone()
        };
        let faulty = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..stage.clone()
        };
        let phase = |input: &MarshalDisrupterInput, coding: bool| {
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&[], 0));
            let (_, _, budget, _) = prepare(envelope, coding);
            budget.phase()
        };
        for coding in [false, true] {
            assert_eq!(phase(&stage, coding), Phase::PreGst, "coding={coding}");
            assert_eq!(phase(&vote, coding), Phase::SafetyOnly, "coding={coding}");
        }
        assert_eq!(phase(&faulty, false), Phase::SafetyOnly);
        assert_eq!(phase(&faulty, true), Phase::PreGst);
    }

    /// The disrupter run of the stack, without the entry's prints.
    fn stack(input: MarshalDisrupterInput, coding: bool) {
        if coding {
            let _ = run_coding_disrupter::<SimplexCertificateMock>(input, false, None);
        } else {
            let _ = run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
        }
    }

    fn checked_run(seed: u64, coding: bool) -> (Report, usize) {
        let data = bytes(seed, 64);
        let envelope = FaultEnvelope::new(checked(data.clone(), 3), Plans::of(&data, 0));
        seams::reset();
        let report = run(envelope, coding, |input| stack(input, coding));
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .count();
        (report, restarts)
    }

    /// Seeds whose plans stack all three axes, each firing on both stacks with
    /// the checked input.
    const PINNED: [u64; 3] = [30, 40, 76];

    /// The empty input runs the fault-free baseline: no axis, reliable links
    /// (the envelope clears the inner decoder's degraded links), no crash,
    /// nothing held or slowed, no restart, and only the Byzantine node in the
    /// budget. It reaches its targets before GST, so the window never opens.
    #[test]
    fn the_empty_input_runs_the_fault_free_baseline() {
        for coding in [false, true] {
            let (envelope, crash, budget, cut) = prepare(decode(&[]), coding);
            assert!(!envelope.inner.degraded_network && crash.is_none());
            assert_eq!(cut, ChannelCutPlan::OFF);
            assert_eq!(budget.faulty(), 1);
            assert_eq!(budget.faults(BYZANTINE_IDX), vec![Fault::Byzantine]);
            assert!(budget.faults(NUM_VALIDATORS as usize - 1).is_empty());
            let (report, restarts) = entry(&[], coding);
            assert_eq!(report.axes, Axes::default());
            assert_eq!(
                (report.crash, report.held, report.slowed, restarts),
                (None, 0, 0, 0),
                "coding={coding}"
            );
            assert_eq!(report.faulty_before_gst, 1, "{report}");
            assert_eq!(report.channel_cut, ChannelCutPlan::OFF);
        }
    }

    /// The empty input and each pinned run end in the same report, with the
    /// same restarts, when they run again.
    #[test]
    fn a_compound_run_is_reproducible() {
        for coding in [false, true] {
            assert_eq!(entry(&[], coding), entry(&[], coding));
            for seed in PINNED {
                assert_eq!(checked_run(seed, coding), checked_run(seed, coding));
            }
        }
    }

    /// A crash run of the checked input with a slow spell on every pair, from
    /// before its cut to after its restart, ends with the same links and the
    /// same end-of-run steps when it runs again, on either stack.
    #[test]
    fn a_crash_run_with_spells_is_reproducible() {
        let ms = Duration::from_millis;
        let spells = (0..slow::NODES)
            .flat_map(|sender| {
                (0..slow::NODES)
                    .filter(move |receiver| *receiver != sender)
                    .map(move |receiver| slow::Spell {
                        sender,
                        receiver,
                        start: ms(200),
                        length: ms(7_800),
                        extra: ms(300),
                    })
            })
            .collect();
        let plan = slow::SlowPlan::new([[0; slow::NODES]; slow::NODES]).with_spells(spells);
        let crash = Crash {
            node: 0,
            cut: 0,
            start: ms(1_000),
            isolate: ms(500),
            down: ms(1_000),
            ack_delay: Duration::ZERO,
        };
        let run = |coding| {
            seams::reset();
            let links = slow::Slowed {
                inner: checked(bytes(0, 64), 3),
                plan: plan.clone(),
            }
            .run(|input| {
                Crashed {
                    inner: input,
                    crash: Some(crash),
                }
                .run(|input| stack(input, coding));
                slow::log()
            });
            (links, seams::take_trace())
        };
        for coding in [false, true] {
            assert_eq!(run(coding), run(coding), "coding={coding}");
        }
    }

    /// A temporary fault the run never heals stops it at the heal barrier with
    /// the budget's named panic, before the post-GST wait.
    #[test]
    fn an_unhealed_fault_stops_the_run_at_the_barrier() {
        for coding in [false, true] {
            let data = bytes(PINNED[0], 64);
            let input = checked(data.clone(), 3);
            let (envelope, crash, mut budget, cut) =
                prepare(FaultEnvelope::new(input, Plans::of(&data, 0)), coding);
            let victim = crash
                .expect("a crash")
                .plan(&envelope.inner.partition)
                .victim;
            let other = if victim == 2 { 3 } else { 2 };
            grant(
                &mut budget,
                other,
                Fault::Crashed,
                Lifetime::Temporary {
                    heal_by: FAULT_PHASE,
                },
            );
            let payload = panic::catch_unwind(panic::AssertUnwindSafe(|| {
                run_prepared(envelope, crash, budget, cut, |input| stack(input, coding))
            }))
            .expect_err("the barrier panics");
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert_eq!(
                message,
                format!("fault budget: validator {other} still crashed at the heal barrier"),
                "coding={coding}"
            );
            assert!(!fault_budget::armed());
        }
    }

    /// A compound run whose restarted node cannot progress after GST fails with
    /// the named progress panic, not the runtime timeout.
    #[test]
    fn a_compound_stall_after_gst_names_its_failure() {
        for coding in [false, true] {
            let data = bytes(PINNED[0], 64);
            let (_, crash, _, _) = prepare(
                FaultEnvelope::new(checked(data.clone(), 3), Plans::of(&data, 0)),
                coding,
            );
            let victim = crash.expect("a crash").plan(&Partition::Connected).victim;
            seams::reset();
            seams::force_phase2_miss(vec![victim]);
            let payload = panic::catch_unwind(panic::AssertUnwindSafe(|| {
                run(
                    FaultEnvelope::new(checked(data.clone(), 3), Plans::of(&data, 0)),
                    coding,
                    |input| stack(input, coding),
                )
            }))
            .expect_err("the victim cannot reach its target");
            seams::reset();
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(
                message.starts_with("marshal: no post-GST progress within"),
                "coding={coding}: {message}"
            );
        }
    }

    /// The Marshal channel cut of `mode` on the channels of `bits`, in
    /// `direction`, of node 1.
    fn cut(mode: ChannelCutMode, bits: u8, direction: Direction) -> ChannelCutPlan {
        cut_of(mode, bits, direction, Scope::SingleHonest)
    }

    /// The Marshal channel cut of `mode` on the channels of `bits`, in
    /// `direction`, of `scope` from node 1.
    fn cut_of(
        mode: ChannelCutMode,
        bits: u8,
        direction: Direction,
        scope: Scope,
    ) -> ChannelCutPlan {
        ChannelCutPlan::from_marshal_parts(mode, ChannelMask::from_bits(bits), direction, scope, 0)
    }

    /// The run of the checked input with `plan` forced and no other fault.
    fn cut_run(plan: ChannelCutPlan, coding: bool) -> Report {
        cut_run_of(checked(bytes(1, 64), 3), plan, coding)
    }

    /// The run of `input` with `plan` forced and no other fault.
    fn cut_run_of(input: MarshalDisrupterInput, plan: ChannelCutPlan, coding: bool) -> Report {
        let _forced = channel_cut::seams::force(plan);
        run(
            FaultEnvelope::new(input, Plans::of(&[], 0)),
            coding,
            |input| stack(input, coding),
        )
    }

    /// A crash from 1 s, isolated for 500 ms and down for 1 s.
    const CRASH: Crash = Crash {
        node: 0,
        cut: 0,
        start: Duration::from_millis(1_000),
        isolate: Duration::from_millis(500),
        down: Duration::from_millis(1_000),
        ack_delay: Duration::ZERO,
    };

    /// The run of the checked input with `plan` forced, [`CRASH`] and no other
    /// fault.
    fn crash_cut_run(plan: ChannelCutPlan, coding: bool) -> (Report, usize) {
        let _forced = channel_cut::seams::force(plan);
        crash_run(coding, Vec::new())
    }

    /// The run of the checked input with [`CRASH`], the channel cut a seam
    /// forces and no other fault, with the post-GST targets of `missed` out of
    /// reach. The budget holds the crash's faults as [`prepare_with`] grants
    /// them.
    fn crash_run(coding: bool, missed: Vec<usize>) -> (Report, usize) {
        let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
        let (envelope, _, mut budget, cut) = prepare(envelope, coding);
        let plan = CRASH.plan(&envelope.inner.partition);
        grant(
            &mut budget,
            plan.victim,
            Fault::Crashed,
            Lifetime::Temporary {
                heal_by: super::super::MAX_START + plan.isolate + plan.down,
            },
        );
        for node in 0..NUM_VALIDATORS as usize {
            grant(
                &mut budget,
                node,
                Fault::Partitioned,
                Lifetime::Temporary {
                    heal_by: FAULT_PHASE,
                },
            );
        }
        seams::reset();
        seams::force_phase2_miss(missed);
        let report = run_prepared(envelope, Some(CRASH), budget, cut, |input| {
            stack(input, coding)
        });
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .count();
        (report, restarts)
    }

    const PENDING: u8 = 0b0_0001;
    const RECOVERED: u8 = 0b0_0010;
    const RESOLVER: u8 = 0b0_0100;
    const RELAY: u8 = 0b0_1000;
    const BACKFILL: u8 = 0b1_0000;

    /// The prepared run keeps the forced cut; a persistent cut makes it
    /// safety-only and a temporary one makes node 1 channel-cut until GST.
    #[test]
    fn prepare_admits_the_channel_cut() {
        for coding in [false, true] {
            for (mode, phase, cut_node) in [
                (ChannelCutMode::Temporary, Phase::PreGst, true),
                (ChannelCutMode::Persistent, Phase::SafetyOnly, false),
            ] {
                let plan = cut(mode, RELAY | BACKFILL, Direction::Inbound);
                let _forced = channel_cut::seams::force(plan);
                let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
                let (_, _, budget, admitted) = prepare(envelope, coding);
                assert_eq!(admitted, plan);
                assert_eq!(budget.phase(), phase);
                assert_eq!(budget.faults(1).contains(&Fault::ChannelCut), cut_node);
            }
        }
    }

    /// Runs with a channel cut and no other fault end without a panic: on
    /// the standard stack temporary cuts of the broadcast, of the broadcast
    /// and the backfill, of the votes and of the certificates, and a
    /// persistent cut of the broadcast and the backfill; on the coding stack
    /// temporary cuts of the shards and of the backfill, and a persistent cut
    /// of the shards and the backfill.
    #[test]
    fn channel_cut_runs_end_without_a_panic() {
        let runs = [
            (
                false,
                cut(ChannelCutMode::Temporary, RELAY, Direction::Outbound),
            ),
            (
                false,
                cut(
                    ChannelCutMode::Temporary,
                    RELAY | BACKFILL,
                    Direction::Inbound,
                ),
            ),
            (
                false,
                cut(ChannelCutMode::Temporary, PENDING, Direction::Bidirectional),
            ),
            (
                false,
                cut(ChannelCutMode::Temporary, RECOVERED, Direction::Inbound),
            ),
            (
                false,
                cut(
                    ChannelCutMode::Persistent,
                    RELAY | BACKFILL,
                    Direction::Inbound,
                ),
            ),
            (
                true,
                cut(ChannelCutMode::Temporary, RELAY, Direction::Inbound),
            ),
            (
                true,
                cut(ChannelCutMode::Temporary, BACKFILL, Direction::Inbound),
            ),
            (
                true,
                cut(
                    ChannelCutMode::Persistent,
                    RELAY | BACKFILL,
                    Direction::Inbound,
                ),
            ),
        ];
        for (coding, plan) in runs {
            let report = cut_run(plan, coding);
            assert_eq!(report.channel_cut, plan, "coding={coding}");
        }
    }

    /// Runs whose cut keeps every honest node from receiving a broadcast block
    /// or shard, or any vote, end without a panic on both stacks, RD-2 checked
    /// as in the targets: temporary and persistent cuts of the broadcast of
    /// every node, and a persistent cut of the votes of every node.
    #[test]
    fn all_scope_cuts_end_without_a_panic() {
        for coding in [false, true] {
            for plan in [
                cut_of(
                    ChannelCutMode::Temporary,
                    RELAY,
                    Direction::Inbound,
                    Scope::All,
                ),
                cut_of(
                    ChannelCutMode::Persistent,
                    RELAY,
                    Direction::Inbound,
                    Scope::All,
                ),
                cut_of(
                    ChannelCutMode::Persistent,
                    PENDING,
                    Direction::Bidirectional,
                    Scope::All,
                ),
            ] {
                let report = ingress::checked(|| cut_run(plan, coding));
                assert_eq!(report.channel_cut, plan, "coding={coding}");
            }
        }
    }

    /// Runs with a cut of a backfill end without a panic on both stacks, RD-2
    /// checked as in the targets: a persistent cut of the certificates and the
    /// certificate backfill into node 1, and crash runs with a temporary cut of
    /// the certificate backfill or of the block backfill of every node.
    #[test]
    fn backfill_cuts_end_without_a_panic() {
        for coding in [false, true] {
            let plan = cut(
                ChannelCutMode::Persistent,
                RECOVERED | RESOLVER,
                Direction::Inbound,
            );
            let report = ingress::checked(|| cut_run(plan, coding));
            assert_eq!(report.channel_cut, plan, "coding={coding}");
            for plan in [
                cut_of(
                    ChannelCutMode::Temporary,
                    RESOLVER,
                    Direction::Bidirectional,
                    Scope::All,
                ),
                cut_of(
                    ChannelCutMode::Temporary,
                    BACKFILL,
                    Direction::Inbound,
                    Scope::All,
                ),
            ] {
                let (report, _) = crash_cut_run(plan, coding);
                assert_eq!(report.channel_cut, plan, "coding={coding}");
            }
        }
    }

    /// Control of the liveness switch: with node 1's post-GST target out of
    /// reach, a crash run under a temporary cut fails by name, its plan at the
    /// end of the message, and the same run under a persistent cut, which
    /// checks safety only, ends without a panic, on both stacks. The crash
    /// holds phase 1 to GST, so phase 2 runs.
    #[test]
    fn only_a_persistent_cut_excuses_a_post_gst_stall() {
        let modes = [ChannelCutMode::Temporary, ChannelCutMode::Persistent];
        for coding in [false, true] {
            for mode in modes {
                let plan = cut(mode, RELAY | BACKFILL, Direction::Inbound);
                let _forced = channel_cut::seams::force(plan);
                let outcome =
                    panic::catch_unwind(panic::AssertUnwindSafe(|| crash_run(coding, vec![1])));
                seams::reset();
                match (mode, outcome) {
                    (ChannelCutMode::Persistent, Ok((report, _))) => {
                        assert_eq!(report.channel_cut, plan, "coding={coding}");
                    }
                    (ChannelCutMode::Temporary, Err(payload)) => {
                        let message = payload
                            .downcast_ref::<String>()
                            .cloned()
                            .unwrap_or_default();
                        assert!(
                            message.starts_with("marshal: no post-GST progress within"),
                            "coding={coding}: {message}"
                        );
                        assert!(
                            message.ends_with(&format!(" {plan}")),
                            "coding={coding}: {message}"
                        );
                    }
                    (mode, Ok(_)) => panic!("coding={coding}: {mode:?} run passed"),
                    (mode, Err(_)) => panic!("coding={coding}: {mode:?} run failed"),
                }
            }
        }
    }

    /// A safety-only run (a `Vote` handoff) with a temporary cut of the
    /// broadcast of every node ends without a panic on both stacks.
    #[test]
    fn a_safety_only_run_with_an_all_scope_temporary_cut_ends_without_a_panic() {
        let plan = cut_of(
            ChannelCutMode::Temporary,
            RELAY,
            Direction::Inbound,
            Scope::All,
        );
        for coding in [false, true] {
            let input = MarshalDisrupterInput {
                handoff: Handoff::Vote(()),
                ..checked(bytes(1, 64), 3)
            };
            let report = ingress::checked(|| cut_run_of(input, plan, coding));
            assert_eq!(report.budget.phase(), Phase::SafetyOnly, "coding={coding}");
        }
    }

    /// A crash run with a temporary cut of the broadcast and the backfill,
    /// started at the crash's cut, ends in the same report, with the same
    /// restarts, when it runs again, on either stack.
    #[test]
    fn a_crash_run_with_a_channel_cut_is_reproducible() {
        let plan = cut(
            ChannelCutMode::Temporary,
            RELAY | BACKFILL,
            Direction::Inbound,
        );
        for coding in [false, true] {
            assert_eq!(
                crash_cut_run(plan, coding),
                crash_cut_run(plan, coding),
                "coding={coding}"
            );
        }
    }

    /// A crash run with a temporary cut whose heal the run skips stops at the
    /// heal barrier with the budget's named panic.
    #[test]
    fn an_unhealed_channel_cut_stops_the_run_at_the_barrier() {
        let plan = cut(ChannelCutMode::Temporary, RELAY, Direction::Inbound);
        for coding in [false, true] {
            let _unhealed = channel_cut::seams::leave_unhealed(plan);
            let payload =
                panic::catch_unwind(panic::AssertUnwindSafe(|| crash_run(coding, Vec::new())))
                    .expect_err("the barrier panics");
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(
                message
                    .starts_with("fault budget: validator 1 still channel_cut at the heal barrier"),
                "coding={coding}: {message}"
            );
            assert!(!fault_budget::armed());
        }
    }

    /// The 400-input sweep of each stack: seeds 0 to 399, 256 bytes each,
    /// through the target's entry. Every run must pass; the counts say how
    /// often each axis was armed and fired.
    #[test]
    #[ignore]
    fn sweep() {
        for coding in [false, true] {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for seed in 0..400 {
                let (report, restarts) = entry(&bytes(seed, 256), coding);
                for (name, hit) in [
                    ("clog_armed", report.axes.clog()),
                    ("clog_held", report.held > 0),
                    ("slow_armed", report.axes.slow()),
                    ("slow_changed", report.slowed > 0),
                    ("crash", report.crash.is_some()),
                    ("restarted", restarts > 0),
                    ("all_axes", report.axes.bits() == 7),
                    ("faulty_above_f_before_gst", report.faulty_before_gst > 1),
                    ("measured", report.budget.phase() == Phase::MeasuredProgress),
                    ("safety_only", report.budget.phase() == Phase::SafetyOnly),
                    ("refused", report.budget.refused() > 0),
                ] {
                    *counts.entry(name).or_default() += usize::from(hit);
                }
            }
            println!("SWEEP marshal compound coding={coding} runs=400 {counts:?}");
        }
    }

    /// The checked sweep: decoded inputs rarely check progress, so seeds 0 to
    /// 399 also run with the checked input and the plans of their 64 bytes.
    /// Every run must pass, a measured one included. A crash drawn at zero,
    /// or whose victim delivers nothing before the lead-in's fallback, meets
    /// a victim without delivered blocks; the sweep counts the others.
    #[test]
    #[ignore]
    fn checked_sweep() {
        for coding in [false, true] {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for seed in 0..400 {
                let (report, restarts) = checked_run(seed, coding);
                for (name, hit) in [
                    ("clog_held", report.held > 0),
                    ("slow_changed", report.slowed > 0),
                    ("restarted", restarts > 0),
                    (
                        "crashed_with_state",
                        report.crashed_with_state == Some(true),
                    ),
                    ("all_axes", report.axes.bits() == 7),
                    ("measured", report.budget.phase() == Phase::MeasuredProgress),
                ] {
                    *counts.entry(name).or_default() += usize::from(hit);
                }
            }
            println!("SWEEP marshal compound checked coding={coding} runs=400 {counts:?}");
        }
    }
}
