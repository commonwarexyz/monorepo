//! Compound runs of the end-to-end disrupter
//! (`exp_marshal_e2e_standard_deferred_cert_mock_compound`,
//! `exp_marshal_e2e_standard_inline_cert_mock_compound` and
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
//! Before the run `prepare` builds the run's [`FaultBudget`] of the armed
//! committee's validators (`committee`; the entries draw it from the runtime
//! tape) and the faults `n` validators tolerate, with its barrier at
//! [`FAULT_PHASE`]:
//! - an input with no axis gets reliable links, so the empty input runs the
//!   fault-free baseline;
//! - a run that checks only safety (a faulty application, or [`Settings`]
//!   that make it safety-only, below) enters [`Phase::SafetyOnly`] first;
//! - each Byzantine node is a persistent fault; a crash makes its victim
//!   [`Fault::Crashed`] until the restart and every node
//!   [`Fault::Partitioned`] until GST, as does the input's own cut without a
//!   crash; degraded links make their victim [`Fault::Slowed`] until GST; the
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
//!
//! A run with an axis also draws its [`Settings`] (see [`super::hetero`]):
//! per-node engine settings of the honest validators and a slow verification
//! before GST, armed around the run. An aggressive plan makes the run
//! safety-only; the runner lifts the slow verification when phase 1 ends,
//! before the heal.
//!
//! A run with an axis also draws a congestion plan over its disrupter input
//! (`congestion`), asked for after the channel cut ([`congestion_of`]): a
//! persistent plan moves the budget to [`Phase::SafetyOnly`], a temporary
//! plan makes each honest target [`Fault::Congested`] until GST. The plan is
//! armed around the run, and a plan that bursts runs it inside
//! [`clog::with_burst_release`] and checks neither RD-1 nor RD-2.

use super::{
    Crash, Crashed, MarshalDisrupterInput,
    app::ApplicationChoice,
    channel_cut,
    coding_stack::CommitmentOf,
    committee, congestion,
    hetero::{self, Settings, VerifyDelayPlan},
    invariants::Liveness,
    knobs::{self, Stack},
    modes,
    runner::{run_coding_disrupter, run_standard_disrupter, run_standard_disrupter_with},
    twins::{
        SchemeOf,
        stack::{InlineMarshal, MarshalChoice},
    },
};
use commonware_consensus::simplex::{
    marshal::mocks::harness::LINK, scheme::Scheme as SimplexScheme,
};
use commonware_consensus_fuzz_core::{
    FAULT_PHASE,
    channel_cut::ChannelCutPlan,
    clog,
    congestion::CongestionPlan,
    fault_budget::{self, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::{Axes, CRASH_TAG, FaultEnvelope, Heal, grant},
    hetero::HeteroPlan,
    ingress,
    mode_liveness::ModeLivenessInput,
    reach,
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
    /// The congestion of the run, as the budget admitted it.
    pub congestion: CongestionPlan,
    /// The budget at the end of the run.
    pub budget: FaultBudget,
    /// The per-node settings of the honest engines.
    pub hetero: HeteroPlan,
    /// The slow verification before GST.
    pub verify_delay: VerifyDelayPlan,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "axes={} crash={} held={} slowed={} faulty_before_gst={} {} {} {} {} {}",
            self.axes,
            self.crash.is_some(),
            self.held,
            self.slowed,
            self.faulty_before_gst,
            self.channel_cut,
            self.congestion,
            self.budget,
            self.hetero,
            self.verify_delay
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
/// capacity. The disrupter sends no blocks; the clog layer releases what it
/// holds paced, at most four messages at one instant; slow links and the cut
/// change only the simulated network's links, and each receiver paces what an
/// origin's link makes ready at once past one quota burst; bandwidth and
/// backlog limits change only the simulated network's transport, which drops
/// what a full backlog cannot queue and, when the limits lift, delivers what
/// they held to the same receivers; a channel cut only drops messages; the
/// crashed node is checked before its abort. The end of a run needs a decoded
/// message only when the current incarnation of a judged node got a block at
/// its broadcast engine ([`ingress::end_sample`]): a run can end before one
/// does, as when the leader holds its own blocks, the crash victim restarts, a
/// lossy link or a cut drops the broadcasts and backfill brings the blocks. A
/// run whose congestion bursts ([`clog::with_burst_release`]) hands the mailbox
/// a clog's whole backlog in one poll, so it checks no RD-2
/// (`congestion::bursts`).
pub fn fuzz_marshal_standard_compound<P: Simplex>(
    mut envelope: FaultEnvelope<MarshalDisrupterInput>,
) -> Report {
    let _committee = committee::arm::<P>(&mut envelope.inner);
    let _knobs = knobs::arm(&envelope.inner, Stack::Standard);
    ingress::checked(|| {
        run(envelope, |input| {
            let _ = run_standard_disrupter::<P>(input, None, None, None);
        })
    })
}

/// The entry of `exp_marshal_e2e_standard_inline_cert_mock_compound`: the
/// standard inline disrupter run of `envelope`'s input with the stacked faults
/// of [`fuzz_marshal_standard_compound`], drawn from the same bytes and
/// admitted by the same fault budget.
///
/// RD-2 is checked with the precondition of [`fuzz_marshal_standard_compound`]:
/// the inline marshal disseminates blocks through the same buffered broadcast
/// engine. A faulty application makes the run safety-only, and the runner
/// checks the rounds the honest nodes finalized against their application's
/// verdicts (`check_inline_rejected_rounds`). The run records the reach label
/// `marshal_inline_compound` once its runner returned.
pub fn fuzz_marshal_standard_inline_compound<P: Simplex>(
    mut envelope: FaultEnvelope<MarshalDisrupterInput>,
) -> Report {
    let _committee = committee::arm::<P>(&mut envelope.inner);
    let _knobs = knobs::arm(&envelope.inner, Stack::Standard);
    let report = ingress::checked(|| {
        run(envelope, |input| {
            let _ = run_standard_disrupter_with::<P, InlineMarshal>(
                MarshalChoice::Inline,
                input,
                None,
                None,
                None,
            );
        })
    });
    reach::record(modes::INLINE_COMPOUND);
    report
}

/// The entry of `exp_marshal_e2e_coding_cert_mock_compound`: the coding
/// disrupter run of `envelope`'s input with its stacked faults.
///
/// RD-1 is checked as in every coding run. The stacked faults keep its
/// precondition as RD-2's above: the clog layer and each receiver pace what
/// they release, so a slow spell's or a lifted limit's backlog reaches the
/// shard mailbox no more than one quota burst per origin at once. As RD-2
/// above, RD-1 needs a decoded shard at the end of the run only when the
/// current incarnation of a judged node got a shard at its shard engine
/// ([`ingress::end_sample`]), and a run whose congestion bursts checks no
/// RD-1.
pub fn fuzz_marshal_coding_compound<P>(mut envelope: FaultEnvelope<MarshalDisrupterInput>) -> Report
where
    P: Simplex,
    SchemeOf<P>: SimplexScheme<CommitmentOf<P>>,
{
    let _committee = committee::arm::<P>(&mut envelope.inner);
    let _knobs = knobs::arm(&envelope.inner, Stack::Coding);
    run(forged(envelope), |input| {
        let _ = run_coding_disrupter::<P>(input, false, None);
    })
}

/// `envelope` with its input as the coding runner runs it, which forges
/// heights ([`MarshalDisrupterInput::forge`]): its faults are admitted for the
/// run that runs, so a forged run's dropped degraded links take no fault.
pub(crate) fn forged(
    mut envelope: FaultEnvelope<MarshalDisrupterInput>,
) -> FaultEnvelope<MarshalDisrupterInput> {
    envelope.inner = envelope.inner.forge();
    envelope
}

/// The run `f` of the prepared input.
pub(crate) fn run(
    envelope: FaultEnvelope<MarshalDisrupterInput>,
    f: impl FnOnce(MarshalDisrupterInput),
) -> Report {
    let (envelope, crash, mut budget, settings, cut) = prepare(envelope);
    let congestion = congestion_of(envelope.axes, &envelope.inner.raw_bytes, &mut budget);
    run_prepared(envelope, crash, budget, settings, cut, congestion, f)
}

/// [`run`] for an input `I` that holds a disrupter input, which `base` gives:
/// the crash, the budget and the network plans come from that input as
/// [`prepare_with`] takes them, and `f` runs on the whole input.
pub(crate) fn run_with<I>(
    envelope: FaultEnvelope<I>,
    base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
    f: impl FnOnce(I),
) -> Report {
    let (mut envelope, crash, mut budget, settings, cut) = prepare_with(envelope, &base);
    let raw_bytes = &base(&mut envelope.inner).raw_bytes;
    let congestion = congestion_of(envelope.axes, raw_bytes, &mut budget);
    run_prepared(envelope, crash, budget, settings, cut, congestion, f)
}

/// The congestion plan of a prepared run with fault axes `axes` over a
/// disrupter input of `raw_bytes` ([`congestion::plan_of`]), asked of
/// `budget` after every other fault ([`congestion::admit`]).
pub(crate) fn congestion_of(
    axes: Axes,
    raw_bytes: &[u8],
    budget: &mut FaultBudget,
) -> CongestionPlan {
    congestion::admit_marshal(congestion::plan_of(axes, raw_bytes), budget)
}

/// The run of [`run`] or [`run_with`] after its preparation, with `settings`,
/// `cut` ([`channel_cut::arm`]) and `congestion` ([`congestion::arm`]) armed,
/// inside [`clog::with_burst_release`] when `congestion` bursts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_prepared<I>(
    envelope: FaultEnvelope<I>,
    crash: Option<Crash>,
    budget: FaultBudget,
    settings: Settings,
    cut: ChannelCutPlan,
    congestion: CongestionPlan,
    f: impl FnOnce(I),
) -> Report {
    let axes = envelope.axes;
    let faulty_before_gst = budget.faulty();
    let run = || {
        envelope.run_gated(budget, |inner| {
            let _cut = channel_cut::arm(cut);
            let _congestion = congestion::arm(congestion);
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
        })
    };
    let (held, slowed, budget, crashed_with_state) =
        clog::with_burst_release(congestion.unclog_burst(), || settings.run(run));
    Report {
        axes,
        crash,
        held,
        slowed,
        faulty_before_gst,
        crashed_with_state,
        channel_cut: cut,
        congestion,
        budget,
        hetero: settings.hetero,
        verify_delay: settings.verify_delay,
    }
}

/// Whether the disrupter run of `input` under `settings` checks progress: as
/// the runners decide it for the plain disrupter.
fn liveness(input: &MarshalDisrupterInput, settings: &Settings) -> Liveness {
    let mode = ModeLivenessInput {
        accepting_application: input.application == ApplicationChoice::AlwaysAccept,
        ..Liveness::mode(input.handoff, input.optimistic_views, input.term_length)
    };
    settings.liveness(mode, input.term_length, hetero::base(input))
}

/// The run's crash, budget, settings and channel cut, with every planned
/// fault asked for; the envelope keeps the clogs and slow links the budget
/// grants.
pub(crate) fn prepare(
    envelope: FaultEnvelope<MarshalDisrupterInput>,
) -> (
    FaultEnvelope<MarshalDisrupterInput>,
    Option<Crash>,
    FaultBudget,
    Settings,
    ChannelCutPlan,
) {
    prepare_with(envelope, |input| input)
}

/// [`prepare`] for an input `I` that holds the disrupter input `base` gives:
/// that input alone decides the baseline links, the liveness contract, the
/// crash's cut, the channel cut, the faults of its cut and links and the
/// settings, which its runtime tape draws ([`Settings::draw`]).
pub(crate) fn prepare_with<I>(
    mut envelope: FaultEnvelope<I>,
    base: impl Fn(&mut I) -> &mut MarshalDisrupterInput,
) -> (
    FaultEnvelope<I>,
    Option<Crash>,
    FaultBudget,
    Settings,
    ChannelCutPlan,
) {
    let committee = committee::armed();
    let n = committee.n as usize;
    let until_gst = Lifetime::Temporary {
        heal_by: FAULT_PHASE,
    };
    let third = envelope.third(CRASH_TAG);
    let input = base(&mut envelope.inner);
    // An input with no axis runs the fault-free baseline: degraded links are a
    // fault.
    if envelope.axes.bits() == 0 {
        input.degraded_network = false;
    }
    let input = &*input;
    let settings = Settings::draw(envelope.axes, &input.raw_bytes);
    let mut budget = FaultBudget::new(
        n,
        N3f1::max_faults(commonware_utils::NZU32!(
            u32::try_from(n).expect("committee size fits in u32")
        )) as usize,
    )
    .with_barrier(FAULT_PHASE);
    if liveness(input, &settings) == Liveness::SafetyOnly {
        budget.enter(Phase::SafetyOnly);
    }
    for byzantine in committee::byzantine(committee) {
        grant(
            &mut budget,
            byzantine,
            Fault::Byzantine,
            Lifetime::Persistent,
        );
    }

    let crash = third
        .and_then(|stream| Crash::draw(&stream))
        .filter(|crash| {
            let plan = crash.plan_for(&input.partition, committee);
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
        grant(&mut budget, input.degraded_victim, Fault::Slowed, until_gst);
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
    let cut = channel_cut::admit(cut, &mut budget, committee);
    (envelope, crash, budget, settings, cut)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::marshal::end_to_end::{
        HeightOffset,
        input::LAST_VALIDATOR,
        runner::{
            MARSHAL_LIVENESS_WINDOW, NO_POST_GST_PROGRESS, ShardSite,
            seams::{self, ShardPlant},
        },
    };
    use commonware_consensus::{
        Handoff,
        simplex::{ForwardPolicy, marshal::mocks::harness::NUM_VALIDATORS},
        types::{TermLength, ViewDelta},
    };
    use commonware_consensus_fuzz_core::{
        BYZANTINE_IDX, N4F1C3, SimplexCertificateMock,
        channel_cut::{Channel, ChannelCutMode, ChannelMask, Direction, Scope},
        congestion::{CongestionMode, Direction as CongestionDirection, Scope as CongestionScope},
        fault_envelope::Plans,
        hetero::{FORWARDING, HANDOFF, HeteroMode, LOOKAHEAD, Pattern, RETENTION, TIMERS},
        strategy::{HeaderMutation, StrategyChoice},
        utils::Partition,
    };
    use commonware_macros::test_group;
    use commonware_utils::{NZU32, TestRng};
    use rand::Rng as _;
    use std::{
        collections::{BTreeMap, BTreeSet},
        num::NonZeroUsize,
        panic,
        time::Duration,
    };

    fn decode(data: &[u8]) -> FaultEnvelope<MarshalDisrupterInput> {
        super::super::framing::FramedCompoundDisrupter::decode(data).into_inner()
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
            degraded_victim: LAST_VALIDATOR,
            partition: Partition::Connected,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// The budget follows the liveness contract: a `Stage` or a `Vote` run over
    /// a multi-view term with lookahead keeps the measured window, while a
    /// faulty application checks safety only.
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
        let phase = |input: &MarshalDisrupterInput| {
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&[], 0));
            let (_, _, budget, _, _) = prepare(envelope);
            budget.phase()
        };
        assert_eq!(phase(&stage), Phase::PreGst);
        assert_eq!(phase(&vote), Phase::PreGst);
        assert_eq!(phase(&faulty), Phase::SafetyOnly);
    }

    /// The budget follows the settings and the channel cut a run with an axis
    /// draws from its tape: it checks safety only exactly when the plan is
    /// aggressive or the cut is persistent. The tapes reach both settings
    /// sides, liveness-safe plans that give an honest node `Stage` and `Vote`,
    /// a slow verification under a measured window, a persistent cut under
    /// settings that check progress and a temporary cut under settings that
    /// check safety only.
    #[test]
    fn prepare_follows_the_drawn_settings() {
        let mut seen = BTreeSet::new();
        for seed in 0..256 {
            let data = bytes(seed, 64);
            let input = checked(data.clone(), 3);
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&data, 0));
            let axes = envelope.axes;
            assert_ne!(axes.bits(), 0);
            let (_, _, budget, settings, cut) = prepare(envelope);
            assert_eq!(settings, Settings::draw(axes, &data));
            assert!(
                cut == channel_cut::plan_of(axes, &data) || cut == ChannelCutPlan::OFF,
                "seed {seed}: {cut}"
            );
            let handoffs = handoffs(settings, &input);
            let aggressive = matches!(settings.hetero.mode(), HeteroMode::Aggressive);
            let phase = if aggressive || cut.is_persistent() {
                Phase::SafetyOnly
            } else {
                Phase::PreGst
            };
            assert_eq!(budget.phase(), phase, "seed {seed}: {settings} {cut}");
            if aggressive {
                seen.insert("aggressive");
                if cut.is_temporary() {
                    seen.insert("temporary_cut_safety_only");
                }
            } else if cut.is_persistent() {
                seen.insert("persistent_cut_checked");
            } else {
                if handoffs.contains(&Handoff::Stage(())) {
                    seen.insert("stage");
                }
                if handoffs.contains(&Handoff::Vote(())) {
                    seen.insert("vote");
                }
                if !settings.verify_delay.is_off() {
                    seen.insert("slow");
                }
            }
        }
        assert_eq!(
            seen,
            BTreeSet::from([
                "aggressive",
                "persistent_cut_checked",
                "slow",
                "stage",
                "temporary_cut_safety_only",
                "vote"
            ]),
            "{seen:?}"
        );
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
        let report = run(envelope, |input| stack(input, coding));
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .count();
        (report, restarts)
    }

    /// Seeds whose plans stack all three axes, each firing on both stacks with
    /// the checked input.
    const PINNED: [u64; 3] = [30, 40, 76];

    /// The empty input runs the fault-free baseline: no axis, reliable links,
    /// no crash,
    /// every node at the run's settings, no slow verification, nothing held
    /// or slowed, no restart, and only the Byzantine node in the budget. It
    /// reaches its targets before GST, so the window never opens.
    #[test]
    fn the_empty_input_runs_the_fault_free_baseline() {
        for coding in [false, true] {
            let (envelope, crash, budget, settings, cut) = prepare(decode(&[]));
            assert!(!envelope.inner.degraded_network && crash.is_none());
            assert_eq!(settings, Settings::OFF);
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
            assert_eq!(
                (report.hetero, report.verify_delay),
                (HeteroPlan::DEFAULT, VerifyDelayPlan::OFF)
            );
            assert_eq!(report.channel_cut, ChannelCutPlan::OFF);
            assert_eq!(report.congestion, CongestionPlan::OFF);
        }
    }

    /// Under each committee the preparation of the empty input grants every
    /// Byzantine validator, the first `faults`, a persistent Byzantine fault
    /// and nothing else, in a budget of the committee's validators.
    #[test]
    fn the_budget_holds_every_byzantine_validator_of_the_committee() {
        for configuration in committee::COMMITTEES {
            let _committee = committee::arm_configuration(configuration);
            let (_, crash, budget, _, cut) = prepare(decode(&[]));
            assert!(crash.is_none() && cut == ChannelCutPlan::OFF);
            assert_eq!(
                budget.faulty(),
                configuration.faults as usize,
                "{configuration:?}"
            );
            for node in 0..configuration.n as usize {
                let expected = if committee::byzantine(configuration).contains(&node) {
                    vec![Fault::Byzantine]
                } else {
                    Vec::new()
                };
                assert_eq!(budget.faults(node), expected, "{configuration:?} {node}");
            }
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

    /// A `Vote` run over three-view terms with a lookahead of two, under the
    /// plans its tape draws, passes through each compound entry and ends in the
    /// same report, with the same restarts, when it runs again.
    #[test]
    fn a_vote_compound_run_passes_and_repeats() {
        let _committee = committee::force(N4F1C3);
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            term_length: TermLength::new(NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Vote(()),
            ..checked(data.clone(), 3)
        };
        let run = |coding: bool| {
            seams::reset();
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&data, 0));
            let report = if coding {
                fuzz_marshal_coding_compound::<SimplexCertificateMock>(envelope)
            } else {
                fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope)
            };
            let restarts = seams::take_trace()
                .into_iter()
                .filter(|event| matches!(event, seams::Event::Restarted(..)))
                .count();
            (report, restarts)
        };
        for coding in [false, true] {
            assert_eq!(run(coding), run(coding), "coding={coding}");
        }
    }

    /// A compound run under the faulty application checks safety only on both
    /// stacks: its budget ends safety-only, the honest applications refuse to
    /// build in the views they reject, and the run measures safety and gives
    /// no checked liveness verdict. The input's empty raw bytes draw no channel
    /// cut and no congestion, the envelope's settings are liveness-safe, and the
    /// same envelope under the always-accepting application keeps its liveness
    /// check, so the application alone makes the run safety-only.
    #[test]
    fn a_faulty_compound_run_checks_safety_only() {
        use crate::marshal::end_to_end::REJECTED_VIEW_BUILD;
        use commonware_consensus_fuzz_core::reach::{self, labels::oracle};
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..checked(Vec::new(), 3)
        };
        let accepting = MarshalDisrupterInput {
            application: ApplicationChoice::AlwaysAccept,
            ..input.clone()
        };
        let (_, _, budget, _, _) = prepare(FaultEnvelope::new(accepting, Plans::of(&data, 0)));
        assert_eq!(budget.phase(), Phase::PreGst);
        for coding in [false, true] {
            reach::reset();
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&data, 0));
            let report = if coding {
                fuzz_marshal_coding_compound::<SimplexCertificateMock>(envelope)
            } else {
                fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope)
            };
            assert!(
                !matches!(report.hetero.mode(), HeteroMode::Aggressive),
                "coding={coding}: {}",
                report.hetero
            );
            assert!(!report.channel_cut.is_persistent(), "coding={coding}");
            assert!(!report.congestion.is_persistent(), "coding={coding}");
            assert_eq!(report.budget.phase(), Phase::SafetyOnly, "coding={coding}");
            assert!(reach::count(REJECTED_VIEW_BUILD) > 0, "coding={coding}");
            assert_eq!(
                reach::count(oracle::LIVENESS_SAFETY_ONLY),
                1,
                "coding={coding}"
            );
            assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 0, "coding={coding}");
            assert_eq!(reach::count(oracle::SAFETY_MEASURED), 1, "coding={coding}");
        }
        reach::reset();
    }

    /// A forged run of the coding compound target is admitted as the coding
    /// runner runs it ([`forged`]): its degraded links are dropped before the
    /// budget is drawn, so its victim takes no slow-link fault that no link
    /// carries. Unforged, the same envelope grants that fault.
    #[test]
    fn a_forged_coding_compound_run_grants_no_unused_slow_fault() {
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            height_offset: HeightOffset::ForgedRun,
            degraded_network: true,
            ..checked(Vec::new(), 3)
        };
        let envelope = FaultEnvelope::new(input, Plans::of(&data, 0));
        assert_ne!(
            envelope.axes.bits(),
            0,
            "an envelope with no axis drops them"
        );
        let slowed = |envelope| {
            let (_, _, budget, _, _) = prepare(envelope);
            budget.faults(LAST_VALIDATOR).contains(&Fault::Slowed)
        };
        assert!(
            slowed(envelope.clone()),
            "the unforged run degrades its victim"
        );
        assert!(!slowed(forged(envelope)));
    }

    /// The healthy side of [`a_faulty_compound_run_checks_safety_only`]: on the
    /// same input and envelope under the always-accepting application, the
    /// compound run of each stack checks liveness and measures safety.
    #[test]
    fn an_accepting_compound_run_checks_liveness() {
        use commonware_consensus_fuzz_core::reach::{self, labels::oracle};
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::AlwaysAccept,
            ..checked(Vec::new(), 3)
        };
        for coding in [false, true] {
            reach::reset();
            let envelope = FaultEnvelope::new(input.clone(), Plans::of(&data, 0));
            let report = if coding {
                fuzz_marshal_coding_compound::<SimplexCertificateMock>(envelope)
            } else {
                fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope)
            };
            assert_ne!(report.budget.phase(), Phase::SafetyOnly, "coding={coding}");
            assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 1, "coding={coding}");
            assert_eq!(
                reach::count(oracle::LIVENESS_SAFETY_ONLY),
                0,
                "coding={coding}"
            );
            assert_eq!(reach::count(oracle::SAFETY_MEASURED), 1, "coding={coding}");
        }
        reach::reset();
    }

    /// The inline compound entry runs the empty input and small inputs without
    /// a panic.
    #[test]
    fn small_inline_compound_inputs_run() {
        let _committee = committee::force(N4F1C3);
        for data in [&[][..], &[3, 2, 1, 1], &bytes(7, 64)] {
            let _ = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(decode(data));
        }
    }

    /// The inline compound entry on the checked input under the plans of the
    /// first pinned seed, which stack clogs, slow links and a crash: the run
    /// checks liveness, measures safety and records `marshal_inline_compound`
    /// once. The input's empty raw bytes draw no channel cut and no congestion.
    #[test]
    fn an_accepting_inline_compound_run_checks_liveness() {
        use commonware_consensus_fuzz_core::reach::labels::oracle;
        let data = bytes(PINNED[0], 64);
        let envelope = FaultEnvelope::new(checked(Vec::new(), 3), Plans::of(&data, 0));
        assert_eq!(
            envelope.axes.bits(),
            Axes::CLOG | Axes::SLOW | Axes::THIRD,
            "{}",
            envelope.axes
        );
        reach::reset();
        let report = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(envelope);
        assert_ne!(report.budget.phase(), Phase::SafetyOnly, "{report}");
        assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 1, "{report}");
        assert_eq!(reach::count(oracle::LIVENESS_SAFETY_ONLY), 0, "{report}");
        assert_eq!(reach::count(oracle::SAFETY_MEASURED), 1, "{report}");
        assert_eq!(reach::count(modes::INLINE_COMPOUND), 1, "{report}");
        reach::reset();
    }

    /// The inline compound entry under the faulty application, on the input
    /// and envelope of [`a_faulty_compound_run_checks_safety_only`]: its budget
    /// ends safety-only, the honest applications refuse to build in the views
    /// they reject, and the run measures safety, gives no checked liveness
    /// verdict and records `marshal_inline_compound` once.
    #[test]
    fn a_faulty_inline_compound_run_checks_safety_only() {
        use crate::marshal::end_to_end::REJECTED_VIEW_BUILD;
        use commonware_consensus_fuzz_core::reach::labels::oracle;
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..checked(Vec::new(), 3)
        };
        reach::reset();
        let report = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(
            FaultEnvelope::new(input, Plans::of(&data, 0)),
        );
        assert_eq!(report.budget.phase(), Phase::SafetyOnly, "{report}");
        assert!(reach::count(REJECTED_VIEW_BUILD) > 0, "{report}");
        assert_eq!(reach::count(oracle::LIVENESS_SAFETY_ONLY), 1, "{report}");
        assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 0, "{report}");
        assert_eq!(reach::count(oracle::SAFETY_MEASURED), 1, "{report}");
        assert_eq!(reach::count(modes::INLINE_COMPOUND), 1, "{report}");
        reach::reset();
    }

    /// Planted control of the Inline round check through the inline compound
    /// entry: with every round counted as one the honest applications reject,
    /// the blocks the faulty run of
    /// [`a_faulty_inline_compound_run_checks_safety_only`] finalizes below the
    /// epoch's last height fail it.
    #[test]
    #[should_panic(expected = "inline_rejected_rounds_finalize_boundaries: round")]
    fn an_inline_compound_run_finalizing_rejected_rounds_fails_the_round_check() {
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..checked(Vec::new(), 3)
        };
        let _planted = crate::marshal::end_to_end::invariants::plant::rejected_rounds();
        let _ = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(
            FaultEnvelope::new(input, Plans::of(&data, 0)),
        );
    }

    /// Planted control of RD-2 through the inline compound entry: a `Dropped`
    /// sample planted into the end-of-run check of the run of
    /// [`an_accepting_inline_compound_run_checks_liveness`] fails it, and the
    /// failed run records no `marshal_inline_compound`.
    #[test]
    fn a_dropped_broadcast_fails_rd2_on_the_inline_compound() {
        let data = bytes(PINNED[0], 64);
        reach::reset();
        let message = panic_of(|| {
            let _planted = seams::plant_ingress_fault(seams::IngressPlant::Dropped);
            let _ = fuzz_marshal_standard_inline_compound::<SimplexCertificateMock>(
                FaultEnvelope::new(checked(Vec::new(), 3), Plans::of(&data, 0)),
            );
        });
        assert!(message.starts_with("RD-2 violated"), "{message}");
        assert_eq!(reach::count(modes::INLINE_COMPOUND), 0);
        reach::reset();
    }

    /// Planted control of the rejected-delivery check through the coding
    /// compound entry: on the input of [`a_faulty_compound_run_checks_safety_only`],
    /// with the honest applications accepting every block while the check
    /// keeps the faulty application's verdict, the honest leaders build in the
    /// views the faulty application rejects, and the check fails the run on
    /// their delivered blocks.
    #[test]
    #[should_panic(expected = "delivered a block its application rejects")]
    fn a_faulty_coding_compound_run_fails_under_an_accepting_application() {
        let data = bytes(7, 64);
        let input = MarshalDisrupterInput {
            application: ApplicationChoice::Faulty,
            ..checked(Vec::new(), 3)
        };
        let _planted = seams::plant_accepting_application();
        let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(FaultEnvelope::new(
            input,
            Plans::of(&data, 0),
        ));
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
            let (envelope, crash, mut budget, settings, cut) =
                prepare(FaultEnvelope::new(input, Plans::of(&data, 0)));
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
                run_prepared(
                    envelope,
                    crash,
                    budget,
                    settings,
                    cut,
                    CongestionPlan::OFF,
                    |input| stack(input, coding),
                )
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
    #[test_group("slow")]
    #[test]
    fn a_compound_stall_after_gst_names_its_failure() {
        for coding in [false, true] {
            let data = bytes(PINNED[0], 64);
            let (_, crash, _, _, _) = prepare(FaultEnvelope::new(
                checked(data.clone(), 3),
                Plans::of(&data, 0),
            ));
            let victim = crash.expect("a crash").plan(&Partition::Connected).victim;
            seams::reset();
            seams::force_phase2_miss(vec![victim]);
            let payload = panic::catch_unwind(panic::AssertUnwindSafe(|| {
                run(
                    FaultEnvelope::new(checked(data.clone(), 3), Plans::of(&data, 0)),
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

    /// A liveness-safe plan with `axes` over `pattern`.
    fn liveness_safe(axes: u8, pattern: Pattern, salt: u8) -> HeteroPlan {
        HeteroPlan::new(HeteroMode::LivenessSafe, axes, pattern, salt)
    }

    /// Nodes 1 and 2 verify at 150% of their certification timeout three
    /// times before GST; node 3 verifies at once.
    fn slow_pair() -> VerifyDelayPlan {
        VerifyDelayPlan::slow(&[1, 2], 150, 3)
    }

    /// `input` over two-view terms, where the lookahead axis applies.
    fn two_view(input: MarshalDisrupterInput) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            term_length: TermLength::new(NZU32!(2)),
            ..input
        }
    }

    /// The handoffs `settings` give the honest nodes of a run of `input`.
    fn handoffs(settings: Settings, input: &MarshalDisrupterInput) -> Vec<Handoff<()>> {
        (BYZANTINE_IDX + 1..NUM_VALIDATORS as usize)
            .map(|node| {
                settings
                    .node(node, input.term_length, hetero::base(input))
                    .handoff
            })
            .collect()
    }

    /// Liveness-safe handoffs over distinct nodes: from `Wait` the three
    /// shifts give one honest node `Stage` and another `Vote`.
    fn vote_handoffs() -> Settings {
        Settings {
            hetero: liveness_safe(HANDOFF, Pattern::AllDistinct, 0),
            verify_delay: VerifyDelayPlan::OFF,
        }
    }

    /// Liveness-safe handoffs over half the nodes: from `Wait` two honest
    /// nodes `Stage`, from `Stage` two honest nodes `Wait`; no `Vote`.
    fn stage_handoffs() -> Settings {
        Settings {
            hetero: liveness_safe(HANDOFF, Pattern::SplitHalf, 0),
            verify_delay: VerifyDelayPlan::OFF,
        }
    }

    /// `input` whose disrupter equivocates headers onto the previous parent.
    fn header_scoped(input: MarshalDisrupterInput) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            strategy: StrategyChoice::HeaderScope {
                fault_rounds: 2,
                fault_rounds_bound: input.required_containers,
                mutation: HeaderMutation::PreviousParent,
            },
            ..input
        }
    }

    /// The auditor state and end time of the disrupter run of `input` on the
    /// stack, with `settings` armed.
    fn settled(
        settings: Settings,
        input: MarshalDisrupterInput,
        coding: bool,
    ) -> (String, Duration) {
        settings.run(|| {
            if coding {
                run_coding_disrupter::<SimplexCertificateMock>(input, false, None)
            } else {
                let (state, end, _) =
                    run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None);
                (state, end)
            }
        })
    }

    /// `input` with a crash of the first honest node the first isolating cut
    /// leaves without a quorum, after a short lead-in: a run that holds its
    /// faults to GST, then heals.
    fn crashed(input: MarshalDisrupterInput) -> Crashed<MarshalDisrupterInput> {
        Crashed {
            inner: input,
            crash: Some(Crash {
                node: 0,
                cut: 0,
                start: clog::CLOG_STEP * 5,
                isolate: Duration::from_millis(500),
                down: Duration::from_secs(1),
                ack_delay: Duration::ZERO,
            }),
        }
    }

    /// Heterogeneous settings run on both stacks without a panic, each with
    /// the liveness verdict it states: every liveness-safe axis but the
    /// handoff over distinct nodes, `Wait` and `Stage` handoffs over half the
    /// nodes from `Wait` and from `Stage`, `Stage` and `Vote` handoffs from
    /// `Wait`, an aggressive plan, and a slow pair under header-scoped
    /// equivocation.
    #[test]
    fn heterogeneous_settings_run_on_both_stacks() {
        let input = two_view(checked(bytes(5, 64), 3));
        let from_stage = MarshalDisrupterInput {
            handoff: Handoff::Stage(()),
            ..input.clone()
        };
        let plan = |hetero, verify_delay| Settings {
            hetero,
            verify_delay,
        };
        let off = VerifyDelayPlan::OFF;
        let runs = [
            (
                plan(
                    liveness_safe(
                        LOOKAHEAD | TIMERS | RETENTION | FORWARDING,
                        Pattern::AllDistinct,
                        1,
                    ),
                    off,
                ),
                input.clone(),
                Liveness::Checked,
            ),
            (stage_handoffs(), input.clone(), Liveness::Checked),
            (stage_handoffs(), from_stage, Liveness::Checked),
            (vote_handoffs(), input.clone(), Liveness::Checked),
            (
                plan(
                    HeteroPlan::new(
                        HeteroMode::Aggressive,
                        TIMERS | RETENTION,
                        Pattern::Outlier,
                        3,
                    ),
                    off,
                ),
                input.clone(),
                Liveness::SafetyOnly,
            ),
            (
                plan(HeteroPlan::DEFAULT, slow_pair()),
                header_scoped(input.clone()),
                Liveness::Checked,
            ),
        ];
        for coding in [false, true] {
            for (settings, input, verdict) in runs.clone() {
                assert_eq!(
                    liveness(&input, &settings),
                    verdict,
                    "coding={coding}: {settings}"
                );
                let _ = settled(settings, input, coding);
            }
        }
    }

    /// A slow pair under header-scoped equivocation, with liveness-safe
    /// timers, runs through a crash, GST and the heal without a panic.
    #[test]
    fn a_slow_pair_runs_through_gst() {
        let settings = Settings {
            hetero: liveness_safe(LOOKAHEAD | TIMERS, Pattern::Outlier, 4),
            verify_delay: slow_pair(),
        };
        for coding in [false, true] {
            let input = header_scoped(two_view(checked(bytes(6, 64), 3)));
            crashed(input).run(|input| settled(settings, input, coding));
        }
    }

    /// A run with heterogeneous settings and a slow pair through a crash ends
    /// in the same auditor state at the same time when it runs again.
    #[test]
    fn a_heterogeneous_run_is_reproducible() {
        let settings = Settings {
            hetero: liveness_safe(
                LOOKAHEAD | TIMERS | RETENTION | FORWARDING | HANDOFF,
                Pattern::LeaderSkew,
                7,
            ),
            verify_delay: slow_pair(),
        };
        for coding in [false, true] {
            let run = || {
                let input = header_scoped(two_view(checked(bytes(7, 64), 3)));
                crashed(input).run(|input| settled(settings, input, coding))
            };
            assert_eq!(run(), run(), "coding={coding}");
        }
    }

    /// The node the crash of [`crashed`] restarts.
    fn crash_victim() -> usize {
        crashed(checked(Vec::new(), 3))
            .crash
            .expect("a crash")
            .plan(&Partition::Connected)
            .victim
    }

    /// The input of the stall controls.
    fn stalled() -> MarshalDisrupterInput {
        checked(bytes(8, 64), 3)
    }

    /// The post-GST window of a run of [`stalled`] under `settings`.
    fn window(settings: Settings) -> Duration {
        settings
            .window_scale(TermLength::ONE, hetero::base(&stalled()))
            .scale_window(MARSHAL_LIVENESS_WINDOW)
    }

    /// Runs [`stalled`] through the crash of [`crashed`] under `settings`,
    /// with the crash victim unable to reach its target after GST: the panic
    /// message of the run, or `None` when it passes.
    fn stall(settings: Settings, coding: bool) -> Option<String> {
        seams::reset();
        seams::force_phase2_miss(vec![crash_victim()]);
        let outcome = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            crashed(stalled()).run(|input| settled(settings, input, coding))
        }));
        seams::reset();
        outcome.err().map(|payload| {
            payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default()
        })
    }

    /// The panic of a stall that fails the run by name within the window of
    /// `settings`.
    fn assert_names_its_failure(settings: Settings, coding: bool) {
        let prefix = format!("{NO_POST_GST_PROGRESS} within {:?}:", window(settings));
        let message = stall(settings, coding).expect("the victim cannot reach its target");
        assert!(message.starts_with(&prefix), "coding={coding}: {message}");
    }

    /// The checked-liveness label follows the post-GST verdict: a run whose
    /// victim misses its target records none, on both stacks.
    #[test_group("slow")]
    #[test]
    fn a_failed_post_gst_check_records_no_checked_liveness() {
        use commonware_consensus_fuzz_core::reach::{self, labels::oracle};
        for coding in [false, true] {
            let message = stall(Settings::OFF, coding).expect("the victim cannot reach its target");
            assert!(
                message.starts_with(NO_POST_GST_PROGRESS),
                "coding={coding}: {message}"
            );
            assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 0, "coding={coding}");
        }
    }

    /// Control of the stretched post-GST window: with liveness-safe timers
    /// that stretch it, a node that cannot reach its target after GST still
    /// fails the run by name, after the stretched window.
    #[test_group("slow")]
    #[test]
    fn a_stall_under_stretched_timers_names_its_failure() {
        let settings = Settings {
            hetero: liveness_safe(TIMERS, Pattern::AllDistinct, 0),
            verify_delay: slow_pair(),
        };
        assert!(window(settings) > MARSHAL_LIVENESS_WINDOW);
        for coding in [false, true] {
            assert_names_its_failure(settings, coding);
        }
    }

    /// Control of the per-node handoff switch, checked side: a plan that
    /// gives honest nodes `Stage` over the input's `Wait`, and no `Vote`,
    /// keeps the liveness verdict.
    #[test_group("slow")]
    #[test]
    fn a_stall_under_stage_handoffs_names_its_failure() {
        let settings = stage_handoffs();
        let handoffs = handoffs(settings, &stalled());
        assert!(handoffs.contains(&Handoff::Stage(())), "{handoffs:?}");
        assert!(!handoffs.contains(&Handoff::Vote(())), "{handoffs:?}");
        for coding in [false, true] {
            assert_names_its_failure(settings, coding);
        }
    }

    /// Control of the per-node handoff switch under the cyclic elector: a
    /// plan that gives an honest node `Vote` over the input's `Wait` keeps the
    /// liveness verdict.
    #[test_group("slow")]
    #[test]
    fn a_stall_under_a_vote_handoff_names_its_failure() {
        let settings = vote_handoffs();
        let handoffs = handoffs(settings, &stalled());
        assert!(handoffs.contains(&Handoff::Vote(())), "{handoffs:?}");
        for coding in [false, true] {
            assert_names_its_failure(settings, coding);
        }
    }

    /// Aggressive timers on every honest node: a plan that makes the run
    /// safety-only on both stacks.
    fn aggressive_timers() -> Settings {
        Settings {
            hetero: HeteroPlan::new(HeteroMode::Aggressive, TIMERS, Pattern::AllDistinct, 0),
            verify_delay: VerifyDelayPlan::OFF,
        }
    }

    /// Control of the safety-only switch: the same unreachable target under
    /// an aggressive plan gets no liveness verdict.
    #[test]
    fn a_stall_under_an_aggressive_plan_passes() {
        let settings = aggressive_timers();
        for coding in [false, true] {
            assert_eq!(stall(settings, coding), None, "coding={coding}");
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
        run(FaultEnvelope::new(input, Plans::of(&[], 0)), |input| {
            stack(input, coding)
        })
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

    /// The run of the checked input with [`CRASH`], the channel cut and the
    /// congestion seams force and no other fault, with the post-GST targets of
    /// `missed` out of reach. The budget holds the crash's faults as
    /// [`prepare_with`] grants them.
    fn crash_run(coding: bool, missed: Vec<usize>) -> (Report, usize) {
        let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
        let (envelope, _, mut budget, settings, cut) = prepare(envelope);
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
        let congestion = congestion_of(envelope.axes, &envelope.inner.raw_bytes, &mut budget);
        seams::reset();
        seams::force_phase2_miss(missed);
        let report = run_prepared(
            envelope,
            Some(CRASH),
            budget,
            settings,
            cut,
            congestion,
            |input| stack(input, coding),
        );
        let restarts = seams::take_trace()
            .into_iter()
            .filter(|event| matches!(event, seams::Event::Restarted(..)))
            .count();
        (report, restarts)
    }

    /// Every forced storage plan runs through the compound path of both
    /// stacks without a panic, and repeats.
    #[test]
    fn storage_io_compound_crash_runs_pass_and_repeat() {
        for coding in [false, true] {
            for plan in super::super::storage_io::seams::plans() {
                let _forced = super::super::storage_io::seams::force(plan);
                assert_eq!(
                    crash_run(coding, Vec::new()),
                    crash_run(coding, Vec::new()),
                    "coding={coding} plan={plan}"
                );
            }
        }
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
        for (mode, phase, cut_node) in [
            (ChannelCutMode::Temporary, Phase::PreGst, true),
            (ChannelCutMode::Persistent, Phase::SafetyOnly, false),
        ] {
            let plan = cut(mode, RELAY | BACKFILL, Direction::Inbound);
            let _forced = channel_cut::seams::force(plan);
            let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
            let (_, _, budget, _, admitted) = prepare(envelope);
            assert_eq!(admitted, plan);
            assert_eq!(budget.phase(), phase);
            assert_eq!(budget.faults(1).contains(&Fault::ChannelCut), cut_node);
        }
    }

    /// Regression input: the input `12 01` of the standard compound target,
    /// read as the target reads it, draws a persistent cut that contains the
    /// certificates, so the run checks safety only and ends without a panic.
    #[test]
    fn a_compound_input_with_a_persistent_certificate_cut_passes() {
        use arbitrary::{Arbitrary as _, Unstructured};
        let decoded = || {
            let input = Unstructured::new(&[0x12, 0x01]);
            crate::marshal::FramedCompoundDisrupter::arbitrary_take_rest(input)
                .expect("every input decodes")
                .into_inner()
        };
        let (_, _, budget, _, cut) = prepare(decoded());
        assert!(cut.is_persistent(), "{cut}");
        assert!(cut.channels.contains(Channel::Recovered), "{cut}");
        assert_eq!(budget.phase(), Phase::SafetyOnly);
        let _ = fuzz_marshal_standard_compound::<SimplexCertificateMock>(decoded());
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

    /// Regression input: the standard compound run of a safety-only input (a
    /// faulty application under single-view terms) whose crash cut stalls the
    /// views until GST, so it can end inside the views in which the application
    /// refuses every proposal, before any honest node decodes a broadcast
    /// block. RD-2 checks drops without an end-of-run sample.
    #[test]
    fn a_faulty_application_run_without_a_broadcast_passes_rd2() {
        let envelope = decode(&[
            0x78, 0x00, 0x83, 0x00, 0x11, 0x56, 0x75, 0x0d, 0x82, 0x84, 0xf2, 0x9b, 0x63, 0x7b,
            0xf1, 0x1e, 0x24, 0x06, 0x25, 0xcc, 0x7b, 0x1a, 0x17, 0xbf, 0xdf, 0x4a, 0xe1, 0xf8,
            0xc2, 0x00,
        ]);
        assert_eq!(envelope.inner.application, ApplicationChoice::Faulty);
        assert_eq!(envelope.inner.term_length, TermLength::ONE);
        let _ = fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope);
    }

    /// Regression input: the coding compound run of a safety-only input (a
    /// faulty application under single-view terms) that ends inside the views
    /// in which the application refuses every proposal, before any honest
    /// shard engine decodes a shard. RD-1 checks drops without an end-of-run
    /// sample.
    #[test]
    fn a_faulty_application_run_without_a_shard_passes_rd1() {
        let envelope = decode(&[
            0x94, 0x43, 0x85, 0x0f, 0x0d, 0x4c, 0x67, 0x45, 0xba, 0xd3, 0x7c, 0x9e, 0x9c, 0x9c,
            0x5b, 0xa5, 0x73, 0xed, 0xca, 0x26, 0x9b, 0xf9, 0x73, 0x9e, 0xc1, 0x48, 0xd7, 0x19,
            0x36, 0xc7,
        ]);
        assert_eq!(envelope.inner.application, ApplicationChoice::Faulty);
        assert_eq!(envelope.inner.term_length, TermLength::ONE);
        let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(envelope);
    }

    /// A coding compound input whose run checks safety only (aggressive
    /// timers) under a temporary cut of the outbound broadcast of every
    /// honest node: the run can end before a shard reaches an honest shard
    /// engine.
    const CODING_CUT: [u8; 30] = [
        0x79, 0x51, 0x04, 0x00, 0x01, 0xef, 0x80, 0xdd, 0xb4, 0x83, 0x01, 0x66, 0xad, 0xfe, 0xf3,
        0xd6, 0xe6, 0xe6, 0xb4, 0x83, 0x01, 0x66, 0x48, 0xcc, 0xf3, 0xd6, 0xdd, 0xb4, 0x83, 0x01,
    ];

    /// A longer coding compound input of the same kind as [`CODING_CUT`],
    /// whose cut also takes the certificates and the certificate backfill,
    /// under temporary congestion of every node.
    const CODING_CUT_LONG: [u8; 144] = [
        0x79, 0x51, 0x04, 0x00, 0x01, 0xef, 0x80, 0x25, 0x30, 0x3b, 0x46, 0x51, 0x5c, 0x67, 0x72,
        0x7d, 0x88, 0x93, 0x9e, 0xa9, 0x4c, 0x42, 0xb7, 0x59, 0x2e, 0xd4, 0x48, 0xcc, 0x5d, 0x34,
        0x1b, 0xb5, 0x6b, 0xe9, 0xb7, 0x76, 0xd5, 0x58, 0x7e, 0xab, 0xb8, 0x4e, 0xdb, 0xfe, 0x43,
        0xa2, 0xca, 0xe0, 0x54, 0x49, 0x10, 0x0f, 0x04, 0xe4, 0x16, 0x6f, 0xc2, 0x70, 0x47, 0xf6,
        0x71, 0x74, 0x38, 0x35, 0x04, 0x45, 0xe9, 0x4b, 0x9c, 0x7b, 0xa0, 0x4c, 0x1f, 0x90, 0xad,
        0x3e, 0x2b, 0xf5, 0xe1, 0xe2, 0xb6, 0xe7, 0xdb, 0x29, 0x3b, 0x82, 0x5f, 0x32, 0x77, 0xed,
        0x42, 0x5d, 0xcb, 0x6d, 0x9e, 0x77, 0x23, 0xa9, 0xa5, 0x70, 0x3a, 0x6a, 0xe8, 0x7a, 0xdd,
        0xb4, 0x83, 0x01, 0x66, 0x28, 0xad, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6,
        0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6,
        0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xe6, 0xf3, 0xd6,
    ];

    /// A standard compound input whose checked crash run can reach its
    /// targets before an honest node's current incarnation gets a broadcast
    /// block: the leader holds its own blocks, the crash victim restarts and
    /// the degraded victim's copies are lost, so backfill brings the blocks.
    const STANDARD_CRASH: [u8; 122] = [
        0xf8, 0xb7, 0x01, 0x08, 0x01, 0x08, 0x99, 0x56, 0x03, 0x0e, 0x19, 0x24, 0x2f, 0x3a, 0x45,
        0x50, 0x5b, 0x66, 0x71, 0x7c, 0x87, 0x92, 0x9d, 0xa8, 0xb6, 0x73, 0x45, 0x73, 0x58, 0x25,
        0x47, 0x3c, 0x4c, 0xec, 0x42, 0x9b, 0xc8, 0xd5, 0xff, 0xfe, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x9a, 0xce, 0x4c, 0x74, 0xb8, 0xf7, 0x2a, 0x28, 0xe3, 0xd6, 0x6e, 0x6f,
        0x64, 0x65, 0x53, 0x68, 0x32, 0x56, 0x2b, 0xcd, 0xf8, 0xf5, 0x56, 0x4c, 0x5f, 0x72, 0x65,
        0x71, 0x75, 0x65, 0x73, 0x74, 0x73, 0x66, 0x69, 0x6e, 0x61, 0x6c, 0x72, 0x26, 0xd3, 0xe7,
        0xf1, 0xdb, 0x9b, 0x72, 0x48, 0xbc, 0xd7, 0x36, 0xd9, 0x42, 0xaa, 0xef, 0x6b, 0x35, 0x72,
        0x26, 0xd3, 0xd9, 0x42, 0xaa, 0xef, 0x6b, 0x35, 0x72, 0x26, 0xd3, 0xef, 0x6b, 0x35, 0x72,
        0x26, 0xd3,
    ];

    /// A longer standard compound input of the same kind as
    /// [`STANDARD_CRASH`].
    const STANDARD_CRASH_LONG: [u8; 192] = [
        0xf8, 0xb7, 0x01, 0x08, 0x01, 0x08, 0x99, 0x56, 0x03, 0x0e, 0x19, 0x24, 0x2f, 0x3a, 0x45,
        0x50, 0x5b, 0x66, 0x71, 0x7c, 0x87, 0x92, 0x9d, 0xa8, 0xb6, 0x73, 0x45, 0x73, 0x58, 0x25,
        0x47, 0x3c, 0x4c, 0xec, 0x42, 0x9b, 0xc8, 0xd5, 0xff, 0xfe, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x9a, 0xce, 0x4c, 0x74, 0xb8, 0xf7, 0x2a, 0x28, 0xe3, 0xd6, 0x6e, 0x6f,
        0x64, 0x65, 0x5f, 0x76, 0x61, 0x6c, 0x69, 0x64, 0x61, 0x74, 0x6f, 0x72, 0x5f, 0x65, 0x6e,
        0x67, 0x69, 0x6e, 0x65, 0x5f, 0x72, 0x65, 0x73, 0x6f, 0x6c, 0x76, 0x65, 0x72, 0x5f, 0x72,
        0x65, 0x73, 0x6f, 0x6c, 0x76, 0x65, 0x72, 0x5f, 0x66, 0x65, 0x74, 0x63, 0x68, 0x65, 0x72,
        0x5f, 0x72, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74, 0x73, 0x66, 0x69, 0x6e, 0x61, 0x6c, 0x69,
        0x7a, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x5f, 0x6c, 0x61, 0x74, 0x65, 0x6e, 0x63, 0x79, 0x71,
        0x25, 0xff, 0x12, 0x4e, 0xb1, 0x37, 0x32, 0xbf, 0xce, 0xac, 0xde, 0x78, 0xd4, 0x64, 0x44,
        0x18, 0x53, 0x24, 0xce, 0x92, 0xb2, 0x2b, 0xd1, 0x68, 0x32, 0x56, 0x2b, 0xcd, 0xf8, 0xf5,
        0x56, 0x4c, 0x98, 0x97, 0xac, 0x38, 0xee, 0x99, 0x42, 0xe7, 0xf1, 0xdb, 0x9b, 0x72, 0x48,
        0xbc, 0xd7, 0x36, 0xd9, 0x42, 0xaa, 0xef, 0x6b, 0x35, 0x72, 0x26, 0xd3,
    ];

    /// The coding input `data` is a safety-only input (aggressive timers)
    /// under a temporary cut of the outbound broadcast of every honest node.
    fn assert_coding_cut(data: &[u8]) {
        let (_, _, _, settings, cut) = prepare(decode(data));
        assert!(
            matches!(settings.hetero.mode(), HeteroMode::Aggressive),
            "{settings:?}"
        );
        assert!(cut.is_temporary(), "{cut}");
        assert!(cut.channels.contains(Channel::BlockRelay), "{cut}");
        assert_eq!(cut.direction, Direction::Outbound, "{cut}");
        assert_eq!(cut.scope, Scope::All, "{cut}");
    }

    /// The standard input `data` is a checked crash input with a degraded
    /// victim, an always-accepting application and no channel cut.
    fn assert_standard_crash(data: &[u8]) {
        let envelope = decode(data);
        assert_eq!(envelope.inner.application, ApplicationChoice::AlwaysAccept);
        assert!(envelope.inner.degraded_network);
        let (_, crash, _, settings, cut) = prepare(envelope);
        assert!(crash.is_some());
        assert_eq!(cut, ChannelCutPlan::OFF);
        assert!(settings.hetero.is_homogeneous(), "{settings:?}");
    }

    /// The panic message of `f`, which must panic.
    fn panic_of(f: impl FnOnce() + panic::UnwindSafe) -> String {
        let payload = panic::catch_unwind(f).expect_err("the run must fail");
        payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default()
    }

    /// Regression input: the coding compound run of [`CODING_CUT`] can end
    /// before a shard reaches an honest shard engine, so RD-1 needs no
    /// decode sample at its end.
    #[test]
    fn a_safety_only_coding_run_under_an_all_node_cut_passes_rd1() {
        assert_coding_cut(&CODING_CUT);
        let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(decode(&CODING_CUT));
    }

    /// Regression input: the coding compound run of [`CODING_CUT_LONG`], as
    /// [`CODING_CUT`]'s.
    #[test]
    fn a_longer_safety_only_coding_run_under_an_all_node_cut_passes_rd1() {
        let _committee = committee::force(N4F1C3);
        assert_coding_cut(&CODING_CUT_LONG);
        let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(decode(&CODING_CUT_LONG));
    }

    /// Regression input: the standard compound run of [`STANDARD_CRASH`] can
    /// reach its targets before a judged node's current incarnation gets a
    /// broadcast block, so RD-2 needs no decode sample at its end.
    #[test]
    fn a_checked_crash_run_without_a_judged_broadcast_passes_rd2() {
        let _committee = committee::force(N4F1C3);
        assert_standard_crash(&STANDARD_CRASH);
        let _ = fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(&STANDARD_CRASH));
    }

    /// Regression input: the standard compound run of
    /// [`STANDARD_CRASH_LONG`], as [`STANDARD_CRASH`]'s.
    #[test]
    fn a_longer_checked_crash_run_without_a_judged_broadcast_passes_rd2() {
        let _committee = committee::force(N4F1C3);
        assert_standard_crash(&STANDARD_CRASH_LONG);
        let _ =
            fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(&STANDARD_CRASH_LONG));
    }

    /// Control of the drop checks: a `Dropped` sample planted at the end of
    /// the regression runs fails RD-1 on [`CODING_CUT`] and RD-2 on
    /// [`STANDARD_CRASH`], though neither needs a decode sample.
    #[test]
    fn a_dropped_message_fails_the_regression_runs() {
        let _committee = committee::force(N4F1C3);
        let message = panic_of(|| {
            let _planted = seams::plant_shard_fault(ShardPlant::Dropped, ShardSite::End);
            let _ = fuzz_marshal_coding_compound::<SimplexCertificateMock>(decode(&CODING_CUT));
        });
        assert!(message.starts_with("RD-1 violated"), "{message}");
        let message = panic_of(|| {
            let _planted = seams::plant_ingress_fault(seams::IngressPlant::Dropped);
            let _ =
                fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(&STANDARD_CRASH));
        });
        assert!(message.starts_with("RD-2 violated"), "{message}");
    }

    /// Control of the blind guard: a checked run without a fault, in which
    /// the honest nodes get blocks and shards, fails as blind once its
    /// metrics lose the decode counter, as a renamed counter would, on both
    /// stacks.
    #[test]
    fn a_checked_run_without_its_decode_counter_fails_blind() {
        let message = panic_of(|| {
            let _planted = seams::plant_shard_fault(ShardPlant::NoDecodeSample, ShardSite::End);
            let _ = cut_run(ChannelCutPlan::OFF, true);
        });
        assert!(message.starts_with("RD-1 blind"), "{message}");
        let message = panic_of(|| {
            let _planted = seams::plant_ingress_fault(seams::IngressPlant::NoDecodeSample);
            let _ = ingress::checked(|| cut_run(ChannelCutPlan::OFF, false));
        });
        assert!(message.starts_with("RD-2 blind"), "{message}");
    }

    /// Control of the blind guard under a cut: a run under a temporary cut
    /// of the broadcast into every honest node, which heals before the run
    /// ends so that the honest nodes get blocks and shards, needs a decode
    /// sample at its end: it fails as blind once its metrics lose the decode
    /// counter, on both stacks.
    #[test]
    fn a_judged_block_after_an_all_node_cut_requires_a_sample() {
        let plan = cut_of(
            ChannelCutMode::Temporary,
            RELAY,
            Direction::Inbound,
            Scope::All,
        );
        let message = panic_of(|| {
            let _planted = seams::plant_shard_fault(ShardPlant::NoDecodeSample, ShardSite::End);
            let _ = cut_run(plan, true);
        });
        assert!(message.starts_with("RD-1 blind"), "{message}");
        let message = panic_of(|| {
            let _planted = seams::plant_ingress_fault(seams::IngressPlant::NoDecodeSample);
            let _ = ingress::checked(|| cut_run(plan, false));
        });
        assert!(message.starts_with("RD-2 blind"), "{message}");
    }

    /// Control of the end sample: [`STANDARD_CRASH`] with two more heights
    /// to reach after GST, so that the honest nodes get broadcast blocks,
    /// passes RD-2 with its decode sample and fails as blind once its
    /// metrics lose the decode counter.
    #[test]
    fn a_longer_tail_of_the_crash_run_requires_and_gets_a_sample() {
        let _committee = committee::force(N4F1C3);
        seams::extend_phase2(2);
        let _ = fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(&STANDARD_CRASH));
        let message = panic_of(|| {
            let _planted = seams::plant_ingress_fault(seams::IngressPlant::NoDecodeSample);
            let _ =
                fuzz_marshal_standard_compound::<SimplexCertificateMock>(decode(&STANDARD_CRASH));
        });
        seams::reset();
        assert!(message.starts_with("RD-2 blind"), "{message}");
    }

    /// Control of the blind guard on the standard runner: a checked run under a
    /// temporary cut of the broadcast to two honest nodes, whose end-of-run RD-2
    /// check judges no node, fails as blind.
    #[test]
    fn a_checked_run_under_a_relay_cut_that_judges_no_node_fails_rd2_blind() {
        let plan = cut_of(
            ChannelCutMode::Temporary,
            RELAY,
            Direction::Inbound,
            Scope::PairHonest,
        );
        let _planted = seams::plant_ingress_fault(seams::IngressPlant::NoJudged);
        let payload = panic::catch_unwind(|| ingress::checked(|| cut_run(plan, false)))
            .expect_err("a run that judges no node is blind");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with("RD-2 blind"), "{message}");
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
    #[test_group("slow")]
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

    /// A safety-only run (an aggressive plan) with a temporary cut of the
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
            let _settings = hetero::seams::force(aggressive_timers());
            let input = checked(bytes(1, 64), 3);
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

    /// A congestion plan of `mode` over `scope` from selector 0: `bandwidth`
    /// bytes per second both ways, a backlog of two messages and no burst.
    fn congestion_plan(
        mode: CongestionMode,
        scope: CongestionScope,
        bandwidth: usize,
    ) -> CongestionPlan {
        CongestionPlan {
            mode,
            scope,
            direction: CongestionDirection::Both,
            bandwidth,
            backlog: NonZeroUsize::new(2),
            peer_select: 0,
            burst: false,
        }
    }

    /// The target entry's run of the checked input with `plan` forced and no
    /// other fault: RD-2 checked on the standard stack, RD-1 on the coding
    /// one.
    fn congestion_run(plan: CongestionPlan, coding: bool) -> Report {
        let _forced = congestion::seams::force(plan);
        let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
        seams::reset();
        if coding {
            fuzz_marshal_coding_compound::<SimplexCertificateMock>(envelope)
        } else {
            fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope)
        }
    }

    /// The run of the checked input with `plan` forced, [`CRASH`] and no
    /// other fault, RD-2 checked as in the targets: the limits start at the
    /// crash's cut.
    fn crash_congestion_run(plan: CongestionPlan, coding: bool) -> (Report, usize) {
        let _forced = congestion::seams::force(plan);
        ingress::checked(|| crash_run(coding, Vec::new()))
    }

    /// The prepared run keeps the forced plan: a temporary plan makes each
    /// honest target congested until GST, a persistent plan makes the run
    /// safety-only, and a run without an axis draws none.
    #[test]
    fn prepare_admits_the_congestion() {
        let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
        let (envelope, _, mut budget, _, _) = prepare(envelope);
        let raw_bytes = &envelope.inner.raw_bytes;
        assert_eq!(
            congestion_of(envelope.axes, raw_bytes, &mut budget),
            CongestionPlan::OFF
        );
        for (mode, phase, congested) in [
            (CongestionMode::Temporary, Phase::PreGst, true),
            (CongestionMode::Persistent, Phase::SafetyOnly, false),
        ] {
            let plan = congestion_plan(mode, CongestionScope::PairHonest, 0);
            let _forced = congestion::seams::force(plan);
            let envelope = FaultEnvelope::new(checked(bytes(1, 64), 3), Plans::of(&[], 0));
            let (envelope, _, mut budget, _, _) = prepare(envelope);
            let raw_bytes = &envelope.inner.raw_bytes;
            assert_eq!(congestion_of(envelope.axes, raw_bytes, &mut budget), plan);
            assert_eq!(budget.phase(), phase);
            for node in 0..NUM_VALIDATORS as usize {
                assert_eq!(
                    budget.faults(node).contains(&Fault::Congested),
                    congested && (node == 1 || node == 2),
                    "{plan} {node}"
                );
            }
        }
    }

    /// Runs under temporary congestion pass and repeat on both stacks: zero
    /// bandwidth on every honest node, and 64 bytes per second on one, each
    /// with a backlog of two messages, without a crash and with one. A
    /// temporary plan keeps the run checked. Zero bandwidth on every node
    /// delivers nothing before GST, so that run measures its post-GST
    /// progress after the limits lift.
    #[test]
    fn temporary_congestion_runs_pass_and_repeat() {
        use commonware_consensus_fuzz_core::reach;
        let _committee = committee::force(N4F1C3);
        let all = congestion_plan(CongestionMode::Temporary, CongestionScope::All, 0);
        let single = congestion_plan(CongestionMode::Temporary, CongestionScope::SingleHonest, 64);
        for coding in [false, true] {
            let report = congestion_run(all, coding);
            assert_eq!(report.congestion, all, "coding={coding}");
            assert!(
                reach::count(super::super::runner::POST_GST_MEASURED) > 0,
                "coding={coding}"
            );
            assert_eq!(report, congestion_run(all, coding), "coding={coding}");
            let report = congestion_run(single, coding);
            assert_eq!(report.congestion, single, "coding={coding}");
            assert_eq!(report, congestion_run(single, coding), "coding={coding}");
            let crashed = crash_congestion_run(all, coding);
            assert_eq!(crashed.0.congestion, all, "coding={coding}");
            assert_eq!(
                crashed,
                crash_congestion_run(all, coding),
                "coding={coding}"
            );
        }
    }

    /// A run under persistent congestion, zero bandwidth on every node,
    /// checks safety only and ends without a panic on both stacks, RD-1 and
    /// RD-2 checked as in the targets.
    #[test]
    fn a_persistent_congestion_run_checks_safety_only() {
        use commonware_consensus_fuzz_core::reach::{self, labels::oracle};
        let _committee = committee::force(N4F1C3);
        let plan = congestion_plan(CongestionMode::Persistent, CongestionScope::All, 0);
        for coding in [false, true] {
            let report = congestion_run(plan, coding);
            assert_eq!(report.congestion, plan, "coding={coding}");
            assert_eq!(report.budget.phase(), Phase::SafetyOnly, "coding={coding}");
            assert_eq!(reach::count(oracle::LIVENESS_CHECKED), 0, "coding={coding}");
        }
    }

    /// The checked input under one clog of node 1's receive, from the run's
    /// first progress until [`clog::MAX_CLOG_LENGTH`] after setup.
    pub(crate) fn receive_clogged<I>(mut envelope: FaultEnvelope<I>) -> FaultEnvelope<I> {
        envelope.axes = Axes::new(Axes::CLOG);
        envelope.clogs = clog::ClogPlan::new(vec![clog::Clog {
            node: 1,
            dir: clog::Dir::Receive,
            start: Duration::ZERO,
            length: clog::MAX_CLOG_LENGTH,
        }]);
        envelope
    }

    /// Runs whose congestion bursts release what the clog held unpaced and
    /// repeat on both stacks: the burst-only plan and temporary limits of
    /// 8000 bytes per second with a burst, with the channel cut and the
    /// settings forced off. The clog holds what node 1 receives while it
    /// lasts, and the honest nodes send node 1 their votes in every view, so
    /// the clog holds messages. Each run checks liveness, runs inside the
    /// burst release, which ends with the run, and skips RD-1 and RD-2.
    #[test]
    fn a_burst_run_releases_held_messages_unpaced_and_repeats() {
        let limited = CongestionPlan {
            burst: true,
            ..congestion_plan(CongestionMode::Temporary, CongestionScope::All, 8_000)
        };
        for coding in [false, true] {
            for plan in [CongestionPlan::BURST_ONLY, limited] {
                let burst_run = || {
                    let _forced = congestion::seams::force(plan);
                    let _cut = channel_cut::seams::force(ChannelCutPlan::OFF);
                    let _settings = hetero::seams::force(Settings::OFF);
                    let envelope = receive_clogged(FaultEnvelope::new(
                        checked(bytes(1, 64), 3),
                        Plans::of(&[], 0),
                    ));
                    seams::reset();
                    ingress::checked(|| {
                        run(envelope, |input| {
                            assert!(!clog::paced() && congestion::bursts());
                            stack(input, coding);
                        })
                    })
                };
                let report = burst_run();
                assert!(clog::paced() && !congestion::bursts());
                assert_eq!(report.congestion, plan, "coding={coding}");
                assert!(report.held > 0, "coding={coding}: {report}");
                assert_ne!(report.budget.phase(), Phase::SafetyOnly, "coding={coding}");
                assert_eq!(report, burst_run(), "coding={coding}");
            }
        }
    }

    /// Planted fault: the clogs' release frees nothing (`clog::stalled`), so no
    /// node reads a message after GST. The checked input runs with the channel
    /// cut and the settings forced off, under temporary zero bandwidth on every
    /// node, which delivers nothing before GST, and under the clog of node 1's
    /// receive, so every receiver is held. The same run without the fault ends
    /// without a panic; with it the progress check reports the stall.
    #[test]
    fn a_release_that_frees_nothing_fails_liveness() {
        let _committee = committee::force(N4F1C3);
        let plan = congestion_plan(CongestionMode::Temporary, CongestionScope::All, 0);
        let checked_run = || {
            let _forced = congestion::seams::force(plan);
            let _cut = channel_cut::seams::force(ChannelCutPlan::OFF);
            let _settings = hetero::seams::force(Settings::OFF);
            let envelope = receive_clogged(FaultEnvelope::new(
                checked(bytes(1, 64), 3),
                Plans::of(&[], 0),
            ));
            seams::reset();
            fuzz_marshal_standard_compound::<SimplexCertificateMock>(envelope);
        };
        checked_run();
        let payload = panic::catch_unwind(panic::AssertUnwindSafe(|| clog::stalled(checked_run)))
            .expect_err("the stalled release fails the progress check");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.starts_with(NO_POST_GST_PROGRESS), "{message}");
    }

    /// Control of the liveness switch: with node 1's post-GST target out of
    /// reach, a crash run under temporary congestion fails by name after the
    /// limits lift, and the same run under persistent congestion, which
    /// checks safety only, ends without a panic, on both stacks.
    #[test_group("slow")]
    #[test]
    fn only_persistent_congestion_excuses_a_post_gst_stall() {
        let modes = [CongestionMode::Temporary, CongestionMode::Persistent];
        for coding in [false, true] {
            for mode in modes {
                let plan = congestion_plan(mode, CongestionScope::SingleHonest, 0);
                let _forced = congestion::seams::force(plan);
                let outcome =
                    panic::catch_unwind(panic::AssertUnwindSafe(|| crash_run(coding, vec![1])));
                seams::reset();
                match (mode, outcome) {
                    (CongestionMode::Persistent, Ok((report, _))) => {
                        assert_eq!(report.congestion, plan, "coding={coding}");
                    }
                    (CongestionMode::Temporary, Err(payload)) => {
                        let message = payload
                            .downcast_ref::<String>()
                            .cloned()
                            .unwrap_or_default();
                        assert!(
                            message.starts_with(NO_POST_GST_PROGRESS),
                            "coding={coding}: {message}"
                        );
                    }
                    (mode, Ok(_)) => panic!("coding={coding}: {mode:?} run passed"),
                    (mode, Err(_)) => panic!("coding={coding}: {mode:?} run failed"),
                }
            }
        }
    }

    /// A crash run under temporary congestion whose clear the run skips
    /// stops at the heal barrier with the budget's named panic.
    #[test]
    fn unhealed_congestion_stops_the_run_at_the_barrier() {
        let plan = congestion_plan(CongestionMode::Temporary, CongestionScope::SingleHonest, 0);
        let target = plan.targets(NUM_VALIDATORS as usize, 1)[0];
        let prefix =
            format!("fault budget: validator {target} still congested at the heal barrier");
        for coding in [false, true] {
            let _unhealed = congestion::seams::leave_unhealed(plan);
            let payload =
                panic::catch_unwind(panic::AssertUnwindSafe(|| crash_run(coding, Vec::new())))
                    .expect_err("the barrier panics");
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(message.starts_with(&prefix), "coding={coding}: {message}");
            assert!(!fault_budget::armed());
        }
    }

    /// Heterogeneous settings and a channel cut compose on both stacks, RD-2
    /// checked as in the targets: each run carries both plans and checks
    /// safety only when either does. Liveness-safe settings with a slow pair
    /// under a temporary cut of node 1's broadcast and backfill, `Stage`
    /// handoffs under a persistent cut of the same channels, and an
    /// aggressive plan under a temporary cut of the broadcast of every node.
    #[test]
    fn heterogeneous_settings_and_a_channel_cut_run_on_both_stacks() {
        let slow = Settings {
            hetero: liveness_safe(
                LOOKAHEAD | TIMERS | RETENTION | FORWARDING,
                Pattern::AllDistinct,
                1,
            ),
            verify_delay: slow_pair(),
        };
        let runs = [
            (
                slow,
                cut(
                    ChannelCutMode::Temporary,
                    RELAY | BACKFILL,
                    Direction::Inbound,
                ),
                false,
            ),
            (
                stage_handoffs(),
                cut(
                    ChannelCutMode::Persistent,
                    RELAY | BACKFILL,
                    Direction::Inbound,
                ),
                true,
            ),
            (
                aggressive_timers(),
                cut_of(
                    ChannelCutMode::Temporary,
                    RELAY,
                    Direction::Inbound,
                    Scope::All,
                ),
                true,
            ),
        ];
        for coding in [false, true] {
            for (settings, plan, safety_only) in runs {
                let _settings = hetero::seams::force(settings);
                let input = two_view(checked(bytes(1, 64), 3));
                let report = ingress::checked(|| cut_run_of(input, plan, coding));
                assert_eq!(report.channel_cut, plan, "coding={coding}: {report}");
                assert_eq!(
                    (report.hetero, report.verify_delay),
                    (settings.hetero, settings.verify_delay),
                    "coding={coding}: {report}"
                );
                assert_eq!(
                    report.budget.phase() == Phase::SafetyOnly,
                    safety_only,
                    "coding={coding}: {report}"
                );
            }
        }
    }

    /// Control of the composed liveness switch: with node 1's post-GST target
    /// out of reach, a crash run fails by name when both the settings and the
    /// cut check progress (`Stage` handoffs under a temporary cut), and ends
    /// without a panic when either checks safety only (`Stage` handoffs under
    /// a persistent cut, an aggressive plan under a temporary cut), on both
    /// stacks.
    #[test_group("slow")]
    #[test]
    fn a_stall_under_settings_and_a_cut_fails_only_when_both_check_progress() {
        let temporary = cut(
            ChannelCutMode::Temporary,
            RELAY | BACKFILL,
            Direction::Inbound,
        );
        let persistent = cut(
            ChannelCutMode::Persistent,
            RELAY | BACKFILL,
            Direction::Inbound,
        );
        for coding in [false, true] {
            for (settings, plan, fails) in [
                (stage_handoffs(), temporary, true),
                (stage_handoffs(), persistent, false),
                (aggressive_timers(), temporary, false),
            ] {
                let _settings = hetero::seams::force(settings);
                let _forced = channel_cut::seams::force(plan);
                let outcome =
                    panic::catch_unwind(panic::AssertUnwindSafe(|| crash_run(coding, vec![1])));
                seams::reset();
                let message = outcome.err().map(|payload| {
                    payload
                        .downcast_ref::<String>()
                        .cloned()
                        .unwrap_or_default()
                });
                match message {
                    Some(message) => assert!(
                        fails && message.starts_with(NO_POST_GST_PROGRESS),
                        "coding={coding}: {settings} {plan}: {message}"
                    ),
                    None => assert!(!fails, "coding={coding}: {settings} {plan} passed"),
                }
            }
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
