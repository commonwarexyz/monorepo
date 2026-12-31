//! Congestion of the Marshal compound and multi-epoch targets: bandwidth and
//! backlog limits of the simulated network and unpaced unclog bursts
//! (`core/src/congestion.rs`), drawn from the input's fault envelope.
//!
//! A run draws one [`CongestionPlan`] ([`plan_of`]) from two bytes of a
//! stream over the raw bytes of its disrupter input, each XOR
//! [`MARSHAL_CONGESTION_TAG`], read as [`CongestionExt`] reads its two wire
//! bytes: half the draws are off, one in eight bursts only, one in four is
//! temporary and one in eight persistent. An input whose fault envelope has
//! no axis, the empty input included, draws none. The input's own bytes and
//! their decoding do not change.
//!
//! The compound runner asks the run's fault budget for the plan after every
//! other fault ([`admit`]): a persistent plan makes the run safety-only, a
//! temporary one makes each honest target [`Fault::Congested`] until GST. It
//! then runs the target with the plan armed on its thread ([`arm`]), as it
//! arms the channel cut. The runner puts the plan's limits on the network at
//! the fault onset ([`apply_armed`]): at setup, once the baseline links are
//! in place, or at the crash's cut in a crash run, which has a connected
//! lead-in. A temporary plan's limits end when phase 1 ends
//! ([`clear_temporary`]), before the channel cut heals, before the network
//! heal and the clog release, and before the runner reads its post-GST
//! baselines: lifting the last bandwidth limit of a node finishes every
//! transfer it held at once, so what the limits held arrives within its
//! link's latency. A persistent plan holds for the whole run.

use super::committee;
use commonware_consensus_fuzz_core::{
    FAULT_PHASE, FUZZ_LOG_ENV,
    congestion::{self, CongestionExt, CongestionPlan},
    fault_budget::{Decision, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::Axes,
};
use commonware_p2p::simulated::Oracle;
use commonware_runtime::deterministic;
use commonware_utils::{Array, FuzzRng};
use rand::RngExt as _;
use std::cell::Cell;

/// Mixed into the disrupter input's raw bytes for the congestion plan.
pub const MARSHAL_CONGESTION_TAG: u8 = 0x4f;

thread_local! {
    static ARMED: Cell<CongestionPlan> = const { Cell::new(CongestionPlan::OFF) };
}

/// The plan of a run of `axes` over a disrupter input of `raw_bytes`: off
/// without an axis or without bytes, else the plan two bytes of a stream over
/// `raw_bytes`, each XOR [`MARSHAL_CONGESTION_TAG`], select
/// ([`CongestionExt::resolve`]).
pub(crate) fn plan_of(axes: Axes, raw_bytes: &[u8]) -> CongestionPlan {
    #[cfg(test)]
    if let Some(plan) = seams::FORCED.get() {
        return plan;
    }
    if axes.bits() == 0 || raw_bytes.is_empty() {
        return CongestionPlan::OFF;
    }
    let stream = raw_bytes
        .iter()
        .map(|byte| byte ^ MARSHAL_CONGESTION_TAG)
        .collect();
    let mut rng = FuzzRng::new(stream);
    let raw = [rng.random::<u8>(), rng.random::<u8>()];
    CongestionExt { raw }.resolve()
}

/// Asks `budget`, of a run of `n` validators whose first `faults` are
/// Byzantine, for the faults of `plan`, and returns the plan the run applies.
/// An off or burst-only plan limits nothing and asks for nothing. A
/// persistent plan moves the run to [`Phase::SafetyOnly`], unless it is there
/// already. A temporary plan makes each of its honest targets
/// ([`CongestionPlan::targets`]) [`Fault::Congested`] until [`FAULT_PHASE`];
/// if the budget refuses one, the run gets no limits and keeps no such fault,
/// and keeps the plan's burst ([`CongestionPlan::BURST_ONLY`]) when it has
/// one.
pub(crate) fn admit(
    plan: CongestionPlan,
    budget: &mut FaultBudget,
    n: usize,
    faults: usize,
) -> CongestionPlan {
    if plan.is_persistent() {
        if budget.phase() != Phase::SafetyOnly {
            budget.enter(Phase::SafetyOnly);
        }
        return plan;
    }
    if !plan.is_temporary() {
        return plan;
    }
    let targets: Vec<usize> = plan
        .targets(n, faults)
        .into_iter()
        .filter(|node| *node >= faults)
        .collect();
    let until_gst = Lifetime::Temporary {
        heal_by: FAULT_PHASE,
    };
    let refused = targets
        .iter()
        .filter(|node| budget.request(**node, Fault::Congested, until_gst) != Decision::Granted)
        .count();
    if refused == 0 {
        return plan;
    }
    for node in targets {
        budget.healed(node, Fault::Congested);
    }
    if plan.unclog_burst() {
        CongestionPlan::BURST_ONLY
    } else {
        CongestionPlan::OFF
    }
}

/// [`admit`] for a Marshal run of the armed committee ([`committee::armed`]),
/// whose first validators are Byzantine.
pub(crate) fn admit_marshal(plan: CongestionPlan, budget: &mut FaultBudget) -> CongestionPlan {
    let committee = committee::armed();
    admit(
        plan,
        budget,
        committee.n as usize,
        committee.faults as usize,
    )
}

/// Arms `plan` on this thread for the life of the guard: every run inside it
/// puts the plan's limits on its network ([`apply_armed`]).
pub(crate) fn arm(plan: CongestionPlan) -> Armed {
    if !plan.is_mild() && std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal congestion: {plan}");
    }
    let previous = ARMED.replace(plan);
    Armed { previous }
}

/// The guard of [`arm`]: on drop, it restores the plan armed before it. It
/// prints the plan when the run unwinds from a panic, unless the fuzz log
/// printed it when the plan was armed.
#[must_use = "the plan is disarmed when the guard drops"]
pub(crate) struct Armed {
    previous: CongestionPlan,
}

impl Drop for Armed {
    fn drop(&mut self) {
        let plan = ARMED.replace(self.previous);
        if !plan.is_mild() && std::thread::panicking() && std::env::var_os(FUZZ_LOG_ENV).is_none() {
            eprintln!("marshal congestion: {plan}");
        }
    }
}

/// The plan armed on this thread; [`CongestionPlan::OFF`] outside [`arm`].
pub(crate) fn armed() -> CongestionPlan {
    ARMED.get()
}

/// Whether the armed limits hold for the whole run, so the run checks safety
/// only.
pub(crate) fn is_persistent() -> bool {
    armed().is_persistent()
}

/// Whether the armed plan releases clogs and drains receivers unpaced
/// ([`CongestionPlan::unclog_burst`]). One such release can hand a broadcast
/// or shard engine's bounded codec mailbox a clog's whole backlog at once, so
/// RD-1 and RD-2 lose their precondition and the run checks neither.
pub(crate) fn bursts() -> bool {
    armed().unclog_burst()
}

/// Puts the limits of the armed plan on the network of `participants`, the
/// validators of the armed committee ([`congestion::apply`]). Without limits
/// it does nothing.
pub(crate) async fn apply_armed<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
) {
    congestion::apply(oracle, participants, &armed(), committee::armed()).await;
}

/// Lifts the limits of an armed temporary plan from the network of
/// `participants` and records in the armed fault budget that no validator is
/// congested any longer ([`congestion::clear`]); a persistent plan stays.
pub(crate) async fn clear_temporary<K: Array>(
    oracle: &Oracle<K, deterministic::Context>,
    participants: &[K],
) {
    if !armed().is_temporary() {
        return;
    }
    #[cfg(test)]
    if seams::UNHEALED.get() {
        return;
    }
    congestion::clear(oracle, participants).await;
}

/// Test seams: a forced plan and a skipped clear.
#[cfg(test)]
pub(crate) mod seams {
    use super::*;

    thread_local! {
        pub(super) static FORCED: Cell<Option<CongestionPlan>> = const { Cell::new(None) };
        pub(super) static UNHEALED: Cell<bool> = const { Cell::new(false) };
    }

    /// The guard of [`force`] and [`leave_unhealed`]: on drop, it lifts both.
    #[must_use = "the seam resets when the guard drops"]
    pub(crate) struct Seam;

    impl Drop for Seam {
        fn drop(&mut self) {
            FORCED.set(None);
            UNHEALED.set(false);
        }
    }

    /// Makes every run draw `plan` for the life of the guard, also without an
    /// axis.
    pub(crate) fn force(plan: CongestionPlan) -> Seam {
        FORCED.set(Some(plan));
        Seam
    }

    /// Makes every run draw `plan` and skip the clear of a temporary plan
    /// ([`clear_temporary`]) for the life of the guard.
    pub(crate) fn leave_unhealed(plan: CongestionPlan) -> Seam {
        UNHEALED.set(true);
        force(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::simplex::marshal::mocks::harness::NUM_VALIDATORS;
    use commonware_consensus_fuzz_core::{
        N4F1C3, N7F2C5,
        block_relay::PER_REQUEST_TAG,
        channel_cut::CHANNEL_CUT_TAG,
        congestion::{CONGESTION_TAG, CongestionMode, Direction, Scope},
        disrupter, fault_envelope,
        gray_failure::GRAY_TAG,
        hetero::HETERO_TAG,
        knobs::KNOBS_TAG,
        rollback::ROLLBACK_TAG,
        single_node_tear::TEAR_TAG,
        sizes::SIZES_TAG,
        slow,
        storage_io::STORAGE_IO_TAG,
    };
    use std::{collections::BTreeSet, num::NonZeroUsize};

    /// The Byzantine participants of an `N4F1C3` run: the first one.
    const FAULTS: usize = N4F1C3.faults as usize;

    fn budget() -> FaultBudget {
        FaultBudget::new(NUM_VALIDATORS as usize, FAULTS).with_barrier(FAULT_PHASE)
    }

    /// A plan of `mode` over `scope` from selector 0, at zero bandwidth with
    /// a backlog of two.
    fn plan(mode: CongestionMode, scope: Scope, burst: bool) -> CongestionPlan {
        CongestionPlan {
            mode,
            scope,
            direction: Direction::Both,
            bandwidth: 0,
            backlog: NonZeroUsize::new(2),
            peer_select: 0,
            burst,
        }
    }

    /// The tag differs from every other stream a Marshal run draws: the core
    /// plans and extensions, the envelope's axes and their wrappers' streams,
    /// the Marshal plans and tapes (0x41 to 0x4e), the crash plan (0xc5), the
    /// stale disrupters of the multi-epoch target (0x3d) and the untagged
    /// bytes (0x00).
    #[test]
    fn the_tag_is_disjoint_from_every_other_stream() {
        let marshal: Vec<u8> = (0x41..=0x4e).collect();
        let core = [
            0x00,
            0xc5,
            0x3d,
            CHANNEL_CUT_TAG,
            CONGESTION_TAG,
            HETERO_TAG,
            KNOBS_TAG,
            STORAGE_IO_TAG,
            PER_REQUEST_TAG,
            SIZES_TAG,
            GRAY_TAG,
            ROLLBACK_TAG,
            TEAR_TAG,
            disrupter::PLAN_TAG,
            slow::PLAN_TAG,
            commonware_consensus_fuzz_core::clog::PLAN_TAG,
            commonware_consensus_fuzz_core::simplex::STALL_TAG,
            fault_envelope::AXES_TAG,
            fault_envelope::CLOG_TAG,
            fault_envelope::SLOW_TAG,
            fault_envelope::CUT_TAG,
            fault_envelope::CRASH_TAG,
            fault_envelope::CLOG_TAG ^ commonware_consensus_fuzz_core::clog::PLAN_TAG,
            fault_envelope::SLOW_TAG ^ slow::PLAN_TAG,
            fault_envelope::CRASH_TAG ^ 0xc5,
        ];
        let others: Vec<u8> = marshal.into_iter().chain(core).collect();
        assert!(!others.contains(&MARSHAL_CONGESTION_TAG));
        let distinct: BTreeSet<u8> = core.iter().copied().collect();
        assert_eq!(distinct.len(), core.len());
    }

    /// A run without an axis draws no plan, whatever its bytes, and the empty
    /// bytes draw none on any axes; a run with an axis draws the plan of the
    /// first two bytes of a stream over its bytes XOR the tag.
    #[test]
    fn a_run_without_an_axis_or_bytes_draws_no_plan() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(plan_of(Axes::new(0), &bytes), CongestionPlan::OFF);
        assert_eq!(plan_of(Axes::default(), &bytes), CongestionPlan::OFF);
        for axes in 0..=7 {
            assert_eq!(plan_of(Axes::new(axes), &[]), CongestionPlan::OFF);
        }
        for axes in 1..=7 {
            for first in 0..=u8::MAX {
                let raw = [first, first.wrapping_mul(37)];
                let mut rng = FuzzRng::new(raw.map(|byte| byte ^ MARSHAL_CONGESTION_TAG).to_vec());
                let ext = CongestionExt {
                    raw: [rng.random::<u8>(), rng.random::<u8>()],
                };
                assert_eq!(plan_of(Axes::new(axes), &raw), ext.resolve());
            }
        }
    }

    /// Distinct inputs with an axis reach every mode, and bursts with and
    /// without limits.
    #[test]
    fn the_draws_reach_every_mode() {
        let mut seen = BTreeSet::new();
        for first in 0..=u8::MAX {
            let plan = plan_of(Axes::new(1), &[first, 0x5a, first ^ 0xa5]);
            seen.insert(format!("{:?}", plan.mode));
            if plan.has_bandwidth_fault() && plan.unclog_burst() {
                seen.insert("limits_and_burst".to_string());
            }
            if plan.has_bandwidth_fault() && !plan.unclog_burst() {
                seen.insert("limits_without_burst".to_string());
            }
        }
        let expected: BTreeSet<String> = [
            "Off",
            "BurstOnly",
            "Temporary",
            "Persistent",
            "limits_and_burst",
            "limits_without_burst",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(seen, expected);
    }

    /// An off or a burst-only plan asks for nothing and leaves the phase; a
    /// persistent plan moves the budget to safety-only, also when it is there
    /// already, and asks for no fault.
    #[test]
    fn only_a_persistent_plan_makes_the_run_safety_only() {
        for plan in [CongestionPlan::OFF, CongestionPlan::BURST_ONLY] {
            let mut budget = budget();
            assert_eq!(admit_marshal(plan, &mut budget), plan);
            assert_eq!((budget.granted(), budget.phase()), (0, Phase::PreGst));
        }
        let persistent = plan(CongestionMode::Persistent, Scope::All, false);
        for safety_only in [false, true] {
            let mut budget = budget();
            if safety_only {
                budget.enter(Phase::SafetyOnly);
            }
            assert_eq!(admit_marshal(persistent, &mut budget), persistent);
            assert_eq!(budget.phase(), Phase::SafetyOnly);
            assert_eq!(budget.granted(), 0);
        }
    }

    /// A temporary plan makes each honest target congested until GST and
    /// leaves the Byzantine node out, the all and majority scopes included;
    /// the clear of every node heals the faults before the barrier.
    #[test]
    fn a_temporary_plan_asks_for_its_honest_targets() {
        for (scope, targets) in [
            (Scope::SingleHonest, vec![1]),
            (Scope::PairHonest, vec![1, 2]),
            (Scope::Majority, vec![1, 2, 3]),
            (Scope::All, vec![1, 2, 3]),
        ] {
            let temporary = plan(CongestionMode::Temporary, scope, false);
            let mut budget = budget();
            assert_eq!(admit_marshal(temporary, &mut budget), temporary);
            assert_eq!(budget.phase(), Phase::PreGst);
            for node in 0..4 {
                assert_eq!(
                    budget.faults(node).contains(&Fault::Congested),
                    targets.contains(&node),
                    "{temporary} {node}"
                );
            }
            for node in 0..4 {
                budget.healed(node, Fault::Congested);
            }
            budget.enter(Phase::HealBarrier);
            budget.enter(Phase::MeasuredProgress);
        }
    }

    /// Under the armed `N7F2C5` committee a temporary plan asks for its
    /// honest targets only: neither of the two Byzantine validators.
    #[test]
    fn a_temporary_plan_of_n7f2c5_leaves_both_byzantine_nodes_out() {
        let _committee = committee::arm_configuration(N7F2C5);
        for (scope, targets) in [
            (Scope::SingleHonest, vec![2]),
            (Scope::PairHonest, vec![2, 3]),
            (Scope::Majority, vec![2, 3, 4, 5, 6]),
            (Scope::All, vec![2, 3, 4, 5, 6]),
        ] {
            let temporary = plan(CongestionMode::Temporary, scope, false);
            let mut budget = FaultBudget::new(7, 2).with_barrier(FAULT_PHASE);
            assert_eq!(admit_marshal(temporary, &mut budget), temporary);
            for node in 0..7 {
                assert_eq!(
                    budget.faults(node).contains(&Fault::Congested),
                    targets.contains(&node),
                    "{temporary} {node}"
                );
            }
        }
    }

    /// A temporary plan the budget refuses leaves the run without limits and
    /// without a congested fault: off, or burst-only when it bursts.
    #[test]
    fn a_refused_plan_keeps_only_its_burst() {
        for (burst, expected) in [
            (false, CongestionPlan::OFF),
            (true, CongestionPlan::BURST_ONLY),
        ] {
            let temporary = plan(CongestionMode::Temporary, Scope::All, burst);
            let mut early = FaultBudget::new(4, FAULTS).with_barrier(FAULT_PHASE / 2);
            assert_eq!(admit_marshal(temporary, &mut early), expected);
            for node in 0..4 {
                assert!(!early.faults(node).contains(&Fault::Congested));
            }
        }
    }

    /// Only a persistent plan holds for the whole run; the armed plan is off
    /// outside a guard, and a guard restores the plan before it.
    #[test]
    fn only_a_persistent_plan_holds_for_the_run() {
        assert_eq!(armed(), CongestionPlan::OFF);
        assert!(!is_persistent());
        for (plan, persistent) in [
            (CongestionPlan::OFF, false),
            (CongestionPlan::BURST_ONLY, false),
            (plan(CongestionMode::Temporary, Scope::All, true), false),
            (
                plan(CongestionMode::Persistent, Scope::SingleHonest, false),
                true,
            ),
        ] {
            let _armed = arm(plan);
            assert_eq!(armed(), plan);
            assert_eq!(is_persistent(), persistent, "{plan}");
            {
                let _inner = arm(CongestionPlan::OFF);
                assert!(!is_persistent());
            }
            assert_eq!(armed(), plan);
        }
        assert_eq!(armed(), CongestionPlan::OFF);
    }

    /// Only a plan that bursts releases unpaced, so only its run skips RD-1
    /// and RD-2: the burst-only plan and temporary or persistent limits with
    /// a burst, not the off plan or limits alone.
    #[test]
    fn only_a_plan_that_bursts_skips_rd1_and_rd2() {
        assert!(!bursts());
        for (plan, skips) in [
            (CongestionPlan::OFF, false),
            (CongestionPlan::BURST_ONLY, true),
            (plan(CongestionMode::Temporary, Scope::All, false), false),
            (plan(CongestionMode::Temporary, Scope::All, true), true),
            (plan(CongestionMode::Persistent, Scope::All, false), false),
            (
                plan(CongestionMode::Persistent, Scope::PairHonest, true),
                true,
            ),
        ] {
            let _armed = arm(plan);
            assert_eq!(bursts(), skips, "{plan}");
        }
        assert!(!bursts());
    }
}
