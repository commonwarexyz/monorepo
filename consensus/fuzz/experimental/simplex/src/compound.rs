//! Compound Standard runs (`exp_simplex_cert_mock_compound`): clogs, slow links
//! and a cut stacked on one run, coordinated by the fault budget.
//!
//! The input is a [`FaultEnvelope`] around the Standard [`FuzzInput`]. Its
//! third axis is a cut: a connected input gets a static cut drawn from the
//! envelope's cut stream, among the 14 non-trivial cuts of four nodes, so the
//! run gets a GST; an input with its own cut keeps it. Degraded links come
//! from the inner input, as in a Standard run.
//!
//! Before the run `prepare` builds the run's [`FaultBudget`] of four
//! validators and one tolerated fault:
//! - a run that checks only safety (see `should_bound_standard_liveness`)
//!   enters [`Phase::SafetyOnly`] first, so nothing is refused;
//! - otherwise the barrier is the run's GST, or [`CLOG_WINDOW`] for a connected
//!   run, whose last clog ends by then and whose progress wait starts after
//!   `clog::settle`;
//! - the clogs of a run with a GST are fitted into the time before it
//!   ([`FaultEnvelope::fit_clogs`]): GST comes 1 to 5 s after setup, and the
//!   heal would release clogs drawn over 30 s before most of them start;
//! - the Byzantine nodes are persistent faults; with a GST, a cut makes every
//!   node [`Fault::Partitioned`] and degraded links make the last node
//!   [`Fault::Slowed`] until GST; the clogs and slow links go through
//!   [`FaultEnvelope::admit`], the clogs until their end or GST, the slow links
//!   until GST (the time `gst_after` draws, also in a connected run).
//!
//! The Standard runner then heals at GST (or settles the clogs of a connected
//! run) and opens the budget's measured window ([`open_window`]), which panics
//! if a temporary fault is still recorded. Progress is measured from that
//! heal: each reporter must finalize a view above the highest any had
//! finalized by then (a connected run: and at least the required one).
//!
//! [`open_window`]: commonware_consensus_fuzz_core::progress::open_window

use crate::{
    CodeCoverage, FuzzInput, Standard, fuzz as standard, gst_after, gst_of,
    should_bound_standard_liveness,
};
use commonware_consensus_fuzz_core::{
    N4F1C3,
    clog::{self, CLOG_WINDOW},
    default_link,
    fault_budget::{self, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::{Axes, CUT_TAG, FaultEnvelope, Heal, grant},
    simplex::Simplex,
    slow,
    utils::{Partition, SetPartition},
};
use commonware_utils::{Faults as _, FuzzRng, N3f1};
use rand::RngExt as _;
use std::fmt;

/// What one compound run did, read at its end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The axes of the run.
    pub axes: Axes,
    /// Whether the run held a cut before its GST.
    pub cut: bool,
    /// The messages the clogs held.
    pub held: usize,
    /// The links the slow plan changed before GST: the slower class links and
    /// every link a spell installed. With degraded links the degraded pairs
    /// count too, as their links differ from the default.
    pub slowed: usize,
    /// The validators the budget recorded as faulty before GST.
    pub faulty_before_gst: usize,
    /// The budget at the end of the run.
    pub budget: FaultBudget,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "axes={} cut={} held={} slowed={} faulty_before_gst={} {}",
            self.axes, self.cut, self.held, self.slowed, self.faulty_before_gst, self.budget
        )
    }
}

/// The entry of `exp_simplex_cert_mock_compound`: the Standard run of
/// `envelope`'s input with its stacked faults (see the module documentation).
pub fn fuzz<P: Simplex>(envelope: FaultEnvelope<FuzzInput>) -> Report {
    run(envelope, standard::<P, Standard, CodeCoverage>)
}

/// [`fuzz`] with the run `f` of the prepared input.
pub(crate) fn run(envelope: FaultEnvelope<FuzzInput>, f: impl FnOnce(FuzzInput)) -> Report {
    let (envelope, budget) = prepare(envelope);
    run_prepared(envelope, budget, f)
}

/// The run of [`run`] after [`prepare`].
fn run_prepared(
    envelope: FaultEnvelope<FuzzInput>,
    budget: FaultBudget,
    f: impl FnOnce(FuzzInput),
) -> Report {
    let axes = envelope.axes;
    let cut = !envelope.inner.partition.is_connected();
    let faulty_before_gst = budget.faulty();
    let (held, slowed, budget) = envelope.run(budget, |input| {
        f(input);
        let base = default_link();
        let slowed = slow::log()
            .iter()
            .filter(|call| {
                call.spell.is_some()
                    || (!call.after_gst
                        && (call.latency, call.jitter) != (base.latency, base.jitter))
            })
            .count();
        let budget = fault_budget::peek().expect("the budget is armed");
        (clog::held_this_run(), slowed, budget)
    });
    Report {
        axes,
        cut,
        held,
        slowed,
        faulty_before_gst,
        budget,
    }
}

/// The input with its cut axis applied, and the run's budget with every
/// planned fault asked for; the envelope keeps what the budget grants.
pub(crate) fn prepare(
    mut envelope: FaultEnvelope<FuzzInput>,
) -> (FaultEnvelope<FuzzInput>, FaultBudget) {
    if let Some(stream) = envelope.third(CUT_TAG)
        && envelope.inner.partition.is_connected()
    {
        let cut = FuzzRng::new(stream).random_range(1..SetPartition::N4.len());
        envelope.inner.partition = Partition::Static(SetPartition::n4(cut));
    }
    let input = &envelope.inner;
    let n = input.configuration.n as usize;
    let gst = gst_of(input, false);
    let slow_by = gst_after(&input.raw_bytes);
    let temporary = |heal_by| Lifetime::Temporary { heal_by };

    let mut budget =
        FaultBudget::new(n, N3f1::max_faults(n) as usize).with_barrier(gst.unwrap_or(CLOG_WINDOW));
    if !should_bound_standard_liveness(input) {
        budget.enter(Phase::SafetyOnly);
    }
    for node in 0..input.configuration.faults as usize {
        grant(&mut budget, node, Fault::Byzantine, Lifetime::Persistent);
    }
    if let Some(gst) = gst
        && !input.partition.is_connected()
    {
        for node in 0..n {
            grant(&mut budget, node, Fault::Partitioned, temporary(gst));
        }
    }
    if input.partition.is_connected() && input.configuration == N4F1C3 && input.degraded_network {
        grant(
            &mut budget,
            n - 1,
            Fault::Slowed,
            temporary(gst.unwrap_or(slow_by)),
        );
    }
    if let Some(gst) = gst {
        envelope.fit_clogs(gst);
    }
    envelope.admit(
        &mut budget,
        n,
        Heal {
            clogs_by: gst,
            slow_by,
        },
    );
    (envelope, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NO_PROGRESS, NO_PROGRESS_AFTER_GST, SimplexCertificateMock, run_standard_once,
        tests::panic_without_progress_after_gst,
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_utils::TestRng;
    use rand::Rng as _;
    use std::{collections::BTreeMap, panic};

    /// The Standard run of `input`, as the target runs it without its panic
    /// hooks and prints.
    fn standard_run(input: FuzzInput) {
        let _ = run_standard_once::<SimplexCertificateMock>(input, false, false, false, None, None);
    }

    fn decode(data: &[u8]) -> FaultEnvelope<FuzzInput> {
        FaultEnvelope::arbitrary_take_rest(Unstructured::new(data)).expect("decodes")
    }

    fn bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut data = vec![0u8; len];
        TestRng::new(seed).fill_bytes(&mut data);
        data
    }

    /// Three decoded inputs that stack all three axes and check progress: two
    /// adaptive cuts, and a connected input the cut axis cuts. Many connected
    /// inputs the cut axis cuts hold nothing: they finalize nothing before
    /// GST, so their clogs start at the onset gate's fallback, behind the cut.
    /// The third input's clogs still hold.
    fn pinned() -> [Vec<u8>; 3] {
        [bytes(23, 64), bytes(30, 64), bytes(102, 64)]
    }

    #[test]
    fn the_empty_input_runs_the_fault_free_baseline() {
        let envelope = decode(&[]);
        assert_eq!(envelope.axes, Axes::default());
        assert!(envelope.clogs.is_empty() && envelope.slow.is_empty());
        let report = run(envelope, standard_run);
        assert_eq!((report.held, report.slowed, report.cut), (0, 0, false));
        assert_eq!(report.budget.phase(), Phase::MeasuredProgress);
    }

    /// Each pinned input arms all three axes, and each fires: the clogs hold
    /// messages, the slow plan changes links, a cut is held until GST. More
    /// than `f` validators are faulty before GST, and the measured window opens
    /// with only the Byzantine node faulty.
    #[test]
    fn every_stacked_axis_fires_on_the_pinned_inputs() {
        for data in pinned() {
            let report = run(decode(&data), standard_run);
            assert_eq!(
                report.axes,
                Axes::new(Axes::CLOG | Axes::SLOW | Axes::THIRD)
            );
            assert!(
                report.cut && report.held > 0 && report.slowed > 0,
                "{report}"
            );
            assert!(report.faulty_before_gst > 1, "{report}");
            assert_eq!(report.budget.phase(), Phase::MeasuredProgress, "{report}");
            assert_eq!(report.budget.faulty(), 1, "{report}");
            assert_eq!(report.budget.refused(), 0, "{report}");
        }
    }

    /// The cut axis cuts a connected input, with a cut drawn from its stream,
    /// and keeps an input's own cut.
    #[test]
    fn the_cut_axis_cuts_a_connected_input_only() {
        let connected = decode(&bytes(31, 64));
        assert!(connected.inner.partition.is_connected() && connected.axes.third());
        let (cut, _) = prepare(connected);
        assert!(
            matches!(cut.inner.partition, Partition::Static(_)),
            "{:?}",
            cut.inner.partition
        );

        let own = decode(&bytes(23, 64));
        let partition = own.inner.partition.clone();
        assert!(!partition.is_connected());
        assert_eq!(prepare(own).0.inner.partition, partition);
    }

    #[test]
    fn fixed_inputs_measure_as_pinned() {
        let reports: Vec<String> = std::iter::once(Vec::new())
            .chain(pinned())
            .map(|data| run(decode(&data), standard_run).to_string())
            .collect();
        assert_eq!(
            reports,
            [
                "axes=none cut=false held=0 slowed=0 faulty_before_gst=1 \
                 phase=measured-progress faulty=1/4 f=1 granted=1 refused=0",
                "axes=clog+slow+third cut=true held=18 slowed=14 faulty_before_gst=4 \
                 phase=measured-progress faulty=1/4 f=1 granted=12 refused=0",
                "axes=clog+slow+third cut=true held=3 slowed=13 faulty_before_gst=4 \
                 phase=measured-progress faulty=1/4 f=1 granted=12 refused=0",
                "axes=clog+slow+third cut=true held=19 slowed=9 faulty_before_gst=4 \
                 phase=measured-progress faulty=1/4 f=1 granted=11 refused=0",
            ]
        );
    }

    #[test]
    fn a_compound_run_is_reproducible() {
        let [data, ..] = pinned();
        assert_eq!(
            run(decode(&data), standard_run),
            run(decode(&data), standard_run)
        );
    }

    /// A temporary fault the run never heals stops it at the heal barrier with
    /// the budget's named panic, before any progress wait.
    #[test]
    fn an_unhealed_fault_stops_the_run_at_the_barrier() {
        let [data, ..] = pinned();
        let (envelope, mut budget) = prepare(decode(&data));
        let heal_by = gst_of(&envelope.inner, false).expect("a cut run has a GST");
        grant(
            &mut budget,
            2,
            Fault::Crashed,
            Lifetime::Temporary { heal_by },
        );
        let payload = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            run_prepared(envelope, budget, standard_run)
        }))
        .expect_err("the barrier panics");
        let message = payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            message,
            "fault budget: validator 2 still crashed at the heal barrier"
        );
        assert!(!fault_budget::armed());
    }

    /// A compound run that cannot progress after its GST fails with the named
    /// progress panic, not the runtime timeout.
    #[test]
    fn a_compound_stall_after_gst_names_its_failure() {
        let [data, ..] = pinned();
        let message = panic_without_progress_after_gst(|| {
            run(decode(&data), standard_run);
        });
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// A connected run (clogs, no cut) that passed its required view before
    /// its clogs settled is measured from that heal: its target lies above
    /// every view finalized by then, so finalizations from before the heal do
    /// not count. A stall after the heal fails with the named panic.
    #[test]
    fn a_connected_run_measures_from_its_last_heal() {
        let data = bytes(0, 64);
        let envelope = decode(&data);
        assert_eq!(envelope.axes, Axes::new(Axes::CLOG));
        assert_eq!(envelope.inner.partition, Partition::Connected);
        let required = envelope.inner.required_containers;
        crate::tests::HEALS.with_borrow_mut(Vec::clear);
        let report = run(envelope, standard_run);
        let heals = crate::tests::HEALS.with_borrow_mut(std::mem::take);
        assert!(report.held > 0 && !report.cut, "{report}");
        assert_eq!(report.budget.phase(), Phase::MeasuredProgress, "{report}");
        assert!(
            matches!(heals[..], [target] if target > required),
            "{heals:?}"
        );

        let message = panic_without_progress_after_gst(|| {
            run(decode(&data), standard_run);
        });
        assert!(
            message.starts_with(NO_PROGRESS) && !message.starts_with(NO_PROGRESS_AFTER_GST),
            "{message}"
        );
    }

    /// The 400-input sweep: seeds 0 to 399, 256 bytes each, through the
    /// target's entry. Every run must pass; the counts say how often each axis
    /// was armed and fired.
    #[test]
    #[ignore]
    fn sweep() {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for seed in 0..400 {
            let report = fuzz::<SimplexCertificateMock>(decode(&bytes(seed, 256)));
            for (name, hit) in [
                ("clog_armed", report.axes.clog()),
                ("clog_held", report.held > 0),
                ("slow_armed", report.axes.slow()),
                ("slow_changed", report.slowed > 0),
                ("cut", report.cut),
                ("all_axes", report.axes.bits() == 7),
                ("faulty_above_f_before_gst", report.faulty_before_gst > 1),
                ("measured", report.budget.phase() == Phase::MeasuredProgress),
                ("safety_only", report.budget.phase() == Phase::SafetyOnly),
                ("refused", report.budget.refused() > 0),
            ] {
                *counts.entry(name).or_default() += usize::from(hit);
            }
        }
        println!("SWEEP simplex compound runs=400 {counts:?}");
    }
}
