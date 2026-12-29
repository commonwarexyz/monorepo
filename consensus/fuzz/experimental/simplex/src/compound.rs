//! Compound Standard runs (`exp_simplex_cert_mock_compound`): clogs, slow links
//! and a cut stacked on one run, coordinated by the fault budget.
//!
//! The input is a [`FaultEnvelope`] around the Standard [`FuzzInput`]. Its
//! third axis is a cut: a connected input gets a static cut of its nodes drawn
//! from the envelope's cut stream ([`SetPartition::sample_nontrivial`]: for
//! four nodes one of their 14 non-trivial cuts), so the run gets a GST; an
//! input with its own cut keeps it. Degraded links come from the inner input,
//! as in a Standard run, which degrades only a connected run: a connected
//! input that the third axis cuts runs without its degraded links, and its
//! budget does not count them.
//!
//! The Standard runner runs every network fault in one fault phase, from its
//! onset after a lead-in to GST, the fault phase's length after the onset (see
//! `FaultSchedule`). Before the run `prepare` builds the run's [`FaultBudget`] of
//! its validators and the most faults they tolerate (one for four, five or six
//! validators), with its times counted from the onset:
//! - a run that checks only safety (see `should_bound_standard_liveness`)
//!   enters [`Phase::SafetyOnly`] first, so nothing is refused;
//! - otherwise the barrier is GST;
//! - the clogs are fitted into the fault phase ([`FaultEnvelope::fit_clogs`]):
//!   it lasts 1 to 5 s, or 14 to 18 s for one input in four, and the heal
//!   would release clogs drawn over 30 s before most of them start;
//! - the Byzantine nodes are persistent faults; a cut makes every node
//!   [`Fault::Partitioned`], degraded links make the victim
//!   ([`FuzzInput::degraded_victim`]) [`Fault::Slowed`], temporary
//!   congestion makes each of its targets [`Fault::Congested`] and a
//!   temporary channel cut makes each of its targets [`Fault::ChannelCut`]
//!   until GST; the clogs and slow links go through [`FaultEnvelope::admit`],
//!   the clogs until their end or GST, the slow links until GST.
//!
//! The Standard runner then heals at GST and opens the budget's measured
//! window ([`open_window`]), which panics if a temporary fault is still
//! recorded. Progress is measured from that heal: each reporter must finalize
//! a view above the highest any had finalized by then, and at least the
//! required one. A run left with no network fault (every clog and slow link
//! refused, no cut, no channel cut and no degraded links) has no fault phase
//! and no heal.
//!
//! [`open_window`]: commonware_consensus_fuzz_core::progress::open_window

use crate::{
    CodeCoverage, FuzzInput, Standard, fuzz as standard, gst_after, should_bound_standard_liveness,
};
use commonware_consensus_fuzz_core::{
    clog, default_link,
    fault_budget::{self, Fault, FaultBudget, Lifetime, Phase},
    fault_envelope::{Axes, CUT_TAG, FaultEnvelope, Heal, grant},
    simplex::Simplex,
    slow,
    utils::{Partition, SetPartition},
};
use commonware_utils::{Faults as _, FuzzRng, N3f1};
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
    let _reach = commonware_consensus_fuzz_core::reach::RunLog::start();
    run(envelope, standard::<P, Standard, CodeCoverage>)
}

/// [`fuzz`] over the certificate mock, with the scheme drawn per input from
/// the runtime tape of the wrapped input, as [`crate::fuzz_cert_mock`] draws
/// it: the attributable mock for one input in four, the plain one otherwise.
#[cfg(any(feature = "mocks", test))]
pub fn fuzz_cert_mock(envelope: FaultEnvelope<FuzzInput>) -> Report {
    if crate::draws_attributable(envelope.inner.runtime_tape()) {
        fuzz::<crate::SimplexCertificateMockAttributable>(envelope)
    } else {
        fuzz::<crate::SimplexCertificateMock>(envelope)
    }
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
        let n = envelope.inner.configuration.n as usize;
        envelope.inner.partition = Partition::Static(SetPartition::sample_nontrivial(
            n,
            &mut FuzzRng::new(stream),
        ));
    }
    let input = &envelope.inner;
    let n = input.configuration.n as usize;
    // GST, counted from the fault onset: the fault phase the run's schedule
    // draws.
    let gst = gst_after(input.runtime_tape());
    let temporary = |heal_by| Lifetime::Temporary { heal_by };

    let mut budget = FaultBudget::new(
        n,
        N3f1::max_faults(commonware_utils::NZU32!(
            u32::try_from(n).expect("committee size fits in u32")
        )) as usize,
    )
    .with_barrier(gst);
    if !should_bound_standard_liveness(input) {
        budget.enter(Phase::SafetyOnly);
    }
    for node in 0..input.configuration.faults as usize {
        grant(&mut budget, node, Fault::Byzantine, Lifetime::Persistent);
    }
    if !input.partition.is_connected() {
        for node in 0..n {
            grant(&mut budget, node, Fault::Partitioned, temporary(gst));
        }
    }
    if input.degraded_links_active() {
        grant(
            &mut budget,
            input.degraded_victim,
            Fault::Slowed,
            temporary(gst),
        );
    }
    if input.congestion.is_temporary() {
        let faults = input.configuration.faults as usize;
        for node in input.congestion.targets(n, faults) {
            grant(&mut budget, node, Fault::Congested, temporary(gst));
        }
    }
    if input.channel_cut.is_temporary() {
        let faults = input.configuration.faults as usize;
        for node in input.channel_cut.targets(n, faults) {
            grant(&mut budget, node, Fault::ChannelCut, temporary(gst));
        }
    }
    envelope.fit_clogs(gst);
    envelope.admit(
        &mut budget,
        n,
        Heal {
            clogs_by: Some(gst),
            slow_by: gst,
        },
    );
    (envelope, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NO_PROGRESS_AFTER_GST, SimplexCertificateMock, run_standard_once,
        tests::panic_without_progress_after_gst,
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus_fuzz_core::{
        BlockFilterChoice, CertifyChoice, N5F0C5, N5F1C4, N6F0C6, N6F1C5,
        channel_cut::{self, ChannelCutMode, ChannelCutPlan, ChannelMask},
        congestion::{CongestionMode, CongestionPlan, Direction, Scope},
        fault_envelope::{PLAN_SLOT_BYTES, Plans},
        fault_profile::FaultProfilePlan,
        hetero::HeteroPlan,
        knobs::KnobPlan,
        storage_io::StorageIoPlan,
    };
    use commonware_macros::test_group;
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

    /// Both certificate mocks reach the compound target: over envelopes decoded
    /// as the target decodes them, [`fuzz_cert_mock`]'s draw picks the
    /// attributable mock for some and the plain one for the others.
    #[test]
    fn both_certificate_mocks_reach_the_compound_target() {
        let drawn: std::collections::BTreeSet<bool> = (0..64)
            .map(|seed| crate::draws_attributable(decode(&bytes(seed, 96)).inner.runtime_tape()))
            .collect();
        assert_eq!(drawn, std::collections::BTreeSet::from([false, true]));
    }

    /// Three inputs that stack all three axes and check progress at the
    /// default knobs and homogeneous settings, with no channel cut, no fault
    /// profile and no storage faults: two with an adaptive cut of their own, and a connected one the
    /// cut axis cuts.
    fn pinned() -> [FaultEnvelope<FuzzInput>; 3] {
        let adaptive = Partition::Adaptive(Vec::new());
        [
            (23, adaptive.clone()),
            (30, adaptive),
            (102, Partition::Connected),
        ]
        .map(|(seed, partition)| {
            let mut envelope = decode(&bytes(seed, 64));
            assert_eq!(envelope.axes.bits(), 7, "seed {seed}");
            envelope.inner.partition = partition;
            envelope.inner.block_filter = BlockFilterChoice::None;
            envelope.inner.knobs = KnobPlan::DEFAULT;
            envelope.inner.congestion = CongestionPlan::OFF;
            envelope.inner.hetero = HeteroPlan::DEFAULT;
            envelope.inner.channel_cut = ChannelCutPlan::OFF;
            envelope.inner.fault_profile = FaultProfilePlan::OFF;
            envelope.inner.storage_io = StorageIoPlan::OFF;
            envelope
        })
    }

    #[test]
    fn the_empty_input_runs_the_fault_free_baseline() {
        let envelope = decode(&[]);
        assert_eq!(envelope.axes, Axes::default());
        assert!(envelope.clogs.is_empty() && envelope.slow.is_empty());
        let report = run(envelope, standard_run);
        assert_eq!((report.held, report.slowed, report.cut), (0, 0, false));
        // No network fault: no fault phase, so no heal opens the measured
        // window.
        assert_eq!(report.budget.phase(), Phase::PreGst);
    }

    /// The cut axis cuts a connected input, with a cut drawn from its stream,
    /// and keeps an input's own cut.
    #[test]
    fn the_cut_axis_cuts_a_connected_input_only() {
        let mut connected = decode(&bytes(31, 64));
        connected.inner.partition = Partition::Connected;
        assert!(connected.axes.third());
        let (cut, _) = prepare(connected);
        assert!(
            matches!(cut.inner.partition, Partition::Static(_)),
            "{:?}",
            cut.inner.partition
        );

        let mut own = decode(&bytes(31, 64));
        let partition = Partition::Adaptive(Vec::new());
        own.inner.partition = partition.clone();
        assert_eq!(prepare(own).0.inner.partition, partition);
    }

    /// The third sub-slot of a plan slot ([`Plans::from_slot`]) reaches every
    /// cut the cut axis draws for a connected input.
    #[test]
    fn the_third_sub_slot_of_a_plan_slot_reaches_every_cut() {
        let inner = decode(&[]).inner;
        assert!(inner.partition.is_connected());
        let mut rng = TestRng::new(0);
        let mut cuts = Vec::new();
        for _ in 0..512 {
            let mut slot = [0u8; PLAN_SLOT_BYTES];
            rng.fill_bytes(&mut slot);
            slot[0] = 6;
            let (envelope, _) = prepare(FaultEnvelope::new(inner.clone(), Plans::from_slot(slot)));
            let Partition::Static(cut) = envelope.inner.partition else {
                panic!("the cut axis cuts a connected input");
            };
            if !cuts.contains(&cut) {
                cuts.push(cut);
            }
        }
        for cut in &SetPartition::N4[1..] {
            assert!(cuts.contains(cut), "{cut:?} never drawn");
        }
    }

    /// Smoke: the connected pinned input on five and six nodes, with one and
    /// with no Byzantine participant: the cut axis cuts it into a partition of
    /// its nodes, and the run, with clogs and slow links too, passes every
    /// check.
    #[test]
    fn compound_runs_of_five_and_six_nodes_pass() {
        for configuration in [N5F1C4, N5F0C5, N6F1C5, N6F0C6] {
            let [.., mut envelope] = pinned();
            envelope.inner.configuration = configuration;
            envelope.inner.certify = CertifyChoice::Always;
            envelope.inner.degraded_victim = configuration.n as usize - 1;
            let (cut, _) = prepare(envelope.clone());
            assert!(
                matches!(&cut.inner.partition, Partition::Static(partition)
                    if partition.nodes() == configuration.n as usize),
                "{configuration:?}: {:?}",
                cut.inner.partition
            );
            run(envelope, standard_run);
        }
    }

    /// The empty input and each pinned input run to the same report twice.
    #[test]
    fn a_compound_run_is_reproducible() {
        for envelope in std::iter::once(decode(&[])).chain(pinned()) {
            assert_eq!(
                run(envelope.clone(), standard_run),
                run(envelope, standard_run)
            );
        }
    }

    /// A fault profile composes with the envelope, its requests going to the
    /// envelope's budget: on an envelope with no axis the profile arms its own
    /// clogs and gray failure, and on one that stacks all three axes it leaves
    /// the clogs to the envelope. Each run passes every check and replays
    /// exactly.
    #[test]
    fn fault_profiles_compose_with_the_envelope() {
        use commonware_consensus_fuzz_core::fault_profile::Profile;
        let profile = FaultProfilePlan {
            profile: Profile::GrayAndClog,
            seed_salt: 3,
        };
        let mut bare = decode(&[]);
        bare.inner.fault_profile = profile;
        let [_, _, mut stacked] = pinned();
        stacked.inner.fault_profile = profile;
        for envelope in [bare, stacked] {
            assert_eq!(
                run(envelope.clone(), standard_run),
                run(envelope, standard_run)
            );
        }
    }

    /// A temporary fault the run never heals stops it at the heal barrier with
    /// the budget's named panic, before any progress wait.
    #[test]
    fn an_unhealed_fault_stops_the_run_at_the_barrier() {
        let [envelope, ..] = pinned();
        let (envelope, mut budget) = prepare(envelope);
        let heal_by = gst_after(envelope.inner.runtime_tape());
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

    /// A congestion fault the run never heals stops it at the heal barrier
    /// with the budget's named panic.
    #[test]
    fn an_unhealed_congestion_stops_the_run_at_the_barrier() {
        let [envelope, ..] = pinned();
        let (envelope, mut budget) = prepare(envelope);
        let heal_by = gst_after(envelope.inner.runtime_tape());
        grant(
            &mut budget,
            2,
            Fault::Congested,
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
        assert!(
            message.starts_with("fault budget:")
                && message.contains("still congested at the heal barrier"),
            "{message}"
        );
        assert!(!fault_budget::armed());
    }

    /// The Standard run of `input` with unclog bursts when its congestion
    /// draws them, as the target's entry runs it.
    fn bursting_run(input: FuzzInput) {
        clog::with_burst_release(input.congestion.unclog_burst(), || standard_run(input));
    }

    /// Temporary limits on every node, with a small backlog and unclog
    /// bursts, stacked on the clogs and the cut of a pinned input: the budget
    /// grants each node its congestion until GST, and the run passes the heal
    /// barrier, which a congestion left in place fails, and the measured
    /// progress check.
    #[test]
    fn temporary_congestion_heals_before_the_measured_progress() {
        let [mut envelope, ..] = pinned();
        envelope.inner.congestion = CongestionPlan {
            mode: CongestionMode::Temporary,
            scope: Scope::All,
            direction: Direction::Both,
            bandwidth: 256,
            backlog: std::num::NonZeroUsize::new(2),
            peer_select: 0,
            burst: true,
        };
        let (_, budget) = prepare(envelope.clone());
        for node in 0..4 {
            assert!(budget.faults(node).contains(&Fault::Congested), "{budget}");
        }
        run(envelope, bursting_run);
    }

    /// A temporary cut of the resolver and the block relay on every node,
    /// stacked on the clogs and the cut of a pinned input: the budget grants
    /// each node its channel cut until GST, and the run passes the heal
    /// barrier, which a channel cut left in place fails, and the measured
    /// progress check.
    #[test]
    fn a_temporary_channel_cut_heals_before_the_measured_progress() {
        let [mut envelope, ..] = pinned();
        envelope.inner.channel_cut = ChannelCutPlan {
            mode: ChannelCutMode::Temporary,
            channels: ChannelMask::from_bits(
                ChannelMask::RESOLVER.bits() | ChannelMask::BLOCK_RELAY.bits(),
            ),
            direction: channel_cut::Direction::Bidirectional,
            scope: channel_cut::Scope::All,
            peer_select: 0,
        };
        let (_, budget) = prepare(envelope.clone());
        for node in 0..4 {
            assert!(budget.faults(node).contains(&Fault::ChannelCut), "{budget}");
        }
        run(envelope, standard_run);
    }

    /// A channel cut fault the run never heals stops it at the heal barrier
    /// with the budget's named panic.
    #[test]
    fn an_unhealed_channel_cut_stops_the_run_at_the_barrier() {
        let [envelope, ..] = pinned();
        let (envelope, mut budget) = prepare(envelope);
        let heal_by = gst_after(envelope.inner.runtime_tape());
        grant(
            &mut budget,
            2,
            Fault::ChannelCut,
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
        assert!(
            message.starts_with("fault budget:")
                && message.contains("still channel_cut at the heal barrier"),
            "{message}"
        );
        assert!(!fault_budget::armed());
    }

    /// Unclog bursts alone on a connected input with clogs: the run passes
    /// the heal barrier and the measured progress check.
    #[test]
    fn burst_only_on_a_clogged_run_passes_every_check() {
        let mut envelope = decode(&bytes(0, 64));
        assert_eq!(envelope.axes, Axes::new(Axes::CLOG));
        envelope.inner.partition = Partition::Connected;
        envelope.inner.block_filter = BlockFilterChoice::None;
        envelope.inner.degraded_network = false;
        envelope.inner.knobs = KnobPlan::DEFAULT;
        envelope.inner.congestion = CongestionPlan::BURST_ONLY;
        envelope.inner.hetero = HeteroPlan::DEFAULT;
        envelope.inner.channel_cut = ChannelCutPlan::OFF;
        envelope.inner.fault_profile = FaultProfilePlan::OFF;
        envelope.inner.storage_io = StorageIoPlan::OFF;
        run(envelope, bursting_run);
    }

    /// A compound run that cannot progress after its GST fails with the named
    /// progress panic, not the runtime timeout.
    #[test_group("slow")]
    #[test]
    fn a_compound_stall_after_gst_names_its_failure() {
        let [envelope, ..] = pinned();
        let message = panic_without_progress_after_gst(|| {
            run(envelope, standard_run);
        });
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
    }

    /// A connected run (clogs, no cut) heals at its GST and is measured from
    /// there: its target lies above every view finalized by then and is at
    /// least the required one, so finalizations from before the heal do not
    /// count. A stall after the heal fails with the named post-GST panic.
    #[test_group("slow")]
    #[test]
    fn a_connected_run_measures_from_its_heal_at_gst() {
        let mut envelope = decode(&bytes(0, 64));
        assert_eq!(envelope.axes, Axes::new(Axes::CLOG));
        envelope.inner.partition = Partition::Connected;
        envelope.inner.block_filter = BlockFilterChoice::None;
        envelope.inner.degraded_network = false;
        envelope.inner.hetero = HeteroPlan::DEFAULT;
        envelope.inner.channel_cut = ChannelCutPlan::OFF;
        envelope.inner.fault_profile = FaultProfilePlan::OFF;
        envelope.inner.storage_io = StorageIoPlan::OFF;
        let required = envelope.inner.required_containers;
        crate::tests::HEALS.with_borrow_mut(Vec::clear);
        let report = run(envelope.clone(), standard_run);
        let heals = crate::tests::HEALS.with_borrow_mut(std::mem::take);
        assert!(report.held > 0 && !report.cut, "{report}");
        assert_eq!(report.budget.phase(), Phase::MeasuredProgress, "{report}");
        assert!(
            matches!(heals[..], [target] if target >= required),
            "{heals:?}"
        );

        let message = panic_without_progress_after_gst(|| {
            run(envelope, standard_run);
        });
        assert!(message.starts_with(NO_PROGRESS_AFTER_GST), "{message}");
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
