//! The committee of a Marshal disrupter run: how many validators it runs and
//! how many of them, the first ones, are Byzantine.
//!
//! A run that draws its committee arms one of `COMMITTEES` drawn from its
//! runtime tape through a stream of its own (each byte XOR
//! `MARSHAL_COMMITTEE_TAG`, 0x75), so the input's own bytes and their
//! decoding do not change; an empty tape draws `N4F1C3` (`Draw::of`). The
//! entries of the certificate-mock standard and coding disrupter targets, of
//! their clog, slow-link, crash and compound targets and of the multi-epoch
//! targets arm it (`arm`) before any fault plan that reads it is prepared,
//! unless a test or a triage run forces one ([`force`]). A production signing
//! scheme, whose cost grows with the committee, and every other entry run
//! `N4F1C3`, the committee `armed` gives when nothing is armed.
//!
//! Nothing is forced by default, in this crate's own tests too: a unit test
//! that replays a fuzz input through an entry draws the committee the fuzz
//! program draws on the same bytes. A test written for one committee forces
//! it.
//!
//! The validators `0..faults` are Byzantine (`byzantine`) and `faults..n`
//! honest (`honest`). On a committee of more than four validators the stream
//! also draws the static partition of a statically cut run and the degraded
//! victim, an honest validator (`Draw::widen`); on four validators the input
//! keeps its own.

use super::input::MarshalDisrupterInput;
use commonware_consensus::types::TermLength;
use commonware_consensus_fuzz_core::{
    Configuration, FUZZ_LOG_ENV, N4F0C4, N4F1C3, N5F1C4, N6F1C5, N7F2C5, SimplexCertificateMock,
    disrupter,
    extensions::{CoreProfile, StandardN4},
    simplex::Simplex,
    utils::{Partition, SetPartition},
};
use commonware_utils::{Faults as _, FuzzRng, N3f1};
use rand::RngExt as _;
use std::{any::TypeId, borrow::Cow, cell::Cell, mem, ops::Range};

/// Mixed into every byte of the runtime tape for the committee draw.
pub(crate) const MARSHAL_COMMITTEE_TAG: u8 = 0x75;

/// The committees a run draws, in selector order: `N4F1C3` for half the
/// selectors and each of the others for one in eight.
pub(crate) const COMMITTEES: [Configuration; 5] = [N4F1C3, N4F0C4, N5F1C4, N6F1C5, N7F2C5];

/// The committee of a selector byte: `0..=127` `N4F1C3`, then 32 values each
/// for `N4F0C4`, `N5F1C4`, `N6F1C5` and `N7F2C5`.
pub(crate) const fn configuration(selector: u8) -> Configuration {
    COMMITTEES[match selector {
        0..=127 => 0,
        128..=159 => 1,
        160..=191 => 2,
        192..=223 => 3,
        _ => 4,
    }]
}

/// The Byzantine validators of `committee`: the first `faults`.
pub(crate) const fn byzantine(committee: Configuration) -> Range<usize> {
    0..committee.faults as usize
}

/// The honest validators of `committee`: every validator after the
/// Byzantine ones.
pub(crate) const fn honest(committee: Configuration) -> Range<usize> {
    committee.faults as usize..committee.n as usize
}

/// The quorum of `committee`: `n - max_faults(n)`.
pub(crate) fn quorum(committee: Configuration) -> usize {
    N3f1::quorum(commonware_utils::NZU32!(committee.n)) as usize
}

/// The honest validator `selector` names in `committee`:
/// `faults + selector % (n - faults)`.
pub(crate) const fn honest_victim(committee: Configuration, selector: u8) -> usize {
    let faults = committee.faults as usize;
    faults + selector as usize % (committee.n as usize - faults)
}

/// `tape` followed by the committee index `idx`.
fn salted_tape(tape: &[u8], idx: usize) -> Vec<u8> {
    let salt = u8::try_from(idx).expect("a committee index fits in a byte");
    tape.iter().copied().chain([salt]).collect()
}

/// The fault stream of Byzantine validator `idx` after the first, which takes
/// the run's own: a stream over `tape` followed by `idx`, so each validator's
/// differs from the others'.
pub(crate) fn salted(tape: &[u8], idx: usize) -> FuzzRng {
    FuzzRng::new(salted_tape(tape, idx))
}

/// The tape of Byzantine validator `idx`: the run's own `tape` for the first,
/// else `tape` followed by `idx`, as its fault stream ([`salted`]).
pub(crate) fn own_tape(tape: &[u8], idx: usize) -> Cow<'_, [u8]> {
    if idx == 0 {
        Cow::Borrowed(tape)
    } else {
        Cow::Owned(salted_tape(tape, idx))
    }
}

/// What `build` builds with the Disrupter plan of Byzantine validator `idx` in
/// place, in a run that arms its plan over `tape` with `term_length`
/// ([`disrupter::arm`]) when `armed`: the run's plan for the first, else the
/// plan drawn from the validator's own tape ([`own_tape`]), after which the
/// run's plan is in place again. A forced plan ([`disrupter::force`]) stays in
/// place, and a run that arms no plan or has an empty tape keeps its plan for
/// every validator. Disrupter draws during the run stay on the runtime's
/// stream, which every validator shares.
pub(crate) fn with_own_plan<T>(
    tape: &[u8],
    idx: usize,
    term_length: TermLength,
    armed: bool,
    build: impl FnOnce() -> T,
) -> T {
    if idx == 0 || !armed || tape.is_empty() {
        return build();
    }
    let _run = RunPlan {
        own: Some(disrupter::arm(&own_tape(tape, idx), term_length)),
        tape,
        term_length,
    };
    build()
}

/// The guard of an own plan ([`with_own_plan`]): when dropped, on unwind too,
/// it drops the own plan's guard and arms the run's plan over `tape` again.
struct RunPlan<'a> {
    own: Option<disrupter::PlanGuard>,
    tape: &'a [u8],
    term_length: TermLength,
}

impl Drop for RunPlan<'_> {
    fn drop(&mut self) {
        // Dropping an arm's guard leaves the plan of a run without one, so the
        // run's plan is armed again; the run's own guard restores at its end.
        drop(self.own.take());
        mem::forget(disrupter::arm(self.tape, self.term_length));
    }
}

/// The static partition of `n` validators for `seed`, with at least two
/// blocks: one of the 14 non-trivial four-node partitions for four
/// validators, else a sampled one ([`CoreProfile::static_partition`]).
pub(crate) fn static_partition(n: usize, seed: u16) -> SetPartition {
    StandardN4::static_partition(n, seed)
}

/// What a runtime tape draws for the committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Draw {
    /// The committee.
    pub configuration: Configuration,
    /// The seed of the static partition of a run of more than four
    /// validators.
    pub partition_seed: u16,
    /// The degraded victim selector of a run of more than four validators.
    pub victim: u8,
}

impl Draw {
    /// The draw of the runtime tape `tape`: `N4F1C3` for the empty tape, else
    /// a committee selector, a partition seed and a victim selector from a
    /// stream over `tape` XOR [`MARSHAL_COMMITTEE_TAG`]. Pure: the same tape
    /// gives the same draw.
    pub(crate) fn of(tape: &[u8]) -> Self {
        if tape.is_empty() {
            return Self {
                configuration: N4F1C3,
                partition_seed: 0,
                victim: 0,
            };
        }
        let mut stream = FuzzRng::new(
            tape.iter()
                .map(|byte| byte ^ MARSHAL_COMMITTEE_TAG)
                .collect(),
        );
        Self {
            configuration: configuration(stream.random::<u8>()),
            partition_seed: stream.random::<u16>(),
            victim: stream.random::<u8>(),
        }
    }

    /// Gives `input` the validators of this committee: on more than four, a
    /// static partition becomes the one of [`Self::partition_seed`] over the
    /// committee and the degraded victim the honest validator
    /// [`Self::victim`] names. On four validators `input` is unchanged: its
    /// degraded victim is honest under `N4F1C3` and `N4F0C4`.
    pub(crate) fn widen(&self, input: &mut MarshalDisrupterInput) {
        let n = self.configuration.n as usize;
        if n == 4 {
            return;
        }
        if let Partition::Static(_) = input.partition {
            input.partition = Partition::Static(static_partition(n, self.partition_seed));
        }
        input.degraded_victim = honest_victim(self.configuration, self.victim);
    }
}

thread_local! {
    // Thread-local as the other run-scoped plans: the deterministic runtime
    // runs every task of a run on the thread that started it.
    static ARMED: Cell<Option<Configuration>> = const { Cell::new(None) };
    /// The committee the drawing entries arm instead of their draw, if any:
    /// none until a [`force`], in every build.
    static FORCED: Cell<Option<Configuration>> = const { Cell::new(None) };
}

/// Restores the committee forced before its [`force`] when dropped.
#[must_use = "the forced committee is lifted when the guard drops"]
pub struct Forced(Option<Configuration>);

impl Drop for Forced {
    fn drop(&mut self) {
        FORCED.set(self.0);
    }
}

/// Makes every entry on this thread that draws its committee from the
/// certificate-mock tape arm `configuration` instead, whatever its tape,
/// until the returned guard drops, also on unwind, for tests and triage: a
/// hand-built input then keeps the committee it was written for. An entry
/// that draws none is unchanged.
pub fn force(configuration: Configuration) -> Forced {
    Forced(FORCED.replace(Some(configuration)))
}

/// Restores the committee armed before its arm when dropped. Dropped by a
/// panic without [`FUZZ_LOG_ENV`], it prints a committee other than
/// `N4F1C3`, so the failure names it.
#[must_use = "the committee is disarmed when the guard drops"]
pub(crate) struct Armed(Option<Configuration>);

impl Drop for Armed {
    fn drop(&mut self) {
        let committee = armed();
        if std::thread::panicking()
            && std::env::var_os(FUZZ_LOG_ENV).is_none()
            && committee != N4F1C3
        {
            eprintln!("marshal committee: {committee:?}");
        }
        ARMED.set(self.0);
    }
}

/// Arms the committee of a run of `input` on the engines of `P` until the
/// returned guard drops, and gives `input` its validators ([`Draw::widen`]):
/// under the certificate-mock scheme the committee its runtime tape draws
/// ([`Draw::of`]) or the forced one ([`force`]), `N4F1C3` under any other.
/// With [`FUZZ_LOG_ENV`] set it prints the committee.
pub(crate) fn arm<P: Simplex>(input: &mut MarshalDisrupterInput) -> Armed {
    let scheme = TypeId::of::<P::Scheme>();
    let draw = if scheme == TypeId::of::<<SimplexCertificateMock as Simplex>::Scheme>() {
        let draw = Draw::of(&input.raw_bytes);
        FORCED.get().map_or(draw, |configuration| Draw {
            configuration,
            ..draw
        })
    } else {
        Draw::of(&[])
    };
    draw.widen(input);
    if std::env::var_os(FUZZ_LOG_ENV).is_some() {
        eprintln!("marshal committee: {:?}", draw.configuration);
    }
    arm_configuration(draw.configuration)
}

/// Arms `committee` until the returned guard drops, with no input to widen:
/// for a run whose input already names its validators, and for tests.
pub(crate) fn arm_configuration(committee: Configuration) -> Armed {
    Armed(ARMED.replace(Some(committee)))
}

/// The committee armed on this thread, or `N4F1C3`.
pub(crate) fn armed() -> Configuration {
    ARMED.get().unwrap_or(N4F1C3)
}

/// Test seams: the validators a standard run starts.
#[cfg(test)]
pub(crate) mod seams {
    use super::Cell;

    thread_local! {
        /// The validators below this index start nothing.
        static STOPPED: Cell<usize> = const { Cell::new(0) };
    }

    /// Makes the standard runner on this thread start nothing for the
    /// validators `0..count`, Byzantine or honest, until the returned guard
    /// drops, also on unwind: each registers its channels and drops them, and
    /// no check measures it.
    pub(crate) fn stop_first(count: usize) -> Stopped {
        Stopped(STOPPED.replace(count))
    }

    /// Whether [`stop_first`] stops validator `idx` on this thread.
    pub(crate) fn stopped(idx: usize) -> bool {
        idx < STOPPED.get()
    }

    /// Guard of [`stop_first`]: restores the previous count on drop.
    #[must_use = "the seam is removed when the guard drops"]
    pub(crate) struct Stopped(usize);

    impl Drop for Stopped {
        fn drop(&mut self) {
            STOPPED.set(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::marshal::end_to_end::{
        HeightOffset,
        app::ApplicationChoice,
        input::LAST_VALIDATOR,
        invariants, runner,
        twins::stack::{InlineMarshal, MarshalChoice},
    };
    use arbitrary::{Arbitrary as _, Unstructured};
    use commonware_consensus::{Handoff, simplex::ForwardPolicy, types::ViewDelta};
    use commonware_consensus_fuzz_core::{
        SimplexBls12381ThresholdVrf, simplex::SimplexEd25519, strategy::StrategyChoice,
    };
    use commonware_macros::test_group;
    use std::collections::BTreeSet;

    /// The first Byzantine validator builds with the run's plan and any other
    /// with the plan of its own tape, after which the run's plan is in place
    /// again, also when the build panics; on some tape the two plans differ. A
    /// run that arms no plan, an empty tape and a forced plan keep the plan in
    /// place for every validator.
    #[test]
    fn each_byzantine_validator_builds_with_its_own_plan() {
        let term_length = TermLength::ONE;
        let plan = || disrupter::plan();
        let mut differs = false;
        for tape in (0..=u8::MAX).map(|byte| vec![byte; 8]) {
            let _run = disrupter::arm(&tape, term_length);
            let run = disrupter::Plan::draw(&tape);
            assert_eq!(with_own_plan(&tape, 0, term_length, true, plan), run);
            let own = with_own_plan(&tape, 1, term_length, true, plan);
            assert_eq!(own, disrupter::Plan::draw(&own_tape(&tape, 1)));
            assert_eq!(disrupter::plan(), run);
            assert_eq!(with_own_plan(&tape, 1, term_length, false, plan), run);
            differs |= own != run;
        }
        assert!(differs);
        {
            let tape = [7; 8];
            let _run = disrupter::arm(&tape, term_length);
            let unwound = std::panic::catch_unwind(|| {
                with_own_plan(&tape, 1, term_length, true, || {
                    panic!("planted build panic")
                })
            });
            assert!(unwound.is_err());
            assert_eq!(disrupter::plan(), disrupter::Plan::draw(&tape));
        }
        {
            let _run = disrupter::arm(&[], term_length);
            assert_eq!(
                with_own_plan(&[], 1, term_length, true, plan),
                disrupter::Plan::STRATEGY_ONLY
            );
        }
        let forced = disrupter::Plan {
            lead: true,
            ..disrupter::Plan::STRATEGY_ONLY
        };
        let _forced = disrupter::force(forced);
        let _run = disrupter::arm(&[1; 8], term_length);
        assert_eq!(with_own_plan(&[1; 8], 1, term_length, true, plan), forced);
        assert_eq!(disrupter::plan(), forced);
    }

    fn input(raw_bytes: Vec<u8>, partition: Partition) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            raw_bytes,
            required_containers: 1,
            term_length: TermLength::ONE,
            optimistic_views: ViewDelta::zero(),
            handoff: Handoff::Wait,
            height_offset: HeightOffset::Zero,
            application: ApplicationChoice::AlwaysAccept,
            degraded_network: true,
            degraded_victim: LAST_VALIDATOR,
            partition,
            strategy: StrategyChoice::AnyScope,
            forwarding: ForwardPolicy::Disabled,
        }
    }

    /// A tape whose draw is `committee`: a decode-time search over short
    /// tapes.
    fn tape_of(committee: Configuration) -> Vec<u8> {
        (0..=u16::MAX)
            .map(|value| value.to_le_bytes().repeat(4))
            .find(|tape| Draw::of(tape).configuration == committee)
            .expect("a tape draws every committee")
    }

    #[test]
    fn the_selector_table_gives_half_to_n4f1c3_and_an_eighth_to_each_other() {
        let mut counts = [0usize; COMMITTEES.len()];
        for selector in 0..=u8::MAX {
            let committee = configuration(selector);
            let index = COMMITTEES.iter().position(|c| *c == committee).unwrap();
            counts[index] += 1;
        }
        assert_eq!(counts, [128, 32, 32, 32, 32]);
    }

    #[test]
    fn the_empty_tape_draws_n4f1c3_and_tapes_draw_every_committee() {
        assert_eq!(Draw::of(&[]).configuration, N4F1C3);
        let drawn: BTreeSet<(u32, u32)> = (0..=u8::MAX)
            .map(|byte| Draw::of(&[byte; 8]).configuration)
            .map(|committee| (committee.n, committee.faults))
            .collect();
        let all: BTreeSet<(u32, u32)> = COMMITTEES.iter().map(|c| (c.n, c.faults)).collect();
        assert_eq!(drawn, all);
        let tape = [7u8; 8];
        assert_eq!(Draw::of(&tape), Draw::of(&tape));
    }

    #[test]
    fn every_committee_is_valid_with_byzantine_then_honest_validators() {
        for committee in COMMITTEES {
            assert!(committee.is_valid(), "{committee:?}");
            assert_eq!(byzantine(committee).end, honest(committee).start);
            assert_eq!(honest(committee).end, committee.n as usize);
            assert_eq!(honest(committee).len(), committee.correct as usize);
            // The honest validators alone are a quorum.
            assert!(
                honest(committee).len() >= quorum(committee),
                "{committee:?}"
            );
        }
        assert_eq!(byzantine(N7F2C5), 0..2);
        assert_eq!(honest(N7F2C5), 2..7);
        assert_eq!(byzantine(N4F0C4), 0..0);
        assert_eq!(
            COMMITTEES.map(quorum),
            [3, 3, 4, 5, 5],
            "the quorum is n - f, not 2f + 1 past four validators"
        );
    }

    #[test]
    fn the_degraded_victim_is_always_honest() {
        for committee in COMMITTEES {
            let victims: BTreeSet<usize> = (0..=u8::MAX)
                .map(|selector| honest_victim(committee, selector))
                .collect();
            assert_eq!(victims, honest(committee).collect(), "{committee:?}");
        }
    }

    #[test]
    fn widening_keeps_four_validators_and_covers_larger_committees() {
        let n4 = Partition::Static(SetPartition::n4(5));
        for committee in COMMITTEES {
            for byte in 0..=u8::MAX {
                let mut draw = Draw::of(&[byte; 8]);
                draw.configuration = committee;
                for partition in [Partition::Connected, n4.clone()] {
                    let mut widened = input(vec![byte; 8], partition.clone());
                    draw.widen(&mut widened);
                    if committee.n == 4 {
                        assert_eq!(widened.partition, partition);
                        assert_eq!(widened.degraded_victim, LAST_VALIDATOR);
                        continue;
                    }
                    assert!(honest(committee).contains(&widened.degraded_victim));
                    match widened.partition {
                        Partition::Connected => assert_eq!(partition, Partition::Connected),
                        Partition::Static(cut) => {
                            assert_eq!(cut.nodes(), committee.n as usize);
                            assert!(cut.block_count() >= 2, "{cut:?}");
                        }
                        Partition::Adaptive(_) => panic!("an adaptive partition"),
                    }
                }
            }
        }
    }

    /// A disrupter input with a `Stage` handoff, three-view terms, a
    /// lookahead of two and a one-byte runtime tape.
    fn stage_input(required_containers: u64) -> MarshalDisrupterInput {
        MarshalDisrupterInput {
            term_length: TermLength::new(commonware_utils::NZU32!(3)),
            optimistic_views: ViewDelta::new(2),
            handoff: Handoff::Stage(()),
            required_containers,
            ..input(vec![0], Partition::Connected)
        }
    }

    /// The standard runs of `marshal` over `input` on the armed committee:
    /// the auditor state and the honest nodes.
    fn standard(marshal: MarshalChoice, input: MarshalDisrupterInput) -> (String, Vec<usize>) {
        let (state, _, apps) = match marshal {
            MarshalChoice::Deferred => {
                runner::run_standard_disrupter::<SimplexCertificateMock>(input, None, None, None)
            }
            MarshalChoice::Inline => runner::run_standard_disrupter_with::<
                SimplexCertificateMock,
                InlineMarshal,
            >(marshal, input, None, None, None),
        };
        (state, apps.into_iter().map(|(idx, _)| idx).collect())
    }

    /// A deferred and an inline disrupter run of each larger committee ends
    /// in the same auditor state, with the same honest validators, when it
    /// runs again.
    #[test_group("slow")]
    #[test]
    fn standard_runs_of_larger_committees_are_reproducible() {
        for configuration in [N5F1C4, N6F1C5, N7F2C5] {
            let _committee = arm_configuration(configuration);
            for marshal in [MarshalChoice::Deferred, MarshalChoice::Inline] {
                assert_eq!(
                    standard(marshal, stage_input(3)),
                    standard(marshal, stage_input(3)),
                    "{configuration:?} {marshal}"
                );
            }
        }
    }

    /// A coding disrupter run of each larger committee ends in the same
    /// auditor state when it runs again.
    #[test]
    fn coding_runs_of_larger_committees_are_reproducible() {
        for configuration in [N5F1C4, N6F1C5, N7F2C5] {
            let _committee = arm_configuration(configuration);
            let run = || {
                runner::run_coding_disrupter::<SimplexCertificateMock>(stage_input(3), false, None)
                    .0
            };
            assert_eq!(run(), run(), "{configuration:?}");
        }
    }

    /// A deferred disrupter run of `configuration` whose first validators
    /// start nothing while `2f + 1` stay up, the quorum of four validators
    /// in place of `n - f`.
    fn run_with_planted_quorum(configuration: Configuration) {
        let _committee = arm_configuration(configuration);
        let planted = 2 * configuration.faults + 1;
        let _stopped = seams::stop_first((configuration.n - planted) as usize);
        let _ = standard(
            MarshalChoice::Deferred,
            input(vec![0], Partition::Connected),
        );
    }

    /// Planted control of the quorum: under `N4F1C3` the planted quorum
    /// stops only the Byzantine validator, and the three honest ones still
    /// progress (no-panic smoke).
    #[test]
    fn a_planted_quorum_of_n4f1c3_stops_only_the_byzantine_node_smoke() {
        run_with_planted_quorum(N4F1C3);
    }

    /// Planted control of the quorum: `2f + 1 = 3` validators of `N5F1C4`
    /// are below its quorum of four, so the run does not progress after GST.
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn a_planted_quorum_of_n5f1c4_stalls() {
        run_with_planted_quorum(N5F1C4);
    }

    /// Planted control of the quorum: `2f + 1 = 3` validators of `N6F1C5`
    /// are below its quorum of five, so the run does not progress after GST.
    #[test]
    #[should_panic(expected = "marshal: no post-GST progress")]
    fn a_planted_quorum_of_n6f1c5_stalls() {
        run_with_planted_quorum(N6F1C5);
    }

    /// A deferred disrupter run of `configuration` whose end-of-run block
    /// check takes every validator but the first as honest, as if the run had
    /// one Byzantine validator, while an honest validator blocks the last
    /// Byzantine one.
    fn run_with_planted_single_fault(configuration: Configuration) {
        let _committee = arm_configuration(configuration);
        let _single = invariants::plant::assume_single_fault();
        let _block = invariants::plant::block(invariants::plant::Peer::LastCompromised);
        let _ = standard(
            MarshalChoice::Deferred,
            input(vec![0], Partition::Connected),
        );
    }

    /// Planted control of the Byzantine validators: under `N4F1C3` the last
    /// Byzantine validator is the first one, so the single-fault check passes
    /// (no-panic smoke).
    #[test]
    fn a_planted_single_fault_of_n4f1c3_passes_smoke() {
        run_with_planted_single_fault(N4F1C3);
    }

    /// Planted control of the Byzantine validators: under `N7F2C5` the
    /// single-fault check takes the second Byzantine validator as honest, so
    /// the honest block of it fails RF-8.
    #[test]
    #[should_panic(expected = "RF-8 violated")]
    fn a_planted_single_fault_of_n7f2c5_fails_rf8() {
        run_with_planted_single_fault(N7F2C5);
    }

    /// A deferred or, with `coding`, a coding disrupter run of `N4F0C4`
    /// whose first judged certification is refused with its block's context
    /// unregistered ([`invariants::seams::plant_unregistered_refusal`]).
    fn run_with_planted_unregistered_context(coding: bool) {
        let _committee = arm_configuration(N4F0C4);
        let _planted = invariants::seams::plant_unregistered_refusal();
        let input = input(vec![0], Partition::Connected);
        if coding {
            let _ = runner::run_coding_disrupter::<SimplexCertificateMock>(input, false, None);
        } else {
            let _ = standard(MarshalChoice::Deferred, input);
        }
    }

    /// Planted control of the block-context check of a committee without a
    /// Byzantine validator: a refused block without its context fails the
    /// deferred run.
    #[test]
    #[should_panic(expected = "honest marshal profile observed unregistered block contexts")]
    fn an_unregistered_refused_block_fails_a_deferred_n4f0c4_run() {
        run_with_planted_unregistered_context(false);
    }

    /// Planted control of the block-context check of a committee without a
    /// Byzantine validator: a refused block without its context fails the
    /// coding run.
    #[test]
    #[should_panic(expected = "honest marshal profile observed unregistered block contexts")]
    fn an_unregistered_refused_block_fails_a_coding_n4f0c4_run() {
        run_with_planted_unregistered_context(true);
    }

    #[test]
    fn only_the_certificate_mock_draws_a_committee() {
        for committee in COMMITTEES {
            let tape = tape_of(committee);
            let mut mock = input(tape.clone(), Partition::Connected);
            {
                let _armed = arm::<SimplexCertificateMock>(&mut mock);
                assert_eq!(armed(), committee);
            }
            assert_eq!(armed(), N4F1C3);
            for drawn in [
                {
                    let mut vrf = input(tape.clone(), Partition::Connected);
                    let _armed = arm::<SimplexBls12381ThresholdVrf>(&mut vrf);
                    (armed(), vrf.degraded_victim)
                },
                {
                    let mut ed25519 = input(tape.clone(), Partition::Connected);
                    let _armed = arm::<SimplexEd25519>(&mut ed25519);
                    (armed(), ed25519.degraded_victim)
                },
            ] {
                assert_eq!(drawn, (N4F1C3, LAST_VALIDATOR));
            }
        }
        let _outer = arm_configuration(N7F2C5);
        {
            let _inner = arm_configuration(N5F1C4);
            assert_eq!(armed(), N5F1C4);
        }
        assert_eq!(armed(), N7F2C5);
    }

    /// A test that decodes fuzz bytes as the target does and runs the arm
    /// step of the entry arms the committee the tape draws and gives the
    /// input that committee's validators, as a fuzz run does; a forced
    /// committee replaces the draw until its guard drops.
    #[test]
    fn a_replayed_input_arms_the_committee_its_tape_draws_unless_forced() {
        let decode = |bytes: &[u8]| {
            MarshalDisrupterInput::arbitrary_take_rest(Unstructured::new(bytes)).unwrap()
        };
        // The armed committee and the validators the arm step gives the input.
        let replay = |bytes: &[u8]| {
            let mut input = decode(bytes);
            let _armed = arm::<SimplexCertificateMock>(&mut input);
            (armed(), input.partition, input.degraded_victim)
        };
        // The same for `draw` applied by hand to the decoded input.
        let widened = |bytes: &[u8], draw: Draw| {
            let mut input = decode(bytes);
            draw.widen(&mut input);
            (draw.configuration, input.partition, input.degraded_victim)
        };
        // A connected and a statically cut disrupter prefix.
        for prefix in [[0u8; 6], [4, 0, 0, 0, 0, 0]] {
            for committee in COMMITTEES {
                let tape = tape_of(committee);
                let bytes: Vec<u8> = prefix.into_iter().chain(tape.iter().copied()).collect();
                let decoded = decode(&bytes);
                assert_eq!(decoded.raw_bytes, tape);
                assert_eq!(
                    matches!(decoded.partition, Partition::Static(_)),
                    prefix[0] == 4
                );
                let drawn = Draw::of(&tape);
                assert_eq!(drawn.configuration, committee);
                assert_eq!(replay(&bytes), widened(&bytes, drawn), "{committee:?}");
                for forced in COMMITTEES {
                    let _forced = force(forced);
                    let draw = Draw {
                        configuration: forced,
                        ..drawn
                    };
                    assert_eq!(
                        replay(&bytes),
                        widened(&bytes, draw),
                        "{committee:?} {forced:?}"
                    );
                }
                assert_eq!(replay(&bytes), widened(&bytes, drawn), "{committee:?}");
            }
        }
    }
}
