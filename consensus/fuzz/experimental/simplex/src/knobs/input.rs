//! The way from the fuzzer's bytes to the typed input: the plan, the scenario and
//! the schedule.
//!
//! The bytes are one seed. Two streams come from the seed: the plan stream and the
//! scenario stream, each a [`FuzzRng`] over the seed with its own tag mixed into
//! every byte. The schedule is the seed itself: the runtime tape of the run.

use super::table::{KNOB_COUNT, KnobPlan};
use arbitrary::{Arbitrary, Unstructured};
use commonware_consensus_fuzz_core::{BlockFilterChoice, FuzzInput as Scenario, MAX_RAW_BYTES};
use commonware_utils::FuzzRng;
use rand::Rng as _;

/// One knob takes its alternative in this many draws of its plan stream.
pub const ALTERNATIVE_ODDS: u32 = 16;

/// An input of at most this many bytes runs [`baseline_scenario`].
pub const BASELINE_MAX_BYTES: usize = 1;

/// The bytes of the scenario stream that the scenario decoder of the old target
/// reads. It reads fewer than this; the rest is dropped.
pub const SCENARIO_BYTES: usize = 256;

/// The tag of the plan stream.
pub(crate) const PLAN_TAG: u8 = 0x5a;

/// The tag of the scenario stream.
pub(crate) const SCENARIO_TAG: u8 = 0xc3;

/// The input of the new target: the plan and the scenario of one run. The
/// schedule of the run is the field `raw_bytes` of the scenario.
#[derive(Clone, Debug)]
pub struct FuzzInput {
    /// The plan of the run.
    pub plan: KnobPlan,
    /// The scenario of the run, as the old target's input holds it.
    pub scenario: Scenario,
}

impl FuzzInput {
    /// The same input with the plan that holds every default. This is what the
    /// triage switch does; it changes nothing else.
    pub fn with_default_plan(self) -> Self {
        Self {
            plan: KnobPlan::of(&[]),
            ..self
        }
    }
}

impl<'a> Arbitrary<'a> for FuzzInput {
    /// Reads the bytes of `u` whole and returns [`decode`] of them. Never an error.
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let data = u.bytes(u.len())?;
        Ok(decode(data))
    }

    /// The same as [`Self::arbitrary`].
    fn arbitrary_take_rest(mut u: Unstructured<'a>) -> arbitrary::Result<Self> {
        Self::arbitrary(&mut u)
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (0, None)
    }
}

/// The seed with `tag` mixed into every byte.
fn tagged(seed: &[u8], tag: u8) -> Vec<u8> {
    seed.iter().map(|byte| byte ^ tag).collect()
}

/// The plan of `seed`: one draw per knob, the alternative with a chance of 1 in
/// [`ALTERNATIVE_ODDS`]. When no draw gives an alternative, one more draw names
/// the one knob that takes it (modulo the number of knobs).
fn draw_plan(seed: &[u8]) -> KnobPlan {
    let mut stream = FuzzRng::new(tagged(seed, PLAN_TAG));
    let mut chosen = [false; KNOB_COUNT];
    for alternative in &mut chosen {
        *alternative = stream.next_u32().is_multiple_of(ALTERNATIVE_ODDS);
    }
    if !chosen.contains(&true) {
        chosen[stream.next_u32() as usize % KNOB_COUNT] = true;
    }
    KnobPlan::from_flags(chosen)
}

/// The scenario of `seed`: [`baseline_scenario`] for a seed of at most
/// [`BASELINE_MAX_BYTES`], otherwise the old target's decoder over
/// [`SCENARIO_BYTES`] of the scenario stream. The schedule is the seed, cut at
/// [`MAX_RAW_BYTES`].
fn draw_scenario(seed: &[u8]) -> Scenario {
    let schedule = seed[..seed.len().min(MAX_RAW_BYTES)].to_vec();
    if seed.len() <= BASELINE_MAX_BYTES {
        return baseline_scenario(schedule);
    }
    let mut stream = FuzzRng::new(tagged(seed, SCENARIO_TAG));
    let mut bytes = [0u8; SCENARIO_BYTES];
    stream.fill_bytes(&mut bytes);
    let mut scenario = Scenario::arbitrary(&mut Unstructured::new(&bytes))
        .expect("the old decoder accepts any bytes");
    // The tape of the scenario bytes is not the schedule.
    scenario.tape.clear();
    scenario.raw_bytes = schedule;
    scenario
}

/// The input of `data`. Pure: the same bytes give the same input. The plan never
/// holds every default.
pub fn decode(data: &[u8]) -> FuzzInput {
    FuzzInput {
        plan: draw_plan(data),
        scenario: draw_scenario(data),
    }
}

/// The scenario of an input of at most [`BASELINE_MAX_BYTES`], with `schedule` as
/// its runtime tape: the old target's decoder over no bytes, with no withheld
/// block. It is a connected cluster of four with one Byzantine participant and
/// no lost message.
pub fn baseline_scenario(schedule: Vec<u8>) -> Scenario {
    let mut scenario =
        Scenario::arbitrary(&mut Unstructured::new(&[])).expect("the old decoder accepts no bytes");
    scenario.block_filter = BlockFilterChoice::None;
    scenario.raw_bytes = schedule;
    scenario
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knobs::table::Knob;
    use commonware_consensus_fuzz_core::utils::Partition;
    use commonware_utils::test_rng;
    use rand::RngExt as _;

    #[test]
    fn short_inputs_run_the_baseline() {
        for data in [&[][..], &[7u8][..]] {
            let input = decode(data);
            assert_eq!(input.scenario.raw_bytes, data);
            assert_eq!(input.scenario.runtime_tape(), data);
            assert_eq!(input.scenario.partition, Partition::Connected);
            assert_eq!(input.scenario.block_filter, BlockFilterChoice::None);
            assert!(!input.plan.is_default());
        }
    }

    #[test]
    fn plan_shares_match_the_odds() {
        let mut rng = test_rng();
        let runs = 20_000;
        let (mut one, mut pair) = (0, 0);
        for _ in 0..runs {
            let mut data = vec![0u8; 2 + rng.random_range(0..30usize)];
            rng.fill_bytes(&mut data);
            let input = decode(&data);
            let changed = input.plan.changed();
            assert!(!changed.is_empty());
            one += usize::from(changed.len() == 1);
            pair += usize::from(
                input.plan.holds(Knob::LeaderTimeout) && input.plan.holds(Knob::ViewRetention),
            );
            assert_eq!(input.scenario.raw_bytes, data);
            assert_eq!(input.scenario.runtime_tape(), data);
        }
        let one = one as f64 / runs as f64;
        let pair = pair as f64 / runs as f64;
        assert!((0.82..0.88).contains(&one), "one alternative in {one}");
        assert!((0.5 / 256.0..2.0 / 256.0).contains(&pair), "pair in {pair}");
    }

    #[test]
    fn decode_is_pure_and_streams_differ() {
        let data = b"knob streams";
        let a = decode(data);
        let b = decode(data);
        assert_eq!(a.plan, b.plan);
        assert_eq!(format!("{:?}", a.scenario), format!("{:?}", b.scenario));
        assert_ne!(tagged(data, PLAN_TAG), tagged(data, SCENARIO_TAG));
    }

    #[test]
    fn default_plan_changes_only_the_plan() {
        let input = decode(b"triage");
        let scenario = format!("{:?}", input.scenario);
        let rerun = input.with_default_plan();
        assert!(rerun.plan.is_default());
        assert_eq!(format!("{:?}", rerun.scenario), scenario);
    }
}
