//! A fault envelope: one run that stacks clogs, slow links and a harness's own
//! third fault (a cut in Simplex, a crash in marshal), coordinated by the
//! fault budget ([`crate::fault_budget`]).
//!
//! [`crate::clog::Clogged`], [`crate::slow::Slowed`] and marshal's `Crashed`
//! each draw one plan from the input's last [`PLAN_TAIL_BYTES`] bytes, so none
//! of them stacks with another. [`FaultEnvelope`] reads the same tail once and
//! draws each axis from its own sub-stream: the tail with every byte XOR the
//! axis's tag ([`AXES_TAG`], [`CLOG_TAG`], [`SLOW_TAG`], and [`CUT_TAG`] or
//! [`CRASH_TAG`] for the third axis). The tags differ from each other and from
//! the single-axis wrappers' tags, so no two axes, and no axis and a
//! single-axis target, read the same stream.
//!
//! The axes stream gives a mask of [`Axes`]: for an input no longer than the
//! inner minimum no axis, so the empty and minimal inputs keep the fault-free
//! baseline of the inner target; for every other input one of the seven
//! non-empty sets of the three axes. A set clog bit draws with
//! [`ClogPlan::draw_some`], which never gives the empty plan; a set slow bit
//! draws with [`SlowPlan::draw`]. The third axis is drawn by the harness from
//! [`FaultEnvelope::third`].
//!
//! A compound runner builds the run's [`FaultBudget`], asks it for its own
//! faults (the Byzantine nodes, a cut, a crash), passes the network plans
//! through it with [`FaultEnvelope::admit`], and runs its entry with
//! [`FaultEnvelope::run`]: the budget armed, and inside it the unchanged
//! `Clogged` and `Slowed` with the admitted plans.

use crate::{
    MAX_RAW_BYTES,
    clog::{self, CLOG_WINDOW, Clog, ClogPlan, Clogged, ONSET_FALLBACK, PLAN_TAIL_BYTES},
    fault_budget::{self, Decision, Fault, FaultBudget, Lifetime},
    slow::{self, SlowPlan, Slowed},
};
use arbitrary::{Arbitrary, Unstructured};
use commonware_utils::FuzzRng;
use rand::RngExt as _;
use std::{fmt, time::Duration};

/// Mixed into the tail for the mask of axes.
pub const AXES_TAG: u8 = 0x71;

/// Mixed into the tail for the clog plan.
pub const CLOG_TAG: u8 = 0x61;

/// Mixed into the tail for the slow plan.
pub const SLOW_TAG: u8 = 0xd3;

/// Mixed into the tail for a Simplex cut.
pub const CUT_TAG: u8 = 0x2b;

/// Mixed into the tail for a marshal crash.
pub const CRASH_TAG: u8 = 0x7e;

/// The axes one run stacks: a mask of [`Axes::CLOG`], [`Axes::SLOW`] and
/// [`Axes::THIRD`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Axes(u8);

impl Axes {
    /// Clogs.
    pub const CLOG: u8 = 1;
    /// Slow links.
    pub const SLOW: u8 = 2;
    /// The harness's third axis: a cut in Simplex, a crash in marshal.
    pub const THIRD: u8 = 4;

    /// The axes of `bits`.
    ///
    /// # Panics
    ///
    /// Panics if `bits` names a bit other than the three axes.
    pub const fn new(bits: u8) -> Self {
        assert!(
            bits <= Self::CLOG | Self::SLOW | Self::THIRD,
            "unknown axis"
        );
        Self(bits)
    }

    /// The mask.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether the run clogs.
    pub const fn clog(self) -> bool {
        self.0 & Self::CLOG != 0
    }

    /// Whether the run slows links.
    pub const fn slow(self) -> bool {
        self.0 & Self::SLOW != 0
    }

    /// Whether the run has the harness's third fault.
    pub const fn third(self) -> bool {
        self.0 & Self::THIRD != 0
    }
}

impl fmt::Display for Axes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = [
            (self.clog(), "clog"),
            (self.slow(), "slow"),
            (self.third(), "third"),
        ]
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect();
        if names.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&names.join("+"))
        }
    }
}

/// The plans an input's bytes give, before the budget admits them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plans {
    /// The axes of the run.
    pub axes: Axes,
    /// The clogs; empty without [`Axes::CLOG`].
    pub clogs: ClogPlan,
    /// The slow links; empty without [`Axes::SLOW`].
    pub slow: SlowPlan,
    /// The tail the third axis draws from; empty without [`Axes::THIRD`].
    tail: Vec<u8>,
}

impl Plans {
    /// The plans of the fuzzer's input `data` for an inner input whose shortest
    /// encoding has `minimum` bytes. Pure: the same bytes give the same plans.
    /// The bytes past [`MAX_RAW_BYTES`] are not read.
    pub fn of(data: &[u8], minimum: usize) -> Self {
        let data = &data[..data.len().min(MAX_RAW_BYTES)];
        if data.len() <= minimum {
            return Self::default();
        }
        let tail = &data[data.len().saturating_sub(PLAN_TAIL_BYTES)..];
        let stream = |tag: u8| -> Vec<u8> { tail.iter().map(|byte| byte ^ tag).collect() };
        let axes = Axes::new(FuzzRng::new(stream(AXES_TAG)).random_range(1..=7));
        Self {
            axes,
            clogs: if axes.clog() {
                ClogPlan::draw_some(&stream(CLOG_TAG))
            } else {
                ClogPlan::default()
            },
            slow: if axes.slow() {
                SlowPlan::draw(&stream(SLOW_TAG))
            } else {
                SlowPlan::default()
            },
            tail: if axes.third() {
                tail.to_vec()
            } else {
                Vec::new()
            },
        }
    }
}

/// Asks `budget` for a fault the harness applies whatever the answer (the
/// Byzantine nodes, a cut, degraded links of the inner input), so it must be
/// granted.
///
/// # Panics
///
/// Panics if `budget` refuses it: the run would apply a fault the ledger does
/// not count.
pub fn grant(budget: &mut FaultBudget, node: usize, fault: Fault, lifetime: Lifetime) {
    let decision = budget.request(node, fault, lifetime);
    assert_eq!(
        decision,
        Decision::Granted,
        "fault envelope: the harness applies {fault} to validator {node}"
    );
}

/// When the network faults of a run end, counted from its network setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heal {
    /// The heal that releases every clog early, if the run has one before its
    /// clogs end (its GST); `None` when each clog ends by itself.
    pub clogs_by: Option<Duration>,
    /// When the slow links end.
    pub slow_by: Duration,
}

/// A fuzz target's input `inner` with the stacked faults of its run.
///
/// It decodes `inner` from all the bytes, as the typed entry of a target with
/// input `I` does, and draws the [`Plans`] over the same bytes. So every input
/// of `I` decodes to the same `inner` here.
#[derive(Clone, Debug)]
pub struct FaultEnvelope<I> {
    /// The target's own input.
    pub inner: I,
    /// The axes of the run.
    pub axes: Axes,
    /// The clogs of the run.
    pub clogs: ClogPlan,
    /// The slow links of the run.
    pub slow: SlowPlan,
    tail: Vec<u8>,
}

impl<I> FaultEnvelope<I> {
    /// The envelope of `inner` with `plans`.
    pub fn new(inner: I, plans: Plans) -> Self {
        Self {
            inner,
            axes: plans.axes,
            clogs: plans.clogs,
            slow: plans.slow,
            tail: plans.tail,
        }
    }

    /// The stream of the third axis, the tail with each byte XOR `tag`
    /// ([`CUT_TAG`] or [`CRASH_TAG`]); `None` without [`Axes::THIRD`].
    pub fn third(&self, tag: u8) -> Option<Vec<u8>> {
        self.axes
            .third()
            .then(|| self.tail.iter().map(|byte| byte ^ tag).collect())
    }

    /// Fits the clogs into `window`, a heal before [`CLOG_WINDOW`]: each
    /// clog's start and length are scaled by `window / CLOG_WINDOW`, a length to
    /// at least 1 ms (at most `window`) and a start to end by `window`, so the
    /// clogs keep their order and end by `window` instead of being released
    /// before most of them start. A `window` of at least [`CLOG_WINDOW`] leaves
    /// them as they are; an empty `window` removes them.
    pub fn fit_clogs(&mut self, window: Duration) {
        if window >= CLOG_WINDOW {
            return;
        }
        if window.is_zero() {
            self.clogs = ClogPlan::default();
            return;
        }
        let scale = |span: Duration| {
            let nanos = span.as_nanos() * window.as_nanos() / CLOG_WINDOW.as_nanos();
            Duration::from_nanos(u64::try_from(nanos).expect("below the clog window"))
        };
        let clogs = self
            .clogs
            .clogs()
            .iter()
            .map(|clog| {
                let length = scale(clog.length).max(Duration::from_millis(1)).min(window);
                let start = scale(clog.start).min(window - length);
                Clog {
                    start,
                    length,
                    ..*clog
                }
            })
            .collect();
        self.clogs = ClogPlan::new(clogs);
    }

    /// Asks `budget` for the clogs and slow links of the run, among `n`
    /// validators, and keeps only what it grants. A clog on node `c.node % n`
    /// is [`Fault::Clogged`] until its end, or until `heal.clogs_by` when that
    /// comes first. A node that sends on a pair with a non-zero class or a
    /// spell is [`Fault::Slowed`] until `heal.slow_by`; when that is refused,
    /// its pairs keep their underlying links and lose their spells.
    pub fn admit(&mut self, budget: &mut FaultBudget, n: usize, heal: Heal) {
        let clogs = self
            .clogs
            .clogs()
            .iter()
            .filter(|clog| {
                let end = clog.start + clog.length;
                let heal_by = heal.clogs_by.map_or(end, |by| end.min(by));
                budget.request(
                    usize::from(clog.node) % n,
                    Fault::Clogged,
                    Lifetime::Temporary { heal_by },
                ) == Decision::Granted
            })
            .copied()
            .collect();
        self.clogs = ClogPlan::new(clogs);

        let nodes = n.min(slow::NODES);
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        let mut kept = Vec::new();
        for (sender, row) in classes.iter_mut().enumerate().take(nodes) {
            let spells: Vec<_> = self
                .slow
                .spells()
                .iter()
                .filter(|spell| spell.sender == sender && spell.receiver < nodes)
                .copied()
                .collect();
            let slowed = (0..nodes).any(|receiver| self.slow.class(sender, receiver) != 0);
            if !slowed && spells.is_empty() {
                continue;
            }
            let lifetime = Lifetime::Temporary {
                heal_by: heal.slow_by,
            };
            if budget.request(sender, Fault::Slowed, lifetime) == Decision::Granted {
                for (receiver, class) in row.iter_mut().enumerate().take(nodes) {
                    *class = self.slow.class(sender, receiver);
                }
                kept.extend(spells);
            }
        }
        self.slow = SlowPlan::new(classes).with_spells(kept);
    }

    /// Runs `f` on the inner input with `budget` armed ([`fault_budget::arm`])
    /// and, inside it, the clogs and the slow links armed as
    /// [`Clogged::run`] and [`Slowed::run`] arm them, with the clogs' onset
    /// gated on the run's first progress ([`clog::gated`], at most
    /// [`ONSET_FALLBACK`] after the clogs attach): a clog keeps its drawn end
    /// and so stays inside what `budget` recorded. Everything is disarmed
    /// when `f` returns or unwinds.
    pub fn run<R>(self, budget: FaultBudget, f: impl FnOnce(I) -> R) -> R {
        let _armed = fault_budget::arm(budget);
        Clogged {
            inner: self.inner,
            plan: self.clogs,
        }
        .run(|inner| {
            clog::gated(ONSET_FALLBACK, || {
                Slowed {
                    inner,
                    plan: self.slow,
                }
                .run(f)
            })
        })
    }
}

impl<'a, I: Arbitrary<'a>> Arbitrary<'a> for FaultEnvelope<I> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let plans = Plans::of(u.peek_bytes(u.len()).unwrap_or_default(), I::size_hint(0).0);
        Ok(Self::new(I::arbitrary(u)?, plans))
    }

    fn arbitrary_take_rest(u: Unstructured<'a>) -> arbitrary::Result<Self> {
        let plans = Plans::of(u.peek_bytes(u.len()).unwrap_or_default(), I::size_hint(0).0);
        Ok(Self::new(I::arbitrary_take_rest(u)?, plans))
    }

    /// The lower bound of `I`; the plans read bytes beyond those `I` needs.
    fn size_hint(depth: usize) -> (usize, Option<usize>) {
        (I::size_hint(depth).0, None)
    }

    fn try_size_hint(
        depth: usize,
    ) -> Result<(usize, Option<usize>), arbitrary::MaxRecursionReached> {
        Ok((I::try_size_hint(depth)?.0, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clog::{self, Clog, Dir},
        fault_budget::Phase,
    };
    use std::collections::BTreeSet;

    const ALL: u8 = Axes::CLOG | Axes::SLOW | Axes::THIRD;

    fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    #[test]
    fn the_empty_and_minimal_inputs_have_no_axis() {
        assert_eq!(Plans::of(&[], 0), Plans::default());
        assert_eq!(Plans::of(&[7; 4], 4), Plans::default());
        // A `u32` needs four bytes, so four bytes are its minimum.
        let data = [1, 2, 3, 4];
        let envelope: FaultEnvelope<u32> =
            FaultEnvelope::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
        let inner = u32::arbitrary_take_rest(Unstructured::new(&data)).unwrap();
        assert_eq!((envelope.axes, envelope.inner), (Axes::default(), inner));
        let longer: FaultEnvelope<u32> =
            FaultEnvelope::arbitrary_take_rest(Unstructured::new(&[1, 2, 3, 4, 5])).unwrap();
        assert_ne!(longer.axes, Axes::default());
        assert!(envelope.clogs.is_empty() && envelope.slow.is_empty());
        assert_eq!(envelope.third(CUT_TAG), None);
    }

    /// Every input past the minimum has a non-empty mask; the inputs of one to
    /// sixteen bytes past it reach all seven, and each set axis fires.
    #[test]
    fn short_inputs_reach_every_combination_and_each_set_axis_fires() {
        let minimum = 3;
        let mut masks = BTreeSet::new();
        for len in minimum + 1..=minimum + PLAN_TAIL_BYTES {
            for seed in 0u8..32 {
                let data: Vec<u8> = (0..len)
                    .map(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 7))
                    .collect();
                let plans = Plans::of(&data, minimum);
                assert_ne!(plans.axes.bits(), 0, "{data:?}");
                assert_eq!(plans.axes.clog(), !plans.clogs.is_empty(), "{data:?}");
                assert_eq!(plans.axes.slow(), plans.slow != SlowPlan::default());
                assert_eq!(plans.axes.third(), !plans.tail.is_empty());
                masks.insert(plans.axes.bits());
            }
        }
        assert_eq!(masks, (1..=ALL).collect());
    }

    /// The axes read distinct streams, also distinct from the single-axis
    /// wrappers' streams over the same tail (each wrapper XORs its own tag, so
    /// the envelope's clog stream is the tail XOR `CLOG_TAG ^ 0x9e`, and so on).
    #[test]
    fn the_sub_streams_are_distinct() {
        let streams = [
            AXES_TAG,
            CLOG_TAG ^ 0x9e,
            SLOW_TAG ^ 0x3c,
            CUT_TAG,
            CRASH_TAG ^ 0xc5,
        ];
        // The tags of clog, slow, crash, gray failure, rollback, the Simplex
        // GST and knobs, and no tag (the inner decoder).
        let others = [0x9e, 0x3c, 0xc5, 0x9d, 0xa4, 0x5a, 0xc3, 0x00];
        let distinct: BTreeSet<u8> = streams.iter().chain(&others).copied().collect();
        assert_eq!(distinct.len(), streams.len() + others.len());

        let (mut same_clogs, mut same_slow) = (0, 0);
        for seed in 0u16..256 {
            let data: Vec<u8> = seed.to_le_bytes().repeat(8);
            let envelope = Plans::of(&data, 0);
            same_clogs += usize::from(
                envelope.axes.clog() && envelope.clogs == clog::Clogged::<()>::plan_of(&data),
            );
            same_slow +=
                usize::from(envelope.axes.slow() && envelope.slow == SlowPlan::draw(&data));
        }
        assert!(same_clogs < 8 && same_slow < 8, "{same_clogs} {same_slow}");
    }

    #[test]
    fn the_input_is_capped() {
        let mut data = vec![5u8; MAX_RAW_BYTES];
        let capped = Plans::of(&data, 0);
        data.extend([9u8; 64]);
        assert_eq!(Plans::of(&data, 0), capped);
    }

    fn envelope(clogs: Vec<Clog>, slow: SlowPlan) -> FaultEnvelope<()> {
        FaultEnvelope::new(
            (),
            Plans {
                axes: Axes::new(Axes::CLOG | Axes::SLOW),
                clogs: ClogPlan::new(clogs),
                slow,
                tail: Vec::new(),
            },
        )
    }

    fn clog(node: u8, start: u64, length: u64) -> Clog {
        Clog {
            node,
            dir: Dir::Both,
            start: secs(start),
            length: secs(length),
        }
    }

    /// Before GST the budget admits more than `f` faulty validators, each until
    /// its heal; a clog that would outlive the barrier, with no heal to cut it
    /// short, is dropped from the plan, and so is a refused slow node.
    #[test]
    fn admit_keeps_what_heals_by_the_barrier_and_drops_the_rest() {
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        classes[1][2] = 3;
        classes[2][1] = 1;
        let slow = SlowPlan::new(classes);

        let mut budget = FaultBudget::new(4, 1).with_barrier(secs(20));
        assert_eq!(
            budget.request(0, Fault::Byzantine, Lifetime::Persistent),
            Decision::Granted
        );
        let mut run = envelope(vec![clog(5, 2, 4), clog(3, 10, 15)], slow.clone());
        run.admit(
            &mut budget,
            4,
            Heal {
                clogs_by: None,
                slow_by: secs(5),
            },
        );
        // The second clog ends at 25 s, after the barrier.
        assert_eq!(run.clogs.clogs(), &[clog(5, 2, 4)]);
        assert_eq!(run.slow, slow);
        assert_eq!(budget.faulty(), 3);
        assert_eq!(budget.faults(1), vec![Fault::Clogged, Fault::Slowed]);
        assert_eq!((budget.granted(), budget.refused()), (4, 1));

        // A heal at GST cuts the same clog short, so it is kept.
        let mut budget = FaultBudget::new(4, 1).with_barrier(secs(20));
        let mut run = envelope(vec![clog(3, 10, 15)], SlowPlan::default());
        run.admit(
            &mut budget,
            4,
            Heal {
                clogs_by: Some(secs(20)),
                slow_by: secs(20),
            },
        );
        assert_eq!(run.clogs.clogs().len(), 1);

        // In the measured window nothing beyond the Byzantine node fits.
        let mut budget = FaultBudget::new(4, 1);
        assert_eq!(
            budget.request(0, Fault::Byzantine, Lifetime::Persistent),
            Decision::Granted
        );
        budget.enter(Phase::HealBarrier);
        budget.enter(Phase::MeasuredProgress);
        let mut run = envelope(vec![clog(1, 0, 1)], slow);
        run.admit(
            &mut budget,
            4,
            Heal {
                clogs_by: None,
                slow_by: secs(1),
            },
        );
        assert!(run.clogs.is_empty() && run.slow.is_empty());
        assert_eq!(budget.refused(), 3);
    }

    /// Fitted clogs keep their nodes, directions and order, scale with the
    /// window and end by it; a window of the whole clog window changes nothing.
    #[test]
    fn fitted_clogs_end_by_the_window() {
        let drawn = vec![clog(1, 0, 10), clog(2, 6, 3), clog(3, 29, 1)];
        let mut run = envelope(drawn.clone(), SlowPlan::default());
        run.fit_clogs(CLOG_WINDOW);
        assert_eq!(run.clogs.clogs(), drawn.as_slice());
        run.fit_clogs(secs(3));
        let ms = Duration::from_millis;
        let fitted: Vec<_> = run
            .clogs
            .clogs()
            .iter()
            .map(|clog| (clog.node, clog.start, clog.length))
            .collect();
        assert_eq!(
            fitted,
            [
                (1, ms(0), ms(1_000)),
                (2, ms(600), ms(300)),
                (3, ms(2_900), ms(100))
            ]
        );
        for seed in 0u16..512 {
            let plans = Plans::of(&seed.to_le_bytes().repeat(8), 0);
            let run = FaultEnvelope::new((), plans);
            for window in [secs(1), secs(5)] {
                let mut fitted = run.clone();
                fitted.fit_clogs(window);
                assert_eq!(fitted.clogs.clogs().len(), run.clogs.clogs().len());
                for clog in fitted.clogs.clogs() {
                    assert!(!clog.length.is_zero() && clog.start + clog.length <= window);
                }
            }
        }
    }

    /// A clog whose fitted length rises to the 1 ms floor still ends by the
    /// window, and an empty window removes the clogs.
    #[test]
    fn a_floored_clog_still_ends_by_the_window() {
        let ms = Duration::from_millis;
        let late = Clog {
            start: ms(29_900),
            length: ms(100),
            ..clog(1, 0, 1)
        };
        for window in [ms(100), Duration::from_micros(500), ms(1_000)] {
            let mut run = envelope(vec![late, clog(2, 0, 1)], SlowPlan::default());
            run.fit_clogs(window);
            assert_eq!(run.clogs.clogs().len(), 2);
            for clog in run.clogs.clogs() {
                assert!(!clog.length.is_zero() && clog.start + clog.length <= window);
            }
        }
        let mut run = envelope(vec![late], SlowPlan::default());
        run.fit_clogs(Duration::ZERO);
        assert!(run.clogs.is_empty());
    }

    #[test]
    fn run_arms_the_budget_and_both_plans_and_disarms_them() {
        let mut classes = [[0u8; slow::NODES]; slow::NODES];
        classes[0][1] = 1;
        let run = envelope(vec![clog(1, 0, 1)], SlowPlan::new(classes));
        let seen = run.run(FaultBudget::new(4, 1), |()| {
            slow::attach(&slow::SIMPLEX_CLASSES);
            (fault_budget::armed(), clog::armed(), slow::slowed_run())
        });
        assert_eq!(seen, (true, true, true));
        assert!(!fault_budget::armed() && !clog::armed() && !slow::slowed_run());
    }

    #[test]
    fn axes_name_themselves() {
        assert_eq!(Axes::default().to_string(), "none");
        assert_eq!(Axes::new(ALL).to_string(), "clog+slow+third");
        assert_eq!(Axes::new(Axes::SLOW).to_string(), "slow");
    }
}
